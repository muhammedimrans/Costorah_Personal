//! What goes over the box proxy's connections, once `hardlock::decide` has allowed the host.
//!
//! Allowing a host is only worth something if the bytes that follow go to that host. Many sites can share one address
//! (a CDN, a shared web server) and the server picks the site by the name in the request, not by the name the proxy
//! was asked for. So the proxy checks that name too:
//!
//!   * plain HTTP: the `Host` line is written by the proxy, one request goes through a connection, and exactly the
//!     body that the request announced. Requests that two programs could read differently are refused.
//!   * a tunnel to port 80 carries plain HTTP, so it is handled the same way.
//!   * a tunnel to port 443 has to start with TLS that names the allowed host (SNI), or with SSH.
//!
//! What stays out of sight: inside an encrypted connection the request itself cannot be read. A server that accepts
//! one site's name in TLS and another's in the encrypted request (most CDNs refuse that today) still gets it, and so
//! does one that offers Encrypted Client Hello.

#![cfg_attr(not(any(target_os = "linux", target_os = "macos", windows)), allow(dead_code))]

use crate::hardlock::Duplex;
use std::io::{self, Read, Write};

/// How the body of a plain HTTP request ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body {
    Bytes(u64),
    Chunked,
}

/// A header line: name and value.
pub type Header<'a> = (&'a str, &'a str);

/// Split a request head into its first line and its header lines, refusing whatever two programs could read in two
/// ways: line ends that are not `\r\n`, folded lines, names with spaces.
pub fn strict_lines(head: &[u8]) -> Result<(&str, Vec<Header<'_>>), String> {
    let text = std::str::from_utf8(head).map_err(|_| "request is not text")?;
    let text = text.strip_suffix("\r\n\r\n").ok_or("the request head has no end")?;
    let mut lines = text.split("\r\n");
    let first = lines.next().unwrap_or("");
    let bad = |s: &str| s.chars().any(|c| c.is_control() && c != '\t');
    if bad(first) || first.contains('\t') {
        return Err("control characters in the request".into());
    }
    let mut out = vec![];
    for l in lines {
        let (name, value) = l.split_once(':').ok_or("a header line without a colon")?;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)) {
            return Err("a header name that is not allowed".into());
        }
        if bad(value) {
            return Err("control characters in a header".into());
        }
        out.push((name, value.trim_matches([' ', '\t'])));
    }
    Ok((first, out))
}

/// The request head for the server: our own `Host`, no proxy or connection headers, one request per connection.
pub fn rewrite(method: &str, path: &str, version: &str, headers: &[Header], host: &str, port: u16) -> Result<(Vec<u8>, Body), String> {
    let host = crate::egress::clean_host(host);
    let shown = if host.contains(':') { format!("[{host}]") } else { host };
    let shown = if port == 80 { shown } else { format!("{shown}:{port}") };
    let mut out = format!("{method} {path} {version}\r\nHost: {shown}\r\n");
    let (mut length, mut chunked) = (None, false);
    // headers that `Connection` names belong to this hop only
    let hop: Vec<String> = headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case("connection")).flat_map(|(_, v)| v.split(',')).map(|t| t.trim().to_ascii_lowercase()).collect();
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        match lower.as_str() {
            "content-length" => {
                if length.is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("an unclear content length".into());
                }
                length = Some(value.parse::<u64>().map_err(|_| "an unclear content length")?);
            }
            "transfer-encoding" => {
                if chunked || !value.eq_ignore_ascii_case("chunked") || !version.ends_with("1.1") {
                    return Err("an unclear transfer encoding".into());
                }
                chunked = true;
            }
            "host" | "connection" | "keep-alive" | "upgrade" | "te" | "trailer" | "http2-settings" => continue,
            n if n.starts_with("proxy-") || hop.iter().any(|h| h == n) => continue,
            _ => {}
        }
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    if chunked && length.is_some() {
        return Err("both a content length and a transfer encoding".into());
    }
    out.push_str("Connection: close\r\n\r\n");
    Ok((out.into_bytes(), if chunked { Body::Chunked } else { Body::Bytes(length.unwrap_or(0)) }))
}

/// The head of a request inside a tunnel to port 80: `GET /path`, or `GET http://host/path` for the same host.
pub fn inner_request(head: &[u8], host: &str, port: u16) -> Result<(Vec<u8>, Body), String> {
    let (first, headers) = strict_lines(head)?;
    let p: Vec<&str> = first.split(' ').collect();
    let [method, path, version] = p[..] else { return Err("not an HTTP/1 request".into()) };
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") || !path.starts_with('/') || method == "CONNECT" {
        return Err("a tunnel to port 80 carries plain HTTP/1 requests only".into());
    }
    // refused rather than quietly sent to the allowed host: the program meant another one
    if let Some((_, h)) = headers.iter().find(|(n, v)| n.eq_ignore_ascii_case("host") && crate::egress::clean_host(v) != crate::egress::clean_host(host)) {
        return Err(format!("the request is for {}, the connection was opened for {host}", short(h)));
    }
    rewrite(method, path, version, &headers, host, port)
}

fn short(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(100).collect()
}

fn invalid(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

/// Send the request's body on, and nothing after it.
fn send_body(r: &mut impl Read, w: &mut impl Write, body: Body) -> io::Result<()> {
    match body {
        Body::Bytes(n) => {
            if io::copy(&mut r.by_ref().take(n), w)? < n {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
        Body::Chunked => loop {
            // written anew, so that the server cannot read other sizes out of it than the proxy did
            let line = chunk_line(r)?;
            let size = line.split(';').next().unwrap_or("").trim_matches([' ', '\t']);
            if size.is_empty() || size.len() > 8 || !size.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(invalid("chunk size"));
            }
            let n = u64::from_str_radix(size, 16).map_err(|_| invalid("chunk size"))?;
            if n == 0 {
                // trailers are dropped
                for _ in 0..100 {
                    if chunk_line(r)?.is_empty() {
                        w.write_all(b"0\r\n\r\n")?;
                        return w.flush();
                    }
                }
                return Err(invalid("trailers"));
            }
            w.write_all(format!("{n:x}\r\n").as_bytes())?;
            if io::copy(&mut r.by_ref().take(n), w)? < n || !chunk_line(r)?.is_empty() {
                return Err(invalid("chunk"));
            }
            w.write_all(b"\r\n")?;
        },
    }
    w.flush()
}

fn chunk_line(r: &mut impl Read) -> io::Result<String> {
    let mut v = vec![];
    let mut b = [0u8];
    while !v.ends_with(b"\r\n") {
        r.read_exact(&mut b)?;
        v.push(b[0]);
        if v.len() > 4096 || (b[0] == b'\n' && !v.ends_with(b"\r\n")) {
            return Err(invalid("chunk line"));
        }
    }
    v.truncate(v.len() - 2);
    String::from_utf8(v).map_err(|_| invalid("chunk line"))
}

/// One plain HTTP request and its answer. `extra` is what was read past the request head.
pub fn one_exchange<A: Duplex, B: Duplex>(c: A, up: B, head: &[u8], body: Body, extra: Vec<u8>) {
    let (Ok(c2), Ok(up2)) = (c.dup(), up.dup()) else { return };
    let head = head.to_vec();
    let t = std::thread::spawn(move || {
        let mut w = up2;
        let mut r = io::BufReader::new(io::Cursor::new(extra).chain(c2));
        if w.write_all(&head).is_err() || send_body(&mut r, &mut w, body).is_err() {
            return w.shut();
        }
        // a second request on this connection goes nowhere; it is read so that the client is not stuck
        let _ = io::copy(&mut r, &mut io::sink());
        w.shut_write();
    });
    let (mut r, mut w) = (up, c);
    let _ = io::copy(&mut r, &mut w);
    w.shut_write();
    let _ = t.join();
}

/// What a tunnel to port 443 starts with.
#[derive(Debug, PartialEq, Eq)]
pub enum Opening {
    More,
    Tls { name: Option<String> },
    Ssh,
    Other,
}

/// The longest TLS greeting that is read before the connection is refused.
const MAX_HELLO: usize = 64 * 1024;

pub fn opening(b: &[u8]) -> Opening {
    if b.is_empty() || (b.len() < 4 && b"SSH-".starts_with(b)) {
        return Opening::More;
    }
    if b.starts_with(b"SSH-") {
        return Opening::Ssh;
    }
    if b[0] != 22 {
        return Opening::Other;
    }
    // the greeting may be cut into several records
    let (mut msg, mut i) = (Vec::new(), 0);
    loop {
        if msg.len() >= 4 {
            if msg[0] != 1 {
                return Opening::Other;
            }
            let len = u32::from_be_bytes([0, msg[1], msg[2], msg[3]]) as usize;
            if len > MAX_HELLO {
                return Opening::Other;
            }
            if msg.len() >= 4 + len {
                return hello_name(&msg[4..4 + len]).map(|name| Opening::Tls { name }).unwrap_or(Opening::Other);
            }
        }
        let Some(h) = b.get(i..i + 5) else { return Opening::More };
        let len = u16::from_be_bytes([h[3], h[4]]) as usize;
        if h[0] != 22 || h[1] != 3 || len == 0 || len > 16384 {
            return Opening::Other;
        }
        let Some(part) = b.get(i + 5..i + 5 + len) else { return Opening::More };
        msg.extend_from_slice(part);
        i += 5 + len;
    }
}

/// The server name in a ClientHello. None = the greeting cannot be read; Some(None) = it names no server.
fn hello_name(m: &[u8]) -> Option<Option<String>> {
    fn take<'a>(m: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        let (a, b) = m.split_at_checked(n)?;
        *m = b;
        Some(a)
    }
    fn vec<'a>(m: &mut &'a [u8], size: usize) -> Option<&'a [u8]> {
        let n = take(m, size)?.iter().fold(0usize, |n, b| n << 8 | *b as usize);
        take(m, n)
    }
    let mut m = m;
    take(&mut m, 34)?; // version, random
    vec(&mut m, 1)?; // session
    vec(&mut m, 2)?; // cipher suites
    vec(&mut m, 1)?; // compression
    if m.is_empty() {
        return Some(None);
    }
    let mut ext = vec(&mut m, 2)?;
    let mut name = None;
    while !ext.is_empty() {
        let kind = take(&mut ext, 2)?;
        let mut data = vec(&mut ext, 2)?;
        if kind != [0, 0] {
            continue;
        }
        let mut list = vec(&mut data, 2)?;
        let kind = take(&mut list, 1)?;
        let host = vec(&mut list, 2)?;
        // one name, once: with two, the proxy and the server could each read a different one
        if kind != [0] || !list.is_empty() || !data.is_empty() || name.is_some() {
            return None;
        }
        name = Some(String::from_utf8(host.to_vec()).ok()?);
    }
    Some(name)
}

/// May a tunnel that was allowed for `host` start like this?
pub fn opening_fits(o: &Opening, host: &str) -> Result<(), String> {
    let host = crate::egress::clean_host(host);
    match o {
        Opening::Ssh => Ok(()),
        Opening::Tls { name: Some(n) } if crate::egress::clean_host(n) == host && !n.contains(':') => Ok(()),
        Opening::Tls { name: Some(n) } => Err(format!("the encrypted connection is for {}, but it was opened for {host}", short(n))),
        // an address has no name to give
        Opening::Tls { name: None } if host.parse::<std::net::IpAddr>().is_ok() => Ok(()),
        Opening::Tls { name: None } => Err(format!("the encrypted connection to {host} does not say which server it is for")),
        Opening::More | Opening::Other => Err(format!("the connection to {host} on port 443 is neither TLS nor SSH")),
    }
}

/// A tunnel to port 443: nothing goes to the server before the greeting fits the host. Returns why it was refused.
pub fn checked_tunnel<A: Duplex, B: Duplex>(c: A, up: B, host: &str, mut seen: Vec<u8>) -> Result<(), String> {
    let (Ok(c2), Ok(up2)) = (c.dup(), up.dup()) else { return Ok(()) };
    // the server may speak first (SSH), so its side runs from the start
    let t = std::thread::spawn(move || {
        let (mut r, mut w) = (up2, c2);
        let _ = io::copy(&mut r, &mut w);
        w.shut_write();
    });
    let (mut r, mut w) = (c, up);
    let mut chunk = [0u8; 4096];
    let verdict = loop {
        match opening(&seen) {
            Opening::More if seen.len() <= MAX_HELLO + 1024 => {}
            o => break opening_fits(&o, host),
        }
        match r.read(&mut chunk) {
            Ok(0) | Err(_) if seen.is_empty() => {
                // opened and closed again without a word
                w.shut();
                let _ = t.join();
                return Ok(());
            }
            Ok(0) | Err(_) => break opening_fits(&Opening::Other, host),
            Ok(n) => seen.extend_from_slice(&chunk[..n]),
        }
    };
    if verdict.is_ok() {
        if w.write_all(&seen).is_ok() {
            let _ = io::copy(&mut r, &mut w);
        }
        w.shut_write();
    } else {
        // TLS alert "unrecognized_name", so that the program says something useful
        let _ = r.write_all(&[21, 3, 3, 0, 2, 2, 112]);
        w.shut();
        r.shut();
    }
    let _ = t.join();
    verdict
}

#[cfg(test)]
#[path = "boxwire_tests.rs"]
mod tests;
