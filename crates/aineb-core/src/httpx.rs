//! Deliberately strict HTTP/1.1 subset for the gateway.
//! Anything ambiguous is rejected instead of interpreted, because gateway/upstream disagreement
//! about where a request ends is how request smuggling works:
//!  * only origin-form targets, HTTP/1.1, known methods, exactly one Host
//!  * no Transfer-Encoding, no Expect, no Upgrade, at most ONE Content-Length (digits only)
//!  * CRLF line endings only (no bare LF), no obsolete header folding, no control characters
//!  * hard limits on request line, header block, header count and body size
//!  * path segments `.` / `..` (also percent-encoded), encoded slashes and NUL are rejected

use std::io::{self, BufRead, Read, Write};

#[derive(Clone, Debug)]
pub struct Limits {
    pub max_request_line: usize,
    pub max_header_bytes: usize,
    pub max_headers: usize,
    pub max_body: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Limits { max_request_line: 8192, max_header_bytes: 16384, max_headers: 64, max_body: 1 << 20 }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParseErr {
    Eof,
    Timeout,
    Bad(&'static str),
    HeaderTooLarge,
    BodyTooLarge,
    Io,
}

#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>, // names lower-cased
    pub body: Vec<u8>,
}
impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
    /// Some(v) only if the header appears exactly once.
    pub fn single_header(&self, name: &str) -> Option<&str> {
        let mut it = self.headers.iter().filter(|(k, _)| k == name);
        let first = it.next()?;
        if it.next().is_some() {
            return None;
        }
        Some(first.1.as_str())
    }
    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or("/")
    }
}

fn io_err(e: io::Error) -> ParseErr {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => ParseErr::Timeout,
        io::ErrorKind::UnexpectedEof => ParseErr::Eof,
        _ => ParseErr::Io,
    }
}

fn read_line<R: BufRead>(r: &mut R, max: usize, buf: &mut Vec<u8>) -> Result<(), ParseErr> {
    buf.clear();
    let mut lim = r.by_ref().take(max as u64 + 1);
    match lim.read_until(b'\n', buf) {
        Ok(0) => Err(ParseErr::Eof),
        Ok(_) => {
            if buf.len() > max {
                return Err(ParseErr::HeaderTooLarge);
            }
            if !buf.ends_with(b"\r\n") {
                return Err(ParseErr::Bad("bare LF or truncated line"));
            }
            buf.truncate(buf.len() - 2);
            Ok(())
        }
        Err(e) => Err(io_err(e)),
    }
}

fn hexval(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}
fn pct_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut o = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let (h, l) = (hexval(*b.get(i + 1)?)?, hexval(*b.get(i + 2)?)?);
            o.push(h * 16 + l);
            i += 3;
        } else {
            o.push(b[i]);
            i += 1;
        }
    }
    Some(o)
}

fn valid_target(t: &str) -> Result<(), &'static str> {
    if t.len() > 4096 {
        return Err("target too long");
    }
    if !t.starts_with('/') || t.starts_with("//") {
        return Err("only origin-form targets");
    }
    if !t.bytes().all(|c| (0x21..=0x7e).contains(&c)) || t.contains('#') || t.contains('\\') {
        return Err("illegal character in target");
    }
    let path = t.split('?').next().unwrap();
    for seg in path.split('/') {
        let dec = pct_decode(seg).ok_or("bad percent-encoding")?;
        if dec == b".." || dec == b"." {
            return Err("dot segment");
        }
        if dec.iter().any(|c| *c == b'/' || *c == b'\\' || *c == 0) {
            return Err("encoded slash or NUL in path");
        }
    }
    Ok(())
}

fn token_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}

pub fn read_request<R: BufRead>(r: &mut R, lim: &Limits) -> Result<Request, ParseErr> {
    let mut line = Vec::new();
    read_line(r, lim.max_request_line, &mut line)?;
    let (method, target, version) = {
        let s = std::str::from_utf8(&line).map_err(|_| ParseErr::Bad("non-UTF8 request line"))?;
        let parts: Vec<&str> = s.split(' ').collect();
        if parts.len() != 3 {
            return Err(ParseErr::Bad("malformed request line"));
        }
        (parts[0].to_string(), parts[1].to_string(), parts[2].to_string())
    };
    if !["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"].contains(&method.as_str()) {
        return Err(ParseErr::Bad("method not allowed"));
    }
    if version != "HTTP/1.1" {
        return Err(ParseErr::Bad("only HTTP/1.1"));
    }
    valid_target(&target).map_err(ParseErr::Bad)?;

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut total = 0usize;
    loop {
        read_line(r, lim.max_request_line, &mut line)?;
        total += line.len() + 2;
        if total > lim.max_header_bytes {
            return Err(ParseErr::HeaderTooLarge);
        }
        if line.is_empty() {
            break;
        }
        if headers.len() >= lim.max_headers {
            return Err(ParseErr::HeaderTooLarge);
        }
        if line[0] == b' ' || line[0] == b'\t' {
            return Err(ParseErr::Bad("obsolete header folding"));
        }
        let colon = line.iter().position(|c| *c == b':').ok_or(ParseErr::Bad("header without colon"))?;
        let (name, rest) = line.split_at(colon);
        if name.is_empty() || !name.iter().all(|c| token_char(*c)) {
            return Err(ParseErr::Bad("bad header name"));
        }
        let val = &rest[1..];
        if val.iter().any(|c| (*c < 0x20 && *c != b'\t') || *c == 0x7f || *c >= 0x80) {
            return Err(ParseErr::Bad("bad header value"));
        }
        let val = std::str::from_utf8(val).unwrap().trim_matches(|c| c == ' ' || c == '\t');
        headers.push((String::from_utf8_lossy(name).to_ascii_lowercase(), val.to_string()));
    }

    let count = |n: &str| headers.iter().filter(|(k, _)| k == n).count();
    if count("host") != 1 {
        return Err(ParseErr::Bad("exactly one Host required"));
    }
    for banned in ["transfer-encoding", "expect", "upgrade", "te", "trailer"] {
        if count(banned) > 0 {
            return Err(ParseErr::Bad("unsupported header"));
        }
    }
    if count("content-length") > 1 {
        return Err(ParseErr::Bad("duplicate content-length"));
    }
    let mut body = Vec::new();
    if let Some((_, v)) = headers.iter().find(|(k, _)| k == "content-length") {
        if v.is_empty() || !v.bytes().all(|c| c.is_ascii_digit()) || v.len() > 12 {
            return Err(ParseErr::Bad("bad content-length"));
        }
        let n: usize = v.parse().map_err(|_| ParseErr::Bad("bad content-length"))?;
        if n > lim.max_body {
            return Err(ParseErr::BodyTooLarge);
        }
        body = vec![0u8; n];
        r.read_exact(&mut body).map_err(io_err)?;
    }
    Ok(Request { method, target, headers, body })
}

pub fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        413 => "Content Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

pub fn write_response<W: Write>(w: &mut W, status: u16, headers: &[(String, String)], body: &[u8], keep_alive: bool) -> io::Result<()> {
    let mut out = format!("HTTP/1.1 {} {}\r\n", status, reason(status));
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("content-length") && !k.eq_ignore_ascii_case("connection") {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    out.push_str(&format!("Content-Length: {}\r\nConnection: {}\r\n\r\n", body.len(), if keep_alive { "keep-alive" } else { "close" }));
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    w.write_all(&bytes)?;
    w.flush()
}
