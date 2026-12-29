//! `aineb-run`: the hard lock. Runs an agent (or any command) in a box it cannot talk its way out of. This file has
//! the Linux box and the parts every box shares (options, the egress proxy, the protected paths); the macOS box is
//! `seatbelt.rs`.
//!
//! The hooks and the MCP proxy are cooperative: they see what the agent reports. A script the agent runs, or an agent
//! that ignores its hooks, goes around them. `aineb-agent run -- claude` (or `aineb-run claude`) starts the command
//! inside Linux namespaces set up by Costorah, so these hold whatever the code inside does:
//!
//!   * Network: the command gets its own empty network (only its own loopback). The way out is Costorah's proxy,
//!     which runs outside the box and connects only to hosts on the allowed list (`aineb-agent egress`), on ports 80
//!     and 443, and never to this computer's own addresses or the cloud metadata address. HTTP_PROXY / HTTPS_PROXY
//!     point at it; programs that ignore those variables simply cannot connect. The bytes have to go to the host that
//!     was allowed: `boxwire.rs` checks the name in the request and in the TLS greeting. The Costorah service is reachable on
//!     its usual address, so the hooks and the MCP proxy keep working inside.
//!   * Files: the agents' hook settings and MCP lists, and the aineb-agent program are mounted read-only. Of the
//!     Costorah state folder the box sees only what the hooks need (`BOX_STATE_FILES`), read-only: no conversations,
//!     audit log, canary list or keys. The hooks inside use `box-token`, which cannot answer approvals, change rules or
//!     turn the kill switch off. Linux: what runs outside the box later
//!     (shell start-up files, autostart, `~/.local/bin`, ...; `STARTUP_HOME_PATHS`) is read-only too. The rest of the home
//!     folder stays writable.
//!   * Escapes: a private /proc (other processes are invisible), the per-user runtime folder (D-Bus, keyring and
//!     agent sockets) and the X11 socket folder are hidden, Docker and Podman sockets are blanked, every capability is
//!     dropped, no_new_privs is set, and a seccomp filter refuses ptrace, mount, new namespaces, kernel keyrings, BPF,
//!     module loading and terminal input injection (TIOCSTI).
//!
//!   * Secrets: the credential stores (`SECRET_HOME_PATHS`: SSH, cloud accounts, gh, npm, browsers, shell histories,
//!     ...) are covered by an empty read-only folder or an empty file (`--show PATH` lets one in); environment
//!     variables other than the usual ones stay outside (`--pass-env NAME` hands one on); an ssh-agent socket outside the runtime folder is
//!     blanked and SSH_AUTH_SOCK removed.
//!   * Landlock (best effort, whatever the kernel supports): reading files and starting programs only in the system
//!     folders, your home folder, the project and /tmp (not other people's home folders, /root, /mnt or /media), and
//!     no signals or abstract Unix sockets to anything outside the box (kernel 6.12+). Landlock can only allow, not
//!     refuse a folder inside an allowed one, so the credential folders are hidden by the mounts above; allowing
//!     the home folder entry by entry instead would lose files agents replace by renaming (~/.claude.json).
//!     `aineb-agent run --check` and `doctor` say how much of it this kernel enforces.
//!
//! Not covered (yet): ~/.claude.json stays writable because Claude Code writes its own state there (the config guard
//! repairs MCP changes in it); a settings file that does not exist yet cannot be mounted over, so one that appears is
//! moved aside within a moment; a host on the allowed list (github.com) can still receive data, so an agent in the box
//! can upload what it can read; the agents' own sign-ins stay readable. macOS: see `seatbelt.rs`.

// the Windows box uses only part of the shared code (the proxy, the command line)
#![cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]

use crate::boxwire::Body;
use serde_json::json;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Proxy settings the command must not inherit (they would point it around the box's proxy, or at a proxy it cannot
/// reach): the usual variables and npm's own, in both spellings.
pub const PROXY_ENV: &[&str] = &[
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy",
    "npm_config_proxy", "npm_config_https_proxy", "npm_config_http_proxy", "npm_config_noproxy", "NPM_CONFIG_PROXY",
    "NPM_CONFIG_HTTPS_PROXY", "NPM_CONFIG_HTTP_PROXY", "NPM_CONFIG_NOPROXY", "YARN_HTTP_PROXY", "YARN_HTTPS_PROXY",
];

/// The proxy settings the command gets: every spelling points at the box's proxy (`url`), local addresses go direct.
pub fn proxy_env(url: &str) -> Vec<(&'static str, String)> {
    let mut v: Vec<(&'static str, String)> = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy", "npm_config_proxy", "npm_config_https_proxy"].iter().map(|k| (*k, url.to_string())).collect();
    for k in ["NO_PROXY", "no_proxy", "npm_config_noproxy"] {
        v.push((k, "localhost,127.0.0.1,::1".into()));
    }
    v
}

/// Files that certificate settings point at (SSL_CERT_FILE, NODE_EXTRA_CA_CERTS, ...): the box must be able to read
/// them even where they live outside the folders it may read.
pub fn ca_env_paths() -> Vec<PathBuf> {
    ["SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "PIP_CERT", "CARGO_HTTP_CAINFO", "AWS_CA_BUNDLE", "DENO_CERT"]
        .iter()
        .filter_map(|k| std::env::var_os(k))
        .filter_map(|v| PathBuf::from(v).canonicalize().ok())
        .collect()
}

/// Port of the proxy inside the box (its own loopback, so it cannot clash with anything outside).
pub const PROXY_PORT: u16 = 7470;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Options {
    /// extra hosts allowed for this run only
    pub allow_hosts: Vec<String>,
    /// macOS: extra folders the command may write to. Linux: start-up files or program folders it may change
    pub allow_write: Vec<String>,
    /// hosts allowed for this run that may be on a private network
    pub private_hosts: Vec<String>,
    /// credential files and folders the command may read after all
    pub show: Vec<String>,
    /// environment variables handed on besides the usual ones
    pub pass_env: Vec<String>,
    /// false: no proxy at all, the command has no network
    pub network: bool,
    pub cmd: Vec<String>,
}

/// `aineb-run claude`: say on the command line that hooks stay on. It wins over the project's settings, which could
/// otherwise switch Costorah's hooks off (`disableAllHooks`). A person's own `--settings`, and Claude Code's
/// subcommands (`claude mcp list`), are left as they are.
pub fn keep_hooks_on(cmd: &mut Vec<String>) {
    let name = cmd[0].rsplit(['/', '\\']).next().unwrap_or("").to_ascii_lowercase();
    let is_claude = matches!(name.as_str(), "claude" | "claude.exe" | "claude.cmd");
    let session = cmd.get(1).map(|a| a.starts_with('-') || a.contains(' ')).unwrap_or(true);
    if is_claude && session && !cmd.iter().any(|a| a == "--settings" || a.starts_with("--settings=")) {
        cmd.splice(1..1, ["--settings".to_string(), r#"{"disableAllHooks":false}"#.to_string()]);
    }
}

pub fn parse_args(a: &[&str]) -> Result<Options, String> {
    let mut o = Options { network: true, ..Options::default() };
    let mut i = 0;
    while i < a.len() {
        match a[i] {
            "--" => {
                o.cmd = a[i + 1..].iter().map(|s| s.to_string()).collect();
                break;
            }
            "--allow-host" => {
                let h = a.get(i + 1).ok_or("--allow-host needs a host")?;
                o.allow_hosts.push(crate::egress::clean_host(h));
                i += 1;
            }
            "--allow-write" => {
                let d = a.get(i + 1).ok_or("--allow-write needs a folder")?;
                o.allow_write.push(d.to_string());
                i += 1;
            }
            "--allow-private-host" => {
                let h = a.get(i + 1).ok_or("--allow-private-host needs a host")?;
                o.private_hosts.push(crate::egress::clean_host(h));
                i += 1;
            }
            "--show" => {
                let d = a.get(i + 1).ok_or("--show needs a file or folder, such as ~/.npmrc")?;
                o.show.push(d.to_string());
                i += 1;
            }
            "--pass-env" => {
                let d = a.get(i + 1).ok_or("--pass-env needs the name of an environment variable")?;
                o.pass_env.push(d.to_string());
                i += 1;
            }
            "--no-network" => o.network = false,
            s if s.starts_with('-') => return Err(format!("unknown option {s}")),
            _ => {
                o.cmd = a[i..].iter().map(|s| s.to_string()).collect();
                break;
            }
        }
        i += 1;
    }
    if o.cmd.is_empty() {
        return Err("say what to run, e.g. `aineb-agent run -- claude`".into());
    }
    Ok(o)
}

// ---------------------------------------------------------------------------------------------------------------
// The proxy's decisions (no platform code, so they are tested everywhere)

/// What the proxy lets through.
#[derive(Debug, Clone)]
pub struct Rules {
    pub egress: crate::egress::EgressFile,
    pub extra: Vec<String>,
    /// allowed for this run, also on a private network
    pub private: Vec<String>,
}

impl Rules {
    pub fn host_allowed(&self, host: &str) -> bool {
        self.egress.mode == "off" || crate::egress::allowed(&self.egress, host) || self.extra.iter().chain(&self.private).any(|p| crate::egress::host_matches(p, host))
    }
    /// May this name lead to a private address? Only when the person said so for this host, or allowed the address
    /// itself.
    fn private_ok(&self, host: &str) -> bool {
        let listed = |l: &[String]| l.iter().any(|p| crate::egress::host_matches(p, host));
        listed(&self.private) || listed(&self.egress.private) || (host.parse::<IpAddr>().is_ok() && (listed(&self.egress.allow) || listed(&self.extra)))
    }
}

/// The IPv4 address inside an IPv6 one, which a gateway or the system itself may connect to in its place:
/// `::ffff:a.b.c.d`, `::ffff:0:a.b.c.d`, `::a.b.c.d`, NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`).
fn embedded_v4(v: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    let s = v.segments();
    let v4 = |h: u16, l: u16| std::net::Ipv4Addr::from(((h as u32) << 16) | l as u32);
    match s {
        // `::` and `::1` are IPv6 addresses of their own
        [0, 0, 0, 0, 0, 0, 0, 0 | 1] => None,
        [0, 0, 0, 0, 0, 0 | 0xffff, h, l] | [0, 0, 0, 0, 0xffff, 0, h, l] | [0x64, 0xff9b, 0, 0, 0, 0, h, l] => Some(v4(h, l)),
        [0x2002, h, l, ..] => Some(v4(h, l)),
        _ => None,
    }
}

/// Addresses the proxy never connects to, whatever the host name: this computer, link-local (cloud metadata at
/// 169.254.169.254), unspecified, multicast and broadcast.
pub fn address_refused(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_loopback() || v.is_link_local() || v.is_unspecified() || v.is_multicast() || v.is_broadcast() || v.octets()[0] == 0,
        IpAddr::V6(v) => {
            embedded_v4(v).is_some_and(|m| address_refused(IpAddr::V4(m))) || v.is_loopback() || v.is_unspecified() || v.is_multicast() || (v.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Addresses that are not on the public internet: private networks (home, office, VPN), carrier NAT, and ranges
/// reserved for tests and documentation. An allowed public name could be pointed at one of them (DNS rebinding) to
/// reach a router or a company server.
pub fn address_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            v.is_private() || v.is_documentation() || (a == 100 && (64..128).contains(&b)) || (a == 192 && b == 0 && c == 0) || (a == 198 && (b == 18 || b == 19)) || (a == 192 && b == 88 && c == 99) || a >= 240
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            embedded_v4(v).is_some_and(|i| address_private(IpAddr::V4(i)) || address_refused(IpAddr::V4(i)))
                || (s[0] & 0xfe00) == 0xfc00 // fc00::/7, private
                || (s[0] & 0xffc0) == 0xfec0 // fec0::/10, the older private range
                || (s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1) // 64:ff9b:1::/48, local NAT64
                || (s[0] == 0x2001 && (s[1] == 0xdb8 || s[1] == 0)) // documentation, Teredo
        }
    }
}

/// Decide one connection: the addresses to try, or the reason it is refused.
pub fn decide(rules: &Rules, host: &str, port: u16, resolve: impl Fn(&str, u16) -> io::Result<Vec<SocketAddr>>) -> Result<Vec<SocketAddr>, String> {
    let host = crate::egress::clean_host(host);
    if host.is_empty() {
        return Err("no host".into());
    }
    if port != 443 && port != 80 {
        return Err(format!("port {port} (only 80 and 443 go out)"));
    }
    if !rules.host_allowed(&host) {
        return Err(format!("{host} is not on the allowed hosts (add it with `aineb-agent egress allow {host}`)"));
    }
    let addrs = resolve(&host, port).map_err(|e| format!("{host}: {e}"))?;
    let open: Vec<SocketAddr> = addrs.into_iter().filter(|a| !address_refused(a.ip())).collect();
    let private_ok = rules.private_ok(&host);
    let ok: Vec<SocketAddr> = open.iter().filter(|a| private_ok || !address_private(a.ip())).copied().collect();
    if ok.is_empty() && !open.is_empty() {
        return Err(format!("{host} is on a private network (if it is yours, `aineb-agent egress allow-private {host}` allows it)"));
    }
    if ok.is_empty() {
        return Err(format!("{host} points at this computer or a local-only address"));
    }
    Ok(ok)
}

/// A request to the proxy: `CONNECT host:port` (HTTPS and anything else) or a plain `GET http://host/...`.
#[derive(Debug, PartialEq, Eq)]
pub struct ProxyRequest {
    pub connect: bool,
    pub host: String,
    pub port: u16,
    /// for plain HTTP: the request head rewritten for the server (origin-form target, `Host` as asked for)
    pub head: Vec<u8>,
    /// for plain HTTP: what follows the head
    pub body: Body,
}

fn split_host_port(s: &str, default: u16) -> Option<(String, u16)> {
    if let Some(rest) = s.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => default,
            None => return None,
        };
        return Some((h.to_string(), port));
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => Some((h.to_string(), p.parse().ok()?)),
        _ if s.matches(':').count() > 1 => None,
        _ => Some((s.to_string(), default)),
    }
}

pub fn parse_request(head: &[u8]) -> Result<ProxyRequest, String> {
    let (first, headers) = crate::boxwire::strict_lines(head)?;
    let mut parts = first.split(' ');
    let (method, target, version) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") || parts.next().is_some() {
        return Err("not an HTTP/1 request".into());
    }
    if method == "CONNECT" {
        let (host, port) = split_host_port(target, 443).ok_or("bad CONNECT target")?;
        return Ok(ProxyRequest { connect: true, host, port, head: vec![], body: Body::Bytes(0) });
    }
    // the scheme may be written in capitals
    let rest = target.get(..7).filter(|s| s.eq_ignore_ascii_case("http://")).map(|_| &target[7..]).ok_or("only CONNECT and http:// requests go through the proxy")?;
    let (authority, path) = rest.split_at(rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len()));
    if authority.contains('@') {
        return Err("user names in proxy URLs are not supported".into());
    }
    let (host, port) = split_host_port(authority, 80).ok_or("bad host")?;
    let path = if path.starts_with('/') { path.to_string() } else { format!("/{path}") };
    let (head, body) = crate::boxwire::rewrite(method, &path, version, &headers, &host, port)?;
    Ok(ProxyRequest { connect: false, host, port, head, body })
}

/// Read up to the end of the request head. Returns (head including the empty line, bytes read past it).
fn read_head(r: &mut impl Read) -> io::Result<(Vec<u8>, Vec<u8>)> {
    read_head_after(r, Vec::with_capacity(1024))
}

/// As `read_head`, when some of it was read already.
fn read_head_after(r: &mut impl Read, mut buf: Vec<u8>) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut chunk = [0u8; 2048];
    loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(i + 4);
            return Ok((buf, rest));
        }
        if buf.len() > 32 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "request head too long"));
        }
        let n = r.read(&mut chunk)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "closed before the request ended"));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

pub trait Duplex: Read + Write + Send + Sized + 'static {
    fn dup(&self) -> io::Result<Self>;
    fn shut_write(&self);
    /// End both directions, also for the copies made with `dup`.
    fn shut(&self);
    fn set_timeout(&self, d: Option<Duration>);
}
impl Duplex for TcpStream {
    fn dup(&self) -> io::Result<Self> {
        self.try_clone()
    }
    fn shut_write(&self) {
        let _ = self.shutdown(std::net::Shutdown::Write);
    }
    fn shut(&self) {
        let _ = self.shutdown(std::net::Shutdown::Both);
    }
    fn set_timeout(&self, d: Option<Duration>) {
        let _ = self.set_read_timeout(d);
    }
}
#[cfg(unix)]
impl Duplex for std::os::unix::net::UnixStream {
    fn dup(&self) -> io::Result<Self> {
        self.try_clone()
    }
    fn shut_write(&self) {
        let _ = self.shutdown(std::net::Shutdown::Write);
    }
    fn shut(&self) {
        let _ = self.shutdown(std::net::Shutdown::Both);
    }
    fn set_timeout(&self, d: Option<Duration>) {
        let _ = self.set_read_timeout(d);
    }
}

/// Copy both ways until both sides are done.
pub fn splice<A: Duplex, B: Duplex>(a: A, b: B) {
    let (Ok(a2), Ok(b2)) = (a.dup(), b.dup()) else { return };
    let t = std::thread::spawn(move || {
        let (mut r, mut w) = (a2, b2);
        let _ = io::copy(&mut r, &mut w);
        w.shut_write();
    });
    let (mut r, mut w) = (b, a);
    let _ = io::copy(&mut r, &mut w);
    w.shut_write();
    let _ = t.join();
}

fn refuse(c: &mut impl Write, code: u16, why: &str) {
    let body = format!("Costorah blocked this connection: {why}\n");
    let reason = if code == 403 { "Forbidden" } else { "Bad Gateway" };
    // one write: `write!` sends each piece separately, and a client that reads once could get half a status line
    let reply = format!("HTTP/1.1 {code} {reason}\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
    let _ = c.write_all(reply.as_bytes());
}

/// Serve one connection from inside the box. `log(decision, detail)` records what happened.
pub fn handle_proxy<C: Duplex>(c: C, rules: &Rules, log: &dyn Fn(&str, &str)) {
    handle_proxy_or_service(c, rules, None, log)
}

/// Is this request head a call to Costorah's own API (`GET` or `POST /v1/...`, origin form)?
pub fn is_service_call(head: &[u8]) -> bool {
    let first = head.split(|&b| b == b'\r').next().unwrap_or(b"");
    let mut parts = first.split(|&b| b == b' ');
    matches!((parts.next(), parts.next()), (Some(m), Some(t)) if (m == b"GET" || m == b"POST") && t.starts_with(b"/v1/"))
}

/// As `handle_proxy`, and where the box can reach nothing but the proxy (Windows ProcessContainer: the firewall lets
/// it connect only to the proxy's address), a request for Costorah's API (`/v1/...`) is passed to the service at
/// `service`. The service still checks the token: the box only has the box token.
pub fn handle_proxy_or_service<C: Duplex>(mut c: C, rules: &Rules, service: Option<SocketAddr>, log: &dyn Fn(&str, &str)) {
    c.set_timeout(Some(Duration::from_secs(30)));
    let Ok((head, extra)) = read_head(&mut c) else { return };
    if let (Some(svc), true) = (service, is_service_call(&head)) {
        let Ok(mut up) = TcpStream::connect_timeout(&svc, Duration::from_secs(3)) else {
            return refuse(&mut c, 502, "the Costorah service is not running");
        };
        c.set_timeout(None);
        if up.write_all(&head).is_err() || (!extra.is_empty() && up.write_all(&extra).is_err()) {
            return;
        }
        return splice(c, up);
    }
    let req = match parse_request(&head) {
        Ok(r) => r,
        Err(e) => return refuse(&mut c, 403, &e),
    };
    let addrs = match decide(rules, &req.host, req.port, |h, p| (h, p).to_socket_addrs().map(|i| i.collect())) {
        Ok(a) => a,
        Err(e) => {
            log("deny", &format!("connection to {}:{} refused: {e}", req.host, req.port));
            return refuse(&mut c, 403, &e);
        }
    };
    let Some(mut up) = addrs.iter().find_map(|a| TcpStream::connect_timeout(a, Duration::from_secs(10)).ok()) else {
        return refuse(&mut c, 502, &format!("could not connect to {}", req.host));
    };
    if !req.connect {
        c.set_timeout(None);
        return crate::boxwire::one_exchange(c, up, &req.head, req.body, extra);
    }
    if c.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").is_err() {
        return;
    }
    // every host is allowed: nothing to hold the connection to
    if rules.egress.mode == "off" {
        c.set_timeout(None);
        if !extra.is_empty() && up.write_all(&extra).is_err() {
            return;
        }
        return splice(c, up);
    }
    let no = |e: &str| log("deny", &format!("connection to {}:{} refused: {e}", req.host, req.port));
    if req.port == 80 {
        // some programs open a tunnel for plain HTTP as well
        c.set_timeout(None);
        let Ok((head, extra)) = read_head_after(&mut c, extra) else { return };
        return match crate::boxwire::inner_request(&head, &req.host, req.port) {
            Ok((head, body)) => crate::boxwire::one_exchange(c, up, &head, body, extra),
            Err(e) => {
                no(&e);
                refuse(&mut c, 403, &e)
            }
        };
    }
    c.set_timeout(None);
    if let Err(e) = crate::boxwire::checked_tunnel(c, up, &req.host, extra) {
        no(&e);
    }
}

/// One Windows command line from separate arguments, quoted the way the C runtime and most programs split it again
/// (`CommandLineToArgvW` rules): spaces and tabs need quotes, a quote is escaped, backslashes before a quote double.
pub fn windows_command_line(args: &[String]) -> String {
    let mut out = String::new();
    for (i, a) in args.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        if !a.is_empty() && !a.contains([' ', '\t', '"']) {
            out.push_str(a);
            continue;
        }
        out.push('"');
        let mut backslashes = 0;
        for ch in a.chars() {
            match ch {
                '\\' => backslashes += 1,
                '"' => {
                    out.push_str(&"\\".repeat(backslashes * 2 + 1));
                    out.push('"');
                    backslashes = 0;
                }
                _ => {
                    out.push_str(&"\\".repeat(backslashes));
                    out.push(ch);
                    backslashes = 0;
                }
            }
        }
        out.push_str(&"\\".repeat(backslashes * 2));
        out.push('"');
    }
    out
}

/// Report a blocked connection to the service's audit log (best effort).
pub fn audit(listen: &str, decision: &str, detail: &str) {
    let Ok(tok) = crate::hook::read_token() else { return };
    let body = json!({ "what": "net", "decision": decision, "detail": detail }).to_string();
    let _ = crate::hook::http(listen, "POST", "/v1/run/event", &tok, body.as_bytes(), Duration::from_secs(3));
}

/// Linux: files and folders in the home folder that run something outside the box later: a line in `~/.bashrc` runs in the next
/// terminal, a program in `~/.local/bin` takes the place of the real one. (The macOS box lets the command write only to a few
/// folders, so it needs no such list.) `--allow-write PATH` lets one be changed.
pub const STARTUP_HOME_PATHS: &[&str] = &[
    // shells and sessions
    ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".bash_aliases", ".profile", ".zshrc", ".zprofile", ".zshenv", ".zlogin", ".zlogout", ".kshrc", ".cshrc", ".tcshrc", ".login", ".inputrc",
    ".xinitrc", ".xsession", ".xsessionrc", ".xprofile", ".pam_environment", ".oh-my-zsh", ".config/zsh", ".config/fish", ".config/environment.d", ".config/plasma-workspace", ".config/powershell",
    // started by the desktop or systemd
    ".config/autostart", ".config/systemd/user", ".local/share/systemd/user", ".local/share/applications",
    // programs that run what their settings say
    ".gitconfig", ".config/git", ".vimrc", ".vim", ".config/nvim", ".emacs", ".emacs.d", ".tmux.conf", ".config/tmux", ".screenrc", ".gdbinit", ".pythonrc.py", ".irbrc", ".Rprofile", ".curlrc", ".wgetrc", ".cargo/config.toml", ".cargo/config",
    ".npmrc", ".yarnrc", ".yarnrc.yml", ".config/pip", ".pip", ".config/opencode/plugins", ".config/opencode/plugin",
    // folders programs are started from
    ".local/bin", "bin", ".cargo/bin", "go/bin", ".npm-global/bin",
];

/// The start-up paths that stay closed for this run.
fn startup_paths(home: &Path, allow: &[String]) -> Vec<PathBuf> {
    if !cfg!(target_os = "linux") {
        return vec![];
    }
    let full = |a: &String| a.strip_prefix("~/").map(|r| home.join(r)).unwrap_or_else(|| PathBuf::from(a));
    let open: Vec<PathBuf> = allow.iter().map(full).map(|p| p.canonicalize().unwrap_or(p)).collect();
    let mut v: Vec<PathBuf> = STARTUP_HOME_PATHS.iter().map(|r| home.join(r)).collect();
    // Python reads `*.pth` files from here at every start
    v.extend(std::fs::read_dir(home.join(".local/lib")).into_iter().flatten().flatten().filter(|e| e.file_name().to_string_lossy().starts_with("python")).map(|e| e.path()));
    v.retain(|p| !open.iter().any(|o| p.canonicalize().unwrap_or(p.clone()).starts_with(o)));
    v
}

/// All that code in the box can read of Costorah's state folder: what the hooks and the MCP proxy need there. The rest
/// (what earlier conversations did, the audit log, the canary list, keys) is not for the agent's eyes.
pub const BOX_STATE_FILES: &[&str] = &[
    "config.json", "box-token", "egress.json", "rules.json", "cloud-rules.json", "killswitch", "mcp-pins.json", "lastgood/config.json", "lastgood/egress.json", "lastgood/rules.json", "lastgood/cloud-rules.json",
];

/// Linux: a folder with copies of `BOX_STATE_FILES`, mounted over the state folder in the box and kept up to date from
/// outside, so that a new rule and the kill switch count in there at once. It lies inside the state folder, which this
/// very mount hides, so nothing in the box can reach the copies another way and change them.
pub struct BoxState {
    pub state: PathBuf,
    pub dir: PathBuf,
    seen: std::collections::HashMap<&'static str, (std::time::SystemTime, u64)>,
}

impl BoxState {
    /// `programs`: Costorah's own programs, which stay reachable if they are in the state folder.
    pub fn new(state: &Path, programs: &[PathBuf]) -> io::Result<BoxState> {
        let state = state.canonicalize()?;
        let all = state.join("box");
        crate::state::ensure_dir(&all)?;
        // left behind by boxes that were killed; the name begins with the number of the process that made it
        for e in std::fs::read_dir(&all)?.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.split('-').next().and_then(|p| p.parse::<u32>().ok()).is_some_and(|p| !Path::new(&format!("/proc/{p}")).exists()) {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
        let mut r = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut r);
        let dir = all.join(format!("{}-{}", std::process::id(), aineb_core::canary::hex(&r)));
        crate::state::ensure_dir(&dir.join("lastgood"))?;
        crate::state::ensure_dir(&dir)?;
        for rel in programs.iter().filter(|p| p.is_file()).filter_map(|p| p.strip_prefix(&state).ok()) {
            if let Some(d) = rel.parent() {
                std::fs::create_dir_all(dir.join(d))?;
            }
            std::fs::hard_link(state.join(rel), dir.join(rel)).or_else(|_| std::fs::copy(state.join(rel), dir.join(rel)).map(drop))?;
        }
        let mut b = BoxState { state, dir, seen: Default::default() };
        b.sync()?;
        Ok(b)
    }

    /// Bring the copies up to date.
    pub fn sync(&mut self) -> io::Result<()> {
        for f in BOX_STATE_FILES {
            let (from, to) = (self.state.join(f), self.dir.join(f));
            let now = from.metadata().ok().filter(|m| m.is_file()).and_then(|m| Some((m.modified().ok()?, m.len())));
            if now.as_ref() == self.seen.get(f) {
                continue;
            }
            match now {
                Some(n) => {
                    crate::state::write_private(&to, &std::fs::read(&from)?)?;
                    self.seen.insert(f, n);
                }
                None => {
                    std::fs::remove_file(&to)?;
                    self.seen.remove(f);
                }
            }
        }
        Ok(())
    }

    /// Keep them so until the watch is dropped; then remove them.
    pub fn watch(mut self) -> MissingWatch {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let t = std::thread::spawn(move || {
            while matches!(rx.recv_timeout(Duration::from_millis(200)), Err(std::sync::mpsc::RecvTimeoutError::Timeout)) {
                // a file that is being replaced this moment is read the next time
                let _ = self.sync();
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        });
        MissingWatch(Some(tx), Some(t))
    }
}

/// Files and folders mounted read-only inside the box (only those that exist).
pub fn protected_paths(home: &Path, cwd: &Path, state: &Path, allow: &[String]) -> Vec<PathBuf> {
    let mut ro = startup_paths(home, allow);
    // the same lists as the macOS box: settings, MCP lists, and git files that run programs outside the box later
    ro.extend(crate::seatbelt::PROTECTED_HOME_FILES.iter().map(|r| home.join(r)));
    ro.extend(crate::seatbelt::PROTECTED_PROJECT_FILES.iter().map(|r| cwd.join(r)));
    ro.push(crate::install::service_path());
    ro.push(state.to_path_buf());
    if let Ok(e) = std::env::current_exe() {
        ro.push(e);
    }
    // started through the root-owned copy (Ubuntu, `aineb-agent hardlock enable`): the copy the hooks run stays
    // read-only too
    if let Some(e) = crate::apparmor::run_from() {
        ro.push(e);
    }
    // the project itself stays writable, also when a link leads there
    let mut out: Vec<PathBuf> = ro.into_iter().filter_map(|p| p.canonicalize().ok()).filter(|p| !cwd.starts_with(p) || p == state).collect();
    out.sort();
    out.dedup();
    out
}

/// Where programs keep passwords, keys and tokens, under the home folder: nothing inside the box may read these
/// (`--show PATH` lets one in). The agents' own sign-ins (`~/.claude/.credentials.json`, ...) are not here: without
/// them the agent in the box could not work.
pub const SECRET_HOME_PATHS: &[&str] = &[
    // keys and cloud accounts
    ".ssh", ".aws", ".gnupg", ".kube", ".docker", ".netrc", "_netrc", ".azure", ".config/gcloud", ".config/doctl", ".config/hcloud", ".config/scaleway", ".oci", ".aliyun",
    ".bluemix", ".fly", ".config/heroku", ".config/netlify", ".netlify", ".vercel", ".local/share/com.vercel.cli", ".config/.wrangler", ".wrangler", ".config/stripe", ".databrickscfg",
    ".snowflake", ".snowsql", ".terraform.d/credentials.tfrc.json", ".terraformrc", ".pulumi/credentials.json", ".vault-token", ".config/sops", ".config/rclone", ".s3cfg", ".boto",
    ".config/op", ".password-store", ".local/share/keyrings", ".local/share/kwalletd", ".config/ngrok", ".ngrok2", ".config/containers/auth.json",
    // code hosting and package registries
    ".git-credentials", ".config/git/credentials", ".config/gh", ".config/hub", ".config/glab-cli", ".npmrc", ".yarnrc.yml", ".pypirc", ".config/pip/pip.conf", ".pip/pip.conf",
    ".cargo/credentials", ".cargo/credentials.toml", ".gem/credentials", ".composer/auth.json", ".config/composer/auth.json", ".m2/settings.xml", ".gradle/gradle.properties", ".nuget/NuGet/NuGet.Config",
    ".config/huggingface", ".cache/huggingface/token", ".huggingface/token",
    // databases
    ".pgpass", ".my.cnf", ".mylogin.cnf", ".mongodb",
    // browsers (cookies are sign-ins) and mail
    ".mozilla", ".config/google-chrome", ".config/chromium", ".config/BraveSoftware", ".config/microsoft-edge", ".config/vivaldi", ".config/opera", "snap/firefox", "snap/chromium", ".var/app", ".thunderbird",
    "Library/Keychains", "Library/Cookies", "Library/Safari", "Library/Mail", "Library/Messages", "Library/Application Support/Google/Chrome", "Library/Application Support/Firefox",
    "Library/Application Support/BraveSoftware", "Library/Application Support/Microsoft Edge", "Library/Application Support/Arc", "Library/Containers/com.apple.Safari",
    "AppData/Local/Google/Chrome/User Data", "AppData/Local/Microsoft/Edge/User Data", "AppData/Local/BraveSoftware", "AppData/Roaming/Mozilla", "AppData/Roaming/gcloud", "AppData/Roaming/GitHub CLI", "AppData/Roaming/NuGet/NuGet.Config",
    // what was typed before often holds a password
    ".bash_history", ".zsh_history", ".zsh_sessions", ".local/share/fish/fish_history", ".python_history", ".node_repl_history", ".psql_history", ".mysql_history", ".rediscli_history", ".sqlite_history", ".irb_history", ".lesshst",
];

/// A path from the command line, with `~` for the home folder.
fn from_home(home: &Path, p: &str) -> PathBuf {
    match p {
        "~" => home.to_path_buf(),
        _ => p.strip_prefix("~/").map(|r| home.join(r)).unwrap_or_else(|| std::path::absolute(p).unwrap_or_else(|_| PathBuf::from(p))),
    }
}

/// The credential paths to hide, without the ones the person wants shown.
pub fn hidden_paths(home: &Path, show: &[String]) -> Vec<PathBuf> {
    let real = |p: PathBuf| p.canonicalize().unwrap_or(p);
    let show: Vec<PathBuf> = show.iter().map(|s| real(from_home(home, s))).collect();
    // the undo copies hold files of every project; made now if missing, so that it cannot appear uncovered later
    let copies = crate::state::state_dir().join("copies");
    if !copies.exists() && copies.parent().is_some_and(Path::exists) {
        let _ = crate::state::ensure_dir(&copies);
    }
    SECRET_HOME_PATHS.iter().map(|r| home.join(r)).filter(|p| !show.contains(&real(p.clone()))).chain([copies]).collect()
}

/// Credential folders covered by an empty read-only folder in the Linux box, and credential files covered by an empty
/// file (only those that exist).
pub fn secret_paths(home: &Path, show: &[String]) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let (mut dirs, mut files) = (vec![], vec![]);
    for p in hidden_paths(home, show).into_iter().filter_map(|p| p.canonicalize().ok()) {
        let l = if p.is_dir() { &mut dirs } else { &mut files };
        if !l.contains(&p) {
            l.push(p);
        }
    }
    (dirs, files)
}

/// Environment variables the command gets. The rest stay outside, because shells often hold keys (`DATABASE_URL`,
/// `STRIPE_KEY`); `--pass-env NAME` hands one on. The agents' own keys and settings are let in.
pub fn env_passes(name: &str, pass: &[String]) -> bool {
    const NAMES: &[&str] = &[
        "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "TERMINFO", "TERMINFO_DIRS", "COLORTERM", "COLUMNS", "LINES", "LANG", "LANGUAGE", "TZ", "PWD", "OLDPWD", "SHLVL", "HOSTNAME", "HOSTTYPE",
        "TMPDIR", "TMP", "TEMP", "EDITOR", "VISUAL", "GIT_EDITOR", "PAGER", "GIT_PAGER", "LESS", "LS_COLORS", "CLICOLOR", "CLICOLOR_FORCE", "NO_COLOR", "FORCE_COLOR", "CI", "DEBUG", "VERBOSE", "MAKEFLAGS", "NIX_PATH", "NIX_PROFILES",
        "JAVA_HOME", "ANDROID_HOME", "ANDROID_SDK_ROOT", "GOPATH", "GOROOT", "GOBIN", "GOFLAGS", "GOTOOLCHAIN", "CARGO_HOME", "CARGO_TARGET_DIR", "CARGO_BUILD_JOBS", "CARGO_TERM_COLOR", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN", "RUSTFLAGS",
        "RUST_LOG", "RUST_BACKTRACE", "NODE_ENV", "NODE_PATH", "NODE_OPTIONS", "NVM_DIR", "NVM_BIN", "FNM_DIR", "VOLTA_HOME", "PNPM_HOME", "BUN_INSTALL", "DENO_DIR", "DENO_INSTALL", "COREPACK_HOME", "PYTHONPATH", "PYTHONHOME",
        "PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE", "VIRTUAL_ENV", "CONDA_PREFIX", "CONDA_DEFAULT_ENV", "CONDA_EXE", "PYENV_ROOT", "RBENV_ROOT", "GEM_HOME", "GEM_PATH", "SDKMAN_DIR", "GRADLE_USER_HOME", "MAVEN_OPTS", "JAVA_OPTS",
        "CC", "CXX", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "LIBRARY_PATH", "CPATH", "PKG_CONFIG_PATH", "CMAKE_PREFIX_PATH", "MANPATH", "INFOPATH", "SDKROOT", "DEVELOPER_DIR", "MACOSX_DEPLOYMENT_TARGET",
        "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "PIP_CERT", "CARGO_HTTP_CAINFO", "AWS_CA_BUNDLE", "DENO_CERT",
        // the agents' own sign-ins
        "OPENAI_API_KEY", "OPENAI_BASE_URL", "GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_CLOUD_PROJECT", "CURSOR_API_KEY",
        // Windows
        "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432", "COMMONPROGRAMFILES",
        "COMMONPROGRAMFILES(X86)", "COMMONPROGRAMW6432", "ALLUSERSPROFILE", "PUBLIC", "USERNAME", "USERDOMAIN", "COMPUTERNAME", "OS", "NUMBER_OF_PROCESSORS", "PSMODULEPATH",
    ];
    const PREFIXES: &[&str] = &["LC_", "XDG_", "COSTORAH_", "CLAUDE_", "ANTHROPIC_", "CODEX_", "OPENCODE_", "GEMINI_CLI_", "HOMEBREW_PREFIX", "HOMEBREW_CELLAR", "HOMEBREW_REPOSITORY", "TERM_PROGRAM", "PROCESSOR_"];
    let up = name.to_ascii_uppercase();
    pass.iter().any(|p| p == name) || NAMES.contains(&up.as_str()) || PREFIXES.iter().any(|p| up.starts_with(p))
}

/// The variables to hand on, and the names of those that stay outside.
pub fn box_env(pass: &[String]) -> (Vec<(std::ffi::OsString, std::ffi::OsString)>, Vec<String>) {
    let (mut keep, mut out) = (vec![], vec![]);
    for (k, v) in std::env::vars_os() {
        let name = k.to_string_lossy().into_owned();
        if PROXY_ENV.contains(&name.as_str()) || matches!(name.as_str(), "SSH_AUTH_SOCK" | "_") {
            continue;
        }
        if env_passes(&name, pass) {
            keep.push((k, v));
        } else {
            out.push(name);
        }
    }
    out.sort();
    (keep, out)
}

/// Say which variables stay outside, so that a program that misses one is no riddle.
pub fn say_env(left_out: &[String]) {
    if !left_out.is_empty() {
        let n = left_out.len();
        let more = if n > 12 { ", ..." } else { "" };
        eprintln!("aineb-run: {n} environment variable{} not handed to the command ({}{more}); `--pass-env NAME` hands one on", if n == 1 { "" } else { "s" }, left_out[..n.min(12)].join(", "));
    }
}

/// Settings files (hooks, MCP lists) that do not exist when the box starts. There is nothing to mount over then, so
/// one that appears while the box runs is moved aside at once: agents outside the box would run what it says.
pub struct Missing(Vec<(PathBuf, PathBuf)>);

impl Missing {
    pub fn now(home: &Path, project: &Path, allow: &[String]) -> Missing {
        use crate::seatbelt::{PROTECTED_HOME_FILES, PROTECTED_PROJECT_FILES};
        let git = project.join(".git").is_dir();
        let all = PROTECTED_HOME_FILES.iter().map(|r| (home, *r)).chain(PROTECTED_PROJECT_FILES.iter().filter(|r| git || !r.starts_with(".git/")).map(|r| (project, *r)));
        let startup = startup_paths(home, allow).into_iter().filter(|p| !project.starts_with(p)).map(|p| (home.to_path_buf(), p));
        Missing(all.map(|(base, r)| (base.to_path_buf(), base.join(r))).chain(startup).filter(|(_, p)| p.symlink_metadata().is_err()).collect())
    }

    /// Move the files that have appeared aside. Returns what was done, in words.
    pub fn set_aside(&self) -> Vec<String> {
        let mut said = vec![];
        for (base, p) in &self.0 {
            if p.symlink_metadata().is_err() {
                continue;
            }
            // a folder on the way that is a link could lead to a file outside: the link itself is what goes
            let mut what = p.clone();
            for a in p.ancestors().skip(1).take_while(|a| *a != base.as_path()) {
                if a.symlink_metadata().map(|m| m.file_type().is_symlink()).unwrap_or(false) {
                    what = a.to_path_buf();
                }
            }
            let mut name = what.file_name().unwrap_or_default().to_os_string();
            name.push(format!(".costorah-setaside-{}", crate::service::now()));
            if std::fs::rename(&what, what.with_file_name(name)).is_ok() {
                said.push(format!("{} was created inside the box and moved aside (it could run programs outside the box); look at it before you use it", what.display()));
            }
        }
        said
    }

    /// Watch until `stop` drops its sender; the last look comes after the box ended.
    pub fn watch(self, listen: String) -> MissingWatch {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let t = std::thread::spawn(move || loop {
            let over = !matches!(rx.recv_timeout(Duration::from_millis(200)), Err(std::sync::mpsc::RecvTimeoutError::Timeout));
            for s in self.set_aside() {
                eprintln!("aineb-run: {s}");
                audit(&listen, "deny", &s);
            }
            if over {
                return;
            }
        });
        MissingWatch(Some(tx), Some(t))
    }
}

pub struct MissingWatch(Option<std::sync::mpsc::Sender<()>>, Option<std::thread::JoinHandle<()>>);

impl Drop for MissingWatch {
    fn drop(&mut self) {
        self.0.take();
        if let Some(t) = self.1.take() {
            let _ = t.join();
        }
    }
}

/// An ssh-agent socket the box must not reach: SSH_AUTH_SOCK, unless it is inside the runtime folder (hidden whole).
pub fn agent_socket(runtime_dir: &Path) -> Option<PathBuf> {
    let s = PathBuf::from(std::env::var_os("SSH_AUTH_SOCK")?);
    let s = s.canonicalize().ok()?;
    (!s.starts_with(runtime_dir)).then_some(s)
}

#[cfg(target_os = "linux")]
pub use linux::{check, run};

#[cfg(target_os = "macos")]
pub use crate::seatbelt::{check, run};

#[cfg(windows)]
pub use crate::mxcbox::{check, run};

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn run(_o: Options) -> i32 {
    eprintln!("aineb-run: the hard lock is not available on this system (Linux, macOS and Windows 11 have it); the hooks and the MCP proxy still protect you.");
    2
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn check() -> Result<String, String> {
    Err("the hard lock (aineb-run) runs on Linux, macOS and Windows 11".into())
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::ffi::{CStr, CString};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::Arc;

    fn errno() -> io::Error {
        io::Error::last_os_error()
    }

    fn cstr(p: &Path) -> CString {
        CString::new(p.as_os_str().as_bytes()).unwrap_or_default()
    }

    fn write_file(p: &str, s: &str) -> io::Result<()> {
        std::fs::write(p, s)
    }

    const NS_FLAGS: i32 = libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWNET | libc::CLONE_NEWPID | libc::CLONE_NEWIPC;

    const USERNS_HELP: &str = "this system does not let programs make user namespaces. On Ubuntu 23.10 and later, run `aineb-agent hardlock enable` (it sets up Costorah's AppArmor profile with one sudo step); elsewhere check `sysctl user.max_user_namespaces`.";

    /// Map our own uid and gid into the new user namespace (the only mapping an ordinary user may write).
    fn map_ids(uid: u32, gid: u32) -> io::Result<()> {
        write_file("/proc/self/setgroups", "deny")?;
        write_file("/proc/self/uid_map", &format!("{uid} {uid} 1"))?;
        write_file("/proc/self/gid_map", &format!("{gid} {gid} 1"))
    }

    /// Whether this computer allows the hard lock. Ok(note) or Err(why not).
    pub fn check() -> Result<String, String> {
        // SAFETY: getuid and getgid take nothing and cannot fail.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        // SAFETY: aineb-agent runs this on its only thread (no thread is started before it), so the child has no lock held by a thread that is gone.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(format!("fork: {}", errno()));
        }
        if pid == 0 {
            // SAFETY: unshare takes only flags; it changes this child alone.
            let ok = unsafe { libc::unshare(NS_FLAGS) } == 0 && map_ids(uid, gid).is_ok();
            if !ok {
                // SAFETY: _exit ends this forked child at once, without running the parent's exit handlers.
                unsafe { libc::_exit(1) }
            }
            // what the kernel enforces of the Landlock rules (an empty rule set: this child can read nothing after)
            let code = match landlock_ruleset(&[]) {
                Ok(landlock::RulesetStatus::FullyEnforced) => 10,
                Ok(landlock::RulesetStatus::PartiallyEnforced) => 11,
                Ok(landlock::RulesetStatus::NotEnforced) => 12,
                Err(_) => 13,
            };
            // SAFETY: _exit ends this forked child at once, without running the parent's exit handlers.
            unsafe { libc::_exit(code) }
        }
        let mut st = 0;
        // SAFETY: `st` is a live, writable int for the whole call.
        unsafe { libc::waitpid(pid, &mut st, 0) };
        let code = if libc::WIFEXITED(st) { libc::WEXITSTATUS(st) } else { 1 };
        let landlock = match code {
            10 => "Landlock fully enforced",
            11 => "Landlock partly enforced (an older kernel: the file rules hold; signals and abstract sockets are limited from kernel 6.12)",
            12 => "Landlock not available on this kernel (credential folders are still hidden; reading elsewhere is not limited)",
            13 => "Landlock could not be set up (credential folders are still hidden; reading elsewhere is not limited)",
            _ => return Err(USERNS_HELP.into()),
        };
        Ok(format!("user, mount, network, PID and IPC namespaces are available; {landlock}"))
    }

    /// The Landlock rules: reading and starting programs only beneath `readable`; no signals or abstract Unix
    /// sockets outside the box. Best effort: an older kernel applies what it knows.
    pub(super) fn landlock_ruleset(readable: &[PathBuf]) -> Result<landlock::RulesetStatus, landlock::RulesetError> {
        use landlock::{path_beneath_rules, Access, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetCreatedAttr, Scope, ABI};
        let abi = ABI::V6;
        let read = AccessFs::from_read(abi);
        Ok(Ruleset::default()
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(read)?
            .scope(Scope::from_all(abi))?
            .create()?
            .add_rules(path_beneath_rules(readable, read))?
            .restrict_self()?
            .ruleset)
    }

    /// What Landlock lets the box read: every top-level folder but the home folders, then this home folder, the
    /// project, the aineb-agent program's folder (the hooks run it) and the programs on PATH (for a PATH folder
    /// outside those, its parent, so a prefix such as /home/linuxbrew/.linuxbrew keeps its libraries); only those
    /// that exist.
    pub(super) fn landlock_readable(home: &Path, project: &Path) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = std::fs::read_dir("/")
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| !matches!(e.file_name().to_str(), Some("home" | "root" | "lost+found" | "mnt" | "media")))
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        let mut extra: Vec<PathBuf> = vec![home.to_path_buf(), project.to_path_buf()];
        for f in ca_env_paths() {
            extra.push(if f.is_dir() { f } else { f.parent().map(Path::to_path_buf).unwrap_or(f) });
        }
        if let Some(d) = std::env::current_exe().ok().and_then(|e| e.canonicalize().ok()).and_then(|e| e.parent().map(Path::to_path_buf)) {
            extra.push(d);
        }
        for d in std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect::<Vec<_>>()).unwrap_or_default() {
            if let Ok(d) = d.canonicalize() {
                extra.push(d.parent().map(Path::to_path_buf).unwrap_or(d));
            }
        }
        for p in extra {
            if p.is_dir() && p.parent().is_some() && !v.iter().any(|q| p.starts_with(q)) {
                v.push(p);
            }
        }
        v
    }

    fn mount(src: Option<&CStr>, target: &CStr, fstype: Option<&CStr>, flags: libc::c_ulong, data: Option<&CStr>) -> io::Result<()> {
        let p = |c: Option<&CStr>| c.map(|c| c.as_ptr()).unwrap_or(std::ptr::null());
        // SAFETY: every pointer is null or comes from a CStr that lives through the call; the kernel only reads them.
        let r = unsafe { libc::mount(p(src), target.as_ptr(), p(fstype), flags, p(data).cast()) };
        if r == 0 {
            Ok(())
        } else {
            Err(errno())
        }
    }

    /// Bind a path over itself and make that read-only, keeping the flags the kernel locks (nosuid, nodev, ...).
    fn bind_ro(p: &CStr) -> io::Result<()> {
        mount(Some(p), p, None, libc::MS_BIND | libc::MS_REC, None)?;
        // SAFETY: statvfs is a plain C struct of numbers, for which all zeros is a valid value.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: `p` is a NUL-terminated string and `st` a live, writable statvfs.
        if unsafe { libc::statvfs(p.as_ptr(), &mut st) } != 0 {
            return Err(errno());
        }
        // the libc crate has ST_RELATIME for glibc only; the kernel's value is the same everywhere (statvfs(3))
        const ST_RELATIME: libc::c_ulong = 4096;
        let mut f = libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY;
        for (st_flag, ms) in [(libc::ST_NOSUID, libc::MS_NOSUID), (libc::ST_NODEV, libc::MS_NODEV), (libc::ST_NOEXEC, libc::MS_NOEXEC), (libc::ST_NOATIME, libc::MS_NOATIME), (libc::ST_NODIRATIME, libc::MS_NODIRATIME), (ST_RELATIME, libc::MS_RELATIME)] {
            if st.f_flag & st_flag != 0 {
                f |= ms;
            }
        }
        mount(None, p, None, f, None)
    }

    fn loopback_up() -> io::Result<()> {
        // SAFETY: the socket is ours and closed once; `ifr` is a zeroed plain C struct whose name (at most 16 bytes, NUL-terminated) and flags are set before the kernel reads it.
        unsafe {
            let s = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            if s < 0 {
                return Err(errno());
            }
            let mut ifr: libc::ifreq = std::mem::zeroed();
            for (i, b) in b"lo".iter().enumerate() {
                ifr.ifr_name[i] = *b as libc::c_char;
            }
            let r = if libc::ioctl(s, libc::SIOCGIFFLAGS as _, &mut ifr) == 0 {
                ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
                libc::ioctl(s, libc::SIOCSIFFLAGS as _, &ifr)
            } else {
                -1
            };
            let e = errno();
            libc::close(s);
            if r == 0 {
                Ok(())
            } else {
                Err(e)
            }
        }
    }

    // --- capabilities, no_new_privs, seccomp -------------------------------------------------------------------

    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    fn drop_privileges() -> io::Result<()> {
        // root inside the box gets no capabilities back on exec, and none can be kept across a uid change
        const SECURE: libc::c_ulong = (1 << 0) | (1 << 1) | (1 << 3) | (1 << 5) | (1 << 6) | (1 << 7);
        // SAFETY: prctl gets only numbers; capset gets a header and the two data blocks that version 3 of the call reads, both alive for the call.
        unsafe {
            if libc::prctl(libc::PR_SET_SECUREBITS, SECURE, 0, 0, 0) != 0 {
                return Err(errno());
            }
            let last: libc::c_ulong = std::fs::read_to_string("/proc/sys/kernel/cap_last_cap").ok().and_then(|s| s.trim().parse().ok()).unwrap_or(40);
            for c in 0..=last {
                libc::prctl(libc::PR_CAPBSET_DROP, c, 0, 0, 0);
            }
            libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong, 0, 0, 0);
            let hdr = CapHeader { version: 0x2008_0522, pid: 0 };
            let data = [CapData { effective: 0, permitted: 0, inheritable: 0 }; 2];
            if libc::syscall(libc::SYS_capset, &hdr as *const CapHeader, data.as_ptr()) != 0 {
                return Err(errno());
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(errno());
            }
        }
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH: u32 = 0xc000_003e;
    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH: u32 = 0xc000_00b7;

    /// kexec_file_load. The libc crate leaves it out for aarch64 musl (the static Linux arm64 release build), though
    /// it names it for aarch64 glibc: 294, from the generic system call table that arm64 uses.
    #[cfg(target_arch = "aarch64")]
    const SYS_KEXEC_FILE_LOAD: libc::c_long = 294;
    #[cfg(not(target_arch = "aarch64"))]
    const SYS_KEXEC_FILE_LOAD: libc::c_long = libc::SYS_kexec_file_load;

    /// The number this file gives kexec_file_load is the one libc gives it where libc has it (aarch64 glibc, x86_64).
    #[cfg(any(not(target_arch = "aarch64"), target_env = "gnu"))]
    #[test]
    fn kexec_file_load_number_matches_libc() {
        assert_eq!(SYS_KEXEC_FILE_LOAD, libc::SYS_kexec_file_load);
        assert!(denied_syscalls().contains(&SYS_KEXEC_FILE_LOAD));
    }

    /// System calls the box refuses with EPERM.
    fn denied_syscalls() -> Vec<libc::c_long> {
        let mut v = vec![
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_chroot,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_bpf,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_perf_event_open,
            libc::SYS_kexec_load,
            SYS_KEXEC_FILE_LOAD,
            libc::SYS_init_module,
            libc::SYS_finit_module,
            libc::SYS_delete_module,
            libc::SYS_open_by_handle_at,
            libc::SYS_name_to_handle_at,
            libc::SYS_fsopen,
            libc::SYS_fsconfig,
            libc::SYS_fsmount,
            libc::SYS_fspick,
            libc::SYS_move_mount,
            libc::SYS_open_tree,
            libc::SYS_mount_setattr,
            libc::SYS_userfaultfd,
            // a second way to the kernel's file and network functions that seccomp cannot look into; programs do without it
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
            libc::SYS_quotactl,
            libc::SYS_swapon,
            libc::SYS_swapoff,
            libc::SYS_reboot,
            libc::SYS_acct,
            libc::SYS_settimeofday,
            libc::SYS_clock_settime,
            libc::SYS_clock_adjtime,
            libc::SYS_adjtimex,
            libc::SYS_syslog,
            libc::SYS_vhangup,
        ];
        #[cfg(target_arch = "x86_64")]
        v.extend([libc::SYS_iopl, libc::SYS_ioperm]);
        v
    }

    enum Ins {
        Ld(u32),
        Jeq(u32, Option<&'static str>, Option<&'static str>),
        #[allow(dead_code)]
        Jge(u32, Option<&'static str>, Option<&'static str>),
        Jset(u32, Option<&'static str>, Option<&'static str>),
        Ret(u32),
        Label(&'static str),
    }

    const RET_ALLOW: u32 = 0x7fff_0000;
    const RET_ERRNO: u32 = 0x0005_0000;
    const RET_KILL_PROCESS: u32 = 0x8000_0000;

    pub(super) fn seccomp_program() -> Vec<libc::sock_filter> {
        use Ins::*;
        let mut p = vec![Ld(4), Jeq(AUDIT_ARCH, None, Some("kill")), Ld(0)];
        #[cfg(target_arch = "x86_64")]
        p.push(Jge(0x4000_0000, Some("deny"), None)); // x32 system calls
        for nr in denied_syscalls() {
            p.push(Jeq(nr as u32, Some("deny"), None));
        }
        // clone3 hides its flags behind a pointer: say it does not exist, so libc falls back to clone
        p.push(Jeq(libc::SYS_clone3 as u32, Some("enosys"), None));
        p.push(Jeq(libc::SYS_clone as u32, None, Some("notclone")));
        p.push(Ld(16)); // clone flags, low 32 bits
        p.push(Jset((libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWNET | libc::CLONE_NEWPID | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS | libc::CLONE_NEWCGROUP) as u32, Some("deny"), Some("allow")));
        p.push(Label("notclone"));
        p.push(Jeq(libc::SYS_ioctl as u32, None, Some("allow")));
        p.push(Ld(24)); // ioctl request, low 32 bits
        p.push(Jeq(libc::TIOCSTI as u32, Some("deny"), None));
        p.push(Jeq(libc::TIOCLINUX as u32, Some("deny"), Some("allow")));
        p.push(Label("allow"));
        p.push(Ret(RET_ALLOW));
        p.push(Label("deny"));
        p.push(Ret(RET_ERRNO | libc::EPERM as u32));
        p.push(Label("enosys"));
        p.push(Ret(RET_ERRNO | libc::ENOSYS as u32));
        p.push(Label("kill"));
        p.push(Ret(RET_KILL_PROCESS));

        let mut pos = std::collections::HashMap::new();
        let mut n = 0usize;
        for i in &p {
            match i {
                Label(l) => {
                    pos.insert(*l, n);
                }
                _ => n += 1,
            }
        }
        let mut out = vec![];
        for i in &p {
            let here = out.len();
            let j = |t: &Option<&'static str>| -> u8 {
                match t {
                    None => 0,
                    Some(l) => u8::try_from(pos[l] - here - 1).expect("seccomp jump too far"),
                }
            };
            let f = |code: u16, jt: u8, jf: u8, k: u32| libc::sock_filter { code, jt, jf, k };
            match i {
                Ld(off) => out.push(f(0x20, 0, 0, *off)),
                Jeq(k, t, e) => out.push(f(0x15, j(t), j(e), *k)),
                Jge(k, t, e) => out.push(f(0x35, j(t), j(e), *k)),
                Jset(k, t, e) => out.push(f(0x45, j(t), j(e), *k)),
                Ret(k) => out.push(f(0x06, 0, 0, *k)),
                Label(_) => {}
            }
        }
        out
    }

    fn install_seccomp() -> io::Result<()> {
        let prog = seccomp_program();
        let fprog = libc::sock_fprog { len: prog.len() as u16, filter: prog.as_ptr() as *mut _ };
        // SAFETY: `fprog` and the filter it points to (`prog`) live through the call; the kernel copies them.
        if unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER as libc::c_ulong, &fprog as *const _ as libc::c_ulong, 0, 0) } != 0 {
            return Err(errno());
        }
        Ok(())
    }

    // --- the box ---------------------------------------------------------------------------------------------

    struct Plan {
        uid: u32,
        gid: u32,
        /// what the box sees of the state folder, and where
        state: (CString, CString),
        ro: Vec<CString>,
        hide_files: Vec<CString>,
        tmpfs: Vec<CString>,
        /// credential folders: an empty read-only folder over each
        secret_dirs: Vec<CString>,
        blank_sockets: Vec<CString>,
        landlock_readable: Vec<PathBuf>,
        svc_addr: Option<SocketAddr>,
        svc_sock: PathBuf,
        proxy_sock: PathBuf,
        network: bool,
        argv: Vec<CString>,
    }

    /// The kernel shows the environment a program was started with in /proc/PID/environ, whatever it removed since. The box's first
    /// process is this program, so without this the command could read there what was kept from it.
    fn forget_first_env() {
        let kept: Vec<_> = std::env::vars_os().collect();
        // fields 50 and 51 of /proc/self/stat, counted after the name in brackets: where that text begins and ends
        let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
        let f: Vec<usize> = stat.rsplit(')').next().unwrap_or("").split_whitespace().map(|x| x.parse().unwrap_or(0)).collect();
        // SAFETY: clearenv takes nothing; aineb-agent has only this thread here, and std reads the variables afresh every time.
        unsafe { libc::clearenv() };
        if let (Some(&from), Some(&to)) = (f.get(47), f.get(48)) {
            if from != 0 && to > from && to - from < 1 << 22 {
                // SAFETY: the kernel says this range holds the strings this process was started with; it is on its own writable
                // stack, and after clearenv nothing points into it any more.
                unsafe { std::ptr::write_bytes(from as *mut u8, 0, to - from) };
            }
        }
        for (k, v) in kept {
            std::env::set_var(k, v);
        }
    }

    fn private_tmp() -> io::Result<PathBuf> {
        use std::os::unix::fs::DirBuilderExt;
        let mut r = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut r);
        let d = std::env::temp_dir().join(format!("costorah-run-{}-{}", std::process::id(), r.iter().map(|b| format!("{b:02x}")).collect::<String>()));
        std::fs::DirBuilder::new().mode(0o700).create(&d)?;
        Ok(d)
    }

    pub fn run(o: Options) -> i32 {
        let dir = crate::state::state_dir();
        let cfg = crate::state::Config::load(&dir);
        let rules = Arc::new(Rules { egress: crate::egress::load(&dir), extra: o.allow_hosts.clone(), private: o.private_hosts.clone() });
        // before the token is hidden: the hooks inside use the box token
        if let Err(e) = crate::state::ensure_box_token(&dir) {
            eprintln!("aineb-run: warning: {e}; the hooks inside the box cannot reach the Costorah service (is it set up? `aineb-agent setup`)");
        }
        let home = crate::state::home();
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let ro = protected_paths(&home, &cwd, &dir, &o.allow_write);
        // SAFETY: getuid and getgid take nothing and cannot fail.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let mut tmpfs = vec![];
        for p in [PathBuf::from(format!("/run/user/{uid}")), PathBuf::from("/tmp/.X11-unix")] {
            if p.is_dir() {
                tmpfs.push(cstr(&p));
            }
        }
        let mut blank_sockets = ["/var/run/docker.sock", "/run/docker.sock", "/run/podman/podman.sock", "/run/containerd/containerd.sock"]
            .iter()
            .filter_map(|p| Path::new(p).canonicalize().ok())
            .map(|p| cstr(&p))
            .collect::<Vec<_>>();
        if let Some(sock) = agent_socket(Path::new(&format!("/run/user/{uid}"))) {
            blank_sockets.push(cstr(&sock));
        }
        let (secret_dirs, secret_files) = secret_paths(&home, &o.show);
        let landlock_readable = landlock_readable(&home, &cwd);
        let box_state = match crate::state::ensure_dir(&dir).and_then(|_| BoxState::new(&dir, &ro)) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("aineb-run: could not prepare the box's view of {}: {e}", dir.display());
                return 125;
            }
        };
        // these are gone with the rest of the state folder
        let outside = |p: &&PathBuf| !p.starts_with(&box_state.state);
        let tmp = match private_tmp() {
            Ok(t) => t,
            Err(e) => {
                eprintln!("aineb-run: temporary folder: {e}");
                let _ = std::fs::remove_dir_all(&box_state.dir);
                return 125;
            }
        };
        let svc_sock = tmp.join("svc.sock");
        let proxy_sock = tmp.join("proxy.sock");
        let svc_addr: Option<SocketAddr> = cfg.listen.parse().ok().filter(|a: &SocketAddr| a.ip().is_loopback());
        let svc_l = svc_addr.and_then(|_| UnixListener::bind(&svc_sock).ok());
        let proxy_l = if o.network { UnixListener::bind(&proxy_sock).ok() } else { None };
        if o.network && proxy_l.is_none() {
            eprintln!("aineb-run: could not start the proxy in {}", tmp.display());
            let _ = std::fs::remove_dir_all(&tmp);
            let _ = std::fs::remove_dir_all(&box_state.dir);
            return 125;
        }
        // the command's environment
        let (keep, left_out) = box_env(&o.pass_env);
        say_env(&left_out);
        for (k, _) in std::env::vars_os() {
            if !keep.iter().any(|(n, _)| *n == k) {
                std::env::remove_var(k);
            }
        }
        forget_first_env();
        std::env::set_var("COSTORAH_SANDBOX", "1");
        if o.network {
            for (k, v) in proxy_env(&format!("http://127.0.0.1:{PROXY_PORT}")) {
                std::env::set_var(k, v);
            }
        }
        let plan = Plan {
            uid,
            gid,
            state: (cstr(&box_state.dir), cstr(&box_state.state)),
            ro: ro.iter().map(|p| cstr(p)).collect(),
            hide_files: secret_files.iter().filter(outside).map(|p| cstr(p)).collect(),
            tmpfs,
            secret_dirs: secret_dirs.iter().filter(outside).map(|p| cstr(p)).collect(),
            blank_sockets,
            landlock_readable,
            svc_addr,
            svc_sock,
            proxy_sock,
            network: o.network,
            argv: o.cmd.iter().map(|a| CString::new(a.as_bytes()).unwrap_or_default()).collect(),
        };
        let missing = Missing::now(&home, &cwd, &o.allow_write);
        let parent = std::process::id() as libc::pid_t;
        // SAFETY: aineb-agent runs this on its only thread (no thread is started before it), so the child has no lock held by a thread that is gone.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            eprintln!("aineb-run: fork: {}", errno());
            return 125;
        }
        if pid == 0 {
            drop(svc_l);
            drop(proxy_l);
            let code = outer_child(&plan, parent);
            // SAFETY: _exit ends this forked child at once, without running the parent's exit handlers.
            unsafe { libc::_exit(code) }
        }
        // outside: serve the proxy and the service socket, then wait
        // SAFETY: SIG_IGN is a valid handler for both signals; no Rust code runs in a signal handler.
        unsafe {
            libc::signal(libc::SIGINT, libc::SIG_IGN);
            libc::signal(libc::SIGQUIT, libc::SIG_IGN);
        }
        let listen = cfg.listen.clone();
        let watch = (missing.watch(listen.clone()), box_state.watch());
        if let (Some(l), Some(addr)) = (svc_l, svc_addr) {
            std::thread::spawn(move || {
                for c in l.incoming().flatten() {
                    std::thread::spawn(move || {
                        if let Ok(up) = TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
                            splice(c, up);
                        }
                    });
                }
            });
        }
        if let Some(l) = proxy_l {
            std::thread::spawn(move || {
                for c in l.incoming().flatten() {
                    let (rules, listen) = (rules.clone(), listen.clone());
                    std::thread::spawn(move || {
                        handle_proxy(c, &rules, &|d, detail| {
                            eprintln!("aineb-run: {detail}");
                            audit(&listen, d, detail);
                        })
                    });
                }
            });
        }
        let mut st = 0;
        // SAFETY: `st` is a live, writable int for the whole call.
        while unsafe { libc::waitpid(pid, &mut st, 0) } < 0 && errno().kind() == io::ErrorKind::Interrupted {}
        drop(watch);
        let _ = std::fs::remove_dir_all(&tmp);
        if libc::WIFEXITED(st) {
            libc::WEXITSTATUS(st)
        } else if libc::WIFSIGNALED(st) {
            128 + libc::WTERMSIG(st)
        } else {
            125
        }
    }

    /// In the first child: make the namespaces, then become pid 1's parent and pass on its exit status.
    fn outer_child(plan: &Plan, parent: libc::pid_t) -> i32 {
        // SAFETY: these calls take only numbers and act on this forked child.
        unsafe {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0, 0, 0);
            if libc::getppid() != parent {
                return 125;
            }
            if libc::unshare(NS_FLAGS) != 0 {
                eprintln!("aineb-run: {} ({})", USERNS_HELP, errno());
                return 125;
            }
        }
        if let Err(e) = map_ids(plan.uid, plan.gid) {
            eprintln!("aineb-run: uid map: {e}");
            return 125;
        }
        // SAFETY: getpid takes nothing and cannot fail.
        let me = unsafe { libc::getpid() };
        // SAFETY: aineb-agent runs this on its only thread (no thread is started before it), so the child has no lock held by a thread that is gone.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return 125;
        }
        if pid == 0 {
            // SAFETY: this prctl takes only numbers.
            unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0, 0, 0) };
            // SAFETY: getppid takes nothing and cannot fail.
            if unsafe { libc::getppid() } != me && unsafe { libc::getppid() } != 0 {
                return 125;
            }
            return init(plan);
        }
        let mut st = 0;
        // SAFETY: `st` is a live, writable int for the whole call.
        while unsafe { libc::waitpid(pid, &mut st, 0) } < 0 && errno().kind() == io::ErrorKind::Interrupted {}
        if libc::WIFEXITED(st) {
            libc::WEXITSTATUS(st)
        } else if libc::WIFSIGNALED(st) {
            128 + libc::WTERMSIG(st)
        } else {
            125
        }
    }

    fn c(s: &str) -> CString {
        CString::new(s).unwrap()
    }

    /// pid 1 of the box: set up the mounts and the network, lock itself down, start the command, forward, reap.
    fn init(plan: &Plan) -> i32 {
        let root = c("/");
        if let Err(e) = mount(None, &root, None, libc::MS_REC | libc::MS_PRIVATE, None) {
            eprintln!("aineb-run: private mounts: {e}");
            return 125;
        }
        if let Err(e) = mount(Some(&c("proc")), &c("/proc"), Some(&c("proc")), libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC, None) {
            eprintln!("aineb-run: warning: could not mount a private /proc ({e}); processes outside the box stay visible (ptrace is still refused)");
        }
        // before the read-only mounts, which cover it too
        if let Err(e) = mount(Some(&plan.state.0), &plan.state.1, None, libc::MS_BIND, None) {
            eprintln!("aineb-run: could not hide {}: {e}", plan.state.1.to_string_lossy());
            return 125;
        }
        for p in &plan.tmpfs {
            if let Err(e) = mount(Some(&c("tmpfs")), p, Some(&c("tmpfs")), libc::MS_NOSUID | libc::MS_NODEV, Some(&c("mode=0700,size=1m"))) {
                eprintln!("aineb-run: could not hide {}: {e}", p.to_string_lossy());
                return 125;
            }
        }
        // shared memory of the programs outside
        if let Err(e) = mount(Some(&c("tmpfs")), &c("/dev/shm"), Some(&c("tmpfs")), libc::MS_NOSUID | libc::MS_NODEV, Some(&c("mode=1777"))) {
            eprintln!("aineb-run: warning: could not make /dev/shm private: {e}");
        }
        for p in &plan.secret_dirs {
            if let Err(e) = mount(Some(&c("tmpfs")), p, Some(&c("tmpfs")), libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC | libc::MS_RDONLY, Some(&c("mode=0500,size=4k"))) {
                eprintln!("aineb-run: could not hide {}: {e}", p.to_string_lossy());
                return 125;
            }
        }
        let null = c("/dev/null");
        for p in &plan.blank_sockets {
            if let Err(e) = mount(Some(&null), p, None, libc::MS_BIND, None) {
                eprintln!("aineb-run: could not hide {}: {e}", p.to_string_lossy());
                return 125;
            }
        }
        for p in &plan.ro {
            if let Err(e) = bind_ro(p) {
                eprintln!("aineb-run: could not make {} read-only: {e}", p.to_string_lossy());
                return 125;
            }
        }
        for p in &plan.hide_files {
            if let Err(e) = mount(Some(&null), p, None, libc::MS_BIND, None) {
                eprintln!("aineb-run: could not hide {}: {e}", p.to_string_lossy());
                return 125;
            }
        }
        if let Err(e) = loopback_up() {
            eprintln!("aineb-run: loopback: {e}");
            return 125;
        }
        let svc_l = plan.svc_addr.and_then(|a| std::net::TcpListener::bind(SocketAddr::new(IpAddr::from([127, 0, 0, 1]), a.port())).ok());
        let proxy_l = if plan.network { std::net::TcpListener::bind(("127.0.0.1", PROXY_PORT)).ok() } else { None };
        if let Err(e) = drop_privileges() {
            eprintln!("aineb-run: dropping privileges: {e}");
            return 125;
        }
        // before any thread starts: Landlock holds for this process and everything it starts
        if let Err(e) = landlock_ruleset(&plan.landlock_readable) {
            eprintln!("aineb-run: warning: Landlock could not be set up ({e}); the credential folders are still hidden");
        }
        if let Err(e) = install_seccomp() {
            eprintln!("aineb-run: seccomp: {e}");
            return 125;
        }
        let mut argv: Vec<*const libc::c_char> = plan.argv.iter().map(|a| a.as_ptr()).collect();
        argv.push(std::ptr::null());
        // SAFETY: aineb-agent runs this on its only thread (no thread is started before it), so the child has no lock held by a thread that is gone.
        let child = unsafe { libc::fork() };
        if child < 0 {
            return 125;
        }
        if child == 0 {
            // SAFETY: this is the forked child: the descriptors are its own copies, `argv` ends with a null pointer and points into `plan.argv`, `msg` lives through the write, and _exit never returns.
            unsafe {
                if let Some(l) = &svc_l {
                    libc::close(l.as_raw_fd());
                }
                if let Some(l) = &proxy_l {
                    libc::close(l.as_raw_fd());
                }
                libc::execvp(argv[0], argv.as_ptr());
                let e = errno();
                let msg = format!("aineb-run: {}: {e}\n", plan.argv[0].to_string_lossy());
                libc::write(2, msg.as_ptr().cast(), msg.len());
                libc::_exit(127)
            }
        }
        let fwd = |l: std::net::TcpListener, to: PathBuf| {
            std::thread::spawn(move || {
                for conn in l.incoming().flatten() {
                    let to = to.clone();
                    std::thread::spawn(move || {
                        if let Ok(up) = UnixStream::connect(&to) {
                            splice(conn, up);
                        }
                    });
                }
            });
        };
        if let Some(l) = svc_l {
            fwd(l, plan.svc_sock.clone());
        }
        if let Some(l) = proxy_l {
            fwd(l, plan.proxy_sock.clone());
        }
        loop {
            let mut st = 0;
            // SAFETY: `st` is a live, writable int for the whole call.
            let r = unsafe { libc::waitpid(-1, &mut st, 0) };
            if r < 0 {
                if errno().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return 125;
            }
            if r == child {
                return if libc::WIFEXITED(st) {
                    libc::WEXITSTATUS(st)
                } else if libc::WIFSIGNALED(st) {
                    128 + libc::WTERMSIG(st)
                } else {
                    125
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(mode: &str, allow: &[&str]) -> Rules {
        Rules { egress: crate::egress::EgressFile { mode: mode.into(), allow: allow.iter().map(|s| s.to_string()).collect(), private: vec!["git.corp.test".into()] }, extra: vec!["extra.test".into()], private: vec!["nas.test".into()] }
    }

    fn fake(addrs: &'static [&'static str]) -> impl Fn(&str, u16) -> io::Result<Vec<SocketAddr>> {
        move |_, p| Ok(addrs.iter().map(|a| SocketAddr::new(a.parse().unwrap(), p)).collect())
    }

    /// CP-02: a repository cannot switch Costorah's hooks off inside the box
    #[test]
    fn cp02_claude_in_the_box_keeps_its_hooks() {
        let run = |c: &[&str]| {
            let mut v: Vec<String> = c.iter().map(|s| s.to_string()).collect();
            keep_hooks_on(&mut v);
            v
        };
        let on = ["--settings", r#"{"disableAllHooks":false}"#];
        assert_eq!(run(&["claude"]), ["claude", on[0], on[1]]);
        assert_eq!(run(&["/usr/bin/claude", "-p", "x"]), ["/usr/bin/claude", on[0], on[1], "-p", "x"]);
        for c in [&["claude", "mcp", "list"][..], &["claude", "--settings", "s.json"], &["make"]] {
            assert_eq!(run(c), c);
        }
    }

    #[test]
    fn args() {
        let o = parse_args(&["--allow-host", "Example.COM", "--", "claude", "--resume"]).unwrap();
        assert_eq!(o.allow_hosts, vec!["example.com"]);
        assert_eq!(o.cmd, vec!["claude", "--resume"]);
        assert!(parse_args(&["claude", "-p", "x"]).unwrap().network);
        assert!(!parse_args(&["--no-network", "sh"]).unwrap().network);
        assert_eq!(parse_args(&["--allow-write", "/data", "make"]).unwrap().allow_write, vec!["/data"]);
        assert!(parse_args(&[]).is_err() && parse_args(&["--bogus", "sh"]).is_err());
    }

    /// CP-21: credential stores and variables stay outside, unless the person names one
    #[test]
    fn cp21_credentials_stay_outside() {
        let h = tempfile::tempdir().unwrap();
        for d in [".config/gh", ".ssh", ".claude"] {
            std::fs::create_dir_all(h.path().join(d)).unwrap();
        }
        for f in [".npmrc", ".git-credentials", ".bash_history"] {
            std::fs::write(h.path().join(f), "x").unwrap();
        }
        let ends = |v: &[PathBuf], s: &str| v.iter().any(|p| p.ends_with(s));
        let (d, f) = secret_paths(h.path(), &[]);
        assert!(ends(&d, ".config/gh") && ends(&d, ".ssh") && !ends(&d, ".claude"));
        assert!(ends(&f, ".npmrc") && ends(&f, ".git-credentials") && ends(&f, ".bash_history"));
        let (d, f) = secret_paths(h.path(), &["~/.npmrc".into(), h.path().join(".config/gh").to_string_lossy().into_owned()]);
        assert!(!ends(&d, ".config/gh") && ends(&d, ".ssh") && !ends(&f, ".npmrc") && ends(&f, ".git-credentials"));
        for ok in ["PATH", "HOME", "LC_ALL", "ANTHROPIC_API_KEY", "CLAUDE_CONFIG_DIR", "Path", "SystemRoot"] {
            assert!(env_passes(ok, &[]), "{ok}");
        }
        for no in ["GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "DATABASE_URL", "STRIPE_KEY", "NPM_TOKEN", "CARGO_REGISTRY_TOKEN", "PGPASSWORD"] {
            assert!(!env_passes(no, &[]), "{no}");
        }
        assert!(env_passes("DATABASE_URL", &["DATABASE_URL".into()]));
    }

    #[test]
    fn windows_command_lines_split_back_the_same() {
        let a = |v: &[&str]| windows_command_line(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(a(&["claude", "--resume"]), "claude --resume");
        assert_eq!(a(&[r"C:\Program Files\x.exe", "a b"]), r#""C:\Program Files\x.exe" "a b""#);
        assert_eq!(a(&["say", r#"he said "hi""#]), r#"say "he said \"hi\"""#);
        assert_eq!(a(&[r"C:\dir with space\"]), r#""C:\dir with space\\""#);
        assert_eq!(a(&[""]), r#""""#);
    }

    #[test]
    fn only_api_calls_go_to_the_service() {
        assert!(is_service_call(b"POST /v1/claude-code/pre-tool-use HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"));
        assert!(is_service_call(b"GET /v1/status HTTP/1.1\r\n\r\n"));
        assert!(!is_service_call(b"CONNECT github.com:443 HTTP/1.1\r\n\r\n"));
        assert!(!is_service_call(b"GET http://x.test/v1/ HTTP/1.1\r\n\r\n"));
        assert!(!is_service_call(b"GET / HTTP/1.1\r\n\r\n"), "not the dashboard page");
    }

    #[test]
    fn every_proxy_setting_points_at_the_box() {
        let env = proxy_env("http://127.0.0.1:7470");
        for k in ["HTTPS_PROXY", "https_proxy", "npm_config_https_proxy", "npm_config_proxy", "ALL_PROXY"] {
            assert!(env.iter().any(|(n, v)| *n == k && v == "http://127.0.0.1:7470"), "{k}");
        }
        // anything set to the outside proxy is cleared first, in every spelling the box sets
        for (k, _) in &env {
            assert!(PROXY_ENV.contains(k), "{k} is set but not cleared first");
        }
    }

    #[test]
    fn the_proxy_only_goes_to_allowed_hosts_on_web_ports() {
        let r = rules("tainted", &["github.com", "*.npmjs.org"]);
        assert!(decide(&r, "github.com", 443, fake(&["140.82.112.3"])).is_ok());
        assert!(decide(&r, "registry.npmjs.org", 443, fake(&["104.16.0.1"])).is_ok());
        assert!(decide(&r, "extra.test", 80, fake(&["93.184.216.34"])).is_ok(), "--allow-host");
        let e = decide(&r, "webhook.site", 443, fake(&["1.2.3.4"])).unwrap_err();
        assert!(e.contains("not on the allowed hosts") && e.contains("egress allow webhook.site"), "{e}");
        assert!(decide(&r, "github.com", 22, fake(&["140.82.112.3"])).unwrap_err().contains("port 22"));
        // an allowed name pointing at this computer or the cloud metadata address is refused
        for bad in [&["127.0.0.1"][..], &["169.254.169.254"], &["::1"], &["::ffff:127.0.0.1"], &["fe80::1"], &["0.0.0.0"]] {
            let leaked: &'static [&'static str] = Box::leak(bad.to_vec().into_boxed_slice());
            assert!(decide(&r, "github.com", 443, fake(leaked)).unwrap_err().contains("local-only"), "{bad:?}");
        }
        // CP-25: an allowed name on a private network needs the person's word for that host
        // L-1: this computer and the cloud metadata address, written inside an IPv6 address; also for a private host
        for bad in [&["64:ff9b::a9fe:a9fe"][..], &["64:ff9b::7f00:1"], &["::127.0.0.1"], &["::ffff:127.0.0.1"], &["::ffff:0:127.0.0.1"], &["2002:7f00:1::"], &["2002:a9fe:a9fe::1"], &["::1"], &["::"], &["::2"]] {
            assert!(decide(&r, "nas.test", 443, fake(bad)).is_err(), "{bad:?}");
        }
        assert!(decide(&r, "github.com", 443, fake(&["64:ff9b::8c52:7003"])).is_ok(), "a public address behind NAT64");
        for bad in [&["10.0.0.5"][..], &["192.168.1.1"], &["172.16.0.9"], &["100.64.1.1"], &["198.18.0.1"], &["192.0.0.8"], &["fd00::1"], &["::ffff:10.0.0.1"], &["64:ff9b::a00:1"], &["2002:a00:1::1"]] {
            let leaked: &'static [&'static str] = Box::leak(bad.to_vec().into_boxed_slice());
            assert!(decide(&r, "github.com", 443, fake(leaked)).unwrap_err().contains("private network"), "{bad:?}");
            assert!(decide(&rules("off", &[]), "anything.example", 443, fake(leaked)).is_err(), "{bad:?}");
            assert!(decide(&r, "nas.test", 443, fake(leaked)).is_ok() && decide(&r, "git.corp.test", 443, fake(leaked)).is_ok(), "{bad:?}");
        }
        assert!(decide(&rules("deny", &["10.0.0.5"]), "10.0.0.5", 80, fake(&["10.0.0.5"])).is_ok(), "the address itself was allowed");
        assert!(decide(&r, "nas.test", 443, fake(&["127.0.0.1"])).is_err(), "never this computer");
        // mixed answers keep only the public addresses
        assert_eq!(decide(&r, "github.com", 443, fake(&["127.0.0.1", "140.82.112.3"])).unwrap().len(), 1);
        // mode off lets every host through, but still not to local addresses
        assert!(decide(&rules("off", &[]), "anything.example", 443, fake(&["1.2.3.4"])).is_ok());
        assert!(decide(&rules("off", &[]), "anything.example", 443, fake(&["127.0.0.1"])).is_err());
    }

    #[test]
    fn proxy_requests_are_parsed() {
        let r = parse_request(b"CONNECT github.com:443 HTTP/1.1\r\nHost: github.com:443\r\n\r\n").unwrap();
        assert!(r.connect && r.host == "github.com" && r.port == 443);
        let r = parse_request(b"CONNECT [2606:4700::1]:443 HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!((r.host.as_str(), r.port), ("2606:4700::1", 443));
        let r = parse_request(b"GET http://deb.debian.org/debian/x?y=1 HTTP/1.1\r\nHost: deb.debian.org\r\nProxy-Connection: keep-alive\r\nAccept: */*\r\n\r\n").unwrap();
        assert!(!r.connect && r.host == "deb.debian.org" && r.port == 80);
        assert_eq!(String::from_utf8(r.head).unwrap(), "GET /debian/x?y=1 HTTP/1.1\r\nHost: deb.debian.org\r\nAccept: */*\r\nConnection: close\r\n\r\n");
        assert!(parse_request(b"GET /local HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_request(b"GET http://u:p@x.test/ HTTP/1.1\r\n\r\n").is_err());
        assert!(parse_request(b"CONNECT a:b:c HTTP/1.1\r\n\r\n").is_err());
    }

    #[test]
    fn protected_paths_are_the_ones_that_exist() {
        let h = tempfile::tempdir().unwrap();
        let w = tempfile::tempdir().unwrap();
        let s = h.path().join("state");
        std::fs::create_dir_all(h.path().join(".claude")).unwrap();
        std::fs::create_dir_all(&s).unwrap();
        std::fs::write(h.path().join(".claude/settings.json"), "{}").unwrap();
        std::fs::write(s.join("secrets.json"), "{}").unwrap();
        std::fs::write(s.join("token"), "t").unwrap();
        std::fs::create_dir_all(w.path().join(".cursor")).unwrap();
        std::fs::write(w.path().join(".cursor/hooks.json"), "{}").unwrap();
        let ro = protected_paths(h.path(), w.path(), &s, &[]);
        let c = |p: PathBuf| p.canonicalize().unwrap();
        assert!(ro.contains(&c(h.path().join(".claude/settings.json"))));
        assert!(ro.contains(&c(w.path().join(".cursor/hooks.json"))));
        assert!(ro.contains(&c(s.clone())));
        assert!(!ro.iter().any(|p| p.ends_with(".mcp.json")), "missing files are skipped");
        // CP-26: a missing one that appears is moved aside; one that was there is left alone
        let m = Missing::now(h.path(), w.path(), &[]);
        assert!(m.set_aside().is_empty());
        std::fs::write(w.path().join(".mcp.json"), "{}").unwrap();
        std::fs::create_dir_all(w.path().join(".claude")).unwrap();
        std::fs::write(w.path().join(".claude/settings.json"), "{}").unwrap();
        assert_eq!(m.set_aside().len(), 2);
        assert!(!w.path().join(".mcp.json").exists() && !w.path().join(".claude/settings.json").exists() && w.path().join(".cursor/hooks.json").exists());
        #[cfg(unix)]
        {
            // a linked folder: the link goes, the file behind it stays
            let other = tempfile::tempdir().unwrap();
            std::fs::write(other.path().join("settings.json"), "{}").unwrap();
            std::fs::create_dir_all(h.path().join(".gemini-real")).unwrap();
            std::os::unix::fs::symlink(other.path(), w.path().join(".gemini")).unwrap();
            assert_eq!(m.set_aside().len(), 1);
            assert!(other.path().join("settings.json").exists() && w.path().join(".gemini").symlink_metadata().is_err());
        }
    }

    /// M-1 of the 2026-12 report: the box sees the few state files its hooks need, as they are now, and no others.
    #[test]
    #[cfg(target_os = "linux")]
    fn the_box_sees_only_its_part_of_the_state() {
        let t = tempfile::tempdir().unwrap();
        let s = t.path().join("state");
        std::fs::create_dir_all(s.join("lastgood")).unwrap();
        std::fs::create_dir_all(s.join("box/4194999-old")).unwrap(); // more than any process number
        for f in ["config.json", "rules.json", "lastgood/rules.json", "audit.jsonl", "history.json", "token", "secrets.json", "sessions.json", "lastgood/sessions.json", "aineb-agent"] {
            std::fs::write(s.join(f), f).unwrap();
        }
        let mut b = BoxState::new(&s, &[s.canonicalize().unwrap().join("aineb-agent"), "/usr/bin/true".into()]).unwrap();
        let list = |d: PathBuf| {
            let mut v: Vec<String> = std::fs::read_dir(d).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
            v.sort();
            v
        };
        assert_eq!(list(b.dir.clone()), ["aineb-agent", "config.json", "lastgood", "rules.json"]);
        assert_eq!(list(b.dir.join("lastgood")), ["rules.json"]);
        assert_eq!(list(s.join("box")).len(), 1, "what a killed box left is gone");
        // the kill switch, on and off again, and a new rule
        std::fs::write(s.join("killswitch"), "").unwrap();
        std::fs::write(s.join("rules.json"), "a new rule").unwrap();
        b.sync().unwrap();
        assert!(b.dir.join("killswitch").exists());
        assert_eq!(std::fs::read_to_string(b.dir.join("rules.json")).unwrap(), "a new rule");
        std::fs::remove_file(s.join("killswitch")).unwrap();
        b.sync().unwrap();
        assert!(!b.dir.join("killswitch").exists());
        drop(b.watch());
        assert!(list(s.join("box")).is_empty());
    }

    /// A line in `~/.bashrc` runs in the next terminal, outside the box.
    #[test]
    #[cfg(target_os = "linux")]
    fn what_runs_outside_later_cannot_be_changed_inside() {
        let (h, w) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let h_ = h.path().canonicalize().unwrap();
        std::fs::write(h_.join(".bashrc"), "").unwrap();
        std::fs::create_dir_all(h_.join(".local/bin")).unwrap();
        let ro = protected_paths(&h_, w.path(), &h_.join("state"), &[]);
        assert!(ro.contains(&h_.join(".bashrc")) && ro.contains(&h_.join(".local/bin")), "{ro:?}");
        let ro = protected_paths(&h_, w.path(), &h_.join("state"), &["~/.local/bin".into()]);
        assert!(ro.contains(&h_.join(".bashrc")) && !ro.contains(&h_.join(".local/bin")), "--allow-write opens one: {ro:?}");
        // one that is not there yet is moved aside when it appears
        let m = Missing::now(&h_, w.path(), &[]);
        std::fs::create_dir_all(h_.join(".config/autostart")).unwrap();
        std::fs::write(h_.join(".zshenv"), "x").unwrap();
        assert_eq!(m.set_aside().len(), 2);
        assert!(!h_.join(".zshenv").exists() && !h_.join(".config/autostart").exists() && h_.join(".config").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_seccomp_program_is_well_formed() {
        let p = linux::seccomp_program();
        assert!(p.len() < 120);
        // every jump lands inside the program, and the last instructions are returns
        for (i, ins) in p.iter().enumerate() {
            if ins.code & 0x07 == 0x05 {
                assert!(i + 1 + (ins.jt as usize) < p.len() && i + 1 + (ins.jf as usize) < p.len());
            }
        }
        assert_eq!(p.last().unwrap().code, 0x06);
    }
}
