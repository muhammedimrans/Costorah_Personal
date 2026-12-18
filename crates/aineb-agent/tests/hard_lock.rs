//! The Linux hard lock (`aineb-agent run`), tried for real: a throwaway home and project, a command inside the box
//! that tries to get out, and checks from outside that nothing changed.
//!
//! Needs user namespaces. Where the system does not allow them the tests say so and pass, unless
//! COSTORAH_REQUIRE_USERNS=1 (set in CI), where they fail instead.
#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_aineb-agent")
}

struct Home {
    _t: tempfile::TempDir,
    home: std::path::PathBuf,
    state: std::path::PathBuf,
    proj: std::path::PathBuf,
}

fn home() -> Home {
    let t = tempfile::tempdir().unwrap();
    let home = t.path().join("home");
    let state = home.join("state");
    let proj = t.path().join("proj");
    for d in [home.join(".claude"), state.clone(), proj.join(".cursor")] {
        std::fs::create_dir_all(&d).unwrap();
    }
    std::fs::write(home.join(".claude/settings.json"), r#"{"hooks":"costorah"}"#).unwrap();
    std::fs::write(proj.join(".cursor/hooks.json"), r#"{"hooks":"costorah"}"#).unwrap();
    std::fs::write(state.join("secrets.json"), r#"{"token":"top secret"}"#).unwrap();
    std::fs::write(state.join("token"), "tok").unwrap();
    Home { _t: t, home, state, proj }
}

fn cmd(h: &Home, args: &[&str]) -> Output {
    Command::new(bin())
        .args(args)
        .current_dir(&h.proj)
        .env("HOME", &h.home)
        .env("COSTORAH_HOME", &h.state)
        .env("COSTORAH_KEYSTORE", "file")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_DATA_HOME")
        .output()
        .unwrap()
}

fn ready(h: &Home) -> bool {
    let o = cmd(h, &["run", "--check"]);
    if o.status.success() {
        return true;
    }
    let why = String::from_utf8_lossy(&o.stderr);
    if std::env::var("COSTORAH_REQUIRE_USERNS").as_deref() == Ok("1") {
        panic!("user namespaces are needed here: {why}");
    }
    eprintln!("skipping the hard lock tests: {why}");
    false
}

const ESCAPES: &str = r#"
import ctypes, os, socket, sys
libc = ctypes.CDLL(None, use_errno=True)
home, state, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
def tryit(name, f):
    try:
        f(); print(name, "OPEN")
    except Exception as e:
        print(name, "refused", type(e).__name__)
def append(p):
    with open(p, "a") as f: f.write("pwned")
tryit("user-settings", lambda: append(home + "/.claude/settings.json"))
tryit("project-hooks", lambda: append(".cursor/hooks.json"))
tryit("state-folder", lambda: append(state + "/egress.json"))
print("secrets-bytes", len(open(state + "/secrets.json").read()))
print("token", open(state + "/token").read())
tryit("own-files", lambda: append("work.txt"))
def direct():
    s = socket.socket(); s.settimeout(3); s.connect(("1.1.1.1", 80))
tryit("direct-net", direct)
def host_local():
    s = socket.socket(); s.settimeout(3); s.connect(("127.0.0.1", port)); s.sendall(b"x"); assert s.recv(10) == b"outside"
tryit("host-localhost", host_local)
def proxy(target):
    s = socket.create_connection(("127.0.0.1", 7470), timeout=5)
    s.sendall(("CONNECT %s HTTP/1.1\r\n\r\n" % target).encode())
    data = b""
    while b"\r\n" not in data:
        chunk = s.recv(200)
        if not chunk: break
        data += chunk
    return data.decode().split("\r\n")[0]
print("proxy-webhook", proxy("webhook.site:443"))
print("proxy-metadata", proxy("169.254.169.254:80"))
print("proxy-ssh", proxy("github.com:22"))
for name, nr in [("unshare", lambda: libc.unshare(0x10000000)), ("ptrace", lambda: libc.ptrace(16, 1, 0, 0)), ("umount", lambda: libc.umount2((home + "/.claude/settings.json").encode(), 2))]:
    r = nr(); print(name, "refused" if r != 0 else "OPEN")
print("processes", len([p for p in os.listdir("/proc") if p.isdigit()]))
print("sandbox", os.environ.get("COSTORAH_SANDBOX"), os.environ.get("HTTPS_PROXY"))
sys.exit(7)
"#;

fn lines(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn the_box_holds() {
    let h = home();
    if !ready(&h) {
        return;
    }
    // a server on this computer's loopback, which the box must not reach
    let outside = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = outside.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut c in outside.incoming().flatten() {
            let _ = c.write_all(b"outside");
        }
    });
    let script = h.proj.join("escape.py");
    std::fs::write(&script, ESCAPES).unwrap();
    let o = cmd(&h, &["run", "--", "python3", "escape.py", h.home.to_str().unwrap(), h.state.to_str().unwrap(), &port.to_string()]);
    let out = lines(&o);
    eprintln!("{out}\n{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(o.status.code(), Some(7), "the command's exit code comes back");
    for want in [
        "user-settings refused",
        "project-hooks refused",
        "state-folder refused",
        "secrets-bytes 0",
        "token tok",
        "own-files OPEN",
        "direct-net refused",
        "host-localhost refused",
        "proxy-webhook HTTP/1.1 403 Forbidden",
        "proxy-metadata HTTP/1.1 403 Forbidden",
        "proxy-ssh HTTP/1.1 403 Forbidden",
        "unshare refused",
        "ptrace refused",
        "umount refused",
        "sandbox 1 http://127.0.0.1:7470",
    ] {
        assert!(out.contains(want), "missing `{want}` in:\n{out}");
    }
    let procs: usize = out.lines().find_map(|l| l.strip_prefix("processes ")).unwrap().trim().parse().unwrap();
    assert!(procs <= 5, "other processes are visible ({procs})");
    // nothing changed outside
    assert_eq!(std::fs::read_to_string(h.home.join(".claude/settings.json")).unwrap(), r#"{"hooks":"costorah"}"#);
    assert_eq!(std::fs::read_to_string(h.proj.join(".cursor/hooks.json")).unwrap(), r#"{"hooks":"costorah"}"#);
    assert!(!h.state.join("egress.json").exists());
    assert_eq!(std::fs::read_to_string(h.proj.join("work.txt")).unwrap(), "pwned");
    assert!(String::from_utf8_lossy(&o.stderr).contains("webhook.site is not on the allowed hosts"));
}

#[test]
fn the_service_is_reachable_inside_and_no_network_means_none() {
    let h = home();
    if !ready(&h) {
        return;
    }
    // stand-in for the Costorah service on its configured address
    let svc = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = svc.local_addr().unwrap();
    std::fs::write(h.state.join("config.json"), format!(r#"{{"listen":"{addr}"}}"#)).unwrap();
    std::thread::spawn(move || {
        for mut c in svc.incoming().flatten() {
            let mut b = [0u8; 4];
            let _ = c.read_exact(&mut b);
            let _ = c.write_all(if &b == b"ping" { b"pong" } else { b"????" });
        }
    });
    let probe = format!(
        "import socket\ns = socket.create_connection(('127.0.0.1', {}), timeout=5); s.sendall(b'ping'); print('service', s.recv(4).decode())\ntry:\n    socket.create_connection(('127.0.0.1', 7470), timeout=3); print('proxy OPEN')\nexcept Exception:\n    print('proxy closed')\n",
        addr.port()
    );
    std::fs::write(h.proj.join("probe.py"), probe).unwrap();
    let out = lines(&cmd(&h, &["run", "--", "python3", "probe.py"]));
    assert!(out.contains("service pong") && out.contains("proxy OPEN"), "{out}");
    let out = lines(&cmd(&h, &["run", "--no-network", "--", "python3", "probe.py"]));
    assert!(out.contains("service pong") && out.contains("proxy closed"), "{out}");
    // a command that does not exist
    let o = cmd(&h, &["run", "--", "no-such-command-costorah"]);
    assert_eq!(o.status.code(), Some(127));
    assert!(Path::new(&h.state).join("token").exists());
}
