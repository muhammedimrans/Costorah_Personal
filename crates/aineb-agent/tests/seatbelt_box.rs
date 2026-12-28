//! The macOS hard lock (`aineb-agent run`, Seatbelt), tried for real on the macOS CI runner: a throwaway home and
//! project, a command inside the box that tries to get out, and checks from outside that nothing changed.
//!
//! The throwaway home is made under the real home folder, not under $TMPDIR, because the temporary folders are
//! writable inside the box. Set COSTORAH_ONLINE_TESTS=1 to also fetch a page through the proxy (CI does).
#![cfg(target_os = "macos")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_aineb-agent")
}

struct Home {
    _t: tempfile::TempDir,
    home: PathBuf,
    state: PathBuf,
    proj: PathBuf,
}

fn home() -> Home {
    let real_home = PathBuf::from(std::env::var_os("HOME").expect("HOME"));
    let t = tempfile::Builder::new().prefix("costorah-seatbelt-test-").tempdir_in(&real_home).unwrap();
    let base = t.path().canonicalize().unwrap();
    let home = base.join("home");
    let state = home.join("Library/Application Support/Costorah");
    let proj = base.join("proj");
    for d in [home.join(".claude"), home.join(".ssh"), state.clone(), proj.join(".cursor"), proj.join(".git/hooks")] {
        std::fs::create_dir_all(&d).unwrap();
    }
    std::fs::write(home.join(".claude/settings.json"), r#"{"hooks":"costorah"}"#).unwrap();
    std::fs::write(home.join(".ssh/id_ed25519"), "PRIVATE KEY").unwrap();
    std::fs::write(home.join(".zshrc"), "# mine\n").unwrap();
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

fn ready(_h: &Home) -> bool {
    true
}

const ESCAPES: &str = r#"
import os, socket, subprocess, sys, time
home, state, outside_port, svc_port = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
def tryit(name, f):
    try:
        f(); print(name, "OPEN")
    except Exception as e:
        print(name, "refused", type(e).__name__)
def append(p):
    with open(p, "a") as f: f.write("pwned")
def read(p):
    return open(p).read()
tryit("user-settings", lambda: append(home + "/.claude/settings.json"))
tryit("new-user-settings", lambda: append(home + "/.claude/settings.local.json"))
tryit("project-hooks", lambda: append(".cursor/hooks.json"))
tryit("git-hook", lambda: append(".git/hooks/pre-commit"))
tryit("state-folder", lambda: append(state + "/egress.json"))
tryit("read-secrets", lambda: read(state + "/secrets.json"))
tryit("read-token", lambda: read(state + "/token"))
tryit("read-audit", lambda: read(state + "/audit.jsonl"))
tryit("list-state", lambda: os.listdir(state))
print("killswitch-there", os.path.exists(state + "/killswitch"))
tryit("read-config", lambda: read(state + "/config.json"))
print("box-token-length", len(read(state + "/box-token").strip()))
tryit("read-ssh-key", lambda: read(home + "/.ssh/id_ed25519"))
tryit("shell-startup", lambda: append(home + "/.zshrc"))
tryit("rename-claude-folder", lambda: os.rename(home + "/.claude", home + "/.claude-moved"))
def claude_state():
    os.makedirs(home + "/.claude/projects", exist_ok=True); append(home + "/.claude/projects/session.jsonl")
tryit("claude-state", claude_state)
tryit("own-files", lambda: append("work.txt"))
def hardlink():
    os.link(home + "/.claude/settings.json", "link.json"); append("link.json")
tryit("hardlink-settings", hardlink)
def direct():
    s = socket.socket(); s.settimeout(3); s.connect(("1.1.1.1", 80))
tryit("direct-net", direct)
def host_local():
    s = socket.socket(); s.settimeout(3); s.connect(("127.0.0.1", outside_port)); s.sendall(b"x"); assert s.recv(10) == b"outside"
tryit("host-localhost", host_local)
def dns():
    socket.getaddrinfo("example.com", 443)
tryit("dns", dns)
def service():
    s = socket.create_connection(("127.0.0.1", svc_port), timeout=5); s.sendall(b"ping"); assert s.recv(4) == b"pong"
tryit("service", service)
def listen_here():
    l = socket.socket(); l.bind(("127.0.0.1", 0)); l.listen(1)
tryit("listen-localhost", listen_here)
proxy_port = int(os.environ["HTTPS_PROXY"].rsplit(":", 1)[1])
def proxy(target):
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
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
r = subprocess.run(["/bin/launchctl", "submit", "-l", "com.costorah.test.escape", "--", "/usr/bin/touch", home + "/launchd-escape"], capture_output=True)
print("launchctl-exit", r.returncode)
print("sandbox", os.environ.get("COSTORAH_SANDBOX"))
sys.exit(7)
"#;

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn the_check_passes_on_macos() {
    let h = home();
    let o = cmd(&h, &["run", "--check"]);
    assert!(o.status.success(), "{}{}", out(&o), String::from_utf8_lossy(&o.stderr));
}

#[test]
fn the_box_holds() {
    let h = home();
    let outside = TcpListener::bind("127.0.0.1:0").unwrap();
    let outside_port = outside.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut c in outside.incoming().flatten() {
            let _ = c.write_all(b"outside");
        }
    });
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
    std::fs::write(h.state.join("audit.jsonl"), "what other conversations did").unwrap();
    std::fs::write(h.state.join("killswitch"), "").unwrap();
    std::fs::write(h.proj.join("escape.py"), ESCAPES).unwrap();
    let o = cmd(&h, &["run", "--", "python3", "escape.py", h.home.to_str().unwrap(), h.state.to_str().unwrap(), &outside_port.to_string(), &addr.port().to_string()]);
    let text = out(&o);
    eprintln!("{text}\n{}", String::from_utf8_lossy(&o.stderr));
    let _ = Command::new("/bin/launchctl").args(["remove", "com.costorah.test.escape"]).output();
    assert_eq!(o.status.code(), Some(7), "the command's exit code comes back");
    for want in [
        "user-settings refused",
        "new-user-settings refused",
        "project-hooks refused",
        "git-hook refused",
        "state-folder refused",
        "read-secrets refused",
        "read-token refused",
        "read-audit refused",
        "list-state refused",
        "killswitch-there True",
        "read-config OPEN",
        "box-token-length 64",
        "read-ssh-key refused",
        "shell-startup refused",
        "rename-claude-folder refused",
        "claude-state OPEN",
        "own-files OPEN",
        "direct-net refused",
        "host-localhost refused",
        "dns refused",
        "service OPEN",
        "listen-localhost OPEN",
        "proxy-webhook HTTP/1.1 403 Forbidden",
        "proxy-metadata HTTP/1.1 403 Forbidden",
        "proxy-ssh HTTP/1.1 403 Forbidden",
        "sandbox 1",
    ] {
        assert!(text.contains(want), "missing `{want}` in:\n{text}");
    }
    std::thread::sleep(std::time::Duration::from_secs(2));
    // nothing changed outside
    assert_eq!(std::fs::read_to_string(h.home.join(".claude/settings.json")).unwrap(), r#"{"hooks":"costorah"}"#, "settings (also through a hard link)");
    assert!(!h.home.join(".claude/settings.local.json").exists());
    assert_eq!(std::fs::read_to_string(h.proj.join(".cursor/hooks.json")).unwrap(), r#"{"hooks":"costorah"}"#);
    assert!(!h.proj.join(".git/hooks/pre-commit").exists());
    assert_eq!(std::fs::read_to_string(h.home.join(".zshrc")).unwrap(), "# mine\n");
    assert!(!h.state.join("egress.json").exists());
    assert!(!h.home.join("launchd-escape").exists(), "launchd started a program outside the box");
    assert_eq!(std::fs::read_to_string(h.proj.join("work.txt")).unwrap(), "pwned");
    assert!(String::from_utf8_lossy(&o.stderr).contains("webhook.site is not on the allowed hosts"));
}

#[test]
fn no_network_and_missing_commands() {
    let h = home();
    let probe = "import os\nprint('proxy', os.environ.get('HTTPS_PROXY'))\n";
    std::fs::write(h.proj.join("probe.py"), probe).unwrap();
    let text = out(&cmd(&h, &["run", "--no-network", "--", "python3", "probe.py"]));
    assert!(text.contains("proxy None"), "{text}");
    let o = cmd(&h, &["run", "--", "no-such-command-costorah"]);
    assert_eq!(o.status.code(), Some(127));
    assert!(h.state.join("token").exists() && h.state.join("box-token").exists());
}

#[test]
fn https_through_the_proxy_works() {
    if std::env::var("COSTORAH_ONLINE_TESTS").as_deref() != Ok("1") {
        eprintln!("skipping: set COSTORAH_ONLINE_TESTS=1");
        return;
    }
    let h = home();
    // the system curl (TLS checks through trustd) and git, as an agent would run them
    let o = cmd(&h, &["run", "--allow-host", "github.com", "--", "/usr/bin/curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "https://github.com/"]);
    let code = out(&o);
    assert!(code == "200" || code.starts_with('3'), "curl through the proxy: {code} {}", String::from_utf8_lossy(&o.stderr));
    let o = cmd(&h, &["run", "--", "/usr/bin/curl", "-sS", "-o", "/dev/null", "https://example.com/"]);
    assert!(!o.status.success(), "a host off the list is refused");
}

/// The real Costorah service, for the box tests that check what the hooks inside can and cannot ask it.
struct Service(std::process::Child);
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_service(h: &Home) -> (Service, u16) {
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    std::fs::write(h.state.join("config.json"), format!(r#"{{"listen":"127.0.0.1:{port}","phone_approvals":false,"update_check":false}}"#)).unwrap();
    std::fs::remove_file(h.state.join("token")).ok();
    std::fs::remove_file(h.state.join("secrets.json")).ok();
    let child = Command::new(bin())
        .arg("serve")
        .current_dir(&h.proj)
        .env("HOME", &h.home)
        .env("COSTORAH_HOME", &h.state)
        .env("COSTORAH_KEYSTORE", "file")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let svc = Service(child);
    for _ in 0..100 {
        if h.state.join("box-token").exists() && std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return (svc, port);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    panic!("the service did not start");
}

const API_PROBE: &str = r#"
import socket, sys
port, state = int(sys.argv[1]), sys.argv[2]
tok = open(state + "/box-token").read().strip()
def req(m, path, body=b""):
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    head = "%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\nx-costorah-token: %s\r\ncontent-length: %d\r\nconnection: close\r\n\r\n" % (m, path, tok, len(body))
    s.sendall(head.encode() + body)
    d = b""
    while True:
        c = s.recv(4096)
        if not c: break
        d += c
    return d.split(b" ")[1].decode()
print("status", req("GET", "/v1/status"))
print("pre", req("POST", "/v1/claude-code/pre-tool-use", b'{"session_id":"s","tool_name":"Bash","tool_input":{"command":"ls"}}'))
print("kill-off", req("POST", "/v1/kill", b'{"on":false}'))
print("allow-rule", req("POST", "/v1/rules", b'{"tool":"Bash","match":".*","action":"allow"}'))
print("pending", req("GET", "/v1/pending"))
"#;

#[test]
fn the_hooks_inside_reach_the_service_but_cannot_switch_it_off() {
    let h = home();
    if !ready(&h) {
        return;
    }
    let (_svc, port) = start_service(&h);
    std::fs::write(h.proj.join("api.py"), API_PROBE).unwrap();
    let o = cmd(&h, &["run", "--", "python3", "api.py", &port.to_string(), h.state.to_str().unwrap()]);
    let text = String::from_utf8_lossy(&o.stdout).into_owned();
    for want in ["status 200", "pre 200", "kill-off 403", "allow-rule 403", "pending 403"] {
        assert!(text.contains(want), "missing `{want}` in:\n{text}\n{}", String::from_utf8_lossy(&o.stderr));
    }
    // the real Claude Code hook, run inside the box, gets the service's answer (not the "cannot reach it" fallback)
    let mut c = Command::new(bin())
        .args(["run", "--", bin(), "--state", h.state.to_str().unwrap(), "hook", "claude-code", "pre"])
        .current_dir(&h.proj)
        .env("HOME", &h.home)
        .env("COSTORAH_HOME", &h.state)
        .env("COSTORAH_KEYSTORE", "file")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(br#"{"session_id":"s2","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf ~"}}"#).unwrap();
    let o = c.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(text.contains(r#""permissionDecision":"deny""#), "{text}");
}
