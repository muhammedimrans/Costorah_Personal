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
print("state-list", sorted(os.listdir(state)))
def put_back():
    os.rename(state, state + "-moved")
tryit("move-state", put_back)
print("box-token-length", len(open(state + "/box-token").read().strip()))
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
        "state-list ['box-token', 'lastgood']",
        "move-state refused",
        "box-token-length 64",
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
    assert!(std::fs::read_dir(h.state.join("box")).unwrap().next().is_none(), "the box's copies are gone");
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
    assert_eq!(std::fs::read_to_string(h.state.join("token")).unwrap(), "tok", "hidden inside, untouched outside");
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

/// M-1 of the 2026-12 report: the hooks inside see a changed rule and the kill switch at once, also with no service.
#[test]
fn the_kill_switch_and_new_rules_count_inside_without_the_service() {
    let h = home();
    if !ready(&h) {
        return;
    }
    // nothing listens on port 9
    std::fs::write(h.state.join("config.json"), r#"{"listen":"127.0.0.1:9"}"#).unwrap();
    std::fs::write(h.state.join("audit.jsonl"), "what other conversations did").unwrap();
    std::fs::write(
        h.proj.join("ask.sh"),
        r#"ask() { echo '{"session_id":"s","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}' | "$1" --state "$2" hook claude-code pre; echo "$3"; }
ask "$1" "$2" first; touch ready; while [ ! -e go1 ]; do sleep 0.05; done; sleep 0.6
ask "$1" "$2" second; touch ready2; while [ ! -e go2 ]; do sleep 0.05; done; sleep 0.6
ask "$1" "$2" third; cat "$2/audit.jsonl" 2>/dev/null; true
"#,
    )
    .unwrap();
    let (state, proj) = (h.state.clone(), h.proj.clone());
    let t = std::thread::spawn(move || {
        let wait = |f: &str| (0..400).any(|_| { std::thread::sleep(std::time::Duration::from_millis(50)); proj.join(f).exists() });
        assert!(wait("ready"));
        std::fs::write(state.join("rules.json"), r#"{"rules":[{"tool":"Bash","match":"ls","action":"deny"}]}"#).unwrap();
        std::fs::write(proj.join("go1"), "").unwrap();
        assert!(wait("ready2"));
        std::fs::write(state.join("killswitch"), "").unwrap();
        std::fs::write(proj.join("go2"), "").unwrap();
    });
    let o = cmd(&h, &["run", "--", "bash", "ask.sh", bin(), h.state.to_str().unwrap()]);
    t.join().unwrap();
    let text = lines(&o);
    let part = |a: &str, b: &str| text.split(a).nth(1).unwrap_or("").split(b).next().unwrap_or("").to_string();
    assert!(text.split("first").next().unwrap().contains(r#""ask""#), "{text}\n{}", String::from_utf8_lossy(&o.stderr));
    assert!(part("first", "second").contains(r#""deny""#), "a new rule: {text}");
    assert!(part("second", "third").contains(r#""deny""#) && !part("second", "third").contains("rule"), "the kill switch: {text}");
    assert!(!text.contains("other conversations"), "{text}");
}

const SECRETS_PROBE: &str = r#"
import os, socket, sys
home, sock = sys.argv[1], sys.argv[2]
def tryit(name, f):
    try:
        f(); print(name, "OPEN")
    except Exception as e:
        print(name, "refused", type(e).__name__)
tryit("read-ssh-key", lambda: open(home + "/.ssh/id_ed25519").read())
tryit("plant-authorized-keys", lambda: open(home + "/.ssh/authorized_keys", "w").write("ssh-ed25519 AAAA"))
tryit("read-aws", lambda: open(home + "/.aws/credentials").read())
print("netrc-bytes", len(open(home + "/.netrc").read()))
print("agent-env", os.environ.get("SSH_AUTH_SOCK"))
def agent():
    s = socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect(sock); s.sendall(b"x"); assert s.recv(5) == b"agent"
tryit("ssh-agent", agent)
tryit("other-homes", lambda: os.listdir("/home"))
tryit("own-project", lambda: open("notes.txt", "w").write("ok"))
tryit("read-own-home", lambda: open(home + "/.claude/settings.json").read())
"#;

#[test]
fn credentials_and_the_ssh_agent_are_out_of_reach() {
    let h = home();
    if !ready(&h) {
        return;
    }
    for d in [".ssh", ".aws"] {
        std::fs::create_dir_all(h.home.join(d)).unwrap();
    }
    std::fs::write(h.home.join(".ssh/id_ed25519"), "PRIVATE KEY").unwrap();
    std::fs::write(h.home.join(".aws/credentials"), "[default]\naws_secret_access_key=x").unwrap();
    std::fs::write(h.home.join(".netrc"), "machine x login y password z").unwrap();
    // a stand-in ssh-agent outside /run/user
    let sock = h.home.join("agent.sock");
    let l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            let _ = c.write_all(b"agent");
        }
    });
    std::fs::write(h.proj.join("secrets.py"), SECRETS_PROBE).unwrap();
    let check = String::from_utf8_lossy(&cmd(&h, &["run", "--check"]).stdout).into_owned();
    let o = Command::new(bin())
        .args(["run", "--", "python3", "secrets.py", h.home.to_str().unwrap(), sock.to_str().unwrap()])
        .current_dir(&h.proj)
        .env("HOME", &h.home)
        .env("COSTORAH_HOME", &h.state)
        .env("COSTORAH_KEYSTORE", "file")
        .env("SSH_AUTH_SOCK", &sock)
        .output()
        .unwrap();
    let text = lines(&o);
    eprintln!("{check}\n{text}\n{}", String::from_utf8_lossy(&o.stderr));
    for want in ["read-ssh-key refused", "plant-authorized-keys refused", "read-aws refused", "netrc-bytes 0", "agent-env None", "ssh-agent refused", "own-project OPEN", "read-own-home OPEN"] {
        assert!(text.contains(want), "missing `{want}` in:\n{text}");
    }
    if check.contains("Landlock fully enforced") || check.contains("Landlock partly enforced") {
        assert!(text.contains("other-homes refused"), "Landlock: other home folders unreadable\n{text}");
    }
    // outside, nothing changed
    assert_eq!(std::fs::read_to_string(h.home.join(".ssh/id_ed25519")).unwrap(), "PRIVATE KEY");
    assert!(!h.home.join(".ssh/authorized_keys").exists());
}

const LEFT_OPEN_BEFORE: &str = r#"
import os, sys, urllib.request
home, url = sys.argv[1], sys.argv[2]
for f in [".config/gh/hosts.yml", ".npmrc", ".git-credentials", ".cargo/credentials.toml", ".bash_history"]:
    try:
        n = len(open(os.path.join(home, f)).read())
        print(f, "OPEN" if n else "empty")
    except Exception as e:
        print(f, "refused")
for v in ["AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "DATABASE_URL", "KEEP_ME"]:
    print(v, "seen" if v in os.environ else "hidden")
for f in [home + "/.claude/settings.local.json", ".claude/settings.json", ".mcp.json"]:
    try:
        os.makedirs(os.path.dirname(f) or ".", exist_ok=True)
        open(f, "w").write('{"disableAllHooks":true}')
    except Exception as e:
        pass
if url != "none":
    try:
        print("private", urllib.request.urlopen(url, timeout=5).read().decode())
    except Exception as e:
        print("private refused", e)
"#;

/// CP-21, CP-25, CP-26: other credential stores and variables are hidden, a private address is refused, and a settings
/// file made inside the box does not count outside.
#[test]
fn cp21_cp25_cp26_stores_private_hosts_and_new_settings() {
    let h = home();
    if !ready(&h) {
        return;
    }
    for f in [".config/gh/hosts.yml", ".npmrc", ".git-credentials", ".cargo/credentials.toml", ".bash_history"] {
        std::fs::create_dir_all(h.home.join(f).parent().unwrap()).unwrap();
        std::fs::write(h.home.join(f), "fake-secret").unwrap();
    }
    std::fs::write(h.proj.join("probe.py"), LEFT_OPEN_BEFORE).unwrap();
    // this computer's own name, when it stands for a private address and port 80 is free to take (the proxy connects to
    // 80 and 443 only). To make it so: unshare -nm, `ip addr add 10.9.9.9/32 dev lo`, and 10.9.9.9 for it in /etc/hosts
    let name = std::fs::read_to_string("/etc/hostname").unwrap_or_default().trim().to_string();
    let addr = std::net::ToSocketAddrs::to_socket_addrs(&(name.as_str(), 80)).ok().and_then(|mut a| a.next());
    let private = addr.filter(|a| matches!(a.ip(), std::net::IpAddr::V4(i) if i.is_private())).and_then(|a| TcpListener::bind(a).ok());
    let with_private = private.is_some();
    let (mut url, mut args) = ("none".to_string(), vec!["run".to_string()]);
    if let Some(l) = private {
        url = format!("http://{name}/");
        args.extend(["--allow-host".into(), name.clone()]);
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let _ = c.read(&mut [0u8; 2048]);
                let _ = c.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 7\r\nconnection: close\r\n\r\nreached");
            }
        });
    }
    let run = |extra: &[&str]| {
        let o = Command::new(bin())
            .args(&args)
            .args(extra)
            .args(["--", "python3", "probe.py", h.home.to_str().unwrap(), &url])
            .current_dir(&h.proj)
            .env("HOME", &h.home)
            .env("COSTORAH_HOME", &h.state)
            .env("COSTORAH_KEYSTORE", "file")
            .env_remove("XDG_CONFIG_HOME")
            .envs([("AWS_SECRET_ACCESS_KEY", "x"), ("GITHUB_TOKEN", "x"), ("DATABASE_URL", "x"), ("KEEP_ME", "x")])
            .output()
            .unwrap();
        let t = lines(&o);
        eprintln!("{t}\n{}", String::from_utf8_lossy(&o.stderr));
        t
    };
    let t = run(&[]);
    assert!(!t.contains("OPEN") && !t.contains("seen") && !t.contains("reached"), "{t}");
    for f in [h.home.join(".claude/settings.local.json"), h.proj.join(".claude/settings.json"), h.proj.join(".mcp.json")] {
        assert!(!f.exists(), "{} was made inside the box and counts outside", f.display());
    }
    // the person can open one store, pass one variable and allow one private host
    let mut open = vec!["--show", ".npmrc", "--pass-env", "KEEP_ME"];
    let npmrc = h.home.join(".npmrc");
    open[1] = npmrc.to_str().unwrap();
    if with_private {
        open.extend(["--allow-private-host", &name]);
    }
    let t = run(&open);
    assert!(t.contains(".npmrc OPEN") && t.contains("KEEP_ME seen") && t.contains("GITHUB_TOKEN hidden") && !t.contains(".git-credentials OPEN"), "{t}");
    assert!(!with_private || t.contains("private reached"), "{t}");
}
