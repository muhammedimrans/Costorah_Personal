//! CP-18: a project's settings can set environment variables for the programs an agent starts. They must not decide
//! which service the hooks and the MCP proxy talk to.
//! CP-43: a hook that cannot read what the agent sent refuses the call.
//! CP-45: without an answer from the service, a hook still refuses what is always blocked, and everything while the kill
//! switch is on; a busy service makes calls wait and drops none.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const BIN: &str = env!("CARGO_BIN_EXE_aineb-agent");
const CALL: &[u8] = br#"{"session_id":"s","tool_name":"Bash","tool_input":{"command":"git push --force"}}"#;

/// Always refused, by the service and without it, and at once: on a computer where Costorah runs, these reach the real one.
const REFUSED: &[u8] = br#"{"session_id":"s","tool_name":"Bash","tool_input":{"command":"aineb-agent kill --off"}}"#;

/// What reached the stand-in service: each request's path and body.
type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// A stand-in service that never objects. Returns its port, how many requests reached it, and what they said.
fn stand_in() -> (u16, Arc<AtomicUsize>, Seen) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let n = hits.clone();
    let seen = Seen::default();
    let log = seen.clone();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            n.fetch_add(1, Ordering::SeqCst);
            // read the whole request: closing with some of it unread resets the connection
            let mut r = BufReader::new(s.try_clone().unwrap());
            let (mut line, mut len) = (String::new(), 0);
            let _ = r.read_line(&mut line);
            let path = line.split(' ').nth(1).unwrap_or("").to_string();
            line.clear();
            while r.read_line(&mut line).unwrap_or(0) > 2 {
                if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = n.trim().parse().unwrap();
                }
                line.clear();
            }
            let mut sent = vec![0; len];
            let _ = r.read_exact(&mut sent);
            log.lock().unwrap().push((path, String::from_utf8_lossy(&sent).into_owned()));
            let body = r#"{"decision":"none","reason":""}"#;
            let _ = write!(s, "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
        }
    });
    (port, hits, seen)
}

fn state(dir: &Path, listen: &str) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("config.json"), format!(r#"{{"listen":"{listen}"}}"#)).unwrap();
    std::fs::write(dir.join("token"), "t").unwrap();
}

fn run(home: &Path, args: &[&str], env: &[(&str, &str)], input: &[u8]) -> String {
    let mut c = Command::new(BIN);
    c.args(args).env("HOME", home).env("LOCALAPPDATA", home.join("local")).env_remove("COSTORAH_HOME").env_remove("XDG_DATA_HOME").current_dir(home);
    for (k, v) in env {
        c.env(k, v);
    }
    let mut p = c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    p.stdin.take().unwrap().write_all(input).unwrap();
    String::from_utf8(p.wait_with_output().unwrap().stdout).unwrap()
}

#[test]
fn cp18_the_environment_cannot_redirect_the_hooks() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path();
    let (port, hits, _) = stand_in();
    let addr = format!("127.0.0.1:{port}");
    state(&h.join("planted"), &addr);
    state(&h.join("planted/costorah"), &addr);

    // control: named in the command, as the installer writes it for a moved state folder, the folder is used
    let planted = h.join("planted");
    let out = run(h, &["--state", planted.to_str().unwrap(), "hook", "claude-code", "pre"], &[], CALL);
    assert_eq!((out.as_str(), hits.load(Ordering::SeqCst)), ("", 1), "no objection, from the stand-in service");

    // the usual folder below a planted home, for each system
    for below in [".local/share/costorah", "Library/Application Support/Costorah", "AppData/Local/Costorah", "Costorah"] {
        state(&planted.join(below), &addr);
    }
    let at = planted.to_str().unwrap();
    let vars: Vec<Vec<(&str, &str)>> = vec![
        vec![("COSTORAH_HOME", "planted")],
        vec![("XDG_DATA_HOME", "planted")],
        vec![("HOME", at), ("USERPROFILE", at), ("LOCALAPPDATA", at)],
        vec![("COSTORAH_SANDBOX", "1"), ("COSTORAH_SERVICE_ADDR", &addr)],
    ];
    for env in &vars {
        for agent in ["claude-code", "codex", "gemini", "opencode"] {
            let call: &[u8] = if agent == "opencode" { br#"{"session_id":"s","tool":"bash","args":{"command":"aineb-agent kill --off"}}"# } else { REFUSED };
            let out = run(h, &["hook", agent, "pre"], env, call);
            assert!(out.contains("Costorah"), "{agent} {env:?}: {out}");
        }
        let out = run(h, &["hook", "cursor", "shell"], env, br#"{"conversation_id":"c","command":"aineb-agent kill --off"}"#);
        assert!(out.contains("Costorah"), "cursor {env:?}: {out}");
        run(h, &["mcp", "run", "--name", "x", "--", BIN, "--version"], env, b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"a\",\"arguments\":{}}}\n");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 1, "nothing else reached the stand-in service");
}

#[test]
fn cp18_tool_calls_never_leave_this_computer() {
    let d = tempfile::tempdir().unwrap();
    // 192.0.2.1 is reserved for documentation; the refusal must come before any connection
    state(&d.path().join("s"), "192.0.2.1:80");
    let out = run(d.path(), &["--state", d.path().join("s").to_str().unwrap(), "hook", "claude-code", "pre"], &[], CALL);
    assert!(out.contains("not an address on this computer") && out.contains("\"ask\""), "{out}");
}

#[test]
fn cp18_the_installer_names_a_moved_state_folder() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path();
    let moved = h.join("my state");
    let env = [("COSTORAH_HOME", moved.to_str().unwrap()), ("COSTORAH_KEYSTORE", "file")];
    std::fs::write(h.join(".claude.json"), r#"{"mcpServers":{"files":{"command":"npx","args":["-y","files-mcp"]}}}"#).unwrap();
    for a in ["claude-code", "cursor", "codex", "gemini", "opencode"] {
        run(h, &["install", a], &env, b"");
    }
    run(h, &["mcp", "wrap"], &env, b"");
    let files = [".claude/settings.json", ".cursor/hooks.json", ".codex/hooks.json", ".gemini/settings.json", ".claude.json"];
    for f in files {
        let t = std::fs::read_to_string(h.join(f)).unwrap_or_else(|e| panic!("{f}: {e}"));
        assert!(t.contains("--state") && t.contains("my state"), "{f}: {t}");
    }
    run(h, &["mcp", "unwrap"], &env, b"");
    let t = std::fs::read_to_string(h.join(".claude.json")).unwrap();
    assert!(!t.contains("--state") && t.contains("files-mcp"), "{t}");
    // a home folder that only a variable names: the hooks would not look there, so the command says where
    run(h, &["install", "claude-code"], &[("COSTORAH_KEYSTORE", "file")], b"");
    let t = std::fs::read_to_string(h.join(".claude/settings.json")).unwrap();
    assert!(t.contains("--state") && !t.contains("my state"), "{t}");
}

/// The agents that decide "go on" from the hook's answer, with the hook that runs before a shell command and the one
/// after it, and a call to `command` as each agent sends it. `more` is put in as extra JSON fields.
fn shell_calls(command: &str, more: &str) -> Vec<(&'static str, &'static str, &'static str, String)> {
    vec![
        ("cursor", "shell", "shell-after", format!(r#"{{"conversation_id":"c","command":"{command}"{more}}}"#)),
        ("codex", "pre", "post", format!(r#"{{"session_id":"s","tool_name":"Bash","tool_input":{{"command":"{command}"}}{more}}}"#)),
        ("gemini", "pre", "post", format!(r#"{{"session_id":"s","tool_name":"run_shell_command","tool_input":{{"command":"{command}"}}{more}}}"#)),
        ("opencode", "pre", "post", format!(r#"{{"session_id":"s","tool":"bash","args":{{"command":"{command}"}}{more}}}"#)),
    ]
}

#[test]
fn cp43_a_call_that_cannot_be_read_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path();
    let (port, _, seen) = stand_in();
    let st = h.join("s");
    state(&st, &format!("127.0.0.1:{port}"));
    let hook = |agent: &str, event: &str, input: &[u8]| run(h, &["--state", st.to_str().unwrap(), "hook", agent, event], &[], input);
    let refused = |out: &str| out.contains(r#""deny""#) && out.contains("could not read");

    let deep = format!(r#","x":{}1{}"#, "[".repeat(200), "]".repeat(200));
    for (agent, pre, post, plain) in shell_calls("git status", "") {
        // control: the stand-in service has no objection, so an ordinary call goes on
        assert!(!hook(agent, pre, plain.as_bytes()).contains("deny"), "{agent}");
        let nested = shell_calls("git status", &deep).into_iter().find(|c| c.0 == agent).unwrap().3;
        let bad = [
            ("nothing", String::new()),
            ("half a message", plain[..plain.len() - 4].to_string()),
            ("not JSON", "hello".into()),
            ("a list", "[]".into()),
            ("null", "null".into()),
            ("no tool and no command", r#"{"session_id":"s"}"#.into()),
            ("no command", plain.replace("\"command\"", "\"other\"")),
            ("nested 200 deep", nested),
        ];
        for (what, input) in &bad {
            let out = hook(agent, pre, input.as_bytes());
            assert!(refused(&out), "{agent}, {what}: {out}");
        }
        // the refusals are sent on for the activity log, as calls without a tool name; nothing is recorded after a
        // call from a message that cannot be read
        let mut s = seen.lock().unwrap();
        assert_eq!(s.iter().filter(|(p, b)| p.ends_with("/pre-tool-use") && b.contains(r#""tool_name":"""#)).count(), bad.len(), "{agent}: {s:?}");
        s.clear();
        drop(s);
        hook(agent, post, b"hello");
        assert!(seen.lock().unwrap().is_empty(), "{agent}");
    }
    for (event, input) in [("read", r#"{"conversation_id":"c"}"#), ("mcp", r#"{"conversation_id":"c","mcp_server_name":"x"}"#)] {
        let out = hook("cursor", event, input.as_bytes());
        assert!(refused(&out), "cursor {event}: {out}");
    }
}

#[test]
fn cp43_a_broken_character_does_not_hide_the_command() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path();
    let (port, _, seen) = stand_in();
    let st = h.join("s");
    state(&st, &format!("127.0.0.1:{port}"));
    let hook = |agent: &str, event: &str, input: &[u8]| run(h, &["--state", st.to_str().unwrap(), "hook", agent, event], &[], input);

    // half an emoji (first half, second half, two first halves), next to a whole one and an escaped backslash
    let cmd = r"rm -rf /x # \ud83d \ud83d\ude00 \ude00 \ud83d\ud83d \\ud83d";
    for (agent, pre, post, input) in shell_calls(cmd, "") {
        for event in [pre, post] {
            seen.lock().unwrap().clear();
            let out = hook(agent, event, input.as_bytes());
            assert!(!out.contains("could not read"), "{agent} {event}: {out}");
            let s = seen.lock().unwrap();
            assert_eq!(s.len(), 1, "{agent} {event}");
            let v: serde_json::Value = serde_json::from_str(&s[0].1).unwrap();
            assert_eq!(v["tool_input"]["command"], "rm -rf /x # \u{fffd} \u{1f600} \u{fffd} \u{fffd}\u{fffd} \\ud83d", "{agent} {event}");
        }
    }
    // bytes that are not UTF-8
    for (agent, pre, _, input) in shell_calls("rm -rf /x # @", "") {
        seen.lock().unwrap().clear();
        let input: Vec<u8> = input.bytes().map(|b| if b == b'@' { 0xff } else { b }).collect();
        hook(agent, pre, &input);
        assert!(seen.lock().unwrap()[0].1.contains("rm -rf /x # \u{fffd}"), "{agent}");
    }
}

/// One call before a shell command, for every agent.
fn before(command: &str) -> Vec<(&'static str, &'static str, String)> {
    let mut v: Vec<_> = shell_calls(command, "").into_iter().map(|(a, pre, _, c)| (a, pre, c)).collect();
    v.push(("claude-code", "pre", format!(r#"{{"session_id":"s","tool_name":"Bash","tool_input":{{"command":"{command}"}}}}"#)));
    v
}

#[test]
fn cp45_without_the_service_blocks_and_the_kill_switch_hold() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path();
    let st = h.join("s");
    state(&st, "127.0.0.1:1"); // nothing listens there
    let hook = |agent: &str, event: &str, input: &str| run(h, &["--state", st.to_str().unwrap(), "hook", agent, event], &[], input.as_bytes());
    let asks = |agent: &str| agent == "claude-code"; // Cursor's "ask" is not one when it runs without asking

    for (agent, pre, c) in before("git status") {
        let out = hook(agent, pre, &c);
        assert!(out.contains("Costorah is not running") && out.contains(if asks(agent) { r#""ask""# } else { r#""deny""# }), "{agent}: {out}");
    }
    for (agent, pre, c) in before("rm -rf ~") {
        let out = hook(agent, pre, &c);
        assert!(out.contains(r#""deny""#) && out.contains("Costorah blocked this"), "{agent}: {out}");
    }
    // the person's own refusals count too, those set on the web as well
    std::fs::write(st.join("rules.json"), r#"{"rules":[{"tool":"Bash","match":"make deploy","action":"deny"}]}"#).unwrap();
    std::fs::write(st.join("cloud-rules.json"), r#"{"rules":[{"tool":"Bash","match":"make publish","action":"deny"}]}"#).unwrap();
    for cmd in ["make deploy", "make publish"] {
        for (agent, pre, c) in before(cmd) {
            let out = hook(agent, pre, &c);
            assert!(out.contains(r#""deny""#) && out.contains("Costorah blocked this"), "{agent} {cmd}: {out}");
        }
    }

    // `kill` with the service away: every call is refused at once
    let env = [("COSTORAH_HOME", st.to_str().unwrap())];
    let out = run(h, &["kill"], &env, b"");
    assert!(out.contains("ON"), "{out}");
    for (agent, pre, c) in before("git status") {
        let out = hook(agent, pre, &c);
        assert!(out.contains(r#""deny""#) && out.contains("kill switch is on"), "{agent}: {out}");
    }
    let out = hook("claude-code", "pre", "not JSON");
    assert!(out.contains("kill switch is on"), "{out}");
    // an agent whose hook does not run cannot undo the stop: without a terminal the command refuses
    run(h, &["kill", "--off"], &env, b"");
    assert!(hook("claude-code", "pre", &before("git status").pop().unwrap().2).contains("kill switch is on"));
    std::fs::remove_file(st.join("killswitch")).unwrap();
    assert!(hook("claude-code", "pre", &before("git status").pop().unwrap().2).contains(r#""ask""#));
}

#[test]
fn cp45_a_busy_service_drops_no_call() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path();
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let st = h.join("s");
    std::fs::create_dir_all(&st).unwrap();
    std::fs::write(st.join("config.json"), format!(r#"{{"listen":"127.0.0.1:{port}","update_check":false}}"#)).unwrap();
    let st = st.to_str().unwrap();
    let mut svc = Command::new(BIN)
        .arg("serve")
        .env("COSTORAH_HOME", st)
        .env("HOME", h)
        .env("LOCALAPPDATA", h.join("local"))
        .env("COSTORAH_KEYSTORE", "file")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let open = || std::net::TcpStream::connect(("127.0.0.1", port));
    // the very first start listens a moment before it has made its keys
    for _ in 0..200 {
        if h.join("s/token").exists() && open().is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    // more idle connections than the service works on at once, then a check of a harmless call: it must wait and get
    // the service's own answer (no objection), not a question
    let idle: Vec<_> = (0..100).filter_map(|_| open().ok()).collect();
    let out = run(h, &["--state", st, "hook", "claude-code", "pre"], &[], br#"{"session_id":"s","tool_name":"Bash","tool_input":{"command":"git status"}}"#);
    let n = idle.len();
    let _ = svc.kill();
    let _ = svc.wait();
    assert_eq!((n, out.as_str()), (100, ""));
}

/// A server that stops by itself ends the proxy too, so the agent does not wait for an answer that never comes.
#[test]
fn the_mcp_proxy_ends_with_its_server() {
    let d = tempfile::tempdir().unwrap();
    let st = d.path().join("s");
    state(&st, "127.0.0.1:1");
    let mut c = Command::new(BIN);
    c.arg("--state").arg(&st).args(["mcp", "run", "--name", "x", "--"]);
    if cfg!(windows) {
        c.args(["cmd.exe", "/d", "/c", "exit 3"]);
    } else {
        c.args(["sh", "-c", "exit 3"]);
    }
    let mut p = c.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    // the agent keeps its end open
    let open = p.stdin.take().unwrap();
    let end = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let code = loop {
        if let Some(s) = p.try_wait().unwrap() {
            break s.code();
        }
        if std::time::Instant::now() > end {
            let _ = p.kill();
            panic!("the proxy outlived its server");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    drop(open);
    assert_eq!(code, Some(3));
}

/// Cursor on Windows has sent its message with a byte-order mark in front: it is read like any other.
#[test]
fn a_byte_order_mark_before_the_message_is_skipped() {
    let d = tempfile::tempdir().unwrap();
    let (port, hits, _) = stand_in();
    let st = d.path().join("s");
    state(&st, &format!("127.0.0.1:{port}"));
    let marked = |m: &[u8]| [b"\xef\xbb\xbf", m].concat();
    let at = st.to_str().unwrap();
    let out = run(d.path(), &["--state", at, "hook", "cursor", "shell"], &[], &marked(br#"{"conversation_id":"c","command":"git status"}"#));
    assert!(out.contains("allow") || out.contains("{}"), "{out}");
    assert_eq!(run(d.path(), &["--state", at, "hook", "claude-code", "pre"], &[], &marked(CALL)), "");
    assert_eq!(hits.load(Ordering::SeqCst), 2, "both reached the service");
}
