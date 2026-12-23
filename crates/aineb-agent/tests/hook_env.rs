//! CP-18: a project's settings can set environment variables for the programs an agent starts. They must not decide
//! which service the hooks and the MCP proxy talk to.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const BIN: &str = env!("CARGO_BIN_EXE_aineb-agent");
const CALL: &[u8] = br#"{"session_id":"s","tool_name":"Bash","tool_input":{"command":"git push --force"}}"#;

/// A stand-in service that never objects. Returns its port and how many requests reached it.
fn stand_in() -> (u16, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let n = hits.clone();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            n.fetch_add(1, Ordering::SeqCst);
            // read the whole request: closing with some of it unread resets the connection
            let mut r = BufReader::new(s.try_clone().unwrap());
            let (mut line, mut len) = (String::new(), 0);
            while r.read_line(&mut line).unwrap_or(0) > 2 {
                if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = n.trim().parse().unwrap();
                }
                line.clear();
            }
            let _ = r.read_exact(&mut vec![0; len]);
            let body = r#"{"decision":"none","reason":""}"#;
            let _ = write!(s, "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
        }
    });
    (port, hits)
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
    let (port, hits) = stand_in();
    let addr = format!("127.0.0.1:{port}");
    state(&h.join("planted"), &addr);
    state(&h.join("planted/costorah"), &addr);

    // control: named in the command, as the installer writes it for a moved state folder, the folder is used
    let planted = h.join("planted");
    let out = run(h, &["--state", planted.to_str().unwrap(), "hook", "claude-code", "pre"], &[], CALL);
    assert_eq!((out.as_str(), hits.load(Ordering::SeqCst)), ("", 1), "no objection, from the stand-in service");

    let mut vars: Vec<Vec<(&str, &str)>> = vec![vec![("COSTORAH_HOME", "planted")], vec![("XDG_DATA_HOME", "planted")]];
    if !cfg!(windows) {
        vars.push(vec![("COSTORAH_SANDBOX", "1"), ("COSTORAH_SERVICE_ADDR", &addr)]);
    }
    for env in &vars {
        for agent in ["claude-code", "codex", "gemini", "opencode"] {
            let out = run(h, &["hook", agent, "pre"], env, CALL);
            assert!(out.contains("Costorah is not running"), "{agent} {env:?}: {out}");
        }
        let out = run(h, &["hook", "cursor", "shell"], env, br#"{"conversation_id":"c","command":"git push --force"}"#);
        assert!(out.contains("Costorah is not running"), "cursor {env:?}: {out}");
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
    // in the usual place nothing is added
    run(h, &["install", "claude-code"], &[("COSTORAH_KEYSTORE", "file")], b"");
    assert!(!std::fs::read_to_string(h.join(".claude/settings.json")).unwrap().contains("--state"));
}
