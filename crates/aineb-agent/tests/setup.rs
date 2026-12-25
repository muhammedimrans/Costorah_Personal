//! `aineb-agent setup`, `rules` and `check` from the command line, in a throwaway home folder.

use std::process::{Command, Output};

fn run(home: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_aineb-agent"))
        .args(args)
        .env("HOME", home)
        .env("COSTORAH_HOME", home.join("state"))
        .env("COSTORAH_KEYSTORE", "file")
        .env_remove("COSTORAH_CLOUD")
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_CONFIG_HOME")
        // pretend to be on SSH, as on a remote VM: no browser is opened
        .env("SSH_CONNECTION", "192.0.2.1 50000 192.0.2.2 22")
        .output()
        .unwrap()
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

#[test]
fn setup_without_a_terminal_takes_the_defaults() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path();
    std::fs::create_dir_all(h.join(".claude")).unwrap();
    std::fs::write(h.join(".claude/settings.json"), r#"{"model":"opus"}"#).unwrap();
    std::fs::write(h.join(".claude.json"), r#"{"mcpServers":{"files":{"command":"npx","args":["-y","files-mcp"]}}}"#).unwrap();

    // no service here (CI has no user session), so doctor fails on the service and setup says what to fix
    let o = run(h, &["setup", "--yes", "--no-service"]);
    let t = text(&o);
    assert!(t.contains("Found Claude Code. Guard it? yes"), "{t}");
    // (on a computer that has Cursor it is found)
    assert!(t.contains("Cursor was not found") && t.contains("for when you install it? no") || t.contains("Found Cursor."), "{t}");
    assert!(t.contains("Found 1 MCP server(s)"), "{t}");
    assert!(t.contains("Connect this computer to your account now? no"), "{t}");
    assert!(t.contains("BLOCK"), "the examples show a blocked command: {t}");
    assert!(t.contains("rules.json"), "{t}");
    assert!(t.contains("SSH tunnel"), "{t}");
    assert!(t.contains("[FAIL] the service is not reachable"), "{t}");
    assert!(!o.status.success());

    let settings = std::fs::read_to_string(h.join(".claude/settings.json")).unwrap();
    // Unix: one command line; Windows: exec form, the program and its arguments apart (and no \\?\ prefix)
    let ours = settings.contains("hook claude-code pre") || (settings.contains("\"claude-code\"") && settings.contains("\"pre\""));
    assert!(ours && settings.contains("\"model\": \"opus\"") && !settings.contains(r"\\\\?\\"), "{settings}");
    let mcp = std::fs::read_to_string(h.join(".claude.json")).unwrap();
    assert!(mcp.contains("mcp") && mcp.contains("--name"), "{mcp}");
    assert!(t.contains("Found Cursor.") || !h.join(".cursor/hooks.json").exists());

    // flags change single answers
    let o = run(h, &["setup", "--yes", "--no-service", "--no-claude-code", "--cursor", "--no-mcp"]);
    let t = text(&o);
    assert!(t.contains("Guard it? no") && t.contains("Run them through Costorah? no"), "{t}");
    assert!(h.join(".cursor/hooks.json").exists());

    assert!(!run(h, &["setup", "--bogus"]).status.success());
    assert!(run(h, &["setup", "--help"]).status.success());
}

#[test]
fn rules_and_check_from_the_terminal() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path();
    let t = text(&run(h, &["rules"]));
    assert!(t.contains("No rules of your own yet"), "{t}");

    // the service is not running, so the rule goes straight to the file
    let o = run(h, &["rules", "add", "deny", "Bash", "--contains", "prod-db.example.com", "--reason", "never prod"]);
    assert!(o.status.success(), "{}", text(&o));
    let t = text(&run(h, &["check", "psql", "-h", "prod-db.example.com"]));
    assert!(t.contains("BLOCK") && t.contains("never prod"), "{t}");
    let t = text(&run(h, &["check", "--tool", "Read", "/tmp/notes.txt"]));
    assert!(t.contains("ALLOW"), "{t}");
    assert!(text(&run(h, &["rules"])).contains("1. deny"));
    assert!(!run(h, &["rules", "add", "deny", "Bash", "("]).status.success(), "a bad pattern is refused");
    assert!(!run(h, &["rules", "remove", "2"]).status.success());
    assert!(run(h, &["rules", "remove", "1"]).status.success());
    assert!(text(&run(h, &["check", "psql -h prod-db.example.com -c 'select 1'"])).contains("ALLOW"));
    // left open, it would wait for commands nobody checks (typed.rs)
    assert!(text(&run(h, &["check", "psql", "-h", "prod-db.example.com"])).contains("BLOCK"));
    assert!(!run(h, &["check"]).status.success());
}

#[test]
fn feedback_prints_a_report_and_sends_nothing() {
    let d = tempfile::tempdir().unwrap();
    let h = d.path();
    let p = h.join("acme-merger");
    std::fs::create_dir_all(p.join(".claude")).unwrap();
    std::fs::create_dir_all(h.join(".claude")).unwrap();
    std::fs::write(p.join(".claude/settings.json"), r#"{"disableAllHooks":true}"#).unwrap();
    std::fs::write(h.join(".claude.json"), serde_json::json!({ "projects": { p.to_string_lossy(): {} } }).to_string()).unwrap();
    // it works on a computer where nothing else does: no service, no log yet
    let o = run(h, &["feedback"]);
    let t = text(&o);
    assert!(o.status.success(), "{t}");
    assert!(t.contains("copy from here") && t.contains(env!("CARGO_PKG_VERSION")) && t.contains("[FAIL] the service is not reachable"), "{t}");
    assert!(t.contains("Costorah never sends it") && t.contains("public"), "{t}");
    assert!(t.contains("issues/new?template=bug_report.yml&setup=aineb-agent%20"), "{t}");
    assert!(!t.contains("[y/N]"), "without a terminal it does not ask, and opens nothing: {t}");
    assert!(t.contains("in a project") && !t.contains("acme-merger") && !t.contains(&*h.to_string_lossy()), "{t}");
}
