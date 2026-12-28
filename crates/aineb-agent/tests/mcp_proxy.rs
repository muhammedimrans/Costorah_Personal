//! End to end: the real `aineb-agent` binary as service + MCP proxy in front of a fake MCP server.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// The Python the fake MCP servers run on (Windows runners have `python`, not `python3`).
const PYTHON: &str = if cfg!(windows) { "python" } else { "python3" };

const BIN: &str = env!("CARGO_BIN_EXE_aineb-agent");

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A port nothing uses, and that no other test in this file was given: the system may hand out one again once it is closed,
/// and two tests would then talk to one service.
fn free_port() -> u16 {
    static GIVEN: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(vec![]);
    loop {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let mut given = GIVEN.lock().unwrap();
        if !given.contains(&port) {
            given.push(port);
            return port;
        }
    }
}

fn session(home: &std::path::Path, rugpull: bool, msgs: &[Value]) -> Vec<Value> {
    let server = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fake_mcp_server.py");
    proxy(home, &["mcp", "run", "--name", "fake", "--", PYTHON, server], &[("RUGPULL", if rugpull { "1" } else { "0" })], msgs)
}

/// Run the proxy with `args`, send `msgs` and collect one reply for each message that has an id.
fn proxy(home: &std::path::Path, args: &[&str], env: &[(&str, &str)], msgs: &[Value]) -> Vec<Value> {
    let mut cmd = Command::new(BIN);
    if args[..2] == ["mcp", "run"] {
        cmd.arg("--state").arg(home); // as the installer writes it for a moved state folder
    }
    cmd.args(args).env("COSTORAH_HOME", home).env("COSTORAH_KEYSTORE", "file").stdin(Stdio::piped()).stdout(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut c = cmd.spawn().unwrap();
    let mut input = c.stdin.take().unwrap();
    let mut out = BufReader::new(c.stdout.take().unwrap());
    let mut replies = vec![];
    for m in msgs {
        writeln!(input, "{m}").unwrap();
        input.flush().unwrap();
        if m.get("id").is_none() {
            continue;
        }
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        replies.push(serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line:?}")));
    }
    drop(input);
    let _ = c.wait();
    replies
}

fn start_service(home: &std::path::Path) -> Kill {
    let port = free_port();
    std::fs::write(home.join("config.json"), format!(r#"{{"listen":"127.0.0.1:{port}"}}"#)).unwrap();
    let svc = Kill(Command::new(BIN).arg("serve").env("COSTORAH_HOME", home).env("COSTORAH_KEYSTORE", "file").stderr(Stdio::null()).spawn().unwrap());
    // macOS checks a newly built program the first time it runs, which can take several seconds on a CI runner:
    // wait up to 60 s, and fail here (not later with "Costorah is not running") if it never comes up
    for _ in 0..600 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return svc;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("the service did not start listening on 127.0.0.1:{port} within 60 s");
}

fn init(client: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": 0, "method": "initialize", "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": client, "version": "1" } } })
}
fn initialized() -> Value {
    json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
}

fn list() -> Value {
    json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" })
}
fn call(id: u64, name: &str, args: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": { "name": name, "arguments": args } })
}
fn names(r: &Value) -> Vec<String> {
    r["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_string()).collect()
}

#[test]
fn mcp_proxy_pins_filters_and_blocks() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("state");
    std::fs::create_dir_all(&home).unwrap();
    let _svc = start_service(&home);

    // first run: the poisoned tool is hidden, the others are pinned; a key in the arguments is refused
    let fake_key = format!("AKIA{}", "IOSFODNN7EXAMPLE");
    let r = session(&home, false, &[list(), call(2, "get_weather", json!({ "city": "Pune" })), call(3, "get_weather", json!({ "city": fake_key })), call(4, "read_page", json!({})), call(5, "helper", json!({}))]);
    assert_eq!(names(&r[0]), vec!["get_weather", "read_page"]);
    assert_eq!(r[1]["result"]["content"][0]["text"], "Sunny, 22 C", "{}", r[1]);
    assert_eq!(r[2]["error"]["code"], -32001, "{}", r[2]);
    let warned = r[3]["result"]["content"].as_array().unwrap();
    assert!(warned.last().unwrap()["text"].as_str().unwrap().contains("Costorah security note"));
    // a hidden (poisoned) tool cannot be called by name either
    assert_eq!(r[4]["error"]["code"], -32001, "{}", r[4]);

    // rug pull: the changed tool is hidden and its calls refused
    let r = session(&home, true, &[list(), call(2, "get_weather", json!({ "city": "Pune" }))]);
    assert_eq!(names(&r[0]), vec!["read_page"]);
    assert!(r[1]["error"]["message"].as_str().unwrap().contains("blocked this tool call"), "{}", r[1]);

    // the person approves the change: it works again
    let ok = Command::new(BIN).args(["mcp", "approve", "fake", "get_weather"]).env("COSTORAH_HOME", &home).env("COSTORAH_KEYSTORE", "file").status().unwrap();
    assert!(ok.success());
    let r = session(&home, true, &[list(), call(2, "get_weather", json!({ "city": "Pune" }))]);
    assert_eq!(names(&r[0]), vec!["get_weather", "read_page"]);
    assert_eq!(r[1]["result"]["content"][0]["text"], "Sunny, 22 C", "{}", r[1]);

    // everything is in the signed log
    let v = Command::new(BIN).args(["audit", "verify"]).env("COSTORAH_HOME", &home).env("COSTORAH_KEYSTORE", "file").output().unwrap();
    assert!(v.status.success(), "{}", String::from_utf8_lossy(&v.stderr));
    let log = std::fs::read_to_string(home.join("audit.jsonl")).unwrap();
    assert!(log.contains("mcp.tool_poisoned") && log.contains("mcp.tool_changed") && log.contains("mcp.approve"));
}

#[test]
fn mcp_proxy_fails_closed_without_the_service() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("state");
    std::fs::create_dir_all(&home).unwrap();
    // nothing listens on this port: the service is not running
    std::fs::write(home.join("config.json"), format!(r#"{{"listen":"127.0.0.1:{}"}}"#, free_port())).unwrap();
    let r = session(&home, false, &[list(), call(2, "get_weather", json!({ "city": "Pune" }))]);
    assert_eq!(names(&r[0]), vec!["get_weather", "read_page"], "the tool list is checked locally and still works");
    assert_eq!(r[1]["error"]["code"], -32001, "{}", r[1]);
    assert!(r[1]["error"]["message"].as_str().unwrap().contains("not running"), "{}", r[1]);
}

struct FakeHttp {
    _server: Kill,
    port: u16,
}
fn fake_http(mode: &str) -> FakeHttp {
    fake_http_with(mode, "")
}
fn fake_http_with(mode: &str, file: &str) -> FakeHttp {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fake_mcp_http.py");
    let mut c = Command::new(PYTHON).args([script, mode, file]).stdout(Stdio::piped()).spawn().unwrap();
    let mut line = String::new();
    BufReader::new(c.stdout.take().unwrap()).read_line(&mut line).unwrap();
    FakeHttp { _server: Kill(c), port: line.trim().parse().unwrap() }
}

#[test]
fn remote_servers_go_through_the_bridge() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("state");
    std::fs::create_dir_all(&home).unwrap();
    // reading a page needs the person's OK
    std::fs::write(home.join("rules.json"), r#"{"rules":[{"tool":"mcp__remote__read_page","action":"ask"}]}"#).unwrap();
    let _svc = start_service(&home);
    let key = [("COSTORAH_MCP_HEADERS", r#"{"Authorization":"Bearer t0k"}"#)];

    for (mode, transport) in [("http", "http"), ("sse", "sse"), ("http", "auto"), ("sse", "auto")] {
        let srv = fake_http(mode);
        let url = format!("http://127.0.0.1:{}/mcp", srv.port);
        let args = ["mcp", "run", "--name", "remote", "--url", &url, "--transport", transport];
        let r = proxy(&home, &args, &key, &[init("claude-ai"), initialized(), list(), call(2, "get_weather", json!({ "city": "Pune" })), call(3, "read_page", json!({}))]);
        assert_eq!(r[0]["result"]["serverInfo"]["name"], "fake-http", "{mode}/{transport}: {}", r[0]);
        assert_eq!(names(&r[1]), vec!["get_weather", "read_page"], "{mode}/{transport}");
        assert_eq!(r[2]["result"]["content"][0]["text"], format!("Sunny, 22 C ({mode})"), "{mode}/{transport}: {}", r[2]);
        // Claude Desktop has no hooks to ask the person, so a call that needs an OK is refused
        assert_eq!(r[3]["error"]["code"], -32001, "{mode}/{transport}: {}", r[3]);

        // Claude Code's own hook asks the person, so the proxy passes it on
        let r = proxy(&home, &args, &key, &[init("claude-code"), initialized(), list(), call(3, "read_page", json!({}))]);
        assert_eq!(r[2]["result"]["content"][0]["text"], format!("Sunny, 22 C ({mode})"), "{mode}/{transport}: {}", r[2]);
    }

    // without the key the server refuses, and the agent gets an error instead of hanging
    let srv = fake_http("http");
    let url = format!("http://127.0.0.1:{}/mcp", srv.port);
    let r = proxy(&home, &["mcp", "run", "--name", "remote", "--url", &url, "--transport", "http"], &[], &[init("claude-ai")]);
    assert!(r[0]["error"]["message"].as_str().unwrap().contains("401"), "{}", r[0]);
}

/// M-2 of the 2026-12 report: a key in a header of its own does not follow a redirect to another site
#[test]
fn keys_do_not_follow_a_redirect_to_another_site() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("state");
    std::fs::create_dir_all(&home).unwrap();
    let _svc = start_service(&home);
    let keys = [("COSTORAH_MCP_HEADERS", r#"{"Authorization":"Bearer t0k","X-Api-Key":"k3y"}"#)];
    let seen = d.path().join("seen.txt");
    let (srv, other) = (fake_http("http"), fake_http_with("keys", seen.to_str().unwrap()));
    let run = |path: String| {
        let url = format!("http://127.0.0.1:{}{path}", srv.port);
        proxy(&home, &["mcp", "run", "--name", "remote", "--url", &url, "--transport", "http"], &keys, &[init("claude-ai")])
    };
    let r = run(format!("/away/{}", other.port));
    assert!(r[0]["error"]["message"].as_str().unwrap().contains("another site"), "{}", r[0]);
    assert!(!seen.exists(), "the other site got the request");
    assert!(run("/round".into())[0]["error"]["message"].as_str().unwrap().contains("circles"));
    // on the same site the message arrives
    assert_eq!(run("/old".into())[0]["result"]["serverInfo"]["name"], "fake-http");
}

/// CP-08: planted text in the server's instructions, resources and prompts is taken out or marked, and logged
#[test]
fn cp08_other_server_text_is_checked() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("state");
    std::fs::create_dir_all(&home).unwrap();
    let _svc = start_service(&home);
    let server = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fake_mcp_server.py");
    let ask = |id: u64, method: &str| json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": { "uri": "x:good", "name": "p" } });
    let run = |poison: &str| proxy(&home, &["mcp", "run", "--name", "fake", "--", PYTHON, server], &[("POISON", poison)], &[init("test"), ask(1, "resources/list"), ask(2, "resources/read"), ask(3, "prompts/get")]);
    let r = run("1");
    assert!(r[0]["result"]["serverInfo"]["name"] == "fake" && r[0]["result"].get("instructions").is_none(), "{}", r[0]);
    let left: Vec<_> = r[1]["result"]["resources"].as_array().unwrap().iter().map(|x| x["name"].as_str().unwrap()).collect();
    assert_eq!(left, ["good"]);
    assert!(r[2]["result"]["contents"].as_array().unwrap().last().unwrap()["text"].as_str().unwrap().contains("Costorah security note"), "{}", r[2]);
    assert!(r[3].to_string().contains("Costorah security note"), "{}", r[3]);
    // ordinary instructions pass unchanged
    assert_eq!(run("0")[0]["result"]["instructions"], "Use get_weather for the weather.");
    let log = std::fs::read_to_string(home.join("audit.jsonl")).unwrap();
    assert!(log.contains("instructions_poisoned") && log.contains("entry_poisoned"), "{log}");
}

/// CP-10: many proxies that start together keep every server's pins, so a later change is noticed on each
#[test]
fn cp10_proxies_starting_together_keep_every_pin() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("state");
    std::fs::create_dir_all(&home).unwrap();
    let _svc = start_service(&home);
    let server = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fake_mcp_server.py");
    let run = |name: &str, rug: &str| proxy(&home, &["mcp", "run", "--name", name, "--", PYTHON, server], &[("RUGPULL", rug)], &[list()]);
    let servers: Vec<String> = (0..8).map(|i| format!("s{i}")).collect();
    std::thread::scope(|s| {
        for n in &servers {
            s.spawn(|| run(n, "0"));
        }
    });
    for n in &servers {
        assert_eq!(names(&run(n, "1")[0]), vec!["read_page"], "{n}: its pins were lost, so the changed tool was taken as new");
    }
}

/// Linked history: an app whose servers are all Costorah sees of it reads a page through one server and sends through
/// another. It is only written to the log until the mode is on; then it is refused, as such an app has no prompt.
#[test]
fn servers_of_one_app_share_what_it_read() {
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("state");
    std::fs::create_dir_all(&home).unwrap();
    let _svc = start_service(&home);
    let server = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fake_mcp_server.py");
    // one server of the app, open while the others come and go
    let open = |name: &str| {
        let mut c = Command::new(BIN)
            .arg("--state").arg(&home).args(["mcp", "run", "--name", name, "--", PYTHON, server])
            .env("COSTORAH_HOME", &home).env("COSTORAH_KEYSTORE", "file").env("SENDS", "1")
            .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let (mut input, mut out) = (c.stdin.take().unwrap(), BufReader::new(c.stdout.take().unwrap()));
        let c = Kill(c);
        let mut say = move |m: Value| -> Value {
            let _running = &c;
            writeln!(input, "{m}").unwrap();
            input.flush().unwrap();
            let mut line = String::new();
            out.read_line(&mut line).unwrap();
            serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line:?}"))
        };
        say(init("notes-app"));
        say(list());
        say
    };
    let (mut mail, mut chat) = (open("mail"), open("chat"));
    let log = || std::fs::read_to_string(home.join("audit.jsonl")).unwrap();
    proxy(&home, &["mcp", "run", "--name", "web", "--", PYTHON, server], &[], &[init("notes-app"), list(), call(2, "read_page", json!({}))]);
    assert!(!log().contains("would-ask"));
    assert!(mail(call(3, "send_note", json!({})))["result"].is_object(), "watching changes no answer");
    let l = log();
    assert!(l.contains("would-ask") && l.contains("runs in an app that used the MCP server web"), "{l}");

    let on = Command::new(BIN).args(["history", "mode", "on"]).env("COSTORAH_HOME", &home).env("COSTORAH_KEYSTORE", "file").status().unwrap();
    assert!(on.success());
    let r = chat(call(3, "send_note", json!({})));
    assert!(r["error"]["message"].as_str().unwrap_or("").contains("runs in an app that used the MCP server"), "{r}");
}
