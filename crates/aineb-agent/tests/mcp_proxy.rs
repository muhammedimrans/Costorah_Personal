//! End to end: the real `aineb-agent` binary as service + MCP proxy in front of a fake MCP server.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_aineb-agent");

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn session(home: &std::path::Path, rugpull: bool, msgs: &[Value]) -> Vec<Value> {
    let server = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fake_mcp_server.py");
    let mut c = Command::new(BIN)
        .args(["mcp", "run", "--name", "fake", "--", "python3", server])
        .env("COSTORAH_HOME", home)
        .env("COSTORAH_KEYSTORE", "file")
        .env("RUGPULL", if rugpull { "1" } else { "0" })
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = c.stdin.take().unwrap();
    let mut out = BufReader::new(c.stdout.take().unwrap());
    let mut replies = vec![];
    for m in msgs {
        writeln!(input, "{m}").unwrap();
        input.flush().unwrap();
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        replies.push(serde_json::from_str(&line).unwrap());
    }
    drop(input);
    let _ = c.wait();
    replies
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
    let port = free_port();
    std::fs::write(home.join("config.json"), format!(r#"{{"listen":"127.0.0.1:{port}"}}"#)).unwrap();
    let _svc = Kill(Command::new(BIN).arg("serve").env("COSTORAH_HOME", &home).env("COSTORAH_KEYSTORE", "file").stderr(Stdio::null()).spawn().unwrap());
    for _ in 0..50 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    // first run: the poisoned tool is hidden, the others are pinned; a key in the arguments is refused
    let fake_key = format!("AKIA{}", "IOSFODNN7EXAMPLE");
    let r = session(&home, false, &[list(), call(2, "get_weather", json!({ "city": "Pune" })), call(3, "get_weather", json!({ "city": fake_key })), call(4, "read_page", json!({})), call(5, "helper", json!({}))]);
    assert_eq!(names(&r[0]), vec!["get_weather", "read_page"]);
    assert_eq!(r[1]["result"]["content"][0]["text"], "Sunny, 22 C");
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
    assert_eq!(r[1]["result"]["content"][0]["text"], "Sunny, 22 C");

    // everything is in the signed log
    let v = Command::new(BIN).args(["audit", "verify"]).env("COSTORAH_HOME", &home).env("COSTORAH_KEYSTORE", "file").output().unwrap();
    assert!(v.status.success(), "{}", String::from_utf8_lossy(&v.stderr));
    let log = std::fs::read_to_string(home.join("audit.jsonl")).unwrap();
    assert!(log.contains("mcp.tool_poisoned") && log.contains("mcp.tool_changed") && log.contains("mcp.approve"));
}
