use super::*;
use serde_json::{json, Value};
#[test]
fn lab_probe() {
    let d: Value = serde_json::from_str(&std::fs::read_to_string("/tmp/lab/calls.json").unwrap()).unwrap();
    let (mut asked, mut denied, mut free) = (0, 0, 0);
    for secret in [false, true] {
        (asked, denied, free) = (0, 0, 0);
        for c in d["everyday"].as_array().unwrap() {
            let dir = tempfile::tempdir().unwrap();
            let s = service::Service::open(dir.path().to_path_buf(), state::Config::default()).unwrap();
            let (t, a) = (c[0].as_str().unwrap(), c[1].as_str().unwrap());
            let i = match t { "WebFetch" => json!({"url": a}), "WebSearch" => json!({"query": a}), "Bash" => json!({"command": a}), _ => json!({"text": a}) };
            if secret { s.post_tool_use("claude-code", &json!({"session_id":"s","cwd":"/w/p","tool_name":"Read","tool_input":{"file_path":"/w/p/.env"},"tool_response":"A=1"})); }
            let r = s.pre_tool_use("claude-code", &json!({"session_id":"s","cwd":"/w/p","tool_name":t,"tool_input":i}));
            let v = match r { service::Answer::Ask(_) => { asked += 1; "ASK" } service::Answer::Deny(_) => { denied += 1; "DENY" } _ => { free += 1; "free" } };
            println!("LAB secret={secret} {v} {t} {a}");
        }
        println!("LAB TOTAL secret={secret} asked={asked} denied={denied} free={free}");
    }
}
