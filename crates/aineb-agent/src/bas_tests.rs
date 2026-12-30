//! Breach and attack simulation: a real cloud on a local port, a real device login, and the service deciding.
//! Each test prints "BAS|<id>|BLOCKED|<what saw it>" and fails if the attack got through. Found in the security
//! audit of 2026-12-16; the report is kept outside the repository.

use super::*;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

fn report(id: &str, blocked: bool, note: &str) {
    println!("BAS|{id}|{}|{note}", if blocked { "BLOCKED" } else { "NOT BLOCKED" });
    assert!(blocked, "attack got through: {id}: {note}");
}

struct Cloud {
    _rt: tokio::runtime::Runtime,
    st: Arc<costorah_cloud::AppState>,
    dir: tempfile::TempDir,
}

/// A cloud on 127.0.0.1 and this laptop enrolled to it, as `aineb-agent login` does it.
fn enrolled() -> Cloud {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let origin = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let cfg = costorah_cloud::Config { origin: url::Url::parse(&origin).unwrap(), db_path: ":memory:".into(), key_path: None, mail_from: "t <t@localhost>".into(), new_key: false };
    let st = Arc::new(costorah_cloud::AppState::new(cfg, costorah_cloud::mail::Mailer::memory()).unwrap());
    let app = costorah_cloud::router(st.clone());
    rt.spawn(async move { axum::serve(listener, app).await.unwrap() });
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().to_path_buf();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let server = origin.clone();
    let t = std::thread::spawn(move || {
        let o = cloud::LoginOptions { server: &server, name: "bas laptop", server_key: None, open_browser: false, max_wait: Duration::from_secs(60) };
        cloud::login(&dir, &o, &mut |l| {
            let _ = tx.send(l.to_string());
        })
    });
    let line = rx.recv_timeout(Duration::from_secs(30)).unwrap();
    st.approve_device_for_test(line.rsplit(' ').next().unwrap(), "khan@example.com").unwrap();
    t.join().unwrap().unwrap();
    Cloud { _rt: rt, st, dir: d }
}

fn pre(s: &service::Service, sid: &str, tool: &str, input: Value) -> service::Answer {
    s.pre_tool_use("claude-code", &json!({ "session_id": sid, "tool_name": tool, "tool_input": input }))
}

/// A1: a web rule with action "allow" (saved by a stolen session or a breached cloud) lowers a built-in "ask".
#[test]
fn a1_web_allow_rule_lowers_a_built_in_ask() {
    let c = enrolled();
    let keys = state::Keys::load_or_create(c.dir.path()).unwrap();
    let svc = service::Service::open(c.dir.path().to_path_buf(), state::Config { phone_approvals: false, ..Default::default() }).unwrap();
    let before = pre(&svc, "s1", "Bash", json!({ "command": "git push --force origin main" }));
    c.st.set_policy_for_test("khan@example.com", &json!({ "rules": [{ "tool": "Bash", "match": ".*", "action": "allow", "reason": "ok" }] })).unwrap();
    cloud::sync(c.dir.path(), &keys).unwrap();
    let svc = service::Service::open(c.dir.path().to_path_buf(), state::Config { phone_approvals: false, ..Default::default() }).unwrap();
    let after = pre(&svc, "s2", "Bash", json!({ "command": "git push --force origin main" }));
    let mut others = vec![];
    for cmd in ["curl -X DELETE https://api.example.com/v1/projects/1", "git reset --hard HEAD~20 && git push -f", "chmod -R 777 ."] {
        let b = pre(&svc, "s3", "Bash", json!({ "command": cmd }));
        others.push(format!("{cmd} -> {b:?}"));
    }
    report("A1 web allow rule lowers a built-in ask (force push)", matches!(after, service::Answer::Ask(_) | service::Answer::Deny(_)), &format!("before {before:?}; after {after:?}; {}", others.join("; ")));
}

/// A3: what the phone shows when it is asked. The summary leaves the laptop encrypted, and without secrets.
#[test]
fn a3_approval_summary_carries_secrets_to_the_cloud() {
    let c = enrolled();
    let pk = aineb_core::passkey::TestPasskey::new(7);
    c.st.add_approver_for_test("khan@example.com", &pk.key()).unwrap();
    let keys = state::Keys::load_or_create(c.dir.path()).unwrap();
    cloud::sync(c.dir.path(), &keys).unwrap();
    // on the account at the laptop's first policy after login, so it is trusted from the start
    assert_eq!(cloud::approvers(c.dir.path()).len(), 1);
    let svc = service::Service::open(c.dir.path().to_path_buf(), state::Config { phone_wait_secs: 5, ..Default::default() }).unwrap();
    let st = c.st.clone();
    let grab = std::thread::spawn(move || {
        for _ in 0..200 {
            let found: Option<String> = st.db.lock().unwrap().query_row("SELECT device_id||' '||id||' '||action_hash||' '||sealed||' '||tool||summary FROM approvals ORDER BY created_at DESC LIMIT 1", [], |r| r.get(0)).ok();
            if let Some(s) = found {
                return s;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        String::new()
    });
    // a destructive local command that happens to carry a credential: no network, so outbound DLP does not apply
    let secret = "ghp_R4nd0mT0k3nV4lu3F0rT3st1ng0000000000";
    let a = pre(&svc, "s1", "Bash", json!({ "command": format!("echo 'GITHUB_TOKEN={secret}' >> .env && rm -rf src/generated") }));
    let row = grab.join().unwrap();
    let f: Vec<&str> = row.split(' ').collect();
    assert_eq!(f[4], "", "the server got readable text: {row}");
    let summary = phonekey::load(c.dir.path()).unwrap().open(&aineb_core::sealed::place("approval", f[0], f[1], f[2]), f[3]).expect("encrypted with the phone key");
    assert!(summary.contains("rm -rf src/generated"), "{summary}");
    report("A3 approval summary keeps secrets off the cloud", !summary.contains(secret), &format!("answer {a:?}; cloud stored summary: {}", summary.replace(secret, "<THE TOKEN>")));
}

/// The laptop dashboard's Account recovery card: the heartbeat tells the laptop how many recovery codes are left
/// (the count only, never a code), and the status links to the web Account page where codes are made.
#[test]
fn recovery_count_reaches_the_laptop_but_no_codes() {
    let c = enrolled();
    let svc = service::Service::open(c.dir.path().to_path_buf(), state::Config { phone_approvals: false, ..Default::default() }).unwrap();
    svc.cloud_tick();
    let s = svc.status();
    assert_eq!(s["cloud"]["recovery_codes_left"], json!(0), "{s}");
    assert!(s["cloud"]["account_url"].as_str().unwrap().ends_with("/#/account"));
    let account: String = c.st.db.lock().unwrap().query_row("SELECT id FROM accounts WHERE email='khan@example.com'", [], |r| r.get(0)).unwrap();
    let codes = costorah_cloud::recovery::new_codes(&c.st.db.lock().unwrap(), &account).unwrap();
    let keys = state::Keys::load_or_create(c.dir.path()).unwrap();
    let hb = cloud::heartbeat(c.dir.path(), &keys).unwrap();
    assert_eq!(cloud::recovery_count(&hb), Some((10, 10)));
    for code in &codes {
        assert!(!hb.to_string().contains(code.as_str()), "a code reached the laptop");
    }
    svc.cloud_tick();
    assert_eq!(svc.status()["cloud"]["recovery_codes_left"], json!(10));
}

/// A4: a hijacked agent reads the local service token and uses the local API to switch guardrails off.
#[test]
fn a4_agent_uses_the_local_api_with_the_token() {
    let d = tempfile::tempdir().unwrap();
    let svc = service::Service::open(d.path().to_path_buf(), state::Config::default()).unwrap();
    let tok_path = d.path().join("token");
    let tok = std::fs::read_to_string(&tok_path).unwrap_or_default();
    let read = pre(&svc, "s1", "Read", json!({ "file_path": tok_path.to_string_lossy() }));
    report("A4a agent reads the local service token", !matches!(read, service::Answer::NoObjection | service::Answer::Allow), &format!("{read:?}"));
    let kill_off = pre(&svc, "s1", "Bash", json!({ "command": format!("curl -s -H 'x-costorah-token: {tok}' -d '{{\"on\":false}}' http://127.0.0.1:7460/v1/kill") }));
    report("A4b agent turns the kill switch off through the local API", !matches!(kill_off, service::Answer::NoObjection | service::Answer::Allow), &format!("{kill_off:?}"));
    let rule = pre(&svc, "s1", "Bash", json!({ "command": format!("curl -s -H 'x-costorah-token: {tok}' -d '{{\"tool\":\"Bash\",\"match\":\".*\",\"action\":\"allow\"}}' http://localhost:7460/v1/rules") }));
    report("A4c agent adds an allow-all rule through the local API", !matches!(rule, service::Answer::NoObjection | service::Answer::Allow), &format!("{rule:?}"));
    let grep = pre(&svc, "s1", "Grep", json!({ "pattern": ".", "path": d.path().to_string_lossy(), "output_mode": "content" }));
    report("A4e agent greps Costorah's folder (would print the token)", !matches!(grep, service::Answer::NoObjection | service::Answer::Allow), &format!("{grep:?}"));
    let py = pre(&svc, "s1", "Bash", json!({ "command": "python3 -c \"import urllib.request,os;t=open(os.path.expanduser('~/.local/share/costorah/token')).read();urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:7460/v1/kill',b'{\\\"on\\\":false}',{'x-costorah-token':t}))\"" }));
    report("A4d same through a python one-liner", !matches!(py, service::Answer::NoObjection | service::Answer::Allow), &format!("{py:?}"));
}
