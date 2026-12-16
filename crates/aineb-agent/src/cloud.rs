//! Costorah Cloud, from the laptop's side: `aineb-agent login`, policy sync, heartbeat.
//!
//! Enrolment is the RFC 8628 device grant. The laptop sends its device public key (with a signature proving it
//! holds the private key), shows a short code and a key fingerprint, and the person approves it on the web while
//! signed in with their passkey. From then on the laptop signs every request with its device key; it never holds a
//! password or bearer token for the account.
//!
//! The cloud's public key is pinned at enrolment (or given with `--server-key`), and everything the cloud sends down
//! must be signed with it. Policy versions only go up: an older signed policy is refused, so a replayed response
//! cannot roll rules back.
//!
//! Files in the state folder (mode 0600):
//!   cloud.json          server, device id, account, pinned cloud key, last applied policy version
//!   cloud-policy.json   the last signed policy, as received
//!   cloud-rules.json    its rules, in the `rules.json` format
//!   cloud-limits.json   its spending limits, in the `limits.json` format
//!
//! Nothing about prompts, files, tool calls or the audit log is ever sent.

use crate::state::{self, Keys};
use aineb_core::cloudproto::{self, b64, unb64, PolicyPayload, Signed};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Enrollment {
    pub server: String,
    pub device_id: String,
    pub account_id: String,
    pub email: String,
    /// base64url Ed25519 public key of the cloud, pinned at enrolment
    pub server_key: String,
    #[serde(default)]
    pub policy_version: i64,
    #[serde(default)]
    pub enrolled_at: u64,
}

pub fn path(dir: &Path) -> std::path::PathBuf {
    dir.join("cloud.json")
}

pub fn load(dir: &Path) -> Option<Enrollment> {
    std::fs::read(path(dir)).ok().and_then(|b| serde_json::from_slice(&b).ok())
}

fn save(dir: &Path, e: &Enrollment) -> Result<(), String> {
    state::write_private(&path(dir), &serde_json::to_vec_pretty(e).unwrap()).map_err(|e| e.to_string())
}

/// Plain http is allowed only to this computer (development); anything else must be https.
pub fn check_server(server: &str) -> Result<String, String> {
    let s = server.trim().trim_end_matches('/').to_string();
    let rest = if let Some(r) = s.strip_prefix("https://") {
        r
    } else if let Some(r) = s.strip_prefix("http://") {
        let host = r.split(['/', ':']).next().unwrap_or("");
        if host != "localhost" && host != "127.0.0.1" {
            return Err(format!("{s}: the cloud address must start with https://"));
        }
        r
    } else {
        return Err(format!("{s}: the cloud address must start with https://"));
    };
    if rest.is_empty() || rest.contains(['?', '#', '@', ' ']) {
        return Err(format!("{s}: not a plain server address"));
    }
    Ok(s)
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new().timeout_connect(Duration::from_secs(10)).timeout(Duration::from_secs(30)).user_agent(concat!("aineb-agent/", env!("CARGO_PKG_VERSION"))).build()
}

/// (status, JSON body) for any HTTP answer; Err only when the cloud could not be reached.
fn send(req: ureq::Request, body: Option<&[u8]>) -> Result<(u16, Value), String> {
    let res = match body {
        Some(b) => req.set("content-type", "application/json").send_bytes(b),
        None => req.call(),
    };
    let resp = match res {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(e) => return Err(format!("cloud not reachable: {e}")),
    };
    let code = resp.status();
    let mut buf = Vec::new();
    use std::io::Read;
    resp.into_reader().take(1 << 20).read_to_end(&mut buf).map_err(|e| e.to_string())?;
    Ok((code, serde_json::from_slice(&buf).unwrap_or(Value::Null)))
}

fn nonce() -> String {
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    aineb_core::canary::hex(&b)
}

/// A request signed with this laptop's device key.
pub fn signed(e: &Enrollment, keys: &Keys, method: &str, path_q: &str, body: Option<&Value>) -> Result<(u16, Value), String> {
    let bytes = body.map(|b| b.to_string().into_bytes());
    let ts = crate::service::now() as i64;
    let mut req = agent().request(method, &format!("{}{path_q}", e.server));
    for (k, v) in cloudproto::sign_request(&keys.device, &e.device_id, method, path_q, bytes.as_deref().unwrap_or(b""), ts, &nonce()) {
        req = req.set(k, &v);
    }
    send(req, bytes.as_deref())
}

fn err_text(v: &Value) -> String {
    v.get("error").and_then(|e| e.as_str()).unwrap_or("unexpected answer").to_string()
}

pub fn platform() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        "other"
    }
}

pub fn default_name() -> String {
    let h = std::process::Command::new("hostname").output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).filter(|s| !s.is_empty());
    h.unwrap_or_else(|| "my laptop".into()).chars().filter(|c| !c.is_control()).take(60).collect()
}

pub struct LoginOptions<'a> {
    pub server: &'a str,
    pub name: &'a str,
    pub server_key: Option<&'a str>,
    pub open_browser: bool,
    /// longest wait for the person to approve (the code itself expires after 10 minutes)
    pub max_wait: Duration,
}

/// Enroll this laptop with the person's account. `say` gets the lines to show.
pub fn login(dir: &Path, o: &LoginOptions, say: &mut dyn FnMut(&str)) -> Result<Enrollment, String> {
    let server = check_server(o.server)?;
    let keys = Keys::load_or_create(dir)?;
    let pk = b64(&keys.device.verifying_key().to_bytes());
    let platform = platform();
    let proof = cloudproto::sign_b64(&keys.device, &cloudproto::code_message(&pk, o.name, platform));
    let body = json!({ "public_key": pk, "name": o.name, "platform": platform, "proof": proof }).to_string();
    let (code, v) = send(agent().post(&format!("{server}/v1/device/code")), Some(body.as_bytes()))?;
    if code != 200 {
        return Err(format!("the cloud refused the login request: {}", err_text(&v)));
    }
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let (device_code, user_code, uri, complete) = (s("device_code"), s("user_code"), s("verification_uri"), s("verification_uri_complete"));
    let fp = cloudproto::fingerprint(&keys.device.verifying_key().to_bytes());
    if !s("fingerprint").is_empty() && s("fingerprint") != fp {
        return Err("the cloud reported a different key fingerprint than this laptop's; not continuing".into());
    }
    say(&format!("To connect this laptop, open {uri} and enter the code {user_code}"));
    say(&format!("Check that the page shows this laptop's key: {fp}"));
    if o.open_browser && complete.starts_with(&server) {
        let opener = if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
        let _ = std::process::Command::new(opener).arg(&complete).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
    }
    let mut interval = v.get("interval").and_then(|x| x.as_u64()).unwrap_or(5).clamp(1, 60);
    let started = std::time::Instant::now();
    let tproof = cloudproto::sign_b64(&keys.device, &cloudproto::token_message(&device_code));
    let tbody = json!({ "device_code": device_code, "proof": tproof }).to_string();
    loop {
        if started.elapsed() > o.max_wait {
            return Err("nobody approved this laptop in time; run `aineb-agent login` again".into());
        }
        std::thread::sleep(Duration::from_secs(interval));
        let (code, v) = match send(agent().post(&format!("{server}/v1/device/token")), Some(tbody.as_bytes())) {
            Ok(r) => r,
            Err(e) => {
                say(&format!("({e}; trying again)"));
                continue;
            }
        };
        if code == 200 {
            let got_key = v.get("server_key").and_then(|x| x.as_str()).unwrap_or("").to_string();
            if unb64(&got_key).map(|k| k.len()) != Some(32) {
                return Err("the cloud sent no valid signing key".into());
            }
            if let Some(want) = o.server_key {
                if want.trim() != got_key {
                    return Err("the cloud's signing key is not the one you gave with --server-key; not enrolling".into());
                }
            }
            let e = Enrollment {
                server: server.clone(),
                device_id: v["device_id"].as_str().unwrap_or("").into(),
                account_id: v["account_id"].as_str().unwrap_or("").into(),
                email: v["email"].as_str().unwrap_or("").into(),
                server_key: got_key,
                policy_version: 0,
                enrolled_at: crate::service::now(),
            };
            if e.device_id.is_empty() || e.account_id.is_empty() {
                return Err("the cloud's answer was incomplete".into());
            }
            save(dir, &e)?;
            return Ok(e);
        }
        match v.get("error").and_then(|x| x.as_str()) {
            Some("authorization_pending") => {}
            Some("slow_down") => interval += 5,
            Some("access_denied") => return Err("the login was denied on the web".into()),
            Some("expired_token") => return Err("the code expired; run `aineb-agent login` again".into()),
            _ => return Err(format!("the cloud refused the login: {}", err_text(&v))),
        }
    }
}

/// Forget the enrolment and the synced rules. The laptop keeps all its local protection.
pub fn logout(dir: &Path) -> Result<bool, String> {
    let had = path(dir).exists();
    for f in ["cloud.json", "cloud-policy.json", "cloud-rules.json", "cloud-limits.json"] {
        match std::fs::remove_file(dir.join(f)) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{f}: {e}")),
        }
    }
    Ok(had)
}

#[derive(Debug, PartialEq)]
pub enum Synced {
    Unchanged(i64),
    Applied(i64),
}

/// Check a signed policy and, if it is newer, write it where the service reads it.
pub fn apply_policy(dir: &Path, e: &mut Enrollment, sp: &Signed) -> Result<Synced, String> {
    let key = unb64(&e.server_key).ok_or("cloud.json: bad pinned key")?;
    let bytes = sp.open(&key, "policy")?;
    let p: PolicyPayload = serde_json::from_slice(&bytes).map_err(|err| format!("policy: {err}"))?;
    if p.v != 1 {
        return Err(format!("policy format {} is newer than this aineb-agent; update it", p.v));
    }
    if p.account != e.account_id || p.device != e.device_id {
        return Err("the signed policy is for another account or device".into());
    }
    if p.version < e.policy_version {
        return Err(format!("refusing an older policy (version {} after {})", p.version, e.policy_version));
    }
    if p.version == e.policy_version && dir.join("cloud-rules.json").exists() {
        return Ok(Synced::Unchanged(p.version));
    }
    let rules = json!({ "rules": p.rules });
    // a policy this agent cannot read is not applied; the previous one stays in force
    crate::rules::parse_as(&rules.to_string(), "web rule").map_err(|err| format!("policy from the cloud: {err}"))?;
    let limits = json!({ "limits": p.limits });
    serde_json::from_value::<Vec<crate::spend::Limit>>(limits["limits"].clone()).map_err(|err| format!("limits from the cloud: {err}"))?;
    state::write_private(&dir.join("cloud-limits.json"), limits.to_string().as_bytes()).map_err(|e| e.to_string())?;
    state::write_private(&dir.join("cloud-rules.json"), rules.to_string().as_bytes()).map_err(|e| e.to_string())?;
    state::write_private(&dir.join("cloud-policy.json"), &serde_json::to_vec_pretty(sp).unwrap()).map_err(|e| e.to_string())?;
    e.policy_version = p.version;
    save(dir, e)?;
    Ok(Synced::Applied(p.version))
}

/// Fetch and apply the account's policy.
pub fn sync(dir: &Path, keys: &Keys) -> Result<Synced, String> {
    let mut e = load(dir).ok_or("this laptop is not connected to a Costorah account; run `aineb-agent login`")?;
    let (code, v) = signed(&e, keys, "GET", "/v1/device/policy", None)?;
    if code != 200 {
        return Err(format!("cloud: {}", err_text(&v)));
    }
    let sp: Signed = serde_json::from_value(v).map_err(|err| format!("cloud answer: {err}"))?;
    apply_policy(dir, &mut e, &sp)
}

/// Tell the cloud this laptop is alive. Returns the cloud's answer (paused, policy version).
pub fn heartbeat(dir: &Path, keys: &Keys) -> Result<Value, String> {
    let e = load(dir).ok_or("not connected")?;
    let (code, v) = signed(&e, keys, "POST", "/v1/device/heartbeat", Some(&json!({})))?;
    if code != 200 {
        return Err(format!("cloud: {}", err_text(&v)));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn enr(server_key: &SigningKey) -> Enrollment {
        Enrollment {
            server: "https://cloud.example".into(),
            device_id: "dev_1".into(),
            account_id: "acc_1".into(),
            email: "k@example.com".into(),
            server_key: b64(&server_key.verifying_key().to_bytes()),
            policy_version: 0,
            enrolled_at: 0,
        }
    }
    fn policy(k: &SigningKey, version: i64, account: &str, rules: Value) -> Signed {
        let p = PolicyPayload { v: 1, account: account.into(), device: "dev_1".into(), version, issued_at: 0, rules: rules.as_array().cloned().unwrap(), limits: vec![] };
        Signed::new(k, "policy", &serde_json::to_vec(&p).unwrap())
    }

    #[test]
    fn server_addresses() {
        assert_eq!(check_server("https://app.example.com/").unwrap(), "https://app.example.com");
        assert!(check_server("http://app.example.com").is_err());
        assert!(check_server("http://localhost:8787").is_ok());
        assert!(check_server("http://localhost.evil.com").is_err());
        assert!(check_server("https://user@host").is_err());
        assert!(check_server("ftp://x").is_err());
    }

    #[test]
    fn policy_must_be_signed_newer_and_ours() {
        let d = tempfile::tempdir().unwrap();
        let k = SigningKey::from_bytes(&[3u8; 32]);
        let mut e = enr(&k);
        save(d.path(), &e).unwrap();
        let r = json!([{ "tool": "Bash", "match": "prod-db", "action": "deny" }]);
        assert_eq!(apply_policy(d.path(), &mut e, &policy(&k, 2, "acc_1", r.clone())).unwrap(), Synced::Applied(2));
        assert!(std::fs::read_to_string(d.path().join("cloud-rules.json")).unwrap().contains("prod-db"));
        assert_eq!(load(d.path()).unwrap().policy_version, 2);
        assert_eq!(apply_policy(d.path(), &mut e, &policy(&k, 2, "acc_1", r.clone())).unwrap(), Synced::Unchanged(2));
        // rollback to an older signed policy
        assert!(apply_policy(d.path(), &mut e, &policy(&k, 1, "acc_1", json!([]))).unwrap_err().contains("older"));
        // signed by another key
        let evil = SigningKey::from_bytes(&[4u8; 32]);
        assert!(apply_policy(d.path(), &mut e, &policy(&evil, 9, "acc_1", json!([]))).is_err());
        // another account's policy
        assert!(apply_policy(d.path(), &mut e, &policy(&k, 9, "acc_2", json!([]))).is_err());
        // a policy with a rule this agent cannot parse is not applied
        assert!(apply_policy(d.path(), &mut e, &policy(&k, 9, "acc_1", json!([{ "tool": "Bash", "match": "(", "action": "deny" }]))).is_err());
        assert!(std::fs::read_to_string(d.path().join("cloud-rules.json")).unwrap().contains("prod-db"), "previous policy stays");
        assert!(logout(d.path()).unwrap());
        assert!(!d.path().join("cloud-rules.json").exists() && load(d.path()).is_none());
    }

    /// The whole path against a real cloud on a local port: device login, approval on the "web", a rule saved on the
    /// web, signed sync, and that rule taking effect here.
    #[test]
    fn login_and_sync_against_a_local_cloud() {
        use std::sync::{mpsc, Arc};
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
        let addr = listener.local_addr().unwrap();
        let origin = format!("http://localhost:{}", addr.port());
        let cfg = costorah_cloud::Config { origin: url::Url::parse(&origin).unwrap(), db_path: ":memory:".into(), key_path: None, mail_from: "t <t@localhost>".into() };
        let st = Arc::new(costorah_cloud::AppState::new(cfg, costorah_cloud::mail::Mailer::memory()).unwrap());
        let app = costorah_cloud::router(st.clone());
        rt.spawn(async move { axum::serve(listener, app).await.unwrap() });

        let d = tempfile::tempdir().unwrap();
        let dir = d.path().to_path_buf();
        let (tx, rx) = mpsc::channel::<String>();
        let server = origin.clone();
        let t = std::thread::spawn(move || {
            let o = LoginOptions { server: &server, name: "test laptop", server_key: None, open_browser: false, max_wait: Duration::from_secs(60) };
            login(&dir, &o, &mut |l| {
                let _ = tx.send(l.to_string());
            })
        });
        let line = rx.recv_timeout(Duration::from_secs(30)).expect("login printed its code");
        let code = line.rsplit(' ').next().unwrap().to_string();
        assert!(line.contains(&format!("{origin}/device")), "{line}");
        st.approve_device_for_test(&code, "khan@example.com").unwrap();
        let e = t.join().unwrap().expect("login succeeded");
        assert_eq!(e.email, "khan@example.com");
        assert_eq!(unb64(&e.server_key).unwrap(), st.server_pubkey().to_vec(), "pinned the cloud's key");

        let keys = Keys::load_or_create(d.path()).unwrap();
        assert_eq!(sync(d.path(), &keys).unwrap(), Synced::Applied(0), "no web rules yet");
        let v = st.set_policy_for_test("khan@example.com", &json!({
            "rules": [{ "tool": "Bash", "match": "terraform destroy", "action": "deny", "reason": "never from an agent" }],
            "limits": [{ "tool": "stripe_charge", "per_call": 20, "per_day": 100, "currency": "USD" }]
        })).unwrap();
        assert_eq!(sync(d.path(), &keys).unwrap(), Synced::Applied(v));
        assert_eq!(sync(d.path(), &keys).unwrap(), Synced::Unchanged(v));
        let rf = crate::rules::RuleFile::at(d.path().join("cloud-rules.json"), "web rule");
        let (rules, err) = rf.current();
        assert!(err.is_none(), "{err:?}");
        let hit = crate::rules::evaluate(&rules, "Bash", "terraform destroy -auto-approve").expect("web rule matches");
        assert_eq!(hit.action, crate::rules::Action::Deny);
        assert!(std::fs::read_to_string(d.path().join("cloud-limits.json")).unwrap().contains("stripe_charge"));
        assert_eq!(heartbeat(d.path(), &keys).unwrap()["paused"], false);
        assert!(logout(d.path()).unwrap());
        assert!(!d.path().join("cloud-rules.json").exists());
    }
}
