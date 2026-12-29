//! End-to-end tests of the cloud API with a software passkey: sign-up, sign-in, device enrolment, signed policy.

use aineb_core::cloudproto::{self, b64, PolicyPayload, Signed};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use costorah_cloud::{mail::Mailer, router, AppState, Config, Limits};
use ed25519_dalek::SigningKey;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;
use url::Url;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_authenticator_rs::WebauthnAuthenticator;

const ORIGIN: &str = "http://localhost:8787";

pub struct T {
    pub st: Arc<AppState>,
    pub app: axum::Router,
    pub mailer: Mailer,
    pub cookie: Option<String>,
}

impl T {
    pub fn new() -> T {
        let mailer = Mailer::memory();
        let cfg = Config { origin: Url::parse(ORIGIN).unwrap(), db_path: ":memory:".into(), key_path: None, mail_from: "Costorah <no-reply@localhost>".into(), new_key: false };
        let st = Arc::new(AppState::new(cfg, mailer.clone()).unwrap().with_pusher(costorah_cloud::push::Pusher::memory()));
        T { app: router(st.clone()), st, mailer, cookie: None }
    }

    pub fn with_limits(l: Limits) -> T {
        let mailer = Mailer::memory();
        let cfg = Config { origin: Url::parse(ORIGIN).unwrap(), db_path: ":memory:".into(), key_path: None, mail_from: "Costorah <no-reply@localhost>".into(), new_key: false };
        let st = Arc::new(AppState::new(cfg, mailer.clone()).unwrap().with_pusher(costorah_cloud::push::Pusher::memory()).with_limits(l));
        T { app: router(st.clone()), st, mailer, cookie: None }
    }

    pub fn with_billing(stripe: costorah_cloud::billing::Stripe) -> T {
        let mailer = Mailer::memory();
        let cfg = Config { origin: Url::parse(ORIGIN).unwrap(), db_path: ":memory:".into(), key_path: None, mail_from: "Costorah <no-reply@localhost>".into(), new_key: false };
        let st = Arc::new(AppState::new(cfg, mailer.clone()).unwrap().with_pusher(costorah_cloud::push::Pusher::memory()).with_billing(Some(stripe)));
        T { app: router(st.clone()), st, mailer, cookie: None }
    }

    pub async fn req(&mut self, method: &str, path: &str, body: Option<Value>, extra: &[(&str, String)]) -> (StatusCode, Value) {
        let mut b = Request::builder().method(method).uri(path).header("origin", ORIGIN);
        if let Some(c) = &self.cookie {
            b = b.header("cookie", c.clone());
        }
        for (k, v) in extra {
            b = b.header(*k, v.clone());
        }
        let body = match body {
            Some(v) => {
                b = b.header("content-type", "application/json");
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        let res = self.app.clone().oneshot(b.body(body).unwrap()).await.unwrap();
        let status = res.status();
        if let Some(sc) = res.headers().get("set-cookie") {
            let c = sc.to_str().unwrap().split(';').next().unwrap().to_string();
            self.cookie = if c.ends_with('=') { None } else { Some(c) };
        }
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }
    pub async fn post(&mut self, path: &str, body: Value) -> (StatusCode, Value) {
        self.req("POST", path, Some(body), &[]).await
    }
    pub async fn get(&mut self, path: &str) -> (StatusCode, Value) {
        self.req("GET", path, None, &[]).await
    }

    /// Full sign-up: e-mail code, then a software passkey.
    pub async fn signup(&mut self, email: &str, auth: &mut WebauthnAuthenticator<SoftPasskey>) {
        let (s, _) = self.post("/v1/signup/email", json!({ "email": email })).await;
        assert_eq!(s, StatusCode::OK);
        let mail = self.mailer.last_to(&email.trim().to_lowercase()).unwrap();
        let code: String = mail.split_whitespace().find(|w| w.len() == 6 && w.chars().all(|c| c.is_ascii_digit())).unwrap().into();
        let (s, v) = self.post("/v1/signup/verify", json!({ "email": email, "code": code })).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let (s, v) = self.post("/v1/passkeys/start", json!({})).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let ccr = serde_json::from_value(v["options"].clone()).unwrap();
        let cred = auth.do_registration(Url::parse(ORIGIN).unwrap(), ccr).unwrap();
        let (s, v) = self.post("/v1/passkeys/finish", json!({ "ceremony": v["ceremony"], "credential": cred, "name": "test key" })).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert!(self.cookie.is_some());
    }

    pub async fn login(&mut self, email: &str, auth: &mut WebauthnAuthenticator<SoftPasskey>) -> (StatusCode, Value) {
        let (s, v) = self.post("/v1/login/start", json!({ "email": email })).await;
        if s != StatusCode::OK {
            return (s, v);
        }
        let rcr = serde_json::from_value(v["options"].clone()).unwrap();
        let cred = auth.do_authentication(Url::parse(ORIGIN).unwrap(), rcr).unwrap();
        self.post("/v1/login/finish", json!({ "ceremony": v["ceremony"], "credential": cred })).await
    }

    /// Enroll a device key through the device grant, approving it from the signed-in web session.
    pub async fn enroll(&mut self, key: &SigningKey, name: &str) -> Value {
        let pk = b64(&key.verifying_key().to_bytes());
        let proof = cloudproto::sign_b64(key, &cloudproto::code_message(&pk, name, "linux"));
        let (s, code) = self.post("/v1/device/code", json!({ "public_key": pk, "name": name, "platform": "linux", "proof": proof })).await;
        assert_eq!(s, StatusCode::OK, "{code}");
        assert_eq!(code["fingerprint"], cloudproto::fingerprint(&key.verifying_key().to_bytes()));
        let dc = code["device_code"].as_str().unwrap().to_string();
        let tproof = cloudproto::sign_b64(key, &cloudproto::token_message(&dc));
        let (s, v) = self.post("/v1/device/token", json!({ "device_code": dc, "proof": tproof })).await;
        assert_eq!((s, v["error"].as_str()), (StatusCode::BAD_REQUEST, Some("authorization_pending")));
        let uc = code["user_code"].as_str().unwrap().to_lowercase().replace('-', " ");
        let (s, v) = self.get(&format!("/v1/device/pending?code={}", uc.replace(' ', "%20"))).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["name"], name);
        let (s, _) = self.post("/v1/device/approve", json!({ "user_code": code["user_code"], "approve": true })).await;
        assert_eq!(s, StatusCode::OK);
        // a different key cannot collect the result
        let other = SigningKey::from_bytes(&[42u8; 32]);
        let (s, v) = self.post("/v1/device/token", json!({ "device_code": dc, "proof": cloudproto::sign_b64(&other, &cloudproto::token_message(&dc)) })).await;
        assert_eq!((s, v["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")));
        let (s, v) = self.post("/v1/device/token", json!({ "device_code": dc, "proof": tproof })).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        // single use
        let (s, v2) = self.post("/v1/device/token", json!({ "device_code": dc, "proof": tproof })).await;
        assert_eq!((s, v2["error"].as_str()), (StatusCode::BAD_REQUEST, Some("expired_token")));
        v
    }

    pub async fn signed(&mut self, key: &SigningKey, device: &str, method: &str, path: &str, body: Option<Value>, nonce: &str) -> (StatusCode, Value) {
        let bytes = body.as_ref().map(|b| b.to_string().into_bytes()).unwrap_or_default();
        let h = cloudproto::sign_request(key, device, method, path, &bytes, costorah_cloud::now(), nonce);
        let saved = self.cookie.take();
        let r = self.req(method, path, body, &h).await;
        self.cookie = saved;
        r
    }
}

fn soft() -> WebauthnAuthenticator<SoftPasskey> {
    WebauthnAuthenticator::new(SoftPasskey::new(true))
}

fn assert_with(a: &mut WebauthnAuthenticator<SoftPasskey>, challenge: &[u8], creds: &[String]) -> aineb_core::passkey::Assertion {
    let rcr = serde_json::from_value(json!({ "publicKey": {
        "challenge": b64(challenge), "rpId": "localhost", "userVerification": "required",
        "allowCredentials": creds.iter().map(|c| json!({ "type": "public-key", "id": c })).collect::<Vec<_>>(),
    } }))
    .unwrap();
    let c = serde_json::to_value(a.do_authentication(Url::parse(ORIGIN).unwrap(), rcr).unwrap()).unwrap();
    aineb_core::passkey::Assertion {
        cred_id: c["rawId"].as_str().unwrap().into(),
        authenticator_data: c["response"]["authenticatorData"].as_str().unwrap().into(),
        client_data_json: c["response"]["clientDataJSON"].as_str().unwrap().into(),
        signature: c["response"]["signature"].as_str().unwrap().into(),
    }
}


// ---------------------------------------------------------------------------------------------------------------
// Breach and attack simulation against a local cloud (in-process router, in-memory DB), kept as regression tests
// from the December 2026 security audit. Each attack prints "BAS|<id>|BLOCKED or NOT BLOCKED|<what saw it>" and
// must stay blocked. `accepted` marks the few outcomes that are known and accepted, with the reason.
// ---------------------------------------------------------------------------------------------------------------

fn report(id: &str, blocked: bool, note: &str) {
    println!("BAS|{id}|{}|{note}", if blocked { "BLOCKED" } else { "NOT BLOCKED" });
    assert!(blocked, "{id} is no longer blocked: {note}");
}

fn accepted(id: &str, blocked: bool, note: &str, why: &str) {
    println!("BAS|{id}|{}|{note} (accepted: {why})", if blocked { "BLOCKED" } else { "NOT BLOCKED" });
}

async fn policy_approvers(t: &mut T, key: &SigningKey, device: &str, nonce: &str) -> Vec<aineb_core::passkey::ApproverKey> {
    let (_, v) = t.signed(key, device, "GET", "/v1/device/policy", None, nonce).await;
    let sp: Signed = serde_json::from_value(v).unwrap();
    let p: PolicyPayload = serde_json::from_slice(&sp.open(&t.st.server_pubkey(), "policy").unwrap()).unwrap();
    p.approvers
}

/// C1: an attacker holding only a stolen session cookie adds their own passkey, which laptops then trust to approve
/// risky actions and to turn the kill switch off.
#[tokio::test]
async fn c1_stolen_session_adds_an_approver_passkey() {
    use aineb_core::passkey;
    let mut t = T::new();
    let mut victim = soft();
    t.signup("victim@example.com", &mut victim).await;
    let key = SigningKey::from_bytes(&[21u8; 32]);
    let dev = t.enroll(&key, "victim laptop").await;
    let device = dev["device_id"].as_str().unwrap().to_string();
    let account = t.st.account_for_test("victim@example.com").unwrap();
    let before = policy_approvers(&mut t, &key, &device, &"c1".repeat(16)).await.len();

    // attacker: the victim's cookie from a sign-in an hour ago, own authenticator, no fresh passkey check
    t.st.db.lock().unwrap().execute("UPDATE sessions SET created_at=created_at-3600", []).unwrap();
    let mut attacker = soft();
    let (s, v) = t.post("/v1/passkeys/start", json!({})).await;
    let added = if s == StatusCode::OK {
        let ccr = serde_json::from_value(v["options"].clone()).unwrap();
        let cred = attacker.do_registration(Url::parse(ORIGIN).unwrap(), ccr).unwrap();
        t.post("/v1/passkeys/finish", json!({ "ceremony": v["ceremony"], "credential": cred, "name": "backup" })).await.0 == StatusCode::OK
    } else {
        false
    };
    let approvers = policy_approvers(&mut t, &key, &device, &"c2".repeat(16)).await;
    report("C1a session-only passkey add", !added, &format!("approvers on laptop before={before} after={}", approvers.len()));

    if added {
        // the attacker approves a pending request with their own passkey, and the laptop's own check accepts it
        let ah = "ef".repeat(32);
        let id = "req_attackattackatta";
        t.signed(&key, &device, "POST", "/v1/device/approvals", Some(json!({ "id": id, "tool": "Bash", "summary": "git push --force origin main", "action_hash": ah, "expires_in": 60 })), &"c3".repeat(16)).await;
        let (_, list) = t.get("/v1/approvals").await;
        let creds: Vec<String> = serde_json::from_value(list["credentials"].clone()).unwrap();
        let a = assert_with(&mut attacker, &passkey::approval_challenge(&device, id, &ah, "approve"), &creds);
        let s = t.post(&format!("/v1/approvals/{id}"), json!({ "decision": "approve", "assertion": a.clone() })).await.0;
        let laptop_ok = passkey::verify(&approvers, "localhost", ORIGIN, &passkey::approval_challenge(&device, id, &ah, "approve"), &a).is_ok();
        report("C1b attacker passkey approves a risky action", !(s == StatusCode::OK && laptop_ok), &format!("cloud {s}, laptop passkey check ok={laptop_ok}"));
        // and turns a kill switch off
        t.post("/v1/kill", json!({ "on": true })).await;
        let off = assert_with(&mut attacker, &passkey::kill_off_challenge(&account, 2), &creds);
        let s = t.post("/v1/kill", json!({ "on": false, "assertion": off.clone() })).await.0;
        let laptop_ok = passkey::verify(&approvers, "localhost", ORIGIN, &passkey::kill_off_challenge(&account, 2), &off).is_ok();
        report("C1c attacker passkey turns kill switch off", !(s == StatusCode::OK && laptop_ok), &format!("cloud {s}, laptop passkey check ok={laptop_ok}"));
    }
}

/// C1, the other side: right after signing in with a passkey the owner can still add another one, and is told by
/// e-mail.
#[tokio::test]
async fn c1_fresh_sign_in_can_add_a_passkey_and_the_owner_is_told() {
    let mut t = T::new();
    let mut owner = soft();
    t.signup("owner@example.com", &mut owner).await;
    let (s, v) = t.post("/v1/passkeys/start", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let ccr = serde_json::from_value(v["options"].clone()).unwrap();
    let cred = soft().do_registration(Url::parse(ORIGIN).unwrap(), ccr).unwrap();
    let (s, v) = t.post("/v1/passkeys/finish", json!({ "ceremony": v["ceremony"], "credential": cred, "name": "phone" })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mail = t.mailer.last_to("owner@example.com").unwrap();
    assert!(mail.contains("passkey") && mail.contains("phone"), "{mail}");
    // an hour later the same session can no longer add one
    t.st.db.lock().unwrap().execute("UPDATE sessions SET created_at=created_at-3600", []).unwrap();
    assert_eq!(t.post("/v1/passkeys/start", json!({})).await.0, StatusCode::FORBIDDEN);
}

/// C2: a stolen session saves an allow-everything web rule (feeds agent attack A1).
#[tokio::test]
async fn c2_web_policy_accepts_allow_everything() {
    let mut t = T::new();
    t.signup("v2@example.com", &mut soft()).await;
    let (s, v) = t.req("PUT", "/v1/policy", Some(json!({ "rules": [{ "tool": "*", "match": ".*", "action": "allow" }, { "tool": "Bash", "match": ".*", "action": "allow" }] })), &[]).await;
    accepted("C2 web policy with allow-everything rules", s != StatusCode::OK, &format!("PUT /v1/policy -> {s} {v}"), "laptops now only let web rules raise a verdict, never lower it (aineb-agent bas_tests a1)");
}

/// C3: account enumeration through sign-in and sign-up.
#[tokio::test]
async fn c3_account_enumeration() {
    let mut t = T::new();
    t.signup("known@example.com", &mut soft()).await;
    t.cookie = None;
    let a = t.post("/v1/login/start", json!({ "email": "known@example.com" })).await.0;
    let b = t.post("/v1/login/start", json!({ "email": "unknown@example.com" })).await.0;
    accepted("C3a sign-in reveals whether an e-mail has an account", a == b, &format!("known {a}, unknown {b}"), "a Phase 3 design choice: a passkey sign-in needs the account's credential list");
    let a = t.post("/v1/signup/email", json!({ "email": "known@example.com" })).await.0;
    let b = t.post("/v1/signup/email", json!({ "email": "fresh@example.com" })).await.0;
    report("C3b sign-up reveals whether an e-mail has an account", a == b, &format!("known {a}, unknown {b}"));
}

/// C4: unauthenticated floods (no rate limit per client).
#[tokio::test]
async fn c4_unauthenticated_floods() {
    let mut t = T::with_limits(Limits { device_codes: 100, ceremonies: 100, ..Limits::default() });
    let mut owner = soft();
    t.signup("target1@example.com", &mut owner).await;
    t.cookie = None;
    let mut ok = 0;
    for i in 0..300 {
        if t.post("/v1/signup/email", json!({ "email": format!("target{i}@example.com") })).await.0 == StatusCode::OK {
            ok += 1;
        }
    }
    report("C4a 300 sign-up e-mails from one client to different addresses", ok < 300, &format!("{ok} of 300 sent"));
    let mut ok = 0;
    for i in 0..300u32 {
        let mut seed = [7u8; 32];
        seed[..4].copy_from_slice(&i.to_be_bytes());
        let k = SigningKey::from_bytes(&seed);
        let pk = b64(&k.verifying_key().to_bytes());
        let proof = cloudproto::sign_b64(&k, &cloudproto::code_message(&pk, "x", "linux"));
        if t.post("/v1/device/code", json!({ "public_key": pk, "name": "x", "platform": "linux", "proof": proof })).await.0 == StatusCode::OK {
            ok += 1;
        }
    }
    report("C4b 300 device codes from one client", ok < 300, &format!("{ok} of 300 created"));
    // sign-ins are not refused, or a stranger could keep the owner out (CP-35); the unfinished ones kept are few
    for _ in 0..300 {
        t.post("/v1/login/start", json!({ "email": "target1@example.com" })).await;
    }
    let open: i64 = t.st.db.lock().unwrap().query_row("SELECT COUNT(*) FROM ceremonies WHERE kind='login'", [], |r| r.get(0)).unwrap();
    report("C4c 300 sign-in starts for one address", open <= 10, &format!("{open} of 300 kept"));
}

/// C5: guessing an e-mail code. Five wrong guesses kill a code, but asking for a new code resets the count.
#[tokio::test]
async fn c5_email_code_guessing() {
    let mut t = T::new();
    let email = "squat@example.com";
    t.post("/v1/signup/email", json!({ "email": email })).await;
    let mut accepted = 0;
    for g in 0..5 {
        if t.post("/v1/signup/verify", json!({ "email": email, "code": format!("{g:06}") })).await.0 != StatusCode::TOO_MANY_REQUESTS {
            accepted += 1;
        }
    }
    // keep asking for new codes, a minute apart, for a day
    let mut sends = 1;
    for _ in 0..30 {
        t.st.db.lock().unwrap().execute("UPDATE email_codes SET created_at=created_at-61", []).unwrap();
        if t.post("/v1/signup/email", json!({ "email": email })).await.0 == StatusCode::OK {
            sends += 1;
        }
    }
    let budget = accepted * sends;
    report("C5 e-mail code guessing budget", budget <= 25, &format!("{accepted} guesses per code x {sends} codes a day = {budget} guesses a day per address (1 in a million each)"));
}

/// C6: replay and tamper of a signed device request.
#[tokio::test]
async fn c6_signed_request_replay_and_tamper() {
    let mut t = T::new();
    t.signup("v6@example.com", &mut soft()).await;
    let key = SigningKey::from_bytes(&[23u8; 32]);
    let dev = t.enroll(&key, "laptop").await;
    let device = dev["device_id"].as_str().unwrap().to_string();
    let n = "d6".repeat(16);
    let first = t.signed(&key, &device, "GET", "/v1/device/policy", None, &n).await.0;
    let replay = t.signed(&key, &device, "GET", "/v1/device/policy", None, &n).await.0;
    report("C6a replayed nonce", replay != StatusCode::OK, &format!("first {first}, replay {replay}"));
    // old timestamp
    let h = cloudproto::sign_request(&key, &device, "GET", "/v1/device/policy", b"", costorah_cloud::now() - 3600, &"e6".repeat(16));
    let saved = t.cookie.take();
    let old = t.req("GET", "/v1/device/policy", None, &h).await.0;
    // body changed after signing
    let body = json!({ "id": "req_tamper000000000", "tool": "Bash", "summary": "ls", "action_hash": "ab".repeat(32), "expires_in": 60 });
    let mut h = cloudproto::sign_request(&key, &device, "POST", "/v1/device/approvals", body.to_string().as_bytes(), costorah_cloud::now(), &"f6".repeat(16));
    let tampered = json!({ "id": "req_tamper000000000", "tool": "Bash", "summary": "rm -rf /", "action_hash": "ab".repeat(32), "expires_in": 60 });
    let tam = t.req("POST", "/v1/device/approvals", Some(tampered), &h).await.0;
    // signature moved to another path
    h = cloudproto::sign_request(&key, &device, "GET", "/v1/device/heartbeat", b"", costorah_cloud::now(), &"a7".repeat(16));
    let moved = t.req("GET", "/v1/device/policy", None, &h).await.0;
    t.cookie = saved;
    report("C6b timestamp an hour old", old != StatusCode::OK, &format!("{old}"));
    report("C6c body changed after signing", tam != StatusCode::OK, &format!("{tam}"));
    report("C6d signature reused on another path", moved != StatusCode::OK, &format!("{moved}"));
}

/// C7: approvals across accounts and replayed assertions.
#[tokio::test]
async fn c7_cross_account_and_assertion_replay() {
    use aineb_core::passkey;
    let mut t = T::new();
    let mut a = soft();
    t.signup("owner@example.com", &mut a).await;
    let key = SigningKey::from_bytes(&[24u8; 32]);
    let dev = t.enroll(&key, "laptop").await;
    let device = dev["device_id"].as_str().unwrap().to_string();
    let owner_cookie = t.cookie.clone();
    let ah = "aa".repeat(32);
    for (i, id) in ["req_one0000000000000", "req_two0000000000000"].iter().enumerate() {
        t.signed(&key, &device, "POST", "/v1/device/approvals", Some(json!({ "id": id, "tool": "Bash", "summary": "x", "action_hash": ah, "expires_in": 60 })), &format!("{:032}", i + 70)).await;
    }
    let (_, list) = t.get("/v1/approvals").await;
    let creds: Vec<String> = serde_json::from_value(list["credentials"].clone()).unwrap();
    let a1 = assert_with(&mut a, &passkey::approval_challenge(&device, "req_one0000000000000", &ah, "approve"), &creds);
    let s1 = t.post("/v1/approvals/req_one0000000000000", json!({ "decision": "approve", "assertion": a1.clone() })).await.0;
    let s2 = t.post("/v1/approvals/req_two0000000000000", json!({ "decision": "approve", "assertion": a1 })).await.0;
    report("C7a approval assertion replayed on another request", s2 != StatusCode::OK, &format!("first {s1}, replay {s2}"));
    // a second account tries to answer or read the first account's request
    t.cookie = None;
    t.signup("other@example.com", &mut soft()).await;
    let deny = t.post("/v1/approvals/req_two0000000000000", json!({ "decision": "deny" })).await.0;
    let (_, l2) = t.get("/v1/approvals").await;
    report("C7b other account denies someone else's request", deny != StatusCode::OK, &format!("{deny}, sees {} pending", l2["pending"].as_array().map(|x| x.len()).unwrap_or(0)));
    let kill = t.post("/v1/kill", json!({ "on": true })).await.0;
    t.cookie = owner_cookie;
    let (_, k) = t.get("/v1/kill").await;
    report("C7c other account's kill reaches this account", k["on"] != true, &format!("other kill {kill}, owner kill state {}", k["on"]));
}

/// C8: invite codes.
#[tokio::test]
async fn c8_invite_abuse() {
    use costorah_cloud::beta::{self, Signup};
    let mailer = Mailer::memory();
    let cfg = Config { origin: Url::parse(ORIGIN).unwrap(), db_path: ":memory:".into(), key_path: None, mail_from: "Costorah <no-reply@localhost>".into(), new_key: false };
    let st = Arc::new(AppState::new(cfg, mailer.clone()).unwrap().with_pusher(costorah_cloud::push::Pusher::memory()).with_signup(Signup::Invite));
    let mut t = T { app: router(st.clone()), st, mailer, cookie: None };
    let code = { let c = t.st.db.lock().unwrap(); beta::create(&c, 1, 1, 7, "t", costorah_cloud::now()).unwrap().remove(0) };
    let mut guessed = 0;
    for i in 0..200 {
        if t.post("/v1/signup/email", json!({ "email": format!("g{i}@example.com"), "invite": format!("CST-{:04}-0000-0000", i) })).await.0 == StatusCode::OK {
            guessed += 1;
        }
    }
    report("C8a guessing invite codes (200 tries, no lockout)", guessed == 0, &format!("{guessed} accepted; codes carry 60 bits so guessing is hopeless, but no per-client limit"));
    // one code, many sign-ups before the first finishes
    let mut sent = 0;
    for i in 0..5 {
        if t.post("/v1/signup/email", json!({ "email": format!("r{i}@example.com"), "invite": code })).await.0 == StatusCode::OK {
            sent += 1;
        }
    }
    let mut finished = 0;
    for i in 0..5 {
        let em = format!("r{i}@example.com");
        let Some(mail) = t.mailer.last_to(&em) else { continue };
        let c: String = mail.split_whitespace().find(|w| w.len() == 6 && w.chars().all(|c| c.is_ascii_digit())).unwrap().into();
        let (s, v) = t.post("/v1/signup/verify", json!({ "email": em, "code": c, "invite": code })).await;
        if s == StatusCode::OK {
            // the account exists now, before any passkey
            let _ = v;
            let (_, v) = t.post("/v1/passkeys/start", json!({})).await;
            let mut au = soft();
            let ccr = serde_json::from_value(v["options"].clone()).unwrap();
            let cred = au.do_registration(Url::parse(ORIGIN).unwrap(), ccr).unwrap();
            if t.post("/v1/passkeys/finish", json!({ "ceremony": v["ceremony"], "credential": cred })).await.0 == StatusCode::OK {
                finished += 1;
            }
            t.cookie = None;
        }
    }
    report("C8b one single-use invite used by several people at once", finished <= 1, &format!("{sent} e-mails sent, {finished} accounts made"));
}

/// C9: push endpoint moved from one account to another.
#[tokio::test]
async fn c9_push_endpoint_takeover() {
    let mut t = T::new();
    t.signup("pa@example.com", &mut soft()).await;
    let ep = "https://fcm.googleapis.com/fcm/send/victim-phone";
    t.post("/v1/push/subscribe", json!({ "endpoint": ep })).await;
    t.cookie = None;
    t.signup("pb@example.com", &mut soft()).await;
    let s = t.post("/v1/push/subscribe", json!({ "endpoint": ep })).await.0;
    let owner: String = t.st.db.lock().unwrap().query_row("SELECT account_id FROM push_subs WHERE endpoint=?1", [ep], |r| r.get(0)).unwrap();
    let b = t.st.account_for_test("pb@example.com").unwrap();
    accepted("C9 another account claims a known push endpoint", owner != b, &format!("{s}; endpoint now belongs to {}", if owner == b { "the second account" } else { "the first account" }), "the endpoint is a secret URL only that browser knows; moving it lets one browser switch accounts");
}

/// C10: response headers on the web app.
#[tokio::test]
async fn c10_security_headers() {
    let t = T::new();
    let res = t.app.clone().oneshot(Request::builder().uri("/").body(Body::empty()).unwrap()).await.unwrap();
    let h = res.headers();
    let show = |h: &axum::http::HeaderMap, name: &str| h.get(name).map(|v| v.to_str().unwrap_or("").chars().take(80).collect::<String>()).unwrap_or("missing".into());
    for name in ["content-security-policy", "x-content-type-options", "referrer-policy"] {
        report(&format!("C10 header {name}"), h.get(name).is_some(), &show(h, name));
    }
    accepted("C10 header x-frame-options", h.get("x-frame-options").is_some(), &show(h, "x-frame-options"), "the CSP's frame-ancestors 'none' does the same job in every current browser");
    // HSTS only makes sense on an https origin
    let cfg = Config { origin: Url::parse("https://app.costorah.example").unwrap(), db_path: ":memory:".into(), key_path: None, mail_from: "x@example.com".into(), new_key: false };
    let st = Arc::new(AppState::new(cfg, Mailer::memory()).unwrap());
    let res = router(st).oneshot(Request::builder().uri("/").body(Body::empty()).unwrap()).await.unwrap();
    report("C10 header strict-transport-security (https origin)", res.headers().get("strict-transport-security").is_some(), &show(res.headers(), "strict-transport-security"));
}
