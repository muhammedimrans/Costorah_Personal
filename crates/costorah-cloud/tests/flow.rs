//! End-to-end tests of the cloud API with a software passkey: sign-up, sign-in, device enrolment, signed policy.

use aineb_core::cloudproto::{self, b64, PolicyPayload, Signed};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use costorah_cloud::{mail::Mailer, router, AppState, Config};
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
    pub async fn signup(&mut self, email: &str, auth: &mut SoftPasskey) -> Value {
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
        v
    }

    pub async fn login(&mut self, email: &str, auth: &mut SoftPasskey) -> (StatusCode, Value) {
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

    /// Ask to connect a laptop and approve it: (the answer to the approval, its body, the answer to the laptop).
    pub async fn connect(&mut self, key: &SigningKey, machine: Option<&String>) -> (StatusCode, Value, StatusCode) {
        let pk = b64(&key.verifying_key().to_bytes());
        let proof = cloudproto::sign_b64(key, &cloudproto::code_message(&pk, "pc", "windows"));
        let code = self.post("/v1/device/code", json!({ "public_key": pk, "name": "pc", "platform": "windows", "proof": proof, "machine": machine })).await.1;
        let (s, v) = self.post("/v1/device/approve", json!({ "user_code": code["user_code"], "approve": true })).await;
        let dc = code["device_code"].as_str().unwrap();
        let got = self.post("/v1/device/token", json!({ "device_code": dc, "proof": cloudproto::sign_b64(key, &cloudproto::token_message(dc)) })).await.0;
        (s, v, got)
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

fn soft() -> SoftPasskey {
    SoftPasskey::new(true)
}

#[tokio::test]
async fn signup_login_and_sessions() {
    let mut t = T::new();
    let mut a = soft();
    assert_eq!(t.post("/v1/signup/email", json!({ "email": "not-an-email" })).await.0, StatusCode::BAD_REQUEST);
    t.signup("Khan@Example.com ", &mut a).await;
    let (s, me) = t.get("/v1/me").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(me["email"], "khan@example.com");
    assert_eq!(me["passkeys"].as_array().unwrap().len(), 1);

    // sign out, then back in with the passkey
    assert_eq!(t.post("/v1/logout", json!({})).await.0, StatusCode::OK);
    assert!(t.cookie.is_none());
    assert_eq!(t.get("/v1/me").await.0, StatusCode::UNAUTHORIZED);
    let (s, v) = t.login("khan@example.com", &mut a).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(t.get("/v1/me").await.0, StatusCode::OK);

    // a passkey from another authenticator cannot sign in to this account
    let mut b = soft();
    let (s, v) = t.post("/v1/login/start", json!({ "email": "khan@example.com" })).await;
    assert_eq!(s, StatusCode::OK);
    let rcr = serde_json::from_value(v["options"].clone()).unwrap();
    assert!(b.do_authentication(Url::parse(ORIGIN).unwrap(), rcr).is_err(), "unknown credential must not answer");

    // signing up again with the same address: same answer, but the e-mail says "sign in instead" and holds no code
    t.cookie = None;
    assert_eq!(t.post("/v1/signup/email", json!({ "email": "khan@example.com" })).await.0, StatusCode::OK);
    let mail = t.mailer.last_to("khan@example.com").unwrap();
    assert!(mail.contains("already has an account"), "{mail}");
    assert!(!mail.split_whitespace().any(|w| w.len() == 6 && w.chars().all(|c| c.is_ascii_digit())));
    // and no code can be guessed for it
    let (s, _) = t.post("/v1/signup/verify", json!({ "email": "khan@example.com", "code": "000000" })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // unknown address on sign-in
    assert_eq!(t.post("/v1/login/start", json!({ "email": "nobody@example.com" })).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn email_codes_are_limited() {
    let mut t = T::new();
    assert_eq!(t.post("/v1/signup/email", json!({ "email": "a@example.com" })).await.0, StatusCode::OK);
    // resend within a minute is refused
    assert_eq!(t.post("/v1/signup/email", json!({ "email": "a@example.com" })).await.0, StatusCode::TOO_MANY_REQUESTS);
    for _ in 0..5 {
        assert_eq!(t.post("/v1/signup/verify", json!({ "email": "a@example.com", "code": "999999x" })).await.0, StatusCode::BAD_REQUEST);
    }
    // the right code no longer works after five wrong ones
    let mail = t.mailer.last_to("a@example.com").unwrap();
    let code: String = mail.split_whitespace().find(|w| w.len() == 6 && w.chars().all(|c| c.is_ascii_digit())).unwrap().into();
    let (s, v) = t.post("/v1/signup/verify", json!({ "email": "a@example.com", "code": code })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
}

#[tokio::test]
async fn cross_site_writes_are_refused() {
    let mut t = T::new();
    let mut a = soft();
    t.signup("x@example.com", &mut a).await;
    let cookie = t.cookie.clone().unwrap();
    let res = t
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/v1/policy")
                .header("origin", "https://evil.example")
                .header("cookie", cookie)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"rules":[]}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(res.headers().get("content-security-policy").is_some());
}

#[tokio::test]
async fn device_enrolment_and_signed_policy() {
    let mut t = T::new();
    let mut a = soft();
    t.signup("dev@example.com", &mut a).await;
    let key = SigningKey::from_bytes(&[5u8; 32]);
    let tok = t.enroll(&key, "work laptop").await;
    let dev = tok["device_id"].as_str().unwrap().to_string();
    assert_eq!(tok["server_key"], b64(&t.st.server_pubkey()));
    let (_, me) = t.get("/v1/me").await;
    assert_eq!(me["devices"][0]["name"], "work laptop");

    // save a policy on the web; a broken pattern or an unknown field is refused
    assert_eq!(t.req("PUT", "/v1/policy", Some(json!({ "rules": [{ "tool": "Bash", "match": "(", "action": "deny" }] })), &[]).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(t.req("PUT", "/v1/policy", Some(json!({ "rules": [{ "tool": "Bash", "action": "deny", "extra": 1 }] })), &[]).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(t.req("PUT", "/v1/policy", Some(json!({ "rules": [], "limits": [{ "tool": "x", "per_call": -1, "per_day": 1 }] })), &[]).await.0, StatusCode::BAD_REQUEST);
    let pol = json!({ "rules": [{ "tool": "Bash", "match": "prod-db", "action": "deny", "reason": "never touch production" }],
        "limits": [{ "tool": "mcp__stripe__*", "per_call": 5, "per_day": 20, "currency": "USD", "minor_units": true }] });
    let (s, v) = t.req("PUT", "/v1/policy", Some(pol.clone()), &[]).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // the first passkey was the first change
    assert_eq!(v["version"], 2);

    // the device fetches it, signed by the cloud
    let (s, v) = t.signed(&key, &dev, "GET", "/v1/device/policy", None, "0123456789abcdef0123456789abcdef").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let sp: Signed = serde_json::from_value(v).unwrap();
    let p: PolicyPayload = serde_json::from_slice(&sp.open(&t.st.server_pubkey(), "policy").unwrap()).unwrap();
    assert_eq!((p.version, p.device.as_str(), p.rules.len(), p.limits.len()), (2, dev.as_str(), 1, 1));

    // replaying the same signed request is refused; so is a wrong key, and an unsigned request
    let (s, _) = t.signed(&key, &dev, "GET", "/v1/device/policy", None, "0123456789abcdef0123456789abcdef").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let wrong = SigningKey::from_bytes(&[6u8; 32]);
    assert_eq!(t.signed(&wrong, &dev, "GET", "/v1/device/policy", None, "11111111111111111111111111111111").await.0, StatusCode::UNAUTHORIZED);
    let saved = t.cookie.take();
    assert_eq!(t.get("/v1/device/policy").await.0, StatusCode::UNAUTHORIZED);
    t.cookie = saved;

    // renaming works; the Pause button that did nothing is gone (CP-38); removing the device cuts it off
    let (_, me) = t.get("/v1/me").await;
    let id = me["devices"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(t.req("PATCH", &format!("/v1/devices/{id}"), Some(json!({ "paused": true })), &[]).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(t.req("PATCH", &format!("/v1/devices/{id}"), Some(json!({ "name": "work" })), &[]).await.0, StatusCode::OK);
    let (s, hb) = t.signed(&key, &dev, "POST", "/v1/device/heartbeat", Some(json!({})), "22222222222222222222222222222222").await;
    assert_eq!(s, StatusCode::OK);
    assert!(hb.get("paused").is_none() && hb["policy_version"].is_i64(), "{hb}");
    assert_eq!(t.req("DELETE", &format!("/v1/devices/{id}"), None, &[]).await.0, StatusCode::OK);
    let (s, v) = t.signed(&key, &dev, "POST", "/v1/device/heartbeat", Some(json!({})), "33333333333333333333333333333333").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(v["error"].as_str().unwrap().contains("not enrolled"), "{v}");

    // another account cannot see or touch this account's devices
    let mut t2_auth = soft();
    let saved = t.cookie.take();
    t.signup("other@example.com", &mut t2_auth).await;
    let (_, me2) = t.get("/v1/me").await;
    assert_eq!(me2["devices"].as_array().unwrap().len(), 0);
    t.cookie = saved;
}

#[tokio::test]
async fn device_codes_can_be_denied_and_need_a_valid_proof() {
    let mut t = T::new();
    let mut a = soft();
    t.signup("d@example.com", &mut a).await;
    let key = SigningKey::from_bytes(&[9u8; 32]);
    let pk = b64(&key.verifying_key().to_bytes());
    // proof made for another name is refused
    let proof = cloudproto::sign_b64(&key, &cloudproto::code_message(&pk, "a", "linux"));
    assert_eq!(t.post("/v1/device/code", json!({ "public_key": pk, "name": "b", "platform": "linux", "proof": proof })).await.0, StatusCode::BAD_REQUEST);
    let proof = cloudproto::sign_b64(&key, &cloudproto::code_message(&pk, "b", "linux"));
    let (_, code) = t.post("/v1/device/code", json!({ "public_key": pk, "name": "b", "platform": "linux", "proof": proof })).await;
    assert_eq!(t.post("/v1/device/approve", json!({ "user_code": code["user_code"], "approve": false })).await.0, StatusCode::OK);
    let dc = code["device_code"].as_str().unwrap();
    let (s, v) = t.post("/v1/device/token", json!({ "device_code": dc, "proof": cloudproto::sign_b64(&key, &cloudproto::token_message(dc)) })).await;
    assert_eq!((s, v["error"].as_str()), (StatusCode::BAD_REQUEST, Some("access_denied")));
    // approving needs a signed-in session
    t.cookie = None;
    let proof = cloudproto::sign_b64(&key, &cloudproto::code_message(&pk, "b", "linux"));
    let (_, code) = t.post("/v1/device/code", json!({ "public_key": pk, "name": "b", "platform": "linux", "proof": proof })).await;
    assert_eq!(t.post("/v1/device/approve", json!({ "user_code": code["user_code"], "approve": true })).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn web_pages_are_served() {
    let mut t = T::new();
    let res = t.app.clone().oneshot(Request::builder().uri("/device?code=ABCD-EFGH").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = t.app.clone().oneshot(Request::builder().uri("/app.js").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(res.headers()["content-type"], "text/javascript; charset=utf-8");
    let (s, v) = t.get("/v1/server-key").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["server_key"], b64(&t.st.server_pubkey()));
}

// ---------- Phase 4: phone approvals and the remote kill switch ----------

/// What a browser's `navigator.credentials.get()` returns for our own challenge, from the software passkey.
fn assert_with(a: &mut SoftPasskey, challenge: &[u8], creds: &[String]) -> aineb_core::passkey::Assertion {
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

/// A signed device request sent on its own task (for long polls).
fn spawn_signed(t: &T, key: &SigningKey, device: &str, method: &str, path: &str, nonce: &str) -> tokio::task::JoinHandle<(StatusCode, Value, std::time::Duration)> {
    let h = cloudproto::sign_request(key, device, method, path, b"", costorah_cloud::now(), nonce);
    let mut b = Request::builder().method(method).uri(path);
    for (k, v) in h {
        b = b.header(k, v);
    }
    let req = b.body(Body::empty()).unwrap();
    let app = t.app.clone();
    tokio::spawn(async move {
        let t0 = std::time::Instant::now();
        let res = app.oneshot(req).await.unwrap();
        let s = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (s, serde_json::from_slice(&bytes).unwrap_or(Value::Null), t0.elapsed())
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phone_approvals_and_remote_kill() {
    use aineb_core::cloudproto::KillPayload;
    use aineb_core::passkey;
    let mut t = T::new();
    let mut a = soft();
    t.signup("khan@example.com", &mut a).await;
    let key = SigningKey::from_bytes(&[11u8; 32]);
    let dev = t.enroll(&key, "work laptop").await;
    let device = dev["device_id"].as_str().unwrap().to_string();
    let account = t.st.account_for_test("khan@example.com").unwrap();

    // the passkey reaches the laptop inside the signed policy
    let (s, v) = t.signed(&key, &device, "GET", "/v1/device/policy", None, &"a1".repeat(16)).await;
    assert_eq!(s, StatusCode::OK);
    let sp: Signed = serde_json::from_value(v).unwrap();
    let p: PolicyPayload = serde_json::from_slice(&sp.open(&t.st.server_pubkey(), "policy").unwrap()).unwrap();
    assert_eq!(p.approvers.len(), 1);
    assert_eq!(p.approvers[0].alg, "ES256");
    let approvers = p.approvers.clone();

    // this phone subscribes to pushes; only browser push services are accepted
    assert_eq!(t.post("/v1/push/subscribe", json!({ "endpoint": "https://fcm.googleapis.com/fcm/send/phone1" })).await.0, StatusCode::OK);
    assert_eq!(t.post("/v1/push/subscribe", json!({ "endpoint": "https://127.0.0.1/steal" })).await.0, StatusCode::BAD_REQUEST);

    // the laptop asks, and waits for the answer
    let ah = "ab".repeat(32);
    let id = "req_aaaaaaaaaaaaaaaa";
    let (s, v) = t.signed(&key, &device, "POST", "/v1/device/approvals", Some(json!({ "id": id, "tool": "Bash", "summary": "git push --force origin main", "action_hash": ah, "expires_in": 60 })), &"a2".repeat(16)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let waiter = spawn_signed(&t, &key, &device, "GET", &format!("/v1/device/approvals/{id}?wait=20"), &"a3".repeat(16));
    let started = std::time::Instant::now();
    for _ in 0..50 {
        if !t.st.pusher.sent().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(t.st.pusher.sent(), vec!["https://fcm.googleapis.com/fcm/send/phone1".to_string()], "the phone was woken");

    // the phone sees it, with what it needs to sign
    let (s, list) = t.get("/v1/approvals").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(list["pending"][0]["summary"], "git push --force origin main");
    assert_eq!(list["pending"][0]["device"], "work laptop");
    let creds: Vec<String> = serde_json::from_value(list["credentials"].clone()).unwrap();
    // approving needs the passkey, over this exact request
    assert_eq!(t.post(&format!("/v1/approvals/{id}"), json!({ "decision": "approve" })).await.0, StatusCode::BAD_REQUEST);
    let wrong = assert_with(&mut a, &passkey::approval_challenge(&device, id, &ah, "deny"), &creds);
    assert_eq!(t.post(&format!("/v1/approvals/{id}"), json!({ "decision": "approve", "assertion": wrong })).await.0, StatusCode::FORBIDDEN);
    let good = assert_with(&mut a, &passkey::approval_challenge(&device, id, &ah, "approve"), &creds);
    let (s, v) = t.post(&format!("/v1/approvals/{id}"), json!({ "decision": "approve", "assertion": good })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v, _) = waiter.await.unwrap();
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["status"], "approved");
    assert!(started.elapsed() < std::time::Duration::from_secs(10), "approval round trip {:?}", started.elapsed());
    // the laptop checks the passkey itself
    let got: passkey::Assertion = serde_json::from_value(v["assertion"].clone()).unwrap();
    assert!(passkey::verify(&approvers, "localhost", ORIGIN, &passkey::approval_challenge(&device, id, &ah, "approve"), &got).is_ok());
    assert!(passkey::verify(&approvers, "localhost", ORIGIN, &passkey::approval_challenge(&device, id, &"cd".repeat(32), "approve"), &got).is_err(), "not valid for another action");
    // answered once only
    assert_eq!(t.post(&format!("/v1/approvals/{id}"), json!({ "decision": "deny" })).await.0, StatusCode::CONFLICT);

    // denying needs no passkey; a request the laptop cancelled cannot be answered
    let id2 = "req_bbbbbbbbbbbbbbbb";
    t.signed(&key, &device, "POST", "/v1/device/approvals", Some(json!({ "id": id2, "tool": "Bash", "summary": "rm -rf build", "action_hash": ah, "expires_in": 60 })), &"a4".repeat(16)).await;
    assert_eq!(t.post(&format!("/v1/approvals/{id2}"), json!({ "decision": "deny" })).await.0, StatusCode::OK);
    let (_, v) = t.signed(&key, &device, "GET", &format!("/v1/device/approvals/{id2}?wait=0"), None, &"a5".repeat(16)).await;
    assert_eq!(v["status"], "denied");
    let id3 = "req_cccccccccccccccc";
    t.signed(&key, &device, "POST", "/v1/device/approvals", Some(json!({ "id": id3, "tool": "Bash", "summary": "x", "action_hash": ah, "expires_in": 60 })), &"a6".repeat(16)).await;
    let (_, v) = t.signed(&key, &device, "POST", &format!("/v1/device/approvals/{id3}/cancel"), None, &"a7".repeat(16)).await;
    assert_eq!(v["status"], "cancelled");
    assert_eq!(t.post(&format!("/v1/approvals/{id3}"), json!({ "decision": "deny" })).await.0, StatusCode::CONFLICT);
    // another device cannot read this device's requests
    let other = SigningKey::from_bytes(&[12u8; 32]);
    let dev2 = t.enroll(&other, "second laptop").await;
    let (s, _) = t.signed(&other, dev2["device_id"].as_str().unwrap(), "GET", &format!("/v1/device/approvals/{id}?wait=0"), None, &"a8".repeat(16)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // remote kill: "on" reaches a waiting laptop at once, signed by the cloud
    let (_, ev) = t.signed(&key, &device, "GET", "/v1/device/events?kill=0&policy=999&wait=0", None, &"a9".repeat(16)).await;
    assert!(ev["kill"].is_null());
    let waiter = spawn_signed(&t, &key, &device, "GET", "/v1/device/events?kill=0&policy=999&wait=20", &"b1".repeat(16));
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let (s, v) = t.post("/v1/kill", json!({ "on": true })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, ev, took) = waiter.await.unwrap();
    assert_eq!(s, StatusCode::OK);
    assert!(took < std::time::Duration::from_secs(5), "kill took {took:?}");
    let ks: Signed = serde_json::from_value(ev["kill"]["signed"].clone()).unwrap();
    let kp: KillPayload = serde_json::from_slice(&ks.open(&t.st.server_pubkey(), "kill").unwrap()).unwrap();
    assert_eq!((kp.on, kp.seq, kp.account.as_str()), (true, 1, account.as_str()));
    // "off" needs the passkey, over the next kill state
    assert_eq!(t.post("/v1/kill", json!({ "on": false })).await.0, StatusCode::BAD_REQUEST);
    let (_, k) = t.get("/v1/kill").await;
    assert_eq!(k["next_seq"], 2);
    let stale = assert_with(&mut a, &passkey::kill_off_challenge(&account, 1), &creds);
    assert_eq!(t.post("/v1/kill", json!({ "on": false, "assertion": stale })).await.0, StatusCode::FORBIDDEN);
    let off = assert_with(&mut a, &passkey::kill_off_challenge(&account, 2), &creds);
    assert_eq!(t.post("/v1/kill", json!({ "on": false, "assertion": off })).await.0, StatusCode::OK);
    let (_, ev) = t.signed(&key, &device, "GET", "/v1/device/events?kill=1&policy=999&wait=5", None, &"b2".repeat(16)).await;
    assert_eq!(ev["kill"]["on"], false);
    let got: passkey::Assertion = serde_json::from_value(ev["kill"]["assertion"].clone()).unwrap();
    assert!(passkey::verify(&approvers, "localhost", ORIGIN, &passkey::kill_off_challenge(&account, 2), &got).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deleted_files_are_put_back_from_the_phone() {
    use aineb_core::passkey;
    let mut t = T::new();
    let mut a = soft();
    t.signup("khan@example.com", &mut a).await;
    let (key, other) = (SigningKey::from_bytes(&[11u8; 32]), SigningKey::from_bytes(&[12u8; 32]));
    let device = t.enroll(&key, "work laptop").await["device_id"].as_str().unwrap().to_string();
    let second = t.enroll(&other, "second laptop").await["device_id"].as_str().unwrap().to_string();
    t.post("/v1/push/subscribe", json!({ "endpoint": "https://fcm.googleapis.com/fcm/send/phone1" })).await;
    let ts = costorah_cloud::now() - 5;
    let file = |c: char, name: &str| json!({ "offer": c.to_string().repeat(64), "file": name, "project": "shop", "agent": "cursor", "ts": ts });
    let mut n = 0;
    let mut nonce = || {
        n += 1;
        format!("{n:032x}")
    };

    // a file somebody deleted on purpose wakes nobody; files that went away unasked do
    let (s, v) = t.signed(&key, &device, "POST", "/v1/device/undo", Some(json!({ "files": [file('a', "src/a.txt")] })), &nonce()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(t.st.pusher.sent().is_empty());
    t.signed(&key, &device, "POST", "/v1/device/undo", Some(json!({ "files": [file('a', "src/a.txt"), file('b', "src/b\n.txt")], "news": true })), &nonce()).await;
    for _ in 0..50 {
        if !t.st.pusher.sent().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(t.st.pusher.sent().len(), 1);
    // bad lists are refused
    for bad in [json!({ "files": [file('G', "x")] }), json!({ "files": (0..61).map(|_| file('c', "x")).collect::<Vec<_>>() }), json!({})] {
        assert_eq!(t.signed(&key, &device, "POST", "/v1/device/undo", Some(bad), &nonce()).await.0, StatusCode::BAD_REQUEST);
    }

    let (s, v) = t.get("/v1/undo").await;
    assert_eq!(s, StatusCode::OK);
    let names: Vec<&str> = v["files"].as_array().unwrap().iter().map(|f| f["file"].as_str().unwrap()).collect();
    assert_eq!(names, ["src/a.txt", "src/b .txt"]);
    assert_eq!((v["files"][0]["news"].clone(), v["files"][1]["news"].clone()), (json!(false), json!(true)));
    let creds: Vec<String> = serde_json::from_value(v["credentials"].clone()).unwrap();
    let (at, oa) = (v["now"].as_i64().unwrap(), "a".repeat(64));
    let body = |dev: &str, offers: Vec<String>, x: passkey::Assertion| json!({ "device_id": dev, "offers": offers, "asked_at": at, "assertion": x });

    // signed for another laptop, another file, or not at all
    let wrong = assert_with(&mut a, &passkey::undo_challenge(&second, at, std::slice::from_ref(&oa)), &creds);
    assert_eq!(t.post("/v1/undo", body(&device, vec![oa.clone()], wrong)).await.0, StatusCode::FORBIDDEN);
    let wrong = assert_with(&mut a, &passkey::undo_challenge(&device, at, &["b".repeat(64)]), &creds);
    assert_eq!(t.post("/v1/undo", body(&device, vec![oa.clone()], wrong)).await.0, StatusCode::FORBIDDEN);
    assert!(t.post("/v1/undo", json!({ "device_id": device, "offers": [oa], "asked_at": at })).await.0.is_client_error());

    // signed: the waiting laptop hears it at once, another laptop does not
    let waiter = spawn_signed(&t, &key, &device, "GET", "/v1/device/events?kill=0&policy=999&undo=1&wait=20", &nonce());
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let good = assert_with(&mut a, &passkey::undo_challenge(&device, at, std::slice::from_ref(&oa)), &creds);
    let (s, v) = t.post("/v1/undo", body(&device, vec![oa.clone()], good.clone())).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(t.post("/v1/undo", body(&device, vec![oa.clone()], good)).await.0, StatusCode::CONFLICT, "asked once");
    let (_, ev, took) = waiter.await.unwrap();
    assert!(took < std::time::Duration::from_secs(5), "{took:?}");
    assert_eq!(ev["undo"][0]["offers"], json!([oa]));
    let id = ev["undo"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(t.signed(&other, &second, "GET", "/v1/device/events?kill=0&policy=999&undo=1&wait=0", None, &nonce()).await.1["undo"], json!([]));
    assert_eq!(t.signed(&other, &second, "POST", &format!("/v1/device/undo/{id}/done"), Some(json!({ "back": [oa] })), &nonce()).await.0, StatusCode::NOT_FOUND);
    // an older laptop, which cannot put files back, is not told and not woken again and again
    assert_eq!(t.signed(&key, &device, "GET", "/v1/device/events?kill=0&policy=999&wait=0", None, &nonce()).await.1["undo"], json!([]));

    // the laptop's answer shows on the phone, and stays there when the file leaves the list
    assert_eq!(t.signed(&key, &device, "POST", &format!("/v1/device/undo/{id}/done"), Some(json!({ "back": [oa] })), &nonce()).await.0, StatusCode::OK);
    t.signed(&key, &device, "POST", "/v1/device/undo", Some(json!({ "files": [] })), &nonce()).await;
    let (_, v) = t.get("/v1/undo").await;
    assert_eq!(v["files"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!((v["files"][0]["state"].as_str(), v["files"][0]["listed"].as_bool()), (Some("back"), Some(false)));

    // another account sees nothing of it
    let mut b = soft();
    t.signup("other@example.com", &mut b).await;
    assert_eq!(t.get("/v1/undo").await.1["files"], json!([]));
}

#[tokio::test]
async fn phone_pages_are_served() {
    let mut t = T::new();
    for (path, ct) in [("/sw.js", "javascript"), ("/manifest.webmanifest", "manifest"), ("/icon.svg", "svg"), ("/approve", "html"), ("/fonts/outfit.woff2", "font/woff2"), ("/apple-touch-icon.png", "image/png"), ("/icon-192.png", "image/png"), ("/icon-512.png", "image/png"), ("/icon-maskable-512.png", "image/png"), ("/badge-96.png", "image/png")] {
        let res = t.app.clone().oneshot(Request::builder().uri(path).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{path}");
        assert!(res.headers()["content-type"].to_str().unwrap().contains(ct), "{path}");
    }
    assert!(t.get("/v1/push/key").await.1["key"].as_str().unwrap().len() > 80);
    assert_eq!(t.get("/v1/approvals").await.0, StatusCode::UNAUTHORIZED);
}

/// A stand-in for the Stripe API on a local port: records each form it gets and answers with a page address.
async fn fake_stripe() -> (String, Arc<std::sync::Mutex<Vec<(String, String)>>>) {
    use axum::routing::post;
    let seen = Arc::new(std::sync::Mutex::new(vec![]));
    let s1 = seen.clone();
    let s2 = seen.clone();
    let s3 = seen.clone();
    let app = axum::Router::new()
        .route("/v1/checkout/sessions", post(move |body: String| async move {
            s1.lock().unwrap().push(("checkout".into(), body));
            axum::Json(json!({ "id": "cs_test_1", "url": "https://checkout.stripe.com/c/pay/cs_test_1" }))
        }))
        .route("/v1/billing_portal/sessions", post(move |body: String| async move {
            s2.lock().unwrap().push(("portal".into(), body));
            axum::Json(json!({ "url": "https://billing.stripe.com/p/session/test_1" }))
        }))
        .route("/v1/subscriptions/{id}", axum::routing::delete(move |axum::extract::Path(id): axum::extract::Path<String>| async move {
            s3.lock().unwrap().push(("cancel".into(), id.clone()));
            if id == "sub_down" { (StatusCode::INTERNAL_SERVER_ERROR, axum::Json(json!({}))) } else { (StatusCode::OK, axum::Json(json!({ "id": id, "status": "canceled" }))) }
        }));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{addr}"), seen)
}

const WHSEC: &str = "whsec_test_secret";

async fn hook(t: &mut T, ev: Value) -> (StatusCode, Value) {
    let body = ev.to_string();
    let sig = costorah_cloud::billing::sign_webhook(WHSEC, body.as_bytes(), costorah_cloud::now());
    let saved = t.cookie.take();
    let res = t.app.clone().oneshot(Request::builder().method("POST").uri("/v1/stripe/webhook").header("stripe-signature", sig).header("content-type", "application/json").body(Body::from(body)).unwrap()).await.unwrap();
    t.cookie = saved;
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plans_checkout_and_webhooks() {
    let (api, seen) = fake_stripe().await;
    let stripe = costorah_cloud::billing::Stripe { secret: "sk_test_x".into(), webhook_secret: WHSEC.into(), price_pro: "price_pro".into(), price_power: Some("price_power".into()), api, live: false };
    let mut t = T::with_billing(stripe);
    let mut a = soft();
    t.signup("khan@example.com", &mut a).await;
    let account = t.st.account_for_test("khan@example.com").unwrap();

    let (s, b) = t.get("/v1/billing").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!((b["enabled"].as_bool(), b["plan"].as_str(), b["devices"]["limit"].as_i64(), b["phone"].as_bool()), (Some(true), Some("free"), Some(1), Some(true)));

    // Free: one laptop, phone approvals included
    let k1 = SigningKey::from_bytes(&[11u8; 32]);
    let d1 = t.enroll(&k1, "laptop one").await;
    let dev1 = d1["device_id"].as_str().unwrap().to_string();
    let k2 = SigningKey::from_bytes(&[12u8; 32]);
    let pk2 = b64(&k2.verifying_key().to_bytes());
    let (_, code) = t.post("/v1/device/code", json!({ "public_key": pk2, "name": "two", "platform": "linux", "proof": cloudproto::sign_b64(&k2, &cloudproto::code_message(&pk2, "two", "linux")) })).await;
    let (s, v) = t.post("/v1/device/approve", json!({ "user_code": code["user_code"], "approve": true })).await;
    assert_eq!(s, StatusCode::PAYMENT_REQUIRED, "{v}");
    assert!(v["error"].as_str().unwrap().contains("Your Free plan allows 1 laptop."), "{v}");
    let ask = json!({ "id": "req_billing_test_000001", "tool": "Bash", "summary": "Bash: git push --force", "action_hash": "ab".repeat(32), "expires_in": 30 });
    let ask2 = json!({ "id": "req_billing_test_000002", "tool": "Bash", "summary": "Bash: git push --force", "action_hash": "ab".repeat(32), "expires_in": 30 });
    // the laptop's settings page shows the plan
    assert_eq!(t.signed(&k1, &dev1, "POST", "/v1/device/heartbeat", Some(json!({})), &"b0".repeat(16)).await.1["plan"], "free");
    let (s, v) = t.signed(&k1, &dev1, "POST", "/v1/device/approvals", Some(ask), &"b1".repeat(16)).await;
    assert_eq!(s, StatusCode::OK, "phone approvals are part of Free: {v}");
    // stopping agents is never behind a plan
    let (s, _) = t.post("/v1/kill", json!({ "on": true })).await;
    assert_eq!(s, StatusCode::OK);

    // checkout: a page on Stripe, for this account and plan
    assert_eq!(t.post("/v1/billing/checkout", json!({ "plan": "free" })).await.0, StatusCode::BAD_REQUEST);
    let (s, v) = t.post("/v1/billing/checkout", json!({ "plan": "pro" })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["url"].as_str().unwrap().starts_with("https://checkout.stripe.com/"));
    let form = seen.lock().unwrap().last().unwrap().1.clone();
    assert!(form.contains("price_pro") && form.contains(&account) && form.contains("mode=subscription") && form.contains("customer_email=khan%40example.com"), "{form}");
    assert_eq!(t.post("/v1/billing/portal", json!({})).await.0, StatusCode::BAD_REQUEST, "nothing to manage yet");

    // webhooks: forged ones are refused
    let done = json!({ "id": "evt_1", "type": "checkout.session.completed", "livemode": false,
        "data": { "object": { "client_reference_id": account, "customer": "cus_1", "subscription": "sub_1", "payment_status": "paid", "metadata": { "plan": "pro", "account": account } } } });
    let bad = t.app.clone().oneshot(Request::builder().method("POST").uri("/v1/stripe/webhook").header("stripe-signature", "t=1,v1=00").body(Body::from(done.to_string())).unwrap()).await.unwrap();
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    let mut live = done.clone();
    live["id"] = json!("evt_live");
    live["livemode"] = json!(true);
    assert_eq!(hook(&mut t, live).await.0, StatusCode::BAD_REQUEST, "live event on a test server");
    let mut unsaid = done.clone();
    unsaid["id"] = json!("evt_unsaid");
    unsaid.as_object_mut().unwrap().remove("livemode");
    assert_eq!(hook(&mut t, unsaid).await.0, StatusCode::BAD_REQUEST, "an event that does not say which mode it is from");
    let mut unpaid = done.clone();
    unpaid["id"] = json!("evt_unpaid");
    unpaid["data"]["object"]["payment_status"] = json!("unpaid");
    assert_eq!(hook(&mut t, unpaid).await.1["handled"], false, "a checkout that is not paid yet grants nothing");
    let (s, v) = hook(&mut t, done.clone()).await;
    assert_eq!((s, v["handled"].as_bool()), (StatusCode::OK, Some(true)));
    assert_eq!(hook(&mut t, done).await.1["duplicate"], true);
    let (_, b) = t.get("/v1/billing").await;
    assert_eq!((b["plan"].as_str(), b["devices"]["limit"].as_i64(), b["can_manage"].as_bool()), (Some("pro"), Some(3), Some(true)));

    // Pro: the second laptop works, and the phone as before
    let (s, _) = t.post("/v1/device/approve", json!({ "user_code": code["user_code"], "approve": true })).await;
    assert_eq!(s, StatusCode::OK);
    let dc = code["device_code"].as_str().unwrap().to_string();
    let (s, v) = t.post("/v1/device/token", json!({ "device_code": dc, "proof": cloudproto::sign_b64(&k2, &cloudproto::token_message(&dc)) })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = t.signed(&k1, &dev1, "POST", "/v1/device/approvals", Some(ask2), &"b2".repeat(16)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(t.post("/v1/billing/checkout", json!({ "plan": "power" })).await.0, StatusCode::CONFLICT, "one subscription per account");
    let (s, v) = t.post("/v1/billing/portal", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(seen.lock().unwrap().last().unwrap().1.contains("customer=cus_1"));

    // a failed payment keeps the plan while Stripe retries; cancelling goes back to Free
    let upd = |id: &str, status: &str, price: &str| json!({ "id": id, "type": "customer.subscription.updated", "livemode": false,
        "data": { "object": { "id": "sub_1", "customer": "cus_1", "status": status, "current_period_end": 1900000000,
            "items": { "data": [{ "price": { "id": price } }] } } } });
    assert_eq!(hook(&mut t, upd("evt_2", "past_due", "price_power")).await.1["handled"], true);
    let (_, b) = t.get("/v1/billing").await;
    assert_eq!((b["plan"].as_str(), b["status"].as_str(), b["until"].as_i64()), (Some("power"), Some("past_due"), Some(1900000000)));
    let del = json!({ "id": "evt_3", "type": "customer.subscription.deleted", "livemode": false,
        "data": { "object": { "id": "sub_1", "customer": "cus_1", "status": "canceled", "items": { "data": [{ "price": { "id": "price_power" } }] } } } });
    assert_eq!(hook(&mut t, del).await.1["handled"], true);
    let (_, b) = t.get("/v1/billing").await;
    assert_eq!((b["plan"].as_str(), b["devices"]["used"].as_i64()), (Some("free"), Some(2)));
    // laptops already joined keep working after a downgrade
    let (s, _) = t.signed(&k1, &dev1, "GET", "/v1/device/policy", None, &"b3".repeat(16)).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn without_billing_everything_is_on() {
    let mut t = T::new();
    let mut a = soft();
    t.signup("k@example.com", &mut a).await;
    let (_, b) = t.get("/v1/billing").await;
    assert_eq!((b["enabled"].as_bool(), b["plan"].as_str(), b["phone"].as_bool()), (Some(false), Some("unlimited"), Some(true)));
    assert!(b["devices"]["limit"].is_null());
    assert_eq!(t.post("/v1/billing/checkout", json!({ "plan": "pro" })).await.0, StatusCode::NOT_FOUND);
    let k1 = SigningKey::from_bytes(&[21u8; 32]);
    let k2 = SigningKey::from_bytes(&[22u8; 32]);
    t.enroll(&k1, "one").await;
    t.enroll(&k2, "two").await;
}

fn plans_state(mode: costorah_cloud::beta::Signup, db: &str, days: i64) -> T {
    let mailer = Mailer::memory();
    let cfg = Config { origin: Url::parse(ORIGIN).unwrap(), db_path: db.into(), key_path: None, mail_from: "Costorah <no-reply@localhost>".into(), new_key: false };
    let st = AppState::new(cfg, mailer.clone()).unwrap().with_pusher(costorah_cloud::push::Pusher::memory()).with_signup(mode).with_plans(Some(days), costorah_cloud::now()).unwrap();
    let st = Arc::new(st);
    T { app: router(st.clone()), st, mailer, cookie: None }
}

/// One laptop is in one account: not with its key, and not with a new key on the same computer.
#[tokio::test]
async fn one_laptop_one_account() {
    let mut t = plans_state(costorah_cloud::beta::Signup::Open, ":memory:", 30);
    let mut a = soft();
    t.signup("ana@example.com", &mut a).await;
    let (k1, k2, k3) = (SigningKey::from_bytes(&[51u8; 32]), SigningKey::from_bytes(&[52u8; 32]), SigningKey::from_bytes(&[53u8; 32]));
    let (pc, other_pc) = (b64(&[7u8; 32]), b64(&[8u8; 32]));
    // connected with an older version, which does not say which computer it is; the new one says it with its next check-in
    let d = t.enroll(&k1, "ana-pc").await["device_id"].as_str().unwrap().to_string();
    let (s, _) = t.signed(&k1, &d, "POST", "/v1/device/heartbeat", Some(json!({ "seals": true, "machine": pc })), &"a1".repeat(16)).await;
    assert_eq!(s, StatusCode::OK);

    t.cookie = None;
    let mut b = soft();
    t.signup("ben@example.com", &mut b).await;
    for (key, machine) in [(&k1, None), (&k1, Some(&other_pc)), (&k2, Some(&pc))] {
        let (s, v, _) = t.connect(key, machine).await;
        assert_eq!(s, StatusCode::CONFLICT, "{v}");
        assert!(v["error"].as_str().unwrap().contains("another Costorah account") && !v.to_string().contains("ana"), "{v}");
    }
    assert!(!t.mailer.last_to("ben@example.com").unwrap().contains("just connected"), "no mail about a laptop that did not come");
    // another computer is welcome, and a made-up number counts for nothing
    assert_eq!(t.connect(&k2, Some(&other_pc)).await.2, StatusCode::OK);
    assert_eq!(t.connect(&k3, Some(&"x".repeat(43 * 2))).await.2, StatusCode::OK);

    // 91 days without a word: the computer may go on, and its old owner hears of it
    t.st.db().execute("UPDATE devices SET last_seen=last_seen-91*86400 WHERE id=?1", [&d]).unwrap();
    let k4 = SigningKey::from_bytes(&[54u8; 32]);
    assert_eq!(t.connect(&k4, Some(&pc)).await.2, StatusCode::OK);
    assert!(t.mailer.last_to("ana@example.com").unwrap().contains("is no longer in yours"));
    assert_eq!(t.signed(&k1, &d, "POST", "/v1/device/heartbeat", Some(json!({})), &"a2".repeat(16)).await.0, StatusCode::UNAUTHORIZED);
}

/// Thirty free days of Pro, then Free, with one mail; nothing is taken from the laptops that are there.
#[tokio::test]
async fn free_days_and_their_mails() {
    use costorah_cloud::{beta::Signup, now, plans::{mails, TRIAL_DAYS}};
    const DAY: i64 = 86400;
    let mut t = plans_state(Signup::Open, ":memory:", TRIAL_DAYS);
    assert_eq!(t.get("/v1/signup/mode").await.1["trial_days"], 30);
    let mut a = soft();
    t.signup("ana@example.com", &mut a).await;
    let b = t.get("/v1/billing").await.1;
    assert_eq!((b["enabled"].as_bool(), b["plan"].as_str(), b["why"].as_str(), b["phone"].as_bool()), (Some(true), Some("pro"), Some("trial"), Some(true)));
    let left = b["until"].as_i64().unwrap() - now();
    assert!((TRIAL_DAYS * DAY - 60..=TRIAL_DAYS * DAY).contains(&left), "{left}");
    let (k1, k2) = (SigningKey::from_bytes(&[31u8; 32]), SigningKey::from_bytes(&[32u8; 32]));
    t.enroll(&k1, "one").await;
    t.enroll(&k2, "two").await;
    // a new account is not told that its days began (its page says so), and nothing is sent before they end
    assert_eq!(mails(&t.st, now()) + mails(&t.st, now() + TRIAL_DAYS * DAY - 120), 0);

    // an account from before the plans: a mail when the days begin
    t.st.db().execute("INSERT INTO accounts (id, email, user_handle, created_at) VALUES ('acc_old', 'old@example.com', '', 1000)", []).unwrap();
    assert_eq!(mails(&t.st, now()), 1);
    assert!(t.mailer.last_to("old@example.com").unwrap().contains("free of charge until"));
    assert_eq!(mails(&t.st, now()), 0, "once");

    // thirty days later
    assert_eq!(mails(&t.st, now() + TRIAL_DAYS * DAY), 2);
    for who in ["ana@example.com", "old@example.com"] {
        let m = t.mailer.last_to(who).unwrap();
        assert!(m.contains("30 free days of Costorah Pro are over") && m.contains("Nothing was charged") && m.contains("keeps protecting") && m.contains("Approvals on your phone stay"), "{m}");
    }
    assert_eq!(mails(&t.st, now() + (TRIAL_DAYS + 1) * DAY), 0, "once");
}

/// What an account can do when it has no free days (left).
#[tokio::test]
async fn after_the_free_days() {
    use costorah_cloud::beta::Signup;
    let mut t = plans_state(Signup::Open, ":memory:", 0);
    let mut a = soft();
    t.signup("ana@example.com", &mut a).await;
    let b = t.get("/v1/billing").await.1;
    assert_eq!((b["plan"].as_str(), b["why"].as_str(), b["devices"]["limit"].as_i64()), (Some("free"), Some("free"), Some(1)));
    let k = SigningKey::from_bytes(&[33u8; 32]);
    let dev = t.enroll(&k, "one").await["device_id"].as_str().unwrap().to_string();
    let ask = json!({ "id": "req_trial_test_0000001", "tool": "Bash", "summary": "x", "action_hash": "ab".repeat(32), "expires_in": 30 });
    assert_eq!(t.signed(&k, &dev, "POST", "/v1/device/approvals", Some(ask), &"c1".repeat(16)).await.0, StatusCode::OK, "the phone stays on Free");
    assert_eq!(t.post("/v1/kill", json!({ "on": true })).await.0, StatusCode::OK, "stopping agents is never behind a plan");
    assert_eq!(t.signed(&k, &dev, "GET", "/v1/device/policy", None, &"c2".repeat(16)).await.0, StatusCode::OK);
}

/// A plan key opens everything for an account, works as an invite too, and cannot be used twice or guessed into.
#[tokio::test]
async fn plan_keys() {
    use costorah_cloud::{beta, beta::Signup, billing::Plan, now, plans::{mails, Grant}};
    let mut t = plans_state(Signup::Invite, ":memory:", 0);
    let make = |t: &T, uses: u32, plan: Plan, days: Option<i64>| beta::create_with(&t.st.db(), 1, uses, 30, "test", Some(&Grant { plan, days }), now()).unwrap().remove(0);
    let owner = make(&t, 3, Plan::Unlimited, None);
    let mut a = soft();
    // a new account with the key as its invite code
    assert_eq!(t.post("/v1/signup/email", json!({ "email": "khan@example.com", "invite": owner })).await.0, StatusCode::OK);
    let code = mailed_code(&t, "khan@example.com");
    let (s, v) = t.post("/v1/signup/verify", json!({ "email": "khan@example.com", "code": code, "invite": owner })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let v = t.post("/v1/passkeys/start", json!({})).await.1;
    let cred = a.do_registration(Url::parse(ORIGIN).unwrap(), serde_json::from_value(v["options"].clone()).unwrap()).unwrap();
    assert_eq!(t.post("/v1/passkeys/finish", json!({ "ceremony": v["ceremony"], "credential": cred, "name": "k" })).await.0, StatusCode::OK);
    let b = t.get("/v1/billing").await.1;
    assert_eq!((b["plan"].as_str(), b["why"].as_str(), b["phone"].as_bool()), (Some("unlimited"), Some("key"), Some(true)));
    assert!(b["devices"]["limit"].is_null() && b["until"].is_null());
    for i in 0..12u8 {
        t.enroll(&SigningKey::from_bytes(&[140 + i; 32]), &format!("laptop {i}")).await;
    }
    // the same account cannot use it again, and a refused try costs no use
    let (s, v) = t.post("/v1/billing/key", json!({ "key": owner })).await;
    assert_eq!((s, v["error"].as_str().unwrap().contains("already")), (StatusCode::BAD_REQUEST, true), "{v}");
    let left = |t: &T| beta::list(&t.st.db(), now()).unwrap()[0]["uses_left"].as_i64().unwrap();
    assert_eq!(left(&t), 2);
    for wrong in ["", "CST-0000-0000-0000", "x"] {
        assert_eq!(t.post("/v1/billing/key", json!({ "key": wrong })).await.0, StatusCode::BAD_REQUEST);
    }
    let invite = beta::create(&t.st.db(), 1, 1, 30, "", now()).unwrap().remove(0);
    assert!(t.post("/v1/billing/key", json!({ "key": invite })).await.1["error"].as_str().unwrap().contains("does not carry a plan"));
    assert!(beta::valid(&t.st.db(), &invite, now()).unwrap(), "the invite is still good");
    // nobody without a session
    let cookie = t.cookie.take();
    assert_eq!(t.post("/v1/billing/key", json!({ "key": owner })).await.0, StatusCode::UNAUTHORIZED);
    t.cookie = cookie;

    // a second account: Pro for 30 days, with a mail when it ends; a stopped key gives nothing
    let inv = beta::create(&t.st.db(), 1, 1, 30, "", now()).unwrap().remove(0);
    t.cookie = None;
    let mut b2 = soft();
    assert_eq!(t.post("/v1/signup/email", json!({ "email": "bo@example.com", "invite": inv })).await.0, StatusCode::OK);
    let code = mailed_code(&t, "bo@example.com");
    assert_eq!(t.post("/v1/signup/verify", json!({ "email": "bo@example.com", "code": code, "invite": inv })).await.0, StatusCode::OK);
    let v = t.post("/v1/passkeys/start", json!({})).await.1;
    let cred = b2.do_registration(Url::parse(ORIGIN).unwrap(), serde_json::from_value(v["options"].clone()).unwrap()).unwrap();
    assert_eq!(t.post("/v1/passkeys/finish", json!({ "ceremony": v["ceremony"], "credential": cred, "name": "b" })).await.0, StatusCode::OK);
    assert_eq!(t.get("/v1/billing").await.1["plan"], "free");
    let stopped = make(&t, 1, Plan::Power, None);
    assert_eq!(beta::revoke(&t.st.db(), &stopped).unwrap(), 1);
    assert_eq!(t.post("/v1/billing/key", json!({ "key": stopped })).await.0, StatusCode::BAD_REQUEST);
    let month = make(&t, 1, Plan::Pro, Some(30));
    assert_eq!(t.post("/v1/billing/key", json!({ "key": month })).await.1["plan"], "pro");
    assert_eq!(mails(&t.st, now() + 29 * 86400), 0);
    assert_eq!(mails(&t.st, now() + 31 * 86400), 1);
    assert!(t.mailer.last_to("bo@example.com").unwrap().contains("Your Costorah plan has ended"));
    assert_eq!(mails(&t.st, now() + 32 * 86400), 0);
}

/// A code by e-mail lets the owner look and stop, and nothing else; a guess, an old code or a switched-off account get nowhere.
#[tokio::test]
async fn sign_in_with_a_code_by_mail() {
    let mut t = T::new();
    let mut a = soft();
    t.signup("ana@example.com", &mut a).await;
    let cookie = t.cookie.take();
    let code = |t: &T| {
        let m = t.mailer.last_to("ana@example.com").unwrap();
        let line = m.lines().next().unwrap().to_string();
        assert!(line.starts_with("Your Costorah sign-in code is "), "{m}");
        line.chars().filter(|c| c.is_ascii_digit()).collect::<String>()
    };
    // the same answer for an address without an account, and no mail to it
    assert_eq!(t.post("/v1/login/email/start", json!({ "email": "ana@example.com" })).await, t.post("/v1/login/email/start", json!({ "email": "nobody@example.com" })).await);
    assert!(t.mailer.last_to("nobody@example.com").is_none());
    let good = code(&t);
    assert_eq!(good.len(), 8);
    assert_eq!(t.post("/v1/login/email/start", json!({ "email": "ana@example.com" })).await.0, StatusCode::TOO_MANY_REQUESTS, "one a minute");
    // it is not a sign-up or a recovery code, and a wrong one counts
    assert_ne!(t.post("/v1/signup/verify", json!({ "email": "ana@example.com", "code": good })).await.0, StatusCode::OK);
    assert_eq!(t.post("/v1/login/email/finish", json!({ "email": "nobody@example.com", "code": good })).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(t.post("/v1/login/email/finish", json!({ "email": "ana@example.com", "code": "00000000" })).await.0, StatusCode::BAD_REQUEST);
    assert!(t.cookie.is_none());
    assert_eq!(t.post("/v1/login/email/finish", json!({ "email": "ana@example.com", "code": format!("{} {}", &good[..4], &good[4..]) })).await.0, StatusCode::OK);
    let by_mail = t.cookie.clone();
    let me = t.get("/v1/me").await.1;
    assert_eq!((me["by_mail"].as_bool(), me["email_login"].as_bool(), me["email"].as_str()), (Some(true), Some(true), Some("ana@example.com")));
    assert_eq!(t.post("/v1/login/email/finish", json!({ "email": "ana@example.com", "code": good })).await.0, StatusCode::BAD_REQUEST, "once");

    // looking and stopping
    for p in ["/v1/approvals", "/v1/undo", "/v1/policy", "/v1/usage", "/v1/billing"] {
        assert_eq!(t.get(p).await.0, StatusCode::OK, "{p}");
    }
    assert_eq!(t.post("/v1/kill", json!({ "on": true })).await.0, StatusCode::OK);
    assert_ne!(t.post("/v1/kill", json!({ "on": false })).await.0, StatusCode::OK, "going on needs a passkey");
    // everything that changes something asks for a passkey, although the sign-in is seconds old
    let k = SigningKey::from_bytes(&[61u8; 32]);
    let pk = b64(&k.verifying_key().to_bytes());
    let (_, dc) = t.post("/v1/device/code", json!({ "public_key": pk, "name": "thief", "platform": "linux", "proof": cloudproto::sign_b64(&k, &cloudproto::code_message(&pk, "thief", "linux")) })).await;
    let cred = me["passkeys"][0]["cred_id"].as_str().unwrap().to_string();
    for (m, p, b) in [
        ("POST", "/v1/device/approve".to_string(), json!({ "user_code": dc["user_code"], "approve": true })),
        ("POST", format!("/v1/passkeys/{cred}/confirm"), json!({})),
        ("DELETE", format!("/v1/passkeys/{cred}"), json!({})),
        ("PUT", "/v1/policy".into(), json!({ "rules": [], "limits": [] })),
        ("POST", "/v1/recovery/codes".into(), json!({})),
        ("POST", "/v1/sessions/end".into(), json!({})),
        ("POST", "/v1/account/email-login".into(), json!({ "on": true })),
        ("POST", "/v1/billing/checkout".into(), json!({ "plan": "pro" })),
        ("POST", "/v1/billing/portal".into(), json!({})),
        ("DELETE", "/v1/account".into(), json!({ "email": "ana@example.com" })),
    ] {
        let (s, v) = t.req(m, &p, Some(b), &[]).await;
        assert_eq!((s, v["sign_in_again"].as_bool()), (StatusCode::FORBIDDEN, Some(true)), "{m} {p}: {v}");
    }

    // the owner switches it off with the passkey: such sessions end and no code comes any more
    t.cookie = cookie;
    assert_eq!(t.post("/v1/account/email-login", json!({ "on": false })).await.0, StatusCode::OK);
    assert_eq!(t.get("/v1/me").await.1["email_login"], false);
    t.cookie = by_mail;
    assert_eq!(t.get("/v1/me").await.0, StatusCode::UNAUTHORIZED);
    t.st.db().execute("DELETE FROM email_codes", []).unwrap();
    assert_eq!(t.post("/v1/login/email/start", json!({ "email": "ana@example.com" })).await.0, StatusCode::OK);
    assert_eq!(code(&t), good, "no new mail");
}

/// The code is enough for an account; the passkey comes now or later. Until then nothing that a passkey guards opens, and
/// once there is one, the other browsers that came with a code are out.
#[tokio::test]
async fn sign_up_first_and_the_passkey_later() {
    let mut t = T::new();
    t.post("/v1/signup/email", json!({ "email": "ana@example.com" })).await;
    let code = mailed_code(&t, "ana@example.com");
    // a wrong code, then the right one
    let (s, v) = t.post("/v1/signup/verify", json!({ "email": "ana@example.com", "code": "12" })).await;
    assert_eq!((s, v["error"].as_str().unwrap().contains("send a new code")), (StatusCode::BAD_REQUEST, true));
    assert_eq!(t.post("/v1/signup/verify", json!({ "email": "ana@example.com", "code": code })).await.0, StatusCode::OK);
    let me = t.get("/v1/me").await.1;
    assert_eq!((me["passkeys"].as_array().unwrap().len(), me["by_mail"].as_bool()), (0, Some(true)));
    let k = SigningKey::from_bytes(&[71u8; 32]);
    let pk = b64(&k.verifying_key().to_bytes());
    let (_, dc) = t.post("/v1/device/code", json!({ "public_key": pk, "name": "one", "platform": "linux", "proof": cloudproto::sign_b64(&k, &cloudproto::code_message(&pk, "one", "linux")) })).await;
    let approve = json!({ "user_code": dc["user_code"], "approve": true });
    assert_eq!(t.post("/v1/device/approve", approve.clone()).await.1["sign_in_again"], true, "a laptop needs a passkey first");
    assert_eq!(t.req("PUT", "/v1/policy", Some(json!({ "rules": [], "limits": [] })), &[]).await.0, StatusCode::FORBIDDEN);
    assert_eq!(t.post("/v1/account/email-login", json!({ "on": false })).await.0, StatusCode::FORBIDDEN, "nobody locks himself out");
    assert_eq!(t.post("/v1/login/start", json!({ "email": "ana@example.com" })).await.0, StatusCode::BAD_REQUEST);

    // back on another day, with a code
    let thief_or_owner = t.cookie.take();
    t.post("/v1/login/email/start", json!({ "email": "ana@example.com" })).await;
    let code: String = t.mailer.last_to("ana@example.com").unwrap().lines().next().unwrap().chars().filter(|c| c.is_ascii_digit()).collect();
    assert_eq!(t.post("/v1/login/email/finish", json!({ "email": "ana@example.com", "code": code })).await.0, StatusCode::OK);
    // another session starts making a passkey too, but does not finish yet
    let mine = std::mem::replace(&mut t.cookie, thief_or_owner.clone());
    let (_, other) = t.post("/v1/passkeys/start", json!({})).await;
    t.cookie = mine;
    let (s, v) = t.post("/v1/passkeys/start", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut a = soft();
    let cred = a.do_registration(Url::parse(ORIGIN).unwrap(), serde_json::from_value(v["options"].clone()).unwrap()).unwrap();
    let (s, v) = t.post("/v1/passkeys/finish", json!({ "ceremony": v["ceremony"], "credential": cred })).await;
    assert_eq!((s, v["recovery_codes"].as_array().unwrap().len()), (StatusCode::OK, 10));
    assert!(t.mailer.last_to("ana@example.com").unwrap().contains("first passkey"));
    // this browser is signed in with the passkey now
    assert_eq!(t.get("/v1/me").await.1["by_mail"], false);
    assert_eq!(t.post("/v1/device/approve", approve).await.0, StatusCode::OK);
    // the other one came too late
    t.cookie = thief_or_owner;
    let mut b = soft();
    let cred = b.do_registration(Url::parse(ORIGIN).unwrap(), serde_json::from_value(other["options"].clone()).unwrap()).unwrap();
    assert_eq!(t.post("/v1/passkeys/finish", json!({ "ceremony": other["ceremony"], "credential": cred })).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(t.post("/v1/passkeys/start", json!({})).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(t.req("DELETE", "/v1/account", Some(json!({ "email": "ana@example.com" })), &[]).await.0, StatusCode::UNAUTHORIZED);

    // an account that never got a passkey can be deleted
    t.cookie = None;
    t.post("/v1/signup/email", json!({ "email": "bo@example.com" })).await;
    let code = mailed_code(&t, "bo@example.com");
    assert_eq!(t.post("/v1/signup/verify", json!({ "email": "bo@example.com", "code": code })).await.0, StatusCode::OK);
    assert_eq!(t.req("DELETE", "/v1/account", Some(json!({ "email": "bo@example.com" })), &[]).await.0, StatusCode::OK);
}

/// Five wrong tries end a code, also for somebody who then has the right one.
#[tokio::test]
async fn guessing_a_mailed_code() {
    let mut t = T::new();
    let mut a = soft();
    t.signup("ana@example.com", &mut a).await;
    t.cookie = None;
    t.post("/v1/login/email/start", json!({ "email": "ana@example.com" })).await;
    let good: String = t.mailer.last_to("ana@example.com").unwrap().lines().next().unwrap().chars().filter(|c| c.is_ascii_digit()).collect();
    for i in 0..5 {
        let wrong = format!("{:08}", (good.parse::<u64>().unwrap() + 1 + i) % 100_000_000);
        assert_eq!(t.post("/v1/login/email/finish", json!({ "email": "ana@example.com", "code": wrong })).await.0, StatusCode::BAD_REQUEST);
    }
    assert_eq!(t.post("/v1/login/email/finish", json!({ "email": "ana@example.com", "code": good })).await.0, StatusCode::BAD_REQUEST);
    assert!(t.cookie.is_none());
}

fn beta_state(mode: costorah_cloud::beta::Signup) -> T {
    let mailer = Mailer::memory();
    let cfg = Config { origin: Url::parse(ORIGIN).unwrap(), db_path: ":memory:".into(), key_path: None, mail_from: "Costorah <no-reply@localhost>".into(), new_key: false };
    let st = Arc::new(AppState::new(cfg, mailer.clone()).unwrap().with_pusher(costorah_cloud::push::Pusher::memory()).with_signup(mode));
    T { app: router(st.clone()), st, mailer, cookie: None }
}

fn mailed_code(t: &T, email: &str) -> String {
    let mail = t.mailer.last_to(email).unwrap();
    mail.split_whitespace().find(|w| w.len() == 6 && w.chars().all(|c| c.is_ascii_digit())).unwrap().into()
}

#[tokio::test]
async fn private_beta_needs_an_invite() {
    use costorah_cloud::beta::{self, Signup};
    let mut t = beta_state(Signup::Invite);
    assert_eq!(t.get("/v1/signup/mode").await.1["mode"], "invite");
    // no code, a wrong code: refused before any e-mail is sent
    let (s, v) = t.post("/v1/signup/email", json!({ "email": "ana@example.com" })).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(v["error"].as_str().unwrap_or(&v.to_string()).contains("invite") || v.to_string().contains("invite"), "{v}");
    assert_eq!(t.post("/v1/signup/email", json!({ "email": "ana@example.com", "invite": "CST-0000-0000-0000" })).await.0, StatusCode::FORBIDDEN);
    assert!(t.mailer.last_to("ana@example.com").is_none());

    let code = {
        let c = t.st.db.lock().unwrap();
        beta::create(&c, 1, 1, 7, "test", costorah_cloud::now()).unwrap().remove(0)
    };
    // the code works typed loosely; the use is spent only when the e-mail code is right
    let loose = code.to_lowercase().replace('-', " ");
    assert_eq!(t.post("/v1/signup/email", json!({ "email": "ana@example.com", "invite": loose })).await.0, StatusCode::OK);
    let mail = mailed_code(&t, "ana@example.com");
    assert_eq!(t.post("/v1/signup/verify", json!({ "email": "ana@example.com", "code": "000000", "invite": code })).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(t.post("/v1/signup/verify", json!({ "email": "ana@example.com", "code": mail })).await.0, StatusCode::FORBIDDEN, "verify needs the invite too");
    let (s, v) = t.post("/v1/signup/verify", json!({ "email": "ana@example.com", "code": mail, "invite": code })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let v = t.post("/v1/passkeys/start", json!({})).await.1;
    let mut auth = soft();
    let ccr = serde_json::from_value(v["options"].clone()).unwrap();
    let cred = auth.do_registration(Url::parse(ORIGIN).unwrap(), ccr).unwrap();
    assert_eq!(t.post("/v1/passkeys/finish", json!({ "ceremony": v["ceremony"], "credential": cred })).await.0, StatusCode::OK);

    // the one use is gone: the next person needs another code
    t.cookie = None;
    let (s, _) = t.post("/v1/signup/email", json!({ "email": "bo@example.com", "invite": code })).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // signing in still works without any code
    t.cookie = None;
    assert_eq!(t.login("ana@example.com", &mut auth).await.0, StatusCode::OK);
    let s = {
        let c = t.st.db.lock().unwrap();
        beta::stats(&c, costorah_cloud::now()).unwrap()
    };
    assert_eq!((s["accounts"].as_i64(), s["invites_used"].as_i64(), s["invites_active"].as_i64()), (Some(1), Some(1), Some(0)));
    assert!(!s.to_string().contains("ana@"), "stats carry no addresses");

    // closed: nobody new; open: no code needed
    let mut t = beta_state(Signup::Closed);
    assert_eq!(t.post("/v1/signup/email", json!({ "email": "cy@example.com" })).await.0, StatusCode::FORBIDDEN);
    let mut t = beta_state(Signup::Open);
    assert_eq!(t.get("/v1/signup/mode").await.1["mode"], "open");
    t.signup("cy@example.com", &mut soft()).await;
}

#[tokio::test]
async fn launch_can_sell_only_free_and_pro() {
    let (api, _seen) = fake_stripe().await;
    let stripe = costorah_cloud::billing::Stripe { secret: "sk_test_x".into(), webhook_secret: WHSEC.into(), price_pro: "price_pro".into(), price_power: None, api, live: false };
    let mut t = T::with_billing(stripe);
    assert_eq!(t.get("/v1/signup/mode").await.1["plans"], json!(["pro"]));
    t.signup("dee@example.com", &mut soft()).await;
    assert_eq!(t.get("/v1/billing").await.1["offered"], json!(["pro"]));
    let (s, v) = t.post("/v1/billing/checkout", json!({ "plan": "power" })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(t.post("/v1/billing/checkout", json!({ "plan": "pro" })).await.0, StatusCode::OK);
}

/// A passkey added on the web is offered to laptops, which wait for the person to confirm it there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_passkey_is_offered_to_laptops() {
    use aineb_core::passkey::ApproverKey;
    let mut t = T::new();
    let mut a = soft();
    t.signup("khan@example.com", &mut a).await;
    let key = SigningKey::from_bytes(&[12u8; 32]);
    let dev = t.enroll(&key, "work laptop").await;
    let device = dev["device_id"].as_str().unwrap().to_string();

    let mut b = soft();
    let (s, v) = t.post("/v1/passkeys/start", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let ccr = serde_json::from_value(v["options"].clone()).unwrap();
    let cred = b.do_registration(Url::parse(ORIGIN).unwrap(), ccr).unwrap();
    let (s, v) = t.post("/v1/passkeys/finish", json!({ "ceremony": v["ceremony"], "credential": cred, "name": "second" })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let new_id = v["cred_id"].as_str().unwrap().to_string();
    let mail = t.mailer.last_to("khan@example.com").unwrap();
    assert!(mail.contains("will not accept approvals from it until you confirm it"), "{mail}");

    let (_, me) = t.get("/v1/me").await;
    let list = me["passkeys"].as_array().unwrap();
    let p = list.iter().find(|p| p["cred_id"] == new_id.as_str()).unwrap();
    let old_id = list.iter().find(|p| p["cred_id"] != new_id.as_str()).unwrap()["cred_id"].as_str().unwrap().to_string();
    assert!(p["fingerprint"].as_str().unwrap().len() == 19);
    let target = ApproverKey { cred_id: new_id.clone(), alg: p["alg"].as_str().unwrap().into(), key: p["key"].as_str().unwrap().into(), name: String::new() };
    assert_eq!(target.fingerprint(), p["fingerprint"].as_str().unwrap(), "the page shows what the laptop shows");

    let (s, v) = t.signed(&key, &device, "GET", "/v1/device/policy", None, &"e1".repeat(16)).await;
    assert_eq!(s, StatusCode::OK);
    let sp: Signed = serde_json::from_value(v).unwrap();
    let pol: PolicyPayload = serde_json::from_slice(&sp.open(&t.st.server_pubkey(), "policy").unwrap()).unwrap();
    assert_eq!(pol.approvers.iter().map(|k| k.cred_id.as_str()).collect::<Vec<_>>(), [old_id.as_str(), new_id.as_str()]);
    // there is no way to vouch for it on the web (CP-27)
    assert_eq!(t.post("/v1/passkeys/endorse", json!({ "cred_id": new_id })).await.0, StatusCode::METHOD_NOT_ALLOWED, "only DELETE");
}

fn mail_code(t: &T, to: &str) -> String {
    let mail = t.mailer.last_to(to).unwrap();
    mail.split_whitespace().find(|w| w.len() == 6 && w.chars().all(|c| c.is_ascii_digit())).unwrap().into()
}

/// Allow another e-mail code at once (the server waits a minute between codes to one address).
fn let_resend(t: &T) {
    t.st.db.lock().unwrap().execute("UPDATE email_codes SET created_at=created_at-120", []).unwrap();
}

/// Lost every passkey: a recovery code from sign-up plus a code sent to the e-mail address make a new passkey, sign
/// out every other browser and use the recovery code up. Either code alone is not enough.
#[tokio::test]
async fn account_recovery_needs_a_recovery_code_and_the_mailbox() {
    let mut t = T::new();
    let mut a = soft();
    let v = t.signup("khan@example.com", &mut a).await;
    let codes: Vec<String> = serde_json::from_value(v["recovery_codes"].clone()).unwrap();
    assert_eq!(codes.len(), 10);
    assert_eq!(t.get("/v1/recovery").await.1["left"], 10);
    // only hashes are stored
    let stored: Vec<Vec<u8>> = {
        let c = t.st.db.lock().unwrap();
        let mut q = c.prepare("SELECT code_hash FROM recovery_codes").unwrap();
        q.query_map([], |r| r.get(0)).unwrap().flatten().collect()
    };
    assert_eq!(stored.len(), 10);
    assert!(stored.iter().all(|h| !String::from_utf8_lossy(h).contains(&codes[0][..4])));
    let old_session = t.cookie.take();

    // an address with no account gets the same answer and no mail
    assert_eq!(t.post("/v1/recover/start", json!({ "email": "nobody@example.com" })).await.0, StatusCode::OK);
    assert!(t.mailer.last_to("nobody@example.com").is_none());
    assert_eq!(t.post("/v1/recover/verify", json!({ "email": "nobody@example.com", "code": "000000", "recovery_code": codes[0] })).await.0, StatusCode::BAD_REQUEST);

    // the right e-mail code with a wrong recovery code, or the right recovery code with a wrong e-mail code, fails
    assert_eq!(t.post("/v1/recover/start", json!({ "email": "khan@example.com" })).await.0, StatusCode::OK);
    let code = mail_code(&t, "khan@example.com");
    assert_eq!(t.post("/v1/recover/verify", json!({ "email": "khan@example.com", "code": code, "recovery_code": "AAAA-BBBB-CCCC-DDDD" })).await.0, StatusCode::BAD_REQUEST);
    let wrong_mail = if code == "000000" { "111111" } else { "000000" };
    assert_eq!(t.post("/v1/recover/verify", json!({ "email": "khan@example.com", "code": wrong_mail, "recovery_code": codes[0] })).await.0, StatusCode::BAD_REQUEST);
    // both right (typed in lower case without dashes): a new passkey from a new authenticator
    let (s, v) = t.post("/v1/recover/verify", json!({ "email": "khan@example.com", "code": code, "recovery_code": codes[0].replace('-', "").to_lowercase() })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut b = soft();
    let ccr = serde_json::from_value(v["options"].clone()).unwrap();
    let cred = b.do_registration(Url::parse(ORIGIN).unwrap(), ccr).unwrap();
    let (s, v) = t.post("/v1/recover/finish", json!({ "ceremony": v["ceremony"], "credential": cred, "name": "new phone" })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["codes_left"], 9);
    assert!(t.cookie.is_some(), "signed in");
    let (_, me) = t.get("/v1/me").await;
    assert_eq!((me["passkeys"].as_array().unwrap().len(), v["passkeys_removed"].as_i64()), (1, Some(1)), "the old one is gone");
    let mail = t.mailer.last_to("khan@example.com").unwrap();
    assert!(mail.contains("was just recovered") && mail.contains("aineb-agent approvers"), "{mail}");
    // the new passkey signs in
    let new_session = t.cookie.take();
    assert_eq!(t.login("khan@example.com", &mut b).await.0, StatusCode::OK);
    // every session from before the recovery was signed out
    t.cookie = old_session;
    assert_eq!(t.get("/v1/me").await.0, StatusCode::UNAUTHORIZED);
    t.cookie = None;

    // the used recovery code does not work twice
    let_resend(&t);
    assert_eq!(t.post("/v1/recover/start", json!({ "email": "khan@example.com" })).await.0, StatusCode::OK);
    let code = mail_code(&t, "khan@example.com");
    assert_eq!(t.post("/v1/recover/verify", json!({ "email": "khan@example.com", "code": code, "recovery_code": codes[0] })).await.0, StatusCode::BAD_REQUEST);
    // five wrong tries end this e-mail code, even with a right recovery code after
    for _ in 0..4 {
        assert_eq!(t.post("/v1/recover/verify", json!({ "email": "khan@example.com", "code": code, "recovery_code": "AAAA-BBBB-CCCC-DDDD" })).await.0, StatusCode::BAD_REQUEST);
    }
    let (s, v) = t.post("/v1/recover/verify", json!({ "email": "khan@example.com", "code": code, "recovery_code": codes[1] })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(v["error"].as_str().unwrap().contains("too many"), "{v}");

    // new codes: the old ones stop working; it needs a fresh sign-in
    t.cookie = new_session;
    let (s, v) = t.post("/v1/recovery/codes", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let fresh: Vec<String> = serde_json::from_value(v["codes"].clone()).unwrap();
    assert_eq!(fresh.len(), 10);
    assert!(t.mailer.last_to("khan@example.com").unwrap().contains("New recovery codes"));
    assert_eq!(t.get("/v1/recovery").await.1["left"], 10);
    t.st.db.lock().unwrap().execute("UPDATE sessions SET created_at=created_at-3600", []).unwrap();
    let (s, v) = t.post("/v1/recovery/codes", json!({})).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert!(v["error"].as_str().unwrap().contains("recovery codes"), "{v}");
    t.cookie = None;
    let_resend(&t);
    assert_eq!(t.post("/v1/recover/start", json!({ "email": "khan@example.com" })).await.0, StatusCode::OK);
    let code = mail_code(&t, "khan@example.com");
    assert_eq!(t.post("/v1/recover/verify", json!({ "email": "khan@example.com", "code": code, "recovery_code": codes[2] })).await.0, StatusCode::BAD_REQUEST, "an old code");
    assert_eq!(t.post("/v1/recover/verify", json!({ "email": "khan@example.com", "code": code, "recovery_code": fresh[0] })).await.0, StatusCode::OK);
}

/// Recover an account up to the new passkey, with `more` in the last step.
async fn recover(t: &mut T, email: &str, recovery_code: &str, more: Value) -> (StatusCode, Value, SoftPasskey) {
    let_resend(t);
    assert_eq!(t.post("/v1/recover/start", json!({ "email": email })).await.0, StatusCode::OK);
    let code = mail_code(t, email);
    let (s, v) = t.post("/v1/recover/verify", json!({ "email": email, "code": code, "recovery_code": recovery_code })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut k = soft();
    let cred = k.do_registration(Url::parse(ORIGIN).unwrap(), serde_json::from_value(v["options"].clone()).unwrap()).unwrap();
    let mut body = json!({ "ceremony": v["ceremony"], "credential": cred, "name": "new" });
    body.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    let (s, v) = t.post("/v1/recover/finish", body).await;
    (s, v, k)
}

/// CP-34: after a recovery the passkeys from before no longer sign in, unless the person keeps them.
#[tokio::test]
async fn cp34_recovery_removes_the_old_passkeys() {
    let mut t = T::new();
    let mut stolen = soft();
    let v = t.signup("khan@example.com", &mut stolen).await;
    let codes: Vec<String> = serde_json::from_value(v["recovery_codes"].clone()).unwrap();
    t.cookie = None;
    let (s, v, mut kept) = recover(&mut t, "khan@example.com", &codes[0], json!({})).await;
    assert_eq!((s, v["passkeys_removed"].as_i64()), (StatusCode::OK, Some(1)));
    assert!(t.mailer.last_to("khan@example.com").unwrap().contains("Passkeys removed: 1"));
    t.cookie = None;
    let (s, v) = t.post("/v1/login/start", json!({ "email": "khan@example.com" })).await;
    assert_eq!(s, StatusCode::OK);
    assert!(stolen.do_authentication(Url::parse(ORIGIN).unwrap(), serde_json::from_value(v["options"].clone()).unwrap()).is_err(), "not offered any more");
    let (s, v, _) = recover(&mut t, "khan@example.com", &codes[1], json!({ "keep_passkeys": true })).await;
    assert_eq!((s, v["passkeys_removed"].as_i64()), (StatusCode::OK, Some(0)));
    t.cookie = None;
    assert_eq!(t.login("khan@example.com", &mut kept).await.0, StatusCode::OK);
    assert_eq!(t.get("/v1/me").await.1["passkeys"].as_array().unwrap().len(), 2);
}

/// CP-34: the owner can take a passkey away and sign out other browsers, after a fresh sign-in; nobody else can.
#[tokio::test]
async fn cp34_a_passkey_can_be_removed_and_other_browsers_signed_out() {
    let mut t = T::new();
    t.signup("other@example.com", &mut soft()).await;
    let other = t.cookie.take();
    let mut old = soft();
    let code = t.signup("khan@example.com", &mut old).await["recovery_codes"][0].clone();
    let key = SigningKey::from_bytes(&[31u8; 32]);
    let dev = t.enroll(&key, "laptop").await["device_id"].as_str().unwrap().to_string();
    let first = t.get("/v1/me").await.1["passkeys"][0]["cred_id"].as_str().unwrap().to_string();
    let remove = format!("/v1/passkeys/{first}");
    let (s, v) = t.req("DELETE", &remove, None, &[]).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "never the only one: {v}");

    // a sign-in under way with the old passkey, and two more browsers
    let (_, v) = t.post("/v1/passkeys/start", json!({})).await;
    let mut new = soft();
    let cred = new.do_registration(Url::parse(ORIGIN).unwrap(), serde_json::from_value(v["options"].clone()).unwrap()).unwrap();
    assert_eq!(t.post("/v1/passkeys/finish", json!({ "ceremony": v["ceremony"], "credential": cred, "name": "new" })).await.0, StatusCode::OK);
    let here = t.cookie.take();
    assert_eq!(t.login("khan@example.com", &mut old).await.0, StatusCode::OK);
    let thief = t.cookie.clone();
    let (_, v) = t.post("/v1/login/start", json!({ "email": "khan@example.com" })).await;
    let under_way = old.do_authentication(Url::parse(ORIGIN).unwrap(), serde_json::from_value(v["options"].clone()).unwrap()).unwrap();
    let under_way = json!({ "ceremony": v["ceremony"], "credential": under_way });

    // not from another account, nor without a session, nor from another site, nor with an old sign-in
    t.cookie = other;
    assert_eq!(t.req("DELETE", &remove, None, &[]).await.0, StatusCode::NOT_FOUND);
    t.cookie = None;
    assert_eq!(t.req("DELETE", &remove, None, &[]).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(t.post("/v1/sessions/end", json!({})).await.0, StatusCode::UNAUTHORIZED);
    t.cookie = here.clone();
    let age = |t: &T, secs: i64| t.st.db.lock().unwrap().execute("UPDATE sessions SET created_at=created_at-?1", [secs]).unwrap();
    age(&t, 3600);
    for (m, p) in [("DELETE", remove.as_str()), ("POST", "/v1/sessions/end")] {
        let (s, v) = t.req(m, p, (m == "POST").then(|| json!({})), &[]).await;
        assert!(s == StatusCode::FORBIDDEN && v["error"].as_str().unwrap().contains("sign in again"), "{m} {v}");
    }
    age(&t, -3600);

    let version = t.get("/v1/policy").await.1["version"].as_i64().unwrap();
    // the device was stolen: with a recovery code it goes at once, but not with one that was only just made, nor twice
    let at_once = json!({ "recovery_code": code });
    assert_eq!(t.req("DELETE", &remove, Some(json!({ "recovery_code": "ABCD-ABCD-ABCD-ABCD" })), &[]).await.0, StatusCode::BAD_REQUEST);
    let (s, v) = t.req("DELETE", &remove, Some(at_once.clone()), &[]).await;
    assert!(s == StatusCode::BAD_REQUEST && v["error"].as_str().unwrap().contains("24 hours"), "{v}");
    t.st.db().execute("UPDATE recovery_codes SET created_at=created_at-86401", []).unwrap();
    let (s, v) = t.req("DELETE", &remove, Some(at_once), &[]).await;
    assert_eq!((s, v["signed_out"].as_i64(), v["leaves_at"].is_null()), (StatusCode::OK, Some(1), true), "{v}");
    assert_eq!(t.get("/v1/recovery").await.1["left"], 9);
    let (_, me) = t.get("/v1/me").await;
    assert_eq!((me["passkeys"].as_array().unwrap().len(), me["sessions"].as_i64()), (1, Some(1)), "this browser stays signed in");
    assert!(t.mailer.last_to("khan@example.com").unwrap().contains("was just removed"));
    // the old passkey: its browser is signed out, the sign-in under way fails and no new one is possible
    t.cookie = thief;
    assert_eq!(t.get("/v1/me").await.0, StatusCode::UNAUTHORIZED);
    t.cookie = None;
    assert_eq!(t.post("/v1/login/finish", under_way).await.0, StatusCode::UNAUTHORIZED);
    // laptops hear of it: a new policy version without the old passkey
    let (_, v) = t.signed(&key, &dev, "GET", "/v1/device/policy", None, &"e1".repeat(16)).await;
    let pol: PolicyPayload = serde_json::from_slice(&serde_json::from_value::<Signed>(v).unwrap().open(&t.st.server_pubkey(), "policy").unwrap()).unwrap();
    assert!(pol.version > version && pol.approvers.len() == 1 && pol.approvers[0].cred_id != first);

    // sign out everywhere but here
    assert_eq!(t.login("khan@example.com", &mut new).await.0, StatusCode::OK);
    let elsewhere = t.cookie.clone();
    t.cookie = here;
    let (s, v) = t.post("/v1/sessions/end", json!({})).await;
    assert_eq!((s, v["signed_out"].as_i64()), (StatusCode::OK, Some(1)));
    assert_eq!(t.get("/v1/me").await.0, StatusCode::OK);
    t.cookie = elsewhere;
    assert_eq!(t.get("/v1/me").await.0, StatusCode::UNAUTHORIZED);
    assert!(t.mailer.last_to("khan@example.com").unwrap().contains("Every other browser"));
}

async fn from(t: &mut T, ip: &str, path: &str, email: &str) -> StatusCode {
    t.req("POST", path, Some(json!({ "email": email })), &[("x-forwarded-for", ip.to_string())]).await.0
}

/// CP-35: one client uses up only its own share of codes.
#[tokio::test]
async fn cp35_a_stranger_cannot_use_up_everyones_mail() {
    let mut t = T::new();
    t.signup("khan@example.com", &mut soft()).await;
    t.cookie = None;
    let_resend(&t);
    let (stranger, owner) = ("203.0.113.9", "198.51.100.7");
    // made-up addresses: no mail goes out, so none counts for everybody, and the stranger is stopped
    let mut ok = 0;
    for i in 0..250 {
        ok += (from(&mut t, stranger, "/v1/recover/start", &format!("nobody{i}@example.com")).await == StatusCode::OK) as i32;
    }
    assert_eq!(ok, 20);
    // the address the proxy writes counts, not one the client sends along; an IPv6 network counts as one client
    assert_eq!(from(&mut t, &format!("192.0.2.1, {stranger}"), "/v1/recover/start", "x@example.com").await, StatusCode::TOO_MANY_REQUESTS);
    let mut ok = 0;
    for i in 0..60 {
        ok += (from(&mut t, &format!("2001:db8:1:2::{i:x}"), "/v1/recover/start", &format!("six{i}@example.com")).await == StatusCode::OK) as i32;
    }
    assert_eq!(ok, 20);
    assert_eq!(from(&mut t, "2001:db8:1:3::1", "/v1/recover/start", "other@example.com").await, StatusCode::OK);
    // without the proxy's header, made-up addresses still do not count as mail
    for i in 0..250 {
        assert_eq!(t.post("/v1/recover/start", json!({ "email": format!("none{i}@example.com") })).await.0, StatusCode::OK);
    }

    // a second stranger asks for the owner's codes all day: five, then no more; the owner still gets one
    for i in 0..8 {
        let s = from(&mut t, "203.0.113.10", "/v1/recover/start", "khan@example.com").await;
        assert_eq!(s, if i < 5 { StatusCode::OK } else { StatusCode::TOO_MANY_REQUESTS }, "{i}");
        let_resend(&t);
    }
    assert_eq!(from(&mut t, owner, "/v1/recover/start", "khan@example.com").await, StatusCode::OK);
    // all clients together: no more than 20 a day to one address
    let mut ok = 6;
    for i in 0..40 {
        let_resend(&t);
        ok += (from(&mut t, &format!("192.0.2.{i}"), "/v1/recover/start", "khan@example.com").await == StatusCode::OK) as i32;
    }
    assert_eq!(ok, 20);
    assert_eq!(from(&mut t, owner, "/v1/signup/email", "new@example.com").await, StatusCode::OK);
}

/// CP-35: asking for a recovery code leaves a sign-up code for the same address alone.
#[tokio::test]
async fn cp35_recovery_does_not_replace_a_sign_up_code() {
    let mut t = T::new();
    assert_eq!(t.post("/v1/signup/email", json!({ "email": "new@example.com" })).await.0, StatusCode::OK);
    let code = mail_code(&t, "new@example.com");
    assert_eq!(t.post("/v1/recover/start", json!({ "email": "new@example.com" })).await.0, StatusCode::OK);
    for _ in 0..6 {
        t.post("/v1/recover/verify", json!({ "email": "new@example.com", "code": "000000", "recovery_code": "x" })).await;
    }
    assert_eq!(t.post("/v1/signup/verify", json!({ "email": "new@example.com", "code": code })).await.0, StatusCode::OK);
}

/// CP-35: unfinished sign-ins by a stranger do not keep the owner out, not even while the owner is signing in.
#[tokio::test]
async fn cp35_unfinished_sign_ins_do_not_keep_the_owner_out() {
    let mut t = T::new();
    let mut k = soft();
    t.signup("khan@example.com", &mut k).await;
    t.cookie = None;
    let start = |ip: &str| vec![("x-forwarded-for", ip.to_string())];
    let flood = |i: usize| start(["203.0.113.9", "203.0.113.10"][i % 2]);
    let email = json!({ "email": "khan@example.com" });
    for i in 0..60 {
        assert_eq!(t.req("POST", "/v1/login/start", Some(email.clone()), &flood(i)).await.0, StatusCode::OK);
    }
    let (s, v) = t.req("POST", "/v1/login/start", Some(email.clone()), &start("198.51.100.7")).await;
    assert_eq!(s, StatusCode::OK);
    let cred = k.do_authentication(Url::parse(ORIGIN).unwrap(), serde_json::from_value(v["options"].clone()).unwrap()).unwrap();
    for i in 0..60 {
        t.req("POST", "/v1/login/start", Some(email.clone()), &flood(i)).await;
    }
    let open: i64 = t.st.db.lock().unwrap().query_row("SELECT COUNT(*) FROM ceremonies WHERE kind='login'", [], |r| r.get(0)).unwrap();
    assert_eq!(open, 21, "ten for each client, one for the owner");
    assert_eq!(t.post("/v1/login/finish", json!({ "ceremony": v["ceremony"], "credential": cred })).await.0, StatusCode::OK);
    // without the proxy's header all share ten, and still nobody is refused
    for _ in 0..30 {
        assert_eq!(t.post("/v1/login/start", email.clone()).await.0, StatusCode::OK);
    }
    assert_eq!(t.login("khan@example.com", &mut k).await.0, StatusCode::OK);
}

/// Make every session of the account look `secs` older.
fn age(t: &T, secs: i64) {
    t.st.db().execute("UPDATE sessions SET created_at=created_at-?1", [secs]).unwrap();
}

/// CP-37: removing or joining a laptop and changing the rules need a fresh sign-in, and the owner is told.
#[tokio::test]
async fn cp37_an_old_session_cannot_change_laptops_or_rules() {
    let mut t = T::new();
    let mut a = soft();
    t.signup("khan@example.com", &mut a).await;
    let key = SigningKey::from_bytes(&[51u8; 32]);
    let dev = t.enroll(&key, "laptop").await["device_id"].as_str().unwrap().to_string();
    assert!(t.mailer.last_to("khan@example.com").unwrap().contains("\"laptop\" was just connected"));
    let k2 = SigningKey::from_bytes(&[52u8; 32]);
    let pk2 = b64(&k2.verifying_key().to_bytes());
    let (_, code) = t.post("/v1/device/code", json!({ "public_key": pk2, "name": "two", "platform": "linux", "proof": cloudproto::sign_b64(&k2, &cloudproto::code_message(&pk2, "two", "linux")) })).await;

    age(&t, 3600);
    let policy = json!({ "rules": [{ "tool": "Bash", "match": "^deploy", "action": "deny" }], "limits": [] });
    for (m, p, b) in [
        ("DELETE", format!("/v1/devices/{dev}"), None),
        ("PUT", "/v1/policy".to_string(), Some(policy.clone())),
        ("POST", "/v1/device/approve".to_string(), Some(json!({ "user_code": code["user_code"], "approve": true }))),
        ("DELETE", "/v1/account".to_string(), Some(json!({ "email": "khan@example.com" }))),
    ] {
        let (s, v) = t.req(m, &p, b, &[]).await;
        assert_eq!((s, v["sign_in_again"].as_bool()), (StatusCode::FORBIDDEN, Some(true)), "{m} {p} {v}");
    }
    assert_eq!(t.get("/v1/me").await.1["devices"].as_array().unwrap().len(), 1);
    // refusing a laptop and stopping agents never wait for a passkey
    assert_eq!(t.post("/v1/kill", json!({ "on": true })).await.0, StatusCode::OK);

    // the passkey again, in the same browser: it takes the place of the old session
    assert_eq!(t.login("khan@example.com", &mut a).await.0, StatusCode::OK);
    assert_eq!(t.get("/v1/me").await.1["sessions"], 1);
    assert_eq!(t.req("PUT", "/v1/policy", Some(policy.clone()), &[]).await.0, StatusCode::OK);
    assert!(t.mailer.last_to("khan@example.com").unwrap().contains("rules for all your laptops were just changed"));
    assert_eq!(t.req("DELETE", &format!("/v1/devices/{dev}"), None, &[]).await.0, StatusCode::OK);
    assert!(t.mailer.last_to("khan@example.com").unwrap().contains("\"laptop\" was just removed"));
}

/// CP-39: patterns that take long to prepare are refused quickly, and saving has a limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cp39_slow_patterns_do_not_hold_up_the_server() {
    let mut t = T::new();
    t.signup("khan@example.com", &mut soft()).await;
    let rules = |p: &str, n: usize| json!({ "rules": (0..n).map(|_| json!({ "tool": "Bash", "match": p, "action": "ask" })).collect::<Vec<_>>(), "limits": [] });
    let started = std::time::Instant::now();
    for p in [r"\w{190}", r"((\w{99}){99}){99}", r"(\p{L}{50}){50}"] {
        let (s, v) = t.req("PUT", "/v1/policy", Some(rules(p, 200)), &[]).await;
        assert!(s == StatusCode::BAD_REQUEST && v["error"].as_str().unwrap().contains("too large"), "{p}: {v}");
    }
    let (s, v) = t.req("PUT", "/v1/policy", Some(rules(&"a".repeat(900), 200)), &[]).await;
    assert!(s == StatusCode::BAD_REQUEST && v["error"].as_str().unwrap().contains("too long"), "{v}");
    assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
    assert_eq!(t.req("PUT", "/v1/policy", Some(rules(r"\bgit\s+push\b.*--force", 200)), &[]).await.0, StatusCode::OK);
    let mut last = StatusCode::OK;
    for _ in 0..costorah_cloud::SAVES_PER_HOUR {
        last = t.req("PUT", "/v1/policy", Some(rules("x", 1)), &[]).await.0;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
}

async fn billing_account(sub: &str) -> (T, String, Arc<std::sync::Mutex<Vec<(String, String)>>>) {
    let (api, seen) = fake_stripe().await;
    let stripe = costorah_cloud::billing::Stripe { secret: "sk_test_x".into(), webhook_secret: WHSEC.into(), price_pro: "price_pro".into(), price_power: None, api, live: false };
    let mut t = T::with_billing(stripe);
    t.signup("khan@example.com", &mut soft()).await;
    let account = t.st.account_for_test("khan@example.com").unwrap();
    let done = json!({ "id": "evt_paid", "type": "checkout.session.completed", "livemode": false, "created": 1000,
        "data": { "object": { "client_reference_id": account, "customer": "cus_1", "subscription": sub, "payment_status": "paid", "metadata": { "plan": "pro" } } } });
    assert_eq!(hook(&mut t, done).await.1["handled"], true);
    (t, account, seen)
}

/// CP-40: an event that could not be applied is applied on the next try, and old or foreign events change nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cp40_payment_events_are_applied_once_and_in_order() {
    let (mut t, account, _) = billing_account("sub_1").await;
    let ev = |id: &str, kind: &str, sub: &str, status: &str, created: i64| json!({ "id": id, "type": format!("customer.subscription.{kind}"), "livemode": false, "created": created,
        "data": { "object": { "id": sub, "customer": "cus_1", "status": status, "metadata": { "account": account }, "items": { "data": [{ "price": { "id": "price_pro" } }] } } } });
    async fn plan(t: &mut T) -> String { t.get("/v1/billing").await.1["plan"].as_str().unwrap().to_string() }

    // a second subscription that was never paid runs out: not ours
    assert_eq!(hook(&mut t, ev("e1", "created", "sub_2", "incomplete", 1100)).await.1["handled"], false);
    assert_eq!(hook(&mut t, ev("e2", "updated", "sub_2", "incomplete_expired", 1200)).await.1["handled"], false);
    assert_eq!(hook(&mut t, ev("e3", "deleted", "sub_2", "canceled", 1300)).await.1["handled"], false);
    assert_eq!(plan(&mut t).await, "pro");
    // older news about ours comes late
    assert_eq!(hook(&mut t, ev("e4", "created", "sub_1", "incomplete", 900)).await.1["handled"], false);
    assert_eq!(plan(&mut t).await, "pro");

    // the database refuses the change once: Stripe's next try works
    t.st.db().execute_batch("CREATE TRIGGER no BEFORE UPDATE OF plan ON accounts BEGIN SELECT RAISE(ABORT, 'disk full'); END;").unwrap();
    let del = ev("e5", "deleted", "sub_1", "canceled", 2000);
    assert_eq!(hook(&mut t, del.clone()).await.0, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(plan(&mut t).await, "pro");
    t.st.db().execute_batch("DROP TRIGGER no;").unwrap();
    assert_eq!(hook(&mut t, del.clone()).await.1["handled"], true);
    assert_eq!(hook(&mut t, del).await.1["duplicate"], true);
    assert_eq!(plan(&mut t).await, "free");
    // an "active" event from before, or from the same second, does not bring the plan back; nor does the old checkout
    assert_eq!(hook(&mut t, ev("e6", "updated", "sub_1", "active", 1500)).await.1["handled"], false);
    assert_eq!(hook(&mut t, ev("e7", "updated", "sub_1", "active", 2000)).await.1["handled"], false);
    let again = json!({ "id": "e8", "type": "checkout.session.completed", "livemode": false, "created": 2001, "data": { "object": { "client_reference_id": account, "customer": "cus_1", "subscription": "sub_1", "payment_status": "paid", "metadata": { "plan": "pro" } } } });
    assert_eq!(hook(&mut t, again).await.1["handled"], false);
    assert_eq!(plan(&mut t).await, "free");
    // a new, paid subscription works, whichever event comes first
    assert_eq!(hook(&mut t, ev("e9", "updated", "sub_3", "active", 3000)).await.1["handled"], true);
    assert_eq!(plan(&mut t).await, "pro");
}

/// CP-41: a crash while a request holds the database does not stop the ones after it.
#[tokio::test]
async fn cp41_a_crash_does_not_stop_the_server() {
    let mut t = T::new();
    t.signup("khan@example.com", &mut soft()).await;
    let st = t.st.clone();
    let _ = std::thread::spawn(move || {
        let mut c = st.db();
        let tx = c.transaction().unwrap();
        tx.execute("DELETE FROM accounts", []).unwrap();
        panic!("simulated crash");
    })
    .join();
    let (s, me) = t.get("/v1/me").await;
    assert_eq!((s, me["email"].as_str()), (StatusCode::OK, Some("khan@example.com")), "and the half-done change is undone");
    assert_eq!(t.get("/healthz").await.0, StatusCode::OK);
    t.st.db().execute_batch("PRAGMA foreign_keys=OFF; ALTER TABLE accounts RENAME TO gone;").unwrap();
    assert_eq!(t.get("/healthz").await.0, StatusCode::SERVICE_UNAVAILABLE);
}

/// CP-42: a lost signing key stops the server instead of being replaced silently.
#[test]
fn cp42_a_missing_signing_key_is_refused_when_there_are_accounts() {
    let d = tempfile::tempdir().unwrap();
    let start = |new_key| {
        let cfg = Config { origin: Url::parse(ORIGIN).unwrap(), db_path: d.path().join("c.db").to_string_lossy().into(), key_path: Some(d.path().join("c.key")), mail_from: "x@example.com".into(), new_key };
        AppState::new(cfg, Mailer::memory())
    };
    let first = start(false).unwrap();
    let key = first.server_pubkey();
    first.db().execute("INSERT INTO accounts (id, email, created_at) VALUES ('a', 'khan@example.com', 1)", []).unwrap();
    drop(first);
    assert_eq!(start(false).unwrap().server_pubkey(), key);
    std::fs::remove_file(d.path().join("c.key")).unwrap();
    assert!(start(false).err().unwrap().contains("signing key"));
    assert!(!d.path().join("c.key").exists());
    assert_ne!(start(true).unwrap().server_pubkey(), key);
}

/// CP-16: deleting the account deletes everything kept about it and ends the subscription; a failure deletes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cp16_an_account_can_be_deleted() {
    let (mut t, account, seen) = billing_account("sub_down").await;
    let key = SigningKey::from_bytes(&[61u8; 32]);
    let dev = t.enroll(&key, "laptop").await["device_id"].as_str().unwrap().to_string();
    let ask = json!({ "id": "req_delete_test_0000001", "tool": "Bash", "summary": "Bash: ls", "action_hash": "ab".repeat(32), "expires_in": 30 });
    assert_eq!(t.signed(&key, &dev, "POST", "/v1/device/approvals", Some(ask), &"d1".repeat(16)).await.0, StatusCode::OK);
    assert_eq!(t.post("/v1/kill", json!({ "on": true })).await.0, StatusCode::OK);
    // someone else's account stays
    let mine = t.cookie.take();
    t.signup("other@example.com", &mut soft()).await;
    t.cookie = mine;

    let del = |e: &str| Some(json!({ "email": e }));
    assert_eq!(t.req("DELETE", "/v1/account", del("other@example.com"), &[]).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(t.req("DELETE", "/v1/account", del("khan@example.com"), &[]).await.0, StatusCode::BAD_GATEWAY, "Stripe is down");
    assert_eq!(t.get("/v1/me").await.0, StatusCode::OK);
    t.st.db().execute("UPDATE accounts SET stripe_sub='sub_ok' WHERE id=?1", [&account]).unwrap();
    assert_eq!(t.req("DELETE", "/v1/account", del("Khan@example.com"), &[]).await.0, StatusCode::OK);
    assert!(seen.lock().unwrap().contains(&("cancel".into(), "sub_ok".into())));
    assert!(t.mailer.last_to("khan@example.com").unwrap().contains("were just deleted"));
    assert!(t.cookie.is_none());

    // nothing is left in any table but the record of mails sent, which goes after 24 hours
    let c = t.st.db();
    let tables: Vec<String> = c.prepare("SELECT name FROM sqlite_master WHERE type='table'").unwrap().query_map([], |r| r.get(0)).unwrap().flatten().collect();
    for tb in tables.iter().filter(|x| *x != "email_sends") {
        let mut q = c.prepare(&format!("SELECT * FROM {tb}")).unwrap();
        let n = q.column_count();
        let mut rows = q.query([]).unwrap();
        while let Some(r) = rows.next().unwrap() {
            for i in 0..n {
                let v = format!("{:?}", r.get_ref(i).unwrap());
                let text = r.get_ref(i).unwrap().as_str().unwrap_or("").to_string();
                assert!(text != account && text != dev && !text.contains("khan@example.com"), "{tb}: {v}");
            }
        }
    }
    assert_eq!(c.query_row("SELECT COUNT(*) FROM accounts", [], |r| r.get::<_, i64>(0)).unwrap(), 1);
}

/// Without the old passkey at hand, a code by e-mail adds a new one. It signs in, but for a day it opens no more than the code
/// did, unless a passkey from before confirms it: a stranger in the mailbox gets nothing at once.
#[tokio::test]
async fn a_passkey_added_with_a_code_by_mail_waits() {
    use costorah_cloud::now;
    let mut t = T::new();
    let mut old = soft();
    t.signup("ana@example.com", &mut old).await;
    let owner = t.cookie.take();
    async fn by_code(t: &mut T) {
        t.st.db().execute("DELETE FROM email_codes", []).unwrap();
        t.cookie = None;
        assert_eq!(t.post("/v1/login/email/start", json!({ "email": "ana@example.com" })).await.0, StatusCode::OK);
        let code: String = t.mailer.last_to("ana@example.com").unwrap().lines().next().unwrap().chars().filter(|c| c.is_ascii_digit()).collect();
        assert_eq!(t.post("/v1/login/email/finish", json!({ "email": "ana@example.com", "code": code })).await.0, StatusCode::OK);
    }
    async fn add(t: &mut T, a: &mut SoftPasskey, name: &str) -> (StatusCode, Value) {
        let (s, v) = t.post("/v1/passkeys/start", json!({})).await;
        if s != StatusCode::OK {
            return (s, v);
        }
        let cred = a.do_registration(Url::parse(ORIGIN).unwrap(), serde_json::from_value(v["options"].clone()).unwrap()).unwrap();
        t.post("/v1/passkeys/finish", json!({ "ceremony": v["ceremony"], "credential": cred, "name": name })).await
    }
    let version = |t: &T| -> i64 { t.st.db().query_row("SELECT policy_version FROM accounts", [], |r| r.get(0)).unwrap() };

    // a code from more than 10 minutes ago is not enough
    by_code(&mut t).await;
    t.st.db().execute("UPDATE sessions SET created_at=created_at-601 WHERE by_mail=1", []).unwrap();
    assert_eq!(t.get("/v1/me").await.1["code_fresh"], false);
    let (s, v) = add(&mut t, &mut soft(), "late").await;
    assert_eq!((s, v["sign_in_again"].is_null()), (StatusCode::FORBIDDEN, true), "{v}");

    by_code(&mut t).await;
    let mut new = soft();
    let (s, v) = add(&mut t, &mut new, "new laptop").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let until = v["waits_until"].as_i64().unwrap();
    assert!((until - now() - 86400).abs() < 5);
    assert_eq!(v["recovery_codes"].as_array().unwrap().len(), 0, "no recovery codes for a mailbox");
    let mail = t.mailer.last_to("ana@example.com").unwrap();
    assert!(mail.contains("new laptop") && mail.contains("If this was not you"), "{mail}");
    let id = v["cred_id"].as_str().unwrap().to_string();

    // signed in with it, it is still not enough for anything a passkey guards, itself included
    t.cookie = None;
    assert_eq!(t.login("ana@example.com", &mut new).await.0, StatusCode::OK);
    let me = t.get("/v1/me").await.1;
    assert_eq!((me["by_mail"].as_bool(), me["new_passkey"].as_bool()), (Some(true), Some(true)));
    let mine = me["passkeys"].as_array().unwrap().iter().find(|p| p["cred_id"] == id.as_str()).unwrap().clone();
    assert_eq!((mine["waits_until"].as_i64(), mine["can_approve"].as_bool()), (Some(until), Some(false)));
    let first = me["passkeys"].as_array().unwrap().iter().find(|p| p["cred_id"] != id.as_str()).unwrap()["cred_id"].as_str().unwrap().to_string();
    for (m, p, b) in [
        ("POST", format!("/v1/passkeys/{id}/confirm"), json!({})),
        ("DELETE", format!("/v1/passkeys/{first}"), json!({})),
        ("PUT", "/v1/policy".into(), json!({ "rules": [], "limits": [] })),
        ("POST", "/v1/recovery/codes".into(), json!({})),
        ("POST", "/v1/account/email-login".into(), json!({ "on": false })),
        ("DELETE", "/v1/account".into(), json!({ "email": "ana@example.com" })),
        ("POST", "/v1/passkeys/start".into(), json!({})),
    ] {
        assert_eq!(t.req(m, &p, Some(b), &[]).await.0, StatusCode::FORBIDDEN, "{m} {p}");
    }
    assert!(!{
        let c = t.st.db();
        let account: String = c.query_row("SELECT id FROM accounts", [], |r| r.get(0)).unwrap();
        costorah_cloud::phone::approver_keys(&c, &account).unwrap()
    }.iter().any(|k| k.cred_id == id), "approves nothing");

    // the owner cannot be left with only a waiting one; confirming makes it count
    t.cookie = owner.clone();
    assert_eq!(t.req("DELETE", &format!("/v1/passkeys/{first}"), Some(json!({})), &[]).await.0, StatusCode::BAD_REQUEST);
    let v0 = version(&t);
    assert_eq!(t.post(&format!("/v1/passkeys/{id}/confirm"), json!({})).await.0, StatusCode::OK);
    assert_eq!(t.post(&format!("/v1/passkeys/{id}/confirm"), json!({})).await.0, StatusCode::NOT_FOUND);
    assert!(version(&t) > v0, "the laptops hear of it");
    assert_eq!(t.login("ana@example.com", &mut new).await.0, StatusCode::OK);
    assert_eq!(t.get("/v1/me").await.1["by_mail"], false);
    let full = t.cookie.clone();

    // nobody confirms: it counts after the wait, and the laptops hear of it then
    by_code(&mut t).await;
    let mut third = soft();
    let (_, v) = add(&mut t, &mut third, "third").await;
    let v0 = version(&t);
    costorah_cloud::db::sweep(&t.st.db(), now());
    assert_eq!(version(&t), v0);
    t.st.db().execute("UPDATE passkeys SET wait_until=?1 WHERE wait_until>0", [now() - 1]).unwrap();
    costorah_cloud::db::sweep(&t.st.db(), now());
    assert_eq!(version(&t), v0 + 1);
    t.cookie = None;
    assert_eq!(t.login("ana@example.com", &mut third).await.0, StatusCode::OK);
    let me = t.get("/v1/me").await.1;
    assert_eq!((me["by_mail"].as_bool(), me["owner"].as_bool()), (Some(false), Some(false)));
    let third_id = v["cred_id"].as_str().unwrap().to_string();
    // rules open now, but it still cannot lock the owner out, nor bring a passkey that could
    assert_eq!(t.req("PUT", "/v1/policy", Some(json!({ "rules": [], "limits": [] })), &[]).await.0, StatusCode::OK);
    for (m, p, b) in [
        ("DELETE", format!("/v1/passkeys/{first}"), json!({})),
        ("POST", format!("/v1/passkeys/{third_id}/confirm"), json!({})),
        ("POST", "/v1/recovery/codes".into(), json!({})),
        ("POST", "/v1/account/email-login".into(), json!({ "on": false })),
        ("DELETE", "/v1/account".into(), json!({ "email": "ana@example.com" })),
    ] {
        let (s, v) = t.req(m, &p, Some(b), &[]).await;
        assert!(s == StatusCode::FORBIDDEN && v["error"].as_str().unwrap().contains("confirm it with a passkey you had before"), "{m} {p}: {v}");
    }
    let mut fourth = soft();
    let (_, v) = add(&mut t, &mut fourth, "fourth").await;
    assert!(v["waits_until"].is_i64(), "{v}");
    // the owner takes such a one away at once
    t.cookie = full.clone();
    let (s, v) = t.req("DELETE", &format!("/v1/passkeys/{}", v["cred_id"].as_str().unwrap()), Some(json!({})), &[]).await;
    assert_eq!((s, v["leaves_at"].is_null()), (StatusCode::OK, true));

    // at most three wait, and switching the codes off takes them away with their sessions
    by_code(&mut t).await;
    for i in 0..3 {
        assert_eq!(add(&mut t, &mut soft(), &format!("w{i}")).await.0, StatusCode::OK);
    }
    assert_eq!(add(&mut t, &mut soft(), "w3").await.0, StatusCode::TOO_MANY_REQUESTS);
    let stranger = std::mem::replace(&mut t.cookie, full);
    assert_eq!(t.post("/v1/account/email-login", json!({ "on": false })).await.0, StatusCode::OK);
    assert_eq!(t.get("/v1/me").await.1["passkeys"].as_array().unwrap().len(), 2, "the confirmed ones stay");
    t.cookie = stranger;
    assert_eq!(t.get("/v1/me").await.0, StatusCode::UNAUTHORIZED);
}

/// A removed passkey approves nothing from then on, but for a day it can still sign in and stop its removal: whoever got into the
/// account cannot lock the owner out in one step.
#[tokio::test]
async fn a_removed_passkey_has_a_day_to_object() {
    use costorah_cloud::now;
    let mut t = T::new();
    let mut old = soft();
    t.signup("ana@example.com", &mut old).await;
    let (_, v) = t.post("/v1/passkeys/start", json!({})).await;
    let mut new = soft();
    let cred = new.do_registration(Url::parse(ORIGIN).unwrap(), serde_json::from_value(v["options"].clone()).unwrap()).unwrap();
    let (_, v) = t.post("/v1/passkeys/finish", json!({ "ceremony": v["ceremony"], "credential": cred, "name": "new" })).await;
    let new_id = v["cred_id"].as_str().unwrap().to_string();
    let old_id = t.get("/v1/me").await.1["passkeys"].as_array().unwrap().iter().map(|p| p["cred_id"].as_str().unwrap().to_string()).find(|c| *c != new_id).unwrap();
    let approvers = |t: &T| {
        let c = t.st.db();
        let account: String = c.query_row("SELECT id FROM accounts", [], |r| r.get(0)).unwrap();
        costorah_cloud::phone::approver_keys(&c, &account).unwrap().into_iter().map(|k| k.cred_id).collect::<Vec<_>>()
    };

    // somebody with the new passkey removes the old one
    t.cookie = None;
    assert_eq!(t.login("ana@example.com", &mut new).await.0, StatusCode::OK);
    let (s, v) = t.req("DELETE", &format!("/v1/passkeys/{old_id}"), Some(json!({})), &[]).await;
    let leaves = v["leaves_at"].as_i64().unwrap();
    assert!(s == StatusCode::OK && (leaves - now() - 86400).abs() < 5, "{v}");
    assert_eq!(approvers(&t), [new_id.clone()]);
    let mail = t.mailer.last_to("ana@example.com").unwrap();
    assert!(mail.contains("being removed") && mail.contains("choose Keep"), "{mail}");
    // asking again does not start the day anew, and nobody is left without a passkey that stays
    assert_eq!(t.req("DELETE", &format!("/v1/passkeys/{old_id}"), Some(json!({})), &[]).await.1["leaves_at"], leaves);
    assert_eq!(t.req("DELETE", &format!("/v1/passkeys/{new_id}"), Some(json!({})), &[]).await.0, StatusCode::BAD_REQUEST);

    // the owner still gets in with it, and stops that
    let other = t.cookie.take();
    assert_eq!(t.login("ana@example.com", &mut old).await.0, StatusCode::OK);
    assert_eq!(t.get("/v1/me").await.1["passkeys"].as_array().unwrap().iter().find(|p| p["cred_id"] == old_id.as_str()).unwrap()["leaves_at"], leaves);
    assert_eq!(t.post(&format!("/v1/passkeys/{old_id}/keep"), json!({})).await.0, StatusCode::OK);
    assert_eq!(t.post(&format!("/v1/passkeys/{old_id}/keep"), json!({})).await.0, StatusCode::NOT_FOUND);
    assert_eq!(approvers(&t).len(), 2);

    // nobody objects: after the day it is gone, with the browser it signed in
    t.cookie = other;
    assert_eq!(t.req("DELETE", &format!("/v1/passkeys/{old_id}"), Some(json!({})), &[]).await.0, StatusCode::OK);
    let here = t.cookie.take();
    assert_eq!(t.login("ana@example.com", &mut old).await.0, StatusCode::OK);
    costorah_cloud::db::sweep(&t.st.db(), now());
    assert_eq!(t.get("/v1/me").await.0, StatusCode::OK);
    costorah_cloud::db::sweep(&t.st.db(), now() + 86401);
    assert_eq!(t.get("/v1/me").await.0, StatusCode::UNAUTHORIZED);
    t.cookie = here;
    assert_eq!(t.get("/v1/me").await.1["passkeys"].as_array().unwrap().len(), 1);
}

/// A browser may read what laptops encrypted once a passkey signed for its key; signed out, it is off the list the laptops get.
#[tokio::test]
async fn browsers_that_may_read() {
    use aineb_core::sealed::{self, TestReader};
    let mut t = T::new();
    let mut a = soft();
    t.signup("khan@example.com", &mut a).await;
    let key = SigningKey::from_bytes(&[11u8; 32]);
    let dev = t.enroll(&key, "work laptop").await;
    let device = dev["device_id"].as_str().unwrap().to_string();
    let account = t.st.account_for_test("khan@example.com").unwrap();
    let creds: Vec<String> = serde_json::from_value(t.get("/v1/approvals").await.1["credentials"].clone()).unwrap();
    let mut n = 0u32;
    let mut nonce = || {
        n += 1;
        format!("{n:032x}")
    };
    async fn readers(t: &mut T, key: &SigningKey, device: &str, nonce: String) -> (i64, Vec<sealed::Reader>) {
        let (_, v) = t.signed(key, device, "GET", "/v1/device/policy", None, &nonce).await;
        let sp: Signed = serde_json::from_value(v).unwrap();
        let p: PolicyPayload = serde_json::from_slice(&sp.open(&t.st.server_pubkey(), "policy").unwrap()).unwrap();
        (p.version, p.readers)
    }
    let (v0, none) = readers(&mut t, &key, &device, nonce()).await;
    assert!(none.is_empty());

    // only with a passkey's signature over this key and this account
    let r = TestReader::new(1);
    let other = TestReader::new(2);
    let id = sealed::reader_id(&r.key);
    let wrong = assert_with(&mut a, &sealed::reader_challenge(&account, &other.key), &creds);
    assert_eq!(t.post("/v1/readers", json!({ "key": r.key, "name": "Phone", "assertion": wrong })).await.0, StatusCode::FORBIDDEN);
    let good = assert_with(&mut a, &sealed::reader_challenge(&account, &r.key), &creds);
    assert_eq!(t.post("/v1/readers", json!({ "key": "AAAA", "name": "Phone", "assertion": good })).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(t.post("/v1/readers/here", json!({ "id": id })).await.1["known"], false);
    let (s, v) = t.post("/v1/readers", json!({ "key": r.key, "name": "Phone", "assertion": good })).await;
    assert_eq!((s, v["id"].as_str()), (StatusCode::OK, Some(id.as_str())), "{v}");
    let (v1, l) = readers(&mut t, &key, &device, nonce()).await;
    assert!(v1 > v0 && l.len() == 1 && l[0].name == "Phone");

    // the laptop hands its key over, and asks with an encrypted text
    let k = [5u8; 32];
    let w = sealed::wrap(&k, 7, &device, &r.key).unwrap();
    assert_eq!(t.signed(&key, &device, "POST", "/v1/device/keys", Some(json!({ "no": 7, "wraps": [w] })), &nonce()).await.0, StatusCode::OK);
    let bad = json!({ "no": 7, "wraps": [{ "reader": "<b>", "enc": "a", "ct": "a" }] });
    assert_eq!(t.signed(&key, &device, "POST", "/v1/device/keys", Some(bad), &nonce()).await.0, StatusCode::BAD_REQUEST);
    let ah = "ab".repeat(32);
    let place = sealed::place("approval", &device, "req_aaaaaaaaaaaaaaaa", &ah);
    let text = sealed::seal(&k, 7, [1; 12], &place, r#"{"tool":"Bash","summary":"git push --force"}"#);
    let ask = |more: Value| {
        let mut b = json!({ "id": "req_aaaaaaaaaaaaaaaa", "action_hash": ah, "expires_in": 60 });
        b.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        Some(b)
    };
    for no in [json!({}), json!({ "sealed": text, "tool": "Bash", "summary": "x" }), json!({ "sealed": text, "summary": "x" }), json!({ "sealed": "git push --force" })] {
        assert_eq!(t.signed(&key, &device, "POST", "/v1/device/approvals", ask(no.clone()), &nonce()).await.0, StatusCode::BAD_REQUEST, "{no}");
    }
    assert_eq!(t.signed(&key, &device, "POST", "/v1/device/approvals", ask(json!({ "sealed": text })), &nonce()).await.0, StatusCode::OK);
    let (_, list) = t.get(&format!("/v1/approvals?reader={id}")).await;
    let p = &list["pending"][0];
    assert_eq!((p["tool"].as_str(), p["summary"].as_str()), (Some(""), Some("")));
    let got: sealed::Wrapped = serde_json::from_value(json!({ "reader": id, "enc": list["keys"][0]["enc"], "ct": list["keys"][0]["ct"] })).unwrap();
    let mine = r.unwrap(&got, 7, &device).unwrap();
    assert!(sealed::open(&mine, &place, p["sealed"].as_str().unwrap()).unwrap().contains("--force"));
    assert_eq!(t.get("/v1/approvals").await.1["keys"], json!([]));
    assert!(!t.st.everything_for_test().contains("--force"));

    // signing in again in the same browser changes nothing
    t.login("khan@example.com", &mut a).await;
    assert_eq!(readers(&mut t, &key, &device, nonce()).await.1.len(), 1);
    assert_eq!(t.post("/v1/readers/here", json!({ "id": id })).await.1["known"], true);
    // another account sees nothing of it
    let cookie = t.cookie.clone();
    t.cookie = None;
    let mut b = soft();
    t.signup("else@example.com", &mut b).await;
    assert_eq!(t.get(&format!("/v1/approvals?reader={id}")).await.1["keys"], json!([]));
    assert_eq!(t.post("/v1/readers/here", json!({ "id": id })).await.1["known"], false);
    assert_eq!(t.req("DELETE", &format!("/v1/readers/{id}"), None, &[]).await.0, StatusCode::OK);
    t.cookie = cookie;
    assert_eq!(t.post("/v1/readers/here", json!({ "id": id })).await.1["known"], true, "only the owner removes it");
    // signed out: gone from the list at once, and laptops are told; signed in again it counts without a new signature
    let before = readers(&mut t, &key, &device, nonce()).await.0;
    t.post("/v1/logout", json!({})).await;
    let (after, l) = readers(&mut t, &key, &device, nonce()).await;
    assert!(after > before && l.is_empty());
    t.login("khan@example.com", &mut a).await;
    assert_eq!(t.post("/v1/readers/here", json!({ "id": id })).await.1["known"], true);
    assert_eq!(readers(&mut t, &key, &device, nonce()).await.1.len(), 1);
    // removed for good
    assert_eq!(t.req("DELETE", &format!("/v1/readers/{id}"), None, &[]).await.0, StatusCode::OK);
    assert!(readers(&mut t, &key, &device, nonce()).await.1.is_empty());
    assert_eq!(t.get(&format!("/v1/approvals?reader={id}")).await.1["keys"], json!([]));
}

/// Passkeys are stored in the form that webauthn-rs 0.5 wrote. A newer version must read them, or people could not sign in
/// any more; and it must write a form that an older server reads, in case an update is taken back. Both kinds of key:
/// ES256 (Apple, Android, security keys) and RS256 (Windows Hello on many computers). The keys are made up.
#[test]
fn stored_passkeys_stay_readable() {
    for (kind, key) in [
        ("ES256", json!({ "EC_EC2": { "curve": "SECP256R1", "x": "Rp_mpqtHFFO7nnhIRtTyfissMvCEgxLH0RMPeRc72eA", "y": "pSdI182OmUpDGerNdNNRMclgxgtJCc51zmaKiq_00gk" } })),
        ("RS256", json!({ "RSA": { "n": "u".repeat(341) + "w", "e": [1, 0, 1] } })),
    ] {
        let stored = json!({ "cred": {
            "cred_id": "tJ9r5rTAbGE-XC37z2g3YpMsO9v5UquwhgfrQu_Fcag", "cred": { "type_": kind, "key": key }, "counter": 7, "transports": null,
            "user_verified": true, "backup_eligible": true, "backup_state": true, "registration_policy": "required",
            "extensions": { "cred_protect": "Ignored", "hmac_create_secret": "NotRequested", "appid": "NotRequested", "cred_props": "Ignored" },
            "attestation": { "data": "None", "metadata": "None" }, "attestation_format": "none",
        } });
        let pk: webauthn_rs::prelude::Passkey = serde_json::from_value(stored.clone()).unwrap();
        assert_eq!(serde_json::to_value(&pk).unwrap(), stored, "{kind}");
    }
}
