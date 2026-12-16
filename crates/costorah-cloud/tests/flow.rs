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
        let cfg = Config { origin: Url::parse(ORIGIN).unwrap(), db_path: ":memory:".into(), key_path: None, mail_from: "Costorah <no-reply@localhost>".into() };
        let st = Arc::new(AppState::new(cfg, mailer.clone()).unwrap());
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
        let ccr = serde_json::from_value(v["options"].clone()).unwrap();
        let cred = auth.do_registration(Url::parse(ORIGIN).unwrap(), ccr).unwrap();
        let (s, v) = self.post("/v1/signup/finish", json!({ "ceremony": v["ceremony"], "credential": cred, "name": "test key" })).await;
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
    assert_eq!(v["version"], 1);

    // the device fetches it, signed by the cloud
    let (s, v) = t.signed(&key, &dev, "GET", "/v1/device/policy", None, "0123456789abcdef0123456789abcdef").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let sp: Signed = serde_json::from_value(v).unwrap();
    let p: PolicyPayload = serde_json::from_slice(&sp.open(&t.st.server_pubkey(), "policy").unwrap()).unwrap();
    assert_eq!((p.version, p.device.as_str(), p.rules.len(), p.limits.len()), (1, dev.as_str(), 1, 1));

    // replaying the same signed request is refused; so is a wrong key, and an unsigned request
    let (s, _) = t.signed(&key, &dev, "GET", "/v1/device/policy", None, "0123456789abcdef0123456789abcdef").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let wrong = SigningKey::from_bytes(&[6u8; 32]);
    assert_eq!(t.signed(&wrong, &dev, "GET", "/v1/device/policy", None, "11111111111111111111111111111111").await.0, StatusCode::UNAUTHORIZED);
    let saved = t.cookie.take();
    assert_eq!(t.get("/v1/device/policy").await.0, StatusCode::UNAUTHORIZED);
    t.cookie = saved;

    // heartbeat reports pause; removing the device cuts it off
    let (_, me) = t.get("/v1/me").await;
    let id = me["devices"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(t.req("PATCH", &format!("/v1/devices/{id}"), Some(json!({ "paused": true })), &[]).await.0, StatusCode::OK);
    let (s, hb) = t.signed(&key, &dev, "POST", "/v1/device/heartbeat", Some(json!({})), "22222222222222222222222222222222").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(hb["paused"], true);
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
