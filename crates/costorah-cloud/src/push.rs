//! Web Push to the person's phone (Phase 4), with no push provider account: the standard VAPID scheme (RFC 8292)
//! works with the push services built into browsers.
//!
//! Pushes carry no payload. The phone's service worker wakes up, asks the cloud what is waiting (with the person's
//! own session) and shows the notification. So nothing about a request passes through the browser vendor's push
//! service, and no message encryption is needed.
//!
//! Only endpoints on known browser push services are accepted (the cloud would otherwise make requests to any
//! address a signed-in user gives it). More hosts can be allowed with `COSTORAH_PUSH_HOSTS` (comma-separated).

use aineb_core::cloudproto::b64;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use std::sync::{Arc, Mutex};

/// Push services of Chrome/Android, Firefox, Edge/Windows and Safari/iOS.
pub const DEFAULT_HOSTS: &[&str] = &["fcm.googleapis.com", "push.services.mozilla.com", "notify.windows.com", "push.apple.com"];

#[derive(Clone)]
pub enum Pusher {
    Http { hosts: Vec<String> },
    /// tests: endpoints pushed to
    Memory(Arc<Mutex<Vec<String>>>),
}

impl Pusher {
    pub fn from_env(extra: Option<&str>) -> Pusher {
        let mut hosts: Vec<String> = DEFAULT_HOSTS.iter().map(|s| s.to_string()).collect();
        if let Some(x) = extra {
            hosts.extend(x.split(',').map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty()));
        }
        Pusher::Http { hosts }
    }
    pub fn memory() -> Pusher {
        Pusher::Memory(Arc::new(Mutex::new(vec![])))
    }
    pub fn sent(&self) -> Vec<String> {
        match self {
            Pusher::Memory(m) => m.lock().unwrap().clone(),
            _ => vec![],
        }
    }
    /// Is `endpoint` a push service we are willing to call?
    pub fn allowed(&self, endpoint: &str) -> bool {
        let Ok(u) = url::Url::parse(endpoint) else { return false };
        if u.scheme() != "https" || !u.username().is_empty() || u.password().is_some() || endpoint.len() > 1000 {
            return false;
        }
        if u.port().is_some_and(|p| p != 443) {
            return false;
        }
        let Some(url::Host::Domain(host)) = u.host() else { return false };
        let host = host.to_lowercase();
        let hosts: Vec<String> = match self {
            Pusher::Http { hosts } => hosts.clone(),
            Pusher::Memory(_) => DEFAULT_HOSTS.iter().map(|s| s.to_string()).collect(),
        };
        hosts.iter().any(|h| host == *h || host.ends_with(&format!(".{h}")))
    }
}

/// The VAPID key is derived from the cloud's signing key, so there is no second key file to keep.
pub fn vapid_key(server_seed: &[u8; 32]) -> SigningKey {
    use sha2::{Digest, Sha256};
    let mut ctr = 0u8;
    loop {
        let d: [u8; 32] = Sha256::new().chain_update(b"costorah-vapid-v1\0").chain_update(server_seed).chain_update([ctr]).finalize().into();
        if let Ok(k) = SigningKey::from_bytes((&d).into()) {
            return k;
        }
        ctr += 1;
    }
}

pub fn vapid_public(k: &SigningKey) -> String {
    b64(k.verifying_key().to_sec1_point(false).as_bytes())
}

/// `Authorization` header value for one push service.
pub fn vapid_header(k: &SigningKey, endpoint: &str, subject: &str, now: i64) -> Option<String> {
    let u = url::Url::parse(endpoint).ok()?;
    let aud = u.origin().ascii_serialization();
    let header = b64(br#"{"typ":"JWT","alg":"ES256"}"#);
    let claims = b64(serde_json::json!({ "aud": aud, "exp": now + 12 * 3600, "sub": subject }).to_string().as_bytes());
    let input = format!("{header}.{claims}");
    let sig: Signature = k.sign(input.as_bytes());
    Some(format!("vapid t={input}.{}, k={}", b64(&sig.to_bytes()), vapid_public(k)))
}

pub enum Sent {
    Ok,
    /// the subscription is gone (404/410): forget it
    Gone,
    Failed(String),
}

/// Send one payload-less push (blocking; call from a blocking task).
pub fn send(p: &Pusher, k: &SigningKey, endpoint: &str, subject: &str, now: i64) -> Sent {
    match p {
        Pusher::Memory(m) => {
            m.lock().unwrap().push(endpoint.to_string());
            Sent::Ok
        }
        Pusher::Http { .. } => {
            if !p.allowed(endpoint) {
                return Sent::Gone;
            }
            let Some(auth) = vapid_header(k, endpoint, subject, now) else { return Sent::Gone };
            let agent = ureq::AgentBuilder::new().timeout(std::time::Duration::from_secs(10)).redirects(0).build();
            match agent.post(endpoint).set("TTL", "120").set("Urgency", "high").set("Authorization", &auth).send_bytes(&[]) {
                Ok(_) => Sent::Ok,
                Err(ureq::Error::Status(404 | 410, _)) => Sent::Gone,
                Err(e) => Sent::Failed(e.to_string()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_browser_push_services() {
        let p = Pusher::from_env(Some("push.example.org"));
        assert!(p.allowed("https://fcm.googleapis.com/fcm/send/abc"));
        assert!(p.allowed("https://updates.push.services.mozilla.com/wpush/v2/x"));
        assert!(p.allowed("https://web.push.apple.com/Q"));
        assert!(p.allowed("https://push.example.org/x"));
        assert!(!p.allowed("http://fcm.googleapis.com/x"));
        assert!(!p.allowed("https://fcm.googleapis.com.evil.com/x"));
        assert!(!p.allowed("https://evilfcm.googleapis.com.example/x"));
        assert!(!p.allowed("https://127.0.0.1/x"));
        assert!(!p.allowed("https://fcm.googleapis.com:8443/x"));
        assert!(!p.allowed("https://u:p@fcm.googleapis.com/x"));
    }

    /// Browsers bind a push subscription to this key: another one after an upgrade would silence every phone.
    #[test]
    fn vapid_key_and_signature_stay_the_same() {
        let k = vapid_key(&[9u8; 32]);
        assert_eq!(vapid_public(&k), "BKMDE0q8h-HNJbJ8EzMgmdq8vxjGGKudHub30KIScBSeysQd0yleyDd1Usz0zvOtksNl-xU8TbdJ3c5D-gKRsjM");
        assert_eq!(vapid_header(&k, "https://fcm.googleapis.com/fcm/send/abc", "mailto:a@b.c", 1000).unwrap(), "vapid t=eyJ0eXAiOiJKV1QiLCJhbGciOiJFUzI1NiJ9.eyJhdWQiOiJodHRwczovL2ZjbS5nb29nbGVhcGlzLmNvbSIsImV4cCI6NDQyMDAsInN1YiI6Im1haWx0bzphQGIuYyJ9.4ZlSrXl6s2AJRYr5xFKqudYAvRTQzOc1k9rVKTWy7ffIzNn2OawQHqnHZQdx9x7HarvxdZt9PFe7rC76dYxzjw, k=BKMDE0q8h-HNJbJ8EzMgmdq8vxjGGKudHub30KIScBSeysQd0yleyDd1Usz0zvOtksNl-xU8TbdJ3c5D-gKRsjM");
    }

    #[test]
    fn vapid_header_verifies() {
        use p256::ecdsa::{signature::Verifier, VerifyingKey};
        let k = vapid_key(&[9u8; 32]);
        let h = vapid_header(&k, "https://fcm.googleapis.com/fcm/send/abc", "mailto:a@b.c", 1000).unwrap();
        let t = h.strip_prefix("vapid t=").unwrap().split(", k=").next().unwrap();
        let (input, sig) = t.rsplit_once('.').unwrap();
        let sig = Signature::from_slice(&aineb_core::cloudproto::unb64(sig).unwrap()).unwrap();
        let vk = VerifyingKey::from_sec1_bytes(&aineb_core::cloudproto::unb64(&vapid_public(&k)).unwrap()).unwrap();
        assert!(vk.verify(input.as_bytes(), &sig).is_ok());
        let claims: serde_json::Value = serde_json::from_slice(&aineb_core::cloudproto::unb64(input.split('.').nth(1).unwrap()).unwrap()).unwrap();
        assert_eq!(claims["aud"], "https://fcm.googleapis.com");
    }
}
