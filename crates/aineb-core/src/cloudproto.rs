//! PERSONAL: the wire format between `aineb-agent` and Costorah Cloud, shared by both sides so they cannot drift.
//!
//! A device never holds a bearer token. It proves itself by signing each request with its Ed25519 device key; the
//! cloud stores only the public key. The cloud signs what it sends down (policy, later approvals and kill signals)
//! with its own Ed25519 key, which the device pins when it is enrolled.
//!
//! Signed device request (headers):
//!   x-costorah-device: <device id>
//!   x-costorah-ts:     <unix seconds>          (must be within ±300 s of the cloud's clock)
//!   x-costorah-nonce:  <32 hex chars>          (single use within the time window)
//!   x-costorah-sig:    base64url(Ed25519(device key, request_message(...)))

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Limits on the patterns of rules, on the web and on the laptop: how large one prepared pattern may get, and the text
/// of all patterns together.
pub const PATTERN_SIZE: usize = 512 * 1024;
pub const PATTERN_TEXT: usize = 128 * 1024;

pub const MAX_SKEW_SECS: i64 = 300;

pub fn b64(b: &[u8]) -> String {
    B64.encode(b)
}
pub fn unb64(s: &str) -> Option<Vec<u8>> {
    B64.decode(s.trim()).ok()
}

pub fn hex_sha256(b: &[u8]) -> String {
    crate::canary::hex(&Sha256::digest(b))
}

/// A short fingerprint of a device key, shown both by `aineb-agent login` and on the web approval page so the
/// person can check they are approving their own laptop.
pub fn fingerprint(pubkey: &[u8]) -> String {
    let h = Sha256::digest(pubkey);
    let hx = crate::canary::hex(&h[..8]).to_uppercase();
    format!("{}-{}-{}-{}", &hx[0..4], &hx[4..8], &hx[8..12], &hx[12..16])
}

pub fn request_message(method: &str, path_and_query: &str, ts: i64, nonce: &str, body: &[u8]) -> Vec<u8> {
    format!("costorah-device-req-v1\n{}\n{}\n{}\n{}\n{}", method.to_ascii_uppercase(), path_and_query, ts, nonce, hex_sha256(body)).into_bytes()
}

pub fn code_message(pubkey_b64: &str, name: &str, platform: &str) -> Vec<u8> {
    format!("costorah-device-code-v1\n{pubkey_b64}\n{name}\n{platform}").into_bytes()
}

pub fn token_message(device_code: &str) -> Vec<u8> {
    format!("costorah-device-token-v1\n{device_code}").into_bytes()
}

pub fn sign_b64(key: &SigningKey, msg: &[u8]) -> String {
    b64(&key.sign(msg).to_bytes())
}

pub fn verify_b64(pubkey: &[u8], msg: &[u8], sig_b64: &str) -> bool {
    let Ok(pk) = <[u8; 32]>::try_from(pubkey) else { return false };
    let Ok(vk) = VerifyingKey::from_bytes(&pk) else { return false };
    let Some(sig) = unb64(sig_b64).and_then(|s| <[u8; 64]>::try_from(s.as_slice()).ok()) else { return false };
    vk.verify_strict(msg, &Signature::from_bytes(&sig)).is_ok() && vk.verify(msg, &Signature::from_bytes(&sig)).is_ok()
}

/// Headers for one signed device request.
pub fn sign_request(key: &SigningKey, device_id: &str, method: &str, path_and_query: &str, body: &[u8], ts: i64, nonce: &str) -> Vec<(&'static str, String)> {
    let sig = sign_b64(key, &request_message(method, path_and_query, ts, nonce, body));
    vec![("x-costorah-device", device_id.to_string()), ("x-costorah-ts", ts.to_string()), ("x-costorah-nonce", nonce.to_string()), ("x-costorah-sig", sig)]
}

/// Something the cloud signed: `payload` is base64url of the exact JSON bytes that were signed.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Signed {
    pub kind: String,
    pub payload: String,
    pub sig: String,
}

fn signed_message(kind: &str, payload: &[u8]) -> Vec<u8> {
    let mut m = format!("costorah-cloud-signed-v1\n{kind}\n").into_bytes();
    m.extend_from_slice(payload);
    m
}

impl Signed {
    pub fn new(key: &SigningKey, kind: &str, payload: &[u8]) -> Signed {
        Signed { kind: kind.into(), payload: b64(payload), sig: sign_b64(key, &signed_message(kind, payload)) }
    }
    /// The payload bytes, if `server_pubkey` signed them as `kind`.
    pub fn open(&self, server_pubkey: &[u8], kind: &str) -> Result<Vec<u8>, String> {
        if self.kind != kind {
            return Err(format!("expected a signed {kind}, got {}", self.kind));
        }
        let p = unb64(&self.payload).ok_or("payload is not base64url")?;
        if !verify_b64(server_pubkey, &signed_message(kind, &p), &self.sig) {
            return Err("cloud signature does not verify".into());
        }
        Ok(p)
    }
}

/// The policy a device receives: rules and spending limits set on the web, in the same format as the local
/// `rules.json` and `limits.json`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct PolicyPayload {
    pub v: u32,
    pub account: String,
    pub device: String,
    pub version: i64,
    pub issued_at: i64,
    #[serde(default)]
    pub rules: Vec<serde_json::Value>,
    #[serde(default)]
    pub limits: Vec<serde_json::Value>,
    /// PERSONAL (Phase 4): the account's passkeys, whose signatures this device accepts for approvals and for
    /// turning a remote kill off. Changes are shown in the laptop's audit log.
    #[serde(default)]
    pub approvers: Vec<crate::passkey::ApproverKey>,
    /// PERSONAL: the person's browsers that ask to read what the phone shows; the laptop checks each (`sealed.rs`)
    #[serde(default)]
    pub readers: Vec<crate::sealed::Reader>,
}

/// A remote kill switch signal (Phase 4). Turning agents off needs only the cloud's signature, so it is fast; turning
/// them back on also needs a passkey assertion over `passkey::kill_off_challenge`, checked on the device.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct KillPayload {
    pub v: u32,
    pub account: String,
    pub on: bool,
    pub seq: i64,
    pub issued_at: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_signatures_bind_every_part() {
        let k = SigningKey::from_bytes(&[7u8; 32]);
        let pk = k.verifying_key().to_bytes();
        let h = sign_request(&k, "dev1", "get", "/v1/device/policy", b"", 1000, "00ff");
        let sig = &h[3].1;
        assert!(verify_b64(&pk, &request_message("GET", "/v1/device/policy", 1000, "00ff", b""), sig));
        assert!(!verify_b64(&pk, &request_message("GET", "/v1/device/policy?x=1", 1000, "00ff", b""), sig));
        assert!(!verify_b64(&pk, &request_message("GET", "/v1/device/policy", 1001, "00ff", b""), sig));
        assert!(!verify_b64(&pk, &request_message("GET", "/v1/device/policy", 1000, "00fe", b""), sig));
        assert!(!verify_b64(&pk, &request_message("POST", "/v1/device/policy", 1000, "00ff", b"x"), sig));
        assert!(!verify_b64(&[0u8; 31], b"x", sig));
        assert!(!verify_b64(&pk, b"x", "not base64!"));
    }

    #[test]
    fn signed_payloads_check_kind_and_key() {
        let k = SigningKey::from_bytes(&[9u8; 32]);
        let s = Signed::new(&k, "policy", br#"{"a":1}"#);
        assert_eq!(s.open(&k.verifying_key().to_bytes(), "policy").unwrap(), br#"{"a":1}"#);
        assert!(s.open(&k.verifying_key().to_bytes(), "kill").is_err());
        let other = SigningKey::from_bytes(&[8u8; 32]);
        assert!(s.open(&other.verifying_key().to_bytes(), "policy").is_err());
        let mut t = s.clone();
        t.payload = b64(br#"{"a":2}"#);
        assert!(t.open(&k.verifying_key().to_bytes(), "policy").is_err());
        // relabelling a signature made for another kind is refused
        let mut u = s.clone();
        u.kind = "kill".into();
        assert!(u.open(&k.verifying_key().to_bytes(), "kill").is_err());
        assert_eq!(fingerprint(&[1u8; 32]).len(), 19);
    }
}
