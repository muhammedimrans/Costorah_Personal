//! PERSONAL (Phase 4): checking a passkey (WebAuthn) assertion without a browser library, so that the laptop can
//! verify a phone approval itself. The cloud relays approvals but cannot forge one: the challenge the passkey signs
//! names the device, the request and the exact action, and the laptop checks the signature against the account's
//! passkey public keys.
//!
//! Supported algorithms: ES256 (P-256, what phones and most security keys use) and EdDSA (Ed25519). RS256 passkeys
//! (some Windows Hello setups) can sign in but cannot approve; the web app says so.

use crate::cloudproto::{b64, unb64};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A passkey public key as the device needs it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ApproverKey {
    /// credential id, base64url
    pub cred_id: String,
    /// "ES256" or "EdDSA"
    pub alg: String,
    /// ES256: SEC1 uncompressed point (65 bytes); EdDSA: 32 bytes; base64url
    pub key: String,
    #[serde(default)]
    pub name: String,
}

impl ApproverKey {
    /// The same public key (credential id, algorithm and key bytes), whatever its name.
    pub fn same_key(&self, o: &ApproverKey) -> bool {
        self.cred_id == o.cred_id && self.alg == o.alg && self.key == o.key
    }

    /// A short fingerprint of the public key, shown on the web page and on the laptop so the person can compare them.
    pub fn fingerprint(&self) -> String {
        crate::cloudproto::fingerprint(&unb64(&self.key).unwrap_or_default())
    }
}

/// Fingerprints are compared without dashes, spaces or case.
pub fn same_fingerprint(a: &str, b: &str) -> bool {
    let norm = |s: &str| s.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_uppercase();
    let (x, y) = (norm(a), norm(b));
    !x.is_empty() && x == y
}

/// What `navigator.credentials.get()` returns, each field base64url.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Assertion {
    pub cred_id: String,
    pub authenticator_data: String,
    pub client_data_json: String,
    pub signature: String,
}

fn h(parts: &[&str]) -> [u8; 32] {
    Sha256::digest(parts.join("\n").as_bytes()).into()
}

/// The challenge for approving or denying one request on one device.
pub fn approval_challenge(device: &str, request: &str, action_hash_hex: &str, decision: &str) -> [u8; 32] {
    h(&["costorah-approval-v1", device, request, action_hash_hex, decision])
}

/// The challenge for turning the remote kill switch off (kill state number `seq`).
pub fn kill_off_challenge(account: &str, seq: i64) -> [u8; 32] {
    h(&["costorah-kill-off-v1", account, &seq.to_string()])
}

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;

/// Check `a` against `keys`. `rp_id` is the cloud's host name and `origin` its web origin (`https://host[:port]`).
/// The passkey must have verified the person (PIN, face or fingerprint), not only their presence. Returns the
/// credential id that signed.
pub fn verify(keys: &[ApproverKey], rp_id: &str, origin: &str, challenge: &[u8], a: &Assertion) -> Result<String, String> {
    let key = keys.iter().find(|k| k.cred_id == a.cred_id).ok_or("signed by a passkey this account does not have")?;
    let cdj = unb64(&a.client_data_json).ok_or("client data is not base64url")?;
    let cd: serde_json::Value = serde_json::from_slice(&cdj).map_err(|_| "client data is not JSON")?;
    if cd["type"] != "webauthn.get" {
        return Err("not a passkey sign-in assertion".into());
    }
    let got = cd["challenge"].as_str().and_then(unb64).ok_or("no challenge")?;
    if got != challenge {
        return Err("the passkey signed a different request".into());
    }
    // browsers send the bare origin; some software authenticators add a trailing slash (same origin)
    if cd["origin"].as_str().map(|o| o.strip_suffix('/').unwrap_or(o)) != Some(origin) {
        return Err("signed for another web site".into());
    }
    if cd["crossOrigin"] == true {
        return Err("signed inside another site's frame".into());
    }
    let ad = unb64(&a.authenticator_data).ok_or("authenticator data is not base64url")?;
    if ad.len() < 37 {
        return Err("authenticator data too short".into());
    }
    if ad[..32] != Sha256::digest(rp_id.as_bytes())[..] {
        return Err("signed for another relying party".into());
    }
    if ad[32] & FLAG_UP == 0 || ad[32] & FLAG_UV == 0 {
        return Err("the passkey did not verify you (PIN, face or fingerprint needed)".into());
    }
    let mut msg = ad.clone();
    msg.extend_from_slice(&Sha256::digest(&cdj));
    let sig = unb64(&a.signature).ok_or("signature is not base64url")?;
    let pk = unb64(&key.key).ok_or("stored key is not base64url")?;
    let ok = match key.alg.as_str() {
        "ES256" => {
            use p256::ecdsa::signature::Verifier;
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&pk).map_err(|_| "stored P-256 key is invalid")?;
            let s = p256::ecdsa::Signature::from_der(&sig).map_err(|_| "signature is not DER")?;
            vk.verify(&msg, &s).is_ok()
        }
        "EdDSA" => crate::cloudproto::verify_b64(&pk, &msg, &a.signature),
        other => return Err(format!("passkeys using {other} cannot approve")),
    };
    if ok {
        Ok(key.cred_id.clone())
    } else {
        Err("passkey signature does not verify".into())
    }
}

/// Test helper: a software passkey (P-256) that signs like a browser would.
#[doc(hidden)]
pub struct TestPasskey {
    pub sk: p256::ecdsa::SigningKey,
    pub cred_id: String,
}

impl TestPasskey {
    pub fn new(seed: u8) -> TestPasskey {
        let mut b = [7u8; 32];
        b[0] = seed.max(1);
        TestPasskey { sk: p256::ecdsa::SigningKey::from_bytes((&b).into()).unwrap(), cred_id: b64(&[seed; 16]) }
    }
    pub fn key(&self) -> ApproverKey {
        let pt = self.sk.verifying_key().to_sec1_point(false);
        ApproverKey { cred_id: self.cred_id.clone(), alg: "ES256".into(), key: b64(pt.as_bytes()), name: "test".into() }
    }
    pub fn sign(&self, rp_id: &str, origin: &str, challenge: &[u8], flags: u8) -> Assertion {
        use p256::ecdsa::signature::Signer;
        let cdj = serde_json::json!({ "type": "webauthn.get", "challenge": b64(challenge), "origin": origin, "crossOrigin": false }).to_string();
        let mut ad = Sha256::digest(rp_id.as_bytes()).to_vec();
        ad.push(flags);
        ad.extend_from_slice(&[0, 0, 0, 1]);
        let mut msg = ad.clone();
        msg.extend_from_slice(&Sha256::digest(cdj.as_bytes()));
        let sig: p256::ecdsa::Signature = self.sk.sign(&msg);
        Assertion { cred_id: self.cred_id.clone(), authenticator_data: b64(&ad), client_data_json: b64(cdj.as_bytes()), signature: b64(sig.to_der().as_bytes()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approvals_verify_only_for_their_request() {
        let p = TestPasskey::new(1);
        let keys = vec![p.key()];
        let (rp, origin) = ("cloud.example", "https://cloud.example");
        let c = approval_challenge("dev_1", "req_1", "ab", "approve");
        let a = p.sign(rp, origin, &c, 0x05);
        assert_eq!(verify(&keys, rp, origin, &c, &a).unwrap(), p.cred_id);
        // another decision, request or device
        assert!(verify(&keys, rp, origin, &approval_challenge("dev_1", "req_1", "ab", "deny"), &a).is_err());
        assert!(verify(&keys, rp, origin, &approval_challenge("dev_2", "req_1", "ab", "approve"), &a).is_err());
        // another site
        assert!(verify(&keys, "evil.example", origin, &c, &a).is_err());
        assert!(verify(&keys, rp, "https://evil.example", &c, &a).is_err());
        // presence only, no user verification
        assert!(verify(&keys, rp, origin, &c, &p.sign(rp, origin, &c, 0x01)).unwrap_err().contains("verify you"));
        // an unknown passkey
        let q = TestPasskey::new(2);
        assert!(verify(&keys, rp, origin, &c, &q.sign(rp, origin, &c, 0x05)).is_err());
        // a forged signature with the right credential id
        let mut forged = q.sign(rp, origin, &c, 0x05);
        forged.cred_id = p.cred_id.clone();
        assert!(verify(&keys, rp, origin, &c, &forged).unwrap_err().contains("does not verify"));
    }

    /// Phones and security keys do not pick the smaller of the two valid `s` values, so both must be accepted;
    /// anything else about the signature must not be.
    #[test]
    fn both_forms_of_a_signature_verify_and_damaged_ones_do_not() {
        use p256::ecdsa::Signature;
        let p = TestPasskey::new(1);
        let keys = vec![p.key()];
        let (rp, origin) = ("cloud.example", "https://cloud.example");
        let c = approval_challenge("dev_1", "req_1", "ab", "approve");
        let a = p.sign(rp, origin, &c, 0x05);
        let sig = Signature::from_der(&unb64(&a.signature).unwrap()).unwrap();
        let other = Signature::from_scalars(sig.r(), -sig.s()).unwrap();
        assert_ne!(sig, other);
        let with = |der: &[u8]| Assertion { signature: b64(der), ..a.clone() };
        assert!(verify(&keys, rp, origin, &c, &with(other.to_der().as_bytes())).is_ok());
        let mut damaged = sig.to_der().as_bytes().to_vec();
        *damaged.last_mut().unwrap() ^= 1;
        assert!(verify(&keys, rp, origin, &c, &with(&damaged)).is_err());
        for bad in [&b""[..], &[0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00], &sig.to_bytes()[..]] {
            assert!(verify(&keys, rp, origin, &c, &with(bad)).is_err());
        }
        // a key that is not a point on the curve
        let mut k = p.key();
        k.key = b64(&[4u8; 65]);
        assert!(verify(&[k], rp, origin, &c, &a).is_err());
    }

    /// A record from a server that still sends vouches (`endorsement`) reads, and the vouch is dropped.
    #[test]
    fn keys_and_fingerprints_compare() {
        let old_json = r#"{"cred_id":"x","alg":"ES256","key":"AA","endorsement":{"cred_id":"y","authenticator_data":"","client_data_json":"","signature":""}}"#;
        let k = serde_json::from_str::<ApproverKey>(old_json).unwrap();
        assert!(!serde_json::to_string(&k).unwrap().contains("endorsement"));
        let mut swapped = k.clone();
        swapped.key = "AB".into();
        assert!(!swapped.same_key(&k));
        assert!(same_fingerprint("abcd-1234", "ABCD1234"));
        assert!(!same_fingerprint("", ""));
    }
}
