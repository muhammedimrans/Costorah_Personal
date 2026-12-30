//! PERSONAL: what the phone shows is readable for the person's own laptop and browsers only.
//!
//! The laptop makes one random key (the phone key) and encrypts every summary and file name with it (AES-256-GCM, a fresh
//! nonce each time). Every browser of the person makes its own key pair (P-256; the private half cannot be taken out of the
//! browser). A passkey signs the public half, the laptop checks that signature against the passkeys it trusts, and then hands
//! the phone key to that browser, encrypted for it with HPKE (RFC 9180: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM).
//! The server passes all of this on and can read none of it.
//!
//! What this does not stop: the page comes from the server, so somebody who changes the program on the server could make it
//! send away what it shows. It protects what is stored: the database, its backups and whoever looks into them.

use crate::cloudproto::{b64, unb64};
use crate::passkey::{ApproverKey, Assertion};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hpke::{aead::AesGcm256, kdf::HkdfSha256, kem::DhP256HkdfSha256, Deserializable, Kem, OpModeS, Serializable};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The longest sealed text the server takes.
pub const LONGEST: usize = 4096;

type PublicKey = <DhP256HkdfSha256 as Kem>::PublicKey;

/// A browser that asks to read, as it reaches the laptop inside the signed policy.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Reader {
    /// P-256 public key, SEC1 uncompressed (65 bytes), base64url
    pub key: String,
    #[serde(default)]
    pub name: String,
    /// a passkey's signature over [`reader_challenge`]
    pub assertion: Assertion,
}

impl Reader {
    pub fn id(&self) -> String {
        reader_id(&self.key)
    }

    /// Did a passkey the laptop trusts sign for this browser? Returns the passkey.
    pub fn check(&self, keys: &[ApproverKey], rp_id: &str, origin: &str, account: &str) -> Result<String, String> {
        good_key(&self.key)?;
        crate::passkey::verify(keys, rp_id, origin, &reader_challenge(account, &self.key), &self.assertion)
    }
}

/// The short name of a browser's key.
pub fn reader_id(key: &str) -> String {
    b64(&Sha256::digest(key.as_bytes())[..16])
}

/// What a passkey signs so that a browser may read.
pub fn reader_challenge(account: &str, key: &str) -> [u8; 32] {
    Sha256::digest(["costorah-reader-v1", account, key].join("\n").as_bytes()).into()
}

fn good_key(key: &str) -> Result<PublicKey, String> {
    unb64(key).filter(|k| k.len() == 65).and_then(|k| PublicKey::from_bytes(&k).ok()).ok_or_else(|| "not a P-256 public key".into())
}

/// Is this a public key a phone key can be handed to?
pub fn is_key(key: &str) -> bool {
    good_key(key).is_ok()
}

/// What a sealed text belongs to. It cannot be moved to another laptop, request or file.
pub fn place(kind: &str, device: &str, id: &str, extra: &str) -> Vec<u8> {
    ["costorah-seal-v1", kind, device, id, extra].join("\n").into_bytes()
}

fn wrap_info(device: &str, no: u32) -> Vec<u8> {
    format!("costorah-phone-key-v1\n{device}\n{no}").into_bytes()
}

/// `NUMBER.base64url(nonce, ciphertext)`: the number says which phone key it was.
pub fn seal(key: &[u8; 32], no: u32, nonce: [u8; 12], place: &[u8], text: &str) -> String {
    let c = Aes256Gcm::new(&(*key).into());
    let mut out = nonce.to_vec();
    // (it can only fail for texts of many gigabytes)
    out.extend(c.encrypt(&Nonce::from(nonce), Payload { msg: text.as_bytes(), aad: place }).expect("short text"));
    format!("{no}.{}", b64(&out))
}

pub fn open(key: &[u8; 32], place: &[u8], sealed: &str) -> Option<String> {
    let raw = unb64(sealed.split_once('.')?.1).filter(|r| r.len() >= 28)?;
    let nonce: [u8; 12] = raw[..12].try_into().ok()?;
    let t = Aes256Gcm::new(&(*key).into()).decrypt(&Nonce::from(nonce), Payload { msg: &raw[12..], aad: place }).ok()?;
    String::from_utf8(t).ok()
}

/// Does this look like something `seal` made? The server cannot know more.
pub fn is_sealed(s: &str) -> bool {
    s.len() <= LONGEST && s.split_once('.').is_some_and(|(n, d)| n.len() < 11 && n.parse::<u32>().is_ok() && d.len() > 36 && d.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
}

/// The phone key for one browser.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Wrapped {
    /// [`reader_id`]
    pub reader: String,
    /// HPKE's encapsulated key and the encrypted phone key, base64url
    pub enc: String,
    pub ct: String,
}

pub fn wrap(key: &[u8; 32], no: u32, device: &str, reader: &str) -> Result<Wrapped, String> {
    let to = good_key(reader)?;
    let (enc, ct) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, DhP256HkdfSha256>(&OpModeS::Base, &to, &wrap_info(device, no), key, b"").map_err(|e| e.to_string())?;
    Ok(Wrapped { reader: reader_id(reader), enc: b64(&enc.to_bytes()), ct: b64(&ct) })
}

/// Test helper: a browser in Rust.
#[doc(hidden)]
pub struct TestReader {
    sk: <DhP256HkdfSha256 as Kem>::PrivateKey,
    pub key: String,
}

impl TestReader {
    pub fn new(seed: u8) -> TestReader {
        let (sk, pk) = DhP256HkdfSha256::derive_keypair(&[seed; 32]);
        TestReader { sk, key: b64(&pk.to_bytes()) }
    }
    pub fn unwrap(&self, w: &Wrapped, no: u32, device: &str) -> Option<[u8; 32]> {
        let enc = <DhP256HkdfSha256 as Kem>::EncappedKey::from_bytes(&unb64(&w.enc)?).ok()?;
        let k = hpke::single_shot_open::<AesGcm256, HkdfSha256, DhP256HkdfSha256>(&hpke::OpModeR::Base, &self.sk, &enc, &wrap_info(device, no), &unb64(&w.ct)?, b"").ok()?;
        k.try_into().ok()
    }
    pub fn private_b64(&self) -> String {
        b64(&self.sk.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::passkey::TestPasskey;

    #[test]
    fn only_the_right_place_and_key_open_it() {
        let (k, p) = ([7u8; 32], place("approval", "dev1", "req1", "aa"));
        let s = seal(&k, 3, [1; 12], &p, "Bash: git push 🔑");
        assert!(s.starts_with("3.") && is_sealed(&s) && !s.contains("push"));
        assert_eq!(open(&k, &p, &s).as_deref(), Some("Bash: git push 🔑"));
        assert_eq!(open(&[8; 32], &p, &s), None);
        for other in [place("approval", "dev2", "req1", "aa"), place("approval", "dev1", "req2", "aa"), place("approval", "dev1", "req1", "ab"), place("undo", "dev1", "req1", "aa")] {
            assert_eq!(open(&k, &other, &s), None);
        }
        let mut t = s.clone().into_bytes();
        let last = t.len() - 3;
        t[last] = if t[last] == b'A' { b'B' } else { b'A' };
        assert_eq!(open(&k, &p, std::str::from_utf8(&t).unwrap()), None);
        for bad in ["", "3", "3.", "x.aaaa", "3.ab", "3.<script>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"] {
            assert!(!is_sealed(bad) && open(&k, &p, bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn the_phone_key_reaches_only_its_browser() {
        let (a, b, k) = (TestReader::new(1), TestReader::new(2), [9u8; 32]);
        let w = wrap(&k, 1, "dev1", &a.key).unwrap();
        assert_eq!(a.unwrap(&w, 1, "dev1"), Some(k));
        assert_eq!(b.unwrap(&w, 1, "dev1"), None);
        assert_eq!(a.unwrap(&w, 2, "dev1"), None);
        assert_eq!(a.unwrap(&w, 1, "dev2"), None);
        assert_ne!(wrap(&k, 1, "dev1", &a.key).unwrap().ct, w.ct, "fresh every time");
        for bad in ["", "AAAA", &b64(&[4u8; 65]), &b64(&[0u8; 65])] {
            assert!(wrap(&k, 1, "dev1", bad).is_err() && !is_key(bad), "{bad}");
        }
    }

    #[test]
    fn a_browser_needs_a_trusted_passkey() {
        let (me, other, r) = (TestPasskey::new(1), TestPasskey::new(2), TestReader::new(1));
        let (rp, o) = ("app.example", "https://app.example");
        let sign = |p: &TestPasskey, account: &str, key: &str| Reader { key: key.into(), name: "phone".into(), assertion: p.sign(rp, o, &reader_challenge(account, key), 0x05) };
        let trusted = [me.key()];
        assert!(sign(&me, "acc", &r.key).check(&trusted, rp, o, "acc").is_ok());
        assert!(sign(&other, "acc", &r.key).check(&trusted, rp, o, "acc").is_err(), "a passkey this laptop does not trust");
        assert!(sign(&me, "acc2", &r.key).check(&trusted, rp, o, "acc").is_err(), "another account");
        let mut swapped = sign(&me, "acc", &r.key);
        swapped.key = TestReader::new(3).key;
        assert!(swapped.check(&trusted, rp, o, "acc").is_err(), "the server puts its own key there");
        // a signature made to approve a step says nothing about reading
        let mut a = sign(&me, "acc", &r.key);
        a.assertion = me.sign(rp, o, &crate::passkey::approval_challenge("d", "r", "aa", "approve"), 0x05);
        assert!(a.check(&trusted, rp, o, "acc").is_err());
    }

    /// The same texts are opened by the page's own program in `crates/costorah-cloud/tests/sealed.test.js`, so the laptop and
    /// the browser cannot drift apart. `write_the_example` makes the file anew.
    #[test]
    fn the_example_for_the_browser() {
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/sealed.json")).unwrap()).unwrap();
        let r = TestReader::new(42);
        assert_eq!((v["public"].as_str(), v["private"].as_str()), (Some(r.key.as_str()), Some(r.private_b64().as_str())));
        let k = r.unwrap(&serde_json::from_value(v["wrapped"].clone()).unwrap(), 5, "dev_1").unwrap();
        assert_eq!(b64(&k), v["phone_key"].as_str().unwrap());
        for t in v["texts"].as_array().unwrap() {
            let p: Vec<&str> = t["place"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
            assert_eq!(open(&k, &place(p[0], p[1], p[2], p[3]), t["sealed"].as_str().unwrap()).as_deref(), t["text"].as_str());
        }
    }

    #[test]
    #[ignore = "makes the example file anew"]
    fn write_the_example() {
        let (r, k) = (TestReader::new(42), [3u8; 32]);
        let texts: Vec<serde_json::Value> = [("approval", "req_1", "ab", r#"{"tool":"Bash","summary":"Bash: git push --force | überschreibt 履歴"}"#), ("undo", "offer1", "", r#"{"file":"src/a.txt","project":"shop","agent":"claude-code"}"#), ("why", "offer1", "", "a newer file has this name")]
            .iter()
            .enumerate()
            .map(|(i, (kind, id, extra, t))| serde_json::json!({ "place": [kind, "dev_1", id, extra], "sealed": seal(&k, 5, [i as u8 + 1; 12], &place(kind, "dev_1", id, extra), t), "text": t }))
            .collect();
        let v = serde_json::json!({ "public": r.key, "private": r.private_b64(), "phone_key": b64(&k), "device": "dev_1", "no": 5, "wrapped": wrap(&k, 5, "dev_1", &r.key).unwrap(), "texts": texts });
        std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/sealed.json"), serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
    }
}
