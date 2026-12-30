//! The phone key: what this laptop encrypts for the person's own browsers, so that the account server cannot read it
//! ([`aineb_core::sealed`]). `phone-key.json` in the state folder holds the key and the browsers it was handed to.
//!
//! A browser gets the key when a passkey signed for it that this laptop trusts to approve. When one of them is gone (signed out,
//! its passkey removed), a new key is made, so that it can read nothing from then on.

use crate::cloud::{self, Enrollment};
use crate::state::{self, Keys};
use aineb_core::cloudproto::b64;
use aineb_core::sealed::{self, Reader};
use rand::{RngCore, TryRngCore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::{Mutex, PoisonError};

pub const FILE: &str = "phone-key.json";
/// The browsers that ask, as the last signed policy listed them.
pub const READERS: &str = "cloud-readers.json";

/// A browser that can read what is meant for the phone.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Browser {
    pub id: String,
    pub name: String,
    /// credential id of the passkey that signed for it
    pub passkey: String,
    pub since: u64,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct PhoneKey {
    pub no: u32,
    key: String,
    /// mixed into hashes the server sees, so that it cannot try out which command or file they stand for. Stays the same
    salt: String,
    #[serde(default)]
    pub browsers: Vec<Browser>,
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::rngs::OsRng.unwrap_err().fill_bytes(&mut b);
    b
}

/// One at a time: two threads must not make two keys.
static ONE: Mutex<()> = Mutex::new(());

fn save(dir: &Path, k: &PhoneKey) -> Result<(), String> {
    state::write_private(&dir.join(FILE), &serde_json::to_vec_pretty(k).unwrap()).map_err(|e| format!("{FILE}: {e}"))
}

fn read(dir: &Path) -> Option<PhoneKey> {
    std::fs::read(dir.join(FILE)).ok().and_then(|b| serde_json::from_slice::<PhoneKey>(&b).ok()).filter(|k| k.bytes().is_some())
}

/// This laptop's phone key, made when there is none.
pub fn load(dir: &Path) -> Result<PhoneKey, String> {
    let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    load_in(dir)
}

fn load_in(dir: &Path) -> Result<PhoneKey, String> {
    if let Some(k) = read(dir) {
        return Ok(k);
    }
    // (the number goes on from the clock, so that a key made after a lost file is never mistaken for an older one)
    let k = PhoneKey { no: (crate::service::now() / 60) as u32, key: b64(&random::<32>()), salt: b64(&random::<32>()), browsers: vec![] };
    save(dir, &k)?;
    Ok(k)
}

/// The browsers that can read what this laptop sends to the phone.
pub fn browsers(dir: &Path) -> Vec<Browser> {
    read(dir).map(|k| k.browsers).unwrap_or_default()
}

impl PhoneKey {
    fn bytes(&self) -> Option<[u8; 32]> {
        aineb_core::cloudproto::unb64(&self.key)?.try_into().ok()
    }

    pub fn seal(&self, place: &[u8], text: &str) -> String {
        sealed::seal(&self.bytes().unwrap_or_default(), self.no, random(), place, text)
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub fn open(&self, place: &[u8], text: &str) -> Option<String> {
        sealed::open(&self.bytes()?, place, text)
    }

    /// A hash for the server that says nothing about what it stands for. `what` tells two uses apart.
    pub fn blind(&self, what: &str, hash: &str) -> String {
        aineb_core::canary::hex(&Sha256::digest(["costorah-blind-v1", what, &self.salt, hash].join("\n").as_bytes()))
    }
}

/// Bring the browsers up to date with the last signed policy: hand the key to new ones, and make a new key when one is gone.
/// Returns those that can read from now on and those that no longer can.
pub fn update(dir: &Path, keys: &Keys, e: &Enrollment) -> Result<(Vec<Browser>, Vec<Browser>), String> {
    let _one = ONE.lock().unwrap_or_else(PoisonError::into_inner);
    let asked: Vec<Reader> = std::fs::read(dir.join(READERS)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let (rp_id, origin) = cloud::rp(e);
    let trusted = cloud::approvers(dir);
    let good: Vec<(String, Reader)> = asked.into_iter().filter_map(|r| Some((r.check(&trusted, &rp_id, &origin, &e.account_id).ok()?, r))).collect();
    let mut k = load_in(dir)?;
    let (stay, gone): (Vec<Browser>, Vec<Browser>) = k.browsers.iter().cloned().partition(|b| good.iter().any(|(_, r)| r.id() == b.id));
    if !gone.is_empty() {
        k = PhoneKey { no: k.no.wrapping_add(1).max(1), key: b64(&random::<32>()), salt: k.salt, browsers: vec![] };
        save(dir, &k)?;
    }
    let new: Vec<&(String, Reader)> = good.iter().filter(|(_, r)| !k.browsers.iter().any(|b| b.id == r.id())).collect();
    if new.is_empty() {
        return Ok((vec![], gone));
    }
    let secret = k.bytes().ok_or("phone key")?;
    let wraps = new.iter().map(|(_, r)| sealed::wrap(&secret, k.no, &e.device_id, &r.key)).collect::<Result<Vec<_>, _>>()?;
    match cloud::signed(e, keys, "POST", "/v1/device/keys", Some(&json!({ "no": k.no, "wraps": wraps })))? {
        (200, _) => {}
        (404 | 405, _) => return Err("the account server is too old for encrypted phone requests".into()),
        (_, v) => return Err(format!("cloud: {}", v["error"].as_str().unwrap_or("the phone key was not taken"))),
    }
    let mut fresh = vec![];
    for (passkey, r) in new {
        let b = Browser { id: r.id(), name: r.name.chars().filter(|c| !c.is_control()).take(40).collect(), passkey: passkey.clone(), since: stay.iter().find(|b| b.id == r.id()).map_or_else(crate::service::now, |b| b.since) };
        if !stay.iter().any(|s| s.id == b.id) {
            fresh.push(b.clone());
        }
        k.browsers.push(b);
    }
    save(dir, &k)?;
    Ok((fresh, gone))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_key_kept_and_blind_hashes() {
        let d = tempfile::tempdir().unwrap();
        let a = load(d.path()).unwrap();
        let b = load(d.path()).unwrap();
        assert!(a.no == b.no && a.key == b.key && a.salt == b.salt);
        let p = sealed::place("approval", "dev", "req", "h");
        assert_eq!(b.open(&p, &a.seal(&p, "x")).as_deref(), Some("x"));
        assert_ne!(a.seal(&p, "x"), a.seal(&p, "x"));
        assert_eq!(a.blind("action", "aa"), b.blind("action", "aa"));
        assert_ne!(a.blind("action", "aa"), a.blind("offer", "aa"));
        let other = load(tempfile::tempdir().unwrap().path()).unwrap();
        assert_ne!(a.blind("action", "aa"), other.blind("action", "aa"));
        // a damaged file is replaced: the browsers then get the new key
        std::fs::write(d.path().join(FILE), "{}").unwrap();
        assert_ne!(load(d.path()).unwrap().key, a.key);
    }
}
