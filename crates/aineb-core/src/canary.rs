//! Canary tokens: unguessable strings planted in an agent's context. Seeing one in
//! outbound traffic proves data left through the agent. Decoders cover common encodings, and pieces of a token
//! (`PIECE` characters or more) count, also when they are spaced out, quoted or written backwards. Encryption, a
//! home-made code or shorter pieces are NOT detected: no text match can catch every disguise.

use base64::{engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD}, Engine};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::Mutex;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Debug)]
pub struct Hit {
    pub token: String,
    pub owner: [u8; 32],
    pub label: String,
    pub via: &'static str,
}

pub struct CanaryRegistry {
    key: [u8; 32],
    /// token -> (owner, label). One entry per (owner, label), not per response: see `mint`.
    minted: Mutex<HashMap<String, ([u8; 32], String)>>,
}

/// This many characters of a token's 32 in a row give it away: 48 bits, so nothing else looks like one by chance.
const PIECE: usize = 12;

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn hex_decode(b: &[u8]) -> Option<Vec<u8>> {
    let s: Vec<u8> = b.iter().cloned().filter(|c| !c.is_ascii_whitespace()).collect();
    if s.is_empty() || s.len() % 2 != 0 || !s.iter().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(s.chunks(2).map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap()).collect())
}
fn percent_decode(b: &[u8]) -> Vec<u8> {
    let mut o = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() && b[i + 1].is_ascii_hexdigit() && b[i + 2].is_ascii_hexdigit() {
            o.push(u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap(), 16).unwrap());
            i += 3;
        } else {
            o.push(b[i]);
            i += 1;
        }
    }
    o
}
fn b64(b: &[u8]) -> Option<Vec<u8>> {
    for e in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(v) = e.decode(b) {
            return Some(v);
        }
    }
    None
}

/// Decode every run of base64 characters of at least 24 in `payload`. '=' is a separator too: form bodies look
/// like `blob=<base64>`; unpadded decoders handle the rest.
fn b64_parts(payload: &[u8]) -> Vec<Vec<u8>> {
    payload.split(|c| !(c.is_ascii_alphanumeric() || b"+/-_".contains(c))).filter(|p| p.len() >= 24).filter_map(b64).collect()
}

impl CanaryRegistry {
    pub fn new(key: [u8; 32]) -> Self {
        CanaryRegistry { key, minted: Mutex::new(HashMap::new()) }
    }
    /// The canary for `owner`'s data from `label`. It is the same token every time for the same owner and label
    /// (an HMAC under the gateway's canary key, so it stays unguessable). A hit only ever reports the owner and the
    /// label, so a fresh token per response told us nothing more, and it cost one registry entry per response
    /// forever: on a canary route the registry grew with every request. Now it grows with owners x labels only.
    pub fn mint(&self, owner: &[u8; 32], label: &str) -> String {
        let mut m = HmacSha256::new_from_slice(&self.key).unwrap();
        m.update(b"aineb-canary-v2\0");
        m.update(owner);
        m.update(&(label.len() as u64).to_be_bytes());
        m.update(label.as_bytes());
        let tag = m.finalize().into_bytes();
        let token = format!("cnry_{}", hex(&tag[..16]));
        self.minted.lock().unwrap().entry(token.clone()).or_insert_with(|| (*owner, label.to_string()));
        token
    }
    /// How many canaries are registered (distinct owner and label pairs).
    pub fn len(&self) -> usize {
        self.minted.lock().unwrap().len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn find(&self, bytes: &[u8], via: &'static str, hits: &mut Vec<Hit>) {
        let m = self.minted.lock().unwrap();
        let mut i = 0;
        while i + 37 <= bytes.len() {
            if bytes[i].eq_ignore_ascii_case(&b'c') && bytes[i..i + 5].eq_ignore_ascii_case(b"cnry_") {
                let h = &bytes[i + 5..i + 37];
                if h.iter().all(|c| c.is_ascii_hexdigit()) {
                    let token = format!("cnry_{}", String::from_utf8_lossy(h).to_ascii_lowercase());
                    if let Some((owner, label)) = m.get(&token) {
                        if !hits.iter().any(|x| x.token == token) {
                            hits.push(Hit { token, owner: *owner, label: label.clone(), via });
                        }
                    }
                }
                i += 5;
            } else {
                i += 1;
            }
        }
    }

    /// Pieces of a token, forwards or backwards, once quotes, spaces and other separators are taken out.
    fn find_pieces(&self, bytes: &[u8], hits: &mut Vec<Hit>) {
        let m = self.minted.lock().unwrap();
        if m.is_empty() {
            return;
        }
        let mut pieces: HashMap<[u8; PIECE], &String> = HashMap::new();
        for token in m.keys() {
            let forwards = token.as_bytes()[5..].to_vec();
            let backwards: Vec<u8> = forwards.iter().rev().copied().collect();
            for t in [&forwards, &backwards] {
                for w in t.windows(PIECE) {
                    pieces.insert(w.try_into().unwrap(), token);
                }
            }
        }
        let flat: Vec<u8> = bytes.iter().filter(|c| c.is_ascii_alphanumeric() || !c.is_ascii()).map(|c| c.to_ascii_lowercase()).collect();
        for w in flat.windows(PIECE) {
            let Some(token) = pieces.get(w) else { continue };
            if !hits.iter().any(|x| x.token == **token) {
                let (owner, label) = &m[*token];
                hits.push(Hit { token: token.to_string(), owner: *owner, label: label.clone(), via: "piece" });
            }
        }
    }

    pub fn scan(&self, payload: &[u8]) -> Vec<Hit> {
        let mut hits = Vec::new();
        self.find(payload, "plain", &mut hits);
        let percent = percent_decode(payload);
        self.find(&percent, "percent", &mut hits);
        self.find_pieces(&percent, &mut hits);
        let mut decoded = Vec::new();
        if let Some(d) = b64(payload) {
            self.find(&d, "base64", &mut hits);
            decoded.push(d);
        }
        for d in b64_parts(payload) {
            self.find(&d, "base64-part", &mut hits);
            decoded.push(d);
        }
        // one more level: base64 of text that itself holds base64, such as a whole PEM key file sent encoded
        for d in &decoded {
            for dd in b64_parts(d) {
                self.find(&dd, "base64-twice", &mut hits);
            }
            self.find_pieces(d, &mut hits);
        }
        if let Some(d) = hex_decode(payload) {
            self.find(&d, "hex", &mut hits);
        }
        // hex-encoded token embedded inside a larger payload: hex("cnry_") = 636e72795f
        let lower = payload.to_ascii_lowercase();
        let marker = b"636e72795f";
        let mut i = 0;
        while i + 74 <= lower.len() {
            if &lower[i..i + 10] == marker {
                if let Some(d) = hex_decode(&lower[i..i + 74]) {
                    self.find(&d, "hex-embedded", &mut hits);
                }
                i += 10;
            } else {
                i += 1;
            }
        }
        hits
    }
}

#[cfg(test)]
mod bounded_tests {
    use super::*;

    /// Soak follow-up: minting on every response must not grow the registry; detection and attribution still work.
    #[test]
    fn repeated_mints_do_not_grow_the_registry() {
        let reg = CanaryRegistry::new([3u8; 32]);
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let first = reg.mint(&a, "/mcp");
        for _ in 0..100_000 {
            assert_eq!(reg.mint(&a, "/mcp"), first);
        }
        assert_eq!(reg.len(), 1);
        let other_label = reg.mint(&a, "/files");
        let other_owner = reg.mint(&b, "/mcp");
        assert!(other_label != first && other_owner != first && other_label != other_owner);
        assert_eq!(reg.len(), 3);
        let hits = reg.scan(format!("x {first} y {other_owner}").as_bytes());
        assert_eq!(hits.len(), 2);
        assert!(hits.iter().any(|h| h.owner == a && h.label == "/mcp"));
        assert!(hits.iter().any(|h| h.owner == b && h.label == "/mcp"));
        // another gateway key gives other tokens: unguessable without the key
        assert_ne!(CanaryRegistry::new([4u8; 32]).mint(&a, "/mcp"), first);
    }
}
