//! Tamper-evident audit log: hash chain + Ed25519-signed checkpoints.
//! Record details are stored as HMAC(tenant key, detail), never as a plain hash
//! (a plain hash of low-entropy content can be reversed by dictionary).

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const CP_DOMAIN: &[u8] = b"aineb-audit-checkpoint-v1\0";
type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub seq: u64,
    pub ts: u64,
    pub actor: String,
    pub action: String,
    pub decision: String,
    pub detail_mac: [u8; 32],
    pub prev: [u8; 32],
}

pub fn record_hash(r: &Record) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(postcard::to_allocvec(r).unwrap());
    h.finalize().into()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Checkpoint {
    pub size: u64,
    pub head: [u8; 32],
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignedCheckpoint {
    pub cp: Checkpoint,
    pub sig: Vec<u8>,
}

pub struct Log {
    /// records still held in memory: all of them by default; with `set_retain_all(false)` only those not yet
    /// written out (the gateway persists each record to audit.jsonl and then forgets it)
    recs: Vec<Record>,
    /// PERSONAL: the plain detail of each record in `recs` (same index). The personal edition keeps the log on the
    /// person's own laptop, so the readable text is written next to each record; `detail_mac` still lets a verifier
    /// prove the text was not changed afterwards.
    details: Vec<String>,
    /// records already forgotten (persisted and dropped from memory); `recs[0]` has seq `base + 1`
    base: usize,
    retain_all: bool,
    head: [u8; 32],
    sk: SigningKey,
    mac_key: [u8; 32],
    /// PERSONAL (L6): run over each detail before it is kept and before its HMAC is taken, so secrets in it never
    /// reach the log on disk
    redact: Option<fn(&str) -> String>,
}

impl Log {
    pub fn new(sk: SigningKey, mac_key: [u8; 32]) -> Self {
        Log { recs: Vec::new(), details: Vec::new(), base: 0, retain_all: true, head: [0u8; 32], sk, mac_key, redact: None }
    }
    /// Continue a chain whose first `len` records are already on disk and end in `head` (v2: per-project logs
    /// survive restarts as one chain). Nothing is retained in memory.
    pub fn resume(sk: SigningKey, mac_key: [u8; 32], len: usize, head: [u8; 32]) -> Self {
        Log { recs: Vec::new(), details: Vec::new(), base: len, retain_all: false, head, sk, mac_key, redact: None }
    }
    /// false: `forget_through` drops persisted records, so memory stays bounded however long the process runs (the
    /// phase-22 soak test found the gateway growing by ~240 bytes per request because every record stayed in memory)
    /// PERSONAL (L6): clean every detail with `f` before it is kept. The HMAC covers the cleaned text, so the log
    /// still verifies.
    pub fn set_redactor(&mut self, f: fn(&str) -> String) {
        self.redact = Some(f);
    }
    pub fn set_retain_all(&mut self, on: bool) {
        self.retain_all = on;
    }
    /// records with seq > n (n = how many have been persisted); empty if n is past the end
    pub fn pending_from(&self, n: usize) -> &[Record] {
        &self.recs[n.saturating_sub(self.base).min(self.recs.len())..]
    }
    /// the first n records are safely on disk: drop them from memory unless every record is to be retained
    pub fn forget_through(&mut self, n: usize) {
        if self.retain_all || n <= self.base {
            return;
        }
        let k = (n - self.base).min(self.recs.len());
        self.recs.drain(..k);
        self.details.drain(..k);
        self.base += k;
    }
    pub fn detail_mac(&self, detail: &[u8]) -> [u8; 32] {
        let mut m = HmacSha256::new_from_slice(&self.mac_key).unwrap();
        m.update(detail);
        m.finalize().into_bytes().into()
    }
    /// PERSONAL: a keyed hash for something else than a detail (a whole record, the head of the log), under a key of
    /// its own, so one can never stand in for the other.
    pub fn keyed(&self, what: &str, data: &[u8]) -> [u8; 32] {
        let k = self.detail_mac(&[b"costorah-key\0", what.as_bytes()].concat());
        let mut m = HmacSha256::new_from_slice(&k).unwrap();
        m.update(data);
        m.finalize().into_bytes().into()
    }
    pub fn append(&mut self, ts: u64, actor: &str, action: &str, decision: &str, detail: &[u8]) -> u64 {
        let cleaned = self.redact.map(|f| f(&String::from_utf8_lossy(detail)));
        let detail = cleaned.as_deref().map(str::as_bytes).unwrap_or(detail);
        let r = Record {
            seq: self.len() as u64 + 1,
            ts,
            actor: actor.into(),
            action: action.into(),
            decision: decision.into(),
            detail_mac: self.detail_mac(detail),
            prev: self.head,
        };
        self.head = record_hash(&r);
        let seq = r.seq;
        self.recs.push(r);
        self.details.push(String::from_utf8_lossy(detail).into_owned());
        seq
    }
    /// PERSONAL: the plain details of `pending_from(n)`, same order.
    pub fn pending_details_from(&self, n: usize) -> &[String] {
        &self.details[n.saturating_sub(self.base).min(self.details.len())..]
    }
    /// PERSONAL: the chain head (hash of the last record), for resuming a log from disk.
    pub fn head(&self) -> [u8; 32] {
        self.head
    }
    pub fn checkpoint(&self) -> SignedCheckpoint {
        let cp = Checkpoint { size: self.len() as u64, head: self.head };
        let body = postcard::to_allocvec(&cp).unwrap();
        let sig = self.sk.sign(&[CP_DOMAIN, &body[..]].concat()).to_bytes().to_vec();
        SignedCheckpoint { cp, sig }
    }
    /// the records held in memory: every record unless `set_retain_all(false)` (then only the unpersisted ones)
    pub fn records(&self) -> &[Record] {
        &self.recs
    }
    /// how many records the log has ever had (persisted and forgotten ones included)
    pub fn len(&self) -> usize {
        self.base + self.recs.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Test helper: sign a checkpoint with an arbitrary key (an attacker's, in tests).
pub fn sign_checkpoint(sk: &SigningKey, cp: &Checkpoint) -> SignedCheckpoint {
    let body = postcard::to_allocvec(cp).unwrap();
    let sig = sk.sign(&[CP_DOMAIN, &body[..]].concat()).to_bytes().to_vec();
    SignedCheckpoint { cp: cp.clone(), sig }
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuditErr {
    BadSeq(u64),
    BrokenChain(u64),
    BadCheckpointSig,
    Truncated { checkpoint: u64, have: u64 },
    Diverged(u64),
}

/// Verify chain integrity and every checkpoint the verifier holds.
pub fn verify_log(vk: &VerifyingKey, recs: &[Record], cps: &[SignedCheckpoint]) -> Result<(), AuditErr> {
    let mut prev = [0u8; 32];
    let mut hashes = Vec::with_capacity(recs.len());
    for (i, r) in recs.iter().enumerate() {
        if r.seq != i as u64 + 1 {
            return Err(AuditErr::BadSeq(r.seq));
        }
        if r.prev != prev {
            return Err(AuditErr::BrokenChain(r.seq));
        }
        prev = record_hash(r);
        hashes.push(prev);
    }
    for c in cps {
        let arr = <[u8; 64]>::try_from(&c.sig[..]).map_err(|_| AuditErr::BadCheckpointSig)?;
        let body = postcard::to_allocvec(&c.cp).unwrap();
        vk.verify_strict(&[CP_DOMAIN, &body[..]].concat(), &Signature::from_bytes(&arr))
            .map_err(|_| AuditErr::BadCheckpointSig)?;
        if c.cp.size > recs.len() as u64 {
            return Err(AuditErr::Truncated { checkpoint: c.cp.size, have: recs.len() as u64 });
        }
        let h = if c.cp.size == 0 { [0u8; 32] } else { hashes[c.cp.size as usize - 1] };
        if h != c.cp.head {
            return Err(AuditErr::Diverged(c.cp.size));
        }
    }
    Ok(())
}

#[cfg(test)]
mod bounded_tests {
    use super::*;

    /// Phase 22 soak finding: the gateway kept every audit record in memory (~240 bytes per request, about 21 MB an
    /// hour at 25 req/s). With retain_all off, persisted records are dropped and the chain still continues.
    #[test]
    fn forgetting_persisted_records_keeps_the_chain() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let (mut a, mut b) = (Log::new(sk.clone(), [1u8; 32]), Log::new(sk.clone(), [1u8; 32]));
        b.set_retain_all(false);
        let mut written: Vec<Record> = Vec::new();
        let mut persisted = 0;
        for i in 0..1000u64 {
            a.append(i, "agent", "action", "allow", b"x");
            b.append(i, "agent", "action", "allow", b"x");
            if i % 50 == 49 {
                written.extend_from_slice(b.pending_from(persisted));
                persisted = b.len();
                b.forget_through(persisted);
                assert!(b.records().is_empty());
            }
        }
        assert_eq!(a.len(), 1000);
        assert_eq!(b.len(), 1000);
        assert_eq!(written, a.records().to_vec(), "what was written equals the full in-memory log");
        assert_eq!(a.checkpoint().cp.head, b.checkpoint().cp.head);
        assert_eq!(b.checkpoint().cp.size, 1000);
        assert!(verify_log(&sk.verifying_key(), &written, &[b.checkpoint()]).is_ok());
        // a retaining log never forgets
        a.forget_through(1000);
        assert_eq!(a.records().len(), 1000);
    }
}
