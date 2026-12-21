//! The audit chain on disk: `aineb_core::audit::Log` records, one JSON line each, with the plain-language detail
//! next to its HMAC, plus Ed25519-signed checkpoints. `verify` re-checks the whole chain, every detail against its
//! HMAC, and every checkpoint signature, so an edited, removed or reordered line is found.

use aineb_core::audit::{record_hash, verify_log, Checkpoint, Log, Record, SignedCheckpoint};
use aineb_core::canary::hex;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use crate::state::unhex32;

/// Open for appending; mode 0600 on Unix (on Windows the state folder's owner-only access list applies).
fn append_private(p: &Path) -> std::io::Result<fs::File> {
    let mut o = OpenOptions::new();
    o.create(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(p)
}

pub const CHECKPOINT_EVERY: usize = 32;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Line {
    pub seq: u64,
    pub ts: u64,
    pub actor: String,
    pub action: String,
    pub decision: String,
    pub detail: String,
    pub detail_mac: String,
    pub prev: String,
}

impl Line {
    fn from(r: &Record, detail: &str) -> Line {
        Line {
            seq: r.seq,
            ts: r.ts,
            actor: r.actor.clone(),
            action: r.action.clone(),
            decision: r.decision.clone(),
            detail: detail.to_string(),
            detail_mac: hex(&r.detail_mac),
            prev: hex(&r.prev),
        }
    }
    pub fn record(&self) -> Option<Record> {
        Some(Record {
            seq: self.seq,
            ts: self.ts,
            actor: self.actor.clone(),
            action: self.action.clone(),
            decision: self.decision.clone(),
            detail_mac: unhex32(&self.detail_mac)?,
            prev: unhex32(&self.prev)?,
        })
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CpLine {
    pub size: u64,
    pub head: String,
    pub sig: String,
}

impl CpLine {
    pub fn signed(&self) -> Option<SignedCheckpoint> {
        if self.sig.len() % 2 != 0 {
            return None;
        }
        let sig = (0..self.sig.len() / 2).map(|i| u8::from_str_radix(self.sig.get(2 * i..2 * i + 2)?, 16).ok()).collect::<Option<Vec<u8>>>()?;
        Some(SignedCheckpoint { cp: Checkpoint { size: self.size, head: unhex32(&self.head)? }, sig })
    }
}

pub struct Store {
    pub path: PathBuf,
    cp_path: PathBuf,
    persisted: usize,
    last_cp: usize,
}

pub fn read_lines(p: &Path) -> Result<Vec<Line>, String> {
    let f = match fs::File::open(p) {
        Ok(f) => f,
        Err(_) => return Ok(vec![]),
    };
    let mut out = vec![];
    for (i, l) in BufReader::new(f).lines().enumerate() {
        let l = l.map_err(|e| e.to_string())?;
        if l.trim().is_empty() {
            continue;
        }
        out.push(serde_json::from_str(&l).map_err(|e| format!("audit line {}: {e}", i + 1))?);
    }
    Ok(out)
}

impl Store {
    /// Open the store and a `Log` that continues the chain on disk.
    pub fn open(dir: &Path, sk: SigningKey, mac_key: [u8; 32]) -> Result<(Store, Log), String> {
        let path = dir.join("audit.jsonl");
        let lines = read_lines(&path)?;
        let (len, head) = match lines.last() {
            Some(l) => (lines.len(), record_hash(&l.record().ok_or("audit.jsonl: bad last record")?)),
            None => (0, [0u8; 32]),
        };
        if let Some(l) = lines.last() {
            if l.seq as usize != len {
                return Err(format!("audit.jsonl: last record has seq {} but the file has {len} records; run `aineb-agent audit verify`", l.seq));
            }
        }
        let log = Log::resume(sk, mac_key, len, head);
        Ok((Store { path, cp_path: dir.join("checkpoints.jsonl"), persisted: len, last_cp: len }, log))
    }

    /// Append every record not yet on disk, and a signed checkpoint every `CHECKPOINT_EVERY` records.
    pub fn persist(&mut self, log: &mut Log) -> std::io::Result<()> {
        let recs = log.pending_from(self.persisted).to_vec();
        if recs.is_empty() {
            return Ok(());
        }
        let details = log.pending_details_from(self.persisted).to_vec();
        let mut f = append_private(&self.path)?;
        let mut buf = String::new();
        for (r, d) in recs.iter().zip(details.iter()) {
            buf.push_str(&serde_json::to_string(&Line::from(r, d)).unwrap());
            buf.push('\n');
        }
        f.write_all(buf.as_bytes())?;
        f.sync_data()?;
        self.persisted = log.len();
        log.forget_through(self.persisted);
        if self.persisted - self.last_cp >= CHECKPOINT_EVERY {
            self.checkpoint(log)?;
        }
        Ok(())
    }

    pub fn checkpoint(&mut self, log: &Log) -> std::io::Result<()> {
        if log.len() == self.last_cp && log.len() != 0 && self.cp_path.exists() {
            return Ok(());
        }
        let c = log.checkpoint();
        let line = CpLine { size: c.cp.size, head: hex(&c.cp.head), sig: hex(&c.sig) };
        let mut f = append_private(&self.cp_path)?;
        f.write_all(format!("{}\n", serde_json::to_string(&line).unwrap()).as_bytes())?;
        f.sync_data()?;
        self.last_cp = log.len();
        Ok(())
    }
}

/// Full check of the files in `dir`. Returns (records, checkpoints) on success.
pub fn verify(dir: &Path, sk: &SigningKey, mac_key: [u8; 32]) -> Result<(usize, usize), String> {
    let lines = read_lines(&dir.join("audit.jsonl"))?;
    let mut cps = vec![];
    if let Ok(f) = fs::File::open(dir.join("checkpoints.jsonl")) {
        for l in BufReader::new(f).lines() {
            let l = l.map_err(|e| e.to_string())?;
            if l.trim().is_empty() {
                continue;
            }
            let c: CpLine = serde_json::from_str(&l).map_err(|e| e.to_string())?;
            cps.push(c.signed().ok_or("bad checkpoint")?);
        }
    }
    verify_parts(&lines, &cps, sk, mac_key)
}

/// Check records and checkpoints (from the files, or from an export): every detail against its HMAC, the chain,
/// and every checkpoint signature.
pub fn verify_parts(lines: &[Line], cps: &[SignedCheckpoint], sk: &SigningKey, mac_key: [u8; 32]) -> Result<(usize, usize), String> {
    let mac = Log::new(sk.clone(), mac_key);
    let mut recs = Vec::with_capacity(lines.len());
    for l in lines {
        let r = l.record().ok_or_else(|| format!("record {}: malformed", l.seq))?;
        if mac.detail_mac(l.detail.as_bytes()) != r.detail_mac {
            return Err(format!("record {}: the text was changed after it was written", l.seq));
        }
        recs.push(r);
    }
    verify_log(&sk.verifying_key(), &recs, cps).map_err(|e| format!("{e:?}"))?;
    Ok((recs.len(), cps.len()))
}
