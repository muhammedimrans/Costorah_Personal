//! The audit chain on disk: `aineb_core::audit::Log` records, one JSON line each, with the plain-language detail
//! next to its HMAC, plus Ed25519-signed checkpoints. `verify` re-checks the whole chain, every detail against its
//! HMAC, and every checkpoint signature, so an edited, removed or reordered line is found.
//!
//! Every record also carries a keyed hash over all of it (`mac`), and `audit-head.json` holds the length and the last
//! hash of the log under the same key, so nobody without the key can rewrite the log, or cut its end off, and have it
//! accepted. When the service starts it checks all of this. A log that does not match is never continued or signed: it
//! is set aside (`setaside-...`) and a new one starts with a record that says so. The keys are in the state folder
//! (the device key in the system's key store where there is one), so a program running as the person that reads them
//! can still forge a log: this shows tampering by anything that cannot.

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
    /// keyed hash over the whole record (empty in records from before version 0.1.2)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mac: String,
}

impl Line {
    fn from(r: &Record, detail: &str, log: &Log) -> Line {
        Line {
            seq: r.seq,
            ts: r.ts,
            actor: r.actor.clone(),
            action: r.action.clone(),
            decision: r.decision.clone(),
            detail: detail.to_string(),
            detail_mac: hex(&r.detail_mac),
            prev: hex(&r.prev),
            mac: hex(&log.keyed("record", &record_hash(r))),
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
    /// the first record with its own keyed hash
    since: u64,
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

/// `audit-head.json`: how far the log goes.
#[derive(Serialize, Deserialize, Clone, Debug)]
struct Head {
    size: u64,
    head: String,
    /// the first record that must carry its own keyed hash
    since: u64,
    mac: String,
}

impl Head {
    fn path(dir: &Path) -> PathBuf {
        dir.join("audit-head.json")
    }
    fn new(log: &Log, size: usize, head: [u8; 32], since: u64) -> Head {
        let mut h = Head { size: size as u64, head: hex(&head), since, mac: String::new() };
        h.mac = hex(&log.keyed("head", h.text().as_bytes()));
        h
    }
    fn text(&self) -> String {
        format!("{} {} {}", self.size, self.head, self.since)
    }
    /// None when there is no such file and none is expected yet (a log from before version 0.1.2, or a new one).
    fn read(dir: &Path, log: &Log) -> Result<Option<Head>, String> {
        let b = match fs::read(Head::path(dir)) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !crate::state::log_head_expected(dir) => return Ok(None),
            Err(e) => return Err(format!("audit-head.json, which says where the log ends: {e}")),
        };
        let h: Head = serde_json::from_slice(&b).map_err(|_| "audit-head.json, which says where the log ends, is damaged")?;
        if h.mac != hex(&log.keyed("head", h.text().as_bytes())) {
            return Err("audit-head.json, which says where the log ends, was not written by Costorah".into());
        }
        Ok(Some(h))
    }
}

/// Records against the head: none is missing at the end, and each new one carries its own keyed hash.
fn check_head(h: Option<&Head>, lines: &[Line], log: &Log) -> Result<(), String> {
    let since = h.map(|h| h.since).or_else(|| lines.iter().find(|l| !l.mac.is_empty()).map(|l| l.seq)).unwrap_or(u64::MAX);
    for l in lines.iter().filter(|l| l.seq >= since) {
        let r = l.record().ok_or_else(|| format!("record {}: malformed", l.seq))?;
        if l.mac != hex(&log.keyed("record", &record_hash(&r))) {
            return Err(format!("record {}: it was changed after it was written", l.seq));
        }
    }
    let Some(h) = h else { return Ok(()) };
    if h.size > lines.len() as u64 {
        return Err(format!("the log had {} records and now has {}: the newest are missing", h.size, lines.len()));
    }
    let at = match h.size {
        0 => [0u8; 32],
        n => record_hash(&lines[n as usize - 1].record().ok_or("malformed record")?),
    };
    if hex(&at) != h.head {
        return Err(format!("the log is not the one Costorah wrote (record {} differs)", h.size));
    }
    Ok(())
}

fn read_checkpoints(dir: &Path) -> Result<Vec<SignedCheckpoint>, String> {
    let mut cps = vec![];
    if let Ok(f) = fs::File::open(dir.join("checkpoints.jsonl")) {
        for l in BufReader::new(f).lines() {
            let l = l.map_err(|e| e.to_string())?;
            if l.trim().is_empty() {
                continue;
            }
            let c: CpLine = serde_json::from_str(&l).map_err(|e| format!("checkpoint: {e}"))?;
            cps.push(c.signed().ok_or("bad checkpoint")?);
        }
    }
    Ok(cps)
}

/// A last line that was only partly written (the disk was full, the power went) is moved to a file next to the log.
/// Returns what was done, if anything. Anything wrong further up is left for the checks.
fn mend_last_line<T: serde::de::DeserializeOwned>(p: &Path) -> std::io::Result<Option<String>> {
    let b = match fs::read(p) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let body = b.strip_suffix(b"\n").unwrap_or(&b);
    let start = body.iter().rposition(|c| *c == b'\n').map(|i| i + 1).unwrap_or(0);
    let last = &body[start..];
    if last.is_empty() || serde_json::from_slice::<T>(last).is_ok() {
        if !b.is_empty() && !b.ends_with(b"\n") {
            append_private(p)?.write_all(b"\n")?;
        }
        return Ok(None);
    }
    let name = format!("setaside-{}-last-line.txt", p.file_stem().map(|s| s.to_string_lossy()).unwrap_or_default());
    // keeping the piece needs space; a disk that is still full must not stop the service
    let _ = append_private(&p.with_file_name(&name)).and_then(|mut f| f.write_all(&[last, b"\n"].concat()));
    let f = OpenOptions::new().write(true).open(p)?;
    f.set_len(start as u64)?;
    f.sync_all()?;
    Ok(Some(format!("the last line of {} was only partly written (a full disk or a power cut); it is in {name} now", p.file_name().map(|s| s.to_string_lossy()).unwrap_or_default())))
}

impl Store {
    /// Open the store and a `Log` that continues the chain on disk, after checking it. Also returns what the person
    /// should know: a broken last line that was moved away, a log that did not match and was set aside.
    pub fn open(dir: &Path, sk: SigningKey, mac_key: [u8; 32]) -> Result<(Store, Log, Vec<String>), String> {
        let path = dir.join("audit.jsonl");
        let cp_path = dir.join("checkpoints.jsonl");
        let mut notes = vec![];
        for r in [mend_last_line::<Line>(&path), mend_last_line::<CpLine>(&cp_path)] {
            notes.extend(r.map_err(|e| format!("activity log: {e}"))?);
        }
        let probe = Log::new(sk.clone(), mac_key);
        let checked = (|| {
            let head = Head::read(dir, &probe)?;
            let lines = read_lines(&path)?;
            check_head(head.as_ref(), &lines, &probe)?;
            verify_parts(&lines, &read_checkpoints(dir)?, &sk, mac_key)?;
            Ok::<_, String>((head, lines))
        })();
        let (head, lines) = match checked {
            Ok(x) => x,
            Err(why) => {
                let stamp = crate::service::now();
                let mut kept = vec![];
                for p in [&path, &cp_path, &Head::path(dir)] {
                    let name = p.file_name().unwrap_or_default().to_string_lossy();
                    let to = format!("setaside-{stamp}-{name}");
                    match fs::rename(p, dir.join(&to)) {
                        Ok(()) => kept.push(to),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => return Err(format!("the activity log does not check out ({why}), and it could not be set aside: {name}: {e}")),
                    }
                }
                notes.push(format!("the activity log did not check out: {why}. A new log starts here{}", if kept.is_empty() { "; there was no file left to keep".into() } else { format!("; the old one is kept in {}", kept.join(", ")) }));
                (None, vec![])
            }
        };
        let (len, last) = match lines.last() {
            Some(l) => (lines.len(), record_hash(&l.record().ok_or("audit.jsonl: bad last record")?)),
            None => (0, [0u8; 32]),
        };
        let log = Log::resume(sk, mac_key, len, last);
        let since = head.map(|h| h.since).unwrap_or(len as u64 + 1);
        let s = Store { path, cp_path, persisted: len, last_cp: len, since };
        if s.save_head(&log, len, last).is_ok() {
            let _ = crate::state::expect_log_head(dir);
        }
        Ok((s, log, notes))
    }

    fn save_head(&self, log: &Log, size: usize, head: [u8; 32]) -> std::io::Result<()> {
        let dir = self.path.parent().unwrap_or(Path::new("."));
        crate::state::write_private(&Head::path(dir), &serde_json::to_vec(&Head::new(log, size, head, self.since)).unwrap())
    }

    /// Append every record not yet on disk, and a signed checkpoint every `CHECKPOINT_EVERY` records.
    pub fn persist(&mut self, log: &mut Log) -> std::io::Result<()> {
        let recs = log.pending_from(self.persisted).to_vec();
        if recs.is_empty() {
            return Ok(());
        }
        let details = log.pending_details_from(self.persisted).to_vec();
        let mut f = append_private(&self.path)?;
        let before = f.metadata()?.len();
        let mut buf = String::new();
        for (r, d) in recs.iter().zip(details.iter()) {
            buf.push_str(&serde_json::to_string(&Line::from(r, d, log)).unwrap());
            buf.push('\n');
        }
        // all of the batch or none of it: half a line would make the log unreadable
        if let Err(e) = f.write_all(buf.as_bytes()).and_then(|_| f.sync_data()) {
            let _ = f.set_len(before);
            return Err(e);
        }
        self.persisted = log.len();
        // best effort: an older head still fits, because the records after it carry their own keyed hash
        let _ = self.save_head(log, log.len(), log.head());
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
        let before = f.metadata()?.len();
        if let Err(e) = f.write_all(format!("{}\n", serde_json::to_string(&line).unwrap()).as_bytes()).and_then(|_| f.sync_data()) {
            let _ = f.set_len(before);
            return Err(e);
        }
        self.last_cp = log.len();
        Ok(())
    }
}

/// Full check of the files in `dir`. Returns (records, checkpoints) on success.
pub fn verify(dir: &Path, sk: &SigningKey, mac_key: [u8; 32]) -> Result<(usize, usize), String> {
    // the head first: the service may add records while this reads
    let log = Log::new(sk.clone(), mac_key);
    let head = Head::read(dir, &log)?;
    let cps = read_checkpoints(dir)?;
    let lines = read_lines(&dir.join("audit.jsonl"))?;
    check_head(head.as_ref(), &lines, &log)?;
    if cps.is_empty() && lines.len() > CHECKPOINT_EVERY {
        return Err("the signed checkpoints are missing (checkpoints.jsonl)".into());
    }
    verify_parts(&lines, &cps, sk, mac_key)
}

/// Check records and checkpoints (from the files, or from an export): every detail against its HMAC, every record
/// that carries a keyed hash, the chain, and every checkpoint signature.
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
    check_head(None, lines, &mac)?;
    verify_log(&sk.verifying_key(), &recs, cps).map_err(|e| format!("{e:?}"))?;
    Ok((recs.len(), cps.len()))
}
