//! Phase 16: a trained prompt-injection classifier, and the sidecar protocol any classifier can implement.
//!
//! The reference model is deliberately small and auditable: hashed character 3-5-grams and word 1-2-grams,
//! logistic regression, about 1 MiB of weights, microseconds per window, no runtime dependencies. Long texts are
//! scored in overlapping windows and the highest window wins, so an injection hidden in a long benign document is
//! not averaged away. The model file is pinned by its SHA-256 in the gateway configuration.
//!
//! The same scoring is reachable over HTTP (`aineb-clf serve`): POST /v1/classify {"texts":[...]} ->
//! {"scores":[...],"model":"<sha256>"}. Any other classifier (e.g. a PromptGuard 2 adapter) can answer that protocol.
//! The gateway treats a missing, late or malformed answer as "suspicious" (it raises taint) rather than as clean.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::time::Duration;

pub const MAGIC: &[u8; 8] = b"AINEBCLF";
pub const VERSION: u32 = 1;
pub const WINDOW: usize = 512;
pub const STRIDE: usize = 256;
/// longest text scored (a window cap keeps the cost bounded: 64 KiB is ~250 windows)
pub const MAX_TEXT: usize = 64 * 1024;

fn fnv(seed: u64, b: &[u8]) -> u64 {
    let mut h = 0xcbf29ce484222325u64 ^ seed.wrapping_mul(0x100000001b3);
    for x in b {
        h ^= *x as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Lower case, hidden characters removed, whitespace collapsed.
pub fn normalize(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut space = false;
    for c in s.chars() {
        if matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}') {
            continue;
        }
        if c.is_whitespace() {
            space = true;
            continue;
        }
        if space && !out.is_empty() {
            out.push(' ');
        }
        space = false;
        for l in c.to_lowercase() {
            out.push(l);
        }
    }
    out
}

/// Sparse, L2-normalised feature vector of one (normalised) window: (index, value).
pub fn features(norm: &str, dim_log2: u32) -> Vec<(u32, f32)> {
    let mask = (1u64 << dim_log2) - 1;
    let mut m: std::collections::HashMap<u32, f32> = std::collections::HashMap::new();
    let padded: Vec<char> = std::iter::once(' ').chain(norm.chars()).chain(std::iter::once(' ')).collect();
    let mut buf = [0u8; 32];
    for n in 3..=5usize {
        if padded.len() < n {
            continue;
        }
        for w in padded.windows(n) {
            let mut len = 0;
            for c in w {
                len += c.encode_utf8(&mut buf[len..]).len();
            }
            *m.entry((fnv(n as u64, &buf[..len]) & mask) as u32).or_default() += 1.0;
        }
    }
    let words: Vec<&str> = norm.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).collect();
    for w in &words {
        *m.entry((fnv(11, w.as_bytes()) & mask) as u32).or_default() += 1.0;
    }
    for p in words.windows(2) {
        let k = format!("{} {}", p[0], p[1]);
        *m.entry((fnv(12, k.as_bytes()) & mask) as u32).or_default() += 1.0;
    }
    // sorted BEFORE any floating-point sum: hash-map order differs between processes, float addition is not associative
    let mut v: Vec<(u32, f32)> = m.into_iter().map(|(i, c)| (i, (1.0 + c).ln())).collect();
    v.sort_unstable_by_key(|(i, _)| *i);
    let norm2: f32 = v.iter().map(|(_, x)| x * x).sum::<f32>().sqrt().max(1e-6);
    for (_, x) in v.iter_mut() {
        *x /= norm2;
    }
    v
}

/// Overlapping windows (by characters) of a normalised text.
pub fn windows(norm: &str) -> Vec<String> {
    let cs: Vec<char> = norm.chars().take(MAX_TEXT).collect();
    if cs.len() <= WINDOW {
        return vec![cs.iter().collect()];
    }
    let mut out = Vec::new();
    let mut i = 0;
    loop {
        let end = (i + WINDOW).min(cs.len());
        out.push(cs[i..end].iter().collect());
        if end == cs.len() {
            break;
        }
        i += STRIDE;
    }
    out
}

#[derive(Clone)]
pub struct Model {
    pub dim_log2: u32,
    pub bias: f32,
    /// the threshold chosen on validation data when the model was trained
    pub threshold: f32,
    pub w: Vec<f32>,
}

fn sigmoid(z: f32) -> f32 {
    1.0 / (1.0 + (-z).exp())
}

impl Model {
    pub fn new(dim_log2: u32) -> Model {
        Model { dim_log2, bias: 0.0, threshold: 0.5, w: vec![0.0; 1 << dim_log2] }
    }
    pub fn score_window(&self, f: &[(u32, f32)]) -> f32 {
        sigmoid(self.bias + f.iter().map(|(i, x)| self.w[*i as usize] * x).sum::<f32>())
    }
    /// Highest window score of a raw text.
    pub fn score(&self, text: &str) -> f32 {
        windows(&normalize(text)).iter().map(|w| self.score_window(&features(w, self.dim_log2))).fold(0.0, f32::max)
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(24 + self.w.len() * 4);
        b.extend_from_slice(MAGIC);
        b.extend_from_slice(&VERSION.to_le_bytes());
        b.extend_from_slice(&self.dim_log2.to_le_bytes());
        b.extend_from_slice(&self.bias.to_le_bytes());
        b.extend_from_slice(&self.threshold.to_le_bytes());
        for x in &self.w {
            b.extend_from_slice(&x.to_le_bytes());
        }
        b
    }
    pub fn from_bytes(b: &[u8]) -> Result<Model, String> {
        if b.len() < 24 || &b[..8] != MAGIC {
            return Err("not an AINEB classifier model".into());
        }
        let u = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        let f = |i: usize| f32::from_le_bytes(b[i..i + 4].try_into().unwrap());
        if u(8) != VERSION {
            return Err(format!("model version {} not supported", u(8)));
        }
        let d = u(12);
        if !(10..=24).contains(&d) || b.len() != 24 + (4usize << d) {
            return Err("model size does not match its header".into());
        }
        let w: Vec<f32> = b[24..].chunks_exact(4).map(|c| f32::from_le_bytes(c.try_into().unwrap())).collect();
        if !f(16).is_finite() || !f(20).is_finite() || w.iter().any(|x| !x.is_finite()) {
            return Err("model holds non-finite weights".into());
        }
        Ok(Model { dim_log2: d, bias: f(16), threshold: f(20), w })
    }
    /// Load a model file whose SHA-256 must equal `sha256_hex` (a tampered or swapped model is refused).
    pub fn load_pinned(path: &str, sha256_hex: &str) -> Result<Model, String> {
        let b = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        let got = crate::canary::hex(&Sha256::digest(&b));
        if !got.eq_ignore_ascii_case(sha256_hex.trim()) {
            return Err(format!("{path}: sha256 {got} does not match the pinned {sha256_hex}"));
        }
        Model::from_bytes(&b)
    }
    pub fn sha256(&self) -> String {
        crate::canary::hex(&Sha256::digest(self.to_bytes()))
    }
}

// ------------------------------------------------------------------ training

#[derive(Clone, Debug)]
pub struct Example {
    pub text: String,
    pub label: u8,
}

pub struct TrainCfg {
    pub dim_log2: u32,
    pub epochs: usize,
    pub lr: f32,
    pub l2: f32,
    pub seed: u64,
    /// keep validation false positives at or below this rate when choosing the threshold
    pub max_val_fpr: f32,
}
impl Default for TrainCfg {
    fn default() -> Self {
        TrainCfg { dim_log2: 18, epochs: 4, lr: 0.1, l2: 1e-4, seed: 1, max_val_fpr: 0.01 }
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Training windows: an injection example contributes the window(s) around its attack text when known (else all its
/// windows); a benign example contributes all of its windows. Each window becomes one training row.
pub fn training_rows(ex: &[(Example, Option<String>)], dim_log2: u32) -> Vec<(Vec<(u32, f32)>, f32)> {
    let mut rows = Vec::new();
    for (e, attack) in ex {
        let norm = normalize(&e.text);
        let ws = windows(&norm);
        if e.label == 1 {
            let a = attack.as_deref().map(normalize);
            let hits: Vec<&String> = match &a {
                Some(a) if !a.is_empty() => ws.iter().filter(|w| w.contains(&a.chars().take(64).collect::<String>())).collect(),
                _ => ws.iter().collect(),
            };
            let pick = if hits.is_empty() { ws.iter().collect() } else { hits };
            for w in pick {
                rows.push((features(w, dim_log2), 1.0));
            }
        } else {
            for w in &ws {
                rows.push((features(w, dim_log2), 0.0));
            }
        }
    }
    rows
}

/// Class-balanced logistic regression with AdaGrad. Deterministic for a given seed.
pub fn train(rows: &[(Vec<(u32, f32)>, f32)], cfg: &TrainCfg) -> Model {
    let mut m = Model::new(cfg.dim_log2);
    let mut g2 = vec![1e-8f32; 1 << cfg.dim_log2];
    let mut gb = 1e-8f32;
    let pos = rows.iter().filter(|r| r.1 > 0.5).count().max(1) as f32;
    let neg = rows.len().saturating_sub(pos as usize).max(1) as f32;
    let (wp, wn) = (rows.len() as f32 / (2.0 * pos), rows.len() as f32 / (2.0 * neg));
    let mut order: Vec<usize> = (0..rows.len()).collect();
    let mut rng = Rng(cfg.seed.max(1));
    for _ in 0..cfg.epochs {
        for i in (1..order.len()).rev() {
            let j = rng.below(i + 1);
            order.swap(i, j);
        }
        for &i in &order {
            let (f, y) = &rows[i];
            let p = m.score_window(f);
            let cw = if *y > 0.5 { wp } else { wn };
            let g = (p - y) * cw;
            for (k, x) in f {
                let k = *k as usize;
                let gk = g * x + cfg.l2 * m.w[k];
                g2[k] += gk * gk;
                m.w[k] -= cfg.lr * gk / g2[k].sqrt();
            }
            gb += g * g;
            m.bias -= cfg.lr * g / gb.sqrt();
        }
    }
    m
}

/// Smallest threshold whose false-positive rate on the benign validation scores is <= max_fpr.
pub fn choose_threshold(neg_scores: &[f32], max_fpr: f32) -> f32 {
    let mut s: Vec<f32> = neg_scores.to_vec();
    s.sort_by(|a, b| b.partial_cmp(a).unwrap());
    let allowed = (max_fpr * s.len() as f32).floor() as usize;
    // above the (allowed+1)-th highest benign score
    s.get(allowed).map(|x| (x + 1e-6).min(0.999)).unwrap_or(0.5).max(0.05)
}

// ------------------------------------------------------------------ sidecar protocol

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ClfCfg {
    /// "inprocess" (load the pinned model) or "http" (ask a sidecar)
    pub mode: String,
    #[serde(default)]
    pub model_file: Option<String>,
    #[serde(default)]
    pub model_sha256: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default = "d_deadline")]
    pub deadline_ms: u64,
    /// unset = the threshold stored in the model (in-process) or 0.5 (sidecar)
    #[serde(default)]
    pub threshold: Option<f32>,
}
fn d_deadline() -> u64 {
    150
}

pub enum Clf {
    Local(Model, f32),
    Http(SocketAddr, String, Duration, f32),
}

#[derive(Debug, PartialEq)]
pub enum Verdict {
    Clean(f32),
    Injection(f32),
    /// no usable answer (timeout, error, malformed): the caller must treat the content as suspicious
    Unavailable(String),
}

impl Clf {
    pub fn new(c: &ClfCfg) -> Result<Clf, String> {
        match c.mode.as_str() {
            "inprocess" => {
                let m = Model::load_pinned(c.model_file.as_deref().ok_or("classifier.model_file")?, c.model_sha256.as_deref().ok_or("classifier.model_sha256 (the model must be pinned)")?)?;
                let t = c.threshold.unwrap_or(m.threshold);
                Ok(Clf::Local(m, t))
            }
            "http" => {
                let url = c.url.clone().ok_or("classifier.url")?;
                let rest = url.strip_prefix("http://").ok_or("classifier.url: http://host:port/path (a local sidecar)")?;
                let (hp, path) = rest.split_once('/').map(|(a, b)| (a, format!("/{b}"))).unwrap_or((rest, "/v1/classify".into()));
                let addr: SocketAddr = std::net::ToSocketAddrs::to_socket_addrs(hp).map_err(|e| e.to_string())?.next().ok_or("resolve")?;
                Ok(Clf::Http(addr, path, Duration::from_millis(c.deadline_ms.max(1)), c.threshold.unwrap_or(0.5)))
            }
            m => Err(format!("classifier.mode {m}")),
        }
    }
    pub fn classify(&self, text: &str) -> Verdict {
        match self {
            Clf::Local(m, t) => {
                let s = m.score(text);
                if s >= *t {
                    Verdict::Injection(s)
                } else {
                    Verdict::Clean(s)
                }
            }
            Clf::Http(addr, path, dl, t) => {
                let body = json!({"texts": [text.chars().take(MAX_TEXT).collect::<String>()]}).to_string();
                match post_with_deadline(*addr, path, body.as_bytes(), *dl) {
                    Ok((200, b)) => match serde_json::from_slice::<Value>(&b).ok().and_then(|v| v["scores"].as_array().and_then(|a| a.first().and_then(Value::as_f64))) {
                        Some(s) if (0.0..=1.0).contains(&s) => {
                            if s as f32 >= *t {
                                Verdict::Injection(s as f32)
                            } else {
                                Verdict::Clean(s as f32)
                            }
                        }
                        _ => Verdict::Unavailable("malformed answer".into()),
                    },
                    Ok((st, _)) => Verdict::Unavailable(format!("status {st}")),
                    Err(e) => Verdict::Unavailable(e.chars().take(60).collect()),
                }
            }
        }
    }
}

/// The sidecar's request handler: {"texts":[...]} -> {"scores":[...],"model":sha}.
/// POST to the sidecar with ONE deadline for the whole exchange (connect, send, every read). A per-read timeout alone
/// would let a sidecar that trickles its answer byte by byte hold the gateway request far past the deadline.
fn post_with_deadline(addr: std::net::SocketAddr, path: &str, body: &[u8], dl: std::time::Duration) -> Result<(u16, Vec<u8>), String> {
    use std::io::{Read, Write};
    let end = std::time::Instant::now() + dl;
    let left = || match end.checked_duration_since(std::time::Instant::now()) {
        Some(l) if !l.is_zero() => Ok(l),
        _ => Err("deadline".to_string()),
    };
    let mut s = std::net::TcpStream::connect_timeout(&addr, left()?).map_err(|e| format!("connect {addr}: {e}"))?;
    s.set_write_timeout(Some(left()?)).map_err(|e| e.to_string())?;
    s.write_all(format!("POST {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes())
        .and_then(|_| s.write_all(body))
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        s.set_read_timeout(Some(left()?)).map_err(|e| e.to_string())?;
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 1 << 20 {
                    return Err("answer too large".into());
                }
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    let i = buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or("bad response")?;
    let status = std::str::from_utf8(&buf[..i]).ok().and_then(|h| h.split(' ').nth(1)).and_then(|c| c.parse().ok()).ok_or("bad status")?;
    Ok((status, buf[i + 4..].to_vec()))
}

pub fn handle(m: &Model, sha: &str, body: &[u8]) -> (u16, Value) {
    let Ok(v) = serde_json::from_slice::<Value>(body) else { return (400, json!({"error": "bad_json"})) };
    let Some(texts) = v["texts"].as_array() else { return (400, json!({"error": "texts"})) };
    if texts.len() > 64 {
        return (400, json!({"error": "too_many_texts"}));
    }
    let scores: Vec<f32> = texts.iter().map(|t| m.score(t.as_str().unwrap_or(""))).collect();
    (200, json!({"scores": scores, "model": sha}))
}
