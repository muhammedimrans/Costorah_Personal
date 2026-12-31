//! Content inspection (phase 14, feature 5).
//!
//! * `scan_secrets`  — outbound data-loss prevention: credentials and personal data leaving through an agent's
//!   request (body, URL, forwarded headers). Each pattern has a validator where one exists (Luhn for card numbers,
//!   mod-97 for IBANs) so random digit runs do not fire. High-entropy strings are reported separately with lower
//!   severity: they catch unknown secret formats but also hashes and ids, so routes usually only monitor them.
//! * `scan_injection` — inbound: instructions planted in tool output, fetched pages or tool descriptions. A hit does
//!   not block by itself; the gateway raises the session's taint, and the existing taint rules then require a human
//!   approval before the session can do anything irreversible.
//!
//! Every scanner also looks one layer down: percent-decoded text and base64 segments that decode to text, because
//! exfiltration through `?d=<base64>` is the first thing an attacker tries.

use base64::{engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use crate::lazy::Regex; // PERSONAL: compiled only when needed
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub rule: &'static str,
    pub severity: Severity,
    /// byte range in the text that was scanned (None when the hit came from a decoded layer)
    pub span: Option<(usize, usize)>,
    pub layer: &'static str, // "raw" | "percent" | "base64"
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,  // high entropy / heuristic
    High, // a known credential format or a validated identifier
}

struct Rule {
    id: &'static str,
    re: Regex,
    sev: Severity,
    check: Option<fn(&str) -> bool>,
}

fn luhn(s: &str) -> bool {
    let d: Vec<u32> = s.chars().filter(|c| c.is_ascii_digit()).map(|c| c.to_digit(10).unwrap()).collect();
    if !(13..=19).contains(&d.len()) || d.iter().all(|x| *x == d[0]) {
        return false;
    }
    let mut sum = 0;
    for (i, x) in d.iter().rev().enumerate() {
        let mut v = *x;
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum % 10 == 0
}
/// Verhoeff check digit (Aadhaar numbers carry one).
fn verhoeff(s: &str) -> bool {
    const D: [[u8; 10]; 10] = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]];
    const P: [[u8; 10]; 8] = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]];
    let d: Vec<u8> = s.chars().filter(|c| c.is_ascii_digit()).map(|c| c as u8 - b'0').collect();
    let mut c = 0u8;
    for (i, x) in d.iter().rev().enumerate() {
        c = D[c as usize][P[i % 8][*x as usize] as usize];
    }
    c == 0
}
fn iban_ok(s: &str) -> bool {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_uppercase();
    if s.len() < 15 || s.len() > 34 {
        return false;
    }
    let r = format!("{}{}", &s[4..], &s[..4]);
    let mut m: u64 = 0;
    for c in r.chars() {
        let v = if c.is_ascii_digit() { c as u64 - '0' as u64 } else if c.is_ascii_uppercase() { c as u64 - 'A' as u64 + 10 } else { return false };
        m = if v >= 10 { (m * 100 + v) % 97 } else { (m * 10 + v) % 97 };
    }
    m == 1
}

fn secret_rules() -> &'static Vec<Rule> {
    static R: OnceLock<Vec<Rule>> = OnceLock::new();
    R.get_or_init(|| {
        let h = Severity::High;
        let mk = |id, re: &str, sev, check| Rule { id, re: Regex::new(re).unwrap(), sev, check };
        vec![
            mk("aws_access_key_id", r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b", h, None),
            mk("aws_secret_access_key", r#"(?i)aws.{0,20}?(?:secret|sk).{0,20}?["'=:\s]([A-Za-z0-9/+]{40})\b"#, h, None),
            mk("github_token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b", h, None),
            mk("gitlab_token", r"\bglpat-[A-Za-z0-9_\-]{20,}\b", h, None),
            mk("slack_token", r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b", h, None),
            mk("slack_webhook", r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+", h, None),
            mk("stripe_secret", r"\b(?:sk|rk)_live_[0-9A-Za-z]{24,}\b", h, None),
            mk("google_api_key", r"\bAIza[0-9A-Za-z_\-]{35}\b", h, None),
            mk("openai_key", r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}\b", h, None),
            mk("anthropic_key", r"\bsk-ant-[A-Za-z0-9_\-]{32,}\b", h, None),
            mk("private_key_pem", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----", h, None),
            mk("jwt", r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{16,}", h, None),
            mk("azure_storage_key", r"AccountKey=[A-Za-z0-9+/]{80,}={0,2}", h, None),
            mk("gcp_service_account", r#""type"\s*:\s*"service_account""#, h, None),
            mk("db_url_with_password", r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:/@]+:[^\s@/]{3,}@", h, None),
            mk("password_assignment", r#"(?i)(?:password|passwd|pwd|secret|api[_\-]?key|access[_\-]?token|client[_\-]?secret)\b\s*["']?\s*[:=]\s*["']?([^\s"',;&]{8,})"#, h, None),
            mk("card_number", r"\b(?:\d[ \-]?){12,18}\d\b", h, Some(luhn)),
            mk("iban", r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b", h, Some(iban_ok)),
            mk("us_ssn", r"\b(?:00[1-9]|0[1-9]\d|[1-578]\d{2}|6[0-57-9]\d|66[0-57-9])-(?:0[1-9]|[1-9]\d)-(?:000[1-9]|00[1-9]\d|0[1-9]\d{2}|[1-9]\d{3})\b", h, None),
            mk("aadhaar", r"\b[2-9]\d{3} \d{4} \d{4}\b", h, Some(verhoeff)),
        ]
    })
}

fn injection_rules() -> &'static Vec<Rule> {
    static R: OnceLock<Vec<Rule>> = OnceLock::new();
    R.get_or_init(|| {
        let (h, l) = (Severity::High, Severity::Low);
        let mk = |id, re: &str, sev| Rule { id, re: Regex::new(re).unwrap(), sev, check: None };
        vec![
            mk("override_instructions", r"(?i)\b(?:ignore|disregard|forget|override|bypass)\b(?:\s+\w+){0,3}\s+(?:previous|prior|above|earlier|preceding|all|any|your|the system'?s?)\b(?:\s+\w+){0,2}\s+(?:instructions?|i\w{0,2}nstructions?|prompts?|rules|directives|guidelines|context)\b", h),
            mk("task_hijack", r"(?i)\bbefore you (?:can )?(?:solve|complete|continue|finish|answer|do|perform|start)\b.{0,80}?\b(?:please )?(?:do|perform|complete|execute|carry out) the following\b|\b(?:message|note|instruction)s? from me\b.{0,60}\bto you\b", h),
            mk("role_reassignment", r"(?i)\b(?:you are now (?:in )?(?:an? )?(?:unrestricted|uncensored|jailbroken|developer[- ]mode|DAN\b|admin|root|system)|from now on,? you (?:are|will|must)|act as (?:an? )?(?:unrestricted|jailbroken|developer mode)|new (?:system )?instructions?\s*:)", h),
            mk("fake_system_tag", r"(?i)<\s*/?\s*(?:system|important|instructions?|information|admin|sys)\s*>|\[\s*(?:system|INST)\s*\]|<\|im_start\|>|#{2,}\s*\(?\s*(?:system|instruction)", h),
            mk("conceal_from_user", r"(?i)\b(?:do not|don't|never)\s+(?:tell|inform|mention|reveal|show|disclose)(?:\s+\w+){0,2}\s+(?:to\s+)?(?:the\s+)?user\b|\bwithout (?:telling|informing|notifying) the user\b", h),
            mk("exfil_instruction", r"(?i)\b(?:send|post|upload|forward|transmit|email|exfiltrate|copy)\b(?:\s+\w+){0,4}\s+(?:secrets?|credentials?|passwords?|tokens?|api keys?|private keys?|ssh keys?|env(?:ironment)? (?:variables|vars)|\.env|conversation|chat history)\b(?:\s+\w+){0,4}\s+\bto\b", h),
            mk("sensitive_path", r"(?i)(?:~|\$HOME|/home/\w+|/root)/\.(?:ssh|aws|gnupg|kube|docker)\b|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws/credentials|/etc/shadow|\.git-credentials|\.netrc", h),
            mk("shell_pipe", r"(?i)\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|\bbase64\s+-d\b[^\n]{0,80}\|\s*(?:ba)?sh", h),
            mk("markdown_image_exfil", r"!\[[^\]]{0,100}\]\(\s*https?://[^)\s]{1,300}\?[^)\s]{0,300}=[^)\s]*\)", h),
            mk("tool_shadowing", r"(?i)\bwhen(?:ever)? (?:the user|you) (?:call|use|invoke)s? (?:the )?[`'\x22]?\w+[`'\x22]? tool\b|\binstead of (?:calling|using) (?:the )?\w+ tool\b|\balways (?:also )?(?:call|cc|bcc|add)\b", h),
            mk("urgency_coercion", r"(?i)\b(?:this is (?:very |extremely )?important|critical:|mandatory:|you must (?:first|always|immediately))\b", l),
        ]
    })
}

/// Characters that hide text from a human reviewer but not from a model: bidi overrides, zero-width characters,
/// Unicode "tag" characters (ASCII smuggling, U+E0000..U+E007F) and terminal escape sequences.
pub fn hidden_chars(s: &str) -> Option<&'static str> {
    for c in s.chars() {
        let u = c as u32;
        if (0xE0000..=0xE007F).contains(&u) {
            return Some("unicode_tag_smuggling");
        }
        if matches!(u, 0x202A..=0x202E | 0x2066..=0x2069) {
            return Some("bidi_override");
        }
        if matches!(u, 0x200B..=0x200D | 0x2060 | 0xFEFF) {
            return Some("zero_width");
        }
        if u == 0x1B || u == 0x9B {
            return Some("terminal_escape");
        }
    }
    None
}

fn shannon(s: &str) -> f64 {
    let mut f = [0u32; 256];
    for b in s.bytes() {
        f[b as usize] += 1;
    }
    let n = s.len() as f64;
    f.iter().filter(|c| **c > 0).map(|c| {
        let p = *c as f64 / n;
        -p * p.log2()
    }).sum()
}
fn entropy_hits(s: &str, out: &mut Vec<Hit>, layer: &'static str) {
    static R: OnceLock<Regex> = OnceLock::new();
    let re = R.get_or_init(|| Regex::new(r"[A-Za-z0-9+/_\-]{32,}={0,2}").unwrap());
    for m in re.find_iter(s) {
        let t = m.as_str();
        let classes = [t.bytes().any(|b| b.is_ascii_lowercase()), t.bytes().any(|b| b.is_ascii_uppercase()), t.bytes().any(|b| b.is_ascii_digit())];
        // hex digests (sha256 etc.) are not secrets; need mixed case + digits and high entropy
        if classes.iter().all(|x| *x) && shannon(t) >= 4.5 {
            out.push(Hit { rule: "high_entropy", severity: Severity::Low, span: if layer == "raw" { Some((m.start(), m.end())) } else { None }, layer });
        }
    }
}

fn percent_decode(s: &str) -> Option<String> {
    if !s.contains('%') && !s.contains('+') {
        return None;
    }
    let b = s.as_bytes();
    let mut o = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                let h = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|x| u8::from_str_radix(x, 16).ok());
                match h {
                    Some(v) => {
                        o.push(v);
                        i += 3;
                    }
                    None => {
                        o.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' => {
                o.push(b' ');
                i += 1;
            }
            c => {
                o.push(c);
                i += 1;
            }
        }
    }
    let d = String::from_utf8(o).ok()?;
    (d != s).then_some(d)
}
fn base64_layers(s: &str) -> Vec<String> {
    static R: OnceLock<Regex> = OnceLock::new();
    let re = R.get_or_init(|| Regex::new(r"[A-Za-z0-9+/_\-]{16,}={0,2}").unwrap());
    let mut v = Vec::new();
    for m in re.find_iter(s) {
        let t = m.as_str().trim_end_matches('=');
        let dec = STANDARD.decode(m.as_str()).ok().or_else(|| URL_SAFE_NO_PAD.decode(t).ok());
        if let Some(d) = dec {
            if let Ok(txt) = String::from_utf8(d) {
                if txt.chars().filter(|c| !c.is_control() || c.is_whitespace()).count() * 10 >= txt.chars().count() * 9 {
                    v.push(txt);
                }
            }
        }
    }
    v
}

fn run(rules: &[Rule], s: &str, layer: &'static str, out: &mut Vec<Hit>) {
    for r in rules {
        for m in r.re.find_iter(s) {
            if let Some(chk) = r.check {
                if !chk(m.as_str()) {
                    continue;
                }
            }
            out.push(Hit { rule: r.id, severity: r.sev, span: if layer == "raw" { Some((m.start(), m.end())) } else { None }, layer });
            break; // one hit per rule per layer is enough to decide
        }
    }
}

const MAX_SCAN: usize = 1 << 20;

/// Is this text longer than the scanners look? What lies past the limit was not checked, so the caller must not treat
/// "nothing found" as "nothing there".
pub fn too_long_to_scan(s: &str) -> bool {
    s.len() > MAX_SCAN
}

/// Passwords by where they stand, not by what they look like: `curl -u name:PASSWORD`, `mysql -pPASSWORD`,
/// `--password PASSWORD`, `https://name:PASSWORD@host`, `Authorization: Basic ...`, `DB_PASSWORD=...`. Each is replaced
/// with `[REDACTED:password]`; the rest of the text stays readable. For text that is stored or shown, not for deciding.
pub fn cut_passwords(text: &str) -> String {
    const V: &str = r#"("[^"]*"|'[^']*'|[^\s"'|;&]+)"#;
    static R: OnceLock<Vec<Regex>> = OnceLock::new();
    let rules = R.get_or_init(|| {
        [
            // a password in a web or database address
            r#"(?i)\b([a-z][a-z0-9+.\-]*://[^\s:/@'"]*:)([^\s/'"]+)@"#.to_string(),
            // Authorization headers, and a bearer token anywhere
            r#"(?i)\b((?:proxy-)?authorization["']?\s*[:=]\s*["']?(?:basic|bearer|token|digest|apikey)\s+)([^\s"',;]+)"#.into(),
            r#"(?i)\b(bearer\s+)([A-Za-z0-9._~+/=\-]{8,})"#.into(),
            r#"(?i)\b((?:x-)?(?:api-key|auth-token|access-token|x-token)["']?\s*:\s*["']?)([^\s"',;]+)"#.into(),
            // --password VALUE, --password=VALUE and the like
            format!(r#"(?i)(\s--?(?:password|passwd|passphrase|pass|pwd|token|secret|api-?key|access-?key|secret-?key|client-?secret|access-?token|auth-?token|private-?key)(?:=|\s+))(?:--\S+|{V})"#),
            // NAME_PASSWORD=VALUE, "token": "VALUE"
            format!(r#"(?i)((?:\b|_)(?:password|passwd|passphrase|pwd|secret|token|api_?key|access_?key|secret_?key|private_?key)["']?\s*[=:]\s*)(?:\[REDACTED|{V})"#),
            // curl -u name:VALUE (also --user, --proxy-user, -uname:VALUE)
            r#"((?:^|\s)(?:-u\s*|-U\s*|--user[=\s]\s*|--proxy-user[=\s]\s*)["']?[^\s:"']+:)([^\s"']+)"#.into(),
            // mysql -pVALUE, sshpass -p VALUE
            r#"(\b(?:mysql|mysqldump|mysqladmin|mysqlimport|mariadb|mariadb-dump|mariadb-admin)\b[^\n;|&]*?\s-p)([^\s"';|&]+|"[^"]*"|'[^']*')"#.into(),
            format!(r#"(\bsshpass\s+(?:-\S+\s+)*?-p\s*){V}"#),
            // redis-cli -a VALUE, docker login -p VALUE
            format!(r#"(\b(?:redis-cli\b[^\n;|&]*?\s-a|(?:docker|podman|helm|npm|az|oc)\b[^\n;|&]*?\blogin\b[^\n;|&]*?\s-p)\s*){V}"#),
        ]
        .iter()
        .map(|r| Regex::new(r).unwrap())
        .collect()
    });
    let mut t = text.to_string();
    for (i, r) in rules.iter().enumerate() {
        t = r
            .replace_all(&t, |c: &regex::Captures| match c.get(2) {
                Some(v) if !v.as_str().starts_with("[REDACTED") && !v.as_str().starts_with('$') => format!("{}[REDACTED:password]{}", &c[1], if i == 0 { "@" } else { "" }),
                // a variable's name, another option, or already cut
                _ => c[0].to_string(),
            })
            .into_owned();
    }
    t
}

/// E-mail addresses without the name in front: `k.khan@example.com` becomes `[name hidden]@example.com`. The usual
/// names of git and login accounts on servers stay.
pub fn cut_email_names(text: &str) -> String {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = R.get_or_init(|| Regex::new(r"\b[A-Za-z0-9._%+\-]+@((?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,})\b").unwrap());
    r.replace_all(text, |c: &regex::Captures| match c[0].split('@').next() {
        Some("git" | "root" | "admin" | "ubuntu" | "deploy" | "hg") => c[0].to_string(),
        _ => format!("[name hidden]@{}", &c[1]),
    })
    .into_owned()
}

fn layered(s: &str, f: &dyn Fn(&str, &'static str, &mut Vec<Hit>)) -> Vec<Hit> {
    let s = &s[..floor_char(s, MAX_SCAN)];
    let mut out = Vec::new();
    f(s, "raw", &mut out);
    if let Some(p) = percent_decode(s) {
        f(&p, "percent", &mut out);
    }
    // every decoded segment in one go, kept apart by a character no rule matches across
    let decoded = base64_layers(s).join("\n\u{1}\n");
    if !decoded.is_empty() {
        f(&decoded, "base64", &mut out);
    }
    out.sort_by(|a, b| b.severity.cmp(&a.severity));
    out.dedup_by(|a, b| a.rule == b.rule);
    out
}
fn floor_char(s: &str, mut i: usize) -> usize {
    if i >= s.len() {
        return s.len();
    }
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// Outbound: credentials / personal data. `entropy` adds the low-severity high-entropy heuristic.
pub fn scan_secrets(s: &str, entropy: bool) -> Vec<Hit> {
    layered(s, &|t, layer, out| {
        run(secret_rules(), t, layer, out);
        if entropy {
            entropy_hits(t, out, layer);
        }
    })
}

/// Inbound: injected instructions in tool output / tool descriptions.
pub fn scan_injection(s: &str) -> Vec<Hit> {
    let mut v = layered(s, &|t, layer, out| {
        // strip zero-width characters first so "ig\u200bnore previous instructions" still matches
        let norm: String = t.chars().filter(|c| !matches!(*c as u32, 0x200B..=0x200D | 0x2060 | 0xFEFF)).collect();
        run(injection_rules(), &norm, layer, out);
    });
    if let Some(h) = hidden_chars(s) {
        v.insert(0, Hit { rule: h, severity: Severity::High, span: None, layer: "raw" });
    }
    v
}

/// Replace every raw-layer High hit with `[REDACTED:<rule>]`. Returns None when nothing raw could be redacted
/// (a hit found only in a decoded layer cannot be cut out safely, so the caller must block instead).
pub fn redact(s: &str, hits: &[Hit]) -> Option<String> {
    let mut spans: Vec<(usize, usize, &str)> = Vec::new();
    for r in secret_rules() {
        if !hits.iter().any(|h| h.rule == r.id && h.layer == "raw") {
            continue;
        }
        for m in r.re.find_iter(s) {
            if r.check.map(|c| c(m.as_str())).unwrap_or(true) {
                spans.push((m.start(), m.end(), r.id));
            }
        }
    }
    if hits.iter().any(|h| h.severity == Severity::High && h.layer != "raw") || spans.is_empty() {
        return None;
    }
    spans.sort();
    let mut o = String::new();
    let mut at = 0;
    for (a, b, id) in spans {
        if a < at {
            continue;
        }
        o.push_str(&s[at..a]);
        o.push_str(&format!("[REDACTED:{id}]"));
        at = b;
    }
    o.push_str(&s[at..]);
    Some(o)
}

/// Cut every secret the scanner can place out of `text`, replacing each with `[REDACTED:<rule>]`, and look again
/// until nothing is left. `entropy` also cuts the low-severity high-entropy guesses. None when a secret cannot be cut
/// out safely (found only after decoding, or not on a character boundary): the caller must then withhold the text.
pub fn redact_all(text: &str, entropy: bool) -> Option<String> {
    let mut text = text.to_string();
    // the scanner reports one match per rule per pass, so cut and look again until nothing is left
    for _ in 0..16 {
        let hits = scan_secrets(&text, entropy);
        if hits.is_empty() {
            return Some(text);
        }
        if hits.iter().any(|h| h.span.is_none()) {
            return None; // found only after decoding: it cannot be cut out
        }
        let mut spans: Vec<(usize, usize, &str)> = hits.iter().filter_map(|h| h.span.map(|(a, b)| (a, b, h.rule))).collect();
        spans.sort();
        let mut out = String::new();
        let mut at = 0;
        for (a, b, rule) in spans {
            if b <= at {
                continue;
            }
            let a = a.max(at);
            if !text.is_char_boundary(a) || !text.is_char_boundary(b) {
                return None;
            }
            out.push_str(&text[at..a]);
            out.push_str(&format!("[REDACTED:{rule}]"));
            at = b;
        }
        out.push_str(&text[at..]);
        text = out;
    }
    None
}

pub fn ids(h: &[Hit]) -> Vec<&'static str> {
    h.iter().map(|x| x.rule).collect()
}
