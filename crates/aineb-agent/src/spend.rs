//! Spending limits: let an agent spend small amounts on its own, and ask the person above that.
//!
//! `limits.json` in the state folder:
//!
//! ```json
//! { "limits": [
//!   { "tool": "mcp__stripe__*", "per_call": 5, "per_day": 20, "currency": "USD", "minor_units": true },
//!   { "tool": "*", "per_call": 10, "per_day": 50, "currency": "USD" }
//! ] }
//! ```
//!
//! For a call the policy marks as spending money, the amount is read from every field of the call's arguments that is
//! named after money (`amount`, `unit_amount`, `price`, `total`, ...), at any depth, times the quantity if there is
//! one. `minor_units: true` divides by 100 (Stripe and most payment APIs count cents); a field whose name says `cents`
//! or `minor` is always divided. More than one amount, or another currency than the limit's, is not guessed at.
//!
//! Within both limits the built-in "ask" is lifted, so the agent can pay on its own. Over a limit, or with no clear
//! amount, the call needs the person's OK. Taint still applies: a session that read untrusted content asks before
//! every payment, whatever the limits, and so does a rule of the person's that says "ask". Only limits set on this
//! laptop lift the question; limits set on the web can add one.
//!
//! An amount counts from the moment it is let through, so payments started together cannot pass one limit. It is
//! given back when the call is refused, or after 15 minutes without a word that it ran. The day's total is kept in
//! `spend.json`; days are counted in UTC. A total that cannot be read or written makes every payment ask.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Deserialize, Clone, Debug)]
pub struct Limit {
    pub tool: String,
    pub per_call: f64,
    pub per_day: f64,
    #[serde(default = "usd")]
    pub currency: String,
    #[serde(default)]
    pub minor_units: bool,
}
fn usd() -> String {
    "USD".into()
}

#[derive(Deserialize, Default)]
struct LimitsFile {
    #[serde(default)]
    limits: Vec<Limit>,
}

impl Limit {
    fn matches(&self, tool: &str) -> bool {
        match self.tool.strip_suffix('*') {
            Some(p) => tool.starts_with(p),
            None => self.tool == tool,
        }
    }
}

/// What a call's arguments say about money.
#[derive(Default)]
struct Found {
    amounts: Vec<f64>,
    currencies: Vec<String>,
    quantity: f64,
    /// an amount that is not a number (`"price": "price_1Abc"`), or a negative one
    unclear: bool,
}

/// `unitAmount`, `unit_amount`, `unit-amount` -> ["unit", "amount"]
fn words(key: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut lower = false;
    for c in key.chars() {
        if !c.is_alphanumeric() || (c.is_uppercase() && lower) {
            out.push(String::new());
        }
        if c.is_alphanumeric() {
            out.last_mut().unwrap().extend(c.to_lowercase());
        }
        lower = c.is_lowercase() || c.is_ascii_digit();
    }
    out.retain(|w| !w.is_empty());
    out
}

fn collect(v: &Value, key: &str, minor_units: bool, depth: u8, f: &mut Found) {
    match v {
        Value::Object(o) if depth < 12 => o.iter().for_each(|(k, x)| collect(x, k, minor_units, depth + 1, f)),
        Value::Array(a) if depth < 12 => a.iter().for_each(|x| collect(x, key, minor_units, depth + 1, f)),
        Value::Object(_) | Value::Array(_) => f.unclear = true,
        Value::Number(_) | Value::String(_) => {
            let w = words(key);
            let has = |l: &[&str]| w.iter().any(|x| l.contains(&x.as_str()));
            if has(&["currency"]) {
                f.currencies.extend(v.as_str().map(|c| c.trim().to_uppercase()));
                return;
            }
            let number = |s: &str| s.trim().trim_start_matches(['$', '₹', '€', '£', '¥']).replace(',', "").trim().parse::<f64>().ok();
            let n = v.as_f64().or_else(|| v.as_str().and_then(number)).filter(|n| n.is_finite());
            if has(&["quantity", "qty", "units", "copies", "seats", "count"]) {
                match n {
                    Some(n) if n >= 0.0 => f.quantity = f.quantity.max(n),
                    _ => f.unclear = true,
                }
            } else if has(&["amount", "price", "total", "cost", "fee", "sum", "subtotal", "value", "charge"]) && !has(&["id", "type"]) {
                // a "value" may be anything; the other names are about money
                let money = has(&["amount", "price", "total", "cost", "subtotal"]);
                match n {
                    Some(n) if n < 0.0 => f.unclear = true,
                    Some(n) => {
                        let cents = minor_units || has(&["cents", "minor"]);
                        f.amounts.push(if cents { n / 100.0 } else { n });
                        for (sign, c) in [('₹', "INR"), ('€', "EUR"), ('£', "GBP"), ('¥', "JPY")] {
                            if v.as_str().map(|s| s.contains(sign)).unwrap_or(false) {
                                f.currencies.push(c.into());
                            }
                        }
                    }
                    None if money => f.unclear = true,
                    None => {}
                }
            }
        }
        _ => {}
    }
}

/// What a call spends, in major units (dollars): the amount times the quantity. Err when that is not clear, with the
/// largest reading of it if there is one: no amount, more than one, or another currency than the limit's.
fn amount(input: &Value, l: &Limit) -> Result<f64, (String, Option<f64>)> {
    let mut f = Found { quantity: 1.0, ..Found::default() };
    collect(input, "", l.minor_units, 0, &mut f);
    f.amounts.sort_by(|a, b| a.total_cmp(b));
    f.amounts.dedup();
    let largest = f.amounts.last().map(|a| a * f.quantity);
    let unclear = |why: String| Err((why, largest));
    if let Some(c) = f.currencies.iter().find(|c| !c.eq_ignore_ascii_case(&l.currency)) {
        return unclear(format!("spends in {c}, and your limit is in {}", l.currency));
    }
    match (largest, f.amounts.len(), f.unclear) {
        (None, _, _) => unclear("does not say how much it spends in a way Costorah can read".into()),
        (_, _, true) => unclear("names an amount Costorah cannot read".into()),
        (_, 2.., _) => unclear("names more than one amount, so Costorah cannot tell how much it spends".into()),
        (Some(a), _, _) => Ok(a),
    }
}

fn today() -> String {
    let d = crate::service::now() / 86400;
    format!("day-{d}")
}

#[derive(Debug, Clone, PartialEq)]
pub enum Check {
    /// no limit of the person's own covers this tool, and none from the web is passed: the built-in rule stands (ask)
    NoLimit,
    /// within limits: may run without asking. The amount is set aside under `id` until the call is reported, or
    /// `release`d because it was refused.
    Within { amount: f64, currency: String, spent_today: f64, per_day: f64, id: u64 },
    Over(String),
    UnknownAmount(String),
}

/// One payment of today: let through and not reported yet, or done.
#[derive(Serialize, Deserialize, Clone, Debug)]
struct Payment {
    id: u64,
    /// hash of the tool and its arguments
    key: String,
    agent: String,
    currency: String,
    amount: f64,
    ts: u64,
    done: bool,
    /// the same call was also checked by, or reported by, the other of the two that see it (the agent's hook and the
    /// MCP proxy)
    #[serde(default)]
    checked_twice: bool,
    #[serde(default)]
    reported_twice: bool,
}

/// A payment that was let through counts for this long without a word that it ran.
const PENDING_SECS: u64 = 15 * 60;
/// The hook's and the proxy's messages about one call come within this time.
const SAME_CALL_SECS: u64 = 5 * 60;

#[derive(Serialize, Deserialize, Default)]
struct SpendFile {
    day: String,
    /// currency -> total spent today
    totals: BTreeMap<String, f64>,
    #[serde(default)]
    payments: Vec<Payment>,
    /// today's file was damaged, so the totals may be too low
    #[serde(default)]
    unsure: bool,
}

impl SpendFile {
    /// Spent, and let through but not reported yet.
    fn taken(&self, currency: &str) -> f64 {
        let now = crate::service::now();
        self.totals.get(currency).unwrap_or(&0.0) + self.payments.iter().filter(|p| !p.done && p.currency == currency && now.saturating_sub(p.ts) < PENDING_SECS).map(|p| p.amount).sum::<f64>()
    }
}

pub struct Spend {
    limits_path: PathBuf,
    /// limits set on the web (Costorah Cloud), written by `cloud::sync`
    cloud_path: PathBuf,
    spend_path: PathBuf,
    lock: Mutex<()>,
}

fn key(tool: &str, input: &Value) -> String {
    aineb_core::canary::hex(&Sha256::digest(format!("{tool}\n{input}")))
}

impl Spend {
    pub fn new(dir: &Path) -> Spend {
        Spend { limits_path: dir.join("limits.json"), cloud_path: dir.join("cloud-limits.json"), spend_path: dir.join("spend.json"), lock: Mutex::new(()) }
    }
    fn read(p: &Path) -> Result<Vec<Limit>, String> {
        let name = || p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        match std::fs::read_to_string(p) {
            Ok(t) => serde_json::from_str::<LimitsFile>(&t).map(|f| f.limits).map_err(|e| format!("{}: {e}", name())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
            Err(e) => Err(format!("{}: {e}", name())),
        }
    }
    /// The local limits and the ones set on the web. For one tool, the first matching limit of each applies, and a
    /// payment must be within all of them.
    fn sources(&self) -> Result<[Vec<Limit>; 2], String> {
        Ok([Self::read(&self.limits_path)?, Self::read(&self.cloud_path)?])
    }
    pub fn limits(&self) -> Result<Vec<Limit>, String> {
        let [mut a, b] = self.sources()?;
        a.extend(b);
        Ok(a)
    }
    /// Today's payments. A damaged file is set aside, and the rest of the day counts as unsure: every payment asks.
    fn load(&self) -> SpendFile {
        let fresh = |unsure| SpendFile { day: today(), unsure, ..SpendFile::default() };
        match std::fs::read(&self.spend_path) {
            Ok(b) => match serde_json::from_slice::<SpendFile>(&b) {
                Ok(f) if f.day == today() => f,
                Ok(_) => fresh(false),
                Err(_) => {
                    let f = fresh(true);
                    let _ = std::fs::rename(&self.spend_path, self.spend_path.with_file_name(format!("setaside-{}-spend.json", crate::service::now())));
                    let _ = self.save(&f);
                    f
                }
            },
            Err(e) => fresh(e.kind() != std::io::ErrorKind::NotFound),
        }
    }
    fn save(&self, f: &SpendFile) -> std::io::Result<()> {
        crate::state::write_private(&self.spend_path, &serde_json::to_vec(f).unwrap())
    }
    pub fn spent_today(&self, currency: &str) -> f64 {
        let _g = self.lock.lock().unwrap();
        *self.load().totals.get(currency).unwrap_or(&0.0)
    }

    /// May this call pay without asking? Only within a limit set on this laptop (a limit set on the web can add a
    /// question, never take one away), and then the amount is set aside at once, so payments that start together
    /// see each other.
    pub fn check(&self, agent: &str, tool: &str, input: &Value) -> Check {
        let sources = match self.sources() {
            Ok(l) => l,
            Err(e) => return Check::UnknownAmount(format!("needs your OK because your spending limits file is broken ({e})")),
        };
        let hits: Vec<(bool, &Limit)> = sources.iter().enumerate().filter_map(|(i, s)| s.iter().find(|l| l.matches(tool)).map(|l| (i == 0, l))).collect();
        if hits.is_empty() {
            return Check::NoLimit;
        }
        let _g = self.lock.lock().unwrap();
        let mut f = self.load();
        if f.unsure {
            return Check::UnknownAmount("needs your OK because today's spending total was damaged (until tomorrow)".into());
        }
        let now = crate::service::now();
        let k = key(tool, input);
        let twin = f.payments.iter().position(|p| p.key == k && p.agent != agent && !p.done && !p.checked_twice && now.saturating_sub(p.ts) < SAME_CALL_SECS);
        let mut own: Option<Check> = None;
        for (local, l) in hits {
            let a = match amount(input, l) {
                Ok(a) => a,
                Err((why, _)) => return Check::UnknownAmount(why),
            };
            // what the other check of this same call set aside is not a second payment
            let spent = f.taken(&l.currency) - twin.map(|i| &f.payments[i]).filter(|p| p.currency == l.currency).map(|p| p.amount).unwrap_or(0.0);
            if a > l.per_call {
                return Check::Over(format!("spends {a:.2} {}, over your limit of {:.2} per payment", l.currency, l.per_call));
            }
            if spent + a > l.per_day + 1e-9 {
                return Check::Over(format!("would bring today's spending to {:.2} {}, over your daily limit of {:.2}", spent + a, l.currency, l.per_day));
            }
            if local {
                own = Some(Check::Within { amount: a, currency: l.currency.clone(), spent_today: spent, per_day: l.per_day, id: rand::random::<u64>() >> 12 });
            }
        }
        let Some(mut ok) = own else { return Check::NoLimit };
        if let Check::Within { amount, currency, id, .. } = &mut ok {
            match twin {
                Some(i) => {
                    f.payments[i].checked_twice = true;
                    *id = f.payments[i].id;
                }
                None => f.payments.push(Payment { id: *id, key: k, agent: agent.into(), currency: currency.clone(), amount: *amount, ts: now, done: false, checked_twice: false, reported_twice: false }),
            }
            if let Err(e) = self.save(&f) {
                return Check::UnknownAmount(format!("needs your OK because Costorah could not write down today's spending ({e})"));
            }
        }
        ok
    }

    /// The payment under `id` was refused after all.
    pub fn release(&self, id: u64) {
        let _g = self.lock.lock().unwrap();
        let mut f = self.load();
        f.payments.retain(|p| p.id != id || p.done);
        let _ = self.save(&f);
    }

    /// A money call ran: add it to today's total. Returns (amount, currency) when it was counted; a call the hook and
    /// the proxy both report counts once.
    pub fn record(&self, agent: &str, tool: &str, input: &Value) -> Option<(f64, String)> {
        let limits = self.limits().ok()?;
        // counted against the first matching limit (local before web)
        let l = limits.iter().find(|l| l.matches(tool))?;
        // the person may have approved a call with an unclear amount: count the largest reading
        let a = match amount(input, l) {
            Ok(a) => a,
            Err((_, a)) => a?,
        };
        let _g = self.lock.lock().unwrap();
        let mut f = self.load();
        let now = crate::service::now();
        let k = key(tool, input);
        if let Some(p) = f.payments.iter_mut().find(|p| p.key == k && p.done && p.agent != agent && !p.reported_twice && now.saturating_sub(p.ts) < SAME_CALL_SECS) {
            p.reported_twice = true;
            let _ = self.save(&f);
            return None;
        }
        match f.payments.iter_mut().find(|p| p.key == k && !p.done && (p.agent == agent || p.checked_twice)) {
            Some(p) => {
                p.done = true;
                p.agent = agent.into();
                p.ts = now;
            }
            None => f.payments.push(Payment { id: rand::random::<u64>() >> 12, key: k, agent: agent.into(), currency: l.currency.clone(), amount: a, ts: now, done: true, checked_twice: false, reported_twice: false }),
        }
        f.payments.retain(|p| now.saturating_sub(p.ts) < PENDING_SECS);
        *f.totals.entry(l.currency.clone()).or_insert(0.0) += a;
        let _ = self.save(&f);
        Some((a, l.currency.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn limit(minor: bool) -> Limit {
        Limit { tool: "*".into(), per_call: 1.0, per_day: 1.0, currency: "USD".into(), minor_units: minor }
    }

    #[test]
    fn reads_amounts() {
        let a = |v: Value, minor| amount(&v, &limit(minor)).ok();
        assert_eq!(a(json!({ "amount": 1250 }), true), Some(12.5));
        assert_eq!(a(json!({ "amount": "4.99" }), false), Some(4.99));
        assert_eq!(a(json!({ "amount_cents": 500 }), false), Some(5.0));
        assert_eq!(a(json!({ "order": { "total": "$1,200.50" } }), false), Some(1200.5));
        assert_eq!(a(json!({ "amount": 5, "currency": "usd", "description": "x" }), false), Some(5.0));
        assert_eq!(a(json!({ "to": "x" }), false), None);
        assert_eq!(a(json!({ "amount": -5 }), false), None);
    }

    /// CP-09: a small first amount does not hide a larger one, a quantity or another currency
    #[test]
    fn cp09_unclear_amounts_are_not_within_a_limit() {
        let a = |v: Value| amount(&v, &limit(false)).map_err(|e| e.1);
        assert_eq!(a(json!({ "amount": 1, "unit_amount": 100000 })), Err(Some(100000.0)));
        assert_eq!(a(json!({ "amount": 1, "details": { "items": [{ "total": 900 }] } })), Err(Some(900.0)));
        assert_eq!(a(json!({ "amount": 5, "currency": "BTC" })), Err(Some(5.0)));
        assert_eq!(a(json!({ "amount": "€5" })), Err(Some(5.0)));
        assert_eq!(a(json!({ "unitAmount": 5, "quantity": 1000 })), Ok(5000.0));
        assert_eq!(a(json!({ "price": "price_1Abc", "quantity": 1 })), Err(None));
        assert_eq!(a(json!({ "amount": 2, "price": "gold" })), Err(Some(2.0)));
    }

    #[test]
    fn limits_per_call_and_per_day() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("limits.json"), r#"{"limits":[{"tool":"mcp__stripe__*","per_call":5,"per_day":12,"minor_units":true}]}"#).unwrap();
        let s = Spend::new(d.path());
        let pay = |c: u64| json!({ "amount": c });
        let t = "mcp__stripe__create_payment";
        assert!(matches!(s.check("claude-code", t, &pay(400)), Check::Within { .. }));
        assert!(matches!(s.check("claude-code", t, &pay(600)), Check::Over(_)));
        assert!(matches!(s.check("claude-code", t, &json!({})), Check::UnknownAmount(_)));
        assert_eq!(s.check("claude-code", "mcp__paypal__pay", &pay(1)), Check::NoLimit);
        assert_eq!(s.record("claude-code", t, &pay(400)), Some((4.0, "USD".into())));
        s.record("claude-code", t, &pay(450));
        assert!((s.spent_today("USD") - 8.5).abs() < 1e-9);
        match s.check("claude-code", t, &pay(400)) {
            Check::Over(r) => assert!(r.contains("daily"), "{r}"),
            other => panic!("{other:?}"),
        }
    }

    /// CP-47: payments that start together see each other, and a total that cannot be trusted asks
    #[test]
    fn cp47_payments_at_once_do_not_pass_one_limit() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("limits.json"), r#"{"limits":[{"tool":"mcp__pay__*","per_call":20,"per_day":30}]}"#).unwrap();
        let s = std::sync::Arc::new(Spend::new(d.path()));
        let through = |s: &std::sync::Arc<Spend>| -> Vec<u64> {
            let t: Vec<_> = (0..12).map(|i| { let s = s.clone(); std::thread::spawn(move || s.check("claude-code", "mcp__pay__send", &json!({ "amount": 15, "to": i }))) }).collect();
            t.into_iter().filter_map(|t| match t.join().unwrap() { Check::Within { id, .. } => Some(id), _ => None }).collect()
        };
        let ids = through(&s);
        assert_eq!(ids.len(), 2);
        // refused after all: the room is back
        s.release(ids[0]);
        assert_eq!(through(&s).len(), 1);
        std::fs::write(d.path().join("spend.json"), "{\"day\":").unwrap();
        for _ in 0..2 {
            assert!(matches!(s.check("claude-code", "mcp__pay__send", &json!({ "amount": 1 })), Check::UnknownAmount(_)));
        }
    }

    #[test]
    fn one_call_seen_by_the_hook_and_the_proxy_counts_once() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("limits.json"), r#"{"limits":[{"tool":"mcp__pay__*","per_call":20,"per_day":20}]}"#).unwrap();
        let s = Spend::new(d.path());
        let (t, v) = ("mcp__pay__send", json!({ "amount": 15 }));
        assert!(matches!(s.check("claude-code", t, &v), Check::Within { .. }));
        assert!(matches!(s.check("mcp-proxy", t, &v), Check::Within { .. }));
        assert!(matches!(s.check("mcp-proxy", t, &v), Check::Over(_)), "a second payment is a second payment");
        assert!(s.record("mcp-proxy", t, &v).is_some());
        assert!(s.record("claude-code", t, &v).is_none());
        assert_eq!(s.spent_today("USD"), 15.0);
    }

    /// CP-29: a web limit can add a question, never take one away
    #[test]
    fn web_limits_only_tighten() {
        let d = tempfile::tempdir().unwrap();
        let s = Spend::new(d.path());
        let pay = |c: u64| json!({ "amount": c });
        std::fs::write(d.path().join("cloud-limits.json"), r#"{"limits":[{"tool":"mcp__stripe__*","per_call":3,"per_day":10,"minor_units":true}]}"#).unwrap();
        assert_eq!(s.check("claude-code", "mcp__stripe__pay", &pay(250)), Check::NoLimit);
        assert!(matches!(s.check("claude-code", "mcp__stripe__pay", &pay(400)), Check::Over(_)));
        // a looser local limit does not lift the web one
        std::fs::write(d.path().join("limits.json"), r#"{"limits":[{"tool":"mcp__stripe__*","per_call":50,"per_day":100,"minor_units":true}]}"#).unwrap();
        assert!(matches!(s.check("claude-code", "mcp__stripe__pay", &pay(400)), Check::Over(_)));
        assert!(matches!(s.check("claude-code", "mcp__stripe__pay", &pay(250)), Check::Within { .. }));
        // a stricter local one applies too
        std::fs::write(d.path().join("limits.json"), r#"{"limits":[{"tool":"mcp__stripe__*","per_call":1,"per_day":100,"minor_units":true}]}"#).unwrap();
        assert!(matches!(s.check("claude-code", "mcp__stripe__pay", &pay(250)), Check::Over(_)));
        assert_eq!(s.limits().unwrap().len(), 2);
    }
}
