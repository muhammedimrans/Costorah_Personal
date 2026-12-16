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
//! For a call the policy marks as spending money, the amount is read from the call's arguments (`amount`,
//! `amount_cents`, `price`, `total`, `value`, `cost`, `amount_in_minor_units`). `minor_units: true` divides by 100
//! (Stripe and most payment APIs count cents); a field whose name says `cents` or `minor` is always divided.
//!
//! Within both limits the built-in "ask" is lifted, so the agent can pay on its own. Over a limit, or with no amount
//! it can read, the call needs the person's OK. Taint still applies: a session that read untrusted content asks
//! before every payment, whatever the limits. The day's total counts calls that actually ran (PostToolUse) and is
//! kept in `spend.json`; days are counted in UTC.

use serde::{Deserialize, Serialize};
use serde_json::Value;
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

const FIELDS: &[&str] = &["amount", "amount_cents", "amount_in_minor_units", "price", "total", "value", "cost", "unit_amount"];

/// The amount a call spends, in major units (dollars), if it can be read.
pub fn amount(input: &Value, minor_units: bool) -> Option<f64> {
    fn num(v: &Value) -> Option<f64> {
        match v {
            Value::Number(n) => n.as_f64(),
            Value::String(s) => s.trim().trim_start_matches(['$', '₹', '€', '£']).replace(',', "").parse().ok(),
            _ => None,
        }
    }
    fn find(v: &Value, depth: u8) -> Option<(String, f64)> {
        let o = v.as_object()?;
        for f in FIELDS {
            if let Some(x) = o.get(*f).and_then(num) {
                return Some((f.to_string(), x));
            }
        }
        if depth < 3 {
            for (_, child) in o {
                if let Some(r) = find(child, depth + 1) {
                    return Some(r);
                }
            }
        }
        None
    }
    let (field, x) = find(input, 0)?;
    if !x.is_finite() || x < 0.0 {
        return None;
    }
    Some(if minor_units || field.contains("cents") || field.contains("minor") { x / 100.0 } else { x })
}

fn today() -> String {
    let d = crate::service::now() / 86400;
    format!("day-{d}")
}

#[derive(Debug, Clone, PartialEq)]
pub enum Check {
    /// no limit covers this tool: the built-in rule stands (ask)
    NoLimit,
    /// within limits: may run without asking
    Within { amount: f64, currency: String, spent_today: f64, per_day: f64 },
    Over(String),
    UnknownAmount(String),
}

#[derive(Serialize, Deserialize, Default)]
struct SpendFile {
    day: String,
    /// currency -> total spent today
    totals: BTreeMap<String, f64>,
}

pub struct Spend {
    limits_path: PathBuf,
    /// limits set on the web (Costorah Cloud), written by `cloud::sync`
    cloud_path: PathBuf,
    spend_path: PathBuf,
    lock: Mutex<()>,
}

impl Spend {
    pub fn new(dir: &Path) -> Spend {
        Spend { limits_path: dir.join("limits.json"), cloud_path: dir.join("cloud-limits.json"), spend_path: dir.join("spend.json"), lock: Mutex::new(()) }
    }
    fn read(p: &Path) -> Result<Vec<Limit>, String> {
        match std::fs::read_to_string(p) {
            Ok(t) => serde_json::from_str::<LimitsFile>(&t).map(|f| f.limits).map_err(|e| format!("{}: {e}", p.file_name().map(|n| n.to_string_lossy()).unwrap_or_default())),
            Err(_) => Ok(vec![]),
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
    fn load(&self) -> SpendFile {
        let f: SpendFile = std::fs::read(&self.spend_path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        if f.day == today() {
            f
        } else {
            SpendFile { day: today(), totals: BTreeMap::new() }
        }
    }
    pub fn spent_today(&self, currency: &str) -> f64 {
        *self.load().totals.get(currency).unwrap_or(&0.0)
    }

    pub fn check(&self, tool: &str, input: &Value) -> Check {
        let sources = match self.sources() {
            Ok(l) => l,
            Err(e) => return Check::UnknownAmount(format!("your spending limits file is broken ({e})")),
        };
        let mut best: Option<(f64, Check)> = None;
        for l in sources.iter().filter_map(|s| s.iter().find(|l| l.matches(tool))) {
            let Some(a) = amount(input, l.minor_units) else {
                return Check::UnknownAmount("Costorah could not read how much this call spends".into());
            };
            let spent = self.spent_today(&l.currency);
            if a > l.per_call {
                return Check::Over(format!("spends {a:.2} {}, over your limit of {:.2} per payment", l.currency, l.per_call));
            }
            if spent + a > l.per_day {
                return Check::Over(format!("would bring today's spending to {:.2} {}, over your daily limit of {:.2}", spent + a, l.currency, l.per_day));
            }
            let room = l.per_day - spent - a;
            if best.as_ref().map(|(r, _)| room < *r).unwrap_or(true) {
                best = Some((room, Check::Within { amount: a, currency: l.currency.clone(), spent_today: spent, per_day: l.per_day }));
            }
        }
        best.map(|(_, c)| c).unwrap_or(Check::NoLimit)
    }

    /// A money call ran: add it to today's total. Returns (amount, currency) when it was counted.
    pub fn record(&self, tool: &str, input: &Value) -> Option<(f64, String)> {
        let limits = self.limits().ok()?;
        // counted once, against the first matching limit (local before web)
        let l = limits.iter().find(|l| l.matches(tool))?;
        let a = amount(input, l.minor_units)?;
        let _g = self.lock.lock().unwrap();
        let mut f = self.load();
        *f.totals.entry(l.currency.clone()).or_insert(0.0) += a;
        let _ = crate::state::write_private(&self.spend_path, &serde_json::to_vec(&f).unwrap());
        Some((a, l.currency.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_amounts() {
        assert_eq!(amount(&json!({ "amount": 1250 }), true), Some(12.5));
        assert_eq!(amount(&json!({ "amount": "4.99" }), false), Some(4.99));
        assert_eq!(amount(&json!({ "amount_cents": 500 }), false), Some(5.0));
        assert_eq!(amount(&json!({ "order": { "total": "$1,200.50" } }), false), Some(1200.5));
        assert_eq!(amount(&json!({ "to": "x" }), false), None);
        assert_eq!(amount(&json!({ "amount": -5 }), false), None);
    }

    #[test]
    fn limits_per_call_and_per_day() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("limits.json"), r#"{"limits":[{"tool":"mcp__stripe__*","per_call":5,"per_day":12,"minor_units":true}]}"#).unwrap();
        let s = Spend::new(d.path());
        let pay = |c: u64| json!({ "amount": c });
        assert!(matches!(s.check("mcp__stripe__create_payment", &pay(400)), Check::Within { .. }));
        assert!(matches!(s.check("mcp__stripe__create_payment", &pay(600)), Check::Over(_)));
        assert!(matches!(s.check("mcp__stripe__create_payment", &json!({})), Check::UnknownAmount(_)));
        assert_eq!(s.check("mcp__paypal__pay", &pay(1)), Check::NoLimit);
        s.record("mcp__stripe__create_payment", &pay(450));
        s.record("mcp__stripe__create_payment", &pay(450));
        assert!((s.spent_today("USD") - 9.0).abs() < 1e-9);
        match s.check("mcp__stripe__create_payment", &pay(400)) {
            Check::Over(r) => assert!(r.contains("daily"), "{r}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn web_limits_apply_together_with_local_ones() {
        let d = tempfile::tempdir().unwrap();
        let s = Spend::new(d.path());
        let pay = |c: u64| json!({ "amount": c });
        std::fs::write(d.path().join("cloud-limits.json"), r#"{"limits":[{"tool":"mcp__stripe__*","per_call":3,"per_day":10,"minor_units":true}]}"#).unwrap();
        assert!(matches!(s.check("mcp__stripe__pay", &pay(250)), Check::Within { .. }));
        assert!(matches!(s.check("mcp__stripe__pay", &pay(400)), Check::Over(_)));
        // a looser local limit does not lift the web one
        std::fs::write(d.path().join("limits.json"), r#"{"limits":[{"tool":"mcp__stripe__*","per_call":50,"per_day":100,"minor_units":true}]}"#).unwrap();
        assert!(matches!(s.check("mcp__stripe__pay", &pay(400)), Check::Over(_)));
        // a stricter local one applies too
        std::fs::write(d.path().join("limits.json"), r#"{"limits":[{"tool":"mcp__stripe__*","per_call":1,"per_day":100,"minor_units":true}]}"#).unwrap();
        assert!(matches!(s.check("mcp__stripe__pay", &pay(250)), Check::Over(_)));
        assert_eq!(s.limits().unwrap().len(), 2);
    }
}
