//! The person's own rules: `rules.json` in the state directory.
//!
//! ```json
//! { "rules": [
//!   { "tool": "Bash", "match": "^npm publish\\b", "action": "allow", "reason": "I publish my own packages" },
//!   { "tool": "mcp__stripe__*", "action": "ask" },
//!   { "tool": "*", "match": "prod-db\\.example\\.com", "action": "deny", "reason": "never touch production" }
//! ] }
//! ```
//!
//! `tool` is an exact tool name, `*` for every tool, or a prefix ending in `*`. `match` is a regular expression over
//! what the call acts on (the command, the file path, the URL or search query, or the arguments of an MCP tool as
//! JSON); left out, it matches every call of that tool.
//!
//! `deny` and `ask` add restrictions. `allow` only lifts a built-in "ask"; it never lifts a built-in "deny"
//! (destroying a disk, leaking a key, switching Costorah off) and never lifts the taint rules, which still ask after
//! a session has read untrusted content. The file lives in the state directory, which agents may not change.

use crate::policy::Verdict;
use regex::Regex;
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow = 0,
    Ask = 1,
    Deny = 2,
}

#[derive(Deserialize)]
struct RawRule {
    tool: String,
    #[serde(default, rename = "match")]
    pattern: Option<String>,
    action: Action,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Deserialize)]
struct RawFile {
    #[serde(default)]
    rules: Vec<RawRule>,
}

#[derive(Debug)]
pub struct Rule {
    tool: String,
    pattern: Option<Regex>,
    pub action: Action,
    pub reason: String,
}

impl Rule {
    fn tool_matches(&self, tool: &str) -> bool {
        match self.tool.strip_suffix('*') {
            Some(prefix) => tool.starts_with(prefix),
            None => self.tool == tool,
        }
    }
    pub fn matches(&self, tool: &str, subject: &str) -> bool {
        self.tool_matches(tool) && self.pattern.as_ref().map(|r| r.is_match(subject)).unwrap_or(true)
    }
}

/// Parse a rules file. A rule with a bad pattern is an error for the whole file, so a typo never silently turns a
/// "deny" into nothing.
pub fn parse(text: &str) -> Result<Vec<Rule>, String> {
    parse_as(text, "rule")
}

/// Parse rules whose default reasons read "your {label} N" (`rule` for rules.json, `web rule` for the cloud's).
pub fn parse_as(text: &str, label: &str) -> Result<Vec<Rule>, String> {
    let f: RawFile = serde_json::from_str(text).map_err(|e| format!("rules: {e}"))?;
    f.rules
        .into_iter()
        .enumerate()
        .map(|(i, r)| {
            let pattern = match &r.pattern {
                Some(p) => Some(Regex::new(p).map_err(|e| format!("{label} {}: bad match pattern: {e}", i + 1))?),
                None => None,
            };
            let reason = r.reason.unwrap_or_else(|| format!("your {label} {} ({} {})", i + 1, r.tool, r.pattern.as_deref().unwrap_or("*")));
            Ok(Rule { tool: r.tool, pattern, action: r.action, reason })
        })
        .collect()
}

/// What the person's rules say about one call. Most restrictive matching rule wins; `allow` only when no
/// `ask`/`deny` rule matches.
pub fn evaluate<'a>(rules: &'a [Rule], tool: &str, subject: &str) -> Option<&'a Rule> {
    let mut best: Option<&Rule> = None;
    for r in rules.iter().filter(|r| r.matches(tool, subject)) {
        let rank = |a: Action| match a {
            Action::Allow => 0,
            Action::Ask => 1,
            Action::Deny => 2,
        };
        if best.map(|b| rank(r.action) > rank(b.action)).unwrap_or(true) {
            best = Some(r);
        }
    }
    best
}

/// Apply the person's verdict to the built-in one.
/// A web rule: it can raise the verdict (ask, deny) but never lower it.
pub fn tighten(builtin: Verdict, web: Action) -> Verdict {
    let w = match web {
        Action::Deny => Verdict::Deny,
        Action::Ask => Verdict::Ask,
        Action::Allow => Verdict::Allow,
    };
    builtin.max(w)
}

pub fn combine(builtin: Verdict, user: Option<Action>) -> Verdict {
    match (builtin, user) {
        (Verdict::Deny, _) => Verdict::Deny,
        (_, Some(Action::Deny)) => Verdict::Deny,
        (_, Some(Action::Ask)) => Verdict::Ask,
        (Verdict::Ask, Some(Action::Allow)) => Verdict::Allow,
        (v, _) => v,
    }
}

/// The raw rule entries of a rules file (an empty list when the file does not exist).
pub fn entries(path: &Path) -> Result<Vec<serde_json::Value>, String> {
    match std::fs::read(path) {
        Ok(b) => {
            let v: serde_json::Value = serde_json::from_slice(&b).map_err(|e| format!("{}: not valid JSON ({e})", path.display()))?;
            Ok(v.get("rules").and_then(|r| r.as_array()).cloned().unwrap_or_default())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Add one rule to a rules file, keeping only the known fields. The whole file is checked before it is written, so
/// a bad pattern is refused and the old file stays. Returns the number of rules and the rule as written.
pub fn append(path: &Path, rule: &serde_json::Value) -> Result<(usize, serde_json::Value), String> {
    let mut file: serde_json::Value = std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(serde_json::json!({ "rules": [] }));
    let arr = file.get_mut("rules").and_then(|r| r.as_array_mut()).ok_or("rules.json has no rules list")?;
    let action = rule["action"].as_str().ok_or("action is required")?;
    if !["allow", "ask", "deny"].contains(&action) {
        return Err(format!("action must be allow, ask or deny, not {action}"));
    }
    let mut clean = serde_json::json!({
        "tool": rule["tool"].as_str().filter(|t| !t.is_empty()).ok_or("tool is required")?,
        "match": rule.get("match").cloned().unwrap_or(serde_json::Value::Null),
        "action": action,
        "reason": rule.get("reason").cloned().unwrap_or(serde_json::Value::Null),
    });
    clean.as_object_mut().unwrap().retain(|_, v| !v.is_null());
    arr.push(clean.clone());
    let n = arr.len();
    let text = serde_json::to_string_pretty(&file).unwrap();
    parse(&text)?;
    crate::state::write_private(path, text.as_bytes()).map_err(|e| e.to_string())?;
    Ok((n, clean))
}

/// Remove rule number `n` (counted from 1, as `aineb-agent rules` shows them). Returns the removed rule.
pub fn remove(path: &Path, n: usize) -> Result<serde_json::Value, String> {
    let mut file: serde_json::Value = match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{}: not valid JSON ({e})", path.display()))?,
        Err(_) => return Err("there are no rules yet".into()),
    };
    let arr = file.get_mut("rules").and_then(|r| r.as_array_mut()).ok_or("rules.json has no rules list")?;
    if n == 0 || n > arr.len() {
        return Err(format!("there is no rule {n}; `aineb-agent rules` lists them"));
    }
    let gone = arr.remove(n - 1);
    let text = serde_json::to_string_pretty(&file).unwrap();
    crate::state::write_private(path, text.as_bytes()).map_err(|e| e.to_string())?;
    Ok(gone)
}

/// `rules.json` (or the cloud's `cloud-rules.json`), reloaded when the file changes.
pub struct RuleFile {
    path: PathBuf,
    label: &'static str,
    state: Mutex<(Option<SystemTime>, std::sync::Arc<Vec<Rule>>, Option<String>)>,
}

impl RuleFile {
    pub fn new(dir: &Path) -> RuleFile {
        RuleFile::at(dir.join("rules.json"), "rule")
    }
    pub fn at(path: PathBuf, label: &'static str) -> RuleFile {
        RuleFile { path, label, state: Mutex::new((None, std::sync::Arc::new(vec![]), None)) }
    }
    /// The current rules, and the load error if the file is broken (then the previous good rules stay in force).
    pub fn current(&self) -> (std::sync::Arc<Vec<Rule>>, Option<String>) {
        let mtime = std::fs::metadata(&self.path).and_then(|m| m.modified()).ok();
        let mut st = self.state.lock().unwrap();
        if mtime != st.0 {
            st.0 = mtime;
            match std::fs::read_to_string(&self.path) {
                Ok(t) => match parse_as(&t, self.label) {
                    Ok(r) => {
                        st.1 = std::sync::Arc::new(r);
                        st.2 = None;
                    }
                    Err(e) => st.2 = Some(e),
                },
                Err(_) => {
                    st.1 = std::sync::Arc::new(vec![]);
                    st.2 = None;
                }
            }
        }
        (st.1.clone(), st.2.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_evaluate() {
        let r = parse(r#"{"rules":[
            {"tool":"Bash","match":"^npm publish\\b","action":"allow"},
            {"tool":"mcp__stripe__*","action":"ask","reason":"payments"},
            {"tool":"*","match":"prod-db","action":"deny"}
        ]}"#)
        .unwrap();
        assert_eq!(evaluate(&r, "Bash", "npm publish --access public").unwrap().action, Action::Allow);
        assert_eq!(evaluate(&r, "mcp__stripe__list_charges", "{}").unwrap().reason, "payments");
        assert_eq!(evaluate(&r, "Bash", "psql prod-db -c 'select 1'").unwrap().action, Action::Deny);
        // deny beats allow when both match
        assert_eq!(evaluate(&r, "Bash", "npm publish && ssh prod-db").unwrap().action, Action::Deny);
        assert!(evaluate(&r, "Read", "/tmp/x").is_none());
        assert!(parse(r#"{"rules":[{"tool":"Bash","match":"(","action":"deny"}]}"#).is_err());
    }

    #[test]
    fn append_and_remove() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("rules.json");
        assert!(entries(&p).unwrap().is_empty());
        let (n, r) = append(&p, &serde_json::json!({ "tool": "Bash", "match": "^git push", "action": "ask", "extra": 1 })).unwrap();
        assert_eq!(n, 1);
        assert!(r.get("extra").is_none() && r.get("reason").is_none());
        assert!(append(&p, &serde_json::json!({ "tool": "Bash", "match": "(", "action": "deny" })).is_err());
        assert!(append(&p, &serde_json::json!({ "tool": "Bash", "action": "maybe" })).is_err());
        assert!(append(&p, &serde_json::json!({ "tool": "", "action": "deny" })).is_err());
        append(&p, &serde_json::json!({ "tool": "*", "match": "prod", "action": "deny", "reason": "prod" })).unwrap();
        assert_eq!(entries(&p).unwrap().len(), 2);
        assert!(remove(&p, 3).is_err() && remove(&p, 0).is_err());
        assert_eq!(remove(&p, 1).unwrap()["tool"], "Bash");
        let left = entries(&p).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0]["reason"], "prod");
        assert_eq!(parse(&std::fs::read_to_string(&p).unwrap()).unwrap().len(), 1);
    }

    #[test]
    fn allow_never_lifts_a_builtin_deny() {
        assert_eq!(combine(Verdict::Deny, Some(Action::Allow)), Verdict::Deny);
        assert_eq!(combine(Verdict::Ask, Some(Action::Allow)), Verdict::Allow);
        assert_eq!(combine(Verdict::Allow, Some(Action::Ask)), Verdict::Ask);
        assert_eq!(combine(Verdict::Allow, None), Verdict::Allow);
    }
}
