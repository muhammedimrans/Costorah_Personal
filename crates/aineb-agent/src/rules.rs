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

use crate::state::Kept;
use regex::{Regex, RegexBuilder};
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
    #[serde(flatten)]
    other: std::collections::BTreeMap<String, serde_json::Value>,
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
    /// `^the whole command$`, as the "Always" buttons write it
    pub fn is_exactly(&self, subject: &str) -> bool {
        self.pattern.as_ref().map(|r| r.as_str() == exact(subject)).unwrap_or(false)
    }
    pub fn is_for_every_call(&self) -> bool {
        self.pattern.is_none()
    }
    /// does the pattern itself speak of a pipe (`\\|`)?
    pub fn names_a_pipe(&self) -> bool {
        self.pattern.as_ref().map(|r| r.as_str().contains("\\|")).unwrap_or(false)
    }
    pub fn matches(&self, tool: &str, subject: &str) -> bool {
        self.tool_matches(tool) && self.pattern.as_ref().map(|r| r.is_match(subject)).unwrap_or(true)
    }
}

/// The pattern for this one command, path or address and nothing else.
pub fn exact(subject: &str) -> String {
    format!("^{}$", regex::escape(subject))
}

/// The most memory one pattern may need, and how many rules and how much pattern text one file may have. A pattern
/// such as `((\\w{99}){99}){99}` would otherwise hold up every tool call.
const PATTERN_MEMORY: usize = aineb_core::cloudproto::PATTERN_SIZE;
const MAX_RULES: usize = 500;
const MAX_PATTERN_TEXT: usize = 128 << 10;

fn compile(p: &str) -> Result<Regex, String> {
    RegexBuilder::new(p).size_limit(PATTERN_MEMORY).dfa_size_limit(PATTERN_MEMORY).build().map_err(|e| e.to_string())
}

/// Parse a rules file. A rule with a bad pattern is an error for the whole file, so a typo never silently turns a
/// "deny" into nothing.
pub fn parse(text: &str) -> Result<Vec<Rule>, String> {
    parse_as(text, "rule")
}

/// Parse rules whose default reasons read "your {label} N" (`rule` for rules.json, `web rule` for the cloud's).
pub fn parse_as(text: &str, label: &str) -> Result<Vec<Rule>, String> {
    let f: RawFile = serde_json::from_str(text).map_err(|e| format!("rules: {e}"))?;
    if f.rules.len() > MAX_RULES || f.rules.iter().filter_map(|r| r.pattern.as_ref()).map(|p| p.len()).sum::<usize>() > MAX_PATTERN_TEXT {
        return Err(format!("too many or too long rules (at most {MAX_RULES}, and {} KB of patterns)", MAX_PATTERN_TEXT >> 10));
    }
    f.rules
        .into_iter()
        .enumerate()
        .map(|(i, r)| {
            // `"pattern": "^npm publish"` in place of `"match"` would silently make this a rule for every call
            if let (None, Some(k)) = (&r.pattern, r.other.keys().next()) {
                return Err(format!("{label} {}: has \"{k}\" but no \"match\", so it would cover every {} call; write \"match\", or leave \"{k}\" out if you mean every call", i + 1, r.tool));
            }
            let pattern = match &r.pattern {
                Some(p) => Some(compile(p).map_err(|e| format!("{label} {}: bad match pattern: {e}", i + 1))?),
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
    // a damaged file is never written over: the rules in it can still be saved by hand
    let mut file: serde_json::Value = match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{}: not valid JSON ({e}); repair it first", path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => serde_json::json!({ "rules": [] }),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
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
    state: Mutex<Loaded>,
}

#[derive(Default)]
struct Loaded {
    /// the file's time and size when it was read; outer None: never read
    #[allow(clippy::type_complexity)]
    stamp: Option<Option<(Option<SystemTime>, u64)>>,
    rules: std::sync::Arc<Vec<Rule>>,
    error: Option<String>,
    /// `rules` came from a good file
    loaded: bool,
}

impl RuleFile {
    pub fn new(dir: &Path) -> RuleFile {
        RuleFile::at(dir.join("rules.json"), "rule")
    }
    pub fn at(path: PathBuf, label: &'static str) -> RuleFile {
        RuleFile { path, label, state: Mutex::new(Loaded::default()) }
    }
    /// The current rules, and what is wrong with the file. When it is damaged or cannot be read, the rules already
    /// loaded stay in force, else its last good copy; with neither, every call needs the person's OK.
    pub fn current(&self) -> (std::sync::Arc<Vec<Rule>>, Option<String>) {
        let stamp = std::fs::metadata(&self.path).ok().map(|m| (m.modified().ok(), m.len()));
        let mut st = self.state.lock().unwrap();
        if st.stamp != Some(stamp) || st.error.is_some() {
            st.stamp = Some(stamp);
            let parse = |t: &str| parse_as(t, self.label);
            match crate::state::read_kept(&self.path, |t| parse(t).map(|_| ())) {
                Kept::Missing => (st.rules, st.error, st.loaded) = (Default::default(), None, false),
                Kept::Good(t) => (st.rules, st.error, st.loaded) = (std::sync::Arc::new(parse(&t).unwrap_or_default()), None, true),
                Kept::Old(t, e) => (st.rules, st.error, st.loaded) = (std::sync::Arc::new(parse(&t).unwrap_or_default()), Some(format!("{e}; the last good copy is used")), true),
                Kept::Lost(e) if st.loaded => st.error = Some(format!("{e}; the rules loaded before stay in force")),
                Kept::Lost(e) => {
                    let all = Rule { tool: "*".into(), pattern: None, action: Action::Ask, reason: format!("every call, because your {} file is damaged and there is no good copy", self.label) };
                    (st.rules, st.error) = (std::sync::Arc::new(vec![all]), Some(format!("{e}; there is no good copy, so every call needs your OK")));
                }
            }
        }
        (st.rules.clone(), st.error.clone())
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
        // a misspelt "match" does not turn the rule into one for every call
        assert!(parse(r#"{"rules":[{"tool":"Bash","pattern":"^npm publish\\b","action":"allow"}]}"#).unwrap_err().contains("no \"match\""));
        assert!(parse(r#"{"rules":[{"tool":"Bash","match":"^npm","action":"allow","note":"mine"}]}"#).is_ok());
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

    /// CP-39: a pattern that needs a lot of memory or time is refused, not compiled
    #[test]
    fn cp39_heavy_patterns_are_refused() {
        let t = std::time::Instant::now();
        assert!(parse(r#"{"rules":[{"tool":"*","match":"((\\w{99}){99}){99}","action":"deny"}]}"#).is_err());
        assert!(t.elapsed().as_secs() < 2);
        let many: Vec<_> = (0..501).map(|i| serde_json::json!({ "tool": "Bash", "match": format!("x{i}"), "action": "ask" })).collect();
        assert!(parse(&serde_json::json!({ "rules": many }).to_string()).is_err());
    }

    /// CP-48: a damaged rules file never quietly means "no rules"
    #[test]
    fn cp48_a_damaged_file_keeps_the_last_good_rules() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("rules.json");
        std::fs::write(&p, r#"{"rules":[{"tool":"Bash","match":"prod","action":"deny"}]}"#).unwrap();
        assert_eq!(RuleFile::new(d.path()).current().0.len(), 1);
        for bad in ["{\"rules\":[{\"to", ""] {
            std::fs::write(&p, bad).unwrap();
            // a new start of the service, and of the hook
            let (r, e) = RuleFile::new(d.path()).current();
            assert_eq!(evaluate(&r, "Bash", "ssh prod").unwrap().action, Action::Deny);
            assert!(e.unwrap().contains("last good copy"));
            assert!(append(&p, &serde_json::json!({ "tool": "Bash", "action": "ask" })).is_err(), "not written over");
        }
        std::fs::remove_dir_all(d.path().join("lastgood")).unwrap();
        let (r, e) = RuleFile::new(d.path()).current();
        assert_eq!(evaluate(&r, "Read", "/tmp/x").unwrap().action, Action::Ask);
        assert!(e.is_some());
        std::fs::remove_file(&p).unwrap();
        assert!(RuleFile::new(d.path()).current().0.is_empty());
    }
}
