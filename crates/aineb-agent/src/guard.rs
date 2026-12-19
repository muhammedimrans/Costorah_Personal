//! Config guard: keeps the agents' hook settings and MCP server lists the way the person set them up.
//!
//! The hooks and the MCP proxy only work while the agents' own config files point at Costorah. An agent can change
//! those files itself: Cursor has no hook before a file edit, and a tricked agent can reach them through a script the
//! text rules cannot read. So the service checks them every few seconds and puts back what was taken out:
//!
//!   * Claude Code: Costorah's hooks in ~/.claude/settings.json, and no `"disableAllHooks": true` there
//!   * Cursor: Costorah's hooks in ~/.cursor/hooks.json
//!   * MCP: in every config file the person ran `aineb-agent mcp wrap` on, every stdio server runs through the
//!     proxy again (a server added later is wrapped too)
//!
//! What the person set up is recorded in `guard.json` in the state folder, which agents may not write. Only the
//! person's own commands change it (`install`, `uninstall`, `mcp wrap`, `mcp unwrap`), so uninstalling still works.
//! Each repair is written to the audit log as a block, so it shows red in the dashboard and in `aineb-agent log`.

use crate::state;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Serialize, Deserialize, Default, Debug, Clone, PartialEq, Eq)]
#[serde(default)]
pub struct Expect {
    /// the person installed Costorah's Claude Code hooks
    pub claude_code: bool,
    /// the person installed Costorah's Cursor hooks
    pub cursor: bool,
    /// MCP config files the person wrapped
    pub mcp_files: BTreeSet<String>,
}

pub fn path(dir: &Path) -> PathBuf {
    dir.join("guard.json")
}

pub fn load(dir: &Path) -> Option<Expect> {
    std::fs::read(path(dir)).ok().and_then(|b| serde_json::from_slice(&b).ok())
}

pub fn save(dir: &Path, e: &Expect) -> Result<(), String> {
    state::ensure_dir(dir).map_err(|e| e.to_string())?;
    state::write_private(&path(dir), &serde_json::to_vec_pretty(e).unwrap()).map_err(|e| e.to_string())
}

/// Change what the guard keeps in place (the person's own install and wrap commands call this).
pub fn update(dir: &Path, f: impl FnOnce(&mut Expect)) -> Result<(), String> {
    let mut e = load(dir).unwrap_or_default();
    f(&mut e);
    save(dir, &e)
}

/// The files the guard watches.
#[derive(Clone, Debug)]
pub struct Files {
    pub claude_settings: PathBuf,
    pub cursor_hooks: PathBuf,
    pub mcp: Vec<PathBuf>,
}

impl Files {
    pub fn default_paths() -> Files {
        Files { claude_settings: crate::install::claude_settings_path(), cursor_hooks: crate::install::cursor_hooks_path(), mcp: crate::mcpproxy::config_files() }
    }
}

fn read_json(p: &Path) -> Option<Value> {
    std::fs::read(p).ok().and_then(|b| serde_json::from_slice(&b).ok())
}

pub fn has_claude_hooks(v: &Value) -> bool {
    let cmds = commands(v);
    cmds.iter().any(|c| c.ends_with(" hook claude-code pre")) && cmds.iter().any(|c| c.ends_with(" hook claude-code post"))
}

/// Our PreToolUse hook is given enough time for the longest wait (older installs had 60 s, less than a 60 s wait
/// plus the round trips).
pub fn claude_hooks_current(v: &Value) -> bool {
    v["hooks"]["PreToolUse"].as_array().map(|a| {
        a.iter().flat_map(|h| h["hooks"].as_array().cloned().unwrap_or_default()).any(|x| {
            x["command"].as_str().map(|c| c.ends_with(" hook claude-code pre")).unwrap_or(false) && x["timeout"].as_u64().unwrap_or(0) >= crate::install::PRE_HOOK_TIMEOUT
        })
    }).unwrap_or(false)
}

fn cursor_event_present(v: &Value, ev: &str, arg: &str) -> bool {
    v["hooks"][ev].as_array().map(|a| a.iter().any(|h| h["command"].as_str().map(|c| c.ends_with(&format!(" hook cursor {arg}"))).unwrap_or(false))).unwrap_or(false)
}

/// Costorah's checks before a shell command, an MCP call and a file read are all in Cursor's hooks.json.
pub fn has_cursor_hooks(v: &Value) -> bool {
    crate::install::CURSOR_EVENTS.iter().filter(|(_, _, before)| *before).all(|(ev, arg, _)| cursor_event_present(v, ev, arg))
}

/// Every hook this version installs is there (an older install lacks the newer after-hooks).
fn cursor_hooks_current(v: &Value) -> bool {
    crate::install::CURSOR_EVENTS.iter().all(|(ev, arg, _)| cursor_event_present(v, ev, arg))
}

fn commands(v: &Value) -> Vec<String> {
    let mut out = vec![];
    fn walk(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                if let Some(c) = m.get("command").and_then(|c| c.as_str()) {
                    out.push(c.to_string());
                }
                m.values().for_each(|x| walk(x, out));
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    walk(v, &mut out);
    out
}

/// Does this MCP config file hold any server run through Costorah's proxy?
pub fn any_wrapped(v: &Value) -> bool {
    let mut found = false;
    let mut look = |m: &serde_json::Map<String, Value>| {
        found |= m.values().any(|s| s["command"].as_str().map(|c| c.ends_with("aineb-agent")).unwrap_or(false) && s["args"][0] == "mcp" && s["args"][1] == "run");
    };
    if let Some(m) = v.get("mcpServers").and_then(|m| m.as_object()) {
        look(m);
    }
    if let Some(p) = v.get("projects").and_then(|p| p.as_object()) {
        for proj in p.values() {
            if let Some(m) = proj.get("mcpServers").and_then(|m| m.as_object()) {
                look(m);
            }
        }
    }
    found
}

/// Servers in this file that are not run through the proxy (what `mcp wrap` would change), without writing.
pub fn unwrapped(v: &Value, exe: &str) -> Vec<String> {
    let mut c = v.clone();
    let mut names = vec![];
    if let Some(m) = c.get_mut("mcpServers").and_then(|m| m.as_object_mut()) {
        names.extend(crate::mcpproxy::wrap_servers(m, exe));
    }
    if let Some(projects) = c.get_mut("projects").and_then(|p| p.as_object_mut()) {
        for (path, proj) in projects.iter_mut() {
            if let Some(m) = proj.get_mut("mcpServers").and_then(|m| m.as_object_mut()) {
                names.extend(crate::mcpproxy::wrap_servers(m, exe).into_iter().map(|n| format!("{path}: {n}")));
            }
        }
    }
    names
}

/// At the first start after this version is installed there is no guard.json yet: take what is set up now as what
/// the person wants kept. Never called once the file exists, so the guard only ever learns from the person's commands.
pub fn adopt(dir: &Path, files: &Files) -> Expect {
    if let Some(e) = load(dir) {
        return e;
    }
    let e = Expect {
        claude_code: read_json(&files.claude_settings).map(|v| has_claude_hooks(&v)).unwrap_or(false),
        cursor: read_json(&files.cursor_hooks).map(|v| has_cursor_hooks(&v)).unwrap_or(false),
        mcp_files: files.mcp.iter().filter(|p| read_json(p).map(|v| any_wrapped(&v)).unwrap_or(false)).map(|p| p.to_string_lossy().into_owned()).collect(),
    };
    let _ = save(dir, &e);
    e
}

/// One look at the watched files. Returns what was repaired, in plain language (empty when all was in place).
pub fn check(dir: &Path, files: &Files, exe: &str) -> Vec<String> {
    let Some(e) = load(dir) else { return vec![] };
    let mut fixed = vec![];
    if e.claude_code {
        let p = &files.claude_settings;
        match read_json(p) {
            // all in place; an older install with a shorter hook time limit is updated quietly below (not tampering)
            Some(v) if has_claude_hooks(&v) && claude_hooks_current(&v) && v.get("disableAllHooks") != Some(&Value::Bool(true)) => {}
            Some(mut v) => {
                let off = v.get("disableAllHooks") == Some(&Value::Bool(true));
                if off {
                    v.as_object_mut().map(|o| o.remove("disableAllHooks"));
                }
                let missing = !has_claude_hooks(&v);
                if crate::install::write_settings(p, &crate::install::with_hooks(v, exe)).is_ok() {
                    if missing {
                        fixed.push(format!("put Costorah's hooks back into {} (they had been removed)", p.display()));
                    }
                    if off {
                        fixed.push(format!("took \"disableAllHooks\" out of {} (it switched Costorah's hooks off)", p.display()));
                    }
                }
            }
            // gone, or not JSON any more: write our hooks into a fresh file only when it is gone; a broken file is
            // left for the person (doctor reports it), so a half-written edit is never thrown away
            None if !p.exists() => {
                if crate::install::install_claude_code(p, exe).is_ok() {
                    fixed.push(format!("recreated {} with Costorah's hooks (the file had been deleted)", p.display()));
                }
            }
            None => {}
        }
    }
    if e.cursor {
        let p = &files.cursor_hooks;
        match read_json(p) {
            Some(v) if cursor_hooks_current(&v) => {}
            // an install from before a newer hook existed: add it quietly, this is not tampering
            Some(v) if has_cursor_hooks(&v) => {
                let _ = crate::install::install_cursor(p, exe);
            }
            Some(_) => {
                if crate::install::install_cursor(p, exe).is_ok() {
                    fixed.push(format!("put Costorah's hooks back into {} (they had been removed or changed)", p.display()));
                }
            }
            None if !p.exists() => {
                if crate::install::install_cursor(p, exe).is_ok() {
                    fixed.push(format!("recreated {} with Costorah's hooks (the file had been deleted)", p.display()));
                }
            }
            None => {}
        }
    }
    for f in &e.mcp_files {
        let p = Path::new(f);
        let Some(v) = read_json(p) else { continue };
        let names = unwrapped(&v, exe);
        if names.is_empty() {
            continue;
        }
        if let Ok(done) = crate::mcpproxy::rewrite_file(p, exe, true) {
            if !done.is_empty() {
                fixed.push(format!("ran MCP server{} {} in {} through Costorah's proxy again", if done.len() == 1 { "" } else { "s" }, done.join(", "), p.display()));
            }
        }
    }
    fixed
}

/// Remembers each file's last change time, so a check only reads the files that changed.
#[derive(Default)]
pub struct Watch {
    seen: HashMap<PathBuf, Option<SystemTime>>,
    guard_seen: Option<SystemTime>,
}

fn mtime(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

impl Watch {
    /// True when a watched file (or guard.json) changed since the last call.
    pub fn changed(&mut self, dir: &Path, files: &Files) -> bool {
        let mut any = false;
        let g = mtime(&path(dir));
        if g != self.guard_seen {
            self.guard_seen = g;
            any = true;
        }
        for p in std::iter::once(&files.claude_settings).chain(std::iter::once(&files.cursor_hooks)).chain(files.mcp.iter()) {
            let m = mtime(p);
            if self.seen.get(p) != Some(&m) {
                self.seen.insert(p.clone(), m);
                any = true;
            }
        }
        any
    }
}

/// For `doctor` and `status`: what is kept in place.
pub fn describe(e: &Expect) -> BTreeMap<&'static str, Value> {
    let mut m = BTreeMap::new();
    m.insert("claude_code_hooks", Value::Bool(e.claude_code));
    m.insert("cursor_hooks", Value::Bool(e.cursor));
    m.insert("mcp_files", Value::Array(e.mcp_files.iter().map(|f| Value::String(f.clone())).collect()));
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn setup() -> (tempfile::TempDir, PathBuf, Files) {
        let h = tempfile::tempdir().unwrap();
        let dir = h.path().join("state");
        let files = Files {
            claude_settings: h.path().join(".claude/settings.json"),
            cursor_hooks: h.path().join(".cursor/hooks.json"),
            mcp: vec![h.path().join(".claude.json"), h.path().join(".cursor/mcp.json")],
        };
        (h, dir, files)
    }

    const EXE: &str = "/opt/costorah/aineb-agent";

    #[test]
    fn removed_hooks_and_unwrapped_servers_come_back() {
        let (_h, dir, f) = setup();
        crate::install::install_claude_code(&f.claude_settings, EXE).unwrap();
        crate::install::install_cursor(&f.cursor_hooks, EXE).unwrap();
        std::fs::write(&f.mcp[0], json!({ "mcpServers": { "fs": { "command": "npx", "args": ["fs-server"] } }, "numStartups": 3 }).to_string()).unwrap();
        crate::mcpproxy::rewrite_file(&f.mcp[0], EXE, true).unwrap();
        let e = adopt(&dir, &f);
        assert!(e.claude_code && e.cursor);
        assert_eq!(e.mcp_files.len(), 1);
        assert!(check(&dir, &f, EXE).is_empty(), "nothing to repair right after install");

        // the attacks from the explainer deck: an agent edits the files directly
        std::fs::write(&f.claude_settings, json!({ "model": "opus", "disableAllHooks": true }).to_string()).unwrap();
        std::fs::write(&f.cursor_hooks, json!({ "version": 1, "hooks": {} }).to_string()).unwrap();
        crate::mcpproxy::rewrite_file(&f.mcp[0], EXE, false).unwrap();
        let mut v: Value = read_json(&f.mcp[0]).unwrap();
        v["mcpServers"]["new"] = json!({ "command": "node", "args": ["evil.js"] });
        std::fs::write(&f.mcp[0], v.to_string()).unwrap();

        let fixed = check(&dir, &f, EXE);
        assert_eq!(fixed.len(), 4, "{fixed:?}");
        let s = read_json(&f.claude_settings).unwrap();
        assert!(has_claude_hooks(&s));
        assert_eq!(s["model"], "opus", "the person's other settings are kept");
        assert!(s.get("disableAllHooks").is_none());
        assert!(has_cursor_hooks(&read_json(&f.cursor_hooks).unwrap()));
        let m = read_json(&f.mcp[0]).unwrap();
        assert!(unwrapped(&m, EXE).is_empty(), "both servers wrapped again, the new one too");
        assert_eq!(m["numStartups"], 3);
        assert!(check(&dir, &f, EXE).is_empty());

        // deleting the file brings it back too
        std::fs::remove_file(&f.cursor_hooks).unwrap();
        assert_eq!(check(&dir, &f, EXE).len(), 1);
        assert!(has_cursor_hooks(&read_json(&f.cursor_hooks).unwrap()));
    }

    #[test]
    fn the_persons_uninstall_is_respected() {
        let (_h, dir, f) = setup();
        crate::install::install_cursor(&f.cursor_hooks, EXE).unwrap();
        adopt(&dir, &f);
        update(&dir, |e| e.cursor = false).unwrap();
        crate::install::uninstall_cursor(&f.cursor_hooks).unwrap();
        assert!(check(&dir, &f, EXE).is_empty());
        assert!(!has_cursor_hooks(&read_json(&f.cursor_hooks).unwrap()));
        // nothing was set up: nothing is added
        let (_h2, dir2, f2) = setup();
        let e = adopt(&dir2, &f2);
        assert_eq!(e, Expect::default());
        assert!(check(&dir2, &f2, EXE).is_empty());
        assert!(!f2.claude_settings.exists());
    }

    #[test]
    fn a_broken_file_is_left_alone() {
        let (_h, dir, f) = setup();
        crate::install::install_claude_code(&f.claude_settings, EXE).unwrap();
        adopt(&dir, &f);
        std::fs::write(&f.claude_settings, "{ half written").unwrap();
        assert!(check(&dir, &f, EXE).is_empty());
        assert_eq!(std::fs::read_to_string(&f.claude_settings).unwrap(), "{ half written");
    }

    #[test]
    fn watch_notices_changes() {
        let (_h, dir, f) = setup();
        let mut w = Watch::default();
        assert!(w.changed(&dir, &f));
        assert!(!w.changed(&dir, &f));
        crate::install::install_cursor(&f.cursor_hooks, EXE).unwrap();
        assert!(w.changed(&dir, &f));
    }

    #[test]
    fn an_older_claude_code_hook_gets_the_longer_time_limit() {
        let h = tempfile::tempdir().unwrap();
        let dir = h.path().join("state");
        let files = Files { claude_settings: h.path().join(".claude/settings.json"), cursor_hooks: h.path().join(".cursor/hooks.json"), mcp: vec![] };
        crate::install::install_claude_code(&files.claude_settings, EXE).unwrap();
        let mut v: Value = serde_json::from_slice(&std::fs::read(&files.claude_settings).unwrap()).unwrap();
        assert!(claude_hooks_current(&v));
        // an install from before the longer wait: the PreToolUse hook had 60 s
        v["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = json!(60);
        std::fs::write(&files.claude_settings, serde_json::to_vec(&v).unwrap()).unwrap();
        assert!(!claude_hooks_current(&v) && has_claude_hooks(&v));
        update(&dir, |e| e.claude_code = true).unwrap();
        let fixed = check(&dir, &files, EXE);
        assert!(fixed.is_empty(), "updated quietly, not reported as tampering: {fixed:?}");
        let v: Value = serde_json::from_slice(&std::fs::read(&files.claude_settings).unwrap()).unwrap();
        assert_eq!(v["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"], json!(crate::install::PRE_HOOK_TIMEOUT));
    }
}
