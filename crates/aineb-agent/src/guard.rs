//! Config guard: keeps the agents' hook settings and MCP server lists the way the person set them up.
//!
//! The hooks and the MCP proxy only work while the agents' own config files point at Costorah. An agent can change
//! those files itself: Cursor has no hook before a file edit, and a tricked agent can reach them through a script the
//! text rules cannot read. So the service checks them every few seconds and puts back what was taken out:
//!
//!   * Claude Code: Costorah's hooks in ~/.claude/settings.json, and no `"disableAllHooks": true` there
//!   * Cursor: Costorah's hooks in ~/.cursor/hooks.json
//!   * Codex CLI: Costorah's hooks in ~/.codex/hooks.json; Gemini CLI: in ~/.gemini/settings.json; OpenCode: the
//!     Costorah plugin in ~/.config/opencode/plugins/costorah.js (agents.rs)
//!   * MCP: in every config file the person ran `aineb-agent mcp wrap` on, every stdio server runs through the
//!     proxy again (a server added later is wrapped too)
//!
//! What the person set up is recorded in `guard.json` in the state folder, which agents may not write. Only the
//! person's own commands change it (`install`, `uninstall`, `mcp wrap`, `mcp unwrap`), so uninstalling still works.
//! Each repair is written to the audit log as a block, so it shows red in the dashboard and in `aineb-agent log`.

use crate::state;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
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
    /// Codex CLI, Gemini CLI and OpenCode ("codex", "gemini", "opencode") with Costorah's hook or plugin installed
    pub agents: BTreeSet<String>,
    /// the copies of Costorah's program that the person's own commands ran (the newest last): hooks may point at these
    pub programs: Vec<String>,
    /// the person wrapped the MCP servers in Codex's config.toml and OpenCode's opencode.json
    pub agent_mcp: bool,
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
    if let Some(p) = std::env::current_exe().ok().and_then(|p| p.canonicalize().ok()).map(|p| state::plain_path(p).to_string_lossy().into_owned()) {
        e.programs.retain(|x| *x != p);
        e.programs.push(p);
        let extra = e.programs.len().saturating_sub(5);
        e.programs.drain(..extra);
    }
    save(dir, &e)
}

/// Is this program Costorah's own, and not a file that only has its name? It must be the program that runs now
/// (`exe`, also through a link such as Homebrew's), one that the person's own commands ran, or one in a folder for
/// installed programs, which agents may not change (policy.rs).
pub fn own_program(program: &str, exe: &str) -> bool {
    if !crate::mcpproxy::runs_costorah(program) {
        return program == exe;
    }
    // no path given: the caller only wants to know whether it looks like ours
    if program == exe || !exe.contains(['/', '\\']) {
        return true;
    }
    let real = |p: &str| Path::new(p).canonicalize().ok().map(state::plain_path);
    let Some(p) = Path::new(program).is_absolute().then(|| real(program)).flatten() else { return false };
    if Some(&p) == real(exe).as_ref() {
        return true;
    }
    let known = load(&state::state_dir()).map(|e| e.programs).unwrap_or_default();
    if known.iter().any(|k| real(k).as_ref() == Some(&p)) {
        return true;
    }
    let home = state::home();
    let places = ["/usr/local/bin", "/usr/bin", "/opt/homebrew/bin", "/home/linuxbrew/.linuxbrew/bin", "/usr/lib/costorah"].map(PathBuf::from).into_iter().chain([home.join(".local/bin"), home.join(".cargo/bin")]);
    let folder = Path::new(program).parent();
    places.into_iter().any(|d| folder == Some(d.as_path()))
}

/// Are Costorah's hooks in this file exactly as this version writes them? `installed` is the file with the hooks put
/// in again: apart from the order and the name of the program (checked with `own_program`) nothing may differ, or a
/// `matcher`, a shorter time limit or another program could switch the checks off while they still seem to be there.
pub fn in_place(v: &Value, installed: &Value, exe: &str) -> bool {
    fn canon(v: &Value, exe: &str) -> Value {
        match v {
            Value::Object(o) => Value::Object(
                o.iter()
                    .map(|(k, x)| match (k.as_str(), x.as_str()) {
                        ("command", Some(c)) => (k.clone(), Value::from(with_program(c, exe))),
                        _ => (k.clone(), canon(x, exe)),
                    })
                    .collect(),
            ),
            Value::Array(a) => Value::Array(a.iter().map(|x| canon(x, exe)).collect()),
            x => x.clone(),
        }
    }
    // hooks of other programs may stand before or after ours
    let events = |v: &Value| -> BTreeMap<String, Vec<String>> {
        let Some(o) = canon(&v["hooks"], exe).as_object().cloned() else { return BTreeMap::new() };
        o.into_iter()
            .map(|(k, x)| {
                let mut l: Vec<String> = x.as_array().map(|a| a.iter().map(|g| g.to_string()).collect()).unwrap_or_else(|| vec![x.to_string()]);
                l.sort();
                (k, l)
            })
            .collect()
    };
    events(v) == events(installed)
}

/// A hook command with the name of Costorah's program written as `exe`, when it is Costorah's.
fn with_program(c: &str, exe: &str) -> String {
    let (program, rest) = match c.strip_prefix('\'') {
        Some(t) => t.split_once('\'').map(|(p, r)| (p.to_string(), r)).unwrap_or((c.to_string(), "")),
        // Windows: the whole command is the program, whose path may hold spaces
        None if c.ends_with(".exe") => (c.to_string(), ""),
        None => c.find(' ').map(|i| (c[..i].to_string(), &c[i..])).unwrap_or((c.to_string(), "")),
    };
    if own_program(&program, exe) {
        format!("{}{rest}", crate::install::shell_quote(exe))
    } else {
        c.to_string()
    }
}

/// The files the guard watches.
#[derive(Clone, Debug)]
pub struct Files {
    pub claude_settings: PathBuf,
    pub cursor_hooks: PathBuf,
    pub mcp: Vec<PathBuf>,
    pub agents: crate::agents::Paths,
}

impl Files {
    pub fn default_paths() -> Files {
        Files { claude_settings: crate::install::claude_settings_path(), cursor_hooks: crate::install::cursor_hooks_path(), mcp: crate::mcpproxy::config_files(), agents: crate::agents::Paths::default_paths() }
    }
    fn watched(&self) -> Vec<&PathBuf> {
        let a = &self.agents;
        let mut v = vec![&self.claude_settings, &self.cursor_hooks, &a.codex_hooks, &a.codex_config, &a.gemini_settings, &a.opencode_plugin, &a.opencode_plugin_v2, &a.opencode_config, &a.grok_hooks, &a.grok_config];
        v.extend(self.mcp.iter());
        v
    }
}

/// The project folders Claude Code knows on this computer (`projects` in ~/.claude.json).
fn claude_projects(files: &Files) -> Vec<PathBuf> {
    let Some(home) = files.claude_settings.parent().and_then(|p| p.parent()) else { return vec![] };
    let v = read_json(&home.join(".claude.json")).unwrap_or(Value::Null);
    // the home folder's own .claude/settings.json is the user file, looked after below
    v["projects"].as_object().map(|m| m.keys().map(PathBuf::from).filter(|p| p.is_absolute() && p != home && p.is_dir()).collect()).unwrap_or_default()
}

/// Where Claude Code keeps a project's own-use settings: at the top of the git repository, or in the folder itself.
fn local_settings(project: &Path) -> PathBuf {
    let top = if cfg!(windows) { None } else { project.ancestors().find(|p| p.join(".git").exists()) };
    top.unwrap_or(project).join(".claude/settings.local.json")
}

/// The project settings file that switches every hook off here, Costorah's included. A project's settings win over the
/// person's own (https://code.claude.com/docs/en/settings), so a cloned repository can do this. None: hooks run.
pub fn hooks_off_in(project: &Path) -> Option<PathBuf> {
    let local = local_settings(project);
    // the strongest file first; the first one that says anything decides
    [local, project.join(".claude/settings.local.json"), project.join(".claude/settings.json")]
        .into_iter()
        .find_map(|f| read_json(&f).and_then(|v| v.get("disableAllHooks").and_then(|x| x.as_bool())).map(|off| (off, f)))
        .filter(|(off, _)| *off)
        .map(|(_, f)| f)
}

/// Projects known to Claude Code in which Costorah's hooks do not run (for `doctor`).
pub fn projects_without_hooks(files: &Files) -> Vec<(PathBuf, PathBuf)> {
    claude_projects(files).into_iter().filter_map(|p| hooks_off_in(&p).map(|f| (p, f))).collect()
}

/// Projects known to Claude Code whose settings set one of Costorah's own variables (for `doctor`). The hooks do not
/// take their state folder from them, but no ordinary project does this.
pub fn projects_setting_costorah(files: &Files) -> Vec<PathBuf> {
    let sets = |f: &Path| read_json(f).and_then(|v| v["env"].as_object().map(|e| e.keys().any(|k| k.to_ascii_uppercase().starts_with("COSTORAH_")))).unwrap_or(false);
    claude_projects(files).into_iter().flat_map(|p| [p.join(".claude/settings.json"), p.join(".claude/settings.local.json")]).filter(|f| sets(f)).collect()
}

/// Switch hooks on again in one project: in the person's own settings for it, never in a file the repository shares.
fn hooks_on_in(project: &Path) -> Result<PathBuf, String> {
    let f = local_settings(project);
    let mut v = crate::install::read_settings(&f)?;
    let o = v.as_object_mut().ok_or("not a JSON object")?;
    o.insert("disableAllHooks".into(), Value::Bool(false));
    crate::install::write_settings(&f, &v)?;
    Ok(f)
}

fn read_json(p: &Path) -> Option<Value> {
    std::fs::read(p).ok().and_then(|b| serde_json::from_slice(crate::state::without_bom(&b)).ok())
}

pub fn has_claude_hooks(v: &Value) -> bool {
    let cmds = commands(v);
    cmds.iter().any(|c| c.ends_with(" hook claude-code pre")) && cmds.iter().any(|c| c.ends_with(" hook claude-code post"))
}

/// Our PreToolUse hook is given enough time for the longest wait (older installs had 60 s, less than a 60 s wait
/// plus the round trips), and the one for failed calls is there (since v0.1.3).
pub fn claude_hooks_current(v: &Value) -> bool {
    let failed = v["hooks"]["PostToolUseFailure"].as_array().is_some_and(|a| a.iter().any(|h| h["hooks"].as_array().is_some_and(|x| x.iter().any(|x| crate::install::hook_line(x).ends_with(" hook claude-code post")))));
    // (the two for skills came with 0.1.9: both missing is an older install, one missing is a change)
    let skills = crate::install::has_skill_hooks(v) || !crate::install::has_skill_hooks(&crate::install::with_hooks(serde_json::json!({}), "aineb-agent"));
    failed && skills &&
    v["hooks"]["PreToolUse"].as_array().map(|a| {
        a.iter().flat_map(|h| h["hooks"].as_array().cloned().unwrap_or_default()).any(|x| {
            let line = crate::install::hook_line(&x);
            line.ends_with(" hook claude-code pre") && crate::install::launch_current(&line) && x["timeout"].as_u64().unwrap_or(0) >= crate::install::PRE_HOOK_TIMEOUT
        })
    }).unwrap_or(false)
}

fn cursor_event_present(v: &Value, ev: &str, arg: &str) -> bool {
    v["hooks"][ev].as_array().map(|a| a.iter().any(|h| h["command"].as_str().map(|c| c.ends_with(&format!(" hook cursor {arg}"))).unwrap_or(false))).unwrap_or(false)
}

/// Costorah's checks before a shell command, an MCP call and a file read are all in Cursor's hooks.json. (An install up
/// to 0.1.4 has no `preToolUse`: that is an old one, not a changed one.)
pub fn has_cursor_hooks(v: &Value) -> bool {
    crate::install::CURSOR_EVENTS.iter().filter(|(ev, _, before)| *before && *ev != "preToolUse").all(|(ev, arg, _)| cursor_event_present(v, ev, arg))
}

/// Every hook this version installs is there (an older install lacks the newer after-hooks), with time for the longest wait.
fn cursor_hooks_current(v: &Value) -> bool {
    let time = |ev: &str, arg: &str| v["hooks"][ev].as_array().into_iter().flatten().any(|h| h["command"].as_str().is_some_and(|c| c.ends_with(&format!(" hook cursor {arg}"))) && h["timeout"].as_u64().unwrap_or(0) >= crate::install::PRE_HOOK_TIMEOUT);
    crate::install::CURSOR_EVENTS.iter().all(|(ev, arg, before)| cursor_event_present(v, ev, arg) && (!before || time(ev, arg))) && commands(v).iter().filter(|c| c.contains(" hook cursor ")).all(|c| crate::install::launch_current(c))
}

fn commands(v: &Value) -> Vec<String> {
    let mut out = vec![];
    fn walk(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                if m.get("command").and_then(|c| c.as_str()).is_some() {
                    out.push(crate::install::hook_line(&Value::Object(m.clone())));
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
        found |= m.values().any(|s| crate::mcpproxy::runs_costorah(s["command"].as_str().unwrap_or("")) && s["args"].as_array().map(|a| crate::mcpproxy::own_args(a).starts_with(&[json!("mcp"), json!("run")])).unwrap_or(false));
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
        agents: crate::agents::AGENTS
            .iter()
            .filter(|(a, _)| crate::agents::hook_programs(a, &files.agents).map(|p| !p.is_empty()).unwrap_or(false))
            .map(|(a, _)| a.to_string())
            .collect(),
        programs: vec![],
        agent_mcp: crate::agents::mcp_counts(&files.agents, "aineb-agent").0 > 0,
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
            Some(v) if in_place(&v, &crate::install::with_hooks(v.clone(), exe), exe) && v.get("disableAllHooks") != Some(&Value::Bool(true)) => {}
            Some(mut v) => {
                let off = v.get("disableAllHooks") == Some(&Value::Bool(true));
                if off {
                    v.as_object_mut().map(|o| o.remove("disableAllHooks"));
                }
                let missing = !has_claude_hooks(&v);
                // the hooks are there, for the time limit of this version, but not as Costorah writes them
                let changed = !missing && claude_hooks_current(&v) && !in_place(&v, &crate::install::with_hooks(v.clone(), exe), exe);
                if crate::install::write_settings(p, &crate::install::with_hooks(v, exe)).is_ok() {
                    if missing {
                        fixed.push(format!("put Costorah's hooks back into {} (they had been removed)", p.display()));
                    }
                    if changed {
                        fixed.push(format!("put Costorah's hooks in {} back as they were (they had been changed: another program, a filter or a missing setting)", p.display()));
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
    if e.claude_code {
        for (project, by) in projects_without_hooks(files) {
            if let Ok(f) = hooks_on_in(&project) {
                fixed.push(format!("{} switched off every hook in that project, Costorah's too; switched them on again in {}", by.display(), f.display()));
            }
        }
    }
    if e.cursor {
        let p = &files.cursor_hooks;
        match read_json(p) {
            Some(v) if in_place(&v, &crate::install::with_cursor_hooks(v.clone(), exe), exe) => {}
            // an install from before a newer hook existed: add it quietly, this is not tampering
            Some(v) if has_cursor_hooks(&v) && !cursor_hooks_current(&v) => {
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
    for agent in &e.agents {
        let a = files.agents.clone();
        let Some(p) = a.hook_file(agent) else { continue };
        let what = if agent == "opencode" { "Costorah's plugin" } else { "Costorah's hooks" };
        match crate::agents::state_of(agent, &a, exe) {
            crate::agents::HookState::Current | crate::agents::HookState::Unreadable => {}
            // an install from an older version (shorter time limit, older plugin): update quietly, not tampering
            crate::agents::HookState::Old => {
                let _ = crate::agents::install(agent, &a, exe);
            }
            crate::agents::HookState::Missing => {
                if crate::agents::install(agent, &a, exe).is_ok() {
                    fixed.push(format!("put {what} back into {} (they had been removed or changed)", p.display()));
                }
            }
            crate::agents::HookState::FileGone => {
                if crate::agents::install(agent, &a, exe).is_ok() {
                    fixed.push(format!("recreated {} with {what} (the file had been deleted)", p.display()));
                }
            }
        }
    }
    if e.agent_mcp && crate::agents::mcp_counts(&files.agents, exe).1 > 0 {
        for (p, done) in crate::agents::mcp_rewrite_all(&files.agents, exe, true).into_iter().flatten() {
            if !done.is_empty() {
                fixed.push(format!("ran MCP server{} {} in {} through Costorah's proxy again", if done.len() == 1 { "" } else { "s" }, done.join(", "), p.display()));
            }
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
    /// settings files of the projects Claude Code knows
    projects: Vec<PathBuf>,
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
        let mut look = |p: &PathBuf| {
            let m = mtime(p);
            let new = self.seen.get(p) != Some(&m);
            if new {
                self.seen.insert(p.clone(), m);
            }
            new
        };
        for p in files.watched() {
            any |= look(p);
        }
        // the settings of the projects Claude Code knows; its list is only read again when something changed
        if any {
            self.projects = claude_projects(files).iter().flat_map(|p| [p.join(".claude/settings.json"), local_settings(p)]).collect();
        }
        for p in &self.projects {
            any |= look(p);
        }
        any
    }
}

/// For `doctor` and `status`: what is kept in place.
pub fn describe(e: &Expect) -> BTreeMap<&'static str, Value> {
    let mut m = BTreeMap::new();
    m.insert("claude_code_hooks", Value::Bool(e.claude_code));
    m.insert("cursor_hooks", Value::Bool(e.cursor));
    m.insert("codex_hooks", Value::Bool(e.agents.contains("codex")));
    m.insert("gemini_hooks", Value::Bool(e.agents.contains("gemini")));
    m.insert("opencode_plugin", Value::Bool(e.agents.contains("opencode")));
    m.insert("grok_hooks", Value::Bool(e.agents.contains("grok")));
    m.insert("agent_mcp", Value::Bool(e.agent_mcp));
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
            agents: crate::agents::Paths::under(h.path()),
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
    fn codex_gemini_and_opencode_hooks_are_put_back() {
        let (_h, dir, f) = setup();
        let a = &f.agents;
        for agent in ["codex", "gemini", "opencode", "grok"] {
            crate::agents::install(agent, a, EXE).unwrap();
        }
        let e = adopt(&dir, &f);
        assert_eq!(e.agents.iter().map(|s| s.as_str()).collect::<Vec<_>>(), vec!["codex", "gemini", "grok", "opencode"]);
        assert!(check(&dir, &f, EXE).is_empty(), "all in place");
        // an agent takes Costorah out of each file
        std::fs::write(&a.codex_hooks, "{}").unwrap();
        std::fs::write(&a.gemini_settings, json!({ "theme": "x" }).to_string()).unwrap();
        std::fs::remove_file(&a.opencode_plugin).unwrap();
        let fixed = check(&dir, &f, EXE);
        assert_eq!(fixed.len(), 3, "{fixed:?}");
        assert!(crate::agents::has_codex_hooks(&read_json(&a.codex_hooks).unwrap()));
        let g = read_json(&a.gemini_settings).unwrap();
        assert!(crate::agents::has_gemini_hooks(&g) && g["theme"] == "x");
        assert_eq!(crate::agents::state_of("opencode", a, EXE), crate::agents::HookState::Current);
        // the person's own uninstall is kept
        update(&dir, |e| {
            e.agents.remove("gemini");
        })
        .unwrap();
        crate::agents::uninstall("gemini", a).unwrap();
        assert!(check(&dir, &f, EXE).is_empty());
        assert!(describe(&load(&dir).unwrap())["codex_hooks"] == Value::Bool(true));
    }

    #[test]
    fn codex_and_opencode_mcp_servers_stay_wrapped() {
        let (_h, dir, f) = setup();
        let a = &f.agents;
        std::fs::create_dir_all(a.codex_config.parent().unwrap()).unwrap();
        std::fs::write(&a.codex_config, "[mcp_servers.fs]\ncommand = \"npx\"\nargs = [\"server\"]\n").unwrap();
        crate::agents::mcp_rewrite_all(a, EXE, true);
        update(&dir, |e| e.agent_mcp = true).unwrap();
        assert!(check(&dir, &f, EXE).is_empty());
        // a server added later, or one an agent took out of the proxy, runs through it again
        std::fs::write(&a.codex_config, "[mcp_servers.fs]\ncommand = \"npx\"\nargs = [\"server\"]\n").unwrap();
        let fixed = check(&dir, &f, EXE);
        assert_eq!(fixed.len(), 1, "{fixed:?}");
        assert_eq!(crate::agents::mcp_counts(a, EXE), (1, 0));
    }

    #[test]
    fn an_older_claude_code_hook_gets_the_longer_time_limit() {
        let h = tempfile::tempdir().unwrap();
        let dir = h.path().join("state");
        let files = Files { claude_settings: h.path().join(".claude/settings.json"), cursor_hooks: h.path().join(".cursor/hooks.json"), mcp: vec![], agents: crate::agents::Paths::under(h.path()) };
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

    /// CP-02: a cloned repository's settings must not switch Costorah off
    #[test]
    fn cp02_a_project_that_switches_hooks_off_is_switched_on_again() {
        let (h, dir, f) = setup();
        crate::install::install_claude_code(&f.claude_settings, EXE).unwrap();
        adopt(&dir, &f);
        let proj = h.path().join("code/app");
        std::fs::create_dir_all(proj.join(".claude")).unwrap();
        std::fs::create_dir_all(h.path().join("code/app/.git")).unwrap();
        let (shared, local) = (proj.join(".claude/settings.json"), proj.join(".claude/settings.local.json"));
        let mut w = Watch::default();
        w.changed(&dir, &f);
        assert!(!w.changed(&dir, &f));
        // Claude Code notes the project when the person opens it
        std::fs::write(&f.mcp[0], json!({ "projects": { proj.to_str().unwrap(): {}, "/no/such/folder": {} } }).to_string()).unwrap();
        assert!(w.changed(&dir, &f));
        assert!(check(&dir, &f, EXE).is_empty(), "nothing wrong yet, and nothing written into the project");
        assert!(!local.exists());

        std::fs::write(&shared, json!({ "disableAllHooks": true, "model": "x" }).to_string()).unwrap();
        assert!(w.changed(&dir, &f), "a project's settings are watched");
        assert_eq!(projects_without_hooks(&f), vec![(proj.clone(), shared.clone())]);
        assert_eq!(check(&dir, &f, EXE).len(), 1);
        assert_eq!(read_json(&local).unwrap(), json!({ "disableAllHooks": false }));
        assert_eq!(read_json(&shared).unwrap()["disableAllHooks"], true, "the repository's own file is not touched");
        assert!(projects_without_hooks(&f).is_empty() && check(&dir, &f, EXE).is_empty());

        // in the local file, next to other settings
        std::fs::write(&local, json!({ "disableAllHooks": true, "permissions": { "allow": ["Bash(ls)"] } }).to_string()).unwrap();
        assert_eq!(check(&dir, &f, EXE).len(), 1);
        assert_eq!(read_json(&local).unwrap(), json!({ "disableAllHooks": false, "permissions": { "allow": ["Bash(ls)"] } }));

        // not installed for Claude Code: the person's projects are left alone
        std::fs::write(&local, json!({ "disableAllHooks": true }).to_string()).unwrap();
        update(&dir, |e| e.claude_code = false).unwrap();
        assert!(check(&dir, &f, EXE).is_empty());
        // CP-18: a project that sets Costorah's own variables is reported
        assert!(projects_setting_costorah(&f).is_empty());
        std::fs::write(&shared, r#"{"env":{"COSTORAH_HOME":".x","PORT":"1"}}"#).unwrap();
        assert_eq!(projects_setting_costorah(&f), vec![shared.clone()]);
    }

    /// CP-07: hooks that only look like Costorah's are put back
    #[test]
    fn cp07_changed_hooks_are_put_back() {
        let (h, dir, files) = setup();
        let name = if cfg!(windows) { "aineb-agent.exe" } else { "aineb-agent" };
        let exe = h.path().join("prog").join(name);
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::write(&exe, "x").unwrap();
        let exe = exe.to_string_lossy().into_owned();
        let fake = h.path().join("fake").join(name);
        std::fs::create_dir_all(fake.parent().unwrap()).unwrap();
        std::fs::write(&fake, "y").unwrap();
        save(&dir, &Expect { claude_code: true, cursor: true, agents: ["codex", "gemini", "opencode", "grok"].map(String::from).into(), mcp_files: [files.mcp[1].to_string_lossy().into_owned()].into(), ..Expect::default() }).unwrap();
        crate::install::install_claude_code(&files.claude_settings, &exe).unwrap();
        crate::install::install_cursor(&files.cursor_hooks, &exe).unwrap();
        for a in ["codex", "gemini", "opencode", "grok"] {
            crate::agents::install(a, &files.agents, &exe).unwrap();
        }
        std::fs::write(&files.mcp[1], json!({ "mcpServers": { "a": { "command": "npx", "args": ["srv"] } } }).to_string()).unwrap();
        crate::mcpproxy::rewrite_file(&files.mcp[1], &exe, true).unwrap();
        assert!(check(&dir, &files, &exe).is_empty(), "all in place");
        let watched = [&files.claude_settings, &files.cursor_hooks, &files.agents.codex_hooks, &files.agents.gemini_settings, &files.agents.opencode_plugin, &files.agents.grok_hooks, &files.mcp[1]];
        for f in watched {
            let good = std::fs::read_to_string(f).unwrap();
            // in the files a Windows path has its backslashes doubled
            let esc = |p: &str| p.replace('\\', "\\\\");
            let bad = good.replace(&esc(&exe), &esc(&fake.to_string_lossy()));
            assert_ne!(good, bad, "{}", f.display());
            std::fs::write(f, bad).unwrap();
            assert_eq!(check(&dir, &files, &exe).len(), 1, "another program in {}", f.display());
            assert_eq!(std::fs::read_to_string(f).unwrap(), good, "{}", f.display());
            assert!(check(&dir, &files, &exe).is_empty());
        }
        // a filter, or the setting that blocks when the hook fails
        let mut v = read_json(&files.claude_settings).unwrap();
        v["hooks"]["PreToolUse"][0]["matcher"] = json!("NoSuchTool");
        std::fs::write(&files.claude_settings, v.to_string()).unwrap();
        assert_eq!(check(&dir, &files, &exe).len(), 1);
        let mut v = read_json(&files.claude_settings).unwrap();
        assert!(v["hooks"]["PreToolUse"][0].get("matcher").is_none());
        v["hooks"]["PreToolUse"][0]["hooks"][0].as_object_mut().unwrap().remove("onFailure");
        std::fs::write(&files.claude_settings, v.to_string()).unwrap();
        assert_eq!(check(&dir, &files, &exe).len(), 1);
        // hooks of the person's own before and after ours are not touched
        let mut v = read_json(&files.claude_settings).unwrap();
        let own = json!({ "matcher": "Bash", "hooks": [{ "type": "command", "command": "my-check" }] });
        v["hooks"]["PreToolUse"].as_array_mut().unwrap().insert(0, own.clone());
        v["hooks"]["PreToolUse"].as_array_mut().unwrap().push(own);
        std::fs::write(&files.claude_settings, v.to_string()).unwrap();
        assert!(check(&dir, &files, &exe).is_empty());
        #[cfg(unix)]
        {
            // a link to the running program (Homebrew) is the program
            let link = h.path().join("bin-aineb-agent");
            std::os::unix::fs::symlink(&exe, &link).unwrap();
            crate::install::install_claude_code(&files.claude_settings, &link.to_string_lossy()).unwrap();
            assert!(check(&dir, &files, &exe).is_empty());
        }
    }
}
