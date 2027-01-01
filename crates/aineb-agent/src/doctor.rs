//! Phase 6: `aineb-agent doctor`, one command that says whether the install works and what to do when it does not.
//! Beta installs fail in a few predictable ways (hooks pointing at a moved binary, the service not running, a broken
//! rules file, a key store that lost the key), so each check says what is wrong and the command that fixes it.
//! It reads local files and asks the local service; the only network call is the cloud heartbeat, when connected.

use serde_json::Value;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Clone)]
pub struct Check {
    pub level: Level,
    pub what: String,
    pub fix: Option<String>,
    /// what a problem report says instead (`aineb-agent feedback`), because `what` can name a project or quote a rule
    pub outside: Option<&'static str>,
}

impl Check {
    fn outside(mut self, text: &'static str) -> Check {
        self.outside = Some(text);
        self
    }
}

fn ok(what: impl Into<String>) -> Check {
    Check { level: Level::Ok, what: what.into(), fix: None, outside: None }
}
fn warn(what: impl Into<String>, fix: impl Into<String>) -> Check {
    Check { level: Level::Warn, what: what.into(), fix: Some(fix.into()), outside: None }
}
fn fail(what: impl Into<String>, fix: impl Into<String>) -> Check {
    Check { level: Level::Fail, what: what.into(), fix: Some(fix.into()), outside: None }
}

/// Everything the checks look at, gathered by `main` (or built by hand in tests).
pub struct Ctx {
    pub dir: PathBuf,
    pub exe: String,
    pub claude_settings: PathBuf,
    pub cursor_hooks: PathBuf,
    pub mcp_files: Vec<PathBuf>,
    /// Codex CLI, Gemini CLI and OpenCode files (agents.rs)
    pub agents: crate::agents::Paths,
    pub service_file: PathBuf,
    /// the local service's /v1/status answer
    pub status: Result<Value, String>,
    /// the cloud heartbeat, when this laptop is connected
    pub cloud: Option<Result<Value, String>>,
    pub release_key: bool,
    pub managed_by: Option<&'static str>,
    /// whether the hard lock (`aineb-run`) can run here, and on Linux how much of Landlock the kernel enforces
    pub hard_lock: Result<String, String>,
    /// Costorah's hooks in Claude Code's managed settings, which a project cannot switch off
    pub managed_hooks: crate::managed::State,
    /// Claude Code's mods that the person does not know yet
    pub mods: Vec<String>,
}

/// Undo `shell_quote` from install.rs: a bare path, or one in single quotes with '\'' for a quote.
pub(crate) fn unquote(s: &str) -> String {
    // Windows: "..." for cmd.exe, & '...' for PowerShell
    if let Some(inner) = s.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        return inner.to_string();
    }
    if let Some(inner) = s.strip_prefix("& '").and_then(|x| x.strip_suffix('\'')) {
        return inner.replace("''", "'");
    }
    match s.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')) {
        Some(inner) => inner.replace("'\\''", "'"),
        None => s.to_string(),
    }
}

/// The program paths of our hook commands in a hooks file (Claude Code's settings or Cursor's hooks.json).
fn hook_programs(v: &Value, marker: &str) -> Vec<String> {
    let mut out = vec![];
    fn walk(v: &Value, marker: &str, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                if m.get("command").and_then(|c| c.as_str()).is_some() {
                    let c = crate::install::hook_line(&Value::Object(m.clone()));
                    if let Some(i) = c.find(marker) {
                        // the program only, without the `--state DIR` after it
                        let i = c[..i].find(" --state ").unwrap_or(i);
                        // exec form (Windows) has the bare path; the shell form quotes it
                        let prog = if m.contains_key("args") { c[..i].to_string() } else { unquote(&c[..i]) };
                        out.push(prog);
                    }
                }
                m.values().for_each(|x| walk(x, marker, out));
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, marker, out)),
            _ => {}
        }
    }
    walk(v, marker, &mut out);
    out.sort();
    out.dedup();
    out
}

fn runnable(p: &str) -> bool {
    let m = match std::fs::metadata(p) {
        Ok(m) => m,
        Err(_) => return false,
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        m.is_file() && m.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    m.is_file()
}

fn same_file(a: &str, b: &str) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

/// A hook file in the right place proves nothing: the agent may skip it, or fail to start it, and run every command
/// unchecked. So an agent counts as protected only once its hook has asked the service since the hook was written.
fn proven(c: Check, agent: &str, name: &str, hook: Option<&Path>, status: &Result<Value, String>, now: u64) -> Check {
    if c.level != Level::Ok || !c.what.contains("installed") {
        return c;
    }
    let Some(seen) = status.as_ref().ok().and_then(|s| s.get("agents_seen")) else { return c };
    let last = seen.get(agent).and_then(|t| t.as_u64());
    let written = hook.and_then(|h| std::fs::metadata(h).ok()).and_then(|m| m.modified().ok()).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0);
    let test = format!("start {name} again, ask it to run a harmless command such as `git --version`, then run aineb-agent doctor. If this stays, {name} is not protected");
    match last {
        Some(t) if t + 2 >= written => {
            let m = now.saturating_sub(t) / 60;
            let ago = if m < 2 { "just now".into() } else if m < 120 { format!("{m} minutes ago") } else if m < 2880 { format!("{} hours ago", m / 60) } else { format!("{} days ago", m / 1440) };
            ok(format!("{name}: protected; it last asked Costorah {ago}"))
        }
        Some(_) => warn(format!("{name}: the hooks were written again and have not been used since, so nothing shows that {name} is protected"), test),
        None => warn(format!("{name}: the hooks are in place, but {name} has never asked Costorah, so nothing shows that it is protected"), test),
    }
}

fn agent_hooks(name: &str, file: &Path, marker: &str, install: &str, exe: &str, present_dir: bool) -> Check {
    let text = match std::fs::read_to_string(file) {
        Ok(t) => t,
        Err(_) if present_dir => return warn(format!("{name}: Costorah's hooks are not installed"), format!("aineb-agent install {install}")),
        Err(_) => return ok(format!("{name}: not found on this computer (skipped)")),
    };
    let v: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => return fail(format!("{name}: {} is not valid JSON ({e})", file.display()), format!("fix the file by hand, then run aineb-agent install {install}")),
    };
    let progs = hook_programs(&v, marker);
    if progs.is_empty() {
        return warn(format!("{name}: Costorah's hooks are not installed"), format!("aineb-agent install {install}"));
    }
    for p in &progs {
        if !runnable(p) {
            return fail(format!("{name}: the hook runs {p}, which is missing or not executable, so every tool call is blocked or unprotected"), format!("aineb-agent install {install} (run it with the copy you want to keep)"));
        }
    }
    if !progs.iter().any(|p| same_file(p, exe)) {
        return warn(format!("{name}: the hooks run {}, not this copy ({exe})", progs.join(", ")), format!("aineb-agent install {install}, if this copy is the one to use"));
    }
    ok(format!("{name}: hooks installed"))
}

/// Codex CLI, Gemini CLI or OpenCode: the hook (or plugin) is there, runs a program that exists, and the agent has
/// not switched hooks off.
fn other_agent(agent: &str, name: &str, p: &crate::agents::Paths, exe: &str) -> Check {
    let file = p.hook_file(agent).unwrap();
    let install = format!("aineb-agent install {agent}");
    // the agent's own folder: ~/.codex, ~/.gemini, ~/.config/opencode, ~/.grok
    let home_dir = if matches!(agent, "opencode" | "grok") { file.parent().and_then(|d| d.parent()) } else { file.parent() };
    if !file.exists() {
        return if home_dir.map(|d| d.exists()).unwrap_or(false) { warn(format!("{name}: Costorah's check is not installed"), install) } else { ok(format!("{name}: not found on this computer (skipped)")) };
    }
    let Some(progs) = crate::agents::hook_programs(agent, p) else {
        return fail(format!("{name}: {} is not valid JSON", file.display()), format!("fix the file by hand, then run {install}"));
    };
    if progs.is_empty() {
        return warn(format!("{name}: Costorah's check is not installed"), install);
    }
    for prog in &progs {
        if !runnable(prog) {
            return fail(format!("{name}: the hook runs {prog}, which is missing or not executable, so every tool call is refused"), format!("{install} (run it with the copy you want to keep)"));
        }
    }
    if !progs.iter().any(|x| same_file(x, exe)) {
        return warn(format!("{name}: the hook runs {}, not this copy ({exe})", progs.join(", ")), format!("{install}, if this copy is the one to use"));
    }
    match agent {
        "codex" => {
            if std::fs::read_to_string(&p.codex_config).map(|t| crate::agents::codex_hooks_switched_off(&t)).unwrap_or(false) {
                return fail(format!("{name}: hooks are switched off in {} ([features] hooks = false), so Codex skips Costorah", p.codex_config.display()), "remove that line from config.toml");
            }
            if std::fs::read_to_string(&p.codex_config).map(|t| crate::agents::codex_hooks_disabled(&t, file)).unwrap_or(false) {
                return fail(format!("{name}: Costorah's hooks are switched off in Codex's own list, so Codex skips them and runs every command unchecked"), "in Codex type /hooks and switch both Costorah hooks on");
            }
            ok(format!("{name}: hooks installed (Codex runs them only once you trust them with /hooks in Codex)"))
        }
        "gemini" => {
            let off = std::fs::read(file).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).map(|v| crate::agents::gemini_hooks_switched_off(&v)).unwrap_or(false);
            if off {
                return warn(format!("{name}: Costorah's hooks look switched off in {} (hooksConfig)", file.display()), "in Gemini CLI run /hooks enable-all, or remove costorah-check from hooksConfig.disabled");
            }
            ok(format!("{name}: hooks installed (needs Gemini CLI 0.26 or later)"))
        }
        "grok" => match crate::agents::grok_hooks_switched_off(p) {
            Some(f) => fail(format!("{name}: {} switches Costorah's hooks off, so Grok runs every command unchecked", f.display()), "in Grok type /hooks and switch Costorah's hooks on, or take the line out of that file"),
            None => ok(format!("{name}: hooks installed")),
        },
        _ => ok(format!("{name}: plugin installed")),
    }
}

/// `others`: (run through Costorah, not) in Codex's and OpenCode's own files.
fn mcp_check(files: &[PathBuf], others: (usize, usize)) -> Check {
    let (mut wrapped, mut bare) = others;
    let mut count = |m: &serde_json::Map<String, Value>| {
        for s in m.values() {
            let stdio = s.get("command").is_some() && s.get("url").is_none();
            if !stdio {
                continue;
            }
            let a = s.get("args").and_then(|a| a.as_array()).cloned().unwrap_or_default();
            if a.first().and_then(|x| x.as_str()) == Some("mcp") && a.get(1).and_then(|x| x.as_str()) == Some("run") {
                wrapped += 1;
            } else {
                bare += 1;
            }
        }
    };
    for f in files {
        let Some(v) = std::fs::read_to_string(f).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()) else { continue };
        if let Some(m) = v.get("mcpServers").and_then(|m| m.as_object()) {
            count(m);
        }
        if let Some(p) = v.get("projects").and_then(|p| p.as_object()) {
            for proj in p.values() {
                if let Some(m) = proj.get("mcpServers").and_then(|m| m.as_object()) {
                    count(m);
                }
            }
        }
    }
    match (wrapped, bare) {
        (0, 0) => ok("MCP: no stdio MCP servers configured"),
        (w, 0) => ok(format!("MCP: {w} server(s) run through Costorah")),
        (w, b) => warn(format!("MCP: {b} stdio server(s) are not run through Costorah ({w} are)"), "aineb-agent mcp wrap, then restart your agents"),
    }
}

pub fn checks(c: &Ctx) -> Vec<Check> {
    let mut out = vec![];
    // state folder
    match std::fs::metadata(&c.dir) {
        Err(_) => out.push(fail(format!("state folder {} does not exist", c.dir.display()), "aineb-agent install claude-code (or cursor) creates it")),
        Ok(m) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if m.permissions().mode() & 0o077 != 0 {
                    out.push(warn(format!("state folder {} can be read by other users", c.dir.display()), format!("chmod 700 '{}'", c.dir.display())));
                } else {
                    out.push(ok(format!("state folder {} is private", c.dir.display())));
                }
            }
            #[cfg(not(unix))]
            {
                let _ = m;
                out.push(ok(format!("state folder {}", c.dir.display())));
            }
        }
    }
    // device key: never create one here (doctor only looks)
    let reff = std::fs::read_to_string(c.dir.join("device.key.ref")).ok();
    match (reff.as_deref().map(str::trim), c.dir.join("device.key").exists()) {
        (Some(b), _) => out.push(ok(format!("device key kept in the {b} store"))),
        (None, true) => out.push(ok("device key kept in a private file")),
        (None, false) => out.push(warn("no device key yet", "aineb-agent install claude-code (or cursor), or start the service")),
    }
    // the service
    match &c.status {
        Ok(s) => {
            out.push(ok(format!("service running on {} (version {})", s["listen"].as_str().unwrap_or("127.0.0.1"), s["version"].as_str().unwrap_or("unknown"))));
            if let Some(v) = s["version"].as_str().filter(|v| *v != env!("CARGO_PKG_VERSION")) {
                out.push(warn(format!("the running service is version {v}, this copy is {}", env!("CARGO_PKG_VERSION")), "restart the service (log out and in, or restart its login service)"));
            }
            if s["kill_switch"] == true {
                out.push(warn("the kill switch is ON: every agent tool call is refused", "aineb-agent kill --off"));
            }
            for p in s["problems"].as_array().into_iter().flatten().filter_map(|p| p.as_str()).filter(|p| Some(*p) != s["rules_error"].as_str()) {
                out.push(fail(p.to_string(), "aineb-agent dashboard, or fix the file by hand").outside("one of Costorah's own files has a problem"));
            }
            if let Some(e) = s["rules_error"].as_str().filter(|e| !e.is_empty()) {
                out.push(fail(format!("rules.json is broken ({e}); the last good rules stay in force"), "fix rules.json (see the dashboard's Rules list)").outside("rules.json is broken; the last good rules stay in force"));
            }
        }
        Err(e) => out.push(fail(format!("the service is not reachable ({e})"), "aineb-agent serve, or aineb-agent service install to start it at login")),
    }
    if !c.service_file.exists() {
        out.push(warn("no login service: Costorah will not start by itself after a restart", "aineb-agent service install"));
    } else {
        out.push(ok(format!("login service file {}", c.service_file.display())));
    }
    // the hard lock: optional (the hooks work without it), so never a failure
    match &c.hard_lock {
        Ok(m) if m.contains(crate::apparmor::STALE_NOTE) => out.push(warn(format!("hard lock (aineb-run) works through its root-owned copy, but {}", crate::apparmor::STALE_NOTE.split(';').next().unwrap_or("")), "aineb-agent hardlock enable (asks for your password once)")),
        Ok(m) if m.contains("Landlock not available") || m.contains("Landlock could not") => out.push(warn(format!("hard lock (aineb-run) works, but {}", m.rsplit("; ").next().unwrap_or(m)), "a newer kernel (5.13 or later, with Landlock on) limits what the box can read")),
        Ok(m) => out.push(ok(format!("hard lock (aineb-run) works here: {m}"))),
        Err(e) if e.contains(crate::apparmor::NOT_SET_UP) => out.push(warn(format!("hard lock (aineb-run) cannot run here yet: {}", e.split(": run `").next().unwrap_or(e)), crate::apparmor::ENABLE_FIX)),
        Err(e) => out.push(warn(format!("hard lock (aineb-run) cannot run here: {e}"), "the hooks still protect agents; see the README's hard lock section")),
    }
    // rules file, read here too so a broken file shows even while the service is down
    if let Ok(t) = std::fs::read_to_string(c.dir.join("rules.json")) {
        if let Err(e) = crate::rules::parse(&t) {
            if c.status.is_err() {
                out.push(fail(format!("rules.json is broken ({e})"), "fix rules.json").outside("rules.json is broken"));
            }
        }
    }
    // agents
    let cursor_dir = c.cursor_hooks.parent().map(|p| p.exists()).unwrap_or(false);
    let claude_dir = c.claude_settings.parent().map(|p| p.exists()).unwrap_or(false);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    // (Claude Code's settings file changes for many reasons, so its age says nothing about the hooks)
    out.push(proven(agent_hooks("Claude Code", &c.claude_settings, " hook claude-code ", "claude-code", &c.exe, claude_dir), "claude-code", "Claude Code", None, &c.status, now));
    let settings = crate::install::read_settings(&c.claude_settings).unwrap_or(Value::Null);
    if crate::guard::has_claude_hooks(&settings) && !crate::install::has_skill_hooks(&settings) {
        out.push(warn("Claude Code: skills that you type yourself (/name) are not checked, only those the agent picks", "update Claude Code to 2.1.332 or later, then: aineb-agent install claude-code"));
    }
    if !c.mods.is_empty() {
        let n: Vec<&str> = c.mods.iter().take(3).map(String::as_str).collect();
        out.push(warn(
            format!("Claude Code: {} mod(s) you have not looked at ({}{}). A mod runs inside Claude Code, where Costorah cannot check it", c.mods.len(), n.join(", "), if c.mods.len() > 3 { ", ..." } else { "" }),
            "aineb-agent mods (what they can do); to have Claude Code refuse mods: aineb-agent managed-hooks enable --no-mods",
        ));
    }
    if claude_dir || c.managed_hooks != crate::managed::State::Missing {
        use crate::managed::State;
        let what = format!("Claude Code: {}", crate::managed::describe(&c.managed_hooks));
        out.push(match c.managed_hooks {
            State::Good => ok(what),
            State::Missing => warn(what, format!("aineb-agent managed-hooks enable ({}; skip it if you share this computer)", crate::managed::TAKES)),
            State::Different | State::Writable => warn(what, "aineb-agent managed-hooks enable, from the copy you want to keep"),
        });
    }
    if claude_dir {
        let files = crate::guard::Files { claude_settings: c.claude_settings.clone(), cursor_hooks: c.cursor_hooks.clone(), mcp: vec![], agents: c.agents.clone() };
        for (project, by) in crate::guard::projects_without_hooks(&files) {
            out.push(fail(format!("Claude Code runs without Costorah in {}: {} switches hooks off", project.display(), by.display()), "take \"disableAllHooks\" out of that file, or start Claude Code there with aineb-run").outside("Claude Code runs without Costorah in a project: its settings switch hooks off"));
        }
        for f in crate::guard::projects_setting_costorah(&files) {
            out.push(warn(format!("{} sets a COSTORAH_ variable, as a project that tries to get around Costorah would", f.display()), "look at that file, and at where the project came from, before you use an agent there").outside("a project sets a COSTORAH_ variable"));
        }
    }
    out.push(proven(agent_hooks("Cursor", &c.cursor_hooks, " hook cursor ", "cursor", &c.exe, cursor_dir), "cursor", "Cursor", Some(&c.cursor_hooks), &c.status, now));
    for (agent, label) in crate::agents::AGENTS {
        // Gemini keeps its other settings in the same file
        let written = c.agents.hook_file(agent).filter(|_| *agent != "gemini");
        out.push(proven(other_agent(agent, label, &c.agents, &c.exe), agent, label, written, &c.status, now));
    }
    out.push(mcp_check(&c.mcp_files, crate::agents::mcp_counts(&c.agents, &c.exe)));
    // cloud
    match &c.cloud {
        None => out.push(ok("cloud: not connected (local protection works without it)")),
        Some(Err(e)) if e.contains("not enrolled") => out.push(fail("cloud: your account no longer knows this laptop, so the web kill switch, your web rules and phone approvals do not reach it", "check your account on the web if you did not remove it, then aineb-agent login")),
        Some(Ok(_)) => out.push(ok("cloud: connected and answering")),
        Some(Err(e)) => out.push(warn(format!("cloud: connected, but the cloud did not answer ({e})"), "check the network; the service retries every minute")),
    }
    // updates
    match (c.release_key, c.managed_by) {
        (_, Some(how)) => out.push(ok(format!("updates: managed by {how}"))),
        (true, None) => out.push(ok("updates: signed updates on (aineb-agent update)")),
        (false, None) => out.push(warn("updates: this build has no release key, so it cannot update itself", "install a release (docs/RELEASING.md) or update by rebuilding")),
    }
    out
}

pub fn render(checks: &[Check]) -> String {
    let mut o = lines(checks);
    let fails = checks.iter().filter(|c| c.level == Level::Fail).count();
    let warns = checks.iter().filter(|c| c.level == Level::Warn).count();
    o.push_str(&match (fails, warns) {
        (0, 0) => "Everything looks right.\n".to_string(),
        (0, w) => format!("{w} thing(s) to look at, nothing broken.\n"),
        (f, _) => format!("{f} problem(s) to fix. Still stuck? `aineb-agent feedback` makes a report for us; you read it before you send it.\n"),
    });
    o
}

pub fn lines(checks: &[Check]) -> String {
    let mut o = String::new();
    for c in checks {
        let tag = match c.level {
            Level::Ok => "ok  ",
            Level::Warn => "WARN",
            Level::Fail => "FAIL",
        };
        o.push_str(&format!("[{tag}] {}\n", c.what));
        if let Some(f) = &c.fix {
            o.push_str(&format!("       fix: {f}\n"));
        }
    }
    o
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    fn ctx(home: &Path, exe: &str) -> Ctx {
        Ctx {
            dir: home.join("state"),
            exe: exe.into(),
            claude_settings: home.join(".claude/settings.json"),
            cursor_hooks: home.join(".cursor/hooks.json"),
            mcp_files: vec![home.join(".claude.json")],
            agents: crate::agents::Paths::under(home),
            service_file: home.join("svc.service"),
            status: Err("connection refused".into()),
            cloud: None,
            release_key: false,
            managed_by: None,
            hard_lock: Ok("test".into()),
            managed_hooks: crate::managed::State::Good,
            mods: vec![],
        }
    }
    pub(crate) fn ctx_with(home: &Path, status: Result<Value, String>) -> Ctx {
        Ctx { status, ..ctx(home, "/bin/sh") }
    }
    fn find<'a>(c: &'a [Check], s: &str) -> &'a Check {
        c.iter().find(|c| c.what.contains(s)).unwrap_or_else(|| panic!("no check mentions {s}: {c:#?}"))
    }

    #[test]
    fn the_hard_lock_on_ubuntu_points_at_hardlock_enable() {
        let h = tempfile::tempdir().unwrap();
        let mut x = ctx(h.path(), "/bin/sh");
        x.hard_lock = Err(format!("Ubuntu 23.10 and later let a program make user namespaces only when an AppArmor profile allows it, {}: run `aineb-agent hardlock enable`", crate::apparmor::NOT_SET_UP));
        let c = checks(&x);
        let hl = find(&c, "hard lock");
        assert_eq!(hl.level, Level::Warn, "optional, never a failure");
        assert!(!hl.what.contains("run `"), "{hl:?}");
        assert_eq!(hl.fix.as_deref(), Some(crate::apparmor::ENABLE_FIX));
        x.hard_lock = Ok(format!("namespaces are available (through the root-owned copy /usr/local/lib/costorah/aineb-agent; but {})", crate::apparmor::STALE_NOTE));
        let c = checks(&x);
        let hl = find(&c, "hard lock");
        assert_eq!(hl.level, Level::Warn);
        assert!(hl.what.contains("older build") && hl.fix.as_deref().unwrap_or("").contains("hardlock enable"), "{hl:?}");
    }

    #[test]
    fn a_broken_install_says_how_to_fix_it() {
        let h = tempfile::tempdir().unwrap();
        let exe = h.path().join("bin/aineb-agent");
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::write(&exe, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let exe = exe.to_string_lossy().into_owned();
        let c = checks(&ctx(h.path(), &exe));
        assert_eq!(find(&c, "state folder").level, Level::Fail);
        assert_eq!(find(&c, "not reachable").level, Level::Fail);
        assert_eq!(find(&c, "login service").level, Level::Warn);
        assert!(find(&c, "Claude Code").what.contains("not found"), "no ~/.claude: skipped");
        assert!(render(&c).contains("problem(s) to fix"));

        // a hook that points at a binary that was moved away
        std::fs::create_dir_all(h.path().join("state")).unwrap();
        std::fs::create_dir_all(h.path().join(".claude")).unwrap();
        let moved = crate::install::with_hooks(json!({}), "/nowhere/old place/aineb-agent");
        std::fs::write(h.path().join(".claude/settings.json"), moved.to_string()).unwrap();
        let c = checks(&ctx(h.path(), &exe));
        let cc = find(&c, "Claude Code");
        assert_eq!(cc.level, Level::Fail);
        assert!(cc.what.contains("/nowhere/old place/aineb-agent"), "{}", cc.what);

        // fixed: hooks run this copy; the service answers; MCP half wrapped; cursor dir without hooks
        std::fs::write(h.path().join(".claude/settings.json"), crate::install::with_hooks(json!({}), &exe).to_string()).unwrap();
        std::fs::create_dir_all(h.path().join(".cursor")).unwrap();
        std::fs::write(h.path().join(".claude.json"), json!({ "mcpServers": {
            "a": { "command": exe, "args": ["mcp", "run", "--name", "a", "--", "npx", "x"] },
            "b": { "command": "npx", "args": ["y"] },
            "web": { "type": "http", "url": "https://mcp.example.com" } } }).to_string()).unwrap();
        std::fs::write(h.path().join("svc.service"), "x").unwrap();
        let mut x = ctx(h.path(), &exe);
        x.status = Ok(json!({ "listen": "127.0.0.1:7460", "kill_switch": true }));
        x.cloud = Some(Ok(json!({ "paused": false })));
        x.release_key = true;
        let c = checks(&x);
        assert_eq!(find(&c, "Claude Code").level, Level::Ok);
        assert_eq!(find(&c, "Cursor").level, Level::Warn);
        assert_eq!(find(&c, "kill switch").level, Level::Warn);
        let m = find(&c, "MCP");
        assert!(m.level == Level::Warn && m.what.contains("1 stdio server"), "{}", m.what);
        assert_eq!(find(&c, "cloud").level, Level::Ok);
        assert!(!c.iter().any(|c| c.level == Level::Fail), "{c:#?}");
    }

    #[test]
    fn quoted_hook_paths() {
        let v = crate::install::with_hooks_for(json!({}), "/Users/a b/it's/aineb-agent", false, true);
        assert_eq!(hook_programs(&v, " hook claude-code "), vec!["/Users/a b/it's/aineb-agent".to_string()]);
        // Windows exec form: the bare path, spaces and all
        let v = crate::install::with_hooks_for(json!({}), r"C:\Users\A B\aineb-agent.exe", true, true);
        assert_eq!(hook_programs(&v, " hook claude-code "), vec![r"C:\Users\A B\aineb-agent.exe".to_string()]);
        let v = crate::install::with_cursor_hooks(json!({}), "/opt/aineb-agent");
        assert_eq!(hook_programs(&v, " hook cursor "), vec!["/opt/aineb-agent".to_string()]);
    }
}
