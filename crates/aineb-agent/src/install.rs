//! Register / remove the hooks in Claude Code's user settings (~/.claude/settings.json), and write a login
//! service so the agent starts with the session (launchd on macOS, a systemd user unit on Linux).
//!
//! The settings file is merged, never replaced: other keys and other hooks are kept, a backup is written first, and
//! running install twice leaves one copy of our hooks.

use crate::state;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};


pub fn claude_settings_path() -> PathBuf {
    state::home().join(".claude/settings.json")
}

pub(crate) fn shell_quote(s: &str) -> String {
    if s.chars().all(|c| c.is_ascii_alphanumeric() || "/._-+".contains(c)) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// The start of a shell command that runs Costorah for an AI agent: the program and, when the state folder was moved,
/// where it is. The environment cannot say that, because a project's settings can change it.
pub(crate) fn launch(exe: &str) -> String {
    let mut c = shell_quote(exe);
    if let Some(d) = state::moved() {
        c.push_str(&format!(" --state {}", shell_quote(&d)));
    }
    c
}

/// What starts a hook command on Windows. Each agent uses another shell, and Unix quotes work in none of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HookShell {
    /// Codex: `cmd.exe /C "<command>"`
    Cmd,
    /// Gemini CLI: `powershell.exe -Command <command>`
    PowerShell,
}

/// `launch` for an agent that starts its hooks with `shell` on Windows. (Cursor puts PowerShell's `&` in front of a
/// quoted program by itself, so `launch` is right there.)
pub(crate) fn launch_in(exe: &str, shell: HookShell) -> String {
    if !cfg!(windows) {
        return launch(exe);
    }
    launch_windows(exe, state::moved().as_deref(), shell)
}

pub(crate) fn launch_windows(exe: &str, moved: Option<&str>, shell: HookShell) -> String {
    // the same characters are plain in cmd.exe and PowerShell; anything else is quoted
    let plain = |s: &str| s.chars().all(|c| c.is_ascii_alphanumeric() || r"\/:._-".contains(c));
    let quote = |s: &str| match shell {
        _ if plain(s) => s.to_string(),
        HookShell::Cmd => format!("\"{s}\""),
        HookShell::PowerShell => format!("'{}'", s.replace('\'', "''")),
    };
    let mut c = quote(exe);
    if shell == HookShell::PowerShell && c.starts_with('\'') {
        c.insert_str(0, "& ");
    }
    if let Some(d) = moved {
        c.push_str(&format!(" --state {}", quote(d)));
    }
    c
}

/// The same as separate arguments, to go before the subcommand.
pub(crate) fn launch_args() -> Vec<String> {
    state::moved().map(|d| vec!["--state".to_string(), d]).unwrap_or_default()
}

/// Does this hook command name the state folder this version would write?
pub(crate) fn launch_current(line: &str) -> bool {
    match state::moved() {
        Some(d) => [shell_quote(&d), d.clone(), format!("\"{d}\""), format!("'{}'", d.replace('\'', "''"))].iter().any(|q| line.contains(&format!(" --state {q} hook "))),
        None => !line.contains(" --state "),
    }
}

/// The longest a question may wait for the person (phone or local dashboard), in seconds.
pub const MAX_WAIT_SECS: u64 = 120;
/// Claude Code's time limit for the PreToolUse hook: the longest wait plus room for the round trips. A hook that
/// is cut off blocks the call (`onFailure: block`), so it must outlast the wait.
pub const PRE_HOOK_TIMEOUT: u64 = MAX_WAIT_SECS + 30;

/// A hook entry as one line: `command`, then `args` when the entry is in exec form (`"command": program,
/// "args": [...]`, which Costorah writes on Windows so no shell has to parse the program's path).
pub fn hook_line(x: &Value) -> String {
    let mut c = x["command"].as_str().unwrap_or("").to_string();
    if let Some(a) = x.get("args").and_then(|a| a.as_array()) {
        for w in a {
            c.push(' ');
            c.push_str(w.as_str().unwrap_or(""));
        }
    }
    c
}

fn ours(h: &Value) -> bool {
    h.get("hooks").and_then(|v| v.as_array()).map(|a| a.iter().any(|x| {
        let c = hook_line(x);
        c.ends_with(" hook claude-code pre") || c.ends_with(" hook claude-code post") || c.ends_with(" hook claude-code typed")
    })).unwrap_or(false)
}

/// One Claude Code hook entry. Windows: exec form (no shell, so a path with spaces needs no quoting for Git Bash or
/// PowerShell, whichever Claude Code would pick). Elsewhere: the shell form, as before.
fn claude_hook(exe: &str, ev: &str, windows: bool) -> Value {
    if windows {
        json!({ "type": "command", "command": exe, "args": launch_args().into_iter().chain(["hook", "claude-code", ev].map(String::from)).collect::<Vec<_>>() })
    } else {
        json!({ "type": "command", "command": format!("{} hook claude-code {ev}", launch(exe)) })
    }
}

fn strip(settings: &mut Value) {
    if let Some(hooks) = settings.get_mut("hooks").and_then(|v| v.as_object_mut()) {
        for ev in ["PreToolUse", "PostToolUse", "PostToolUseFailure", SKILL_EVENTS[0], SKILL_EVENTS[1]] {
            if let Some(arr) = hooks.get_mut(ev).and_then(|v| v.as_array_mut()) {
                arr.retain(|h| !ours(h));
            }
        }
        hooks.retain(|_, v| !v.as_array().map(|a| a.is_empty()).unwrap_or(false));
    }
    if settings.get("hooks").and_then(|v| v.as_object()).map(|o| o.is_empty()).unwrap_or(false) {
        settings.as_object_mut().unwrap().remove("hooks");
    }
}

/// Return the settings with our hooks added (pure, for tests).
pub fn with_hooks(settings: Value, exe: &str) -> Value {
    let skills = has_skill_hooks(&settings) || claude_knows_skill_events();
    with_hooks_for(settings, exe, cfg!(windows), skills)
}

/// A skill that the person types, and a command that a skill runs while it loads: `PreToolUse` sees neither
/// (https://code.claude.com/docs/en/hooks). An older Claude Code complains about an event it does not know.
pub const SKILL_EVENTS: [&str; 2] = ["UserPromptExpansion", "PreSkillShellCommand"];
const SKILL_EVENTS_SINCE: [u32; 3] = [2, 1, 332];

pub fn has_skill_hooks(settings: &Value) -> bool {
    SKILL_EVENTS.iter().any(|ev| settings["hooks"][*ev].as_array().is_some_and(|a| a.iter().any(ours)))
}

/// `2.1.358 (Claude Code)`
pub fn version_of(line: &str) -> Option<[u32; 3]> {
    let mut n = line.split_whitespace().next()?.split(['.', '-']).map(|x| x.parse().ok());
    Some([n.next()??, n.next()??, n.next()??])
}

/// Asks the installed Claude Code for its version, now and then: it updates itself.
fn claude_knows_skill_events() -> bool {
    static KNOWN: std::sync::Mutex<(u64, bool)> = std::sync::Mutex::new((0, false));
    if cfg!(test) {
        return false;
    }
    let mut k = KNOWN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = crate::service::now();
    if k.0 + if k.1 { 86400 } else { 3600 } > now {
        return k.1;
    }
    *k = (now, claude_program().and_then(|p| said_version(&p)).is_some_and(|v| v >= SKILL_EVENTS_SINCE));
    k.1
}

fn claude_program() -> Option<PathBuf> {
    program("claude")
}

/// The service often has a shorter PATH than the person's terminal, so the usual places are looked at as well.
pub fn program(name: &str) -> Option<PathBuf> {
    let home = state::home();
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    dirs.extend([home.join(".local/bin"), home.join(".claude/local"), home.join(".npm-global/bin"), home.join(".bun/bin"), home.join(".local/share/pnpm"), home.join("Library/pnpm"), "/opt/homebrew/bin".into(), "/usr/local/bin".into()]);
    dirs.extend(std::env::var_os("APPDATA").map(|a| PathBuf::from(a).join("npm")));
    dirs.extend(std::env::var_os("LOCALAPPDATA").map(|a| PathBuf::from(a).join("pnpm")));
    let names: Vec<String> = if cfg!(windows) { vec![format!("{name}.exe"), format!("{name}.cmd")] } else { vec![name.into()] };
    dirs.iter().filter(|d| d.is_absolute()).flat_map(|d| names.iter().map(move |n| d.join(n))).find(|p| p.is_file())
}

fn said_version(p: &Path) -> Option<[u32; 3]> {
    let mut c = std::process::Command::new(p);
    c.arg("--version").stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null());
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut c, 0x0800_0000); // no console window
    let mut c = c.spawn().ok()?;
    let end = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while c.try_wait().ok()?.is_none() {
        if std::time::Instant::now() > end {
            let _ = c.kill();
            let _ = c.wait();
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let mut t = String::new();
    std::io::Read::read_to_string(&mut std::io::Read::take(c.stdout.take()?, 500), &mut t).ok()?;
    version_of(&t)
}

pub fn with_hooks_for(mut settings: Value, exe: &str, windows: bool, skills: bool) -> Value {
    if !settings.is_object() {
        settings = json!({});
    }
    strip(&mut settings);
    let mut pre = claude_hook(exe, "pre", windows);
    pre["timeout"] = json!(PRE_HOOK_TIMEOUT);
    pre["onFailure"] = json!("block");
    let mut post = claude_hook(exe, "post", windows);
    post["timeout"] = json!(30);
    let obj = settings.as_object_mut().unwrap();
    let hooks = obj.entry("hooks").or_insert_with(|| json!({}));
    // no "matcher": the hook runs for every tool (Bash, PowerShell, MCP tools, ...)
    hooks.as_object_mut().unwrap().entry("PreToolUse").or_insert_with(|| json!([])).as_array_mut().unwrap().push(json!({ "hooks": [pre.clone()] }));
    // a command that fails has shown its output all the same
    for ev in ["PostToolUse", "PostToolUseFailure"] {
        hooks.as_object_mut().unwrap().entry(ev).or_insert_with(|| json!([])).as_array_mut().unwrap().push(json!({ "hooks": [post] }));
    }
    if skills {
        let mut typed = claude_hook(exe, "typed", windows);
        typed["timeout"] = json!(PRE_HOOK_TIMEOUT);
        for (ev, h) in SKILL_EVENTS.iter().zip([typed, pre]) {
            hooks.as_object_mut().unwrap().entry(*ev).or_insert_with(|| json!([])).as_array_mut().unwrap().push(json!({ "hooks": [h] }));
        }
    }
    settings
}

pub fn without_hooks(mut settings: Value) -> Value {
    strip(&mut settings);
    settings
}

pub(crate) fn read_settings(p: &Path) -> Result<Value, String> {
    match fs::read(p) {
        Ok(b) if b.iter().all(|c| c.is_ascii_whitespace()) => Ok(json!({})),
        Ok(b) => serde_json::from_slice(state::without_bom(&b)).map_err(|e| format!("{} is not valid JSON ({e}); not touching it", p.display())),
        Err(_) => Ok(json!({})),
    }
}

pub fn write_settings(p: &Path, v: &Value) -> Result<(), String> {
    if let Some(d) = p.parent() {
        fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    if p.exists() {
        fs::copy(p, p.with_extension("json.costorah-backup")).map_err(|e| e.to_string())?;
    }
    let tmp = p.with_extension("json.costorah-tmp");
    fs::write(&tmp, serde_json::to_string_pretty(v).unwrap() + "\n").map_err(|e| e.to_string())?;
    fs::rename(&tmp, p).map_err(|e| e.to_string())
}

pub fn install_claude_code(settings: &Path, exe: &str) -> Result<(), String> {
    let v = read_settings(settings)?;
    write_settings(settings, &with_hooks(v, exe))
}

pub fn uninstall_claude_code(settings: &Path) -> Result<(), String> {
    let v = read_settings(settings)?;
    write_settings(settings, &without_hooks(v))
}

// ---------------------------------------------------------------- Cursor

pub fn cursor_hooks_path() -> PathBuf {
    state::home().join(".cursor/hooks.json")
}

/// (Cursor event, our hook argument, runs before the action). `preToolUse` runs before every tool of Cursor's own;
/// Costorah checks those that have no event of their own there: writing and deleting files, searching, web pages.
/// `postToolUse` brings what a web page said. `afterFileEdit` stays as a second look: an edit to a protected file
/// quarantines the conversation and the config guard puts the file back.
pub const CURSOR_EVENTS: &[(&str, &str, bool)] = &[
    ("beforeShellExecution", "shell", true),
    ("beforeMCPExecution", "mcp", true),
    ("beforeReadFile", "read", true),
    ("preToolUse", "tool", true),
    ("postToolUse", "tool-after", false),
    ("afterShellExecution", "shell-after", false),
    ("afterMCPExecution", "mcp-after", false),
    ("afterFileEdit", "edit-after", false),
];

/// Cursor's own tools whose result Costorah wants: web pages, and what a delete did to the project.
const CURSOR_AFTER: &str = "Web|Delete";

fn ours_cursor(h: &Value) -> bool {
    h["command"].as_str().map(|c| c.contains(" hook cursor ")).unwrap_or(false)
}

/// Cursor's hooks.json with our hooks added (pure). `failClosed` makes a crashed or timed-out hook block.
pub fn with_cursor_hooks(mut v: Value, exe: &str) -> Value {
    if !v.is_object() {
        v = json!({});
    }
    let v2 = without_cursor_hooks(v);
    let mut v = v2;
    let o = v.as_object_mut().unwrap();
    o.entry("version").or_insert(json!(1));
    let hooks = o.entry("hooks").or_insert_with(|| json!({}));
    for (ev, arg, before) in CURSOR_EVENTS {
        let mut h = json!({ "command": format!("{} hook cursor {arg}", launch(exe)) });
        if *before {
            h["failClosed"] = json!(true);
            // seconds; Cursor's own limit is 60, which cuts the hook off just when a question has waited that long
            h["timeout"] = json!(PRE_HOOK_TIMEOUT);
        }
        if *ev == "postToolUse" {
            h["matcher"] = json!(CURSOR_AFTER);
        }
        hooks.as_object_mut().unwrap().entry(*ev).or_insert_with(|| json!([])).as_array_mut().unwrap().push(h);
    }
    v
}

pub fn without_cursor_hooks(mut v: Value) -> Value {
    if let Some(hooks) = v.get_mut("hooks").and_then(|h| h.as_object_mut()) {
        for (_, arr) in hooks.iter_mut() {
            if let Some(a) = arr.as_array_mut() {
                a.retain(|h| !ours_cursor(h));
            }
        }
        hooks.retain(|_, a| !a.as_array().map(|x| x.is_empty()).unwrap_or(false));
    }
    v
}

pub fn install_cursor(p: &Path, exe: &str) -> Result<(), String> {
    let v = read_settings(p)?;
    write_settings(p, &with_cursor_hooks(v, exe))
}

pub fn uninstall_cursor(p: &Path) -> Result<(), String> {
    let v = read_settings(p)?;
    write_settings(p, &without_cursor_hooks(v))
}

/// Where `service_file` writes the login service.
pub fn service_path() -> PathBuf {
    if cfg!(target_os = "macos") {
        state::home().join("Library/LaunchAgents/com.costorah.agent.plist")
    } else if cfg!(windows) {
        // the Task Scheduler definition, kept for `schtasks /Create /XML` and for the hard lock's read-only list
        state::state_dir().join("costorah-agent-task.xml")
    } else {
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|| state::home().join(".config")).join("systemd/user/costorah-agent.service")
    }
}

/// The Task Scheduler task that starts the service at login on Windows.
pub const WINDOWS_TASK: &str = "Costorah\\Agent";

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

/// A per-user logon task (no admin). The second trigger looks every minute whether the service still runs (a repetition
/// on the logon trigger would begin only at the next login; `IgnoreNew` keeps it to one service). It starts `aineb-agent serve --background` when this user logs in, restarts it if
/// it stops, never stops it on battery or after a time limit. `user` is DOMAIN\name.
pub fn windows_task_xml(exe: &str, user: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Costorah agent (local AI agent guard)</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{u}</UserId></LogonTrigger><TimeTrigger><Repetition><Interval>PT1M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition><StartBoundary>2024-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>{u}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>
    <StartWhenAvailable>true</StartWhenAvailable>
  </Settings>
  <Actions Context="Author"><Exec><Command>{e}</Command><Arguments>serve --background</Arguments></Exec></Actions>
</Task>
"#,
        u = xml_escape(user),
        e = xml_escape(exe)
    )
}

/// `schtasks /XML` wants the file in UTF-16 with a byte order mark.
pub fn utf16_with_bom(s: &str) -> Vec<u8> {
    let mut out = vec![0xFF, 0xFE];
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

pub fn windows_user() -> String {
    let name = std::env::var("USERNAME").unwrap_or_default();
    match std::env::var("USERDOMAIN") {
        Ok(d) if !d.is_empty() => format!("{d}\\{name}"),
        _ => name,
    }
}

/// Write the login service file and return (path, the command that starts it).
pub fn service_file(exe: &str) -> Result<(PathBuf, String), String> {
    if cfg!(windows) {
        let p = service_path();
        state::ensure_dir(p.parent().unwrap()).map_err(|e| e.to_string())?;
        fs::write(&p, utf16_with_bom(&windows_task_xml(exe, &windows_user()))).map_err(|e| e.to_string())?;
        return Ok((p.clone(), format!("schtasks /Create /TN {WINDOWS_TASK} /XML \"{}\" /F && schtasks /Run /TN {WINDOWS_TASK}", p.display())));
    }
    if cfg!(target_os = "macos") {
        let p = service_path();
        let log = state::state_dir().join("agent.log");
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.costorah.agent</string>
  <key>ProgramArguments</key><array><string>{exe}</string><string>serve</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>{log}</string>
  <key>StandardOutPath</key><string>{log}</string>
</dict>
</plist>
"#,
            log = log.display()
        );
        fs::create_dir_all(p.parent().unwrap()).map_err(|e| e.to_string())?;
        fs::write(&p, plist).map_err(|e| e.to_string())?;
        Ok((p.clone(), format!("launchctl bootstrap gui/$(id -u) {}", shell_quote(&p.to_string_lossy()))))
    } else {
        let p = service_path();
        let unit = format!(
            "[Unit]\nDescription=Costorah agent (local AI agent guard)\n\n[Service]\nExecStart={} serve\nRestart=on-failure\nRestartSec=2\n\n[Install]\nWantedBy=default.target\n",
            shell_quote(exe)
        );
        fs::create_dir_all(p.parent().unwrap()).map_err(|e| e.to_string())?;
        fs::write(&p, unit).map_err(|e| e.to_string())?;
        Ok((p, "systemctl --user daemon-reload && systemctl --user enable --now costorah-agent".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_hooks_use_exec_form_and_are_found_again() {
        let exe = r"C:\Users\First Last\AppData\Local\Programs\costorah\aineb-agent.exe";
        let v = with_hooks_for(json!({}), exe, true, true);
        let pre = &v["hooks"]["PreToolUse"][0]["hooks"][0];
        assert_eq!(pre["command"], exe, "no shell, so the space needs no quoting");
        assert_eq!(pre["args"], json!(["hook", "claude-code", "pre"]));
        assert_eq!(pre["onFailure"], "block");
        assert!(crate::guard::has_claude_hooks(&v) && crate::guard::claude_hooks_current(&v));
        // installing again replaces ours instead of adding a second copy; uninstall removes them
        let twice = with_hooks_for(v.clone(), exe, true, true);
        assert_eq!(twice["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);
        assert!(without_hooks(twice).get("hooks").is_none());
    }

    #[test]
    fn verbatim_windows_paths_are_made_plain() {
        use std::path::PathBuf;
        assert_eq!(crate::state::plain_path(PathBuf::from(r"\\?\D:\a\b\aineb-agent.exe")), PathBuf::from(r"D:\a\b\aineb-agent.exe"));
        assert_eq!(crate::state::plain_path(PathBuf::from(r"\\?\UNC\srv\share\x.exe")), PathBuf::from(r"\\srv\share\x.exe"));
        assert_eq!(crate::state::plain_path(PathBuf::from("/usr/bin/aineb-agent")), PathBuf::from("/usr/bin/aineb-agent"));
    }

    #[test]
    fn the_windows_logon_task() {
        let x = windows_task_xml(r"C:\Program Files\Costorah\aineb-agent.exe", r"PC\k&j");
        assert!(x.contains("<LogonTrigger>") && x.contains("<LogonType>InteractiveToken</LogonType>") && x.contains("<RunLevel>LeastPrivilege</RunLevel>"));
        assert!(x.contains(r"<Command>C:\Program Files\Costorah\aineb-agent.exe</Command>") && x.contains("<Arguments>serve --background</Arguments>"));
        assert!(x.contains(r"<UserId>PC\k&amp;j</UserId>"), "escaped");
        let b = utf16_with_bom(&x);
        assert_eq!(&b[..2], &[0xFF, 0xFE]);
        assert_eq!(b.len(), 2 + 2 * x.encode_utf16().count());
    }

    #[test]
    fn merge_keeps_other_settings_and_is_idempotent() {
        let orig = json!({
            "model": "opus",
            "hooks": { "PreToolUse": [{ "matcher": "Bash", "hooks": [{ "type": "command", "command": "my-linter" }] }] }
        });
        let once = with_hooks_for(orig.clone(), "/usr/local/bin/aineb-agent", false, true);
        let twice = with_hooks_for(once.clone(), "/usr/local/bin/aineb-agent", false, true);
        assert_eq!(once, twice);
        assert_eq!(once["model"], "opus");
        let pre = once["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre.len(), 2);
        assert_eq!(pre[0]["hooks"][0]["command"], "my-linter");
        assert_eq!(pre[1]["hooks"][0]["command"], "/usr/local/bin/aineb-agent hook claude-code pre");
        assert_eq!(pre[1]["hooks"][0]["onFailure"], "block");
        let back = without_hooks(once);
        assert_eq!(back, orig);
        assert_eq!(without_hooks(with_hooks(json!({}), "/x")), json!({}));
    }

    #[test]
    fn cursor_merge() {
        let orig = json!({ "version": 1, "hooks": { "afterFileEdit": [{ "command": "./format.sh" }] } });
        let once = with_cursor_hooks(orig.clone(), "/opt/aineb-agent");
        assert_eq!(once, with_cursor_hooks(once.clone(), "/opt/aineb-agent"));
        assert_eq!(once["hooks"]["beforeShellExecution"][0]["command"], "/opt/aineb-agent hook cursor shell");
        assert_eq!(once["hooks"]["beforeShellExecution"][0]["failClosed"], true);
        assert_eq!(once["hooks"]["beforeShellExecution"][0]["timeout"], PRE_HOOK_TIMEOUT);
        assert_eq!(once["hooks"]["afterFileEdit"][0]["command"], "./format.sh");
        assert_eq!(without_cursor_hooks(once), orig);
    }

    /// December 2026, Windows 11: `'C:\...' hook codex pre` cannot start in cmd.exe or PowerShell, so Codex and Gemini
    /// CLI ran every command unchecked
    #[test]
    fn hook_commands_start_in_the_shell_each_agent_uses_on_windows() {
        let l = |e: &str, d: Option<&str>, s| launch_windows(e, d, s);
        let plain = r"C:\Users\k\AppData\Local\Programs\Costorah\aineb-agent.exe";
        assert_eq!(l(plain, None, HookShell::Cmd), plain);
        assert_eq!(l(plain, None, HookShell::PowerShell), plain);
        let spaced = r"C:\Users\Asha K\Costorah\aineb-agent.exe";
        assert_eq!(l(spaced, None, HookShell::Cmd), format!("\"{spaced}\""));
        assert_eq!(l(spaced, None, HookShell::PowerShell), format!("& '{spaced}'"));
        assert_eq!(l(plain, Some(r"D:\my state"), HookShell::Cmd), format!(r#"{plain} --state "D:\my state""#));
        assert_eq!(l(r"C:\O'Neil\aineb-agent.exe", None, HookShell::PowerShell), r"& 'C:\O''Neil\aineb-agent.exe'");
        for s in [HookShell::Cmd, HookShell::PowerShell] {
            for e in [plain, spaced, r"C:\O'Neil\aineb-agent.exe"] {
                assert_eq!(crate::doctor::unquote(&l(e, None, s)), e);
            }
        }
    }

    #[test]
    fn quotes_paths_with_spaces() {
        let v = with_hooks_for(json!({}), "/Users/a b/bin/aineb-agent", false, false);
        assert_eq!(v["hooks"]["PreToolUse"][0]["hooks"][0]["command"], "'/Users/a b/bin/aineb-agent' hook claude-code pre");
    }

    #[test]
    fn skill_events_only_where_claude_code_knows_them() {
        assert_eq!(version_of("2.1.358 (Claude Code)"), Some([2, 1, 358]));
        assert_eq!(version_of("2.1.9-beta.1"), Some([2, 1, 9]));
        assert!(version_of("claude: not found").is_none() && version_of("").is_none() && version_of("2.1").is_none());
        assert!([2, 1, 331] < SKILL_EVENTS_SINCE && [2, 2, 0] > SKILL_EVENTS_SINCE);
        let old = with_hooks_for(json!({}), "/x/aineb-agent", false, false);
        assert!(!has_skill_hooks(&old) && old["hooks"].as_object().unwrap().len() == 3);
        let theirs = json!({ "hooks": { "UserPromptExpansion": [{ "hooks": [{ "type": "command", "command": "mine" }] }] } });
        let new = with_hooks_for(theirs.clone(), "/x/aineb-agent", false, true);
        assert!(has_skill_hooks(&new) && new["hooks"]["UserPromptExpansion"].as_array().unwrap().len() == 2);
        // kept by the guard, which does not say what is new, and taken out again
        assert!(has_skill_hooks(&with_hooks(new.clone(), "/x/aineb-agent")));
        assert_eq!(without_hooks(new), theirs);
    }
}
