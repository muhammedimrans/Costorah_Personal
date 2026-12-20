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

/// The longest a question may wait for the person (phone or local dashboard), in seconds.
pub const MAX_WAIT_SECS: u64 = 120;
/// Claude Code's time limit for the PreToolUse hook: the longest wait plus room for the round trips. A hook that
/// is cut off blocks the call (`onFailure: block`), so it must outlast the wait.
pub const PRE_HOOK_TIMEOUT: u64 = MAX_WAIT_SECS + 30;

fn ours(h: &Value) -> bool {
    h.get("hooks").and_then(|v| v.as_array()).map(|a| a.iter().any(|x| {
        let c = x["command"].as_str().unwrap_or("");
        c.ends_with(" hook claude-code pre") || c.ends_with(" hook claude-code post")
    })).unwrap_or(false)
}

fn strip(settings: &mut Value) {
    if let Some(hooks) = settings.get_mut("hooks").and_then(|v| v.as_object_mut()) {
        for ev in ["PreToolUse", "PostToolUse"] {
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
pub fn with_hooks(mut settings: Value, exe: &str) -> Value {
    if !settings.is_object() {
        settings = json!({});
    }
    strip(&mut settings);
    let cmd = |ev: &str| format!("{} hook claude-code {ev}", shell_quote(exe));
    let obj = settings.as_object_mut().unwrap();
    let hooks = obj.entry("hooks").or_insert_with(|| json!({}));
    // no "matcher": the hook runs for every tool, MCP tools included
    hooks.as_object_mut().unwrap().entry("PreToolUse").or_insert_with(|| json!([])).as_array_mut().unwrap().push(json!({
        "hooks": [{ "type": "command", "command": cmd("pre"), "timeout": PRE_HOOK_TIMEOUT, "onFailure": "block" }]
    }));
    hooks.as_object_mut().unwrap().entry("PostToolUse").or_insert_with(|| json!([])).as_array_mut().unwrap().push(json!({
        "hooks": [{ "type": "command", "command": cmd("post"), "timeout": 30 }]
    }));
    settings
}

pub fn without_hooks(mut settings: Value) -> Value {
    strip(&mut settings);
    settings
}

pub(crate) fn read_settings(p: &Path) -> Result<Value, String> {
    match fs::read(p) {
        Ok(b) if b.iter().all(|c| c.is_ascii_whitespace()) => Ok(json!({})),
        Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{} is not valid JSON ({e}); not touching it", p.display())),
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

/// (Cursor event, our hook argument, runs before the action). `afterFileEdit` lets Costorah see edits Cursor's own
/// editor makes (Cursor has no hook before an edit): an edit to a protected file quarantines the conversation and
/// the config guard puts the file back.
pub const CURSOR_EVENTS: &[(&str, &str, bool)] = &[
    ("beforeShellExecution", "shell", true),
    ("beforeMCPExecution", "mcp", true),
    ("beforeReadFile", "read", true),
    ("afterShellExecution", "shell-after", false),
    ("afterMCPExecution", "mcp-after", false),
    ("afterFileEdit", "edit-after", false),
];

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
        let mut h = json!({ "command": format!("{} hook cursor {arg}", shell_quote(exe)) });
        if *before {
            h["failClosed"] = json!(true);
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
    } else {
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|| state::home().join(".config")).join("systemd/user/costorah-agent.service")
    }
}

/// Write the login service file and return (path, the command that starts it).
pub fn service_file(exe: &str) -> Result<(PathBuf, String), String> {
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
    fn merge_keeps_other_settings_and_is_idempotent() {
        let orig = json!({
            "model": "opus",
            "hooks": { "PreToolUse": [{ "matcher": "Bash", "hooks": [{ "type": "command", "command": "my-linter" }] }] }
        });
        let once = with_hooks(orig.clone(), "/usr/local/bin/aineb-agent");
        let twice = with_hooks(once.clone(), "/usr/local/bin/aineb-agent");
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
        assert_eq!(once["hooks"]["afterFileEdit"][0]["command"], "./format.sh");
        assert_eq!(without_cursor_hooks(once), orig);
    }

    #[test]
    fn quotes_paths_with_spaces() {
        let v = with_hooks(json!({}), "/Users/a b/bin/aineb-agent");
        assert_eq!(v["hooks"]["PreToolUse"][0]["hooks"][0]["command"], "'/Users/a b/bin/aineb-agent' hook claude-code pre");
    }
}
