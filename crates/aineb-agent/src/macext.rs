//! Costorah Guard for macOS (packaging/macos/extensions): the policy its network filter and Endpoint Security
//! client enforce, and whether they are installed. Built only with `--features macos-extensions`, because the
//! extensions need entitlements that Apple grants per developer account.
//!
//! The lists here are the same as `GuardPolicy.fallback` in packaging/macos/extensions/Shared/Policy.swift, which the
//! extensions use when they have no policy from here (a test checks that every entry appears there).

use serde_json::{json, Value};
use std::path::Path;

/// Programs that are guarded, with everything they start (by file name).
pub const GUARDED_EXECUTABLES: &[&str] = &["claude", "cursor-agent"];
/// Apps whose own processes are left alone but whose other descendants are guarded.
pub const CHILD_GUARD_APPS: &[&str] = &["/Cursor.app/", "/Claude.app/"];
/// A node process is guarded when an argument contains one of these.
pub const GUARDED_NODE_ARGS: &[&str] = &["@anthropic-ai/claude-code", "claude-code/cli"];
/// Protected in any folder.
pub const PROTECTED_SUFFIXES: &[&str] = &[".claude/settings.json", ".claude/settings.local.json", ".cursor/hooks.json", ".cursor/mcp.json", ".mcp.json", ".codex/hooks.json", ".config/opencode/plugins/costorah.js", ".config/opencode/plugins/costorah-v2.js"];
/// Protected in each home ("~/") or absolute.
pub const PROTECTED_PREFIXES: &[&str] = &[
    "~/Library/Application Support/Costorah",
    "~/Library/Application Support/Claude/claude_desktop_config.json",
    "~/Library/LaunchAgents/com.costorah.agent.plist",
    "/usr/local/bin/aineb-agent",
    "/opt/homebrew/bin/aineb-agent",
    "/Library/Application Support/Costorah",
];
/// Not readable by guarded processes.
pub const HIDDEN_PREFIXES: &[&str] = &["~/Library/Application Support/Costorah/secrets.json", "~/Library/Application Support/Costorah/device.key", "~/Library/Application Support/Costorah/phone-key.json"];

fn strings(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

fn push_unique(v: &mut Vec<String>, s: String) {
    if !v.contains(&s) {
        v.push(s);
    }
}

/// The policy for the extensions: the egress allowlist and mode from `dir`, plus this install's own paths (a state
/// folder moved with COSTORAH_HOME, the running aineb-agent).
pub fn policy(dir: &Path, exe: Option<&Path>) -> Value {
    let egress = crate::egress::load(dir);
    let cfg = crate::state::Config::load(dir);
    let port = cfg.listen.rsplit(':').next().and_then(|p| p.parse::<u16>().ok()).unwrap_or(7460);
    let mut protected = strings(PROTECTED_PREFIXES);
    let mut hidden = strings(HIDDEN_PREFIXES);
    let state = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    if state.is_absolute() {
        push_unique(&mut protected, state.display().to_string());
        push_unique(&mut hidden, state.join("secrets.json").display().to_string());
        push_unique(&mut hidden, state.join("device.key").display().to_string());
        push_unique(&mut hidden, state.join(crate::phonekey::FILE).display().to_string());
    }
    if let Some(e) = exe.and_then(|e| e.canonicalize().ok()) {
        push_unique(&mut protected, e.display().to_string());
    }
    json!({
        "version": 1,
        "mode": egress.mode,
        "allow": egress.allow,
        "guarded_executables": GUARDED_EXECUTABLES,
        "child_guard_apps": CHILD_GUARD_APPS,
        "guarded_node_args": GUARDED_NODE_ARGS,
        "protected_suffixes": PROTECTED_SUFFIXES,
        "protected_prefixes": protected,
        "hidden_prefixes": hidden,
        "service_port": port,
    })
}

/// The Costorah Guard lines of `systemextensionsctl list`, or why they could not be read.
pub fn status() -> Result<Vec<String>, String> {
    let out = std::process::Command::new("systemextensionsctl").arg("list").output().map_err(|e| format!("systemextensionsctl: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(text.lines().filter(|l| l.contains("com.costorah.guard")).map(|l| l.trim().to_string()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lists_match_the_swift_fallback() {
        let swift = include_str!("../../../packaging/macos/extensions/Shared/Policy.swift");
        for list in [GUARDED_EXECUTABLES, CHILD_GUARD_APPS, GUARDED_NODE_ARGS, PROTECTED_SUFFIXES, PROTECTED_PREFIXES, HIDDEN_PREFIXES] {
            for entry in list {
                assert!(swift.contains(&format!("\"{entry}\"")), "{entry} is missing from GuardPolicy.fallback in Policy.swift");
            }
        }
    }

    #[test]
    fn the_policy_has_the_allowlist_and_this_install() {
        let dir = tempfile::tempdir().unwrap();
        let mut f = crate::egress::EgressFile::default();
        f.mode = "deny".into();
        f.allow = vec!["example.com".into()];
        crate::egress::save(dir.path(), &f).unwrap();
        let exe = dir.path().join("aineb-agent");
        std::fs::write(&exe, b"").unwrap();
        let p = policy(dir.path(), Some(&exe));
        assert_eq!(p["mode"], "deny");
        assert_eq!(p["allow"], json!(["example.com"]));
        assert_eq!(p["service_port"], 7460);
        let state = dir.path().canonicalize().unwrap();
        let protected: Vec<String> = serde_json::from_value(p["protected_prefixes"].clone()).unwrap();
        assert!(protected.contains(&state.display().to_string()));
        assert!(protected.contains(&state.join("aineb-agent").display().to_string()));
        let hidden: Vec<String> = serde_json::from_value(p["hidden_prefixes"].clone()).unwrap();
        assert!(hidden.contains(&state.join("secrets.json").display().to_string()));
        // every key the Swift side requires
        for k in ["version", "mode", "allow", "guarded_executables", "child_guard_apps", "guarded_node_args", "protected_suffixes", "protected_prefixes", "hidden_prefixes", "service_port"] {
            assert!(p.get(k).is_some(), "{k}");
        }
    }
}
