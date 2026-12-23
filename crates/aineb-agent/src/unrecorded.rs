//! What a tool showed the agent while the service could not be told (it was restarting, the message was too large, the
//! disk was full). The hook works out by itself whether it was outside content or a secret and leaves a note in the
//! state folder; the next check of that conversation reads it, so nothing the agent saw is forgotten.
//!
//! Inside the hard lock the state folder cannot be written, so there the note is not left.

use crate::policy::Protected;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn file(dir: &Path, agent: &str, session: &str) -> PathBuf {
    dir.join("unrecorded").join(aineb_core::canary::hex(&crate::service::session_key(agent, session)))
}

/// `"session_id": "..."` in a message that is not readable as JSON.
fn session_in(raw: &[u8]) -> Option<String> {
    let r = regex::Regex::new(r#""(?:session_id|conversation_id|sessionId|sessionID)"\s*:\s*"([^"\\]+)""#).unwrap();
    r.captures(&String::from_utf8_lossy(raw)).map(|c| c[1].to_string())
}

/// The service was not told about these calls. `calls` are in its terms; empty when the message could not be read.
pub fn note(dir: &Path, agent: &str, mcp_untrusted: bool, calls: &[Value], raw: &[u8]) {
    let p = Protected { state_dir: dir.to_string_lossy().into_owned() };
    let mut found: Vec<(String, bool, bool)> = calls
        .iter()
        .map(|c| {
            let o = crate::judge::observe(mcp_untrusted, &p, c);
            (c["session_id"].as_str().unwrap_or("").to_string(), o.outside, o.secrets)
        })
        .collect();
    if found.is_empty() {
        found.push((session_in(raw).unwrap_or_default(), true, false));
    }
    for (session, outside, secrets) in found {
        if !outside && !secrets {
            continue;
        }
        let f = file(dir, agent, &session);
        let (a, b) = read(&f).unwrap_or((false, false));
        let write = || -> std::io::Result<()> {
            crate::state::ensure_dir(f.parent().unwrap())?;
            crate::state::write_private(&f, json!({ "outside": a || outside, "secrets": b || secrets }).to_string().as_bytes())
        };
        if let Err(e) = write() {
            eprintln!("costorah: could not note what this tool showed: {e}");
        }
    }
}

fn read(f: &Path) -> Option<(bool, bool)> {
    match std::fs::read(f) {
        // a note that cannot be read counts as both
        Ok(b) => Some(serde_json::from_slice::<Value>(&b).map(|v| (v["outside"].as_bool().unwrap_or(true), v["secrets"].as_bool().unwrap_or(true))).unwrap_or((true, true))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => Some((true, true)),
    }
}

/// The note for this conversation: (outside content, secrets).
pub fn pending(dir: &Path, agent: &str, session: &str) -> Option<(bool, bool)> {
    read(&file(dir, agent, session))
}

pub fn clear(dir: &Path, agent: &str, session: &str) {
    let _ = std::fs::remove_file(file(dir, agent, session));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cp44_notes_survive_until_read() {
        let d = tempfile::tempdir().unwrap();
        let web = json!({ "session_id": "s1", "tool_name": "WebFetch", "tool_input": { "url": "https://example.com" }, "tool_response": "hi" });
        let env = json!({ "session_id": "s1", "tool_name": "Read", "tool_input": { "file_path": "/w/.env" }, "tool_response": "A=1" });
        let plain = json!({ "session_id": "s2", "tool_name": "Read", "tool_input": { "file_path": "/w/a.txt" }, "tool_response": "A" });
        note(d.path(), "claude-code", true, &[web], b"");
        assert_eq!(pending(d.path(), "claude-code", "s1"), Some((true, false)));
        note(d.path(), "claude-code", true, &[env, plain], b"");
        assert_eq!(pending(d.path(), "claude-code", "s1"), Some((true, true)));
        assert_eq!(pending(d.path(), "claude-code", "s2"), None);
        note(d.path(), "cursor", true, &[], br#"{"conversation_id": "c9", broken"#);
        assert_eq!(pending(d.path(), "cursor", "c9"), Some((true, false)));
        clear(d.path(), "claude-code", "s1");
        assert_eq!(pending(d.path(), "claude-code", "s1"), None);
    }
}
