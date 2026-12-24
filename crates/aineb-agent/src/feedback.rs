//! `aineb-agent feedback`: how a tester reports a problem. It prints a report, says what is in it, and offers to open
//! the form on GitHub. The person reads the report, takes out what they like, pastes it and sends it: Costorah itself
//! sends nothing. Opening the form gives GitHub the version and the kind of system in the address, so it asks first.
//!
//! The report goes to a public page, so it holds the doctor's checks and counts only: the home folder is `~`, and
//! project folders and the text of rules stay out (`doctor::Check::outside`).

use crate::doctor::{Check, Level};
use std::io::{IsTerminal, Write};

pub const ISSUES: &str = "https://github.com/muhammedimrans/Costorah_Personal/issues";
pub const SECURITY: &str = "https://github.com/muhammedimrans/Costorah_Personal/blob/main/SECURITY.md";

fn version() -> String {
    format!("aineb-agent {} ({})", env!("CARGO_PKG_VERSION"), crate::update::target())
}

/// The bug form with "Your setup" filled in (`setup` in .github/ISSUE_TEMPLATE/bug_report.yml).
pub fn form(setup: &str) -> String {
    let mut q = String::new();
    for b in setup.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => q.push(b as char),
            _ => q.push_str(&format!("%{b:02X}")),
        }
    }
    format!("{ISSUES}/new?template=bug_report.yml&setup={q}")
}

/// Take the person out of the paths: their home folder becomes `~`, their name in another path `USER`.
fn clean(text: &str, home: &str, user: &str) -> String {
    let home = home.trim_end_matches(['/', '\\']);
    let mut t = text.to_string();
    // "/" or "C:" as a home folder (a container, say) names nobody
    if home.len() > 3 {
        t = t.replace(home, "~");
    }
    if !user.is_empty() {
        for (a, b) in [('/', '/'), ('\\', '\\')] {
            t = t.replace(&format!("{a}{user}{b}"), &format!("{a}USER{b}"));
        }
    }
    t
}

/// What the person pastes: `about` (version, agents, counts) and the doctor's checks.
pub fn text(about: &str, checks: &[Check], home: &str, user: &str) -> String {
    let checks: Vec<Check> = checks
        .iter()
        // the account was not asked here; `about` says whether there is one
        .filter(|c| !c.what.starts_with("cloud: "))
        // what works needs no line of its own path; what does not work keeps its fix
        .map(|c| match c.outside {
            Some(o) => Check { what: o.into(), fix: None, ..c.clone() },
            None if c.level == Level::Ok => Check { fix: None, ..c.clone() },
            None => c.clone(),
        })
        .collect();
    clean(&format!("{about}\n{}", crate::doctor::lines(&checks)), home, user)
}

pub fn main() {
    let dir = crate::state::state_dir();
    let about = match crate::usage(&dir, 7) {
        Ok(s) => crate::stats::about(&s, &crate::guarded_agents(), crate::cloud::load(&dir).is_some()),
        // the report matters most when something is broken, so a log that cannot be read does not stop it
        Err(_) => format!("version: {}\nThe activity log could not be read.\n", version()),
    };
    let home = crate::state::home();
    let report = text(&about, &crate::doctor_checks(false), &home.to_string_lossy(), &crate::setup::user_name());
    println!("A problem report for Costorah. Nothing has been sent, and Costorah never sends it for you.\n");
    println!("----- copy from here -----\n{report}----- to here -----\n");
    println!("Read it first and take out what you want to keep to yourself: reports on GitHub are public. It names your");
    println!("agents, and the programs and MCP tools Costorah asked about. The rest of each command, your project folders and your\nrules are not in it.\n");
    let url = form(&version());
    // over SSH there is no browser here (and xdg-open could start a text browser in this terminal)
    let ask = std::io::stdin().is_terminal() && std::io::stdout().is_terminal() && !crate::setup::is_remote();
    let open = ask && {
        let mut a = crate::setup::Ask { interactive: true, input: std::io::stdin().lock(), out: std::io::stdout() };
        let yes = a.yes_no("Open the form on GitHub in your browser? Only your version and kind of system are filled in.", false, None);
        let _ = a.out.flush();
        yes
    };
    if !open || crate::setup::opener(&url).status().map(|s| !s.success()).unwrap_or(true) {
        println!("The form (you need a GitHub account):\n  {url}");
    }
    println!("An idea instead of a problem: {ISSUES}/new/choose");
    println!("Found a way around Costorah? Please do not post it in public: {SECURITY}");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(level: Level, what: &str, fix: Option<&str>, outside: Option<&'static str>) -> Check {
        Check { level, what: what.into(), fix: fix.map(Into::into), outside }
    }

    #[test]
    fn the_report_names_no_person_project_or_rule() {
        let checks = [
            check(Level::Ok, "state folder /home/priya/.local/share/costorah is private", None, None),
            check(Level::Warn, "Cursor: the hooks run /home/priya/bin/aineb-agent, not this copy (/data/priya/aineb-agent)", Some("aineb-agent install cursor"), None),
            check(Level::Fail, "Claude Code runs without Costorah in /srv/acme-merger: /srv/acme-merger/.claude/settings.json switches hooks off", Some("look at /srv/acme-merger"), Some("a project switches hooks off")),
            check(Level::Fail, "rules.json is broken (bad match pattern: prod-db.acme.example()", Some("fix rules.json"), Some("rules.json is broken")),
            check(Level::Ok, "cloud: not connected (local protection works without it)", None, None),
        ];
        let t = text("version: x\ncloud: connected\n", &checks, "/home/priya", "priya");
        assert!(!t.contains("priya") && !t.contains("acme"), "{t}");
        assert!(t.contains("state folder ~/.local/share/costorah") && t.contains("~/bin/aineb-agent") && t.contains("/data/USER/aineb-agent"), "{t}");
        assert!(t.contains("[FAIL] a project switches hooks off") && t.contains("fix: aineb-agent install cursor"), "{t}");
        assert!(t.contains("cloud: connected") && !t.contains("cloud: not connected"), "{t}");
        let w = clean(r"state folder C:\Users\priya\AppData\Local\Costorah", r"C:\Users\priya", "priya");
        assert_eq!(w, r"state folder ~\AppData\Local\Costorah");
        assert_eq!(clean("/etc/x", "/", ""), "/etc/x");
    }

    /// Everything the doctor can say about projects, rules and problems, from real files.
    #[test]
    fn what_the_doctor_quotes_from_the_person_stays_out() {
        let h = tempfile::tempdir().unwrap();
        let p = h.path().join("acme-merger");
        std::fs::create_dir_all(p.join(".claude")).unwrap();
        std::fs::write(p.join(".claude/settings.json"), r#"{"disableAllHooks":true,"env":{"COSTORAH_HOME":"/x"}}"#).unwrap();
        std::fs::create_dir_all(h.path().join(".claude")).unwrap();
        std::fs::write(h.path().join(".claude.json"), serde_json::json!({ "projects": { p.to_string_lossy(): {} } }).to_string()).unwrap();
        std::fs::create_dir_all(h.path().join("state")).unwrap();
        std::fs::write(h.path().join("state/rules.json"), r#"{"rules":[{"tool":"Bash","match":"acme-merger(","action":"ask"}]}"#).unwrap();
        for status in [
            Err("connection refused".to_string()),
            Ok(serde_json::json!({ "version": "0.0.1", "listen": "127.0.0.1:7460", "rules_error": "rule 1: acme-merger(", "problems": ["limits.json: acme-merger"] })),
        ] {
            let checks = crate::doctor::checks(&crate::doctor::tests::ctx_with(h.path(), status));
            let raw = crate::doctor::render(&checks);
            assert!(raw.matches("acme-merger").count() >= 3, "the doctor itself names them: {raw}");
            let t = text("", &checks, &h.path().to_string_lossy(), "");
            assert!(!t.contains("acme-merger"), "{t}");
            assert!(t.contains("rules.json is broken"), "{t}");
        }
    }

    #[test]
    fn the_form_gets_the_version_and_nothing_else() {
        assert_eq!(form("aineb-agent 0.1.2 (linux-x86_64)"), format!("{ISSUES}/new?template=bug_report.yml&setup=aineb-agent%200.1.2%20%28linux-x86_64%29"));
        // the field the address fills in, in the form itself
        let t = include_str!("../../../.github/ISSUE_TEMPLATE/bug_report.yml");
        assert!(t.contains("id: setup") && t.contains("aineb-agent feedback"));
    }
}
