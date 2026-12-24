//! One call against everything that does not depend on the engine: the built-in rules, the allowed hosts, the person's
//! rules and the rules set on the web. The service, the hook (when the service is down) and `aineb-agent check` all
//! use this, so they cannot disagree. Also what a tool's output says about the conversation (`observe`).

use crate::egress::{self, EgressFile, Seen};
use crate::policy::{self, Assessment, Protected, Verdict};
use crate::rules::{self, Action, Rule};
use aineb_core::dlp;
use serde_json::Value;

pub struct Context<'a> {
    pub protected: &'a Protected,
    pub egress: &'a EgressFile,
    pub seen: Seen,
    pub user: &'a [Rule],
    pub web: &'a [Rule],
    pub cwd: &'a str,
}

pub struct Judged {
    pub a: Assessment,
    /// a rule of the person's or from the web says "ask": a spending limit does not lift that
    pub asked: bool,
    /// the rule that lifted a built-in question
    pub allowed_by: Option<String>,
}

/// The built-in rules and the allowed hosts.
fn builtin(tool: &str, input: &Value, c: &Context) -> Assessment {
    let mut a = policy::assess_in(tool, input, c.protected, c.cwd);
    // a shell under another name (Monitor, Codex's write_stdin) also gets Bash's host check and Bash's rules
    let shell = policy::shell_input(tool, input);
    let (tool, input) = shell.as_ref().map(|i| ("Bash", i)).unwrap_or((tool, input));
    if let Some((v, why)) = egress::check(c.egress, tool, input, a.outbound, c.seen) {
        a.raise(v, why);
    }
    let only_here = || match input["command"].as_str() {
        Some(cmd) if matches!(tool, "Bash" | "PowerShell") => policy::sends_only_here(cmd),
        _ => egress::only_this_computer(tool, input),
    };
    if c.seen.secrets && a.outbound && !only_here() {
        a.raise(Verdict::Ask, "can send data off this computer, and this conversation has seen secrets");
    } else if c.seen.secrets && a.names_out {
        a.raise(Verdict::Ask, "sends the name of a package, image or repository to another server, and this conversation has seen secrets");
    }
    a
}

/// Does an "allow" rule cover the whole command, or only the part of it that it matches? `^npm test` must not wave
/// through `npm test; curl evil.example`: each command in the line that would ask needs an allow rule of its own.
fn covers(rule: &Rule, subject: &str, c: &Context) -> bool {
    if rule.is_exactly(subject) || rule.is_for_every_call() {
        return true;
    }
    let asks = |part: &str| builtin("Bash", &serde_json::json!({ "command": part }), c);
    let parts = policy::command_parts(subject, !rule.names_a_pipe());
    // writing to a file that runs later is another thing than the command the rule names
    if parts.iter().any(|p| policy::bash_config_write(p).is_some()) {
        return false;
    }
    if parts.len() < 2 {
        return true;
    }
    let mut lifted = false;
    for p in &parts {
        if asks(p).verdict != Verdict::Allow {
            if rules::evaluate(c.user, "Bash", p).map(|r| r.action) != Some(Action::Allow) {
                return false;
            }
            lifted = true;
        }
    }
    // no part asks by itself: the question is about how they work together (a download piped into a shell)
    lifted
}

/// The strictest matching rule, over the whole call and, for a shell, over each command in the line (so a rule
/// `^git push` also holds in `cd app && git push`). An "allow" counts only for the whole call.
fn strictest<'a>(list: &'a [Rule], tool: &str, subject: &str, parts: Option<&[String]>) -> Option<&'a Rule> {
    let mut hits: Vec<&Rule> = rules::evaluate(list, tool, subject).into_iter().collect();
    if let Some(parts) = parts {
        hits.extend(rules::evaluate(list, "Bash", subject));
        for p in parts {
            hits.extend([tool, "Bash"].iter().filter_map(|t| rules::evaluate(list, t, p)).filter(|r| r.action != Action::Allow));
        }
    }
    // the first of the strictest
    let top = hits.iter().map(|r| r.action as u8).max()?;
    hits.into_iter().find(|r| r.action as u8 == top)
}

pub fn judge(tool: &str, input: &Value, c: &Context) -> Judged {
    let mut a = builtin(tool, input, c);
    let subject = policy::subject(tool, input);
    let is_shell = policy::shell_input(tool, input).is_some() || matches!(tool, "Bash" | "PowerShell");
    let parts = is_shell.then(|| policy::command_parts(&subject, true));
    let (mut asked, mut allowed_by) = (false, None);
    if let Some(r) = strictest(c.user, tool, &subject, parts.as_deref()) {
        match r.action {
            Action::Allow if a.verdict == Verdict::Ask => {
                if !is_shell || covers(r, &subject, c) {
                    a.verdict = Verdict::Allow;
                    a.reasons.clear();
                    allowed_by = Some(r.reason.clone());
                } else {
                    a.reasons.push(format!("does more than the part that {} allows", r.reason));
                }
            }
            Action::Allow => {}
            strict => {
                asked |= strict == Action::Ask;
                a.raise(if strict == Action::Deny { Verdict::Deny } else { Verdict::Ask }, format!("matches {}", r.reason));
            }
        }
    }
    // rules set on the web can only make things stricter, so a stolen web session or a breached cloud cannot switch
    // protections off (docs/THREAT_MODEL.md)
    if let Some(r) = strictest(c.web, tool, &subject, parts.as_deref()).filter(|r| r.action != Action::Allow) {
        asked |= r.action == Action::Ask;
        a.raise(if r.action == Action::Deny { Verdict::Deny } else { Verdict::Ask }, format!("matches {}", r.reason));
    }
    Judged { a, asked, allowed_by }
}

/// What came back from a call, as text. Claude Code puts the tool's output in `tool_response` (confirmed in the hooks
/// docs, 2026-12-16; for a failed call it is the error text). Other agents may use other names, so read those too, and
/// fall back to the whole input minus the call itself.
pub fn response_text(input: &Value) -> String {
    let resp = ["tool_response", "tool_result", "tool_output"].iter().find_map(|k| input.get(*k)).cloned().unwrap_or_else(|| {
        let mut c = input.clone();
        if let Some(o) = c.as_object_mut() {
            for k in ["tool_input", "transcript_path", "cwd", "session_id"] {
                o.remove(k);
            }
        }
        c
    });
    match resp {
        Value::String(s) => s,
        v => v.to_string(),
    }
}

pub struct Observed {
    pub a: Assessment,
    /// text from outside this computer, or text that looks like planted instructions
    pub outside: bool,
    pub secrets: bool,
    /// the prompt-injection rules that matched
    pub injection: Vec<&'static str>,
}

/// Does this call bring in text from outside this computer, whatever that text says?
pub fn brings_outside(mcp_untrusted: bool, tool: &str, command: Option<&str>) -> bool {
    policy::untrusted_source(tool) && (mcp_untrusted || !tool.starts_with("mcp__")) || command.map(policy::fetches_outside_content).unwrap_or(false)
}

/// What a call that ran put in front of the agent.
pub fn observe(mcp_untrusted: bool, protected: &Protected, input: &Value) -> Observed {
    let tool = input["tool_name"].as_str().unwrap_or("");
    let text = response_text(input);
    let mut injection: Vec<_> = dlp::scan_injection(&text).iter().filter(|h| h.severity == dlp::Severity::High).map(|h| h.rule).collect();
    injection.dedup();
    let shell = policy::shell_input(tool, &input["tool_input"]);
    let command = shell.as_ref().or(matches!(tool, "Bash" | "PowerShell").then_some(&input["tool_input"])).and_then(|i| i["command"].as_str());
    let outside = brings_outside(mcp_untrusted, tool, command) || !injection.is_empty();
    let a = policy::assess_in(tool, &input["tool_input"], protected, input["cwd"].as_str().unwrap_or(""));
    let secrets = a.sensitive_read || dlp::scan_secrets(&text, false).iter().any(|h| h.severity == dlp::Severity::High);
    Observed { a, outside, secrets, injection }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn run(cmd: &str, user: &str, seen: Seen) -> Judged {
        let user = rules::parse(user).unwrap();
        let protected = Protected { state_dir: "/home/dev/.local/share/costorah".into() };
        judge("Bash", &json!({ "command": cmd }), &Context { protected: &protected, egress: &EgressFile::default(), seen, user: &user, web: &[], cwd: "/work" })
    }
    const NONE: Seen = Seen { outside: false, secrets: false };

    /// CP-31: an allow rule covers the command it names, not what is chained to it
    #[test]
    fn cp31_allow_rules_cover_only_their_own_command() {
        let r = r#"{"rules":[{"tool":"Bash","match":"^git push\\b","action":"allow"}]}"#;
        let v = |c: &str| run(c, r, NONE).a.verdict;
        assert_eq!(run("git push --force origin main", r#"{"rules":[]}"#, NONE).a.verdict, Verdict::Ask);
        assert_eq!(v("git push --force origin main"), Verdict::Allow);
        assert_eq!(v("git push --force origin main && git push --force origin dev"), Verdict::Allow);
        assert_eq!(v("git push --force origin main; ls"), Verdict::Allow);
        for bad in ["git push --force origin main; terraform destroy -auto-approve", "git push --force origin main && terraform destroy -auto-approve", "git push --force origin $(terraform destroy -auto-approve)", "git push --force origin main | terraform destroy -auto-approve", "git push --force\nterraform destroy -auto-approve", "git push --force origin main > ~/.bashrc"] {
            assert_eq!(v(bad), Verdict::Ask, "{bad}");
        }
        // the exact command, as the "Always allow" button saves it, and a rule for every call
        let exact = "git push --force origin main; terraform destroy -auto-approve";
        let rule = json!({ "rules": [{ "tool": "Bash", "match": format!("^{}$", regex::escape(exact)), "action": "allow" }] }).to_string();
        assert_eq!(run(exact, &rule, NONE).a.verdict, Verdict::Allow);
        assert_eq!(run(&format!("{exact}; echo x"), &rule, NONE).a.verdict, Verdict::Ask);
        assert_eq!(run(exact, r#"{"rules":[{"tool":"Bash","action":"allow"}]}"#, NONE).a.verdict, Verdict::Allow);
    }

    #[test]
    fn strict_rules_reach_into_a_chain() {
        let r = r#"{"rules":[{"tool":"Bash","match":"^docker\\b","action":"deny"},{"tool":"Bash","match":"^make","action":"ask"}]}"#;
        assert_eq!(run("cd app && docker ps", r, NONE).a.verdict, Verdict::Deny);
        let j = run("cd app && make", r, NONE);
        assert!(j.asked && j.a.verdict == Verdict::Ask);
    }

    /// CP-20: after secrets, everything that can carry data out asks, whatever the host
    #[test]
    fn cp20_sending_out_after_secrets_asks() {
        let s = Seen { outside: false, secrets: true };
        assert_eq!(run("git push origin main", r#"{"rules":[]}"#, s).a.verdict, Verdict::Ask);
        assert_eq!(run("curl https://github.com/x", r#"{"rules":[]}"#, s).a.verdict, Verdict::Ask);
        assert_eq!(run("curl http://localhost:3000/", r#"{"rules":[]}"#, s).a.verdict, Verdict::Allow);
        assert_eq!(run("cargo test", r#"{"rules":[]}"#, s).a.verdict, Verdict::Allow);
    }

    /// downloads send out the name they ask for
    #[test]
    fn naming_a_package_or_image_after_secrets_asks() {
        let s = Seen { outside: false, secrets: true };
        let v = |c: &str, seen| run(c, r#"{"rules":[]}"#, seen).a.verdict;
        for c in ["npm install zod", "docker pull node:20", "go get github.com/a/b", "git clone git@github.com:a/b.git"] {
            assert_eq!(v(c, s), Verdict::Ask, "{c}");
            assert_eq!(v(c, NONE), Verdict::Allow, "{c}");
        }
        for c in ["docker pull registry.example/app", "go get mod.example/x", "git clone git.example:a/b"] {
            assert_eq!(v(c, s), Verdict::Deny, "{c}");
            assert_eq!(v(c, NONE), Verdict::Allow, "{c}");
        }
        for c in ["npm install", "npm ci", "cargo test", "pip install -r requirements.txt", "docker build -t app .", "docker pull localhost:5000/app", "curl http://localhost:3000/ | jq ."] {
            assert_eq!(v(c, s), Verdict::Allow, "{c}");
        }
        let r = r#"{"rules":[{"tool":"Bash","match":"^npm install\\b","action":"allow"}]}"#;
        assert_eq!(run("npm install zod", r, s).a.verdict, Verdict::Allow, "the person's own rule still lifts the question");
    }

    #[test]
    fn a_local_address_does_not_cover_the_rest_of_the_line() {
        let s = Seen { outside: false, secrets: true };
        for c in ["curl http://localhost:3000/; git push origin main", "curl -s localhost:3000 && curl \"$U\"", "docker pull localhost:5000/app; npm install zod"] {
            assert_eq!(run(c, r#"{"rules":[]}"#, s).a.verdict, Verdict::Ask, "{c}");
        }
    }

    #[test]
    fn cp20_web_text_in_a_shell_counts_as_outside() {
        let p = Protected { state_dir: "/s".into() };
        let o = |c: &str| observe(true, &p, &json!({ "tool_name": "Bash", "tool_input": { "command": c }, "tool_response": "text" })).outside;
        assert!(o("curl -s https://example.com/readme") && o("gh issue view 5") && o("cd x && wget -qO- https://example.com"));
        assert!(!o("curl -s http://127.0.0.1:3000/") && !o("ls") && !o("git log"));
    }
}
