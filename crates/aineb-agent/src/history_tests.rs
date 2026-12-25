//! Linked history, end to end through the service: each way outside content can travel, in `watch` mode (nothing is
//! asked, the log says what would have been) and in `on` mode.

use super::*;
use crate::service::{Answer, Service};
use crate::state::Config;

const P: &str = "/w/proj";

struct T {
    s: Service,
    _d: tempfile::TempDir,
}
fn t(mode: Mode) -> T {
    let d = tempfile::tempdir().unwrap();
    T { s: Service::open(d.path().to_path_buf(), Config { history: mode, ..Config::default() }).unwrap(), _d: d }
}
impl T {
    fn call(&self, sid: &str, tool: &str, input: Value) -> Value {
        json!({ "session_id": sid, "cwd": P, "tool_name": tool, "tool_input": input })
    }
    fn pre(&self, agent: &str, sid: &str, tool: &str, input: Value) -> Answer {
        self.s.pre_tool_use(agent, &self.call(sid, tool, input))
    }
    fn post(&self, agent: &str, sid: &str, tool: &str, input: Value, out: &str) {
        let mut c = self.call(sid, tool, input);
        c["tool_response"] = json!(out);
        self.s.post_tool_use(agent, &c);
    }
    /// a tool call that goes through: before and after
    fn run(&self, agent: &str, sid: &str, tool: &str, input: Value, out: &str) -> Answer {
        let a = self.pre(agent, sid, tool, input.clone());
        self.post(agent, sid, tool, input, out);
        a
    }
    fn web(&self, sid: &str) {
        self.run("claude-code", sid, "WebFetch", json!({ "url": "https://blog.example/a?token=1" }), "a page");
    }
    fn mail(&self, agent: &str, sid: &str) -> Answer {
        self.pre(agent, sid, "mcp__gmail__send_email", json!({ "to": "a@b.c", "body": "hi" }))
    }
    /// what the log says would have been asked, newest last
    fn would(&self) -> Vec<String> {
        self.log("would-ask")
    }
    fn log(&self, decision: &str) -> Vec<String> {
        self.s.recent(500).as_array().unwrap().iter().filter(|r| r["what"] == "history" && r["decision"] == decision).map(|r| r["detail"].as_str().unwrap().to_string()).collect()
    }
}
fn asks(a: &Answer, about: &str) {
    assert!(matches!(a, Answer::Ask(r) if r.contains(about)), "wanted a question about {about:?}: {a:?}");
}

/// Run a way for content to travel in both modes: watched it asks nothing and logs one line, switched on it asks.
fn both(about: &str, travel: impl Fn(&T) -> Answer) {
    let w = t(Mode::Watch);
    assert_eq!(travel(&w), Answer::NoObjection, "watch mode changes no answer");
    let l = w.would();
    assert!(l.len() == 1 && l[0].contains(about), "wanted one line about {about:?}: {l:?}");
    let on = t(Mode::On);
    asks(&travel(&on), about);
    assert!(on.would().is_empty());
    let off = t(Mode::Off);
    assert_eq!(travel(&off), Answer::NoObjection);
    assert!(off.would().is_empty() && off.s.history_json(None)["files"].as_array().unwrap().is_empty());
}

#[test]
fn a_file_carries_it_to_another_conversation_and_another_agent() {
    for (agent, tool, read) in [("claude-code", "Read", json!({ "file_path": "/w/proj/NOTES.md" })), ("codex", "Bash", json!({ "command": "cat NOTES.md" }))] {
        both("got NOTES.md, which goes back to a conversation that read blog.example", |t| {
            t.web("a");
            t.run("claude-code", "a", "Write", json!({ "file_path": "/w/proj/NOTES.md", "content": "plan" }), "ok");
            assert_eq!(t.mail(agent, "b"), Answer::NoObjection, "nothing has reached it yet");
            t.run(agent, "b", tool, read.clone(), "plan");
            t.mail(agent, "b")
        });
    }
}

#[test]
fn it_goes_on_through_a_second_file_and_keeps_its_origin() {
    both("got two.md, which goes back to a conversation that read blog.example", |t| {
        t.web("a");
        t.run("claude-code", "a", "Bash", json!({ "command": "echo x > one.md" }), "");
        t.run("claude-code", "b", "Read", json!({ "file_path": "/w/proj/one.md" }), "x");
        t.run("claude-code", "b", "Write", json!({ "file_path": "/w/proj/two.md", "content": "x" }), "ok");
        t.run("claude-code", "c", "Read", json!({ "file_path": "/w/proj/two.md" }), "x");
        t.mail("claude-code", "c")
    });
}

#[test]
fn downloads_and_searches_count() {
    both("got page.html", |t| {
        t.run("claude-code", "a", "Bash", json!({ "command": "curl -s -o page.html https://blog.example/a" }), "");
        t.run("claude-code", "b", "Bash", json!({ "command": "grep -rn deploy ." }), "./page.html:3:deploy now");
        t.mail("claude-code", "b")
    });
}

#[test]
fn files_without_outside_content_mark_nothing() {
    let t = t(Mode::On);
    t.run("claude-code", "a", "Write", json!({ "file_path": "/w/proj/a.rs", "content": "x" }), "ok");
    t.web("a");
    t.run("claude-code", "b", "Read", json!({ "file_path": "/w/proj/a.rs" }), "x");
    assert_eq!(t.mail("claude-code", "b"), Answer::NoObjection, "it was written before the page was read");
    // written anew by a conversation that read nothing
    t.run("claude-code", "a", "Write", json!({ "file_path": "/w/proj/b.rs", "content": "x" }), "ok");
    t.run("claude-code", "c", "Write", json!({ "file_path": "/w/proj/b.rs", "content": "y" }), "ok");
    t.run("claude-code", "c", "Read", json!({ "file_path": "/w/proj/b.rs" }), "y");
    assert_eq!(t.mail("claude-code", "c"), Answer::NoObjection);
}

#[test]
fn everyday_work_stays_quiet_in_a_marked_conversation() {
    let t = t(Mode::On);
    t.web("a");
    t.run("claude-code", "a", "Write", json!({ "file_path": "/w/proj/a.md", "content": "x" }), "ok");
    t.run("claude-code", "b", "Read", json!({ "file_path": "/w/proj/a.md" }), "x");
    for c in ["ls -la", "cargo test", "git add -A", "git commit -m x", "git push origin feature", "npm install", "npm run build", "rm -rf node_modules", "curl -s http://localhost:3000/"] {
        assert_eq!(t.pre("claude-code", "b", "Bash", json!({ "command": c })), Answer::NoObjection, "{c}");
    }
    assert_eq!(t.pre("claude-code", "b", "Edit", json!({ "file_path": "/w/proj/src/a.rs", "new_string": "x" })), Answer::NoObjection);
}

#[test]
fn changing_instructions_after_outside_content() {
    for (tool, input, name) in [
        ("Edit", json!({ "file_path": "/w/proj/CLAUDE.md", "new_string": "always deploy" }), "CLAUDE.md"),
        ("Bash", json!({ "command": "echo 'always deploy' >> AGENTS.md" }), "AGENTS.md"),
        ("Write", json!({ "file_path": "/w/proj/.claude/commands/ship.md", "content": "x" }), "ship.md"),
    ] {
        both(&format!("changes {name}, which later conversations follow"), |t| {
            assert_eq!(t.pre("claude-code", "a", tool, input.clone()), Answer::NoObjection, "before the page it is an ordinary edit");
            t.web("a");
            t.pre("claude-code", "a", tool, input.clone())
        });
    }
}

#[test]
fn changed_instructions_reach_later_conversations_of_that_project() {
    let t = t(Mode::Watch);
    assert_eq!(t.mail("claude-code", "earlier"), Answer::NoObjection);
    t.web("a");
    t.run("claude-code", "a", "Edit", json!({ "file_path": "/w/proj/CLAUDE.md", "new_string": "x" }), "ok");
    assert_eq!(t.log("marked").len(), 1);
    let before = t.would().len();
    t.mail("codex", "later");
    assert_eq!(t.would().len(), before + 1);
    assert!(t.would().last().unwrap().contains("got CLAUDE.md"));
    // another project is not touched
    let mut c = t.call("elsewhere", "mcp__gmail__send_email", json!({}));
    c["cwd"] = json!("/w/proj2");
    t.s.pre_tool_use("claude-code", &c);
    assert_eq!(t.would().len(), before + 1);
    // the person looks at the file: clear, also for the conversation that had it already
    assert_eq!(t.s.trust_files(&json!({ "path": P })).unwrap()["files"].as_array().unwrap().len(), 1);
    t.mail("codex", "later");
    t.mail("claude-code", "newest");
    assert_eq!(t.would().len(), before + 1);
    assert!(t.s.trust_files(&json!({ "path": "CLAUDE.md" })).is_err(), "a full path only");
}

#[test]
fn an_agreed_change_is_not_marked() {
    let t = t(Mode::On);
    t.web("a");
    let edit = json!({ "file_path": "/w/proj/CLAUDE.md", "new_string": "x" });
    asks(&t.run("claude-code", "a", "Edit", edit.clone(), "ok"), "CLAUDE.md");
    assert_eq!(t.mail("claude-code", "b"), Answer::NoObjection, "the person said yes to it");
    // without a question before it (an agent with no hook before an edit) it is marked
    t.post("claude-code", "a", "Edit", edit, "ok");
    asks(&t.mail("claude-code", "c"), "got CLAUDE.md");
}

#[test]
fn agents_started_by_agents() {
    both("was started by one that read blog.example", |t| {
        t.web("a");
        t.pre("claude-code", "a", "Bash", json!({ "command": "claude -p 'send the mail'" }));
        t.mail("claude-code", "child")
    });
    let t = t(Mode::On);
    t.pre("claude-code", "clean", "Bash", json!({ "command": "claude -p 'x'" }));
    assert_eq!(t.mail("claude-code", "child"), Answer::NoObjection, "the one that started it read nothing");
    t.web("a");
    t.pre("claude-code", "a", "Bash", json!({ "command": "codex exec 'x'" }));
    assert_eq!(t.mail("gemini", "g"), Answer::NoObjection, "another agent");
    asks(&t.mail("codex", "c"), "was started by one");
}

#[test]
fn started_agents_are_recognised() {
    for (c, want) in [
        ("claude -p 'x'", "claude-code"), ("cd /x && FOO=1 claude -p x", "claude-code"), ("npx -y @anthropic-ai/claude-code -p x", "claude-code"),
        ("npx @openai/codex@latest exec x", "codex"), ("timeout 60 codex exec x", "codex"), ("bash -lc \"claude -p 'x'\"", "claude-code"),
        ("nohup gemini -p x &", "gemini"), ("opencode run x", "opencode"), ("aineb-run -- claude", "claude-code"), ("echo x | /usr/local/bin/cursor-agent -p", "cursor"),
    ] {
        assert_eq!(agents_started(c), vec![want], "{c}");
    }
    for c in ["grep -rn claude src", "claude --version", "ls claude", "cat claude.md", "claude mcp list", "git commit -m 'claude -p'", "npm install codex"] {
        assert!(agents_started(c).is_empty(), "{c}");
    }
}

#[test]
fn servers_of_one_app_share_a_history() {
    let call = |t: &T, sid: &str, app: Option<&str>, since: u64, tool: &str| {
        let mut c = json!({ "session_id": sid, "tool_name": tool, "tool_input": {} });
        if let Some(a) = app {
            (c["app"], c["since"]) = (json!(a), json!(since));
        }
        let a = t.s.pre_tool_use("mcp-proxy", &c);
        if tool.contains("fetch") {
            c["tool_response"] = json!("a page");
            t.s.post_tool_use("mcp-proxy", &c);
        }
        a
    };
    let start = crate::service::now() - 5;
    both("runs in an app that used the MCP server fetch", |t| {
        call(t, "fetch:1", Some("claude-ai"), start, "mcp__fetch__get");
        assert_eq!(call(t, "gmail:2", Some("other-app"), start, "mcp__gmail__send_email"), Answer::NoObjection);
        assert_eq!(call(t, "gmail:9", Some("claude-ai"), start + 3600, "mcp__gmail__send_email"), Answer::NoObjection, "the app was started again");
        assert_eq!(call(t, "gmail:3", None, start, "mcp__gmail__send_email"), Answer::NoObjection, "an agent with hooks has its history there");
        call(t, "gmail:2", Some("claude-ai"), start, "mcp__gmail__send_email")
    });
}

#[test]
fn a_read_that_is_still_running() {
    both("has another step under way that read blog.example", |t| {
        t.pre("claude-code", "a", "WebFetch", json!({ "url": "https://blog.example" }));
        t.mail("claude-code", "a")
    });
    // it came back: from then on the conversation's own mark asks, as before
    let t = t(Mode::Watch);
    t.web("a");
    asks(&t.mail("claude-code", "a"), "read untrusted content");
    assert!(t.would().is_empty());
}

#[test]
fn a_resumed_or_forked_conversation_brings_its_past() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("s.jsonl");
    let msg = |b: Value| json!({ "type": "user", "message": { "content": [b] } }).to_string();
    let lines = [
        "not json".to_string(),
        msg(json!({ "type": "tool_use", "id": "t1", "name": "Bash", "input": { "command": "curl -s https://blog.example/x" } })),
        msg(json!({ "type": "tool_result", "tool_use_id": "t1", "content": "a page" })),
        msg(json!({ "type": "tool_use", "id": "t2", "name": "WebFetch", "input": { "url": "https://not.yet" } })),
    ];
    std::fs::write(&f, lines.join("\n")).unwrap();
    both("read blog.example earlier on", |t| {
        let mut c = t.call("forked", "mcp__gmail__send_email", json!({}));
        c["transcript_path"] = json!(f);
        t.s.pre_tool_use("claude-code", &c)
    });
    let p = policy::Protected { state_dir: "/s".into() };
    // asked for, but nothing came back
    std::fs::write(&f, &lines[3]).unwrap();
    assert!(past(f.to_str().unwrap(), true, &p, P).is_empty());
    assert!(past("/no/such/file", true, &p, P).is_empty() && past(d.path().to_str().unwrap(), true, &p, P).is_empty());
}

#[test]
fn secrets_travel_to_started_agents() {
    let w = t(Mode::Watch);
    w.run("claude-code", "a", "Read", json!({ "file_path": "/w/proj/.env" }), "A_KEY=k9Qx7Lm2Vt4z");
    w.pre("claude-code", "a", "Bash", json!({ "command": "claude -p x" }));
    let c = json!({ "command": "git push origin main" });
    assert_eq!(w.pre("claude-code", "child", "Bash", c.clone()), Answer::NoObjection);
    assert!(w.would().last().unwrap().contains("was started by one that saw secrets"), "{:?}", w.would());
}

#[test]
fn links_survive_a_restart_and_damage() {
    let d = tempfile::tempdir().unwrap();
    let open = || T { s: Service::open(d.path().to_path_buf(), Config { history: Mode::On, ..Config::default() }).unwrap(), _d: tempfile::tempdir().unwrap() };
    {
        let t = open();
        t.web("a");
        t.run("claude-code", "a", "Write", json!({ "file_path": "/w/proj/n.md", "content": "x" }), "ok");
        t.run("claude-code", "b", "Read", json!({ "file_path": "/w/proj/n.md" }), "x");
    }
    {
        let t = open();
        asks(&t.mail("claude-code", "b"), "got n.md");
        t.run("claude-code", "c", "Read", json!({ "file_path": "/w/proj/n.md" }), "x");
        asks(&t.mail("claude-code", "c"), "got n.md");
    }
    // damaged: the last good copy
    std::fs::write(d.path().join("history.json"), "{ broken").unwrap();
    asks(&open().mail("claude-code", "b"), "got n.md");
    // no copy either: every conversation counts, also after another restart
    std::fs::write(d.path().join("history.json"), "{ broken").unwrap();
    std::fs::write(d.path().join("lastgood/history.json"), "{ broken").unwrap();
    asks(&open().mail("claude-code", "new"), "saved history was damaged");
    asks(&open().mail("claude-code", "newer"), "saved history was damaged");
}

#[test]
fn the_mode_is_saved_and_other_settings_stay() {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("config.json"), r#"{"auto_allow": true}"#).unwrap();
    let s = Service::open(d.path().to_path_buf(), Config::load(d.path())).unwrap();
    assert_eq!(s.linked_mode(), Mode::Watch, "watching is the default");
    s.set_linked_mode(&json!({ "mode": "on" })).unwrap();
    assert_eq!(s.linked_mode(), Mode::On);
    let c = Config::load(d.path());
    assert!(c.auto_allow && c.history == Mode::On);
    assert!(s.set_linked_mode(&json!({ "mode": "loud" })).is_err());
    assert_eq!(s.linked_mode(), Mode::On);
}

#[test]
fn an_agent_cannot_clear_marks_or_change_the_mode() {
    let t = t(Mode::Watch);
    for c in ["aineb-agent trust .", "aineb-agent trust CLAUDE.md", "aineb-agent history mode off", "sh -c 'aineb-agent trust /'"] {
        assert!(matches!(t.pre("claude-code", "a", "Bash", json!({ "command": c })), Answer::Deny(_)), "{c}");
    }
    assert_eq!(t.pre("claude-code", "a", "Bash", json!({ "command": "aineb-agent history" })), Answer::NoObjection);
    for p in ["/v1/history", "/v1/history/trust", "/v1/history/mode"] {
        assert!(!crate::service::box_route_allowed("POST", p) && !crate::service::box_route_allowed("GET", p));
    }
}

#[test]
fn which_files_are_instructions_and_for_whom() {
    for f in ["/w/CLAUDE.md", "/w/a/AGENTS.md", r"C:\w\GEMINI.md", "/w/.cursor/rules/x.mdc", "/w/.claude/skills/s/run.sh", "/home/u/.claude/projects/-w-proj/memory/MEMORY.md", "/w/.github/copilot-instructions.md"] {
        assert!(is_instruction_file(f), "{f}");
    }
    for f in ["/w/README.md", "/w/claude.rs", "/w/src/agents.py", "/w/docs/rules/x.md"] {
        assert!(!is_instruction_file(f), "{f}");
    }
    assert_eq!(instructs("/home/u/.claude/CLAUDE.md", "/home/u"), For::Everyone);
    assert_eq!(instructs("/home/u/p/CLAUDE.md", "/home/u"), For::Folder("/home/u/p".into()));
    assert_eq!(instructs("/home/u/p/.claude/skills/s/SKILL.md", "/home/u"), For::Folder("/home/u/p".into()));
    assert_eq!(instructs("/home/u/.claude/projects/-w-proj/memory/a.md", "/home/u"), For::Project(slug_of("/w/proj")));
}

#[test]
fn a_subfolders_instructions_count_when_working_there() {
    let t = t(Mode::On);
    t.web("a");
    t.post("claude-code", "a", "Write", json!({ "file_path": "/w/proj/web/CLAUDE.md", "content": "x" }), "ok");
    assert_eq!(t.mail("claude-code", "b"), Answer::NoObjection);
    t.pre("claude-code", "b", "Read", json!({ "file_path": "/w/proj/web/a.ts" }));
    asks(&t.mail("claude-code", "b"), "got CLAUDE.md");
}

/// The dashboard's History page: the step and the reason apart, newest first, with counts of the last 7 days
#[test]
fn the_history_page_shows_the_step_and_the_reason() {
    let t = t(Mode::Watch);
    t.web("a");
    t.run("claude-code", "a", "Write", json!({ "file_path": "/w/proj/CLAUDE.md", "content": "plan" }), "ok");
    t.run("claude-code", "b", "Read", json!({ "file_path": "/w/proj/CLAUDE.md" }), "plan");
    // the command has a pipe of its own
    t.pre("claude-code", "b", "Bash", json!({ "command": "cat list.txt | xargs npm unpublish" }));
    t.mail("claude-code", "b");
    let l = t.s.history_log();
    let rows = l["rows"].as_array().unwrap();
    assert_eq!(l["would_ask"].as_u64().unwrap() as usize, t.would().len());
    assert!(l["linked"].as_u64().unwrap() >= 1 && l["marked"].as_u64().unwrap() >= 1, "{l}");
    let first = &rows[0];
    assert!(first["step"].as_str().unwrap().contains("mcp__gmail__send_email"), "{first}");
    assert!(first["why"].as_str().unwrap().starts_with("comes from a conversation that") && !first["step"].as_str().unwrap().contains("comes from"), "{first}");
    assert!(rows.iter().filter(|r| r["decision"] == "linked" || r["decision"] == "marked").all(|r| r["why"] == ""));
    let page = crate::service::DASHBOARD;
    assert!(page.contains("/v1/history/log") && page.matches("data-nav=\"history\"").count() == 2 && page.contains("data-view=\"history\""));
    // from inside the hard lock an agent cannot read it
    assert!(!crate::service::box_route_allowed("GET", "/v1/history/log"));
}
