//! Linked history: what an agent read follows it into other conversations, other agents and files.
//!
//! The engine's mark ("this conversation read outside content") belongs to one conversation of one agent. Text from a
//! web page can still travel: through a file another conversation reads, through CLAUDE.md, which every later
//! conversation loads, through an agent that an agent starts, or from one MCP server of an app to the next. This file
//! keeps those links, so that a conversation counts as exposed when what it works with came from one that was.
//!
//! The mode (`history` in config.json):
//!   * `watch` (default): nothing is asked or refused because of a link. What would have been asked is written to the
//!     log ("history", "would-ask"), so its cost can be judged first (`aineb-agent stats`).
//!   * `on`: it is asked.
//!   * `off`: nothing is recorded.
//!
//! The links are kept apart from the engine's own mark, which is never lifted: a person may clear a link after looking
//! at the file (`aineb-agent trust`).
//!
//! What it does not see: a file written by a program the agent runs (`python3 build.py`), and a file that is read by
//! one. The hooks see the command, not what it does.

use crate::policy;
use crate::state::Kept;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Links older than this are dropped, like saved conversations.
const KEEP_SECS: u64 = 30 * 86400;
const MAX_FILES: usize = 5000;
const MAX_TALKS: usize = 5000;
/// A conversation that begins this long after an agent was told to start one counts as the one it started.
const START_SECS: u64 = 600;
/// An outside read that never reported back stops counting after this.
const RUNNING_SECS: u64 = 120;
/// The most of a conversation's saved messages that is looked through.
const MAX_TRANSCRIPT: u64 = 16 << 20;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Off,
    #[default]
    Watch,
    On,
}

/// What a conversation counts as having seen, and why, in words that follow "a conversation that ...".
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mark {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outside: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets: Option<String>,
}
impl Mark {
    pub fn is_empty(&self) -> bool {
        self.outside.is_none() && self.secrets.is_none()
    }
    /// Only ever adds; the first reason stays.
    fn join(&mut self, o: &Mark) -> bool {
        let before = (self.outside.is_some(), self.secrets.is_some());
        self.outside = self.outside.take().or_else(|| o.outside.clone());
        self.secrets = self.secrets.take().or_else(|| o.secrets.clone());
        before != (self.outside.is_some(), self.secrets.is_some())
    }
}

/// A file that a conversation wrote after it had read outside content.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct FileMark {
    /// what that conversation had read
    from: String,
    /// its label in the log
    by: String,
    ts: u64,
}

/// A conversation.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Talk {
    first: u64,
    last: u64,
    /// what it read itself first ("read blog.example")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    own: Option<String>,
    /// what reached it from elsewhere, by the file it came through ("" = not through a file)
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    links: HashMap<String, Mark>,
}

/// An exposed conversation told its shell to start an agent.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Started {
    agent: String,
    /// None: the command changes folder first, so any will do
    cwd: Option<String>,
    mark: Mark,
    ts: u64,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Data {
    files: HashMap<String, FileMark>,
    talks: HashMap<String, Talk>,
    started: Vec<Started>,
    /// the saved links could not be read: until then every conversation counts as exposed
    careful_until: u64,
}

/// The servers of one MCP-only app.
#[derive(Default)]
struct App {
    outside: Option<(u64, String)>,
    secrets: Option<(u64, String)>,
}

#[derive(Default)]
struct Inner {
    d: Data,
    apps: HashMap<String, App>,
    /// outside reads that have not come back yet
    running: HashMap<[u8; 32], Vec<(u64, String)>>,
    /// instruction files a conversation was about to change when the person was asked
    asked: HashSet<([u8; 32], String)>,
}

pub struct History {
    path: PathBuf,
    inner: Mutex<Inner>,
}

fn hex(k: &[u8; 32]) -> String {
    aineb_core::canary::hex(k)
}

/// Files that agents load by themselves as instructions, so a line planted there reaches every later conversation.
pub fn is_instruction_file(path: &str) -> bool {
    let p = path.replace('\\', "/").to_ascii_lowercase();
    let name = p.rsplit('/').next().unwrap_or("");
    matches!(name, "claude.md" | "claude.local.md" | "agents.md" | "agents.override.md" | "gemini.md" | ".cursorrules" | ".windsurfrules" | "copilot-instructions.md" | "skill.md")
        || ["/.claude/commands/", "/.claude/skills/", "/.claude/agents/", "/.claude/rules/", "/.claude/output-styles/", "/.cursor/rules/", "/.cursor/commands/", "/.codex/skills/", "/.codex/prompts/", "/.agents/skills/", "/.gemini/commands/", "/.opencode/command", "/.opencode/agent", "/opencode/command", "/opencode/agent"]
            .iter()
            .any(|d| p.contains(d))
        || p.contains("/.claude/projects/") && p.contains("/memory/")
}

/// Whose conversations load an instruction file.
#[derive(Debug, PartialEq)]
enum For {
    /// it is in the home folder's own agent settings
    Everyone,
    Folder(String),
    /// Claude Code's memory of one project, by the name Claude Code gives its folder
    Project(String),
}
fn instructs(path: &str, home: &str) -> For {
    let p = path.replace('\\', "/");
    if let Some((slug, _)) = p.split_once("/.claude/projects/").and_then(|(_, r)| r.split_once("/memory/")) {
        return For::Project(slug.into());
    }
    let dir = [".claude", ".cursor", ".codex", ".agents", ".gemini", ".opencode", ".github", ".config"]
        .iter()
        .filter_map(|d| p.find(&format!("/{d}/")))
        .min()
        .map(|i| p[..i].to_string())
        .unwrap_or_else(|| p.rsplit_once('/').map(|(d, _)| d.to_string()).unwrap_or_default());
    if dir == home.replace('\\', "/").trim_end_matches('/') {
        For::Everyone
    } else {
        For::Folder(dir)
    }
}
fn slug_of(cwd: &str) -> String {
    cwd.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect()
}

fn below(path: &str, dir: &str) -> bool {
    let (p, d) = (path.replace('\\', "/"), dir.replace('\\', "/"));
    let d = d.trim_end_matches('/');
    p == d || p.strip_prefix(d).is_some_and(|r| r.starts_with('/'))
}

/// The agents a shell command starts, by the names the hooks use.
pub fn agents_started(cmd: &str) -> Vec<&'static str> {
    fn go(cmd: &str, depth: u8, out: &mut Vec<&'static str>) {
        const WRAPPERS: &[&str] = &["env", "nohup", "npx", "bunx", "pnpx", "timeout", "time", "sudo", "xargs", "setsid", "nice", "stdbuf", "exec", "command", "run", "aineb-run", "aineb-agent", "costorah"];
        for words in policy::shell_words(cmd) {
            let base = |w: &str| w.rsplit(['/', '\\']).next().unwrap_or(w).trim_end_matches(".exe").trim_end_matches(".cmd").to_ascii_lowercase();
            let mut rest = words.iter().skip_while(|w| {
                w.contains('=') || w.starts_with('-') || WRAPPERS.contains(&base(w).as_str()) || w.trim_end_matches(['s', 'm', 'h']).parse::<f64>().is_ok()
            });
            let Some(first) = rest.next() else { continue };
            let name = base(first);
            if matches!(name.as_str(), "sh" | "bash" | "zsh" | "dash" | "fish") && depth < 4 {
                rest.filter(|w| w.contains(char::is_whitespace)).for_each(|w| go(w, depth + 1, out));
                continue;
            }
            let args: Vec<&str> = rest.map(String::as_str).collect();
            // looking at the program starts no conversation
            if args.iter().any(|a| matches!(*a, "--version" | "-v" | "--help" | "-h")) || matches!(args.first(), Some(&("mcp" | "config" | "update" | "doctor" | "login" | "logout" | "auth"))) {
                continue;
            }
            let agent = match name.split('@').next().filter(|n| !n.is_empty()).unwrap_or(&name) {
                "claude" | "claude-code" => "claude-code",
                "codex" => "codex",
                "gemini" | "gemini-cli" => "gemini",
                "opencode" | "opencode-ai" => "opencode",
                "cursor-agent" => "cursor",
                _ => continue,
            };
            if !out.contains(&agent) {
                out.push(agent);
            }
        }
    }
    let mut out = vec![];
    go(cmd, 0, &mut out);
    out
}

/// Where outside content came from, in a few words: a host or a server's name, never a full address.
pub fn source(tool: &str, input: &Value, injection: bool) -> String {
    if let Some(server) = tool.strip_prefix("mcp__").and_then(|t| t.split("__").next()) {
        return format!("used the MCP server {server}");
    }
    if tool == "WebSearch" {
        return "searched the web".into();
    }
    let host = crate::egress::hosts_in_text(&policy::subject(tool, input)).into_iter().find(|h| !crate::egress::this_computer(h));
    match host {
        Some(h) => format!("read {h}"),
        None if injection => "read text that looked like planted instructions".into(),
        None => "read content from outside this computer".into(),
    }
}

/// The files a call writes, with links followed.
pub fn written(tool: &str, input: &Value, cwd: &str) -> Vec<String> {
    if matches!(tool, "Write" | "Edit" | "MultiEdit" | "NotebookEdit") {
        return policy::named_files(tool, input, cwd);
    }
    let Some(cmd) = command(tool, input) else { return vec![] };
    let mut out = policy::written_files(&cmd, cwd);
    for words in policy::shell_words(&cmd) {
        let to: &[&str] = match words.first().map(String::as_str) {
            Some("curl") => &["-o", "--output"],
            Some("wget") => &["-O", "--output-document"],
            _ => continue,
        };
        out.extend(words.windows(2).filter(|w| to.contains(&w[0].as_str()) && w[1] != "-").filter_map(|w| policy::resolve(&w[1], cwd)));
    }
    out
}

pub fn command(tool: &str, input: &Value) -> Option<String> {
    let sh = policy::shell_input(tool, input);
    sh.as_ref().or(matches!(tool, "Bash" | "PowerShell").then_some(input)).and_then(|i| i["command"].as_str()).map(String::from)
}

/// What the messages a conversation begins with already showed the agent: a resumed or forked conversation can have a
/// new id and an old past. Reads the agent's own record (Claude Code: `transcript_path`, one JSON message a line).
pub fn past(transcript: &str, mcp_untrusted: bool, p: &policy::Protected, cwd: &str) -> Mark {
    use std::io::{BufRead, Read};
    // a pipe would keep the call waiting
    let Some(f) = std::fs::metadata(transcript).ok().filter(|m| m.is_file()).and_then(|_| std::fs::File::open(transcript).ok()) else { return Mark::default() };
    let mut uses: HashMap<String, (String, Value)> = HashMap::new();
    let mut m = Mark::default();
    for line in std::io::BufReader::new(f.take(MAX_TRANSCRIPT)).split(b'\n').map_while(Result::ok) {
        let Ok(v) = serde_json::from_slice::<Value>(&line) else { continue };
        for b in v["message"]["content"].as_array().into_iter().flatten() {
            match b["type"].as_str() {
                Some("tool_use") => {
                    if let (Some(id), Some(name)) = (b["id"].as_str(), b["name"].as_str()) {
                        uses.insert(id.into(), (name.into(), b["input"].clone()));
                    }
                }
                Some("tool_result") => {
                    let Some((tool, input)) = b["tool_use_id"].as_str().and_then(|id| uses.remove(id)) else { continue };
                    let o = crate::judge::observe(mcp_untrusted, p, &json!({ "tool_name": tool, "tool_input": input, "tool_response": b["content"], "cwd": cwd }));
                    m.join(&Mark {
                        outside: o.outside.then(|| format!("{} earlier on", source(&tool, &input, !o.injection.is_empty()))),
                        secrets: (o.secrets && !b["content"].to_string().contains(crate::keys::MARK)).then(|| "saw secrets earlier on".into()),
                    });
                }
                _ => {}
            }
        }
        if m.outside.is_some() && m.secrets.is_some() {
            break;
        }
    }
    m
}

/// Commands that print the names of the files they find something in.
pub fn searches(cmd: &str) -> bool {
    policy::shell_words(cmd).iter().any(|w| matches!(w.first().map(String::as_str), Some("grep" | "egrep" | "rg" | "ag" | "ack")))
}

impl History {
    /// Returns what went wrong with the saved links, if anything.
    pub fn open(dir: &Path, now: u64) -> (History, Option<String>) {
        let path = dir.join("history.json");
        let parse = |t: &str| serde_json::from_str::<Data>(t).map_err(|e| e.to_string());
        let (mut d, problem, lost) = match crate::state::read_kept(&path, |t| parse(t).map(|_| ())) {
            Kept::Missing => (Data::default(), None, false),
            Kept::Good(t) => (parse(&t).unwrap_or_default(), None, false),
            Kept::Old(t, e) => (parse(&t).unwrap_or_default(), Some(format!("{e}; the last good copy is used")), false),
            Kept::Lost(e) => {
                let _ = std::fs::rename(&path, dir.join(format!("setaside-{now}-history.json")));
                (Data { careful_until: now + 86400, ..Data::default() }, Some(format!("{e}; for the next 24 hours every conversation counts as having read outside content in the linked history")), true)
            }
        };
        let cut = now.saturating_sub(KEEP_SECS);
        d.files.retain(|_, f| f.ts >= cut);
        d.talks.retain(|_, t| t.last >= cut);
        let h = History { path, inner: Mutex::new(Inner { d, ..Inner::default() }) };
        if lost {
            h.save(&h.inner.lock().unwrap());
        }
        (h, problem)
    }

    fn save(&self, i: &Inner) {
        let text = serde_json::to_string(&i.d).unwrap();
        if let Err(e) = crate::state::write_private(&self.path, text.as_bytes()).and_then(|_| crate::state::keep(&self.path.with_file_name("lastgood").join("history.json"), &text)) {
            eprintln!("costorah: could not save the linked history: {e}");
        }
    }

    /// A call of this conversation. For a new one, `past` is asked what it already knows, and what follows from how
    /// it began is linked. Returns what was newly linked.
    pub fn meet(&self, k: &[u8; 32], agent: &str, cwd: &str, named: &[String], now: u64, past: impl FnOnce() -> Mark) -> Vec<Mark> {
        let id = hex(k);
        // a long record takes a moment to read, and other conversations need not wait for it
        let past = if self.inner.lock().unwrap().d.talks.contains_key(&id) { Mark::default() } else { past() };
        let mut i = self.inner.lock().unwrap();
        let known = i.d.talks.contains_key(&id);
        let before = i.d.talks.get(&id).map(|t| t.last).unwrap_or(0);
        let mut found: Vec<(String, Mark)> = vec![];
        if !known {
            i.d.started.retain(|s| now.saturating_sub(s.ts) <= START_SECS);
            if let Some(s) = i.d.started.iter().find(|s| s.agent == agent && s.cwd.as_deref().is_none_or(|c| c == cwd)) {
                found.push((String::new(), s.mark.clone()));
            }
            found.push((String::new(), past));
        }
        let first = i.d.talks.get(&id).map(|t| t.first).unwrap_or(now);
        // instructions changed before this conversation began are in front of it already
        let home = crate::state::home().to_string_lossy().into_owned();
        for (path, f) in i.d.files.iter().filter(|(p, f)| f.by != id[..8] && is_instruction_file(p)) {
            let loaded = match instructs(path, &home) {
                For::Everyone => f.ts <= first,
                For::Project(slug) => f.ts <= first && slug_of(cwd) == slug,
                // a subfolder's own instructions are loaded when the agent works on a file there
                For::Folder(d) => if below(cwd, &d) { f.ts <= first } else { named.iter().any(|n| below(n, &d)) },
            };
            if loaded {
                found.push((path.clone(), Mark { outside: Some(through(path, f)), secrets: None }));
            }
        }
        let t = i.d.talks.entry(id).or_insert(Talk { first: now, ..Talk::default() });
        t.last = now;
        let new: Vec<Mark> = found.into_iter().filter(|(_, m)| !m.is_empty()).filter_map(|(p, m)| t.links.entry(p).or_default().join(&m).then_some(m)).collect();
        // a save for every call would be a lot of writing: only when something changed, or once an hour
        if !known || !new.is_empty() || now.saturating_sub(before) > 3600 {
            if i.d.talks.len() > MAX_TALKS {
                let oldest = i.d.talks.iter().filter(|(_, t)| t.own.is_none() && t.links.is_empty()).min_by_key(|(_, t)| t.last).or_else(|| i.d.talks.iter().min_by_key(|(_, t)| t.last)).map(|(k, _)| k.clone());
                oldest.and_then(|k| i.d.talks.remove(&k));
            }
            self.save(&i);
        }
        new
    }

    /// What reached this conversation from elsewhere, and from outside reads that are still running.
    pub fn linked(&self, k: &[u8; 32], now: u64) -> Mark {
        let i = self.inner.lock().unwrap();
        let mut m = Mark::default();
        if let Some(t) = i.d.talks.get(&hex(k)) {
            let mut l: Vec<_> = t.links.iter().collect();
            l.sort_by(|a, b| a.0.cmp(b.0)); // the same reason every time
            l.iter().for_each(|(_, x)| {
                m.join(x);
            });
        }
        if let Some((_, s)) = i.running.get(k).and_then(|r| r.iter().find(|(ts, _)| now.saturating_sub(*ts) <= RUNNING_SECS)) {
            m.join(&Mark { outside: Some(format!("has another step under way that {s}")), secrets: None });
        }
        if now < i.d.careful_until {
            m.join(&Mark { outside: Some("counts as having read outside content until tomorrow, because the saved history was damaged".into()), secrets: None });
        }
        m
    }

    /// What this conversation read itself, in words; the first one stays.
    pub fn own(&self, k: &[u8; 32], from: &str) {
        let mut i = self.inner.lock().unwrap();
        let t = i.d.talks.entry(hex(k)).or_default();
        if t.own.is_none() {
            t.own = Some(from.into());
            self.save(&i);
        }
    }

    /// Why this conversation counts as having read outside content, in the words its files are marked with.
    pub fn reason(&self, k: &[u8; 32], now: u64) -> String {
        let own = self.inner.lock().unwrap().d.talks.get(&hex(k)).and_then(|t| t.own.clone());
        own.or_else(|| self.linked(k, now).outside).unwrap_or_else(|| "read content from outside this computer".into())
    }

    pub fn running(&self, k: &[u8; 32], from: String, now: u64) {
        let mut i = self.inner.lock().unwrap();
        let r = i.running.entry(*k).or_default();
        r.retain(|(ts, _)| now.saturating_sub(*ts) <= RUNNING_SECS);
        r.push((now, from));
    }
    pub fn came_back(&self, k: &[u8; 32], from: &str) {
        let mut i = self.inner.lock().unwrap();
        if let Some(r) = i.running.get_mut(k) {
            if let Some(n) = r.iter().position(|(_, f)| f == from) {
                r.remove(n);
            }
            if r.is_empty() {
                i.running.remove(k);
            }
        }
    }

    /// The person is about to be asked about this change, so if it happens they agreed to it.
    pub fn asked(&self, k: &[u8; 32], files: &[String]) {
        let mut i = self.inner.lock().unwrap();
        i.asked.extend(files.iter().map(|f| (*k, f.clone())));
    }

    /// This conversation wrote these files. `from`: the outside content it had read, or None when it is not exposed.
    /// `whole`: the call replaced the file. Returns the files that are newly marked.
    pub fn wrote(&self, k: &[u8; 32], files: &[String], from: Option<&str>, whole: bool, now: u64) -> Vec<String> {
        let mut i = self.inner.lock().unwrap();
        let (mut new, mut changed) = (vec![], false);
        // through several files the reason would grow without end: name where it began
        let from = from.map(|f| f.rsplit(" goes back to a conversation that ").next().unwrap_or(f));
        for f in files {
            match from {
                _ if i.asked.remove(&(*k, f.clone())) => {}
                Some(from) => {
                    changed = true;
                    if i.d.files.insert(f.clone(), FileMark { from: from.into(), by: hex(k)[..8].into(), ts: now }).is_none() {
                        new.push(f.clone());
                    }
                }
                // written anew by a conversation that is not exposed: nothing of the old text is left
                None if whole => changed |= i.d.files.remove(f).is_some(),
                None => {}
            }
        }
        while i.d.files.len() > MAX_FILES {
            let oldest = i.d.files.iter().min_by_key(|(_, f)| f.ts).map(|(p, _)| p.clone()).unwrap();
            i.d.files.remove(&oldest);
        }
        if changed {
            self.save(&i);
        }
        new
    }

    /// This conversation read these files; `text` is what a search printed, with file names in it. Returns the link
    /// that is new.
    pub fn read(&self, k: &[u8; 32], files: &[String], search: Option<(&str, &str)>, now: u64) -> Option<Mark> {
        let mut i = self.inner.lock().unwrap();
        let mut hit = files.iter().find_map(|f| i.d.files.get(f).map(|m| (f.clone(), m.clone())));
        if let (None, Some((cwd, text))) = (&hit, search) {
            let text = &text[..text.floor_char_boundary(64 << 10)];
            let root = cwd.trim_end_matches(['/', '\\']);
            hit = i.d.files.iter().filter(|(p, _)| below(p, root)).take(500).find(|(p, _)| text.contains(p[root.len()..].trim_start_matches(['/', '\\']))).map(|(p, m)| (p.clone(), m.clone()));
        }
        let (path, f) = hit?;
        if f.by == hex(k)[..8] {
            return None; // its own file: it is marked for what it read itself
        }
        let m = Mark { outside: Some(through(&path, &f)), secrets: None };
        let t = i.d.talks.entry(hex(k)).or_insert(Talk { first: now, last: now, ..Talk::default() });
        let new = t.links.entry(path).or_default().join(&m);
        if new {
            self.save(&i);
        }
        new.then_some(m)
    }

    /// An exposed conversation starts agents with this command.
    pub fn starts(&self, cmd: &str, cwd: &str, mark: &Mark, now: u64) {
        let agents = agents_started(cmd);
        if agents.is_empty() || mark.is_empty() {
            return;
        }
        let moves = policy::shell_words(cmd).iter().any(|w| matches!(w.first().map(String::as_str), Some("cd" | "pushd"))) || cmd.contains("cd ");
        let words = |s: &Option<String>| s.as_ref().map(|s| format!("was started by one that {s}"));
        let mark = Mark { outside: words(&mark.outside), secrets: words(&mark.secrets) };
        let mut i = self.inner.lock().unwrap();
        i.d.started.retain(|s| now.saturating_sub(s.ts) <= START_SECS);
        for a in agents {
            i.d.started.push(Started { agent: a.into(), cwd: (!moves).then(|| cwd.to_string()), mark: mark.clone(), ts: now });
        }
        self.save(&i);
    }

    /// One server of an MCP-only app showed the app something.
    pub fn app_saw(&self, app: &str, m: &Mark, now: u64) {
        let mut i = self.inner.lock().unwrap();
        let a = i.apps.entry(app.into()).or_default();
        if let Some(s) = &m.outside {
            a.outside = Some((now, s.clone()));
        }
        if let Some(s) = &m.secrets {
            a.secrets = Some((now, s.clone()));
        }
    }
    /// What the app's other servers showed it while this one (running since `since`) was there. An app that is started
    /// again starts its servers again, so a mark ends with the run of the app it belongs to.
    pub fn app_seen(&self, app: &str, since: u64) -> Mark {
        let i = self.inner.lock().unwrap();
        let Some(a) = i.apps.get(app) else { return Mark::default() };
        let words = |x: &Option<(u64, String)>| x.as_ref().filter(|(ts, _)| since <= *ts).map(|(_, s)| format!("runs in an app that {s}"));
        Mark { outside: words(&a.outside), secrets: words(&a.secrets) }
    }

    /// The marked files, newest first, all or those under a folder.
    pub fn files(&self, under: Option<&str>) -> Vec<Value> {
        let i = self.inner.lock().unwrap();
        let mut v: Vec<_> = i.d.files.iter().filter(|(p, _)| under.is_none_or(|d| below(p, d))).collect();
        v.sort_by(|a, b| b.1.ts.cmp(&a.1.ts).then(a.0.cmp(b.0)));
        v.iter().map(|(p, f)| json!({ "path": p, "from": f.from, "by": f.by, "ts": f.ts, "instructions": is_instruction_file(p) })).collect()
    }

    /// The person looked at this file, or at everything in this folder. Conversations linked through those files are
    /// clear of them again; what a conversation read itself stays. Returns the files.
    pub fn trust(&self, path: &str) -> Vec<String> {
        let mut i = self.inner.lock().unwrap();
        let gone: Vec<String> = i.d.files.keys().filter(|p| below(p, path)).cloned().collect();
        i.d.files.retain(|p, _| !below(p, path));
        let mut links = 0;
        for t in i.d.talks.values_mut() {
            let n = t.links.len();
            t.links.retain(|p, _| p.is_empty() || !below(p, path));
            links += n - t.links.len();
        }
        if !gone.is_empty() || links > 0 {
            self.save(&i);
        }
        gone
    }
}

fn through(path: &str, f: &FileMark) -> String {
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    format!("got {name}, which goes back to a conversation that {}", f.from)
}

#[cfg(test)]
#[path = "history_tests.rs"]
mod tests;
