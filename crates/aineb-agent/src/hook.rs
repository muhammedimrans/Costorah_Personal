//! The hook program Claude Code runs before and after every tool call: `aineb-agent hook claude-code pre|post`.
//!
//! Field names checked against https://code.claude.com/docs/en/hooks (2026-12-16):
//!   input (stdin):  session_id, transcript_path, cwd, permission_mode, hook_event_name, tool_name, tool_input,
//!                   tool_use_id; PostToolUse adds `tool_response` (the tool's output) and `duration_ms`
//!   output (stdout, exit 0): {"hookSpecificOutput": {"hookEventName": "PreToolUse",
//!                   "permissionDecision": "allow"|"deny"|"ask", "permissionDecisionReason": "..."}}
//!   A "deny" holds in every permission mode, bypassPermissions included. An "allow" skips Claude Code's own
//!   prompt but not its deny rules. Exiting 0 with no output leaves the normal permission flow alone, which is
//!   what we do when Costorah has no objection (unless auto_allow is on).
//!
//! If the local service cannot be reached the hook never allows silently: it refuses what is always blocked, and
//! everything while the kill switch is on; for the rest it answers "ask" (or "deny" with fail_mode = deny). The hook itself never exits non-zero; the installer also sets `"onFailure": "block"` so a
//! crash or a timeout blocks the call (Claude Code 2.1.295 or later).

use crate::policy::{self, Verdict};
use crate::judge;
use crate::rules::RuleFile;
use crate::state::{self, Config, FailMode};
use crate::unrecorded;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

pub fn http(addr: &str, method: &str, path: &str, token: &str, body: &[u8], timeout: Duration) -> Result<(u16, Vec<u8>), String> {
    let sa: SocketAddr = addr.parse().map_err(|e| format!("bad address {addr}: {e}"))?;
    // the service listens on this computer only; tool calls and their output never go anywhere else
    if !sa.ip().is_loopback() {
        return Err(format!("{addr} is not an address on this computer"));
    }
    let mut s = TcpStream::connect_timeout(&sa, Duration::from_millis(1500)).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(timeout)).ok();
    s.set_write_timeout(Some(timeout)).ok();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nx-costorah-token: {token}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
    s.write_all(body).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let split = buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or("bad response")?;
    let status_line = String::from_utf8_lossy(&buf[..buf[..split].iter().position(|&c| c == b'\r').unwrap_or(split)]).to_string();
    let code = status_line.split(' ').nth(1).and_then(|c| c.parse().ok()).ok_or("bad status")?;
    Ok((code, buf[split + 4..].to_vec()))
}

/// The token for the local API. Outside the hard lock: the full token. Inside `aineb-run` the full token cannot be
/// read (hidden on Linux, refused by the profile on macOS), so the hooks use `box-token`, which the service accepts
/// only for tool-call checks and log events (`state::box_token`).
pub fn read_token() -> Result<String, String> {
    let dir = state::state_dir();
    let read = |name: &str| std::fs::read_to_string(dir.join(name)).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    if std::env::var_os("COSTORAH_SANDBOX").is_none() {
        if let Some(t) = read("token") {
            return Ok(t);
        }
    }
    read("box-token").ok_or_else(|| format!("{}: cannot read the token", dir.join("token").display()))
}

/// Map the service's answer to Claude Code's PreToolUse output. None = print nothing (no objection).
pub fn claude_output(decision: &str, reason: &str) -> Option<Value> {
    let d = match decision {
        "allow" | "deny" | "ask" => decision,
        "none" => return None,
        _ => "ask",
    };
    Some(json!({ "hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": d,
        "permissionDecisionReason": reason,
    }}))
}

/// Claude Code's output after a call: a note next to the tool's result, and the result to show in its place
/// (`updatedToolOutput`, the same shape as what came in; not for a call that failed). None = print nothing.
pub fn post_output(event: &str, context: &str, shown: Option<&Value>) -> Option<Value> {
    let shown = shown.filter(|v| !v.is_null() && event == "PostToolUse");
    if context.is_empty() && shown.is_none() {
        return None;
    }
    let mut o = json!({ "hookEventName": event });
    if !context.is_empty() {
        o["additionalContext"] = json!(context);
    }
    if let Some(v) = shown {
        o["updatedToolOutput"] = v.clone();
    }
    Some(json!({ "hookSpecificOutput": o }))
}

/// What the hook refuses by itself when the service does not answer: everything while the kill switch is on, and
/// what the built-in rules or the person's own rules always block. `call` is in the service's terms.
pub fn refused_anyway(call: &Value) -> Option<String> {
    let dir = state::state_dir();
    if state::kill_path(&dir).exists() {
        return Some(crate::service::KILLED.into());
    }
    let tool = call["tool_name"].as_str().unwrap_or("");
    let input = &call["tool_input"];
    let protected = policy::Protected { state_dir: dir.to_string_lossy().into_owned() };
    let user = RuleFile::new(&dir).current().0;
    let web = RuleFile::at(dir.join("cloud-rules.json"), "web rule").current().0;
    let c = judge::Context { protected: &protected, egress: &crate::egress::load(&dir), seen: Default::default(), user: &user, web: &web, cwd: call["cwd"].as_str().unwrap_or(""), keys: &crate::keys::around(call["cwd"].as_str().unwrap_or("")) };
    let a = judge::judge(tool, input, &c).a;
    if a.verdict != Verdict::Deny {
        return None;
    }
    Some(format!("Costorah blocked this: it {}.", a.reasons.join("; ")))
}

/// Why the service did not record a tool's output, if it did not.
pub fn not_recorded(result: &Result<(u16, Vec<u8>), String>) -> Option<String> {
    match result {
        Ok((200, _)) => None,
        Ok((code, _)) => Some(format!("HTTP {code}")),
        Err(e) => Some(e.clone()),
    }
}

fn unreachable_answer(cfg: &Config, input: &[u8], why: &str) -> Option<Value> {
    if let Some(r) = refused_anyway(&read_message(input).unwrap_or(Value::Null)) {
        return claude_output("deny", &r);
    }
    match cfg.fail_mode {
        FailMode::Ask => claude_output("ask", &format!("Costorah is not running ({why}), so this needs your OK. Start it with `aineb-agent serve`.")),
        FailMode::Deny => claude_output("deny", &format!("Costorah is not running ({why}) and is set to block tool calls until it is back.")),
    }
}

/// Cursor hooks (`~/.cursor/hooks.json`, format checked against Cursor's hooks docs 2026-12-16):
///   beforeShellExecution {command, cwd}             -> Bash
///   beforeMCPExecution   {tool_name, tool_input, mcp_server_name} -> mcp__<server>__<tool>
///   beforeReadFile       {file_path, content}       -> Read (no "ask" here: Costorah's ask becomes deny)
///   afterShellExecution  {command, output?}          -> recorded (GUESS: output field name not confirmed)
///   afterMCPExecution    {tool_name, tool_input, mcp_server_name, result_json} -> recorded
///   afterFileEdit        {file_path, edits}         -> recorded as Edit (GUESS: field names from Cursor's docs, not
///                        checked against a real install); an edit to a protected file quarantines the conversation
/// common: conversation_id (our session), generation_id, hook_event_name.
/// Output: {"permission": "allow"|"deny"|"ask", "user_message", "agent_message"}. Exit 2 = deny.
pub fn cursor_normalize(event: &str, v: &Value) -> Option<(bool, Value)> {
    let sid = v["conversation_id"].as_str().unwrap_or("");
    let s = |k: &str| v[k].as_str().unwrap_or("").to_string();
    let mcp_name = || format!("mcp__{}__{}", s("mcp_server_name"), s("tool_name"));
    let (pre, tool, input, resp) = match event {
        "shell" => (true, "Bash".to_string(), json!({ "command": s("command") }), Value::Null),
        "mcp" => (true, mcp_name(), v["tool_input"].clone(), Value::Null),
        "read" => (true, "Read".to_string(), json!({ "file_path": s("file_path") }), Value::Null),
        "shell-after" => (false, "Bash".to_string(), json!({ "command": s("command") }), v.get("output").or(v.get("stdout")).cloned().unwrap_or(Value::Null)),
        "mcp-after" => (false, mcp_name(), v["tool_input"].clone(), v.get("result_json").cloned().unwrap_or(Value::Null)),
        "edit-after" => (false, "Edit".to_string(), json!({ "file_path": s("file_path") }), Value::Null),
        _ => return None,
    };
    Some((pre, json!({ "session_id": sid, "tool_name": tool, "tool_input": input, "tool_response": resp })))
}

pub fn cursor_output(decision: &str, reason: &str) -> Value {
    let p = match decision {
        "deny" => "deny",
        // Cursor goes on by itself after "ask" when it runs without asking (`--force`, Auto-review), and beforeReadFile
        // has no "ask" at all. So a question is a refusal here, as for Codex: the person says yes on the dashboard, on
        // the phone or with an allow rule.
        "ask" => "deny",
        _ => "allow", // GUESS: Cursor's schema needs a permission; "allow" here does not skip Cursor's own approvals
    };
    let mut o = json!({ "permission": p });
    let full = if decision == "ask" { crate::agents::ask_refusal("Cursor", reason) } else { reason.to_string() };
    let reason = full.as_str();
    if !reason.is_empty() {
        o["user_message"] = json!(reason);
        o["agent_message"] = json!(reason);
    }
    o
}

/// The agent's message, for the agents whose hook decides whether a call goes on (all but Claude Code). An error is
/// a reason to refuse, never to go on with an empty call.
///
/// JavaScript agents can send half of an emoji (`\ud83d` without its other half), which JSON readers refuse. The
/// command itself would run with U+FFFD in that place, so that is what gets checked; bytes that are not UTF-8 too.
pub fn read_message(input: &[u8]) -> Result<Value, String> {
    let input = state::without_bom(input);
    let v: Value = serde_json::from_slice(input)
        .or_else(|_| serde_json::from_str(&replace_half_characters(&String::from_utf8_lossy(input))))
        .map_err(|e| format!("it is not valid JSON: {e}"))?;
    if v.is_object() {
        Ok(v)
    } else {
        Err("it is not a JSON object".into())
    }
}

/// `\uXXXX` escapes that are half of a character and miss their other half, replaced by `\ufffd`.
fn replace_half_characters(json: &str) -> String {
    let b = json.as_bytes();
    let unit = |i: usize| -> Option<u16> {
        let h = b.get(i..i + 6)?.strip_prefix(b"\\u")?;
        if !h.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        u16::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()
    };
    let mut out = String::with_capacity(json.len());
    let (mut i, mut copied) = (0, 0);
    while i < b.len() {
        if b[i] != b'\\' {
            i += 1;
            continue;
        }
        match unit(i) {
            Some(0xD800..=0xDBFF) if matches!(unit(i + 6), Some(0xDC00..=0xDFFF)) => i += 12,
            Some(0xD800..=0xDFFF) => {
                out.push_str(&json[copied..i]);
                out.push_str("\\ufffd");
                i += 6;
                copied = i;
            }
            // another escape: its second byte may be a backslash that starts nothing
            _ => i += 2,
        }
    }
    out.push_str(&json[copied..]);
    out
}

/// Does this call (in the service's terms) say what is about to happen? Without a tool name, or a shell call without
/// its command, there is nothing to check.
pub fn check_readable(call: &Value) -> Result<(), String> {
    let filled = |v: &Value| v.as_str().map(|s| !s.trim().is_empty()).unwrap_or(false);
    if !filled(&call["tool_name"]) {
        return Err("it names no tool".into());
    }
    if call["tool_name"] == "Bash" && !filled(&call["tool_input"]["command"]) {
        return Err("it has no command".into());
    }
    Ok(())
}

/// Why a call that could not be read was refused, for the person and the agent.
pub fn unreadable_reason(why: &str) -> String {
    format!("Costorah could not read this tool call ({why}), so it was refused. Ask the agent to try again in a simpler form.")
}

/// Put the refusal of an unreadable call in the activity log: the service refuses and logs a call without a tool
/// name. The hook's answer does not depend on it.
pub fn log_unreadable(cfg: &Config, path: &str) {
    let body = json!({ "session_id": "", "tool_name": "" }).to_string();
    if let Err(e) = read_token().and_then(|t| http(&cfg.listen, "POST", path, &t, body.as_bytes(), Duration::from_secs(5))) {
        eprintln!("costorah: could not log the refused call: {e}");
    }
}

/// Cursor's message in the service's terms, or why it cannot be checked.
fn read_cursor(event: &str, input: &[u8]) -> Result<Value, String> {
    let v = read_message(input)?;
    let (pre, mut norm) = cursor_normalize(event, &v).ok_or("unknown hook")?;
    if pre {
        check_readable(&norm)?;
        let needed = match event {
            "mcp" => "tool_name",
            "read" => "file_path",
            _ => "command",
        };
        if v[needed].as_str().unwrap_or("").trim().is_empty() {
            return Err(format!("it has no {needed}"));
        }
    }
    // Cursor's command line sends an empty `cwd`; the project is then the first workspace
    norm["cwd"] = [v.get("cwd"), v["workspace_roots"].get(0)].into_iter().flatten().find(|x| x.as_str().map(|s| !s.is_empty()).unwrap_or(false)).cloned().unwrap_or(Value::Null);
    Ok(norm)
}

fn run_cursor(event: &str, input: &[u8]) {
    let cfg = Config::load(&state::state_dir());
    let Some((pre, _)) = cursor_normalize(event, &Value::Null) else {
        eprintln!("unknown cursor hook {event}");
        return;
    };
    let path = if pre { "/v1/cursor/pre-tool-use" } else { "/v1/cursor/post-tool-use" };
    let norm = match read_cursor(event, input) {
        Ok(n) => n,
        Err(e) if pre => {
            log_unreadable(&cfg, path);
            println!("{}", cursor_output("deny", &unreadable_reason(&e)));
            return;
        }
        Err(e) => {
            eprintln!("costorah: could not record tool output: {e}");
            unrecorded::note(&state::state_dir(), "cursor", cfg.mcp_untrusted, &[], input);
            println!("{{}}");
            return;
        }
    };
    let body = serde_json::to_vec(&norm).unwrap();
    // long enough for the wait for your phone or the dashboard (config, at most 120 s) and the round trips around it
    let result = read_token().and_then(|t| http(&cfg.listen, "POST", path, &t, &body, Duration::from_secs(if pre { pre_wait(&cfg) } else { 20 })));
    if !pre {
        if let Some(e) = not_recorded(&result) {
            eprintln!("costorah: could not record tool output: {e}");
            unrecorded::note(&state::state_dir(), "cursor", cfg.mcp_untrusted, &[norm], input);
        }
        println!("{{}}");
        return;
    }
    let answer = match result {
        Ok((200, b)) => serde_json::from_slice::<Value>(&b).map_err(|_| "bad answer".to_string()),
        Ok((c, _)) => Err(format!("HTTP {c}")),
        Err(e) => Err(e),
    };
    let (d, r) = match answer {
        Ok(x) => (x["decision"].as_str().unwrap_or("ask").to_string(), x["reason"].as_str().unwrap_or("").to_string()),
        Err(e) => match (refused_anyway(&norm), cfg.fail_mode) {
            (Some(r), _) => ("deny".into(), r),
            (None, FailMode::Deny) => ("deny".into(), format!("Costorah is not running ({e}) and is set to block tool calls until it is back.")),
            (None, FailMode::Ask) => ("ask".into(), format!("Costorah is not running ({e}), so this needs your OK")),
        },
    };
    println!("{}", cursor_output(&d, &r));
}

/// Run the hook: read stdin, ask the service, print the answer. Always exits 0.
/// How long the hook waits for the service's answer to a PreToolUse call: the longest the service may hold a
/// question for the person, plus 20 s. Stays under the agent's own hook time limit (install::PRE_HOOK_TIMEOUT).
pub fn pre_wait(cfg: &Config) -> u64 {
    cfg.phone_wait_secs.max(cfg.dashboard_wait_secs).clamp(5, crate::install::MAX_WAIT_SECS) + 20
}

pub fn run(agent: &str, event: &str) {
    if crate::agents::AGENTS.iter().any(|(a, _)| *a == agent) {
        let mut input = Vec::new();
        let _ = std::io::stdin().read_to_end(&mut input);
        return crate::agents::run_hook(agent, event, &input);
    }
    if agent == "cursor" {
        let mut input = Vec::new();
        let _ = std::io::stdin().read_to_end(&mut input);
        return run_cursor(event, &input);
    }
    let mut input = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut input);
    let cfg = Config::load(&state::state_dir());
    let path = match (agent, event) {
        ("claude-code", "pre") => "/v1/claude-code/pre-tool-use",
        ("claude-code", "post") => "/v1/claude-code/post-tool-use",
        _ => {
            eprintln!("unknown hook {agent} {event}");
            return;
        }
    };
    // pre: long enough for the wait for your phone or the dashboard (config, at most 120 s) and the round trips
    let wait = Duration::from_secs(if event == "pre" { pre_wait(&cfg) } else { 20 });
    // half of an emoji or a byte that is not text would make the service refuse the whole message
    if serde_json::from_slice::<Value>(&input).is_err() {
        if let Ok(v) = read_message(&input) {
            input = v.to_string().into_bytes();
        }
    }
    let result = read_token().and_then(|t| http(&cfg.listen, "POST", path, &t, &input, wait));
    if event == "post" {
        // PostToolUse cannot un-run a tool. When the output looked like a prompt injection, add a warning to what
        // the agent sees (`additionalContext`). When the service was not told, a note is left for its next check.
        if let Some(e) = not_recorded(&result) {
            eprintln!("costorah: could not record tool output: {e}");
            let call = read_message(&input).ok();
            unrecorded::note(&state::state_dir(), agent, cfg.mcp_untrusted, call.as_slice(), &input);
        }
        if let Ok((200, body)) = result {
            let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let event = if read_message(&input).is_ok_and(|i| i["hook_event_name"] == "PostToolUseFailure") { "PostToolUseFailure" } else { "PostToolUse" };
            if let Some(c) = post_output(event, v["context"].as_str().unwrap_or(""), v.get("shown")) {
                println!("{c}");
            }
        }
        return;
    }
    let out = match result {
        Ok((200, body)) => match serde_json::from_slice::<Value>(&body) {
            Ok(v) => claude_output(v["decision"].as_str().unwrap_or("ask"), v["reason"].as_str().unwrap_or("")),
            Err(_) => unreachable_answer(&cfg, &input, "bad answer"),
        },
        Ok((code, _)) => unreachable_answer(&cfg, &input, &format!("HTTP {code}")),
        Err(e) => unreachable_answer(&cfg, &input, &e),
    };
    if let Some(v) = out {
        println!("{v}");
    }
}
