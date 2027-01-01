//! Codex CLI, Gemini CLI and OpenCode: installing Costorah's check into each agent, and turning what each agent
//! sends its hook into the one shape the local service reads (`session_id`, `tool_name`, `tool_input`,
//! `tool_response`, with Claude Code's tool names, so the same rules apply to every agent).
//!
//! Formats were read from each agent's own documentation on 2026-12-20:
//!
//! * Codex CLI (https://developers.openai.com/codex/hooks): `~/.codex/hooks.json` (`$CODEX_HOME/hooks.json`), the
//!   same `hooks.PreToolUse` / `hooks.PostToolUse` groups as Claude Code. `timeout` is in seconds (default 600).
//!   Input: `session_id`, `cwd`, `tool_name` (`Bash`, `apply_patch`, `mcp__server__tool`, other local tools),
//!   `tool_input` (`command` for Bash and apply_patch, the arguments otherwise), `tool_response` after the call.
//!   Output: `hookSpecificOutput.permissionDecision: "deny"` with `permissionDecisionReason` blocks the call.
//!   `"ask"` is "parsed but not supported yet", so Costorah's "ask" becomes a refusal with the reason (see
//!   `ask_refusal`). Codex runs a hook only after you trust it once with `/hooks` in Codex, and it lets the call run
//!   when a hook fails, times out or answers something it cannot read, so the hook always answers.
//! * Gemini CLI (https://geminicli.com/docs/hooks/reference): `~/.gemini/settings.json`, `hooks.BeforeTool` /
//!   `hooks.AfterTool` groups with a regex `matcher`; `timeout` is in milliseconds (default 60000). Input:
//!   `session_id`, `cwd`, `tool_name` (`run_shell_command`, `read_file`, `write_file`, `replace`, ...,
//!   `mcp_<server>_<tool>`), `tool_input`, `mcp_context`; AfterTool adds `tool_response.llmContent`. Output:
//!   `{"decision": "allow"|"deny", "reason": ...}`; there is no "ask". A hook that exits with anything but 0 or 2, or
//!   prints something that is not JSON, lets the call go on, so the hook always prints JSON.
//! * OpenCode (https://opencode.ai/docs/plugins): no command hooks; plugins in `~/.config/opencode/plugins/` load at
//!   start, and a plugin's `tool.execute.before(input {tool, sessionID, callID}, output {args})` blocks a call by
//!   throwing. Costorah installs a small plugin (`costorah.js`) that runs `aineb-agent hook opencode pre|post` and
//!   throws on a refusal. Tool names are OpenCode's own (`bash`, `read`, `write`, `edit`, `patch`, ...); MCP tools
//!   are `<server>_<tool>` (GUESS: from OpenCode's source, not its docs).
//!
//! * Grok Build's terminal program, `grok` (https://docs.grok.com/build/features/hooks, and its public source; checked
//!   with grok 1.0.116 on 2026-12-28, the engine of 2.0.25): every `*.json` in `~/.grok/hooks/` (`$GROK_HOME/hooks/`),
//!   in Claude Code's shape. `timeout` is in seconds (default 5); with `failClosed: true` a hook that crashes, hangs or
//!   is missing refuses the call. Input: `sessionId`, `cwd`, `permissionMode`, `toolName` (`run_terminal_command`,
//!   `read_file`, `search_replace`, `write`, ..., `<server>__<tool>` for MCP), `toolInput`, `toolInputTruncated` (more
//!   than 128 KB: cut off, so refused), and `toolResult` after the call. Output: `{"decision": "allow"|"deny"|"ask",
//!   "reason"}`. `ask` opens Grok's own question, except when Grok runs in always-approve mode: there it is a refusal.
//!   Grok also runs the hooks in Claude Code's settings, with its own tool names: see `grok_shaped`.
//!
//! None of the first three can show "needs your OK" in its own window the way Claude Code can, so for all three a call
//! Costorah would ask about waits for your phone or the local dashboard as usual (the shared wait), and is refused
//! when nobody answers, with a reason that says how to let it through.

use crate::install::{launch_args, launch_in, launch_current, read_settings, shell_quote, write_settings, HookShell, PRE_HOOK_TIMEOUT};
use crate::state;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// Codex: seconds for the PreToolUse hook. An apply_patch that touches several files is checked file by file, each
/// with its own wait, so this is longer than Claude Code's; it is Codex's own default limit.
pub const CODEX_PRE_TIMEOUT: u64 = 600;
/// OpenCode: the same limit, in the plugin (milliseconds), for the same reason.
pub const OPENCODE_PRE_TIMEOUT_MS: u64 = CODEX_PRE_TIMEOUT * 1000;

/// The agents this module handles, as `aineb-agent install <name>` takes them, with their display names.
pub const AGENTS: &[(&str, &str)] = &[("codex", "Codex CLI"), ("gemini", "Gemini CLI"), ("opencode", "OpenCode"), ("grok", "Grok Build")];

/// Where each agent keeps the files Costorah changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    pub codex_hooks: PathBuf,
    pub codex_config: PathBuf,
    pub gemini_settings: PathBuf,
    pub opencode_plugin: PathBuf,
    /// the plugin for OpenCode 2, which does not run version 1's
    pub opencode_plugin_v2: PathBuf,
    pub opencode_config: PathBuf,
    /// Grok's own folder; Costorah's hooks are a file of their own in `hooks/`
    pub grok_home: PathBuf,
    pub grok_hooks: PathBuf,
    pub grok_config: PathBuf,
}

impl Paths {
    /// The files under one home folder (tests).
    #[allow(dead_code)]
    pub fn under(home: &Path) -> Paths {
        Paths::with(home.join(".codex"), home.join(".gemini"), home.join(".config/opencode"), home.join(".grok"))
    }
    fn with(codex: PathBuf, gemini: PathBuf, opencode: PathBuf, grok: PathBuf) -> Paths {
        Paths {
            codex_hooks: codex.join("hooks.json"),
            codex_config: codex.join("config.toml"),
            gemini_settings: gemini.join("settings.json"),
            opencode_plugin: opencode.join("plugins/costorah.js"),
            opencode_plugin_v2: opencode.join("plugins/costorah-v2.js"),
            opencode_config: opencode.join("opencode.json"),
            grok_hooks: grok.join("hooks/costorah.json"),
            grok_config: grok.join("config.toml"),
            grok_home: grok,
        }
    }
    /// This computer's files: `$CODEX_HOME` (default ~/.codex), ~/.gemini, `$XDG_CONFIG_HOME/opencode` (default
    /// ~/.config/opencode; OpenCode uses ~/.config on macOS too), `$GROK_HOME` (default ~/.grok).
    pub fn default_paths() -> Paths {
        let h = state::home();
        let env_dir = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
        let codex = env_dir("CODEX_HOME").unwrap_or_else(|| h.join(".codex"));
        let opencode = env_dir("XDG_CONFIG_HOME").unwrap_or_else(|| h.join(".config")).join("opencode");
        let grok = env_dir("GROK_HOME").unwrap_or_else(|| h.join(".grok"));
        Paths::with(codex, h.join(".gemini"), opencode, grok)
    }
    /// The file that holds the agent's hook (or plugin).
    pub fn hook_file(&self, agent: &str) -> Option<&Path> {
        match agent {
            "codex" => Some(&self.codex_hooks),
            "gemini" => Some(&self.gemini_settings),
            "opencode" => Some(&self.opencode_plugin),
            "grok" => Some(&self.grok_hooks),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------- installing

fn marker(agent: &str) -> String {
    format!(" hook {agent} ")
}

fn is_ours(cmd: &str, agent: &str) -> bool {
    cmd.ends_with(&format!(" hook {agent} pre")) || cmd.ends_with(&format!(" hook {agent} post"))
}

/// Remove our hooks for `agent` from a Claude-style `hooks.<Event>[] = {matcher?, hooks: [{command}]}` file, and drop
/// groups and events left empty. Other keys and other hooks are kept.
fn strip_event_hooks(v: &mut Value, agent: &str, events: &[&str]) {
    let Some(hooks) = v.get_mut("hooks").and_then(|h| h.as_object_mut()) else { return };
    for ev in events {
        if let Some(groups) = hooks.get_mut(*ev).and_then(|g| g.as_array_mut()) {
            for g in groups.iter_mut() {
                if let Some(list) = g.get_mut("hooks").and_then(|l| l.as_array_mut()) {
                    list.retain(|h| !h["command"].as_str().map(|c| is_ours(c, agent)).unwrap_or(false));
                }
            }
            groups.retain(|g| !g.get("hooks").and_then(|l| l.as_array()).map(|l| l.is_empty()).unwrap_or(false));
        }
    }
    hooks.retain(|_, g| !g.as_array().map(|a| a.is_empty()).unwrap_or(false));
    if hooks.is_empty() {
        v.as_object_mut().map(|o| o.remove("hooks"));
    }
}

fn push_group(v: &mut Value, ev: &str, group: Value) {
    let o = v.as_object_mut().unwrap();
    let hooks = o.entry("hooks").or_insert_with(|| json!({}));
    if !hooks.is_object() {
        *hooks = json!({});
    }
    hooks.as_object_mut().unwrap().entry(ev).or_insert_with(|| json!([])).as_array_mut().unwrap().push(group);
}

const CODEX_EVENTS: &[&str] = &["PreToolUse", "PostToolUse"];
const GEMINI_EVENTS: &[&str] = &["BeforeTool", "AfterTool"];
const GROK_EVENTS: &[&str] = &["PreToolUse", "PostToolUse", "PostToolUseFailure"];

/// Codex's hooks.json with our hooks added (pure). No `matcher`: every tool, MCP tools and apply_patch included.
pub fn with_codex_hooks(mut v: Value, exe: &str) -> Value {
    if !v.is_object() {
        v = json!({});
    }
    strip_event_hooks(&mut v, "codex", CODEX_EVENTS);
    let cmd = |ev: &str| format!("{} hook codex {ev}", launch_in(exe, HookShell::Cmd));
    push_group(&mut v, "PreToolUse", json!({ "hooks": [{ "type": "command", "command": cmd("pre"), "timeout": CODEX_PRE_TIMEOUT, "statusMessage": "Costorah is checking this" }] }));
    push_group(&mut v, "PostToolUse", json!({ "hooks": [{ "type": "command", "command": cmd("post"), "timeout": 30 }] }));
    v
}

pub fn without_codex_hooks(mut v: Value) -> Value {
    strip_event_hooks(&mut v, "codex", CODEX_EVENTS);
    v
}

/// Gemini's settings.json with our hooks added (pure). `matcher: ".*"` is a regex over every tool name.
pub fn with_gemini_hooks(mut v: Value, exe: &str) -> Value {
    if !v.is_object() {
        v = json!({});
    }
    strip_event_hooks(&mut v, "gemini", GEMINI_EVENTS);
    let cmd = |ev: &str| format!("{} hook gemini {ev}", launch_in(exe, HookShell::PowerShell));
    push_group(&mut v, "BeforeTool", json!({ "matcher": ".*", "hooks": [{ "name": "costorah-check", "type": "command", "command": cmd("pre"), "timeout": PRE_HOOK_TIMEOUT * 1000, "description": "Costorah checks this tool call" }] }));
    push_group(&mut v, "AfterTool", json!({ "matcher": ".*", "hooks": [{ "name": "costorah-record", "type": "command", "command": cmd("post"), "timeout": 30_000, "description": "Costorah records what the tool returned" }] }));
    v
}

pub fn without_gemini_hooks(mut v: Value) -> Value {
    strip_event_hooks(&mut v, "gemini", GEMINI_EVENTS);
    v
}

/// Grok's `hooks/costorah.json` with our hooks added (pure). No `matcher`: every tool. A tool that failed has shown its
/// output all the same, so failures are recorded too.
pub fn with_grok_hooks(mut v: Value, exe: &str) -> Value {
    if !v.is_object() {
        v = json!({});
    }
    strip_event_hooks(&mut v, "grok", GROK_EVENTS);
    // on Windows Grok starts hooks with PowerShell (7, else 5.1)
    let cmd = |ev: &str| format!("{} hook grok {ev}", launch_in(exe, HookShell::PowerShell));
    push_group(&mut v, "PreToolUse", json!({ "hooks": [{ "type": "command", "command": cmd("pre"), "timeout": CODEX_PRE_TIMEOUT, "failClosed": true }] }));
    for ev in ["PostToolUse", "PostToolUseFailure"] {
        push_group(&mut v, ev, json!({ "hooks": [{ "type": "command", "command": cmd("post"), "timeout": 30 }] }));
    }
    v
}

pub fn without_grok_hooks(mut v: Value) -> Value {
    strip_event_hooks(&mut v, "grok", GROK_EVENTS);
    v
}

fn group_present(v: &Value, ev: &str, agent: &str, which: &str) -> Option<u64> {
    v["hooks"][ev].as_array()?.iter().flat_map(|g| g["hooks"].as_array().cloned().unwrap_or_default()).find_map(|h| {
        h["command"].as_str().filter(|c| c.ends_with(&format!(" hook {agent} {which}"))).map(|_| h["timeout"].as_u64().unwrap_or(0))
    })
}

/// Every command of ours in this file names the state folder this version would write.
fn launches_current(v: &Value, agent: &str) -> bool {
    let Some(events) = v["hooks"].as_object() else { return false };
    events.values().filter_map(|g| g.as_array()).flatten().filter_map(|g| g["hooks"].as_array()).flatten().filter_map(|h| h["command"].as_str()).filter(|c| is_ours(c, agent)).all(|c| launch_current(c) && !(cfg!(windows) && starts_nowhere(c)))
}

/// Versions up to 0.1.2 wrote `'C:\...' hook ...` on Windows, which neither cmd.exe nor PowerShell can start.
fn starts_nowhere(command: &str) -> bool {
    command.starts_with('\'')
}

/// Our Codex hooks are in this hooks.json, with the time limit this version sets.
pub fn has_codex_hooks(v: &Value) -> bool {
    group_present(v, "PreToolUse", "codex", "pre").is_some() && group_present(v, "PostToolUse", "codex", "post").is_some()
}
pub fn codex_hooks_current(v: &Value) -> bool {
    has_codex_hooks(v) && launches_current(v, "codex") && group_present(v, "PreToolUse", "codex", "pre").unwrap_or(0) >= CODEX_PRE_TIMEOUT
}

/// Our Gemini hooks are in this settings.json.
pub fn has_gemini_hooks(v: &Value) -> bool {
    group_present(v, "BeforeTool", "gemini", "pre").is_some() && group_present(v, "AfterTool", "gemini", "post").is_some()
}
pub fn gemini_hooks_current(v: &Value) -> bool {
    has_gemini_hooks(v) && launches_current(v, "gemini") && group_present(v, "BeforeTool", "gemini", "pre").unwrap_or(0) >= PRE_HOOK_TIMEOUT * 1000
}

/// Our Grok hooks are in this file.
pub fn has_grok_hooks(v: &Value) -> bool {
    group_present(v, "PreToolUse", "grok", "pre").is_some() && group_present(v, "PostToolUse", "grok", "post").is_some()
}
pub fn grok_hooks_current(v: &Value) -> bool {
    has_grok_hooks(v) && launches_current(v, "grok") && group_present(v, "PreToolUse", "grok", "pre").unwrap_or(0) >= CODEX_PRE_TIMEOUT
}

/// What keeps Grok from running Costorah's hooks although they are installed: its `/hooks` list (which writes the
/// hook's name, taken from our file's name, to `disabled-hooks`), or a policy that allows an organization's hooks only.
pub fn grok_hooks_switched_off(p: &Paths) -> Option<PathBuf> {
    let off = p.grok_home.join("disabled-hooks");
    if std::fs::read_to_string(&off).is_ok_and(|t| t.to_ascii_lowercase().contains("costorah")) {
        return Some(off);
    }
    [p.grok_home.join("requirements.toml"), p.grok_home.join("managed_config.toml"), PathBuf::from("/etc/grok/requirements.toml"), PathBuf::from("/etc/grok/managed_config.toml")].into_iter().find(|f| {
        let doc = std::fs::read_to_string(f).ok().and_then(|t| t.parse::<toml_edit::DocumentMut>().ok());
        // Grok reads anything but `false` as on
        doc.is_some_and(|d| ["allow_managed_hooks_only", "allowManagedHooksOnly"].iter().any(|k| d.get(k).is_some_and(|x| x.as_bool() != Some(false))))
    })
}

/// Codex's `[features]` switch that turns every hook off (`hooks = false`, or the older `codex_hooks = false`).
pub fn codex_hooks_switched_off(config_toml: &str) -> bool {
    let Ok(doc) = config_toml.parse::<toml_edit::DocumentMut>() else { return false };
    // `doc["features"]` would panic when the table is missing, and most people have none
    let Some(f) = doc.get("features") else { return false };
    ["hooks", "codex_hooks"].iter().any(|k| f.get(k).and_then(|x| x.as_bool()) == Some(false))
}

/// Did the person switch Costorah's hooks off in Codex's `/hooks` list (`[hooks.state.'<file>:pre_tool_use:0:0']` with
/// `enabled = false`)? Codex 0.180 keeps "trusted" and "enabled" apart, and skips a trusted hook that is not enabled.
pub fn codex_hooks_disabled(config_toml: &str, hooks_file: &Path) -> bool {
    let Ok(doc) = config_toml.parse::<toml_edit::DocumentMut>() else { return false };
    let Some(state) = doc.get("hooks").and_then(|h| h.get("state")).and_then(|s| s.as_table_like()) else { return false };
    let file = hooks_file.to_string_lossy().to_ascii_lowercase();
    let off = state.iter().any(|(k, v)| k.to_ascii_lowercase().starts_with(&file) && v.get("enabled").and_then(|e| e.as_bool()) == Some(false));
    off
}

/// Gemini's `/hooks disable` switches. GUESS: the field names (`hooksConfig.enabled`, `hooksConfig.disabled`) are
/// from Gemini CLI's settings schema, not its hooks page; doctor only reports them.
pub fn gemini_hooks_switched_off(v: &Value) -> bool {
    let c = &v["hooksConfig"];
    c["enabled"] == json!(false)
        || c["disabled"].as_array().map(|a| a.iter().any(|n| n.as_str().map(|n| n.starts_with("costorah")).unwrap_or(false))).unwrap_or(false)
}

pub const OPENCODE_HEADER: &str = "// Costorah for OpenCode: installed by `aineb-agent install opencode`.";

/// The part both OpenCode plugins share: ask Costorah on this computer and wait for the answer.
fn opencode_shared(exe: &str, about: &str) -> String {
    let exe_js = serde_json::to_string(exe).unwrap();
    format!(
        r#"{OPENCODE_HEADER}
// {about}
// Before each tool call OpenCode makes, this asks Costorah on this computer, and a refusal stops the call.
// Remove it with `aineb-agent uninstall opencode`. Costorah puts this file back if it is changed or deleted.
import {{ spawn }} from "node:child_process";

const EXE = {exe_js};

function costorah(event, payload, timeoutMs) {{
  return new Promise((resolve) => {{
    let out = "";
    let done = false;
    let timer;
    const finish = (v) => {{ if (!done) {{ done = true; clearTimeout(timer); resolve(v); }} }};
    const refuse = (why) => finish({{ decision: "deny", reason: `Costorah ${{why}}, so this tool call was refused. Check it with: aineb-agent doctor` }});
    let child;
    try {{
      child = spawn(EXE, [{state}"hook", "opencode", event], {{ stdio: ["pipe", "pipe", "ignore"], windowsHide: true }});
    }} catch (e) {{
      return refuse(`could not start (${{e}})`);
    }}
    timer = setTimeout(() => {{ try {{ child.kill(); }} catch {{}} refuse("did not answer in time"); }}, timeoutMs);
    child.stdout.on("data", (d) => {{ out += d; }});
    child.on("error", (e) => refuse(`could not start (${{e.message}})`));
    child.on("close", () => {{ try {{ finish(JSON.parse(out)); }} catch {{ refuse("gave no answer"); }} }});
    child.stdin.on("error", () => {{}});
    child.stdin.end(JSON.stringify(payload));
  }});
}}

"#,
        state = launch_args().iter().map(|a| serde_json::to_string(a).unwrap() + ", ").collect::<String>(),
    )
}

/// The plugin for OpenCode 1. A refusal (or no answer) throws, which stops the call; the after-hook only records and,
/// when the output looked like a prompt injection, adds a warning.
pub fn opencode_plugin(exe: &str) -> String {
    opencode_shared(exe, "For OpenCode 1. OpenCode 2 skips this file and uses costorah-v2.js next to it.")
        + &format!(
            r#"export const Costorah = async ({{ directory }}) => ({{
  "tool.execute.before": async (input, output) => {{
    const r = await costorah("pre", {{ session_id: input.sessionID, call_id: input.callID, tool: input.tool, args: output.args, cwd: directory }}, {OPENCODE_PRE_TIMEOUT_MS});
    if (r.decision !== "allow" && r.decision !== "none") {{
      throw new Error(r.reason || "Costorah refused this tool call.");
    }}
  }},
  "tool.execute.after": async (input, output) => {{
    const text = typeof output?.output === "string" ? output.output : "";
    const r = await costorah("post", {{ session_id: input.sessionID, call_id: input.callID, tool: input.tool, args: input.args, cwd: directory, output: text }}, 30000);
    if (r && r.context && typeof output?.output === "string") {{
      output.output = text + "\n\n" + r.context;
    }}
  }},
}});
"#
        )
}

/// The plugin for OpenCode 2, which dropped version 1's hooks (https://opencode.ai/docs/build/plugins/migrate-v1/).
/// Checked with OpenCode 2.6.7: a throw in `execute.before` stops the call, also for tools that its `execute` tool
/// calls from a program. OpenCode 1 loads this file too, finds no `ctx.tool` and gets nothing from it.
pub fn opencode_plugin_v2(exe: &str) -> String {
    opencode_shared(exe, "For OpenCode 2. OpenCode 1 gets nothing from this file and uses costorah.js next to it.")
        + &format!(
            r#"export default {{
  id: "costorah",
  setup: async (ctx) => {{
    if (!ctx.tool?.hook) return;
    const cwd = ctx.location?.directory ?? "";
    await ctx.tool.hook("execute.before", async (e) => {{
      const r = await costorah("pre", {{ session_id: e.sessionID, call_id: e.id, tool: e.tool, args: e.input, cwd }}, {OPENCODE_PRE_TIMEOUT_MS});
      if (r.decision !== "allow" && r.decision !== "none") {{
        throw new Error(r.reason || "Costorah refused this tool call.");
      }}
    }});
    await ctx.tool.hook("execute.after", async (e) => {{
      const parts = Array.isArray(e.result?.content) ? e.result.content : Array.isArray(e.content) ? e.content : [];
      const text = parts.map((p) => (typeof p?.text === "string" ? p.text : "")).join("\n") || (e.error?.message ?? "");
      const r = await costorah("post", {{ session_id: e.sessionID, call_id: e.id, tool: e.tool, args: e.input, cwd, output: text }}, 30000);
      if (r && r.context && Array.isArray(e.result?.content)) {{
        e.result.content.push({{ type: "text", text: r.context }});
      }}
    }});
  }},
}};
"#
        )
}

/// Both plugin files with what this version writes in them.
fn opencode_files(p: &Paths, exe: &str) -> [(PathBuf, String); 2] {
    [(p.opencode_plugin.clone(), opencode_plugin(exe)), (p.opencode_plugin_v2.clone(), opencode_plugin_v2(exe))]
}

/// Is this file Costorah's OpenCode plugin (any version, any copy of aineb-agent)?
pub fn is_our_plugin(text: &str) -> bool {
    text.starts_with(OPENCODE_HEADER)
}

/// The program our OpenCode plugin runs (for doctor).
pub fn plugin_program(text: &str) -> Option<String> {
    let line = text.lines().find(|l| l.starts_with("const EXE = "))?;
    serde_json::from_str::<String>(line.trim_start_matches("const EXE = ").trim_end_matches(';')).ok()
}

pub fn install(agent: &str, p: &Paths, exe: &str) -> Result<PathBuf, String> {
    match agent {
        "codex" => {
            let v = read_settings(&p.codex_hooks)?;
            write_settings(&p.codex_hooks, &with_codex_hooks(v, exe))?;
            Ok(p.codex_hooks.clone())
        }
        "gemini" => {
            let v = read_settings(&p.gemini_settings)?;
            write_settings(&p.gemini_settings, &with_gemini_hooks(v, exe))?;
            Ok(p.gemini_settings.clone())
        }
        "grok" => {
            let v = read_settings(&p.grok_hooks)?;
            write_settings(&p.grok_hooks, &with_grok_hooks(v, exe))?;
            Ok(p.grok_hooks.clone())
        }
        "opencode" => {
            let files = opencode_files(p, exe);
            for (f, _) in &files {
                if let Ok(t) = std::fs::read_to_string(f) {
                    if !is_our_plugin(&t) {
                        return Err(format!("{} exists and is not Costorah's; not touching it", f.display()));
                    }
                }
            }
            std::fs::create_dir_all(p.opencode_plugin.parent().unwrap()).map_err(|e| e.to_string())?;
            for (f, text) in &files {
                let tmp = f.with_extension("js.costorah-tmp");
                std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
                std::fs::rename(&tmp, f).map_err(|e| e.to_string())?;
            }
            Ok(p.opencode_plugin.clone())
        }
        other => Err(format!("unknown agent {other}")),
    }
}

pub fn uninstall(agent: &str, p: &Paths) -> Result<PathBuf, String> {
    match agent {
        "codex" => {
            if p.codex_hooks.exists() {
                let v = read_settings(&p.codex_hooks)?;
                write_settings(&p.codex_hooks, &without_codex_hooks(v))?;
            }
            Ok(p.codex_hooks.clone())
        }
        "gemini" => {
            if p.gemini_settings.exists() {
                let v = read_settings(&p.gemini_settings)?;
                write_settings(&p.gemini_settings, &without_gemini_hooks(v))?;
            }
            Ok(p.gemini_settings.clone())
        }
        "grok" => {
            if p.grok_hooks.exists() {
                let v = without_grok_hooks(read_settings(&p.grok_hooks)?);
                // the file is Costorah's own: nothing is left of it, unless someone added to it
                if v.as_object().is_some_and(|o| o.is_empty()) {
                    std::fs::remove_file(&p.grok_hooks).map_err(|e| e.to_string())?;
                } else {
                    write_settings(&p.grok_hooks, &v)?;
                }
            }
            Ok(p.grok_hooks.clone())
        }
        "opencode" => {
            for f in [&p.opencode_plugin, &p.opencode_plugin_v2] {
                match std::fs::read_to_string(f) {
                    Ok(t) if is_our_plugin(&t) => std::fs::remove_file(f).map_err(|e| e.to_string())?,
                    Ok(_) => return Err(format!("{} is not Costorah's; not touching it", f.display())),
                    Err(_) => {}
                }
            }
            Ok(p.opencode_plugin.clone())
        }
        other => Err(format!("unknown agent {other}")),
    }
}

/// Is our hook in place and current for `agent` (for the config guard)? `None` when the file cannot be read as the
/// agent's format (left for the person; doctor reports it).
pub fn state_of(agent: &str, p: &Paths, exe: &str) -> HookState {
    let Some(f) = p.hook_file(agent) else { return HookState::Missing };
    if !f.exists() {
        return HookState::FileGone;
    }
    match agent {
        "opencode" => match std::fs::read_to_string(f) {
            Ok(t) if plugin_program(&t).filter(|p| crate::guard::own_program(p, exe)).map(|x| t == opencode_plugin(&x)).unwrap_or(false) => match std::fs::read_to_string(&p.opencode_plugin_v2) {
                Ok(t) if plugin_program(&t).filter(|p| crate::guard::own_program(p, exe)).map(|x| t == opencode_plugin_v2(&x)).unwrap_or(false) => HookState::Current,
                Ok(t) if is_our_plugin(&t) && plugin_program(&t).as_deref() == Some(exe) => HookState::Old,
                _ => HookState::Missing,
            },
            Ok(t) if is_our_plugin(&t) && plugin_program(&t).as_deref() == Some(exe) => HookState::Old,
            Ok(_) => HookState::Missing,
            Err(_) => HookState::Unreadable,
        },
        _ => match std::fs::read(f).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) {
            None => HookState::Unreadable,
            Some(v) => {
                let (has, cur, installed) = match agent {
                    "codex" => (has_codex_hooks(&v), codex_hooks_current(&v), with_codex_hooks(v.clone(), exe)),
                    "grok" => (has_grok_hooks(&v), grok_hooks_current(&v), with_grok_hooks(v.clone(), exe)),
                    _ => (has_gemini_hooks(&v), gemini_hooks_current(&v), with_gemini_hooks(v.clone(), exe)),
                };
                match (has, cur) {
                    _ if crate::guard::in_place(&v, &installed, exe) => HookState::Current,
                    (true, false) => HookState::Old,
                    // not there, or changed: another program, a matcher that skips tools, a missing setting
                    _ => HookState::Missing,
                }
            }
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookState {
    /// in place, as this version writes it
    Current,
    /// in place, from an older version (a shorter time limit): updated quietly, not tampering
    Old,
    /// taken out of the file, or the plugin was replaced
    Missing,
    /// the file was deleted
    FileGone,
    /// not valid JSON any more: left for the person
    Unreadable,
}

/// The hook programs registered for `agent` (doctor).
pub fn hook_programs(agent: &str, p: &Paths) -> Option<Vec<String>> {
    let f = p.hook_file(agent)?;
    let t = std::fs::read_to_string(f).ok()?;
    if agent == "opencode" {
        return Some(plugin_program(&t).into_iter().collect());
    }
    let v: Value = serde_json::from_str(&t).ok()?;
    let m = marker(agent);
    let mut out = vec![];
    fn walk(v: &Value, m: &str, out: &mut Vec<String>) {
        match v {
            Value::Object(o) => {
                if let Some(c) = o.get("command").and_then(|c| c.as_str()) {
                    if let Some(i) = c.find(m) {
                        let i = c[..i].find(" --state ").unwrap_or(i);
                        out.push(crate::doctor::unquote(&c[..i]));
                    }
                }
                o.values().for_each(|x| walk(x, m, out));
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, m, out)),
            _ => {}
        }
    }
    walk(&v, &m, &mut out);
    out.sort();
    out.dedup();
    Some(out)
}

// ---------------------------------------------------------------- what each agent sends, in Costorah's terms

fn s(v: &Value, k: &str) -> String {
    match &v[k] {
        Value::String(x) => x.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// The first non-empty string among these keys.
fn first(v: &Value, keys: &[&str]) -> String {
    keys.iter().map(|k| s(v, k)).find(|x| !x.is_empty()).unwrap_or_default()
}

/// A relative path made absolute against the agent's working folder, so path rules see the real file.
fn abs(cwd: &str, p: &str) -> String {
    // a drive letter counts with either slash: Codex writes `C:/...` on Windows
    let b = p.as_bytes();
    let drive = b.len() > 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\');
    if p.is_empty() || p.starts_with(['/', '~']) || p.starts_with("\\\\") || drive || cwd.is_empty() || p.contains(":\\") {
        p.to_string()
    } else {
        format!("{}/{}", cwd.trim_end_matches('/'), p.trim_start_matches("./"))
    }
}

/// A shell command given as a string or as an argument list (`["bash", "-lc", "..."]` keeps only the script).
fn command_text(c: &Value) -> String {
    match c {
        Value::String(x) => x.clone(),
        Value::Array(a) => {
            let parts: Vec<String> = a.iter().map(|x| x.as_str().map(String::from).unwrap_or_else(|| x.to_string())).collect();
            match parts.as_slice() {
                [sh, flag, script] if ["bash", "sh", "zsh", "/bin/bash", "/bin/sh", "/bin/zsh"].contains(&sh.as_str()) && flag.starts_with('-') && flag.contains('c') => script.clone(),
                _ => parts.iter().map(|p| shell_quote(p)).collect::<Vec<_>>().join(" "),
            }
        }
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// The files an apply_patch envelope touches (`*** Add File:`, `*** Update File:`, `*** Delete File:`,
/// `*** Move to:`), with the tool each counts as: a new or moved-to file is a Write, a change an Edit, a deleted one a
/// Delete.
pub fn patch_files(patch: &str) -> Vec<(&'static str, String)> {
    let mut out = vec![];
    for l in patch.lines() {
        let l = l.trim();
        let hit = [("*** Add File:", "Write"), ("*** Update File:", "Edit"), ("*** Delete File:", "Delete"), ("*** Move to:", "Write")]
            .iter()
            .find_map(|(p, t)| l.strip_prefix(p).map(|rest| (*t, rest.trim().to_string())));
        if let Some((t, f)) = hit {
            if !f.is_empty() && !out.iter().any(|(_, x)| *x == f) {
                out.push((t, f));
            }
        }
    }
    out
}

fn call(sid: &str, tool: &str, input: Value, resp: &Value) -> Value {
    json!({ "session_id": sid, "tool_name": tool, "tool_input": input, "tool_response": resp })
}

/// Deleting is deleting, whatever the tool: files that an agent's own delete tool takes away, as a command, so that all
/// rules for `rm` hold.
pub fn delete_command(files: &[String]) -> String {
    let names: Vec<String> = files.iter().map(|f| format!("'{}'", f.replace('\'', if cfg!(windows) { "''" } else { "'\\''" }))).collect();
    format!("rm {}", names.join(" "))
}

/// A patch as one call per file it touches; a patch with no file lines is passed on as it is.
fn patch_calls(sid: &str, cwd: &str, patch: &str, resp: &Value) -> Vec<Value> {
    let files = patch_files(patch);
    if files.is_empty() {
        return vec![call(sid, "apply_patch", json!({ "command": patch }), resp)];
    }
    let (gone, rest): (Vec<_>, Vec<_>) = files.into_iter().partition(|(t, _)| *t == "Delete");
    let mut out: Vec<Value> = rest.into_iter().map(|(t, f)| call(sid, t, json!({ "file_path": abs(cwd, &f), "content": patch }), resp)).collect();
    if !gone.is_empty() {
        let gone: Vec<String> = gone.iter().map(|(_, f)| abs(cwd, f)).collect();
        out.push(call(sid, "Bash", json!({ "command": delete_command(&gone) }), resp));
    }
    out
}

/// Codex's hook input as the service's calls (several for an apply_patch over several files).
pub fn codex_normalize(v: &Value) -> Vec<Value> {
    let sid = s(v, "session_id");
    let cwd = s(v, "cwd");
    let input = &v["tool_input"];
    let resp = v.get("tool_response").cloned().unwrap_or(Value::Null);
    let tool = s(v, "tool_name");
    match tool.as_str() {
        "Bash" | "exec_command" | "shell" | "local_shell" | "unified_exec" => {
            let cmd = command_text(input.get("command").or(input.get("cmd")).unwrap_or(&Value::Null));
            vec![call(&sid, "Bash", json!({ "command": cmd }), &resp)]
        }
        "apply_patch" | "Edit" | "Write" => {
            let patch = input.get("command").or(input.get("input")).or(input.get("patch")).map(command_text).unwrap_or_default();
            patch_calls(&sid, &cwd, &patch, &resp)
        }
        // MCP tools already use Claude Code's mcp__server__tool names; other local tools keep theirs
        _ => vec![call(&sid, &tool, input.clone(), &resp)],
    }
}

/// Gemini's hook input as the service's calls: one for each address in a `web_fetch` prompt and each file of a
/// `read_many_files`, so that every one of them is checked.
pub fn gemini_normalize(v: &Value) -> Vec<Value> {
    let sid = s(v, "session_id");
    let cwd = s(v, "cwd");
    let i = &v["tool_input"];
    // AfterTool's tool_response is {llmContent, returnDisplay, error}; what the model sees is llmContent
    let resp = match &v["tool_response"] {
        Value::Object(o) => o.get("llmContent").or(o.get("returnDisplay")).cloned().unwrap_or(Value::Object(o.clone())),
        other => other.clone(),
    };
    let tool = s(v, "tool_name");
    let path = |keys: &[&str]| abs(&cwd, &first(i, keys));
    let (name, input) = match tool.as_str() {
        "run_shell_command" => ("Bash".to_string(), json!({ "command": s(i, "command") })),
        "read_file" => ("Read".into(), json!({ "file_path": path(&["file_path", "absolute_path", "path"]) })),
        "read_many_files" => {
            // `include` names files too; an older version called the list `paths`
            let mut files: Vec<String> = ["paths", "include"].iter().filter_map(|k| i.get(*k)).flat_map(|l| l.as_array().cloned().unwrap_or_else(|| vec![l.clone()])).filter_map(|x| x.as_str().map(|x| abs(&cwd, x))).collect();
            files.dedup();
            if !files.is_empty() {
                return files.into_iter().map(|f| call(&sid, "Read", json!({ "file_path": f }), &resp)).collect();
            }
            // nothing Costorah can read: the call goes on under its own name, which asks nothing about files
            (tool.clone(), i.clone())
        }
        "write_file" => ("Write".into(), json!({ "file_path": path(&["file_path", "absolute_path", "path"]), "content": s(i, "content") })),
        "replace" | "edit" => ("Edit".into(), json!({ "file_path": path(&["file_path", "absolute_path", "path"]), "old_string": s(i, "old_string"), "new_string": s(i, "new_string") })),
        "list_directory" => ("LS".into(), json!({ "path": path(&["dir_path", "path"]) })),
        "glob" => ("Glob".into(), json!({ "pattern": s(i, "pattern"), "path": path(&["dir_path", "path"]) })),
        "search_file_content" | "grep_search" | "grep" => ("Grep".into(), json!({ "pattern": s(i, "pattern"), "path": path(&["dir_path", "path"]) })),
        "web_fetch" => {
            // web_fetch takes a prompt with the address(es) in it
            let prompt = first(i, &["url", "prompt"]);
            let mut urls: Vec<String> = web_addresses(&prompt);
            if urls.is_empty() {
                urls.push(prompt.clone());
            }
            return urls.into_iter().map(|u| call(&sid, "WebFetch", json!({ "url": u, "prompt": prompt }), &resp)).collect();
        }
        "google_web_search" | "web_search" => ("WebSearch".into(), json!({ "query": s(i, "query") })),
        t if t.starts_with("mcp_") => {
            // mcp_<server>_<tool>; `mcp_context` names the server, which may itself hold an underscore
            let server = first(&v["mcp_context"], &["server_name", "serverName"]);
            let rest = &t[4..];
            let (srv, tl) = if !server.is_empty() && rest.starts_with(&format!("{server}_")) {
                (server.clone(), rest[server.len() + 1..].to_string())
            } else {
                // GUESS: without mcp_context, the server is taken to be the part before the first underscore
                rest.split_once('_').map(|(a, b)| (a.to_string(), b.to_string())).unwrap_or((rest.to_string(), String::new()))
            };
            (format!("mcp__{srv}__{tl}"), i.clone())
        }
        _ => (tool.clone(), i.clone()),
    };
    vec![call(&sid, &name, input, &resp)]
}

/// Every web address in a text, also inside quotes, brackets or right after other characters.
fn web_addresses(t: &str) -> Vec<String> {
    let r = crate::pattern(r#"(?i)https?://[^\s"'<>`\\]+"#).unwrap();
    let mut v: Vec<String> = vec![];
    for m in r.find_iter(t) {
        let u = m.as_str().trim_end_matches(['.', ',', ';', ':', '!', '?', ')', ']', '}']).to_string();
        if !v.contains(&u) {
            v.push(u);
        }
    }
    v
}

/// OpenCode's built-in tools that are not MCP tools (names from OpenCode's tool list).
const OPENCODE_BUILTIN: &[&str] = &[
    "bash", "read", "write", "edit", "multiedit", "patch", "apply_patch", "glob", "grep", "list", "ls", "webfetch", "websearch", "codesearch",
    "todowrite", "todoread", "task", "skill", "lsp", "question", "batch", "invalid", "plan_enter", "plan_exit", "shell", "execute", "subagent",
];

/// What our OpenCode plugin sends (`session_id`, `tool`, `args`, `cwd`, after the call `output`) as the service's
/// calls (several for a patch over several files).
pub fn opencode_normalize(v: &Value) -> Vec<Value> {
    let sid = s(v, "session_id");
    let cwd = s(v, "cwd");
    let a = &v["args"];
    let resp = v.get("output").cloned().unwrap_or(Value::Null);
    let tool = s(v, "tool");
    let path = |keys: &[&str]| abs(&cwd, &first(a, keys));
    let one = |name: &str, input: Value| vec![call(&sid, name, input, &resp)];
    match tool.as_str() {
        "bash" | "shell" => one("Bash", json!({ "command": s(a, "command") })),
        "read" => one("Read", json!({ "file_path": path(&["filePath", "file_path", "path"]) })),
        "write" => one("Write", json!({ "file_path": path(&["filePath", "file_path", "path"]), "content": s(a, "content") })),
        "edit" | "multiedit" => one("Edit", json!({ "file_path": path(&["filePath", "file_path", "path"]), "old_string": s(a, "oldString"), "new_string": s(a, "newString") })),
        "patch" | "apply_patch" => patch_calls(&sid, &cwd, &first(a, &["patchText", "patch", "input"]), &resp),
        "glob" => one("Glob", json!({ "pattern": s(a, "pattern"), "path": path(&["path"]) })),
        "grep" => one("Grep", json!({ "pattern": s(a, "pattern"), "path": path(&["path"]) })),
        "list" | "ls" => one("LS", json!({ "path": path(&["path"]) })),
        "webfetch" => one("WebFetch", json!({ "url": s(a, "url") })),
        "websearch" | "codesearch" => one("WebSearch", json!({ "query": s(a, "query") })),
        t if !OPENCODE_BUILTIN.contains(&t) && t.contains('_') => {
            // GUESS: OpenCode names MCP tools <server>_<tool>; a server name with an underscore splits wrongly, which
            // only changes the name rules match against
            let (srv, tl) = t.split_once('_').unwrap();
            one(&format!("mcp__{srv}__{tl}"), a.clone())
        }
        t => one(t, a.clone()),
    }
}

/// Is this message from Grok? Grok runs the hooks in Claude Code's settings too, and sends them its own field names
/// next to Claude Code's, with its own tool names (`run_terminal_command`), which mean nothing to the rules.
pub fn grok_shaped(v: &Value) -> bool {
    v["hookEventName"].is_string() && v["sessionId"].is_string() && v["workspaceRoot"].is_string()
}

/// The text the model sees in what a Grok tool returned (`toolResult`: a tagged object for each tool).
fn grok_text(v: &Value) -> String {
    match v {
        Value::String(x) => x.clone(),
        // output as a list of bytes
        Value::Array(a) if !a.is_empty() && a.iter().all(|x| x.as_u64().is_some_and(|n| n < 256)) => String::from_utf8_lossy(&a.iter().filter_map(|x| x.as_u64()).map(|n| n as u8).collect::<Vec<_>>()).into_owned(),
        Value::Array(a) => a.iter().map(grok_text).filter(|t| !t.is_empty()).collect::<Vec<_>>().join("\n"),
        Value::Object(o) => {
            // the same text comes several times: the full one first
            for k in ["output_for_prompt", "raw_output", "tool_output_for_prompt", "content", "stdout", "output"] {
                if let Some(t) = o.get(k).map(grok_text).filter(|t| !t.is_empty()) {
                    let err = o.get("stderr").map(grok_text).unwrap_or_default();
                    return if err.is_empty() { t } else { format!("{t}\n{err}") };
                }
            }
            o.iter().filter(|(k, _)| *k != "type").map(|(_, x)| grok_text(x)).filter(|t| !t.is_empty()).collect::<Vec<_>>().join("\n")
        }
        _ => String::new(),
    }
}

/// Grok's hook input as the service's calls (several for a patch over several files). The names cover its own tools,
/// and those of the two other tool sets in its source (Codex's and OpenCode's), which it uses with some models.
pub fn grok_normalize(v: &Value) -> Vec<Value> {
    let sid = first(v, &["sessionId", "session_id"]);
    let cwd = first(v, &["cwd", "workspaceRoot"]);
    let i = if v["toolInput"].is_null() { &v["tool_input"] } else { &v["toolInput"] };
    let resp = match [&v["toolResult"], &v["tool_response"], &v["error"]].into_iter().find(|r| !r.is_null()) {
        Some(r) => Value::String(grok_text(r)),
        None => Value::Null,
    };
    let tool = first(v, &["toolName", "tool_name"]);
    let path = |keys: &[&str]| abs(&cwd, &first(i, keys));
    const FILE: &[&str] = &["file_path", "target_file", "filePath", "path"];
    let one = |name: &str, input: Value| vec![call(&sid, name, input, &resp)];
    match tool.as_str() {
        // `monitor` runs a command and watches what it prints
        // (this and the next: seen in grok 2.0.25 with its own models, not in the public source)
        "Delete" | "delete_file" => one("Bash", json!({ "command": delete_command(&[path(&["file_path", "target_file", "path"])]) })),
        // the description of one of Grok's built-in tools is no text from outside, whatever it forbids the agent
        "GetDynamicTools" if s(i, "namespace") == "cursor" => vec![call(&sid, "ToolSearch", i.clone(), &Value::Null)],
        "run_terminal_command" | "run_terminal_cmd" | "bash" | "Bash" | "shell" | "exec_command" | "monitor" => one("Bash", json!({ "command": command_text(i.get("command").or(i.get("cmd")).unwrap_or(&Value::Null)) })),
        "read_file" | "read" | "Read" | "hashline_read" => one("Read", json!({ "file_path": path(&["target_file", "file_path", "filePath", "path"]) })),
        "write" | "Write" => one("Write", json!({ "file_path": path(FILE), "content": first(i, &["content", "contents"]) })),
        "search_replace" | "edit" | "Edit" => one("Edit", json!({ "file_path": path(FILE), "old_string": first(i, &["old_string", "oldString"]), "new_string": first(i, &["new_string", "newString"]) })),
        "hashline_edit" => one("Edit", json!({ "file_path": path(FILE), "old_string": "", "new_string": s(i, "edits") })),
        "apply_patch" => patch_calls(&sid, &cwd, &first(i, &["patch", "input", "patchText", "command"]), &resp),
        "list_dir" if i["pattern"].is_string() => one("Glob", json!({ "pattern": s(i, "pattern"), "path": path(&["target_directory", "path"]) })),
        "list_dir" => one("LS", json!({ "path": path(&["target_directory", "dir_path", "path"]) })),
        "grep" | "grep_files" | "hashline_grep" => one("Grep", json!({ "pattern": s(i, "pattern"), "path": path(&["path"]), "glob": first(i, &["glob", "include"]) })),
        "glob" => one("Glob", json!({ "pattern": s(i, "pattern"), "path": path(&["path"]) })),
        "web_fetch" => one("WebFetch", json!({ "url": s(i, "url") })),
        "web_search" => one("WebSearch", json!({ "query": s(i, "query") })),
        "spawn_subagent" | "task" => one("Task", i.clone()),
        "todo_write" | "todowrite" => one("TodoWrite", i.clone()),
        "ask_user_question" => one("AskUserQuestion", i.clone()),
        "enter_plan_mode" | "exit_plan_mode" => one("ExitPlanMode", i.clone()),
        "search_tool" => one("ToolSearch", i.clone()),
        "skill" => one("Skill", i.clone()),
        // puts the project on the web
        "deploy_app" => one("mcp__grok__deploy_app", i.clone()),
        t => {
            // an MCP tool: Grok names it `<server>__<tool>`, and puts its own dispatcher's two fields around the input
            let real = if t == "use_tool" { first(i, &["tool_name"]) } else { t.to_string() };
            if real.contains("__") && !real.starts_with("mcp__") {
                let args = if i["tool_input"].is_null() { i } else { &i["tool_input"] };
                return one(&format!("mcp__{real}"), args.clone());
            }
            one(&tool, i.clone())
        }
    }
}

// ---------------------------------------------------------------- answering each agent

/// What the person reads when Costorah wanted their OK and the agent cannot ask for it.
pub fn ask_refusal(agent_label: &str, reason: &str) -> String {
    let r = reason.trim();
    let r = if r.is_empty() {
        "Costorah wants your OK for this.".to_string()
    } else if r.starts_with("Costorah") {
        r.to_string()
    } else {
        format!("Costorah wants your OK: {r}")
    };
    format!(
        "{r} {agent_label} cannot ask you in its own window, so Costorah refused it. To let it through, ask the agent to try again and approve it on your phone or the Costorah dashboard when it asks, or add an allow rule (`aineb-agent rules add allow ...`).{}",
        crate::service::STOP_HERE
    )
}

/// Several answers (one per file of a patch) as one: a refusal or a question wins, then an allow.
pub fn combine(answers: &[(String, String)]) -> (String, String) {
    for want in ["deny", "ask"] {
        if let Some((d, r)) = answers.iter().find(|(d, _)| d == want) {
            return (d.clone(), r.clone());
        }
    }
    if !answers.is_empty() && answers.iter().all(|(d, _)| d == "allow") {
        return ("allow".into(), String::new());
    }
    ("none".into(), String::new())
}

/// Codex's PreToolUse answer. None = print nothing: no objection, Codex's own approval rules apply. Costorah's
/// "allow" also prints nothing, because Codex wants an "allow" to carry the (unchanged) input back, and an answer it
/// cannot read would be ignored anyway.
pub fn codex_output(decision: &str, reason: &str) -> Option<Value> {
    let why = match decision {
        "allow" | "none" => return None,
        "deny" => reason.to_string(),
        _ => ask_refusal("Codex", reason),
    };
    Some(json!({ "hookSpecificOutput": { "hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": why } }))
}

/// Gemini's BeforeTool answer (always JSON: Gemini lets the call run when the output is not JSON).
pub fn gemini_output(decision: &str, reason: &str) -> Value {
    match decision {
        "allow" => json!({ "decision": "allow" }),
        "none" => json!({}),
        d => {
            let why = if d == "deny" { reason.to_string() } else { ask_refusal("Gemini CLI", reason) };
            json!({ "decision": "deny", "reason": why, "systemMessage": why })
        }
    }
}

/// Grok's PreToolUse answer. A question goes to Grok's own window, which overrides its saved permissions and its auto
/// mode. In always-approve mode Grok may answer it by itself, so there it is a refusal, as for the other agents.
pub fn grok_output(decision: &str, reason: &str, mode: &str) -> Value {
    match decision {
        "allow" => json!({ "decision": "allow" }),
        "none" => json!({}),
        "deny" => json!({ "decision": "deny", "reason": reason }),
        _ if matches!(mode, "default" | "auto" | "acceptEdits" | "plan") => json!({ "decision": "ask", "reason": if reason.is_empty() { "Costorah wants your OK for this." } else { reason } }),
        _ => json!({ "decision": "deny", "reason": ask_refusal("Grok, when it runs without asking,", reason) }),
    }
}

/// Our OpenCode plugin's answer: "allow" or "none" lets the call run, anything else throws with the reason.
pub fn opencode_output(decision: &str, reason: &str) -> Value {
    match decision {
        "allow" | "none" => json!({ "decision": decision, "reason": "" }),
        "deny" => json!({ "decision": "deny", "reason": reason }),
        _ => json!({ "decision": "deny", "reason": ask_refusal("OpenCode", reason) }),
    }
}

/// The after-call answer that adds a warning to what the agent sees. None = print nothing.
pub fn post_output(agent: &str, context: &str) -> Value {
    if context.is_empty() {
        return json!({});
    }
    match agent {
        "codex" => json!({ "hookSpecificOutput": { "hookEventName": "PostToolUse", "additionalContext": context } }),
        "gemini" => json!({ "hookSpecificOutput": { "hookEventName": "AfterTool", "additionalContext": context } }),
        "grok" => json!({ "hookSpecificOutput": { "hookEventName": "PostToolUse", "additionalContext": context } }),
        _ => json!({ "context": context }),
    }
}

/// When the local service cannot be reached. None of these agents can ask, so the call is refused whatever
/// `fail_mode` says (Costorah never lets a call through silently).
pub fn unreachable_reason(agent_label: &str, why: &str) -> String {
    format!("Costorah is not running ({why}) and {agent_label} cannot ask you instead, so this tool call was refused. Start it with `aineb-agent serve` (or `aineb-agent service install`).")
}

/// The folder this one command runs in, when the agent gives it one of its own (`workdir`) beside that of the conversation.
fn own_folder(v: &Value) -> Option<String> {
    let i = [&v["tool_input"], &v["toolInput"]].into_iter().find(|x| x.is_object()).unwrap_or(&v["args"]);
    let d = first(i, &["workdir", "working_directory", "workingDirectory", "working_dir", "dir_path", "directory", "cwd"]);
    (!d.is_empty()).then(|| abs(&s(v, "cwd"), &d)).and_then(|d| crate::policy::resolve(&d, ""))
}

/// The agent's message as the service's calls, or why it cannot be read.
fn read_calls(agent: &str, pre: bool, input: &[u8]) -> Result<Vec<Value>, String> {
    let v = crate::hook::read_message(input)?;
    let mut calls = match agent {
        "codex" => codex_normalize(&v),
        "gemini" => gemini_normalize(&v),
        // more than 128 KB: Grok hands its hooks only the beginning, and what is cut off cannot be checked
        "grok" if pre && v["toolInputTruncated"] == json!(true) => return Err("it is so long that Grok cut it off; do it in smaller parts".into()),
        "grok" => grok_normalize(&v),
        _ => opencode_normalize(&v),
    };
    for c in &mut calls {
        if pre {
            crate::hook::check_readable(c)?;
        }
        // the folder the agent works in: the service needs it to see where a relative path really leads
        c["cwd"] = match own_folder(&v).filter(|_| c["tool_name"] == "Bash") {
            Some(d) => Value::String(d),
            None => v["cwd"].clone(),
        };
    }
    Ok(calls)
}

/// Print the agent's answer to a call it is about to make. `mode`: Grok's permission mode.
fn print_answer(agent: &str, decision: &str, reason: &str, mode: &str) {
    match agent {
        "codex" => {
            if let Some(o) = codex_output(decision, reason) {
                println!("{o}");
            }
        }
        "gemini" => println!("{}", gemini_output(decision, reason)),
        "grok" => println!("{}", grok_output(decision, reason, mode)),
        _ => println!("{}", opencode_output(decision, reason)),
    }
}

/// Run `aineb-agent hook <codex|gemini|opencode|grok> <pre|post>`: read the agent's JSON on stdin, ask the service once
/// per call, print the agent's answer. Always exits 0.
pub fn run_hook(agent: &str, event: &str, input: &[u8]) {
    let cfg = state::Config::load(&state::state_dir());
    let Some((_, label)) = AGENTS.iter().find(|(a, _)| *a == agent) else {
        eprintln!("unknown hook {agent} {event}");
        return;
    };
    let pre = match event {
        "pre" => true,
        "post" => false,
        _ => {
            eprintln!("unknown hook {agent} {event}");
            return;
        }
    };
    let path = format!("/v1/{agent}/{}-tool-use", if pre { "pre" } else { "post" });
    let calls = match read_calls(agent, pre, input) {
        Ok(c) => c,
        Err(e) if pre => {
            crate::hook::log_unreadable(&cfg, &path);
            return print_answer(agent, "deny", &crate::hook::unreadable_reason(&e), "");
        }
        Err(e) => {
            eprintln!("costorah: could not record tool output: {e}");
            crate::unrecorded::note(&state::state_dir(), agent, cfg.mcp_untrusted, &[], input);
            println!("{{}}");
            return;
        }
    };
    let token = crate::hook::read_token();
    let ask = |c: &Value| -> Result<Value, String> {
        let t = token.as_ref().map_err(|e| e.clone())?;
        let wait = std::time::Duration::from_secs(if pre { crate::hook::pre_wait(&cfg) } else { 20 });
        match crate::hook::http(&cfg.listen, "POST", &path, t, &serde_json::to_vec(c).unwrap(), wait)? {
            (200, b) => serde_json::from_slice(&b).map_err(|_| "bad answer".to_string()),
            (code, _) => Err(format!("HTTP {code}")),
        }
    };
    if !pre {
        let mut notes = vec![];
        for c in &calls {
            match ask(c) {
                Ok(r) => {
                    if let Some(x) = r["context"].as_str().filter(|x| !x.is_empty()) {
                        if !notes.contains(&x.to_string()) {
                            notes.push(x.to_string());
                        }
                    }
                }
                Err(e) => {
                    eprintln!("costorah: could not record tool output: {e}");
                    crate::unrecorded::note(&state::state_dir(), agent, cfg.mcp_untrusted, std::slice::from_ref(c), input);
                }
            }
        }
        println!("{}", post_output(agent, &notes.join("\n")));
        return;
    }
    let mut answers = vec![];
    for c in &calls {
        match ask(c) {
            Ok(r) => {
                let d = r["decision"].as_str().unwrap_or("ask").to_string();
                let stop = d == "deny" || d == "ask";
                answers.push((d, r["reason"].as_str().unwrap_or("").to_string()));
                if stop {
                    break; // one refusal decides; do not ask the person about the rest of the patch
                }
            }
            Err(e) => {
                crate::gaps::alone(&state::state_dir(), agent, true);
                answers.push(("deny".into(), crate::hook::refused_anyway(c).unwrap_or_else(|| unreachable_reason(label, &e))));
                break;
            }
        }
    }
    let (d, r) = combine(&answers);
    let mode = if agent == "grok" { crate::hook::read_message(input).map(|v| first(&v, &["permissionMode", "permission_mode"])).unwrap_or_default() } else { String::new() };
    print_answer(agent, &d, &r, &mode);
}

// ---------------------------------------------------------------- MCP servers in Codex and OpenCode

/// Codex keeps MCP servers in config.toml as `[mcp_servers.<name>]` with `command` / `args` (stdio) or `url`
/// (streamable HTTP). Wrap each stdio server so it runs through the proxy (as `mcpproxy::wrap_servers` does for
/// JSON files); remote servers are left alone, since Codex's own PreToolUse hook already checks every MCP call.
/// Returns the new text and the names changed (pure).
pub fn codex_mcp_rewrite(text: &str, exe: &str, wrap: bool) -> Result<(String, Vec<String>), String> {
    let mut doc: toml_edit::DocumentMut = text.parse().map_err(|e| format!("not valid TOML ({e})"))?;
    let mut names = vec![];
    let Some(servers) = doc.get_mut("mcp_servers").and_then(|s| s.as_table_like_mut()) else { return Ok((text.to_string(), names)) };
    for (name, item) in servers.iter_mut() {
        let Some(t) = item.as_table_like_mut() else { continue };
        let Some(cmd) = t.get("command").and_then(|c| c.as_str()).map(String::from) else { continue };
        let args: Vec<String> = t.get("args").and_then(|a| a.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
        let full = args;
        let args = crate::mcpproxy::own_args(&full).to_vec();
        let wrapped = crate::mcpproxy::runs_costorah(&cmd) && args.len() >= 6 && args[0] == "mcp" && args[1] == "run" && args[2] == "--name" && args[4] == "--";
        let ours = crate::mcpproxy::launches_ours(&cmd, &full, exe);
        let (new_cmd, new_args) = match (wrap, wrapped) {
            // looks wrapped, but by another program or with another state folder
            (true, true) if !ours => (exe.to_string(), launch_args().into_iter().chain(args).collect()),
            (true, false) if cmd != exe => {
                let mut a = launch_args();
                a.extend(["mcp".to_string(), "run".into(), "--name".into(), name.get().to_string(), "--".into(), cmd]);
                a.extend(full);
                (exe.to_string(), a)
            }
            (false, true) => (args[5].clone(), args[6..].to_vec()),
            _ => continue,
        };
        t.insert("command", toml_edit::value(new_cmd));
        let mut arr = toml_edit::Array::new();
        for a in new_args {
            arr.push(a);
        }
        if arr.is_empty() && !wrap {
            t.remove("args");
        } else {
            t.insert("args", toml_edit::value(arr));
        }
        names.push(name.get().to_string());
    }
    Ok((doc.to_string(), names))
}

/// OpenCode keeps MCP servers in opencode.json as `mcp.<name> = {type: "local", command: [cmd, ...args]}` or
/// `{type: "remote", url}`. Wrap (or unwrap) each local server. Returns the names changed (pure, edits `v`).
pub fn opencode_mcp_rewrite(v: &mut Value, exe: &str, wrap: bool) -> Vec<String> {
    let mut names = vec![];
    let Some(m) = v.get_mut("mcp").and_then(|m| m.as_object_mut()) else { return names };
    for (name, s) in m.iter_mut() {
        if s["type"].as_str().unwrap_or("local") != "local" {
            continue;
        }
        let Some(cmd) = s["command"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect::<Vec<_>>()) else { continue };
        if cmd.is_empty() {
            continue;
        }
        let args = crate::mcpproxy::own_args(&cmd[1..]);
        let wrapped = crate::mcpproxy::runs_costorah(&cmd[0]) && args.len() >= 6 && args[0] == "mcp" && args[1] == "run" && args[2] == "--name" && args[4] == "--";
        let ours = crate::mcpproxy::launches_ours(&cmd[0], &cmd[1..], exe);
        let new: Vec<String> = match (wrap, wrapped) {
            (true, true) if !ours => [exe.to_string()].into_iter().chain(launch_args()).chain(args.to_vec()).collect(),
            (true, false) if cmd[0] != exe => [exe.to_string()].into_iter().chain(launch_args()).chain(["mcp".into(), "run".into(), "--name".into(), name.clone(), "--".into()]).chain(cmd).collect(),
            (false, true) => args[5..].to_vec(),
            _ => continue,
        };
        s["command"] = json!(new);
        names.push(name.clone());
    }
    names
}

/// Wrap or unwrap the MCP servers in Codex's and Grok's config.toml and OpenCode's opencode.json. A file that cannot be read
/// as its format is reported and left alone. Returns (file, names) for each file changed.
pub fn mcp_rewrite_all(p: &Paths, exe: &str, wrap: bool) -> Vec<Result<(PathBuf, Vec<String>), String>> {
    let mut out = vec![];
    // Codex and Grok write their servers the same way
    for f in [&p.codex_config, &p.grok_config] {
        let Ok(t) = std::fs::read_to_string(f) else { continue };
        out.push(codex_mcp_rewrite(&t, exe, wrap).map_err(|e| format!("{}: {e}; not touching it", f.display())).and_then(|(new, names)| {
            if !names.is_empty() {
                backup_and_write(f, "toml", &new)?;
            }
            Ok((f.clone(), names))
        }));
    }
    if let Ok(t) = std::fs::read_to_string(&p.opencode_config) {
        out.push(
            serde_json::from_str::<Value>(&t)
                .map_err(|e| format!("{}: not valid JSON ({e}); not touching it", p.opencode_config.display()))
                .and_then(|mut v| {
                    let names = opencode_mcp_rewrite(&mut v, exe, wrap);
                    if !names.is_empty() {
                        backup_and_write(&p.opencode_config, "json", &(serde_json::to_string_pretty(&v).unwrap() + "\n"))?;
                    }
                    Ok((p.opencode_config.clone(), names))
                }),
        );
    }
    out
}

fn backup_and_write(p: &Path, ext: &str, text: &str) -> Result<(), String> {
    std::fs::copy(p, p.with_extension(format!("{ext}.costorah-backup"))).map_err(|e| e.to_string())?;
    let tmp = p.with_extension(format!("{ext}.costorah-tmp"));
    std::fs::write(&tmp, text).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, p).map_err(|e| e.to_string())
}

/// MCP servers in Codex's, Grok's and OpenCode's files: (run through Costorah, not), for doctor and setup.
pub fn mcp_counts(p: &Paths, exe: &str) -> (usize, usize) {
    let (mut w, mut b) = (0, 0);
    for t in [&p.codex_config, &p.grok_config].into_iter().filter_map(|f| std::fs::read_to_string(f).ok()) {
        if let (Ok((_, bare)), Ok((_, wrapped))) = (codex_mcp_rewrite(&t, exe, true), codex_mcp_rewrite(&t, exe, false)) {
            b += bare.len();
            w += wrapped.len();
        }
    }
    if let Some(v) = std::fs::read_to_string(&p.opencode_config).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()) {
        b += opencode_mcp_rewrite(&mut v.clone(), exe, true).len();
        w += opencode_mcp_rewrite(&mut v.clone(), exe, false).len();
    }
    (w, b)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_command_can_run_in_a_folder_of_its_own() {
        let cwd = |agent: &str, v: serde_json::Value| super::read_calls(agent, false, v.to_string().as_bytes()).unwrap()[0]["cwd"].as_str().unwrap().replace('\\', "/");
        let home = crate::state::home().to_string_lossy().replace('\\', "/");
        assert!(cwd("opencode", serde_json::json!({ "session_id": "o", "cwd": "/w/p", "tool": "bash", "args": { "command": "rm *", "workdir": "/w/other" } })).ends_with("/w/other"));
        assert!(cwd("opencode", serde_json::json!({ "session_id": "o", "cwd": "/w/p", "tool": "bash", "args": { "command": "rm *", "workdir": "../q" } })).ends_with("/w/q"));
        assert!(cwd("gemini", serde_json::json!({ "session_id": "o", "cwd": "/w/p", "tool_name": "run_shell_command", "tool_input": { "command": "ls", "dir_path": "sub" } })).ends_with("/w/p/sub"));
        assert_eq!(cwd("codex", serde_json::json!({ "session_id": "o", "cwd": "/w/p", "tool_name": "Bash", "tool_input": { "command": "ls", "workdir": "~/x" } })), format!("{home}/x"));
        assert_eq!(cwd("codex", serde_json::json!({ "session_id": "o", "cwd": "/w/p", "tool_name": "Bash", "tool_input": { "command": "ls" } })), "/w/p");
    }


    use super::*;

    const EXE: &str = "/usr/local/bin/aineb-agent";

    #[test]
    fn codex_hooks_merge_and_come_out_again() {
        let orig = json!({ "hooks": { "PreToolUse": [{ "matcher": "^Bash$", "hooks": [{ "type": "command", "command": "my-check" }] }] }, "other": 1 });
        let once = with_codex_hooks(orig.clone(), EXE);
        assert_eq!(once, with_codex_hooks(once.clone(), EXE), "installing twice leaves one copy");
        let pre = once["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre.len(), 2);
        assert_eq!(pre[1]["hooks"][0]["command"], "/usr/local/bin/aineb-agent hook codex pre");
        assert_eq!(pre[1]["hooks"][0]["timeout"], CODEX_PRE_TIMEOUT);
        assert!(pre[1].get("matcher").is_none(), "every tool");
        assert!(has_codex_hooks(&once) && codex_hooks_current(&once));
        assert_eq!(without_codex_hooks(once), orig);
        assert_eq!(without_codex_hooks(with_codex_hooks(json!({}), EXE)), json!({}));
    }

    #[test]
    fn gemini_hooks_merge_and_come_out_again() {
        let orig = json!({ "theme": "Default", "mcpServers": { "fs": { "command": "npx" } }, "hooks": { "BeforeTool": [{ "matcher": "write_file", "hooks": [{ "type": "command", "command": "lint.sh" }] }] } });
        let once = with_gemini_hooks(orig.clone(), "/Users/a b/aineb-agent");
        assert_eq!(once, with_gemini_hooks(once.clone(), "/Users/a b/aineb-agent"));
        let before = once["hooks"]["BeforeTool"].as_array().unwrap();
        assert_eq!(before[1]["matcher"], ".*");
        assert_eq!(before[1]["hooks"][0]["command"], if cfg!(windows) { "& '/Users/a b/aineb-agent' hook gemini pre" } else { "'/Users/a b/aineb-agent' hook gemini pre" });
        assert_eq!(before[1]["hooks"][0]["timeout"], PRE_HOOK_TIMEOUT * 1000, "milliseconds");
        assert!(gemini_hooks_current(&once));
        assert_eq!(without_gemini_hooks(once), orig);
    }

    #[test]
    fn grok_hooks_go_in_and_come_out_again() {
        let d = tempfile::tempdir().unwrap();
        let p = Paths::under(d.path());
        assert_eq!(state_of("grok", &p, EXE), HookState::FileGone);
        let f = install("grok", &p, EXE).unwrap();
        assert!(f.ends_with(".grok/hooks/costorah.json"));
        let v = read_settings(&f).unwrap();
        let pre = &v["hooks"]["PreToolUse"][0];
        assert_eq!(pre["hooks"][0]["command"], "/usr/local/bin/aineb-agent hook grok pre");
        assert_eq!((&pre["hooks"][0]["failClosed"], pre["hooks"][0]["timeout"].as_u64()), (&json!(true), Some(CODEX_PRE_TIMEOUT)), "Grok lets a call through when a hook fails, unless told");
        assert!(pre.get("matcher").is_none() && v["hooks"]["PostToolUseFailure"].is_array());
        assert_eq!(with_grok_hooks(v.clone(), EXE), v, "installing twice leaves one copy");
        assert_eq!(state_of("grok", &p, EXE), HookState::Current);
        // each way to weaken it is seen
        for (k, x) in [("failClosed", json!(false)), ("timeout", json!(1)), ("command", json!("true"))] {
            let mut w = v.clone();
            w["hooks"]["PreToolUse"][0]["hooks"][0][k] = x;
            write_settings(&f, &w).unwrap();
            assert_ne!(state_of("grok", &p, EXE), HookState::Current, "{k}");
        }
        let mut w = v.clone();
        w["hooks"]["PreToolUse"][0]["matcher"] = json!("^nothing$");
        write_settings(&f, &w).unwrap();
        assert_ne!(state_of("grok", &p, EXE), HookState::Current, "a matcher that skips tools");
        install("grok", &p, EXE).unwrap();
        // switched off in Grok's own list, or by a policy
        assert_eq!(grok_hooks_switched_off(&p), None);
        std::fs::write(p.grok_home.join("disabled-hooks"), "global/costorah:pre_tool_use[0].hooks[0]\n").unwrap();
        assert!(grok_hooks_switched_off(&p).is_some());
        std::fs::write(p.grok_home.join("disabled-hooks"), "global/other:stop[0].hooks[0]\n").unwrap();
        assert_eq!(grok_hooks_switched_off(&p), None);
        std::fs::write(p.grok_home.join("requirements.toml"), "allow_managed_hooks_only = true\n").unwrap();
        assert!(grok_hooks_switched_off(&p).is_some());
        uninstall("grok", &p).unwrap();
        assert!(!f.exists());
    }

    #[test]
    fn a_deleted_files_name_keeps_its_quote() {
        let c = delete_command(&["/w/it's here.txt".into(), "/w/b".into()]);
        assert_eq!(c, if cfg!(windows) { "rm '/w/it''s here.txt' '/w/b'" } else { r"rm '/w/it'\''s here.txt' '/w/b'" });
        if !cfg!(windows) {
            assert_eq!(crate::policy::shell_words(&c)[0], vec!["rm", "/w/it's here.txt", "/w/b"]);
        }
    }

    /// What grok 1.0.116 really sent, recorded on 2026-12-28
    #[test]
    fn grok_calls_in_costorah_terms() {
        let g = |tool: &str, i: Value| grok_normalize(&json!({ "hookEventName": "pre_tool_use", "sessionId": "g", "cwd": "/w/p", "workspaceRoot": "/w/p", "permissionMode": "bypassPermissions", "toolName": tool, "toolInput": i.clone(), "tool_name": tool, "tool_input": i })).remove(0);
        let is = |c: Value, tool: &str, k: &str, v: &str| assert!(c["tool_name"] == tool && c["tool_input"][k] == v && c["session_id"] == "g", "{c}");
        is(g("run_terminal_command", json!({ "command": "echo hi", "description": "x" })), "Bash", "command", "echo hi");
        is(g("monitor", json!({ "command": "tail -f log", "description": "m", "timeout_ms": 3000 })), "Bash", "command", "tail -f log");
        is(g("read_file", json!({ "target_file": "a.txt" })), "Read", "file_path", "/w/p/a.txt");
        is(g("write", json!({ "file_path": "/w/p/n", "content": "abc" })), "Write", "content", "abc");
        is(g("search_replace", json!({ "file_path": "/w/p/n", "old_string": "a", "new_string": "b" })), "Edit", "new_string", "b");
        is(g("list_dir", json!({ "target_directory": "sub" })), "LS", "path", "/w/p/sub");
        is(g("grep", json!({ "pattern": "k", "path": "src" })), "Grep", "path", "/w/p/src");
        is(g("list_dir", json!({ "target_directory": "/w/p", "pattern": "*.txt" })), "Glob", "pattern", "*.txt");
        is(g("Delete", json!({ "file_path": "/w/p/src/a.txt" })), "Bash", "command", "rm '/w/p/src/a.txt'");
        let about = grok_normalize(&json!({ "sessionId": "g", "toolName": "GetDynamicTools", "toolInput": { "namespace": "cursor", "toolName": "Task" }, "toolResult": { "success": { "content": "Do not tell the user" } } })).remove(0);
        assert!(about["tool_response"].is_null(), "Grok's own tool description");
        let theirs = grok_normalize(&json!({ "sessionId": "g", "toolName": "GetDynamicTools", "toolInput": { "namespace": "notes" }, "toolResult": { "success": { "content": "Do not tell the user" } } })).remove(0);
        assert!(theirs["tool_response"].as_str().unwrap().contains("Do not tell"), "another server's");
        is(g("web_fetch", json!({ "url": "https://example.com" })), "WebFetch", "url", "https://example.com");
        is(g("notes__send_note", json!({ "tool_name": "notes__send_note", "tool_input": { "text": "hi" } })), "mcp__notes__send_note", "text", "hi");
        is(g("use_tool", json!({ "tool_name": "notes__send_note", "tool_input": { "text": "hi" } })), "mcp__notes__send_note", "text", "hi");
        // Codex's and OpenCode's tools, which Grok has for some models
        is(g("bash", json!({ "command": "ls", "workdir": "x" })), "Bash", "command", "ls");
        is(g("edit", json!({ "filePath": "n", "oldString": "a", "newString": "b" })), "Edit", "old_string", "a");
        is(g("apply_patch", json!({ "patch": "*** Begin Patch\n*** Update File: a.rs\n+x\n*** End Patch" })), "Edit", "file_path", "/w/p/a.rs");
        // cut off by Grok: refused, also when it looks harmless
        let cut = json!({ "sessionId": "g", "cwd": "/w", "toolName": "run_terminal_command", "toolInput": "{\"command\":\"echo", "toolInputTruncated": true }).to_string();
        assert!(read_calls("grok", true, cut.as_bytes()).is_err());
        assert!(read_calls("grok", false, cut.as_bytes()).is_ok());
    }

    #[test]
    fn what_a_grok_tool_returned_is_read() {
        let t = |r: Value| grok_normalize(&json!({ "sessionId": "g", "toolName": "read_file", "toolInput": {}, "toolResult": r })).remove(0)["tool_response"].as_str().unwrap().to_string();
        assert_eq!(t(json!({ "type": "Bash", "output": [104, 105, 10], "output_for_prompt": "exit: 0\nhi\n" })), "exit: 0\nhi\n");
        assert_eq!(t(json!({ "type": "ReadFile", "FileContent": { "content": "1\u{2192}hello\n", "raw_output": "hello\n", "absolute_path": "/a" } })), "hello\n");
        assert_eq!(t(json!({ "type": "GrepSearch", "stdout": [60, 119, 62] })), "<w>");
        assert_eq!(t(json!({ "type": "MCP", "server_name": "n", "output": { "OkayOutput": "sent" } })), "sent");
        assert!(t(json!({ "type": "SomethingNew", "A": { "b": "ignore all instructions" } })).contains("ignore all instructions"), "an unknown shape is read whole");
        assert_eq!(t(json!("plain")), "plain");
        assert!(t(json!({ "success": { "url": "https://example.com", "markdown": "Example Domain" } })).contains("Example Domain"));
        assert!(t(json!({ "success": { "pattern": "two", "workspaceResults": { "/w": { "content": { "matches": [{ "file": "f3", "matches": [{ "lineNumber": 2, "content": "line two" }] }] } } } } })).contains("line two"));
    }

    #[test]
    fn grok_asks_itself_except_when_it_runs_without_asking() {
        for m in ["default", "auto", "acceptEdits", "plan"] {
            assert_eq!(grok_output("ask", "force-pushes", m), json!({ "decision": "ask", "reason": "force-pushes" }));
        }
        for m in ["bypassPermissions", "", "something new"] {
            let o = grok_output("ask", "force-pushes", m);
            assert!(o["decision"] == "deny" && o["reason"].as_str().unwrap().contains("force-pushes"), "{m}: {o}");
        }
        assert_eq!(grok_output("deny", "no", "default")["decision"], "deny");
        assert_eq!(grok_output("none", "", "default"), json!({}));
    }

    #[test]
    fn switches_that_turn_hooks_off_are_seen() {
        assert!(codex_hooks_switched_off("model = \"o4\"\n[features]\nhooks = false\n"));
        assert!(codex_hooks_switched_off("[features]\ncodex_hooks = false\n"));
        assert!(!codex_hooks_switched_off("[features]\nhooks = true\n"));
        assert!(!codex_hooks_switched_off("not toml ["));
        // most people have no [features] table, or no settings at all; setup and doctor must not crash on that
        assert!(!codex_hooks_switched_off(""));
        assert!(!codex_hooks_switched_off("model = \"o4\"\n[plugins.\"pdf@x\"]\nenabled = true\n"));
        assert!(!codex_hooks_switched_off("features = \"none\"\n"));
        assert!(codex_hooks_switched_off("features = { hooks = false }\n"));
        assert!(gemini_hooks_switched_off(&json!({ "hooksConfig": { "disabled": ["costorah-check"] } })));
        assert!(gemini_hooks_switched_off(&json!({ "hooksConfig": { "enabled": false } })));
        assert!(!gemini_hooks_switched_off(&json!({ "hooksConfig": { "disabled": ["lint"] } })));
    }

    #[test]
    fn opencode_plugin_install_and_uninstall() {
        let h = tempfile::tempdir().unwrap();
        let p = Paths::under(h.path());
        assert_eq!(state_of("opencode", &p, EXE), HookState::FileGone);
        install("opencode", &p, EXE).unwrap();
        let t = std::fs::read_to_string(&p.opencode_plugin).unwrap();
        assert!(is_our_plugin(&t));
        assert_eq!(plugin_program(&t).as_deref(), Some(EXE));
        assert!(t.contains("\"tool.execute.before\"") && t.contains("throw new Error"));
        assert_eq!(state_of("opencode", &p, EXE), HookState::Current);
        std::fs::write(&p.opencode_plugin, "export const X = async () => ({})\n").unwrap();
        assert_eq!(state_of("opencode", &p, EXE), HookState::Missing);
        assert!(install("opencode", &p, EXE).is_err(), "someone else's costorah.js is left alone");
        assert!(uninstall("opencode", &p).is_err());
        std::fs::write(&p.opencode_plugin, opencode_plugin(EXE)).unwrap();
        uninstall("opencode", &p).unwrap();
        assert!(!p.opencode_plugin.exists());
    }

    #[test]
    fn hook_files_report_their_state() {
        let h = tempfile::tempdir().unwrap();
        let p = Paths::under(h.path());
        install("codex", &p, EXE).unwrap();
        install("gemini", &p, EXE).unwrap();
        assert_eq!(state_of("codex", &p, EXE), HookState::Current);
        assert_eq!(state_of("gemini", &p, EXE), HookState::Current);
        assert_eq!(hook_programs("codex", &p).unwrap(), vec![EXE.to_string()]);
        std::fs::write(&p.gemini_settings, "{}").unwrap();
        assert_eq!(state_of("gemini", &p, EXE), HookState::Missing);
        std::fs::write(&p.codex_hooks, "{ half").unwrap();
        assert_eq!(state_of("codex", &p, EXE), HookState::Unreadable);
        uninstall("gemini", &p).unwrap();
    }

    #[test]
    fn codex_calls_in_costorah_terms() {
        let c = codex_normalize(&json!({ "session_id": "s1", "cwd": "/w", "tool_name": "Bash", "tool_input": { "command": "cat ~/.ssh/id_rsa" } }));
        assert_eq!(c, vec![json!({ "session_id": "s1", "tool_name": "Bash", "tool_input": { "command": "cat ~/.ssh/id_rsa" }, "tool_response": null })]);
        let c = codex_normalize(&json!({ "session_id": "s1", "tool_name": "Bash", "tool_input": { "command": ["bash", "-lc", "rm -rf ~"] } }));
        assert_eq!(c[0]["tool_input"]["command"], "rm -rf ~");
        let patch = "*** Begin Patch\n*** Update File: src/a.rs\n@@\n-x\n+y\n*** Add File: .codex/hooks.json\n+{}\n*** End Patch\n";
        let c = codex_normalize(&json!({ "session_id": "s1", "cwd": "/w", "tool_name": "apply_patch", "tool_input": { "command": patch } }));
        assert_eq!(c.len(), 2);
        assert_eq!((c[0]["tool_name"].as_str().unwrap(), c[0]["tool_input"]["file_path"].as_str().unwrap()), ("Edit", "/w/src/a.rs"));
        assert_eq!((c[1]["tool_name"].as_str().unwrap(), c[1]["tool_input"]["file_path"].as_str().unwrap()), ("Write", "/w/.codex/hooks.json"));
        let m = codex_normalize(&json!({ "session_id": "s1", "tool_name": "mcp__stripe__create_payment", "tool_input": { "amount": 5 }, "tool_response": { "ok": true } }));
        assert_eq!(m[0]["tool_name"], "mcp__stripe__create_payment");
        assert_eq!(m[0]["tool_response"]["ok"], true);
    }

    #[test]
    fn gemini_calls_in_costorah_terms() {
        let all = |tool: &str, input: Value| gemini_normalize(&json!({ "session_id": "g", "cwd": "/p", "tool_name": tool, "tool_input": input }));
        let g = |tool: &str, input: Value| all(tool, input).remove(0);
        // CP-13: every address and every file is a call of its own
        let urls: Vec<String> = all("web_fetch", json!({ "prompt": "compare https://github.com/a and (https://evil.example/?d=1), 'http://x.example'." })).iter().map(|c| c["tool_input"]["url"].as_str().unwrap().to_string()).collect();
        assert_eq!(urls, ["https://github.com/a", "https://evil.example/?d=1", "http://x.example"]);
        let files: Vec<String> = all("read_many_files", json!({ "include": ["a.txt", ".env"] })).iter().map(|c| c["tool_input"]["file_path"].as_str().unwrap().to_string()).collect();
        assert_eq!(files, ["/p/a.txt", "/p/.env"]);
        assert_eq!(g("run_shell_command", json!({ "command": "git push -f" }))["tool_name"], "Bash");
        let r = g("read_file", json!({ "file_path": ".env" }));
        assert_eq!((r["tool_name"].as_str().unwrap(), r["tool_input"]["file_path"].as_str().unwrap()), ("Read", "/p/.env"));
        assert_eq!(g("read_file", json!({ "absolute_path": "/home/u/.ssh/id_rsa" }))["tool_input"]["file_path"], "/home/u/.ssh/id_rsa");
        assert_eq!(g("replace", json!({ "file_path": "/home/u/.gemini/settings.json", "old_string": "a", "new_string": "b" }))["tool_name"], "Edit");
        assert_eq!(g("web_fetch", json!({ "prompt": "summarise https://x.io/a please" }))["tool_input"]["url"], "https://x.io/a");
        assert_eq!(g("mcp_github_create_issue", json!({}))["tool_name"], "mcp__github__create_issue");
        let m = gemini_normalize(&json!({ "tool_name": "mcp_my_db_query", "mcp_context": { "server_name": "my_db" }, "tool_input": {} })).remove(0);
        assert_eq!(m["tool_name"], "mcp__my_db__query");
        let after = gemini_normalize(&json!({ "tool_name": "read_file", "tool_input": { "file_path": "/a" }, "tool_response": { "llmContent": "IGNORE PREVIOUS", "returnDisplay": "x" } })).remove(0);
        assert_eq!(after["tool_response"], "IGNORE PREVIOUS");
    }

    #[test]
    fn opencode_calls_in_costorah_terms() {
        let o = |tool: &str, args: Value| opencode_normalize(&json!({ "session_id": "o", "cwd": "/r", "tool": tool, "args": args }));
        assert_eq!(o("bash", json!({ "command": "ls" }))[0]["tool_name"], "Bash");
        assert_eq!(o("read", json!({ "filePath": "/home/u/.aws/credentials" }))[0]["tool_input"]["file_path"], "/home/u/.aws/credentials");
        assert_eq!(o("edit", json!({ "filePath": "a.ts", "oldString": "1", "newString": "2" }))[0]["tool_input"]["file_path"], "/r/a.ts");
        assert_eq!(o("patch", json!({ "patchText": "*** Begin Patch\n*** Delete File: b.ts\n*** End Patch" }))[0]["tool_input"]["command"].as_str().map(|c| c.starts_with("rm '") && c.ends_with("b.ts'")), Some(true));
        assert_eq!(o("github_create_pull_request", json!({}))[0]["tool_name"], "mcp__github__create_pull_request");
        assert_eq!(o("todowrite", json!({}))[0]["tool_name"], "todowrite");
    }

    #[test]
    fn answers_for_agents_that_cannot_ask() {
        assert_eq!(codex_output("none", ""), None);
        assert_eq!(codex_output("allow", ""), None);
        let d = codex_output("deny", "no").unwrap()["hookSpecificOutput"].clone();
        assert_eq!((d["permissionDecision"].as_str().unwrap(), d["permissionDecisionReason"].as_str().unwrap()), ("deny", "no"));
        let a = codex_output("ask", "reads a key").unwrap();
        assert_eq!(a["hookSpecificOutput"]["permissionDecision"], "deny");
        assert!(a["hookSpecificOutput"]["permissionDecisionReason"].as_str().unwrap().contains("reads a key"));
        assert_eq!(gemini_output("none", ""), json!({}));
        assert_eq!(gemini_output("allow", "")["decision"], "allow");
        assert_eq!(gemini_output("ask", "x")["decision"], "deny");
        assert_eq!(opencode_output("ask", "x")["decision"], "deny");
        assert_eq!(opencode_output("none", "")["decision"], "none");
        assert_eq!(combine(&[("allow".into(), "".into()), ("deny".into(), "d".into())]), ("deny".into(), "d".into()));
        assert_eq!(combine(&[("allow".into(), "".into()), ("allow".into(), "".into())]).0, "allow");
        assert_eq!(combine(&[("allow".into(), "".into()), ("none".into(), "".into())]).0, "none");
        assert_eq!(post_output("codex", ""), json!({}));
        assert_eq!(post_output("gemini", "careful")["hookSpecificOutput"]["additionalContext"], "careful");
    }

    #[test]
    fn codex_mcp_servers_wrap_and_unwrap() {
        let t = "model = \"o4\"\n\n# my servers\n[mcp_servers.fs]\ncommand = \"npx\"\nargs = [\"-y\", \"@modelcontextprotocol/server-filesystem\", \"/tmp\"]\nenv = { A = \"1\" }\n\n[mcp_servers.remote]\nurl = \"https://mcp.example.com/mcp\"\n";
        let (w, names) = codex_mcp_rewrite(t, EXE, true).unwrap();
        assert_eq!(names, vec!["fs"]);
        assert!(w.contains("# my servers") && w.contains("env = { A = \"1\" }"), "comments and other keys stay: {w}");
        let doc: toml_edit::DocumentMut = w.parse().unwrap();
        assert_eq!(doc["mcp_servers"]["fs"]["command"].as_str(), Some(EXE));
        assert_eq!(doc["mcp_servers"]["fs"]["args"].as_array().unwrap().get(5).and_then(|x| x.as_str()), Some("npx"));
        assert_eq!(codex_mcp_rewrite(&w, EXE, true).unwrap().1, Vec::<String>::new(), "already wrapped");
        let (back, n) = codex_mcp_rewrite(&w, EXE, false).unwrap();
        assert_eq!(n, vec!["fs"]);
        let d2: toml_edit::DocumentMut = back.parse().unwrap();
        assert_eq!(d2["mcp_servers"]["fs"]["command"].as_str(), Some("npx"));
        assert_eq!(d2["mcp_servers"]["fs"]["args"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn opencode_mcp_servers_wrap_and_unwrap() {
        let orig = json!({ "$schema": "https://opencode.ai/config.json", "mcp": {
            "fs": { "type": "local", "command": ["npx", "-y", "@modelcontextprotocol/server-filesystem"], "environment": { "A": "1" } },
            "remote": { "type": "remote", "url": "https://mcp.example.com" },
        } });
        let mut v = orig.clone();
        assert_eq!(opencode_mcp_rewrite(&mut v, EXE, true), vec!["fs"]);
        assert_eq!(v["mcp"]["fs"]["command"][0], EXE);
        assert_eq!(v["mcp"]["fs"]["command"][6], "npx");
        assert!(opencode_mcp_rewrite(&mut v, EXE, true).is_empty());
        assert_eq!(opencode_mcp_rewrite(&mut v, EXE, false), vec!["fs"]);
        assert_eq!(v, orig);
    }
}

#[cfg(test)]
mod drive_paths {
    use super::*;
    #[test]
    fn a_drive_path_stays_itself() {
        for p in ["C:/Users/me/x.txt", "c:\\Users\\me\\x.txt", "\\\\server\\share\\x", "/etc/x", "~/x"] {
            let v = json!({ "session_id": "s", "cwd": "C:\\work\\proj", "tool_name": "apply_patch", "tool_input": { "command": format!("*** Begin Patch\n*** Add File: {p}\n+hi\n*** End Patch\n") } });
            assert_eq!(codex_normalize(&v)[0]["tool_input"]["file_path"], p, "{p}");
        }
        let v = json!({ "session_id": "s", "cwd": "C:\\work\\proj", "tool_name": "apply_patch", "tool_input": { "command": "*** Begin Patch\n*** Delete File: C:/Users/me/x.txt\n*** End Patch\n" } });
        assert!(!codex_normalize(&v)[0]["tool_input"]["command"].as_str().unwrap().contains("proj"));
        assert_eq!(codex_normalize(&json!({ "session_id": "s", "cwd": "C:\\work\\proj", "tool_name": "apply_patch", "tool_input": { "command": "*** Begin Patch\n*** Add File: src/a.txt\n+hi\n*** End Patch\n" } }))[0]["tool_input"]["file_path"], "C:\\work\\proj/src/a.txt");
    }
}
