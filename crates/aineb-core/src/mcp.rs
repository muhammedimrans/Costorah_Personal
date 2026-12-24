//! MCP-aware enforcement (phase 14, feature 1).
//!
//! A route with an `mcp` section carries Model Context Protocol JSON-RPC. The gateway reads the same body it already
//! hashed for proof of possession and decides per TOOL, not per URL:
//!
//!  * requests: strict JSON (one object, no duplicate member names anywhere, so the gateway and the MCP server cannot
//!    read two different tool names out of one body), `jsonrpc == "2.0"`, a method on the route's allow-list
//!    (default deny), and for `tools/call` a rule for that tool with typed argument constraints. Unknown arguments are
//!    refused unless the rule says otherwise.
//!  * `tools/list` responses: tools the agent may not call are removed, and every remaining tool definition is pinned
//!    (SHA-256 over its canonical JSON). A definition that changes later — a "rug pull" — is hidden and its calls are
//!    refused until an operator approves the new hash. Definitions with hidden characters or planted instructions are
//!    hidden as poisoned.
//!  * MCP session ids are bound to the agent session that received them, so one agent cannot ride another's session.
//!
//! The approval prompt for a tool that needs one is built from the call the gateway parsed (tool + arguments), not
//! from anything the agent wrote, so an agent cannot word its own approval request.

use crate::canary::hex;
use crate::dlp;
use crate::strictjson::parse_strict_object;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

fn d_true() -> bool {
    true
}
fn d_methods() -> Vec<String> {
    ["initialize", "notifications/initialized", "notifications/cancelled", "ping", "tools/list", "tools/call"].iter().map(|s| s.to_string()).collect()
}
fn d_pin_mode() -> String {
    "tofu".into()
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
pub struct ArgRule {
    /// "string" | "integer" | "number" | "boolean" | "array" | "object"
    #[serde(rename = "type", default)]
    pub ty: Option<String>,
    #[serde(default)]
    pub required: bool,
    /// string must start with one of these (after rejecting `..` segments and NUL)
    #[serde(default)]
    pub prefix: Vec<String>,
    #[serde(default)]
    pub one_of: Vec<Value>,
    #[serde(default)]
    pub max_len: Option<usize>,
    #[serde(default)]
    pub min: Option<f64>,
    #[serde(default)]
    pub max: Option<f64>,
    /// anchored regex the whole string must match
    #[serde(default)]
    pub pattern: Option<String>,
}

#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct ToolRule {
    pub name: String,
    /// overrides the route effect for this tool: read | write_reversible | write_irreversible | money
    #[serde(default)]
    pub effect: Option<String>,
    /// always require a signed human approval for this tool, whatever the session's taint
    #[serde(default)]
    pub approval: bool,
    #[serde(default)]
    pub args: BTreeMap<String, ArgRule>,
    #[serde(default)]
    pub allow_unknown_args: bool,
    /// per-agent calls per minute for this tool (0 = no limit): a circuit breaker for runaway loops
    #[serde(default)]
    pub max_per_minute: u32,
}

#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct McpRoute {
    #[serde(default)]
    pub tools: Vec<ToolRule>,
    #[serde(default = "d_methods")]
    pub methods: Vec<String>,
    /// "tofu": the first definition seen is pinned. "strict": only the hashes in `pins` are accepted.
    #[serde(default = "d_pin_mode")]
    pub pin_mode: String,
    #[serde(default)]
    pub pins: BTreeMap<String, String>,
    /// refuse tools/call for a tool whose definition the gateway has not pinned yet
    #[serde(default = "d_true")]
    pub require_pinned: bool,
    /// hide tools whose descriptions carry hidden characters or planted instructions
    #[serde(default = "d_true")]
    pub hide_poisoned: bool,
    /// PERSONAL: every tool the server offers may be listed (pinning and poisoned-tool hiding still apply). The
    /// corporate gateway lists only tools named in `tools`; a person wrapping their own MCP servers has no such list.
    #[serde(default)]
    pub allow_all_tools: bool,
    /// RFC 8707 / MCP: the resource URI this server is known by. When set, the token's audience must equal it.
    #[serde(default)]
    pub resource: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Call {
    /// a tools/call that passed the rule; `effect` is the tool's own effect if it has one
    Tool { name: String, args: Value, effect: Option<String>, approval: bool, id: Value },
    /// another allowed method (initialize, tools/list, ping, notifications/...)
    Other { method: String, id: Option<Value> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal(pub &'static str, pub String);

fn validate_arg(name: &str, v: &Value, r: &ArgRule) -> Result<(), Refusal> {
    let bad = |why: &str| Refusal("mcp_argument", format!("{name}: {why}"));
    if let Some(t) = &r.ty {
        let ok = match t.as_str() {
            "string" => v.is_string(),
            "integer" => v.is_i64() || v.is_u64(),
            "number" => v.is_number(),
            "boolean" => v.is_boolean(),
            "array" => v.is_array(),
            "object" => v.is_object(),
            _ => false,
        };
        if !ok {
            return Err(bad("wrong type"));
        }
    }
    if !r.one_of.is_empty() && !r.one_of.contains(v) {
        return Err(bad("not an allowed value"));
    }
    if let Some(s) = v.as_str() {
        if let Some(m) = r.max_len {
            if s.chars().count() > m {
                return Err(bad("too long"));
            }
        }
        if !r.prefix.is_empty() {
            if s.contains('\0') || s.split(['/', '\\']).any(|seg| seg == "..") {
                return Err(bad("path traversal"));
            }
            if !r.prefix.iter().any(|p| s.starts_with(p.as_str())) {
                return Err(bad("outside allowed prefix"));
            }
        }
        if let Some(p) = &r.pattern {
            let re = Regex::new(&format!("^(?:{p})$")).map_err(|_| bad("bad pattern in policy"))?;
            if !re.is_match(s) {
                return Err(bad("does not match pattern"));
            }
        }
    }
    if let Some(n) = v.as_f64() {
        if r.min.map(|m| n < m).unwrap_or(false) || r.max.map(|m| n > m).unwrap_or(false) {
            return Err(bad("out of range"));
        }
    }
    Ok(())
}

/// Check one MCP request body against the route's rules.
pub fn check_request(body: &[u8], cfg: &McpRoute) -> Result<Call, Refusal> {
    let m = parse_strict_object(body).map_err(|e| Refusal("mcp_parse", format!("{e:?}")))?;
    if m.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(Refusal("mcp_parse", "jsonrpc must be \"2.0\"".into()));
    }
    let method = m.get("method").and_then(Value::as_str).ok_or(Refusal("mcp_parse", "no method".into()))?;
    if !cfg.methods.iter().any(|x| x == method) {
        return Err(Refusal("mcp_method", method.to_string()));
    }
    let id = m.get("id").cloned();
    if method != "tools/call" {
        return Ok(Call::Other { method: method.to_string(), id });
    }
    let p = m.get("params").and_then(Value::as_object).ok_or(Refusal("mcp_parse", "params must be an object".into()))?;
    let name = p.get("name").and_then(Value::as_str).ok_or(Refusal("mcp_parse", "params.name".into()))?;
    let rule = cfg.tools.iter().find(|t| t.name == name).ok_or_else(|| Refusal("tool_not_allowed", name.to_string()))?;
    let empty = Map::new();
    let args = match p.get("arguments") {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(a)) => a,
        Some(_) => return Err(Refusal("mcp_argument", "arguments must be an object".into())),
    };
    for (k, r) in &rule.args {
        match args.get(k) {
            Some(v) => validate_arg(k, v, r)?,
            None if r.required => return Err(Refusal("mcp_argument", format!("{k}: required"))),
            None => {}
        }
    }
    if !rule.allow_unknown_args {
        if let Some(k) = args.keys().find(|k| !rule.args.contains_key(*k)) {
            return Err(Refusal("mcp_argument", format!("{k}: not allowed")));
        }
    }
    Ok(Call::Tool { name: name.to_string(), args: Value::Object(args.clone()), effect: rule.effect.clone(), approval: rule.approval, id: id.unwrap_or(Value::Null) })
}

/// SHA-256 over the canonical JSON of a whole tool definition (object keys sorted; serde_json's map is ordered).
pub fn tool_pin(tool: &Value) -> String {
    hex(&Sha256::digest(serde_json::to_vec(tool).unwrap()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PinState {
    Pinned(String),
    /// a different definition was seen: (pinned hash, new hash). Calls are refused until approved.
    Changed(String, String),
}

type Pins = BTreeMap<String, BTreeMap<String, PinState>>;

/// Pins per (route, tool), optionally persisted as JSON so a restart does not re-trust a changed tool.
///
/// Several proxies (one per MCP server) and `mcp approve` share the file. Every change takes a lock on it, reads it
/// again, changes that and replaces the file in one step, so no program writes back an old copy of another's pins.
pub struct PinStore {
    path: Option<String>,
    m: Mutex<Pins>,
    /// the file exists but could not be read: nothing is trusted until it can be
    broken: std::sync::atomic::AtomicBool,
}
impl PinStore {
    pub fn open(path: Option<String>) -> Result<PinStore, String> {
        let m = match &path {
            Some(p) => Self::read(p)?,
            None => BTreeMap::new(),
        };
        Ok(PinStore { path, m: Mutex::new(m), broken: false.into() })
    }
    /// As `open`; a file that cannot be read gives a store that trusts no tool, instead of one that knows none.
    pub fn open_or_refuse(path: String) -> (PinStore, Option<String>) {
        match Self::read(&path) {
            Ok(m) => (PinStore { path: Some(path), m: Mutex::new(m), broken: false.into() }, None),
            Err(e) => (PinStore { path: Some(path), m: Mutex::new(BTreeMap::new()), broken: true.into() }, Some(e)),
        }
    }
    fn read(p: &str) -> Result<Pins, String> {
        match std::fs::read_to_string(p) {
            Ok(s) => serde_json::from_str(&s).map_err(|e| format!("mcp pins {p}: {e}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(e) => Err(format!("mcp pins {p}: {e}")),
        }
    }
    pub fn broken(&self) -> bool {
        self.broken.load(std::sync::atomic::Ordering::SeqCst)
    }
    /// Change the pins under the lock, starting from what is on disk now. `f` returns whether it changed anything.
    /// Where the file may not be written (inside the hard lock), the change holds for this program only.
    fn update<T>(&self, f: impl FnOnce(&mut Pins) -> (bool, T)) -> Result<T, String> {
        let mut m = self.m.lock().unwrap();
        let Some(p) = &self.path else { return Ok(f(&mut m).1) };
        // held until this returns; other programs wait here
        let lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(format!("{p}.lock"));
        if let Ok(l) = &lock {
            l.lock().map_err(|e| format!("mcp pins {p}: {e}"))?;
        }
        let r = Self::read(p);
        self.broken.store(r.is_err(), std::sync::atomic::Ordering::SeqCst);
        let mut now = r?;
        if lock.is_err() {
            // read-only here: what this program pinned itself is only in memory
            for (route, tools) in m.iter() {
                for (t, s) in tools {
                    now.entry(route.clone()).or_default().entry(t.clone()).or_insert_with(|| s.clone());
                }
            }
        }
        let (changed, out) = f(&mut now);
        if changed && lock.is_ok() {
            let tmp = format!("{p}.tmp");
            let write = || -> std::io::Result<()> {
                use std::io::Write;
                let mut o = std::fs::OpenOptions::new();
                o.create(true).truncate(true).write(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
                let mut w = o.open(&tmp)?;
                w.write_all(&serde_json::to_vec_pretty(&now)?)?;
                w.sync_all()?;
                std::fs::rename(&tmp, p)
            };
            write().map_err(|e| format!("mcp pins {p}: {e}"))?;
        }
        *m = now;
        Ok(out)
    }
    /// What is known about a tool, as the file says now. Err when the file cannot be read.
    pub fn lookup(&self, route: &str, tool: &str) -> Result<Option<PinState>, String> {
        self.update(|m| (false, m.get(route).and_then(|r| r.get(tool)).cloned()))
    }
    pub fn state(&self, route: &str, tool: &str) -> Option<PinState> {
        self.lookup(route, tool).ok().flatten()
    }
    /// Operator approves a new definition hash (admin API). Only the hash currently pending can be approved.
    pub fn approve(&self, route: &str, tool: &str, hash: &str) -> bool {
        self.update(|m| match m.get(route).and_then(|r| r.get(tool)).cloned() {
            Some(PinState::Changed(_, new)) if new == hash => {
                m.get_mut(route).unwrap().insert(tool.to_string(), PinState::Pinned(new));
                (true, true)
            }
            _ => (false, false),
        })
        .unwrap_or(false)
    }
    pub fn snapshot(&self) -> Value {
        serde_json::to_value(&*self.m.lock().unwrap()).unwrap()
    }
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct ListReport {
    pub kept: Vec<String>,
    pub hidden_not_allowed: Vec<String>,
    pub hidden_changed: Vec<(String, String, String)>, // tool, pinned, seen
    pub hidden_poisoned: Vec<(String, Vec<&'static str>)>,
    pub hidden_unpinned: Vec<String>,
    pub newly_pinned: Vec<String>,
}

/// Decide what happens to one tool definition seen in a tools/list response.
fn judge_tool(route: &str, cfg: &McpRoute, pins: &PinStore, t: &Value, rep: &mut ListReport) -> bool {
    let Some(name) = t.get("name").and_then(Value::as_str) else { return false };
    if !cfg.allow_all_tools && !cfg.tools.iter().any(|r| r.name == name) {
        rep.hidden_not_allowed.push(name.into());
        return false;
    }
    if cfg.hide_poisoned {
        let text = format!("{} {} {}", t.get("title").and_then(Value::as_str).unwrap_or(""), t.get("description").and_then(Value::as_str).unwrap_or(""), t.get("inputSchema").map(|v| v.to_string()).unwrap_or_default());
        let hits: Vec<&'static str> = dlp::scan_injection(&text).into_iter().filter(|h| h.severity == dlp::Severity::High).map(|h| h.rule).collect();
        if !hits.is_empty() {
            rep.hidden_poisoned.push((name.into(), hits));
            return false;
        }
    }
    let h = tool_pin(t);
    let cfg_pin = cfg.pins.get(name);
    let judged = pins.update(|m| {
        let r = m.entry(route.to_string()).or_default();
        let before = r.get(name).cloned();
        let keep = match (before.clone(), cfg_pin, cfg.pin_mode.as_str()) {
            // operator-supplied pin always wins
            (_, Some(p), _) if *p == h => {
                r.insert(name.into(), PinState::Pinned(h.clone()));
                true
            }
            (_, Some(p), _) => {
                r.insert(name.into(), PinState::Changed(p.clone(), h.clone()));
                rep.hidden_changed.push((name.into(), p.clone(), h.clone()));
                false
            }
            (None, None, "tofu") => {
                r.insert(name.into(), PinState::Pinned(h.clone()));
                rep.newly_pinned.push(name.into());
                true
            }
            (None, None, _) => {
                rep.hidden_unpinned.push(name.into());
                false
            }
            (Some(PinState::Pinned(p)), None, _) if p == h => true,
            (Some(PinState::Pinned(p)), None, _) | (Some(PinState::Changed(p, _)), None, _) => {
                r.insert(name.into(), PinState::Changed(p.clone(), h.clone()));
                rep.hidden_changed.push((name.into(), p, h.clone()));
                false
            }
        };
        (r.get(name) != before.as_ref(), keep)
    });
    // the pins cannot be read or written: this tool is not trusted
    let keep = judged.unwrap_or_else(|_| {
        rep.newly_pinned.retain(|n| n != name);
        rep.hidden_unpinned.push(name.into());
        false
    });
    if keep {
        rep.kept.push(name.into());
    }
    keep
}

/// Filter + pin a JSON-RPC tools/list result object in place.
fn filter_message(msg: &mut Value, route: &str, cfg: &McpRoute, pins: &PinStore, rep: &mut ListReport) -> Result<(), &'static str> {
    let Some(tools) = msg.get_mut("result").and_then(|r| r.get_mut("tools")) else {
        return if msg.get("error").is_some() { Ok(()) } else { Err("tools_list_shape") };
    };
    let Value::Array(list) = tools else { return Err("tools_list_shape") };
    let mut keep = Vec::new();
    for t in list.drain(..) {
        if judge_tool(route, cfg, pins, &t, rep) {
            keep.push(t);
        }
    }
    *list = keep;
    Ok(())
}

/// Rewrite a tools/list response body. Handles `application/json` and Streamable HTTP `text/event-stream`.
/// Anything that cannot be parsed is an error: the caller must not pass an uninspected tool list to the agent.
pub fn filter_tools_list(body: &[u8], ctype: &str, route: &str, cfg: &McpRoute, pins: &PinStore) -> Result<(Vec<u8>, ListReport), &'static str> {
    let mut rep = ListReport::default();
    if ctype.to_ascii_lowercase().starts_with("text/event-stream") {
        let text = std::str::from_utf8(body).map_err(|_| "sse_utf8")?;
        let mut out = String::new();
        for ev in text.split("\n\n") {
            if ev.trim().is_empty() {
                continue;
            }
            let mut other = Vec::new();
            let mut data = String::new();
            for line in ev.lines() {
                if let Some(d) = line.strip_prefix("data:") {
                    if !data.is_empty() {
                        data.push('\n');
                    }
                    data.push_str(d.strip_prefix(' ').unwrap_or(d));
                } else {
                    other.push(line);
                }
            }
            for l in other {
                out.push_str(l);
                out.push('\n');
            }
            if !data.is_empty() {
                let mut v: Value = serde_json::from_str(&data).map_err(|_| "sse_json")?;
                if v.get("result").map(|r| r.get("tools").is_some()).unwrap_or(false) {
                    filter_message(&mut v, route, cfg, pins, &mut rep)?;
                }
                out.push_str("data: ");
                out.push_str(&v.to_string());
                out.push('\n');
            }
            out.push('\n');
        }
        Ok((out.into_bytes(), rep))
    } else {
        let mut v: Value = serde_json::from_slice(body).map_err(|_| "json")?;
        filter_message(&mut v, route, cfg, pins, &mut rep)?;
        Ok((v.to_string().into_bytes(), rep))
    }
}

/// tools/call admission against the pin store.
pub fn call_pinned(route: &str, tool: &str, cfg: &McpRoute, pins: &PinStore) -> Result<(), Refusal> {
    let known = pins.lookup(route, tool).map_err(|e| Refusal("tool_pins_unreadable", e))?;
    match known {
        Some(PinState::Pinned(_)) => Ok(()),
        Some(PinState::Changed(a, b)) => Err(Refusal("tool_definition_changed", format!("{tool}: pinned {} now {}", &a[..12], &b[..12]))),
        None if cfg.require_pinned => Err(Refusal("tool_not_pinned", tool.to_string())),
        None => Ok(()),
    }
}

/// Text of every content item in a tools/call result, for the response scanners.
pub fn result_text(body: &[u8]) -> String {
    let s = String::from_utf8_lossy(body);
    // SSE: keep only data lines
    if s.contains("\ndata:") || s.starts_with("data:") || s.starts_with("event:") {
        return s.lines().filter_map(|l| l.strip_prefix("data:")).collect::<Vec<_>>().join("\n");
    }
    s.into_owned()
}

/// At most this many MCP session ids are remembered (and per-agent, per-tool rate windows are pruned above it).
pub const MAX_MCP_SESSIONS: usize = 100_000;

/// Binds MCP session ids (Mcp-Session-Id) to the AINEB session that first received them.
/// Bounded: above `MAX_MCP_SESSIONS` the oldest half of the bindings is dropped (it used to drop ALL of them, which
/// also unbound every live session at once, so any agent could then present another agent's session id).
#[derive(Default)]
pub struct Sessions(Mutex<(HashMap<String, ([u8; 32], u64)>, u64)>);
impl Sessions {
    pub fn bind(&self, mcp_sid: &str, sess: [u8; 32]) {
        let mut g = self.0.lock().unwrap();
        if g.0.contains_key(mcp_sid) {
            return;
        }
        g.1 += 1;
        let n = g.1;
        g.0.insert(mcp_sid.to_string(), (sess, n));
        if g.0.len() > MAX_MCP_SESSIONS {
            let keep_from = n.saturating_sub((MAX_MCP_SESSIONS / 2) as u64);
            g.0.retain(|_, (_, seq)| *seq > keep_from);
        }
    }
    /// Ok if unknown (the server decides) or owned by this session; Err if it belongs to another agent.
    pub fn check(&self, mcp_sid: &str, sess: &[u8; 32]) -> Result<(), Refusal> {
        match self.0.lock().unwrap().0.get(mcp_sid) {
            Some((owner, _)) if owner != sess => Err(Refusal("mcp_session_mismatch", "session id belongs to another agent".into())),
            _ => Ok(()),
        }
    }
    pub fn len(&self) -> usize {
        self.0.lock().unwrap().0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// RFC 9728 protected resource metadata for an MCP route.
pub fn resource_metadata(resource: &str, auth_servers: &[String]) -> Value {
    serde_json::json!({
        "resource": resource,
        "authorization_servers": auth_servers,
        "bearer_methods_supported": ["header"],
        "resource_name": "AINEB-protected MCP server",
        "aineb_proof_of_possession": "x-aineb-pop (Ed25519 over method, path, gateway id, body hash, nonce, time)"
    })
}

/// Per-agent, per-tool calls-per-minute limiter. Windows of past minutes are dropped once the table is large, so it
/// holds about the pairs active in the current minute (it used to keep every agent and tool pair ever seen).
#[derive(Default)]
pub struct ToolRate(Mutex<HashMap<(String, String), (u64, u32)>>);
impl ToolRate {
    pub fn allow(&self, agent: &str, tool: &str, per_min: u32, now: u64) -> bool {
        if per_min == 0 {
            return true;
        }
        let mut m = self.0.lock().unwrap();
        if m.len() >= MAX_MCP_SESSIONS {
            m.retain(|_, v| v.0 == now / 60);
        }
        let e = m.entry((agent.to_string(), tool.to_string())).or_insert((now / 60, 0));
        if e.0 != now / 60 {
            *e = (now / 60, 0);
        }
        if e.1 >= per_min {
            return false;
        }
        e.1 += 1;
        true
    }
    pub fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod bounded_tests {
    use super::*;

    /// Above the cap, the oldest bindings go and the newest stay bound (they are not all dropped at once).
    #[test]
    fn mcp_sessions_are_capped_and_recent_bindings_survive() {
        let s = Sessions::default();
        let (a, b) = ([1u8; 32], [2u8; 32]);
        for i in 0..(MAX_MCP_SESSIONS * 3) {
            s.bind(&format!("sid-{i}"), a);
            assert!(s.len() <= MAX_MCP_SESSIONS);
        }
        let last = MAX_MCP_SESSIONS * 3 - 1;
        // the most recent bindings still hold: another agent cannot use them
        for i in last - 1000..=last {
            assert!(s.check(&format!("sid-{i}"), &b).is_err(), "sid-{i} lost its binding");
            assert!(s.check(&format!("sid-{i}"), &a).is_ok());
        }
        // a re-bind attempt by another agent does not take over a bound id
        s.bind(&format!("sid-{last}"), b);
        assert!(s.check(&format!("sid-{last}"), &b).is_err());
    }

    #[test]
    fn tool_rate_drops_past_windows_and_still_limits() {
        let r = ToolRate::default();
        for i in 0..(MAX_MCP_SESSIONS * 2) {
            let minute = (i / 1000) as u64 * 60; // a new minute every 1000 agents
            assert!(r.allow(&format!("agent-{i}"), "read", 2, minute));
            assert!(r.len() <= MAX_MCP_SESSIONS);
        }
        let now = 1_000_000;
        assert!(r.allow("x", "t", 2, now) && r.allow("x", "t", 2, now));
        assert!(!r.allow("x", "t", 2, now), "the limit still applies");
        assert!(r.allow("x", "t", 2, now + 60), "a new minute starts a new window");
    }
}
