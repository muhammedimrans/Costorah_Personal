//! Where the agent keeps its state, and the keys in it. Everything stays on this computer.
//!
//!   macOS: ~/Library/Application Support/Costorah
//!   Linux: $XDG_DATA_HOME/costorah, else ~/.local/share/costorah
//!   Windows: %LOCALAPPDATA%\Costorah
//!   override: COSTORAH_HOME (the hooks and the MCP proxy ignore it, see `for_agents`)
//!
//! Directory mode 0700, files 0600 (Windows: an access list on the folder that lets only its owner and SYSTEM in,
//! inherited by the files). Files:
//!   device.key       Ed25519 seed, when not in the Keychain / Secret Service (see keystore.rs); signs audit
//!                    checkpoints and enrolls this device with the cloud account
//!   phone-key.json   what is sent to the phone is encrypted with this key; the browsers it was handed to (phonekey.rs)
//!   secrets.json     HMAC key for audit details, canary and honeypot keys, the local API token
//!   token            the local API token, for the hooks and the `aineb-agent` commands (unreadable inside aineb-run)
//!   box-token        a one-way derivative of the token for code inside `aineb-run` (see `box_token`)
//!   audit.jsonl      the audit chain, one record per line, with its plain-language detail
//!   checkpoints.jsonl signed checkpoints over the chain
//!   audit-head.json  how long the chain is and its last hash, under a key: shows a log that was cut or replaced
//!   setaside-*       a log that did not match its head, or its broken last line, kept for the person
//!   lastgood/        the last good copy of the rules, settings and saved conversations, used when one is damaged
//!   unrecorded/      notes of the hooks about what an agent saw while the service was down (see unrecorded.rs)
//!   secret-files.json files that an agent filled from a file with credentials
//!   history.json     links between conversations, agents and files (see history.rs)
//!   killswitch       present = every tool call is refused
//!   config.json      optional settings (see `Config`)
//!   cloud.json, cloud-policy.json, cloud-rules.json, cloud-limits.json
//!                    Costorah Cloud enrolment and the signed rules set on the web (see cloud.rs)

use ed25519_dalek::SigningKey;
use rand::{RngCore, TryRngCore};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const DEFAULT_LISTEN: &str = "127.0.0.1:7460";

pub fn home() -> PathBuf {
    if let Some(h) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        return PathBuf::from(h);
    }
    // Windows has USERPROFILE (HOME is set only by Git Bash and some shells)
    std::env::var_os("USERPROFILE").filter(|h| !h.is_empty()).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."))
}

/// The bytes without a leading byte-order mark, which PowerShell and some Windows programs put before JSON.
pub fn without_bom(b: &[u8]) -> &[u8] {
    b.strip_prefix(b"\xef\xbb\xbf").unwrap_or(b)
}

/// Windows: `canonicalize` gives `\\?\C:\...` (a verbatim path), which hook settings, the logon task and people
/// should see as `C:\...`. Elsewhere the path is returned as it is.
pub fn plain_path(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        if rest.as_bytes().get(1) == Some(&b':') {
            return PathBuf::from(rest);
        }
    }
    p
}

static FIXED: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Called first by the programs an AI agent starts (the hooks, the MCP proxy). A project's own settings can set
/// environment variables for them, so where Costorah keeps its state must come from no variable at all, neither
/// `COSTORAH_HOME` and `XDG_DATA_HOME` nor `HOME` and `LOCALAPPDATA`: with any of them a repository could name a folder
/// of its own, with the address of a false Costorah that allows everything. It is the folder the installer wrote into
/// the command (`--state DIR`), or the usual one of the account this program runs as.
pub fn for_agents(dir: Option<&str>) {
    let _ = FIXED.set(dir.map(PathBuf::from).unwrap_or_else(account_dir));
}

/// The usual folder as the operating system's account database has it, whatever the environment says.
fn account_dir() -> PathBuf {
    match account_base() {
        Some(b) if cfg!(windows) => b.join("Costorah"),
        Some(b) if cfg!(target_os = "macos") => b.join("Library/Application Support/Costorah"),
        Some(b) => b.join(".local/share/costorah"),
        // no entry for this account (some containers): the environment is all there is
        None => outside_container(usual_dir().parent().unwrap_or(Path::new("."))).join(if cfg!(windows) || cfg!(target_os = "macos") { "Costorah" } else { "costorah" }),
    }
}

/// Unix: the account's home folder. Windows: its AppData\Local.
fn account_base() -> Option<PathBuf> {
    #[cfg(windows)]
    return crate::winsec::local_app_data();
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let mut buf = vec![0u8; 16 * 1024];
        let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::passwd = std::ptr::null_mut();
        let r = unsafe { libc::getpwuid_r(libc::geteuid(), &mut pw, buf.as_mut_ptr().cast(), buf.len(), &mut found) };
        if r != 0 || found.is_null() || pw.pw_dir.is_null() {
            return None;
        }
        let dir = unsafe { std::ffi::CStr::from_ptr(pw.pw_dir) }.to_bytes();
        (dir.len() > 1 && dir[0] == b'/').then(|| PathBuf::from(std::ffi::OsStr::from_bytes(dir)))
    }
}

/// In the Windows hard lock the system names the container's own folder, `...\AppData\Local\Packages\NAME\AC`;
/// Costorah's is the one next to `Packages`.
fn outside_container(p: &Path) -> PathBuf {
    let is = |x: &Path, n: &str| x.file_name().is_some_and(|f| f.eq_ignore_ascii_case(n));
    match (p.parent(), p.parent().and_then(Path::parent)) {
        (Some(_), Some(packages)) if is(p, "AC") && is(packages, "Packages") => packages.parent().unwrap_or(p).to_path_buf(),
        _ => p.to_path_buf(),
    }
}

pub fn state_dir() -> PathBuf {
    if let Some(d) = FIXED.get() {
        return d.clone();
    }
    if let Some(d) = std::env::var_os("COSTORAH_HOME") {
        return PathBuf::from(d);
    }
    match std::env::var_os("XDG_DATA_HOME") {
        Some(x) if !x.is_empty() && !cfg!(target_os = "macos") && !cfg!(windows) => PathBuf::from(x).join("costorah"),
        _ => usual_dir(),
    }
}

/// The state folder when it is not the one the hooks find by themselves, for the commands the installer writes.
pub fn moved() -> Option<String> {
    let d = state_dir();
    (d != account_dir()).then(|| plain_path(std::path::absolute(&d).unwrap_or(d)).to_string_lossy().into_owned())
}

fn usual_dir() -> PathBuf {
    if cfg!(target_os = "macos") {
        return home().join("Library/Application Support/Costorah");
    }
    if cfg!(windows) {
        return std::env::var_os("LOCALAPPDATA").filter(|d| !d.is_empty()).map(PathBuf::from).unwrap_or_else(|| home().join("AppData").join("Local")).join("Costorah");
    }
    home().join(".local/share/costorah")
}

#[cfg(unix)]
fn set_mode(p: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(p, fs::Permissions::from_mode(mode))
}

/// Windows: give the folder an access list that lets only its owner and SYSTEM in, not inherited from above, so
/// other accounts on the PC (and administrators, unless they take ownership) cannot read the keys and the token.
/// New files inside inherit it. `mode` is the Unix mode; on Windows only "private" (no group/other bits) matters.
#[cfg(windows)]
fn set_mode(p: &Path, mode: u32) -> std::io::Result<()> {
    if mode & 0o077 != 0 {
        return Ok(());
    }
    crate::winsec::owner_only(p)
}

pub fn ensure_dir(d: &Path) -> std::io::Result<()> {
    fs::create_dir_all(d)?;
    set_mode(d, 0o700)
}

/// A private file that may be lost: written each minute, so without waiting for the disk.
pub fn write_quick(p: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(p)?.write_all(data)
}

/// Write a private file atomically (temp file + rename), mode 0600 from the start (Windows: the folder's
/// owner-only access list).
pub fn write_private(p: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = p.with_extension("tmp");
    let mut o = fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    fs::rename(&tmp, p)
}

/// Give memory that is free again back to the system; each system's memory manager keeps a good part of it otherwise.
pub fn give_back_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: malloc_trim only releases free memory and may be called at any time
    unsafe {
        libc::malloc_trim(0);
    }
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn malloc_zone_pressure_relief(zone: *mut std::ffi::c_void, goal: usize) -> usize;
        }
        // SAFETY: a null zone means all zones, a goal of 0 as much as possible; only free memory is released
        unsafe {
            malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
        }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Memory::{HeapOptimizeResources, HeapSetInformation};
        // HEAP_OPTIMIZE_RESOURCES_INFORMATION: version 1, no flags
        let how = [1u32, 0];
        // SAFETY: a null heap means all heaps; `how` lives through the call, and only free memory is released
        unsafe {
            HeapSetInformation(std::ptr::null_mut(), HeapOptimizeResources, how.as_ptr().cast(), size_of_val(&how));
        }
    }
}

/// A settings file as it stands, with the last good copy (`lastgood/`) behind it.
pub enum Kept {
    Missing,
    Good(String),
    /// the file is damaged; this is the last good copy, and what is wrong with the file
    Old(String, String),
    /// damaged, and there is no good copy
    Lost(String),
}

/// Read a settings file. `ok` says whether the text is whole. A good one is copied to `lastgood/`, which takes over
/// when the file is later damaged or cannot be read: a broken file must never quietly mean "no rules".
pub fn read_kept(p: &Path, ok: impl Fn(&str) -> Result<(), String>) -> Kept {
    let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let copy = p.with_file_name("lastgood").join(&name);
    let why = match fs::read_to_string(p) {
        Ok(t) => match ok(&t) {
            Ok(()) => {
                if fs::read_to_string(&copy).ok().as_deref() != Some(t.as_str()) {
                    // best effort: the hook inside the hard lock cannot write here, the service can
                    let _ = keep(&copy, &t);
                }
                return Kept::Good(t);
            }
            Err(e) => e,
        },
        // removed on purpose (`aineb-agent logout`, by hand)
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let _ = fs::remove_file(&copy);
            return Kept::Missing;
        }
        Err(e) => e.to_string(),
    };
    let why = if why.contains(&name) { why } else { format!("{name}: {why}") };
    match fs::read_to_string(&copy).ok().filter(|t| ok(t).is_ok()) {
        Some(t) => Kept::Old(t, why),
        None => Kept::Lost(why),
    }
}

/// Write the last good copy of a file.
pub fn keep(copy: &Path, text: &str) -> std::io::Result<()> {
    if let Some(d) = copy.parent() {
        ensure_dir(d)?;
    }
    write_private(copy, text.as_bytes())
}

fn hex(b: &[u8]) -> String {
    aineb_core::canary::hex(b)
}
pub fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut o = [0u8; 32];
    for i in 0..32 {
        o[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(o)
}
fn rand32() -> [u8; 32] {
    let mut b = [0u8; 32];
    rand::rngs::OsRng.unwrap_err().fill_bytes(&mut b);
    b
}

#[derive(Serialize, Deserialize)]
struct SecretsFile {
    mac_key: String,
    canary_key: String,
    honey_key: String,
    token: String,
    /// the activity log has a head file (`audit-head.json`): from then on a missing one is an error
    #[serde(default)]
    log_head: bool,
}

fn read_secrets(dir: &Path) -> Option<SecretsFile> {
    fs::read(dir.join("secrets.json")).ok().and_then(|b| serde_json::from_slice(&b).ok())
}

/// Must the activity log in this folder have its head file?
pub fn log_head_expected(dir: &Path) -> bool {
    read_secrets(dir).map(|s| s.log_head).unwrap_or(false)
}

/// Remember that the log has its head file now.
pub fn expect_log_head(dir: &Path) -> std::io::Result<()> {
    match read_secrets(dir) {
        Some(mut s) if !s.log_head => {
            s.log_head = true;
            write_private(&dir.join("secrets.json"), &serde_json::to_vec_pretty(&s).unwrap())
        }
        _ => Ok(()),
    }
}

pub struct Keys {
    pub device: SigningKey,
    pub mac_key: [u8; 32],
    pub canary_key: [u8; 32],
    pub honey_key: [u8; 32],
    /// shared with the hook through `token` (0600): only the person's own processes can read it
    pub token: String,
}

impl Keys {
    pub fn load_or_create(dir: &Path) -> Result<Keys, String> {
        ensure_dir(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        let (seed, _) = crate::keystore::load_or_create(dir)?;
        let device = SigningKey::from_bytes(&seed);
        let sp = dir.join("secrets.json");
        let sec: SecretsFile = match fs::read(&sp) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", sp.display()))?,
            // only a missing file is made anew: new keys would no longer fit the log, and other programs have the token
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(format!("{}: {e}", sp.display())),
            Err(_) => {
                let s = SecretsFile { mac_key: hex(&rand32()), canary_key: hex(&rand32()), honey_key: hex(&rand32()), token: hex(&rand32()), log_head: false };
                write_private(&sp, &serde_json::to_vec_pretty(&s).unwrap()).map_err(|e| e.to_string())?;
                write_private(&dir.join("token"), s.token.as_bytes()).map_err(|e| e.to_string())?;
                s
            }
        };
        let k = |s: &str| unhex32(s).ok_or_else(|| format!("{}: bad key", sp.display()));
        let _ = ensure_box_token(dir);
        Ok(Keys { device, mac_key: k(&sec.mac_key)?, canary_key: k(&sec.canary_key)?, honey_key: k(&sec.honey_key)?, token: sec.token })
    }
}

/// The API token handed to code inside the hard lock (`aineb-run`). Derived one-way from the full token, so the box
/// cannot work the full token out from it. The service accepts it only for what the hooks and the MCP proxy need
/// (tool-call checks, log events, status): code in the box cannot answer its own approvals, add an allow rule or turn
/// the kill switch off, even though it can reach the service.
pub fn box_token(token: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"costorah box token v1\0");
    h.update(token.as_bytes());
    hex(&h.finalize())
}

/// Write `box-token` next to `token` (when it is missing or stale). Called by the service at start and by aineb-run
/// before it closes the box, both outside the box.
pub fn ensure_box_token(dir: &Path) -> Result<String, String> {
    let tok = fs::read_to_string(dir.join("token")).map_err(|e| format!("{}: {e}", dir.join("token").display()))?;
    let want = box_token(tok.trim());
    let p = dir.join("box-token");
    if fs::read_to_string(&p).ok().as_deref().map(str::trim) != Some(want.as_str()) {
        write_private(&p, want.as_bytes()).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    Ok(want)
}

/// What the hook does when the agent cannot be reached.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum FailMode {
    /// ask the person through the agent's own permission prompt (default: never allow silently)
    #[default]
    Ask,
    /// refuse every tool call until the agent is back
    Deny,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default)]
pub struct Config {
    pub listen: String,
    pub fail_mode: FailMode,
    /// false (default): a call Costorah has no objection to is left to the agent's own permission prompts.
    /// true: Costorah answers "allow", which skips the agent's prompt for that call.
    pub auto_allow: bool,
    /// treat output of every MCP tool as untrusted (may carry prompt injection). Default true.
    pub mcp_untrusted: bool,
    /// show agents the names of keys and passwords, not their values, where the agent allows it (Claude Code). Default true.
    pub hide_keys: bool,
    /// what an agent read follows it into other conversations, agents and files (history.rs): "watch" (default: only
    /// write to the log what would have been asked because of it), "on" (ask) or "off"
    pub history: crate::history::Mode,
    /// what the MCP proxy does with a call that needs the person's OK: "auto" (default: pass it on to Claude Code
    /// and Cursor, whose own hooks ask; refuse it for other agents), "pass" (always pass it on) or "deny"
    pub mcp_ask: String,
    /// how often the service syncs with Costorah Cloud once `aineb-agent login` has run (seconds, minimum 10)
    pub cloud_sync_secs: u64,
    /// once connected and a passkey can approve: ask the phone before falling back to the agent's own prompt
    pub phone_approvals: bool,
    /// may the phone also approve payments and steps that cannot be undone? The page on your phone comes from the
    /// server, so with `false` those are answered on this computer only
    pub phone_risky_calls: bool,
    /// may the phone list the names of deleted files and put them back? The names go to your account for that
    pub phone_undo: bool,
    /// how long a call that needs your OK waits for your phone and the local dashboard, whichever answers first,
    /// before the agent's own prompt asks (seconds, 5 to 120; the hook is given this plus a margin)
    pub phone_wait_secs: u64,
    /// with no phone set up: how long a question waits on the local dashboard while it is open in a browser
    /// (seconds, up to 120; 0 turns it off). With no dashboard open the agent's own prompt asks at once.
    pub dashboard_wait_secs: u64,
    /// show a message on this computer when a question waits (alert.rs)
    pub desktop_alerts: bool,
    /// look for a signed update once a day and say so on the dashboard (needs a build with a release key)
    pub update_check: bool,
    /// also install it and restart (off by default; never for a Homebrew or .deb install)
    pub auto_update: bool,
    /// where to look (default: the latest GitHub release)
    pub update_url: String,
    /// undo: keep copies of a project's files before each command, up to this many MB for all of them (0 turns it off)
    pub undo_mb: u64,
}

impl Default for Config {
    fn default() -> Self {
        Config { listen: DEFAULT_LISTEN.into(), fail_mode: FailMode::Ask, auto_allow: false, mcp_untrusted: true, hide_keys: true, history: Default::default(), mcp_ask: "auto".into(), cloud_sync_secs: 60, phone_approvals: true, phone_risky_calls: true, phone_undo: true, phone_wait_secs: 60, dashboard_wait_secs: 60, desktop_alerts: true, update_check: true, auto_update: false, update_url: crate::update::DEFAULT_URL.into(), undo_mb: 500 }
    }
}

impl Config {
    pub fn load(dir: &Path) -> Config {
        Config::load_noted(dir).0
    }

    /// The settings, and what is wrong with the file. A damaged one is replaced by its last good copy; without one,
    /// the defaults apply and tool calls are refused while the service is down.
    pub fn load_noted(dir: &Path) -> (Config, Option<String>) {
        let parse = |t: &str| serde_json::from_str::<Config>(t).map_err(|e| e.to_string());
        #[cfg_attr(not(windows), allow(unused_mut))]
        let (mut c, problem) = match read_kept(&dir.join("config.json"), |t| parse(t).map(|_| ())) {
            Kept::Missing => (Config::default(), None),
            Kept::Good(t) => (parse(&t).unwrap_or_default(), None),
            Kept::Old(t, e) => (parse(&t).unwrap_or_default(), Some(format!("your settings file is damaged, so its last good copy is used ({e})"))),
            Kept::Lost(e) => (Config { fail_mode: FailMode::Deny, ..Config::default() }, Some(format!("your settings file is damaged and there is no good copy, so the standard settings are used ({e})"))),
        };
        // inside the Windows hard lock the box reaches the service only through its proxy (aineb-run sets this).
        // A project's settings can set these variables too, so Windows itself has to say that this is a container
        #[cfg(windows)]
        if crate::winsec::in_container() {
            if let Some(a) = std::env::var("COSTORAH_SERVICE_ADDR").ok().filter(|a| a.parse::<std::net::SocketAddr>().map(|s| s.ip().is_loopback()).unwrap_or(false)) {
                c.listen = a;
            }
        }
        (c, problem)
    }
}

/// Change one setting in config.json and leave the others as they stand.
pub fn set_config(dir: &Path, key: &str, value: serde_json::Value) -> Result<(), String> {
    set_configs(dir, [(key.to_string(), value)].into_iter().collect())
}

/// The same for several at once: all of them are saved or none.
pub fn set_configs(dir: &Path, new: serde_json::Map<String, serde_json::Value>) -> Result<(), String> {
    let p = dir.join("config.json");
    let mut v = match fs::read_to_string(&p) {
        Ok(t) => serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&t).map_err(|e| format!("{}: {e}; repair it first", p.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Default::default(),
        Err(e) => return Err(format!("{}: {e}", p.display())),
    };
    v.extend(new);
    let text = serde_json::to_string_pretty(&v).unwrap() + "\n";
    serde_json::from_str::<Config>(&text).map_err(|e| e.to_string())?;
    write_private(&p, text.as_bytes()).map_err(|e| format!("{}: {e}", p.display()))
}

pub fn kill_path(dir: &Path) -> PathBuf {
    dir.join("killswitch")
}

/// Write the kill switch file. Only its presence counts, so on a full disk an empty file, which needs no space, does.
pub fn write_kill(dir: &Path, note: &str) -> std::io::Result<()> {
    let p = kill_path(dir);
    write_private(&p, format!("{note}\n").as_bytes()).or_else(|e| {
        let _ = fs::remove_file(p.with_extension("tmp"));
        write_private_empty(&p).map_err(|_| e)
    })
}

fn write_private_empty(p: &Path) -> std::io::Result<()> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(p).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_containers_folder_leads_to_the_real_one() {
        let j = |v: &[&str]| v.iter().collect::<PathBuf>();
        assert_eq!(outside_container(&j(&["u", "Local", "Packages", "sandbox.{1}", "AC"])), j(&["u", "Local"]));
        for same in [j(&["u", "Local"]), j(&["u", "Local", "Packages", "x"]), j(&["u", "Other", "x", "AC"])] {
            assert_eq!(outside_container(&same), same);
        }
    }
}
