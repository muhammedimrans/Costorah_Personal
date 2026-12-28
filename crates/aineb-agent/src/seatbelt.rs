//! `aineb-run` on macOS: the same box as on Linux, made with Seatbelt (`/usr/bin/sandbox-exec`) instead of namespaces.
//!
//! Seatbelt is the macOS kernel sandbox that Claude Code, Codex, Gemini CLI, Cursor and Zed use for their own agent
//! sandboxes. It needs no signing, no Apple entitlement and no admin rights. The profile is generated per run:
//!
//!   * Closed by default. The base rules (processes, sysctls, terminals, preferences) are OpenAI Codex's
//!     (`seatbelt_base.sbpl`, Apache-2.0, see `third_party/openai-codex`).
//!   * Files: reading is allowed everywhere except the credential stores
//!     (`hardlock::SECRET_HOME_PATHS`; the Keychain files too) and Costorah's state folder except what the hooks need. Writing is
//!     allowed only in the project, the temporary folders, the caches and the agents' own state folders
//!     (`~/.claude`, `~/.codex`, ...). Inside those, the agents' hook settings and MCP lists, the Costorah state
//!     folder, the service file, the aineb-agent program and the project's `.git/hooks` and `.git/config` stay
//!     read-only, whether or not they exist yet, and the folders that hold them cannot be renamed away.
//!   * Network: only to Costorah's proxy (on this computer's loopback, outside the box) and to the Costorah service.
//!     The proxy is the same code as on Linux (`hardlock::handle_proxy`): allowed hosts only, ports 80 and 443, never
//!     this computer's own addresses or the cloud metadata address. Programs may listen on localhost (a dev server,
//!     a login callback) but cannot connect to anything else on this computer. No DNS: names are resolved by the proxy.
//!   * Escapes: XPC services are refused and the Mach services are an allowlist (no LaunchServices, no launchd job
//!     submission, no Keychain daemon), so the box cannot ask the system to start a program outside it. Typing into
//!     the terminal (TIOCSTI) is refused.
//!
//! Paths go to `sandbox-exec` as `-D` parameters, never pasted into the profile, so a folder name cannot change the
//! rules. Apple calls `sandbox-exec` deprecated and its profile language unsupported for third parties; it still works
//! on current macOS and every agent vendor relies on it. Untested on a real Mac beyond the CI runner.

// the profile is built and tested on every system; only macOS runs it
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::path::{Path, PathBuf};

/// Codex's base rules (see the file's header for the licence).
pub const BASE_POLICY: &str = include_str!("seatbelt_base.sbpl");

/// `TIOCSTI` on macOS (`_IOW('t', 114, char)`): typing into the terminal that the agent was started from.
const MACOS_TIOCSTI: u32 = 0x8001_7472;

/// Agents' own state folders and files under the home folder, writable inside the box (they write sessions, history
/// and caches there). The hook settings inside them stay read-only (`PROTECTED_HOME_FILES`).
pub const AGENT_STATE_HOME_PATHS: &[&str] = &[
    ".claude",
    ".claude.json",
    ".claude.json.backup",
    ".claude.json.lock",
    ".cursor",
    ".codex",
    ".gemini",
    ".grok",
    ".config/opencode",
    ".local/share/opencode",
    ".local/state",
    ".cache",
    "Library/Caches",
    // package caches, so installs and builds work in the box
    ".npm",
    ".pnpm-store",
    "Library/pnpm",
    ".bun/install/cache",
    ".yarn/berry/cache",
    ".cargo/registry",
    ".cargo/git",
    "go/pkg/mod",
    ".gradle/caches",
    ".m2/repository",
];

/// Hook settings and MCP lists under the home folder (the same list as the Linux box, `hardlock::protected_paths`).
pub const PROTECTED_HOME_FILES: &[&str] = &[
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".cursor/hooks.json",
    ".cursor/mcp.json",
    ".config/Claude/claude_desktop_config.json",
    "Library/Application Support/Claude/claude_desktop_config.json",
    ".mcp.json",
    ".codex/hooks.json",
    ".codex/config.toml",
    ".gemini/settings.json",
    ".config/opencode/plugins/costorah.js",
    ".config/opencode/plugins/costorah-v2.js",
    ".config/opencode/opencode.json",
    ".grok/hooks",
    ".grok/config.toml",
    ".grok/disabled-hooks",
    ".grok/requirements.toml",
    ".grok/managed_config.toml",
];

/// The same in the project, plus the git files that run programs outside the box later (hooks, `core.hooksPath`,
/// `core.fsmonitor`).
pub const PROTECTED_PROJECT_FILES: &[&str] = &[".claude/settings.json", ".claude/settings.local.json", ".cursor/hooks.json", ".cursor/mcp.json", ".mcp.json", ".gemini/settings.json", ".grok/hooks", ".grok/config.toml", ".git/hooks", ".git/config"];

/// Mach services the box may look up. Codex's base rules add opendirectoryd (user names), PowerManagement and
/// cfprefsd (preferences). These are for TLS certificate checks and network settings, as in Codex's network rules,
/// minus `com.apple.SecurityServer` (the Keychain daemon: Costorah's device key is in the login Keychain).
pub const MACH_SERVICES: &[&str] = &[
    "com.apple.bsd.dirhelper",
    "com.apple.system.opendirectoryd.membership",
    "com.apple.trustd",
    "com.apple.trustd.agent",
    "com.apple.ocspd",
    "com.apple.TrustEvaluationAgent",
    "com.apple.networkd",
    "com.apple.SystemConfiguration.configd",
    "com.apple.SystemConfiguration.DNSConfiguration",
];

/// What the profile is made from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inputs {
    pub home: PathBuf,
    pub project: PathBuf,
    /// the Costorah state folder
    pub state: PathBuf,
    /// $TMPDIR (macOS: /var/folders/xx/yyyy/T)
    pub tmpdir: Option<PathBuf>,
    /// the aineb-agent program and the login service file: read-only
    pub extra_protected: Vec<PathBuf>,
    /// credential files and folders that nothing in the box may read (`hardlock::hidden_paths`)
    pub secret: Vec<PathBuf>,
    /// `--allow-write` folders
    pub extra_writable: Vec<PathBuf>,
    /// the proxy's port on 127.0.0.1 (None: no network)
    pub proxy_port: Option<u16>,
    /// the Costorah service's port on 127.0.0.1 (the hooks talk to it)
    pub service_port: Option<u16>,
}

/// A path as the kernel will see it: symlinks resolved (/tmp is /private/tmp, /var is /private/var), also for paths
/// that do not exist yet (the deepest existing parent is resolved and the rest appended).
pub fn resolve(p: &Path) -> PathBuf {
    if let Ok(c) = p.canonicalize() {
        return c;
    }
    let mut tail = vec![];
    let mut cur = p.to_path_buf();
    loop {
        match cur.file_name() {
            Some(name) => {
                tail.push(name.to_os_string());
                if !cur.pop() {
                    return p.to_path_buf();
                }
                if let Ok(c) = cur.canonicalize() {
                    let mut out = c;
                    for t in tail.iter().rev() {
                        out.push(t);
                    }
                    return out;
                }
            }
            None => return p.to_path_buf(),
        }
    }
}

struct Params {
    list: Vec<(String, PathBuf)>,
}

impl Params {
    /// Add a path parameter and return the SBPL that refers to it.
    fn add(&mut self, prefix: &str, p: &Path) -> String {
        if let Some((name, _)) = self.list.iter().find(|(n, q)| n.starts_with(prefix) && q == p) {
            return format!("(param \"{name}\")");
        }
        let name = format!("{prefix}_{}", self.list.len());
        self.list.push((name.clone(), p.to_path_buf()));
        format!("(param \"{name}\")")
    }
}

/// The profile and its `-D NAME=path` parameters.
pub fn profile(i: &Inputs) -> (String, Vec<(String, PathBuf)>) {
    let mut ps = Params { list: vec![] };
    let home = resolve(&i.home);
    let project = resolve(&i.project);
    let state = resolve(&i.state);
    let mut p = String::from("(version 1)\n");
    p.push_str(BASE_POLICY);
    p.push_str("\n; ---- Costorah aineb-run (seatbelt.rs) ----\n");

    // files: read everywhere, write in the project, temporary folders, caches and agent state
    p.push_str("(allow file-read*)\n");
    let mut writable = vec![project.clone(), PathBuf::from("/private/tmp"), PathBuf::from("/private/var/tmp")];
    if let Some(t) = &i.tmpdir {
        let t = resolve(t);
        // /var/folders/xx/yyyy/T: its parent also holds the per-user cache folder C (compilers, Swift)
        match (t.file_name().map(|n| n == "T").unwrap_or(false), t.parent()) {
            (true, Some(parent)) if parent.starts_with("/private/var/folders") => writable.push(parent.to_path_buf()),
            _ => writable.push(t.clone()),
        }
    }
    for rel in AGENT_STATE_HOME_PATHS {
        writable.push(home.join(rel));
    }
    writable.extend(i.extra_writable.iter().map(|w| resolve(w)));
    p.push_str("(allow file-write*");
    for w in &writable {
        p.push_str(&format!("\n  (subpath {})", ps.add("WRITABLE", w)));
    }
    p.push_str(")\n");
    p.push_str("(allow file-write* file-ioctl (literal \"/dev/tty\") (literal \"/dev/null\") (literal \"/dev/zero\") (regex #\"^/dev/fd/[0-9]+$\"))\n");

    // network: the proxy and the service only; listening on localhost is fine
    p.push_str("(allow system-socket (socket-domain AF_UNIX))\n");
    p.push_str("(allow system-socket (require-all (socket-domain AF_SYSTEM) (socket-protocol 2)))\n");
    p.push_str("(allow network-bind (local ip \"localhost:*\"))\n");
    p.push_str("(allow network-inbound (local ip \"localhost:*\"))\n");
    for port in [i.proxy_port, i.service_port].into_iter().flatten() {
        p.push_str(&format!("(allow network-outbound (remote ip \"localhost:{port}\"))\n"));
    }
    p.push_str("(allow mach-lookup");
    for m in MACH_SERVICES {
        p.push_str(&format!("\n  (global-name \"{m}\")"));
    }
    p.push_str(")\n");

    // later rules win: the refusals come after every allow
    p.push_str("(deny file-read*");
    for s in &i.secret {
        p.push_str(&format!("\n  (subpath {})", ps.add("SECRET", &resolve(s))));
    }
    p.push_str(&format!("\n  (subpath {})", ps.add("SECRET", &state)));
    p.push_str(")\n");
    // of Costorah's state folder only what the hooks and the MCP proxy need; later rules win
    p.push_str(&format!("(allow file-read-metadata (literal {}))\n", ps.add("STATE", &state)));
    p.push_str("(allow file-read*");
    for f in crate::hardlock::BOX_STATE_FILES {
        p.push_str(&format!("\n  (literal {})", ps.add("STATE", &state.join(f))));
    }
    for e in i.extra_protected.iter().map(|e| resolve(e)).filter(|e| e.starts_with(&state)) {
        p.push_str(&format!("\n  (literal {})", ps.add("STATE", &e)));
    }
    p.push_str(")\n");

    let mut protected: Vec<PathBuf> = PROTECTED_HOME_FILES.iter().map(|r| home.join(r)).collect();
    protected.extend(PROTECTED_PROJECT_FILES.iter().map(|r| project.join(r)));
    protected.extend(i.extra_protected.iter().map(|e| resolve(e)));
    p.push_str("(deny file-write*");
    p.push_str(&format!("\n  (subpath {})", ps.add("PROTECTED", &state)));
    for f in &protected {
        p.push_str(&format!("\n  (subpath {})", ps.add("PROTECTED", f)));
    }
    p.push_str(")\n");

    // a folder that holds a protected file cannot be renamed or removed (that would take the file with it and let
    // the box put its own in place); Codex does the same for its protected folders
    let mut ancestors: Vec<PathBuf> = vec![];
    for f in protected.iter().chain(std::iter::once(&state)) {
        let mut a = f.parent();
        while let Some(d) = a {
            if d.parent().is_none() {
                break;
            }
            ancestors.push(d.to_path_buf());
            a = d.parent();
        }
    }
    ancestors.sort();
    ancestors.dedup();
    p.push_str("(deny file-write-unlink (require-all (vnode-type DIRECTORY) (require-any");
    for d in &ancestors {
        p.push_str(&format!("\n  (literal {})", ps.add("KEEP", d)));
    }
    p.push_str(")))\n");

    p.push_str("(deny mach-lookup (xpc-service-name-prefix \"\"))\n");
    // fcntls that change a file through a read-only descriptor (F_MAKECOMPRESSED, F_TRANSFEREXTENTS), as in Codex
    p.push_str("(deny system-fcntl (fcntl-command 80 110))\n");
    p.push_str(&format!("(deny file-ioctl (ioctl-command {MACOS_TIOCSTI}))\n"));
    (p, ps.list)
}

/// The arguments for `/usr/bin/sandbox-exec`.
pub fn sandbox_exec_args(profile: &str, params: &[(String, PathBuf)], cmd: &[String]) -> Vec<std::ffi::OsString> {
    let mut a: Vec<std::ffi::OsString> = vec!["-p".into(), profile.into()];
    for (k, v) in params {
        let mut s = std::ffi::OsString::from(format!("-D{k}="));
        s.push(v.as_os_str());
        a.push(s);
    }
    a.push("--".into());
    a.extend(cmd.iter().map(Into::into));
    a
}

#[cfg(target_os = "macos")]
pub use mac::{check, run};

#[cfg(target_os = "macos")]
mod mac {
    use super::*;
    use crate::hardlock::{audit, handle_proxy, Options, Rules};
    use std::net::{SocketAddr, TcpListener};
    use std::os::unix::process::ExitStatusExt;
    use std::process::Command;
    use std::sync::Arc;

    const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

    fn inputs(o: &Options, proxy_port: Option<u16>, service_port: Option<u16>) -> Inputs {
        let mut extra_protected = vec![crate::install::service_path()];
        if let Ok(e) = std::env::current_exe() {
            extra_protected.push(e);
        }
        Inputs {
            home: crate::state::home(),
            project: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            state: crate::state::state_dir(),
            tmpdir: std::env::var_os("TMPDIR").filter(|t| !t.is_empty()).map(PathBuf::from),
            extra_protected,
            secret: crate::hardlock::hidden_paths(&crate::state::home(), &o.show),
            extra_writable: o.allow_write.iter().map(PathBuf::from).collect(),
            proxy_port,
            service_port,
        }
    }

    /// Find the command on PATH, so a missing one is reported the same way as on Linux (exit 127).
    fn find(cmd: &str) -> Option<PathBuf> {
        if cmd.contains('/') {
            return Path::new(cmd).exists().then(|| PathBuf::from(cmd));
        }
        std::env::split_paths(&std::env::var_os("PATH")?).map(|d| d.join(cmd)).find(|p| p.is_file())
    }

    /// Whether this Mac can run the box: sandbox-exec is there and accepts the generated profile.
    pub fn check() -> Result<String, String> {
        if !Path::new(SANDBOX_EXEC).exists() {
            return Err(format!("{SANDBOX_EXEC} is missing"));
        }
        let o = Options { network: true, cmd: vec!["/usr/bin/true".into()], ..Options::default() };
        let (prof, params) = profile(&inputs(&o, Some(1), Some(2)));
        let out = Command::new(SANDBOX_EXEC).args(sandbox_exec_args(&prof, &params, &o.cmd)).output().map_err(|e| format!("{SANDBOX_EXEC}: {e}"))?;
        if out.status.success() {
            Ok("Seatbelt (sandbox-exec) accepts Costorah's profile".into())
        } else {
            Err(format!("sandbox-exec refused the profile: {}", String::from_utf8_lossy(&out.stderr).trim()))
        }
    }

    pub fn run(o: Options) -> i32 {
        let dir = crate::state::state_dir();
        let cfg = crate::state::Config::load(&dir);
        if let Err(e) = crate::state::ensure_box_token(&dir) {
            eprintln!("aineb-run: warning: {e}; the hooks inside the box cannot reach the Costorah service (is it set up? `aineb-agent setup`)");
        }
        let Some(exe) = find(&o.cmd[0]) else {
            eprintln!("aineb-run: {}: command not found", o.cmd[0]);
            return 127;
        };
        let rules = Arc::new(Rules { egress: crate::egress::load(&dir), extra: o.allow_hosts.clone(), private: o.private_hosts.clone() });
        let service_port = cfg.listen.parse::<SocketAddr>().ok().filter(|a| a.ip().is_loopback()).map(|a| a.port());
        let proxy = if o.network {
            match TcpListener::bind(("127.0.0.1", 0)) {
                Ok(l) => Some(l),
                Err(e) => {
                    eprintln!("aineb-run: could not start the proxy: {e}");
                    return 125;
                }
            }
        } else {
            None
        };
        let proxy_port = proxy.as_ref().and_then(|l| l.local_addr().ok()).map(|a| a.port());
        if let Some(l) = proxy {
            let listen = cfg.listen.clone();
            std::thread::spawn(move || {
                for c in l.incoming().flatten() {
                    let (rules, listen) = (rules.clone(), listen.clone());
                    std::thread::spawn(move || {
                        handle_proxy(c, &rules, &|d, detail| {
                            eprintln!("aineb-run: {detail}");
                            audit(&listen, d, detail);
                        })
                    });
                }
            });
        }
        let (prof, params) = profile(&inputs(&o, proxy_port, service_port));
        let mut cmd_line = o.cmd.clone();
        cmd_line[0] = exe.to_string_lossy().into_owned();
        let mut c = Command::new(SANDBOX_EXEC);
        c.args(sandbox_exec_args(&prof, &params, &cmd_line));
        let (keep, left_out) = crate::hardlock::box_env(&o.pass_env);
        crate::hardlock::say_env(&left_out);
        c.env_clear();
        c.envs(keep);
        c.env("COSTORAH_SANDBOX", "1");
        if let Some(port) = proxy_port {
            for (k, v) in crate::hardlock::proxy_env(&format!("http://127.0.0.1:{port}")) {
                c.env(k, v);
            }
        }
        // Ctrl-C goes to the command (same terminal process group); this process waits for it to finish
        unsafe {
            libc::signal(libc::SIGINT, libc::SIG_IGN);
            libc::signal(libc::SIGQUIT, libc::SIG_IGN);
        }
        let st = match c.status() {
            Ok(s) => s,
            Err(e) => {
                eprintln!("aineb-run: {SANDBOX_EXEC}: {e}");
                return 125;
            }
        };
        match (st.code(), st.signal()) {
            (Some(code), _) => code,
            (None, Some(sig)) => 128 + sig,
            _ => 125,
        }
    }
}

// The profile is macOS-only and its paths use /, so these tests run on Unix only.
#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn inputs() -> Inputs {
        Inputs {
            secret: crate::hardlock::SECRET_HOME_PATHS.iter().map(|r| PathBuf::from("/Users/k").join(r)).collect(),
            home: "/Users/k".into(),
            project: "/Users/k/src/app".into(),
            state: "/Users/k/Library/Application Support/Costorah".into(),
            tmpdir: Some("/private/var/folders/ab/xyz/T".into()),
            extra_protected: vec!["/usr/local/bin/aineb-agent".into()],
            extra_writable: vec![],
            proxy_port: Some(51234),
            service_port: Some(7460),
        }
    }

    fn param<'a>(ps: &'a [(String, PathBuf)], p: &str) -> Vec<&'a str> {
        ps.iter().filter(|(_, v)| v == Path::new(p)).map(|(k, _)| k.as_str()).collect()
    }

    #[test]
    fn the_profile_is_closed_by_default_and_refusals_come_last() {
        let (prof, _) = profile(&inputs());
        assert!(prof.starts_with("(version 1)\n"));
        assert!(prof.contains("(deny default)"));
        assert_eq!(prof.matches("(version 1)\n").count(), 1);
        let allow_read = prof.find("(allow file-read*)").unwrap();
        let deny_read = prof.find("(deny file-read*").unwrap();
        let allow_write = prof.find("(allow file-write*\n").unwrap();
        let deny_write = prof.find("(deny file-write*\n").unwrap();
        assert!(allow_read < deny_read && allow_write < deny_write, "SBPL: the last matching rule wins");
        // balanced parentheses outside strings and comments
        let mut depth = 0i32;
        for line in prof.lines() {
            let line = line.split(';').next().unwrap();
            let mut in_str = false;
            for ch in line.chars() {
                match ch {
                    '"' => in_str = !in_str,
                    '(' if !in_str => depth += 1,
                    ')' if !in_str => depth -= 1,
                    _ => {}
                }
                assert!(depth >= 0);
            }
        }
        assert_eq!(depth, 0);
    }

    #[test]
    fn network_goes_only_to_the_proxy_and_the_service() {
        let (prof, _) = profile(&inputs());
        let outbound: Vec<&str> = prof.lines().filter(|l| l.contains("network-outbound")).collect();
        assert_eq!(outbound, vec!["(allow network-outbound (remote ip \"localhost:51234\"))", "(allow network-outbound (remote ip \"localhost:7460\"))"]);
        assert!(!prof.contains("(allow network*)") && !prof.contains("(allow network-outbound)\n"));
        assert!(!prof.contains("remote unix-socket"), "no Unix sockets outside the box (mDNSResponder, Docker, ssh-agent)");
        let (none, _) = profile(&Inputs { proxy_port: None, ..inputs() });
        assert!(none.lines().filter(|l| l.contains("network-outbound")).count() == 1, "--no-network: the service only");
    }

    #[test]
    fn secrets_are_unreadable_and_settings_read_only() {
        let (prof, ps) = profile(&inputs());
        for secret in ["/Users/k/.ssh", "/Users/k/.aws", "/Users/k/.gnupg", "/Users/k/Library/Keychains", "/Users/k/Library/Application Support/Costorah"] {
            let names = param(&ps, secret);
            assert!(names.iter().any(|n| n.starts_with("SECRET")), "{secret}");
        }
        for ro in ["/Users/k/.claude/settings.json", "/Users/k/src/app/.cursor/hooks.json", "/Users/k/src/app/.git/hooks", "/Users/k/Library/Application Support/Costorah", "/usr/local/bin/aineb-agent"] {
            assert!(param(&ps, ro).iter().any(|n| n.starts_with("PROTECTED")), "{ro}");
        }
        // of the state folder only what the hooks need, by name
        let shown: Vec<_> = ps.iter().filter(|(n, _)| n.starts_with("STATE")).map(|(_, p)| p.strip_prefix("/Users/k/Library/Application Support/Costorah").unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(shown[1..], *crate::hardlock::BOX_STATE_FILES);
        // the folders holding them cannot be renamed away
        for keep in ["/Users/k/.claude", "/Users/k/src/app/.git", "/Users/k/src/app"] {
            assert!(param(&ps, keep).iter().any(|n| n.starts_with("KEEP")), "{keep}");
        }
        // writable: the project, temporary folders, agent state; not the home folder itself or shell startup files
        for w in ["/Users/k/src/app", "/private/var/folders/ab/xyz", "/Users/k/.claude", "/Users/k/Library/Caches"] {
            assert!(param(&ps, w).iter().any(|n| n.starts_with("WRITABLE")), "{w}");
        }
        for not_w in ["/Users/k", "/Users/k/.zshrc", "/Users/k/Library/LaunchAgents"] {
            assert!(!param(&ps, not_w).iter().any(|n| n.starts_with("WRITABLE")), "{not_w}");
        }
        assert!(prof.contains("(deny mach-lookup (xpc-service-name-prefix \"\"))"));
        assert!(!prof.contains("com.apple.SecurityServer"), "no Keychain daemon: the device key is in the Keychain");
        assert!(!prof.contains("launchservices") && !prof.contains("com.apple.lsd"));
    }

    #[test]
    fn paths_are_parameters_not_profile_text() {
        let evil = Inputs { project: "/tmp/x\") (allow default) (\"".into(), ..inputs() };
        let (prof, ps) = profile(&evil);
        assert!(!prof.contains("(allow default)"));
        assert!(ps.iter().any(|(_, v)| v.to_string_lossy().contains("(allow default)")));
        let args = sandbox_exec_args(&prof, &ps, &["claude".into(), "--resume".into()]);
        assert_eq!(args[0], "-p");
        assert!(args.iter().any(|a| a.to_string_lossy().starts_with("-DWRITABLE_")));
        let dd = args.iter().position(|a| a == "--").unwrap();
        assert_eq!(&args[dd + 1..], &["claude", "--resume"]);
    }

    #[test]
    fn resolve_follows_links_for_paths_that_do_not_exist_yet() {
        let t = tempfile::tempdir().unwrap();
        let real = t.path().join("real");
        std::fs::create_dir_all(&real).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&real, t.path().join("link")).unwrap();
            let r = resolve(&t.path().join("link/not/yet.json"));
            assert_eq!(r, real.canonicalize().unwrap().join("not/yet.json"));
        }
        assert_eq!(resolve(&real), real.canonicalize().unwrap());
    }
}
