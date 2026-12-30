//! `aineb-run` on Windows: the same box as on Linux and macOS, made with Microsoft Execution Containers (MXC,
//! `mxc-sdk`, MIT): a ProcessContainer, the Windows 11 24H2+ "process security environment" (an AppContainer with
//! its own firewall rules and proxy). No admin rights, no kernel driver.
//!
//!   * Network: proxy-only egress. Direct connections are refused (`egress.default: deny`); the firewall lets the
//!     container connect only to Costorah's proxy on 127.0.0.1, the same `hardlock` proxy as on Linux and macOS
//!     (allowed hosts only, ports 80 and 443). The proxy also passes `/v1/...` calls to the Costorah service, so the
//!     hooks inside keep working (with the box token only). MXC's documented setting for a proxy that is a plain
//!     program (not a packaged app) is `ingress.default: allow` with `hostLoopback: allow`; that also lets the
//!     container accept connections from the local network while it runs.
//!   * Files: an AppContainer reads only what it is given. Read-write: the project, the temporary folder, the
//!     agents' session folders and package caches. Read-only: the programs on PATH, the agents' settings folders
//!     (so Claude Code's hook settings cannot be changed), the aineb-agent program, Costorah's config and box token.
//!     Refused: the credential folders, Windows' own credential stores, Costorah's token, secrets and device key, and
//!     the project's `.git/hooks`.
//!   * `probe()` runs first: on a PC that cannot enforce this (older Windows, or the feature off), aineb-run says so
//!     and stops instead of running the agent unconfined.
//!
//! Telemetry: mxc-sdk's Windows release builds would embed Microsoft's signed telemetry component and send four
//! "Required" events per container. `.cargo/config.toml` sets `MXC_TELEMETRY_COMPONENT_PATH` empty, which builds it
//! unrouted, and this file does not compile otherwise.
//!
//! Untested on a PC with ProcessContainer support: the CI runner (Windows Server) only exercises the refusal path.

#![cfg_attr(not(windows), allow(dead_code))]

use std::path::{Path, PathBuf};

#[cfg(windows)]
const _: () = match option_env!("MXC_TELEMETRY_COMPONENT_PATH") {
    Some(s) if s.is_empty() => (),
    _ => panic!("build with MXC_TELEMETRY_COMPONENT_PATH set and empty (see .cargo/config.toml); otherwise mxc-sdk routes Microsoft telemetry"),
};

/// Folders and files under the home folder the agents write while they work (sessions, history, caches). Their
/// settings folders themselves stay read-only (`AGENT_SETTINGS`).
pub const AGENT_WRITABLE: &[&str] = &[
    ".claude/projects",
    ".claude/todos",
    ".claude/shell-snapshots",
    ".claude/statsig",
    ".claude/ide",
    ".claude/plans",
    ".claude/session-env",
    ".claude/file-history",
    ".claude/debug",
    ".claude/logs",
    ".claude/local",
    ".claude.json",
    ".claude.json.backup",
    ".codex/sessions",
    ".codex/log",
    ".gemini/tmp",
    ".grok/sessions",
    ".grok/logs",
    ".cache",
    ".npm",
    ".cargo/registry",
    ".cargo/git",
];

/// The agents' settings folders: readable, not writable (their hook settings live there).
pub const AGENT_SETTINGS: &[&str] = &[".claude", ".codex", ".gemini", ".cursor", ".config/opencode", ".grok"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inputs {
    pub home: PathBuf,
    pub project: PathBuf,
    pub state: PathBuf,
    /// %APPDATA% and %LOCALAPPDATA%
    pub appdata: Option<PathBuf>,
    pub local_appdata: Option<PathBuf>,
    pub temp: Option<PathBuf>,
    /// the aineb-agent program's folder
    pub exe_dir: Option<PathBuf>,
    pub extra_writable: Vec<PathBuf>,
    /// credential files and folders that are refused (`hardlock::hidden_paths`)
    pub secret: Vec<PathBuf>,
}

/// The three path lists for MXC's filesystem policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub readwrite: Vec<PathBuf>,
    pub readonly: Vec<PathBuf>,
    pub denied: Vec<PathBuf>,
}

/// `base` joined with a relative path written with `/`, using this system's separator.
fn rel(base: &Path, r: &str) -> PathBuf {
    r.split('/').fold(base.to_path_buf(), |p, part| p.join(part))
}

/// Build the lists (only paths that exist, so MXC does not refuse the request over a missing one).
pub fn plan(i: &Inputs, exists: impl Fn(&Path) -> bool) -> Plan {
    let mut p = Plan::default();
    let mut rw = vec![i.project.clone()];
    rw.extend(i.temp.clone());
    rw.extend(AGENT_WRITABLE.iter().map(|r| rel(&i.home, r)));
    if let Some(l) = &i.local_appdata {
        rw.push(l.join("npm-cache"));
        rw.push(l.join("pip").join("Cache"));
    }
    if let Some(a) = &i.appdata {
        rw.push(a.join("npm-cache"));
    }
    rw.extend(i.extra_writable.iter().cloned());
    let mut ro: Vec<PathBuf> = AGENT_SETTINGS.iter().map(|r| rel(&i.home, r)).collect();
    ro.push(i.state.join("config.json"));
    ro.push(i.state.join("box-token"));
    ro.push(i.state.join("egress.json"));
    ro.extend(i.exe_dir.clone());
    if let Some(a) = &i.appdata {
        // Claude Desktop's MCP list: readable for the MCP proxy, not writable
        ro.push(a.join("Claude"));
    }
    let mut deny: Vec<PathBuf> = i.secret.clone();
    for f in ["token", "secrets.json", "device.key", "device.key.dpapi", crate::phonekey::FILE] {
        deny.push(i.state.join(f));
    }
    for base in [&i.appdata, &i.local_appdata].into_iter().flatten() {
        for r in ["Microsoft/Credentials", "Microsoft/Protect", "Microsoft/Vault"] {
            deny.push(rel(base, r));
        }
    }
    deny.push(i.project.join(".git").join("hooks"));
    let keep = |v: Vec<PathBuf>| {
        let mut out: Vec<PathBuf> = vec![];
        for x in v {
            if exists(&x) && !out.contains(&x) {
                out.push(x);
            }
        }
        out
    };
    p.readwrite = keep(rw);
    p.readonly = keep(ro);
    p.denied = keep(deny);
    p
}

/// Find a program the way cmd.exe would: a path as given, else each PATH folder with each PATHEXT ending.
pub fn find_program(cmd: &str, path: &str, pathext: &str, is_file: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    let exts: Vec<String> = pathext.split(';').filter(|e| !e.is_empty()).map(|e| e.to_ascii_lowercase()).collect();
    let has_ext = Path::new(cmd).extension().is_some();
    let try_in = |base: PathBuf| -> Option<PathBuf> {
        if has_ext && is_file(&base) {
            return Some(base);
        }
        exts.iter().map(|e| PathBuf::from(format!("{}{e}", base.display()))).find(|p| is_file(p))
    };
    if cmd.contains(['\\', '/', ':']) {
        return try_in(PathBuf::from(cmd));
    }
    path.split(';').filter(|d| !d.is_empty()).find_map(|d| try_in(Path::new(d).join(cmd)))
}

/// The command line MXC starts. A .cmd or .bat file (npm's `claude.cmd`) needs cmd.exe to run it.
pub fn command_line(program: &Path, args: &[String]) -> String {
    let mut argv = vec![program.to_string_lossy().into_owned()];
    argv.extend(args.iter().cloned());
    let line = crate::hardlock::windows_command_line(&argv);
    let ext = program.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    if ext == "cmd" || ext == "bat" {
        format!("cmd.exe /d /s /c \"{line}\"")
    } else {
        line
    }
}

#[cfg(windows)]
pub use win::{check, run};

#[cfg(windows)]
mod win {
    use super::*;
    use crate::hardlock::{audit, handle_proxy_or_service, Options, Rules};
    use mxc_sdk::v1::{self, ClipboardPolicy, configs::ProcessContainerConfig, ContainerRequest, Containment, FilesystemPolicy, NetworkAction, NetworkEgressPolicy, NetworkIngressPolicy, NetworkPolicy, NetworkRuntimeConfig, SpawnExtendedOptions, SpawnStdio, UiPolicy, WaitResult};
    use std::net::{SocketAddr, TcpListener};
    use std::sync::Arc;

    fn env_path(k: &str) -> Option<PathBuf> {
        std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from)
    }

    fn inputs(o: &Options) -> Inputs {
        Inputs {
            home: crate::state::home(),
            project: std::env::current_dir().map(crate::state::plain_path).unwrap_or_else(|_| PathBuf::from(".")),
            state: crate::state::state_dir(),
            appdata: env_path("APPDATA"),
            local_appdata: env_path("LOCALAPPDATA"),
            temp: env_path("TEMP").or_else(|| env_path("TMP")),
            exe_dir: std::env::current_exe().ok().and_then(|e| e.canonicalize().ok()).map(crate::state::plain_path).and_then(|e| e.parent().map(Path::to_path_buf)),
            extra_writable: o.allow_write.iter().map(PathBuf::from).collect(),
            secret: crate::hardlock::hidden_paths(&crate::state::home(), &o.show),
        }
    }

    fn strings(v: &[PathBuf]) -> Vec<String> {
        v.iter().map(|p| p.to_string_lossy().into_owned()).collect()
    }

    fn request(cmdline: String, i: &Inputs, proxy_port: u16, kept: Vec<(std::ffi::OsString, std::ffi::OsString)>) -> ContainerRequest {
        let p = plan(i, |p| p.exists());
        let mut readonly = strings(&p.readonly);
        // the programs on PATH and the per-user program folders, as MXC finds them
        let tools = v1::policy::filesystem::available_tools_policy(None, v1::policy::filesystem::ToolsPolicyOptions { container_type: Some(v1::policy::filesystem::ToolsPolicyContainerType::ProcessContainer) });
        let profile = v1::policy::filesystem::user_profile_policy(None);
        for x in tools.readonly_paths.into_iter().chain(profile.readonly_paths) {
            if !readonly.contains(&x) && !p.denied.iter().any(|d| Path::new(&x).starts_with(d)) {
                readonly.push(x);
            }
        }
        let proxy = format!("http://127.0.0.1:{proxy_port}");
        let mut env: Vec<(String, String)> = kept.into_iter().filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?))).filter(|(k, _)| !k.starts_with("COSTORAH_S")).collect();
        env.extend([("COSTORAH_SANDBOX".into(), "1".into()), ("COSTORAH_SERVICE_ADDR".into(), format!("127.0.0.1:{proxy_port}"))]);
        env.extend(crate::hardlock::proxy_env(&proxy).into_iter().map(|(k, v)| (k.to_string(), v)));
        let mut r = ContainerRequest::new(cmdline);
        r.working_directory = Some(i.project.to_string_lossy().into_owned());
        r.filesystem = Some(FilesystemPolicy { readwrite_paths: strings(&p.readwrite), readonly_paths: readonly, denied_paths: strings(&p.denied), clear_policy_on_exit: Some(true) });
        r.network = Some(NetworkPolicy {
            egress: Some(NetworkEgressPolicy { default: Some(NetworkAction::Deny), allow: None, deny: None }),
            // MXC's setting for a proxy that is a plain program: the firewall still lets the container reach only it
            ingress: Some(NetworkIngressPolicy { default: Some(NetworkAction::Allow), host_loopback: Some(NetworkAction::Allow) }),
            runtime_config: Some(NetworkRuntimeConfig { network_proxy: Some(proxy) }),
        });
        // MXC's default takes the whole window system (win32k) away, and then PowerShell, Node, git and nearly every other
        // program that loads user32.dll ends at once with 0xC0000142. It stays, without the clipboard, without typing or
        // clicking into other windows, and on a desktop of its own (ProcessContainerConfig's default).
        r.ui = Some(UiPolicy { disable: false, clipboard: ClipboardPolicy::None, allow_input_injection: false });
        r.containment = Containment::ProcessContainer(ProcessContainerConfig::default());
        r.environment = Some(env);
        // only what `box_env` lets through, not the variables saved in the person's account
        r.inherit_default_environment = Some(false);
        r
    }

    /// Ok(None): this PC can run the request. Ok(Some(why)) or Err: it cannot.
    fn probe(r: &ContainerRequest) -> Result<(), String> {
        let out = v1::probe(Some(r)).map_err(|e| format!("{e}"))?;
        match (out.tier, out.error) {
            (Some(_), _) => Ok(()),
            (None, Some(e)) => Err(e),
            (None, None) => Err("ProcessContainer is not available".into()),
        }
    }

    const NEEDS: &str = "the Windows hard lock needs Windows 11 24H2 (build 26100.9278 or later) or 25H2 with recent updates, where Microsoft Execution Containers can run; the hooks and the MCP proxy still protect you";

    pub fn check() -> Result<String, String> {
        let r = request("cmd.exe /d /c exit 0".into(), &inputs(&Options { network: true, ..Options::default() }), 1, crate::hardlock::box_env(&[]).0);
        probe(&r).map_err(|e| format!("{e}; {NEEDS}"))?;
        tried()
    }

    /// Being able to make the container is not enough: start PowerShell in it, as an agent would.
    fn tried() -> Result<String, String> {
        const CODE: i32 = 77;
        let o = Options { network: true, ..Options::default() };
        let r = request(format!("powershell.exe -NoLogo -NoProfile -NonInteractive -Command \"exit {CODE}\""), &inputs(&o), 1, crate::hardlock::box_env(&[]).0);
        let mut child = v1::spawn_with_extended_options(r, SpawnExtendedOptions::default()).map_err(|e| format!("the box does not start: {e}"))?;
        match child.wait() {
            Ok(WaitResult::Exited(CODE)) => Ok("PowerShell ran in Costorah's box (Microsoft Execution Containers)".into()),
            Ok(WaitResult::Exited(c)) => Err(format!("programs do not run in the box: PowerShell ended with 0x{:X}", c as u32)),
            Ok(other) => Err(format!("programs do not run in the box: {other:?}")),
            Err(e) => Err(format!("programs do not run in the box: {e}")),
        }
    }

    pub fn run(o: Options) -> i32 {
        let dir = crate::state::state_dir();
        let cfg = crate::state::Config::load(&dir);
        if let Err(e) = crate::state::ensure_box_token(&dir) {
            eprintln!("aineb-run: warning: {e}; the hooks inside the box cannot reach the Costorah service (is it set up? `aineb-agent setup`)");
        }
        let path = std::env::var("PATH").unwrap_or_default();
        let pathext = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
        let Some(program) = find_program(&o.cmd[0], &path, &pathext, |p| p.is_file()) else {
            eprintln!("aineb-run: {}: command not found", o.cmd[0]);
            return 127;
        };
        // the agents create these on first use; they must exist to be granted
        let home = crate::state::home();
        if home.join(".claude").is_dir() {
            for r in AGENT_WRITABLE.iter().filter(|r| r.starts_with(".claude/")) {
                let _ = std::fs::create_dir_all(rel(&home, r));
            }
        }
        let listener = match TcpListener::bind(("127.0.0.1", 0)) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("aineb-run: could not start the proxy: {e}");
                return 125;
            }
        };
        let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        // --no-network: the proxy still carries the hooks' calls to the service, but lets no host through
        let egress = if o.network { crate::egress::load(&dir) } else { crate::egress::EgressFile { mode: "deny".into(), allow: vec![], private: vec![] } };
        let rules = Arc::new(Rules { egress, extra: if o.network { o.allow_hosts.clone() } else { vec![] }, private: if o.network { o.private_hosts.clone() } else { vec![] } });
        let service: Option<SocketAddr> = cfg.listen.parse().ok().filter(|a: &SocketAddr| a.ip().is_loopback());
        let listen = cfg.listen.clone();
        std::thread::spawn(move || {
            for c in listener.incoming().flatten() {
                let (rules, listen) = (rules.clone(), listen.clone());
                std::thread::spawn(move || {
                    handle_proxy_or_service(c, &rules, service, &|d, detail| {
                        eprintln!("aineb-run: {detail}");
                        audit(&listen, d, detail);
                    })
                });
            }
        });
        let (kept, left_out) = crate::hardlock::box_env(&o.pass_env);
        crate::hardlock::say_env(&left_out);
        let r = request(command_line(&program, &o.cmd[1..]), &inputs(&o), port, kept);
        if let Err(e) = probe(&r) {
            eprintln!("aineb-run: {e}. {NEEDS}.");
            return 2;
        }
        let i = inputs(&o);
        let missing = crate::hardlock::Missing::now(&i.home, &i.project, &[]);
        let mut opts = SpawnExtendedOptions::default();
        opts.stdio = SpawnStdio::Inherit;
        let mut child = match v1::spawn_with_extended_options(r, opts) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("aineb-run: could not start the box: {e}");
                return 125;
            }
        };
        let _watch = missing.watch(cfg.listen.clone());
        match child.wait() {
            Ok(WaitResult::Exited(c)) => c,
            Ok(other) => {
                eprintln!("aineb-run: the command ended: {other:?}");
                125
            }
            Err(e) => {
                eprintln!("aineb-run: {e}");
                125
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Compare paths the same on every system (the test paths are Windows paths)
    fn norm(p: &Path) -> String {
        p.to_string_lossy().replace('/', "\\")
    }

    fn inputs() -> Inputs {
        Inputs {
            home: PathBuf::from(r"C:\Users\k"),
            project: PathBuf::from(r"C:\src\app"),
            state: PathBuf::from(r"C:\Users\k\AppData\Local\Costorah"),
            appdata: Some(PathBuf::from(r"C:\Users\k\AppData\Roaming")),
            local_appdata: Some(PathBuf::from(r"C:\Users\k\AppData\Local")),
            temp: Some(PathBuf::from(r"C:\Users\k\AppData\Local\Temp")),
            exe_dir: Some(PathBuf::from(r"C:\Users\k\AppData\Local\Programs\costorah")),
            extra_writable: vec![],
            secret: vec![PathBuf::from(r"C:\Users\k").join(".ssh")],
        }
    }

    #[test]
    fn the_plan_grants_little_and_refuses_secrets() {
        let p = plan(&inputs(), |_| true);
        let has = |v: &[PathBuf], s: &str| v.iter().any(|x| norm(x) == s);
        assert!(has(&p.readwrite, r"C:\src\app") && has(&p.readwrite, r"C:\Users\k\AppData\Local\Temp"));
        assert!(p.readwrite.iter().any(|x| x.ends_with("projects") && x.parent().map(|d| d.ends_with(".claude")).unwrap_or(false)));
        assert!(!has(&p.readwrite, r"C:\Users\k"), "never the whole home folder");
        assert!(p.readonly.iter().any(|x| x.ends_with(".claude")), "settings folder read-only");
        assert!(has(&p.readonly, r"C:\Users\k\AppData\Local\Costorah\box-token"));
        assert!(!p.readonly.iter().chain(&p.readwrite).any(|x| x.ends_with("token") && !x.ends_with("box-token")), "not the full token");
        assert!(has(&p.denied, r"C:\Users\k\AppData\Local\Costorah\token"));
        for s in ["Credentials", "Protect"] {
            assert!(p.denied.iter().any(|x| x.ends_with(s) && x.parent().map(|d| d.ends_with("Microsoft")).unwrap_or(false)), "{s}");
        }
        assert!(p.denied.iter().any(|x| x.ends_with(".ssh")) && p.denied.iter().any(|x| x.ends_with("hooks")));
        // only what exists
        assert!(plan(&inputs(), |_| false).readwrite.is_empty());
    }

    #[test]
    fn programs_are_found_like_cmd_finds_them() {
        let files = [r"C:\npm\claude.cmd", r"C:\Python\python.exe"];
        let is = |p: &Path| files.iter().any(|f| norm(p) == *f);
        let found = |c: &str, path: &str, ext: &str| find_program(c, path, ext, is).map(|p| norm(&p));
        let path = r"C:\nothing;C:\npm;C:\Python";
        assert_eq!(found("claude", path, ".COM;.EXE;.BAT;.CMD").as_deref(), Some(r"C:\npm\claude.cmd"));
        assert_eq!(found("python", path, ".COM;.EXE;.BAT;.CMD").as_deref(), Some(r"C:\Python\python.exe"));
        assert_eq!(found(r"C:\Python\python.exe", "", ".EXE").as_deref(), Some(r"C:\Python\python.exe"));
        assert_eq!(found("nope", path, ".EXE"), None);
    }

    #[test]
    fn cmd_files_run_through_cmd_exe() {
        assert_eq!(command_line(Path::new(r"C:\npm\claude.cmd"), &["--resume".into()]), r#"cmd.exe /d /s /c "C:\npm\claude.cmd --resume""#);
        assert_eq!(command_line(Path::new(r"C:\Program Files\Py\python.exe"), &["a b".into()]), r#""C:\Program Files\Py\python.exe" "a b""#);
    }
}
