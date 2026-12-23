//! The hard lock on Ubuntu 23.10 and later: `aineb-agent hardlock enable|disable|status`.
//!
//! Ubuntu 23.10+ lets a program make user namespaces (which the Linux hard lock is built from) only when an AppArmor
//! profile allows it. The .deb installs a profile for /usr/bin/aineb-agent. A copy installed by the one-line
//! installer, npx or Homebrew lives in a folder the person (and every program they run) can write, such as
//! ~/.local/bin. A profile for that path would let anything running as them put any program there and get user
//! namespaces, which is exactly what Ubuntu's rule is there to stop.
//!
//! So `hardlock enable` copies aineb-agent to a root-owned folder (/usr/local/lib/costorah) and loads a profile for
//! that copy only. `aineb-run` (and `aineb-agent run`) from any other copy starts the root-owned copy when it cannot
//! make namespaces itself. Nothing else changes: the global sysctl is never touched, and the profile only adds
//! `userns` (the program stays unconfined otherwise, as with the .deb's profile).

use std::io::Write;
use std::path::{Path, PathBuf};

/// The root-owned copy the profile allows.
pub const SYSTEM_COPY: &str = "/usr/local/lib/costorah/aineb-agent";
const SYSTEM_DIR: &str = "/usr/local/lib/costorah";
/// A name of its own, so it never replaces the .deb's `costorah-aineb-agent` profile.
pub const PROFILE_NAME: &str = "costorah-aineb-agent-local";
pub const PROFILE_PATH: &str = "/etc/apparmor.d/costorah-aineb-agent-local";
const TEMPLATE: &str = include_str!("../../../packaging/linux/apparmor/aineb-agent");
const RESTRICT_SYSCTL: &str = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";
/// The copy that started the root-owned one (so the box keeps that program read-only too).
pub const RUN_FROM_ENV: &str = "COSTORAH_RUN_FROM";
/// In a hard lock check that went through an older root-owned copy (doctor turns it into a warning).
pub const STALE_NOTE: &str = "it is an older build than this aineb-agent; run `aineb-agent hardlock enable` again to update it";
/// In the hard lock check's answer when Ubuntu's rule blocks it and enable has not been run.
pub const NOT_SET_UP: &str = "and Costorah's is not set up yet";
/// The fix doctor shows when the hard lock needs the profile.
pub const ENABLE_FIX: &str = "aineb-agent hardlock enable (asks for your password once); the hooks protect agents meanwhile";

pub const USAGE: &str = "aineb-agent hardlock enable    Linux (Ubuntu 23.10+): let the hard lock (aineb-run) run, with one sudo step
aineb-agent hardlock disable   remove what enable added
aineb-agent hardlock status    whether the hard lock runs here, and why not";

/// The profile for one program path. The template's own comments (instructions for the .deb) are left out.
pub fn profile_text(name: &str, exe: &str) -> String {
    let body: String = TEMPLATE.lines().filter(|l| !l.trim_start().starts_with('#')).map(|l| format!("{l}\n")).collect();
    let body = body.trim_start().replace("costorah-aineb-agent", name).replace("@EXE@", exe);
    format!("# Added by `aineb-agent hardlock enable`; `aineb-agent hardlock disable` removes it.\n# Lets only {exe} (owned by root) make user namespaces, for Costorah's hard lock. Nothing else changes.\n{body}")
}

/// Whether Ubuntu's rule (only programs with a profile may make user namespaces) is on.
pub fn restricted_at(sysctl: &Path) -> bool {
    std::fs::read_to_string(sysctl).map(|s| s.trim() == "1").unwrap_or(false)
}

pub fn restricted() -> bool {
    cfg!(target_os = "linux") && restricted_at(Path::new(RESTRICT_SYSCTL))
}

/// The commands `enable` runs as root, in order (`sudo` in front unless already root).
pub fn enable_commands(src: &Path, profile_tmp: &Path, sudo: bool) -> Vec<Vec<String>> {
    let new = format!("{SYSTEM_DIR}/.aineb-agent.new");
    let src = src.to_string_lossy().into_owned();
    let tmp = profile_tmp.to_string_lossy().into_owned();
    let cmds: Vec<Vec<&str>> = vec![
        vec!["install", "-d", "-m", "0755", "-o", "root", "-g", "root", SYSTEM_DIR],
        // copy next to it, then rename: replaces a copy that is running without "text file busy"
        vec!["install", "-m", "0755", "-o", "root", "-g", "root", &src, &new],
        vec!["mv", "-f", &new, SYSTEM_COPY],
        vec!["install", "-m", "0644", "-o", "root", "-g", "root", &tmp, PROFILE_PATH],
        vec!["apparmor_parser", "-r", PROFILE_PATH],
    ];
    with_sudo(cmds, sudo)
}

/// The commands `disable` runs as root, in order. Unloading fails when the profile is not loaded; that is ignored.
pub fn disable_commands(sudo: bool) -> Vec<Vec<String>> {
    let cmds: Vec<Vec<&str>> = vec![
        vec!["apparmor_parser", "-R", PROFILE_PATH],
        vec!["rm", "-f", PROFILE_PATH, SYSTEM_COPY],
        vec!["rmdir", "--ignore-fail-on-non-empty", SYSTEM_DIR],
    ];
    with_sudo(cmds, sudo)
}

pub(crate) fn with_sudo(cmds: Vec<Vec<&str>>, sudo: bool) -> Vec<Vec<String>> {
    cmds.into_iter().map(|c| if sudo { std::iter::once("sudo").chain(c).map(str::to_string).collect() } else { c.into_iter().map(str::to_string).collect() }).collect()
}

/// Whether only root can change `p`: it and every folder above it are owned by root and not writable by group or
/// others.
#[cfg(unix)]
pub fn root_only(p: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let mut cur = Some(p);
    while let Some(c) = cur {
        match std::fs::symlink_metadata(c) {
            Ok(m) if m.uid() == 0 && m.mode() & 0o022 == 0 && !m.file_type().is_symlink() => {}
            _ => return false,
        }
        cur = c.parent().filter(|x| !x.as_os_str().is_empty());
    }
    true
}

#[cfg(not(unix))]
pub fn root_only(_p: &Path) -> bool {
    false
}

/// The root-owned copy, when it is there and only root can change it.
pub fn system_copy() -> Option<PathBuf> {
    let p = Path::new(SYSTEM_COPY);
    (cfg!(target_os = "linux") && p.is_file() && root_only(p)).then(|| p.to_path_buf())
}

fn me() -> Option<PathBuf> {
    std::env::current_exe().ok().and_then(|p| p.canonicalize().ok())
}

/// Whether two files hold the same bytes.
pub fn same_contents(a: &Path, b: &Path) -> bool {
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(x), Ok(y)) if x.len() == y.len() => matches!((std::fs::read(a), std::fs::read(b)), (Ok(x), Ok(y)) if x == y),
        _ => false,
    }
}

/// The root-owned copy to start for the hard lock: only when this program is another copy that cannot make
/// namespaces itself.
fn other_copy_to_use() -> Option<(PathBuf, PathBuf)> {
    let sc = system_copy()?;
    let me = me()?;
    if me == sc || crate::hardlock::check().is_ok() {
        return None;
    }
    Some((sc, me))
}

/// Before `aineb-agent run ...`: when this copy cannot make namespaces and the root-owned copy is there, become it.
/// `args` are this program's arguments, starting with `run`. Returns only when it did not (or could not) switch.
#[cfg(target_os = "linux")]
pub fn reexec_for_run(args: &[String]) {
    use std::os::unix::process::CommandExt;
    let Some((sc, me)) = other_copy_to_use() else { return };
    if !same_contents(&sc, &me) {
        eprintln!("aineb-run: using the hard lock copy in {SYSTEM_DIR}, which is an older build than this aineb-agent; run `aineb-agent hardlock enable` to update it.");
    }
    let e = std::process::Command::new(&sc).arg0("aineb-agent").args(args).env(RUN_FROM_ENV, &me).exec();
    eprintln!("aineb-run: could not start {}: {e}", sc.display());
}

#[cfg(not(target_os = "linux"))]
pub fn reexec_for_run(_args: &[String]) {}

/// The program that started this one for the hard lock (only a file; the box keeps it read-only).
pub fn run_from() -> Option<PathBuf> {
    std::env::var_os(RUN_FROM_ENV).map(PathBuf::from).filter(|p| p.is_absolute() && p.is_file())
}

/// Can the hard lock run here? Like `hardlock::check`, but through the root-owned copy when this one cannot, and
/// with the fix for Ubuntu's rule.
pub fn check() -> Result<String, String> {
    let direct = crate::hardlock::check();
    if direct.is_ok() || !cfg!(target_os = "linux") {
        return direct;
    }
    if let Some((sc, me)) = other_copy_to_use() {
        let out = std::process::Command::new(&sc).args(["run", "--check"]).output();
        if let Ok(o) = out {
            let text = String::from_utf8_lossy(&o.stdout);
            if o.status.success() {
                let m = text.trim().trim_start_matches("The hard lock works here: ").trim_end_matches('.');
                let stale = if same_contents(&sc, &me) { String::new() } else { format!("; but {STALE_NOTE}") };
                return Ok(format!("{m} (through the root-owned copy {}{stale})", sc.display()));
            }
            let why = String::from_utf8_lossy(&o.stderr).trim().trim_start_matches("aineb-agent: ").to_string();
            return Err(format!("the root-owned copy {} cannot run it either: {why}", sc.display()));
        }
    }
    if restricted() {
        return Err(format!("Ubuntu 23.10 and later let a program make user namespaces only when an AppArmor profile allows it, {NOT_SET_UP}: run `aineb-agent hardlock enable`"));
    }
    direct
}

/// What setup should offer.
#[derive(Debug, PartialEq)]
pub enum Need {
    /// the hard lock runs, or the profile would not help here
    Nothing,
    /// Ubuntu's rule blocks it and the profile is not set up
    Enable,
    /// set up, but the root-owned copy is an older build than this one
    Update,
}

pub fn need() -> Need {
    if !restricted() {
        return Need::Nothing;
    }
    match check() {
        Ok(m) if m.contains(STALE_NOTE) => Need::Update,
        Ok(_) => Need::Nothing,
        Err(_) => Need::Enable,
    }
}

/// What `enable` will do, in plain words.
pub fn explain() -> String {
    format!("It copies aineb-agent to {SYSTEM_DIR} (owned by root, so nothing you run can swap it) and adds an AppArmor\nprofile that lets only that copy make user namespaces. `aineb-run` uses that copy by itself. Ubuntu's setting for\nevery other program stays as it is. It asks for your password once (sudo).")
}

pub(crate) fn is_root() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: geteuid takes nothing and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn find_parser() -> Option<PathBuf> {
    ["/usr/sbin/apparmor_parser", "/sbin/apparmor_parser"].iter().map(PathBuf::from).find(|p| p.is_file())
}

pub(crate) fn run_all(cmds: &[Vec<String>], out: &mut dyn Write, ignore_first_failure: bool) -> Result<(), String> {
    for (i, c) in cmds.iter().enumerate() {
        let _ = writeln!(out, "  $ {}", c.join(" "));
        let _ = out.flush();
        let st = std::process::Command::new(&c[0]).args(&c[1..]).status().map_err(|e| format!("could not run {}: {e}", c[0]))?;
        if !st.success() && !(ignore_first_failure && i == 0) {
            return Err(format!("`{}` failed", c.join(" ")));
        }
    }
    Ok(())
}

/// `aineb-agent hardlock enable`. Ok(what the hard lock check says now).
pub fn enable(out: &mut dyn Write) -> Result<String, String> {
    if !cfg!(target_os = "linux") {
        return Err("this is only needed on Linux (Ubuntu 23.10 and later); `aineb-agent run --check` says whether the hard lock runs here".into());
    }
    if let Ok(m) = crate::hardlock::check() {
        return Ok(format!("{m} (it already worked; nothing to change)"));
    }
    if !restricted() {
        let why = crate::hardlock::check().err().unwrap_or_default();
        return Err(format!("this system blocks user namespaces for a reason an AppArmor profile does not change: {why}"));
    }
    if !Path::new("/etc/apparmor.d/abi/4.0").exists() || find_parser().is_none() {
        return Err("AppArmor's parser or its 4.0 rules are missing (on Ubuntu: sudo apt install apparmor)".into());
    }
    let src = me().ok_or("could not find this program's own path")?;
    let root = is_root();
    if !root && !crate::setup::on_path("sudo") {
        return Err(format!("this needs root once, and sudo is not installed: run it as root: {} hardlock enable", src.display()));
    }
    let tmp = std::env::temp_dir().join(format!("costorah-apparmor-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
        f.write_all(profile_text(PROFILE_NAME, SYSTEM_COPY).as_bytes()).map_err(|e| format!("{}: {e}", tmp.display()))?;
    }
    let _ = writeln!(out, "{}", explain());
    let r = run_all(&enable_commands(&src, &tmp, !root), out, false);
    let _ = std::fs::remove_file(&tmp);
    r?;
    if system_copy().is_none() {
        return Err(format!("{SYSTEM_COPY} is not protected: it or a folder above it can be changed by someone other than root, so it is not used. Fix the folder's owner and mode, then run this again"));
    }
    check()
}

/// `aineb-agent hardlock disable`.
pub fn disable(out: &mut dyn Write) -> Result<(), String> {
    if !Path::new(PROFILE_PATH).exists() && !Path::new(SYSTEM_COPY).exists() {
        let _ = writeln!(out, "Nothing to remove: `aineb-agent hardlock enable` was not run here.");
        return Ok(());
    }
    let root = is_root();
    run_all(&disable_commands(!root), out, true)
}

/// `aineb-agent hardlock ...` from the command line.
pub fn main(args: &[&str]) -> i32 {
    let mut out = std::io::stdout();
    match args {
        ["enable"] => match enable(&mut out) {
            Ok(m) => {
                println!("Done. The hard lock works here: {m}.");
                println!("Try it: aineb-run claude   (or any agent)");
                0
            }
            Err(e) => {
                eprintln!("aineb-agent: {e}");
                1
            }
        },
        ["disable"] => match disable(&mut out) {
            Ok(()) => {
                println!("Removed. `aineb-agent hardlock enable` sets it up again.");
                0
            }
            Err(e) => {
                eprintln!("aineb-agent: {e}");
                1
            }
        },
        ["status"] | [] => match check() {
            Ok(m) => {
                println!("The hard lock works here: {m}.");
                0
            }
            Err(e) => {
                println!("The hard lock cannot run here: {e}");
                1
            }
        },
        _ => {
            eprintln!("{USAGE}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_allows_only_userns_for_the_root_owned_copy() {
        let p = profile_text(PROFILE_NAME, SYSTEM_COPY);
        assert!(p.contains("profile costorah-aineb-agent-local /usr/local/lib/costorah/aineb-agent flags=(unconfined) {"), "{p}");
        assert!(p.contains("include if exists <local/costorah-aineb-agent-local>"));
        assert!(p.contains("abi <abi/4.0>,"));
        assert!(!p.contains("@EXE@"));
        // the only rule it adds
        let rules: Vec<&str> = p.lines().map(str::trim).filter(|l| l.ends_with(',') && !l.starts_with("abi") && !l.starts_with('#')).collect();
        assert_eq!(rules, vec!["userns,"]);
        // no line names the .deb's profile (they must not replace each other)
        assert!(!p.lines().any(|l| l.contains("costorah-aineb-agent ") || l.ends_with("costorah-aineb-agent>")));
    }

    #[test]
    fn enable_installs_a_root_owned_copy_then_loads_the_profile() {
        let c = enable_commands(Path::new("/home/k/.local/bin/aineb-agent"), Path::new("/tmp/p"), true);
        assert!(c.iter().all(|x| x[0] == "sudo"));
        let joined: Vec<String> = c.iter().map(|x| x.join(" ")).collect();
        assert_eq!(joined[1], "sudo install -m 0755 -o root -g root /home/k/.local/bin/aineb-agent /usr/local/lib/costorah/.aineb-agent.new");
        assert_eq!(joined[2], "sudo mv -f /usr/local/lib/costorah/.aineb-agent.new /usr/local/lib/costorah/aineb-agent");
        assert_eq!(joined[3], "sudo install -m 0644 -o root -g root /tmp/p /etc/apparmor.d/costorah-aineb-agent-local");
        assert_eq!(joined.last().unwrap(), "sudo apparmor_parser -r /etc/apparmor.d/costorah-aineb-agent-local");
        // never the global switch
        assert!(!joined.iter().any(|j| j.contains("sysctl")));
        let root = enable_commands(Path::new("/x"), Path::new("/tmp/p"), false);
        assert_eq!(root[0][0], "install");
        let d = disable_commands(false);
        assert_eq!(d[0], vec!["apparmor_parser", "-R", PROFILE_PATH]);
    }

    #[test]
    fn reads_ubuntus_setting() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("s");
        assert!(!restricted_at(&f));
        std::fs::write(&f, "1\n").unwrap();
        assert!(restricted_at(&f));
        std::fs::write(&f, "0\n").unwrap();
        assert!(!restricted_at(&f));
    }

    #[cfg(unix)]
    #[test]
    fn a_copy_you_can_write_is_not_root_only() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("aineb-agent");
        std::fs::write(&f, b"x").unwrap();
        // owned by the test's user (root only in a container, where the temp folder is world-writable anyway)
        assert!(!root_only(&f));
    }

    #[test]
    fn compares_contents() {
        let d = tempfile::tempdir().unwrap();
        let (a, b, c) = (d.path().join("a"), d.path().join("b"), d.path().join("c"));
        std::fs::write(&a, b"same").unwrap();
        std::fs::write(&b, b"same").unwrap();
        std::fs::write(&c, b"diff").unwrap();
        assert!(same_contents(&a, &b));
        assert!(!same_contents(&a, &c));
        assert!(!same_contents(&a, &d.path().join("missing")));
    }
}
