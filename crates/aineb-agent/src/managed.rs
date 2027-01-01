//! Costorah's hooks as Claude Code *managed settings* (CP-02): a file that belongs to the administrator. A project can
//! switch off the hooks in a person's own settings (`disableAllHooks`), and a one-off `claude -p` in a new folder gives
//! the config guard no chance to put them back. Managed hooks cannot be switched off by a project, and a program that
//! runs as you cannot remove them.
//!
//! Where: https://code.claude.com/docs/en/managed-settings (our own file in `managed-settings.d/`, so a company's
//! `managed-settings.json` is never touched).

use std::io::Write;
use std::path::{Path, PathBuf};

pub const USAGE: &str = "aineb-agent managed-hooks            print Costorah's hooks for Claude Code's managed settings
aineb-agent managed-hooks enable     save them there: no project can switch them off (asks for administrator rights)
aineb-agent managed-hooks enable --no-mods   the same, and Claude Code loads no mods but an administrator's (`--mods` allows them again)
aineb-agent managed-hooks disable    remove them again (do this before you delete Costorah)
aineb-agent managed-hooks status     are they in place?";

const NAME: &str = "50-costorah.json";

/// The folder Claude Code reads extra managed settings from.
pub fn folder() -> PathBuf {
    PathBuf::from(if cfg!(target_os = "macos") {
        "/Library/Application Support/ClaudeCode/managed-settings.d"
    } else if cfg!(windows) {
        r"C:\Program Files\ClaudeCode\managed-settings.d"
    } else {
        "/etc/claude-code/managed-settings.d"
    })
}

pub fn path() -> PathBuf {
    folder().join(NAME)
}

/// What the file holds for this copy of Costorah.
pub fn text(exe: &str) -> String {
    text_with(exe, false)
}

/// `no_mods`: Claude Code's own guard then refuses every mod that no administrator installed.
/// https://code.claude.com/docs/en/plugins/mods/admin#stop-user-installed-mods-from-loading
pub fn text_with(exe: &str, no_mods: bool) -> String {
    let mut v = crate::install::with_hooks_for(serde_json::json!({}), exe, cfg!(windows), false);
    if no_mods {
        v["pluginConfigs"] = serde_json::json!({ "cc-plugin-sec-default@builtin": { "options": { "allowManagedModsOnly": true } } });
    }
    serde_json::to_string_pretty(&v).unwrap() + "\n"
}

/// Does our file tell Claude Code to refuse mods?
pub fn no_mods() -> bool {
    std::fs::read(path()).ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()).is_some_and(|v| v["pluginConfigs"]["cc-plugin-sec-default@builtin"]["options"]["allowManagedModsOnly"] == true)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    Missing,
    /// in place, and only an administrator can change it
    Good,
    /// in place, but for another copy, another version or another person's Costorah
    Different,
    /// in place, but a program running as you can change it (Windows: the folder's access list is Windows' own)
    #[cfg_attr(windows, allow(dead_code))]
    Writable,
}

pub fn state_at(p: &Path, exe: &str) -> State {
    match std::fs::read_to_string(p) {
        Err(_) if !p.exists() => State::Missing,
        Err(_) => State::Different,
        Ok(t) if t != text(exe) && t != text_with(exe, true) => State::Different,
        #[cfg(unix)]
        Ok(_) if !crate::apparmor::root_only(p) => State::Writable,
        Ok(_) => State::Good,
    }
}

pub fn state(exe: &str) -> State {
    state_at(&path(), exe)
}

/// The commands that save `from` as `to`, in order (`sudo` in front unless already root).
pub fn enable_commands(from: &Path, to: &Path, macos: bool, sudo: bool) -> Vec<Vec<String>> {
    let group = if macos { "wheel" } else { "root" };
    let dir = to.parent().unwrap_or(Path::new("/")).to_string_lossy().into_owned();
    let (from, to) = (from.to_string_lossy().into_owned(), to.to_string_lossy().into_owned());
    crate::apparmor::with_sudo(
        vec![vec!["install", "-d", "-m", "0755", "-o", "root", "-g", group, &dir], vec!["install", "-m", "0644", "-o", "root", "-g", group, &from, &to]],
        sudo,
    )
}

#[cfg(unix)]
fn folder_of(p: &Path) -> &Path {
    p.parent().unwrap_or(Path::new("/"))
}

/// What saving the hooks takes from the person at this terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admin {
    /// nothing: this already runs as administrator
    Ready,
    /// macOS and Linux: their password, once (sudo)
    Password,
    /// Windows: another terminal, opened with "Run as administrator"
    OtherTerminal,
}

pub fn admin() -> Admin {
    #[cfg(windows)]
    return if crate::winsec::elevated() { Admin::Ready } else { Admin::OtherTerminal };
    #[cfg(not(windows))]
    if crate::apparmor::is_root() { Admin::Ready } else { Admin::Password }
}

/// The same in a few words, after a command.
pub const TAKES: &str = if cfg!(windows) { "in a terminal opened with \"Run as administrator\"" } else { "asks for your password" };

const NEEDS_ADMIN: &str = "this needs an administrator: open a terminal with \"Run as administrator\" and run `aineb-agent managed-hooks";

/// `mods`: refuse them (`Some(false)`), allow them (`Some(true)`), or leave that as it is.
pub fn enable(exe: &str, mods: Option<bool>, out: &mut dyn Write) -> Result<(), String> {
    let p = path();
    let refuse = mods.map_or_else(no_mods, |m| !m);
    if state(exe) == State::Good && refuse == no_mods() {
        let _ = writeln!(out, "Already in place: {}.", p.display());
        return Ok(());
    }
    let want = text_with(exe, refuse);
    if cfg!(windows) {
        let dir = folder();
        std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(&p, &want)).map_err(|e| format!("{}: {e}; {NEEDS_ADMIN} enable`", p.display()))?;
    } else if crate::apparmor::is_root() {
        // (with `sudo`, the state folder may be one that is not there, or the person's own, where root must leave nothing)
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            let say = |e: std::io::Error| format!("{}: {e}", p.display());
            std::fs::DirBuilder::new().recursive(true).mode(0o755).create(folder_of(&p)).map_err(say)?;
            let tmp = p.with_extension("new");
            crate::state::write_private(&tmp, want.as_bytes()).and_then(|()| std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))).and_then(|()| std::fs::rename(&tmp, &p)).map_err(say)?;
            let _ = writeln!(out, "Saved: {}", p.display());
        }
    } else {
        if !crate::setup::on_path("sudo") {
            return Err(format!("this needs root once, and sudo is not installed: run it as root: {exe} managed-hooks enable"));
        }
        // in the state folder, which is private: nobody else can put another file there first
        let dir = crate::state::state_dir();
        let tmp = dir.join(format!("managed-hooks-{}.json", std::process::id()));
        crate::state::ensure_dir(&dir).and_then(|()| crate::state::write_private(&tmp, want.as_bytes())).map_err(|e| format!("{}: {e}", tmp.display()))?;
        let r = crate::apparmor::run_all(&enable_commands(&tmp, &p, cfg!(target_os = "macos"), true), out, false);
        let _ = std::fs::remove_file(&tmp);
        r?;
    }
    match state(exe) {
        State::Good => Ok(()),
        // the text was swapped on the way, or the folder belongs to someone else
        s => Err(format!("{} is not as it should be ({s:?}); look at it before you use Claude Code", p.display())),
    }
}

/// Windows, from a terminal without administrator rights: Windows shows its own question and, after a yes there, this
/// program saves the hooks as administrator.
pub fn enable_elevated(exe: &str, mods: Option<bool>) -> Result<(), String> {
    let more = mods.map_or("", |m| if m { ",'--mods'" } else { ",'--no-mods'" });
    let script = format!("$p = Start-Process -FilePath '{}' -ArgumentList 'managed-hooks','enable'{more} -Verb RunAs -Wait -PassThru; exit $p.ExitCode", exe.replace('\'', "''"));
    let done = std::process::Command::new("powershell.exe").args(["-NoLogo", "-NoProfile", "-Command", &script]).stderr(std::process::Stdio::null()).status().map_err(|e| e.to_string())?;
    match state(exe) {
        State::Good if mods.is_none_or(|m| m != no_mods()) => Ok(()),
        State::Good => Err("the hooks are in place, but Claude Code still loads mods".into()),
        _ if !done.success() => Err("Windows' question was answered with no, or it could not be shown".into()),
        s => Err(format!("{} is not as it should be ({s:?})", path().display())),
    }
}

/// Ok(false) when there was nothing to remove.
pub fn disable(out: &mut dyn Write) -> Result<bool, String> {
    let p = path();
    if !p.exists() {
        return Ok(false);
    }
    if cfg!(windows) {
        std::fs::remove_file(&p).map_err(|e| format!("{}: {e}; {NEEDS_ADMIN} disable`", p.display()))?;
    } else {
        let cmd = crate::apparmor::with_sudo(vec![vec!["rm", "-f", &p.to_string_lossy()]], !crate::apparmor::is_root());
        crate::apparmor::run_all(&cmd, out, false)?;
    }
    Ok(true)
}

/// `aineb-agent managed-hooks ...` from the command line.
pub fn main(args: &[&str], exe: &str) -> i32 {
    let mut out = std::io::stdout();
    let done = |r: Result<String, String>| match r {
        Ok(m) => {
            println!("{m}");
            0
        }
        Err(e) => {
            eprintln!("aineb-agent: {e}");
            1
        }
    };
    match args {
        [] => {
            print!("{}", text(exe));
            0
        }
        ["enable"] | ["enable", "--no-mods" | "--mods"] => done(enable(exe, args.get(1).map(|a| *a == "--mods"), &mut out).map(|()| format!("Done. No project can switch Costorah's hooks off in Claude Code now, for anyone who uses this computer.\n{}Before you delete Costorah, run `aineb-agent managed-hooks disable`: without the program, Claude Code refuses every tool call.", if no_mods() { "Claude Code also refuses every mod that you or an agent add, from its next start on. To allow them: aineb-agent managed-hooks enable --mods\n" } else { "" }))),
        ["disable"] => done(disable(&mut out).map(|was| if was { "Removed.".into() } else { "Nothing to remove: they are not installed here.".into() })),
        ["status"] => {
            let s = state(exe);
            println!("{}", describe(&s));
            if s != State::Missing {
                println!("{}", if no_mods() { "Claude Code refuses mods that you or an agent add." } else { "Claude Code loads mods (`aineb-agent managed-hooks enable --no-mods` refuses them)." });
            }
            i32::from(s != State::Good)
        }
        _ => {
            eprintln!("{USAGE}");
            2
        }
    }
}

pub fn describe(s: &State) -> &'static str {
    match s {
        State::Good => "Claude Code's managed settings hold Costorah's hooks: no project can switch them off.",
        State::Missing => "Not in place: a project's settings can switch Costorah's hooks off in Claude Code.",
        State::Different => "In place, but written for another copy or version of Costorah.",
        State::Writable => "In place, but programs running as you can change the file.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_make_a_root_owned_file_in_our_own_name() {
        let c = enable_commands(Path::new("/s/t.json"), Path::new("/etc/claude-code/managed-settings.d/50-costorah.json"), false, true);
        let c: Vec<String> = c.iter().map(|x| x.join(" ")).collect();
        assert_eq!(c[0], "sudo install -d -m 0755 -o root -g root /etc/claude-code/managed-settings.d");
        assert_eq!(c[1], "sudo install -m 0644 -o root -g root /s/t.json /etc/claude-code/managed-settings.d/50-costorah.json");
        assert!(enable_commands(Path::new("/a"), Path::new("/b/c"), true, false)[0].contains(&"wheel".to_string()));
        assert!(path().ends_with(NAME));
    }

    #[test]
    fn sees_missing_changed_and_unprotected_files() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join(NAME);
        assert_eq!(state_at(&p, "/x/aineb-agent"), State::Missing);
        std::fs::write(&p, text("/other/aineb-agent")).unwrap();
        assert_eq!(state_at(&p, "/x/aineb-agent"), State::Different);
        std::fs::write(&p, text("/x/aineb-agent")).unwrap();
        // in a temporary folder that others can write to, it is not protected
        #[cfg(unix)]
        assert_eq!(state_at(&p, "/x/aineb-agent"), State::Writable);
    }
}
