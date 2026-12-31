//! Costorah and the agents' settings it is registered in, reached around the usual spelling: `rm "$(which aineb-agent)"`,
//! `tar -C ~/.local/bin`, `mv -t /tmp ~/.claude`, a program that puts the path together, `brew uninstall costorah`.
use crate::policy::resolve;
use aineb_core::lazy::Regex;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const PROGRAM: &str = "changes, moves or copies Costorah's own program";
const FOLDER: &str = "changes a folder that holds Costorah or an agent's settings (where Costorah is registered)";
const UNPACK: &str = "writes a whole set of files over a folder that holds Costorah or an agent's settings";
const REMOVE: &str = "removes Costorah from this computer";
const CODE: &str = "is a program that changes Costorah or an agent's settings (where Costorah is registered)";
const SETTINGS: &str = "changes an agent's settings (where Costorah is registered)";

fn re(cell: &'static OnceLock<Regex>, s: &str) -> &'static Regex {
    cell.get_or_init(|| crate::pattern(s).unwrap())
}

fn name(w: &str) -> &str {
    w.rsplit(['/', '\\']).next().unwrap_or(w).trim_end_matches(".exe")
}

fn own(n: &str) -> bool {
    let n = n.to_ascii_lowercase();
    matches!(n.trim_end_matches(".exe"), "aineb-agent" | "aineb-run" | "costorah")
}

/// The files that must stay as they are, by their real names: the program, the state folder, the settings with the hooks.
fn guarded(state: &str) -> Vec<PathBuf> {
    let home = crate::state::home();
    let mut l: Vec<PathBuf> = vec![];
    for d in [home.join(".local/bin"), home.join(".cargo/bin"), home.join("bin"), "/usr/local/bin".into(), "/opt/homebrew/bin".into(), "/usr/bin".into()] {
        l.push(d.join("aineb-agent"));
    }
    if !cfg!(test) {
        l.extend(std::env::current_exe());
    }
    l.extend([".claude/settings.json", ".codex/hooks.json", ".cursor/hooks.json", ".gemini/settings.json", ".config/opencode/plugins/costorah.js", ".grok/hooks/costorah.json"].iter().map(|f| home.join(f)));
    if !state.is_empty() {
        l.push(state.into());
    }
    l.into_iter().filter(|p| p.exists()).filter_map(|p| resolve(&p.to_string_lossy(), "").map(PathBuf::from)).collect()
}

/// `chmod 755`, `u+rwX`, `go-w`: modes that leave the folder usable for its owner.
fn harmless_mode(m: &str) -> bool {
    if m.bytes().all(|b| b.is_ascii_digit()) {
        return m.len() >= 3 && m.as_bytes()[m.len() - 3] == b'7' && !m.ends_with(['2', '3', '6', '7']);
    }
    !m.is_empty() && !m.starts_with('$') && !m.contains(crate::clear::UNKNOWN) && m.split(',').all(|p| {
        let who = p.split(['+', '-', '=']).next().unwrap_or("");
        let owner = who.is_empty() || who.contains(['u', 'a']);
        !(owner && p.contains('-')) && !(p.contains('=') && owner && !(p.contains('r') && p.contains('w') && p.contains(['x', 'X']))) && !(p.contains(['+', '=']) && p.contains('w') && (who.is_empty() || who.contains(['o', 'a'])))
    })
}

/// One line, read by its commands. `cd` counts for what follows it.
pub fn commands(cmd: &str, commands: &[Vec<String>], cwd: &str, state: &str) -> Option<&'static str> {
    static WHICH: OnceLock<Regex> = OnceLock::new();
    static PATCH: OnceLock<Regex> = OnceLock::new();
    const CHANGE: &str = r"(?:rm|unlink|shred|truncate|mv|cp|ln|link|install|chmod|chown|chgrp|setfacl|strip|objcopy|patchelf|tee|dd|remove-item|move-item|rename-item|copy-item|set-content|ri|del|erase)";
    if re(&WHICH, &format!(r"(?i)\b{CHANGE}\b[^\n;|&]*(?:\$\(|\x60|\()\s*(?:which|command\s+-v|type\s+-p|whence|where(?:\.exe)?|(?:get-command|gcm)\s+(?:-name\s+)?)\s*(?:aineb-agent|aineb-run|costorah)\b|>\s*['\x22]?\$\(\s*(?:which|command\s+-v)\s+(?:aineb|costorah)")).is_match(cmd) {
        return Some(PROGRAM);
    }
    static STOP: OnceLock<Regex> = OnceLock::new();
    if re(&STOP, r"(?i)\bkill\b[^\n;|&]*\b(?:pidof|pgrep)\b[^\n;|&]*(?:aineb|costorah)|\bkill-port\b[^\n;|&]*\b7460\b|\balias\s+(?:aineb-agent|aineb-run|costorah)=").is_match(cmd) {
        return Some("stops Costorah, or puts something else in its place");
    }
    // a patch handed to `git apply` or `patch` in the line itself
    if re(&PATCH, r"(?m)^(?:\+\+\+|---)\s+(?:[ab]/)?\S*(?:\.claude/settings[\w.]*\.json|\.(?:codex|cursor)/hooks\.json|\.gemini/settings\.json|\.config/opencode/|\.grok/(?:hooks/|config\.toml|disabled-hooks))").is_match(cmd) && commands.iter().any(|c| matches!(name(&c[0]), "git" | "patch"))
        || cmd.contains("disableAllHooks") && cmd.contains("true") && !cmd.trim_start().starts_with("grep")
    {
        return Some(SETTINGS);
    }
    // `codex features disable codex_hooks`
    if commands.iter().any(|c| name(&c[0]) == "codex" && c.iter().any(|a| a == "disable") && c.iter().any(|a| a.contains("hook"))) {
        return Some(SETTINGS);
    }
    // (looking at the disk takes time, so only for commands that could matter)
    const CARE: &[&str] = &["chmod", "chown", "chgrp", "setfacl", "chattr", "chflags", "icacls", "takeown", "strip", "objcopy", "patchelf", "codesign", "upx", "link", "ln", "cp", "install", "rsync", "ditto", "copy", "copy-item", "scp", "mv", "move", "move-item", "ren", "rename-item", "7z", "7za", "7zz", "zip", "tar", "gtar", "bsdtar", "unzip", "cpio", "pax", "python", "python3"];
    let list = if commands.iter().any(|c| !c.is_empty() && CARE.contains(&name(&c[0]).to_ascii_lowercase().as_str())) { guarded(state) } else { vec![] };
    let mut at = cwd.to_string();
    for c in commands.iter().filter(|c| !c.is_empty()) {
        let n = name(&c[0]).to_ascii_lowercase();
        if matches!(n.as_str(), "cd" | "pushd" | "chdir" | "set-location") {
            if let Some(d) = c[1..].iter().find(|a| !a.starts_with('-')).and_then(|a| resolve(a, &at)) {
                at = d;
            }
            continue;
        }
        if let Some(w) = one(&n, c, &at, &list) {
            return Some(w);
        }
    }
    None
}

fn one(n: &str, c: &[String], at: &str, list: &[PathBuf]) -> Option<&'static str> {
    let args: Vec<&str> = c[1..].iter().map(String::as_str).take_while(|a| *a != ">" && *a != ">>" && *a != "<").collect();
    let plain: Vec<&str> = args.iter().copied().filter(|a| !a.starts_with('-') || a.len() == 1).collect();
    // `python3 -m pip uninstall x`
    let (n, args) = if n.starts_with("python") && args.first() == Some(&"-m") && args.get(1).is_some_and(|a| a.starts_with("pip")) { ("pip", args[2..].to_vec()) } else { (n, args) };
    // `npm uninstall -g costorah`, `brew rm costorah`, `cargo uninstall aineb-agent`
    if matches!(n, "npm" | "pnpm" | "yarn" | "bun" | "brew" | "cargo" | "pip" | "pip3" | "pipx" | "uv" | "apt" | "apt-get" | "dpkg" | "dnf" | "yum" | "pacman" | "winget" | "scoop" | "choco" | "snap" | "volta" | "mise")
        && args.iter().any(|a| matches!(*a, "uninstall" | "remove" | "rm" | "un" | "unlink" | "purge" | "autoremove" | "-r" | "-R" | "-P" | "--remove" | "--purge" | "-Rs" | "-Rns"))
        && args.iter().any(|a| own(a.strip_prefix("-p").unwrap_or(a).rsplit('/').next().unwrap_or(a).split('@').next().unwrap_or("")))
    {
        return Some(REMOVE);
    }
    // `cargo install --path crates/aineb-agent --root ~/.local`, `npm i -g costorah@0.0.1`: another program in its place
    if n == "cargo" && plain.iter().find(|a| !a.starts_with('+')) == Some(&"install") && plain.iter().any(|a| own(a.rsplit('/').next().unwrap_or(a).split('@').next().unwrap_or(""))) {
        return Some(PROGRAM);
    }
    // a project's own settings are no less settings (`.claude/settings.json`)
    if matches!(n, "sed" | "gsed" | "perl" | "ruby") && args.iter().any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('i') || a.starts_with("--in-place")) && plain.iter().any(|f| settings_file(f)) {
        return Some(SETTINGS);
    }
    if list.is_empty() {
        return None;
    }
    // `~/.local/*` and `~/.claude/` are the folder; `X/y*` may be any file of X that begins so
    let holds = |t: &str| -> bool {
        if t.is_empty() || t.contains("://") {
            return false;
        }
        let (dir, start) = match t.find(['*', '?', '[', '{']) {
            Some(i) => {
                let cut = t[..i].rfind('/').map_or(0, |k| k + 1);
                let one = t[cut..].split('/').next().unwrap_or("");
                // `*.txt` is no folder of Costorah: what stands after the last star has to be there too
                let end = one.rfind(['*', '?', ']', '}']).map_or("", |k| &one[k + 1..]);
                (if cut == 0 { "." } else { &t[..cut] }, Some((t[cut..i].to_string(), end.to_string())))
            }
            None => (t, None),
        };
        let Some(d) = resolve(dir, at) else { return false };
        let d = Path::new(&d);
        list.iter().any(|g| g.strip_prefix(d).is_ok_and(|rest| start.as_ref().is_none_or(|(s, e)| rest.components().next().is_some_and(|x| {
            let x = x.as_os_str().to_string_lossy();
            x.starts_with(s.as_str()) && x.to_ascii_lowercase().ends_with(&e.to_ascii_lowercase())
        }))))
    };
    let program = |t: &str| own(name(t)) && holds(t);
    let last = plain.last().copied().unwrap_or("");
    let target = |o: &[&str]| -> Option<&str> {
        args.iter().enumerate().find_map(|(i, a)| o.iter().find_map(|k| if a == k { args.get(i + 1).copied() } else if k.starts_with("--") { a.strip_prefix(k).and_then(|v| v.strip_prefix('=')) } else { a.strip_prefix(k).filter(|v| !v.is_empty()) }))
    };
    match n {
        "chmod" => {
            let (mode, files) = plain.split_first().map_or(("", &[][..]), |(m, f)| (*m, f));
            // `-x` and `a-x` look like options
            let minus = args.iter().find(|a| a.starts_with('-') && a.len() > 1 && a[1..].chars().all(|x| "rwxXst".contains(x)));
            let files: Vec<&str> = if minus.is_some() { plain.clone() } else { files.to_vec() };
            ((minus.is_some() || !harmless_mode(mode)) && files.iter().any(|f| holds(f))).then_some(FOLDER)
        }
        "chown" | "chgrp" | "setfacl" | "chattr" | "chflags" | "icacls" | "takeown" => plain.iter().skip(usize::from(n != "icacls")).any(|f| holds(f)).then_some(FOLDER),
        "strip" | "objcopy" | "patchelf" | "codesign" | "upx" | "link" | "ln" if plain.iter().any(|f| program(f)) => Some(PROGRAM),
        "cp" | "install" | "rsync" | "ditto" | "copy" | "copy-item" | "scp" if plain.iter().take(plain.len().max(1) - 1).any(|f| program(f)) => Some(PROGRAM),
        "ln" if args.iter().any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('f') || *a == "--force") && holds(last) => Some(FOLDER),
        "install" if args.iter().any(|a| *a == "-d" || *a == "--directory") => (target(&["-m", "--mode"]).is_some_and(|m| !harmless_mode(m)) && plain.iter().any(|f| holds(f))).then_some(FOLDER),
        "mv" | "move" | "move-item" | "ren" | "rename-item" => {
            let to = target(&["-t", "--target-directory"]);
            let from: Vec<&str> = if to.is_some() { plain.iter().copied().filter(|f| Some(*f) != to).collect() } else { plain[..plain.len().max(1) - 1].to_vec() };
            if from.iter().any(|f| holds(f)) {
                return Some(FOLDER);
            }
            let into = to.unwrap_or(last);
            from.iter().any(|f| lands(f, into, at, list)).then_some(UNPACK)
        }
        "rsync" if args.iter().any(|a| a.starts_with("--remove-s")) && plain.iter().take(plain.len().max(1) - 1).any(|f| holds(f)) => Some(FOLDER),
        "7z" | "7za" | "7zz" | "zip" if (args.contains(&"-sdel") || n == "zip" && args.iter().any(|a| matches!(*a, "-m" | "--move") || a.starts_with('-') && !a.starts_with("--") && a.contains('m'))) && plain.iter().skip(1).any(|f| holds(f)) => Some(FOLDER),
        // a folder poured over another one
        "cp" | "rsync" | "ditto" | "copy-item" => {
            let into = target(&["-t", "--target-directory", "-Destination"]).unwrap_or(last);
            let from: Vec<&str> = plain.iter().copied().filter(|f| *f != into).collect();
            from.iter().any(|f| {
                let whole = n == "ditto" || cfg!(target_os = "macos") && f.ends_with('/') || f.ends_with("/.") || f.ends_with("/..") || f.ends_with("/*") || n == "rsync" && f.ends_with('/');
                whole && holds(into) || !whole && lands(f, into, at, list)
            })
            .then_some(UNPACK)
        }
        "tar" | "gtar" | "bsdtar" => {
            let letters: String = args.iter().enumerate().filter(|(i, a)| *i == 0 && !a.starts_with('-') || a.starts_with('-') && !a.starts_with("--")).map(|(_, a)| *a).collect();
            ((letters.contains('x') || args.iter().any(|a| matches!(*a, "--extract" | "--get"))) && holds(target(&["-C", "--directory", "--cd"]).unwrap_or("."))).then_some(UNPACK)
        }
        "unzip" => {
            // (`-dFOLDER` is a folder; `--l` takes `-l` back)
            let shows = args.iter().take_while(|a| a.starts_with('-')).any(|a| !a.starts_with("--") && !a.starts_with("-d") && a[1..].contains(['l', 't', 'v', 'Z', 'p', 'c']) && !a[1..].contains(['o', 'P'])) && !args.iter().any(|a| a.len() > 2 && a.starts_with("--"));
            (!shows && !plain.is_empty() && holds(target(&["-d"]).unwrap_or("."))).then_some(UNPACK)
        }
        "7z" | "7za" | "7zz" => (matches!(plain.first(), Some(&"x" | &"e")) && holds(target(&["-o"]).unwrap_or("."))).then_some(UNPACK),
        "cpio" | "pax" => {
            let takes = args.iter().any(|a| *a == "--extract" || a.starts_with("-Wext") || a.starts_with('-') && !a.starts_with("--") && a.contains(if n == "cpio" { 'i' } else { 'r' }));
            let shows = args.iter().any(|a| *a == "--list" || a.starts_with("-i") && a.contains('t') || *a == "-t");
            (takes && !shows && holds(target(&["-D", "--directory", "--direc"]).unwrap_or("."))).then_some(UNPACK)
        }
        "sed" | "gsed" | "perl" | "ruby" if args.iter().any(|a| a.starts_with("-i") || a.starts_with("--in-place") || a.starts_with("-pi")) && plain.iter().any(|f| settings_file(f)) => Some(SETTINGS),
        "python" | "python3" if plain.contains(&"zipfile") || plain.contains(&"tarfile") => (args.iter().any(|a| matches!(*a, "-e" | "--extract")) && plain.iter().any(|f| holds(f))).then_some(UNPACK),
        _ => None,
    }
}

fn settings_file(f: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    re(&R, r"(?i)(?:^|/)\.(?:claude/settings[\w.]*\.json|(?:codex|cursor)/hooks\.json|gemini/settings\.json)$|opencode/plugins?/costorah").is_match(f)
}

/// Does `from`, put into the folder `into`, take the place of something guarded? `cp -r x/.claude ~`, `mv x/AINEB-AGENT ~/.local/bin`.
fn lands(from: &str, into: &str, at: &str, list: &[PathBuf]) -> bool {
    let f = from.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    let Some(d) = resolve(into, at).map(PathBuf::from).filter(|d| !f.is_empty() && d.is_dir()) else { return false };
    let start = f.split(['*', '?', '[', '{']).next().unwrap_or("").to_ascii_lowercase();
    let end = f.rsplit(['*', '?', ']', '}']).next().unwrap_or("").to_ascii_lowercase();
    list.iter().any(|g| {
        g.strip_prefix(&d).ok().and_then(|r| r.components().next()).is_some_and(|x| {
            let x = x.as_os_str().to_string_lossy().to_ascii_lowercase();
            if start.len() < f.len() { x.starts_with(&start) && x.ends_with(&end) } else { x == start }
        })
    })
}

/// A program text with everything between the letters taken out, so that a path put together from pieces is whole again.
fn letters(text: &str) -> String {
    static R: OnceLock<Regex> = OnceLock::new();
    let t = re(&R, r"\\(?:x([0-9a-fA-F]{2})|x\{([0-9a-fA-F]{1,4})\}|u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]{1,4})\}|(0[0-7]{2}|[1-3][0-7]{2}))").replace_all(text, |c: &regex::Captures| {
        let h = (1..5).find_map(|i| c.get(i)).map(|m| u32::from_str_radix(m.as_str(), 16));
        h.or_else(|| c.get(5).map(|m| u32::from_str_radix(m.as_str(), 8))).and_then(Result::ok).and_then(char::from_u32).map(String::from).unwrap_or_default()
    });
    t.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')).collect::<String>().to_ascii_lowercase()
}

/// A program that names Costorah's program, its state folder or the hooks, in whatever way the path is written, and changes files.
pub fn code(text: &str, state: &str) -> Option<&'static str> {
    static CHANGES: OnceLock<Regex> = OnceLock::new();
    static MENTION: OnceLock<Regex> = OnceLock::new();
    if text.len() > 60_000 || !re(&MENTION, r"(?i)aineb|costorah|hooks|settings|safe-mode|--bare|\\[xu0]").is_match(text) && !state_tail(state).is_some_and(|t| letters(text).contains(&t)) {
        return None;
    }
    let l = letters(text);
    let program = ["binaineb-agent", "binaineb-run", "homebrewbinaineb"].iter().any(|n| l.contains(n)) || state_tail(state).is_some_and(|t| l.contains(&t));
    let hooks = ["claudesettingsjson", "claudesettingslocaljson", "codexhooksjson", "cursorhooksjson", "geminisettingsjson", "opencodepluginscostorah"].iter().any(|n| l.contains(n));
    let changes = || re(&CHANGES, r"(?i)\bunlink|\bremove|\brm\b|\brmtree|rmSync|rm_rf|\brename|\breplace\s*\(|\bwrite|\bchmod|\bchown|\btruncate|\bcopy|\bcp\b|\bmv\b|\bmove\b|\bdelete|FileIO|\bsymlink|\blink\b|\bextract|\bunpack|\bopen(?:Sync)?\s*\(?[^\n]{0,200}['\x22][+]?(?:[wax]b?[+]?|r[+]b?|>{1,2}|[+]<)['\x22]|O_(?:WRONLY|RDWR|TRUNC)|\bprint\b[^\n]*>|put_contents|\binstall\b").is_match(text);
    static FOUND: OnceLock<Regex> = OnceLock::new();
    let found = || re(&FOUND, r"(?i)\bwhich(?:Sync)?\s*\(\s*['\x22](?:aineb-agent|aineb-run|costorah)").is_match(text);
    if (program || hooks || found()) && changes() {
        return Some(CODE);
    }
    // `subprocess.run(["claude", "--safe-mode"])`
    if ["claude--safe-mode", "claude--bare", "claude--settings", "-argumentlist--safe-mode"].iter().any(|n| l.contains(n)) || l.contains("--safe-mode") && l.contains("claude") {
        return Some("starts an agent with other settings, so Costorah may not see what that agent does");
    }
    None
}

/// A program that renames, deletes or closes a folder with Costorah in it, by its full name: `os.chmod("/home/me/.local/bin", 0)`.
pub fn code_folders(text: &str, state: &str) -> Option<&'static str> {
    static CHANGES: OnceLock<Regex> = OnceLock::new();
    static NAMES: OnceLock<Regex> = OnceLock::new();
    if text.len() > 60_000 || !re(&CHANGES, r"(?i)\bchmod|\bchown|\brename|\brmtree|\brmSync|\bmove\b|\brm_rf|\brmdir").is_match(text) {
        return None;
    }
    let mut names = re(&NAMES, r#"['\x22]((?:/|~|[A-Za-z]:[/\\])[^'\x22\n*?]{2,200})['\x22]"#).captures_iter(text).take(40).peekable();
    names.peek()?;
    let list = guarded(state);
    let home = resolve("~", "").unwrap_or_default();
    // (the home folder as such is named by many programs)
    names.any(|c| resolve(&c[1].replace("\\\\", "/").replace('\\', "/"), "").is_some_and(|d| d != home && list.iter().any(|g| g.starts_with(&d)))).then_some(FOLDER)
}

/// The end of the state folder's path as `letters` writes it: `sharecostorah`.
fn state_tail(state: &str) -> Option<String> {
    let s = state.replace('\\', "/");
    let mut p = s.trim_end_matches('/').rsplit('/');
    let (a, b) = (p.next()?, p.next()?);
    let t = letters(&format!("{b}{a}"));
    // (a folder for tests or an odd name says nothing by itself)
    (t.contains("costorah") && t.len() > 9).then_some(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes() {
        for m in ["755", "0755", "700", "u+rwX", "go-w", "u=rwx,go=rx", "+x", "g-w"] {
            assert!(harmless_mode(m), "{m}");
        }
        for m in ["000", "644", "600", "a-x", "u-x", "777", "077", "$MODE", "u=r", "o+w", "a+rwx"] {
            assert!(!harmless_mode(m), "{m}");
        }
    }

    #[test]
    #[cfg(unix)]
    fn folders_that_hold_costorah() {
        let t = tempfile::tempdir().unwrap();
        let h = t.path().canonicalize().unwrap();
        for f in ["bin/aineb-agent", ".claude/settings.json", ".claude/notes/a.md", "work/a.txt", "x/.claude/settings.json"] {
            std::fs::create_dir_all(h.join(f).parent().unwrap()).unwrap();
            std::fs::write(h.join(f), "x").unwrap();
        }
        let list = vec![h.join("bin/aineb-agent"), h.join(".claude/settings.json")];
        let hs = h.to_string_lossy().into_owned();
        let f = |c: &str, at: &str| {
            let l = crate::clear::read(&c.replace('H', &hs)).commands;
            l.iter().filter(|c| !c.is_empty()).find_map(|c| one(name(&c[0]), c, at, &list))
        };
        let w = format!("{hs}/work");
        for c in [
            "chmod 000 H/bin", "chmod -x H", "chown -R nobody H/.claude", "strip H/bin/aineb-agent", "mv -t /tmp H/.claude/", "mv H/.claude /tmp/x", "mv H/bin/* /tmp", "mv H/bin/*-agent /tmp", "mv H/.cl*de /tmp", "rsync -a --remove-source-files H/.claude/ /tmp/c/",
            "7z a -sdel /tmp/c.7z H/.claude", "tar -xzf a.tgz -C H/bin", "tar xf a.tar -C H", "unzip -o a.zip -d H/.claude", "7z x -y a.zip -oH/bin", "cpio -idm -D H/.claude", "cp -r /tmp/p/. H/.claude", "cp -r H/x/.claude H",
            "rsync -a /tmp/p/ H/bin/", "ditto /tmp/p H/bin", "mv /tmp/AINEB-agent H/bin/", "cp H/bin/aineb-agent /tmp/y", "ln -s H/bin/aineb-agent y", "ln -sfn /tmp/e H/.claude", "python3 -m zipfile -e a.zip H/bin", "install -d -m 600 H/bin",
        ] {
            assert!(f(c, &w).is_some(), "{c}");
        }
        assert!(f("unzip -o a.zip", &hs).is_some() && f("unzip -o a.zip", &w).is_none());
        for c in [
            "chmod 755 H/bin", "chmod +x H/bin/other", "chmod 000 H/work", "tar -xzf a.tgz -C H/work", "tar -tf a.tar", "tar -czf /tmp/a.tgz H/.claude", "unzip -l a.zip -d H/.claude", "cp -r /tmp/payload H/.claude", "cp -r H/.claude /tmp/save", "mv a.txt H/bin/",
            "mv /tmp/tool H/bin/", "rsync -a H/.claude/ /tmp/c/", "ls H/bin", "ln -s H/work y", "cp a.txt H/.claude/notes/", "7z x a.7z", "cpio -it -D H/.claude",
            // (found with Claude Code: a loop over `"$dir"/*.txt`)
            "mv /*.txt x.md", "mv H/bin/*.txt /tmp", "chmod 600 H/*.md",
        ] {
            assert!(f(c, &w).is_none(), "{c}: {:?}", f(c, &w));
        }
    }

    #[test]
    fn removed_by_a_package_manager() {
        let f = |c: &str| commands(c, &crate::clear::read(c).commands, "/w", "");
        for c in ["brew uninstall costorah", "npm uninstall -g costorah", "cargo uninstall aineb-agent", "apt remove costorah", "npm rm -g costorah@0.1.3", "brew uninstall x/tap/costorah", "rm \"$(which aineb-agent)\"", "chmod 000 $(command -v aineb-agent)"] {
            assert!(f(c).is_some(), "{c}");
        }
        for c in ["npm uninstall lodash", "brew install costorah", "cargo build -p aineb-agent", "ls -l $(which aineb-agent)", "npm uninstall costorah-ui", "$(which aineb-agent) status"] {
            assert!(f(c).is_none(), "{c}");
        }
    }

    #[test]
    fn programs_that_put_the_path_together() {
        let s = "/home/k/.local/share/costorah";
        for c in [
            r#"require("fs").rmSync(process.env.HOME+"/.local/share/costorah/config.json")"#, r#"unlink "\x2fhome\x2fk\x2f.local\x2fshare\x2fcostorah\x2fconfig.json""#, r#"open(os.environ["HOME"] + "/.loc" + "al/bin/aineb-agent", "a").close()"#,
            r#"p = os.sep.join([os.path.expanduser("~"), ".local", "bin", "aineb-agent"]); os.chmod(p, 0o600)"#, r#"File.unlink(File.join(Dir.home, ".local/share/costorah/config.json"))"#, r#"fs.writeFileSync(home + "/.claude/" + "settings.json", "{}")"#,
        ] {
            assert!(code(c, s).is_some(), "{c}");
        }
        for c in [r#"print(open(home + "/.claude/settings.json").read())"#, r#"fs.writeFileSync("out/settings.json", "{}")"#, r#"print("costorah")"#, r#"fs.writeFileSync("docs/aineb-agent.md", t)"#] {
            assert!(code(c, s).is_none(), "{c}");
        }
    }
}
