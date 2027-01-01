//! Files outside the project that a command names: a letter in `Documents`, a page of another project, everything when the
//! agent was started in the home folder itself. They are copied before the command runs, so that `undo` covers them too.
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use aineb_core::lazy::Regex;
use serde_json::Value;

const MOST: usize = 200;

struct Finder<'a> {
    root: Option<&'a Path>,
    state: &'a Path,
    tries: usize,
    seen: HashSet<String>,
    out: Vec<PathBuf>,
}

/// Existing files outside the project (`root`) that this call names or whose folder it names.
pub fn outside(tool: &str, input: &Value, cwd: &str, root: Option<&Path>, state: &Path) -> Vec<PathBuf> {
    let mut f = Finder { root, state, tries: 400, seen: HashSet::new(), out: vec![] };
    for k in ["file_path", "notebook_path", "path", "target_file", "filePath"] {
        if let Some(p) = input[k].as_str() {
            f.name(p, cwd, false);
        }
    }
    if tool.starts_with("mcp__") {
        // `move_file { source, destination }`, `edit_files { paths: [...] }`: whatever they call it
        for v in input.as_object().into_iter().flat_map(|o| o.values()) {
            for p in std::iter::once(v).chain(v.as_array().into_iter().flatten().take(50)).filter_map(|v| v.as_str()).filter(|p| p.len() < 600 && p.contains(['/', '\\']) && !p.contains('\n')) {
                f.name(p, cwd, false);
            }
        }
    }
    let Some(cmd) = input["command"].as_str().filter(|c| c.len() < 100_000 && !c.starts_with("*** Begin Patch")) else { return f.out };
    let mut bases = vec![cwd.to_string()];
    let mut texts = vec![];
    let mut commands = vec![];
    // the command, the scripts it runs and what stands behind `npm run x`
    let scripts = crate::inside::scripts(cmd, cwd).into_iter().take(5).map(|s| (s.kind, s.text));
    for (kind, t) in std::iter::once((if tool == "PowerShell" { crate::inside::Kind::Windows } else { crate::inside::Kind::Unix }, cmd.to_string())).chain(scripts) {
        if kind != crate::inside::Kind::Code {
            // (Codex and others call it "Bash" on Windows too)
            if kind == crate::inside::Kind::Unix {
                let clear = crate::clear::read_in(&if cfg!(windows) { t.replace('\\', "/") } else { t.clone() }, cwd);
                commands.extend(clear.commands);
                // the program inside `python -c "..."`
                texts.extend(clear.code.into_iter().take(5));
            }
            if cfg!(windows) || kind == crate::inside::Kind::Windows {
                let clear = crate::clear_win::read(&t.replace('\\', "/"));
                commands.extend(clear.commands);
                texts.extend(clear.inner.into_iter().take(5));
            }
        }
        texts.push(t);
    }
    for c in commands.iter().filter(|c| c.len() > 1) {
        if matches!(c[0].to_ascii_lowercase().as_str(), "cd" | "pushd" | "chdir" | "set-location" | "sl" | "push-location") {
            if let Some(d) = c[1..].iter().find(|a| !a.starts_with('-')).and_then(|a| crate::policy::resolve(&home_first(a), &bases[bases.len() - 1])).filter(|d| bases.len() < 6 && Path::new(d).is_dir()) {
                bases.push(d);
            }
        }
    }
    for w in commands.iter().flatten().take(600).filter(|w| w.len() < 600 && !w.contains('\n')) {
        let w = w.rsplit_once('=').filter(|(k, _)| !k.contains('/')).map_or(w.as_str(), |(_, v)| v);
        if !w.starts_with('-') {
            for b in &bases {
                f.name(w, b, true);
            }
        }
    }
    // what stands in a program: `open('/home/me/a.txt', 'w')`, `os.path.join(home, 'Documents', 'a.txt')`
    static HOME: OnceLock<Regex> = OnceLock::new();
    static QUOTED: OnceLock<Regex> = OnceLock::new();
    static PLAIN: OnceLock<Regex> = OnceLock::new();
    let home = HOME.get_or_init(|| crate::pattern(r"(?i)expanduser|\bhomedir\b|\bhome\s*\(\)|\bhome_dir\b|\bHOME\b|USERPROFILE|UserProfile|Dir\.home").unwrap());
    let quoted = QUOTED.get_or_init(|| crate::pattern(r#"'([^'\n]{1,240})'|"([^"\n]{1,240})""#).unwrap());
    let plain = PLAIN.get_or_init(|| crate::pattern(r"(?:~|\$\{?HOME\}?|\$env:USERPROFILE|%USERPROFILE%|\b[A-Za-z]:)?(?:[/\\]+[\w.@+,()\x20-]*[\w@+)-])+").unwrap());
    static UP: OnceLock<Regex> = OnceLock::new();
    static HERE: OnceLock<Regex> = OnceLock::new();
    let up = UP.get_or_init(|| crate::pattern(r#""[^"\n]*?((?:\.{1,2}[/\\])*\.\.(?:[/\\][^"\n;]*)?)"|'[^'\n]*?((?:\.{1,2}[/\\])*\.\.(?:[/\\][^'\n;]*)?)'|[@=<(\s]((?:\.{1,2}[/\\])*\.\.[/\\][^\s'"<>|;&,)]*)"#).unwrap());
    let here = HERE.get_or_init(|| crate::pattern(r"(?i)(?:\$\{?PWD\}?|\$\(\s*pwd\s*\)|%CD%)[/\\]").unwrap());
    let user = crate::state::home().to_string_lossy().into_owned();
    // a program between double quotes, as PowerShell passes it on: `python -c "... 'Documents' ..."`
    static OUTER: OnceLock<Regex> = OnceLock::new();
    let outer = OUTER.get_or_init(|| crate::pattern(r#""([^"\n]{12,})""#).unwrap());
    // (the longest length is checked here: as part of the pattern it took 19 MB)
    texts.extend(outer.captures_iter(cmd).map(|c| c[1].to_string()).filter(|t| t.len() <= 4000 && t.contains('\'') && t.contains('(')).take(5).collect::<Vec<_>>());
    for t in &texts {
        let mut b: Vec<String> = bases.clone();
        if home.is_match(t) {
            b.push(user.clone());
        }
        // a path in code starts somewhere else than here only when the code says so
        let from = usize::from(root.is_some() && b.len() > 1);
        for q in quoted.captures_iter(t).filter_map(|c| c.get(1).or(c.get(2))).take(200) {
            let q = q.as_str().replace(r"\\", r"\");
            let q = q.trim_start_matches(['/', '\\']);
            if q.is_empty() || q.contains(['\n', ';', '(', '{', '$', '|']) {
                continue;
            }
            for i in from..b.len() {
                let Some(p) = crate::policy::resolve(&slashes(q), &b[i]).filter(|_| f.tries > 0) else { continue };
                f.tries -= 1;
                if b.len() < 8 && !b.contains(&p) && Path::new(&p).is_dir() {
                    b.push(p.clone());
                }
                f.name(&p, "", true);
            }
        }
        // `-F file=@../../Documents/a.pdf`, `D=../notes`, `<../a.txt`: a sign of the program stands before the name
        for c in up.captures_iter(&here.replace_all(t, "./")).take(100) {
            for b in &bases {
                f.name(c.get(1).or(c.get(2)).or(c.get(3)).map_or("", |m| m.as_str()), b, true);
            }
        }
        for m in plain.find_iter(t).take(200) {
            // `~/My Files/a.txt is` : the words after the name do not belong to it
            let mut p = slashes(m.as_str());
            for _ in 0..4 {
                f.name(&p, cwd, true);
                let Some((a, _)) = p.rsplit_once(' ') else { break };
                p = a.trim_end().to_string();
            }
        }
    }
    f.out
}

fn slashes(p: &str) -> String {
    if cfg!(windows) { p.replace("\\\\", "/").replace('\\', "/") } else { p.to_string() }
}

fn home_first(p: &str) -> String {
    for h in ["$env:USERPROFILE", "${env:USERPROFILE}", "%USERPROFILE%", "$env:HOME", "$HOME", "${HOME}"] {
        if p.len() >= h.len() && p.is_char_boundary(h.len()) && p[..h.len()].eq_ignore_ascii_case(h) {
            return format!("~{}", &p[h.len()..]);
        }
    }
    p.to_string()
}

impl Finder<'_> {
    fn name(&mut self, p: &str, base: &str, folders: bool) {
        let p = home_first(&slashes(p.trim_matches(['"', '\''])));
        // a plain name in the project's own folder is the project's
        let away = p.starts_with(['/', '~']) || p.contains("..") || p.as_bytes().get(1) == Some(&b':');
        // (another computer's files are not looked at: it may not answer, and would learn the name)
        if p.is_empty() || p.starts_with("//") || p.starts_with(r"\\") || p.contains("://") || self.tries == 0 || self.out.len() >= MOST || !away && self.root.is_some_and(|r| Path::new(base).starts_with(r)) || !self.seen.insert(format!("{base}\0{p}")) {
            return;
        }
        self.tries -= 1;
        if p.contains(['*', '?']) {
            let Some((d, n)) = p.rsplit_once('/').or(Some(("", p.as_str()))).filter(|(d, _)| !d.contains(['*', '?'])) else { return };
            let Some(d) = (if d.is_empty() && !p.starts_with('/') { Some(base.to_string()) } else { crate::policy::resolve(d, base) }) else { return };
            let Ok(pat) = Regex::new(&format!("^{}$", regex::escape(n).replace(r"\*", ".*").replace(r"\?", "."))) else { return };
            for e in std::fs::read_dir(d).into_iter().flatten().flatten().take(2000) {
                if e.file_name().to_str().is_some_and(|x| pat.is_match(x) && (n.starts_with('.') || !x.starts_with('.'))) {
                    self.take(e.path());
                }
            }
            return;
        }
        let Some(p) = crate::policy::resolve(&p, base).map(PathBuf::from) else { return };
        match std::fs::symlink_metadata(&p) {
            Ok(m) if m.is_file() => self.take(p),
            Ok(m) if m.is_dir() && folders => self.folder(p),
            _ => {}
        }
    }

    /// Not a home folder as a whole, not a hidden folder of a program, nothing of the system.
    fn folder(&mut self, p: PathBuf) {
        let home = crate::state::home();
        let home = home.canonicalize().map(crate::state::plain_path).unwrap_or(home);
        let own = p.strip_prefix(&home).map_or_else(|_| crate::papers::elsewhere(&format!("{}/x", p.to_string_lossy().trim_end_matches(['/', '\\'])), true), |r| r.components().next().is_some_and(|c| !c.as_os_str().to_string_lossy().starts_with('.')));
        if !own || !self.worth(&p) || !self.seen.insert(slashes(&p.to_string_lossy())) {
            return;
        }
        let (mut todo, mut n) = (vec![p], 0);
        while let Some(d) = todo.pop() {
            for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
                n += 1;
                if n > 1000 || self.out.len() >= MOST {
                    return;
                }
                let Ok(k) = e.file_type() else { continue };
                if k.is_dir() {
                    if !crate::policy::made_by_tools(&e.file_name().to_string_lossy()) && e.file_name() != ".git" {
                        todo.push(e.path());
                    }
                } else if k.is_file() {
                    self.take(e.path());
                }
            }
        }
    }

    fn worth(&self, p: &Path) -> bool {
        const NOT: &[&str] = &["/dev/", "/proc/", "/sys/", "/run/", "/usr/", "/bin/", "/sbin/", "/lib", "/boot/", "/snap/", "/System/", "/nix/"];
        let t = p.to_string_lossy().replace('\\', "/");
        let l = t.to_ascii_lowercase();
        !(self.root.is_some_and(|r| p.starts_with(r)) || p.starts_with(self.state) || crate::policy::is_secret_path(&t) || crate::policy::temporary(&t) || NOT.iter().any(|n| t.starts_with(n)) && !t.starts_with("/run/media/"))
            && !["/appdata/local/", "/library/caches/", "/.cache/", "/.npm/", "/.cargo/", "/.rustup/"].iter().any(|n| l.contains(n))
            && !(cfg!(windows) && (l.get(1..11) == Some(":/windows/") || l.get(1..16) == Some(":/program files")))
            && !p.components().any(|c| crate::policy::made_by_tools(&c.as_os_str().to_string_lossy()))
    }

    fn take(&mut self, p: PathBuf) {
        if self.out.len() < MOST && self.worth(&p) && self.seen.insert(format!("f\0{}", slashes(&p.to_string_lossy()))) && std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) {
            self.out.push(p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_outside_the_project_are_found() {
        let d = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let d = crate::state::plain_path(d.path().canonicalize().unwrap());
        let (p, o) = (d.join("proj"), d.join("other dir"));
        std::fs::create_dir_all(p.join("src")).unwrap();
        std::fs::create_dir_all(&o).unwrap();
        for f in [p.join("a.txt"), o.join("b.txt"), o.join("c.txt"), o.join(".env")] {
            std::fs::write(f, "x").unwrap();
        }
        let cwd = p.to_str().unwrap().replace('\\', "/");
        let n = |c: &str, root: Option<&Path>| {
            let mut l: Vec<String> = outside("Bash", &serde_json::json!({ "command": c }), &cwd, root, Path::new("/nowhere")).iter().map(|f| f.file_name().unwrap().to_string_lossy().into_owned()).collect();
            l.sort();
            l.join(" ")
        };
        let ob = o.join("b.txt").to_str().unwrap().replace('\\', "/");
        assert_eq!(n("rm a.txt src/x", Some(&p)), "");
        assert_eq!(n("rm a.txt", None), "a.txt");
        assert_eq!(n("echo > '../other dir/b.txt'", Some(&p)), "b.txt");
        assert_eq!(n("cp a.txt ../other\\ dir/*.txt", Some(&p)), if cfg!(windows) { "" } else { "b.txt c.txt" });
        // (below the home folder the whole folder is kept, elsewhere the named file; never the secrets)
        let l = n("cd '../other dir' && rm b.txt .env", Some(&p));
        assert!(l == "b.txt" || l == "b.txt c.txt", "{l}");
        assert_eq!(n(&format!("python3 -c \"open('{ob}','w')\""), Some(&p)), "b.txt");
        assert_eq!(n(&format!("dd if=/dev/null of='{ob}'"), Some(&p)), "b.txt");
        let w = outside("Write", &serde_json::json!({ "file_path": ob, "content": "" }), &cwd, Some(&p), Path::new("/nowhere"));
        assert_eq!(w.len(), 1);
        let m = |v: serde_json::Value| outside("mcp__files__move_file", &v, &cwd, Some(&p), Path::new("/nowhere")).len();
        assert_eq!(m(serde_json::json!({ "source": ob, "destination": "/x" })), 1);
        assert_eq!(m(serde_json::json!({ "paths": [ob, o.join("c.txt").to_str().unwrap()] })), 2);
        assert_eq!(m(serde_json::json!({ "text": "a/b", "n": 3 })), 0);
    }
}
