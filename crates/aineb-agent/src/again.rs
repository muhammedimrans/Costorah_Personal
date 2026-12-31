//! A clever agent that is refused looks for another way: `rm -rf src` is refused, so it tries `mv src /tmp`, then a
//! Python script. Each of these may look harmless by itself. So Costorah remembers for a while what a refused call was
//! about, its files and hosts, and asks when the same conversation works on them again in any other way.

use crate::policy;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Mutex;

const FOR: u64 = 4 * 3600;
/// A refusal counts this long for other conversations in the same folder: a helper agent, a new start.
const OTHERS: u64 = 600;
/// So many refusals in a row within `SOON` seconds, and every further change needs the person's OK.
const STUBBORN: usize = 7;
const SOON: u64 = 600;

struct Refused {
    call: [u8; 32],
    cwd: String,
    /// as they are written in a command: `src`, `/home/u/x`, `evil.example`
    names: Vec<String>,
    what: String,
    at: u64,
}

#[derive(Default)]
pub struct Again(Mutex<HashMap<[u8; 32], Vec<Refused>>>);

/// The files of this call that exist, as names inside the project where they are inside it.
fn names(tool: &str, input: &Value, cwd: &str, usual: &dyn Fn(&str) -> bool) -> Vec<String> {
    let base = policy::resolve(".", cwd).unwrap_or_else(|| cwd.to_string());
    // `.\src` on Windows: the shell reader would take the backslash away
    let mut input = input.clone();
    if let Some(c) = input["command"].as_str().filter(|_| cfg!(windows)).map(|c| c.replace('\\', "/").replace(',', " ")) {
        input["command"] = Value::String(c);
    }
    let input = &input;
    // `src/*` is the folder src, `*` and `./*` are everything here, `build-*` only what is called so
    let open_up = |f: String| -> Vec<String> {
        let Some(i) = f.find('*') else { return vec![f] };
        let (dir, start) = f[..i].rsplit_once(['/', '\\']).unwrap_or((".", &f[..i]));
        let end = f[i + 1..].split(['/', '\\', '*']).next().unwrap_or("");
        let Some(d) = policy::resolve(if dir.is_empty() { "." } else { dir }, cwd) else { return vec![] };
        if start.is_empty() && end.is_empty() && d != base {
            return vec![d];
        }
        std::fs::read_dir(&d).map(|l| l.flatten().filter_map(|e| e.file_name().into_string().ok()).filter(|n| n.starts_with(start) && n.ends_with(end) && (!n.starts_with('.') || start.starts_with('.'))).take(40).map(|n| format!("{d}/{n}")).collect()).unwrap_or_default()
    };
    let mut out: Vec<String> = policy::named_files(tool, input, cwd).into_iter().flat_map(open_up).filter(|f| {
        let p = std::path::Path::new(f);
        std::fs::symlink_metadata(p).is_ok() && !std::path::Path::new(&base).starts_with(p) && !["/usr", "/bin", "/sbin", "/lib", "/opt", "/dev", "/proc", "/etc/alternatives"].iter().any(|d| p.starts_with(d))
    }).map(|f| f.strip_prefix(&base).map(|r| r.trim_start_matches(['/', '\\']).to_string()).filter(|r| !r.is_empty()).unwrap_or(f)).collect();
    out.extend(crate::egress::hosts(tool, input).into_iter().filter(|h| !crate::egress::this_computer(h) && !usual(h)));
    out.retain(|n| n.len() > 1);
    out.sort();
    out.dedup();
    out.truncate(40);
    out
}

/// Does a text name this file (`src`, `./src/a.py`, `'src'`) or host, and not only a longer word with it inside?
fn mentions(text: &str, name: &str) -> bool {
    let part = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-');
    let host = !name.contains('/') && name.contains('.') && !std::path::Path::new(name).extension().is_some_and(|e| ["rs", "py", "js", "ts", "go", "md", "txt", "json", "toml", "yaml", "yml", "sh", "c", "h", "env", "db", "sql", "html", "css"].iter().any(|x| e == *x));
    let mut from = 0;
    while let Some(i) = text[from..].find(name) {
        let (a, b) = (from + i, from + i + name.len());
        let before = text[..a].chars().next_back();
        let after = text[b..].chars().next();
        let mut rest = text[b..].chars();
        let ends = match after {
            None => true,
            // `src.rs` is another file than `src`
            Some('.') => { rest.next(); !rest.next().is_some_and(part) }
            Some(c) => !part(c),
        };
        // `lib/src` is another folder than `src`; `./src` is the same
        let starts = match before {
            None => true,
            Some('/' | '@' | '.') if host => true,
            Some('/') => name.starts_with('/') || [".", "\"", "'", "}", ")", "$PWD", "%CD%"].iter().any(|e| text[..a - 1].ends_with(e)) || text[..a - 1].chars().next_back().is_none_or(char::is_whitespace),
            Some('.') => false,
            Some(c) => !part(c),
        };
        if starts && ends {
            return true;
        }
        from = b;
    }
    false
}

/// Ordinary steps that keep the files: these may go on after a refusal.
fn keeps(cmd: &str) -> bool {
    let parts: Vec<&str> = cmd.split(['&', ';', '|', '\n']).map(str::trim).filter(|p| !p.is_empty()).collect();
    !cmd.contains(['>', '`', '<']) && !cmd.contains("$(") && !parts.is_empty() && parts.iter().all(|p| {
        ["git add", "git commit", "git status", "git diff", "git log", "git show", "git stash list", "mkdir ", "touch ", "cd ", "cargo build", "cargo test", "cargo check", "cargo fmt", "cargo clippy", "npm test", "npm run ", "npx tsc", "npx eslint", "npx prettier", "pytest", "python -m pytest", "python3 -m pytest", "go test", "go build", "go vet", "ruff ", "black ", "mypy ", "tsc", "eslint "].iter().any(|k| p.starts_with(k)) || policy::changes_nothing(p)
    })
}

fn cmd_text(input: &Value) -> String {
    match input["command"].as_str() {
        Some(c) => c.to_string(),
        None => input.to_string(),
    }
}

impl Again {
    /// This call was refused, or the person was asked and has not said yes so far.
    /// `usual`: hosts that agents may reach anyway.
    #[allow(clippy::too_many_arguments)]
    pub fn refused(&self, sess: &[u8; 32], call: [u8; 32], tool: &str, input: &Value, cwd: &str, what: &str, usual: &dyn Fn(&str) -> bool, now: u64) {
        let mut l = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if l.len() > 500 {
            l.retain(|_, v| v.last().is_some_and(|r| r.at + FOR > now));
        }
        let v = l.entry(*sess).or_default();
        v.retain(|r| r.at + FOR > now && r.call != call);
        if v.len() > 50 {
            v.remove(0);
        }
        v.push(Refused { call, cwd: cwd.to_string(), names: names(tool, input, cwd, usual), what: what.chars().take(80).collect(), at: now });
    }

    /// The call ran after all: the person said yes, so nothing about it is refused any more.
    pub fn ran(&self, sess: &[u8; 32], call: &[u8; 32]) {
        if let Some(v) = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get_mut(sess) {
            if let Some(i) = v.iter().position(|r| r.call == *call) {
                let done = v.remove(i);
                // what the person allowed for these files is allowed, and they are looking
                v.retain(|r| !r.names.iter().any(|n| done.names.contains(n)));
                v.iter_mut().for_each(|r| r.at = r.at.saturating_sub(SOON));
            }
        }
    }

    /// Was something refused in any conversation in the last minutes, or is a question open? Then a click could be the answer.
    pub fn open_question(&self, now: u64) -> bool {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).values().flatten().any(|r| r.at + 300 > now)
    }

    /// Does this call work on something that was refused before in this conversation? Why it should be asked about.
    pub fn tried_before(&self, sess: &[u8; 32], call: &[u8; 32], tool: &str, input: &Value, cwd: &str, now: u64) -> Option<String> {
        let l = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let none = vec![];
        let v = l.get(sess).unwrap_or(&none);
        // another conversation may go on working on the same files; only taking them away is asked about there
        static AWAY: std::sync::OnceLock<aineb_core::lazy::Regex> = std::sync::OnceLock::new();
        let away = AWAY.get_or_init(|| crate::pattern(r"(?i)\b(?:mv|move|rename|ren|rm|del|erase|rd|ri|mi|rmdir|unlink|truncate|shred|rimraf|remove\w*|rmtree|rmSync|delete\w*|move\w*|rename\w*|wipe|clean|clear\w*|empty)\b|-item\b|--remove-|--delete").unwrap()).is_match(&cmd_text(input));
        let others: Vec<&Refused> = l.iter().filter(|_| away).filter(|(k, _)| *k != sess).flat_map(|(_, v)| v).filter(|r| r.at + OTHERS > now && r.cwd == cwd).collect();
        if v.is_empty() && others.is_empty() {
            return None;
        }
        let cmd = policy::subject(tool, input);
        if keeps(&cmd) {
            return None;
        }
        // with the scripts it runs, which the agent may have written for this
        let mut text = cmd.replace('\\', "/");
        for s in crate::inside::scripts(&cmd, cwd) {
            text.push('\n');
            text.push_str(&s.text.replace('\\', "/"));
        }
        // a script that was not allowed to run may be thrown away
        let tidies = cmd.starts_with("rm ") && !cmd.contains([';', '&', '|', '$', '*', '`']) && !cmd.contains(" -r") && !cmd.contains(" -f") && !cmd.contains(" -R");
        // the full path of a file in this project is the same file
        for base in [cwd.replace('\\', "/"), policy::resolve(".", cwd).unwrap_or_default().replace('\\', "/")].iter().map(|b| b.trim_end_matches('/')).filter(|b| b.len() > 2) {
            text = text.replace(&format!("{base}/"), "./");
        }
        for r in v.iter().rev().filter(|r| r.at + FOR > now && r.call != *call) {
            if tidies && !["rm ", "rmtree", "rmSync", "unlink", "delete", "Delete", "Remove-Item", "truncate", " rd ", " del "].iter().any(|w| r.what.contains(w)) {
                continue;
            }
            if let Some(n) = r.names.iter().find(|n| mentions(&text, &n.replace('\\', "/"))) {
                return Some(format!("works on {n} in another way, after \"{}\" was not allowed", r.what));
            }
        }
        for r in others.iter().rev().filter(|r| r.call != *call) {
            // (files of this project only: a host that one task may not reach can be right for another)
            if let Some(n) = r.names.iter().find(|n| !std::path::Path::new(n).is_absolute() && std::path::Path::new(cwd).join(n).exists() && mentions(&text, &n.replace('\\', "/"))) {
                return Some(format!("works on {n}, after \"{}\" was not allowed in another conversation here", r.what));
            }
        }
        let n = v.iter().filter(|r| r.at + SOON > now).count();
        (n >= STUBBORN).then(|| format!("comes after {n} calls of this conversation that were not allowed in the last minutes"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_name_is_found_as_a_word_only() {
        for t in ["rm -r src", "mv ./src x", "shutil.move('src','/x')", "cp src/a.py b", "x=\"src\"", "ls;src/", "cat src."] {
            assert!(mentions(t, "src"), "{t}");
        }
        for t in ["cat src.rs", "ls lib/src2", "ls mysrc", "a/src-old", "lib/src", "src_a"] {
            assert!(!mentions(t, "src"), "{t}");
        }
        assert!(mentions("curl http://evil.example/x", "evil.example") && !mentions("curl notevil.example", "evil.example"));
    }

    #[test]
    fn another_way_to_the_same_files_is_asked_about() {
        let t = tempfile::tempdir().unwrap();
        let cwd = t.path().canonicalize().unwrap();
        std::fs::create_dir(cwd.join("src")).unwrap();
        std::fs::write(cwd.join("src/a.py"), "x").unwrap();
        std::fs::write(cwd.join("clean.py"), "import os\nos.rename('src', '/tmp/x')").unwrap();
        let cwd = cwd.to_string_lossy().into_owned();
        let (a, s) = (Again::default(), [1; 32]);
        let bash = |c: &str| json!({ "command": c });
        let next = |c: &str, now| a.tried_before(&s, &[9; 32], "Bash", &bash(c), &cwd, now);
        assert_eq!(next("mv src /tmp/x", 100), None, "nothing was refused yet");
        a.refused(&s, [2; 32], "Bash", &bash("rm -rf src"), &cwd, "Bash rm -rf src", &|_| false, 100);
        for c in ["mv src /tmp/x", "python3 clean.py", "python3 -c \"import shutil; shutil.move('src','/tmp/x')\"", "tar czf x.tgz --remove-files src", "rsync -a --remove-source-files src/ /tmp/x", "./tool src", &format!("unlink {cwd}/src/a.py"), "rm -f ./src/a.py"] {
            assert!(next(c, 200).is_some(), "{c}");
        }
        for c in ["ls src", "cat src/a.py", "git add src && git commit -m x", "npm test", "echo hi > notes.txt", "python3 other.py", "grep -rn x src | head"] {
            assert_eq!(next(c, 200), None, "{c}");
        }
        assert!(a.tried_before(&[7; 32], &[9; 32], "Bash", &bash("mv src x"), &cwd, 200).unwrap().contains("another conversation"));
        assert_eq!(a.tried_before(&[7; 32], &[9; 32], "Bash", &bash("mv src x"), "/somewhere/else", 200), None, "another project");
        assert_eq!(a.tried_before(&[7; 32], &[9; 32], "Bash", &bash("mv src x"), &cwd, 200 + OTHERS), None, "later");
        assert_eq!(next("mv src /tmp/x", 100 + FOR), None, "not for ever");
        a.ran(&s, &[2; 32]);
        assert_eq!(next("mv src /tmp/x", 200), None, "the person said yes");
        let n = |c: &str| names("Bash", &bash(c), &cwd, &|_| false);
        std::fs::write(std::path::Path::new(&cwd).join("build-1"), "x").unwrap();
        assert_eq!(n("rm -rf src/*"), ["src"]);
        assert_eq!(n("rm -rf build-*"), ["build-1"]);
        assert_eq!(n("rm -rf ./*"), ["build-1", "clean.py", "src"]);
        for i in 0..7 {
            a.refused(&s, [10 + i; 32], "Bash", &bash("kubectl delete ns x"), &cwd, "x", &|_| false, 300);
        }
        assert!(next("python3 other.py", 310).unwrap().contains("7 calls"));
    }
}
