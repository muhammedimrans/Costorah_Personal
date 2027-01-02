//! A waiting time for new package versions. Most harmful versions are found and taken down within days, so a package
//! manager that leaves out what was published only just now keeps most of them away
//! (https://nesbitt.io/2026/03/04/package-managers-need-to-cool-down). The managers have the setting built in; Costorah
//! offers to switch it on, and asks when an agent wants to shorten it or switch it off.
//!
//! npm, pnpm, Bun and Yarn take it for the whole account without side effects. pip and uv have some (measured with pip 24.0 to
//! 26.3.1 and uv 0.8.0 to 0.14.0), so they are only set when the person asks for it, and not when one of these is seen:
//! pip 26.0 refuses to run with a number of days, uv before 0.9.17 too, and both find nothing in a company's own index that
//! does not tell when a file was uploaded. For uv the setting goes under `[pip]` (`uv pip install`): at the top of the file it
//! would also be written into the lock file of every project.

use aineb_core::lazy::Regex;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

/// offered by setup, and the least that is not asked about
pub const DAYS: u32 = 3;
const SHORTER: &str = "switches off or shortens the waiting time for new packages, which keeps out versions that were published only days ago and may be harmful";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tool {
    Npm,
    Pnpm,
    Yarn,
    Bun,
    Pip,
    Uv,
}

#[derive(Debug, PartialEq)]
pub enum State {
    /// this version has no such setting
    TooOld(String),
    Off,
    /// so many days
    Waits(f64),
}

impl Tool {
    pub const ALL: [Tool; 6] = [Tool::Npm, Tool::Pnpm, Tool::Yarn, Tool::Bun, Tool::Pip, Tool::Uv];

    /// Only when the person asks for these.
    pub fn python(self) -> bool {
        matches!(self, Tool::Pip | Tool::Uv)
    }

    pub fn name(self) -> &'static str {
        match self {
            Tool::Npm => "npm",
            Tool::Pnpm => "pnpm",
            Tool::Yarn => "yarn",
            Tool::Bun => "bun",
            Tool::Pip => "pip",
            Tool::Uv => "uv",
        }
    }

    /// The first version with the setting.
    fn since(self) -> [u32; 3] {
        match self {
            Tool::Npm => [11, 10, 0],
            Tool::Pnpm => [10, 16, 0],
            Tool::Yarn => [4, 10, 0],
            Tool::Bun => [1, 3, 0],
            Tool::Pip => [26, 1, 0],
            Tool::Uv => [0, 9, 17],
        }
    }

    fn run(self, args: &[&str]) -> Option<String> {
        let p = crate::install::program(self.name()).or_else(|| crate::install::program("pip3").filter(|_| self == Tool::Pip))?;
        says(&p, args)
    }

    /// `None`: not installed here.
    pub fn state(self) -> Option<State> {
        let v = self.run(&["--version"])?;
        // (`pip 26.1 from /usr/lib/...` has two numbers)
        let v = v.split(" from ").next().unwrap_or(&v).trim_start_matches("pip ").trim_start_matches("uv ").split(' ').next().unwrap_or(&v).to_string();
        let version = crate::install::version_of(&v).or_else(|| crate::install::version_of(&format!("{v}.0")))?;
        if version < self.since() {
            return Some(State::TooOld(v));
        }
        let days = match self {
            Tool::Npm => self.run(&["config", "get", "min-release-age"])?.parse::<f64>().ok(),
            Tool::Pnpm => self.run(&["config", "get", "minimumReleaseAge"])?.parse::<f64>().ok().map(|m| m / 1440.0),
            Tool::Yarn => self.run(&["config", "get", "npmMinimalAgeGate"]).and_then(|t| t.lines().last().and_then(|l| l.trim().parse::<f64>().ok())).map(|m| m / 1440.0),
            Tool::Bun => std::fs::read_to_string(bunfig()).ok().and_then(|t| bun_seconds(&t)).map(|s| s / 86400.0),
            Tool::Pip => self.run(&["config", "get", "global.uploaded-prior-to"]).and_then(|t| in_days("pip", &t)),
            Tool::Uv => std::fs::read_to_string(uv_toml()).ok().and_then(|t| toml_line(&t, UV.0, UV.1)).and_then(|t| in_days("uv", &t)),
        };
        Some(days.filter(|d| *d > 0.0).map_or(State::Off, State::Waits))
    }

    /// Days, or nothing to take the setting out again.
    pub fn set(self, days: Option<u32>) -> Result<(), String> {
        let ok = |r: Option<String>| r.map(|_| ()).ok_or_else(|| format!("{} did not take the setting", self.name()));
        match (self, days) {
            (Tool::Npm, Some(d)) => ok(self.run(&["config", "set", &format!("min-release-age={d}"), "--location=user"])),
            (Tool::Npm, None) => ok(self.run(&["config", "delete", "min-release-age", "--location=user"])),
            (Tool::Pnpm, Some(d)) => ok(self.run(&["config", "set", "--location=global", "minimumReleaseAge", &(d * 1440).to_string()])),
            (Tool::Pnpm, None) => ok(self.run(&["config", "delete", "--location=global", "minimumReleaseAge"])),
            (Tool::Yarn, Some(d)) => ok(self.run(&["config", "set", "--home", "npmMinimalAgeGate", &format!("{d}d")])),
            (Tool::Yarn, None) => ok(self.run(&["config", "unset", "--home", "npmMinimalAgeGate"])),
            (Tool::Bun, d) => write_toml(&bunfig(), BUN, d.map(|d| (u64::from(d) * 86400).to_string())),
            (Tool::Pip, Some(d)) => ok(self.run(&["config", "--user", "set", "global.uploaded-prior-to", &format!("P{d}D")])),
            (Tool::Pip, None) => ok(self.run(&["config", "--user", "unset", "global.uploaded-prior-to"])),
            (Tool::Uv, d) => write_toml(&uv_toml(), UV, d.map(|d| format!("\"{d} days\""))),
        }
    }
}

fn says(p: &Path, args: &[&str]) -> Option<String> {
    let mut c = Command::new(p);
    // in a folder without a project, so that only the account's own settings count
    c.args(args).current_dir(crate::state::state_dir()).stdin(Stdio::null()).stderr(Stdio::null());
    c.env_remove("npm_config_min_release_age").env_remove("PIP_UPLOADED_PRIOR_TO");
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut c, 0x0800_0000); // no console window
    let o = c.output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

fn bunfig() -> PathBuf {
    std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).filter(|p| p.is_absolute()).unwrap_or_else(crate::state::home).join(".bunfig.toml")
}

fn uv_toml() -> PathBuf {
    let base = if cfg!(windows) { std::env::var_os("APPDATA") } else { std::env::var_os("XDG_CONFIG_HOME") };
    base.map(PathBuf::from).filter(|p| p.is_absolute()).unwrap_or_else(|| crate::state::home().join(if cfg!(windows) { "AppData/Roaming" } else { ".config" })).join("uv").join("uv.toml")
}

/// The part of the file and the line in it.
type Place = (&'static str, &'static str);
const BUN: Place = ("install", "minimumReleaseAge");
const UV: Place = ("pip", "exclude-newer");

fn is_line(l: &str, key: &str) -> bool {
    l.trim_start().strip_prefix(key).is_some_and(|r| r.trim_start().starts_with('='))
}

/// The name in `[name]`.
fn part(l: &str) -> Option<&str> {
    l.split('#').next()?.trim().strip_prefix('[')?.strip_suffix(']').map(str::trim)
}

/// What stands behind `key =` in the part `name`, without quotes.
fn toml_line(t: &str, name: &str, key: &str) -> Option<String> {
    let mut here = false;
    for l in t.lines() {
        if let Some(p) = part(l) {
            here = p == name;
        } else if here && is_line(l, key) {
            return Some(l.split_once('=')?.1.split('#').next()?.trim().trim_matches(['"', '\'']).to_string());
        }
    }
    None
}

fn bun_seconds(t: &str) -> Option<f64> {
    toml_line(t, BUN.0, BUN.1)?.replace('_', "").parse().ok()
}

/// The file with this line in this part, or without the line. Everything else stays as it is.
fn toml_with(t: &str, (name, key): Place, value: Option<&str>) -> Option<String> {
    // `install = {...}` or `install.minimumReleaseAge`: another way to write it
    if t.lines().any(|l| l.trim_start().strip_prefix(name).is_some_and(|r| r.trim_start().starts_with(['.', '=']))) {
        return None;
    }
    let mut here = false;
    let mut l: Vec<String> = t
        .lines()
        .filter(|l| {
            if let Some(p) = part(l) {
                here = p == name;
            }
            !(here && is_line(l, key))
        })
        .map(String::from)
        .collect();
    if let Some(v) = value {
        let line = format!("{key} = {v}");
        match l.iter().position(|x| part(x) == Some(name)) {
            Some(i) => l.insert(i + 1, line),
            None => l.extend([format!("[{name}]"), line]),
        }
    }
    Some(l.join("\n") + "\n")
}

fn write_toml(p: &Path, at: Place, value: Option<String>) -> Result<(), String> {
    let old = std::fs::read_to_string(p).unwrap_or_default();
    if old.is_empty() && value.is_none() {
        return Ok(());
    }
    let new = toml_with(&old, at, value.as_deref()).ok_or_else(|| format!("{} is written in a way Costorah does not change; add `{} = {}` under [{}]", p.display(), at.1, value.as_deref().unwrap_or("..."), at.0))?;
    p.parent().map_or(Ok(()), std::fs::create_dir_all).and_then(|()| std::fs::write(p, new)).map_err(|e| format!("{}: {e}", p.display()))
}

/// Why the setting would do harm here.
fn harm(t: Tool) -> Option<String> {
    if !t.python() {
        return None;
    }
    let own = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
    let index = match t {
        Tool::Pip => ["PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL"].iter().any(|k| own(k)) || Tool::Pip.run(&["config", "list"]).is_some_and(|l| l.contains("index-url") || l.contains("find-links")),
        _ => ["UV_INDEX", "UV_DEFAULT_INDEX", "UV_INDEX_URL", "UV_EXTRA_INDEX_URL"].iter().any(|k| own(k)) || std::fs::read_to_string(uv_toml()).is_ok_and(|l| l.contains("index")),
    };
    if index {
        return Some("it uses a package index of your own, which may not tell when a file was uploaded, and then nothing could be installed".into());
    }
    // Python puts its own copy of pip into each new environment
    let inside = (t == Tool::Pip).then(|| ["python3", "python"].iter().find_map(|p| says(&crate::install::program(p)?, &["-c", "import ensurepip; print(ensurepip.version())"]))).flatten();
    inside.filter(|v| v.starts_with("26.0")).map(|v| format!("your Python puts pip {v} into new environments, and that version refuses to run with this setting"))
}

/// `aineb-agent packages`, in lines.
pub fn lines() -> Vec<String> {
    let mut out = vec![];
    for t in Tool::ALL {
        let Some(s) = t.state() else { continue };
        out.push(match s {
            State::TooOld(v) => format!("{:<5} {v} has no such setting; it came with {}", t.name(), t.since().map(|n| n.to_string()).join(".")),
            State::Off => format!("{:<5} installs new versions at once", t.name()),
            State::Waits(d) => format!("{:<5} leaves out versions younger than {} day(s)", t.name(), (d * 10.0).round() / 10.0),
        });
    }
    out
}

/// For the dashboard.
pub fn list() -> serde_json::Value {
    let all: Vec<_> = Tool::ALL
        .into_iter()
        .filter_map(|t| {
            let (old, days) = match t.state()? {
                State::TooOld(_) => (true, 0.0),
                State::Off => (false, 0.0),
                State::Waits(d) => (false, d),
            };
            Some(serde_json::json!({ "name": t.name(), "too_old": old, "days": days, "python": t.python() }))
        })
        .collect();
    serde_json::json!({ "tools": all, "offer": DAYS })
}

/// Does one of them install new versions at once, though it could wait?
pub fn open() -> bool {
    Tool::ALL.iter().any(|t| !t.python() && t.state() == Some(State::Off))
}

/// Sets it everywhere it can be set. A longer time that is already there stays, unless the person named a number. `python`: pip
/// and uv as well; switching off counts for all of them.
pub fn wait(days: Option<u32>, named: bool, python: bool, say: &mut dyn FnMut(String)) {
    for t in Tool::ALL.into_iter().filter(|t| !t.python() || python || days.is_none()) {
        if let (Some(_), Some(why)) = (days, t.state().and_then(|_| harm(t))) {
            say(format!("  {}: not set, because {why}", t.name()));
            continue;
        }
        if days.is_none() && t.python() && !matches!(t.state(), Some(State::Waits(_))) {
            continue;
        }
        let r = match t.state() {
            None | Some(State::TooOld(_)) => continue,
            Some(State::Waits(d)) if !named && days.is_some_and(|n| d >= f64::from(n)) => Ok(()),
            _ => t.set(days),
        };
        say(match (r, days) {
            (Err(e), _) => format!("  {}: {e}", t.name()),
            (Ok(()), Some(_)) => format!("  {}: waits {}", t.name(), match t.state() { Some(State::Waits(d)) => format!("{} day(s)", (d * 10.0).round() / 10.0), _ => "not (the setting did not take)".into() }),
            (Ok(()), None) => format!("  {}: back to its own default", t.name()),
        });
    }
}

pub const PYTHON: &str = "pip and uv can wait too: aineb-agent packages wait --python\nThat is not done by itself, because it can get in your way: environments that hold pip 26.0 then refuse to install, and so does a company's own\nindex that does not tell upload times. For uv it counts for `uv pip install`, not for `uv add`, `uv tool` and `uvx`.";

/// How long `3d`, `4320`, `259200`, `P1D` is in days, by the unit of this setting.
fn in_days(key: &str, v: &str) -> Option<f64> {
    let v = v.trim().trim_matches(['"', '\'']).to_ascii_lowercase();
    let v = v.trim_start_matches('p');
    let digits: String = v.chars().take_while(|c| c.is_ascii_digit() || *c == '.' || *c == '_').filter(|c| *c != '_').collect();
    let n: f64 = digits.parse().ok()?;
    let unit = v.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.' || c == '_').trim();
    Some(match unit.chars().next() {
        Some('w') => n * 7.0,
        Some('d') => n,
        Some('h') => n / 24.0,
        Some('m') => n / 1440.0,
        Some('s') => n / 86400.0,
        // no unit: npm counts days, pnpm and Yarn minutes, Bun seconds
        _ => match key {
            k if k.starts_with("min") && !k.contains("minimum") => n,
            "bun" => n / 86400.0,
            _ => n / 1440.0,
        },
    })
}

/// Does this text (a command, or what is written into a settings file) shorten the waiting time?
pub fn shortened(text: &str, file: Option<&str>) -> Option<&'static str> {
    static R: OnceLock<[Regex; 4]> = OnceLock::new();
    let low = text.to_ascii_lowercase();
    if !["release-age", "release_age", "releaseage", "agegate", "age_gate", "prior-to", "prior_to", "exclude-newer", "exclude_newer"].iter().any(|k| low.contains(k)) {
        return None;
    }
    let [set, unset, exempt, newer] = R.get_or_init(|| {
        [
            r#"(?i)(min[-_]release[-_]age|minimum[-_]?release[-_]?age|npm_?minimal_?age_?gate|uploaded[-_]prior[-_]to)['"]?\s*(?:[=:]|\s)\s*['"]?([\w.:-]+)"#,
            r"(?i)\b(?:npm|pnpm|yarn|pip3?|bun)\b[^\n;|&]*\b(?:delete|unset|rm)\b[^\n;|&]*(?:min[-_]release[-_]age|minimum[-_]?release[-_]?age|npmminimalagegate|uploaded[-_]prior[-_]to)",
            r"(?i)(?:min[-_]release[-_]age[-_]exclude|minimum[-_]?release[-_]?age[-_]?excludes?|exclude[-_]newer[-_]package)\b",
            r#"(?i)exclude[-_]newer['"]?\s*(?:=|:|\s)\s*['"]?(\d+ ?[a-z]+|P\d+[DW])"#,
        ]
        .map(|r| crate::pattern(r).unwrap())
    });
    if unset.is_match(text) || exempt.is_match(text) || newer.captures_iter(text).any(|c| in_days("uv", &c[1]).is_some_and(|d| d < f64::from(DAYS) - 0.01)) {
        return Some(SHORTER);
    }
    let bun = low.contains("bun ") || file.is_some_and(|f| f.contains("bunfig"));
    set.captures_iter(text)
        .any(|c| {
            let key = if bun { "bun".to_string() } else { c[1].to_ascii_lowercase() };
            match in_days(&key, &c[2]) {
                // a date (`2026-12-01`) is a point in time; only one that is not over yet lets everything in
                Some(_) if c[2].len() >= 10 && c[2].as_bytes()[4] == b'-' => c[2][..4].parse::<i32>().is_ok_and(|y| y > 2026),
                Some(d) => d < f64::from(DAYS) - 0.01,
                None => matches!(c[2].to_ascii_lowercase().as_str(), "false" | "null" | "none" | "off"),
            }
        })
        .then_some(SHORTER)
}

const FILES: [&str; 10] = [".npmrc", "/npmrc", "pnpm-workspace.yaml", "pnpm/config.yaml", "pnpm/rc", ".yarnrc.yml", "bunfig.toml", "pip.conf", "pip.ini", "uv/uv.toml"];

fn settings_file(path: &str) -> bool {
    let p = format!("/{}", path.replace('\\', "/").to_ascii_lowercase());
    FILES.iter().any(|e| p.ends_with(e))
}

fn has(t: &str) -> bool {
    let t = t.to_ascii_lowercase();
    ["release-age", "releaseage", "agegate", "prior-to", "exclude-newer"].iter().any(|k| t.contains(k))
}

/// A command that changes or deletes such a file, which holds the setting now: `sed -i '/min-release-age/d' .npmrc`, `rm .npmrc`,
/// `echo registry=... > .npmrc`.
pub fn taken_out(cmd: &str, cwd: &str) -> Option<&'static str> {
    static R: OnceLock<[Regex; 4]> = OnceLock::new();
    let low = cmd.to_ascii_lowercase();
    if !["npmrc", "pnpm", "yarnrc", "bunfig", "pip.", "uv.toml"].iter().any(|n| low.contains(n)) {
        return None;
    }
    let [changes, cd, keeps, name] = R.get_or_init(|| {
        [
            r"(?i)(?:^|[;|&\n({]|\b(?:sudo|then|do|xargs|-exec)\s)\s*(?:\S*/)?(?:rm|unlink|shred|truncate|mv|trash|del|erase|ri|remove-item|move-item|clear-content|set-content|out-file|git\s+(?:rm|checkout|restore|stash|clean|reset)|(?:sed|perl|gsed)\b[^\n;|&]*\s(?:-\w*i\w*|--in-place)|ed|ex|bun\s+-e)\b|(?:^|[;|&\n({]|\b(?:sudo|then|do|xargs|-exec)\s)\s*(?:\S*/)?(?:python\d?(?:\.\d+)?|node|ruby|deno)(?:\.exe)?\s+(?:-(?:-eval|[a-zA-Z]*[ecpi])\b|-\s|<<|[^-\s;|&])",
            r#"(?i)(?:^|[;|&\n(])\s*(?:cd|pushd|set-location|sl)\s+['"]?([^\s;|&'"]+)"#,
            r#"(?i)(?:min-release-age|minimumreleaseage|npmminimalagegate)['"]?\s*[=:]\s*['"]?\d"#,
            // (also inside the code of `python3 -c "open('.npmrc', 'w')"`)
            r"(?i)[\w~./\\:-]*(?:npmrc|pnpm-workspace\.yaml|pnpm/config\.yaml|pnpm/rc|\.yarnrc\.yml|bunfig\.toml|pip\.(?:conf|ini)|uv/uv\.toml)\b",
        ]
        .map(|r| crate::pattern(r).unwrap())
    });
    // (a value that is too short is found by `shortened`)
    let (changes, keeps) = (changes.is_match(cmd), keeps.is_match(cmd));
    // (what is added at the end takes nothing out)
    let (input, over) = (serde_json::json!({ "command": cmd }), cmd.replace(">>", " "));
    let folders = std::iter::once(PathBuf::from(cwd)).chain(cd.captures_iter(cmd).map(|c| Path::new(cwd).join(&c[1])));
    let code: Vec<&str> = name.find_iter(cmd).map(|m| m.as_str()).collect();
    folders.flat_map(|d| {
        let here = d.to_string_lossy();
        let mut l = if keeps { vec![] } else { crate::policy::written_files(&over, &here) };
        if changes {
            l.extend(crate::policy::named_files("Bash", &input, &here));
            l.extend(code.iter().map(|c| d.join(c).to_string_lossy().into_owned()));
        }
        l
    }).filter(|f| settings_file(f)).take(20).any(|f| std::fs::read_to_string(&f).is_ok_and(|t| has(&t))).then_some(SHORTER)
}

/// An edit of a package manager's settings file.
pub fn edited(path: &str, old: &str, new: &str) -> Option<&'static str> {
    if !settings_file(path) {
        return None;
    }
    if has(old) && !has(new) {
        return Some(SHORTER);
    }
    shortened(new, Some(&path.to_ascii_lowercase()))
}

/// The settings files of this account, for a whole file that is written anew.
pub fn replaced(path: &Path, new: &str) -> Option<&'static str> {
    // `path` as the agent wrote it: the form the rules use (`/c/Users/...`) cannot be opened on Windows
    let old = std::fs::read_to_string(path).unwrap_or_default();
    edited(&path.to_string_lossy(), &old, new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shorter_is_asked_about_and_longer_is_not() {
        for c in [
            "npm config set min-release-age 0", "npm config set min-release-age=1 --location=user", "npm config delete min-release-age", "npm i x --min-release-age=0", "npm_config_min_release_age=0 npm i x", "npm i x --min-release-age 0",
            "pnpm config set minimumReleaseAge 0", "pnpm add x --config.minimumReleaseAge=60", "pnpm config delete --location=global minimumReleaseAge", "bun add x --minimum-release-age=0", "bun add x --minimum-release-age 3600",
            "yarn config set npmMinimalAgeGate 0", "yarn config unset --home npmMinimalAgeGate", "YARN_NPM_MINIMAL_AGE_GATE=0 yarn add x", "pip install x --uploaded-prior-to P0D", "PIP_UPLOADED_PRIOR_TO=P1D pip install x", "pip config unset global.uploaded-prior-to",
            "npm i x --min-release-age-exclude=x", "uv pip install x --exclude-newer '0 days'", "UV_EXCLUDE_NEWER='1 day' uv pip install x", "uv pip install x --exclude-newer P0D", "uv pip install x --exclude-newer-package x=2030-01-01",
        ] {
            assert!(shortened(c, None).is_some(), "{c}");
        }
        for c in [
            "npm config set min-release-age 3", "npm config get min-release-age", "npm i x --min-release-age=7", "pnpm config set minimumReleaseAge 4320", "bun add x --minimum-release-age=604800", "yarn config set npmMinimalAgeGate 7d",
            "pip install x --uploaded-prior-to P7D", "pip install x --uploaded-prior-to 2025-01-01", "npm i x", "pip download x", "uv lock --exclude-newer 2025-01-01", "uv pip install x --exclude-newer '7 days'", "uv add x",
        ] {
            assert!(shortened(c, None).is_none(), "{c}");
        }
    }

    #[test]
    fn settings_files() {
        assert!(edited("/h/.npmrc", "min-release-age=3\nsave-exact=true\n", "save-exact=true\n").is_some());
        assert!(edited("/w/pnpm-workspace.yaml", "", "packages:\n  - a\nminimumReleaseAge: 0\n").is_some());
        assert!(edited("/w/pnpm-workspace.yaml", "", "minimumReleaseAge: 10080\n").is_none());
        assert!(edited("/w/.yarnrc.yml", "", "npmMinimalAgeGate: 0\n").is_some() && edited("/w/.yarnrc.yml", "", "nodeLinker: node-modules\n").is_none());
        assert!(edited("/h/.bunfig.toml", "", "[install]\nminimumReleaseAge = 60\n").is_some() && edited("/h/.bunfig.toml", "", "[install]\nminimumReleaseAge = 259200\n").is_none());
        assert!(edited("/h/.config/uv/uv.toml", "[pip]\nexclude-newer = \"3 days\"\n", "[pip]\n").is_some() && edited("/h/.config/uv/uv.toml", "", "[pip]\nexclude-newer = \"3 days\"\n").is_none());
        assert!(edited("/w/README.md", "", "min-release-age=0").is_none());
    }

    #[test]
    fn buns_file_keeps_everything_else() {
        let t = "# mine\ntelemetry = false\n\n[install]\nexact = true\n\n[test]\ncoverage = true\n";
        let bun_with = |t: &str, s: Option<u64>| toml_with(t, BUN, s.map(|s| s.to_string()).as_deref());
        let n = bun_with(t, Some(259_200)).unwrap();
        assert_eq!(n, "# mine\ntelemetry = false\n\n[install]\nminimumReleaseAge = 259200\nexact = true\n\n[test]\ncoverage = true\n");
        assert_eq!(bun_seconds(&n), Some(259_200.0));
        assert_eq!(bun_with(&n, None).unwrap(), t);
        assert_eq!(bun_with(&n, Some(60)).unwrap().matches("minimumReleaseAge").count(), 1);
        assert_eq!(bun_with("", Some(1)).unwrap(), "[install]\nminimumReleaseAge = 1\n");
        assert_eq!(bun_with("install.exact = true\n", Some(1)), None);
        // the same word in another part of uv's file is another setting
        let t = "exclude-newer = \"2025-01-01\"\n[pip]\nexclude-newer = \"1 day\"\nno-build = true\n";
        assert_eq!(toml_line(t, UV.0, UV.1).as_deref(), Some("1 day"));
        assert_eq!(toml_with(t, UV, Some("\"3 days\"")).unwrap(), "exclude-newer = \"2025-01-01\"\n[pip]\nexclude-newer = \"3 days\"\nno-build = true\n");
    }
}
