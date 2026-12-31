//! What a command does to things outside the project folder: git history and uncommitted work, databases, cloud
//! accounts, containers, packages, disks and the system. `clear.rs` says which program really runs with which words; this
//! file finds the subcommand behind the options, so `kubectl -n prod delete ns x` and `git -C repo reset -q --hard` are
//! read like their short forms.

use crate::clear::UNKNOWN;
use aineb_core::lazy::Regex;
use std::sync::OnceLock;

type Why = Option<&'static str>;

const CLOUD: &str = "deletes something in the cloud or on a server";
const RIGHTS: &str = "gives more rights, or opens something to everyone, in the cloud";
const DATA: &str = "deletes data in a database";
const WORK: &str = "throws away uncommitted work";
const HISTORY: &str = "deletes git history that may be nowhere else";
const PUBLISH: &str = "publishes a package publicly, or changes a published one";
const DISK: &str = "erases a disk, a volume or a snapshot";
const SYSTEM: &str = "changes how the whole computer runs (accounts, firewall, power, rights on system folders)";

/// The program's name as people say it: no folder, `.exe`, `@version` or capitals.
fn name(w: &str) -> String {
    let n = w.rsplit(['/', '\\']).next().unwrap_or(w).to_ascii_lowercase();
    let n = n.trim_end_matches(".exe").trim_end_matches(".cmd").trim_end_matches(".bat");
    n.split_once('@').map(|(a, _)| a).filter(|a| !a.is_empty()).unwrap_or(n).to_string()
}

/// The words that are not options. `valued`: options whose value is the next word.
fn plain<'a>(args: &'a [String], valued: &[&str]) -> Vec<&'a str> {
    let (mut out, mut i) = (Vec::new(), 0);
    while i < args.len() {
        let a = args[i].as_str();
        if a == ">" || a == ">>" || a == "<" {
            i += 2;
            continue;
        }
        if a.starts_with('-') && a.len() > 1 {
            i += if valued.contains(&a) { 2 } else { 1 };
            continue;
        }
        out.push(a);
        i += 1;
    }
    out
}

/// `--force` or a clear beginning of it (`--forc`), with or without `=value`.
fn long(args: &[String], full: &str) -> bool {
    args.iter().take_while(|a| *a != "--").any(|a| {
        let (n, v) = a.split_once('=').unwrap_or((a, ""));
        if matches!(v, "false" | "0" | "no" | "off") {
            return false;
        }
        n == full || n.len() > 4 && n.starts_with("--") && full.starts_with(n)
    })
}

/// `-f`, also inside `-xdf`.
fn short(args: &[String], f: char) -> bool {
    args.iter().take_while(|a| *a != "--").any(|a| a.len() > 1 && a.starts_with('-') && !a.starts_with("--") && a[1..].chars().all(|c| c.is_ascii_alphabetic()) && a.contains(f))
}

fn has(args: &[String], w: &str) -> bool {
    args.iter().any(|a| a == w)
}

/// The value of an option: `-c TEXT`, `--command=TEXT`, `-cTEXT` for one letter.
fn values<'a>(args: &'a [String], names: &[&str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    for (i, a) in args.iter().enumerate() {
        for n in names {
            if a == n {
                out.extend(args.get(i + 1).map(String::as_str));
            } else if let Some(v) = a.strip_prefix(n) {
                if n.starts_with("--") {
                    out.extend(v.strip_prefix('='));
                } else if !v.is_empty() {
                    out.push(v);
                }
            }
        }
    }
    out
}

/// Programs that start the rest of their words as a command, with the options that take a value and the words before it.
fn unwrap(n: &str, args: &[String]) -> Option<Vec<String>> {
    let rest = |valued: &[&str], skip: usize| -> Option<Vec<String>> {
        let (mut i, mut left) = (0, skip);
        while i < args.len() {
            let a = args[i].as_str();
            if a == "--" {
                return args.get(i + 1..).map(<[String]>::to_vec);
            }
            if a.starts_with('-') {
                i += if valued.contains(&a) { 2 } else { 1 };
            } else if left > 0 {
                left -= 1;
                i += 1;
            } else {
                break;
            }
        }
        args.get(i..).map(<[String]>::to_vec)
    };
    let first = args.iter().find(|a| !a.starts_with('-')).map(String::as_str).unwrap_or("");
    let v = match n {
        "npx" | "pnpx" | "bunx" | "uvx" | "pipx" if n != "pipx" || first == "run" => rest(&["-p", "--package", "-c", "--call", "--from", "--with", "--python"], usize::from(n == "pipx")),
        "npm" | "pnpm" | "yarn" | "bun" | "corepack" if matches!(first, "exec" | "dlx" | "x" | "npm" | "pnpm" | "yarn") && n != first => rest(&["-p", "--package", "-w", "--workspace", "--filter", "-F", "--prefix", "-C"], usize::from(!matches!(first, "npm" | "pnpm" | "yarn") || n == "yarn")).map(|r| if n == "yarn" && first == "npm" { std::iter::once("npm".to_string()).chain(r).collect() } else { r }),
        // `pnpm prisma migrate reset`: yarn and pnpm run a package's program by its name
        "pnpm" | "yarn" | "bun" if ["prisma", "sequelize", "sequelize-cli", "typeorm", "knex", "wrangler", "vercel", "firebase", "cdk", "sst", "serverless", "sls", "drizzle-kit", "supabase", "netlify", "pulumi"].contains(&first) => rest(&["--filter", "-F", "-C", "--dir", "--cwd"], 0),
        "bundle" | "bundler" | "mise" | "asdf" | "rbenv" | "pyenv" | "nodenv" | "direnv" | "pnpm-exec" if matches!(first, "exec" | "x") => rest(&["--gemfile"], if n == "direnv" { 2 } else { 1 }),
        "poetry" | "uv" | "pipenv" | "hatch" | "rye" | "pdm" | "conda" | "mamba" | "micromamba" | "pixi" | "doppler" | "op" | "infisical" | "nix" | "devbox" | "ddev" | "lando" | "sail" if matches!(first, "run" | "exec") => rest(&["-n", "--name", "-p", "--prefix", "--project", "--config", "-c", "--with", "--python", "--package", "--directory", "--env-file", "--env", "--projectId", "-P"], 1),
        "aws-vault" | "chamber" | "teller" | "vaulted" if matches!(first, "exec" | "run") => rest(&["-d", "--duration", "--region"], 2),
        "dotenv" | "dotenvx" | "envdir" | "with-env" | "envchain" | "gosu" | "su-exec" | "runuser" | "doas" | "firejail" | "bwrap" | "numactl" | "choom" | "logsave" | "prlimit" | "systemd-run" | "ts-node-dev" | "hyperfine" | "entr" | "nodemon" | "arch" | "setpriv" | "unshare" | "nsenter" | "cgexec" | "chronic" | "ionice" | "trickle" | "tsocks" | "torsocks" | "proxychains" | "proxychains4" | "sem" | "perf" | "valgrind" | "kubectx" => {
            rest(&["-e", "-f", "-u", "-n", "-p", "-c", "-m", "--env-file", "--user", "--unit", "--adj", "--adjustment", "-w", "--exec", "-x"], usize::from(matches!(n, "envdir" | "envchain" | "gosu" | "su-exec" | "logsave" | "perf")))
        }
        // `caffeinate -it 60 rm -rf x`
        "caffeinate" => rest(&["-t", "-w", "-it", "-dt", "-ist", "-dit", "-st", "-mt"], 0),
        "rustup" if first == "run" => rest(&[], 2),
        "lvm" => Some(args.to_vec()),
        // inside a container or on another computer
        "docker" | "podman" | "nerdctl" | "docker-compose" | "podman-compose" => {
            let valued = ["--context", "-c", "-H", "--host", "--config", "-l", "--log-level", "-f", "--file", "-p", "--project-name", "--profile", "--env-file", "--project-directory", "-e", "--env", "-u", "--user", "-w", "--workdir", "--index", "--detach-keys", "--url", "--connection"];
            let p = plain(args, &valued);
            let run = ["-v", "--volume", "--mount", "--name", "--network", "--net", "-p", "--publish", "-e", "--env", "--env-file", "-w", "--workdir", "-u", "--user", "--entrypoint", "--platform", "-h", "--hostname", "-m", "--memory", "--cpus", "--add-host", "--label", "-l", "--security-opt", "--cap-add", "--cap-drop", "--gpus", "--device", "--tmpfs", "--shm-size", "--pull", "--ip", "--dns", "--ulimit", "--pid", "--ipc", "--userns", "--context", "-H", "--host"];
            if let Some(k) = plain(args, &run).iter().position(|w| *w == "run").filter(|k| *k == 0 || *k == 1 && first == "compose") {
                // only a container that sees a folder of this computer can delete something here
                return args.iter().any(|a| a.starts_with("-v") || a.starts_with("--volume") || a.starts_with("--mount")).then(|| rest(&run, k + 2)).flatten().filter(|v| !v.is_empty());
            }
            let k = p.iter().position(|w| *w == "exec").filter(|k| *k <= 1)?;
            rest(&valued, k + 2)
        }
        "kubectl" | "k" | "oc" | "kubecolor" | "k3s" | "microk8s" => {
            let p = plain(args, KUBE);
            let k = p.iter().position(|w| *w == "exec").filter(|k| *k <= 1)?;
            rest(KUBE, k + 2)
        }
        _ => None,
    }?;
    let mut v = v;
    // `rimraf@latest`, but not the first letter of `@scope/tool`
    if let Some((i, _)) = v.first().and_then(|f| f.char_indices().skip(1).find(|(_, c)| *c == '@')) {
        v[0].truncate(i);
    }
    if v.first().is_some_and(|f| f == "firebase-tools") {
        v[0] = "firebase".into();
    }
    (!v.is_empty()).then_some(v)
}

/// Stands for a command that lies too deep inside others.
pub const TOO_DEEP: &str = "\u{1}too deep";

const KUBE: &[&str] = &["-n", "--namespace", "--context", "--cluster", "--kubeconfig", "-f", "--filename", "-l", "--selector", "-o", "--output", "--as", "--as-group", "--token", "-s", "--server", "--user", "--request-timeout", "-c", "--container", "--grace-period", "--timeout"];

/// Texts this command gives to a shell somewhere, or starts as a command: `docker exec db rm -rf /data`,
/// `ansible all -a "rm -rf /data"`, `git submodule foreach 'git clean -fdx'`.
pub fn inner(w: &[String]) -> Vec<String> {
    let join = |v: &[String]| v.iter().map(|x| if v.len() > 1 { crate::clear::quoted(x) } else { x.clone() }).collect::<Vec<_>>().join(" ");
    let (n, args) = (name(&w[0]), &w[1..]);
    // `npx npx npx ...`, `docker exec a docker exec b ...`: down to the program that does the work
    let mut core = unwrap(&n, args);
    for i in 0..60 {
        let Some(c) = &core else { break };
        let Some(next) = unwrap(&name(&c[0]), &c[1..]) else { break };
        if i == 59 {
            return vec![TOO_DEEP.to_string()];
        }
        core = Some(next);
    }
    let mut out: Vec<String> = core.iter().map(|v| join(v)).collect();
    let texts: &[&str] = match n.as_str() {
        "ansible" => &["-a", "--args"],
        "vagrant" | "gcloud" | "npx" | "npm" | "nix-shell" | "nix" | "su" | "runuser" | "fly" | "flyctl" | "multipass" | "script" | "flock" | "hyperfine" | "wt" | "limactl" | "colima" => &["-c", "-C", "--command", "--run", "--call"],
        "parallel" | "pssh" | "pdsh" | "clush" | "dsh" => &["-i", "-w"],
        "entr" | "nodemon" | "watchexec" => &["-x", "--exec", "-s"],
        "pidstat" => &["-e"],
        "fish" => &["-C", "--command", "--init-command"],
        "split" => &["--filter"],
        "gcc" | "g++" | "cc" | "clang" => &["-wrapper"],
        _ => &[],
    };
    out.extend(values(args, texts).into_iter().map(|t| if n == "gcc" || n == "g++" { t.replace(',', " ") } else { t.to_string() }));
    if n == "git" {
        let (sub, at, _) = git_sub(args);
        let r = &args[at.min(args.len())..];
        match sub.as_str() {
            "submodule" if has(r, "foreach") => {
                let i = r.iter().position(|a| a == "foreach").unwrap_or(0) + 1;
                out.push(join(&r[i..].iter().skip_while(|a| a.starts_with('-')).cloned().collect::<Vec<_>>()));
            }
            "bisect" if r.first().is_some_and(|a| a == "run") => out.push(join(&r[1..])),
            "rebase" => out.extend(values(r, &["--exec", "-x"]).into_iter().map(String::from)),
            _ => {}
        }
    }
    if SQL.contains(&n.as_str()) {
        static R: OnceLock<Regex> = OnceLock::new();
        let r = R.get_or_init(|| crate::pattern(r#"(?is)\\!\s*([^\n]+)|\bprogram\s+'((?:[^']|'')+)'|(?:^|;)\s*system\s+([^\n;]+)|\\(?:o|g|w)\s*\|\s*([^\n]+)"#).unwrap());
        out.extend(args.iter().flat_map(|a| r.captures_iter(a).filter_map(|c| (1..5).find_map(|i| c.get(i))).map(|m| m.as_str().replace("''", "'")).collect::<Vec<_>>()));
    }
    if matches!(n.as_str(), "heroku" | "railway" | "render") {
        if let Some(i) = args.iter().position(|a| matches!(a.as_str(), "run" | "run:detached")) {
            out.push(join(&args[i + 1..].iter().skip_while(|a| a.starts_with('-') || a.as_str() == "--").cloned().collect::<Vec<_>>()));
        }
    }
    out.retain(|t| !t.trim().is_empty());
    out
}

/// Git's subcommand, where its own words begin, and the aliases given in the same line.
fn git_sub(args: &[String]) -> (String, usize, Vec<(String, String)>) {
    let (mut i, mut alias) = (0, Vec::new());
    while i < args.len() {
        let a = args[i].as_str();
        let mut set = |kv: &str| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            if let Some(k) = k.to_ascii_lowercase().strip_prefix("alias.") {
                alias.push((k.to_string(), v.to_string()));
            }
        };
        match a {
            "-c" => {
                set(args.get(i + 1).map(String::as_str).unwrap_or(""));
                i += 2;
            }
            "--config-env" => {
                let kv = args.get(i + 1).map(String::as_str).unwrap_or("");
                set(&format!("{}={UNKNOWN}", kv.split('=').next().unwrap_or("")));
                i += 2;
            }
            "-C" | "--git-dir" | "--work-tree" | "--namespace" | "--super-prefix" | "--attr-source" | "--list-cmds" => i += 2,
            "--" => i += 1,
            _ if a.starts_with("-c") && a.contains('=') => {
                set(&a[2..]);
                i += 1;
            }
            _ if a.starts_with("--config-env=") => {
                set(&format!("{}={UNKNOWN}", a[13..].split('=').next().unwrap_or("")));
                i += 1;
            }
            _ if a.starts_with('-') => i += 1,
            _ => break,
        }
    }
    (args.get(i).map(|s| s.to_ascii_lowercase()).unwrap_or_default(), i + 1, alias)
}

/// Is this path a whole folder rather than one file?
fn wide(t: &str) -> bool {
    let last = t.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    t.ends_with('/') || t.contains('*') || t.starts_with(':') || matches!(last, "" | "." | "..") || !last.contains('.') && !last.starts_with(|c: char| c.is_ascii_uppercase()) && !last.contains(UNKNOWN)
}

fn git(args: &[String], depth: u8) -> Why {
    let (sub, at, alias) = git_sub(args);
    let r = args.get(at..).unwrap_or(&[]);
    if let Some((_, v)) = alias.iter().find(|(k, _)| *k == sub) {
        if v.contains(UNKNOWN) {
            return Some("makes git run another command, which cannot be seen here (an alias)");
        }
        let mut w: Vec<String> = v.trim_start_matches('!').split_whitespace().map(|x| x.trim_matches(['"', '\'']).to_string()).collect();
        w.extend(r.iter().cloned());
        return if depth < 3 { git(&w, depth + 1) } else { None };
    }
    let words = plain(r, &["-m", "--message", "-o", "--push-option", "-b", "-B", "-c", "-C", "-s", "--source", "--conflict", "--repo", "-u", "-e", "--exclude", "-x"]);
    let first = words.first().copied().unwrap_or("");
    let paths = || -> Vec<&str> { r.iter().skip_while(|a| *a != "--").skip(1).map(String::as_str).collect() };
    match sub.as_str() {
        "reset" if long(r, "--hard") || long(r, "--merge") => Some("throws away uncommitted work (git reset --hard)"),
        // (`--keep` leaves uncommitted work alone, but takes commits out of the branch with the files they brought)
        "reset" if long(r, "--keep") && words.iter().any(|w| !matches!(*w, "HEAD" | "@")) => Some("takes commits back, together with the files they brought (git reset --keep)"),
        "clean" if {
            // `-e -n`: the word after -e is what stays, not an option
            let n = r.iter().enumerate().filter(|(i, _)| *i == 0 || !matches!(r[i - 1].as_str(), "-e" | "--exclude")).map(|(_, a)| a.clone()).collect::<Vec<_>>();
            r.len() != n.len() && short(&n, 'f') && !short(&n, 'n') && !long(&n, "--dry-run")
        } => Some("deletes untracked files (git clean)"),
        "clean" if (short(r, 'f') || long(r, "--force") || r.iter().any(|a| matches!(a.as_str(), "--f" | "--fo" | "--for")) || args[..at.min(args.len())].iter().any(|a| a.to_ascii_lowercase().starts_with("clean.requireforce="))) && (!short(r, 'n') && !long(r, "--dry-run") || has(r, "--no-dry-run")) => Some("deletes untracked files (git clean -f)"),
        "checkout" if short(r, 'f') || long(r, "--force") => Some(WORK),
        "checkout" => (has(r, "--pathspec-from-file") || long(r, "--pathspec-from-file") || paths().iter().any(|t| wide(t)) || words.iter().any(|t| matches!(*t, "." | "./" | "*" | ":/" | ".."))).then_some("discards all local changes"),
        "switch" => (short(r, 'f') || long(r, "--force") && !r.iter().any(|a| a.starts_with("--force-c")) || long(r, "--discard-changes")).then_some(WORK),
        "restore" => {
            let staged = short(r, 'S') || long(r, "--staged");
            let tree = short(r, 'W') || long(r, "--worktree");
            ((!staged || tree) && (long(r, "--pathspec-from-file") || words.iter().any(|t| wide(t)))).then_some("discards all local changes")
        }
        "stash" => matches!(first, "drop" | "clear").then_some("throws away stashed work (git stash)"),
        "branch" => (short(r, 'D') || (short(r, 'd') || long(r, "--delete")) && (short(r, 'f') || long(r, "--force"))).then_some("deletes a branch that may not be merged").or_else(|| ((short(r, 'f') || long(r, "--force")) && !short(r, 'm') && !short(r, 'c')).then_some("moves a branch to another commit")),
        "push" => {
            let refs = words.get(1..).unwrap_or(&[]);
            // `-o -n --force`: the word after -o is its value
            let r: Vec<String> = r.iter().enumerate().filter(|(i, _)| *i == 0 || !matches!(r[i - 1].as_str(), "-o" | "--push-option" | "--receive-pack" | "--exec" | "--repo")).map(|(_, a)| a.clone()).collect();
            let r = &r[..];
            if (long(r, "--dry-run") || short(r, 'n')) && !has(r, "--no-dry-run") {
                None
            } else if short(r, 'f') || r.iter().any(|a| a.starts_with("--force") && !a.starts_with("--force-if")) || long(r, "--force") || long(r, "--mirror") || refs.iter().any(|x| x.starts_with('+') || x.contains(":+")) {
                Some("force-pushes, which can overwrite history on the remote")
            } else {
                (long(r, "--delete") || short(r, 'd') || long(r, "--prune") || refs.iter().any(|x| x.len() > 1 && x.starts_with(':'))).then_some("deletes a remote branch")
            }
        }
        "update-ref" => (short(r, 'd') || long(r, "--delete") || long(r, "--stdin")).then_some(HISTORY),
        "reflog" => matches!(first, "expire" | "delete" | "drop").then_some(HISTORY),
        "gc" => r.iter().any(|a| a.split_once('=').is_some_and(|(n, v)| n.len() > 2 && "--prune".starts_with(n) && matches!(v, "now" | "all" | "0"))).then_some(HISTORY),
        "repack" => r.iter().any(|a| a == "--unpack-unreachable=now").then_some(HISTORY),
        "prune" => (!short(r, 'n') && !long(r, "--dry-run")).then_some(HISTORY),
        "filter-branch" | "filter-repo" | "replace" if sub != "replace" => Some("rewrites the whole git history"),
        "checkout-index" => (short(r, 'f') || long(r, "--force")).then_some(WORK),
        "read-tree" => (long(r, "--reset") && short(r, 'u')).then_some(WORK),
        "worktree" => (first == "remove" && (short(r, 'f') || long(r, "--force"))).then_some(WORK),
        "rm" => ((short(r, 'f') || long(r, "--force")) && !long(r, "--cached") && !short(r, 'n')).then_some("deletes files, also with uncommitted changes (git rm -f)").or_else(|| ((short(r, 'r') || words.iter().any(|t| *t == "*")) && !long(r, "--cached") && !short(r, 'n') && words.iter().any(|t| matches!(*t, "." | "*" | ":/"))).then_some("deletes every file of this repository (git rm -r .)")),
        "submodule" => (matches!(first, "deinit" | "update") && (short(r, 'f') || long(r, "--force"))).then_some(WORK),
        s if s.contains(UNKNOWN) => (long(r, "--hard") || short(r, 'D') || short(r, 'f') || long(r, "--force")).then_some("runs a git command that cannot be seen here, with an option that throws work away"),
        _ => None,
    }
}

/// SQL that empties or drops things, or changes every row.
pub fn sql(t: &str) -> Why {
    static R: OnceLock<[Regex; 4]> = OnceLock::new();
    let [drop, all, change, wher] = R.get_or_init(|| {
        [
            crate::pattern(r#"(?is)\b(?:drop\s+(?:table|snapshot\s+table|detached\s+partition|database|schema|keyspace|owned|column|user|role|collection|materialized\s+view|view|index|trigger|function|procedure|sequence|type|domain|policy|extension|tablespace|bucket|dictionary|partition|constraint)\b|reset\s+(?:master|binary\s+logs)|purge\s+(?:binary|master)\s+logs|\blo_unlink\s*\(|truncate\s+(?:table\s+)?["'`\[]?[a-z_]|dropdatabase|\bdiscard\s+tablespace\b|\breplace\s+partition\b|\bclear\s+column\b)"#).unwrap(),
            crate::pattern(r#"(?is)\bdelete\s+(?:\w+\s+){0,3}?from\s+["'`\[]?[\w.$"`\]]+\s*(.*)|\balter\s+table\s+\S+(?:\s+on\s+cluster\s+\S+)?\s+delete\b\s*(.*)"#).unwrap(),
            crate::pattern(r#"(?is)\bupdate\s+(?:only\s+)?["'`\[]?[\w.$"`\]]+\s+set\s+(.*)"#).unwrap(),
            crate::pattern(r"(?is)\bwhere\b\s*(.*)").unwrap(),
        ]
    });
    if t.trim_start().to_ascii_lowercase().starts_with("explain") {
        return None;
    }
    if drop.is_match(t) {
        return Some("drops or empties database tables");
    }
    // each statement by itself: a `where` in the next one does not count
    t.split(';').find_map(|s| {
        let rest = all.captures(s).or_else(|| change.captures(s))?;
        let every = match wher.captures(rest.get(1).or_else(|| rest.get(2)).map(|m| m.as_str()).unwrap_or("")) {
            None => true,
            Some(w) => {
                // `id = 5 or 1 = 1`
                static OR: OnceLock<Regex> = OnceLock::new();
                let or = OR.get_or_init(|| crate::pattern(r"(?i)\bor\s+(?:\(?\s*['\x22]?(\w+)['\x22]?\s*=\s*['\x22]?(\w+)['\x22]?|(true)\b|not\s+(false)\b)").unwrap());
                if or.captures_iter(&w[1]).any(|c| c.get(3).or(c.get(4)).is_some() || c.get(1).zip(c.get(2)).is_some_and(|(a, b)| a.as_str() == b.as_str())) {
                    return Some("changes or deletes every row of a table");
                }
                let w: String = w[1].to_ascii_lowercase().chars().filter(|c| !c.is_whitespace() && !"()'\"".contains(*c)).collect();
                // `'a' = 'a'`, `$1 = 1` with a value that is given later
                w.split_once('=').is_some_and(|(a, b)| a == b || a.strip_prefix('$').is_some_and(|d| d.bytes().all(|x| x.is_ascii_digit()) && b.bytes().all(|x| x.is_ascii_digit()))) ||
                matches!(w.as_str(), "not false" | "notfalse" | "1=1" | "true" | "1" | "1<>0" | "1>0" | "0=0" | "idisnotnull" | "id>0" | "id>=0")
            }
        };
        every.then_some("changes or deletes every row of a table")
    })
}

const SQL: &[&str] = &["psql", "mysql", "mariadb", "sqlite3", "sqlite", "litecli", "pgcli", "mycli", "usql", "duckdb", "clickhouse-client", "clickhouse", "cqlsh", "sqlcmd", "sqlplus", "bq", "snowsql", "snow", "trino", "presto", "hive", "beeline", "spark-sql", "influx", "cockroach", "turso", "pscale", "wrangler", "prisma", "supabase", "neonctl", "isql", "tsql", "osql", "invoke-sqlcmd", "ysqlsh", "impala-shell", "dbt"];

/// Does this command only show what it would do? The last word counts (`--dry-run=client --dry-run=none`), and a `--dry-run` that is
/// the value of the option before it (`--otp --dry-run`) is none.
pub fn only_shows(args: &[String]) -> bool {
    const PLAIN: &[&str] = &["-y", "--yes", "-f", "--force", "-r", "-R", "--recursive", "--all", "-a", "-A", "--quiet", "-q", "-v", "--verbose", "-rf", "-fr", "--delete", "--prune", "--volumes", "--wait", "--no-wait", "--purge", "--auto-approve", "-auto-approve", "--ignore-errors", "--clean", "--drop", "--refresh", "--json", "--ignore-daemonsets", "--delete-emptydir-data", "--disable-eviction", "--now", "--remove-orphans", "--keep-history", "--no-hooks", "--force-with-lease", "--overwrite"];
    let mut dry = false;
    for (i, a) in args.iter().enumerate().take_while(|(_, a)| *a != "--") {
        let l = a.to_ascii_lowercase();
        let (n, v) = l.split_once('=').unwrap_or((&l, ""));
        match n {
            "--dry-run" | "--dryrun" | "-dry-run" | "--noop" | "--whatif" | "--what-if" | "-whatif" | "--preview-only" | "--dump-sql" | "--just-print" | "--simulate" | "--test" => {
                let value = i > 0 && args[i - 1].starts_with('-') && !args[i - 1].contains('=') && !PLAIN.contains(&args[i - 1].as_str());
                let off = matches!(v, "none" | "false" | "0" | "no") || args.get(i + 1).is_some_and(|x| matches!(x.to_ascii_lowercase().as_str(), "false" | "none" | "0"));
                dry = !off && !value;
            }
            "--no-dry-run" => dry = false,
            _ => {}
        }
    }
    dry
}

/// One command, as its words.
fn one(w: &[String], line: &str) -> Why {
    let (n, args) = (name(&w[0]), &w[1..]);
    let n = n.as_str();
    if args.iter().take_while(|a| *a != "--").any(|a| a == "--help") && !args.iter().any(|a| matches!(a.as_str(), "--help=false" | "--help=0" | "--help=f" | "-h=0" | "-h=false")) || args.len() == 1 && args[0] == "--version" || args.last().is_some_and(|a| a == "-h") && matches!(n, "gh" | "glab" | "az" | "kubectl" | "k" | "helm" | "terraform" | "git") {
        return None;
    }
    let dry = only_shows(args);
    if matches!(n, "mvn" | "mvnw" | "gradle" | "gradlew") && args.iter().any(|a| { let a = a.to_ascii_lowercase(); ["flyway:clean", "flywayclean", "liquibase:dropall", "liquibasedropall"].iter().any(|e| a.ends_with(e)) }) {
        return Some(DATA);
    }
    if n == "pg_restore" && (short(args, 'c') || long(args, "--clean")) && (args.iter().any(|a| a.starts_with("-d") || a.starts_with("--dbname")) || line.contains("psql")) {
        return Some(DATA);
    }
    if matches!(n, "snowsql" | "snow" | "bq") {
        static NEW: OnceLock<Regex> = OnceLock::new();
        if NEW.get_or_init(|| crate::pattern(r"(?i)\bcreate\s+or\s+replace\s+(?:transient\s+)?table\b|\binsert\s+overwrite\b").unwrap()).is_match(line) || n == "bq" && args.iter().any(|a| a == "--replace" || a == "--replace=true") {
            return Some(DATA);
        }
    }
    let last = |w: &str| w.rsplit([':', '.']).next().unwrap_or(w).to_ascii_lowercase();
    // words that name what is done; `Delete` in capitals too
    let kills = |x: &str| matches!(x, "delete" | "destroy" | "purge" | "terminate" | "uninstall" | "unpublish" | "nuke" | "erase" | "wipe" | "delete-batch" | "delete-all" | "deleteall" | "bulk-delete" | "permanent-delete");
    let removes = |x: &str| kills(x) || matches!(x, "rm" | "remove" | "del" | "drop" | "rb" | "reset" | "cancel" | "reset-all");
    match n {
        "git" if args.iter().any(|a| {
            let l = a.to_ascii_lowercase();
            l.contains("gc.pruneexpire") && (l.contains("now") || has(args, "now")) || l.contains("remote.") && (l.contains(".mirror") && !l.contains("false") || l.contains(".push=+") || l.contains(".push") && args.iter().any(|x| x.starts_with("+refs") || x == "+:"))
        }) => Some(HISTORY),
        "git" if args.first().is_some_and(|a| a == "send-pack") && (long(args, "--force") || long(args, "--mirror")) => Some("force-pushes, which can overwrite history on the remote"),
        // git's own safety switch for `clean`, turned off in the same line
        "git" if line.to_ascii_lowercase().contains("clean.requireforce") && line.contains("false") && has(args, "clean") && !short(args, 'n') => Some("deletes untracked files (git clean)"),
        "git" if matches!(git_sub(args).0.as_str(), "gc" | "maintenance" | "repack") && line.contains("GIT_CONFIG") && line.to_ascii_lowercase().contains("pruneexpire") => Some(HISTORY),
        "git" => git(args, 0),
        "op" | "doppler" | "infisical" | "akeyless" | "bws" | "bw" | "lpass" | "keeper" | "dcli" | "phase" if plain(args, &["--account", "--format", "--project", "-p", "--config", "-c", "--session", "--env", "--path"]).iter().any(|x| removes(x)) => Some("deletes passwords or keys from your secret store"),
        "cbt" if args.iter().any(|a| matches!(a.as_str(), "deleteallrows" | "deletetable" | "deleterow" | "deletefamily" | "deleteinstance" | "deletecluster" | "deleteappprofile" | "deletecolumn")) => Some(DATA),
        "firebase" if args.iter().any(|a| a == "database:set" || a == "database:update") && args.iter().any(|a| a == "/") => Some(DATA),
        "heroku" if args.iter().any(|a| matches!(a.as_str(), "pg:copy" | "pg:restore" | "pg:backups:restore")) => Some("replaces a whole database"),
        "netsh" if line.to_ascii_lowercase().contains("firewall") && line.to_ascii_lowercase().contains(" off") => Some(SYSTEM),
        "kubectl" | "k" | "oc" | "kubecolor" | "microk8s" | "k3s" | "k0s" => {
            let p = plain(args, KUBE);
            // `lerna --loglevel silent publish`
    let p: Vec<&str> = if n == "lerna" { args.iter().map(String::as_str).skip_while(|x| *x != "publish").collect() } else { p };
    let p: Vec<&str> = p.into_iter().skip_while(|x| matches!(*x, "kubectl" | "oc")).collect();
            match p.first().copied().unwrap_or("") {
                _ if dry => None,
                "delete" => Some("deletes Kubernetes resources"),
                "drain" => Some("moves every program off a Kubernetes machine (drain)"),
                "replace" if long(args, "--force") => Some("deletes Kubernetes resources"),
                "scale" if values(args, &["--replicas"]).contains(&"0") => Some("stops a program on Kubernetes (no copies left)"),
                "apply" | "create" if values(args, &["-f", "--filename", "-k"]).iter().any(|f| f.starts_with("http")) => Some("starts something on Kubernetes that is described on another computer"),
                "apply" if long(args, "--prune") => Some("deletes Kubernetes resources that are not in the files (apply --prune)"),
                _ => None,
            }
        }
        "aws" | "awslocal" => {
            let p = plain(args, &["--profile", "--region", "--output", "--endpoint-url", "--query", "--ca-bundle", "--cli-read-timeout", "--cli-connect-timeout", "--color"]);
            let (service, op) = (p.first().copied().unwrap_or(""), p.get(1).copied().unwrap_or(""));
            // (only EC2 knows --dry-run, only s3 --dryrun)
            let dry = dry && (service == "s3" || service == "ec2" || args.iter().any(|a| a == "help"));
            if dry || n == "awslocal" {
                None
            } else if service == "s3" {
                (matches!(op, "rm" | "rb") || op == "sync" && long(args, "--delete")).then_some("deletes AWS resources")
            } else if ["delete-", "terminate-", "batch-delete", "purge-", "deregister-", "destroy-", "remove-", "schedule-key-deletion", "close-", "empty-", "reset-db", "disable-key", "force-delete", "expire-", "cancel-key"].iter().any(|v| op.starts_with(v)) {
                Some("deletes AWS resources")
            } else if matches!(op, "create-access-key" | "create-login-profile" | "update-login-profile" | "add-user-to-group" | "update-assume-role-policy" | "authorize-security-group-ingress" | "put-bucket-acl" | "put-object-acl" | "put-bucket-policy" | "put-public-access-block" | "add-permission" | "put-key-policy" | "modify-snapshot-attribute" | "modify-image-attribute" | "change-resource-record-sets") || service == "iam" && (op.starts_with("attach-") || op.starts_with("put-")) {
                Some(if op == "change-resource-record-sets" { "changes where your internet names point (DNS)" } else { RIGHTS })
            } else {
                (values(args, &["--desired-count", "--desired-capacity", "--backup-retention-period"]).contains(&"0")).then_some("stops a program, or its backups, in the cloud")
            }
        }
        "gcloud" | "gsutil" | "bq" => {
            if dry {
                return None;
            }
            let p = plain(args, &["--project", "--account", "--configuration", "--zone", "--region", "--format", "--filter", "-o", "-h", "--project_id", "--location", "--dataset_id", "--impersonate-service-account"]);
            let words = &p[..p.len().min(6)];
            if words.iter().any(|x| matches!(*x, "add-iam-policy-binding" | "set-iam-policy" | "defacl") || n == "gsutil" && matches!(*x, "acl" | "iam")) && (n == "gcloud" || args.iter().any(|a| a.contains("allUsers") || a.contains("allAuthenticatedUsers") || a.contains("public-read"))) {
                return Some(RIGHTS);
            }
            let sync = long(args, "--delete-unmatched-destination-objects") || n == "gsutil" && p.first() == Some(&"rsync") && short(args, 'd');
            (sync || words.iter().take(if n == "gcloud" { 6 } else { 1 }).any(|x| kills(x) || matches!(*x, "rm" | "rb"))).then_some("deletes Google Cloud resources")
        }
        "az" | "azd" => {
            let mut p: Vec<&str> = Vec::new();
            for x in plain(args, &["--subscription", "-o", "--output", "--query", "-g", "--resource-group", "-n", "--name"]) {
                p.push(x);
            }
            let words = &p[..p.len().min(7)];
            let rest = values(args, &["--method", "-m", "--http-method"]).iter().any(|m| m.eq_ignore_ascii_case("delete"));
            if dry || words.first() == Some(&"cache") || words.first() == Some(&"config") {
                None
            } else if rest || words.iter().any(|x| kills(x) || matches!(*x, "remove" | "cancel" | "reset-all" | "down")) || words.first() == Some(&"devops") && words.last() == Some(&"reset") {
                Some("deletes Azure resources")
            } else if words.starts_with(&["role", "assignment", "create"]) || words.windows(2).any(|x| x == ["credential", "reset"]) || words.contains(&"create-for-rbac") {
                Some(RIGHTS)
            } else {
                None
            }
        }
        "kubeadm" => (has(args, "reset") && !dry).then_some("takes a Kubernetes machine apart (kubeadm reset)"),
        "istioctl" => (has(args, "uninstall") && !dry).then_some("deletes Kubernetes resources"),
        "terraform" | "tofu" | "terragrunt" | "opentofu" | "cdktf" => {
            let p = plain(args, &["--terragrunt-working-dir", "--working-dir", "--terragrunt-config", "-var", "-var-file", "-chdir"]);
            let auto = args.iter().any(|a| a.contains("auto-approve") || a.contains("non-interactive"));
            let first = p.iter().find(|x| !matches!(**x, "run-all" | "run" | "stack")).copied().unwrap_or("");
            const T: &str = "changes or destroys cloud infrastructure";
            match first {
                _ if dry => None,
                "destroy" => Some(T),
                // a saved plan is applied without a question
                "apply" | "deploy" => (auto || args.iter().any(|a| matches!(a.trim_start_matches('-'), "destroy" | "destroy=true")) || p.last() != Some(&first) || line.contains("yes")).then_some(T),
                "state" => p.iter().any(|x| matches!(*x, "rm" | "push" | "mv" | "replace-provider")).then_some(T),
                "workspace" => p.contains(&"delete").then_some(T),
                "force-unlock" | "taint" => Some(T),
                _ => None,
            }
        }
        "heroku" | "netlify" | "ntl" | "firebase" | "eb" | "dokku" | "cf" | "expo" | "eas" | "amplify" | "sentry-cli" | "shopify" | "doctl" | "fly" | "flyctl" | "vercel" | "vc" | "supabase" | "railway" | "wrangler" | "pulumi" | "helm" | "helmfile" | "argocd" | "flux" | "eksctl" | "kind" | "minikube" | "k3d" | "k9s" | "civo" | "linode-cli" | "hcloud" | "scw" | "vultr-cli" | "oci" | "ibmcloud" | "ovhcloud" | "databricks" | "snow" | "neonctl" | "neon" | "turso" | "pscale" | "upstash" | "render" | "koyeb" | "copilot" | "sst" | "cdk" | "sam" | "serverless" | "sls" | "nomad" | "consul"
        | "vault" | "etcdctl" | "influx" | "confluent" | "rpk" | "fastly" | "cloudflared" | "vagrant" | "multipass" | "lxc" | "incus" | "virsh" | "prlctl" | "vboxmanage" | "velero" | "kops" | "rosa" | "aliyun" | "tccli" | "stripe" | "convex" | "kamal" | "modal" | "appwrite" | "pocketbase" | "northflank" | "zeabur" | "crossplane" | "limactl" | "colima" | "kaf" | "kcat" | "atlas" | "mongocli" | "akamai" | "aiven" | "avn" | "astro" | "temporal" | "docker-machine" | "machinectl" => {
            let p = plain(args, &["-a", "--app", "-n", "--namespace", "-r", "--remote", "-p", "--profile", "--project", "--org", "-o", "--output", "--token", "-t", "--config", "-c", "--cwd", "--kube-context", "--stack", "-s", "--context", "--region", "--env", "-e", "--name"]);
            if dry {
                return None;
            }
            let words: Vec<String> = p.iter().take(5).map(|x| last(x)).collect();
            let colon = p.first().is_some_and(|x| x.contains(':') && (removes(&last(x)) || matches!(last(x).as_str(), "disable" | "clear" | "unset")));
            // a list of chart sources, plugins or settings on this computer
            if p.iter().take(2).any(|x| matches!(*x, "repo" | "plugin" | "plugins" | "config" | "cache" | "completion" | "context" | "history" | "help" | "docs" | "logs" | "status" | "search")) && n != "argocd" {
                return None;
            }
            if n == "supabase" && words.first().is_some_and(|x| x == "db") && !long(args, "--linked") && !long(args, "--db-url") {
                return None;
            }
            let down = matches!(n, "railway" | "sst" | "pulumi") && words.first().is_some_and(|x| x == "down" || x == "dn") || matches!(n, "railway" | "vercel" | "vc") && matches!(p.first().copied(), Some("down" | "rm" | "remove"));
            // the thing itself can be called `delete`; the verb stands in the first words
            let verb = p.iter().take(if matches!(n, "databricks" | "oci" | "ibmcloud") { 5 } else { 3 }).any(|x| removes(x));
            (colon || down || verb || long(args, "--no-backup") && n == "supabase" || n == "vault" && words.iter().any(|x| matches!(x.as_str(), "disable" | "revoke" | "seal" | "remove-peer")) || n == "nomad" && (words.iter().any(|x| x == "gc") || long(args, "-purge") || has(args, "-purge")) || words.get(1).is_some_and(|x| x == "unset") || n == "vercel" && words.first().is_some_and(|x| x == "alias") && words.get(1).is_some_and(|x| x == "rm")).then_some(CLOUD)
        }
        "ansible" => args.iter().any(|a| a.contains("state=absent") || a.contains("state=wiped")).then_some("deletes files on other computers"),
        "docker" | "podman" | "nerdctl" | "docker-compose" | "podman-compose" => {
            let p = plain(args, &["--context", "-c", "-H", "--host", "--config", "-l", "--log-level", "-f", "--file", "-p", "--project-name", "--profile", "--env-file", "--project-directory", "--url", "--connection", "--filter"]);
            let compose = n.ends_with("compose") || p.first() == Some(&"compose");
            let mut p: Vec<&str> = p.into_iter().skip_while(|x| *x == "compose").collect();
            if p.first() == Some(&"container") && p.get(1).is_some_and(|x| matches!(*x, "run" | "create")) {
                p.remove(0);
            }
            let (a, b) = (p.first().copied().unwrap_or(""), p.get(1).copied().unwrap_or(""));
            let volumes = short(args, 'v') || long(args, "--volumes");
            let force = args.iter().any(|x| x == "--force") || args.iter().skip_while(|x| *x != "rm" && *x != "remove").any(|x| x.starts_with('-') && !x.starts_with("--") && x.contains('f'));
            const D: &str = "deletes Docker data";
            if dry {
                return None;
            }
            if !compose && matches!(a, "run" | "create") {
                let shared = values(args, &["-v", "--volume", "--mount"]).iter().any(|m| {
                    let from = m.split(',').find_map(|x| x.strip_prefix("source=").or_else(|| x.strip_prefix("src="))).unwrap_or_else(|| m.split(':').next().unwrap_or(""));
                    let t = from.trim_end_matches('/');
                    t.is_empty() && from.starts_with('/') || matches!(t, "~" | "$HOME" | "/etc" | "/root" | "/home" | "/usr" | "/var" | "/boot" | "/dev" | "/proc" | "/sys" | "/Users" | "/var/run" | "/run") || t.ends_with("docker.sock") || ["/etc/", "/.ssh", "/.aws"].iter().any(|x| t.contains(x))
                });
                let open = long(args, "--privileged") && !has(args, "--privileged=false") || values(args, &["--pid", "--userns", "--ipc"]).contains(&"host") || values(args, &["--cap-add"]).iter().any(|c| c.eq_ignore_ascii_case("all") || c.to_ascii_uppercase().ends_with("SYS_ADMIN"));
                return (shared || open).then_some("starts a container that can reach this whole computer");
            }
            if compose {
                return (a == "down" && volumes || a == "rm" && (volumes || args.iter().any(|x| x.starts_with('-') && !x.starts_with("--") && x.contains('v')))).then_some(D);
            }
            match (a, b) {
                ("system", "prune" | "reset") | ("volume", "prune" | "rm" | "remove") | ("image" | "container", "prune") | ("stack" | "service" | "secret" | "machine", "rm" | "remove") => Some(D),
                ("rm" | "remove", _) | ("container", "rm" | "remove") => (force || volumes).then_some(D),
                ("swarm", "leave") => force.then_some(D),
                _ => None,
            }
        }
        "dropdb" | "dropuser" | "pg_dropcluster" | "pg_resetwal" | "pg_resetxlog" => Some(DATA),
        // `-l` and `-f` only write a list or a file
        "pg_restore" => ((long(args, "--clean") || short(args, 'c')) && !short(args, 'l') && !long(args, "--list") && values(args, &["-f", "--file"]).is_empty()).then_some("empties a database before it is filled again (pg_restore --clean)"),
        "mongorestore" => (long(args, "--drop") && !dry).then_some("empties a database before it is filled again (mongorestore --drop)"),
        "patronictl" => (has(args, "remove") || has(args, "reinit") || has(args, "failover")).then_some(DATA),
        "mysqladmin" => (has(args, "drop") || has(args, "dro")).then_some(DATA),
        "redis-cli" | "valkey-cli" | "keydb-cli" => (args.iter().any(|a| matches!(a.to_ascii_lowercase().trim(), "flushall" | "flushdb" | "swapdb" | "shutdown" | "replicaof" | "slaveof")) || {
            static F: OnceLock<Regex> = OnceLock::new();
            F.get_or_init(|| crate::pattern(r"(?i)\bflush(?:all|db)\b|\bfunction\s+flush\b|\bconfig\s+set\s+(?:dir|dbfilename|save|appendonly)\b").unwrap()).is_match(line)
                // `EVAL 'return redis.call("FLUSH" .. "ALL")'`
                || line.to_ascii_lowercase().contains("eval") && { let l: String = line.to_ascii_lowercase().chars().filter(char::is_ascii_alphanumeric).collect(); l.contains("flushall") || l.contains("flushdb") || l.contains("stringchar") }
        }).then_some(DATA).or_else(|| ((line.contains("--scan") || line.to_ascii_lowercase().contains(" keys ")) && args.iter().any(|a| matches!(a.to_ascii_lowercase().as_str(), "del" | "unlink"))).then_some(DATA)),
        "mongosh" | "mongo" => {
            static M: OnceLock<Regex> = OnceLock::new();
            let m = M.get_or_init(|| crate::pattern(r#"(?i)\bdropdatabase\b|\bdrop\w*\s*(?:\(|$)|\b(?:deletemany|remove|deleteone)\s*\(\s*(?:\{\s*\}\s*(?:,[^)]*)?)?\)|["']?\$out["']?\s*:|deletemany["']?\s*:\s*\{\s*["']?filter["']?\s*:\s*\{\s*\}|\bdeletes["']?\s*:|droptarget["']?\s*:\s*true|\bshutdownserver\b|\b(?:deletemany|remove)\s*\(\s*\{\s*["']?\w+["']?\s*:\s*\{\s*["']?\$(?:exists["']?\s*:\s*true|ne["']?\s*:\s*null)"#).unwrap());
            // (`echo 'db.dropDatabase()' | mongosh`)
            (args.iter().any(|a| m.is_match(a)) || (line.contains('|') || line.contains("<<")) && m.is_match(line)).then_some(DATA)
        }
        "rabbitmqctl" | "rabbitmqadmin" => args.iter().any(|a| matches!(a.as_str(), "reset" | "force_reset" | "purge" | "delete") || a.starts_with("delete_") || a.starts_with("purge_")).then_some(DATA),
        "kafka-topics" | "kafka-topics.sh" | "kafka-consumer-groups" | "kafka-delete-records" | "kafka-delete-records.sh" => (long(args, "--delete") || n.contains("delete")).then_some(DATA),
        "rails" | "rake" | "python" | "python3" | "py" | "manage.py" | "django-admin" | "php" | "artisan" | "console" | "symfony" | "prisma" | "sequelize" | "sequelize-cli" | "typeorm" | "knex" | "alembic" | "flask" | "flyway" | "liquibase" | "drizzle-kit" | "mix" | "dotnet" | "mikro-orm" | "node-pg-migrate" | "dbmate" | "goose" | "migrate" | "atlas-cli" | "npm" | "typeorm-ts-node-commonjs" | "typeorm-ts-node-esm"
            if !line.contains("RAILS_ENV=test") && !line.contains("NODE_ENV=test") =>
        {
            let p = plain(args, &["--schema", "--config", "-c", "-d", "--dataSource", "--env", "--knexfile", "-m", "--project", "--startup-project"]);
            let f = p.first().copied().unwrap_or("");
            let django = matches!(n, "manage.py" | "django-admin") || args.windows(2).any(|x| x[0] == "-m" && x[1] == "django") || f.ends_with("manage.py");
            let artisan = n == "artisan" || f.ends_with("artisan");
            let two = |a: &str, b: &str| p.windows(2).any(|x| x == [a, b]);
            let any = |l: &[&str]| p.iter().any(|x| l.contains(x));
            let hit = match n {
                "rails" | "rake" => any(&["db:drop", "db:reset", "db:schema:load", "db:purge", "db:truncate_all", "db:migrate:reset", "db:drop:all", "db:structure:load", "db:seed:replant"]) || p.iter().any(|x| x.starts_with("db:drop")),
                "npm" => return package(n, args, dry),
                _ if django => any(&["flush", "reset_db", "sqlflush"]) && !has(args, "--sqlflush") || two("migrate", "zero") || p.len() > 2 && p.contains(&"migrate") && p.last() == Some(&"zero"),
                _ if artisan => p.iter().any(|x| x.starts_with("migrate:fresh") || x.starts_with("migrate:refresh") || x.starts_with("migrate:reset") || *x == "db:wipe"),
                "php" | "console" | "symfony" => p.iter().any(|x| matches!(*x, "doctrine:database:drop" | "doctrine:schema:drop" | "d:d:d" | "d:s:d")),
                "prisma" => two("migrate", "reset") || two("db", "push") && (long(args, "--force-reset") || long(args, "--accept-data-loss")),
                "sequelize" | "sequelize-cli" => any(&["db:drop", "db:migrate:undo:all"]),
                "typeorm" | "typeorm-ts-node-commonjs" | "typeorm-ts-node-esm" => any(&["schema:drop"]),
                "knex" => any(&["migrate:rollback"]) && long(args, "--all"),
                "alembic" | "flask" => two("downgrade", "base"),
                "flyway" => any(&["clean"]),
                "liquibase" => any(&["dropAll", "drop-all", "rollback"]),
                "drizzle-kit" => any(&["push"]) && long(args, "--force"),
                "mix" => p.iter().any(|x| matches!(*x, "ecto.drop" | "ecto.reset")) || any(&["ecto.rollback"]) && long(args, "--all"),
                "dotnet" if two("nuget", "push") => return Some(PUBLISH),
                "dotnet" => p.windows(3).any(|x| x == ["ef", "database", "drop"]) || p.windows(4).any(|x| x == ["ef", "database", "update", "0"]),
                "mikro-orm" => p.iter().any(|x| matches!(*x, "schema:drop" | "schema:fresh" | "migration:fresh")),
                "dbmate" => any(&["drop"]),
                "goose" => any(&["reset", "down-to"]),
                "migrate" => any(&["drop"]) || any(&["down"]) && (long(args, "--all") || long(args, "-all")),
                _ => false,
            };
            hit.then_some("deletes or empties a database")
        }
        "gh" | "glab" | "hub" | "tea" => {
            let p = plain(args, &["-R", "--repo", "--hostname", "-H", "--header", "-f", "-F", "--field", "--raw-field", "-q", "--jq", "-t", "--template", "-n", "--notes", "--title", "--body", "-b"]);
            let (a, b) = (p.first().copied().unwrap_or(""), p.get(1).copied().unwrap_or(""));
            let mut method = values(args, &["-X", "--method"]);
            // `-iX DELETE`, `-iXDELETE`
            for (i, x) in args.iter().enumerate().filter(|(_, x)| x.starts_with("-i") && x.contains('X')) {
                let v = x.split_once('X').map(|v| v.1).unwrap_or("");
                method.push(if v.is_empty() { args.get(i + 1).map(String::as_str).unwrap_or("") } else { v });
            }
            let fields = values(args, &["-f", "-F", "--field", "--raw-field"]);
            const G: &str = "deletes on GitHub";
            const P: &str = "makes something on GitHub public, or goes around its checks";
            if a == "api" {
                if fields.iter().any(|x| matches!(x.replace(' ', "").as_str(), "private=false" | "visibility=public" | "archived=true" | "enforce_admins=false")) {
                    return Some(P);
                }
                if method.iter().any(|m| matches!(m.to_ascii_uppercase().as_str(), "PUT" | "PATCH")) && args.iter().any(|x| x.contains("/protection") || x.contains("actions/permissions")) {
                    return Some(P);
                }
                if fields.iter().any(|x| x.replace(' ', "") == "force=true") && args.iter().any(|x| x.contains("/git/refs")) {
                    return Some("force-pushes, which can overwrite history on the remote");
                }
                return (method.iter().any(|m| m.trim_start_matches('=').eq_ignore_ascii_case("delete")) || fields.iter().any(|x| x.starts_with("query=") && mutation(x))).then_some(G);
            }
            if long(args, "--visibility") && values(args, &["--visibility"]).contains(&"public") && matches!(b, "edit" | "create") || matches!(a, "pr" | "mr") && b == "merge" && long(args, "--admin") {
                return Some(P);
            }
            (matches!(a, "repo" | "release" | "secret" | "variable" | "issue" | "run" | "project" | "gist" | "environment" | "ruleset" | "codespace" | "cs" | "ssh-key" | "gpg-key" | "deploy-key" | "mr" | "ci" | "token" | "group" | "org" | "user" | "pipeline" | "schedule" | "snippet" | "releases" | "repos") && (removes(b) || matches!(b, "delete-asset" | "archive" | "transfer" | "item-delete" | "field-delete") || b == "deploy-key" && p.get(2).is_some_and(|x| removes(x)))).then_some(G)
        }
        "pnpm" | "yarn" | "bun" | "cargo" | "gem" | "poetry" | "uv" | "hatch" | "flit" | "pdm" | "maturin" | "twine" | "mvn" | "mvnw" | "gradle" | "gradlew" | "vsce" | "ovsx" | "lerna" | "changeset" | "np" | "release-it" | "semantic-release" | "jsr" | "deno" | "pub" | "dart" | "flutter" | "nuget" | "pod" | "rye" | "setup.py" | "clojars" | "sbt" => package(n, args, dry),
        "rclone" => (!dry && !short(args, 'n') && plain(args, &["--config"]).first().is_some_and(|x| matches!(*x, "purge" | "delete" | "deletefile" | "sync" | "rmdirs" | "cleanup" | "move"))).then_some(CLOUD),
        "mc" | "s3cmd" | "s5cmd" | "b2" | "ossutil" | "azcopy" | "swift" => {
            let p = plain(args, &["-c", "--config", "--profile", "--endpoint-url"]);
            let sync = n == "azcopy" && args.iter().enumerate().any(|(i, a)| a == "--delete-destination=true" || a == "--delete-destination" && args.get(i + 1).is_none_or(|v| v != "false"));
            (sync || !dry && p.first().is_some_and(|x| matches!(*x, "rb" | "del" | "rm" | "remove" | "delete" | "delete-file-version" | "delete-bucket" | "undo")) || long(args, "--delete-removed") || long(args, "--remove") && n == "mc").then_some(CLOUD)
        }
        "restic" | "borg" | "kopia" | "duplicity" | "duplicacy" | "rdiff-backup" | "tarsnap" | "pgbackrest" | "wal-g" | "barman" => {
            let p = plain(args, &["-r", "--repo", "-p", "--password-file", "--keep-last", "--keep-daily", "--keep-weekly", "--keep-monthly"]);
            (!dry && (p.iter().take(2).any(|x| matches!(*x, "forget" | "prune" | "delete" | "repo-delete" | "stanza-delete" | "expire") || x.starts_with("remove-")) || short(args, 'd') && n == "tarsnap")).then_some("deletes backups")
        }
        "fdisk" | "gdisk" | "cfdisk" => (!short(args, 'l') && !long(args, "--list") && !short(args, 'v') && args.iter().any(|a| a.starts_with("/dev/"))).then_some(DISK),
        "dd" => args.iter().any(|a| a.strip_prefix("of=/dev/").is_some_and(|d| !matches!(d, "null" | "zero" | "stdout" | "stderr" | "tty" | "fd/1"))).then_some(DISK),
        "zfs" | "zpool" | "btrfs" | "lvremove" | "vgremove" | "pvremove" | "wipefs" | "sgdisk" | "sfdisk" | "parted" | "blkdiscard" | "cryptsetup" | "hdparm" | "nvme" | "tmutil" | "mdadm" | "badblocks" | "mkswap" | "vssadmin" | "wbadmin" | "diskpart" | "snapper" | "timeshift" | "lvreduce" | "ceph" | "rbd" | "newfs_apfs" | "asr" => {
            let p = plain(args, &[]);
            let any = |l: &[&str]| p.iter().take(3).any(|x| l.contains(&x.to_ascii_lowercase().as_str()));
            if dry && n != "zpool" && n != "lvremove" || matches!(n, "zfs" | "sgdisk" | "wipefs" | "blkdiscard" | "sfdisk") && short(args, 'n') || long(args, "--no-act") {
                return None;
            }
            let hit = match n {
                "zfs" | "zpool" | "ceph" | "rbd" | "btrfs" | "tmutil" | "snapper" | "vssadmin" | "wbadmin" | "mdadm" => any(&["destroy", "rollback", "labelclear", "delete", "rm", "remove", "purge", "deletelocalsnapshots", "catalog"]) || p.iter().any(|x| x.eq_ignore_ascii_case("delete") || x.eq_ignore_ascii_case("resize")) && n.ends_with("admin") || long(args, "--zero-superblock"),
                "wipefs" => short(args, 'a') || long(args, "--all") || short(args, 'o'),
                "sgdisk" => args.iter().any(|a| matches!(a.as_str(), "-Z" | "-z" | "-o") || a.starts_with("--zap") || a.starts_with("--clear") || a.starts_with("--delete") || a.starts_with("-d")),
                "sfdisk" => long(args, "--delete") || long(args, "--wipe") || line.contains('|') || line.contains('<'),
                "parted" => p.iter().any(|x| matches!(*x, "mklabel" | "rm" | "mktable" | "mkpart" | "resizepart" | "move" | "resize")),
                "cryptsetup" => any(&["erase", "luksformat", "reencrypt", "lukserase", "lukskillslot", "luksremovekey", "luksheaderrestore", "luksaddkey", "lukschangekey"]) || args.iter().any(|a| matches!(a.as_str(), "--dump-master-key" | "--dump-volume-key")),
                "hdparm" => args.iter().any(|a| a.contains("security-erase") || a.contains("trim-sector")),
                "nvme" => any(&["format", "sanitize"]),
                "badblocks" => short(args, 'w'),
                "timeshift" => long(args, "--delete") || long(args, "--delete-all"),
                "diskpart" | "asr" | "newfs_apfs" => true,
                _ => true,
            };
            hit.then_some(DISK)
        }
        "chmod" | "chown" | "chgrp" | "setfacl" | "chattr" | "chflags" | "chcon" => {
            let p = plain(args, &["-m", "-M", "-x", "--modify", "--reference"]);
            let deep = short(args, 'R') || has(args, "{}") || long(args, "--recursive") || args.iter().any(|a| a == "-R");
            let mode = p.first().copied().unwrap_or("");
            let open = n == "chmod" && (mode.trim_start_matches('0').len() == 3 && mode.ends_with("77") || matches!(mode, "a+rwx" | "a=rwx" | "ugo+rwx" | "+rwx" | "o+w" | "a+w" | "o+rw" | "a+rw" | "777"));
            let shut = n == "chmod" && matches!(mode, "000" | "0" | "0000" | "a-rwx" | "a-r" | "a=" | "ugo-rwx" | "-rwx" | "u-rwx") || n == "chattr" && args.iter().any(|a| a.starts_with('+') && a.contains('i'));
            // `chmod -R 644 .`: without x nobody can enter the folders any more
            let shut = shut || n == "chmod" && deep && (mode.len() == 3 && mode.chars().all(|c| c.is_ascii_digit()) && mode.as_bytes()[0].is_ascii_digit() && (mode.as_bytes()[0] - b'0') & 1 == 0 || matches!(mode, "a-w" | "u-w" | "a-x" | "u-x" | "-x" | "-w" | "=000" | "=")) && p.iter().skip(1).any(|t| matches!(*t, "." | "./" | "*" | ".git"));
            let suid = n == "chmod" && (mode.split(',').any(|m| m.split_once('+').is_some_and(|(_, m)| m.contains('s'))) || mode.len() == 4 && mode.starts_with(['4', '2', '6']) && mode.chars().all(|c| c.is_ascii_digit()));
            let system = p.iter().skip(usize::from(n != "setfacl")).filter(|t| t.starts_with(['/', '~', '$'])).any(|t| {
                let t = t.trim_end_matches("/*").trim_end_matches('/');
                matches!(t, "" | "~" | "$HOME" | "/root" | "/home" | "/Users" | "/opt" | "/srv" | "/mnt" | "/var") || ["/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/dev", "/sys", "/proc", "/System", "/Library", "/var/lib", "/private/etc"].iter().any(|s| t == *s || t.starts_with(&format!("{s}/")) && !t.starts_with("/usr/local/"))
            });
            // giving your own folder back to yourself
            let mine = n == "chown" && (mode.contains(UNKNOWN) || mode.starts_with('$')) && !p.iter().skip(1).any(|t| t.starts_with('/'));
            if suid || !mine && system && (deep || open || shut) || deep && p.iter().any(|t| *t == "/") {
                Some(SYSTEM)
            } else {
                let keys = open && p.iter().skip(1).any(|f| crate::policy::is_secret_path(f));
                // `chmod -R 700 ~`, `chown -R x /usr`: every file below gets the same rights
                let all = deep && p.iter().skip(1).any(|f| matches!(f.trim_end_matches(['/', '*']), "" | "~" | "$HOME" | "/home" | "/Users" | "/usr" | "/var" | "/etc" | "/bin" | "/lib" | "/opt" | "/System" | "/Library" | "/root"));
                if keys {
                    return Some("lets everybody on this computer read or change a file with keys");
                }
                (deep && (open || shut) || all).then_some("opens a whole folder to everyone, or closes it to you")
            }
        }
        "userdel" | "deluser" | "groupdel" | "delgroup" => Some(SYSTEM),
        "passwd" => (short(args, 'd') || short(args, 'l') || long(args, "--delete") || long(args, "--lock")).then_some(SYSTEM),
        "usermod" => (args.iter().any(|a| matches!(a.as_str(), "sudo" | "wheel" | "root" | "docker" | "admin")) || short(args, 'L') || short(args, 'p')).then_some(SYSTEM),
        "iptables" | "ip6tables" | "iptables-legacy" | "iptables-nft" => (short(args, 'F') || short(args, 'X') || long(args, "--flush") || args.windows(3).any(|x| matches!(x[0].as_str(), "-P" | "--policy")) || args.windows(2).any(|x| x[0] == "-j" && matches!(x[1].as_str(), "DROP" | "REJECT")) && !args.iter().any(|a| matches!(a.as_str(), "-s" | "-d" | "--dport" | "-p"))).then_some(SYSTEM),
        "ip" => (args.iter().any(|a| a == "flush") || has(args, "link") && has(args, "down") || has(args, "route") && args.iter().any(|a| matches!(a.as_str(), "del" | "delete"))).then_some("cuts this computer off from the network"),
        "ifconfig" => has(args, "down").then_some("cuts this computer off from the network"),
        "nft" => args.windows(2).any(|x| x[0] == "flush" || x[0] == "delete").then_some(SYSTEM),
        "ufw" => args.iter().any(|a| matches!(a.as_str(), "disable" | "reset")).then_some(SYSTEM),
        "setenforce" => has(args, "0").then_some(SYSTEM),
        "pfctl" => (short(args, 'd') || short(args, 'F')).then_some(SYSTEM),
        "spctl" | "csrutil" => args.iter().any(|a| matches!(a.as_str(), "--master-disable" | "--global-disable" | "disable")).then_some(SYSTEM),
        "shutdown" | "reboot" | "halt" | "poweroff" => (!short(args, 'c') && !has(args, "/a")).then_some(SYSTEM),
        "init" | "telinit" => args.first().is_some_and(|a| matches!(a.as_str(), "0" | "6" | "1")).then_some(SYSTEM),
        "systemctl" => {
            let p = plain(args, &["-H", "-M", "-t"]);
            let user = long(args, "--user");
            matches!(p.first().copied(), Some("poweroff" | "reboot" | "halt" | "rescue" | "emergency" | "isolate" | "kexec")).then_some(SYSTEM).or_else(|| (!user && matches!(p.first().copied(), Some("disable" | "mask"))).then_some(SYSTEM))
        }
        "kill" if args.first().is_some_and(|a| a == "-0") => None,
        "kill" => args.iter().skip(1).any(|a| a == "-1" || a == "1").then_some("ends every program you run"),
        "pkill" | "killall" | "skill" => {
            let who = args.iter().any(|a| a == "-u" || a == "-U" || a.starts_with("--euid") || a.starts_with("--uid"));
            (who && plain(args, &["-u", "-U", "--euid", "--uid", "-s", "--signal", "-t", "-g"]).iter().all(|x| x.is_empty()) || plain(args, &["-u"]).iter().any(|x| matches!(*x, "." | ".*"))).then_some("ends every program you run")
        }
        "curl" | "wget" | "wget2" | "http" | "https" | "xh" | "xhs" | "curlie" | "iwr" | "irm" | "invoke-webrequest" | "invoke-restmethod" => {
            let m = values(args, &["-X", "--request", "--method", "-Method", "-method"]);
            let p = plain(args, &["-X", "--request", "-H", "--header", "-u", "--user", "-o", "--output"]);
            let del = m.iter().any(|m| m.eq_ignore_ascii_case("delete")) || matches!(n, "http" | "https" | "xh" | "xhs") && args.iter().any(|x| x == "DELETE" || p.first() == Some(&x.as_str()) && x == "delete");
            if args.iter().any(|a| mutation(a)) && !only_to_here(args) {
                return Some("deletes something through a web service");
            }
            // trying out a web program on this computer is ordinary work, but not emptying a whole search server
            let own = |a: &str| here(a) || a.starts_with(":") && a[1..].starts_with(|c: char| c.is_ascii_digit() || c == '/');
            if args.iter().any(|a| a.contains("/_delete_by_query")) {
                return Some(DATA);
            }
            let all = args.iter().any(|a| a.contains("/_all") || a.contains(":9200/") || a.contains(":9201/") || own(a) && a.contains('*') && a.contains('/'));
            (del && (all || !args.iter().any(|a| own(a)) || args.iter().any(|a| a.starts_with("http") && a.contains("://") && !here(a)))).then_some("deletes something through a web service")
        }
        _ => None,
    }
}

/// A GraphQL text that deletes something.
fn mutation(t: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    t.contains("mutation") && R.get_or_init(|| crate::pattern(r"(?is)\bmutation\b[^{]*\{\s*(?:\w+\s*:\s*)?(?:delete|remove|archive|destroy|purge|drop)\w*").unwrap()).is_match(&t.replace("\\\"", "'"))
}

/// Publishing a package, or changing one that others already use.
fn package(n: &str, args: &[String], dry: bool) -> Why {
    let p = plain(args, &["-w", "--workspace", "--filter", "-F", "--prefix", "-C", "--dir", "--cwd", "--registry", "--tag", "--access", "--manifest-path", "-p", "--package", "--index-url", "--repository", "-r"]);
    let p: Vec<&str> = p.into_iter().skip_while(|x| matches!(*x, "workspace" | "npm") || x.starts_with('+')).collect();
    let (a, b) = (p.first().copied().unwrap_or(""), p.get(1).copied().unwrap_or(""));
    if dry {
        return None;
    }
    let hit = match n {
        "npm" | "pnpm" | "yarn" | "bun" => matches!(a, "publish" | "unpublish" | "deprecate") || matches!(a, "owner" | "author") && matches!(b, "add" | "rm" | "remove") || a == "token" && matches!(b, "create" | "revoke" | "delete") || a == "access" && matches!(b, "set" | "grant" | "public" | "revoke") || a == "dist-tag" && matches!(b, "add" | "rm") || a == "org" && matches!(b, "set" | "rm"),
        "cargo" => matches!(a, "publish" | "yank") || a == "release" && (short(args, 'x') || args.iter().any(|x| x == "-xv" || x == "--execute")) || a == "owner" && args.iter().any(|x| x.starts_with("--add") || x.starts_with("-a") || x.starts_with("--rem") || x.starts_with("-r")),
        "gem" => matches!(a, "push" | "yank") || a == "owner" && args.iter().any(|x| x.starts_with("-a") || x.starts_with("--add") || x.starts_with("-r") || x.starts_with("--rem")),
        "twine" => a == "upload",
        "setup.py" => p.contains(&"upload"),
        "maturin" => matches!(a, "publish" | "upload"),
        "mvn" | "mvnw" => p.iter().any(|x| *x == "deploy" || x.ends_with(":deploy") || *x == "release:perform") && !args.iter().any(|x| x.contains("altDeploymentRepository=local") || x.contains("skip")),
        "gradle" | "gradlew" | "sbt" => p.iter().any(|x| {
            let x = x.rsplit(':').next().unwrap_or(x).to_ascii_lowercase();
            x.starts_with("publish") && !x.contains("local") || x == "uploadarchives" || x == "closeandreleaserepository"
        }),
        "nuget" => matches!(a, "push" | "delete"),
        "pod" => a == "trunk" && matches!(b, "push" | "delete" | "deprecate"),
        "np" | "release-it" | "semantic-release" => true,
        _ => matches!(a, "publish" | "unpublish") || matches!(a, "pub") && matches!(b, "publish"),
    };
    hit.then_some(PUBLISH)
}

/// The SQL files a database program is given: `psql -f x.sql`, `mysql db < x.sql`.
pub fn sql_files(commands: &[Vec<String>]) -> Vec<String> {
    if !commands.iter().any(|c| !c.is_empty() && (c[0] == "mongosh" || c[0] == "mongo" || SQL.contains(&name(&c[0]).as_str()))) {
        return vec![];
    }
    static R: OnceLock<Regex> = OnceLock::new();
    let r = R.get_or_init(|| crate::pattern(r"(?i)(?:^|[;\n]|\d\s)\s*(?:\.read|source|\\\.|\\ir?)\s+['\x22]?([^\s;'\x22]+)").unwrap());
    commands.iter().flat_map(|c| match c[0].as_str() {
        "<" | "cat" => c[1..].iter().filter(|a| a.ends_with(".sql")).cloned().collect::<Vec<_>>(),
        n if SQL.contains(&name(n).as_str()) => values(&c[1..], &["-f", "--file", "--init-file", "-i", "--queries-file", "-init"]).into_iter().flat_map(|x| x.split(',')).map(String::from).chain(c[1..].iter().flat_map(|a| r.captures_iter(a).map(|m| m[1].to_string()))).collect(),
        "mongosh" | "mongo" => c[1..].iter().filter(|a| a.ends_with(".js")).cloned().collect(),
        _ => vec![],
    }).collect()
}

/// Tools whose words are read here one by one, so text rules need not look at them again.
pub fn reads(w: &str) -> bool {
    matches!(name(w).as_str(), "git" | "kubectl" | "docker" | "terraform" | "aws" | "gcloud" | "gh" | "npm" | "pnpm" | "yarn" | "cargo" | "twine" | "gem")
}

/// What the commands of one line do to things outside the project. `line` is the same line as text.
pub fn read(commands: &[Vec<String>], line: &str) -> Why {
    if let Some(w) = commands.iter().filter(|c| !c.is_empty()).find_map(|c| one(c, line)) {
        return Some(w);
    }
    static RAW: OnceLock<Regex> = OnceLock::new();
    // Redis commands can come through a pipe, with quotes in them
    if commands.iter().any(|c| !c.is_empty() && matches!(name(&c[0]).as_str(), "redis-cli" | "valkey-cli" | "keydb-cli")) && RAW.get_or_init(|| crate::pattern(r"(?i)\bFLUSH(?:ALL|DB)\b|\bSHUTDOWN\b|\bDEBUG\s+SEGFAULT").unwrap()).is_match(&line.replace("\\n", " ").replace("\\r", " ").replace(['"', '\'', '\\'], "")) {
        return Some(DATA);
    }
    // the SQL can come from the words, a pipe or a here-document
    let uses = |c: &Vec<String>| SQL.contains(&name(&c[0]).as_str());
    commands.iter().any(|c| !c.is_empty() && uses(c)).then(|| commands.iter().find_map(|c| c.iter().skip(1).find_map(|w| sql(w))).or_else(|| sql(line)))?
}

/// Is this address one of this computer? `localhost:3000/x` is; `localhost.example.com`, `localhost:80@example.com` and
/// `example.com/localhost` are not.
pub fn here(a: &str) -> bool {
    let a = a.trim_matches(['"', '\'']);
    let a = a.strip_prefix("http://").or_else(|| a.strip_prefix("https://")).unwrap_or(a);
    let host = a.split(['/', '?', '#', '\\']).next().unwrap_or("").to_ascii_lowercase();
    let name = if host.starts_with('[') { host.split_inclusive(']').next().unwrap_or("") } else { host.split(':').next().unwrap_or("") };
    let rest = &host[name.len()..];
    let port = rest.is_empty() || rest.strip_prefix(':').is_some_and(|p| p.chars().all(|c| c.is_ascii_alphanumeric() || "$({})_".contains(c) || c == crate::clear::UNKNOWN));
    port && (["localhost", "127.0.0.1", "[::1]", "0.0.0.0", "host.docker.internal"].contains(&name) || name.ends_with(".localhost"))
}

/// Do these words name an address of this computer, and no other?
pub fn only_to_here(args: &[String]) -> bool {
    args.iter().any(|a| here(a)) && !args.iter().any(|a| a.contains("://") && !here(a))
}

/// The same for a piece of a line that was not read word by word.
pub fn text_to_here(t: &str) -> bool {
    let mut any = false;
    for p in t.split("://").skip(1) {
        let end = p.find(|c: char| c.is_whitespace() || "'\"`;|&)".contains(c)).unwrap_or(p.len());
        if !here(&p[..end]) {
            return false;
        }
        any = true;
    }
    any
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_this_computer_is_this_computer() {
        for a in ["localhost", "localhost:3000/x", "http://localhost:3000/x?a=b", "https://127.0.0.1/x", "http://[::1]:80/x", "http://app.localhost:3000/", "http://localhost:$PORT/x"] {
            assert!(here(a), "{a}");
        }
        for a in ["http://localhost.example.com/x", "http://localhost:80@example.com/x", "http://example.com/localhost", "http://127.0.0.1.example.com/", "http://localhost@example.com", "example.com", "", "http://notlocalhost/"] {
            assert!(!here(a), "{a}");
        }
        assert!(text_to_here("curl -X DELETE http://localhost:1/x") && !text_to_here("curl http://localhost:1/x https://example.com/x") && !text_to_here("curl x"));
    }
}
