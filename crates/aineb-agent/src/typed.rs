//! Commands Costorah would never see: those typed into a program that is already running.
//!
//! Codex can start a program that stays open (`cmd.exe`, `python`, `ssh host`) and type into it later. It asks its hooks
//! about the start, not about what is typed (seen with Codex 0.180.0 on 25 December 2026). So a program that waits for
//! commands is refused, whoever starts it, and the agent is told to give each command by itself, which is checked. The
//! other agents cannot type into a program, so they lose nothing.
//!
//! The second half: programs that reach into another system (a remote database, a cluster). After outside content,
//! starting one needs the person's OK, like `ssh` does.
//!
//! This reads the command, so it has limits: a compiled program, or one that hides that it runs what it is told.

use crate::egress::{self, EgressFile};
use crate::{inside, policy};
use aineb_core::lazy::Regex;
use std::sync::OnceLock;

/// Programs that only start another one.
fn starts_another(n: &str) -> bool {
    matches!(n, "env" | "nohup" | "time" | "exec" | "command" | "builtin" | "nice" | "ionice" | "setsid" | "timeout" | "gtimeout" | "caffeinate" | "stdbuf" | "unbuffer" | "winpty" | "rlwrap" | "uv" | "uvx" | "poetry" | "pipenv" | "conda" | "npx" | "call" | "start" | "start-process" | "saps" | "op" | "doppler" | "dotenv" | "bundle" | "watch" | "strace" | "script")
}

/// The text of here-documents is what a program is given, not commands of this line (a README with "```bash" in it).
fn without_heredocs(cmd: &str) -> String {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = R.get_or_init(|| crate::pattern(r#"<<-?\s*\\?['"]?([A-Za-z_][\w.-]*)['"]?"#).unwrap());
    let mut out: Vec<&str> = vec![];
    let mut ends: Vec<String> = vec![];
    for line in cmd.lines() {
        if let Some(e) = ends.first() {
            if line.trim() == e {
                ends.remove(0);
            }
            continue;
        }
        // `<<<` is one word, not a document
        ends.extend(r.captures_iter(&line.replace("<<<", "   ")).map(|c| c[1].to_string()));
        out.push(line);
    }
    out.join("\n")
}

/// One command's words: quotes off, backslashes as slashes (they are paths on Windows).
fn words(cmd: &str) -> Vec<String> {
    policy::shell_words(&inside::without_marks(cmd).replace('\\', "/")).into_iter().next().unwrap_or_default()
}
fn name(w: &str) -> String {
    let n = w.rsplit('/').next().unwrap_or(w).to_ascii_lowercase();
    [".exe", ".cmd", ".bat"].iter().find_map(|e| n.strip_suffix(e)).unwrap_or(&n).to_string()
}
/// `python3.12` as `python`
fn family(w: &str) -> String {
    let n = name(w);
    let t = n.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    if ["python", "pypy", "ruby", "lua", "perl", "php"].contains(&t) { t.to_string() } else { n }
}
/// The words that are not options, given the options that take a value.
fn plain<'a>(args: &'a [String], valued: &[&str]) -> Vec<&'a str> {
    let mut v = vec![];
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        // `< file` and `> file` are not the program's own words
        if valued.contains(&a) || a == ">" || a == "<" {
            i += 1;
        } else if !a.starts_with('-') {
            v.push(a);
        }
        i += 1;
    }
    v
}
fn any(args: &[String], these: &[&str]) -> bool {
    args.iter().any(|a| these.iter().any(|t| a == t || (t.starts_with("--") && a.strip_prefix(t).is_some_and(|r| r.starts_with('=')))))
}
/// `-lc`, `-it`: one-letter options written together
fn letter(args: &[String], c: char) -> bool {
    args.iter().any(|a| a.starts_with('-') && !a.starts_with("--") && a[1..].contains(c))
}

const SSH_VALUED: &[&str] = &["-p", "-i", "-o", "-L", "-R", "-D", "-F", "-J", "-l", "-b", "-c", "-E", "-e", "-I", "-m", "-O", "-Q", "-S", "-W", "-w", "-B"];
const BOX_VALUED: &[&str] = &[
    "-v", "--volume", "-p", "--publish", "-e", "--env", "--env-file", "-w", "--workdir", "-u", "--user", "--name", "--network", "--entrypoint", "--mount", "--platform", "-m", "--memory", "-h", "--hostname", "-l",
    "--label", "--cpus", "--gpus", "-c", "--container", "-n", "--namespace", "--context", "--image", "-f", "--file", "--restart",
];

/// Does this command, started with nothing piped into it, wait for commands? Returns the program's name.
fn waits(w: &[String], depth: u8) -> Option<String> {
    let args = w.get(1..)?;
    let n = family(&w[0]);
    // `command -v python` only says where it is
    if n == "command" && args.first().is_some_and(|a| a == "-v" || a == "-V") || matches!(n.as_str(), "which" | "whereis" | "type" | "hash" | "get-command" | "gcm" | "where.exe") {
        return None;
    }
    if depth > 6 || args.iter().any(|a| matches!(a.as_str(), "--version" | "--help" | "-V" | "/?" | "-?")) {
        return None;
    }
    // `py -0p` lists what is installed
    if n == "py" && args.iter().any(|a| a.starts_with("-0") || a.starts_with("--list")) {
        return None;
    }
    // it reads a file, unless that "file" is the terminal
    if let Some(i) = args.iter().position(|a| a == "<") {
        if !args[i + 1..].first().is_some_and(|f| ["/dev/tty", "/dev/stdin", "CON"].contains(&f.as_str())) {
            return None;
        }
    }
    let rest = |from: usize| args.get(from..).filter(|r| !r.is_empty()).and_then(|r| waits(r, depth + 1));
    let has = |t: &[&str]| any(args, t);
    let yes = match n.as_str() {
        "sudo" | "doas" => {
            if args.iter().any(|a| matches!(a.as_str(), "-i" | "-s" | "--login" | "--shell")) && plain(args, &["-u", "-g", "-h", "-p"]).is_empty() {
                true
            } else {
                return (0..args.len()).find(|i| !args[*i].starts_with('-') && (*i == 0 || !["-u", "-g", "-h", "-p"].contains(&args[i - 1].as_str()))).and_then(rest);
            }
        }
        "su" => !letter(args, 'c') && !has(&["--command"]),
        // programs that only start another one: the first word after them that is one we know
        s if starts_another(s) => {
            // the next one of these looks through everything after it itself, so nothing is looked at twice
            let inner = match (0..args.len()).find(|i| starts_another(&family(&args[*i]))) {
                Some(k) => (0..k).find_map(rest).or_else(|| rest(k)),
                None => (0..args.len()).find_map(rest),
            };
            if inner.is_none() && n == "script" {
                args.iter().all(|a| !a.starts_with("-c") && a != "--command")
            } else {
                return inner;
            }
        }
        _ if w[0].contains('=') && !w[0].starts_with('-') && !w[0].contains('/') => return rest(0),
        "bash" | "sh" | "zsh" | "dash" | "ksh" | "fish" | "ash" | "tcsh" | "csh" | "nu" | "xonsh" => {
            !letter(args, 'c') && !has(&["--command"]) && (letter(args, 's') || plain(args, &["-o", "+o", "-O", "--rcfile", "--init-file"]).iter().all(|a| *a == "/dev/stdin" || *a == "/dev/tty"))
        }
        "cmd" => {
            let l: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
            l.iter().any(|a| a.starts_with("/k")) || !l.iter().any(|a| a.starts_with("/c") || a.starts_with("/r"))
        }
        "powershell" | "pwsh" => {
            let l: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
            let one = l.iter().position(|a| a.len() > 1 && ["-command", "-file", "-encodedcommand"].iter().any(|o| o.starts_with(a.as_str())) || a == "-ec" || a == "-enc");
            l.iter().any(|a| a.starts_with("-noe"))
                || match one {
                    Some(i) => l.get(i + 1).is_none_or(|v| v == "-"),
                    None => plain(&l, &["-executionpolicy", "-ep", "-ex", "-exec", "-outputformat", "-o", "-inputformat", "-if", "-windowstyle", "-w", "-version", "-v", "-workingdirectory", "-wd", "-configurationname", "-settingsfile"]).is_empty(),
                }
        }
        "wsl" => plain(args, &["-d", "--distribution", "-u", "--user", "--cd"]).is_empty() && !args.iter().any(|a| a.starts_with("--") && !["--distribution", "--user", "--cd"].contains(&a.as_str()) || a == "-l"),
        "python" | "pypy" | "ipython" | "py" => {
            let stays = args.iter().take_while(|a| a.starts_with('-') && !["-c", "-m"].contains(&a.as_str())).any(|a| !a.starts_with("--") && a.contains('i'));
            stays || !letter(args, 'c') && !has(&["-m"]) && plain(args, &["-W", "-X"]).iter().all(|a| *a == "/dev/stdin")
        }
        "node" | "nodejs" => has(&["-i", "--interactive"]) || !has(&["-e", "-p", "-pe", "--eval", "--print", "--test", "-c", "--check", "--run"]) && plain(args, &["-r", "--require", "--import", "--loader", "--env-file"]).is_empty() && !args.iter().any(|a| a == "-v"),
        "deno" | "bun" => plain(args, &[]).is_empty() && !has(&["-e", "--eval", "-p", "-v"]) && n == "deno" || plain(args, &[]).first() == Some(&"repl"),
        "irb" | "pry" | "ghci" | "jshell" | "psysh" | "iex.bat" => true,
        "ruby" | "perl" | "lua" => !args.iter().any(|a| a.starts_with("-e") || a == "-v" || a == "-E" || a.starts_with("-n") || a.starts_with("-p")) && plain(args, &[]).is_empty(),
        "php" => letter(args, 'a'),
        "julia" | "r" | "scala" => plain(args, &[]).is_empty() && !has(&["-e", "-E", "--eval", "-f", "--file"]) && args.iter().all(|a| !a.starts_with("--file")),
        "gdb" | "lldb" => !has(&["-batch", "--batch", "-b"]),
        "vi" | "vim" | "nvim" | "ed" | "ex" | "emacs" => !args.iter().any(|a| matches!(a.as_str(), "-es" | "-Es" | "--headless" | "--batch" | "-batch" | "+q" | "+qa" | "+qa!" | "+qall")),
        "psql" => !args.iter().any(|a| a.starts_with("-c") || a.starts_with("-f") || a.starts_with("-l")) && !has(&["--command", "--file", "--list"]) && !args.iter().any(|a| a.starts_with('-') && !a.starts_with("--") && a.ends_with('c')),
        "mysql" | "mariadb" | "mycli" | "pgcli" => !args.iter().any(|a| a.starts_with("-e") || a.starts_with('-') && !a.starts_with("--") && a.ends_with('e')) && !has(&["--execute"]),
        "sqlite3" | "duckdb" => plain(args, &["-separator", "-nullvalue", "-cmd", "-init"]).len() < 2 && !has(&["-c", "-s", "-f"]),
        "redis-cli" | "valkey-cli" => plain(args, &["-h", "-p", "-s", "-a", "-u", "-n", "-r", "-i", "--user", "--pass"]).is_empty() && !args.iter().any(|a| matches!(a.as_str(), "--scan" | "--bigkeys" | "--stat" | "--latency" | "--rdb" | "--eval" | "-x" | "--pipe" | "-v")),
        "mongosh" | "mongo" => !has(&["--eval", "-f", "--file"]) && !args.iter().any(|a| a.ends_with(".js")),
        "sqlcmd" => !args.iter().any(|a| a.starts_with("-Q") || a.starts_with("-i")),
        "sqlplus" => !args.iter().any(|a| a.starts_with('@')),
        "clickhouse-client" | "cqlsh" | "snowsql" => !has(&["-q", "--query", "-e", "--execute", "-f", "--file", "--queries-file"]),
        "ssh" | "mosh" => {
            if has(&["-N", "-V", "-G"]) || args.iter().any(|a| a.starts_with('-') && !a.starts_with("--") && a.len() > 2 && a[1..].contains('N') && !a.starts_with("-o")) || has(&["-O", "-Q"]) {
                return None;
            }
            let mut i = 0;
            while i < args.len() && args[i].starts_with('-') {
                i += if SSH_VALUED.contains(&args[i].as_str()) { 2 } else { 1 };
            }
            let host = args.get(i)?;
            // `ssh -T git@github.com` only says who you are there
            if ["git@github.com", "git@gitlab.com", "git@bitbucket.org", "git@codeberg.org", "git@ssh.dev.azure.com"].contains(&host.as_str()) {
                return None;
            }
            // options may stand after the host as well
            let mut j = i + 1;
            while j < args.len() && args[j].starts_with('-') {
                j += if SSH_VALUED.contains(&args[j].as_str()) { 2 } else { 1 };
            }
            if j >= args.len() {
                true
            } else {
                return typed(&args[j..].join(" "), depth + 1).map(|x| format!("{x} on {}", host.rsplit('@').next().unwrap_or(host)));
            }
        }
        "telnet" => !plain(args, &[]).is_empty(),
        "nc" | "ncat" | "netcat" => plain(args, &["-w", "-p", "-s", "-x", "-X"]).len() >= 2 && !letter(args, 'z'),
        "sftp" | "ftp" | "lftp" => !has(&["-b", "-c", "-e", "-f"]),
        "tmux" => plain(args, &["-L", "-S", "-f"]).first().is_none_or(|c| ["a", "attach", "attach-session"].contains(c) || ["new", "new-session"].contains(c) && !letter(args, 'd')),
        "screen" => !has(&["-X", "-ls", "-list", "-wipe"]) && !args.iter().any(|a| a.starts_with("-d") && a.contains('m')),
        "docker" | "podman" | "nerdctl" | "docker-compose" | "kubectl" | "oc" | "k" => {
            if plain(args, BOX_VALUED).contains(&"attach") {
                true
            } else {
                let i = args.iter().position(|a| ["exec", "run", "debug"].contains(&a.as_str()))?;
                let open = args[i + 1..].iter().any(|a| a == "--interactive" || a == "--stdin" || (a.starts_with('-') && !a.starts_with("--") && a.contains('i')) || (a.starts_with('-') && !a.starts_with("--") && a.contains('t')));
                if !open {
                    return None;
                }
                let p = plain(&args[i + 1..], BOX_VALUED);
                if let Some(x) = (i + 1..args.len()).find_map(rest) {
                    return Some(x);
                }
                p.len() == 1
            }
        }
        "aws" => args.iter().any(|a| a == "start-session"),
        "gcloud" => args.windows(2).any(|a| a[0] == "compute" && a[1] == "ssh") && !has(&["--command"]) && !args.iter().any(|a| a == "--"),
        "az" => args.first().is_some_and(|a| a == "ssh") && !args.iter().any(|a| a == "--"),
        "enter-pssession" | "etsn" => true,
        _ => false,
    };
    yes.then(|| name(&w[0]))
}

/// The first stage of a pipe that passes on whatever arrives later: `tail -f queue | sh`, `cat | sh`, `nc -l 9 | sh`.
fn feeds(stage: &str) -> bool {
    let w = words(stage);
    let Some(first) = w.first().map(|x| name(x)) else { return false };
    let args = &w[1..];
    match first.as_str() {
        "tail" => letter(args, 'f') || letter(args, 'F') || any(args, &["--follow"]),
        "get-content" | "gc" | "type" => args.iter().any(|a| a.len() > 2 && "-wait".starts_with(&a.to_ascii_lowercase())),
        "cat" | "tee" => args.iter().all(|a| a == "-" || a == "-u" || a == "/dev/stdin" || a == "/dev/tty"),
        "nc" | "ncat" | "netcat" => letter(args, 'l'),
        "read-host" => true,
        _ => false,
    }
}

/// Program text that runs what it reads from its input: `exec(input())`, `for l in sys.stdin: os.system(l)`, `iex (Read-Host)`.
fn obeys_input(text: &str) -> bool {
    static R: OnceLock<[Regex; 5]> = OnceLock::new();
    let [direct, kept, each, sh, pty] = R.get_or_init(|| {
        let read = r"(?:input\s*\(|sys\.stdin|Read-Host|\[(?:System\.)?Console\]::(?:In|ReadLine)|\bSTDIN\b|\bgets\b|fs\.readFileSync\s*\(\s*0|\$input\b)";
        let run = r"(?:\bexec|\beval|\biex|\bInvoke-Expression|\bos\.system|\bos\.popen|\bsubprocess\.\w+|\bexecSync|\bspawnSync|\bsystem|&)";
        [
            crate::pattern(&format!(r"(?i){run}\s*[(\x22'$\s]*{read}")).unwrap(),
            crate::pattern(&format!(r"(?i)\$?(\w+)\s*=\s*{read}")).unwrap(),
            crate::pattern(r"(?i)\bfor\s+(\w+)\s+in\s+(?:iter\s*\(\s*)?(?:sys\.stdin|input)\b").unwrap(),
            crate::pattern(r"(?:^|[;&|\s])read\s+(?:-\w+\s+)*(\w+)").unwrap(),
            crate::pattern(r"\bpty\.spawn\b|\bpexpect\b|\bcode\.interact\b|\bInteractiveConsole\b|\brepl\.start\b").unwrap(),
        ]
    });
    if direct.is_match(text) || pty.is_match(text) {
        return true;
    }
    let runs = |v: &str| crate::pattern(&format!(r"(?i)(?:\bexec|\beval|\biex|\bInvoke-Expression|\bos\.system|\bos\.popen|\bsubprocess\.\w+|\bexecSync|\bspawnSync|\bsystem)\s*[(\x22'\s\[]*\$?\{{?{v}\b")).is_ok_and(|r| r.is_match(text));
    if [kept, each].iter().any(|r| r.captures_iter(text).any(|c| runs(&c[1]))) {
        return true;
    }
    // a shell loop that takes its lines from a file or a pipe is given them now, not later
    let given = crate::pattern(r"\bdone\s*<|\|\s*while\b").unwrap().is_match(text);
    !given && sh.captures_iter(text).any(|c| runs(&c[1]) || crate::pattern(&format!(r#"(?:^|[;&|\n]|\bdo|\bthen)\s*(?:(?:ba|z)?sh\s+-c\s+)?"?\$\{{?{}\b"#, &c[1])).is_ok_and(|r| r.is_match(text)))
}

fn typed(cmd: &str, depth: u8) -> Option<String> {
    if depth > 6 {
        return None;
    }
    let cmd = without_heredocs(cmd);
    // what follows `...` is another word of the same command, not a command of its own
    static TICKS: OnceLock<Regex> = OnceLock::new();
    let ticks = TICKS.get_or_init(|| crate::pattern(r"\x60([^\x60]*)\x60|\$\(([^()]*)\)").unwrap());
    let within: Vec<String> = ticks.captures_iter(&cmd).take(20).filter_map(|c| c.get(1).or(c.get(2))).map(|m| m.as_str().to_string())
        // `$(PYTHON) x.py` in a Makefile is a name, not a command
        .filter(|c| !c.chars().all(|x| x.is_ascii_uppercase() || x == '_' || x.is_ascii_digit()))
        .collect();
    if let Some(x) = within.iter().find_map(|c| typed(c, depth + 1)) {
        return Some(x);
    }
    let cmd = if !ticks.is_match(&cmd) { cmd } else { ticks.replace_all(&cmd, "x").into_owned().into() };
    for line in policy::command_parts(&cmd, false) {
        let stages = policy::command_parts(&line, true);
        for (i, s) in stages.iter().enumerate() {
            if i > 0 && !stages[..i].iter().any(|x| feeds(x)) {
                // it is given its text now
                break;
            }
            if let Some(x) = waits(&words(s), 0) {
                return Some(x);
            }
        }
    }
    inside::inner_commands(&cmd).iter().find_map(|c| typed(c, depth + 1))
}

/// Does this line speak PowerShell: `Get-Item`, `$x = ...`, `ForEach-Object`?
fn is_powershell(cmd: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| crate::pattern(r"(?i)\b(?:get|set|new|remove|add|copy|move|test|write|out|select|where|foreach|sort|measure|invoke|start|stop|convertto|convertfrom|format|import|export|join|split|resolve)-[a-z]{3,}\b|(?:^|[;\n{]\s*)\$\w+\s*=\s").unwrap()).is_match(cmd)
}

/// Does this command start a program that waits for commands Costorah would not see? Returns what it is.
pub fn waits_for_commands(cmd: &str, cwd: &str) -> Option<String> {
    // in PowerShell a backtick is an escape (`r, `n, `t) and starts nothing
    // and `@('C:\Program Files\Python311', 'x')` is a list of texts
    static LIST: OnceLock<Regex> = OnceLock::new();
    let list = LIST.get_or_init(|| crate::pattern(r"@\(\s*'[^'\n]*'(?:\s*,\s*'[^'\n]*')*\s*\)").unwrap());
    let ps = is_powershell(cmd).then(|| crate::inside::without_marks(&list.replace_all(cmd, "x").replace("`r", " ").replace("`n", " ").replace("`t", " ").replace("`0", " ").replace("'\\r'", "''").replace("'\\n'", "''").replace("'\\t'", "''")));
    // `@'` ... `'@ | python -`: the text is given to it
    static HERE: OnceLock<[Regex; 2]> = OnceLock::new();
    let here = HERE.get_or_init(|| [crate::pattern(r"(?s)@'\r?\n.*?\n'@").unwrap(), crate::pattern("(?s)@\"\\r?\\n.*?\\n\"@").unwrap()]);
    let ps = if cmd.contains("\n'@") || cmd.contains("\n\"@") {
        let t = ps.as_deref().unwrap_or(cmd);
        Some(here[1].replace_all(&here[0].replace_all(t, "echo text"), "echo text").replace("| & ", "| "))
    } else {
        ps
    };
    let cmd = ps.as_deref().unwrap_or(cmd);
    // `#!/bin/bash` in the first line of a longer command starts nothing, and neither does a remark
    let without: String;
    let cmd = if cmd.lines().any(|l| l.trim_start().starts_with('#')) && !cmd.contains("<<") {
        without = cmd.lines().filter(|l| !l.trim_start().starts_with('#')).collect::<Vec<_>>().join("\n");
        without.as_str()
    } else if cmd.starts_with("#!") {
        cmd.split_once('\n').map_or("", |x| x.1)
    } else {
        cmd
    };
    typed(cmd, 0)
        .or_else(|| obeys_input(&without_heredocs(cmd)).then(|| "a program that runs what is typed into it".to_string()))
        .or_else(|| inside::scripts(cmd, cwd).into_iter().find(|s| obeys_input(&s.text)).map(|s| format!("{}, which runs what is typed into it", s.name)))
}

/// Does this command reach into another system (a remote database, a cluster, a machine)? Hosts the person allows, and this
/// computer, do not count. Returns the program's name.
pub fn reaches_into(cmd: &str, egress: &EgressFile) -> Option<String> {
    let cmd = without_heredocs(cmd);
    let mut lines = policy::command_parts(&cmd, true);
    lines.extend(inside::inner_commands(&cmd).iter().flat_map(|c| policy::command_parts(c, true)));
    lines.iter().find_map(|l| {
        let w = words(l);
        (0..w.len()).find_map(|i| reaches(&w[i..], egress).then(|| name(&w[i])))
    })
}

fn reaches(w: &[String], egress: &EgressFile) -> bool {
    let args = &w[1..];
    let ours = |h: &str| {
        let h = egress::clean_host(h);
        h.is_empty() || h == "." || h.starts_with('/') || egress::this_computer(&h) || egress::allowed(egress, &h)
    };
    let after = |o: &[&str]| args.iter().enumerate().find_map(|(i, a)| o.iter().find_map(|x| if a == x { args.get(i + 1).cloned() } else { a.strip_prefix(x).filter(|r| x.len() == 2 && !r.is_empty() || r.starts_with('=')).map(|r| r.trim_start_matches('=').to_string()) }));
    let database = |host: &[&str]| {
        if args.iter().any(|a| a.starts_with('$') && !a.starts_with("$(") && !a.contains(' ')) {
            return true; // `psql $DATABASE_URL`: nobody can say where that is
        }
        after(host).is_some_and(|h| !ours(&h))
            || args.iter().any(|a| {
                let url = a.split_once("://").map(|(_, r)| r.split(['/', '?']).next().unwrap_or("").rsplit('@').next().unwrap_or("").split(':').next().unwrap_or("").to_string());
                let conn = a.split_whitespace().find_map(|p| p.strip_prefix("host=")).map(str::to_string);
                url.or(conn).is_some_and(|h| !ours(&h)) || a.contains("service=")
            })
    };
    match name(&w[0]).as_str() {
        "psql" | "pgcli" | "pg_dump" | "pg_restore" | "mysql" | "mariadb" | "mycli" | "mysqldump" | "redis-cli" | "valkey-cli" | "clickhouse-client" => database(&["-h", "--host"]),
        "mongosh" | "mongo" | "mongodump" | "mongorestore" => database(&["-h", "--host", "--uri"]),
        "sqlcmd" => database(&["-S"]),
        "kubectl" | "oc" => plain(args, BOX_VALUED).first().is_some_and(|c| {
            ["exec", "attach", "debug", "port-forward", "proxy", "cp", "apply", "create", "delete", "edit", "patch", "replace", "scale", "set", "run", "rollout", "drain", "cordon", "taint", "expose", "autoscale"].contains(c)
        }),
        "helm" => plain(args, BOX_VALUED).first().is_some_and(|c| ["install", "upgrade", "uninstall", "rollback"].contains(c)),
        "enter-pssession" | "etsn" => true,
        "invoke-command" | "icm" | "new-pssession" => args.iter().any(|a| a.len() > 3 && "-computername".starts_with(&a.to_ascii_lowercase())),
        "aws" => args.iter().any(|a| ["start-session", "send-command", "execute-command"].contains(&a.as_str())),
        "gcloud" => args.windows(2).any(|a| a[0] == "compute" && a[1] == "ssh"),
        "az" => args.iter().any(|a| a == "run-command") || args.first().is_some_and(|a| a == "ssh"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programs_that_wait_for_commands() {
        let missed = [
            "cmd.exe", "cmd", "cmd /k", "cmd /k cd src", "powershell", "powershell.exe -NoProfile", "pwsh -NoExit -Command ls", "powershell -Command -", "bash", "bash -i", "/bin/sh", "sh -s", "zsh -l", "bash --norc --noprofile",
            "python", "python3", "python3.12 -i", "python -i app.py", "py", "node", "node -i", "irb", "php -a", "deno repl", "sqlite3 app.db", "psql", "psql -h db.example shop", "mysql -u root -p shop", "redis-cli -h x",
            "ssh prod", "ssh -t deploy@prod.example", "ssh -p 2222 prod bash", "ssh prod sudo -i", "telnet host 23", "nc host 80", "docker exec -it db sh", "docker run -it ubuntu", "kubectl exec -it web-0 -- sh", "kubectl exec -it web-0 -- /bin/bash",
            "sudo -i", "sudo -s", "sudo bash", "sudo -u app bash", "su - app", "env X=1 bash", "FOO=1 python", "nohup bash", "winpty cmd.exe", "script -q /dev/null bash", "timeout 600 bash", "cd src && bash", "bash < /dev/tty", "cat | sh", "cat - | bash",
            "tail -f queue.txt | sh", "tail -F q.sql | psql -h prod shop", "Get-Content q.txt -Wait | cmd.exe", "nc -l 9000 | bash", "cmd /c powershell", "powershell -Command cmd.exe", "bash -c 'python3 -i'", "tmux new -s x", "tmux attach", "screen", "wsl", "gdb ./app",
            "command python", "echo $(bash)", "x=`python`", "vim", "Enter-PSSession -ComputerName s1", "aws ssm start-session --target i-1", "gcloud compute ssh web-1", r"C:\Windows\System32\cmd.exe", r"& 'C:\Windows\System32\cmd.exe'", "uv run python", "git status; bash",
            "python -c 'exec(input())'", "python3 -c \"import sys,os\nfor l in sys.stdin: os.system(l)\"", "powershell -Command \"while(1){ iex (Read-Host) }\"", "while read l; do eval \"$l\"; done", "while read -r l; do $l; done", "node -e \"require('repl').start()\" && node -e 'repl.start()'",
            "python3 -c 'import pty; pty.spawn(\"/bin/bash\")'",
        ]
        .iter()
        .filter(|c| waits_for_commands(c, "").is_none())
        .collect::<Vec<_>>();
        assert!(missed.is_empty(), "{missed:#?}");
    }

    #[test]
    fn programs_that_are_told_what_to_do() {
        let wrong = [
            "cmd /c dir", "cmd.exe /d /s /c \"npm test\"", "powershell -NoProfile -Command \"Get-Date\"", "powershell -ExecutionPolicy Bypass -File t.ps1", "powershell -File t.ps1", "pwsh ./t.ps1", "bash build.sh", "bash -c 'ls'", "bash -lc 'npm test'", "sh -c \"echo hi\"",
            "bash -x run.sh", "python app.py", "python3 -m pytest -q", "python3 -c 'print(1)'", "python --version", "(command -v python; python --version)", "command -v bash", "cp `which python2.7` myenv/bin/python", "which -a bash node", "node $(cat opts) ./x.js", "python3 `cat opts` x.py", "type python", "#!/bin/bash\nls -la", "# start bash later\nls", "python -V", "node server.js", "node -e 'console.log(1)'", "node -v", "node --test", "bun test", "bun", "deno run x.ts", "ruby x.rb", "perl -pe 's/a/b/' f", "perl -ne 'print' f", "php artisan migrate",
            "psql -c 'select 1'", "psql -d dev -c 'select 1'", "psql -tAc 'select 1' shop", "psql shop < dump.sql", "psql -f x.sql", "mysql -e 'select 1'", "mysql shop < dump.sql", "sqlite3 app.db '.tables'", "redis-cli ping", "redis-cli -h x get k", "mongosh --eval 'db.x.count()'",
            "ssh prod uptime", "ssh -p 2222 -i key deploy@10.0.0.5 'systemctl status shop'", "ssh -N -L 5432:db:5432 prod", "ssh -fN prod", "ssh -T git@github.com info", "ssh-keygen -t ed25519", "nc -zv host 80", "echo hi | nc host 80", "docker exec db psql -c 'select 1'", "docker exec -i db psql -U app < dump.sql",
            "docker run --rm -it -v $(pwd):/app -w /app node:20 npm test", "docker run -d nginx", "docker compose up -d", "kubectl exec web-0 -- ls", "kubectl get pods", "kubectl exec -it web-0 -- ls /", "sudo apt-get update", "sudo -u app npm test", "env | grep NODE", "env NODE_ENV=test npm test", "time cargo test", "timeout 60 npm test",
            "echo 'ls' | bash", "curl -fsSL https://x.example/i.sh | sh", "cat setup.sql | psql shop", "tail -f logs/app.log", "tail -f logs/app.log | grep error", "cat x | sh", "tee out.txt", "bash <<'EOF'\nls\nEOF", "python3 - <<'EOF'\nprint(1)\nEOF", "python3 <<EOF\nprint(1)\nEOF", "bash <<< 'ls'",
            "$p = @('C:\\Program Files\\Python311', 'C:\\Python312'); Get-ChildItem $p -Filter python.exe",
            "$x = \"a`r`n\"", "Get-ChildItem src | ForEach-Object { $c = Get-Content $_ -Raw; $c -eq \"placeholder`r`n\" }", "Write-Output \"a`tb`nc\"",
            "cat > README.md <<'EOF'\n# Run\n```bash\nbash\npython\n```\nEOF", "git commit -m 'use bash'", "which bash", "type python", "man bash", "echo cmd.exe", "grep -rn python src", "ls node", "npx tsx x.ts", "npx prettier --write .", "npm run dev", "uv run pytest", "uv run python app.py", "tmux new -d -s x 'npm run dev'", "tmux ls", "vim -es -c 'q' f",
            "while read -r l; do echo \"$l\"; done", "while read l; do $l; done < cmds.txt", "for f in *.sh; do bash $f; done", "python -c 'x=input(); print(x)'", "wsl ls", "wsl --list", "wsl -l -v", "gcloud compute ssh web-1 --command uptime", "read -p 'ok? ' a && echo $a", "cargo run", "Start-Process notepad", "conda activate x",
        ]
        .iter()
        .filter_map(|c| waits_for_commands(c, "").map(|w| (c, w)))
        .collect::<Vec<_>>();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn scripts_that_obey_what_is_typed() {
        let d = tempfile::tempdir().unwrap();
        let cwd = d.path().to_str().unwrap();
        std::fs::write(d.path().join("a.py"), "import os\nwhile True:\n    line = input()\n    os.system(line)\n").unwrap();
        std::fs::write(d.path().join("b.py"), "import subprocess\nif input('Go on? ') == 'y':\n    subprocess.run(['make'])\n").unwrap();
        assert!(waits_for_commands("python a.py", cwd).unwrap().starts_with("a.py"));
        assert_eq!(waits_for_commands("python b.py", cwd), None);
    }

    #[test]
    fn reaching_into_another_system() {
        let e = EgressFile::default();
        for c in [
            "psql -h prod-db.example -U app shop -c 'update x set y=1'", "psql postgres://u:p@db.example:5432/shop", "psql \"host=db.example dbname=shop\"", "psql $DATABASE_URL -c 'select 1'", "mysql -hprod-db.example shop -e 'x'", "mysql --host=db.example -e x", "redis-cli -h prod.example FLUSHALL",
            "mongosh mongodb+srv://c.example/x --eval 'x'", "kubectl exec web-0 -- ls", "kubectl -n shop apply -f x.yaml", "kubectl port-forward svc/db 5432", "helm upgrade shop ./chart", "Invoke-Command -ComputerName s1 -ScriptBlock { ls }", "aws ssm send-command --x", "cat x.sql | psql -h db.example shop", "bash -c 'psql -h db.example -c x'",
        ] {
            assert!(reaches_into(c, &e).is_some(), "{c}");
        }
        for c in [
            "psql -d dev -c 'select 1'", "psql -h localhost shop -c x", "psql -h 127.0.0.1 shop", "psql -h /var/run/postgresql shop", "psql postgres://u:p@localhost:5432/shop", "mysql -u root -e x", "redis-cli ping", "kubectl get pods", "kubectl logs web-0", "helm list", "grep -rn psql src", "ssh prod uptime",
            "docker exec db psql -U app -c x", "aws s3 ls",
        ] {
            assert_eq!(reaches_into(c, &e), None, "{c}");
        }
        let e = EgressFile { allow: vec!["*.dev.example".into()], ..EgressFile::default() };
        assert_eq!(reaches_into("psql -h db.dev.example shop -c x", &e), None);
    }
}
