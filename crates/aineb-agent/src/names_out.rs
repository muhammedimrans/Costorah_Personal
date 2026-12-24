//! Commands that send a *name* to another computer: a package to install, an image to pull, a repository to clone.
//! They look like downloads, but the name itself goes out in the request, and an agent chooses it. So once a
//! conversation has seen secrets they count as sending, like a web request does (`judge.rs`).
//!
//! `npm install` or `cargo build` with nothing named is left alone. What a manifest, a lock file or a script holds is
//! not seen here; the hard lock (`aineb-run`) is the control for that.

use crate::policy::{command_parts, shell_words};
use regex::Regex;
use std::path::Path;
use std::sync::OnceLock;

#[derive(Default, Debug, PartialEq)]
pub struct Named {
    /// a name chosen in the command leaves this computer
    pub sends: bool,
    /// the servers it names itself (`docker pull registry.example/app`); package registries are not listed
    pub hosts: Vec<String>,
}

/// Words that start another command.
const WRAPPERS: &[&str] = &[
    "env", "nohup", "timeout", "time", "sudo", "doas", "xargs", "setsid", "nice", "stdbuf", "exec", "command", "corepack", "then", "do", "else",
    "if", "while", "until", "!", "{", "$", "aineb-run",
];

/// What kind of name a program sends.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// every name after the verb
    Package,
    /// only the first name: the rest are arguments for the program it runs
    Run,
    Go,
    Image,
    Git,
    /// `brew install me/tap/tool` clones a repository of that name; a plain formula is looked up on this computer
    Tap,
}

/// The kind of a program's subcommand, if that subcommand sends names. `verb` is the first word that is not a flag.
fn kind(tool: &str, verb: &str, next: &str) -> Option<(Kind, usize)> {
    use Kind::*;
    let one = |k, on: bool| on.then_some((k, 1));
    match tool {
        "npx" | "bunx" | "pnpx" | "uvx" => Some((Run, 0)),
        "npm" if matches!(verb, "exec" | "x" | "create" | "init" | "innit") => Some((Run, 1)),
        // npm accepts any spelling of "install" down to these
        "npm" => one(Package, matches!(verb, "i" | "in" | "ins" | "inst" | "insta" | "instal" | "install" | "isnt" | "isnta" | "isntal" | "isntall" | "add" | "it" | "install-test" | "view" | "v" | "info" | "show" | "search" | "s" | "se" | "find" | "pack")),
        "pnpm" | "yarn" | "bun" if matches!(verb, "dlx" | "x" | "create" | "c") => Some((Run, 1)),
        "yarn" if verb == "global" && next == "add" => Some((Package, 2)),
        "bun" if verb == "pm" && next == "view" => Some((Package, 2)),
        "pnpm" | "yarn" | "bun" => one(Package, matches!(verb, "add" | "a" | "install" | "i" | "info" | "view" | "show" | "search" | "npm")),
        "deno" => one(Package, matches!(verb, "add" | "install" | "i" | "run" | "x" | "cache" | "info")),
        "pip" => one(Package, matches!(verb, "install" | "download" | "wheel" | "index" | "search")),
        "pipx" if verb == "run" => Some((Run, 1)),
        "pipx" => one(Package, matches!(verb, "install" | "inject")),
        "uv" if verb == "tool" && next == "run" => Some((Run, 2)),
        "uv" if verb == "tool" => next.eq("install").then_some((Package, 2)),
        "uv" | "poetry" | "pdm" | "rye" | "bundle" | "pixi" => one(Package, matches!(verb, "add" | "search")),
        "pipenv" | "gem" | "conda" | "mamba" | "micromamba" | "nuget" => one(Package, matches!(verb, "install" | "search" | "fetch" | "info" | "create")),
        "cargo" => one(Package, matches!(verb, "add" | "install" | "search" | "info" | "binstall")),
        "composer" if verb == "global" && next == "require" => Some((Package, 2)),
        "composer" => one(Package, matches!(verb, "require" | "req" | "r" | "create-project" | "search")),
        "dotnet" if matches!((verb, next), ("tool", "install") | ("package", "add" | "search")) => Some((Package, 2)),
        "dotnet" => one(Package, verb == "add"),
        "go" if matches!((verb, next), ("mod", "download")) => Some((Go, 2)),
        "go" => one(Go, matches!(verb, "get" | "install" | "run" | "list")),
        "docker" | "podman" | "nerdctl" | "buildah" if matches!((verb, next), ("image", "pull" | "push") | ("container", "run" | "create") | ("manifest", "inspect") | ("buildx", "imagetools")) => Some((Image, 2)),
        "docker" | "podman" | "nerdctl" | "buildah" => one(Image, matches!(verb, "pull" | "push" | "run" | "create" | "login" | "search" | "from")),
        "skopeo" | "crane" | "oras" | "regctl" => one(Image, true),
        "brew" => one(Tap, matches!(verb, "install" | "reinstall" | "tap" | "fetch" | "info")),
        "git" if matches!((verb, next), ("remote", "add" | "set-url") | ("submodule", "add")) => Some((Git, 2)),
        "git" => one(Git, matches!(verb, "clone" | "ls-remote" | "fetch" | "pull" | "push")),
        _ => None,
    }
}

/// Flags whose value stays on this computer (a folder, a file, one of the project's own packages).
fn stays_here(tool: &str, flag: &str) -> bool {
    match tool {
        "pip" => matches!(flag, "-r" | "--requirement" | "-c" | "--constraint" | "-t" | "--target" | "--cache-dir" | "--log" | "--python"),
        "npm" | "pnpm" | "yarn" | "bun" => matches!(flag, "--prefix" | "-w" | "--workspace" | "-C" | "--dir" | "--cwd" | "--filter" | "-F" | "--loglevel" | "--cache" | "--userconfig"),
        "cargo" => matches!(flag, "--path" | "--manifest-path" | "--features" | "-F" | "--root" | "-p" | "--package" | "--target-dir" | "-j" | "--jobs"),
        "uv" | "poetry" | "pdm" | "rye" | "pixi" => matches!(flag, "--directory" | "--project" | "--group" | "-G" | "--package" | "--python" | "-C" | "-r" | "--requirements"),
        "gem" | "bundle" => matches!(flag, "-v" | "--version" | "-i" | "--install-dir" | "--group" | "-g"),
        "docker" | "podman" | "nerdctl" => matches!(flag, "--platform" | "--context" | "--config" | "-l" | "--log-level" | "-u" | "--username" | "--password" | "-p"),
        "git" | "go" => matches!(flag, "-C" | "-c" | "-b" | "--branch" | "--depth" | "-o" | "--origin" | "-j" | "-modfile" | "-tags" | "-ldflags" | "--git-dir" | "--work-tree"),
        _ => false,
    }
}

/// Flags whose value is one more name (`npx -p NAME`, `uv run --with NAME`).
fn names_more(tool: &str, flag: &str) -> bool {
    match tool {
        "npx" | "bunx" | "pnpx" | "npm" | "pnpm" | "yarn" => matches!(flag, "-p" | "--package"),
        "uvx" | "uv" | "pipx" => matches!(flag, "--with" | "--from" | "--spec"),
        _ => false,
    }
}

/// Something on this computer rather than a name: a folder, a file, a package archive.
fn local(w: &str) -> bool {
    let l = w.to_ascii_lowercase();
    w.is_empty() || w.starts_with(['.', '/', '~']) || ["file:", "link:", "workspace:", "portal:"].iter().any(|p| l.starts_with(p)) || !l.contains("://") && [".whl", ".tgz", ".gem", ".nupkg", ".csproj"].iter().any(|e| l.ends_with(e))
}

/// The server at the front of `registry.example:5000/app` or `example.org/mod`. One without a dot or a port is a
/// name in the default registry (`library/node`).
fn front_host(w: &str) -> Option<String> {
    let w = w.rsplit("://").next().unwrap_or(w);
    let (h, _) = w.split_once('/')?;
    let named = h == "localhost" || h.contains(['.', ':']);
    (named && h.chars().all(|c| c.is_ascii_alphanumeric() || ".-:_".contains(c))).then(|| crate::egress::clean_host(h))
}

/// Go modules under these names come through Go's own proxy and are everyday dependencies.
const GO_KNOWN: &[&str] = &["golang.org", "google.golang.org", "gopkg.in", "go.uber.org", "k8s.io", "sigs.k8s.io"];

/// Is there a program of this name in a `node_modules/.bin` here or above? Then `npx NAME` runs it without asking a server.
fn installed(name: &str, cwd: &str) -> bool {
    !cwd.is_empty() && !name.contains(['/', '\\', '@']) && Path::new(cwd).ancestors().any(|d| d.join("node_modules/.bin").join(name).exists())
}

fn base(w: &str) -> String {
    let b = w.rsplit(['/', '\\']).next().unwrap_or(w).to_ascii_lowercase();
    let b = [".exe", ".cmd", ".bat"].iter().find_map(|e| b.strip_suffix(e)).unwrap_or(&b).to_string();
    // pip3, pip3.12
    if b.strip_prefix("pip").is_some_and(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit() || c == '.')) {
        return "pip".into();
    }
    b
}

fn is_tool(b: &str) -> bool {
    const TOOLS: &[&str] = &[
        "npx", "bunx", "pnpx", "uvx", "npm", "pnpm", "yarn", "bun", "deno", "pip", "pipx", "uv", "poetry", "pdm", "rye", "bundle", "pixi", "pipenv", "gem",
        "conda", "mamba", "micromamba", "nuget", "cargo", "composer", "dotnet", "go", "docker", "podman", "nerdctl", "buildah", "skopeo", "crane", "oras",
        "regctl", "brew", "git",
    ];
    TOOLS.contains(&b)
}

/// One command, as words.
fn one(words: &[String], cwd: &str, depth: u8, out: &mut Named) {
    let mut i = 0;
    while i < words.len() && words[i].contains('=') && !words[i].starts_with('-') {
        i += 1;
    }
    let Some(first) = words.get(i).map(|w| base(w)) else { return };
    if depth < 4 && matches!(first.as_str(), "sh" | "bash" | "zsh" | "dash" | "fish" | "eval" | "pwsh" | "powershell") {
        words[i + 1..].iter().filter(|w| w.contains(char::is_whitespace)).for_each(|w| all(w, cwd, depth + 1, out));
        return;
    }
    let python = first.starts_with("python") || first == "py";
    let mut from_input = false;
    if WRAPPERS.contains(&first.as_str()) || python {
        let Some(j) = words[i..].iter().position(|w| is_tool(&base(w))) else {
            // `sudo sh -c '...'`
            if let Some(j) = words[i + 1..].iter().position(|w| matches!(base(w).as_str(), "sh" | "bash" | "zsh")) {
                one(&words[i + 1 + j..], cwd, depth + 1, out);
            }
            return;
        };
        if python && (j == 0 || words[i + j - 1] != "-m") {
            return;
        }
        from_input = words[i..i + j].iter().any(|w| base(w) == "xargs");
        i += j;
    }
    let tool = base(&words[i]);
    if !is_tool(&tool) {
        return;
    }

    // the words that are not flags, without redirects and comments
    let (mut names, mut more) = (vec![], vec![]);
    let mut it = words[i + 1..].iter().peekable();
    while let Some(w) = it.next() {
        if w.starts_with('#') {
            break;
        }
        if w == ">" || w == "<" {
            // `>>` and `<<` are two signs
            while it.peek().is_some_and(|n| *n == ">" || *n == "<") {
                it.next();
            }
            it.next();
        } else if w.len() == 1 && w.starts_with(|c: char| c.is_ascii_digit()) && it.peek().is_some_and(|n| *n == ">") {
            // `2>`
        } else if w.starts_with('-') && w.len() > 1 {
            let (flag, value) = w.split_once('=').map(|(f, v)| (f, Some(v))).unwrap_or((w, None));
            if names_more(&tool, flag) {
                more.extend(value.or_else(|| it.next().map(String::as_str)));
            } else if value.is_none() && stays_here(&tool, flag) {
                it.next();
            }
        } else {
            names.push(w.as_str());
        }
    }

    let word = |n: usize| names.get(n).copied().unwrap_or("");
    // `uv pip install x`, `uv run pip install x`
    if tool == "uv" && matches!(word(0), "pip" | "run") && depth < 4 {
        out.sends |= more.iter().any(|w| !local(w));
        if let Some(j) = words[i + 1..].iter().position(|w| base(w) != "uv" && is_tool(&base(w))) {
            one(&words[i + 1 + j..], cwd, depth + 1, out);
        }
        return;
    }
    let Some((kind, skip)) = kind(&tool, word(0), word(1)) else { return };
    let rest: Vec<&str> = names.iter().skip(skip).copied().collect();
    let sent: Vec<&str> = rest.iter().chain(&more).copied().filter(|w| !local(w)).collect();
    let host = |h: Option<String>, out: &mut Named| {
        if let Some(h) = h.filter(|h| !out.hosts.contains(h)) {
            out.hosts.push(h);
        }
    };
    if from_input {
        out.sends = true;
    }
    match kind {
        Kind::Package if tool == "deno" && matches!(word(0), "run" | "info" | "cache" | "x") => {
            out.sends |= sent.iter().any(|w| w.starts_with("npm:") || w.starts_with("jsr:"))
        }
        Kind::Package => out.sends |= !sent.is_empty(),
        Kind::Run => {
            out.sends |= more.iter().any(|w| !local(w)) || more.is_empty() && rest.first().is_some_and(|w| !local(w) && !installed(w, cwd));
        }
        Kind::Go => {
            for w in sent {
                // `go run main.go`, `go install mytool/cmd/x` and `go list std` stay here
                let first = w.split(['/', '@']).next().unwrap_or("");
                let module = first.contains('.') && (w.contains(['/', '@'])) || w.contains('$');
                if !module || matches!(word(0), "run" | "list") && !w.contains('@') {
                    continue;
                }
                out.sends = true;
                let h = first.to_ascii_lowercase();
                if !GO_KNOWN.contains(&h.as_str()) {
                    host(front_host(&format!("{first}/")), out);
                }
            }
        }
        Kind::Image => {
            let login = word(0) == "login";
            for w in &sent {
                let h = if login { front_host(&format!("{w}/")) } else { front_host(w) };
                match h {
                    Some(h) if crate::egress::this_computer(&h) => host(Some(h), out),
                    h => {
                        host(h, out);
                        out.sends = true;
                    }
                }
            }
        }
        Kind::Tap => out.sends |= sent.iter().any(|w| w.contains('/')),
        Kind::Git => {
            static SCP: OnceLock<Regex> = OnceLock::new();
            let scp = SCP.get_or_init(|| Regex::new(r"^(?:[\w.+-]+@)?([\w-]+(?:\.[\w-]+)+):[^:]").unwrap());
            for w in sent {
                if let Some(c) = scp.captures(w) {
                    host(Some(crate::egress::clean_host(&c[1])), out);
                    out.sends = true;
                } else if w.contains("://") || word(0) == "clone" && w.contains('$') {
                    out.sends |= !crate::egress::only_this_computer("WebFetch", &serde_json::json!({ "url": w }));
                }
            }
        }
    }
}

fn all(cmd: &str, cwd: &str, depth: u8, out: &mut Named) {
    // the line as it stands (`npm install $(cat x)` names something), and each command inside `$(...)` by itself
    for words in shell_words(cmd) {
        one(&words, cwd, depth, out);
    }
    for part in command_parts(cmd, true) {
        for words in shell_words(&part) {
            one(&words, cwd, depth, out);
        }
    }
}

/// The names a shell command sends out. `cwd` is the folder it runs in ("" = not known).
pub fn read(cmd: &str, cwd: &str) -> Named {
    let mut out = Named::default();
    all(cmd, cwd, 0, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_that_leave_this_computer() {
        for c in [
            "npm install left-pad", "npm i -D typescript", "npm --prefix ui add react", "pnpm add zod", "yarn add zod", "yarn global add serve", "bun add zod", "npx some-tool --fix",
            "npx -y some-tool", "npx --package=some-tool run-it", "pnpm dlx some-tool", "npm view react version", "npm create vite", "pip install flask", "pip3.12 install -U flask",
            "python3 -m pip install flask", "uv add flask", "uv pip install flask", "uv run --with flask app.py", "uvx ruff check .", "pipx install black", "poetry add flask",
            "cargo add serde --features derive", "cargo install ripgrep", "gem install rails", "composer require a/b", "dotnet add package Dapper", "go get github.com/a/b",
            "go install golang.org/x/tools/gopls@latest", "go run github.com/a/b@latest", "docker pull node:20", "docker run --rm -it node:20 bash", "docker push me/app:1",
            "docker image pull alpine", "podman pull alpine", "brew install me/tap/tool", "brew tap me/tap", "git clone git@github.com:a/b.git", "git clone github.com:a/b",
            "git remote add fork git@github.com:a/b.git", "deno run npm:cowsay", "npm install $(cat name.txt)", "npm install \"$NAME\"", "npm install `cat name.txt`",
            "cat names.txt | xargs npm install", "cd app && npm install zod 2>&1 | tail -5", "sudo -u me npm install -g zod", "bash -c 'npm install zod'", "FOO=1 npm install zod",
            "echo $(npm view zod version)", "if true; then npm install zod; fi",
        ] {
            assert!(read(c, "").sends, "{c}");
        }
    }

    #[test]
    fn everyday_commands_that_name_nothing() {
        for c in [
            "npm install", "npm ci", "npm install 2>&1 | tail", "npm install > log.txt", "npm install --prefix ui", "npm run build", "npm test", "npm install ./lib", "npm install # all of it",
            "yarn", "yarn install", "yarn dev", "pnpm install --filter web", "pip install -r requirements.txt", "pip install -e .", "pip install -e '.[dev]'", "uv sync", "uv run pytest",
            "cargo build", "cargo test", "cargo install --path crates/tool", "go build ./...", "go test ./...", "go run main.go", "go run ./cmd/x", "go get ./...", "go mod tidy", "go list ./...",
            "docker build -t app .", "docker ps", "docker compose up -d", "docker logs app", "brew install jq", "git status", "git fetch origin", "git pull --rebase", "git clone ../other",
            "git commit -m 'npm install zod'", "echo npm install zod", "grep -rn 'docker pull' docs", "python3 manage.py migrate", "deno run main.ts", "bundle install", "composer install",
            "docker push localhost:5000/app", "git push origin main",
        ] {
            assert!(!read(c, "").sends, "{c}");
        }
    }

    #[test]
    fn servers_named_by_images_modules_and_repositories() {
        let h = |c: &str| read(c, "").hosts;
        assert_eq!(h("docker pull registry.example/team/app:1"), vec!["registry.example"]);
        assert_eq!(h("docker run -v /a:/b -e X=1 registry.example:5000/app"), vec!["registry.example"]);
        assert_eq!(h("docker login registry.example"), vec!["registry.example"]);
        assert_eq!(h("docker pull localhost:5000/app"), vec!["localhost"]);
        assert_eq!(h("skopeo copy docker://registry.example/a docker://other.example/b"), vec!["registry.example", "other.example"]);
        assert_eq!(h("go get mod.example/x@v1"), vec!["mod.example"]);
        assert_eq!(h("git clone git.example:a/b"), vec!["git.example"]);
        assert!(h("docker pull library/node").is_empty() && h("go get golang.org/x/net").is_empty() && h("npm install @a/b").is_empty());
    }

    #[test]
    fn npx_with_the_program_installed_asks_no_server() {
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("node_modules/.bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(d.path().join("web")).unwrap();
        std::fs::write(bin.join("tsc"), "").unwrap();
        let cwd = d.path().join("web").to_string_lossy().into_owned();
        assert!(!read("npx tsc --noEmit", &cwd).sends);
        assert!(read("npx tsc@latest --noEmit", &cwd).sends && read("npx other", &cwd).sends);
    }
}
