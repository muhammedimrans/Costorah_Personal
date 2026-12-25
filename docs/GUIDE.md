# Costorah Personal: the full guide

The [README](../README.md) explains Costorah in simple words. This page is the complete reference: every command,
every option and every limit, per agent and per operating system.

A local guard for the AI agents on your own laptop. It checks every tool call your agent makes before it runs,
blocks the destructive and the leaky ones, asks you about the risky ones, and keeps a tamper-evident record of what
happened. Everything stays on your computer.

Status: early. Agents: Claude Code, Cursor, Codex CLI, Gemini CLI and OpenCode. macOS, Linux and Windows (preview).

## Quick start

One command (nothing to compile, no administrator rights):

```sh
# macOS or Linux
curl -fsSL https://personal.costorah.com/install.sh | sh
# macOS with Homebrew (then run `aineb-agent setup`)
brew install muhammedimrans/costorah/costorah
# anywhere with Node.js 18+
npx costorah
```

```powershell
# Windows 10 or 11, in PowerShell
irm https://personal.costorah.com/install.ps1 | iex
```

Each downloads the prebuilt `aineb-agent` for your computer, checks the release signature and the SHA-256, puts it in
`~/.local/bin` (`%LOCALAPPDATA%\Programs\Costorah` on Windows), adds that folder to your PATH and starts
`aineb-agent setup` (Homebrew puts it on the PATH itself and leaves setup to you). The personal.costorah.com addresses
redirect to the latest release's `install.sh` and `install.ps1` (`site/_redirects`). To build it yourself instead, use
Rust and run the same setup:

```sh
cargo build --release
./target/release/aineb-agent setup     # guided: connects your agents, starts the service, explains each step
```

`setup` asks before each step and explains it, with the safe answer as the default, so pressing Enter all the way
through gives a working install. `aineb-agent setup --yes` takes every default without asking (for scripts);
`--no-service`, `--cursor`, `--codex`, `--gemini`, `--opencode`, `--no-mcp`, `--login`, `--server URL` and the like
change single answers
(`aineb-agent setup --help`). Over SSH it also offers to keep the service running after you log out
(`loginctl enable-linger`). The steps it runs can still be run one by one:

```sh
./target/release/aineb-agent install claude-code   # adds hooks to ~/.claude/settings.json (backup kept)
./target/release/aineb-agent service install       # start with your login (launchd / systemd --user)
# or run it in a terminal:
./target/release/aineb-agent serve
```

Then use Claude Code (or Cursor, Codex CLI, Gemini CLI, OpenCode) as usual.

```sh
aineb-agent log 20          # what did my agents do?
aineb-agent kill            # stop every agent tool call now
aineb-agent kill --off      # only in your own terminal: it shows a number to type (or use the dashboard)
aineb-agent audit verify    # check the record has not been altered
aineb-agent log --export activity.csv   # save the whole log (a .jsonl name saves the signed record)
aineb-agent audit verify activity.jsonl # check a saved signed record, on the laptop that wrote it
aineb-agent uninstall claude-code
aineb-agent doctor          # is the install right? says how to fix what is not
aineb-agent stats           # how often it asked or blocked this week
aineb-agent false-alarm last  # that question was not needed (kept on this laptop)
aineb-agent report          # counts to paste into beta feedback; printed, never sent
aineb-agent feedback        # something wrong? a report to read and paste into the form on GitHub; never sent for you
```

## Your own rules

From the terminal:

```sh
aineb-agent rules                                    # your rules, numbered, and where the file is
aineb-agent rules add ask Bash --starts-with 'git push' --reason 'I want to see every push'
aineb-agent rules add allow Bash --starts-with 'npm test'
aineb-agent rules add deny '*' --contains prod-db.example.com --reason 'never touch production'
aineb-agent rules remove 2
aineb-agent check 'git push --force origin main'     # how Costorah would answer; nothing is run or recorded
aineb-agent check --tool Read ~/.ssh/id_rsa
```

The rules live in `rules.json` in the state folder (`aineb-agent rules path`); you can also edit it by hand. `deny`
and `ask` add restrictions; `allow` only lifts a built-in "ask" (never a built-in block, and never the
prompt-injection rules):

```json
{ "rules": [
  { "tool": "Bash", "match": "^npm publish\\b", "action": "allow", "reason": "I publish my own packages" },
  { "tool": "*", "match": "prod-db\\.example\\.com", "action": "deny", "reason": "never touch production" }
] }
```

An `allow` rule covers the command it names, not what is chained to it: with the first rule above, `npm publish` runs
without a question and `npm publish; terraform destroy` still asks. `ask` and `deny` rules count for every part of a chain.
A file may hold 500 rules and 128 KB of patterns. If the file is damaged, the last good copy stays in force and Costorah
says so; without a good copy, every call needs your OK until you repair it.

The local dashboard (`aineb-agent dashboard`) shows the same, with Always allow on each question. It is a web page
on this computer only (127.0.0.1). On a remote machine over SSH, forward it to your own computer first:
`ssh -N -L 7460:127.0.0.1:7460 you@server`, then open the address `aineb-agent dashboard` prints in your own browser.

## Cursor, Codex CLI, Gemini CLI, OpenCode and MCP servers

```sh
aineb-agent install cursor      # adds hooks to ~/.cursor/hooks.json (backup kept)
aineb-agent install codex       # adds hooks to ~/.codex/hooks.json; then type /hooks in Codex and trust them
aineb-agent install gemini      # adds hooks to ~/.gemini/settings.json (Gemini CLI 0.26 or later)
aineb-agent install opencode    # adds the plugin ~/.config/opencode/plugins/costorah.js
aineb-agent mcp wrap            # route MCP servers in Claude Code, Cursor, Claude Desktop, Codex, Gemini CLI and
                                # OpenCode through Costorah
aineb-agent mcp pins            # tools seen and pinned per server
aineb-agent mcp approve SERVER TOOL   # accept a tool whose description changed
aineb-agent dashboard           # open the local dashboard
```

`aineb-agent uninstall codex` (or `gemini`, `opencode`) takes Costorah out again. What each agent gives Costorah:

| Agent | How Costorah sees a call | Before the call | After the call | Can it ask you itself? |
|---|---|---|---|---|
| Claude Code | `PreToolUse` / `PostToolUse` hooks | every tool, MCP included | output checked, warning added, keys hidden | yes |
| Cursor | `hooks.json` | shell, MCP, file reads | shell, MCP, file edits | no (see below) |
| Codex CLI | `PreToolUse` / `PostToolUse` hooks ([docs](https://developers.openai.com/codex/hooks)) | shell, `apply_patch` (each file), MCP, other local tools | output checked, warning added | no |
| Gemini CLI | `BeforeTool` / `AfterTool` hooks ([docs](https://geminicli.com/docs/hooks/reference/)) | every tool, MCP included | output checked, warning added | no |
| OpenCode | a plugin's `tool.execute.before` / `after` ([docs](https://opencode.ai/docs/plugins/)); a second file, `costorah-v2.js`, for OpenCode 2 | every tool the plugin API passes on | output checked, warning added | no |

### Hidden keys (Claude Code)

Claude Code works with the names of your keys, not their values. When it reads a `.env` file, or a command prints a key,
it sees this:

```
PORT=3000
MAIL_TOKEN=[hidden by Costorah: MAIL_TOKEN]
```

The file does not change, and your programs run as before. Because the agent has not seen a secret, the questions that follow
from secrets do not come up. In a secrets file, plain settings (a number, a word, an address) stay visible and everything
else is hidden. An edit that would write the stand-in over a real value is refused.

When Costorah cannot be sure that the value stayed hidden, the conversation counts as having seen secrets and asks as before:

- a command that failed after it printed a key (Claude Code lets nobody change what a failed command shows);
- a file you put in the prompt yourself (`@.env`), or a key you pasted;
- a command that may have put the content elsewhere (`git add .env`, `cat .env > notes.txt`) or changed its look;
- login files and private keys (`~/.ssh`, `~/.aws/credentials`);
- Claude Code before 2.1.121, and all other agents.

A password under a name that does not say so, with a value that looks like a plain word or an address, is not hidden. A
program the agent starts can still read the files itself; `aineb-run` is the control for that. To show values again, set
`"hide_keys": false` in `config.json` and restart the service.

### When a project switches hooks off

A repository can carry a `.claude/settings.json` with `"disableAllHooks": true`, and in Claude Code a project's settings
win over your own. Costorah then sees nothing. The service watches the projects Claude Code knows and, when it finds
this, sets `"disableAllHooks": false` in your own settings for that project (`.claude/settings.local.json`) and logs it.
`aineb-agent doctor` shows any project where hooks are still off, and `aineb-run claude` always keeps them on.

`claude -p` does not record the folder it runs in, so the service cannot find it. **Managed hooks** close that: they are
saved in Claude Code's own administrator settings, which no project and no agent can switch off. `aineb-agent setup`
offers them ("Make the hooks permanent for this computer?"), or do it any time:

```sh
aineb-agent managed-hooks enable     # one step with your password (Windows: in a terminal opened as administrator)
aineb-agent managed-hooks status
aineb-agent managed-hooks disable    # before you uninstall Costorah
```

They hold for everyone who uses Claude Code on this computer. Without them, a project can still switch Costorah off for
`claude -p` in a folder Claude Code has not seen before; `aineb-agent doctor` says whether they are in place. When an
update changes the hooks, `doctor` says so: run `managed-hooks enable` again.

Your agent may run the `aineb-agent` commands that only look (`status`, `log`, `doctor`, `check`, `rules list`, ...).
Commands that change Costorah are refused to it; run those in your own terminal.

Codex, Gemini CLI and OpenCode cannot show "this needs your OK" in their own window, and Cursor passes over a hook's
question when it runs commands by itself (`--force`). For these four a call Costorah would
ask about waits for your phone or the local dashboard, like any question, and is refused when nobody answers in time;
the refusal tells the agent (and you) how to let it through. If the service is not running, their calls are refused.
Claude Code asks you instead, but what Costorah always blocks stays blocked, and so does everything while the kill switch is on.

Limits worth knowing:

- **Codex** runs a new or changed hook only after you trust it (`/hooks` in Codex), and lets a call through when a
  hook fails or times out. Each hook also has its own on/off switch in `/hooks`; `doctor` reports hooks that are off.
  Costorah's hook always answers, and Costorah puts its hooks back (same definition) if they
  are taken out. Hosted tools such as Codex's web search do not go through hooks. `[features] hooks = false` in
  `~/.codex/config.toml` turns every hook off; `aineb-agent doctor` reports it, and agents may not write that file.
- **Gemini CLI** lets a call through when a hook exits with an unexpected code or prints something that is not JSON;
  Costorah's hook always prints JSON. `/hooks disable` in Gemini CLI switches it off for you; doctor reports it.
- **OpenCode**'s plugin API is cooperative too: OpenCode's `batch` tool has been reported to run tools without
  calling plugins. Use `aineb-run opencode` (Linux and macOS) when that matters.
- For agents without any hook (Aider, Goose, ...), `aineb-run` (Linux and macOS) is the way: network and files locked, no
  per-command questions.

A project can also set environment variables for the hooks. Costorah ignores them for its own settings: if you moved the
state folder with `COSTORAH_HOME` or `XDG_DATA_HOME`, the installer writes it into each hook as `--state DIR`. After an
update with a moved folder, the service updates the hooks itself; run `aineb-agent mcp unwrap` and then `aineb-agent mcp wrap`
once for the MCP servers.

## Allowed hosts (egress)

```sh
aineb-agent egress                     # the mode and the hosts agents may reach
aineb-agent egress allow api.example.com '*.mycompany.com'
aineb-agent egress mode ask            # tainted (default), ask, deny or off
```

Costorah reads the host from web fetches, shell commands (`curl`, `scp`, `ssh`, `nc`, git URLs) and MCP tool
arguments such as `url`. A host that is not on the list is refused once the conversation has seen secrets, and needs
your OK once it has read outside content (in `tainted` mode). `ask` always asks, `deny` always refuses. Name lookups
(`dig`, `ping`), raw connections (`/dev/tcp`, `openssl s_client`) and mail count as sending too. Once a conversation has
seen secrets, anything that can send data off this computer asks, also to a host on the list.

Work that stays on this computer does not ask, whatever the conversation has read: editing files, `ls`, `git status`,
builds, tests, a server on `localhost`. Programs the agent starts this way run without a question, and Costorah does not see
what they do. There is one exception: after outside content, a script that the command names (`python3 send.py`)
is read first, and one that uses the network and could send secrets asks.

Some things are refused without a question, because the agent can do them another way:

- **A key in something that is sent.** Costorah knows the keys and passwords in the project's `.env` files, and those an
  agent was shown. A command, address or message that carries one, or eight characters in a row of a made-up one, is
  refused, also backwards or in hex, base32, base64 or percent signs. `$MAIL_TOKEN` in place of the value is fine. The
  values stay in the memory of the local service: they are never logged, saved or sent.
- **A name nobody can read beforehand.** Downloading a package, image or repository sends its name to another server.
  `npm install zod` goes on without a question. `npm install $(cat .env)` is refused, and after secrets so is any name made
  with a variable or `$(...)`.
- **An unlisted server in a download** (`docker pull registry.example/app`, `go get host/x`) after secrets, like any other
  unlisted host.

This reads the text of what an agent asks to do, so it covers the ways out it knows. A program with its own way out, or text
in a disguise nobody thought of, can get past any such check. `aineb-run` (Linux and macOS) enforces the list on every
program inside it, however it connects; use it for work that matters.

## Programs that wait for commands

Some agents can start a program that stays open (`cmd.exe`, `python`, `ssh prod`) and type into it later. Codex does not tell
Costorah what it types. So Costorah refuses to let an agent start a program that waits for commands, and tells the agent to give
each command by itself (`bash -c '...'`, `python -c '...'`, `psql -c '...'`, `ssh prod uptime`, or a script file). Those are checked.
In your own terminal nothing changes.

After an agent has read outside content, it also needs your OK to reach into another system: a remote database, a cluster, another
computer. Hosts you allow (`aineb-agent egress allow HOST`) need no question.

Not caught: a compiled program that runs what is typed into it.

## Linked history (watching only, for now)

After a conversation has read a web page or an MCP tool's answer, risky steps in it need your OK. That mark used to stay with
that one conversation. Linked history follows what the agent read to where it goes next:

- a file the conversation writes, and any conversation or other agent that reads that file
- `CLAUDE.md`, `AGENTS.md`, rules, skills, saved commands and Claude Code's memory, which later conversations load by themselves
- an agent it starts (`claude -p`, `codex exec`, ...)
- a resumed or forked Claude Code conversation
- the other MCP servers of an app that has no hooks, such as Claude Desktop

**By default it only watches.** Nothing more is asked or refused. The log says what would have been, with the reason, so you
can see first whether the questions would be worth it:

```sh
aineb-agent stats                  # how many questions it would have added
aineb-agent history                # the marked files, and what the agent had read before it wrote them
aineb-agent trust docs/notes.md    # you looked at this file or folder: it no longer counts
aineb-agent history mode on        # ask from now on (watch: only note it, off: neither)
```

The dashboard has a page for it, "History": what it would have asked and why, how content travelled from one conversation to
the next, and the marked files. Agents cannot run `trust` or change the mode.

With the mode on, an app without hooks has no prompt of its own, so a question there is refused unless your phone or the open
dashboard answers it.

It does not see files that a program writes or reads by itself (`python3 build.py`), or web content that such a program fetches.
It records what an agent was exposed to, not whether it was fooled.

## Hard lock (`aineb-run`, Linux and macOS)

```sh
aineb-run claude                       # or: aineb-agent run -- claude
aineb-run --allow-host api.example.com -- npm test
aineb-run --no-network -- ./untrusted-script.sh
aineb-run --allow-write ~/data -- claude   # macOS: one more writable folder
aineb-run --show ~/.npmrc -- npm publish   # let one credential file in
aineb-run --pass-env DATABASE_URL -- npm test   # hand on one environment variable
aineb-run --allow-private-host nas.local -- claude   # a server on your own network, for this run
aineb-agent egress allow-private nas.local  # the same, for good
aineb-agent run --check                # can this computer run it?
```

The hooks only see what an agent reports. `aineb-run` starts the agent in a box made by the operating system, so
what follows holds whatever runs inside. On Linux the box is made from namespaces:

- **Network**: the box has its own empty network. The only way out is Costorah's proxy (`HTTP_PROXY`/`HTTPS_PROXY`),
  which runs outside the box and connects only to hosts on the allowed list, on ports 80 and 443, and never to this
  computer's own addresses, the cloud metadata address or a private network (10.x, 192.168.x, ...), unless you allowed
  that host with `allow-private`. Blocked connections show in the log. The Costorah service
  stays reachable, so the hooks keep working, but only for checking tool calls: code in the box cannot answer its
  own questions, add an allow rule or turn the kill switch off.
- **Files**: the agents' hook settings and MCP lists (yours and the project's), the Costorah state folder and the
  `aineb-agent` program are read-only inside; `secrets.json`, `device.key` and the service token are hidden.
  A settings file that did not exist when the box started and is made inside it is moved aside at once (its name then ends
  in `.costorah-setaside-` and a number), and so are new `.git/hooks`. `.git/config` cannot be changed inside. Everything
  else in your home and project stays writable.
- **Secrets**: the places where programs keep keys and sign-ins look empty inside: `~/.ssh`, `~/.aws`, `~/.gnupg`,
  `~/.kube`, `~/.docker`, `~/.netrc`, the Google Cloud, Azure, GitHub, GitLab, npm, PyPI, Cargo, Terraform and similar
  logins, database password files, password stores, browser profiles and shell history. `--show PATH` lets one in. The
  agents' own sign-ins (`~/.claude`, `~/.codex`) stay readable, because the agent needs them, and so does your project,
  `.env` files included. An ssh-agent socket is out of reach.
- **Environment variables**: only the usual ones (PATH, language, tool folders) and the agents' own keys are handed on. The
  box names the ones it left out; `--pass-env NAME` hands one on.
- **Landlock** (kernel 5.13+, best effort): reading files and starting programs only in the system folders, your
  home folder, the project, /tmp and the folders on your PATH; other people's home folders, /root, /mnt and /media
  are unreadable. From kernel 6.12 it also stops signals and abstract Unix sockets reaching anything outside.
  `aineb-agent run --check` and `aineb-agent doctor` say how much of it your kernel enforces.
- **Escapes**: other processes are invisible, the D-Bus, keyring and X11 sockets are hidden, Docker and Podman
  sockets are blanked, and ptrace, mount, new namespaces, kernel keyrings, BPF and typing into your terminal are
  refused.

Not covered yet: `~/.claude.json` stays writable (Claude Code writes its own state there; the config guard repairs
MCP changes), and data sent to a host on the list: a host such as `api.github.com` takes uploads from any account, so
keep the list short. A folder that becomes a git repository inside the box is not watched for hooks. With the credential
folders hidden, `ssh`, `kubectl`, `docker login` and git commit signing do not work inside the box. Claude Code cannot save
settings changes (such as "don't ask again") while it runs in the box.

On macOS the box is made with Seatbelt (`/usr/bin/sandbox-exec`), the sandbox Claude Code, Codex and Gemini CLI use
for their own agent sandboxes. No signing, Apple entitlement or admin rights are needed:

- **Network**: the box can connect only to Costorah's proxy (same rules as on Linux) and the Costorah service. It can
  listen on localhost (a dev server, a login callback) but not connect to anything else on this computer. There is
  no DNS inside; the proxy resolves names.
- **Files**: nothing can read the credential places listed for Linux above, the Keychain files or Costorah's secrets and
  token. Environment variables are handed on as on Linux. Writing is allowed only in the project, the temporary folders, the caches, the
  agents' own state folders (`~/.claude`, `~/.codex`, ...) and `--allow-write` folders. Inside those, hook settings,
  MCP lists, the project's `.git/hooks` and `.git/config` and Costorah's files stay read-only, also before they
  exist, and the folders holding them cannot be renamed away. Shell startup files and LaunchAgents are not writable.
- **Escapes**: XPC services and Mach services outside a short list (certificates, network settings) are refused, so
  the box cannot ask launchd or LaunchServices to start a program outside it.

Not covered on macOS yet: `~/.claude.json` stays writable (as on Linux), tools that ignore `HTTPS_PROXY` cannot
connect, and some Go programs (`gh`, `terraform`) may fail certificate checks in the box. Apple calls `sandbox-exec`
deprecated; it works on current macOS and every agent vendor relies on it.

Ubuntu 23.10 and later allow user namespaces only through an AppArmor profile. The .deb installs one for
`/usr/bin/aineb-agent`. After the one-line installer, `npx costorah` or Homebrew, `aineb-agent setup` offers to set it
up, or run it any time:

```sh
aineb-agent hardlock enable     # one sudo step
aineb-agent hardlock status     # does the hard lock run here, and why not
aineb-agent hardlock disable    # remove what enable added
```

`enable` copies `aineb-agent` to `/usr/local/lib/costorah/aineb-agent` (owned by root) and loads the profile
`/etc/apparmor.d/costorah-aineb-agent-local`, which lets only that copy make user namespaces and changes nothing else.
`aineb-run` from your own copy (in `~/.local/bin`) starts the root-owned copy by itself, and keeps your copy read-only
in the box as well. The profile is not put on `~/.local/bin/aineb-agent` because any program you run can replace a
file there, and would then get user namespaces too, which is what Ubuntu's rule is there to stop. After
`aineb-agent update` (or installing again), run `aineb-agent hardlock enable` again so the root-owned copy is the new
version; `aineb-agent doctor` reminds you. The other way, `sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0`,
turns Ubuntu's rule off for every program, so Costorah never does it for you.

## Canaries

```sh
aineb-agent canary plant        # decoy credentials in ~/.aws/credentials, ~/.netrc, ~/.ssh/deploy_key_old (only where no file exists)
aineb-agent canary list         # where they are
aineb-agent canary remove       # delete them again (only files still exactly as planted)
```

Each decoy holds a secret token. If an agent sends one (a command, an MCP call, a file), also base64 or hex encoded,
reversed, spaced out, split by quotes or only half of it, Costorah stops that conversation. A stronger disguise, such as
encryption, is not recognised. Reading one is allowed but logged.

## Costorah Guard for macOS (not released yet)

`packaging/macos/extensions` holds a network filter and an Endpoint Security client that enforce the allowlist and
protect config files for everything Claude Code and Cursor's agent start, even outside the hooks. They need
entitlements that Apple grants per developer account, so they are built and tested in CI but not shipped yet. See
[packaging/macos/extensions/README.md](../packaging/macos/extensions/README.md).

## Spending limits

Put a `limits.json` in the state folder:

```json
{ "limits": [ { "tool": "mcp__stripe__*", "per_call": 50, "per_day": 200, "currency": "USD" } ] }
```

Payments within the limits go through without a question. Costorah asks you when a payment is above a limit, when the
amount is not clear (more than one amount, or another currency than the limit's), when a rule of yours says "ask", and
when the conversation has read outside content. Payments started at the same time are counted together. Limits set on the
web can only make things stricter: they never remove a question.

## Windows (preview)

Costorah builds and runs on Windows 10 and 11 (64-bit; Windows on ARM runs the x64 build through its emulation).
Install it in PowerShell with one command, no administrator rights needed:

```powershell
irm https://personal.costorah.com/install.ps1 | iex
$env:COSTORAH_SETUP_ARGS = '--yes'; irm https://personal.costorah.com/install.ps1 | iex   # take every default
```

`install.ps1` checks the release signature (Windows has no built-in Ed25519, so the script carries its own check,
tested against RFC 8032's vectors in CI), the manifest's expiry and the SHA-256, puts `aineb-agent.exe` and
`aineb-run.cmd` in `%LOCALAPPDATA%\Programs\Costorah`, adds that folder to your user PATH and runs
`aineb-agent setup`. `npx costorah` works on Windows too. The .exe is not code-signed yet, so SmartScreen or Defender
may warn about it when it is downloaded in a browser. To build it yourself instead:

```powershell
cargo build --release -p aineb-agent
.\target\release\aineb-agent.exe setup
```

What works, the same as on Linux and macOS: Claude Code hooks (they cover both the Bash and the PowerShell tool),
phone approvals and the local dashboard, your own rules, the MCP proxy (`mcp wrap`, including Claude Desktop in
`%APPDATA%\Claude`), allowed hosts, canaries, the kill switch and the signed audit log.

Windows specifics:

- State lives in `%LOCALAPPDATA%\Costorah`, with an access list that lets in only you and SYSTEM. The device key is
  encrypted with DPAPI for your Windows account on this PC.
- The service starts at login through a per-user Task Scheduler task (`Costorah\Agent`, no admin needed);
  `aineb-agent setup` registers it.
- Claude Code's hooks are written in its exec form (the program and its arguments separately), so a path with
  spaces works whether Claude Code uses Git Bash or PowerShell.
- PowerShell and cmd.exe commands get their own rules: `Remove-Item -Recurse`, `rd /s` and `del /s` outside build
  folders, `format`, deleting restore points, switching off Defender, `iwr ... | iex`, `-EncodedCommand`, Run keys,
  scheduled tasks, `certutil -urlcache`, and Windows credential stores.

The hard lock (`aineb-run claude`) on Windows 11 24H2 or later (build 26100.9278+, or 25H2) runs the agent in a
Microsoft Execution Container: no direct network (only Costorah's proxy, which also carries the hooks' calls to the
service), only the project, the temporary folder and the agents' session folders writable, the agents' settings
read-only, and the credential folders, Windows' credential stores and Costorah's token unreadable. On an older PC it
says so and does not start the command. MXC is built without Microsoft's telemetry routing (`.cargo/config.toml`), so
nothing about your containers leaves the PC. While the box runs, MXC's setting for a plain-program proxy also lets the
container accept connections from your local network.

Two limits of the box on Windows: programs in it can still look up host names, which can carry small amounts of data
out, and it does not protect the project folder itself (the hooks do that, and so does a git remote). The cloud
end-to-end tests run only on Linux and macOS.

## Install a release

```sh
curl -fsSL https://personal.costorah.com/install.sh | sh
curl -fsSL https://personal.costorah.com/install.sh | sh -s -- --yes   # take every setup default without asking
brew install muhammedimrans/costorah/costorah                           # macOS (and Linux) with Homebrew
npx costorah                                                            # the same through npm (Node.js 18+)
```

```powershell
irm https://personal.costorah.com/install.ps1 | iex                     # Windows
```

The short addresses redirect to `https://github.com/muhammedimrans/Costorah_Personal/releases/latest/download/install.sh`
(and `install.ps1`), which work just as well. Releases have prebuilt binaries for Linux x86_64 and arm64 (static, so
any distribution), macOS Apple silicon and Intel, and Windows x86_64. The scripts and the npm package check the
release signature and the binary's SHA-256, and stop when they cannot. `install.sh` checks the signature with OpenSSL 1.1.1+ where there is one
and otherwise with `bc` and `shasum`, which every Mac has, so a stock Mac needs no Homebrew OpenSSL; `install.ps1`
carries its own check. They put `aineb-agent` in `~/.local/bin` (`%LOCALAPPDATA%\Programs\Costorah` on Windows;
`COSTORAH_BIN_DIR` to change), add it to the PATH (`install.sh` writes one line to your shell's startup file;
`COSTORAH_NO_MODIFY_PATH=1` to skip) and run `aineb-agent setup` (`COSTORAH_NO_SETUP=1`, or
`npx costorah --install-only`, to skip it). The npm package has no install scripts and keeps
the agent outside npm's folders, so hooks keep working after npm cleans its cache. A Homebrew formula and `.deb`
files are attached to each release too. `aineb-agent update` installs newer signed releases; run `aineb-agent service install` afterwards to restart the
service, or the old version keeps deciding. With
`"auto_update": true` in `config.json` the service does it on its own and restarts.
An agent built from a checkout instead updates with `scripts/update-agent.sh` (pull, build, restart the service,
`doctor`); the cloud on Google Cloud updates with `deploy/gcp/update.sh` ([deploy/gcp](../deploy/gcp/README.md)).

## Costorah Cloud (optional)

Everything above works without an account. With one, you can manage your laptops and set rules and spending limits
on the web:

```sh
aineb-agent login --server https://your-costorah-cloud   # or set COSTORAH_CLOUD
aineb-agent cloud status
aineb-agent logout
```

`login` prints a code and opens the approval page. Check that the page shows the same key fingerprint as the
terminal, then approve. Rules set on the web are signed by the cloud and checked on the laptop; they add to your local
rules and can only make things stricter. Your commands, files and audit log stay on the laptop.

**Changes that need a fresh sign-in.** Connecting or removing a laptop, saving rules, and removing a passkey need a sign-in
in the last 10 minutes; the page asks for your passkey when it is needed, and you get an e-mail. If a laptop was removed
from the account, its dashboard and `aineb-agent doctor` say so: the remote kill switch no longer reaches it.

**Deleting your account.** Account > Delete account. It ends a paid plan and removes your data from the server at once
(daily backups keep it for up to 7 days). Your laptop goes on protecting you without an account.

**If you lose a device.** Open your account on the web and remove its passkey under Account and plan. That also signs out
your other browsers. You need to have signed in in the last 10 minutes. If you have no passkey left, use a recovery code: this
removes the old passkeys unless you choose to keep them.

**Phone approvals and remote kill.** Open `/approve` on your phone, sign in with a passkey and tap "Get notifications on
this device" (on iPhone, add the page to your Home Screen first). When an agent wants something that needs your OK, your
phone gets a notification; approving asks for your passkey, and the laptop checks that signature itself. If you don't
answer within 60 seconds (`phone_wait_secs` in `config.json`, 5 to 120), the agent's own prompt asks as before
(Codex, Gemini CLI and OpenCode can't ask in their own window, so they refuse the step instead). The red button
stops every connected agent within seconds; turning them back on needs your passkey. The cloud keeps only the request
summary, a hash of the action and your answer, for 30 days.

**What the phone cannot prove.** The approval page and its text come from the Costorah server. If someone broke into that
server, it could show you a harmless text for a call your laptop is really waiting on. Your passkey protects the exact call,
not the words you read. For payments and steps that cannot be undone you can switch this off: with
`"phone_risky_calls": false` in `config.json` these are answered only on your own computer.

**Answer on the local dashboard.** While a question waits, it shows at the top of the dashboard's Overview under
"Waiting for you": the agent, the command, why Costorah asks, the time left, and whether a phone alert went out (or why
not). Approve once, Deny, Always allow or Always block from there; whichever of your phone and the dashboard answers first
wins, and the other is withdrawn. With no phone set up, a question waits on the dashboard only while the dashboard is
open (up to `dashboard_wait_secs`, 60 by default; 0 turns this off), so terminal-only use is never slowed down. An
approval on the dashboard counts the same as saying yes in your agent's own prompt; steps that need your passkey are
not offered there. `aineb-agent install claude-code` sets Claude Code's hook time limit to 150 seconds so a 120-second
wait fits, and the running service updates older installs on its own.

To run the cloud yourself (one binary, SQLite):

```sh
COSTORAH_CLOUD_ORIGIN=https://cloud.example.com COSTORAH_MAIL="command:/usr/sbin/sendmail -t" \
  cargo run --release -p costorah-cloud
```

It listens on `127.0.0.1:8787` (`COSTORAH_CLOUD_LISTEN`); put any TLS reverse proxy in front. Database and signing key
default to `costorah-cloud.db` and `costorah-cloud.key` (`COSTORAH_CLOUD_DB`, `COSTORAH_CLOUD_KEY`). Without
`COSTORAH_MAIL`, sign-up codes are printed to the log. Push notifications go only to browser push services
(Google, Mozilla, Microsoft, Apple); add others with `COSTORAH_PUSH_HOSTS`.

Billing is off unless you set `COSTORAH_STRIPE_SECRET`, `COSTORAH_STRIPE_WEBHOOK_SECRET`, `COSTORAH_STRIPE_PRICE_PRO`
and `COSTORAH_STRIPE_PRICE_POWER`; then accounts start on Free and upgrade through Stripe Checkout. Point the Stripe
webhook at `/v1/stripe/webhook` (events: `checkout.session.completed`, `customer.subscription.*`). Only test keys are
accepted unless `COSTORAH_STRIPE_LIVE=yes`. Leave `COSTORAH_STRIPE_PRICE_POWER` out to sell only Pro.

Sign-up is open to anyone unless you set `COSTORAH_SIGNUP=invite` (an invite code is needed) or `closed`. Make codes
on the server with `costorah-cloud invite create --count 10 --days 28` (also `invite list`, `invite revoke`), and see
counts with `costorah-cloud stats`. [docs/LAUNCH.md](LAUNCH.md) has the beta and launch checklist.

## What it does

| Worry | What Costorah does |
|---|---|
| The agent runs something destructive (`rm -rf ~`, force push, dropping a database) | blocks the worst outright, asks you about the rest |
| It leaks secrets (`.env`, SSH keys, API keys) to a web site | blocks known key formats and credential files leaving the machine |
| A web page or tool output hijacks it (prompt injection) | marks the session as tainted; from then on risky actions need your OK |
| It spends money | payment APIs and money-moving MCP tools need your OK |
| "What did it do while I was away?" | a signed, hash-chained log in plain language |
| "Stop it now" | the kill switch |

When Costorah has no objection, the agent's own permission prompts stay in charge.

## What it does not do (yet)

Protection is **cooperative**: Costorah sees what goes through the agent's hooks. A program that deliberately goes
around them is not stopped by the text rules. Costorah reads the scripts a command starts, but not compiled programs,
nor what a script loads from other files or puts together while it runs. The hard lock (`aineb-run`) does hold those,
and only for agents started with it. System-wide confinement on macOS (Costorah Guard) needs Apple entitlements and is not part of v1. HTTPS
traffic is not inspected.

See [docs/ARCHITECTURE.md](ARCHITECTURE.md) for the architecture and [docs/PLAN.md](PLAN.md) for the build plan.

## Layout

- `crates/aineb-core`: the decision engine (taint, approvals, DLP, canaries, MCP pinning, signed audit), copied from
  the corporate Costorah AINEB code. Changes are marked `PERSONAL:`.
- `crates/aineb-agent`: the local service, the hook program, the installer and the CLI.
- `crates/costorah-cloud`: the optional account service and web app (passkeys, device login, signed rules).
- `site/`: the public website, nine static pages (for Cloudflare Pages); see [docs/WEBSITE.md](WEBSITE.md).
