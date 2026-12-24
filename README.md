<p align="center">
  <a href="https://personal.costorah.com"><img src="docs/readme/banner.svg" alt="Costorah Personal: a local guard for the AI agents on your laptop. Let your AI agents work. Keep your laptop safe." width="100%"></a>
</p>

<p align="center">
  <a href="https://github.com/muhammedimrans/Costorah_Personal/releases/latest"><img src="https://img.shields.io/github/v/release/muhammedimrans/Costorah_Personal?style=flat&label=release&labelColor=141414&color=cff26a" alt="Latest release"></a>
  <a href="https://www.npmjs.com/package/costorah"><img src="https://img.shields.io/npm/v/costorah?style=flat&label=npx%20costorah&labelColor=141414&color=cff26a" alt="npm package"></a>
  <a href="https://github.com/muhammedimrans/Costorah_Personal/actions/workflows/ci.yml"><img src="https://github.com/muhammedimrans/Costorah_Personal/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI on Linux, macOS and Windows"></a>
  <img src="https://img.shields.io/badge/built_with-Rust-f2f1ee?style=flat&labelColor=141414" alt="Built with Rust">
  <img src="https://img.shields.io/badge/runs-on_your_laptop-f2f1ee?style=flat&labelColor=141414" alt="Runs on your laptop">
</p>

<p align="center">
  <a href="#-install"><b>Install</b></a> ·
  <a href="#-how-it-works"><b>How it works</b></a> ·
  <a href="#-what-it-protects-you-from"><b>What it catches</b></a> ·
  <a href="#-security"><b>Security</b></a> ·
  <a href="docs/GUIDE.md"><b>Full guide</b></a> ·
  <a href="https://personal.costorah.com"><b>Website</b></a>
</p>

> [!IMPORTANT]
> **The current version is v0.1.1, a security update.** Version 0.1.0 has none of its fixes. If `aineb-agent version`
> says 0.1.0, [update now](#-update).

> [!NOTE]
> **Early release.** It is tested end to end on Linux with Claude Code. The macOS and Windows builds pass
> every test in CI but have not yet been tried on real Macs and Windows PCs. See [Platform status](#-platform-status).

## 🤔 What is Costorah Personal?

AI coding agents like **Claude Code**, **Cursor**, **Codex CLI**, **Gemini CLI** and **OpenCode** don't just write
code. They run commands, read files and visit web pages on your computer. Almost all of that is harmless. But one bad
step can delete your files, leak your API keys, or follow hidden instructions planted in a web page.

**Costorah Personal is a security guard that sits between your agent and your computer.** Before the agent runs any
tool, Costorah looks at what it is about to do and gives one of three answers:

| | Answer | What happens | Example |
|---|---|---|---|
| 🟢 | **Allow** | Harmless steps run quietly, so the agent keeps working | `npm test` |
| 🟡 | **Ask** | Risky steps wait for your OK, on your phone or the local dashboard | `git push --force` |
| 🔴 | **Block** | Dangerous steps never run, and the agent is told why | `rm -rf ~` |

Every answer is written to a signed, tamper-evident log, so you can always see what your agents did while you were
away. The decision is made **on your own laptop**, and Costorah never uploads your code, prompts or files.

## 🔍 How it works

<p align="center">
  <img src="docs/readme/how-it-works.svg" alt="Diagram: your AI agent wants to run a tool; Costorah checks the kill switch, the built-in rules and your own rules, and what the session has read; then it allows, asks you, or blocks, and records the answer." width="100%">
</p>

1. **Your agent wants to do something**, like run a command, read a file or call an MCP tool.
2. **Costorah checks it on your laptop**, through the agent's own hooks (or, for MCP servers, a small proxy):
   - **Kill switch:** if you pressed it, nothing runs at all.
   - **Rules:** built-in rules for deletes, force pushes, secrets, payments and unknown web hosts, plus your own rules.
   - **What the session has read:** once an agent has read a web page or an MCP tool result (which could hide
     planted instructions), or seen a secret, Costorah gets stricter for the rest of that session. Files and command
     output count only when the text looks like a known attack.
3. **It answers Allow, Ask or Block**, and writes the answer to the log.

<p align="center">
  <img src="docs/readme/three-answers.svg" alt="Real answers from aineb-agent check. Allow: npm test, cargo build, git status, git push origin main. Ask: git push --force origin main, npm publish, curl piped to sh, reading an SSH key. Block: rm -rf ~, sudo rm -rf /, dd onto a disk." width="100%">
</p>

You can ask Costorah how it would answer any command, without running it:

```sh
aineb-agent check 'git push --force origin main'
# Bash: git push --force origin main
#   ASK    (waits for your OK)
#   - force-pushes, which can overwrite history on the remote
```

When Costorah has no objection, your agent's own permission prompts stay in charge, exactly as before.

## 🚨 What it protects you from

| The worry | What Costorah does |
|---|---|
| 💥 The agent runs something destructive (`rm -rf ~`, a force push, dropping a database) | Blocks the worst outright and asks you about the rest |
| 🔑 It leaks secrets (`.env`, SSH keys, API keys) to a web site | Blocks known key formats and credential files in web requests and uploads ([v0.1.2 covers more ways out](#-security)) |
| 🕵️ A web page or tool output hijacks it (prompt injection) | Marks the session; from then on risky actions need your OK |
| 💳 It spends money | Payment APIs and money-moving MCP tools need your OK. You can set limits; wait for v0.1.2 before you rely on them |
| 🔌 An MCP server changes a tool after you trusted it | The changed tool is held back until you approve it |
| 🌐 It sends data to a site you never use | Once it has read outside content, hosts not on your allowed list need your OK; once it has seen secrets, they are refused |
| 🪤 Something goes after your credentials | Optional decoy keys ("canaries"): if an agent sends one anywhere, that conversation is stopped |
| 📜 "What did it do while I was away?" | A signed, hash-chained log in plain words; `aineb-agent audit verify` checks it |
| 🛑 "Stop it now" | The kill switch, from the terminal, the dashboard, or your phone |

## 📱 Approve from your phone

<p align="center">
  <img src="docs/readme/phone-approval.svg" alt="Illustration: the agent asks, your phone gets a notification with a one-line summary, you approve with your passkey, and your laptop checks the signature before the step runs." width="100%">
</p>

Phone approvals are **optional** and need an account at [app.costorah.com](https://app.costorah.com) (during the
beta, sign-up may ask for an invite code). You sign in with a **passkey**, so there is no password to leak.

- 🔔 **Instant alerts.** When an agent needs your OK, your phone gets a notification.
- 🔏 **Signed answers.** Approving asks for your passkey. Your laptop checks that signature itself, and it only trusts
  passkeys you have confirmed on that laptop, so a broken-into cloud cannot sign for you. It could still show you a
  different action from the one you sign, so approve the riskiest steps on the laptop.
- 🛑 **Remote kill switch.** One tap stops every agent on all your connected laptops. Turning them back on needs your
  passkey.
- 💻 **No phone? No problem.** The local dashboard (`aineb-agent dashboard`) shows the same questions, with Approve,
  Deny, Always allow and Always block.

## 🔒 Your data stays yours

<p align="center">
  <img src="docs/readme/your-data.svg" alt="Stays on your laptop: prompts, files and code, tool input and output, the full log, the device key and the decision itself. The cloud keeps, only with an account: e-mail and passkey public keys, laptop names and public keys, approval summaries with a hash for 30 days, kill switch and web rules, and push addresses or plan ids if used." width="100%">
</p>

Costorah is **local-first**. The decision is made by the `aineb-agent` service on your own machine, which only
listens on your own computer (127.0.0.1). Everything works without an account. Rules you set on the web are signed by
the cloud, checked on the laptop, and can never lift a block or a question. Spending limits set on the web are the
exception: a payment inside a limit goes through without a question.

## 🚀 Install

**One command. No compiling, no administrator rights.** Each installer downloads the prebuilt `aineb-agent` for your
computer, checks the release signature and SHA-256, adds it to your PATH and starts a guided setup.

**🐧 Linux or 🍎 macOS**

```sh
curl -fsSL https://personal.costorah.com/install.sh | sh
```

**🍺 macOS with Homebrew**

```sh
brew install muhammedimrans/costorah/costorah
aineb-agent setup
```

**🪟 Windows 10 or 11 (PowerShell)**

```powershell
irm https://personal.costorah.com/install.ps1 | iex
```

**📦 Anywhere with Node.js 18+**

```sh
npx costorah
```

> [!TIP]
> `aineb-agent setup` explains each step and asks before doing it, with the safe answer as the default. Pressing
> Enter all the way through gives a working install. It connects your agents, starts the background service and can
> link your phone.

### 🔄 Update

```sh
aineb-agent update                              # Homebrew: brew upgrade costorah · .deb: install the new file
systemctl --user restart costorah-agent         # Linux
launchctl kickstart -k gui/$(id -u)/com.costorah.agent   # macOS
aineb-agent version                             # should say 0.1.1 or later
```

**Restart the service, or the old version keeps deciding.** On Windows, or if you are not sure, restart the computer. If
you use `aineb-agent hardlock enable`, run it again. Your rules, log and settings are kept. What changed is in the
[v0.1.1 release notes](docs/releases/v0.1.1.md).

Prefer to build it yourself? With Rust installed: `cargo build --release`, then `./target/release/aineb-agent setup`.
The [full guide](docs/GUIDE.md#install-a-release) covers every installer option.

## 🧰 Everyday commands

```sh
aineb-agent log 20            # what did my agents do?
aineb-agent kill              # stop every agent tool call right now
aineb-agent kill --off        # ...and let them run again
aineb-agent dashboard         # open the local dashboard (this computer only)
aineb-agent check 'npm publish'   # how would Costorah answer? nothing is run
aineb-agent rules add deny '*' --contains prod-db.example.com --reason 'never touch production'
aineb-agent audit verify      # check that the log has not been altered
aineb-agent doctor            # is everything set up right? says how to fix what isn't
```

Your own rules can add new blocks and questions, and an `allow` rule can lift a built-in question. They can never
lift a built-in block or the prompt-injection protection. More in the [full guide](docs/GUIDE.md#your-own-rules).

## 🤖 Works with

| Agent | How Costorah connects | Can it show "this needs your OK" itself? |
|---|---|---|
| **Claude Code** | `PreToolUse` / `PostToolUse` hooks | ✅ yes |
| **Cursor** | `hooks.json` | ✅ yes (not for file reads) |
| **Codex CLI** | hooks (trust them once with `/hooks`) | ➖ asks on your phone or dashboard instead |
| **Gemini CLI** (0.26+) | `BeforeTool` / `AfterTool` hooks | ➖ asks on your phone or dashboard instead |
| **OpenCode** | a plugin | ➖ asks on your phone or dashboard instead |
| **MCP servers** (incl. Claude Desktop) | `aineb-agent mcp wrap` routes them through Costorah | through the agent that uses them |

For agents without hooks (Aider, Goose and others), `aineb-run` starts them inside the hard lock instead (Linux and
macOS). Details and limits per agent are in the [full guide](docs/GUIDE.md#cursor-codex-cli-gemini-cli-opencode-and-mcp-servers).

## 🧱 Extra protection: the hard lock

Hooks only see what an agent reports. For stronger protection, `aineb-run claude` starts the agent inside a box made
by the operating system itself:

| | 🐧 Linux | 🍎 macOS | 🪟 Windows 11 24H2+ |
|---|---|---|---|
| **Built on** | namespaces + Landlock | Seatbelt (the sandbox agent vendors use) | Microsoft Execution Container |
| **Network** | only through Costorah's proxy, to allowed hosts | only through Costorah's proxy | only through Costorah's proxy |
| **Secrets** (`~/.ssh`, `~/.aws`, ...) | hidden | unreadable | unreadable |
| **Tested** | attacked live; every escape tried was refused | CI only | CI only |
| **Agent and Costorah settings** | read-only | read-only | read-only |

On Ubuntu 23.10 and later, run `aineb-agent hardlock enable` once (setup offers it). See the
[full guide](docs/GUIDE.md#hard-lock-aineb-run-linux-and-macos) for exactly what each box does and does not cover.

## 🔐 Security

In December 2026 we audited Costorah ourselves, in eight stages, and published the full report. Nobody outside the project
has reviewed it yet.

| What we tested | Result |
|---|---|
| **Hard-coded secrets** (Gitleaks, all branches and history) | No real one. 2 alerts, both made-up examples |
| **Vulnerable dependencies** (Trivy, cargo-audit, cargo-deny) | Trivy found none; 3 cargo-audit notices reviewed and accepted |
| **Data leaks** | Uploads to hosts not on your list are refused after secrets were read. Name lookups, raw connections and mail count as sending from v0.1.2 |
| **Misled agents and hostile projects** | Changing the rules, reaching protected files, stealing saved keys and redirecting the checks are stopped. From v0.1.2, managed hooks stop a project from switching the checks off |
| **Hard lock** (Linux) | Every escape tried was refused. v0.1.2 hides many more logins inside |
| **Approvals and signatures** | Forged, changed and replayed ones were refused |
| **Server** (a local copy, with OWASP ZAP) | No way into another account and no SQL injection found |
| **The published v0.1.1 for Linux** | Stops the 7 attacks that v0.1.0 let through |

**Good to know:** v0.1.1 is today's download. The next version, v0.1.2, is being tested and closes the rest of what the audit
found, as far as code can ([release notes](docs/releases/v0.1.2.md)). Until it is out, spending limits can be passed, passwords in
commands can stay in the log, and `claude -p` in a folder Claude Code does not know can run without Costorah unless you save
[managed hooks](https://github.com/muhammedimrans/Costorah_Personal/blob/v0.1.1/docs/GUIDE.md#when-a-project-switches-hooks-off).

**What code cannot close:** text checks never know every disguise, a host you allow can receive uploads, a broken-into server
could show you the wrong text on your phone, and a program that runs as you can reach your files. For work that matters, use
`aineb-run`, and keep production keys away.

More: [security page](https://personal.costorah.com/security) · [final report](security/PRE_BETA_SECURITY_AUDIT.md) ·
[every test](security/SECURITY_TEST_RESULTS.md). To report a
problem, see [CONTRIBUTING.md](CONTRIBUTING.md#security-problems).

## 💻 Platform status

| Platform | Install | Status |
|---|---|---|
| 🐧 **Linux** (x86_64, arm64) | `install.sh`, `.deb`, Homebrew, npm | ✅ Tried on real machines with Claude Code, including phone approvals |
| 🍎 **macOS** (Apple silicon, Intel) | `install.sh`, Homebrew, npm | 🧪 Passes CI; not yet tried on a real Mac |
| 🪟 **Windows 10/11** (x64) | `install.ps1`, npm | 🧪 Preview: passes CI; not yet tried on a real PC. The `.exe` is not code-signed yet, so SmartScreen may warn |

## ⚠️ What it does not do (yet)

Better to know the limits up front:

- **Protection is cooperative.** Costorah sees what goes through the agent's hooks and the MCP proxy. A program that
  deliberately goes around them (for example a script the agent wrote earlier and then runs under an innocent name)
  is not stopped by the rules, unless the agent was started in the hard lock (`aineb-run`).
- **HTTPS traffic is not inspected.**
- **System-wide protection on macOS** (Costorah Guard) needs Apple entitlements and is not released yet.
- **Cursor, Codex CLI and OpenCode** have not been tested in live sessions, and Gemini CLI only for one attack. Their hooks
  are untested on Windows.

## 📚 Learn more

| | |
|---|---|
| 📖 [**Full guide**](docs/GUIDE.md) | Every command, option and limit, per agent and per operating system |
| 🏗️ [**Architecture**](docs/ARCHITECTURE.md) | How the pieces fit together |
| 🎯 [**Threat model**](docs/THREAT_MODEL.md) | What Costorah defends against, and what it doesn't |
| 🌐 [**Website**](https://personal.costorah.com) | How it works, the technology and a walk-through of a session |
| 🔐 [**Security audit**](security/PRE_BETA_SECURITY_AUDIT.md) | What was tested, how, and the results |
| 📄 [**Privacy**](docs/legal/PRIVACY.md) · [**Terms**](docs/legal/TERMS.md) | Drafts for the optional cloud account, not final yet |

## 🗂️ What's in this repository

| Folder | What it is |
|---|---|
| [`crates/aineb-agent`](crates/aineb-agent) | The local service, the hook program, the installer and the command line |
| [`crates/aineb-core`](crates/aineb-core) | The decision engine: taint tracking, approvals, secret detection, canaries, MCP pinning, signed log |
| [`crates/costorah-cloud`](crates/costorah-cloud) | The optional account service and web app (passkeys, device login, signed rules) |
| [`packaging`](packaging) | Installers and packages: npm, Homebrew, `.deb`, Linux AppArmor profile, macOS extensions |
| [`site`](site) | The public website, [personal.costorah.com](https://personal.costorah.com) |
| [`docs`](docs) | The full guide, architecture, threat model and release steps |
| [`security`](security) | The security audit: reports, findings and test results |

## 💬 Help shape the beta

Costorah Personal is new, and your feedback makes it better. When it asks about something it didn't need to, run
`aineb-agent false-alarm last`. Something broken? From v0.1.2, `aineb-agent feedback` makes a report without your
project names, and opens the form if you want. You read it and send it yourself; Costorah never does. Bugs and ideas
are welcome as
[GitHub issues](https://github.com/muhammedimrans/Costorah_Personal/issues/new/choose).
Outside pull requests aren't accepted; [CONTRIBUTING.md](CONTRIBUTING.md) says why and how to suggest a change instead.

## 📜 Licence

Costorah Personal is **source-available, not open source**. It is licensed under the
[PolyForm Strict License 1.0.0](LICENSE):

- ✅ You can read the code and use the app for personal, non-commercial purposes.
- ❌ You can't copy the code into other work, change it, build on it or redistribute it.
- 💼 Using it for a business or at work needs written permission first (see [CONTRIBUTING.md](CONTRIBUTING.md)).

A few parts written by others keep their own licences; [NOTICE](NOTICE) lists them.

---

<p align="center">
  <img src="site/logo.svg" alt="Costorah logo" width="48"><br>
  <b>Costorah Personal</b><br>
  <sub>Let your AI agents work. Keep your laptop safe.</sub><br>
  <sub><a href="https://personal.costorah.com">personal.costorah.com</a></sub>
</p>
