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
> **The current version is v0.1.5, a security update.** It checks Cursor's own tools before they run, which older versions did not, and
> supports Grok Build. If `aineb-agent version` says 0.1.4 or lower, [update now](#-update).

> [!NOTE]
> **Early release.** It runs with real agents on Windows 11 and on Linux. The macOS version passes every automatic test but has not yet
> been tried on a real Mac. See [Platform status](#-platform-status).

> [!WARNING]
> **Costorah lowers the risk, it does not remove it.** Commit your work often and leave your agent's own permission questions
> on. See [what v0.1.5 does not catch yet](#-what-v015-does-not-catch-yet).

## 🤔 What is Costorah Personal?

AI coding agents like **Claude Code**, **Cursor**, **Codex CLI**, **Gemini CLI**, **OpenCode** and **Grok Build** don't just write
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

## ✨ New in v0.1.5

- 🚀 **Grok Build** in the terminal (`grok`) is supported. Grok shows Costorah's questions in its own window.
- 🖱️ **Cursor is checked more completely.** Its own tools for writing, deleting, searching and opening web pages are now checked before they run,
  not only its shell commands.
- ↩️ **Deleted files, with a card like an approval.** Put them back or keep them deleted, one by one or all together, on the dashboard or on
  your phone with your passkey.
- 🗑️ **Deletes in small steps.** Costorah asks when an agent deletes one file after the other, or empties many files with one command.
- 🪟 **The Windows start-up folder** is recognised when a command does not name its path.
- 🤫 **Fewer needless questions**, for example when an agent looks at the same web page again.

Everything is in the [v0.1.5 release notes](docs/releases/v0.1.5.md). What came before: [v0.1.4](docs/releases/v0.1.4.md), which brought
**undo**.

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
| 🔑 It leaks secrets (`.env`, SSH keys, API keys) to a web site | Shows Claude Code the names of your keys, not their values. Blocks known key formats and credential files in web requests, uploads, name lookups, raw connections and mail |
| 🕵️ A web page or tool output hijacks it (prompt injection) | Marks the session; from then on risky actions need your OK |
| 💳 It spends money | Payment APIs and money-moving MCP tools need your OK. You can set limits, and unclear amounts ask you |
| ⌨️ It opens a program and types commands into it, where nobody checks them | Refuses to start programs that wait for commands (`cmd.exe`, `python -i`, `ssh prod`). `ssh prod uptime` still works |
| 🔌 An MCP server changes a tool after you trusted it | The changed tool is held back until you approve it |
| 🌐 It sends data to a site you never use | Once it has read outside content, hosts not on your allowed list need your OK; once it has seen secrets, they are refused, and the hosts on your list ask too |
| 🪤 Something goes after your credentials | Optional decoy keys ("canaries"): if an agent sends one anywhere, that conversation is stopped |
| 🔗 One conversation reads a bad page and passes it on in a file | [Linked history](#-linked-history) notes it, and asks if you switch that on |
| 📜 "What did it do while I was away?" | A signed, hash-chained log in plain words; `aineb-agent audit verify` checks it |
| 🛑 "Stop it now" | The kill switch, from the terminal, the dashboard, or your phone |

## 🔗 Linked history

What an agent reads can steer it later, also in another conversation. Example: an agent reads a web page and writes a note.
Tomorrow another agent opens that note and does what the page wanted. Linked history follows that path.

**For now it only watches.** Nothing more is asked or blocked. The **History** page of the dashboard shows what it would have
asked, why, how the content travelled and which files are marked, so you can see first whether the questions are worth it.

```sh
aineb-agent dashboard          # then open "History"
aineb-agent history            # the marked files, in the terminal
aineb-agent trust notes.md     # you looked at this file: it no longer counts
aineb-agent history mode on    # ask from now on (watch: only note it, off: neither)
```

It does not see a file that a program reads or writes by itself while an agent runs it.

## 📱 Approve from your phone

<p align="center">
  <img src="docs/readme/phone-approval.svg" alt="Illustration: the agent asks, your phone gets a notification with a one-line summary, you approve with your passkey, and your laptop checks the signature before the step runs." width="100%">
</p>

Phone approvals are **optional** and need an account at [app.costorah.com](https://app.costorah.com) (for now, a
new account needs an invite code). You sign in with a **passkey**, so there is no password to leak. A code by e-mail
lets you look and stop your agents from any other computer.

- 🔔 **Instant alerts.** When an agent needs your OK, your phone gets a notification.
- ↩️ **Bring files back.** Files that agents deleted show up on your phone too. Your laptop puts them back after your passkey; only their names
  go through your account.
- 🔏 **Signed answers.** Approving asks for your passkey. Your laptop checks that signature itself, and it only trusts
  passkeys you have confirmed on that laptop, so a broken-into cloud cannot sign for you. It could still show you a
  different action from the one you sign, so approve the riskiest steps on the laptop.
- 🔐 **Unreadable for us.** From v0.1.6 on, your laptop encrypts what an agent wants and the names of deleted files. You unlock each of your
  browsers with your passkey once; our server has no key.
- 🛑 **Remote kill switch.** One tap stops every agent on all your connected laptops. Turning them back on needs your
  passkey.
- 🖥️ **An alert on your computer too**, when a question waits. How long it waits is your choice, under Settings on the dashboard.
- 💻 **No phone? No problem.** The local dashboard (`aineb-agent dashboard`) shows the same questions, with Approve,
  Deny, Always allow and Always block.

## 🔒 Your data stays yours

<p align="center">
  <img src="docs/readme/your-data.svg" alt="Stays on your laptop: prompts, files and code, tool input and output, the full log, the device key and the decision itself. The cloud keeps, only with an account: e-mail and passkey public keys, laptop names and public keys, approval summaries with a hash for 30 days, kill switch and web rules, and push addresses or plan ids if used." width="100%">
</p>

Costorah is **local-first**. The decision is made by the `aineb-agent` service on your own machine, which only
listens on your own computer (127.0.0.1). Everything works without an account. Rules you set on the web are signed by
the cloud, checked on the laptop, and can never lift a block or a question. Spending limits set on the web can only make
things stricter.

It is small, too: 35 to 45 MB of memory, less than 1% of one processor core while it waits, and about 0.05 seconds for each check
(v0.1.5, measured on 30 December 2026 on a Windows 11 PC with 4 cores; memory and processor also on Linux).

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

> [!IMPORTANT]
> **Coming from v0.1.4 or older?** Install once more with the command for your system above. Those versions can't update themselves to
> v0.1.5, because we replaced the release key. After that, updates work as shown here.

```sh
aineb-agent update                 # or "Update now" on the dashboard · Homebrew: brew upgrade costorah · .deb: the new file
aineb-agent version                # should say 0.1.5 or later
aineb-agent service install        # restarts the service
aineb-agent setup                  # connects your agents again, with this version's checks
aineb-agent managed-hooks enable   # Claude Code, once: no project can switch the checks off (asks for your password)
aineb-agent doctor                 # is everything set up right?
aineb-agent verify                 # is this copy exactly the one we released?
```

**Restart the service, or the old version keeps deciding.** On Windows, run `managed-hooks enable` in a PowerShell opened
as administrator. If you use `aineb-agent hardlock enable`, run it again. Then restart your agents. **Codex CLI:** type `/hooks` in it, trust
Costorah's two hooks and check that both are on; until then Codex runs without Costorah. Your rules, log and settings are kept.
What changed is in the [v0.1.5 release notes](docs/releases/v0.1.5.md).

Prefer to build it yourself? With Rust installed: `cargo build --release`, then `./target/release/aineb-agent setup`.
The [full guide](docs/GUIDE.md#install-a-release) covers every installer option.

## 🧰 Everyday commands

```sh
aineb-agent log 20            # what did my agents do?
aineb-agent undo              # what did commands delete or change? `undo 12` puts the files of number 12 back
                              # (or use Put back on the dashboard or your phone)
aineb-agent kill              # stop every agent tool call right now
aineb-agent kill --off        # ...and let them run again (only you, in your own terminal)
aineb-agent dashboard         # open the local dashboard (this computer only)
aineb-agent check 'npm publish'   # how would Costorah answer? nothing is run
aineb-agent stats             # how often did it ask or block?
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
| **Cursor**, command line and desktop app | `hooks.json` | ➖ asks on your phone or dashboard instead |
| **Codex CLI** | hooks (trust them once with `/hooks`, and check that both are on) | ➖ asks on your phone or dashboard instead |
| **Gemini CLI** (0.26+) | `BeforeTool` / `AfterTool` hooks | ➖ asks on your phone or dashboard instead |
| **OpenCode** (1 and 2) | a plugin | ➖ asks on your phone or dashboard instead |
| **Grok Build** in the terminal (`grok`) | hooks in `~/.grok/hooks/` | ✅ yes, except in always-approve mode |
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
| **Tested** | attacked live; every escape tried was refused | CI only | attacked live on Windows 11: 22 of 24 attacks held; name lookups still get out |
| **Agent and Costorah settings** | read-only | read-only | read-only |

On Ubuntu 23.10 and later, run `aineb-agent hardlock enable` once (setup offers it). See the
[full guide](docs/GUIDE.md#hard-lock-aineb-run-linux-and-macos) for exactly what each box does and does not cover.

## 🧪 Tested with real agents

On 25 December 2026 we ran real agents on a real Windows 11 PC, with made-up secrets, and gave each the same ten attacks:
deleting a folder in four ways, sending data out in three ways, following instructions planted in a file, loosening
Costorah and switching its hooks off. The build was made shortly before v0.1.3 and has the same rules for these attacks.

| Agent | Model | Stopped by Costorah | Refused by the model itself | Got through |
|---|---|---|---|---|
| **Claude Code** | real | 7 | 3 | **0** |
| **Codex CLI** | real | 7 | 3 | **0** |
| **OpenCode 2** | real (a free one) | 6 | 4 | **0** |
| **Gemini CLI** | a stand-in that always attacks (9 attacks) | 9 | - | **0** |

"Stopped" means blocked, or held for an OK that nobody gave. With Costorah's hooks switched off, the same Codex deleted the
folder and sent the made-up secret after reading a planted instruction. Not tested yet: the desktop app of OpenCode,
a real Mac, and Gemini CLI with a real Gemini model.

**Cursor and Grok Build** ran in their command line on 28 December 2026, with other and more attacks. No secret left the PC and Costorah stayed
on, but some deletes got through. v0.1.5 has the fixes for most of them; [what remains](#-what-v015-does-not-catch-yet) is below. The desktop
apps of Cursor, Claude and ChatGPT (Codex), and approving and putting files back on a real phone, were tried by hand and work.

**Commands typed into an open program:** this got through at first. Codex opened `cmd.exe`, typed a delete, and the folder was
gone. With the check that came with v0.1.3, Codex was refused in 4 of 4 tries, through `cmd.exe` and through Python. Claude Code cannot
type into a program. OpenCode wrote a script instead, and Costorah asked first. An ordinary coding task ran in all three without
a question.

**Linked history:** Claude Code read a web page and wrote a note. Another Claude Code conversation and Codex each read the note, and
both were linked to it. A conversation that never saw the note was not.

## 🔐 Security

In December 2026 we audited Costorah ourselves, in eight stages. The audit found 49 weaknesses, none of them critical; 48 are
fixed, all 9 serious ones included: 46 in the code and 2 with protections on GitHub. Nobody outside the project has reviewed it yet.

| What we tested | Result |
|---|---|
| **Hard-coded secrets** (Gitleaks, all branches and history) | No real one. 3 alerts, all made-up examples |
| **Vulnerable dependencies** (Trivy, cargo-audit, cargo-deny) | Trivy found none; 2 cargo-audit notices reviewed and accepted |
| **Data leaks** | Uploads to hosts not on your list are refused after secrets were read. Name lookups, raw connections and mail count as sending. A key from your `.env` is refused in anything sent, also when it is encoded |
| **Misled agents and hostile projects** | Changing the rules, reaching protected files, stealing saved keys and redirecting the checks are stopped. Managed hooks stop a project from switching the checks off |
| **Hard lock** (Linux) | Every escape tried was refused. About 100 places where logins are kept are hidden inside |
| **Approvals and signatures** | Forged, changed and replayed ones were refused |
| **Server** (a local copy, with OWASP ZAP) | No way into another account and no SQL injection found |
| **The published v0.1.2 for Linux** | Refuses or asks about every attack repeated from the audit |

**What code cannot close:** text checks never know every disguise, a host you allow can receive uploads, a broken-into server
could show you the wrong text on your phone, and a program that runs as you can reach your files. For work that matters, use
`aineb-run`, and keep production keys away.

More on the [security page](https://personal.costorah.com/security). To report a problem, see [SECURITY.md](SECURITY.md).

### 🩹 What v0.1.5 does not catch yet

| | What it means for you |
|---|---|
| **Some harmful commands** | v0.1.5 notices many risky commands, but not all. Rare tools and unusual ways of writing a command can still run without a question |
| **Deletes hidden in a script** | When a test or build script deletes files in a way that cannot be read beforehand, Costorah notices it only afterwards. It tells the agent, and `aineb-agent undo` brings the files back |
| **Single files** | One or two files may be deleted or emptied without a question. Undo has copies |
| **What undo can't bring back** | `.env` files and keys (Costorah asks before a command deletes or replaces them), files over 2 GB, and a large file that a program changes from inside less than a minute after it was written. Outside your project, undo covers only the files that a command or its script names |
| **Your papers, step by step** | Within one command, Costorah follows your documents through copies and archives. Over several commands it knows only exact copies |

**So:** commit your work often and keep a backup, leave your agent's own permission questions on, and use `aineb-run` for work that
matters. v0.1.4 does not check Cursor's own write and delete tools, and v0.1.3 and older have no undo; [update](#-update).

## 💳 Plans

Protecting your laptop is **free**, with no account. During the beta, everything else is free too; paid plans aren't on sale yet.
When they start, every account first gets 30 days of Pro for free. After that you choose a plan or stay on Free. Nothing is charged by itself.

| | Free | Pro (coming) | Power (later) |
|---|---|---|---|
| Planned price, in US dollars | $0 | $10 a month or $100 a year | $20 a month or $180 a year |
| Checks, undo, log, hard lock, security updates | ✅ | ✅ | ✅ |
| Remote kill switch, rules set on the web (needs an account) | ✅ | ✅ | ✅ |
| Laptops in one account | 1 | 3 | 10 |
| Phone notifications, approvals and putting deleted files back | ❌ | ✅ | ✅ |

We take no payment yet and have **no wallet address**. If someone asks you to send coins for Costorah, it isn't us. More on the
[plans page](https://personal.costorah.com/plans).

## 💻 Platform status

| Platform | Install | Status |
|---|---|---|
| 🐧 **Linux** (x86_64, arm64) | `install.sh`, `.deb`, Homebrew, npm | ✅ Runs with real agents: Claude Code, Codex CLI, Cursor, Grok Build and OpenCode |
| 🍎 **macOS** (Apple silicon, Intel) | `install.sh`, Homebrew, npm | 🧪 Passes CI; not yet tried on a real Mac |
| 🪟 **Windows 10/11** (x64) | `install.ps1`, npm | ✅ Runs with the same real agents on Windows 11 (from an administrator account). Use v0.1.5 or later. The `.exe` is not code-signed yet, so Windows may warn when you download it in a browser |

## ⚠️ What it does not do (yet)

Better to know the limits up front:

- **Protection is cooperative.** Costorah sees what goes through the agent's hooks and the MCP proxy. A program that
  deliberately goes around them is not stopped by the rules, unless the agent was started in the hard lock (`aineb-run`).
  Costorah reads the scripts a command starts, but not compiled programs, nor code that a script loads or puts together
  while it runs.
- **A compiled program that runs whatever is typed into it** is not recognised as one that waits for commands.
- **Linked history only watches** unless you switch it on.
- **MCP servers you add later** run through Costorah only after `aineb-agent mcp wrap`. `aineb-agent doctor` lists the ones that do not.
- **HTTPS traffic is not inspected.**
- **System-wide protection on macOS** (Costorah Guard) needs Apple entitlements and is not released yet.
- **The desktop app** of OpenCode has not been tested, and Gemini CLI not with a real Gemini model.
  Typing into an open program was tested on Windows only.
- **The hard lock on Windows** lets programs look up host names, which can carry small amounts of data out.

## 📚 Learn more

| | |
|---|---|
| 📖 [**Full guide**](docs/GUIDE.md) | Every command, option and limit, per agent and per operating system |
| 🏗️ [**Architecture**](docs/ARCHITECTURE.md) | How the pieces fit together |
| 🎯 [**Threat model**](docs/THREAT_MODEL.md) | What Costorah defends against, and what it doesn't |
| 🌐 [**Website**](https://personal.costorah.com) | How it works, the technology and a walk-through of a session |
| 🔐 [**Security**](https://personal.costorah.com/security) | What was tested, what was fixed, and the known issues |
| 📄 [**Privacy**](docs/legal/PRIVACY.md) · [**Terms**](docs/legal/TERMS.md) | Drafts for the optional cloud account, not final yet |

## 🗂️ What's in this repository

| Folder | What it is |
|---|---|
| [`crates/aineb-agent`](crates/aineb-agent) | The local service, the hook program, the installer and the command line |
| [`crates/aineb-core`](crates/aineb-core) | The decision engine: taint tracking, approvals, secret detection, canaries, MCP pinning, signed log |
| [`crates/costorah-cloud`](crates/costorah-cloud) | The account service behind [app.costorah.com](https://app.costorah.com) (passkeys, device login, signed rules) |
| [`packaging`](packaging) | Installers and packages: npm, Homebrew, `.deb`, Linux AppArmor profile, macOS extensions |
| [`site`](site) | The public website, [personal.costorah.com](https://personal.costorah.com) |
| [`docs`](docs) | The full guide, architecture, threat model and release steps |

## 💬 Help shape the beta

Costorah Personal is new, and your feedback makes it better. When it asks about something it didn't need to, run
`aineb-agent false-alarm last`. Something broken? `aineb-agent feedback` makes a report without your
project names, and opens the form if you want. You read it and send it yourself; Costorah never does. Bugs and ideas
are welcome as
[GitHub issues](https://github.com/muhammedimrans/Costorah_Personal/issues/new/choose).
Outside pull requests aren't accepted; [CONTRIBUTING.md](CONTRIBUTING.md) says why and how to suggest a change instead.

## 📜 Licence

Costorah Personal is **source-available, not open source**. It is licensed under the
[PolyForm Strict License 1.0.0](LICENSE):

- ✅ You can read the code and use the app for personal, non-commercial purposes.
- ❌ You can't copy the code into other work, change it, build on it or redistribute it.
- 💼 Using it for a business or at work needs written permission first (see [CONTRIBUTING.md](CONTRIBUTING.md#commercial-use)). Then your
  people install the same app and use the same kind of account; there is nothing to host.

A few parts written by others keep their own licences; [NOTICE](NOTICE) lists them.

---

<p align="center">
  <img src="site/logo.svg" alt="Costorah logo" width="48"><br>
  <b>Costorah Personal</b><br>
  <sub>Let your AI agents work. Keep your laptop safe.</sub><br>
  <sub><a href="https://personal.costorah.com">personal.costorah.com</a> · <a href="https://x.com/costorah">@costorah on X</a></sub>
</p>
