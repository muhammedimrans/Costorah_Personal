<p align="center">
  <a href="https://costorah.com"><img src="docs/readme/banner.svg" alt="Costorah: a local guard for the AI agents on your laptop. Let your AI agents work. Keep your laptop safe." width="100%"></a>
</p>

<p align="center">
  <a href="https://github.com/muhammedimrans/Costorah_Personal/releases/latest"><img src="https://img.shields.io/github/v/release/muhammedimrans/Costorah_Personal?style=flat&label=release&labelColor=141414&color=cff26a" alt="Latest release"></a>
  <a href="https://www.npmjs.com/package/costorah"><img src="https://img.shields.io/npm/v/costorah?style=flat&label=npm&labelColor=141414&color=cff26a" alt="npm package"></a>
  <a href="https://github.com/muhammedimrans/Costorah_Personal/actions/workflows/ci.yml"><img src="https://github.com/muhammedimrans/Costorah_Personal/actions/workflows/ci.yml/badge.svg?branch=main" alt="Checks on Linux, macOS and Windows"></a>
  <img src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-f2f1ee?style=flat&labelColor=141414" alt="Linux, macOS and Windows">
</p>

<p align="center">
  <a href="#install"><b>Install</b></a> &nbsp;|&nbsp;
  <a href="#how-it-works"><b>How it works</b></a> &nbsp;|&nbsp;
  <a href="#plans"><b>Plans</b></a> &nbsp;|&nbsp;
  <a href="#security-and-limits"><b>Security and limits</b></a> &nbsp;|&nbsp;
  <a href="docs/GUIDE.md"><b>Guide</b></a> &nbsp;|&nbsp;
  <a href="https://costorah.com"><b>Website</b></a>
</p>

AI coding agents such as Claude Code, Cursor and Codex run commands, change files and open web pages on your computer. Nearly all of
that is harmless. One wrong step can delete your work, leak a key, or follow instructions hidden in a web page.

**Costorah checks every step before it runs.** Harmless steps go through, risky ones wait for your OK, and dangerous ones are
blocked. The decision is made on your own laptop.

<p align="center">
  <a href="https://costorah.com/#video"><img src="site/img/film.webp" alt="A picture from the film: the dashboard shows a waiting step, why Costorah asks, and the buttons Approve once and Deny" width="100%"></a>
  <br>
  <a href="https://costorah.com/#video"><b>Watch the film</b></a> <sub>(1 minute, with sound and captions). The real app, with a made-up project.</sub>
</p>

> [!TIP]
> **Free on one laptop, approvals on your phone included.** You only pay for more laptops, and not before the paid plan starts. The checks on
> your laptop are always free and need no account. [See the plans](#plans).

## Install

One command. Nothing to compile, no administrator rights. The installer checks the signature of the download and starts a guided setup.

**Linux or macOS**

```sh
curl -fsSL https://costorah.com/install.sh | sh
```

**Windows 10 or 11, in PowerShell**

```powershell
irm https://costorah.com/install.ps1 | iex
```

**Homebrew**

```sh
brew install muhammedimrans/costorah/costorah
aineb-agent setup
```

**Node.js 18 or later**

```sh
npx costorah
```

Setup finds your agents, connects them, starts the background service and offers to add your phone. Press Enter at each step for the safe
default. Then see it at work with `aineb-agent dashboard`.

## How it works

<p align="center">
  <img src="docs/readme/how-it-works.svg" alt="Diagram: your AI agent wants to run a tool; Costorah checks the kill switch, the built-in rules and your own rules, and what the session has read; then it allows, asks you, or blocks, and records the answer." width="100%">
</p>

| Answer | What happens | Example |
|---|---|---|
| **Allow** | The step runs. You are not disturbed | `npm test` |
| **Ask** | The step waits for your OK, on the dashboard, on your phone or in the agent's own window | `git push --force` |
| **Block** | The step never runs, and the agent is told why | `rm -rf ~` |

Costorah looks at the command as you see it and as the shell reads it, at the scripts it starts, at your own rules, and at what the
conversation has read before. After a web page or a secret, it gets stricter. Every answer goes into a signed log.

Ask how it would answer any command. Nothing is run:

```sh
aineb-agent check 'git push --force origin main'
```

## What you get

| | |
|---|---|
| **Protection from destructive steps** | Deletes, force pushes, dropped databases and disk commands are blocked or need your OK |
| **Protection of secrets and private files** | Keys and logins are not sent out. Files from your home folder, other drives and USB sticks need your OK before they leave |
| **Undo** | Files that an agent deleted or changed come back with one click, or with `aineb-agent undo` |
| **Alerts and approvals** | An alert on your computer and on your phone when an agent waits. On the phone you approve with a passkey |
| **Kill switch** | Stops every agent at once, from the dashboard, the terminal or your phone |
| **Defence against planted instructions** | Once an agent has read outside content, risky steps need your OK |
| **Skills** | Costorah reads a skill before your agent uses it, and asks when it finds a known trick. It does not find every bad one |
| **New packages** | npm, pnpm, Yarn and Bun can leave out versions younger than 3 days. You switch it on |
| **MCP servers** | Their calls are checked too, and a tool that changed after you trusted it is held back |
| **Spending** | Payments need your OK, and you can set limits |
| **Your own rules** | Allow, ask or block what you choose. A built-in block always stays |
| **Hard lock** | `aineb-run claude` starts an agent inside a box made by the operating system |

It is small: 20 to 30 MB of memory while it waits, up to about 80 MB for a while with four agents at work, and about 0.05 seconds for
each check (v0.1.10 on a Windows 11 PC with 4 cores).

### Works with

| Agent | Costorah's questions appear |
|---|---|
| **Claude Code** | in its own window, on the dashboard and on your phone |
| **Grok Build**, in the terminal | in its own window (not in always-approve mode), on the dashboard and on your phone |
| **Cursor**, command line and desktop app | on the dashboard and on your phone |
| **Codex CLI** (trust the hooks once with `/hooks`) | on the dashboard and on your phone |
| **Gemini CLI** 0.26 or later | on the dashboard and on your phone |
| **OpenCode** 1 and 2 | on the dashboard and on your phone |
| **MCP servers**, also those of Claude Desktop | through the agent that uses them |

Other agents, such as Aider and Goose, can run in the hard lock on Linux and macOS. The
[guide](docs/GUIDE.md#cursor-codex-cli-gemini-cli-opencode-and-mcp-servers) has the details for each agent.

### On your phone

<p align="center">
  <img src="docs/readme/phone-approval.svg" alt="Illustration: the agent asks, your phone gets a notification with a one-line summary, you approve with your passkey, and your laptop checks the signature before the step runs." width="100%">
</p>

The phone is optional and needs an account at [app.costorah.com](https://app.costorah.com). For now, a new account needs an invite code.
Your laptop encrypts what an agent wants and the names of deleted files, so our server can't read them, and it checks the signature of
your passkey itself.

## Plans

**Costorah is free on one laptop, approvals on your phone included. You only pay for more laptops.**

| | Free | Pro |
|---|---|---|
| Price, in US dollars | **$0** | $10 a month or $100 a year for up to 3 laptops,<br>$15 a month or $150 a year for up to 10 |
| All checks, undo, dashboard, log, hard lock, security updates | Yes | Yes |
| Remote kill switch and rules on the web, with an account | Yes | Yes |
| Phone alerts, approvals and putting files back from the phone | Yes, for now | Yes |
| Laptops in one account | 1 | 3 or 10 |

- **Pro is not on sale yet.** Until it is, more laptops are free too. When it starts, every account first has 30 days of Pro; then it goes on with
  Free, unless you choose Pro. Nothing is charged by itself.
- **Without an account**, all protection on your laptop is free, with no end date.

We take no payment yet and have no wallet address. If someone asks you to send coins for Costorah, it isn't us. More on the
[plans page](https://costorah.com/plans).

## Everyday commands

```sh
aineb-agent dashboard             # questions, activity, undo, rules, settings
aineb-agent log 20                # what did my agents do?
aineb-agent undo                  # what did they delete or change? "undo 12" brings it back
aineb-agent kill                  # stop every agent now; "kill --off" lets them run again
aineb-agent rules add deny '*' --contains prod-db.example.com --reason 'never touch production'
aineb-agent audit verify          # has anyone changed the log?
aineb-agent doctor                # is everything set up right?
```

The [guide](docs/GUIDE.md) explains every command and option.

## Update

> [!IMPORTANT]
> **The current version is v0.1.10, a security update.** Please update from any older version. It asks before an agent adds a program to
> Claude Code that no check can see, and reads skills before your agents use them. Everything is in the
> [release notes](docs/releases/v0.1.10.md).

```sh
aineb-agent update                 # with Homebrew: brew upgrade costorah
aineb-agent service install        # restarts the service, or the old version keeps deciding
aineb-agent setup                  # connects your agents with this version's checks
aineb-agent doctor                 # confirms that everything is right
```

Then restart your agents. Your rules, log and settings are kept.

- **From v0.1.4 or older,** run the [install command](#install) once more. Those versions can't update themselves, because we replaced the
  release key.
- **With Claude Code,** run `aineb-agent managed-hooks enable` once, so that no project can switch the checks off. On Windows, use a
  PowerShell opened as administrator.
- **With Codex CLI,** type `/hooks` in it, trust Costorah's two hooks and check that both are on. Until then, Codex runs without Costorah.

## Your data

<p align="center">
  <img src="docs/readme/your-data.svg" alt="Stays on your laptop: prompts, files and code, tool input and output, the full log, the device key and the decision itself. The cloud keeps, only with an account: e-mail and passkey public keys, laptop names and public keys, approval summaries encrypted by your laptop, with a hash, for 30 days, kill switch and web rules, and push addresses or plan ids if used." width="100%">
</p>

Costorah never uploads your code, prompts or files. The service listens only on your own computer (127.0.0.1), and all checks work without
an account and without the internet.

## Security and limits

**Costorah lowers the risk. It does not remove it.** Commit your work often, keep a backup, leave your agent's own permission questions on,
and keep production keys away from agents. What v0.1.10 does not do:

- **It does not know every harmful command.** Rare tools and unusual ways of writing a command can still run without a question.
- **It can't read every script beforehand.** When a script deletes files in a way that can't be foreseen, Costorah notices it afterwards,
  tells the agent and can bring the files back. One or two single files may be deleted without a question.
- **Undo has limits.** It does not copy `.env` files, keys and files over 2 GB. When a program deletes thousands of files within the first
  seconds, some can be missing. Outside your project, it covers only files that a command or its script names.
- **It sees what goes through the agent's hooks and the MCP proxy.** A program that goes around them is stopped only in the hard lock.
- **It can't check what a mod does inside Claude Code.** It asks before one is added, and can have Claude Code load none.
- **It does not look inside HTTPS traffic**, and it can't check compiled programs.
- **Nobody outside the project has reviewed it yet.** We audited it ourselves in December 2026.

What we tested, what we fixed and every known issue are on the [security page](https://costorah.com/security). To report a problem,
see [SECURITY.md](SECURITY.md).

### Platforms

| Platform | Install with | State |
|---|---|---|
| **Linux** (x86_64, arm64) | `install.sh`, Homebrew, npm, `.deb` | In use with real agents |
| **Windows 10 and 11** (x64) | `install.ps1`, npm | In use with real agents on Windows 11. The program is not code-signed yet, so Windows may warn when you download it in a browser |
| **macOS** (Apple silicon, Intel) | `install.sh`, Homebrew, npm | Passes every automatic check. Not yet tried on a real Mac |

This is an early release. Not tested yet: OpenCode's desktop app, and Gemini CLI with a real Gemini model.

## Learn more

| | |
|---|---|
| [**Guide**](docs/GUIDE.md) | Every command, option and limit, for each agent and system |
| [**Architecture**](docs/ARCHITECTURE.md) | How the parts fit together |
| [**Threat model**](docs/THREAT_MODEL.md) | What Costorah defends against, and what it does not |
| [**Follow a session**](https://costorah.com/follow-a-session) | A made-up session, step by step |
| [**Privacy**](docs/legal/PRIVACY.md) and [**terms**](docs/legal/TERMS.md) | Drafts for the optional account, not final yet |

Costorah is written in Rust. The laptop program is in [`crates/aineb-agent`](crates/aineb-agent), the decision engine in
[`crates/aineb-core`](crates/aineb-core), the account server in [`crates/costorah-cloud`](crates/costorah-cloud) and the website in
[`site`](site). To build the laptop program yourself: `cargo build --release`, then `./target/release/aineb-agent setup`.

## Feedback

- **A question you didn't need?** Run `aineb-agent false-alarm last`.
- **Something broken?** `aineb-agent feedback` makes a report without your project names. You read it and send it yourself.
- **An idea or a bug?** Open an [issue](https://github.com/muhammedimrans/Costorah_Personal/issues/new/choose).

We don't take pull requests from outside. [CONTRIBUTING.md](CONTRIBUTING.md) says why, and how to suggest a change.

## Licence

Costorah is **source-available, not open source**, under the [PolyForm Strict License 1.0.0](LICENSE). You may read the code and use
the app for personal, non-commercial purposes. You may not copy, change or redistribute the code. Use at work or for a business needs our
[written permission](CONTRIBUTING.md#commercial-use) first. Parts written by others keep their own licences, listed in [NOTICE](NOTICE).

<p align="center">
  <br>
  <img src="site/logo.svg" alt="Costorah logo" width="44"><br>
  <b>Let your AI agents work. Keep your laptop safe.</b><br>
  <sub><a href="https://costorah.com">costorah.com</a> &nbsp;|&nbsp; <a href="https://x.com/costorah">@costorah on X</a></sub>
</p>
