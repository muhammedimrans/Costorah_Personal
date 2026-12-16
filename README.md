# Costorah

A local guard for the AI agents on your own laptop. It checks every tool call your agent makes before it runs,
blocks the destructive and the leaky ones, asks you about the risky ones, and keeps a tamper-evident record of what
happened. Everything stays on your computer.

Status: early. First supported agent: Claude Code. macOS and Linux.

## Quick start

```sh
cargo build --release
./target/release/aineb-agent install claude-code   # adds hooks to ~/.claude/settings.json (backup kept)
./target/release/aineb-agent service install       # start with your login (launchd / systemd --user)
# or run it in a terminal:
./target/release/aineb-agent serve
```

Then use Claude Code as usual.

```sh
aineb-agent log 20          # what did my agents do?
aineb-agent kill            # stop every agent tool call now
aineb-agent kill --off
aineb-agent audit verify    # check the record has not been altered
aineb-agent uninstall claude-code
```

## Your own rules

Put a `rules.json` in the state folder to add rules. `deny` and `ask` add restrictions; `allow` only lifts a built-in
"ask" (never a built-in block, and never the prompt-injection rules):

```json
{ "rules": [
  { "tool": "Bash", "match": "^npm publish\\b", "action": "allow", "reason": "I publish my own packages" },
  { "tool": "*", "match": "prod-db\\.example\\.com", "action": "deny", "reason": "never touch production" }
] }
```

## Cursor and MCP servers

```sh
aineb-agent install cursor      # adds hooks to ~/.cursor/hooks.json (backup kept)
aineb-agent mcp wrap            # route MCP servers in Claude Code, Cursor and Claude Desktop through Costorah
aineb-agent mcp pins            # tools seen and pinned per server
aineb-agent mcp approve SERVER TOOL   # accept a tool whose description changed
aineb-agent dashboard           # open the local dashboard
```

## Spending limits

Put a `limits.json` in the state folder:

```json
{ "limits": [ { "tool": "mcp__stripe__*", "per_call": 50, "per_day": 200, "currency": "USD" } ] }
```

Payments within the limits go through; above them, or when the amount can't be read, Costorah asks you.

## What it does

| Worry | What Costorah does |
|---|---|
| The agent runs something destructive (`rm -rf ~`, force push, dropping a database) | blocks the worst outright, asks you about the rest |
| It leaks secrets (`.env`, SSH keys, API keys) to a web site | blocks known key formats and credential files leaving the machine |
| A web page or tool output hijacks it (prompt injection) | marks the session as tainted; from then on risky actions need your OK |
| It spends money | payment APIs and money-moving MCP tools need your OK |
| "What did it do while I was away?" | a signed, hash-chained log in plain language |
| "Stop it now" | the kill switch |

When Costorah has no objection, Claude Code's own permission prompts stay in charge.

## What it does not do (yet)

Protection is **cooperative**: Costorah sees what goes through the agent's hooks. A program that deliberately goes
around them (for example a script the agent wrote earlier and then runs under an innocent name) is not stopped by the
text rules. A Linux "hard lock" (network namespace, Landlock, seccomp) is planned; hard confinement on macOS needs
Apple entitlements and is not part of v1. HTTPS traffic is not inspected.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the architecture and [docs/PLAN.md](docs/PLAN.md) for the build plan.

## Layout

- `crates/aineb-core`: the decision engine (taint, approvals, DLP, canaries, MCP pinning, signed audit), copied from
  the corporate Costorah AINEB code. Changes are marked `PERSONAL:`.
- `crates/aineb-agent`: the local service, the hook program, the installer and the CLI.
