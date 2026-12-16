# Costorah Personal: v1 plan

Audience: individual developers and power users who run AI agents on their own laptop (Claude Code, Cursor, local
agents and automations that hold API keys and can spend money). macOS and Linux first, Windows later.
Not for non-technical users yet: browser and mobile chat apps give a laptop agent nothing to see.

Principles:

- **Local-first.** Prompts, files, tool output and the audit log stay on the laptop. The cloud (step 6) holds only the
  account, device public keys, approval requests (an action summary and its hash) and kill-switch signals.
- **Say plainly where protection is cooperative.** Hooks and the MCP proxy see what goes through them. A process that
  goes around them is not stopped, except on Linux with the hard lock (step 7). macOS hard confinement needs an Apple
  Network Extension or Endpoint Security entitlement and is out of scope for v1.
- **Beat "it's already built in".** Claude Code and Cursor already prompt. Costorah adds one policy across all agents,
  phone approvals, a kill switch, secret-leak blocking and a tamper-evident record. When Costorah has no objection,
  the agent's own prompts stay in charge (we do not answer "allow" unless the person turns on `auto_allow`).
- **Corporate parts are parked, not deleted.** Entra/Okta, SPIFFE, grants, Projects/RBAC, Raft/FROST and the console
  stay in the corporate repo for the company phase.

## What was copied from the corporate repo

From `muhammedimrans/Costorah_AINEB`, `aineb/src` at commit `18e79fe`, into `crates/aineb-core`:

| File | What it is | Changed? |
|---|---|---|
| `taint.rs` | session modes, effects, the lethal-trifecta rule, Ed25519 approvals | no |
| `engine.rs` | canary scan, taint decision, step-up approval, audit | audit detail now carries a readable summary next to the hash (`PERSONAL:`) |
| `audit.rs` | hash-chained log with signed checkpoints | keeps the plain detail next to each record (`PERSONAL:`) |
| `canary.rs` | canary tokens | no |
| `dlp.rs` | secret / personal-data and prompt-injection scanners | no |
| `mcp.rs` | MCP tool pinning, poisoned-tool hiding, per-argument rules | strict JSON parser moved to `strictjson.rs` |
| `clf.rs` | small trained injection classifier | no (not wired in yet) |
| `httpx.rs` | strict HTTP/1.1 parser | no |
| `strictjson.rs` | duplicate-key-refusing JSON parser, cut out of `jose.rs` | JWT code left out |

Left out: everything identity, cluster, gateway-server, console, projects, deploy and attack-lab related.

## Build order

| # | Piece | Status | Size |
|---|---|---|---|
| 1 | **aineb-agent service**: local engine, device key, signed audit log, kill switch, loopback API with a local token | **done (first cut)** | M |
| 2 | **Claude Code hooks**: PreToolUse decides, PostToolUse records taint; installer merges `~/.claude/settings.json`; launchd / systemd user service | **done (first cut)** | S |
| 3 | Hardening of 1–2: test against a live Claude Code; confirm the PostToolUse output field name; persist session taint across restarts; per-user policy file (`policy.json`) for custom rules; canaries in sensitive file reads via `updatedToolOutput` | next | S |
| 4 | **MCP proxy**: `aineb-agent mcp wrap` rewrites MCP client configs (reuse `discover.rs` config scan) so each stdio/HTTP server runs behind `aineb-core::mcp` pinning and per-tool rules | | S |
| 5 | **Local dashboard** on localhost: "what did my agents do", allow/block buttons, kill switch (reuse console components) | | M |
| 6 | **Cloud account**: e-mail + passkey sign-up, device enrolment (device key), phone approvals as a passkey web app (approver key in the passkey, signs `ApprovalBody`), remote kill switch. No content stored | | L |
| 7 | **Linux hard lock**: bring `aineb-run` (netns + Landlock + seccomp) over as an optional mode | | S |
| 8 | **Cursor hooks** and other agents | | S–M |
| 9 | **Installers**: Homebrew tap, signed + notarised .pkg, .deb and an install script; auto-update | | M |
| 10 | Windows (signed WFP driver for hard mode later) | after beta | 4–6 wks |

Rough total for a macOS + Linux public beta: 8–12 weeks of focused work (estimate, not a promise).

## How the hook decides (step 1–2 as built)

1. Kill switch on: deny.
2. Policy rules over the tool call (`crates/aineb-agent/src/policy.rs`):
   - deny: wiping home or system folders, formatting disks, sending a credential file or a live key off the machine,
     changing Costorah's own files or Claude Code's settings, stopping Costorah;
   - ask: `rm -r/-f`, force push, `git reset --hard`, dropping tables, `terraform destroy`, `curl | sh`, `sudo`,
     publishing packages, payment APIs, reading SSH/cloud credentials, money-moving MCP tools;
   - everything else: no objection.
3. The corporate taint engine: once a session has read untrusted content (web pages, MCP output, anything with
   planted instructions), irreversible and money actions need an OK; once it has also seen secrets, anything
   outbound needs an OK. Taint never goes down within a session.
4. "Ask" is answered in the agent's own permission prompt for now; phone approvals come with step 6.
5. Every decision and every completed call is written to the audit chain; `aineb-agent audit verify` checks it.

## Open questions for Khan

- Name of the new repo, and whether it is public or private.
- Product name for the personal edition (kept "Costorah" and the `aineb-*` binary names for now).
- Licence for the personal edition (the corporate repo has no licence file).
- Should "ask" ever become "deny" when nobody answers (for unattended runs)? Today it waits on the agent's prompt.
