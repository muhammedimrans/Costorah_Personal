# Costorah: v1 plan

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

## Build phases

Six phases, each closed by a gate that must pass before the next starts. Weeks are estimates for one focused
engineer working with Claude. Each phase lands as pull requests with its tests.

| Phase | Weeks | What gets built | Gate |
|---|---|---|---|
| 1. Harden the laptop agent | 1–2 | Live Claude Code tests on macOS + Linux, policy corpus, attack suite, taint kept across restarts, user rules file, Keychain / Secret Service for keys | Attack suite passes; under 1 in 200 everyday commands asked about |
| 2. Cover more agents | 3–5 | MCP proxy, Cursor hooks, local dashboard, spending limits on the device (per payment, per day, per agent) | Claude Code, Cursor and MCP servers protected end to end |
| 3. Cloud accounts | 6–8 | E-mail + passkey sign-up, web app, `aineb-agent login` device enrolment, signed policy sync, usage metering | Sign-up to protected laptop in 5 minutes |
| 4. Phone control | 9–10 | Passkey-signed approvals on the phone, push notifications, remote kill switch | Approval round trip < 10 s; kill reaches every device < 5 s |
| 5. Billing and distribution | 11–13 | Stripe plans and limits; Homebrew, signed .pkg, .deb, install script; auto-update; website, privacy policy, terms | Threat model done, external penetration test passed |
| 6. Beta and launch | 14–16 | Private beta (20–50 developers, 4 weeks), fix false alarms and installs, open sign-up with Free and Pro | Public launch on macOS and Linux |

After launch: Windows (4–6 weeks), Linux hard lock (`aineb-run`), macOS entitlement, Team plan (the bridge back to the
corporate product).

### Phase 1 progress

- [x] aineb-agent service, Claude Code hooks, installer, kill switch, audit log (first cut)
- [x] Session taint kept across restarts (`sessions.json`)
- [x] User rules file (`rules.json`: allow, ask, deny by tool and pattern)
- [x] Policy corpus test (everyday commands must not be asked about; dangerous ones must be)
- [x] Attack suite (`attack_tests.rs`): injections (hidden, encoded, in local files), trifecta, exfiltration, guardrail tampering, obfuscated destruction, audit tampering; known gaps kept as ignored tests
- [x] Device key in the macOS Keychain / Linux Secret Service, file fallback
- [x] PostToolUse field confirmed (`tool_response`); injection warning added to what the agent sees (`additionalContext`)
- [ ] Live Claude Code run on macOS and Linux: `scripts/live-test.sh` is ready; it needs a machine where `claude` is signed in

### Phase 2 progress

- [x] MCP proxy (`aineb-agent mcp run`, `mcp wrap|unwrap`): tool pinning on first use, poisoned and changed tools hidden and refused, arguments checked by the same policy, injection warning added to results; covers Claude Code, Cursor and Claude Desktop MCP configs
- [x] Cursor hooks (`install cursor`): shell, MCP and file-read checks, results scanned
- [x] Local dashboard (`aineb-agent dashboard`): status, recent activity with one-click rules, kill switch
- [x] Spending limits (`limits.json`: per call and per day, per tool)
- [x] End-to-end test of the real binary with a fake MCP server (`tests/mcp_proxy.rs`)
- [ ] Cursor hook output for "no objection" is a guess (`allow`); confirm on a real Cursor install

### Phase 3 progress

- [x] `costorah-cloud`: one binary with SQLite, no hosting-provider service needed (runs on any VPS or container)
- [x] Sign-up with an e-mailed 6-digit code, then a passkey; sign-in with a passkey; several passkeys per account
- [x] Web app (served by the same binary): devices (rename, pause, remove), rules and spending limits set on the web, usage
- [x] `aineb-agent login`: device code flow (RFC 8628) bound to the laptop's Ed25519 key; the approval page shows the key fingerprint
- [x] Signed policy sync: the cloud signs the rules, the laptop pins the cloud key at login, refuses older versions and other accounts; web rules add to local rules and can never lift a built-in block
- [x] Usage metering (devices, active devices, policy version); heartbeat from each laptop
- [x] Account recovery when every passkey is lost: recovery codes (shown once at sign-up, hashed in the cloud) plus an
  e-mail code make a new passkey; laptops still need to confirm that passkey before it can approve
- [ ] Gate "sign-up to protected laptop in 5 minutes": needs a deployed cloud and a timed run by a person

### Phase 4 progress

- [x] Phone approvals: when a call needs a person's OK and the laptop is connected, the laptop sends the cloud a summary
  (tool, target, reasons) and a hash of the action, and waits (60 s by default, `phone_wait_secs`; the local dashboard can answer too). The person answers on
  the `/approve` page. Approving needs a passkey with user verification; the passkey signs this device, this request and
  this action hash, and the laptop checks that signature itself, so a cloud that lies cannot approve anything
- [x] The account's passkey public keys reach the laptop inside the signed policy (`cloud-approvers.json`)
- [x] The laptop trusts only the passkeys it pinned at login, ones the person confirms on the laptop, and ones a trusted
  passkey vouched for (`approvers-trusted.json`, `aineb-agent approvers`); a breached cloud cannot add an approver
- [x] No answer in time: the request is withdrawn and the agent's own prompt asks, as before. `phone_approvals: false`
  turns this off
- [x] Web Push without a payload (VAPID, key derived from the cloud key): the lock screen says only that something waits;
  the page fetches the details after unlock. Push only to browser push services (plus `COSTORAH_PUSH_HOSTS`)
- [x] Installable web app (manifest, service worker, icon); on iPhone, push needs "Add to Home Screen" (iOS 16.4+)
- [x] Remote kill switch: "on" from the phone or web reaches every laptop through a long poll; "off" needs a passkey over
  that exact state, checked on the laptop. Kill numbers only go up
- [x] Tests: approval round trip and kill through a real cloud on a local port (`cloud.rs`, `tests/flow.rs`)
- [ ] Gate "approval < 10 s, kill < 5 s": met in tests on one machine (long poll answers at once); needs a timed run on
  a deployed cloud with a real phone

### Phase 5 progress

- [x] Plans in the cloud (Free: 1 laptop, no phone approvals; Pro: 3 and phone approvals; Power: 10). A cloud without
  Stripe settings puts everyone on an unlimited plan (self-hosted). The remote kill switch is never behind a plan
- [x] Stripe Checkout and billing portal; signed webhook (HMAC-SHA256, 5 minute tolerance, each event once); test keys
  only unless `COSTORAH_STRIPE_LIVE=yes`. Tested against a local stand-in for Stripe, not against Stripe itself
- [x] Signed updates: `aineb-agent update [--check]`, a daily check in the service, optional `auto_update`; manifest
  signed with an Ed25519 release key whose public half is built in; Homebrew and .deb installs are left alone
- [x] Install script (signature and checksum checked), Homebrew formula, .deb and macOS .pkg build scripts, Release
  workflow that makes a draft release (`docs/RELEASING.md`)
- [x] Threat model (`docs/THREAT_MODEL.md`)
- [x] Draft privacy policy and terms (`docs/legal/`), marked as needing a lawyer
- [ ] Release key made and stored as a GitHub secret, Apple Developer ID signing and notarization (Khan)
- [ ] Website (hosting and domain are Khan's choice); legal review; prices
- [ ] Gate: external penetration test (Khan arranges it; the threat model is its input)

### Phase 6 progress

- [x] Invite-only sign-up for the private beta (`COSTORAH_SIGNUP=invite`), invite codes made, listed and stopped with
  `costorah-cloud invite ...`, stored hashed with uses and an expiry; `closed` pauses new sign-ups
- [x] `costorah-cloud stats`: counts for watching the beta (no addresses)
- [x] `aineb-agent doctor`: checks the state folder, key, service, login service, rules, Claude Code and Cursor hooks
  (including hooks that point at a moved binary), MCP wrapping, the cloud and updates, and gives the fix for each
- [x] Local false-alarm tracking: `aineb-agent stats`, `aineb-agent false-alarm`, a "Not needed" button and a
  questions-per-200-calls figure on the dashboard; `aineb-agent report` prints counts for beta feedback (never sent)
- [x] Open sign-up with Free and Pro: `COSTORAH_SIGNUP=open`, and Power is sold only when its Stripe price is set
- [x] Beta and launch checklist (`docs/LAUNCH.md`)
- [ ] Run the beta: testers, feedback form, four weeks, fixes (Khan picks the testers)
- [ ] Gate: public launch on macOS and Linux

## Plans and pricing (placeholders)

| Plan | Price | Devices | Adds |
|---|---|---|---|
| Free | $0 | 1 | All local protection, laptop kill switch, 7 days of dashboard history |
| Pro | $8–12 / month | 3 | Phone approvals, remote kill, spending limits per agent, unlimited history, synced rules |
| Power | $20–30 / month | 10 | Several approvers, budgets per agent, signed log export, priority support |
| Team (later) | per seat | many | Shared policy, SSO, admin view |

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
4. "Ask": if the laptop is connected and a passkey on the account can approve, the phone is asked first (Phase 4);
   otherwise, or when nobody answers in time, the agent's own permission prompt asks.
5. Every decision and every completed call is written to the audit chain; `aineb-agent audit verify` checks it.

## Open questions for Khan

- What "monetizing the autonomous AI agent" means: paid plans with spending limits (this plan), or agents earning money.
- Pricing and currency (USD, INR or both).
- Hosting provider for the cloud.
- Licence for the personal edition: decided on 23 Dec 2026, PolyForm Strict 1.0.0 (`LICENSE`, `CONTRIBUTING.md`).
- Should "ask" ever become "deny" when nobody answers (for unattended runs)? Today it waits on the agent's prompt.
