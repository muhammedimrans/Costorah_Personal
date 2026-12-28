# Costorah: architecture

Costorah is a public, self-service product. A person signs up on the web, installs the `aineb-agent` binary on their
laptop, connects their AI agents (Claude Code first, then Cursor, MCP servers and local automations), and sets rules
for what those agents may do. Every tool call an agent makes is checked on the laptop before it runs. Risky actions go
to the person's phone for approval, a kill switch stops everything, and a signed log shows what happened.

- **Launch audience:** developers and power users running autonomous agents on macOS or Linux. Windows after the beta.
- **Promise:** your agents can act on their own, spending money included, without wiping your files, leaking your
  keys, or being hijacked by a web page.
- **Local-first:** prompts, files, tool output and the full log never leave the laptop.
- **Business model:** a free tier, then paid monthly plans (phone approvals, more devices, spending limits, longer
  history). See [PLAN.md](PLAN.md).

The living version of this document, with drawn diagrams, is the Claude Doc "Costorah: architecture and build plan".
This file is the copy kept with the code.

## Overview

The decision about every tool call is made on the laptop. The cloud relays accounts, approvals and the kill switch, and
never sees prompts, files or tool output.

```mermaid
flowchart LR
  subgraph Laptop["Person's laptop (macOS, Linux)"]
    A["AI agents<br/>Claude Code, Cursor,<br/>MCP servers, own scripts"] --> C["Connectors<br/>Claude Code hooks,<br/>MCP proxy, SDK guard"]
    C --> G["aineb-agent<br/>decision engine, device key,<br/>signed audit log, kill switch"]
    G --> D["Local dashboard<br/>localhost"]
  end
  subgraph Cloud["Costorah Cloud (hosted)"]
    B["Billing<br/>Stripe, Razorpay"] --> API["Cloud API<br/>accounts + passkeys, device enrolment,<br/>policy sync, approval + kill relay, metering"]
  end
  G <-- "up: approval request (summary + hash)<br/>down: policy, signed answers, kill" --> API
  API <--> P["Phone (web app)<br/>push, approve with passkey,<br/>one-tap kill"]
```

The phone signs each approval with the person's passkey, so the cloud can relay an approval but cannot forge one.

## Trust boundaries

| Data | Where it lives | Who can read it |
|---|---|---|
| Prompts, files, tool input and output | Laptop only | The person |
| Audit log (plain text + HMAC, hash chain, signed checkpoints) | Laptop: state directory, mode 0600 | The person |
| Device key (Ed25519) | Laptop: state directory now, Keychain / Secret Service later | aineb-agent |
| Local API token | Laptop: `token`, mode 0600 | The person's own processes |
| Account (e-mail, passkey public keys) | Cloud | Costorah |
| Device public keys, device names | Cloud | Costorah |
| Approval requests: agent, one-line summary, amount, action hash | Cloud, short retention | Costorah, the person |
| Deleted files that can be put back: names, project folder, agent, time | Cloud, 8 days | Costorah, the person |
| Usage counts for plans | Cloud | Costorah |

## Components

### 1. aineb-agent (laptop, Rust) — `crates/aineb-agent`

A background service started at login (launchd on macOS, a systemd user unit on Linux).

- Runs the decision engine locally and answers "may this tool call run?" in milliseconds.
- Holds the device key; writes the signed audit log; keeps the kill-switch state across restarts.
- Local API on `127.0.0.1:7460` only, every request needs the token from the 0600 `token` file.
- Later: pulls signed policy from the cloud and caches it; keeps an outbound connection for approvals and kill
  signals. Without a cloud connection, risky actions fall back to the agent's own prompt and are never allowed
  silently.

### 2. Agent connectors (laptop)

- **Claude Code hooks** (built): PreToolUse decides, PostToolUse records what came back (taint).
- **Cursor hooks** (next): same pattern.
- **MCP proxy**: `aineb-agent mcp wrap` rewrites MCP client configs so every server runs behind `aineb-core::mcp`
  tool pinning and per-tool rules. Covers agents without a hook system. Remote (HTTP/SSE) servers with fixed
  headers go through a stdio-to-HTTP bridge (`mcp run --url`). If the service is down, tool calls are refused
  (fail closed); a call that needs the person's OK passes only to agents whose own hooks ask (`mcp_ask: auto`).
- **SDK guard**: a small Python / TypeScript library for people who write their own agents.

### 3. Local dashboard (laptop)

Served by aineb-agent on localhost: what each agent did in plain language, block and allow buttons, rules, kill switch.
Reads the local log directly; nothing is uploaded to show it.

### 4. Costorah Cloud (hosted API)

- **Accounts:** e-mail + passkey sign-up, no passwords; optional GitHub or Google sign-in.
- **Device enrolment:** `aineb-agent login` opens the browser, the person approves, the cloud stores the device's
  public key. Devices can be renamed, paused, removed.
- **Policy sync:** rules set on the web are signed and pushed to devices.
- **Approval relay:** laptop → cloud → phone push → passkey signature → cloud → laptop.
- **Kill-switch relay:** one tap reaches every device within seconds.
- **Usage metering:** counts devices, agents and approvals per account. Counts only, no content.

### 5. Web app and phone approvals (hosted)

One web app, installable on the phone home screen (PWA), so no app-store app is needed at first. Screens: sign-up,
devices, agents, rules, spending limits, approvals inbox, kill switch, billing.

### 6. Beta and launch tools

The cloud's sign-up can be open, invite-only or closed (`COSTORAH_SIGNUP`); invite codes are stored hashed and made
with `costorah-cloud invite create`. On the laptop, `aineb-agent doctor` checks the install, and `aineb-agent stats` /
`false-alarm` / `report` measure how often Costorah asked from the local log. Nothing of that is uploaded; the report
is printed for the person to share themselves.

### 7. Billing (hosted)

Stripe Checkout and customer portal (built in Phase 5, `crates/costorah-cloud/src/billing.rs`); Razorpay for UPI if
needed. The cloud enforces the plan's laptop count and phone approvals. A lapsed payment downgrades features; it never
switches protection off, and the remote kill switch is never behind a plan.

## How a tool call is decided (built)

1. Kill switch on → deny.
2. Policy rules over the call (`policy.rs`, plus the person's `rules.json`):
   - deny: wiping home or system folders, formatting disks, sending a credential file or a live key off the machine,
     changing Costorah's own files or Claude Code's settings, stopping Costorah;
   - ask: `rm -r/-f`, force push, `git reset --hard`, dropping tables, `terraform destroy`, `curl | sh`, `sudo`,
     publishing packages, payment APIs, reading SSH/cloud credentials, money-moving MCP tools;
   - otherwise no objection.
3. The taint engine (`aineb-core`): after a session has read untrusted content (web pages, MCP output, anything with
   planted instructions), irreversible and money actions need an OK; after it has also seen secrets, anything outbound
   needs an OK. Claude Code is shown the names of keys instead of their values (`keys.rs`, through `updatedToolOutput`), and
   a conversation that saw only names is not marked. Taint never goes down within a session, and survives a service restart. Linked history (`history.rs`)
   follows it into files, other conversations, started agents and an app's other MCP servers. It is kept apart from the
   engine's mark, so the person can clear a file, and by default it only logs what it would have asked.
4. "Ask": the phone is asked first when the laptop is connected and a passkey can approve (Phase 4); otherwise, or with no answer in time, the agent's own permission prompt asks.
5. Every decision and every completed call is written to the audit chain; `aineb-agent audit verify` checks it.

When Costorah has no objection, the hook prints nothing, so the agent's own permission prompts stay in charge (unless
the person turns on `auto_allow`).

## What protection does not cover

Protection through hooks and the MCP proxy is **cooperative**: a process that goes around them is not stopped. On
Linux, `aineb-run` (`hardlock.rs`) is the non-cooperative layer: the command runs in new user, mount, network, PID
and IPC namespaces. Outside, the `aineb-run` process serves two Unix sockets: one forwards to the service, one is an
HTTP CONNECT proxy that checks every destination against `egress.json` (ports 80/443, no loopback, link-local or
metadata addresses) and that the bytes are for that host (`boxwire.rs`: its own `Host` line, one request per connection,
the server name in the TLS greeting). Inside, pid 1 makes the agent settings and the program read-only, mounts a folder
with copies of the few state files the hooks need (`BOX_STATE_FILES`, kept up to date from outside) over the state folder, mounts a private /proc, brings up loopback, listens on the service address and on
127.0.0.1:7470 for the proxy, drops every capability, sets no_new_privs, installs a seccomp filter and starts the
command. Before that, the credential folders get an empty read-only tmpfs each, an ssh-agent socket outside the
runtime folder is blanked, and pid 1 applies Landlock (best effort): read and execute only beneath the top-level
folders other than /home, /root, /mnt and /media, plus this home folder, the project, the program's folder, PATH
folders and certificate files named in the environment; signals and abstract Unix sockets scoped to the box (ABI 6).
Landlock cannot refuse a folder inside an allowed one, so the credential folders rely on the mounts.

On macOS, `aineb-run` (`seatbelt.rs`) starts the command under `/usr/bin/sandbox-exec` with a profile generated per
run: closed by default (base rules from OpenAI Codex, Apache-2.0, `third_party/openai-codex`), reads allowed except
credential folders and Costorah's state folder (but for `BOX_STATE_FILES`), writes only in the project, temporary folders, caches and the agents' own
state folders, with hook settings, MCP lists, `.git/hooks`, `.git/config` and the state folder denied after that (the
last matching rule wins), network only to 127.0.0.1 on the proxy's and the service's ports, XPC refused and Mach
services allowlisted. The proxy is the same `handle_proxy` as on Linux, listening on 127.0.0.1 outside the box. Paths
are passed as `-D` parameters, never pasted into the profile.

On Windows 11 24H2+, `aineb-run` (`mxcbox.rs`) starts the command in a Microsoft Execution Container
(ProcessContainer through `mxc-sdk`): `egress.default: deny`, `ingress.default: allow` and `hostLoopback: allow` with
`runtimeConfig.networkProxy` set to the same `hardlock` proxy on 127.0.0.1 (MXC's mapping for an unpackaged proxy;
the firewall lets the container reach only that endpoint). Because the box can reach nothing else, the proxy also
passes `/v1/...` requests to the service (`handle_proxy_or_service`) and the hooks inside are pointed at it
(`COSTORAH_SERVICE_ADDR`). Files: read-write the project, %TEMP%, the agents' session folders and package caches;
read-only the agents' settings folders, PATH tools (MXC's discovery), the program, Costorah's config and box token;
denied the credential folders, %APPDATA%\Microsoft\{Credentials,Protect,Vault}, Costorah's secrets and `.git/hooks`.
`probe()` runs first and aineb-run exits 2 where the PC cannot enforce the request. mxc-sdk is built with an empty
`MXC_TELEMETRY_COMPONENT_PATH` (unrouted); `mxcbox.rs` fails to compile otherwise.

Inside each box the hooks cannot read the service token. They use `box-token`, a one-way hash of it
(`state::box_token`) that the service accepts only for tool-call checks, log events and status (`box_route_allowed`).

System-wide confinement on macOS (beyond `aineb-run`) is Costorah Guard (`packaging/macos/extensions`): a Network Extension content filter and an
Endpoint Security client for agent processes and what they start. It is written and compiled in CI but not shipped
until Apple grants the entitlements. HTTPS traffic is not inspected; the filter reads only the server name.

## Repository layout

| Path | What |
|---|---|
| `crates/aineb-core` | Decision engine copied from the corporate Costorah AINEB code (changes marked `PERSONAL:`) |
| `crates/aineb-agent` | Laptop service, hook program, installer, CLI |
| `crates/costorah-cloud` | Accounts, passkeys, device login, signed policy sync, and the web app it serves (Phase 3); phone approvals, Web Push and the remote kill switch (Phase 4); plans and Stripe billing (Phase 5) |
| `docs/` | This file, [PLAN.md](PLAN.md) |
