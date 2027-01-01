# Costorah: architecture

A person installs the `aineb-agent` program on their
laptop, connects their AI agents (Claude Code, Cursor, Codex CLI, Gemini CLI, OpenCode, Grok Build, MCP servers), and sets rules
for what those agents may do. Every tool call an agent makes is checked on the laptop before it runs. Risky actions go
to the person's phone for approval, a kill switch stops everything, and a signed log shows what happened.

- **For:** developers and power users who run AI agents on their own computer, with Windows, Linux or macOS.
- **Promise:** your agents can act on their own, spending money included, without wiping your files, leaking your
  keys, or being hijacked by a web page. It lowers the risk; it does not remove it.
- **Local-first:** prompts, files, tool output and the full log never leave the laptop.
- **Plans:** the protection is free. A paid plan will add more laptops ([plans](https://costorah.com/plans)).

## Overview

The decision about every tool call is made on the laptop. The cloud relays accounts, approvals and the kill switch, and
never sees prompts, files or tool output.

```mermaid
flowchart LR
  subgraph Laptop["Person's laptop (Windows, Linux, macOS)"]
    A["AI agents<br/>Claude Code, Cursor, Codex,<br/>Gemini, OpenCode, Grok, MCP servers"] --> C["Connectors<br/>hooks of the agents,<br/>MCP proxy"]
    C --> G["aineb-agent<br/>decision engine, device key,<br/>signed audit log, kill switch"]
    G --> D["Local dashboard<br/>localhost"]
  end
  subgraph Cloud["app.costorah.com"]
    API["Account server<br/>accounts + passkeys, laptop login,<br/>signed rules, approval + kill relay, plans"]
  end
  G <-- "up: approval request (summary + hash)<br/>down: policy, signed answers, kill" --> API
  API <--> P["Phone (web app)<br/>push, approve with passkey,<br/>one-tap kill"]
```

The phone signs each approval with the person's passkey, so the cloud can relay an approval but cannot forge one.

## Trust boundaries

| Data | Where it lives | How long | Who sees it |
|---|---|---|---|
| Prompts, files, tool input and output | Laptop only | your files | You |
| Activity log (plain text, HMAC, hash chain, signed checkpoints) | Laptop: state folder, for you only | until you delete it | You |
| Device key (Ed25519) | Laptop: Keychain, Secret Service or DPAPI, otherwise a file for you only | until you log out or remove it | aineb-agent |
| Local API token | Laptop: `token`, for you only | as long as Costorah is installed | Your own programs |
| Account: e-mail, passkey public keys | Account server | until you delete the account | You (*) |
| Laptops: public keys, names, last check-in | Account server | until you remove the laptop | You (*) |
| Approval requests: tool and one-line summary | Account server, **encrypted by the laptop** | 30 days | Only you (**) |
| Deleted files that can be put back: names, project folder, agent | Account server, **encrypted by the laptop** | 8 days | Only you (**) |
| When a request was made, a hash of it, your answer | Account server | 30 days | You (*) |
| Rules and limits set on the web | Account server | until you change them | You (*) |
| Your plan | Account server | until you delete the account | You (*) |

(*) Only you see it in your account, but the server has to know it to work, so whoever runs the server could read it. We don't look at it
unless you ask for help.

(**) From v0.1.6 on. The server has no key for it, see "Reading on the phone" below. Older versions send it readable, and the account
page names the laptops that still do. Known keys and passwords are removed on the laptop before anything is encrypted. How many laptops you use is counted from the list when it is needed, not stored. The
[privacy policy](legal/PRIVACY.md) (draft) has the full list.

## Components

### 1. aineb-agent (laptop, Rust) — `crates/aineb-agent`

A background service started at login (Task Scheduler on Windows, a systemd user unit on Linux, launchd on macOS).

- Runs the decision engine locally and answers "may this tool call run?" in milliseconds.
- Holds the device key; writes the signed audit log; keeps the kill-switch state across restarts.
- Local API on `127.0.0.1:7460` only, every request needs the token from the 0600 `token` file.
- With an account: gets the signed rules from the account server and keeps them; holds an outbound connection for approvals and kill
  signals. Without that connection, risky actions fall back to the agent's own prompt and are never allowed
  silently.

### 2. Agent connectors (laptop)

- **Hooks** of Claude Code, Cursor, Codex CLI, Gemini CLI and Grok Build, and a plugin for OpenCode: one call before each tool decides, one
  after it records what came back (taint).
- **MCP proxy**: `aineb-agent mcp wrap` rewrites MCP client configs so every server runs behind `aineb-core::mcp`
  tool pinning and per-tool rules. Covers agents without a hook system. Remote (HTTP/SSE) servers with fixed
  headers go through a stdio-to-HTTP bridge (`mcp run --url`). If the service is down, tool calls are refused
  (fail closed); a call that needs the person's OK passes only to agents whose own hooks ask (`mcp_ask: auto`).

### 3. Local dashboard (laptop)

Served by aineb-agent on localhost: what each agent did in plain language, block and allow buttons, rules, kill switch.
Reads the local log directly; nothing is uploaded to show it.

### 4. Account server (app.costorah.com)

- **Accounts:** a code by e-mail makes the account, a passkey comes now or later; no passwords. For now, sign-up needs an invite code.
- **Device enrolment:** `aineb-agent login` opens the browser, the person approves, the cloud stores the device's
  public key. Laptops can be renamed and removed.
- **Rules:** those set on the web are signed and sent to the laptops, and can only make things stricter.
- **Approval relay:** laptop → cloud → phone push → passkey signature → cloud → laptop.
- **Kill-switch relay:** one tap reaches every device within seconds.

### 5. Web app and phone approvals

One web app, installable on the phone home screen (PWA), so no app-store app is needed at first. Screens: sign-up,
approvals, deleted files, laptops, rules, spending limits, account and plan, kill switch.

### Reading on the phone: what the server can't read (from v0.1.6 on)

`crates/aineb-core/src/sealed.rs` (both sides), `phonekey.rs` (laptop), `web/sealed.js` (browser).

1. The laptop makes a random key, the **phone key**, and encrypts each summary and file name with it (AES-256-GCM, a fresh nonce
   each time). The text is bound to the laptop, the request and its hash, so the server cannot show it for another request.
2. Each browser makes its own key pair (P-256). The private half stays in the browser and cannot be read out, also not by the page.
   You press "Unlock with passkey" once: your passkey signs the public half.
3. The laptop checks that signature against the passkeys it trusts, then hands the phone key over, encrypted for that browser with HPKE
   (RFC 9180: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM). A browser the server made up gets nothing.
4. When a browser signs out or its passkey is removed, the laptop makes a new phone key for the ones that stay.

Hashes that the server sees are mixed with a secret of the laptop, so it cannot try out which command or file they stand for.

**What it does not do:** the page comes from the server. Somebody who changes the program on the server could make the page send away what it
shows. This protects what is stored, not against a server that is taken over and changed. For the riskiest steps, answer on the laptop.

### 6. Sign-up and counts

Sign-up can be open, invite-only or closed (`COSTORAH_SIGNUP`); invite codes are stored hashed. On the laptop, `aineb-agent doctor`
checks the install, and `aineb-agent stats` / `false-alarm` / `report` measure how often Costorah asked, from the local log. Nothing of
that is uploaded.

### 7. Plans

`crates/costorah-cloud/src/billing.rs` and `plans.rs` hold what Free and Pro have (Pro comes in two sizes, `pro` for 3 laptops and `power` for 10). They are switched off: today every account
has everything, and nothing is sold. A plan that ends lowers the number of laptops that can be added; it never
switches protection off, and the remote kill switch is never behind a plan.

## How a tool call is decided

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
| `crates/aineb-core` | Decision engine: taint tracking, approvals, secret detection, canaries, MCP pinning, signed log |
| `crates/aineb-agent` | Laptop service, hook program, installer, CLI |
| `crates/costorah-cloud` | The account server behind app.costorah.com and its web app: accounts, passkeys, laptop login, signed rules, phone approvals, Web Push, remote kill switch, plans |
| `docs/` | This file, the [guide](GUIDE.md), the [threat model](THREAT_MODEL.md), the [plan](PLAN.md) |
