# Costorah: threat model

Status: first version, written with the Phase 5 code. It is the input for the external penetration test, not a
replacement for it. Items marked **open** are known gaps.

## What we protect

| Asset | Where | Why it matters |
|---|---|---|
| The person's machine and data (files, credentials, repositories) | laptop | the main thing an agent can damage or leak |
| The decision path (hooks, MCP proxy, service, rules) | laptop | if it can be skipped or changed, nothing else counts |
| The audit log | laptop | the record of what agents did; must show tampering |
| The device key (Ed25519) | laptop: Keychain / Secret Service, file fallback | signs cloud requests and audit checkpoints |
| The cloud signing key | cloud: key file, mode 0600 | signs every policy and kill signal laptops act on |
| Passkeys | the person's phone and laptop (private keys never leave them) | approve risky calls and turn agents back on |
| Account data (e-mail, device names and public keys, rules set on the web, times and answers of requests, plan) | cloud | what a cloud breach would expose |
| The phone key (AES-256), and the private keys of the person's browsers | laptop: `phone-key.json`, mode 0600; browsers: not readable by the page | open the summaries and file names that the server keeps encrypted |
| The release signing key | only in the GitHub environment `release`; nobody holds a copy | signs the manifest that every built-in update trusts |
| Stripe secrets | cloud environment | let the cloud create checkout pages and trust webhooks |

What the cloud never holds: prompts, what is in files, tool input or output, the audit log, card details.

## Who we defend against

1. **A hijacked or careless agent** on the laptop (prompt injection from a web page, a README, an MCP tool result, or
   plain mistakes). The main adversary. It can run commands the hooks see, and it can try to talk its way past them.
2. **A malicious MCP server** that changes its tool definitions after first use, or poisons results.
3. **A network attacker** between the laptop or phone and the cloud.
4. **Someone who breaks into the cloud** (the database, or the whole server).
5. **Someone who steals a laptop's state directory** or a web session cookie.
6. **A forged release** or a tampered download.
7. **A forged Stripe webhook** trying to grant a paid plan.

Out of scope: malware already running as the person with full control of the machine (it can stop the service, edit
the hooks and read the keys; Costorah is not an antivirus); a person who wants to switch Costorah off (they can); a
compromised phone or passkey provider.

## Threats and what stands in the way

### Laptop

| Threat | Defence | Tested in |
|---|---|---|
| Agent runs a destructive or exfiltrating command | policy rules (deny / ask), taint engine, user rules | `policy.rs` corpus, `attack_tests.rs` |
| Agent hides a command (base64, eval, quoting) | normalisation and obfuscation checks | `attack_tests.rs` |
| Agent edits Costorah's files, Claude Code settings, or stops the service | built-in deny rules; hooks fail closed to "ask" when the service is down | `attack_tests.rs` |
| Agent edits an agent's hook or MCP config (Cursor hooks.json, ~/.claude.json, Claude Desktop, project `.claude/settings*.json`) to switch Costorah off or undo `mcp wrap` | built-in deny on edits and plain shell writes (scripts that name the file ask); the config guard in the service puts hooks and wrapped servers back within seconds and logs a block; Cursor's afterFileEdit hook quarantines a conversation that edits a protected file | `policy.rs` (`agent_configs_are_protected`), `guard.rs`, `attack_tests.rs` |
| Agent loosens protection with Costorah's own commands (`aineb-agent egress mode off`, `rules add`, ...) | agents may run only the commands that look (status, log, doctor, ...); everything else is refused, quoted or wrapped in another shell too. A command built from variables or a script written earlier can still hide it | `policy.rs` (`cp01_...`) |
| Agent reaches a protected file by another road: a link, `..`, a wildcard, a search, an MCP or unknown tool | every path is judged by where it really leads, for every tool; values that are commands get the shell rules whatever the tool is called | `policy.rs` (`cp03_...`, `cp04_...`, `cp06_...`) |
| A cloned repository's `.claude/settings.json` switches hooks off (`disableAllHooks`) | the config guard switches them on again in the person's own settings for that project; `aineb-run claude` keeps them on; `doctor` reports it. Setup offers to save the hooks as managed settings, which no project can switch off. **Without them, partly open**: `claude -p` in a folder Claude Code has not recorded | `guard.rs`, `managed.rs`, `hardlock.rs` (`cp02_...`) |
| A cloned repository's `.claude/settings.json` sets environment variables (`COSTORAH_HOME`, ...) so the hooks or the MCP proxy talk to another service | the hooks and the proxy take the state folder from their own command line (`--state DIR`, written by the installer) or the usual one of the account they run as, which they ask the operating system for (not `HOME`, `USERPROFILE` or `LOCALAPPDATA`), and connect only to this computer; on Windows the hard lock's address is taken only when Windows says the program is in a container; `doctor` reports such a project | `tests/hook_env.rs` (`cp18_...`) |
| A skill from a stranger gives the agent harmful orders, or runs commands while it loads | skills are read (`skills.rs`) and a use is asked about when something known is found, again when it changes; Claude Code's `UserPromptExpansion` and `PreSkillShellCommand` hooks (2.1.332 or later) cover typed skills and commands that run at loading. **Partly open**: this goes by known tricks, agents other than Claude Code may load a skill without a tool call, and older versions of Claude Code run commands at loading unseen | `skillstore.rs`, `main.rs` (`skills_are_asked_about_before_they_are_used`) |
| A mod in Claude Code starts programs or writes files from inside, where no hook is asked (on by default since 2.1.286; Claude Code can write one for itself and loads it without asking in auto mode) | writing or installing a mod needs an OK; the mods that are there are listed with what their code can do, and a new one is reported; `managed-hooks enable --no-mods` has Claude Code load none. **Without that, partly open**: what a mod does once it is loaded is not checked | `mods.rs` |
| Agent opens a way into the computer from outside with another SSH program (autossh, PuTTY's plink, ...) | they are read as the `ssh`, `scp` or `sftp` command they stand for | `likessh.rs`, `main.rs` (`other_ssh_programs_...`) |
| A harmful version of a known package, published hours ago, is installed | npm, pnpm, Yarn and Bun can leave out versions that are too new (`packages wait`, offered by setup); shortening it needs an OK. Only as good as the days it takes to find such a version; pip and uv only when the person asks for it, and uv only for `uv pip` | `packages.rs` |
| The service is stopped for a while and nobody notices | a sign of life each minute, and a note of each step that the hooks answered alone, are shown at the next start and written to the record. A stop right before a shutdown is not seen | `gaps.rs` |
| Agent goes around the hooks (a process the hooks never see, a raw socket) | Linux: the hard lock (`aineb-run`): own network namespace with a proxy that enforces the allowed hosts, read-only agent settings and state, private /proc, capabilities dropped, seccomp (ptrace, mount, namespaces, TIOCSTI). macOS: the hard lock with Seatbelt: network only to the proxy and the service, credential folders unreadable, writes only in the project, temporary folders, caches and agent state, hook settings, MCP lists and `.git/hooks` read-only even before they exist, XPC refused, Mach services allowlisted. Only for agents started with `aineb-run` | `tests/hard_lock.rs`, `hardlock.rs`, `tests/seatbelt_box.rs`, `seatbelt.rs` |
| Agent goes around the hooks on Windows | Windows 11 24H2+: the hard lock in a Microsoft Execution Container (proxy-only egress through the firewall, AppContainer file access limited to the project, temp and agent session folders, settings read-only, credentials denied); refuses to start on PCs that cannot enforce it. Older Windows: **open** (hooks only). **Open**: programs in the box can still look up host names through Windows, so a patient program can carry small amounts of data out in the names; it can also do what it likes inside the project. MXC permits private-network inbound while the box runs | `tests/mxc_box.rs`, `mxcbox.rs`; tried by hand on Windows 11 Pro 26300 |
| Code inside the hard lock calls the service to approve its own question, add an allow rule or turn the kill switch off | the full token is unreadable inside; the hooks use a box token the service accepts only for tool-call checks, log events and status | `attack_tests.rs` (`code_in_the_hard_lock_...`), `tests/hard_lock.rs`, `tests/seatbelt_box.rs` |
| Agent starts a program that stays open and types commands into it, which Codex does not report to its hooks | programs that wait for commands are refused (`typed.rs`); the hard lock limits what any program can do. Not caught: a compiled program that obeys its input | `typed::tests`, and real Codex on Windows 11 |
| Agent escapes the hard lock through the user's session (D-Bus, docker.sock, ssh-agent, typing into the terminal) | runtime folder and X11 sockets hidden, Docker/Podman sockets blanked, an ssh-agent socket elsewhere (SSH_AUTH_SOCK) blanked and the variable removed, TIOCSTI refused; Landlock scopes signals and abstract Unix sockets to the box (kernel 6.12+) | `tests/hard_lock.rs` (`credentials_and_the_ssh_agent_are_out_of_reach`) |
| Code in the hard lock reads credentials or other people's files (Linux) | credential folders and files (about 100 known places), browser profiles and shell history covered by empty read-only mounts; environment variables handed on by an allow list; Landlock limits reading to the system folders, this home folder, the project, /tmp and PATH folders (best effort by kernel; `doctor` shows it) | `tests/hard_lock.rs` |
| Agent's programs reach a host off the allowlist, or change agent config and Costorah files, outside the hooks (macOS) | Costorah Guard: a network filter (allowlist on ports 80 and 443, host names read from TLS and HTTP and checked against the address) and an Endpoint Security client (no writes to protected files, no reads of secrets, no signals to the service) for Claude Code, Cursor's agent and what they start. **Not shipped**: needs entitlements Apple grants per developer account | `Shared/Tests/main.swift`, `macext.rs`; never run signed |
| Allowed host used to reach the internal network | the hard lock's proxy refuses private, shared and reserved addresses unless the person allowed that host (`egress allow-private`) | `tests/hard_lock.rs` (`cp21_cp25_cp26_...`) |
| Code in the hard lock is allowed one host and sends its data to another on the same address (`Host` line, a second request, a tunnel to port 80, another name in TLS) | the proxy writes `Host`, passes one exact request per connection and compares the server name in the TLS greeting. Not seen: a different name inside the encrypted request, or behind Encrypted Client Hello | `boxwire_tests.rs` |
| Code in the hard lock reads what other conversations did, the log or the canary list | the box sees only the state files its hooks need | `tests/hard_lock.rs`, `tests/seatbelt_box.rs` |
| Agent in the hard lock makes a settings file that did not exist | it is moved aside as soon as it appears, and again when the box ends | `tests/hard_lock.rs` (`cp21_cp25_cp26_...`) |
| Agent edits the audit log | every record carries its own HMAC, the length and end of the log are kept with a keyed seal, and checkpoints are signed with the device key; a log that does not check out is set aside, never signed. `audit verify` checks the log and exports. **Limit**: a program that runs as the person and can read the key file can forge all of it | `auditstore.rs`, `export.rs` |
| Quiet instructions in a README lead to a leak | after secrets were seen, every call that can send data off the computer asks, whatever was read before. A key from the project's `.env` files, or one the agent was shown, is refused in anything sent, also encoded; so is a download whose name is made while it runs. **Limit**: a key spelled as ordinary words, a few characters at a time, or names inside a manifest or a lock file are not seen | `judge.rs` (`cp20_...`), `keys.rs`, `names_out.rs` |
| Agent repeats or leaks a key it read | Claude Code gets the key's name instead of its value. What is not hidden for certain (a failed command, an encoding, a copy, `@.env` in a prompt, an old Claude Code, another agent) marks the conversation as before; the transcript is read as a second check. A key used by name in something sent asks after outside content. **Limit**: hidden from the agent, not from programs it starts | `attack_tests.rs` (`keys_are_hidden_...`), `keys.rs` |
| Agent runs its own program after reading outside content and secrets | commands that cannot send by themselves do not ask, so that the questions that matter are read. A script named in the command is read first, and asks when it uses the network and reads keys, or the conversation has seen some. **Limit**: a program started another way (`npm test`, `make`, a compiled one, a script that loads another file) is not looked into; `aineb-run` is the control for that | `judge.rs`, `attack_tests.rs` (`work_on_this_computer_...`) |
| Several payments at once, or an unclear amount, pass a spending limit | amounts are reserved while a call is judged; unclear amounts, other currencies and unreadable totals ask | `spend.rs` (`cp09_...`, `cp47_...`) |
| Settings files are damaged | the last good copy is used and the person is told; without one, every call asks | `rules.rs`, `state.rs` (`cp48_...`) |
| A result could not be recorded, so the conversation looks clean | the hook leaves a note of what the result held (both outside content and secrets when it could not be read), and the next check counts it | `unrecorded.rs` (`cp44_...`) |
| MCP server sends an odd message (id in another type, broken text, a batch, an answer nobody asked for) so its tool list is not checked | the proxy passes on only what it has read and matched to a request; the rest is dropped and logged | `mcpproxy.rs` (`cp05_...`) |
| MCP server changes a tool after first use | tool pinning; changed tools hidden until the person approves | `tests/mcp_proxy.rs` |
| A remote MCP server's redirect takes the person's key to another site | redirects are followed on the same site only | `tests/mcp_proxy.rs` (`keys_do_not_follow_...`) |
| What an agent read reaches another conversation, another agent or an app's other MCP server (through a file, `CLAUDE.md`, `claude -p`, a fork) and steers it there | **open by default**: linked history follows it, but only notes in the log what it would have asked, until the person switches it on (`aineb-agent history mode on`). Files that a program writes or reads by itself are not seen | `history_tests.rs`, `tests/mcp_proxy.rs` |
| Agent sends data to a host the person never uses | egress allowlist (`egress.json`): unlisted hosts refused after secrets, asked after outside content; hosts read from fetches, shell commands and MCP arguments | `egress.rs`, `trifecta_untrusted_plus_secret_plus_outbound` |
| Agent finds credentials and sends them out | decoy credentials (`canary plant`); a tool call carrying one, plain or encoded, quarantines the conversation; reading one is logged and taints it | `canaries.rs`, `a_decoy_credential_sent_out_stops_the_conversation` |
| MCP tool call while the service is down, or one that needs an OK from an agent with no hooks (Claude Desktop) | the proxy refuses it (fail closed); remote HTTP/SSE servers go through the same proxy | `tests/mcp_proxy.rs` |
| An agent's message cannot be read (half a character, too deep, cut off), so the call cannot be checked | refused for Cursor, Codex, Gemini CLI and OpenCode, asked for Claude Code; half a character is read as U+FFFD and the command checked | `tests/hook_env.rs` (`cp43_*`) |
| The service is stopped, crashed, frozen or busy | the hooks refuse by themselves what the built-in rules or the person's own rules block, and everything while the kill switch is on; the rest is asked about (Claude Code, Cursor) or refused (the others, or all with `fail_mode: deny`). A busy service makes checks wait and drops none | `tests/hook_env.rs` (`cp45_*`) |
| The disk is full when the person turns the kill switch on | it turns on in memory first; an empty file is enough to keep it on after a restart, and the person is told if even that failed | `cp46_the_kill_switch_needs_no_disk` |
| Another local process calls the service | listens on loopback only; token file mode 0600, constant-time compare | `service.rs` |
| Agent reads the service token and calls the service itself (turns the kill switch off, adds an allow rule) | built-in deny: reading or searching Costorah's token and keys, and any command that names the token header or the service's port | `bas_tests.rs` (A4) |
| Rules from the web lift a built-in block | web rules can only raise a verdict (ask, deny), never lower one; only rules set on the laptop can turn a built-in ask into allow | `bas_tests.rs` (A1), `rules.rs` |

### Laptop and cloud

| Threat | Defence | Tested in |
|---|---|---|
| Network attacker changes rules or kill signals | TLS, and every policy and kill signal is signed by the cloud key that the laptop pinned at login | `cloud.rs` tests |
| Replay of an old (looser) policy | policy versions only go up | `policy_must_be_signed_newer_and_ours` |
| Replay of signed device requests | timestamp within 5 minutes and single-use nonces | `flow.rs` |
| Stolen device code during login | the code is bound to the laptop's key; only that key can collect the result; the approval page shows the key fingerprint | `flow.rs` |
| **Cloud breach: approve calls** | approvals are passkey assertions over the exact device, request and action hash, checked again on the laptop. A breached cloud cannot make one | `cloud.rs`, `flow.rs` |
| **Cloud breach: show one action and have another approved** | **open, cannot be closed while the page comes from the server**: the signature covers the exact call, not the text the person reads, and only a call the laptop is waiting on can be approved. From v0.1.6 on the text is encrypted and bound to its request, so changing the database is not enough; it takes a changed page. `phone_risky_calls: false` keeps payments and steps that cannot be undone on the laptop | `service.rs` |
| **Cloud breach: change files on the laptop through undo** | a request to put files back is a passkey assertion over the device, the time and the exact deletions, checked on the laptop, valid for a day. It can only bring a deleted file back as it was, and never replaces a file. The names shown on the phone come from the cloud | `cloud.rs`, `flow.rs` (`deleted_files_are_put_back_from_the_phone`) |
| A stolen or old web session removes a laptop or changes rules | needs a sign-in in the last 10 minutes, the owner gets an e-mail, and the laptop says that the account no longer knows it | `flow.rs` (`cp37_...`) |
| **Cloud breach: add its own approver passkey** | the laptop keeps its own list of trusted approvers (`approvers-trusted.json`). The passkeys on the account when the laptop is connected are trusted then (trust on first use, while the person is at the laptop); any passkey added later is only offered: it counts once the person confirms its fingerprint on the laptop (`aineb-agent approvers confirm`, or the dashboard; agents are refused both). A signature from a trusted passkey is not enough, because a breached server chooses what a sign-in signs. Removing a passkey on the web still removes it here. A breach before or during `aineb-agent login` is not covered | `a_passkey_added_in_the_cloud_needs_the_laptop`, `updating_pins_the_passkeys_already_in_use`, `a_new_passkey_is_offered_to_laptops` |
| **Cloud breach: push looser rules** | **partly open**: signed by the same key. Web rules and web spending limits can only add questions and blocks, so the worst case is that rules set on the web are removed. Built-in protection stays | — |
| Cloud breach: turn agents off | possible (stopping is safe by design). Turning them back on needs a passkey | `kill_off_needs_a_passkey` |
| Cloud breach: read stored data (the database, a backup, a curious operator) | from v0.1.6 on, summaries and names of deleted files are encrypted by the laptop for the person's own browsers (`sealed.rs`, HPKE), and hashes are mixed with a secret of the laptop. Left readable: e-mails, device names and public keys, rules set on the web, times and answers. Secrets are replaced by `[REDACTED:…]` before that as well. **Laptops before v0.1.6 send summaries and names readable** | `only_the_persons_browsers_can_read`, `login_and_sync_against_a_local_cloud` (looks through every table), `bas_tests.rs` (A3) |
| Cloud breach: give itself a key to read | the laptop hands the phone key only to a browser key that a passkey signed for which this laptop trusts; one the server adds gets nothing. Signing out or removing a passkey makes a new phone key | `only_the_persons_browsers_can_read`, `a_browser_needs_a_trusted_passkey` |
| **Cloud breach: change the page** | **open, cannot be closed while the page comes from the server**: a changed page can send away what it shows, or ask for a passkey's signature for a key of its own | — |
| Phone lock screen shows details | push messages carry no payload; the page fetches details after unlock | `push.rs` |
| Push sent to an attacker's server (SSRF) | push only to browser push services plus an allowlist | `only_browser_push_services` |

### Web app

| Threat | Defence |
|---|---|
| Cross-site request forgery | SameSite=Strict cookie, JSON bodies, Origin check on every write |
| Cross-site scripting | no third-party code, every server value set as text, strict Content-Security-Policy |
| Account takeover by e-mail alone | a code by e-mail signs in, but opens less than a passkey: whoever holds the mailbox can look (names of laptops, rules, when requests were made; not what they were, that takes a passkey), refuse requests and stop the agents, for a day. Connecting or removing laptops, rules, passkeys, recovery codes, billing and deleting the account need a passkey session, and approving, putting files back and letting agents go on are signed by a passkey. The owner can switch it off. Codes are hashed, have 8 digits, 5 tries each, at most 20 a day for an address, and expire in 15 minutes (`sign_in_with_a_code_by_mail`, `guessing_a_mailed_code`). Codes for sign-up and recovery are separate |
| A passkey added with a code by e-mail | whoever holds the mailbox can add a passkey (in the first 10 minutes after the code, at most 3 waiting). It signs in, but for 24 hours it opens no more than the code did and approves nothing. The owner is told by e-mail, on the phones that get notifications and on the page, and can remove it, or confirm it with a passkey that counts. **After 24 hours without an answer it opens rules, laptops and approvals**: somebody who holds the mailbox for longer than that, unnoticed by the owner, can then change the web rules and laptops of the account. Approvals still need the person's confirmation on each laptop. **It can never lock the owner out**: until the owner confirms it, it removes no passkey, makes no recovery codes, does not delete the account or change how the owner signs in, and a passkey it adds has the same limits. Switching sign-in by e-mail off closes this way and removes waiting passkeys (`a_passkey_added_with_a_code_by_mail_waits`) |
| Somebody at your laptop connects it to their own account, so that they approve its steps | a laptop is in one account only. The server knows its key, and from v0.1.6 on the computer by a hash of the system's number, also after Costorah's folder was deleted. It is free again when the owner removes it on the web (passkey sign-in), or after 90 days without a check-in; the owner gets an e-mail then. A changed program can send a made-up number, so this stops people, not experts | `flow.rs::one_laptop_one_account` |
| Somebody inside the account removes the owner's passkey | a removed passkey approves nothing from then on, but for 24 hours it still signs in and can stop its removal. The owner is told by e-mail, on the phones and on the page. At once it goes only with a recovery code that is older than 24 hours (a lost or stolen device), or when a code by e-mail had added it and nobody confirmed it. So a thief who can unlock the stolen device can sign in for up to a day, unless the owner uses a recovery code (`a_removed_passkey_has_a_day_to_object`) |
| An account without a passkey yet | whoever holds the mailbox can make its first passkey. Until then it has nothing a passkey guards: no laptops, rules or approvals. The owner gets an e-mail when the first one is made, and the other browsers that signed in with a code are signed out (`sign_up_first_and_the_passkey_later`) |
| Somebody talks the owner out of a code (phishing) | the mail names the only address where it is typed, and says what it opens; it still works for a thief who gets it in time, with the limits above. A passkey cannot be given away like this |
| A stolen or left-open session adds the thief's passkey (which could then approve asks and turn the kill switch off) | adding a passkey needs a sign-in from the last 10 minutes, the account gets an e-mail when one is added (`tests/bas.rs` C1), and laptops do not accept the new passkey until it is confirmed on the laptop |
| Floods: sign-up e-mails, device codes, sign-in steps | caps per address, per client and in total (`Limits`, set with `COSTORAH_MAX_*`). The client is the last address in `X-Forwarded-For`, an IPv6 /64 as one; the reverse proxy must set it, and limits how fast one client may ask (`tests/bas.rs` C4, `cp35_*`) |
| A stranger keeps others out by using up limits | each client has its own share; unfinished sign-ins push out that client's oldest one and refuse nobody (`cp35_*`). Many networks together can still use up the shared limits |
| A slow or broken mail provider | mail goes out from background workers with a queue and a time limit; requests never wait for it (`cp36_*`) |
| A lost or stolen device still holds a passkey or is signed in | the owner removes the passkey, or signs out every other browser, after a sign-in in the last 10 minutes; the owner gets an e-mail and laptops drop the passkey with the next policy (`cp34_*`). Someone who holds a working passkey can do the same to the owner, who then uses a recovery code |
| TLS stripping | `Strict-Transport-Security` on https origins |
| Lost every passkey | ten recovery codes shown once with the first passkey (80 random bits each, stored as SHA-256 with the account id, single use, new set on the Account page after a fresh sign-in). Recovering needs a recovery code and a one-time code sent to the account's e-mail; a wrong recovery code uses up a try of the e-mail code (5 tries per e-mail, 5 e-mails a day for each client). Recovery removes the old passkeys unless the person keeps them, signs out every other session and e-mails the owner (`account_recovery_needs_a_recovery_code_and_the_mailbox`) |
| Stolen recovery code plus mailbox | gets into the web account (rules, devices, a new passkey) and can remove the owner's passkeys, but laptops do not accept the new passkey until it is confirmed on the laptop, so it cannot approve agent steps or turn the kill switch off there. The owner gets an e-mail |
| Sign-in reveals which e-mails have accounts | **open** (accepted for now) |
| Invite codes guessed or reused | 60 random bits, stored as SHA-256, limited uses and expiry, checked before any e-mail is sent and used up only after the e-mail is proven (`private_beta_needs_an_invite`) |
| Beta feedback leaks commands | `aineb-agent report` holds counts, tool names and program names only, and Costorah never sends it (`patterns_keep_no_arguments`). `aineb-agent feedback` adds the doctor's checks without project folders, rule text or the home folder's name; opening the form gives GitHub the version and system only, after a yes (`feedback.rs`) |

### Billing

| Threat | Defence | Tested in |
|---|---|---|
| Forged webhook grants a plan | HMAC-SHA256 signature with the endpoint secret, 5 minute tolerance, each event handled once | `webhook_signatures`, `plans_checkout_and_webhooks` |
| A plan key is guessed, shared or stolen | 60 random bits; only its hash is stored; a number of uses and an end date; one use for each account; the operator can stop it and take plans back. It opens features only, never another account. Whoever is given a key can pass it on until its uses are gone | `plan_keys` |
| A checkout that is not paid yet grants a plan | the plan is granted only when `payment_status` is `paid` or `no_payment_required` | `plans_checkout_and_webhooks` |
| Live payments by mistake | live keys refused unless `COSTORAH_STRIPE_LIVE=yes`; live-mode events refused on a test server | `only_test_keys_unless_live` |
| Card data on our server | never: Stripe Checkout and the billing portal handle it |
| A lapsed payment switches protection off | never: plans limit new laptops and phone approvals; local protection and the remote kill switch always work |

### Releases and updates

| Threat | Defence | Tested in |
|---|---|---|
| A command text tricks the program that shows desktop alerts | the text is an argument or an environment variable, never part of a script; control and direction characters are taken out, secrets are cut out | `alert.rs` tests |
| An agent loosens the settings of the dashboard | the settings need this laptop's local key; agents' calls to the service and changes to its files are refused, and code in the hard lock is not let near that route. Every change is in the log | `settings_change_at_once_and_are_kept` |
| Forged release | the manifest is signed with the release key; the public half is built into the binary | `update.rs` tests |
| Tampered download | the binary's SHA-256 is in the signed manifest | `update_from_a_local_server` |
| Downgrade to an old, vulnerable version | only newer versions are installed | `versions` |
| A changed copy of Costorah is passed on by somebody else | it cannot reach anyone as an update (release key); `aineb-agent verify`, `SHA256SUMS` and GitHub's attestation show whether a file is a released one. Code cannot stop a person from running a changed copy, and such a copy can say anything about itself | `update_from_a_local_server` |
| Plain-http redirect | refused (also after redirects) | `update.rs` |
| Old signed manifest replayed to hold a laptop on an old version | the manifest has a signed expiry (`expires_at`, 90 days by default); past it the agent and `install.sh` refuse it and the agent's log says so. Plain http to localhost works in development builds only | `manifests_expire`, `update_from_a_local_server`, `localhost_only_in_development_builds` |
| Release key stolen or lost | agents also accept a release signed with a recovery key whose private half is kept offline, which brings them the new release key (`docs/RELEASING.md`). The release key itself sits in a GitHub environment: only a release tag can use it, and only after the maintainer approved the run (on since 29 December 2026, CP-11). Limit: whoever takes over the maintainer's GitHub account could still approve one, so that account must keep two-factor sign-in on |
| Release from code nobody reviewed | the workflow refuses a tag that is not on `main` or does not match the version, and never makes an unsigned release. `main` takes changes only through a pull request whose checks passed, and release tags can be made only by an administrator and never be moved or deleted (rulesets, on since 29 December 2026; `scripts/protect-github.sh` looks) |
| An installer without a release key, or given another key | a released installer or npm package uses only the key built into it; one without a key stops unless `COSTORAH_ALLOW_UNSIGNED=1`. The npm package also refuses a release of another version than its own |
| `install.sh` run without OpenSSL | the signature check needs OpenSSL 1.1.1+ (Homebrew's openssl@3 is used on a Mac); without it the installer stops unless `COSTORAH_ALLOW_UNSIGNED=1` |

## For the penetration testers

Most useful targets, in order: getting a tool call past the hooks or the MCP proxy without the person's OK; getting
a laptop to accept a policy, kill signal or approval it should not; anything that reads or changes another account in
the cloud; the web app's session and passkey flows; the Stripe webhook; the update path.

Local setup: `cargo run -p costorah-cloud` with `COSTORAH_CLOUD_ORIGIN=http://localhost:8787`, then
`aineb-agent login --server http://localhost:8787`. Stripe test keys are needed for billing.
