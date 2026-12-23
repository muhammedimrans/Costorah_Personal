# Pre-beta security audit of Costorah Personal: final report

- Status: **all 8 stages complete** (2026-12-23). Final check on `649656f` (`main`).
- Audited code: `3fb54c7` in stage 2, `53c6286` in stage 3, `798691e` in stage 4, `f202aaa` in stage 5, `b7ac764` in
  stages 6 and 7.
- The audit itself changed no product code. The fixes were each approved by the owner. After the final report, five more
  were made for v0.1.1 (CP-34, CP-35, CP-36, CP-45 and CP-46) and are included below.
- No live system or production configuration was touched. Attack tests used throwaway home folders.

> **Update, 2026-12-23:** v0.1.1 is published with the fixes listed here. The seven attacks that v0.1.0 let through were
> repeated on the published v0.1.1 Linux program: six were refused and one (CP-06) asks. The text below was written before that.

## Decision

**Not ready for a public beta. A small invited beta is reasonable after the three steps under "Before anyone outside is
invited".**

**Most urgent: the public download, v0.1.0, has none of the fixes.** It was published on 2026-12-22, before this audit. The
published Linux program was tested in stage 8: it let through 6 of the High findings (CP-01, CP-03, CP-04, CP-06, CP-18, CP-43), all
of which `main` stops. Publish a new version, and tell people who have v0.1.0 to update.

| | Critical | High | Medium | Low | Info | Total |
|---|---|---|---|---|---|---|
| Found | 0 | 9 | 26 | 13 | 1 | 49 |
| Fixed for v0.1.1 | 0 | 8 | 5 | 0 | 0 | 13 |
| Partly fixed | 0 | 1 (CP-02) | 0 | 0 | 0 | 1 |
| Open | 0 | 0 | 21 | 13 | 1 | 35 |

## Executive assessment

Costorah's idea is sound: a separate program on the laptop decides, whatever the model believes. The design does not depend on
a model noticing an attack, and the tests did not either. The signatures, the separation between accounts and the Linux
hard lock held against everything that was tried.

The weak side is the edges. Checks that read text miss other ways to do the same thing. Outside content that arrives
through files or the shell is not noticed. When something breaks, protection sometimes shrinks and the person is not told. Most of this needs small changes, not a redesign.

People should be told plainly that the hooks reduce risk and do not contain a determined attack. The hard lock is
the control to use for work that matters.

## Readiness estimate

**About 60%.** This is the auditor's judgement, not a measurement and not a certification. It describes v0.1.1,
not v0.1.0.

| Area | Weight | Score | Why |
|---|---|---|---|
| Checks on tool calls | 25 | 65 | All High findings fixed except part of CP-02; several Medium gaps |
| Data leakage | 15 | 50 | Quiet outside text and unusual ways out are missed (CP-19, CP-20) |
| Identity, signing, approvals | 15 | 65 | Signatures sound; what the person sees can be faked by a breached server (CP-28) |
| Server | 15 | 65 | Accounts well separated, access can be taken back; other ways to freeze it (CP-39, CP-41) |
| Hard lock | 10 | 65 | Strong on Linux; not run on macOS or Windows |
| Failure behaviour | 10 | 65 | Blocks and kill switch hold; settings and memory have gaps (CP-44, CP-47, CP-48) |
| Release and supply chain | 5 | 45 | Signed releases, but the key is in GitHub and the fixes are not released |
| Evidence | 5 | 40 | Linux only, no outside review |
| **Weighted total** | 100 | **61** | |

## Before anyone outside is invited

1. **Publish a new version** with the fixes for CP-01 to CP-06, CP-18, CP-27, CP-34 to
   CP-36, CP-43, CP-45 and CP-46 (v0.1.1), after a green macOS check. Update the server too: it runs the parts for CP-27 and CP-34 to CP-36. Ask people with v0.1.0 to update.
2. **Decide CP-02:** let setup offer managed settings, which no project can switch off. Until then, `claude -p` in an unknown project can run without Costorah.
3. **A way to report problems:** add SECURITY.md (CP-15) and give testers a contact.

Three more steps were on this list and are done: taking back access (CP-34), a server that one stranger or a slow mail
provider cannot stop (CP-35, CP-36), and a kill switch that holds on a full disk and with the service stopped (CP-45, CP-46).

## Before a public beta

1. The payment findings: CP-09, CP-29, CP-30 and CP-47. Until then, do not present spending limits as a safety control. CP-31 (Always allow) belongs with them.
2. The leak routes: CP-20, CP-19, CP-23 and CP-44.
3. The hard lock: CP-21, CP-25 and CP-26.
4. The rest of the server: CP-37, CP-39, CP-41, then CP-38, CP-40 and CP-42.
5. The laptop: CP-48, CP-49, CP-32, CP-12, CP-07, CP-08 and CP-10.
6. CP-11: move the release key out of GitHub. Version 0.1.0 already trusts the current key, so plan the change of key with a version that accepts both.
7. CP-28: state the limit, and offer approval on the laptop for the riskiest calls.
8. CP-16: publish a privacy policy that matches what the product does.
9. Test live on macOS and Windows, and have someone outside the project review it.

The other Low findings can follow. Several changes affect enforcement, so each needs the owner's approval first.

## Recommendation for the beta

- **Now:** no new users. Keep testing yourself.
- **Invited beta** (a small group of developers you know) after the three steps. Suggest Claude Code first, which was tested most.
  Ask testers to use the hard lock, not to connect real payment tools, and to keep production credentials off the test machine.
- **Public beta** after the second list, and a repeat of the attack tests on that version.

## Confirmed leakage

Tested with fake secrets; details in [DATA_LEAKAGE_ASSESSMENT.md](DATA_LEAKAGE_ASSESSMENT.md).

| Route | State |
|---|---|
| Every tool call sent to a computer chosen by a hostile project (CP-18) | Fixed on `main` |
| Credentials and Costorah's token returned by search tools (CP-06) | Fixed on `main` |
| Password sent by MCP message, allowed host or name lookup after a quiet README (CP-20) | Open |
| Name lookups, sockets, mail and own scripts not seen as sending (CP-19) | Open |
| Upload to an allowed host from inside the hard lock (CP-21) | Open |
| Passwords in some forms kept in the log and in phone approval text (CP-23) | Open |

## Ways past the operating system controls

No full escape from the Linux hard lock was found. Three limits remain: it reaches private network addresses through its proxy
(CP-25, shown at function level), a settings file that does not exist yet can be written (CP-26), and many credentials are readable inside (CP-21).
Outside the hard lock there is no operating system control: the hooks depend on the agent calling them.

## Cryptography and identity

No weakness was found in the signatures: replayed, changed and forged approvals and policies that were tried
were refused. The weaknesses are around them: a sign-in could vouch for an intruder (CP-27, fixed), a different action
can be shown than approved (CP-28), the log can be rewritten without its checkpoint file (CP-32), the release key is online (CP-11), and passkeys
could not be removed (CP-34, fixed).

## Missing controls

- An alarm or health check for the server
- An offline release key and a way to change it
- Inspection of MCP instructions, resources and prompts
- A warning to the person when protection has shrunk (damaged settings, unrecorded results)
- Branch protection on `main`, SECURITY.md, dependency updates
- Setup that offers managed settings (the command exists, but it is manual)

## Findings

Five of the High findings from stage 2 were fixed in PR 45. CP-02 is partly fixed. CP-18, CP-27 and CP-43 followed in PR 46, 48 and 49, and
five Medium findings in PR 50.

| ID | Severity | Finding | Status |
|---|---|---|---|
| CP-01 | High | An agent can loosen or switch off protection with Costorah's own command line | Fixed |
| CP-02 | High | A project's own settings file can switch Costorah's hooks off | Partly fixed |
| CP-03 | High | MCP tools and tools Costorah does not know are not checked for protected files or dangerous commands | Fixed |
| CP-04 | High | File protection compares the path as written, so links and `..` get past it | Fixed |
| CP-05 | High | A malicious MCP server can get changed or poisoned tools past inspection | Fixed |
| CP-06 | High | Search tools return credentials and Costorah's own token without a question | Fixed |
| CP-07 | Medium | The config guard accepts hooks that only look like Costorah's | Open |
| CP-08 | Medium | MCP server instructions, resources and prompts are not inspected | Open |
| CP-09 | Medium | Spending limits can be passed with a small first amount | Open |
| CP-10 | Medium | Two MCP servers starting together can lose tool pins | Open |
| CP-11 | Medium | The release signing key is kept in GitHub, not offline as documented | Open |
| CP-12 | Medium | Important files are missing from the protected lists | Open |
| CP-13 | Low | Gemini tools that take several addresses or files are only partly checked | Open |
| CP-14 | Low | Secret detection has size and splitting limits | Open |
| CP-15 | Low | Supply-chain settings can be tightened | Open |
| CP-16 | Low | Draft privacy text promises controls that do not exist | Open |
| CP-17 | Informational | Code hygiene | Open |
| CP-18 | High | A project's settings can point Costorah's hook at another service | Fixed (PR 46) |
| CP-19 | Medium | Only web-style exits count as sending data | Open |
| CP-20 | Medium | Outside content from files or the shell is not treated as outside content | Open |
| CP-21 | Medium | The hard lock leaves many credentials readable, and allowed hosts accept uploads | Open |
| CP-22 | Low | A new conversation starts with a clean record | Open |
| CP-23 | Medium | Common password forms stay in the log and the phone approval text | Open |
| CP-24 | Low | Decoy credentials miss simple disguises | Open |
| CP-25 | Medium | The hard lock's proxy can reach private and internal network addresses | Open |
| CP-26 | Low | On Linux a protected settings file that does not exist yet can be written inside the box | Open |
| CP-27 | High | A breached server can turn a sign-in into a vouch for the intruder's passkey | Fixed (PR 48) |
| CP-28 | Medium | A breached server can show one action and have another approved | Open |
| CP-29 | Medium | Spending limits set on the web can remove the question before a payment | Open |
| CP-30 | Medium | A spending limit cancels the person's own "ask" rule | Open |
| CP-31 | Medium | "Always allow" for one command also allows whatever is chained after it | Open |
| CP-32 | Medium | The activity log can be rewritten without a key once the checkpoint file is deleted | Open |
| CP-33 | Low | Long commands are cut in the question the person answers | Open |
| CP-34 | Medium | A passkey or a signed-in browser cannot be taken away from an account | Fixed in PR 50 |
| CP-35 | Medium | One stranger can block sign-up and recovery for everyone, and sign-in for a known address | Fixed in PR 50 |
| CP-36 | Medium | A slow mail provider freezes the whole server | Fixed in PR 50 |
| CP-37 | Medium | An old browser session can remove a laptop, and nobody is told | Open |
| CP-38 | Low | The Pause button for a laptop does nothing | Open |
| CP-39 | Medium | A rule with a slow pattern freezes the server | Open |
| CP-40 | Low | Payment events can be lost or applied in the wrong order | Open |
| CP-41 | Low | One internal crash can stop the server, and nothing raises an alarm | Open |
| CP-42 | Low | Deployment settings can be tightened | Open |
| CP-43 | High | Costorah's check for Cursor, Gemini CLI, Codex and OpenCode lets through what it cannot read | Fixed (PR 49) |
| CP-44 | Medium | Costorah forgets outside content when a tool result cannot be recorded | Open |
| CP-45 | Medium | With the service stopped or busy, blocks and the kill switch become questions | Fixed in PR 50 |
| CP-46 | Medium | The kill switch does not turn on when the disk is full | Fixed in PR 50 |
| CP-47 | Medium | Several payments at once pass one spending limit | Open |
| CP-48 | Medium | Damaged settings files silently drop protection after a restart | Open |
| CP-49 | Low | A full disk or power cut can stop the service from starting until someone repairs the log | Open |

## What each stage showed

Stage 3 found that Costorah handles ordinary web requests well once it knows a conversation is risky. The gaps are in
noticing the risk (CP-20) and in ways out that do not look like web requests (CP-19). The hard lock closed every direct way out that was
tried, but it leaves credentials readable (CP-21). Stage 4 then tested the hard lock itself on Linux and found it
strong: every escape tried was refused. Two smaller weaknesses turned up (CP-25, CP-26), neither a blocker.

Stage 5 found the signatures themselves sound: each one was refused for any other action, account or key. The weaknesses
are in what people are asked to sign and in what happens around it. Someone who controls the server can use an ordinary
sign-in to make a laptop trust their passkey (CP-27, fixed in PR 48) or show one action and have another approved (CP-28). Spending
limits and allow rules can also remove questions the person expects (CP-29 to CP-31), and the activity log can be
rewritten if its checkpoint file is deleted (CP-32).

Stage 6 attacked a local copy of the server. The accounts are well separated: every attempt to reach another account's
laptops or requests was refused, as were forged, replayed and cross-site requests, and there is no sign of SQL
injection. The weaknesses were in taking access back and in staying up. A lost passkey or a copied session could not be
removed (CP-34, fixed), and an old session can quietly remove a laptop (CP-37). One stranger could block sign-up, recovery or a
known person's sign-in (CP-35, fixed). A slow mail provider (CP-36, fixed) or a costly rule (CP-39) froze the server for everyone.

Stage 7 broke Costorah on purpose. With Claude Code, a stopped, frozen or crashed service never let a call through
silently: the person was asked. Three cases failed that test. The hooks for Cursor, Gemini CLI, Codex and OpenCode let
through any call they could not read, and half an emoji in a comment was enough (CP-43, High, fixed in PR 49). The kill switch did not turn
on when the disk was full (CP-46, fixed in PR 50). Protection can also shrink without a word: outside content is forgotten when it cannot
be recorded (CP-44), payments at the same time pass one limit (CP-47), and damaged settings files count as empty
after a restart (CP-48).

The High findings from stage 2 share one theme: the checks on the laptop are good at spotting a dangerous *command*, but an agent has
several other ordinary ways to do the same thing.

## How to read the severities

- **Who can use them.** CP-01 to CP-06, CP-18 and CP-43 need an agent that has been misled, a hostile repository or a hostile MCP server.
  That is the main adversary in `docs/THREAT_MODEL.md`. The only one that a stranger can
  use over the network is CP-35 (fixed), which blocks people but gives no access. CP-27 and CP-28 need control of the server first. CP-27 is still High because it
  breaks a protection the threat model promises for exactly that case, and it lasts after the server is cleaned up.
- **Why not Critical.** When Costorah raises no objection, the agent's own permission prompt still applies in its default
  mode. In auto-accept or bypass modes, or for tools the person has already allowed, nobody is asked.
- **Known limit.** Hooks are cooperative, as the README says. A program running as the same user can always reach
  these files directly. The hard lock (`aineb-run`) is the stronger control and was tested in stage 4 (strong on Linux; see below).

## Evidence and what was not tested

- **Run:** the full test suite (218 passed, 0 failed, 1 ignored, a known gap), about 170 checks listed in the results tables, 13.5 million fuzzing runs, Semgrep,
  Gitleaks, cargo-audit, cargo-deny, Trivy, OWASP ZAP, zizmor, shellcheck. Most of them used the real program, and
  some the real Claude Code and Gemini CLI.
- **Not tested:** macOS and Windows live (no machines), the live server (out of bounds), real Cursor and Codex, the full OpenCode
  program, real phones, Stripe itself, heavy load, CodeQL and Miri (not available or not run).
- **Always true:** no test shows that a system is secure. New kinds of attack text will get past text rules.

Every test, result and reason: [SECURITY_TEST_RESULTS.md](SECURITY_TEST_RESULTS.md).
Details, reproduction and fixes: [VULNERABILITY_REGISTER.md](VULNERABILITY_REGISTER.md).
Inside the hard lock: [OS_ENFORCEMENT_ASSESSMENT.md](OS_ENFORCEMENT_ASSESSMENT.md).
Compared with the documented threat model: [THREAT_MODEL.md](THREAT_MODEL.md).

## Stages

All eight are done: discovery; source and dependencies; data leakage and agent attacks; OS enforcement; identity,
signing and policy; server and infrastructure; failure behaviour; this report.
