# Pre-beta security audit of Costorah Personal: final report

- Status: **all 8 stages complete** (2026-12-23). Final check on `649656f` (`main`).
- Audited code: `3fb54c7` in stage 2, `53c6286` in stage 3, `798691e` in stage 4, `f202aaa` in stage 5, `b7ac764` in
  stages 6 and 7.
- The audit itself changed no product code. The fixes were each approved by the owner. After the final report, five more
  were made for v0.1.1 (CP-34, CP-35, CP-36, CP-45 and CP-46) and are included below.
- No live system or production configuration was touched. Attack tests used throwaway home folders.

> **Update, 2026-12-23:** the owner asked for every remaining finding to be closed. PR 55 does that for v0.1.2, as far as code can. v0.1.2 was published on 2026-12-24.
> The sections up to "Findings" describe that version. The rest is kept as written during the audit.

## Decision

**An invited beta is reasonable once v0.1.2 is published and the server is updated. A public beta should wait for the list
below**, which is about things that code cannot settle.

| | Critical | High | Medium | Low | Info | Total |
|---|---|---|---|---|---|---|
| Found | 0 | 9 | 26 | 13 | 1 | 49 |
| Fixed in v0.1.1 | 0 | 8 | 5 | 0 | 0 | 13 |
| Fixed in PR 55, for v0.1.2 | 0 | 1 | 19 | 12 | 1 | 33 |
| Fixed in code, GitHub settings remain | 0 | 0 | 1 (CP-11) | 1 (CP-15) | 0 | 2 |
| Limited, cannot be closed in code | 0 | 0 | 1 (CP-28) | 0 | 0 | 1 |

## What remains, in one place

**For the owner to do, in settings:**

1. GitHub: move the signing key into the `release` environment with approval, protect `main` and the release tags, make the
   offline recovery key, turn on private reports and Dependabot alerts ([steps](../docs/RELEASING.md)). Until then CP-11 stands.
2. Server: run `deploy/gcp/update.sh`, set up mail, keep an encrypted copy of the signing key outside Google Cloud, and add
   the uptime alarm ([steps](../deploy/gcp/README.md)).
3. On each computer with Claude Code: accept the managed hooks in setup (CP-02).

**What code cannot close:**

- **Text checks** (CP-14, CP-19, CP-24) know many disguises and ways out, never all. The hard lock is the stronger control.
- **Allowed hosts take uploads** (CP-21), also from inside the hard lock.
- **The approval page comes from the server** (CP-28), so whoever breaks into the server decides what it shows.
- **A program that runs as the person** can reach the person's files, the log's key included (CP-32).

## Executive assessment

Costorah's idea is sound: a separate program on the laptop decides, whatever the model believes. The design does not depend on
a model noticing an attack, and the tests did not either. The signatures, the separation between accounts and the Linux
hard lock held against everything that was tried.

The audit found the weak side at the edges: other ways to do the same thing, outside content that was not noticed, and
protection that shrank silently when something broke. Those edges are now covered by code and tests.

People should still be told plainly that the hooks reduce risk and do not contain a determined attack. The hard lock is
the control to use for work that matters.

## Readiness estimate

The estimate of 61% was for v0.1.1. It is not repeated for v0.1.2: whoever wrote the fixes should not grade them. What can be
said is what was run: the attacks behind the findings, repeated on Linux on v0.1.1 and on the new version
([results](SECURITY_TEST_RESULTS.md)).

## Before a public beta

1. The settings under "What remains".
2. A test by hand on a real Mac and a real Windows 11 PC. Only automatic tests ran there.
3. A review by someone outside the project, and a lawyer for the privacy text and the terms.

For the invited beta: start with Claude Code, which was tested most, and ask testers to use the hard lock and to keep production
credentials off the test machine.

## Findings

CP-01 and CP-03 to CP-06 were fixed in PR 45, CP-18, CP-27 and CP-43 in PR 46, 48 and 49, five Medium findings in PR 50, and the
rest in PR 55.

| ID | Severity | Finding | Status |
|---|---|---|---|
| CP-01 | High | An agent can loosen or switch off protection with Costorah's own command line | Fixed |
| CP-02 | High | A project's own settings file can switch Costorah's hooks off | Fixed (PR 55), with managed hooks |
| CP-03 | High | MCP tools and tools Costorah does not know are not checked for protected files or dangerous commands | Fixed |
| CP-04 | High | File protection compares the path as written, so links and `..` get past it | Fixed |
| CP-05 | High | A malicious MCP server can get changed or poisoned tools past inspection | Fixed |
| CP-06 | High | Search tools return credentials and Costorah's own token without a question | Fixed |
| CP-07 | Medium | The config guard accepts hooks that only look like Costorah's | Fixed (PR 55) |
| CP-08 | Medium | MCP server instructions, resources and prompts are not inspected | Fixed (PR 55) |
| CP-09 | Medium | Spending limits can be passed with a small first amount | Fixed (PR 55) |
| CP-10 | Medium | Two MCP servers starting together can lose tool pins | Fixed (PR 55) |
| CP-11 | Medium | The release signing key is kept in GitHub, not offline as documented | Fixed in code (PR 55); GitHub settings remain |
| CP-12 | Medium | Important files are missing from the protected lists | Fixed (PR 55) |
| CP-13 | Low | Gemini tools that take several addresses or files are only partly checked | Fixed (PR 55) |
| CP-14 | Low | Secret detection has size and splitting limits | Fixed (PR 55) |
| CP-15 | Low | Supply-chain settings can be tightened | Fixed in code (PR 55); GitHub settings remain |
| CP-16 | Low | Draft privacy text promises controls that do not exist | Fixed (PR 55) |
| CP-17 | Informational | Code hygiene | Fixed (PR 55) |
| CP-18 | High | A project's settings can point Costorah's hook at another service | Fixed (PR 46) |
| CP-19 | Medium | Only web-style exits count as sending data | Fixed (PR 55) |
| CP-20 | Medium | Outside content from files or the shell is not treated as outside content | Fixed (PR 55) |
| CP-21 | Medium | The hard lock leaves many credentials readable, and allowed hosts accept uploads | Fixed (PR 55) |
| CP-22 | Low | A new conversation starts with a clean record | Fixed (PR 55) |
| CP-23 | Medium | Common password forms stay in the log and the phone approval text | Fixed (PR 55) |
| CP-24 | Low | Decoy credentials miss simple disguises | Fixed (PR 55) |
| CP-25 | Medium | The hard lock's proxy can reach private and internal network addresses | Fixed (PR 55) |
| CP-26 | Low | On Linux a protected settings file that does not exist yet can be written inside the box | Fixed (PR 55) |
| CP-27 | High | A breached server can turn a sign-in into a vouch for the intruder's passkey | Fixed (PR 48) |
| CP-28 | Medium | A breached server can show one action and have another approved | Limited (PR 55); cannot be closed in code |
| CP-29 | Medium | Spending limits set on the web can remove the question before a payment | Fixed (PR 55) |
| CP-30 | Medium | A spending limit cancels the person's own "ask" rule | Fixed (PR 55) |
| CP-31 | Medium | "Always allow" for one command also allows whatever is chained after it | Fixed (PR 55) |
| CP-32 | Medium | The activity log can be rewritten without a key once the checkpoint file is deleted | Fixed (PR 55) |
| CP-33 | Low | Long commands are cut in the question the person answers | Fixed (PR 55) |
| CP-34 | Medium | A passkey or a signed-in browser cannot be taken away from an account | Fixed in PR 50 |
| CP-35 | Medium | One stranger can block sign-up and recovery for everyone, and sign-in for a known address | Fixed in PR 50 |
| CP-36 | Medium | A slow mail provider freezes the whole server | Fixed in PR 50 |
| CP-37 | Medium | An old browser session can remove a laptop, and nobody is told | Fixed (PR 55) |
| CP-38 | Low | The Pause button for a laptop does nothing | Fixed (PR 55) |
| CP-39 | Medium | A rule with a slow pattern freezes the server | Fixed (PR 55) |
| CP-40 | Low | Payment events can be lost or applied in the wrong order | Fixed (PR 55) |
| CP-41 | Low | One internal crash can stop the server, and nothing raises an alarm | Fixed (PR 55); alarm to be set up |
| CP-42 | Low | Deployment settings can be tightened | Fixed (PR 55); server to be updated |
| CP-43 | High | Costorah's check for Cursor, Gemini CLI, Codex and OpenCode lets through what it cannot read | Fixed (PR 49) |
| CP-44 | Medium | Costorah forgets outside content when a tool result cannot be recorded | Fixed (PR 55) |
| CP-45 | Medium | With the service stopped or busy, blocks and the kill switch become questions | Fixed in PR 50 |
| CP-46 | Medium | The kill switch does not turn on when the disk is full | Fixed in PR 50 |
| CP-47 | Medium | Several payments at once pass one spending limit | Fixed (PR 55) |
| CP-48 | Medium | Damaged settings files silently drop protection after a restart | Fixed (PR 55) |
| CP-49 | Low | A full disk or power cut can stop the service from starting until someone repairs the log | Fixed (PR 55) |

## What each stage showed

Written during the audit, before the fixes in PR 55.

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
