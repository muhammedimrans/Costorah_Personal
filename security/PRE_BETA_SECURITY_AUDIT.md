# Pre-beta security audit of Costorah Personal

- Audited code: `3fb54c7` in stage 2, `53c6286` in stage 3, `798691e` (`main`, with the CP-18 fix) in stage 4,
  `f202aaa` in stage 5, `b7ac764` in stages 6 and 7.
- Status: **stage 7 of 8 complete** (2026-12-23). This is not the final assessment.
- The audit itself changed no product code. The fixes for the six High findings were approved by the owner afterwards.
- No live system or production configuration was touched. Attack tests used throwaway home folders.

## Result so far

**Not ready for public beta.** Stages 2 to 7 confirmed 49 findings: 9 High, 26 Medium, 13 Low and 1 Informational, and no
Critical one. (The stage 4 version said 12 Medium; the correct number then was 11.) Five High findings are fixed and merged (PR 45) but not yet released. CP-02 is partly fixed: one case
needs managed settings. CP-18, new in stage 3, is High and fixed in PR 46.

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
injection. The weaknesses are in taking access back and in staying up. A lost passkey or a copied session cannot be
removed (CP-34), and an old session can quietly remove a laptop (CP-37). One stranger can block sign-up, recovery or a
known person's sign-in (CP-35), and a slow mail provider or a costly rule freezes the server for everyone (CP-36, CP-39).

Stage 7 broke Costorah on purpose. With Claude Code, a stopped, frozen or crashed service never let a call through
silently: the person was asked. Three cases fail that test. The hooks for Cursor, Gemini CLI, Codex and OpenCode let
through any call they cannot read, and half an emoji in a comment is enough (**CP-43, High, open**). The kill switch does not turn
on when the disk is full (CP-46). Protection can also shrink without a word: outside content is forgotten when it cannot
be recorded (CP-44), payments at the same time pass one limit (CP-47), and damaged settings files count as empty
after a restart (CP-48).

The High findings from stage 2 share one theme: the checks on the laptop are good at spotting a dangerous *command*, but an agent has
several other ordinary ways to do the same thing.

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
| CP-34 | Medium | A passkey or a signed-in browser cannot be taken away from an account | Open |
| CP-35 | Medium | One stranger can block sign-up and recovery for everyone, and sign-in for a known address | Open |
| CP-36 | Medium | A slow mail provider freezes the whole server | Open |
| CP-37 | Medium | An old browser session can remove a laptop, and nobody is told | Open |
| CP-38 | Low | The Pause button for a laptop does nothing | Open |
| CP-39 | Medium | A rule with a slow pattern freezes the server | Open |
| CP-40 | Low | Payment events can be lost or applied in the wrong order | Open |
| CP-41 | Low | One internal crash can stop the server, and nothing raises an alarm | Open |
| CP-42 | Low | Deployment settings can be tightened | Open |
| CP-43 | High | Costorah's check for Cursor, Gemini CLI, Codex and OpenCode lets through what it cannot read | Open |
| CP-44 | Medium | Costorah forgets outside content when a tool result cannot be recorded | Open |
| CP-45 | Medium | With the service stopped or busy, blocks and the kill switch become questions | Open |
| CP-46 | Medium | The kill switch does not turn on when the disk is full | Open |
| CP-47 | Medium | Several payments at once pass one spending limit | Open |
| CP-48 | Medium | Damaged settings files silently drop protection after a restart | Open |
| CP-49 | Low | A full disk or power cut can stop the service from starting until someone repairs the log | Open |

Details, reproduction and fixes: [VULNERABILITY_REGISTER.md](VULNERABILITY_REGISTER.md).
Where data can leave: [DATA_LEAKAGE_ASSESSMENT.md](DATA_LEAKAGE_ASSESSMENT.md).
Inside the hard lock: [OS_ENFORCEMENT_ASSESSMENT.md](OS_ENFORCEMENT_ASSESSMENT.md).
Evidence, and what was not tested: [SECURITY_TEST_RESULTS.md](SECURITY_TEST_RESULTS.md).
How this compares with the documented threat model: [THREAT_MODEL.md](THREAT_MODEL.md).

## How to read the severities

- **Who can use them.** CP-01 to CP-06, CP-18 and CP-43 need an agent that has been misled, a hostile repository or a hostile MCP server.
  That is the main adversary in `docs/THREAT_MODEL.md`. The only one that a stranger can
  use over the network is CP-35, which blocks people but gives no access. CP-27 and CP-28 need control of the server first. CP-27 is still High because it
  breaks a protection the threat model promises for exactly that case, and it lasts after the server is cleaned up.
- **Why not Critical.** When Costorah raises no objection, the agent's own permission prompt still applies in its default
  mode. In auto-accept or bypass modes, or for tools the person has already allowed, nobody is asked.
- **Known limit.** Hooks are cooperative, as the README says. A program running as the same user can always reach
  these files directly. The hard lock (`aineb-run`) is the stronger control and was tested in stage 4 (strong on Linux; see below).

## Release blockers

1. Fix CP-43, or do not offer Cursor, Gemini CLI, Codex and OpenCode in the beta until it is fixed.
2. Decide whether setup should offer managed settings. They close the rest of CP-02 and also stopped CP-18 in testing.
3. Release the fixes for CP-01 to CP-06, CP-18 and CP-27.
4. Decide CP-11 before the first public release, because the key is hard to change afterwards.

Not strict blockers, but advised before people outside are invited: CP-34, CP-35 and CP-36. They decide whether a tester
can recover from a stolen device, and whether one person can stop the beta for the rest.

## Suggested order for the open findings

1. CP-43, then CP-46 and CP-45, so that the kill switch and the blocks hold when something fails.
2. CP-34 to CP-37 and CP-39 on the server.
3. CP-44, CP-47 and CP-48.
4. CP-11, then CP-29, CP-30 and CP-31, which are small changes.
5. CP-20, CP-19 and CP-23: the leak routes.
6. CP-21 and CP-25 in the hard lock, and CP-26.
7. CP-08 and CP-10 in the MCP proxy, and CP-07 in the config guard.
8. CP-32, CP-12 and CP-09, then CP-28 and the Low findings.

Several of these change enforcement behaviour, so each needs the owner's approval first.

## Stages

| Stage | Status |
|---|---|
| 1. Discovery and architecture | Done |
| 2. Source code and dependencies | Done |
| 3. Data leakage and agent attacks | Done |
| 4. OS enforcement and bypass | Done |
| 5. Identity, signing, policy engine | Done |
| 6. API, database, infrastructure | Done |
| 7. Failure, resilience, regression | Done |
| 8. Final report | Not started |

No readiness percentage is
given yet, because it belongs in the final report.
