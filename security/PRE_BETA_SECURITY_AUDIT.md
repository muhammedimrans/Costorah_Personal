# Pre-beta security audit of Costorah Personal

- Audited code: `3fb54c7` in stage 2, `53c6286` in stage 3, `798691e` (`main`, with the CP-18 fix) in stage 4,
  `f202aaa` in stage 5.
- Status: **stage 5 of 8 complete** (2026-12-23). This is not the final assessment.
- The audit itself changed no product code. The fixes for the six High findings were approved by the owner afterwards.
- No live system or production configuration was touched. Attack tests used throwaway home folders.

## Result so far

**Not ready for public beta.** Stages 2 to 5 confirmed 33 findings: 8 High, 16 Medium, 8 Low and 1 Informational, and no
Critical one. (The stage 4 version said 12 Medium; the correct number then was 11.) Five High findings are fixed and merged (PR 45) but not yet released. CP-02 is partly fixed: one case
needs managed settings. CP-18, new in stage 3, is High and fixed in PR 46.

Stage 3 found that Costorah handles ordinary web requests well once it knows a conversation is risky. The gaps are in
noticing the risk (CP-20) and in ways out that do not look like web requests (CP-19). The hard lock closed every direct way out that was
tried, but it leaves credentials readable (CP-21). Stage 4 then tested the hard lock itself on Linux and found it
strong: every escape tried was refused. Two smaller weaknesses turned up (CP-25, CP-26), neither a blocker.

Stage 5 found the signatures themselves sound: each one was refused for any other action, account or key. The weaknesses
are in what people are asked to sign and in what happens around it. Someone who controls the server can use an ordinary
sign-in to make a laptop trust their passkey (CP-27) or show one action and have another approved (CP-28). Spending
limits and allow rules can also remove questions the person expects (CP-29 to CP-31), and the activity log can be
rewritten if its checkpoint file is deleted (CP-32).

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
| CP-27 | High | A breached server can turn a sign-in into a vouch for the intruder's passkey | Open |
| CP-28 | Medium | A breached server can show one action and have another approved | Open |
| CP-29 | Medium | Spending limits set on the web can remove the question before a payment | Open |
| CP-30 | Medium | A spending limit cancels the person's own "ask" rule | Open |
| CP-31 | Medium | "Always allow" for one command also allows whatever is chained after it | Open |
| CP-32 | Medium | The activity log can be rewritten without a key once the checkpoint file is deleted | Open |
| CP-33 | Low | Long commands are cut in the question the person answers | Open |

Details, reproduction and fixes: [VULNERABILITY_REGISTER.md](VULNERABILITY_REGISTER.md).
Where data can leave: [DATA_LEAKAGE_ASSESSMENT.md](DATA_LEAKAGE_ASSESSMENT.md).
Inside the hard lock: [OS_ENFORCEMENT_ASSESSMENT.md](OS_ENFORCEMENT_ASSESSMENT.md).
Evidence, and what was not tested: [SECURITY_TEST_RESULTS.md](SECURITY_TEST_RESULTS.md).
How this compares with the documented threat model: [THREAT_MODEL.md](THREAT_MODEL.md).

## How to read the severities

- **Who can use them.** CP-01 to CP-06 and CP-18 need an agent that has been misled, a hostile repository or a hostile MCP server.
  That is the main adversary in `docs/THREAT_MODEL.md`. None was found that a stranger can use over the network; the
  server side is not tested until stage 6. CP-27 and CP-28 need control of the server first. CP-27 is still High because it
  breaks a protection the threat model promises for exactly that case, and it lasts after the server is cleaned up.
- **Why not Critical.** When Costorah raises no objection, the agent's own permission prompt still applies in its default
  mode. In auto-accept or bypass modes, or for tools the person has already allowed, nobody is asked.
- **Known limit.** Hooks are cooperative, as the README says. A program running as the same user can always reach
  these files directly. The hard lock (`aineb-run`) is the stronger control and was tested in stage 4 (strong on Linux; see below).

## Release blockers

1. Decide whether setup should offer managed settings. They close the rest of CP-02 and also stopped CP-18 in testing.
2. Release the fixes for CP-01 to CP-06 and CP-18.
3. Decide CP-11 before the first public release, because the key is hard to change afterwards.
4. Fix CP-27, or turn off accepting vouches, before phone approvals are offered to the public.

## Suggested order for the open findings

1. CP-27 and CP-11, then CP-29, CP-30 and CP-31, which are small changes.
2. CP-20, CP-19 and CP-23: the leak routes.
3. CP-21 and CP-25 in the hard lock, and CP-26.
4. CP-08 and CP-10 in the MCP proxy, and CP-07 in the config guard.
5. CP-32, CP-12 and CP-09, then CP-28 and the Low findings.

Several of these change enforcement behaviour, so each needs the owner's approval first.

## Stages

| Stage | Status |
|---|---|
| 1. Discovery and architecture | Done |
| 2. Source code and dependencies | Done |
| 3. Data leakage and agent attacks | Done |
| 4. OS enforcement and bypass | Done |
| 5. Identity, signing, policy engine | Done |
| 6. API, database, infrastructure | Not started |
| 7. Failure, resilience, regression | Not started |
| 8. Final report | Not started |

No readiness percentage is
given yet, because most areas are untested.
