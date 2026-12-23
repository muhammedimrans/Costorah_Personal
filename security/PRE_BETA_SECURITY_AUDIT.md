# Pre-beta security audit of Costorah Personal

- Audited code: commit `3fb54c7` (`main`).
- Status: **stage 2 of 8 complete** (2026-12-23). This is not the final assessment.
- No product code, configuration or live system was changed. All tests ran in a scratch copy with throwaway home folders.

## Result so far

**Not ready for public beta.** Stage 2 confirmed 6 High, 6 Medium, 4 Low and 1 Informational finding, and no Critical one.
The High findings share one theme: the checks on the laptop are good at spotting a dangerous *command*, but an agent has
several other ordinary ways to do the same thing.

| ID | Severity | Finding |
|---|---|---|
| CP-01 | High | An agent can loosen or switch off protection with Costorah's own command line |
| CP-02 | High | A project's own settings file can switch Costorah's hooks off |
| CP-03 | High | MCP tools and tools Costorah does not know are not checked for protected files or dangerous commands |
| CP-04 | High | File protection compares the path as written, so links and `..` get past it |
| CP-05 | High | A malicious MCP server can get changed or poisoned tools past inspection |
| CP-06 | High | Search tools return credentials and Costorah's own token without a question |
| CP-07 | Medium | The config guard accepts hooks that only look like Costorah's |
| CP-08 | Medium | MCP server instructions, resources and prompts are not inspected |
| CP-09 | Medium | Spending limits can be passed with a small first amount |
| CP-10 | Medium | Two MCP servers starting together can lose tool pins |
| CP-11 | Medium | The release signing key is kept in GitHub, not offline as documented |
| CP-12 | Medium | Important files are missing from the protected lists |
| CP-13 | Low | Gemini tools that take several addresses or files are only partly checked |
| CP-14 | Low | Secret detection has size and splitting limits |
| CP-15 | Low | Supply-chain settings can be tightened |
| CP-16 | Low | Draft privacy text promises controls that do not exist |
| CP-17 | Informational | Code hygiene |

Details, reproduction and fixes: [VULNERABILITY_REGISTER.md](VULNERABILITY_REGISTER.md).
Evidence, and what was not tested: [SECURITY_TEST_RESULTS.md](SECURITY_TEST_RESULTS.md).
How this compares with the documented threat model: [THREAT_MODEL.md](THREAT_MODEL.md).

## How to read the severities

- **Who can use them.** CP-01 to CP-06 need an agent that has been misled, a hostile repository or a hostile MCP server.
  That is the main adversary in `docs/THREAT_MODEL.md`. None was found that a stranger can use over the network; the
  server side is not tested until stage 6.
- **Why not Critical.** When Costorah raises no objection, the agent's own permission prompt still applies in its default
  mode. In auto-accept or bypass modes, or for tools the person has already allowed, nobody is asked.
- **Known limit.** Hooks are cooperative, as the README says. A program running as the same user can always reach
  these files directly. The hard lock (`aineb-run`) is the stronger control and is tested in stage 4.

## Release blockers

Fix and retest CP-01 to CP-06 before a public beta. CP-11 should be decided before the first public release, because the
key is hard to change afterwards.

## Suggested order of fixes

1. CP-01 and CP-06, which are small changes to the policy.
2. CP-04 and CP-03 together: resolve paths once, then apply the same file and command checks to every tool.
3. CP-02 and CP-07: check every settings file that can switch hooks off, and compare hooks exactly.
4. CP-05, CP-08 and CP-10 in the MCP proxy.
5. The rest.

Several of these change enforcement behaviour, so each needs the owner's approval first.

## Stages

| Stage | Status |
|---|---|
| 1. Discovery and architecture | Done |
| 2. Source code and dependencies | Done (this report) |
| 3. Data leakage and agent attacks | Not started |
| 4. OS enforcement and bypass | Not started |
| 5. Identity, signing, policy engine | Not started |
| 6. API, database, infrastructure | Not started |
| 7. Failure, resilience, regression | Not started |
| 8. Final report | Not started |

`DATA_LEAKAGE_ASSESSMENT.md` and `OS_ENFORCEMENT_ASSESSMENT.md` will be added by stages 3 and 4. No readiness percentage is
given yet, because most areas are untested.
