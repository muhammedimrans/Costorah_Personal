# Threat model: audit notes

The product's threat model is [docs/THREAT_MODEL.md](../docs/THREAT_MODEL.md). This page lists only where the audit found
that the code or practice differed from it, at `3fb54c7` (stage 2), `53c6286` (stage 3), `798691e` (stage 4), `f202aaa` (stage 5) and `b7ac764` (stage 6). CP-01 and CP-03 to CP-06 have
since been fixed and merged, and CP-02 partly. It will be extended in later stages.

| What the model relies on | What was found |
|---|---|
| A misled agent cannot change its guardrails | It can, through Costorah's command line, links, MCP tools or a project's settings file (CP-01 to CP-04) |
| An uninspected MCP tool list is never passed on (stated in the code, `mcpproxy.rs:161`) | It is, when the reply id or the text is malformed (CP-05) |
| A changed tool is caught by its pin | Not when the list skips inspection or the pin was lost (CP-05, CP-10) |
| The release key is offline | It is in GitHub Actions secrets (CP-11) |
| The hook talks only to Costorah on this computer | A project's settings could point it elsewhere (CP-18, fixed in PR 46) |
| A conversation that read outside content is treated more strictly | Only for web and MCP tools; files and shell output count only if the scanner recognises an attack (CP-20) |
| Data goes only to allowed hosts | Name lookups, raw sockets and similar are not recognised by the hooks (CP-19). The hard lock blocks them, but allowed hosts accept uploads (CP-21) |
| Hooks are cooperative; the hard lock is the strong control | Agrees with the code. Stage 4 confirmed the Linux hard lock is strong; its proxy reaches private addresses (CP-25) |
| A breached server cannot add its own approver | It could, once the person signed in or used their passkey on it (CP-27, fixed in PR 48) |
| A breached server cannot approve calls | It cannot sign, but it can show the person a different action from the one they approve (CP-28) |
| Settings from the web can only tighten protection | True for rules, not for spending limits (CP-29) |
| Checkpoints show a changed activity log | Only while the checkpoint file is there, and not for the newest records (up to 31) (CP-32) |
| The kill switch reaches every laptop of the account | Not a laptop that someone removed with an old session (CP-37), and not while the server is frozen or crashed (CP-36, CP-39, CP-41) |
| Recovery gets the account back from a thief | It signs out the thief's browser, but a stolen passkey keeps working (CP-34) |
| One account cannot reach another | Confirmed in stage 6 |

## Adversaries to add

- **The outsider who only wants to be in the way**, with no account, who uses shared limits to keep others out (CP-35).
- **The hostile repository.** Files in a cloned project (agent settings, environment variables, links) act before the agent does anything wrong.
- **The hostile MCP server that breaks the protocol on purpose**, to exploit differences between the proxy and the client.

## Questions for later stages

- Answered in stage 5: a breached server can show one action on the phone and have another approved (CP-28).
- Should the hard lock's proxy refuse private and internal addresses, not only loopback and metadata? (CP-25)
- What does the hook decide when web rules take many seconds to compile? (CP-39, stage 7)
- Can two payments at once both fit under one limit? (stage 7)
- What does the hook decide when the service crashes in the middle of a check? (stage 7)
