# Threat model: audit notes

The product's threat model is [docs/THREAT_MODEL.md](../docs/THREAT_MODEL.md). This page lists only where stage 2 found that
the code or practice differed from it at `3fb54c7`. CP-01 and CP-03 to CP-06 have since been fixed on this branch and
CP-02 partly. It will be extended in later stages.

| What the model relies on | What was found |
|---|---|
| A misled agent cannot change its guardrails | It can, through Costorah's command line, links, MCP tools or a project's settings file (CP-01 to CP-04) |
| An uninspected MCP tool list is never passed on (stated in the code, `mcpproxy.rs:161`) | It is, when the reply id or the text is malformed (CP-05) |
| A changed tool is caught by its pin | Not when the list skips inspection or the pin was lost (CP-05, CP-10) |
| The release key is offline | It is in GitHub Actions secrets (CP-11) |
| Hooks are cooperative; the hard lock is the strong control | Agrees with the code. The hard lock is tested in stage 4 |

## Adversaries to add

- **The hostile repository.** Files in a cloned project (agent settings, links) act before the agent does anything wrong.
- **The hostile MCP server that breaks the protocol on purpose**, to exploit differences between the proxy and the client.

## Questions for later stages

- Can a project's settings change the environment of Costorah's own hook (its `env` block)? (stage 3)
- Could a breached server show one action on the phone and have another one approved? (stage 5)
- Can two payments at once both fit under one limit? (stage 7)
- What does the hook decide when the service crashes in the middle of a check? (stage 7)
