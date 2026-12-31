# Costorah Personal: what is built, and what comes next

As of 31 December 2026, version 0.1.8. For individual developers and power users who run AI agents on their own computer, with
Windows, Linux or macOS.

## Principles

- **Local-first.** Prompts, files, tool output and the activity log stay on the laptop. The account server holds only what the
  [privacy policy](legal/PRIVACY.md) lists.
- **Say plainly where protection ends.** Hooks and the MCP proxy see what goes through them. A process that goes around them is
  stopped only inside the hard lock (`aineb-run`).
- **Ask rarely.** When Costorah has no objection, the agent's own prompts stay in charge. Costorah adds one set of rules across all
  agents, undo, phone approvals, a kill switch, protection of secrets and a log that shows tampering.
- **Nothing to host.** The app works by itself. Whoever wants the phone makes an account at app.costorah.com.

## Built

| Part | What works |
|---|---|
| Checks on the laptop | Built-in and own rules, what a conversation has read, spending limits, allowed hosts, decoy keys, protection of private papers |
| Agents | Claude Code, Cursor, Codex CLI, Gemini CLI, OpenCode, Grok Build; MCP servers, also those of Claude Desktop, through the proxy |
| Undo | Deleted and changed files come back from the terminal, the dashboard or the phone |
| Hard lock | Linux (namespaces, Landlock), macOS (Seatbelt), Windows 11 24H2 (Microsoft Execution Container) |
| Dashboard | Activity, questions, undo, rules, history, settings, alerts on the computer |
| Account | A code by e-mail, passkeys, recovery codes; phone approvals, remote kill switch, signed rules. Summaries and file names encrypted for your own browsers (from v0.1.6 on) |
| Install and update | One command, npm, Homebrew, `.deb`; signed updates; `doctor`, `verify` |
| Plans | Free, Pro and Power are in the code, switched off: everything is free during the beta. After that, each account has 30 days with every Pro feature, then goes on with Free |

## Next

- A real Mac: install and tests with real agents
- Signing with an Apple Developer ID, and code signing for Windows
- Opening sign-up, now by invite only ([launch checklist](LAUNCH.md))
- Finished privacy policy and terms
- A penetration test by someone outside the project
- Paid plans, once people can pay

## Not planned

- Running your own account server. The app needs none, and we don't support it
- Looking inside HTTPS traffic
- Rating skills or tools as "safe"
- Rules for a whole company. That is [Costorah for companies](https://costorah.com/)
