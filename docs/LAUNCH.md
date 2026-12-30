# Costorah Personal: beta and launch checklist

State: 30 December 2026. **(Khan)** marks decisions and accounts that only he can make. [PLAN.md](PLAN.md) says what is built.

## Where we stand

| | State |
|---|---|
| Released version | 0.1.5 |
| Account server | Running at app.costorah.com |
| Sign-up | **By invite only** (`COSTORAH_SIGNUP=invite`): nobody can make an account without a code. The app itself needs none |
| Plans | Off. Everything is free |
| Payments | None yet |

## Done

- [x] Account server on Google Cloud, with a limit for each client and daily snapshots kept for 7 days
- [x] Release key and recovery key, protections on GitHub, five releases
- [x] Real agents on Windows 11 and on Linux: Claude Code, Codex CLI, Cursor, Grok Build, OpenCode
- [x] The desktop apps of Cursor, Claude and ChatGPT, tried by hand
- [x] Approve, refuse and put a file back on a real phone
- [x] Sign-up with a code by e-mail, passkey now or later, new code, 24 hours of safety when a passkey is added or removed
- [x] What agents want and names of deleted files are encrypted on the laptop, unreadable on the server (from v0.1.6 on)
- [x] Prices on the [plans page](https://personal.costorah.com/plans)
- [x] Website, documents and this list say the same

## Before the beta starts

- [ ] Update the account server first, then release the version with the newest fixes (its phone part needs the new server)
- [ ] **(Khan)** Update the server, so that it writes no visitor log, and delete the old log files
- [ ] **(Khan)** Add, remove and keep a passkey with Windows Hello on the running server
- [ ] **(Khan)** Check that the codes by e-mail arrive at Gmail and Outlook, not in spam
- [ ] **(Khan)** Decide: codes for invited people, or open sign-up. Without a code nobody can use the phone part, although the website
      has a button for it
- [ ] **(Khan)** Uptime check for `/healthz`, and one try to restore a backup
- [ ] Install and test on a real Mac
- [ ] **(Khan)** Lawyer: [privacy policy](legal/PRIVACY.md), [terms](legal/TERMS.md), use at work; to be done when the company is registered
- [ ] **(Khan)** Pick the testers: 20 to 50 developers who use an agent daily, on Windows, Linux and macOS

## What to send each tester

1. The install command for their system from [personal.costorah.com/install](https://personal.costorah.com/install). Setup does the rest.
2. Their invite link, if they want their phone: `https://app.costorah.com/?invite=CST-XXXX-XXXX-XXXX`.
3. How to tell us: `aineb-agent false-alarm last` when a question was not needed, `aineb-agent feedback` when something is wrong.
   Issues on GitHub are public.

## During the beta (4 weeks)

| Need | What to use |
|---|---|
| Make codes | `sudo costorah-admin invite create --count 30 --days 28 --note "wave 1"`; `invite list`, `invite revoke CODE` |
| How is it going? | `sudo costorah-admin stats`: accounts, laptops seen this week, phone approvals, invites used. Counts only |
| How many installs? | `scripts/installs.sh`: downloads and a rough number of active copies, from GitHub's public counts |
| An install is broken | the tester runs `aineb-agent doctor`; it names each problem and its fix |
| Pause or open sign-up | `COSTORAH_SIGNUP=closed` or `open`; accounts that exist keep working |

Every week: read the reports; a false alarm that comes more than once becomes a better rule with a test, and an install problem that
`doctor` did not see becomes a new check. Fixes go out as releases.

## Gates for launch

- [ ] Under 1 question for 200 tool calls in the testers' reports
- [ ] No install problem that `doctor` cannot explain
- [ ] **(Khan)** Penetration test by an outside company; the [threat model](THREAT_MODEL.md) is its input
- [ ] **(Khan)** Legal pages finished
- [ ] **(Khan)** Signed programs for macOS and Windows
- [ ] **(Khan)** For paid plans only: people can pay, and renewals and refunds are written down

## Launch day

1. `COSTORAH_SIGNUP=open` in `/etc/costorah/cloud.env`, then `sudo systemctl restart costorah-cloud`.
2. Change "needs an invite code" on the website and in the README.
3. Release and Homebrew are up to date; publish the launch post.
4. Only when people can pay: your own plan key first, then `COSTORAH_PLANS=on`. Every account then has 30 free days of Pro.
5. Watch `costorah-admin stats` and `journalctl -u costorah-cloud` for the first day.
