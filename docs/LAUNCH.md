# Costorah: private beta and launch

Phase 6 of [the plan](PLAN.md): a private beta with 20–50 developers for four weeks, fix the false alarms and install
problems it finds, then open sign-up with Free and Pro. The code for this is in place; the steps marked **(Khan)** are
decisions or accounts only Khan can make.

## What is built for the beta

| Need | What to use |
|---|---|
| Only invited people can sign up | `COSTORAH_SIGNUP=invite` on the cloud, codes from `costorah-cloud invite create` |
| Send someone straight to sign-up | `https://YOUR-CLOUD/?invite=CST-XXXX-XXXX-XXXX` fills the code in |
| Stop a code (leaked, wrong person) | `costorah-cloud invite revoke CODE-or-ID` (`invite list` shows ids) |
| See how the beta is going | `costorah-cloud stats`: accounts, laptops seen this week, plans, phone approvals, invites used. Counts only |
| How many installs are there? | `scripts/installs.sh`: downloads per release and a rough number of active copies, from GitHub's public counts. Costorah reports nothing itself |
| A tester's install is broken | the tester runs `aineb-agent doctor`; it names each problem and the command that fixes it |
| Find the false alarms | testers run `aineb-agent false-alarm last` (or press "Not needed" on the dashboard) when a question was not needed |
| Collect problems and ideas | testers run `aineb-agent feedback` (or use "This laptop" on the dashboard) and send the [form on GitHub](https://github.com/muhammedimrans/Costorah_Personal/issues/new/choose) themselves. The report holds the doctor's checks, counts, tool names and program names (`git push`), never arguments, project folders, rules or output, and nothing is sent by Costorah. Issues are public |
| Weekly counts | `aineb-agent report` prints the counts alone |
| Open sign-up at launch | `COSTORAH_SIGNUP=open`; leave `COSTORAH_STRIPE_PRICE_POWER` unset to sell only Free and Pro |
| Pause new sign-ups | `COSTORAH_SIGNUP=closed`; existing accounts keep working |

Invite codes look like `CST-7K2M-9QXD-4FTB`. Only their SHA-256 is stored. Each has a number of uses
(`--uses`, default 1) and an expiry (`--days`, default 30). A use is spent when the person proves their e-mail
address; if they then give up before making a passkey, the use is gone (guess: simpler than holding it, and codes are
cheap to make).

## Before the beta starts

- [ ] **(Khan)** Choose where the cloud runs and its domain (any host that runs one binary behind TLS; see the README)
      - A ready test setup for Google Cloud (one VM, nginx with the per-IP limit below, Let's Encrypt, msmtp,
        daily disk snapshots) is in [deploy/gcp](../deploy/gcp/README.md)
- [ ] **(Khan)** Set up e-mail sending for sign-up codes (`COSTORAH_MAIL`, a sendmail-compatible relay)
- [ ] **(Khan)** Put a per-client request limit in the reverse proxy in front of the cloud (for example 30 requests a
      minute per IP, an IPv6 /64 as one, on `/v1/signup/*`, `/v1/login/*`, `/v1/recover/*` and `/v1/device/code`), and
      have it set `X-Forwarded-For` to the client's address: the cloud's own caps (`COSTORAH_MAX_*`, see `Limits` in
      `crates/costorah-cloud/src/lib.rs`) use it to give each client its own share
- [x] **(Khan)** Make the release key and the recovery key, switch on the protections (`scripts/protect-github.sh`), cut the first release (`docs/RELEASING.md`)
- [ ] **(Khan)** Apple Developer ID signing and notarization for the macOS package
- [ ] **(Khan)** Stripe account in test mode; webhook pointed at `/v1/stripe/webhook`
- [ ] **(Khan)** Legal review of `docs/legal/PRIVACY.md` and `docs/legal/TERMS.md`; beta terms if the lawyer wants them
- [ ] Run the live Claude Code test (`scripts/live-test.sh`) on a real macOS and a real Linux install. **Not done yet**
- [ ] Check on a real Cursor install what Cursor does with the hook's `allow` answer, which Costorah sends when it has
      no objection (does Cursor still show its own approval prompt, or skip it?). **Not done yet**
- [ ] Deploy with `COSTORAH_SIGNUP=invite`; check `costorah-cloud stats` answers
- [ ] **(Khan)** Pick the testers (20–50 developers who use Claude Code or Cursor daily, on macOS and Linux)
- [ ] Make one code per tester: `costorah-cloud invite create --count 30 --days 28 --note "beta wave 1"`

## What to send each tester

1. Their invite link.
2. The install line from the release page (or Homebrew / .deb).
3. Three commands: `aineb-agent install claude-code` (or `cursor`), `aineb-agent service install`, `aineb-agent doctor`.
4. How to give feedback: when Costorah asks about something it did not need to, run `aineb-agent false-alarm last`;
   when something is wrong, run `aineb-agent feedback`. Say that issues on GitHub are public, and that they need a
   GitHub account.

## During the beta (4 weeks)

Weekly:

- `costorah-cloud stats`: are invited people signing up, connecting a laptop and still active after a week?
- Read the reports. For each pattern that testers mark as a false alarm more than once, decide: change the built-in
  rule in `crates/aineb-agent/src/policy.rs` (with a corpus test in `corpus_tests.rs`), or leave it and document the
  allow rule people can add.
- Install problems: anything `aineb-agent doctor` did not catch gets a new check.
- Ship fixes as releases; testers get them through `aineb-agent update` or their package manager.

## Gates for launch

- [ ] Under 1 question per 200 tool calls across the testers' reports (the Phase 1 aim, now measured on real use)
- [ ] No open install problem that `doctor` cannot explain
- [ ] External penetration test passed **(Khan arranges; `docs/THREAT_MODEL.md` is its input)**
- [ ] Live Claude Code test and Cursor default-allow verified on real installs
- [x] **(Khan)** Prices set (on the plans page)
- [ ] **(Khan)** People can pay (a payment company, or Stripe live with `COSTORAH_STRIPE_LIVE=yes`), and real mail works on the server
- [ ] **(Khan)** Website and launch post

## Launch day

1. Use your own plan key (`key create --plan unlimited`). Then set `COSTORAH_PLANS=on`, or `COSTORAH_STRIPE_LIVE=yes` with the live key and
   live price ids. Every account now has 7 free days of Pro.
2. Set `COSTORAH_SIGNUP=open` and restart the cloud.
3. Cut the release and update the Homebrew tap.
4. Watch `costorah-cloud stats` and the server log for the first day.
