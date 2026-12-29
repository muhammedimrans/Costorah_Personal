> **DRAFT. Not legal advice and not ready to publish.** Written by an AI assistant from how the code works today, for a
> lawyer to review. Names, addresses, the legal entity, governing law, and the data-protection rules that apply
> (for example GDPR, India's DPDP Act, CCPA) must be filled in and checked before this goes live.

# Costorah privacy policy (draft)

Last updated: [DATE]

[COMPANY NAME] ("we") makes Costorah, a tool that checks what AI coding agents do on your computer. This policy says
what we collect, why, and what you can do about it.

## The short version

- Costorah works on your computer. Your prompts, files, commands, tool output and activity log stay there. We never
  receive them.
- If you create an account, we keep your e-mail address, your passkeys' public keys, your devices' names and public
  keys, the rules and limits you set on the web, short summaries of requests you approve or deny on your phone (kept
  30 days), the names of deleted files that you can put back from your phone (kept 8 days), and your plan.
- Payments are handled by Stripe. We never see your card number.
- We don't sell your data and we don't use it for advertising.

## What runs only on your computer

The Costorah agent, its rules, its activity log, its keys, and everything your AI agents read or write. Without an
account, nothing is sent to us. Exception: if updates are on, the agent downloads the release list from our release
host (currently GitHub), which sees your IP address like any download.

## What we keep if you have an account

| What | Why | How long |
|---|---|---|
| E-mail address | to identify your account and send codes for signing up and signing in, and notices about your account | until you delete your account |
| Passkey public keys and their names | to let you sign in and approve requests | until you remove them or delete your account |
| Each device's name, platform, public key, and when it last checked in | to show your devices and send them your rules | until you remove the device or delete your account |
| Rules and spending limits you set on the web | to send them to your devices | until you change them or delete your account |
| Approval requests: the tool, a short summary (up to 480 characters, for example the command), a hash of the action, your answer | so your phone can show what you are approving | 30 days |
| Deleted files that can be put back: the file's name, the project folder's name, the agent and the time, and which ones you asked for. Never what is in a file | so you can put them back from your phone | 8 days |
| Kill-switch state | to stop your agents everywhere | until you delete your account |
| Push notification addresses of your browsers | to wake your phone; the notification itself carries no details | until you turn notifications off or delete your account |
| Plan, how long it lasts and where it came from (free days, a plan key, a purchase), Stripe customer and subscription ids, subscription status | billing | until you delete your account; Stripe keeps payment records as long as tax and accounting law requires [CHECK] |
| Web sign-in sessions, sign-up codes, request nonces | security | minutes to 30 days |
| Server logs (IP address, time, request path without the part after `?`) | security and running the service | [N] days [CHECK] |

Note that a summary can contain things from your command, such as a file path or a host name. Turn phone approvals off
(`phone_approvals: false`) if you don't want any summary to leave your computer, or only the names of deleted files (`phone_undo: false`).

## Who else processes data

- **Stripe** (payments), if you buy a plan: [link to Stripe's privacy policy].
- **Your browser's push service** (Google, Mozilla, Microsoft or Apple), if you turn on notifications. It sees that a
  notification was sent, not what it is about.
- **Our hosting provider**: [NAME, REGION].
- **E-mail delivery**: [NAME].

## Your choices and rights

You can see and change your devices, passkeys, rules and limits on the web. You can delete a device at any time. To
delete your account, sign in, open **Account** and choose **Delete account**. That ends a paid plan and removes everything
in the table above from our database at once. Daily backups still hold it for up to 7 days, and Stripe keeps its own
record of payments. The log on your own computer stays there until you delete it.

Depending on where you live, you may have the right to access, correct, delete or export your data, and to complain to a
data-protection authority. Contact [EMAIL].

## Security

Passkeys instead of passwords; everything we send to your devices is signed; approvals are checked on your own
computer; data is encrypted in transit. See `docs/THREAT_MODEL.md` for details.

## Children

Costorah is not meant for children under [16 / the age required where you live].

## Changes

We will post changes here and, for important ones, e-mail you.

## Contact

[COMPANY NAME, ADDRESS, EMAIL]
