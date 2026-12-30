> **DRAFT, not legal advice.** Written from what the code does (30 December 2026). Before it counts, a lawyer has to check it,
> and these are still missing: the legal name and address behind Costorah and the minimum age.

# Costorah privacy policy (draft)

Last updated: 30 December 2026

This policy is about Costorah Personal: the app on your computer, and the optional account at app.costorah.com. It says what we
keep, why, for how long, and what you can do about it.

## The short version

- Costorah works on your computer. Your prompts, files, commands, tool output and activity log stay there. We never
  receive them.
- You don't need an account. Without one, nothing about you or your work is sent to us.
- What your agents want to do and the names of deleted files are encrypted on your laptop (from app version 0.1.6 on). Only your
  own browsers can open them. We can't.
- If you make an account, we keep only what it needs: see the table below. What belongs to a single request is deleted by
  itself, after 30 days at the latest.
- We keep no log of visits to app.costorah.com.
- We don't sell your data and we don't use it for advertising. There are no trackers.

## What runs only on your computer

The Costorah app, its rules, its activity log, its keys, and everything your AI agents read or write. Once a day the app asks
GitHub, where our releases are, whether there is a new version (you can switch this off). GitHub sees your IP address, as with any
download.

## What we keep if you have an account

| What | Why | How long |
|---|---|---|
| E-mail address | to know your account, and to send codes and notices about it | until you delete your account |
| Passkey public keys and their names | to let you sign in and approve requests | until you remove them (a removal takes 24 hours) or delete your account |
| Recovery codes, scrambled so that we can't read them | to let you back in when every passkey is lost | until you make new ones or delete your account |
| Each laptop's name, system, public key, and when it last checked in | to show your laptops and send them your rules | until you remove the laptop or delete your account |
| A scrambled form of your computer's own system number, never the number itself | so one laptop can't be connected to two accounts | until you remove the laptop or delete your account |
| Rules and spending limits you set on the web | to send them to your laptops | until you change them or delete your account |
| Approval requests: the agent and tool, a short summary (up to 480 characters, for example the command), a hash, your answer. The tool and the summary are **encrypted, we can't read them** (*) | so your phone can show what you are approving | 30 days |
| Deleted files that can be put back: the file's name, the project folder's name, the agent and the time, and which ones you asked for. Never what is in a file. The names are **encrypted, we can't read them** (*) | so you can put them back from your phone | 8 days |
| The public keys of your browsers that may open them, and your laptops' keys, encrypted for those browsers | so your browsers can read what we can't | until you sign out there or delete your account |
| Kill switch: on or off | to stop your agents everywhere | until you delete your account |
| Push notification addresses of your browsers | to wake your phone; the notification itself carries no details | until you turn notifications off or delete your account |
| Your plan, how long it lasts and where it came from | to give you what your plan has | until you delete your account |
| Signed-in browsers | so you stay signed in | up to 30 days (1 day if you signed in with a code by e-mail) |
| Codes by e-mail, scrambled, and that a code was sent to an address | to check the code, and against floods of mail | the code 15 minutes, the note 24 hours |

(*) From app version 0.1.6 on. An older version sends the summary and the names readable; your account shows which laptop still does.

**No visitor log.** Our server does not write down who visited which page. To stop floods of requests it holds IP addresses in
memory for a short time, and a scrambled form of them for a few minutes.

A summary can contain things from your command, such as a file path or a host name. Known kinds of keys and passwords are
removed on your computer before it is sent. Turn phone approvals off under Settings on the dashboard if you don't want any summary to
leave your computer; you can switch off the names of deleted files there too.

## Who can see it

**What your agents want to do and the names of deleted files: only you.** Your laptop encrypts them, and only browsers that you unlocked
with your passkey can open them. Nobody who looks into our database or its backups can read them, and we can't hand them to anybody.

**What we can see:** your e-mail address, the names of your laptops, the rules and limits you set on the web, your plan, and when a
request was made and answered. The account doesn't work without them. We look at them only when you ask for help or the law makes us.

**The limit of this:** the page that opens the texts comes from our server. Somebody who breaks into the server and changes that page could
make it send away what it shows. Your laptop itself checks every approval, whatever the server does.

## Who else processes data

- **Google Cloud** runs our server, in Mumbai, India.
- **Resend** delivers our e-mails with codes and notices, and keeps them for up to 30 days. **Cloudflare** forwards what
  you write to support@costorah.com to our mailbox at **Google** (Gmail).
- **Your browser's push service** (Google, Mozilla, Microsoft or Apple), if you turn on notifications. It sees that a
  notification was sent, not what it is about.
- **Payments:** we don't take any yet. Before we do, this policy will name the payment company.

## Your choices and rights

You can see and change your laptops, passkeys, rules and limits on the web, and remove a laptop at any time. To
delete your account, sign in, open **Account** and choose **Delete account**. That removes everything
in the table above from our database at once, except the note that a code was sent, which goes after 24 hours. Daily backups still hold
it for up to 7 days. The log on your own computer stays there until you delete it.

Depending on where you live, you may have the right to access, correct, delete or export your data, and to complain to a
data-protection authority. Contact support@costorah.com.

## Security

Passkeys instead of passwords; everything we send to your laptops is signed; approvals are checked on your own
computer; data is encrypted on its way. The [threat model](../THREAT_MODEL.md) has the details.

## Children

Costorah is not meant for people under [AGE].

## Changes

We will post changes here and, for important ones, e-mail you.
