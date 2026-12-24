# Security

## Report a problem

Please do not open a public issue for a security problem. Use **Report a vulnerability** on this repository's
[Security tab](https://github.com/muhammedimrans/Costorah_Personal/security/advisories/new). Only the maintainer sees
it. If that page is not there, open an issue titled "Security contact" without any details, and we reply with a private way
to send them.

It helps to say which version you use (`aineb-agent version`), your operating system, what you did, and what happened.
Please leave out real passwords, keys and personal data; made-up examples are enough.

You can expect a first answer within a week. We tell you when the problem is fixed, and name you in the release notes if
you like.

## What we fix

The newest release gets security fixes. `aineb-agent update` installs it, after checking its signature.

## Good to know

- Please test only on your own computer and your own account, never against app.costorah.com, personal.costorah.com or
  other people's accounts.
- [What Costorah protects against, and what it does not](docs/THREAT_MODEL.md) lists the known limits. A way around a
  rule that is not listed there is welcome as a report.
- The [security audit](security/) of the pre-beta version is public.
