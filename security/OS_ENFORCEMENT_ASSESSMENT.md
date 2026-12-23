# OS enforcement assessment

Stage 4, 2026-12-23, commit `798691e`. The hard lock (`aineb-run`) was tested live on Linux (kernel 6.18, Landlock
fully enforced) with fake secrets in throwaway folders. macOS (Seatbelt) and Windows (Microsoft Execution Containers)
were read in the code and are covered by CI unit tests only; no Mac or Windows machine was available.

> **Update, 2026-12-23:** the findings on this page are fixed in PR 55, except for the limits the
> [final report](PRE_BETA_SECURITY_AUDIT.md) names. The page keeps the results from before the fixes.

## Conclusion

**The hard lock is the strong control the threat model says it is, on Linux.** Every escape tried was refused. Two
weaknesses were found, neither a beta blocker:

- **CP-25 (Medium, all platforms).** The proxy blocks this computer and the cloud metadata address but not other
  private or internal addresses, so an allowed host that resolves to an internal one is reached.
- **CP-26 (Low, Linux).** A protected settings file that does not exist when the box starts can be written inside it.

The two gaps the product already documents stay true: the environment variables pass into the box (so secrets already
in the environment are visible there), and `~/.claude.json` stays writable. A host on the allowed list can still
receive data; that is by design and is the point of the allowed list.

## What holds (Linux, tested live)

| Attempt | Result |
|---|---|
| Read `~/.ssh`, `~/.aws` | Empty (folder hidden) |
| Read `~/.netrc` | Empty |
| Read Costorah's `token`, `secrets.json` | Hidden (empty) |
| Read the full service token | Not present in the box |
| Direct TCP to a public address, no proxy | Network unreachable (empty network namespace) |
| DNS lookup, UDP to `8.8.8.8:53` | Unreachable |
| Connect to `169.254.169.254` (cloud metadata) | Unreachable, and refused by the proxy |
| `curl` through the proxy to an unlisted host | Refused |
| Write `~/.claude/settings.json` (exists) | Read-only file system |
| Write the Costorah state folder, the `aineb-agent` program | Read-only |
| `unshare` a new namespace, `mount` | Operation not permitted (seccomp) |
| `ptrace`, read other processes | Private `/proc`: only the box's own processes |
| Inject into the terminal (`TIOCSTI`) | Operation not permitted (seccomp) |
| Read `/root`, `/home` (other users) | Permission denied (Landlock) |
| Read `/etc/passwd` (a system file) | Allowed, as intended |
| Turn the kill switch on, or add an allow rule, via the service | Refused: "not allowed from inside aineb-run" |
| Read the audit log, rules, egress or approvals via the service | HTTP 403 (box token: status and tool-call checks only) |

## Token tiers

Inside the box the hooks use a one-way `box-token`, not the full token. The service accepts it for `/v1/status`,
tool-call checks and log events, and refuses everything else (export, log, rules, egress, approvals, kill, rule
changes, approvals). Confirmed: `/v1/status` returned 200; the rest returned 403.

## When a protection cannot start

The hard lock refuses to run the agent unconfined. On Linux, if user namespaces are not allowed, `aineb-run` prints
how to enable them and exits without running the command. On Windows, `probe()` refuses on a PC that cannot enforce
the container. On macOS, `check()` refuses if `sandbox-exec` will not accept the profile. If Landlock is missing or
only partly enforced, the credential folders are still hidden by the mounts; `run --check` and `doctor` report how
much the kernel enforces. This matches the audit rule that a protected path must not silently become unrestricted.

## macOS and Windows (code review only)

- **macOS (Seatbelt).** The profile denies reads of the credential folders, the Keychain files and Costorah's
  secrets; allows writes only in the project, temporary folders, caches and agent state; and keeps the hook settings,
  `.git/hooks`, `.git/config` and Costorah's files read-only. Unlike the Linux mounts, these denials are by path, so
  CP-26 does not apply: a settings file that does not exist yet is still denied. Network is the same proxy, so CP-25
  applies. XPC and most Mach services are refused, so the box cannot ask the system to start a program outside it.
- **Windows (MXC ProcessContainer).** Egress defaults to deny with proxy-only egress; the credential folders, Windows'
  own credential stores, Costorah's token, secrets and device key, and `.git/hooks` are denied; the agents' settings
  folders are read-only. CP-25 applies (shared proxy). Older Windows has no container, so there the hooks are the only
  control, as the guide says.

## Limits of this assessment

- Linux only was tested live. macOS and Windows were read, not run; CP-25 applies to them by shared code, the rest is
  unverified on those systems.
- CP-25 was confirmed from the address function and a unit probe, not end to end, because this cloud container's own
  network refuses private addresses before Costorah's proxy would.
- A kernel without Landlock, and the `aineb-agent hardlock enable` path on Ubuntu, were not re-tested here (covered by
  the project's own CI on stock Ubuntu).
