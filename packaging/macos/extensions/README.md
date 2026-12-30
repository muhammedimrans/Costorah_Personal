# Costorah Guard for macOS

Two system extensions and the app that installs them. They close the gap that hooks leave on macOS: programs an
agent starts (curl, python, node, a shell script) are not seen by the hooks.

- **Network filter** (`NetworkFilter/`, Network Extension content filter): connections from Claude Code, Cursor's
  agent and everything they start may only go to hosts on `aineb-agent egress`, on ports 80 and 443. The host name
  comes from the system, or from the TLS server name or HTTP Host header in the first bytes, and must resolve to the
  address the connection really goes to. Loopback is allowed. Mode `off` turns it off. Other apps are not touched.
- **Endpoint Security client** (`EndpointSecurity/`): the same processes may not write, replace, delete, link or
  create agent config files (`.claude/settings*.json`, `.cursor/hooks.json`, `.cursor/mcp.json`, `.mcp.json`, `.codex/hooks.json`, Costorah's OpenCode plugin, Claude
  Desktop's config) or Costorah's files and program, may not read `secrets.json`, `device.key` or `phone-key.json`, and may not signal
  the Costorah service.
- **Costorah Guard.app** (`HostApp/`): asks macOS to install both, turns the filter on, and sends it the allowlist from
  `aineb-agent ext policy` (checked every minute while it runs).

## Status

Written and compiled in CI (`build.sh --check`, macOS), with the decision code tested on its own
(`Shared/Tests/main.swift`). **It cannot ship or be tested end to end yet**: macOS only loads these extensions when
they are signed with entitlements that Apple grants to a developer account. Until then nothing here runs on a Mac.

Guesses to check on the first signed build:

- The filter's sandbox lets it look up processes (`proc_pidpath`, `sysctl`) to find their parents.
- With `passBytes: 0`, the filter is handed the same first bytes again plus more (a TLS ClientHello split across
  packets).
- The host app can install extensions as an app with no window (`LSUIElement`).
- The kernel open flags (`FWRITE`, `O_APPEND`, `O_TRUNC`) are the values in `EndpointSecurity/main.swift`.
- Cursor's own helpers are left alone, but commands they start are guarded, including Cursor's own `git` calls.

Known limits: a guarded process can reach any local service on loopback (a local proxy would carry it further);
UDP is refused unless the system gives a host name (QUIC to a listed host still works); DNS queries go through the
system and are not filtered; one policy per Mac, from the user who runs the app.

## What Khan needs to do

1. **Request the Endpoint Security entitlement** from Apple, as the Account Holder, through the request form linked
   from <https://developer.apple.com/documentation/endpointsecurity>. Describe Costorah as a security tool that keeps
   AI agents from changing their own config files. Apple reviews this by hand. The network filter needs no request:
   Developer ID accounts can use content filters.
2. In Certificates, Identifiers & Profiles, create three App IDs: `com.costorah.guard` (System Extension, Network
   Extensions, App Groups), `com.costorah.guard.filter` (Network Extensions, App Groups) and `com.costorah.guard.es`
   (Endpoint Security, once Apple grants it). Add the App Group `TEAMID.com.costorah.guard`.
3. Create a **Developer ID** provisioning profile for each App ID, and have a "Developer ID Application" certificate
   in your keychain.
4. On a Mac with Xcode, build, sign and notarize:

   ```sh
   TEAM_ID=ABCDE12345 \
   SIGN_IDENTITY="Developer ID Application: Your Name (ABCDE12345)" \
   HOST_PROFILE=~/Downloads/Costorah_Guard.provisionprofile \
   FILTER_PROFILE=~/Downloads/Costorah_Guard_Filter.provisionprofile \
   ES_PROFILE=~/Downloads/Costorah_Guard_ES.provisionprofile \
   NOTARY_PROFILE=costorah-notary \
   packaging/macos/extensions/build.sh
   ```

   (`xcrun notarytool store-credentials costorah-notary` once beforehand.) Build `aineb-agent` with
   `cargo build --release --features macos-extensions` so the app can read the allowlist.
5. Copy `build/Costorah Guard.app` to `/Applications` and open it. Approve both extensions in System Settings >
   General > Login Items & Extensions, allow the content filter when asked, and give "Costorah Guard Endpoint
   Security" Full Disk Access (System Settings > Privacy & Security). Add the app to Login Items so it keeps the
   allowlist in step.
6. Check: `aineb-agent ext status` lists both extensions as activated, and
   `log stream --predicate 'subsystem BEGINSWITH "com.costorah.guard"'` shows blocked connections and writes when
   Claude Code runs `curl https://example.com` or `echo x >> ~/.claude/settings.json`.

To remove: `"/Applications/Costorah Guard.app/Contents/MacOS/Costorah Guard" --deactivate`, then delete the app.
