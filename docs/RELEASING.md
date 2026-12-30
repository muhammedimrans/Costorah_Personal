# Releasing

## One-time setup (maintainer)

1. Make the release key: `scripts/release-keygen.sh release-key.pem`, in memory (`/dev/shm` on Linux), send it straight into the
   environment (`gh secret set RELEASE_SIGNING_KEY --env release < release-key.pem`), save the printed public key as in step 3, and
   erase the file. No copy is needed: when the key is ever lost, the recovery key brings in a new one.
2. Make a second key, the **recovery key**, the same way: `scripts/release-keygen.sh recovery-key.pem`. Its private half
   never goes to GitHub or any other online place: keep it on a USB drive or on paper, somewhere else than the first one.
   It is only used when the release key is lost or stolen (see below).
3. In the repository settings:
   - **Settings > Environments**: make the environment `release`. Tick **Required reviewers** and add yourself, and under
     **Deployment branches and tags** allow only tags `v*`. Add the whole `release-key.pem`, with its BEGIN and END
     lines, as the environment secret `RELEASE_SIGNING_KEY`. If the same secret exists under **Secrets and variables >
     Actions**, delete it there: a repository secret can be read by any workflow on any branch, this one only by the
     last job of a release, after you approved it.
   - **Settings > Secrets and variables > Actions > Variables**: add the two public keys as `RELEASE_PUBKEY` and
     `RELEASE_RECOVERY_PUBKEY` (variables, not secrets).
   - **Settings > Rules > Rulesets**: protect the branch `main` (no force push, no deletion, changes only through a pull
     request, the CI checks must pass) and the tags `v*` (only you may create, change or delete them).
   - **Settings > Advanced Security**: turn on private vulnerability reporting, Dependabot alerts and secret scanning
     with push protection.

   `scripts/protect-github.sh` looks which of these are on, and `scripts/protect-github.sh on` switches on all that can be
   switched on without a key. It uses your own GitHub login (`gh auth login`). The Mac test is not one of the checks that a
   pull request must pass, because GitHub often has no free Mac; the release itself tests on one.

   The Release workflow stops with a message when a key is missing or wrong. It never makes an unsigned release, and it
   refuses a tag that is not on `main` or does not match the version in `Cargo.toml`.
4. Licence: PolyForm Strict 1.0.0 (`LICENSE`). It is not on the SPDX list, so the Homebrew formula says
   `license :cannot_represent` (copy that line into the homebrew-costorah tap's formula too), the npm package says
   `"license": "SEE LICENSE IN LICENSE"` (the Release workflow copies `LICENSE` into the package), Cargo uses
   `license-file`, and the `.deb` installs it as `/usr/share/doc/costorah/copyright`.
5. For `npx costorah`: an npm account with two-factor sign-in, which owns the package name `costorah` once you
   publish it (the name was free on 19 Dec 2026).

## Each release

1. Set the version in the root `Cargo.toml` (`[workspace.package] version`), write what changed in
   `docs/releases/vX.Y.Z.md` (it becomes the start of the release notes), and merge that. Start its first line with
   `**Security update` when the version closes a security problem: the signed manifest then says so, and dashboards of older
   versions show "Security update available", also to people who skip that version.
2. Tag and push: `git tag v0.2.0 && git push origin v0.2.0`.
3. The Release workflow tests on Linux (x86_64 and arm64), macOS and Windows, builds `aineb-agent` for linux-x86_64
   and linux-aarch64 (static musl builds, so they run on any distribution), macos-aarch64 and macos-x86_64 (built on
   the Apple-silicon runner) and windows-x86_64 (`aineb-agent-windows-x86_64.exe`), and makes a **draft** release with
   the binaries, `manifest.json` and its signature `manifest.json.sig`, the `.deb` files (amd64, arm64), `install.sh` and
   `install.ps1` (with the public key filled in), `costorah-VERSION.tgz` (the npm package), `costorah.rb` and
   `SHA256SUMS`.
   Before the last job runs, GitHub asks you to approve it (the `release` environment): approve only a release you
   started yourself.
4. Check the draft, then publish it. Built-in updates and
   `curl .../releases/latest/download/install.sh | sh` use the latest **published** release, so neither works
   while it is a draft. The same goes for the short addresses `https://personal.costorah.com/install.sh` and
   `/install.ps1`, which redirect there (`site/_redirects`; they go live when the site deploys from `main`).
5. npm: download `costorah-VERSION.tgz` from the release and run `npm publish costorah-VERSION.tgz` (npm asks for
   your second factor). Each npm version downloads the binaries of the GitHub release with the same version, so
   publish to npm only after the GitHub release is published.
6. Homebrew: copy `costorah.rb` into your tap repository, as `Formula/costorah.rb` in a public repository named
   `homebrew-costorah`. People then run `brew install muhammedimrans/costorah/costorah`, then `aineb-agent setup`.

The job `provenance` also asks GitHub to record that the programs were built by this workflow (`gh attestation verify`). It runs next
to the signing and does not stop the release when it fails.

`scripts/installs.sh` shows how often each release was downloaded, and a rough number of active copies when you run it regularly.
Costorah itself reports nothing.

## The first release

The version is already `0.1.0` in `Cargo.toml`, so:

```sh
git checkout main && git pull
git tag v0.1.0 && git push origin v0.1.0
```

Then steps 4 to 6. To try it before telling anyone: on a spare machine or VM, run the `curl ... | sh` line and
`aineb-agent doctor`.

## When the release key is lost or stolen

Agents accept a release signed with the release key or with the recovery key built into them. So:

1. Make a new release key and put it into the settings (step 3 above). Delete the old secret.
2. Raise the version and build a release as usual. It carries the new public key, and the workflow signs its manifest
   with the new key, which the installed agents do not know yet.
3. Offline, sign the draft's `manifest.json` with the recovery key: `scripts/release-sign.sh manifest.json
   recovery-key.pem`, and replace `manifest.json.sig` in the draft by the result, then publish. Installed agents take
   this one update through the recovery key. The one-line installers and the npm package know only the new release key,
   so they refuse this one release; publish the next release, signed as usual, soon after.
4. If the key was stolen, say so in the release notes and as a GitHub security advisory. A thief can sign updates for
   agents that have not updated yet, so ask people to update at once from the website.

Agents older than the first version with a recovery key only know the old release key: they must reinstall.

## The manifest expires

`manifest.json` carries a signed `expires_at`, 90 days after the release by default (`MANIFEST_DAYS` changes it).
Agents and `install.sh` refuse a manifest past it, so an old signed manifest served again cannot hold a laptop on an
old version unnoticed. If no new release is due before then, run the Release workflow again for the latest tag (under
"Use workflow from" choose the tag, not `main`: only tags may use the signing key) so
its manifest is signed with a fresh expiry; otherwise built-in updates and new installs stop with "expired".

## Done by hand, not by the workflow

- macOS signing and notarization need your Apple Developer ID: on a Mac, run `packaging/macos/build-pkg.sh` with
  `MACOS_SIGN_APP`, `MACOS_SIGN_INSTALLER` and `MACOS_NOTARY_PROFILE` set, and attach the `.pkg` to the draft. Unsigned
  binaries downloaded in a browser from the release page are stopped by Gatekeeper until this is done. `install.sh` and
  `npx costorah` download with curl and Node, which do not mark files as downloaded, so they are not stopped (the
  workflow gives each macOS binary an ad-hoc signature, which Apple silicon needs to run it at all).
- Windows code signing needs a code-signing certificate (paid). Until then the .exe is unsigned: `install.ps1` and
  `npx costorah` download it with PowerShell and Node, which do not mark it as downloaded from the internet, so
  SmartScreen does not stop it there (it installed on a real Windows 11 PC); downloaded in a browser, SmartScreen and Defender
  may warn.
- An apt repository for the `.deb` (for now people download it from the release page).
