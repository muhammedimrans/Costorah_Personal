# Releasing

## One-time setup (maintainer)

1. Make the release key on your own machine: `scripts/release-keygen.sh release-key.pem`. Keep `release-key.pem`
   offline and backed up.
2. In the repository settings (Settings > Secrets and variables > Actions), add the printed public key on the
   **Variables** tab as `RELEASE_PUBKEY` (a repository variable, not a secret and not an environment variable), and the
   whole PEM file, with its BEGIN and END lines, on the **Secrets** tab as `RELEASE_SIGNING_KEY`. The Release
   workflow's first job checks both and stops with a message saying what to change. Set both or neither: with the variable but not the
   secret, install.sh, install.ps1 and the npm package expect a signature the release does not have, and refuse to install.
   Until both are set, releases are unsigned: the installers check only the SHA-256 and say so, and built-in updates
   refuse them.
3. Licence: PolyForm Strict 1.0.0 (`LICENSE`). It is not on the SPDX list, so the Homebrew formula says
   `license :cannot_represent` (copy that line into the homebrew-costorah tap's formula too), the npm package says
   `"license": "SEE LICENSE IN LICENSE"` (the Release workflow copies `LICENSE` into the package), Cargo uses
   `license-file`, and the `.deb` installs it as `/usr/share/doc/costorah/copyright`.
4. For `npx costorah`: an npm account with two-factor sign-in, which owns the package name `costorah` once you
   publish it (the name was free on 19 Dec 2026).

## Each release

1. Set the version in the root `Cargo.toml` (`[workspace.package] version`), write what changed in
   `docs/releases/vX.Y.Z.md` (it becomes the start of the release notes), and merge that.
2. Tag and push: `git tag v0.2.0 && git push origin v0.2.0`.
3. The Release workflow tests on Linux (x86_64 and arm64), macOS and Windows, builds `aineb-agent` for linux-x86_64
   and linux-aarch64 (static musl builds, so they run on any distribution), macos-aarch64 and macos-x86_64 (built on
   the Apple-silicon runner) and windows-x86_64 (`aineb-agent-windows-x86_64.exe`), and makes a **draft** release with
   the binaries, `manifest.json` (and `.sig` when signed), the `.deb` files (amd64, arm64), `install.sh` and
   `install.ps1` (with the public key filled in), `costorah-VERSION.tgz` (the npm package), `costorah.rb` and
   `SHA256SUMS`.
4. Check the draft (the notes say if the manifest is not signed), then publish it. Built-in updates and
   `curl .../releases/latest/download/install.sh | sh` use the latest **published** release, so neither works
   while it is a draft. The same goes for the short addresses `https://personal.costorah.com/install.sh` and
   `/install.ps1`, which redirect there (`site/_redirects`; they go live when the site deploys from `main`).
5. npm: download `costorah-VERSION.tgz` from the release and run `npm publish costorah-VERSION.tgz` (npm asks for
   your second factor). Each npm version downloads the binaries of the GitHub release with the same version, so
   publish to npm only after the GitHub release is published.
6. Homebrew: copy `costorah.rb` into your tap repository, as `Formula/costorah.rb` in a public repository named
   `homebrew-costorah`. People then run `brew install muhammedimrans/costorah/costorah`, then `aineb-agent setup`.

## The first release

The version is already `0.1.0` in `Cargo.toml`, so:

```sh
git checkout main && git pull
git tag v0.1.0 && git push origin v0.1.0
```

Then steps 4 to 6. To try it before telling anyone: on a spare machine or VM, run the `curl ... | sh` line and
`aineb-agent doctor`.

## The manifest expires

`manifest.json` carries a signed `expires_at`, 90 days after the release by default (`MANIFEST_DAYS` changes it).
Agents and `install.sh` refuse a manifest past it, so an old signed manifest served again cannot hold a laptop on an
old version unnoticed. If no new release is due before then, run the Release workflow again for the latest tag so
its manifest is signed with a fresh expiry; otherwise built-in updates and new installs stop with "expired".

## Done by hand, not by the workflow

- macOS signing and notarization need your Apple Developer ID: on a Mac, run `packaging/macos/build-pkg.sh` with
  `MACOS_SIGN_APP`, `MACOS_SIGN_INSTALLER` and `MACOS_NOTARY_PROFILE` set, and attach the `.pkg` to the draft. Unsigned
  binaries downloaded in a browser from the release page are stopped by Gatekeeper until this is done. `install.sh` and
  `npx costorah` download with curl and Node, which do not mark files as downloaded, so they are not stopped (the
  workflow gives each macOS binary an ad-hoc signature, which Apple silicon needs to run it at all).
- Windows code signing needs a code-signing certificate (paid). Until then the .exe is unsigned: `install.ps1` and
  `npx costorah` download it with PowerShell and Node, which do not mark it as downloaded from the internet, so
  SmartScreen should not stop it there (not yet tried on a real PC); downloaded in a browser, SmartScreen and Defender
  may warn.
- An apt repository for the `.deb` (for now people download it from the release page).
