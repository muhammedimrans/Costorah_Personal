# Releasing

## One-time setup (maintainer)

1. Make the release key on your own machine: `scripts/release-keygen.sh release-key.pem`. Keep `release-key.pem`
   offline and backed up.
2. In the repository settings, add the printed public key as the Actions **variable** `RELEASE_PUBKEY`, and the whole
   PEM file as the Actions **secret** `RELEASE_SIGNING_KEY`.
3. Choose a licence (open question). The Homebrew formula's `license` line is a placeholder until then.

## Each release

1. Set the version in the root `Cargo.toml` (`[workspace.package] version`) and merge that.
2. Tag and push: `git tag v0.2.0 && git push origin v0.2.0`.
3. The Release workflow tests on Linux and macOS, builds `aineb-agent` for linux-x86_64, macos-aarch64 and
   macos-x86_64, and makes a **draft** release with the binaries, `manifest.json` and `.sig`, the `.deb`,
   `install.sh` (with the public key filled in), `costorah.rb` and `SHA256SUMS`.
4. Check the draft (the notes say if the manifest is not signed), then publish it. Built-in updates look at the
   latest published release.
5. Homebrew: copy `costorah.rb` into your tap repository (`homebrew-costorah`).

## The manifest expires

`manifest.json` carries a signed `expires_at`, 90 days after the release by default (`MANIFEST_DAYS` changes it).
Agents and `install.sh` refuse a manifest past it, so an old signed manifest served again cannot hold a laptop on an
old version unnoticed. If no new release is due before then, run the Release workflow again for the latest tag so
its manifest is signed with a fresh expiry; otherwise built-in updates and new installs stop with "expired".

## Done by hand, not by the workflow

- macOS signing and notarization need your Apple Developer ID: on a Mac, run `packaging/macos/build-pkg.sh` with
  `MACOS_SIGN_APP`, `MACOS_SIGN_INSTALLER` and `MACOS_NOTARY_PROFILE` set, and attach the `.pkg` to the draft. Unsigned
  binaries from the release page will be stopped by Gatekeeper until this is done.
- An apt repository for the `.deb` (for now people download it from the release page).
