#!/usr/bin/env bash
# Build a macOS installer package from a release binary (run on a Mac).
#
#   packaging/macos/build-pkg.sh VERSION BINARY OUT_DIR
#
# Signing and notarization are done only when these are set (the Apple Developer ID and its password belong to the
# maintainer and are never stored in this repository):
#   MACOS_SIGN_APP        "Developer ID Application: NAME (TEAMID)"   signs the binary (hardened runtime)
#   MACOS_SIGN_INSTALLER  "Developer ID Installer: NAME (TEAMID)"     signs the .pkg
#   MACOS_NOTARY_PROFILE  a `xcrun notarytool store-credentials` profile name; notarizes and staples the .pkg
set -euo pipefail
ver="${1:?usage: build-pkg.sh VERSION BINARY OUT_DIR}"
ver="${ver#v}"
bin="${2:?}"
out="${3:?}"
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
chmod 755 "$root"
mkdir -p "$root/usr/local/bin" "$out"
cp "$bin" "$root/usr/local/bin/aineb-agent"
chmod 755 "$root/usr/local/bin/aineb-agent"
if [ -n "${MACOS_SIGN_APP:-}" ]; then
  codesign --force --options runtime --timestamp --sign "$MACOS_SIGN_APP" "$root/usr/local/bin/aineb-agent"
fi
# `aineb-run CMD` is the hard lock (the same program, Seatbelt on macOS)
ln -s aineb-agent "$root/usr/local/bin/aineb-run"
pkg="$out/costorah-$ver.pkg"
args=(--root "$root" --identifier com.costorah.agent --version "$ver" --install-location /)
if [ -n "${MACOS_SIGN_INSTALLER:-}" ]; then args+=(--sign "$MACOS_SIGN_INSTALLER"); fi
pkgbuild "${args[@]}" "$pkg"
if [ -n "${MACOS_NOTARY_PROFILE:-}" ]; then
  xcrun notarytool submit "$pkg" --keychain-profile "$MACOS_NOTARY_PROFILE" --wait
  xcrun stapler staple "$pkg"
fi
echo "built $pkg"
