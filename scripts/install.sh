#!/bin/sh
# Install Costorah's agent (aineb-agent) from the latest release, then start its guided setup.
#
#   curl -fsSL https://github.com/muhammedimrans/Costorah_Personal/releases/latest/download/install.sh | sh
#
# What it does: downloads the signed release manifest, checks its signature with OpenSSL 1.1.1+ (refusing a bad one,
# and refusing to go on without OpenSSL unless COSTORAH_ALLOW_UNSIGNED=1),
# downloads the prebuilt binary for this machine (nothing is compiled), checks its SHA-256 against the manifest, and
# puts it in ~/.local/bin (COSTORAH_BIN_DIR to change). Then it runs `aineb-agent setup`, which explains each step and
# asks before it changes anything (your agents' settings, the login service, your account).
#
# Arguments after `sh -s --` go to setup, e.g. `... | sh -s -- --yes` to take every default without asking.
# COSTORAH_NO_SETUP=1 installs only.
set -eu

REPO_URL="${COSTORAH_RELEASES:-https://github.com/muhammedimrans/Costorah_Personal/releases/latest/download}"
# filled in by the release workflow; empty in a checkout
RELEASE_PUBKEY="${COSTORAH_RELEASE_PUBKEY:-@RELEASE_PUBKEY@}"
BIN_DIR="${COSTORAH_BIN_DIR:-$HOME/.local/bin}"

say() { printf '%s\n' "$*"; }
die() { printf 'costorah install: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "needs $1"; }
need curl
case "$(uname -s)" in Linux) os=linux ;; Darwin) os=macos ;; *) die "only macOS and Linux for now" ;; esac
case "$(uname -m)" in x86_64|amd64) arch=x86_64 ;; arm64|aarch64) arch=aarch64 ;; *) die "unsupported CPU $(uname -m)" ;; esac
target="$os-$arch"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --proto '=https' --tlsv1.2 "$REPO_URL/manifest.json" -o "$tmp/manifest.json" || die "could not download the release manifest"

case "$RELEASE_PUBKEY" in
  ""|@*) say "This release is not signed yet (no release key in this script); skipping the signature check. The SHA-256 of the download is still checked." ;;
  *)
    curl -fsSL --proto '=https' --tlsv1.2 "$REPO_URL/manifest.json.sig" -o "$tmp/manifest.json.sig" || die "could not download the manifest signature"
    # macOS ships LibreSSL, which cannot check Ed25519 signatures; use Homebrew's OpenSSL when it is there
    ossl=""
    for o in openssl /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl; do
      if "$o" version 2>/dev/null | grep -q '^OpenSSL [13]'; then ossl=$o; break; fi
    done
    if [ -n "$ossl" ]; then
      # wrap the raw 32-byte key in the DER header for an Ed25519 public key
      { printf '\060\052\060\005\006\003\053\145\160\003\041\000'; printf '%s' "$RELEASE_PUBKEY" | base64 -d 2>/dev/null || printf '%s' "$RELEASE_PUBKEY" | base64 -D; } > "$tmp/pub.der"
      base64 -d < "$tmp/manifest.json.sig" > "$tmp/sig" 2>/dev/null || base64 -D < "$tmp/manifest.json.sig" > "$tmp/sig"
      "$ossl" pkeyutl -verify -pubin -keyform DER -inkey "$tmp/pub.der" -rawin -in "$tmp/manifest.json" -sigfile "$tmp/sig" >/dev/null 2>&1 \
        || die "the release signature does not match; not installing"
      say "Release signature checked."
    elif [ "${COSTORAH_ALLOW_UNSIGNED:-}" = 1 ]; then
      say "OpenSSL 1.1.1+ not found; skipping the signature check because COSTORAH_ALLOW_UNSIGNED=1 (the SHA-256 is still checked)."
    else
      die "the release signature cannot be checked without OpenSSL 1.1.1 or newer (on a Mac: brew install openssl@3, then run this again). To install without the check, run it with COSTORAH_ALLOW_UNSIGNED=1"
    fi ;;
esac

# an old signed manifest served again stops working once it expires (the agent's own updater checks the same)
expires=$(tr -d '\n' < "$tmp/manifest.json" | sed -n 's/.*"expires_at":\([0-9][0-9]*\).*/\1/p')
[ -n "$expires" ] || die "the release manifest has no expiry; not installing"
[ "$(date +%s)" -lt "$expires" ] || die "the release manifest has expired (an old copy may have been served); not installing"
entry=$(tr -d '\n' < "$tmp/manifest.json" | tr '{' '\n' | grep "\"target\":\"$target\"") || die "no release for $target yet"
url=$(printf '%s' "$entry" | sed 's/.*"url":"\([^"]*\)".*/\1/')
want=$(printf '%s' "$entry" | sed 's/.*"sha256":"\([0-9a-fA-F]*\)".*/\1/')
case "$url" in https://*) ;; *) die "refusing a non-https download" ;; esac
curl -fsSL --proto '=https' --tlsv1.2 "$url" -o "$tmp/aineb-agent" || die "could not download $url"
if command -v sha256sum >/dev/null 2>&1; then got=$(sha256sum "$tmp/aineb-agent" | cut -d' ' -f1); else got=$(shasum -a 256 "$tmp/aineb-agent" | cut -d' ' -f1); fi
[ "$got" = "$want" ] || die "checksum mismatch; not installing"

mkdir -p "$BIN_DIR"
chmod 755 "$tmp/aineb-agent"
# copy next to the target, then rename: replaces a copy that is running (the service) without "text file busy"
cp "$tmp/aineb-agent" "$BIN_DIR/.aineb-agent.new"
mv -f "$BIN_DIR/.aineb-agent.new" "$BIN_DIR/aineb-agent"
# `aineb-run CMD` is the Linux hard lock (the same program)
if [ "$(uname -s)" = Linux ]; then ln -sf aineb-agent "$BIN_DIR/aineb-run"; fi
say "Installed $BIN_DIR/aineb-agent ($("$BIN_DIR/aineb-agent" version 2>/dev/null || echo installed))."
case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *)
    case "${SHELL:-}" in */zsh) rc="$HOME/.zshrc" ;; *) rc="$HOME/.bashrc" ;; esac
    say "To type \`aineb-agent\` without its full path, add $BIN_DIR to your PATH (then open a new terminal):"
    say "  echo 'export PATH=\"$BIN_DIR:\$PATH\"' >> $rc" ;;
esac

if [ "${COSTORAH_NO_SETUP:-}" = 1 ]; then
  say "Next: run \`$BIN_DIR/aineb-agent setup\`."
  exit 0
fi
say ""
# `curl ... | sh` gives setup the script as its input, so ask on the terminal instead when there is one
if [ $# -gt 0 ] || [ -t 0 ]; then
  exec "$BIN_DIR/aineb-agent" setup "$@"
elif [ -r /dev/tty ] && (: < /dev/tty) 2>/dev/null; then
  exec "$BIN_DIR/aineb-agent" setup < /dev/tty
else
  say "No terminal to ask on. Next: run \`$BIN_DIR/aineb-agent setup\` (or \`... | sh -s -- --yes\` to take the defaults)."
fi
