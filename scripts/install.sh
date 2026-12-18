#!/bin/sh
# Install Costorah's agent (aineb-agent) from the latest release.
#
#   curl -fsSL https://github.com/muhammedimrans/Costorah_Personal/releases/latest/download/install.sh | sh
#
# What it does: downloads the signed release manifest, checks its signature with OpenSSL 1.1.1+ (refusing a bad one,
# and refusing to go on without OpenSSL unless COSTORAH_ALLOW_UNSIGNED=1),
# downloads the binary for this machine, checks its SHA-256 against the manifest, and puts it in ~/.local/bin
# (COSTORAH_BIN_DIR to change). It does not touch your agents' settings; it prints the next steps instead.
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
curl -fsSL --proto '=https' --tlsv1.2 "$REPO_URL/manifest.json.sig" -o "$tmp/manifest.json.sig" || die "could not download the manifest signature"

case "$RELEASE_PUBKEY" in
  ""|@*) say "No release key in this script; skipping the signature check (the SHA-256 is still checked)." ;;
  *)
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
mv "$tmp/aineb-agent" "$BIN_DIR/aineb-agent"
# `aineb-run CMD` is the Linux hard lock (the same program)
if [ "$(uname -s)" = Linux ]; then ln -sf aineb-agent "$BIN_DIR/aineb-run"; fi
say "Installed $BIN_DIR/aineb-agent ($("$BIN_DIR/aineb-agent" version 2>/dev/null || echo installed))."
case ":$PATH:" in *":$BIN_DIR:"*) ;; *) say "Add $BIN_DIR to your PATH." ;; esac
say ""
say "Next:"
say "  aineb-agent service install        # start it now and at every login"
say "  aineb-agent install claude-code    # guard Claude Code"
say "  aineb-agent install cursor         # guard Cursor"
say "  aineb-agent mcp wrap               # guard your MCP servers"
