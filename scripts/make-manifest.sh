#!/usr/bin/env bash
# Write the update manifest for a release.
#
#   scripts/make-manifest.sh VERSION BASE_URL DIR > manifest.json
#
# DIR holds the release binaries named aineb-agent-OS-ARCH (e.g. aineb-agent-linux-x86_64); BASE_URL is where they
# will be downloaded from (e.g. https://github.com/OWNER/REPO/releases/download/v0.2.0).
set -euo pipefail
ver="${1:?usage: make-manifest.sh VERSION BASE_URL DIR}"
base="${2:?}"
dir="${3:?}"
case "$base" in https://*) ;; *) echo "BASE_URL must be https" >&2; exit 1 ;; esac
sha() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
printf '{"v":1,"version":"%s","released_at":%s,"files":[' "${ver#v}" "$(date +%s)"
first=1
for f in "$dir"/aineb-agent-*; do
  name=$(basename "$f")
  case "$name" in *.deb|*.pkg|*.tar.gz|*.sig) continue ;; esac
  target=${name#aineb-agent-}
  [ $first = 1 ] || printf ','
  first=0
  printf '{"target":"%s","url":"%s/%s","sha256":"%s"}' "$target" "${base%/}" "$name" "$(sha "$f")"
done
printf ']}\n'
