#!/usr/bin/env bash
# Write the update manifest for a release.
#
#   scripts/make-manifest.sh VERSION BASE_URL DIR > manifest.json
#
# DIR holds the release binaries named aineb-agent-OS-ARCH (e.g. aineb-agent-linux-x86_64, or
# aineb-agent-windows-x86_64.exe, whose target is windows-x86_64); BASE_URL is where they
# will be downloaded from (e.g. https://github.com/OWNER/REPO/releases/download/v0.2.0).
#
# The manifest expires MANIFEST_DAYS days (default 90) after it is made: agents refuse it after that, so an old
# signed manifest cannot be replayed to keep a laptop on an old version. Make a release, or sign the manifest again,
# before it expires.
set -euo pipefail
ver="${1:?usage: make-manifest.sh VERSION BASE_URL DIR}"
base="${2:?}"
dir="${3:?}"
case "$base" in https://*) ;; *) echo "BASE_URL must be https" >&2; exit 1 ;; esac
sha() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
days="${MANIFEST_DAYS:-90}"
case "$days" in ''|*[!0-9]*) echo "MANIFEST_DAYS must be a whole number of days" >&2; exit 1 ;; esac
[ "$days" -ge 1 ] || { echo "MANIFEST_DAYS must be at least 1" >&2; exit 1; }
now=$(date +%s)
# the newest version whose notes call it a security update: someone who skipped it is told so, whatever came after
notes="${RELEASE_NOTES_DIR:-$(dirname "$0")/../docs/releases}"
security=""
for f in "$notes"/v*.md; do
  [ -f "$f" ] || continue
  if head -1 "$f" | grep -qi '^\*\*Security update'; then
    v=$(basename "$f" .md); v=${v#v}
    # not a version after this one, and the highest of the others
    if [ "$(printf '%s\n%s\n' "$v" "${ver#v}" | sort -V | tail -1)" = "${ver#v}" ]; then
      security=$(printf '%s\n%s\n' "$v" "$security" | sort -V | tail -1)
    fi
  fi
done
case "$security" in *[!0-9A-Za-z.-]*) echo "odd file name in $notes" >&2; exit 1 ;; esac
printf '{"v":1,"version":"%s","released_at":%s,"expires_at":%s,"security":"%s","files":[' "${ver#v}" "$now" "$((now + days * 86400))" "$security"
first=1
for f in "$dir"/aineb-agent-*; do
  name=$(basename "$f")
  case "$name" in *.deb|*.pkg|*.tar.gz|*.sig) continue ;; esac
  target=${name#aineb-agent-}
  target=${target%.exe}
  [ $first = 1 ] || printf ','
  first=0
  printf '{"target":"%s","url":"%s/%s","sha256":"%s"}' "$target" "${base%/}" "$name" "$(sha "$f")"
done
printf ']}\n'
