#!/bin/sh
# Tests install.sh's own Ed25519 check (the bc one, used where OpenSSL cannot check Ed25519, as on a stock Mac)
# against scripts/ed25519-vectors.txt: RFC 8032's test vectors, a manifest signed by OpenSSL, and changed copies.
#
#   scripts/test-ed25519.sh
#
# Needs bc, perl and sha512sum or shasum (all on macOS; on Linux, bc may need installing).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# the functions exactly as install.sh has them
sed -n '/^# >>> ed25519-bc/,/^# <<< ed25519-bc/p' "$here/install.sh" > "$work/verify.sh"
[ -s "$work/verify.sh" ] || { echo "FAIL: no ed25519-bc block in install.sh" >&2; exit 1; }
# shellcheck disable=SC1091
. "$work/verify.sh"
unhex() { perl -0777 -pe 's/([0-9a-fA-F]{2})/chr hex $1/ge'; }
n=0
while read -r expect name pub msg sig; do
  case "$expect" in good|bad) ;; *) continue ;; esac
  printf '%s' "$pub" | unhex > "$work/pub"
  printf '%s' "$sig" | unhex > "$work/sig"
  if [ "$msg" = - ]; then : > "$work/msg"; else printf '%s' "$msg" | unhex > "$work/msg"; fi
  if ed25519_bc_verify "$work/pub" "$work/sig" "$work/msg"; then got=good; else got=bad; fi
  [ "$got" = "$expect" ] || { echo "FAIL: $name: expected $expect, got $got" >&2; exit 1; }
  n=$((n + 1))
done < "$here/ed25519-vectors.txt"
[ "$n" -ge 20 ] || { echo "FAIL: only $n vectors read" >&2; exit 1; }
echo "ok: $n Ed25519 vectors (bc)"
