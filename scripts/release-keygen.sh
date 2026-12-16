#!/usr/bin/env bash
# Make the Ed25519 key that signs Costorah releases. Run once, on your own machine, and keep the private key secret.
#
#   scripts/release-keygen.sh release-key.pem
#
# Then:
#   - store the whole release-key.pem as the GitHub Actions secret RELEASE_SIGNING_KEY (Settings > Secrets);
#   - store the printed public key as the Actions variable RELEASE_PUBKEY (Settings > Variables);
#   - keep a backup of release-key.pem somewhere safe and offline. Losing it means users must reinstall by hand.
set -euo pipefail
out="${1:?usage: release-keygen.sh OUT.pem}"
[ -e "$out" ] && { echo "$out exists; not overwriting" >&2; exit 1; }
umask 077
openssl genpkey -algorithm ed25519 -out "$out"
pub=$(openssl pkey -in "$out" -pubout -outform DER | tail -c 32 | base64 | tr -d '\n')
echo "Private key: $out (mode 600). Public key (RELEASE_PUBKEY):"
echo "$pub"
