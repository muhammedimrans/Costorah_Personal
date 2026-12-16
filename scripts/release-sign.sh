#!/usr/bin/env bash
# Sign a release manifest: writes MANIFEST.sig, a base64 Ed25519 signature over the exact bytes of MANIFEST.
#
#   scripts/release-sign.sh manifest.json release-key.pem
#
# Needs OpenSSL 1.1.1 or newer (LibreSSL on macOS cannot sign Ed25519; use `brew install openssl@3`).
set -euo pipefail
m="${1:?usage: release-sign.sh MANIFEST KEY.pem}"
k="${2:?usage: release-sign.sh MANIFEST KEY.pem}"
openssl pkeyutl -sign -inkey "$k" -rawin -in "$m" | base64 | tr -d '\n' > "$m.sig"
echo "wrote $m.sig"
