#!/usr/bin/env bash
# End-to-end test of the two installers against a fake release served over HTTPS on this machine:
# scripts/install.sh (signed, checked with OpenSSL and with bc, and unsigned) and the npm launcher (packaging/npm). Each must download the binary,
# check it, put it in a fresh bin folder and run `aineb-agent setup`; each must refuse a tampered binary.
#
#   scripts/test-install.sh path/to/aineb-agent
#
# Needs openssl (1.1.1+), bc, python3, curl and node.
set -euo pipefail
bin="$(cd "$(dirname "${1:?usage: test-install.sh BINARY}")" && pwd)/$(basename "$1")"
here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
srv=""
trap '[ -n "$srv" ] && kill "$srv" 2>/dev/null; rm -rf "$work"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) target=linux-x86_64 ;; Linux-aarch64) target=linux-aarch64 ;;
  Darwin-arm64) target=macos-aarch64 ;; Darwin-x86_64) target=macos-x86_64 ;; *) fail "unknown machine" ;;
esac

# a certificate for localhost that curl and node are told to trust
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -keyout "$work/tls.key" -out "$work/tls.crt" 2>/dev/null
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
base="https://localhost:$port"

mkdir -p "$work/rel"
cp "$bin" "$work/rel/aineb-agent-$target"
"$here/scripts/make-manifest.sh" v0.9.0 "$base" "$work/rel" > "$work/rel/manifest.json"
"$here/scripts/release-keygen.sh" "$work/key.pem" > "$work/keygen.txt"
pub=$(tail -1 "$work/keygen.txt")
"$here/scripts/release-sign.sh" "$work/rel/manifest.json" "$work/key.pem" >/dev/null

cat > "$work/serve.py" <<'PY'
import http.server, ssl, sys, functools
port, root, cert, key = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a): pass
h = functools.partial(Quiet, directory=root)
s = http.server.HTTPServer(("127.0.0.1", port), h)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(cert, key)
s.socket = c.wrap_socket(s.socket, server_side=True)
s.serve_forever()
PY
python3 "$work/serve.py" "$port" "$work/rel" "$work/tls.crt" "$work/tls.key" &
srv=$!
for _ in $(seq 50); do curl -fsS --cacert "$work/tls.crt" "$base/manifest.json" >/dev/null 2>&1 && break; sleep 0.1; done

# setup ends with doctor, which fails here because no service runs (CI has no user session); so the runs that end
# in setup are judged by their output and the installed binary, not their exit code
# every run gets its own home and bin folder; setup runs without a terminal, so it takes the flags given
run_env() {
  local h="$1"; shift
  env -i PATH="$nodedir:/usr/bin:/bin:/usr/sbin:/sbin" HOME="$h" COSTORAH_KEYSTORE=file COSTORAH_BIN_DIR="$h/bin" \
    COSTORAH_RELEASES="$base" CURL_CA_BUNDLE="$work/tls.crt" NODE_EXTRA_CA_CERTS="$work/tls.crt" "$@"
}
nodedir=$(dirname "$(command -v node)")
SETUP=(--yes --no-service --no-claude-code --no-cursor --no-mcp --no-login)

echo "== install.sh, signed"
h="$work/h1"; mkdir -p "$h"
sed "s|@RELEASE_PUBKEY@|$pub|" "$here/scripts/install.sh" > "$work/install.sh"
out=$(run_env "$h" sh "$work/install.sh" "${SETUP[@]}" 2>&1 < /dev/null) || true
grep -q "Release signature checked." <<< "$out" || { echo "$out"; fail "signature not checked"; }
grep -q "Welcome to Costorah Personal" <<< "$out" || { echo "$out"; fail "setup did not run"; }
grep -q "the service is not reachable" <<< "$out" || { echo "$out"; fail "setup did not reach its doctor check"; }
[ -x "$h/bin/aineb-agent" ] || fail "binary not installed"
"$h/bin/aineb-agent" version >/dev/null

echo "== install.sh without a release key: refused, unless asked for"
h="$work/h2"; mkdir -p "$h"
out=$(run_env "$h" COSTORAH_NO_SETUP=1 sh "$here/scripts/install.sh" 2>&1 < /dev/null) && { echo "$out"; fail "an unsigned install went ahead"; }
grep -q "has no release key" <<< "$out" || { echo "$out"; fail "no reason given"; }
[ ! -e "$h/bin/aineb-agent" ] || fail "an unsigned binary was installed"
if run_env "$h" node "$here/packaging/npm/bin/costorah.js" --install-only >/dev/null 2>&1; then fail "npm installed without a release key"; fi
out=$(run_env "$h" COSTORAH_ALLOW_UNSIGNED=1 COSTORAH_NO_SETUP=1 sh "$here/scripts/install.sh" 2>&1 < /dev/null) || { echo "$out"; fail "unsigned install failed"; }
grep -q "skipping the signature check" <<< "$out" || { echo "$out"; fail "no unsigned notice"; }
[ -x "$h/bin/aineb-agent" ] || fail "binary not installed (unsigned)"

echo "== install.sh, signed, checked with bc (as on a Mac without Homebrew's OpenSSL); PATH added once"
h="$work/h2b"; mkdir -p "$h"
# zsh, as on a Mac (macOS's sh fills in SHELL by itself when it is not set)
out=$(run_env "$h" SHELL=/bin/zsh COSTORAH_VERIFIER=bc COSTORAH_NO_SETUP=1 sh "$work/install.sh" 2>&1 < /dev/null) || { echo "$out"; fail "bc install failed"; }
grep -q "Release signature checked." <<< "$out" || { echo "$out"; fail "bc: signature not checked"; }
[ -x "$h/bin/aineb-agent" ] || fail "binary not installed (bc)"
grep -qF "export PATH=\"$h/bin:\$PATH\"" "$h/.zshrc" 2>/dev/null || { echo "$out"; fail "the bin folder was not added to ~/.zshrc"; }
run_env "$h" SHELL=/bin/zsh COSTORAH_VERIFIER=bc COSTORAH_NO_SETUP=1 sh "$work/install.sh" >/dev/null 2>&1 < /dev/null || fail "second bc install failed"
[ "$(grep -cF "$h/bin" "$h/.zshrc")" = 1 ] || fail "the PATH line was added twice"

echo "== npm launcher"
h="$work/h3"; mkdir -p "$h"
out=$(run_env "$h" COSTORAH_RELEASE_PUBKEY="$pub" node "$here/packaging/npm/bin/costorah.js" setup "${SETUP[@]}" 2>&1 < /dev/null) || true
grep -q "Release signature checked." <<< "$out" || { echo "$out"; fail "npm: signature not checked"; }
grep -q "Welcome to Costorah Personal" <<< "$out" || { echo "$out"; fail "npm: setup did not run"; }
[ -x "$h/bin/aineb-agent" ] || fail "npm: binary not installed"

echo "== a tampered binary is refused by both"
printf 'x' >> "$work/rel/aineb-agent-$target"
h="$work/h4"; mkdir -p "$h"
if run_env "$h" sh "$work/install.sh" "${SETUP[@]}" >/dev/null 2>&1 < /dev/null; then fail "install.sh took a tampered binary"; fi
if run_env "$h" COSTORAH_VERIFIER=bc sh "$work/install.sh" "${SETUP[@]}" >/dev/null 2>&1 < /dev/null; then fail "install.sh (bc) took a tampered binary"; fi
if run_env "$h" COSTORAH_RELEASE_PUBKEY="$pub" node "$here/packaging/npm/bin/costorah.js" --install-only >/dev/null 2>&1; then fail "npm took a tampered binary"; fi
[ ! -e "$h/bin/aineb-agent" ] || fail "a tampered binary was installed"

echo "== a manifest signed by another key is refused by both"
cp "$bin" "$work/rel/aineb-agent-$target"
"$here/scripts/make-manifest.sh" v0.9.0 "$base" "$work/rel" > "$work/rel/manifest.json"
"$here/scripts/release-keygen.sh" "$work/other.pem" >/dev/null
"$here/scripts/release-sign.sh" "$work/rel/manifest.json" "$work/other.pem" >/dev/null
if run_env "$h" sh "$work/install.sh" "${SETUP[@]}" >/dev/null 2>&1 < /dev/null; then fail "install.sh took a manifest signed by another key"; fi
# a released script keeps to its own key, whatever the environment says
other=$(openssl pkey -in "$work/other.pem" -pubout -outform DER | tail -c 32 | base64 | tr -d '\n')
if run_env "$h" COSTORAH_RELEASE_PUBKEY="$other" sh "$work/install.sh" "${SETUP[@]}" >/dev/null 2>&1 < /dev/null; then fail "install.sh took its key from the environment"; fi
out=$(run_env "$h" COSTORAH_VERIFIER=bc sh "$work/install.sh" "${SETUP[@]}" 2>&1 < /dev/null) && fail "install.sh (bc) took a manifest signed by another key"
grep -q "signature does not match" <<< "$out" || { echo "$out"; fail "install.sh (bc): no signature error"; }
if run_env "$h" COSTORAH_RELEASE_PUBKEY="$pub" node "$here/packaging/npm/bin/costorah.js" --install-only >/dev/null 2>&1; then fail "npm took a manifest signed by another key"; fi

echo "install tests passed"
