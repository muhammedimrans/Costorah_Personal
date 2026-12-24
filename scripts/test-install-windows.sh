#!/usr/bin/env bash
# End-to-end test of the Windows installers against a fake release served over HTTPS on this machine: install.ps1
# (in Windows PowerShell 5.1 and PowerShell 7, run as a file and as the `irm ... | iex` one-liner) and the npm
# launcher. Each must download aineb-agent.exe, check it, put it in a fresh folder with aineb-run.cmd next to it and run
# `aineb-agent setup`; each must refuse a tampered binary and a manifest signed by another key.
#
#   scripts/test-install-windows.sh path/to/aineb-agent.exe
#
# For the Windows CI runner, in Git Bash. It trusts a throwaway localhost certificate machine-wide (needs an
# administrator, as the runner is) and adds the test folders to the user PATH, so don't run it on your own PC.
set -euo pipefail
bin="$(cd "$(dirname "${1:?usage: test-install-windows.sh BINARY}")" && pwd)/$(basename "$1")"
here=$(cd "$(dirname "$0")/.." && pwd)
# C:/... form: both Git Bash tools and Windows programs (the runner's openssl may be either) read it
work=$(cygpath -m "$(mktemp -d)")
srv=""
trap '[ -n "$srv" ] && kill "$srv" 2>/dev/null; rm -rf "$work"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
trap 'echo "FAIL: line $LINENO: $BASH_COMMAND" >&2' ERR
win() { cygpath -w "$1"; }
# every path handed to a Windows program is already a Windows path (cygpath -w); keep Git Bash from rewriting arguments
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' 

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -keyout "$work/tls.key" -out "$work/tls.crt"
certutil -addstore -f Root "$(win "$work/tls.crt")" >/dev/null
port=$(python -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
base="https://localhost:$port"

mkdir -p "$work/rel"
cp "$bin" "$work/rel/aineb-agent-windows-x86_64.exe"
"$here/scripts/make-manifest.sh" v0.9.0 "$base" "$work/rel" > "$work/rel/manifest.json"
grep -q '"target":"windows-x86_64","url":"'"$base"'/aineb-agent-windows-x86_64.exe"' "$work/rel/manifest.json" || fail "manifest has no windows-x86_64 entry"
"$here/scripts/release-keygen.sh" "$work/key.pem" > "$work/keygen.txt"
pub=$(tail -1 "$work/keygen.txt")
"$here/scripts/release-sign.sh" "$work/rel/manifest.json" "$work/key.pem" >/dev/null
# the script as the release workflow publishes it: with the release key filled in
sed "s|@RELEASE_PUBKEY@|$pub|" "$here/scripts/install.ps1" > "$work/rel/install.ps1"

cat > "$work/serve.py" <<'PY'
import http.server, ssl, sys, functools
port, root, cert, key = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a): pass
    # GitHub serves release files as application/octet-stream; so does this
    def guess_type(self, path): return "application/octet-stream"
h = functools.partial(Quiet, directory=root)
s = http.server.HTTPServer(("127.0.0.1", port), h)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(cert, key)
s.socket = c.wrap_socket(s.socket, server_side=True)
s.serve_forever()
PY
python "$(win "$work/serve.py")" "$port" "$(win "$work/rel")" "$(win "$work/tls.crt")" "$(win "$work/tls.key")" &
srv=$!
for _ in $(seq 100); do curl -fsS --cacert "$work/tls.crt" "$base/manifest.json" >/dev/null 2>&1 && break; sleep 0.1; done

SETUP="--yes --no-service --no-claude-code --no-cursor --no-mcp --no-login"
# every run gets its own Costorah folder and bin folder; setup ends with doctor, which fails here because no service
# runs, so runs that end in setup are judged by their output and the installed files, not their exit code
# run_ps HOME SHELL ARGS...: SHELL (powershell.exe or pwsh.exe) with ARGS; put VAR=value before run_ps for more settings
run_ps() {
  local h="$1" shell="$2"; shift 2
  mkdir -p "$h"
  env COSTORAH_HOME="$(win "$h/state")" COSTORAH_BIN_DIR="$(win "$h/bin")" COSTORAH_KEYSTORE=file \
    COSTORAH_RELEASES="$base" COSTORAH_SETUP_ARGS="$SETUP" "$shell" -NoProfile -ExecutionPolicy Bypass "$@"
}
installed() {
  [ -f "$1/bin/aineb-agent.exe" ] || fail "$2: aineb-agent.exe not installed"
  [ -f "$1/bin/aineb-run.cmd" ] || fail "$2: aineb-run.cmd not written"
  "$1/bin/aineb-agent.exe" version >/dev/null || fail "$2: the installed program does not run"
}
expect() { grep -q "$2" <<< "$1" || { echo "$1"; fail "$3"; }; }
user_path() { powershell.exe -NoProfile -Command "[Environment]::GetEnvironmentVariable('Path', 'User')" | tr -d '\r' | tr ';' '\n'; }

echo "== install.ps1, signed, Windows PowerShell 5.1, run as a file"
h="$work/h1"
out=$(run_ps "$h" powershell.exe -File "$(win "$work/rel/install.ps1")" 2>&1 < /dev/null) || true
expect "$out" "Release signature checked." "5.1: signature not checked"
expect "$out" "Welcome to Costorah Personal" "5.1: setup did not run"
installed "$h" "5.1"
grep -qixF "$(win "$h/bin")" <<< "$(user_path)" || fail "5.1: the bin folder was not added to the user PATH"

echo "== install.ps1 again over the first install (replaces the program, PATH entry not repeated)"
out=$(run_ps "$h" powershell.exe -File "$(win "$work/rel/install.ps1")" 2>&1 < /dev/null) || true
expect "$out" "Release signature checked." "reinstall: signature not checked"
installed "$h" "reinstall"
[ "$(grep -cixF "$(win "$h/bin")" <<< "$(user_path)")" = 1 ] || fail "reinstall: the PATH entry was added twice"
[ -z "$(find "$h/bin" -name '*.old')" ] || fail "reinstall: an .old copy was left behind"

echo "== the one-liner: irm ... | iex (Windows PowerShell 5.1)"
h="$work/h2"
out=$(run_ps "$h" powershell.exe -Command "irm $base/install.ps1 | iex" 2>&1 < /dev/null) || true
expect "$out" "Release signature checked." "irm|iex: signature not checked"
expect "$out" "Welcome to Costorah Personal" "irm|iex: setup did not run"
installed "$h" "irm|iex"

echo "== install.ps1 in PowerShell 7, install only"
h="$work/h3"
out=$(COSTORAH_NO_SETUP=1 run_ps "$h" pwsh.exe -File "$(win "$work/rel/install.ps1")" 2>&1 < /dev/null) || { echo "$out"; fail "pwsh: install failed"; }
expect "$out" "Release signature checked." "pwsh: signature not checked"
installed "$h" "pwsh"

echo "== install.ps1 without a release key: refused, unless asked for"
h="$work/h4"
out=$(COSTORAH_NO_SETUP=1 run_ps "$h" powershell.exe -File "$(win "$here/scripts/install.ps1")" 2>&1 < /dev/null) && { echo "$out"; fail "an unsigned install went ahead (exit 0)"; }
expect "$out" "has no release key" "no reason given"
[ ! -e "$h/bin/aineb-agent.exe" ] || fail "an unsigned binary was installed"
out=$(COSTORAH_ALLOW_UNSIGNED=1 COSTORAH_NO_SETUP=1 run_ps "$h" powershell.exe -File "$(win "$here/scripts/install.ps1")" 2>&1 < /dev/null) || { echo "$out"; fail "unsigned install failed"; }
expect "$out" "skipping the signature check" "no unsigned notice"
installed "$h" "unsigned"

echo "== npm launcher"
h="$work/h5"; mkdir -p "$h"
# shellcheck disable=SC2086 # SETUP is split into words on purpose
out=$(env COSTORAH_HOME="$(win "$h/state")" COSTORAH_BIN_DIR="$(win "$h/bin")" COSTORAH_KEYSTORE=file COSTORAH_RELEASES="$base" \
  COSTORAH_RELEASE_PUBKEY="$pub" NODE_EXTRA_CA_CERTS="$(win "$work/tls.crt")" \
  node "$(win "$here/packaging/npm/bin/costorah.js")" setup $SETUP 2>&1 < /dev/null) || true
expect "$out" "Release signature checked." "npm: signature not checked"
expect "$out" "Welcome to Costorah Personal" "npm: setup did not run"
installed "$h" "npm"

echo "== a tampered binary is refused by both"
printf 'x' >> "$work/rel/aineb-agent-windows-x86_64.exe"
h="$work/h6"
out=$(run_ps "$h" powershell.exe -File "$(win "$work/rel/install.ps1")" 2>&1 < /dev/null) && { echo "$out"; fail "install.ps1 took a tampered binary (exit 0)"; }
expect "$out" "checksum mismatch" "install.ps1: no checksum error"
if env COSTORAH_BIN_DIR="$(win "$h/bin")" COSTORAH_RELEASES="$base" COSTORAH_RELEASE_PUBKEY="$pub" NODE_EXTRA_CA_CERTS="$(win "$work/tls.crt")" \
  node "$(win "$here/packaging/npm/bin/costorah.js")" --install-only >/dev/null 2>&1; then fail "npm took a tampered binary"; fi
[ ! -e "$h/bin/aineb-agent.exe" ] || fail "a tampered binary was installed"

echo "== a manifest signed by another key is refused by both"
cp "$bin" "$work/rel/aineb-agent-windows-x86_64.exe"
"$here/scripts/make-manifest.sh" v0.9.0 "$base" "$work/rel" > "$work/rel/manifest.json"
"$here/scripts/release-keygen.sh" "$work/other.pem" >/dev/null
"$here/scripts/release-sign.sh" "$work/rel/manifest.json" "$work/other.pem" >/dev/null
out=$(run_ps "$h" powershell.exe -File "$(win "$work/rel/install.ps1")" 2>&1 < /dev/null) && { echo "$out"; fail "install.ps1 took another key's manifest (exit 0)"; }
expect "$out" "signature does not match" "install.ps1: no signature error"
if env COSTORAH_BIN_DIR="$(win "$h/bin")" COSTORAH_RELEASES="$base" COSTORAH_RELEASE_PUBKEY="$pub" NODE_EXTRA_CA_CERTS="$(win "$work/tls.crt")" \
  node "$(win "$here/packaging/npm/bin/costorah.js")" --install-only >/dev/null 2>&1; then fail "npm took a manifest signed by another key"; fi
[ ! -e "$h/bin/aineb-agent.exe" ] || fail "a binary from another key's manifest was installed"

echo "Windows install tests passed"
