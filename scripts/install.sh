#!/bin/sh
# Install Costorah's agent (aineb-agent) from the latest release, then start its guided setup.
#
#   curl -fsSL https://github.com/muhammedimrans/Costorah_Personal/releases/latest/download/install.sh | sh
#
# What it does: downloads the signed release manifest, checks its Ed25519 signature (refusing a bad one) with OpenSSL
# 1.1.1+, or with bc where OpenSSL cannot (a stock Mac),
# downloads the prebuilt binary for this machine (nothing is compiled), checks its SHA-256 against the manifest, and
# puts it in ~/.local/bin (COSTORAH_BIN_DIR to change), adding that folder to your shell's PATH. Then it runs
# `aineb-agent setup`, which explains each step and asks before it changes anything (your agents' settings, the login
# service, your account).
#
# Arguments after `sh -s --` go to setup, e.g. `... | sh -s -- --yes` to take every default without asking.
# COSTORAH_NO_SETUP=1 installs only.
set -eu

REPO_URL="${COSTORAH_RELEASES:-https://github.com/muhammedimrans/Costorah_Personal/releases/latest/download}"
# filled in by the release workflow; empty in a checkout
RELEASE_PUBKEY="@RELEASE_PUBKEY@"
# only a checkout, which has no key of its own, takes one from outside
case "$RELEASE_PUBKEY" in ""|@*) RELEASE_PUBKEY="${COSTORAH_RELEASE_PUBKEY:-}" ;; esac
BIN_DIR="${COSTORAH_BIN_DIR:-$HOME/.local/bin}"

say() { printf '%s\n' "$*"; }
die() { printf 'costorah install: %s\n' "$*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "needs $1"; }
need curl

# >>> ed25519-bc (scripts/test-ed25519.sh tests it against RFC 8032)
# Ed25519 signature check (RFC 8032) with bc and a SHA-512 tool, for computers whose OpenSSL cannot do Ed25519
# (macOS ships LibreSSL). Verifying needs no secret, so plain arithmetic is fine here. Args: the raw 32-byte public
# key, the raw 64-byte signature and the signed file. Returns 0 only for a valid signature.
le_hex() { od -An -tx1 -v | tr -d ' \n' | fold -w2 | sed -n '1!G;h;$p' | tr -d '\n' | tr 'abcdef' 'ABCDEF'; }
sha512_hex() {
  if command -v sha512sum >/dev/null 2>&1; then sha512sum | cut -d' ' -f1
  elif command -v shasum >/dev/null 2>&1; then shasum -a 512 | cut -d' ' -f1
  else return 1; fi
}
ed25519_bc_verify() {
  command -v bc >/dev/null 2>&1 || return 2
  [ "$(wc -c < "$1" | tr -d ' ')" = 32 ] && [ "$(wc -c < "$2" | tr -d ' ')" = 64 ] || return 1
  _d=$(mktemp -d)
  dd if="$2" of="$_d/r" bs=32 count=1 2>/dev/null
  dd if="$2" of="$_d/s" bs=32 skip=1 count=1 2>/dev/null
  _k=$(cat "$_d/r" "$1" "$3" | sha512_hex) || { rm -rf "$_d"; return 2; }
  _k=$(printf '%s' "$_k" | fold -w2 | sed -n '1!G;h;$p' | tr -d '\n' | tr 'abcdef' 'ABCDEF')
  _ok=$(BC_LINE_LENGTH=0 bc <<EOF
ibase=16
r=$(le_hex < "$_d/r")
s=$(le_hex < "$_d/s")
a=$(le_hex < "$1")
k=$_k
ibase=A
p=2^255-19
l=2^252+27742317777372353535851937790883648493
d=37095705934669439343138083508754565189542113879843219016388785533085940283555
i=19681161376707505956807079304988542015446066515923890162744021073123829784752
define md(x) { x=x%p; if (x<0) x=x+p; return (x); }
define pw(b,e) { auto r; r=1; b=md(b); while (e>0) { if (e%2==1) r=(r*b)%p; e=e/2; b=(b*b)%p; }; return (r); }
define ad(u,v,o) {
  auto e,f,g,h,q,w,c,z;
  q=md((y[u]-x[u])*(y[v]-x[v])); w=md((y[u]+x[u])*(y[v]+x[v]));
  c=md(2*d*t[u]*t[v]); z=md(2*m[u]*m[v]);
  e=md(w-q); f=md(z-c); g=md(z+c); h=md(w+q);
  x[o]=md(e*f); y[o]=md(g*h); t[o]=md(e*h); m[o]=md(f*g);
  return (0);
}
define ml(n,u,o) {
  auto j;
  x[o]=0; y[o]=1; m[o]=1; t[o]=0;
  x[9]=x[u]; y[9]=y[u]; m[9]=m[u]; t[9]=t[u];
  while (n>0) { if (n%2==1) j=ad(o,9,o); j=ad(9,9,9); n=n/2; }
  return (0);
}
define chk() {
  auto g,v,w,u,z,j,c;
  if (s>=l) return (0);
  g=a/(2^255); v=a%(2^255);
  if (v>=p) return (0);
  u=md(v*v-1); w=md(d*v*v+1);
  c=md(u*pw(w,p-2));
  z=pw(c,(p+3)/8);
  if (md(z*z-c)!=0) z=md(z*i);
  if (md(z*z-c)!=0) return (0);
  if (z==0 && g==1) return (0);
  if (z%2!=g) z=p-z;
  x[0]=15112221349535400772501151409588531511454012693041857206046113283949847762202
  y[0]=46316835694926478169428394003475163141307993866256225615783033603165251855960
  m[0]=1; t[0]=md(x[0]*y[0])
  x[1]=md(p-z); y[1]=v; m[1]=1; t[1]=md(x[1]*v)
  j=ml(s,0,2); j=ml(k%l,1,3); j=ad(2,3,4)
  c=pw(m[4],p-2); z=md(x[4]*c); v=md(y[4]*c)
  if (v+(z%2)*(2^255)==r) return (1);
  return (0);
}
chk()
EOF
)
  rm -rf "$_d"
  [ "$_ok" = 1 ]
}
# <<< ed25519-bc

case "$(uname -s)" in Linux) os=linux ;; Darwin) os=macos ;; *) die "only macOS and Linux for now" ;; esac
case "$(uname -m)" in x86_64|amd64) arch=x86_64 ;; arm64|aarch64) arch=aarch64 ;; *) die "unsupported CPU $(uname -m)" ;; esac
target="$os-$arch"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --proto '=https' --tlsv1.2 "$REPO_URL/manifest.json" -o "$tmp/manifest.json" || die "could not download the release manifest"

case "$RELEASE_PUBKEY" in
  "")
    [ "${COSTORAH_ALLOW_UNSIGNED:-}" = 1 ] || die "this copy of install.sh has no release key, so it cannot check the download. Use the one from https://personal.costorah.com/install.sh (for a test of your own, COSTORAH_ALLOW_UNSIGNED=1 installs without the check)"
    say "No release key in this script; skipping the signature check because COSTORAH_ALLOW_UNSIGNED=1 (the SHA-256 is still checked)." ;;
  *)
    curl -fsSL --proto '=https' --tlsv1.2 "$REPO_URL/manifest.json.sig" -o "$tmp/manifest.json.sig" || die "could not download the manifest signature"
    b64d() { base64 -d 2>/dev/null || base64 -D; }
    printf '%s' "$RELEASE_PUBKEY" | b64d > "$tmp/pub.raw" || die "the built-in release key is not valid base64"
    b64d < "$tmp/manifest.json.sig" > "$tmp/sig" || die "the release signature is not valid base64; not installing"
    # OpenSSL when it is there and can check Ed25519 (most Linux); macOS ships LibreSSL, which cannot check Ed25519 signatures, so
    # there (and anywhere without OpenSSL) the check runs with bc and a SHA-512 tool, which every Mac has
    ossl=""
    if [ "${COSTORAH_VERIFIER:-}" != bc ]; then
      for o in openssl /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl; do
        if "$o" version 2>/dev/null | grep -Eq '^OpenSSL (1\.1\.1|[3-9]\.|[1-9][0-9]+\.)' && "$o" pkeyutl -help 2>&1 | grep -q -- -rawin; then ossl=$o; break; fi
      done
    fi
    if [ -n "$ossl" ]; then
      # wrap the raw 32-byte key in the DER header for an Ed25519 public key
      { printf '\060\052\060\005\006\003\053\145\160\003\041\000'; cat "$tmp/pub.raw"; } > "$tmp/pub.der"
      "$ossl" pkeyutl -verify -pubin -keyform DER -inkey "$tmp/pub.der" -rawin -in "$tmp/manifest.json" -sigfile "$tmp/sig" >/dev/null 2>&1 \
        || die "the release signature does not match; not installing"
      say "Release signature checked."
    elif command -v bc >/dev/null 2>&1 && { command -v sha512sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1; }; then
      ed25519_bc_verify "$tmp/pub.raw" "$tmp/sig" "$tmp/manifest.json" || die "the release signature does not match; not installing"
      say "Release signature checked."
    elif [ "${COSTORAH_ALLOW_UNSIGNED:-}" = 1 ]; then
      say "Neither OpenSSL 1.1.1+ nor bc found; skipping the signature check because COSTORAH_ALLOW_UNSIGNED=1 (the SHA-256 is still checked)."
    else
      die "the release signature cannot be checked here: it needs OpenSSL 1.1.1 or newer, or bc (on Debian or Ubuntu: sudo apt install bc), then run this again. To install without the check, run it with COSTORAH_ALLOW_UNSIGNED=1"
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
# `aineb-run CMD` is the hard lock (the same program): namespaces on Linux, Seatbelt on macOS
ln -sf aineb-agent "$BIN_DIR/aineb-run"
say "Installed $BIN_DIR/aineb-agent ($("$BIN_DIR/aineb-agent" version 2>/dev/null || echo installed))."
# put BIN_DIR on the PATH in the shell's startup file, so `aineb-agent` works in new terminals (once;
# COSTORAH_NO_MODIFY_PATH=1 leaves the startup files alone)
case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *)
    line="export PATH=\"$BIN_DIR:\$PATH\""
    case "${SHELL:-}" in
      */zsh) rc="${ZDOTDIR:-$HOME}/.zshrc" ;;
      */bash) if [ "$os" = macos ]; then rc="$HOME/.bash_profile"; else rc="$HOME/.bashrc"; fi ;;
      */fish) rc="$HOME/.config/fish/conf.d/costorah.fish"; line="fish_add_path -g \"$BIN_DIR\"" ;;
      *) rc="$HOME/.profile" ;;
    esac
    if [ "${COSTORAH_NO_MODIFY_PATH:-}" = 1 ]; then
      say "To type \`aineb-agent\` without its full path, add this line to $rc (then open a new terminal):"
      say "  $line"
    elif [ -f "$rc" ] && grep -qF "$line" "$rc"; then
      say "$rc already puts $BIN_DIR on your PATH; open a new terminal to type \`aineb-agent\` without its full path."
    elif mkdir -p "$(dirname "$rc")" && printf '\n# Costorah (aineb-agent)\n%s\n' "$line" >> "$rc"; then
      say "Added $BIN_DIR to your PATH in $rc. Open a new terminal (or run: $line) to type \`aineb-agent\` without its full path."
    else
      say "Could not write $rc. To type \`aineb-agent\` without its full path, add this line to it: $line"
    fi ;;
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
