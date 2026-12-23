#!/usr/bin/env bash
# Build a .deb from a release binary.
#
#   packaging/deb/build-deb.sh VERSION BINARY OUT_DIR [ARCH]      (ARCH: amd64 by default)
#
# The package puts aineb-agent in /usr/bin. It does not change anyone's agent settings; each person runs
# `aineb-agent service install` and `aineb-agent install claude-code` themselves.
set -euo pipefail
ver="${1:?usage: build-deb.sh VERSION BINARY OUT_DIR [ARCH]}"
ver="${ver#v}"
bin="${2:?}"
out="${3:?}"
arch="${4:-amd64}"
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
chmod 755 "$root"
install -Dm755 "$bin" "$root/usr/bin/aineb-agent"
ln -s aineb-agent "$root/usr/bin/aineb-run"
here=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$root/usr/share/costorah/apparmor"
sed 's#@EXE@#/usr/bin/aineb-agent#' "$here/linux/apparmor/aineb-agent" > "$root/usr/share/costorah/apparmor/costorah-aineb-agent"
mkdir -p "$root/DEBIAN" "$root/usr/share/doc/costorah"
cat > "$root/DEBIAN/control" <<CTL
Package: costorah
Version: $ver
Section: utils
Priority: optional
Architecture: $arch
Maintainer: Costorah <maintainer@costorah.invalid>
Homepage: https://github.com/muhammedimrans/Costorah_Personal
Description: Local guard for AI coding agents
 Costorah checks what Claude Code, Cursor and MCP servers are about to do on your
 machine, blocks the worst, asks you about the risky, and keeps a signed log.
CTL
cat > "$root/DEBIAN/postinst" <<'PI'
#!/bin/sh
set -e
# the hard lock (aineb-run) needs user namespaces; Ubuntu 23.10+ allows them only through an AppArmor profile
if [ -d /etc/apparmor.d/abi ] && [ -e /etc/apparmor.d/abi/4.0 ] && command -v apparmor_parser >/dev/null 2>&1; then
  cp /usr/share/costorah/apparmor/costorah-aineb-agent /etc/apparmor.d/costorah-aineb-agent
  apparmor_parser -r /etc/apparmor.d/costorah-aineb-agent || echo "Costorah: could not load the AppArmor profile; aineb-run may not work"
fi
echo "Costorah installed. As your own user, run: aineb-agent service install && aineb-agent install claude-code"
PI
cat > "$root/DEBIAN/postrm" <<'PR'
#!/bin/sh
set -e
if [ "$1" = remove ] || [ "$1" = purge ]; then
  if [ -e /etc/apparmor.d/costorah-aineb-agent ]; then
    command -v apparmor_parser >/dev/null 2>&1 && apparmor_parser -R /etc/apparmor.d/costorah-aineb-agent || true
    rm -f /etc/apparmor.d/costorah-aineb-agent
  fi
fi
PR
chmod 755 "$root/DEBIAN/postrm"
chmod 755 "$root/DEBIAN/postinst"
printf 'Costorah: see https://github.com/muhammedimrans/Costorah_Personal\n' > "$root/usr/share/doc/costorah/README"
install -m644 "$here/../LICENSE" "$root/usr/share/doc/costorah/copyright"
mkdir -p "$out"
dpkg-deb --root-owner-group --build "$root" "$out/costorah_${ver}_${arch}.deb"
