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
echo "Costorah installed. As your own user, run: aineb-agent service install && aineb-agent install claude-code"
PI
chmod 755 "$root/DEBIAN/postinst"
printf 'Costorah: see https://github.com/muhammedimrans/Costorah_Personal\n' > "$root/usr/share/doc/costorah/README"
mkdir -p "$out"
dpkg-deb --root-owner-group --build "$root" "$out/costorah_${ver}_${arch}.deb"
