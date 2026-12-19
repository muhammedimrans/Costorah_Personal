#!/usr/bin/env bash
# Update the Costorah agent (aineb-agent) on a laptop or VM where it was built from a checkout of this repository.
# Run it from that checkout:
#
#   scripts/update-agent.sh
#
# It pulls main, builds aineb-agent, puts the new binary where the login service runs it from, restarts the
# service (systemd --user on Linux, launchd on macOS) and runs `aineb-agent doctor`. Hooks, rules, the audit log,
# the cloud login and other settings are kept.
#
# If you installed from a release instead (the one-line installer, Homebrew or the .deb), you don't need this:
# `aineb-agent update` (or running the installer again) gets the newest signed release.
set -euo pipefail
die() { echo "update-agent.sh: $*" >&2; exit 1; }
command -v cargo >/dev/null || die "cargo not found (this script is for agents built from source)"
repo="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
branch="$(git -C "$repo" rev-parse --abbrev-ref HEAD)"
[ "$branch" = main ] || die "this checkout is on '$branch', not main. Run: git -C $repo checkout main"

echo "== Pulling main"
git -C "$repo" pull --ff-only origin main

echo "== Building aineb-agent (only what changed is recompiled)"
(cd "$repo" && cargo build --release --locked -p aineb-agent)
built="$repo/target/release/aineb-agent"

# Where does the login service run the agent from? The service file names the binary.
case "$(uname -s)" in
  Darwin) svc="$HOME/Library/LaunchAgents/com.costorah.agent.plist" ;;
  Linux) svc="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/costorah-agent.service" ;;
  *) die "only macOS and Linux are supported" ;;
esac
installed=""
if [ -f "$svc" ]; then
  case "$(uname -s)" in
    Darwin) installed="$(sed -n 's:.*<key>ProgramArguments</key><array><string>\([^<]*\)</string>.*:\1:p' "$svc" | head -n 1)" ;;
    Linux) installed="$(sed -n 's/^ExecStart=//p' "$svc" | head -n 1 | sed "s/ serve\$//; s/^'\(.*\)'\$/\1/")" ;;
  esac
fi
[ -n "$installed" ] || installed="$(command -v aineb-agent || true)"
[ -n "$installed" ] || die "no login service and no aineb-agent on PATH; install first: $built install claude-code && $built service install"

echo "== Installing to $installed"
if [ "$(cd "$(dirname "$installed")" 2>/dev/null && pwd)/$(basename "$installed")" = "$(cd "$(dirname "$built")" && pwd)/aineb-agent" ]; then
  echo "the service runs the binary from this checkout's build folder; nothing to copy"
else
  [ -w "$(dirname "$installed")" ] || die "can't write to $(dirname "$installed"); copy $built there yourself (for example with sudo)"
  cp "$built" "$installed.new"
  chmod 0755 "$installed.new"
  mv -f "$installed.new" "$installed"
fi

echo "== Restarting the agent service"
case "$(uname -s)" in
  Darwin) if [ -f "$svc" ]; then launchctl kickstart -k "gui/$(id -u)/com.costorah.agent" || die "could not restart com.costorah.agent; run: aineb-agent service install"; else echo "no login service; start it with: aineb-agent service install"; fi ;;
  Linux) if [ -f "$svc" ]; then systemctl --user restart costorah-agent || die "could not restart costorah-agent; run: systemctl --user status costorah-agent"; else echo "no login service; start it with: aineb-agent service install"; fi ;;
esac
sleep 2

echo "== aineb-agent doctor"
"$installed" doctor
