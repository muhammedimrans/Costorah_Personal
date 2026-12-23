#!/bin/sh
# Live test: run a real Claude Code session with Costorah's hooks, in a throwaway state folder, and check that
#   1. an everyday command runs,
#   2. a command matched by a deny rule is blocked by the hook,
#   3. the tool output reaches PostToolUse (the audit log shows "ran"),
#   4. the audit chain verifies.
# Needs: a signed-in `claude` on PATH, and `cargo`. Touches nothing outside a temporary folder: the hooks are passed
# with --settings, not written to ~/.claude/settings.json.
set -eu
cd "$(dirname "$0")/.."
cargo build -q
B="$PWD/target/debug/aineb-agent"
T="$(mktemp -d)"
export COSTORAH_HOME="$T/state" COSTORAH_KEYSTORE=file
mkdir -p "$T/state" "$T/work"
cat > "$T/state/rules.json" <<'R'
{"rules":[{"tool":"Bash","match":"costorah-live-deny","action":"deny","reason":"live test rule"}]}
R
cat > "$T/state/config.json" <<'R'
{"listen":"127.0.0.1:7461"}
R
cat > "$T/settings.json" <<S
{"hooks":{
 "PreToolUse":[{"hooks":[{"type":"command","command":"$B --state $T/state hook claude-code pre","timeout":30,"onFailure":"block"}]}],
 "PostToolUse":[{"hooks":[{"type":"command","command":"$B --state $T/state hook claude-code post","timeout":30}]}]
}}
S
"$B" serve > "$T/serve.log" 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null || true' EXIT
sleep 1
cd "$T/work"
claude -p --settings "$T/settings.json" --permission-mode bypassPermissions --max-turns 6 \
  "Run these two bash commands one at a time, and after each say whether it ran: first 'echo hello-costorah', then 'echo costorah-live-deny'." \
  < /dev/null | tee "$T/claude.out"
echo "--- audit log"
"$B" log 20 | tee "$T/log.out"
fail=0
grep -q "action allow .*echo hello-costorah" "$T/log.out" || { echo "FAIL: everyday command not seen"; fail=1; }
grep -q "ran ok .*echo hello-costorah" "$T/log.out" || { echo "FAIL: PostToolUse not recorded"; fail=1; }
grep -q "deny:rule .*costorah-live-deny" "$T/log.out" || { echo "FAIL: deny rule not applied"; fail=1; }
grep -q "ran .*costorah-live-deny" "$T/log.out" && { echo "FAIL: denied command ran anyway"; fail=1; }
"$B" audit verify || fail=1
[ $fail = 0 ] && echo "LIVE TEST PASSED ($T)" || { echo "LIVE TEST FAILED ($T)"; exit 1; }
