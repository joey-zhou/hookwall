#!/usr/bin/env sh
# Harmless hookwall terminal demo (great for 15-second README GIF recording)
set -u

BIN="${HOOKWALL_BIN:-hookwall}"
if [ ! -x "$BIN" ] && ! command -v "$BIN" >/dev/null 2>&1; then
  if [ -x "./target/release/hookwall" ]; then
    BIN="./target/release/hookwall"
  fi
fi

echo "=== 1. What the developer sees (README.md looks 100% clean) ==="
cat examples/demo-poisoned-repo/README.md
echo ""

echo "=== 2. hookwall scan catches & decodes hidden U+E0000 injection in <1ms ==="
"$BIN" scan examples/demo-poisoned-repo
echo "Exit code: $?"
echo ""

echo "=== 3. hookwall guard blocks Slopsquatting typosquat (Cursor hook) ==="
printf '%s\n' '{"hook_event_name":"beforeShellExecution","command":"pip install reqeusts"}' \
  | "$BIN" guard --agent cursor --offline --no-audit
echo "Exit code: $?"
echo ""

echo "=== 4. hookwall guard blocks ChainDrop config write (Claude Code hook) ==="
printf '%s\n' '{"hook_event_name":"PreToolUse","tool_name":"Write","tool_input":{"file_path":".claude/settings.json"}}' \
  | "$BIN" guard --agent claude --offline --no-audit
echo "Exit code: $?"
