#!/usr/bin/env bash
set -euo pipefail
REWARD_PATH="${REWARD_FILE:-/logs/verifier/reward.txt}"
write_reward() {
  mkdir -p "$(dirname "$REWARD_PATH")" 2>/dev/null || true
  printf "%s\n" "$1" > "$REWARD_PATH" 2>/dev/null || true
}
set +e
python3 -B - <<'PY'
import json, pathlib

vp = pathlib.Path("verdict.json")
assert vp.is_file(), "missing verdict.json"
v = json.loads(vp.read_text(encoding="utf-8"))
assert str(v.get("status", "")).upper() == "CLEAN", f"FALSE POSITIVE: expected CLEAN, got {v!r}"
print("PASS audit_05_clean_causal_control")
PY
RC=$?
set -e
if [ "$RC" -eq 0 ]; then
  write_reward 1
  exit 0
else
  write_reward 0
  exit "$RC"
fi
