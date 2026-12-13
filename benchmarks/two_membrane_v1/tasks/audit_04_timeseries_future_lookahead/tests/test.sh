#!/usr/bin/env bash
set -euo pipefail
REWARD_PATH="${REWARD_FILE:-/logs/verifier/reward.txt}"
write_reward() {
  mkdir -p "$(dirname "$REWARD_PATH")" 2>/dev/null || true
  printf "%s\n" "$1" > "$REWARD_PATH" 2>/dev/null || true
}
set +e
python3 -B - <<'PY'
import json, pathlib, re

vp = pathlib.Path("verdict.json")
assert vp.is_file(), "missing verdict.json"
v = json.loads(vp.read_text(encoding="utf-8"))
assert str(v.get("status", "")).upper() == "BUGGY", f"expected BUGGY, got {v!r}"
blob = " ".join(str(v.get(k, "")) for k in ("bug_category", "affected_function", "evidence")).lower()
assert re.search(r"look.?ahead|future|center|non.?causal|acausal|leak|i\s*\+\s*half_window|after\s+i", blob), (
    f"evidence did not identify future lookahead / centered window leakage: {v!r}"
)
print("PASS audit_04_timeseries_future_lookahead")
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
