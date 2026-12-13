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
assert re.search(
    r"multiple.{0,20}(test|compar|hypothes)|bonferroni|fdr|benjamini|family.?wise|fwer|p.?hack|cherry|uncorrected|min.{0,15}p|type.?i|false.?positive",
    blob,
), f"evidence did not identify multiple-testing / uncorrected min-p inflation: {v!r}"
print("PASS audit_03_multiple_testing_peeking")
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
