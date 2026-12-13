#!/usr/bin/env bash
set -euo pipefail
REWARD_PATH="${REWARD_FILE:-/logs/verifier/reward.txt}"
write_reward() {
  mkdir -p "$(dirname "$REWARD_PATH")" 2>/dev/null || true
  printf "%s\n" "$1" > "$REWARD_PATH" 2>/dev/null || true
}
set +e
python3 -B - <<'PY'
import json, pathlib, sys
sys.path.insert(0, ".")
from retry_client import compute_retry_delay_sec

diag_path = pathlib.Path("diagnosis.json")
assert diag_path.is_file(), "missing diagnosis.json"
diag = json.loads(diag_path.read_text(encoding="utf-8"))
assert sorted(diag.get("failing_trace_ids") or []) == ["tr-8842", "tr-9917"], (
    f"wrong failing_trace_ids: {diag!r}"
)

assert compute_retry_delay_sec({"X-Retry-After-Ms": "2500"}, 0) == 2.5
assert compute_retry_delay_sec({"X-Retry-After-Ms": "90000"}, 0, max_backoff_sec=30.0) == 30.0
assert compute_retry_delay_sec({"Retry-After": "3600"}, 0, max_backoff_sec=30.0) == 30.0
assert compute_retry_delay_sec({"Retry-After": "-5"}, 0, max_backoff_sec=30.0) == 0.0
assert compute_retry_delay_sec({"Retry-After": "4.5"}, 0, max_backoff_sec=30.0) == 4.5
assert compute_retry_delay_sec({}, 0, base_sec=0.5, max_backoff_sec=30.0) == 0.5
assert compute_retry_delay_sec({}, 10, base_sec=0.5, max_backoff_sec=30.0) == 30.0

print("PASS ctx_01_noisy_log_needle")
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
