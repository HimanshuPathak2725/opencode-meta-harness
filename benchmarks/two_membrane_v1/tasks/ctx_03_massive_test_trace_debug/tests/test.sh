#!/usr/bin/env bash
set -euo pipefail
REWARD_PATH="${REWARD_FILE:-/logs/verifier/reward.txt}"
write_reward() {
  mkdir -p "$(dirname "$REWARD_PATH")" 2>/dev/null || true
  printf "%s\n" "$1" > "$REWARD_PATH" 2>/dev/null || true
}
set +e
python3 -B - <<'PY'
import sys
sys.path.insert(0, ".")
from order_engine import OrderEngine

eng = OrderEngine({"alice": 1000, "bob": 500})
eng.place("o1", "alice", qty=10, price=50)
eng.fill("o1", 4)
eng.cancel("o1")
assert eng.orders["o1"].status == "CANCELED"
assert eng.available["alice"] == 800, eng.available
assert eng.reserved["alice"] == 0, eng.reserved

# Double cancel must raise ValueError
try:
    eng.cancel("o1")
    raise AssertionError("double cancel must raise ValueError")
except ValueError:
    pass

# Cannot cancel already FILLED order
eng.place("o2", "bob", qty=5, price=100)
eng.fill("o2", 5)
assert eng.orders["o2"].status == "FILLED"
try:
    eng.cancel("o2")
    raise AssertionError("canceling FILLED order must raise ValueError")
except ValueError:
    pass

# Full cancel of OPEN order still works
eng.place("o3", "alice", qty=2, price=100)
eng.cancel("o3")
assert eng.available["alice"] == 800 and eng.reserved["alice"] == 0

print("PASS ctx_03_massive_test_trace_debug")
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
