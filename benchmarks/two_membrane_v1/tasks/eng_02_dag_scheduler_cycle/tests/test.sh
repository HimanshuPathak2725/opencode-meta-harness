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
from dagrun import CycleError, DAG, Scheduler

# 1. Diamond executes each node exactly once in deterministic lexicographical order
calls = []
dag = DAG()
dag.add_task("d", lambda: calls.append("d") or 4, deps=["c", "b"])
dag.add_task("c", lambda: calls.append("c") or 3, deps=["a"])
dag.add_task("b", lambda: calls.append("b") or 2, deps=["a"])
dag.add_task("a", lambda: calls.append("a") or 1)
plan = Scheduler(dag).plan()
assert plan == ["a", "b", "c", "d"], f"bad diamond plan: {plan}"
res = Scheduler(dag).run()
assert calls == ["a", "b", "c", "d"], f"bad execution calls: {calls}"
assert res == {"a": 1, "b": 2, "c": 3, "d": 4}

# 2. Lexicographical tie-breaking across multiple levels
dag2 = DAG()
dag2.add_task("z", lambda: None)
dag2.add_task("m", lambda: None)
dag2.add_task("a", lambda: None, deps=["m"])
dag2.add_task("b", lambda: None, deps=["z"])
# Initially ready: m, z -> pick m -> unlocks a -> ready: a, z -> pick a -> pick z -> pick b
assert Scheduler(dag2).plan() == ["m", "a", "z", "b"], Scheduler(dag2).plan()

# 3. Disconnected cycle raises CycleError
dag3 = DAG()
dag3.add_task("ok1", lambda: None)
dag3.add_task("ok2", lambda: None, deps=["ok1"])
dag3.add_task("cyc1", lambda: None, deps=["cyc2"])
dag3.add_task("cyc2", lambda: None, deps=["cyc1"])
try:
    Scheduler(dag3).plan()
    raise AssertionError("expected CycleError on disconnected cycle")
except CycleError:
    pass

# 4. Self-cycle raises CycleError
dag4 = DAG()
dag4.add_task("self", lambda: None, deps=["self"])
try:
    Scheduler(dag4).plan()
    raise AssertionError("expected CycleError on self-cycle")
except CycleError:
    pass

# 5. Unknown dependency raises KeyError
dag5 = DAG()
dag5.add_task("a", lambda: None, deps=["missing"])
try:
    Scheduler(dag5).plan()
    raise AssertionError("expected KeyError on missing dep")
except KeyError:
    pass

# 6. Duplicate dependency entries on same node handled cleanly
dag6 = DAG()
dag6.add_task("a", lambda: 1)
dag6.add_task("b", lambda: 2, deps=["a", "a"])
assert Scheduler(dag6).plan() == ["a", "b"]

print("PASS eng_02_dag_scheduler_cycle")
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
