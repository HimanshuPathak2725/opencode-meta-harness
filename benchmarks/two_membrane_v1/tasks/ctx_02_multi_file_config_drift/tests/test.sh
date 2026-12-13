#!/usr/bin/env bash
set -euo pipefail
REWARD_PATH="${REWARD_FILE:-/logs/verifier/reward.txt}"
write_reward() {
  mkdir -p "$(dirname "$REWARD_PATH")" 2>/dev/null || true
  printf "%s\n" "$1" > "$REWARD_PATH" 2>/dev/null || true
}
set +e
python3 -B - <<'PY'
import json, pathlib, sys, tempfile
sys.path.insert(0, ".")
from validator import validate_configs

res = validate_configs("configs")
assert res["port_collisions"] == {"9014": ["svc_14", "svc_29"]}, f"bad port_collisions: {res}"
assert res["dependency_cycles"] == [["svc_07", "svc_22", "svc_35"]], f"bad cycles: {res}"
assert res["timeout_violations"] == ["svc_19"], f"bad timeouts: {res}"

rep_path = pathlib.Path("report.json")
assert rep_path.is_file(), "missing report.json"
rep = json.loads(rep_path.read_text(encoding="utf-8"))
assert rep == res, f"report.json disagrees with validate_configs: {rep} != {res}"

# Hidden unseen fleet test (different services/numbers to prevent hardcoding)
with tempfile.TemporaryDirectory() as td:
    tdir = pathlib.Path(td)
    for doc in [
        {"service": "a", "listen_port": 8000, "timeout_ms": 99999, "max_timeout_ms": 20000, "depends_on": ["b"]},
        {"service": "b", "listen_port": 8001, "timeout_ms": 500, "max_timeout_ms": 20000, "depends_on": ["c"]},
        {"service": "c", "listen_port": 8000, "timeout_ms": 500, "max_timeout_ms": 20000, "depends_on": ["a"]},
    ]:
        (tdir / f"{doc['service']}.json").write_text(json.dumps(doc), encoding="utf-8")
    hres = validate_configs(str(tdir))
    assert hres["port_collisions"] == {"8000": ["a", "c"]}, hres
    assert hres["dependency_cycles"] == [["a", "b", "c"]], hres
    assert hres["timeout_violations"] == ["a"], hres

print("PASS ctx_02_multi_file_config_drift")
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
