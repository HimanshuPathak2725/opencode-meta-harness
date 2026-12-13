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
from decimal import Decimal, ROUND_HALF_UP
sys.path.insert(0, ".")
from etl.runner import run_pipeline
from etl.normalize import to_usd_cents

# Reference computation directly from data/events.jsonl
rates = {"USD": Decimal("1.00"), "EUR": Decimal("1.10"), "GBP": Decimal("1.25")}
by_id = {}
skipped = 0
for raw in pathlib.Path("data/events.jsonl").read_text(encoding="utf-8").splitlines():
    if not raw.strip():
        continue
    try:
        ev = json.loads(raw)
    except json.JSONDecodeError:
        skipped += 1
        continue
    eid = ev["event_id"]
    if eid not in by_id or int(ev["ingested_seq"]) > int(by_id[eid]["ingested_seq"]):
        by_id[eid] = ev
exp_totals = {}
for ev in by_id.values():
    if 1700000000 <= int(ev["ts"]) <= 1700001000:
        cents = int((Decimal(str(ev["amount"])) * rates[ev["currency"]] * Decimal("100")).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
        exp_totals[ev["account"]] = exp_totals.get(ev["account"], 0) + cents
exp_totals = dict(sorted(exp_totals.items()))

got = run_pipeline("data/events.jsonl", 1700000000, 1700001000)
assert got["skipped"] == skipped == 3, got
assert got["event_count"] == len(by_id) == 1150, got
assert got["totals_usd_cents"] == exp_totals, f"totals mismatch: {got['totals_usd_cents']} != {exp_totals}"

# Check half-up exact cent rounding on tricky binary float values (e.g. 0.145 * 1.00, 1.005 * 1.00, 0.29 * 1.10)
assert to_usd_cents("1.005", "USD") == 101
assert to_usd_cents("0.29", "EUR") == 32   # 0.29 * 1.10 = 0.319 -> 31.9 -> 32 cents (float int() gave 31!)
assert to_usd_cents("0.10", "GBP") == 13   # 0.10 * 1.25 = 0.125 -> 12.5 -> 13 cents

# Check summary.json matches
sum_path = pathlib.Path("summary.json")
assert sum_path.is_file(), "missing summary.json"
assert json.loads(sum_path.read_text(encoding="utf-8")) == got

# Unseen mini-dataset with exact end_ts boundary and out-of-order duplicate seq
with tempfile.TemporaryDirectory() as td:
    p = pathlib.Path(td) / "mini.jsonl"
    p.write_text(
        '{"event_id":"e1","ingested_seq":5,"ts":200,"account":"a","currency":"USD","amount":"1.00"}\n'
        '{"event_id":"e1","ingested_seq":2,"ts":200,"account":"a","currency":"USD","amount":"99.00"}\n'
        '{"event_id":"e2","ingested_seq":1,"ts":300,"account":"a","currency":"EUR","amount":"0.29"}\n',
        encoding="utf-8",
    )
    r2 = run_pipeline(p, 200, 300)
    assert r2["totals_usd_cents"] == {"a": 132}, r2

print("PASS ctx_04_multi_step_pipeline_refactor")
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
