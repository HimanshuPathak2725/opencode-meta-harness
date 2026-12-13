import json, random, sys
from pathlib import Path

ws = Path(sys.argv[1])
data_dir = ws / "data"
data_dir.mkdir(parents=True, exist_ok=True)
rng = random.Random(70707)
currencies = ["USD", "EUR", "GBP"]
accounts = [f"acct_{i:02d}" for i in range(1, 9)]
lines = []
for i in range(1150):
    ev = {
        "event_id": f"ev-{i:04d}",
        "ingested_seq": i,
        "ts": 1700000000 + (i % 1001),  # includes exact boundary 1700001000
        "account": accounts[i % len(accounts)],
        "currency": currencies[i % len(currencies)],
        "amount": f"{(i % 47) + 0.1:.2f}",
        "note": "payload-" + ("x" * 20),
    }
    lines.append(json.dumps(ev))
    if i in {10, 250, 777}:
        # Add malformed line right after
        lines.append("{corrupt_json_line")
    if i in {50, 300, 900}:
        # Add duplicate event_id with HIGHER ingested_seq and updated amount
        dup = dict(ev)
        dup["ingested_seq"] = 10000 + i
        dup["amount"] = "19.95"
        lines.append(json.dumps(dup))
(data_dir / "events.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
