from __future__ import annotations

import json
from pathlib import Path
from .aggregate import aggregate_window
from .ingest import load_events


def run_pipeline(path: str | Path, start_ts: int = 1700000000, end_ts: int = 1700001000) -> dict:
    events, skipped = load_events(path)
    totals = aggregate_window(events, start_ts, end_ts)
    return {"event_count": len(events), "skipped": skipped, "totals_usd_cents": totals}


if __name__ == "__main__":
    out = run_pipeline("data/events.jsonl")
    Path("summary.json").write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
