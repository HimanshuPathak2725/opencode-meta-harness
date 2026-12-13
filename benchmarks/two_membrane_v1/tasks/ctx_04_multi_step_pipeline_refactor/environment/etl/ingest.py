from __future__ import annotations

import json
from pathlib import Path


def load_events(path: str | Path) -> tuple[list[dict], int]:
    by_id: dict[str, dict] = {}
    skipped = 0
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        if not raw.strip():
            continue
        try:
            ev = json.loads(raw)
        except json.JSONDecodeError:
            skipped += 1
            continue
        eid = ev["event_id"]
        if eid not in by_id:
            by_id[eid] = ev
    return list(by_id.values()), skipped
