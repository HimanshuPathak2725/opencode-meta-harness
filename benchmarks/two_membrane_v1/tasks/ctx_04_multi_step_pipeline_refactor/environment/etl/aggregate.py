from __future__ import annotations

from .normalize import to_usd_cents


def aggregate_window(events: list[dict], start_ts: int, end_ts: int) -> dict[str, int]:
    totals: dict[str, int] = {}
    for ev in events:
        ts = int(ev["ts"])
        if start_ts <= ts < end_ts:
            acct = ev["account"]
            totals[acct] = totals.get(acct, 0) + to_usd_cents(ev["amount"], ev["currency"])
    return dict(sorted(totals.items()))
