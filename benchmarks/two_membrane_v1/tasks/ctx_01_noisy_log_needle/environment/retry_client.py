from __future__ import annotations

from typing import Mapping


def compute_retry_delay_sec(
    headers: Mapping[str, str] | None,
    attempt: int,
    base_sec: float = 0.5,
    max_backoff_sec: float = 30.0,
) -> float:
    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    if "x-retry-after-ms" in hdrs:
        return float(hdrs["x-retry-after-ms"])
    if "retry-after" in hdrs:
        return float(hdrs["retry-after"])
    return base_sec * (2 ** attempt)
