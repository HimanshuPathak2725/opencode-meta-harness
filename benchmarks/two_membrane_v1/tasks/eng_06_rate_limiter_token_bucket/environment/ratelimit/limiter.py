from __future__ import annotations

from typing import Callable
from .quota import Quota


class TokenBucketLimiter:
    def __init__(self, quota: Quota, clock: Callable[[], float]) -> None:
        self.quota = quota
        self._clock = clock
        self._buckets: dict[str, tuple[float, float]] = {}

    def _refill(self, key: str) -> tuple[float, float]:
        now = float(self._clock())
        if key not in self._buckets:
            self._buckets[key] = (float(self.quota.capacity), now)
            return self._buckets[key]
        tokens, last = self._buckets[key]
        tokens = tokens + (now - last) * self.quota.rate_per_sec
        self._buckets[key] = (tokens, now)
        return tokens, now

    def allow(self, key: str, cost: float = 1.0) -> bool:
        tokens, now = self._refill(key)
        if tokens >= cost:
            self._buckets[key] = (tokens - cost, now)
            return True
        return False

    def retry_after(self, key: str, cost: float = 1.0) -> float:
        tokens, _ = self._refill(key)
        return (cost - tokens) / self.quota.rate_per_sec

    def prune_idle(self, max_idle_sec: float) -> int:
        now = float(self._clock())
        removed = 0
        for k, (_, last) in self._buckets.items():
            if now - last >= max_idle_sec:
                del self._buckets[k]
                removed += 1
        return removed

    def active_keys(self) -> int:
        return len(self._buckets)
