from __future__ import annotations

from collections import OrderedDict
from typing import Any, Callable


class TTLCache:
    def __init__(
        self,
        maxsize: int = 128,
        default_ttl: float = 60.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if maxsize < 0:
            raise ValueError("maxsize must be >= 0")
        self.maxsize = maxsize
        self.default_ttl = float(default_ttl)
        self._clock = clock or (lambda: 0.0)
        # key -> (value, expires_at)
        self._data: OrderedDict[Any, tuple[Any, float]] = OrderedDict()

    def _now(self) -> float:
        return float(self._clock())

    def set(self, key: Any, value: Any, ttl: float | None = None) -> None:
        eff_ttl = self.default_ttl if ttl is None else float(ttl)
        expires_at = self._now() + eff_ttl
        if key in self._data:
            self._data[key] = (value, expires_at)
            return
        if len(self._data) >= self.maxsize:
            self._data.popitem(last=False)
        self._data[key] = (value, expires_at)

    def get(self, key: Any, default: Any = None) -> Any:
        item = self._data.get(key)
        if item is None:
            return default
        value, expires_at = item
        if self._now() > expires_at:
            return default
        self._data.move_to_end(key)
        return value

    def __contains__(self, key: Any) -> bool:
        return self.get(key, None) is not None

    def __len__(self) -> int:
        return len(self._data)

    def keys(self) -> list[Any]:
        return list(self._data.keys())
