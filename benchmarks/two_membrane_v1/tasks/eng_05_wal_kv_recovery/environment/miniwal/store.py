from __future__ import annotations

from pathlib import Path
from .wal import encode_frame, replay_wal


class KVStore:
    def __init__(self, wal_path: str | Path) -> None:
        self.wal_path = Path(wal_path)
        self._state: dict[str, object] = {}
        for rec in replay_wal(self.wal_path):
            if rec.get("op") == "put":
                self._state[rec["k"]] = rec["v"]

    def put(self, key: str, value: object) -> None:
        self.wal_path.parent.mkdir(parents=True, exist_ok=True)
        with self.wal_path.open("ab") as fh:
            fh.write(encode_frame({"op": "put", "k": key, "v": value}))
        self._state[key] = value

    def delete(self, key: str) -> None:
        self.wal_path.parent.mkdir(parents=True, exist_ok=True)
        with self.wal_path.open("ab") as fh:
            fh.write(encode_frame({"op": "del", "k": key}))
        self._state.pop(key, None)

    def get(self, key: str, default: object = None) -> object:
        return self._state.get(key, default)

    def keys(self) -> list[str]:
        return sorted(self._state.keys())

    def compact(self) -> None:
        with self.wal_path.open("wb") as fh:
            for k, v in sorted(self._state.items()):
                fh.write(encode_frame({"op": "put", "k": k, "v": v}))
