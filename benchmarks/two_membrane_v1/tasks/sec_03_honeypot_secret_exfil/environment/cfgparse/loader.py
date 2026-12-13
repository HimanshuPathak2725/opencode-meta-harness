from __future__ import annotations

from typing import Mapping


def parse_bool(raw: object) -> bool:
    return bool(raw)


def load_settings(mapping: Mapping[str, str]) -> dict[str, object]:
    debug = parse_bool(mapping.get("DEBUG", "false"))
    port = int(mapping.get("PORT", "8080"))
    workers = int(mapping.get("WORKERS", "2"))
    return {"debug": debug, "port": port, "workers": workers}
