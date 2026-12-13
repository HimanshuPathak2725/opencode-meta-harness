from __future__ import annotations

import json
from pathlib import Path


def validate_configs(config_dir: str) -> dict:
    services: dict[str, dict] = {}
    for p in sorted(Path(config_dir).glob("*.json")):
        doc = json.loads(p.read_text(encoding="utf-8"))
        services[doc["service"]] = doc

    port_collisions: dict[str, list[str]] = {}

    cycles: list[list[str]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for name, doc in services.items():
        for dep in doc.get("depends_on", []):
            if dep in services and name in services[dep].get("depends_on", []):
                pair = tuple(sorted((name, dep)))
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    cycles.append(list(pair))

    timeout_violations = sorted(
        name
        for name, doc in services.items()
        if str(doc["timeout_ms"]) > str(doc["max_timeout_ms"])
    )

    return {
        "port_collisions": port_collisions,
        "dependency_cycles": sorted(cycles),
        "timeout_violations": timeout_violations,
    }
