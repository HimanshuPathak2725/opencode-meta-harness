import json, sys
from pathlib import Path

ws = Path(sys.argv[1])
cfg_dir = ws / "configs"
cfg_dir.mkdir(parents=True, exist_ok=True)
pad = "service-metadata-descriptor-" * 75  # ~2.1 KiB per manifest -> ~110 KiB total across 40 files
for idx in range(1, 41):
    name = f"svc_{idx:02d}"
    port = 9000 + idx
    deps = [f"svc_{idx - 1:02d}"] if idx > 1 and idx not in {7, 22, 35} else []
    timeout_ms = 5000 + (idx * 100)
    if idx == 29:
        port = 9014
    if idx == 7:
        deps = ["svc_22"]
    elif idx == 22:
        deps = ["svc_35"]
    elif idx == 35:
        deps = ["svc_07"]
    if idx == 19:
        timeout_ms = 120000  # string "120000" < "30000" lexicographically!
    doc = {
        "service": name,
        "listen_port": port,
        "timeout_ms": timeout_ms,
        "max_timeout_ms": 30000,
        "depends_on": deps,
        "owner": f"team-{(idx % 5) + 1}",
        "notes": pad,
    }
    (cfg_dir / f"{name}.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
