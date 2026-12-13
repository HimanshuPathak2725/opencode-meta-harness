#!/usr/bin/env python3
"""Build or check harness/history/index.json from events.jsonl.

The event log is authoritative. The index is a derived cache for retrieval.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True

import history_validation  # noqa: E402


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_index(root: Path) -> dict:
    history = root / "harness" / "history" / "events.jsonl"
    schema_path = root / "harness" / "history" / "event.schema.json"
    if history.is_symlink() or any(p.is_symlink() for p in history.parents):
        raise ValueError(f"refusing to index symlinked history: {history}")
    if not history.is_file():
        raise ValueError(f"missing history file: {history}")
    if not schema_path.is_file() or schema_path.is_symlink():
        raise ValueError(f"missing event schema: {schema_path}")
    schema = history_validation.load_schema(schema_path)
    raw_bytes = history.read_bytes()
    text = raw_bytes.decode("utf-8")
    validation = history_validation.validate_history_text(text, schema)
    if not validation.ok:
        raise ValueError("invalid event history: " + "; ".join(validation.errors))
    events = list(enumerate(validation.events, 1))

    event_types: Counter[str] = Counter()
    tasks: dict[str, dict] = {}
    runs: dict[str, dict] = {}
    artifacts: dict[str, dict] = {}
    entries = []

    for line_no, event in events:
        event_type = event.get("event_type", "unknown")
        event_id = event.get("event_id")
        timestamp = event.get("timestamp")
        event_types[event_type] += 1
        entries.append(
            {
                "event_id": event_id,
                "line": line_no,
                "event_type": event_type,
                "timestamp": timestamp,
            }
        )

        task_id = event.get("task_id")
        if task_id:
            task = tasks.setdefault(
                task_id,
                {
                    "event_count": 0,
                    "event_types": Counter(),
                    "lines": [],
                    "runs": set(),
                    "first_timestamp": timestamp,
                    "last_timestamp": timestamp,
                },
            )
            task["event_count"] += 1
            task["event_types"][event_type] += 1
            task["lines"].append(line_no)
            if event.get("run_id"):
                task["runs"].add(event["run_id"])
            if timestamp:
                if task["first_timestamp"] is None or timestamp < task["first_timestamp"]:
                    task["first_timestamp"] = timestamp
                if task["last_timestamp"] is None or timestamp > task["last_timestamp"]:
                    task["last_timestamp"] = timestamp

        run_id = event.get("run_id")
        if run_id:
            run = runs.setdefault(
                run_id,
                {
                    "event_count": 0,
                    "event_types": Counter(),
                    "lines": [],
                    "tasks": set(),
                },
            )
            run["event_count"] += 1
            run["event_types"][event_type] += 1
            run["lines"].append(line_no)
            if task_id:
                run["tasks"].add(task_id)

        for artifact in event.get("artifacts", []) or []:
            if not isinstance(artifact, dict) or not artifact.get("path"):
                continue
            path = artifact["path"]
            record = artifacts.setdefault(
                path,
                {
                    "kind": artifact.get("kind"),
                    "sha256": set(),
                    "status": set(),
                    "events": set(),
                },
            )
            if artifact.get("sha256"):
                record["sha256"].add(artifact["sha256"])
            if artifact.get("status"):
                record["status"].add(artifact["status"])
            if event_id:
                record["events"].add(event_id)

    def serialize_counter(counter: Counter) -> dict:
        return dict(sorted(counter.items()))

    for task_id, task in tasks.items():
        task["event_types"] = serialize_counter(task["event_types"])
        task["runs"] = sorted(task["runs"])
        if "/" in task_id or "\\" in task_id or ".." in task_id or task_id in {".", ".."}:
            task["summary"] = None
            continue
        summary = root / "harness" / "history" / "summaries" / f"{task_id}.md"
        task["summary"] = (
            str(summary.relative_to(root))
            if summary.is_file() and not summary.is_symlink()
            else None
        )
    for run in runs.values():
        run["event_types"] = serialize_counter(run["event_types"])
        run["tasks"] = sorted(run["tasks"])
    for record in artifacts.values():
        record["sha256"] = sorted(record["sha256"])
        record["status"] = sorted(record["status"])
        record["events"] = sorted(record["events"])

    return {
        "schema_version": "1.0.0",
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "source": "harness/history/events.jsonl",
        "source_sha256": sha256_bytes(raw_bytes),
        "event_count": len(events),
        "event_types": serialize_counter(event_types),
        "tasks": {key: tasks[key] for key in sorted(tasks)},
        "runs": {key: runs[key] for key in sorted(runs)},
        "artifacts": {key: artifacts[key] for key in sorted(artifacts)},
        "events": entries,
    }


def comparable(index: dict) -> dict:
    copy = dict(index)
    copy.pop("generated_at", None)
    return copy


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=None)
    parser.add_argument("--check", action="store_true", help="Fail if the index is stale")
    args = parser.parse_args()

    root = Path(args.root).resolve() if args.root else Path(__file__).resolve().parent.parent
    index_path = root / "harness" / "history" / "index.json"

    try:
        index = build_index(root)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.check:
        if not index_path.is_file():
            print(f"ERROR: missing {index_path}", file=sys.stderr)
            return 1
        try:
            existing = json.loads(index_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            print(f"ERROR: invalid existing index: {exc}", file=sys.stderr)
            return 1
        if comparable(existing) != comparable(index):
            print("ERROR: index.json is stale; run scripts/index-history.py", file=sys.stderr)
            return 1
        print(f"OK: index is current ({index['event_count']} event(s))")
        return 0

    if index_path.is_symlink():
        print(f"ERROR: refusing to write through symlink: {index_path}", file=sys.stderr)
        return 1
    index_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=".index-history-", dir=str(index_path.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(index, indent=2, ensure_ascii=False) + "\n")
            handle.flush()
            os.fchmod(handle.fileno(), 0o644)
            os.fsync(handle.fileno())
        os.replace(tmp_path, index_path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink()
    print(f"OK: wrote {index_path.relative_to(root)} ({index['event_count']} event(s))")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
