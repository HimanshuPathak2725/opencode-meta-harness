#!/usr/bin/env python3
"""Validate harness/history/events.jsonl against the event schema and hash chain.

Checks unique IDs, event types, field types, UTC timestamps ending in Z, append
order, correction references, artifact structure, evidence shape, measurements
shape, model identity, provenance fields, SHA-256 hash-chain links, legacy
prefix commitments, and optionally an external Merkle witness checkpoint.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.dont_write_bytecode = True

import history_validation  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=None, help="Workspace root.")
    parser.add_argument(
        "--file",
        default=None,
        help="History file; defaults to harness/history/events.jsonl.",
    )
    parser.add_argument(
        "--witness",
        default=None,
        help="Optional external witness JSONL path to verify against.",
    )
    args = parser.parse_args()

    root = (
        Path(args.root).resolve()
        if args.root
        else Path(__file__).resolve().parent.parent
    )
    history = (
        Path(args.file) if args.file else root / "harness" / "history" / "events.jsonl"
    )
    schema_path = root / "harness" / "history" / "event.schema.json"

    if not schema_path.is_file() or schema_path.is_symlink():
        print(f"error: missing or symlinked {schema_path}", file=sys.stderr)
        return 2
    try:
        schema = history_validation.load_schema(schema_path)
    except (OSError, ValueError) as exc:
        print(f"error: invalid event schema: {exc}", file=sys.stderr)
        return 2

    result = history_validation.validate_history_file(history, schema)
    if result.errors:
        for error in result.errors:
            print(f"ERROR: {error}", file=sys.stderr)
        print(
            f"FAILED: {len(result.errors)} error(s) across "
            f"{len(result.events)} event(s)",
            file=sys.stderr,
        )
        return 1

    if args.witness:
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "witness_history_mod",
            Path(__file__).resolve().parent / "witness-history.py",
        )
        assert spec and spec.loader
        witness_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(witness_mod)
        report = witness_mod.verify_history_against_witness(
            root, Path(args.witness).expanduser(), require_witness=True
        )
        if not report["ok"]:
            for error in report["errors"]:
                print(f"ERROR: {error}", file=sys.stderr)
            print("FAILED: witness verification failed", file=sys.stderr)
            return 1

    print(
        f"OK: {len(result.events)} event(s) validated "
        f"(chained={result.chained_count}, legacy={result.legacy_count}, "
        f"merkle={(result.merkle_root_sha256 or '')[:16]}...)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
