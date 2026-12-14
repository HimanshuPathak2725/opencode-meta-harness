#!/usr/bin/env python3
"""Verify a harness snapshot against its MANIFEST.json and SHA256SUMS.

Checks performed:
- manifest structure, safe relative paths, duplicate paths
- every listed file exists as a regular file (not a symlink)
- every file hash and size matches the manifest
- no unlisted snapshot files
- SHA256SUMS lists exactly the same paths and hashes as the manifest
- snapshot metadata (README.md, MANIFEST.json, SHA256SUMS) is not treated as
  active payload
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.dont_write_bytecode = True

import baseline_common  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--snapshot",
        default=None,
        help="Snapshot directory, relative to the workspace root or absolute (defaults to newest HARNESS_v* baseline).",
    )
    parser.add_argument("--root", default=None, help="Workspace root.")
    args = parser.parse_args()

    root = Path(args.root).resolve() if args.root else Path(__file__).resolve().parent.parent
    if args.snapshot:
        snapshot = Path(args.snapshot)
        if not snapshot.is_absolute():
            snapshot = root / snapshot
    else:
        latest = baseline_common.latest_snapshot(root)
        if latest is None:
            print("ERROR: no baseline snapshot found; pass --snapshot explicitly", file=sys.stderr)
            return 1
        snapshot = latest["path"]

    state = baseline_common.validate_snapshot(snapshot)
    if state.errors:
        for error in state.errors:
            print(f"ERROR: {error}", file=sys.stderr)
        print(f"FAILED: {len(state.errors)} snapshot check(s)", file=sys.stderr)
        return 1

    manifest = state.manifest or {}
    print(
        f"OK: {manifest.get('snapshot_id')} has {len(state.payload)} payload file(s) "
        f"and {len(state.metadata)} metadata file(s); manifest and SHA256SUMS agree"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
