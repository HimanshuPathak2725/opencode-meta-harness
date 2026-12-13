#!/usr/bin/env python3
"""Regenerate harness/integrity/scripts.json after an approved script change.

This is a release operation, not an automatic hook. It records each workspace
script's SHA-256 and executable bit, and marks the manual command-line tools
whose executable bit is required.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True

import baseline_common  # noqa: E402

ENTRYPOINTS = baseline_common.SCRIPT_ENTRYPOINTS


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=None, help="Workspace root.")
    parser.add_argument("--harness-version", default=None)
    args = parser.parse_args()

    raw_root = Path(args.root) if args.root else Path(__file__).resolve().parent.parent
    if raw_root.is_symlink():
        print(f"ERROR: workspace root is a symlink: {raw_root}", file=sys.stderr)
        return 1
    root = raw_root.resolve()
    harness_version = args.harness_version
    if harness_version is None:
        latest = baseline_common.latest_snapshot(root)
        harness_version = latest["version"] if latest is not None else "0.8.3"

    if (
        not isinstance(harness_version, str)
        or not harness_version.strip()
        or not baseline_common.version_tuple(harness_version)
    ):
        print(
            f"ERROR: invalid harness_version {harness_version!r}",
            file=sys.stderr,
        )
        return 1
    scripts_dir = root / "scripts"
    if scripts_dir.is_symlink() or not scripts_dir.is_dir():
        print(f"ERROR: missing or symlinked scripts directory {scripts_dir}", file=sys.stderr)
        return 1

    entries = []
    errors: list[str] = []
    for path in sorted(scripts_dir.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            errors.append(f"script is a symlink: {rel}")
            continue
        if path.is_dir():
            errors.append(f"unexpected directory in scripts: {rel}")
            continue
        if not path.is_file():
            errors.append(f"non-regular file in scripts: {rel}")
            continue
        if path.parent != scripts_dir:
            continue
        if path.suffix not in {".py", ".sh"}:
            errors.append(f"unexpected file in scripts: {rel}")
            continue
        executable = bool(path.stat().st_mode & 0o111)
        entrypoint = path.name in ENTRYPOINTS
        if entrypoint and not executable:
            errors.append(f"entrypoint is not executable: {path.name}")
        entries.append(
            {
                "path": rel,
                "sha256": sha256_file(path),
                "bytes": path.stat().st_size,
                "executable": executable,
                "entrypoint": entrypoint,
            }
        )

    if not entries and not errors:
        errors.append("no scripts found in scripts directory")

    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1

    manifest = {
        "schema_version": "1.0.0",
        "harness_version": harness_version,
        "generated_at": datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
        "source": "scripts/*.py and scripts/*.sh",
        "scripts": entries,
    }
    sym = baseline_common.path_or_ancestor_symlink(
        root, "harness/integrity/scripts.json"
    )
    if sym:
        print(
            f"ERROR: refusing to write through symlink: {sym}",
            file=sys.stderr,
        )
        return 1
    destination = root / "harness" / "integrity" / "scripts.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=".scripts-integrity-", dir=str(destination.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
            handle.flush()
            os.fchmod(handle.fileno(), 0o644)
            os.fsync(handle.fileno())
        os.replace(tmp_path, destination)
    finally:
        if tmp_path.exists():
            tmp_path.unlink()
    print(f"OK: wrote {destination.relative_to(root)} ({len(entries)} script(s))")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
