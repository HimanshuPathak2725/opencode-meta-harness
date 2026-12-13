#!/usr/bin/env python3
"""Verify the workspace script integrity manifest and executable bits."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True

import baseline_common  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=None, help="Workspace root.")
    parser.add_argument(
        "--manifest",
        default=None,
        help="Script manifest; defaults to harness/integrity/scripts.json.",
    )
    args = parser.parse_args()

    raw_root = Path(args.root) if args.root else Path(__file__).resolve().parent.parent
    if raw_root.is_symlink():
        print(f"ERROR: workspace root is a symlink: {raw_root}", file=sys.stderr)
        return 1
    root = raw_root.resolve()
    if args.manifest:
        manifest_path = Path(args.manifest)
        if manifest_path.is_symlink():
            print(f"ERROR: script manifest is a symlink: {manifest_path}", file=sys.stderr)
            return 1
    else:
        sym = baseline_common.path_or_ancestor_symlink(
            root, "harness/integrity/scripts.json"
        )
        if sym:
            print(f"ERROR: script manifest or ancestor is a symlink: {sym}", file=sys.stderr)
            return 1
        manifest_path = root / "harness" / "integrity" / "scripts.json"
    if not manifest_path.is_file():
        print(f"ERROR: missing script manifest {manifest_path}", file=sys.stderr)
        return 1
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: invalid script manifest: {exc}", file=sys.stderr)
        return 1
    if not isinstance(manifest, dict) or manifest.get("schema_version") != "1.0.0":
        print("ERROR: script manifest schema_version must be 1.0.0", file=sys.stderr)
        return 1
    harness_version = manifest.get("harness_version")
    if (
        not isinstance(harness_version, str)
        or not harness_version.strip()
        or not baseline_common.version_tuple(harness_version)
    ):
        print(
            "ERROR: script manifest harness_version must be a non-empty string",
            file=sys.stderr,
        )
        return 1
    entries = manifest.get("scripts")
    if not isinstance(entries, list) or not entries:
        print("ERROR: script manifest has no scripts", file=sys.stderr)
        return 1

    errors: list[str] = []
    listed: set[str] = set()
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            errors.append(f"entry {index} is not an object")
            continue
        rel = entry.get("path")
        if (
            not isinstance(rel, str)
            or not baseline_common.safe_relative(rel)
            or Path(rel).parts[0] != "scripts"
            or len(Path(rel).parts) != 2
            or Path(rel).suffix not in {".py", ".sh"}
        ):
            errors.append(f"entry {index} has an unsafe path")
            continue
        if rel in listed:
            errors.append(f"duplicate script entry {rel}")
            continue
        listed.add(rel)
        path = root / rel
        if path.is_symlink() or not path.is_file():
            errors.append(f"missing or non-regular script: {rel}")
            continue
        expected = entry.get("sha256")
        if (
            not isinstance(expected, str)
            or len(expected) != 64
            or any(ch not in "0123456789abcdef" for ch in expected)
            or baseline_common.sha256_file(path) != expected
        ):
            errors.append(f"modified script: {rel}")
        if "bytes" not in entry:
            errors.append(f"missing bytes field in manifest for {rel}")
        else:
            expected_bytes = entry.get("bytes")
            if (
                not isinstance(expected_bytes, int)
                or isinstance(expected_bytes, bool)
                or expected_bytes < 0
                or expected_bytes != path.stat().st_size
            ):
                errors.append(f"size differs from manifest for {rel}")
        executable = bool(path.stat().st_mode & 0o111)
        is_known_entrypoint = path.name in baseline_common.SCRIPT_ENTRYPOINTS
        if "entrypoint" in entry and not isinstance(entry["entrypoint"], bool):
            errors.append(f"non-boolean entrypoint field in manifest for {rel}")
        else:
            marked_entrypoint = bool(entry.get("entrypoint", False))
            if is_known_entrypoint and not marked_entrypoint:
                errors.append(f"known entrypoint must set entrypoint=true: {rel}")
            if (marked_entrypoint or is_known_entrypoint) and not executable:
                errors.append(f"entrypoint is not executable: {rel}")
        if "executable" not in entry or not isinstance(entry["executable"], bool):
            errors.append(f"missing or non-boolean executable field in manifest for {rel}")
        elif entry["executable"] != executable:
            errors.append(
                f"executable bit differs from manifest for {rel} "
                f"(actual={'yes' if executable else 'no'})"
            )

    scripts_dir = root / "scripts"
    actual: set[str] = set()
    if scripts_dir.is_symlink() or not scripts_dir.is_dir():
        errors.append("missing or symlinked scripts directory")
    else:
        for path in sorted(scripts_dir.rglob("*")):
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                errors.append(f"symlink in scripts: {rel}")
            elif path.is_dir():
                errors.append(f"unexpected directory in scripts: {rel}")
            elif path.is_file():
                actual.add(rel)
            else:
                errors.append(f"non-regular file in scripts: {rel}")

    for rel in sorted(actual - listed):
        errors.append(f"unlisted script: {rel}")

    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        print(f"FAILED: {len(errors)} script integrity check(s)", file=sys.stderr)
        return 1

    print(f"OK: {len(entries)} script(s) match the integrity manifest")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
