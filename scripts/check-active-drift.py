#!/usr/bin/env python3
"""Compare the active payload with the current approved baseline snapshot.

The check is deliberately narrower than "the whole workspace is immutable":

- Immutable baseline content: every payload file listed in the snapshot
  manifest must exist with the same SHA-256.
- Current approved active configuration: the newest baseline or accepted
  snapshot is the reference. Older snapshots remain valid rollback points and
  are checked by check-baseline.py.
- Intentional mutable areas: contributions, proposals, experiments, evaluation
  cases/runs, repositories, worktrees, history events/index/summaries, tests,
  scripts, and release evidence are not treated as baseline drift.
- Unexpected governed files: extra agents, skills, commands, templates, and
  evaluation protocols under managed directories are reported.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.dont_write_bytecode = True

import baseline_common  # noqa: E402


def check_drift(root: Path, baseline: Path) -> tuple[list[str], list[str], dict]:
    errors: list[str] = []
    drift: list[str] = []
    if root.is_symlink():
        return [f"workspace root is a symlink: {root}"], [], {"baseline": baseline}
    state = baseline_common.validate_snapshot(baseline)
    if state.errors:
        return state.errors, [], {"baseline": baseline}

    root_resolved = root.resolve()
    payload_paths = {record["path"] for record in state.payload}
    roots = baseline_common.managed_roots(state.payload)
    expected_dirs = baseline_common.expected_managed_dirs(payload_paths, roots)

    seen_errors: set[str] = set()

    def add_error(msg: str) -> None:
        if msg not in seen_errors:
            seen_errors.add(msg)
            errors.append(msg)

    for record in state.payload:
        rel = record["path"]
        anc_sym = baseline_common.ancestor_symlink(root, rel)
        if anc_sym:
            add_error(f"managed directory is a symlink: {anc_sym} (ancestor of {rel})")
            continue
        active = root / rel
        if active.is_symlink():
            drift.append(f"modified (symlink): {rel}")
            continue
        if not active.is_file():
            drift.append(f"missing: {rel}")
            continue
        resolved = active.resolve(strict=False)
        if resolved == root_resolved or root_resolved not in resolved.parents:
            add_error(f"governed file escapes workspace root: {rel}")
            continue
        if baseline_common.sha256_file(active) != record["sha256"]:
            drift.append(f"modified: {rel}")

    for root_rel in sorted(roots):
        sym = baseline_common.path_or_ancestor_symlink(root, root_rel)
        if sym:
            add_error(f"managed directory is a symlink: {root_rel}")
            continue
        managed = root / root_rel
        if not managed.exists():
            continue
        if not managed.is_dir():
            add_error(f"managed path is not a directory: {root_rel}")
            continue
        for path in sorted(managed.rglob("*")):
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                if rel in expected_dirs:
                    add_error(f"managed directory is a symlink: {rel}")
                elif rel not in payload_paths:
                    drift.append(f"unexpected symlink: {rel}")
                continue
            if path.is_dir():
                if rel not in expected_dirs and not any(path.iterdir()):
                    drift.append(f"unexpected directory: {rel}")
                continue
            if rel in payload_paths:
                continue
            resolved_path = path.resolve(strict=False)
            if resolved_path == root_resolved or root_resolved not in resolved_path.parents:
                add_error(f"managed file escapes workspace root: {rel}")
                continue
            if root_rel == ".opencode/agents":
                drift.append(f"unexpected agent: {rel}")
            elif root_rel == ".opencode/commands":
                drift.append(f"unexpected command: {rel}")
            elif root_rel == ".opencode/skills":
                drift.append(f"unexpected skill file: {rel}")
            else:
                drift.append(f"unexpected governed file: {rel}")

    info = {
        "baseline": baseline,
        "snapshot_id": (state.manifest or {}).get("snapshot_id"),
        "payload_files": len(state.payload),
        "managed_roots": sorted(roots),
    }
    return errors, drift, info


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=None, help="Workspace root.")
    parser.add_argument(
        "--baseline",
        default=None,
        help=(
            "Snapshot directory. Defaults to the newest version under "
            "harness/baseline/ or harness/accepted/."
        ),
    )
    args = parser.parse_args()

    raw_root = Path(args.root) if args.root else Path(__file__).resolve().parent.parent
    if raw_root.is_symlink():
        print(f"ERROR: workspace root is a symlink: {raw_root}", file=sys.stderr)
        return 1
    root = raw_root.resolve()
    if args.baseline:
        baseline = Path(args.baseline)
        if not baseline.is_absolute():
            baseline = root / baseline
    else:
        latest = baseline_common.latest_snapshot(root)
        if latest is None:
            print("ERROR: no baseline or accepted snapshot found", file=sys.stderr)
            return 1
        baseline = latest["path"]

    errors, drift, info = check_drift(root, baseline)
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        print(f"FAILED: {len(errors)} drift check error(s)", file=sys.stderr)
        return 1
    if drift:
        for item in drift:
            print(f"DRIFT: {item}")
        print(
            f"FAILED: {len(drift)} active payload difference(s) from "
            f"{info.get('snapshot_id')}",
            file=sys.stderr,
        )
        return 1

    print(
        f"OK: active payload matches {info.get('snapshot_id')} "
        f"({info.get('payload_files')} file(s)); mutable areas ignored"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
