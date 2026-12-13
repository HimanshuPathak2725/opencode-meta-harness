#!/usr/bin/env python3
"""Verify a harness snapshot and restore its payload files safely.

Default mode is a dry run: it prints what would be created, overwritten,
unchanged, pruned, or backed up, and refuses to describe an unsafe plan as
successful.

Apply mode requires ``--apply``. Existing files are never replaced unless
``--force`` is supplied, and every replacement is copied to a verified backup
first. Files outside the manifest are never deleted; ``--prune`` moves them to
the same backup area.

The snapshot's README.md, MANIFEST.json, and SHA256SUMS are metadata. They are
verified but never copied into the target.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True

import baseline_common  # noqa: E402

METADATA_NAMES = baseline_common.SNAPSHOT_METADATA_NAMES


def timestamp() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y%m%dT%H%M%SZ")


def copy_file_nofollow(source: Path, destination: Path) -> None:
    """Copy a regular source to destination without following destination links.

    The write goes to a temporary file in the destination directory and is then
    atomically renamed over the destination. The caller must have rejected
    symlinks and non-regular destination entries during preflight.
    """
    destination.parent.mkdir(parents=True, exist_ok=True)
    handle, temp_name = tempfile.mkstemp(
        prefix=".harness-restore-", dir=str(destination.parent)
    )
    os.close(handle)
    temp_path = Path(temp_name)
    try:
        shutil.copy2(source, temp_path)
        os.replace(temp_path, destination)
    finally:
        if temp_path.exists():
            temp_path.unlink()


def destination_issue(target: Path, rel: str, snapshot: Path) -> str | None:
    """Return a reason the destination is unsafe, or None."""
    destination = target / rel
    current = target
    for part in Path(rel).parts[:-1]:
        current = current / part
        if current.is_symlink():
            return f"parent component is a symlink: {current}"
        if current.exists() and not current.is_dir():
            return f"parent component is not a directory: {current}"
    if destination.is_symlink():
        return f"destination is a symlink: {destination}"
    if destination.exists() and not destination.is_file():
        return f"destination is not a regular file: {destination}"
    resolved = destination.resolve(strict=False)
    target_resolved = target.resolve()
    if resolved != target_resolved and target_resolved not in resolved.parents:
        return f"destination escapes the target: {resolved}"
    if resolved == snapshot or snapshot in resolved.parents:
        return f"destination is inside the snapshot: {resolved}"
    return None


def backup_location(backup_dir: Path, rel: str) -> Path:
    return backup_dir / rel


def collect_unexpected(
    target: Path, payload_paths: set[str], roots: set[str]
) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    unexpected: list[str] = []
    expected_dirs = baseline_common.expected_managed_dirs(payload_paths, roots)
    for root_rel in sorted(roots):
        sym = baseline_common.path_or_ancestor_symlink(target, root_rel)
        if sym:
            errors.append(f"managed directory is a symlink: {target / sym}")
            continue
        root = target / root_rel
        if not root.exists():
            continue
        if not root.is_dir():
            errors.append(f"managed path is not a directory: {root}")
            continue
        for path in sorted(root.rglob("*")):
            rel = path.relative_to(target).as_posix()
            if path.is_symlink():
                if rel not in payload_paths:
                    unexpected.append(rel)
                continue
            if path.is_dir():
                if rel not in expected_dirs and not any(path.iterdir()):
                    unexpected.append(rel)
                continue
            if path.is_file():
                if rel not in payload_paths:
                    unexpected.append(rel)
                continue
            errors.append(f"managed path contains non-regular file: {path}")
    return errors, sorted(set(unexpected))


def build_plan(
    target: Path, state: baseline_common.SnapshotState
) -> tuple[list[dict], list[str], list[str]]:
    actions: list[dict] = []
    errors: list[str] = []
    payload_paths = {record["path"] for record in state.payload}

    for record in state.payload:
        rel = record["path"]
        issue = destination_issue(target, rel, state.snapshot)
        if issue:
            errors.append(f"{rel}: {issue}")
            continue
        destination = target / rel
        if not destination.exists():
            actions.append({"action": "create", "path": rel, "record": record})
            continue
        current_hash = baseline_common.sha256_file(destination)
        if current_hash == record["sha256"]:
            actions.append({"action": "unchanged", "path": rel, "record": record})
        else:
            actions.append(
                {
                    "action": "overwrite",
                    "path": rel,
                    "record": record,
                    "original_sha256": current_hash,
                }
            )

    roots = baseline_common.managed_roots(state.payload)
    unexpected_errors, unexpected = collect_unexpected(target, payload_paths, roots)
    errors.extend(unexpected_errors)

    return actions, unexpected, errors


def backup_original(
    original: Path, backup_dir: Path, rel: str, reason: str, entries: list[dict]
) -> None:
    destination = backup_location(backup_dir, rel)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if original.is_symlink():
        target = os.readlink(original)
        os.symlink(target, destination)
        if not destination.is_symlink() or os.readlink(destination) != target:
            raise RuntimeError(f"backup symlink verification failed for {rel}")
        entries.append(
            {
                "path": rel,
                "reason": reason,
                "status": "symlink",
                "symlink_target": target,
                "backup": str(destination),
            }
        )
        return
    if original.is_dir():
        destination.mkdir(parents=True, exist_ok=True)
        if not destination.is_dir() or destination.is_symlink():
            raise RuntimeError(f"backup directory verification failed for {rel}")
        entries.append(
            {
                "path": rel,
                "reason": reason,
                "status": "directory",
                "backup": str(destination),
            }
        )
        return
    shutil.copy2(original, destination)
    digest = baseline_common.sha256_file(destination)
    source_digest = baseline_common.sha256_file(original)
    if digest != source_digest:
        raise RuntimeError(f"backup hash mismatch for {rel}")
    entries.append(
        {
            "path": rel,
            "reason": reason,
            "status": "verified",
            "sha256": digest,
            "bytes": destination.stat().st_size,
            "backup": str(destination),
        }
    )


def cleanup_empty_pruned_parents(
    start_parent: Path,
    target: Path,
    roots: set[str],
    expected_dirs: set[str],
) -> None:
    current = start_parent
    while current != target and target in current.parents:
        rel = current.relative_to(target).as_posix()
        if rel in roots or rel in expected_dirs:
            break
        if current.is_symlink() or not current.is_dir() or any(current.iterdir()):
            break
        current.rmdir()
        current = current.parent


def default_external_backup_base() -> Path:
    return (
        Path.home()
        / ".local"
        / "state"
        / "oss-contribution-harness"
        / "restore-backups"
    )


def rollback_partial_restore(
    target: Path,
    backup_dir: Path,
    created_files: list[str],
    overwritten_files: list[str],
    pruned_items: list[str],
) -> list[str]:
    rollback_errors: list[str] = []
    for rel in reversed(pruned_items):
        dest = target / rel
        bkp = backup_location(backup_dir, rel)
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            if bkp.is_symlink():
                if dest.exists() or dest.is_symlink():
                    dest.unlink()
                os.symlink(os.readlink(bkp), dest)
            elif bkp.is_dir():
                dest.mkdir(parents=True, exist_ok=True)
            elif bkp.is_file():
                copy_file_nofollow(bkp, dest)
        except OSError as exc:
            rollback_errors.append(f"rollback prune {rel}: {exc}")

    for rel in reversed(overwritten_files):
        dest = target / rel
        bkp = backup_location(backup_dir, rel)
        try:
            if bkp.is_file() and not bkp.is_symlink():
                copy_file_nofollow(bkp, dest)
        except OSError as exc:
            rollback_errors.append(f"rollback overwrite {rel}: {exc}")

    for rel in reversed(created_files):
        dest = target / rel
        try:
            parent_dir = dest.parent
            if dest.is_file() or dest.is_symlink():
                dest.unlink()
            current = parent_dir
            while current != target and target in current.parents:
                if current.is_symlink() or not current.is_dir() or any(current.iterdir()):
                    break
                current.rmdir()
                current = current.parent
        except OSError as exc:
            rollback_errors.append(f"rollback create {rel}: {exc}")
    return rollback_errors


def write_backup_manifest(backup_dir: Path, metadata: dict, entries: list[dict]) -> None:
    payload = dict(metadata)
    payload["entries"] = entries
    (backup_dir / "BACKUP_MANIFEST.json").write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def print_plan(
    mode: str,
    state: baseline_common.SnapshotState,
    target: Path,
    actions: list[dict],
    unexpected: list[str],
    backup_dir: Path,
    force: bool,
    prune: bool,
) -> tuple[int, int, int, int, int, int]:
    creates = sum(1 for action in actions if action["action"] == "create")
    overwrites = sum(1 for action in actions if action["action"] == "overwrite")
    unchanged = sum(1 for action in actions if action["action"] == "unchanged")
    conflicts = 0
    backups = 0

    print(f"Snapshot: {state.snapshot}")
    print(f"Snapshot ID: {(state.manifest or {}).get('snapshot_id')}")
    print(f"Target: {target}")
    print(f"Mode: {mode}")
    print()

    for action in actions:
        rel = action["path"]
        if action["action"] == "create":
            print(f"CREATE      {rel}")
        elif action["action"] == "unchanged":
            print(f"UNCHANGED   {rel}")
        elif action["action"] == "overwrite":
            backups += 1
            destination = backup_location(backup_dir, rel)
            if force:
                print(f"OVERWRITE   {rel}  (backup {destination})")
            else:
                conflicts += 1
                print(
                    f"OVERWRITE   {rel}  (needs --force; would back up to {destination})"
                )

    for rel in unexpected:
        backups += 1
        destination = backup_location(backup_dir, rel)
        if prune:
            print(f"PRUNE       {rel}  (move to {destination})")
        else:
            conflicts += 1
            print(f"UNEXPECTED  {rel}  (needs --prune; would move to {destination})")

    for action in actions:
        if action["action"] == "overwrite":
            print(
                f"BACKUP-PLAN {action['path']} -> "
                f"{backup_location(backup_dir, action['path'])} (overwrite)"
            )
    for rel in unexpected:
        print(f"BACKUP-PLAN {rel} -> {backup_location(backup_dir, rel)} (prune)")

    print()
    print(
        f"SUMMARY create={creates} overwrite={overwrites} unchanged={unchanged} "
        f"unexpected={len(unexpected)} backups={backups} conflicts={conflicts}"
    )
    return creates, overwrites, unchanged, len(unexpected), backups, conflicts


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--snapshot",
        default="harness/baseline/HARNESS_v0.2.0",
        help="Snapshot directory, relative to the workspace root or absolute.",
    )
    parser.add_argument("--root", default=None, help="Workspace root.")
    parser.add_argument(
        "--target",
        default=None,
        help="Directory to restore into. Required with --apply.",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Actually copy payload files. Without this flag the command is a dry run.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Allow replacing existing files that differ from the snapshot. A verified backup is created first.",
    )
    parser.add_argument(
        "--prune",
        action="store_true",
        help="Move unexpected files in managed directories to the backup area. Never deletes them.",
    )
    parser.add_argument(
        "--backup-dir",
        default=None,
        help=(
            "External backup directory. Defaults to "
            "~/.local/state/oss-contribution-harness/restore-backups/<timestamp>."
        ),
    )
    args = parser.parse_args()

    root = Path(args.root).resolve() if args.root else Path(__file__).resolve().parent.parent
    snapshot = Path(args.snapshot)
    if not snapshot.is_absolute():
        snapshot = root / snapshot

    state = baseline_common.validate_snapshot(snapshot)
    if state.errors:
        for error in state.errors:
            print(f"ERROR: {error}", file=sys.stderr)
        print(f"FAILED: {len(state.errors)} snapshot check(s)", file=sys.stderr)
        return 1

    print(
        f"OK: {(state.manifest or {}).get('snapshot_id')} verified: "
        f"{len(state.payload)} payload file(s), {len(state.metadata)} metadata file(s); "
        "manifest and SHA256SUMS agree"
    )

    if not args.apply:
        if not args.target:
            # A dry run still describes the destination semantics using a
            # clearly labelled placeholder, but never touches the filesystem.
            print(
                "Dry run only. Pass --target <directory> --apply to restore "
                "payload files."
            )
            return 0
    elif not args.target:
        print("ERROR: --apply requires --target", file=sys.stderr)
        return 2

    if not args.target:
        return 0

    raw_target = Path(args.target)
    if raw_target.is_symlink() or any(p.is_symlink() for p in raw_target.parents):
        print(
            f"ERROR: target or ancestor is a symlink: {raw_target}",
            file=sys.stderr,
        )
        return 2
    target = raw_target.resolve()
    if not target.is_dir():
        print(f"ERROR: target is not a directory: {target}", file=sys.stderr)
        return 2
    if target == Path(target.anchor):
        print(f"ERROR: refusing to restore into filesystem root: {target}", file=sys.stderr)
        return 2
    if target == state.snapshot or state.snapshot in target.parents:
        print("ERROR: refusing to restore into the snapshot or beneath it", file=sys.stderr)
        return 2

    actions, unexpected, errors = build_plan(target, state)
    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        print(f"FAILED: {len(errors)} restore preflight error(s)", file=sys.stderr)
        return 1

    if args.backup_dir:
        raw_backup = Path(args.backup_dir)
        if raw_backup.is_symlink() or any(p.is_symlink() for p in raw_backup.parents):
            print(
                f"ERROR: backup directory or ancestor must not be a symlink: {raw_backup}",
                file=sys.stderr,
            )
            return 2
        backup_dir = raw_backup.resolve()
    else:
        base_backup = default_external_backup_base().resolve()
        if base_backup == target or target in base_backup.parents:
            print(
                "ERROR: default backup location lies inside the target workspace; "
                "specify an explicit external --backup-dir",
                file=sys.stderr,
            )
            return 2
        stamp = timestamp()
        backup_dir = base_backup / f"{stamp}-{os.getpid()}"
        suffix = 1
        while backup_dir.exists() or backup_dir.is_symlink():
            backup_dir = base_backup / f"{stamp}-{os.getpid()}-{suffix}"
            suffix += 1

    if backup_dir == target or target in backup_dir.parents:
        print(
            f"ERROR: backup directory must be outside the target workspace: {backup_dir}",
            file=sys.stderr,
        )
        return 2
    if backup_dir in target.parents:
        print(
            f"ERROR: backup directory must not contain the target workspace: {backup_dir}",
            file=sys.stderr,
        )
        return 2
    if backup_dir == state.snapshot or state.snapshot in backup_dir.parents:
        print("ERROR: backup directory must not be inside the snapshot", file=sys.stderr)
        return 2

    mode = "apply" if args.apply else "dry-run"
    creates, overwrites, unchanged, unexpected_count, backups, conflicts = print_plan(
        mode,
        state,
        target,
        actions,
        unexpected,
        backup_dir,
        args.force,
        args.prune,
    )

    if not args.apply:
        if conflicts:
            print(
                "Dry run found unresolved conflict(s); no files were changed. "
                "Use --force for overwrites and --prune for unexpected files.",
                file=sys.stderr,
            )
            return 1
        print("Dry run only; no files were changed.")
        return 0

    if conflicts:
        print(
            "ERROR: refusing to apply with unresolved conflict(s); no files were "
            "changed. Review the dry run and re-run with --force and/or --prune.",
            file=sys.stderr,
        )
        return 1

    metadata_before = {
        name: baseline_common.sha256_file(state.snapshot / name)
        for name in METADATA_NAMES
        if (state.snapshot / name).is_file()
    }

    backup_entries: list[dict] = []
    metadata = {
        "schema_version": "1.0.0",
        "created_at": datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
        "snapshot": str(state.snapshot),
        "snapshot_id": (state.manifest or {}).get("snapshot_id"),
        "target": str(target),
    }
    if backups:
        if backup_dir.exists() or backup_dir.is_symlink():
            print(
                f"ERROR: backup directory already exists: {backup_dir}; "
                "choose a new --backup-dir",
                file=sys.stderr,
            )
            return 2
        try:
            backup_dir.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            backup_dir.mkdir(parents=False, exist_ok=False, mode=0o700)
        except OSError as exc:
            print(f"ERROR: cannot create backup directory: {exc}", file=sys.stderr)
            return 1

        try:
            for action in actions:
                if action["action"] != "overwrite":
                    continue
                backup_original(
                    target / action["path"],
                    backup_dir,
                    action["path"],
                    "overwrite",
                    backup_entries,
                )
            for rel in unexpected:
                backup_original(
                    target / rel, backup_dir, rel, "prune", backup_entries
                )
        except (OSError, RuntimeError) as exc:
            write_backup_manifest(backup_dir, metadata, backup_entries)
            print(f"ERROR: backup failed: {exc}", file=sys.stderr)
            return 1

        write_backup_manifest(backup_dir, metadata, backup_entries)

    payload_paths = {record["path"] for record in state.payload}
    roots = baseline_common.managed_roots(state.payload)
    expected_dirs = baseline_common.expected_managed_dirs(payload_paths, roots)

    created = 0
    overwritten = 0
    created_files: list[str] = []
    overwritten_files: list[str] = []
    pruned_items: list[str] = []
    try:
        for action in actions:
            rel = action["path"]
            if action["action"] == "unchanged":
                continue
            source = state.snapshot / rel
            destination = target / rel
            copy_file_nofollow(source, destination)
            if action["action"] == "create":
                created += 1
                created_files.append(rel)
                print(f"CREATED     {rel}")
            else:
                overwritten += 1
                overwritten_files.append(rel)
                print(f"OVERWROTE   {rel}")
        # Prune files and symlinks first, then empty directories deepest-first.
        prune_order = sorted(
            unexpected,
            key=lambda r: (
                (target / r).is_dir() and not (target / r).is_symlink(),
                -len(Path(r).parts),
                r,
            ),
        )
        for rel in prune_order:
            pruned_target = target / rel
            backup_path = backup_location(backup_dir, rel)
            if pruned_target.is_symlink():
                if (
                    not backup_path.is_symlink()
                    or os.readlink(backup_path) != os.readlink(pruned_target)
                ):
                    raise OSError(f"unverified symlink backup for {rel}")
                parent_dir = pruned_target.parent
                pruned_target.unlink()
                pruned_items.append(rel)
                cleanup_empty_pruned_parents(parent_dir, target, roots, expected_dirs)
            elif pruned_target.is_dir():
                if not backup_path.is_dir() or backup_path.is_symlink():
                    raise OSError(f"unverified directory backup for {rel}")
                parent_dir = pruned_target.parent
                if pruned_target.exists():
                    pruned_target.rmdir()
                pruned_items.append(rel)
                cleanup_empty_pruned_parents(parent_dir, target, roots, expected_dirs)
            else:
                if (
                    not backup_path.is_file()
                    or backup_path.is_symlink()
                    or baseline_common.sha256_file(backup_path)
                    != baseline_common.sha256_file(pruned_target)
                ):
                    raise OSError(f"unverified backup hash for {rel}")
                parent_dir = pruned_target.parent
                pruned_target.unlink()
                pruned_items.append(rel)
                cleanup_empty_pruned_parents(parent_dir, target, roots, expected_dirs)
            print(f"PRUNED      {rel}")
    except OSError as exc:
        rb_errors = rollback_partial_restore(
            target, backup_dir, created_files, overwritten_files, pruned_items
        )
        if backups and backup_dir.is_dir():
            metadata["restore_status"] = (
                "partial_failure" if rb_errors else "rolled_back"
            )
            metadata["error"] = str(exc)
            if rb_errors:
                metadata["rollback_errors"] = rb_errors
            write_backup_manifest(backup_dir, metadata, backup_entries)
        print(f"ERROR: restore failed: {exc}", file=sys.stderr)
        if rb_errors:
            for rb_err in rb_errors:
                print(f"ERROR: {rb_err}", file=sys.stderr)
        else:
            print(
                "Partial changes were rolled back to their pre-restore state.",
                file=sys.stderr,
            )
        if backups:
            print(
                f"Backups are preserved in {backup_dir}. Inspect BACKUP_MANIFEST.json.",
                file=sys.stderr,
            )
        return 1

    errors = []
    for record in state.payload:
        destination = target / record["path"]
        if (
            not destination.is_file()
            or destination.is_symlink()
            or baseline_common.sha256_file(destination) != record["sha256"]
        ):
            errors.append(f"{record['path']}: restored file failed hash verification")

    for rel in unexpected:
        pruned_target = target / rel
        if pruned_target.exists() or pruned_target.is_symlink():
            errors.append(f"{rel}: pruned file still exists in target")

    for entry in backup_entries:
        backup = Path(entry["backup"])
        if entry.get("status") == "verified":
            if not backup.is_file() or baseline_common.sha256_file(backup) != entry["sha256"]:
                errors.append(f"{entry['path']}: backup failed hash verification")
    if errors:
        rb_errors = rollback_partial_restore(
            target, backup_dir, created_files, overwritten_files, pruned_items
        )
        if backups and backup_dir.is_dir():
            metadata["restore_status"] = (
                "partial_failure" if rb_errors else "rolled_back"
            )
            metadata["error"] = "; ".join(errors)
            write_backup_manifest(backup_dir, metadata, backup_entries)
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        print(f"FAILED: {len(errors)} restored file(s)", file=sys.stderr)
        return 1

    metadata_after = {
        name: baseline_common.sha256_file(state.snapshot / name)
        for name in METADATA_NAMES
        if (state.snapshot / name).is_file()
    }
    if metadata_before != metadata_after:
        print("ERROR: snapshot metadata changed during restore", file=sys.stderr)
        return 1

    print()
    print(
        f"OK: restored {len(state.payload)} payload file(s) into {target} "
        f"(created {created}, overwritten {overwritten}, unchanged {unchanged}, "
        f"pruned {unexpected_count})"
    )
    if backups:
        print(f"Backups: {backup_dir} (see BACKUP_MANIFEST.json)")
    print("Metadata files were not copied. Next: scripts/verify-workspace.sh")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
