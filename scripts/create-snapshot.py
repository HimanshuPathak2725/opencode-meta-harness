#!/usr/bin/env python3
"""Create a new immutable baseline snapshot from the current active surface.

The payload path list and categories are taken from an existing manifest (by
default HARNESS_v0.1.0). Existing snapshots are never overwritten. The new
snapshot's README.md, MANIFEST.json, and SHA256SUMS are metadata; payload files
are copied from the active workspace and hashed locally.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True

import baseline_common  # noqa: E402


def detect_opencode_version() -> str:
    try:
        proc = subprocess.run(
            ["opencode", "--version"],
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            token = proc.stdout.strip().splitlines()[0].strip()
            if token.startswith("opencode "):
                token = token[len("opencode ") :].strip()
            if token:
                return token
    except OSError:
        pass
    return "unknown"


def build_readme(version: str, manifest: dict, categories: Counter) -> str:
    lines = [
        f"# HARNESS_v{version} Baseline Snapshot",
        "",
        f"Immutable baseline snapshot of the interpreted OSS contribution harness.",
        f"This is the active rollback reference for harness version `{version}`.",
        "",
        f"- Created: `{manifest['created_at']}`",
        f"- OpenCode: `{manifest.get('opencode_version', 'unknown')}`",
        f"- Source workspace: `{manifest['source']['root']}` ({manifest['source'].get('layout', 'filesystem workspace')})",
        f"- Snapshot status: {manifest.get('authorization', 'baseline')}",
        f"- Supersedes: {manifest.get('supersedes', 'none')}",
        "- Manifest: `MANIFEST.json`",
        "- Checksums: `SHA256SUMS`",
        "",
        "## Payload",
        "",
        "| Category | Files |",
        "|---|---:|",
    ]
    for category in sorted(categories):
        lines.append(f"| `{category}` | {categories[category]} |")
    lines.extend(
        [
            "",
            "The full path list, sizes, and SHA-256 values are in `MANIFEST.json`.",
            "Every file in this directory except `MANIFEST.json` and `SHA256SUMS`",
            "is listed there.",
            "",
            "## Not captured",
            "",
            "| Path | Reason |",
            "|---|---|",
            "| Active root `README.md` | The snapshot root README.md is snapshot metadata. |",
            "| `scripts/**` | Executable tools; tracked in `harness/integrity/scripts.json`. |",
            "| `tests/**` | Regression tests; executable verification surface. |",
            "| `harness/history/events.jsonl` | Append-only history; captured by events. |",
            "| `harness/history/index.json` | Derived cache rebuilt from events.jsonl. |",
            "| `harness/baseline/**` | Snapshot storage. |",
            "| `harness/accepted/**` | Human-approved snapshot storage. |",
            "| `harness/proposals/**`, `harness/experiments/**` | Evolution workspace. |",
            "| `harness/releases/**` | Release evidence. |",
            "| `repositories/**`, `worktrees/**` | Upstream data, not harness state. |",
            "| `contributions/**` | Per-contribution evidence packages. |",
            "| `evaluations/cases/**`, `evaluations/runs/**` | Evaluation data and outputs. |",
            "",
            "## Verification",
            "",
            "```bash",
            f"cd harness/baseline/HARNESS_v{version}",
            "sha256sum -c SHA256SUMS",
            "cd -",
            f"python3 scripts/check-baseline.py --snapshot harness/baseline/HARNESS_v{version}",
            f"python3 scripts/restore-snapshot.py --snapshot harness/baseline/HARNESS_v{version} --target /tmp/opencode/restore-check",
            "scripts/verify-workspace.sh",
            "```",
            "",
            "`scripts/restore-snapshot.py` verifies the snapshot and, with `--apply",
            "--target <dir>`, copies only manifest payload files. This `README.md`,",
            "`MANIFEST.json`, and `SHA256SUMS` are metadata and are never restored.",
            "Existing files require `--force`; unexpected managed files require",
            "`--prune`; both create verified backups.",
            "",
            "## Immutability",
            "",
            "Do not edit this directory. Create a newer snapshot after the evolution",
            "protocol or a reviewed maintenance release completes. Rollback restores",
            "the payload, verifies hashes, runs `scripts/verify-workspace.sh`, and",
            "records a `harness.rollback` event.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="Harness version, e.g. 0.1.1")
    parser.add_argument("--root", default=None, help="Workspace root.")
    parser.add_argument(
        "--from-manifest",
        default=None,
        help="Existing snapshot whose payload path list and categories are reused (defaults to newest HARNESS_v* baseline).",
    )
    parser.add_argument("--dest", default=None, help="Destination snapshot directory.")
    parser.add_argument(
        "--authorization",
        default="human-authorized maintenance release",
    )
    parser.add_argument("--supersedes", default=None)
    parser.add_argument("--opencode-version", default=None)
    parser.add_argument(
        "--record-absolute-root",
        action="store_true",
        help="Record the absolute workstation path in MANIFEST.json instead of portable '.'.",
    )
    args = parser.parse_args()

    if not baseline_common.version_tuple(args.version):
        print(f"ERROR: invalid harness version {args.version!r}", file=sys.stderr)
        return 1

    raw_root = Path(args.root) if args.root else Path(__file__).resolve().parent.parent
    if raw_root.is_symlink():
        print(f"ERROR: workspace root is a symlink: {raw_root}", file=sys.stderr)
        return 1
    root = raw_root.resolve()
    if args.from_manifest:
        source = Path(args.from_manifest)
        if not source.is_absolute():
            source = root / source
    else:
        latest = baseline_common.latest_snapshot(root)
        if latest is None:
            print("ERROR: no existing baseline snapshot found; pass --from-manifest explicitly", file=sys.stderr)
            return 1
        source = latest["path"]
    dest = (
        Path(args.dest)
        if args.dest
        else root / "harness" / "baseline" / f"HARNESS_v{args.version}"
    )
    if not dest.is_absolute():
        dest = root / dest

    if dest.name != f"HARNESS_v{args.version}":
        print(
            f"ERROR: destination directory name {dest.name!r} must be "
            f"'HARNESS_v{args.version}'",
            file=sys.stderr,
        )
        return 1

    source_state = baseline_common.validate_snapshot(source)
    if source_state.errors:
        for error in source_state.errors:
            print(f"ERROR: source snapshot: {error}", file=sys.stderr)
        return 1
    if dest.exists() or dest.is_symlink():
        print(f"ERROR: refusing to overwrite existing snapshot {dest}", file=sys.stderr)
        return 1

    payload_templates = [
        record for record in source_state.records if record.get("restore", True)
    ]
    if not payload_templates:
        print("ERROR: source snapshot has no payload records", file=sys.stderr)
        return 1

    roots = baseline_common.managed_roots(payload_templates)
    if (root / ".opencode" / "plugins").is_dir():
        roots.add(".opencode/plugins")
    templates_by_path: dict[str, dict] = {
        record["path"]: dict(record)
        for record in payload_templates
        if not any(
            record["path"] == root_rel or record["path"].startswith(f"{root_rel}/")
            for root_rel in roots
        )
    }
    source_categories = {
        record["path"]: record.get("category", "payload")
        for record in payload_templates
    }
    source_roots_with_files = {
        root_rel
        for root_rel in roots
        if any(
            record["path"] == root_rel or record["path"].startswith(f"{root_rel}/")
            for record in payload_templates
        )
    }
    for root_rel in sorted(roots):
        sym = baseline_common.path_or_ancestor_symlink(root, root_rel)
        if sym:
            print(
                f"ERROR: managed directory or ancestor is a symlink: {sym}",
                file=sys.stderr,
            )
            return 1
        managed_dir = root / root_rel
        if not managed_dir.exists():
            if root_rel in source_roots_with_files:
                print(
                    f"ERROR: managed path is missing: {root_rel}",
                    file=sys.stderr,
                )
                return 1
            continue
        if not managed_dir.is_dir():
            print(
                f"ERROR: managed path is not a directory: {root_rel}",
                file=sys.stderr,
            )
            return 1
        found_in_root = 0
        for path in sorted(managed_dir.rglob("*")):
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                print(
                    f"ERROR: active managed path contains a symlink: {rel}",
                    file=sys.stderr,
                )
                return 1
            if path.is_dir():
                if not any(path.iterdir()):
                    print(
                        f"ERROR: active managed path contains an empty directory: {rel}",
                        file=sys.stderr,
                    )
                    return 1
                continue
            if not path.is_file():
                print(
                    f"ERROR: active managed path is not a regular file: {rel}",
                    file=sys.stderr,
                )
                return 1
            found_in_root += 1
            templates_by_path[rel] = {
                "path": rel,
                "category": source_categories.get(
                    rel, baseline_common.category_for_managed_root(root_rel)
                ),
                "restore": True,
            }
        if found_in_root == 0 and root_rel in source_roots_with_files:
            print(
                f"ERROR: managed directory contains no payload files: {root_rel}",
                file=sys.stderr,
            )
            return 1

    dest.parent.mkdir(parents=True, exist_ok=True)
    staging_parent = Path(
        tempfile.mkdtemp(
            prefix=f".staging-HARNESS_v{args.version}-", dir=str(dest.parent)
        )
    )
    staging_dest = staging_parent / f"HARNESS_v{args.version}"
    staging_dest.mkdir(parents=True, exist_ok=False)

    try:
        categories: Counter = Counter()
        records: list[dict] = []
        root_resolved = root.resolve()
        for rel in sorted(templates_by_path):
            template = templates_by_path[rel]
            if not baseline_common.safe_relative(rel):
                print(f"ERROR: unsafe payload path: {rel!r}", file=sys.stderr)
                return 1
            anc_sym = baseline_common.ancestor_symlink(root, rel)
            if anc_sym:
                print(
                    f"ERROR: active payload has symlinked parent directory {anc_sym} for {rel}",
                    file=sys.stderr,
                )
                return 1
            active = root / rel
            if active.is_symlink() or not active.is_file():
                print(
                    f"ERROR: active payload is missing or not regular: {rel}",
                    file=sys.stderr,
                )
                return 1
            resolved_active = active.resolve()
            if root_resolved not in resolved_active.parents:
                print(
                    f"ERROR: active payload escapes workspace root: {rel}",
                    file=sys.stderr,
                )
                return 1
            target = staging_dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(active, target)
            category = template.get("category", "unknown")
            categories[category] += 1
            records.append(
                {
                    "path": rel,
                    "category": category,
                    "restore": True,
                    "bytes": target.stat().st_size,
                    "sha256": baseline_common.sha256_file(target),
                }
            )

        created_at = (
            datetime.now(timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        opencode_version = args.opencode_version or detect_opencode_version()
        payload_count = len(records)

        excluded = [
            {
                "path": "README.md",
                "reason": (
                    "Active workspace orientation document; the snapshot root "
                    "README.md is snapshot metadata. Hash recorded here for evidence."
                ),
                "sha256": (
                    baseline_common.sha256_file(root / "README.md")
                    if (root / "README.md").is_file()
                    and not (root / "README.md").is_symlink()
                    else None
                ),
            },
            {
                "path": "scripts/**",
                "reason": "Executable tools, tracked in harness/integrity/scripts.json.",
            },
            {
                "path": "tests/**",
                "reason": "Regression tests; executable verification surface.",
            },
            {
                "path": "harness/integrity/**",
                "reason": "Script integrity manifest; tracked separately from interpreted payload.",
            },
            {
                "path": "harness/releases/**",
                "reason": "Release evidence and security backlog.",
            },
            {
                "path": "harness/history/events.jsonl",
                "reason": "Append-only history; captured by events, not by a snapshot.",
                "sha256": (
                    baseline_common.sha256_file(root / "harness" / "history" / "events.jsonl")
                    if (root / "harness" / "history" / "events.jsonl").is_file()
                    and not (root / "harness" / "history" / "events.jsonl").is_symlink()
                    else None
                ),
            },
            {
                "path": "harness/history/index.json",
                "reason": "Derived cache rebuilt from events.jsonl.",
                "sha256": (
                    baseline_common.sha256_file(root / "harness" / "history" / "index.json")
                    if (root / "harness" / "history" / "index.json").is_file()
                    and not (root / "harness" / "history" / "index.json").is_symlink()
                    else None
                ),
            },
            {
                "path": "harness/baseline/**",
                "reason": "Snapshot storage.",
            },
            {
                "path": "harness/accepted/**",
                "reason": "Human-approved snapshot storage.",
            },
            {
                "path": "harness/proposals/**, harness/experiments/**",
                "reason": "Evolution workspace.",
            },
            {
                "path": "repositories/**, worktrees/**",
                "reason": "Upstream clones and contribution branches; data, not harness state.",
            },
            {
                "path": "contributions/**",
                "reason": "Per-contribution evidence packages.",
            },
            {
                "path": "lab/**",
                "reason": "Mutable autonomous engineering & research workbench (investigations, scratch probes, reusable tools, conceptual memory).",
            },
            {
                "path": "evaluations/cases/**, evaluations/runs/**",
                "reason": "Evaluation data and outputs, not harness state.",
            },
        ]

        manifest = {
            "schema_version": "1.0.0",
            "snapshot_id": f"HARNESS_v{args.version}",
            "harness_version": args.version,
            "created_at": created_at,
            "created_by": "agent:build",
            "authorization": args.authorization,
            "supersedes": args.supersedes or source.name,
            "opencode_version": opencode_version,
            "source": {
                "root": str(root) if args.record_absolute_root else ".",
                "layout": (
                    "git source workspace"
                    if (root / ".git").exists()
                    else "filesystem workspace; not a Git repository"
                ),
                "workspace_is_git_repo": (root / ".git").exists(),
            },
            "scope": "interpreted harness, templates, evaluation protocols, and history schema",
            "payload_files": payload_count,
            "metadata_files": 1,
            "files": records,
            "excluded": excluded,
            "restore": {
                "tool": "scripts/restore-snapshot.py",
                "payload_only": True,
                "not_restored": ["README.md", "MANIFEST.json", "SHA256SUMS"],
            },
            "verification": {
                "manifest": "scripts/check-baseline.py",
                "hashes": "sha256sum -c SHA256SUMS",
                "workspace": "scripts/verify-workspace.sh",
            },
        }

        readme_text = build_readme(args.version, manifest, categories)
        readme_path = staging_dest / "README.md"
        readme_path.write_text(readme_text, encoding="utf-8")
        records.append(
            {
                "path": "README.md",
                "category": "snapshot-metadata",
                "restore": False,
                "bytes": readme_path.stat().st_size,
                "sha256": baseline_common.sha256_file(readme_path),
            }
        )
        records.sort(key=lambda item: item["path"])
        manifest["files"] = records

        (staging_dest / "MANIFEST.json").write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        baseline_common.write_sums(staging_dest / "SHA256SUMS", records)

        staged_state = baseline_common.validate_snapshot(staging_dest)
        if staged_state.errors:
            for error in staged_state.errors:
                print(
                    f"ERROR: staged snapshot failed verification: {error}",
                    file=sys.stderr,
                )
            return 1

        if dest.exists() or dest.is_symlink():
            print(
                f"ERROR: refusing to overwrite existing snapshot {dest}",
                file=sys.stderr,
            )
            return 1

        os.replace(staging_dest, dest)
    finally:
        if staging_parent.exists():
            shutil.rmtree(staging_parent, ignore_errors=True)

    final_state = baseline_common.validate_snapshot(dest)
    if final_state.errors:
        for error in final_state.errors:
            print(
                f"ERROR: promoted snapshot failed verification: {error}",
                file=sys.stderr,
            )
        return 1

    print(f"OK: created {dest}")
    for name in ("MANIFEST.json", "SHA256SUMS", "README.md"):
        print(f"{baseline_common.sha256_file(dest / name)}  {dest / name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
