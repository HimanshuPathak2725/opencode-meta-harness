#!/usr/bin/env python3
"""Shared snapshot, manifest, checksum, and safe-path helpers.

Used by check-baseline.py, restore-snapshot.py, check-active-drift.py,
create-snapshot.py, and the regression tests.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

METADATA_FILES = {"MANIFEST.json", "SHA256SUMS"}
SNAPSHOT_METADATA_NAMES = {"MANIFEST.json", "SHA256SUMS", "README.md"}
VERSION_DIR_RE = re.compile(r"^HARNESS_v([0-9]+(?:\.[0-9]+)*)$")
SCRIPT_ENTRYPOINTS = {
    "analyze-experiment.py",
    "append-event.py",
    "bootstrap-workspace.py",
    "check-active-drift.py",
    "check-baseline.py",
    "check-contribution-gate.py",
    "check-permissions.py",
    "check-publish-preflight.py",
    "check-scripts.py",
    "check-session-preflight.py",
    "check-untrusted-instructions.py",
    "check-workspace.py",
    "create-snapshot.py",
    "eval-harness.py",
    "export-trace.py",
    "index-history.py",
    "install-worktree-guard.py",
    "lab.py",
    "mh_diagnose.py",
    "mh_ingest.py",
    "mh_retrieve.py",
    "mh_state.py",
    "new-contribution.sh",
    "oss-status.py",
    "query-experience.py",
    "report-benchmark.py",
    "restore-snapshot.py",
    "run-benchmark.py",
    "safe-fetch.py",
    "sandbox-run.py",
    "screen-proposal.py",
    "sign-approval.py",
    "sync-permissions.py",
    "update-script-integrity.py",
    "validate-history.py",
    "verify-workspace.sh",
    "witness-history.py",
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_relative(path: str) -> bool:
    if not isinstance(path, str) or not path or "\x00" in path or "\\" in path:
        return False
    candidate = Path(path)
    return (
        not candidate.is_absolute()
        and ".." not in candidate.parts
        and candidate.as_posix() == path
        and path not in {".", ""}
    )


def read_sums(path: Path) -> dict[str, str]:
    sums: dict[str, str] = {}
    for line_no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw.strip():
            continue
        parts = raw.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"line {line_no}: expected '<sha256>  <path>'")
        digest, name = parts
        name = name.lstrip("*")
        if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
            raise ValueError(f"line {line_no}: invalid sha256")
        if not safe_relative(name):
            raise ValueError(f"line {line_no}: unsafe path {name!r}")
        if name in sums:
            raise ValueError(f"line {line_no}: duplicate path {name!r}")
        sums[name] = digest
    return sums


def write_sums(path: Path, records: list[dict]) -> None:
    lines = [
        f"{record['sha256']}  {record['path']}"
        for record in sorted(records, key=lambda item: item["path"])
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def version_tuple(version: str) -> tuple[int, ...]:
    try:
        return tuple(int(part) for part in version.split("."))
    except ValueError:
        return ()


@dataclass
class SnapshotState:
    snapshot: Path
    manifest: dict | None = None
    records: list[dict] = field(default_factory=list)
    payload: list[dict] = field(default_factory=list)
    metadata: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    sums: dict[str, str] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not self.errors


def load_manifest(snapshot: Path) -> tuple[dict | None, list[str]]:
    errors: list[str] = []
    manifest_path = snapshot / "MANIFEST.json"
    if snapshot.is_symlink():
        return None, [f"snapshot directory is a symlink: {snapshot}"]
    if not snapshot.is_dir():
        return None, [f"missing snapshot directory {snapshot}"]
    if manifest_path.is_symlink():
        return None, ["snapshot contains symlink: MANIFEST.json"]
    if not manifest_path.is_file():
        return None, [f"missing {manifest_path}"]
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, [f"invalid MANIFEST.json: {exc}"]
    if not isinstance(manifest, dict):
        return None, ["MANIFEST.json must be a JSON object"]
    return manifest, errors


def validate_snapshot(snapshot: Path) -> SnapshotState:
    """Validate manifest, payload hashes, checksum agreement, and metadata.

    The checks intentionally fail closed. A snapshot with an unlisted file, a
    symlink, an unsafe path, or a manifest/SHA256SUMS disagreement is rejected.
    """
    raw_snapshot = Path(snapshot)
    if raw_snapshot.is_symlink():
        state = SnapshotState(snapshot=raw_snapshot)
        state.errors.append(f"snapshot directory is a symlink: {raw_snapshot}")
        return state
    for parent in raw_snapshot.parents:
        if parent.is_symlink():
            state = SnapshotState(snapshot=raw_snapshot)
            state.errors.append(f"snapshot ancestor is a symlink: {parent}")
            return state
    snapshot = raw_snapshot.resolve()
    state = SnapshotState(snapshot=snapshot)
    manifest, manifest_errors = load_manifest(snapshot)
    state.errors.extend(manifest_errors)
    if manifest is None:
        return state
    state.manifest = manifest

    if manifest.get("schema_version") != "1.0.0":
        state.errors.append("MANIFEST.json: schema_version must be 1.0.0")

    version = manifest.get("harness_version")
    if not isinstance(version, str) or not version or not version_tuple(version):
        state.errors.append("MANIFEST.json: missing or invalid harness_version")
    elif manifest.get("snapshot_id") != f"HARNESS_v{version}":
        state.errors.append("MANIFEST.json: snapshot_id must be HARNESS_v<harness_version>")
    elif snapshot.name != f"HARNESS_v{version}":
        state.errors.append(
            f"snapshot directory name {snapshot.name!r} does not match "
            f"harness_version {version!r}"
        )

    records = manifest.get("files")
    if not isinstance(records, list) or not records:
        state.errors.append("MANIFEST.json: files must be a non-empty array")
        return state

    tracked: dict[str, dict] = {}
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            state.errors.append(f"MANIFEST.json: file record {index} is not an object")
            continue
        path = record.get("path")
        if not isinstance(path, str):
            state.errors.append(f"MANIFEST.json: file record {index} has no path")
            continue
        if not safe_relative(path):
            state.errors.append(f"MANIFEST.json: unsafe path {path!r}")
            continue
        if path in tracked:
            state.errors.append(f"MANIFEST.json: duplicate path {path!r}")
            continue
        if path in METADATA_FILES:
            state.errors.append(
                f"MANIFEST.json: {path!r} is snapshot metadata and must not be listed"
            )
            continue
        digest = record.get("sha256")
        if not isinstance(digest, str) or len(digest) != 64 or any(
            char not in "0123456789abcdef" for char in digest
        ):
            state.errors.append(f"MANIFEST.json: {path}: invalid sha256")
            continue
        size = record.get("bytes")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            state.errors.append(f"MANIFEST.json: {path}: invalid bytes")
            continue
        restore = record.get("restore", True)
        if not isinstance(restore, bool):
            state.errors.append(f"MANIFEST.json: {path}: restore must be boolean")
            continue
        if path == "README.md" and restore:
            state.errors.append(
                "MANIFEST.json: README.md is snapshot metadata and must set "
                "restore=false"
            )
            continue
        tracked[path] = record

    actual: set[str] = set()
    for path in snapshot.rglob("*"):
        rel = path.relative_to(snapshot).as_posix()
        if path.is_symlink():
            state.errors.append(f"snapshot contains symlink: {rel}")
            continue
        if path.is_dir():
            if not any(path.iterdir()):
                state.errors.append(f"snapshot contains empty directory: {rel}")
            continue
        if not path.is_file():
            state.errors.append(f"snapshot contains non-regular file: {rel}")
            continue
        if rel in METADATA_FILES:
            continue
        actual.add(rel)

    for path in sorted(set(tracked) - actual):
        state.errors.append(f"missing snapshot file: {path}")
    for path in sorted(actual - set(tracked)):
        state.errors.append(f"unlisted snapshot file: {path}")

    for path, record in sorted(tracked.items()):
        file_path = snapshot / path
        if not file_path.is_file() or file_path.is_symlink():
            continue
        actual_size = file_path.stat().st_size
        if actual_size != record.get("bytes"):
            state.errors.append(
                f"{path}: size {actual_size} != manifest {record.get('bytes')}"
            )
        actual_hash = sha256_file(file_path)
        if actual_hash != record.get("sha256"):
            state.errors.append(f"{path}: sha256 differs from MANIFEST.json")

    sums_path = snapshot / "SHA256SUMS"
    sums_loaded = False
    if sums_path.is_symlink():
        state.errors.append("snapshot contains symlink: SHA256SUMS")
    elif not sums_path.is_file():
        state.errors.append(f"missing {sums_path}")
    else:
        try:
            state.sums = read_sums(sums_path)
            sums_loaded = True
        except (OSError, ValueError) as exc:
            state.errors.append(f"invalid SHA256SUMS: {exc}")
            state.sums = {}

    # An empty or partially written SHA256SUMS file must fail closed. Testing
    # ``if state.sums`` would skip this check for an empty file and accept a
    # snapshot whose checksum manifest is unusable.
    if sums_loaded:
        for path in sorted(set(tracked) - set(state.sums)):
            state.errors.append(f"SHA256SUMS is missing {path}")
        for path in sorted(set(state.sums) - set(tracked)):
            state.errors.append(f"SHA256SUMS lists unmanifested {path}")
        for path in sorted(set(tracked) & set(state.sums)):
            if tracked[path].get("sha256") != state.sums[path]:
                state.errors.append(f"{path}: SHA256SUMS disagrees with MANIFEST.json")

    state.records = list(tracked.values())
    state.payload = [record for record in state.records if record.get("restore", True)]
    state.metadata = [record for record in state.records if not record.get("restore", True)]
    if not state.payload:
        state.errors.append("MANIFEST.json: no payload files with restore=true")

    declared_payload = manifest.get("payload_files")
    if (
        not isinstance(declared_payload, int)
        or isinstance(declared_payload, bool)
        or declared_payload != len(state.payload)
    ):
        state.errors.append(
            f"MANIFEST.json: payload_files ({declared_payload!r}) does not match "
            f"actual payload count ({len(state.payload)})"
        )
    declared_metadata = manifest.get("metadata_files")
    if (
        not isinstance(declared_metadata, int)
        or isinstance(declared_metadata, bool)
        or declared_metadata != len(state.metadata)
    ):
        state.errors.append(
            f"MANIFEST.json: metadata_files ({declared_metadata!r}) does not match "
            f"actual metadata count ({len(state.metadata)})"
        )
    return state


def discover_snapshots(root: Path) -> list[dict]:
    """Return fully validated snapshot descriptors, newest version first."""
    found: list[dict] = []
    for base_name in ("harness/baseline", "harness/accepted"):
        base = root / base_name
        if base.is_symlink() or not base.is_dir():
            continue
        for directory in sorted(base.iterdir()):
            if directory.is_symlink() or not directory.is_dir():
                continue
            match = VERSION_DIR_RE.match(directory.name)
            if not match:
                continue
            state = validate_snapshot(directory)
            if not state.ok or not state.manifest:
                continue
            version = state.manifest.get("harness_version")
            if not isinstance(version, str):
                continue
            sort_key = version_tuple(version)
            if not sort_key:
                continue
            found.append(
                {
                    "path": directory,
                    "version": version,
                    "sort": sort_key,
                    "source": base_name,
                }
            )
    return sorted(found, key=lambda item: (item["sort"], item["source"]), reverse=True)


def latest_snapshot(root: Path) -> dict | None:
    snapshots = discover_snapshots(root)
    return snapshots[0] if snapshots else None


def managed_roots(payload: list[dict]) -> set[str]:
    """Directories whose complete contents are governed by the snapshot."""
    roots = {
        ".opencode/agents",
        ".opencode/commands",
        ".opencode/skills",
        "templates",
        "evaluations/protocols",
    }
    for record in payload:
        path = Path(record["path"])
        category = record.get("category")
        if category == "agent":
            roots.add(".opencode/agents")
        elif category == "command":
            roots.add(".opencode/commands")
        elif category == "skill":
            roots.add(".opencode/skills")
        elif category == "template":
            roots.add("templates")
        elif category == "evaluation-protocol":
            roots.add("evaluations/protocols")
        elif category == "plugin":
            roots.add(".opencode/plugins")
        elif (
            len(path.parts) >= 2
            and path.parts[0] == ".opencode"
            and path.parts[1] in {"agents", "commands", "skills", "plugins"}
        ):
            roots.add(f".opencode/{path.parts[1]}")
    return roots


def iter_files(root: Path) -> list[Path]:
    if not root.is_dir() or root.is_symlink():
        return []
    files: list[Path] = []
    for path in root.rglob("*"):
        if path.is_file() or path.is_symlink():
            files.append(path)
    return sorted(files)


def ancestor_symlink(root: Path, rel: str) -> str | None:
    """Return the first symlinked ancestor component of rel under root, or None."""
    current = root
    for part in Path(rel).parts[:-1]:
        current = current / part
        if current.is_symlink():
            return current.relative_to(root).as_posix()
    return None


def path_or_ancestor_symlink(root: Path, rel: str) -> str | None:
    """Return the first symlinked component along rel under root, or None."""
    current = root
    for part in Path(rel).parts:
        current = current / part
        if current.is_symlink():
            return current.relative_to(root).as_posix()
    return None


def expected_managed_dirs(payload_paths: set[str], roots: set[str]) -> set[str]:
    """Return relative directory paths under roots that are ancestors of payload files."""
    expected = set(roots)
    for rel in payload_paths:
        for parent in Path(rel).parents:
            parent_posix = parent.as_posix()
            if parent_posix == ".":
                continue
            if any(
                parent_posix == root_rel or parent_posix.startswith(f"{root_rel}/")
                for root_rel in roots
            ):
                expected.add(parent_posix)
    return expected


def category_for_managed_root(root_rel: str) -> str:
    mapping = {
        ".opencode/agents": "agent",
        ".opencode/commands": "command",
        ".opencode/skills": "skill",
        ".opencode/plugins": "plugin",
        "templates": "template",
        "evaluations/protocols": "evaluation-protocol",
    }
    return mapping.get(root_rel, "payload")
