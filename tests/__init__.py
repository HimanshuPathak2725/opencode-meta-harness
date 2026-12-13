"""Shared, isolated fixtures for the workspace regression suite.

Tests must never mutate the active workspace baseline, event log, or project
configuration. Helpers in this module build snapshots, histories, and script
manifests inside temporary directories only. Read-only access to the real
schema, templates, and configuration is allowed where the test asserts a
workspace contract.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# Prevent imported workspace modules and subprocesses from writing bytecode
# caches, and remove any __pycache__ directory created for this __init__.py
# before sys.dont_write_bytecode took effect.
os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
sys.dont_write_bytecode = True
_SELF_PYCACHE = Path(__file__).resolve().parent / "__pycache__"
if _SELF_PYCACHE.is_dir() and not _SELF_PYCACHE.is_symlink():
    shutil.rmtree(_SELF_PYCACHE, ignore_errors=True)

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = WORKSPACE_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import baseline_common  # noqa: E402
import history_validation  # noqa: E402
import permission_policy  # noqa: E402

SNAPSHOT_VERSION = "0.1.1"
FIXED_CREATED_AT = "2026-11-21T00:00:00Z"
FIXED_EVENT_ID = "evt-20261120T120000Z-aaaaaaaa"
FIXED_TIMESTAMP = "2026-11-20T12:00:00Z"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def temporary_directory(prefix: str = "harness-test-") -> tempfile.TemporaryDirectory:
    """Create a temporary directory under TMPDIR or the approved scratch area."""
    env_tmp = os.environ.get("TMPDIR")
    scratch = Path(env_tmp) if env_tmp else Path("/tmp/opencode")
    scratch.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(prefix=prefix, dir=str(scratch))


def write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def run_script(
    name: str,
    *args: str,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 60,
) -> subprocess.CompletedProcess[str]:
    """Run a workspace script as a subprocess, isolated from the real root."""
    path = SCRIPTS_DIR / name
    if not path.is_file():
        raise FileNotFoundError(path)
    command = (
        [sys.executable, str(path), *args]
        if name.endswith(".py")
        else ["bash", str(path), *args]
    )
    full_env = os.environ.copy()
    full_env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    if env:
        full_env.update(env)
    return subprocess.run(
        command,
        cwd=str(cwd) if cwd else None,
        env=full_env,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def build_snapshot(
    dest: Path,
    files: dict[str, str | bytes] | None = None,
    categories: dict[str, str] | None = None,
    version: str = SNAPSHOT_VERSION,
) -> Path:
    """Create a valid snapshot fixture with MANIFEST.json and SHA256SUMS."""
    dest.mkdir(parents=True, exist_ok=True)
    files = files if files is not None else {"AGENTS.md": "fixture instructions\n"}
    categories = categories or {}

    records: list[dict] = []
    for rel, content in files.items():
        data = content.encode("utf-8") if isinstance(content, str) else content
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        records.append(
            {
                "path": rel,
                "category": categories.get(rel, "payload"),
                "restore": True,
                "bytes": len(data),
                "sha256": sha256_bytes(data),
            }
        )

    readme = dest / "README.md"
    readme_text = f"# HARNESS_v{version} test fixture\n"
    readme.write_text(readme_text, encoding="utf-8")
    records.append(
        {
            "path": "README.md",
            "category": "snapshot-metadata",
            "restore": False,
            "bytes": readme.stat().st_size,
            "sha256": sha256_text(readme_text),
        }
    )

    manifest = {
        "schema_version": "1.0.0",
        "snapshot_id": f"HARNESS_v{version}",
        "harness_version": version,
        "created_at": FIXED_CREATED_AT,
        "created_by": "system:test",
        "authorization": "test fixture",
        "supersedes": None,
        "opencode_version": "v2.3.2",
        "source": {
            "root": str(dest.parent),
            "layout": "test fixture",
            "workspace_is_git_repo": False,
        },
        "scope": "test fixture",
        "payload_files": sum(1 for record in records if record["restore"]),
        "metadata_files": sum(1 for record in records if not record["restore"]),
        "files": records,
    }
    (dest / "MANIFEST.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    baseline_common.write_sums(dest / "SHA256SUMS", records)
    return dest


def materialize_active(snapshot: Path, active: Path) -> None:
    """Copy a fixture snapshot's payload into an active workspace fixture."""
    state = baseline_common.validate_snapshot(snapshot)
    if not state.ok:
        raise AssertionError(state.errors)
    for record in state.payload:
        source = snapshot / record["path"]
        destination = active / record["path"]
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(source.read_bytes())


def load_real_schema() -> dict:
    return history_validation.load_schema(
        WORKSPACE_ROOT / "harness" / "history" / "event.schema.json"
    )


def valid_event(
    event_id: str = FIXED_EVENT_ID,
    timestamp: str = FIXED_TIMESTAMP,
    **overrides: object,
) -> dict:
    event = {
        "schema_version": "1.0.0",
        "event_id": event_id,
        "timestamp": timestamp,
        "task_id": None,
        "run_id": None,
        "event_type": "workspace.created",
        "actor": "system:test",
        "model": None,
        "harness_version": "0.1.1",
        "artifacts": [],
        "outcome": {"status": "completed", "summary": "fixture event"},
        "evidence": [],
    }
    event.update(overrides)
    return event


def history_text(events: list[dict]) -> str:
    return "".join(
        json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n"
        for event in events
    )


def write_history_root(
    root: Path, events: list[dict], schema: dict | None = None
) -> Path:
    """Create a temporary workspace root with a schema and event log."""
    history = root / "harness" / "history"
    history.mkdir(parents=True, exist_ok=True)
    (history / "event.schema.json").write_text(
        json.dumps(schema or load_real_schema(), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    (history / "events.jsonl").write_text(history_text(events), encoding="utf-8")
    return root


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        try:
            decoded = json.loads(value)
            if isinstance(decoded, str):
                return decoded
        except json.JSONDecodeError:
            pass
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def parse_agent_permissions(path: Path) -> list[dict]:
    """Parse the permission list from an agent Markdown frontmatter block."""
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines or lines[0].strip() != "---":
        raise ValueError(f"{path}: missing frontmatter")
    end_index: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_index = idx
            break
    if end_index is None:
        raise ValueError(f"{path}: incomplete frontmatter")
    entries: list[dict] = []
    current: dict | None = None
    for line in lines[1:end_index]:
        stripped = line.strip()
        if stripped.startswith("- action:"):
            if current:
                entries.append(current)
            current = {"action": _unquote(stripped.split(":", 1)[1])}
        elif current is not None and stripped.startswith("resource:"):
            current["resource"] = _unquote(stripped.split(":", 1)[1])
        elif current is not None and stripped.startswith("effect:"):
            current["effect"] = _unquote(stripped.split(":", 1)[1])
    if current:
        entries.append(current)
    return entries
