#!/usr/bin/env python3
"""Trusted M3 state store and cryptographic integrity controller (v0.8.0-M1).

Manages persistent Meta-Harness state strictly OUTSIDE the agent-editable
workspace (default: ~/.local/state/meta-harness/) with:
- Explicit 0700 directory and 0600 file permissions across the entire tree
  (independent of host umask)
- Symlink refusal across state root, ancestors, and descendants (O_NOFOLLOW)
- Cross-process mutual exclusion via fcntl.flock (.lock)
- Crash-safe staged atomic commits (.tx/COMMIT_INTENT.json + fsync + os.replace)
  with cryptographically verified forward recovery on crash mid-commit
- Append-only SHA-256 hash chain (integrity/state-chain.jsonl)
- Hash-pinned manifest of every episode artifact (STATE_MANIFEST.json)
- Ed25519-signed RFC-6962 Merkle checkpoints (integrity/checkpoints.jsonl +
  verified C2SP note integrity/latest.checkpoint.txt)
- Strict verifier public-key pinning (fail-closed if pinned key is missing)
- Fail-closed integrity verification detecting modification, deletion, unlisted
  file injection anywhere in state_dir, chain truncation/reordering, C2SP note
  tampering, permission relaxation, symlink swaps, and forged signatures

Explicit Security & Assurance Boundary:
- OS-enforced isolation holds for all processes running inside `bwrap:strict`
  (empty tmpfs /home) and `bwrap:opencode-eval` (explicit tmpfs mask on
  ~/.local/state/meta-harness).
- Application-level OpenCode V2 hard policies block M2 agent tool access.
- A same-UID host shell compromise (for example, an arbitrary host command
  approved manually outside bwrap under the same Linux UID) is NOT prevented
  by 0700 directories or same-host Ed25519 keys. True host-UID prevention
  requires a separate OS service user and/or remote C2SP witness cosigning.
- Local-only checkpoints cannot prevent full-directory rollback to an earlier
  legitimately signed snapshot without an external monotonic counter or remote
  transparency witness.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import fcntl
import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

sys.dont_write_bytecode = True

from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

import baseline_common  # noqa: E402
import history_validation  # noqa: E402

SCHEMA_VERSION = "1.0.0"
CANONICAL_WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
SIGNING_DOMAIN = b"meta-harness-m3-state-v1\n"
C2SP_ORIGIN = "meta-harness/m3-state/v1"

ALLOWED_ROOT_ENTRIES = {
    ".lock",
    ".tx",
    "STATE_MANIFEST.json",
    "episodes",
    "diagnoses",
    "knowledge",
    "integrity",
    "keys",
}
TRACKED_SUBTREES = ("episodes", "diagnoses", "knowledge")
ALLOWED_INTEGRITY_ENTRIES = {
    "state-chain.jsonl",
    "checkpoints.jsonl",
    "latest.checkpoint.txt",
}
ALLOWED_KEY_ENTRIES = {
    "m3-witness.key",
    "m3-witness.pub",
}

ASSURANCE_NOTE = (
    "OS-enforced isolation holds inside bwrap:strict and bwrap:opencode-eval; "
    "application-level policies block M2 agent tools; same-UID host shell compromise "
    "is NOT prevented by 0700 directories or same-host Ed25519 keys "
    "(separate OS UID and/or remote C2SP cosigning required for host-UID threat model)."
)


class StateBoundaryError(ValueError):
    """Raised when a path violates M3 outside-workspace or symlink boundaries."""


class StateIntegrityError(RuntimeError):
    """Raised when M3 state fails fail-closed integrity or signature verification."""


def utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def default_state_dir() -> Path:
    override = os.environ.get("META_HARNESS_STATE_DIR")
    if override and override.strip():
        return Path(override.strip()).expanduser()
    return Path.home() / ".local" / "state" / "meta-harness"


def default_public_key_path(workspace_root: Path | None = None) -> Path:
    root = (workspace_root or CANONICAL_WORKSPACE_ROOT).resolve()
    return root / "harness" / "integrity" / "m3-witness.pub"


def _resolve_pub_key_path(
    state_dir: Path,
    workspace_root: Path | None,
    pub_key_path: Path | None,
) -> Path:
    """Resolve the authoritative verifier public key path (never fails open)."""
    if pub_key_path is not None:
        return pub_key_path.expanduser()
    canonical_default = Path.home() / ".local" / "state" / "meta-harness"
    if workspace_root is not None and Path(os.path.abspath(os.fspath(state_dir))) == Path(
        os.path.abspath(os.fspath(canonical_default))
    ):
        return default_public_key_path(workspace_root)
    return state_dir / "keys" / "m3-witness.pub"


def assert_no_symlinks(path: Path, label: str = "path") -> None:
    """Refuse symlinks at `path` or any existing ancestor up to filesystem root."""
    norm = Path(os.path.abspath(os.fspath(path)))
    if norm.is_symlink():
        raise StateBoundaryError(f"refusing symlink {label}: {norm}")
    for parent in norm.parents:
        if parent.is_symlink():
            raise StateBoundaryError(f"refusing symlink ancestor of {label}: {parent}")


def assert_outside_workspace(state_dir: Path, workspace_root: Path | None) -> None:
    """Ensure M3 trusted state resides strictly outside the agent-editable workspace."""
    assert_no_symlinks(state_dir, "M3 state directory")
    if workspace_root is None:
        return
    assert_no_symlinks(workspace_root, "workspace root")
    ws_res = workspace_root.resolve()
    st_res = state_dir.resolve()
    if st_res == ws_res or ws_res in st_res.parents:
        raise StateBoundaryError(
            f"M3 boundary violation: state directory {st_res} must reside OUTSIDE workspace {ws_res}"
        )


def _fsync_dir(dir_path: Path) -> None:
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        dfd = os.open(dir_path, flags)
    except OSError:
        return
    try:
        os.fsync(dfd)
    except OSError:
        pass
    finally:
        os.close(dfd)


def ensure_private_dir(path: Path, *, mode: int = 0o700) -> Path:
    """Create directory (and missing parents under existing root) with strict mode."""
    assert_no_symlinks(path, "private directory")
    missing: list[Path] = []
    cur = path
    while not cur.exists():
        missing.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    for d in reversed(missing):
        d.mkdir(mode=mode, exist_ok=True)
        os.chmod(d, mode)
    if path.is_symlink() or not path.is_dir():
        raise StateBoundaryError(f"expected regular directory: {path}")
    os.chmod(path, mode)
    return path


def atomic_write_bytes(path: Path, data: bytes, *, mode: int = 0o600) -> str:
    """Atomically write bytes with O_NOFOLLOW protection, strict mode, and fsync."""
    assert_no_symlinks(path, f"target file {path.name}")
    ensure_private_dir(path.parent, mode=0o700 if mode == 0o600 else 0o755)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fchmod(handle.fileno(), mode)
            os.fsync(handle.fileno())
        if path.is_symlink():
            raise StateBoundaryError(f"refusing atomic replace over symlink: {path}")
        os.replace(tmp_path, path)
        _fsync_dir(path.parent)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
    return history_validation.sha256_bytes(data)


def atomic_write_json(path: Path, payload: Any, *, mode: int = 0o600) -> str:
    raw = (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    return atomic_write_bytes(path, raw, mode=mode)


def read_bytes_nofollow(path: Path) -> bytes:
    assert_no_symlinks(path, f"file {path.name}")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise StateBoundaryError(f"refusing non-regular file: {path}")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            return handle.read()
    finally:
        if fd != -1:
            os.close(fd)


_ACTIVE_EX_LOCKS: dict[str, int] = {}


@contextlib.contextmanager
def state_lock(state_dir: Path, *, shared: bool = False) -> Iterator[None]:
    """Acquire cross-process fcntl.flock on M3 state directory (process-reentrant for LOCK_EX)."""
    assert_no_symlinks(state_dir, "M3 state directory")
    if not state_dir.exists():
        ensure_private_dir(state_dir, mode=0o700)
    lock_key = os.path.abspath(os.fspath(state_dir))
    if lock_key in _ACTIVE_EX_LOCKS:
        # Process already holds LOCK_EX on this state_dir (which subsumes LOCK_SH).
        _ACTIVE_EX_LOCKS[lock_key] += 1
        try:
            yield
        finally:
            _ACTIVE_EX_LOCKS[lock_key] -= 1
            if _ACTIVE_EX_LOCKS[lock_key] <= 0:
                _ACTIVE_EX_LOCKS.pop(lock_key, None)
        return

    lock_path = state_dir / ".lock"
    assert_no_symlinks(lock_path, "M3 lock file")
    flags = os.O_RDWR | os.O_CREAT
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(lock_path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        if not shared:
            _ACTIVE_EX_LOCKS[lock_key] = 1
        try:
            yield
        finally:
            if not shared:
                _ACTIVE_EX_LOCKS.pop(lock_key, None)
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _key_id(pub: Ed25519PublicKey) -> str:
    raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return "ed25519:" + hashlib.sha256(raw).hexdigest()[:16]


def _private_key_path(state_dir: Path) -> Path:
    return state_dir / "keys" / "m3-witness.key"


def _chain_path(state_dir: Path) -> Path:
    return state_dir / "integrity" / "state-chain.jsonl"


def _checkpoints_path(state_dir: Path) -> Path:
    return state_dir / "integrity" / "checkpoints.jsonl"


def _c2sp_path(state_dir: Path) -> Path:
    return state_dir / "integrity" / "latest.checkpoint.txt"


def _manifest_path(state_dir: Path) -> Path:
    return state_dir / "STATE_MANIFEST.json"


def _episodes_dir(state_dir: Path) -> Path:
    return state_dir / "episodes"


def _diagnoses_dir(state_dir: Path) -> Path:
    return state_dir / "diagnoses"


def _knowledge_dir(state_dir: Path) -> Path:
    return state_dir / "knowledge"


def _tx_dir(state_dir: Path) -> Path:
    return state_dir / ".tx"


def _load_private_key(state_dir: Path) -> Ed25519PrivateKey | None:
    kp = _private_key_path(state_dir)
    if not kp.exists():
        return None
    raw = read_bytes_nofollow(kp)
    loaded = serialization.load_pem_private_key(raw, password=None)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise StateIntegrityError(f"M3 signing key is not Ed25519: {kp}")
    return loaded


def _load_public_key(pub_path: Path | None) -> Ed25519PublicKey | None:
    if pub_path is None or not pub_path.exists():
        return None
    raw = read_bytes_nofollow(pub_path)
    loaded = serialization.load_pem_public_key(raw)
    if not isinstance(loaded, Ed25519PublicKey):
        raise StateIntegrityError(f"M3 verifier public key is not Ed25519: {pub_path}")
    return loaded


def _compute_entry_digest(entry: dict[str, Any]) -> str:
    copy = dict(entry)
    copy.pop("entry_sha256", None)
    return history_validation.sha256_bytes(history_validation.canonical_json_bytes(copy))


def _compute_checkpoint_digest(cp: dict[str, Any]) -> str:
    copy = dict(cp)
    copy.pop("checkpoint_sha256", None)
    copy.pop("signature", None)
    return history_validation.sha256_bytes(history_validation.canonical_json_bytes(copy))


def _canonical_cp_signing_bytes(cp: dict[str, Any]) -> bytes:
    copy = dict(cp)
    copy.pop("signature", None)
    return SIGNING_DOMAIN + history_validation.canonical_json_bytes(copy)


def _format_c2sp_note(cp: dict[str, Any], priv: Ed25519PrivateKey) -> str:
    root_b64 = base64.b64encode(bytes.fromhex(cp["combined_root"])).decode("ascii")
    body = f"{C2SP_ORIGIN}\n{cp['chain_length']}\n{root_b64}\n"
    kid = _key_id(priv.public_key())
    sig_b64 = base64.b64encode(priv.sign(body.encode("utf-8"))).decode("ascii")
    return f"{body}\n— {kid} {sig_b64}\n"


def _verify_c2sp_note(
    note_bytes: bytes,
    latest_cp: dict[str, Any],
    pub_key: Ed25519PublicKey | None,
) -> list[str]:
    errors: list[str] = []
    try:
        text = note_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return ["latest.checkpoint.txt is not valid UTF-8"]
    if "\n\n" not in text:
        return ["latest.checkpoint.txt missing C2SP blank-line separator"]
    body_part, sig_part = text.split("\n\n", 1)
    body_with_nl = body_part + "\n"
    expected_b64 = base64.b64encode(bytes.fromhex(latest_cp["combined_root"])).decode("ascii")
    expected_body = f"{C2SP_ORIGIN}\n{latest_cp['chain_length']}\n{expected_b64}\n"
    if body_with_nl != expected_body:
        errors.append("latest.checkpoint.txt body does not match latest signed checkpoint")
    sig_lines = [ln for ln in sig_part.splitlines() if ln.strip()]
    if not sig_lines:
        errors.append("latest.checkpoint.txt missing signature line")
        return errors
    if pub_key is None:
        errors.append("latest.checkpoint.txt cannot be verified: verifier public key missing")
        return errors
    expected_kid = _key_id(pub_key)
    verified_any = False
    for sl in sig_lines:
        if not sl.startswith("— "):
            errors.append(f"latest.checkpoint.txt malformed signature line: {sl!r}")
            continue
        parts = sl[2:].split(" ", 1)
        if len(parts) != 2:
            errors.append("latest.checkpoint.txt signature line missing key_id or signature")
            continue
        kid, sig_b64 = parts
        if kid != expected_kid:
            errors.append(
                f"latest.checkpoint.txt key_id {kid!r} does not match pinned key {expected_kid!r}"
            )
            continue
        try:
            sig_bytes = base64.b64decode(sig_b64, validate=True)
            pub_key.verify(sig_bytes, body_with_nl.encode("utf-8"))
            verified_any = True
        except (ValueError, InvalidSignature):
            errors.append("latest.checkpoint.txt Ed25519 signature verification FAILED")
    if not verified_any and not errors:
        errors.append("latest.checkpoint.txt has no valid signature for pinned key")
    return errors


def _scan_tracked_files(state_dir: Path) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Scan all regular files under episodes/, diagnoses/, and knowledge/ (no symlinks, 0700/0600)."""
    files: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    for tree_name in TRACKED_SUBTREES:
        root_dir = state_dir / tree_name
        if root_dir.is_symlink():
            errors.append(f"{tree_name} directory is a symlink: {root_dir}")
            continue
        if not root_dir.exists():
            continue
        for p in sorted(root_dir.rglob("*")):
            rel = p.relative_to(state_dir).as_posix()
            if p.is_symlink():
                errors.append(f"symlink inside M3 {tree_name} tree: {rel}")
                continue
            st = os.lstat(p)
            mode = stat.S_IMODE(st.st_mode)
            if stat.S_ISDIR(st.st_mode):
                if mode & 0o077:
                    errors.append(
                        f"insecure {tree_name} directory permissions on {rel}: {oct(mode)} (expected 0o700)"
                    )
                continue
            if not stat.S_ISREG(st.st_mode):
                errors.append(f"non-regular file inside M3 {tree_name} tree: {rel}")
                continue
            if mode & 0o077:
                errors.append(
                    f"insecure {tree_name} file permissions on {rel}: {oct(mode)} (expected 0o600)"
                )
            if not baseline_common.safe_relative(rel):
                errors.append(f"unsafe relative path in M3 {tree_name} tree: {rel}")
                continue
            raw = read_bytes_nofollow(p)
            files[rel] = {
                "sha256": history_validation.sha256_bytes(raw),
                "bytes": len(raw),
            }
    return files, errors


_scan_episode_files = _scan_tracked_files


def _files_merkle_root(files_map: dict[str, dict[str, Any]]) -> str:
    if not files_map:
        return history_validation.merkle_root([])
    leaves = [
        history_validation.sha256_bytes(
            f"{rel}\x00{meta['sha256']}\x00{meta['bytes']}".encode("utf-8")
        )
        for rel, meta in sorted(files_map.items())
    ]
    return history_validation.merkle_root(leaves)


def _parse_chain_bytes(raw_bytes: bytes) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    text = raw_bytes.decode("utf-8", errors="strict")
    if text and not text.endswith("\n"):
        return [], [], ["state-chain.jsonl does not end with a newline (truncated write)"]
    entries: list[dict[str, Any]] = []
    digests: list[str] = []
    errors: list[str] = []
    prev_sha = history_validation.GENESIS_PREV_SHA256
    for idx, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            errors.append(f"state-chain.jsonl line {idx}: blank line")
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"state-chain.jsonl line {idx}: invalid JSON: {exc}")
            continue
        if not isinstance(obj, dict):
            errors.append(f"state-chain.jsonl line {idx}: entry is not an object")
            continue
        if obj.get("schema_version") != SCHEMA_VERSION:
            errors.append(f"state-chain.jsonl line {idx}: invalid schema_version")
        if obj.get("seq") != idx:
            errors.append(f"state-chain.jsonl line {idx}: seq {obj.get('seq')!r} != {idx}")
        if obj.get("prev_line_sha256") != prev_sha:
            errors.append(f"state-chain.jsonl line {idx}: prev_line_sha256 chain broken")
        expected = _compute_entry_digest(obj)
        if obj.get("entry_sha256") != expected:
            errors.append(f"state-chain.jsonl line {idx}: entry_sha256 mismatch (tampered)")
        entries.append(obj)
        line_digest = history_validation.sha256_bytes(line.encode("utf-8"))
        digests.append(line_digest)
        prev_sha = line_digest
    return entries, digests, errors


def _load_chain(state_dir: Path) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    """Return (entries, line_digests, errors) for integrity/state-chain.jsonl."""
    cpath = _chain_path(state_dir)
    if cpath.is_symlink():
        return [], [], [f"state-chain.jsonl is a symlink: {cpath}"]
    if not cpath.exists():
        return [], [], []
    return _parse_chain_bytes(read_bytes_nofollow(cpath))


def _parse_checkpoints_bytes(
    raw_bytes: bytes, *, pub_key: Ed25519PublicKey | None
) -> tuple[list[dict[str, Any]], list[str], int]:
    text = raw_bytes.decode("utf-8", errors="strict")
    if text and not text.endswith("\n"):
        return [], ["checkpoints.jsonl does not end with a newline"], 0

    records: list[dict[str, Any]] = []
    errors: list[str] = []
    prev_cp_sha = history_validation.GENESIS_PREV_SHA256
    signing_started = False
    signed_count = 0

    for idx, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            errors.append(f"checkpoints.jsonl line {idx}: blank line")
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"checkpoints.jsonl line {idx}: invalid JSON: {exc}")
            continue
        if not isinstance(rec, dict):
            errors.append(f"checkpoints.jsonl line {idx}: checkpoint is not an object")
            continue
        if rec.get("schema_version") != SCHEMA_VERSION:
            errors.append(f"checkpoints.jsonl line {idx}: invalid schema_version")
        if rec.get("seq") != idx:
            errors.append(f"checkpoints.jsonl line {idx}: seq {rec.get('seq')!r} != {idx}")
        if rec.get("prev_checkpoint_sha256") != prev_cp_sha:
            errors.append(f"checkpoints.jsonl line {idx}: prev_checkpoint_sha256 chain broken")
        expected = _compute_checkpoint_digest(rec)
        if rec.get("checkpoint_sha256") != expected:
            errors.append(f"checkpoints.jsonl line {idx}: checkpoint_sha256 mismatch (tampered)")

        sig_block = rec.get("signature")
        if sig_block is not None:
            signing_started = True
            if not isinstance(sig_block, dict):
                errors.append(f"checkpoints.jsonl line {idx}: signature must be an object")
            elif pub_key is None:
                errors.append(
                    f"checkpoints.jsonl line {idx}: signed checkpoint present but verifier public key missing"
                )
            else:
                alg = sig_block.get("alg")
                kid = sig_block.get("key_id")
                sig_b64 = sig_block.get("sig_b64")
                expected_kid = _key_id(pub_key)
                if alg != "Ed25519":
                    errors.append(f"checkpoints.jsonl line {idx}: unsupported signature alg {alg!r}")
                elif kid != expected_kid:
                    errors.append(
                        f"checkpoints.jsonl line {idx}: key_id {kid!r} does not match pinned key {expected_kid!r}"
                    )
                elif not isinstance(sig_b64, str):
                    errors.append(f"checkpoints.jsonl line {idx}: missing sig_b64")
                else:
                    try:
                        sig_bytes = base64.b64decode(sig_b64, validate=True)
                        pub_key.verify(sig_bytes, _canonical_cp_signing_bytes(rec))
                        signed_count += 1
                    except (ValueError, InvalidSignature):
                        errors.append(
                            f"checkpoints.jsonl line {idx}: Ed25519 signature verification FAILED"
                        )
        elif signing_started:
            errors.append(
                f"checkpoints.jsonl line {idx}: unsigned checkpoint appended after signing began"
            )
        records.append(rec)
        prev_cp_sha = history_validation.sha256_bytes(line.encode("utf-8"))
    return records, errors, signed_count


def _load_checkpoints(
    state_dir: Path, *, pub_key: Ed25519PublicKey | None
) -> tuple[list[dict[str, Any]], list[str], int]:
    cp_path = _checkpoints_path(state_dir)
    if cp_path.is_symlink():
        return [], [f"checkpoints.jsonl is a symlink: {cp_path}"], 0
    if not cp_path.exists():
        return [], [], 0
    return _parse_checkpoints_bytes(read_bytes_nofollow(cp_path), pub_key=pub_key)


def _check_unexpected_entries(state_dir: Path) -> list[str]:
    errors: list[str] = []
    for entry in sorted(state_dir.iterdir()):
        if entry.is_symlink():
            errors.append(f"symlink in M3 state root: {entry.name}")
            continue
        if entry.name not in ALLOWED_ROOT_ENTRIES:
            errors.append(f"unlisted rogue entry in M3 state root: {entry.name}")
    int_dir = state_dir / "integrity"
    if int_dir.is_dir() and not int_dir.is_symlink():
        for entry in sorted(int_dir.iterdir()):
            if entry.is_symlink():
                errors.append(f"symlink in M3 integrity dir: {entry.name}")
                continue
            if entry.name not in ALLOWED_INTEGRITY_ENTRIES:
                errors.append(f"unlisted rogue entry in M3 integrity dir: {entry.name}")
    key_dir = state_dir / "keys"
    if key_dir.is_dir() and not key_dir.is_symlink():
        for entry in sorted(key_dir.iterdir()):
            if entry.is_symlink():
                errors.append(f"symlink in M3 keys dir: {entry.name}")
                continue
            if entry.name not in ALLOWED_KEY_ENTRIES:
                errors.append(f"unlisted rogue entry in M3 keys dir: {entry.name}")
    return errors


def _check_permissions(state_dir: Path) -> list[str]:
    errors: list[str] = []
    for d in (
        state_dir,
        state_dir / "episodes",
        state_dir / "diagnoses",
        state_dir / "knowledge",
        state_dir / "integrity",
        state_dir / "keys",
    ):
        if d.is_symlink():
            errors.append(f"symlinked M3 state directory: {d}")
            continue
        if d.exists():
            mode = stat.S_IMODE(os.lstat(d).st_mode)
            if mode & 0o077:
                errors.append(
                    f"insecure directory permissions on {d}: {oct(mode)} (expected 0o700)"
                )
    for sensitive in (
        _private_key_path(state_dir),
        _manifest_path(state_dir),
        _chain_path(state_dir),
        _checkpoints_path(state_dir),
        _c2sp_path(state_dir),
        state_dir / "keys" / "m3-witness.pub",
    ):
        if sensitive.is_symlink():
            errors.append(f"symlinked M3 state file: {sensitive}")
            continue
        if sensitive.exists():
            fmode = stat.S_IMODE(os.lstat(sensitive).st_mode)
            if fmode & 0o077:
                errors.append(
                    f"insecure file permissions on {sensitive}: {oct(fmode)} (expected 0o600)"
                )
    return errors


def _clean_tx_dir(state_dir: Path) -> None:
    tx = _tx_dir(state_dir)
    if tx.is_symlink():
        raise StateBoundaryError(f"refusing symlinked .tx directory: {tx}")
    if tx.exists():
        # Always unlink COMMIT_INTENT.json FIRST and fsync .tx before removing
        # staged files so a crash mid-cleanup can never leave COMMIT_INTENT.json
        # pointing at deleted staged files.
        intent_path = tx / "COMMIT_INTENT.json"
        if intent_path.is_symlink():
            raise StateBoundaryError(f"refusing symlinked COMMIT_INTENT.json: {intent_path}")
        if intent_path.exists():
            intent_path.unlink()
            _fsync_dir(tx)
        shutil.rmtree(tx)
        _fsync_dir(state_dir)


def _apply_tx_locked(state_dir: Path, intent: dict[str, Any]) -> None:
    """Idempotently apply all hash-verified staged files from .tx/staged/ into live state."""
    tx = _tx_dir(state_dir)
    staged = tx / "staged"
    ep_id = intent.get("episode_id")
    if ep_id is not None:
        if not isinstance(ep_id, str) or not baseline_common.safe_relative(ep_id) or "/" in ep_id:
            raise StateIntegrityError(f"invalid episode_id in COMMIT_INTENT: {ep_id!r}")
        ep_dir = _episodes_dir(state_dir) / ep_id
        ensure_private_dir(ep_dir, mode=0o700)
        for fname, expected_sha in sorted((intent.get("episode_files") or {}).items()):
            if not baseline_common.safe_relative(fname) or "/" in fname:
                raise StateIntegrityError(f"unsafe staged episode filename: {fname!r}")
            src = staged / "episode" / fname
            data = read_bytes_nofollow(src)
            if history_validation.sha256_bytes(data) != expected_sha:
                raise StateIntegrityError(f"staged episode file digest mismatch: {fname}")
            atomic_write_bytes(ep_dir / fname, data, mode=0o600)

    # Apply generic tracked subtree files (e.g. diagnoses/<id>.json, knowledge/<id>.json).
    for rel, expected_sha in sorted((intent.get("tracked_files") or {}).items()):
        if not baseline_common.safe_relative(rel) or Path(rel).parts[0] not in TRACKED_SUBTREES:
            raise StateIntegrityError(f"unsafe staged tracked path: {rel!r}")
        src = staged / "tracked" / rel
        data = read_bytes_nofollow(src)
        if history_validation.sha256_bytes(data) != expected_sha:
            raise StateIntegrityError(f"staged tracked file digest mismatch: {rel}")
        dest = state_dir / rel
        ensure_private_dir(dest.parent, mode=0o700)
        atomic_write_bytes(dest, data, mode=0o600)

    # Apply metadata and integrity files atomically (each uses mkstemp + fsync + os.replace).
    target_map = (
        ("manifest", _manifest_path(state_dir), intent["manifest_sha256"]),
        ("c2sp", _c2sp_path(state_dir), intent.get("c2sp_sha256")),
        ("chain", _chain_path(state_dir), intent["chain_sha256"]),
        ("checkpoints", _checkpoints_path(state_dir), intent["checkpoints_sha256"]),
    )
    for key, dest, expected_sha in target_map:
        if expected_sha is None:
            continue
        src = staged / key
        data = read_bytes_nofollow(src)
        if history_validation.sha256_bytes(data) != expected_sha:
            raise StateIntegrityError(f"staged {key} digest mismatch during tx apply")
        atomic_write_bytes(dest, data, mode=0o600)

    _clean_tx_dir(state_dir)


def _recover_pending_tx_locked(
    state_dir: Path,
    *,
    pub_key_path: Path,
) -> dict[str, Any]:
    """Recover an interrupted atomic commit under exclusive lock.

    - If .tx exists without COMMIT_INTENT.json: crash occurred during staging
      before any live file was modified; safely discard .tx.
    - If .tx/COMMIT_INTENT.json exists: cryptographically verify the staged
      checkpoint signature against the pinned verifier public key and verify all
      staged file digests, then roll forward idempotently.
    """
    tx = _tx_dir(state_dir)
    if tx.is_symlink():
        raise StateBoundaryError(f"refusing symlinked .tx directory: {tx}")
    if not tx.exists():
        return {"recovered": False, "action": "none"}

    # Refuse any symlinks anywhere inside .tx
    for p in tx.rglob("*"):
        if p.is_symlink():
            raise StateBoundaryError(f"symlink inside M3 .tx directory: {p}")

    intent_path = tx / "COMMIT_INTENT.json"
    if not intent_path.exists():
        # Crash happened before COMMIT_INTENT.json was persisted -> live state untouched.
        _clean_tx_dir(state_dir)
        return {"recovered": True, "action": "discarded_uncommitted_staging"}

    pub_key = _load_public_key(pub_key_path)
    if pub_key is None:
        raise StateIntegrityError(
            f"cannot recover pending M3 transaction: verifier public key missing ({pub_key_path})"
        )

    try:
        intent = json.loads(read_bytes_nofollow(intent_path).decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StateIntegrityError(f"corrupted COMMIT_INTENT.json: {exc}") from exc
    if not isinstance(intent, dict) or intent.get("schema_version") != SCHEMA_VERSION:
        raise StateIntegrityError("invalid COMMIT_INTENT.json schema_version")

    staged = tx / "staged"

    # Fast-path cleanup: if a crash occurred during post-commit cleanup after all
    # live files were already atomically replaced (matching COMMIT_INTENT.json),
    # verify live state cryptographically and discard the leftover .tx directory.
    live_matches_intent = False
    try:
        if (
            _chain_path(state_dir).exists()
            and _checkpoints_path(state_dir).exists()
            and _manifest_path(state_dir).exists()
            and history_validation.sha256_bytes(read_bytes_nofollow(_chain_path(state_dir)))
            == intent.get("chain_sha256")
            and history_validation.sha256_bytes(read_bytes_nofollow(_checkpoints_path(state_dir)))
            == intent.get("checkpoints_sha256")
            and history_validation.sha256_bytes(read_bytes_nofollow(_manifest_path(state_dir)))
            == intent.get("manifest_sha256")
        ):
            live_matches_intent = True
    except (OSError, StateBoundaryError):
        live_matches_intent = False

    if live_matches_intent:
        _clean_tx_dir(state_dir)
        post = _verify_state_locked(state_dir, pub_key_path=pub_key_path, require_signature=True)
        if not post["ok"]:
            raise StateIntegrityError(
                "post-cleanup M3 state verification failed: " + "; ".join(post["errors"])
            )
        return {"recovered": True, "action": "cleaned_completed_tx", "episode_id": intent.get("episode_id")}

    # Verify staged chain and signed checkpoints cryptographically BEFORE applying!
    try:
        staged_chain_bytes = read_bytes_nofollow(staged / "chain")
        staged_cp_bytes = read_bytes_nofollow(staged / "checkpoints")
    except OSError as exc:
        raise StateIntegrityError(f"pending tx missing staged artifact: {exc}") from exc
    if history_validation.sha256_bytes(staged_chain_bytes) != intent.get("chain_sha256"):
        raise StateIntegrityError("pending tx staged chain SHA-256 mismatch")
    _, staged_digests, chain_errs = _parse_chain_bytes(staged_chain_bytes)
    if chain_errs:
        raise StateIntegrityError("pending tx staged chain invalid: " + "; ".join(chain_errs))

    if history_validation.sha256_bytes(staged_cp_bytes) != intent.get("checkpoints_sha256"):
        raise StateIntegrityError("pending tx staged checkpoints SHA-256 mismatch")
    staged_cps, cp_errs, signed_cnt = _parse_checkpoints_bytes(staged_cp_bytes, pub_key=pub_key)
    if cp_errs or not staged_cps or signed_cnt == 0 or "signature" not in staged_cps[-1]:
        raise StateIntegrityError(
            "pending tx staged checkpoints failed Ed25519 verification: " + "; ".join(cp_errs)
        )

    # Append-only guard: live chain/checkpoints must be a prefix of staged chain/checkpoints.
    live_chain = _chain_path(state_dir)
    if live_chain.exists():
        live_cb = read_bytes_nofollow(live_chain)
        if not staged_chain_bytes.startswith(live_cb):
            raise StateIntegrityError("pending tx staged chain is not an append-only extension of live chain")
    live_cp = _checkpoints_path(state_dir)
    if live_cp.exists():
        live_cpb = read_bytes_nofollow(live_cp)
        if not staged_cp_bytes.startswith(live_cpb):
            raise StateIntegrityError("pending tx staged checkpoints are not an append-only extension of live checkpoints")

    if intent.get("c2sp_sha256"):
        c2sp_bytes = read_bytes_nofollow(staged / "c2sp")
        if history_validation.sha256_bytes(c2sp_bytes) != intent["c2sp_sha256"]:
            raise StateIntegrityError("pending tx staged C2SP note SHA-256 mismatch")
        c2sp_errs = _verify_c2sp_note(c2sp_bytes, staged_cps[-1], pub_key)
        if c2sp_errs:
            raise StateIntegrityError("pending tx staged C2SP note invalid: " + "; ".join(c2sp_errs))

    # Roll forward idempotently and verify resulting state.
    _apply_tx_locked(state_dir, intent)
    post = _verify_state_locked(state_dir, pub_key_path=pub_key_path, require_signature=True)
    if not post["ok"]:
        raise StateIntegrityError(
            "post-recovery M3 state verification failed: " + "; ".join(post["errors"])
        )
    return {"recovered": True, "action": "rolled_forward_committed_tx", "episode_id": intent.get("episode_id")}


def _stage_and_commit_locked(
    state_dir: Path,
    *,
    op: str,
    subject_id: str,
    payload_sha256: str,
    summary: str,
    episode_id: str | None,
    staged_ep_files: dict[str, bytes] | None,
    priv_key: Ed25519PrivateKey | None,
    pub_key_path: Path,
    staged_tracked_files: dict[str, bytes] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Stage all commit artifacts in .tx/staged/, fsync COMMIT_INTENT.json, and apply atomically."""
    # 1. Compute updated chain entry in memory.
    existing_chain_bytes = read_bytes_nofollow(_chain_path(state_dir)) if _chain_path(state_dir).exists() else b""
    existing_entries, existing_digests, chain_errs = (
        _parse_chain_bytes(existing_chain_bytes) if existing_chain_bytes else ([], [], [])
    )
    if chain_errs:
        raise StateIntegrityError("refusing to mutate corrupted M3 state-chain: " + "; ".join(chain_errs))

    seq = len(existing_entries) + 1
    prev_sha = existing_digests[-1] if existing_digests else history_validation.GENESIS_PREV_SHA256
    entry: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "seq": seq,
        "timestamp": utc_now(),
        "op": op,
        "subject_id": subject_id,
        "payload_sha256": payload_sha256,
        "summary": summary,
        "prev_line_sha256": prev_sha,
    }
    entry["entry_sha256"] = _compute_entry_digest(entry)
    entry_line = json.dumps(entry, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
    new_chain_bytes = existing_chain_bytes + entry_line
    new_digests = existing_digests + [history_validation.sha256_bytes(entry_line[:-1])]

    # 2. Compute post-commit tracked files_map in memory (without mutating live trees yet!).
    files_map, scan_errors = _scan_tracked_files(state_dir)
    if scan_errors:
        raise StateIntegrityError("M3 tracked tree integrity error: " + "; ".join(scan_errors))
    if episode_id is not None and staged_ep_files:
        for fname, raw in staged_ep_files.items():
            rel = f"episodes/{episode_id}/{fname}"
            files_map[rel] = {
                "sha256": history_validation.sha256_bytes(raw),
                "bytes": len(raw),
            }
    if staged_tracked_files:
        for rel, raw in staged_tracked_files.items():
            if not baseline_common.safe_relative(rel) or Path(rel).parts[0] not in TRACKED_SUBTREES:
                raise StateBoundaryError(f"unsafe tracked relative path: {rel!r}")
            files_map[rel] = {
                "sha256": history_validation.sha256_bytes(raw),
                "bytes": len(raw),
            }

    chain_root = history_validation.merkle_root(new_digests)
    files_root = _files_merkle_root(files_map)
    combined_root = history_validation.sha256_bytes(f"{chain_root}:{files_root}".encode("ascii"))

    pub_key = _load_public_key(pub_key_path)
    existing_cp_bytes = read_bytes_nofollow(_checkpoints_path(state_dir)) if _checkpoints_path(state_dir).exists() else b""
    existing_cps, cp_errs, _ = (
        _parse_checkpoints_bytes(existing_cp_bytes, pub_key=pub_key) if existing_cp_bytes else ([], [], 0)
    )
    if cp_errs:
        raise StateIntegrityError("refusing to checkpoint corrupted M3 checkpoints.jsonl: " + "; ".join(cp_errs))

    next_cp_seq = len(existing_cps) + 1
    episode_ids = sorted(
        {
            Path(rel).parts[1]
            for rel in files_map
            if len(Path(rel).parts) >= 3 and Path(rel).parts[0] == "episodes"
        }
    )
    diagnosis_ids = sorted(
        {
            Path(rel).stem
            for rel in files_map
            if len(Path(rel).parts) == 2 and Path(rel).parts[0] == "diagnoses" and rel.endswith(".json")
        }
    )
    knowledge_ids = sorted(
        {
            Path(rel).stem
            for rel in files_map
            if len(Path(rel).parts) == 2 and Path(rel).parts[0] == "knowledge" and rel.endswith(".json")
        }
    )
    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "updated_at": utc_now(),
        "state_dir": str(state_dir.resolve()),
        "episode_count": len(episode_ids),
        "episodes": episode_ids,
        "diagnosis_count": len(diagnosis_ids),
        "diagnoses": diagnosis_ids,
        "knowledge_count": len(knowledge_ids),
        "knowledge_ids": knowledge_ids,
        "chain_length": len(new_digests),
        "chain_merkle_root": chain_root,
        "files_merkle_root": files_root,
        "combined_root": combined_root,
        "latest_checkpoint_seq": next_cp_seq,
        "files": dict(sorted(files_map.items())),
    }
    manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    manifest_sha = history_validation.sha256_bytes(manifest_bytes)

    prev_cp_sha = history_validation.GENESIS_PREV_SHA256
    if existing_cp_bytes:
        prev_lines = existing_cp_bytes.decode("utf-8").splitlines()
        if prev_lines:
            prev_cp_sha = history_validation.sha256_bytes(prev_lines[-1].encode("utf-8"))

    cp: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "seq": next_cp_seq,
        "timestamp": utc_now(),
        "chain_length": len(new_digests),
        "chain_merkle_root": chain_root,
        "files_merkle_root": files_root,
        "combined_root": combined_root,
        "manifest_sha256": manifest_sha,
        "episode_count": len(episode_ids),
        "prev_checkpoint_sha256": prev_cp_sha,
    }
    cp["checkpoint_sha256"] = _compute_checkpoint_digest(cp)

    c2sp_bytes: bytes | None = None
    if priv_key is not None:
        sig = priv_key.sign(_canonical_cp_signing_bytes(cp))
        cp["signature"] = {
            "alg": "Ed25519",
            "key_id": _key_id(priv_key.public_key()),
            "sig_b64": base64.b64encode(sig).decode("ascii"),
        }
        c2sp_bytes = _format_c2sp_note(cp, priv_key).encode("utf-8")

    cp_line = json.dumps(cp, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
    new_cp_bytes = existing_cp_bytes + cp_line

    # 3. Write all staged files into .tx/staged/ (live state still 100% untouched!).
    _clean_tx_dir(state_dir)
    tx = ensure_private_dir(_tx_dir(state_dir), mode=0o700)
    staged = ensure_private_dir(tx / "staged", mode=0o700)

    staged_ep_digests: dict[str, str] = {}
    if episode_id is not None and staged_ep_files:
        ep_stage_dir = ensure_private_dir(staged / "episode", mode=0o700)
        for fname, raw in sorted(staged_ep_files.items()):
            staged_ep_digests[fname] = atomic_write_bytes(ep_stage_dir / fname, raw, mode=0o600)

    staged_tracked_digests: dict[str, str] = {}
    if staged_tracked_files:
        for rel, raw in sorted(staged_tracked_files.items()):
            dest = staged / "tracked" / rel
            ensure_private_dir(dest.parent, mode=0o700)
            staged_tracked_digests[rel] = atomic_write_bytes(dest, raw, mode=0o600)

    chain_sha = atomic_write_bytes(staged / "chain", new_chain_bytes, mode=0o600)
    manifest_staged_sha = atomic_write_bytes(staged / "manifest", manifest_bytes, mode=0o600)
    cp_sha = atomic_write_bytes(staged / "checkpoints", new_cp_bytes, mode=0o600)
    c2sp_sha: str | None = None
    if c2sp_bytes is not None:
        c2sp_sha = atomic_write_bytes(staged / "c2sp", c2sp_bytes, mode=0o600)

    intent: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "created_at": utc_now(),
        "op": op,
        "episode_id": episode_id,
        "episode_files": staged_ep_digests,
        "tracked_files": staged_tracked_digests,
        "chain_sha256": chain_sha,
        "manifest_sha256": manifest_staged_sha,
        "checkpoints_sha256": cp_sha,
        "c2sp_sha256": c2sp_sha,
    }
    # Commit point: once COMMIT_INTENT.json is fsynced + renamed, recovery rolls forward cleanly.
    atomic_write_json(tx / "COMMIT_INTENT.json", intent, mode=0o600)

    # 4. Apply staged files into live state and clean .tx/.
    _apply_tx_locked(state_dir, intent)
    return entry, cp


def init_state(
    state_dir: Path | None = None,
    *,
    workspace_root: Path | None = CANONICAL_WORKSPACE_ROOT,
    pub_key_path: Path | None = None,
    allow_inside_workspace: bool = False,
) -> dict[str, Any]:
    """Initialize trusted M3 state directories, Ed25519 signing key, and genesis checkpoint."""
    st_dir = (state_dir or default_state_dir()).expanduser()
    if not allow_inside_workspace:
        assert_outside_workspace(st_dir, workspace_root)
    else:
        assert_no_symlinks(st_dir, "M3 state directory")

    eff_pub = _resolve_pub_key_path(st_dir, workspace_root, pub_key_path)
    assert_no_symlinks(eff_pub, "M3 verifier public key")

    # Pre-flight atomic key check BEFORE creating state_dir or generating any key:
    # if a pinned verifier public key already exists externally without a matching local
    # private key, fail immediately without leaving a half-initialized CORRUPTED store.
    priv_path_pre = _private_key_path(st_dir)
    local_pub_pre = st_dir / "keys" / "m3-witness.pub"
    if eff_pub != local_pub_pre and eff_pub.exists():
        pinned_pre = _load_public_key(eff_pub)
        if pinned_pre is None:
            raise StateIntegrityError(
                f"pinned verifier public key {eff_pub} is invalid or unreadable"
            )
        if not priv_path_pre.exists():
            raise StateIntegrityError(
                f"pinned verifier public key {eff_pub} already exists with no matching local M3 private key in {priv_path_pre}; "
                "remove a stale third-party public key or restore your matching private key before running init"
            )
        existing_priv_pre = _load_private_key(st_dir)
        if existing_priv_pre is None or _key_id(pinned_pre) != _key_id(existing_priv_pre.public_key()):
            raise StateIntegrityError(
                f"pinned verifier public key {eff_pub} does not match M3 private key"
            )

    ensure_private_dir(st_dir, mode=0o700)
    with state_lock(st_dir, shared=False):
        for sub in ("episodes", "diagnoses", "knowledge", "integrity", "keys"):
            ensure_private_dir(st_dir / sub, mode=0o700)

        priv_path = _private_key_path(st_dir)
        key_created = False
        if priv_path.exists():
            priv_key = _load_private_key(st_dir)
            assert priv_key is not None
            os.chmod(priv_path, 0o600)
        else:
            priv_key = Ed25519PrivateKey.generate()
            priv_pem = priv_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            atomic_write_bytes(priv_path, priv_pem, mode=0o600)
            key_created = True

        pub_key = priv_key.public_key()
        pub_pem = pub_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        local_pub = st_dir / "keys" / "m3-witness.pub"
        if not local_pub.exists():
            atomic_write_bytes(local_pub, pub_pem, mode=0o600)
        if eff_pub != local_pub:
            if not eff_pub.exists():
                eff_pub.parent.mkdir(parents=True, exist_ok=True)
                atomic_write_bytes(eff_pub, pub_pem, mode=0o644)
            else:
                pinned = _load_public_key(eff_pub)
                if pinned is None or _key_id(pinned) != _key_id(pub_key):
                    raise StateIntegrityError(
                        f"pinned verifier public key {eff_pub} does not match M3 private key"
                    )

        _recover_pending_tx_locked(st_dir, pub_key_path=eff_pub)

        existing_entries, _, chain_errs = _load_chain(st_dir)
        if chain_errs:
            raise StateIntegrityError(
                "existing M3 state-chain is corrupted: " + "; ".join(chain_errs)
            )
        if not existing_entries:
            _, cp = _stage_and_commit_locked(
                st_dir,
                op="state.initialized",
                subject_id="meta-harness-m3",
                payload_sha256=history_validation.sha256_bytes(pub_pem),
                summary="Initialized trusted M3 state store with Ed25519 checkpoint key.",
                episode_id=None,
                staged_ep_files=None,
                priv_key=priv_key,
                pub_key_path=eff_pub,
            )
        else:
            ver = _verify_state_locked(
                st_dir, pub_key_path=eff_pub, require_signature=True
            )
            if not ver["ok"]:
                raise StateIntegrityError(
                    "existing M3 state failed verification: " + "; ".join(ver["errors"])
                )
            cp = ver["latest_checkpoint"]

    return {
        "ok": True,
        "state_dir": str(st_dir.resolve()),
        "key_created": key_created,
        "key_id": _key_id(pub_key),
        "public_key_path": str(eff_pub.resolve()),
        "latest_checkpoint": cp,
        "assurance": "local_same_uid_ed25519",
        "assurance_note": ASSURANCE_NOTE,
    }


def _verify_state_locked(
    state_dir: Path,
    *,
    pub_key_path: Path,
    require_signature: bool = True,
) -> dict[str, Any]:
    errors: list[str] = []
    try:
        assert_no_symlinks(state_dir, "M3 state directory")
    except StateBoundaryError as exc:
        return {
            "ok": False,
            "integrity": "CORRUPTED",
            "assurance": "none",
            "assurance_note": ASSURANCE_NOTE,
            "errors": [str(exc)],
            "latest_checkpoint": None,
        }

    if not state_dir.is_dir():
        return {
            "ok": False,
            "integrity": "MISSING",
            "assurance": "none",
            "assurance_note": ASSURANCE_NOTE,
            "errors": [f"M3 state directory does not exist: {state_dir}"],
            "latest_checkpoint": None,
        }

    # Detect pending interrupted transaction before reading live state.
    tx = _tx_dir(state_dir)
    if tx.is_symlink():
        errors.append(f"symlinked M3 .tx directory: {tx}")
    elif tx.exists():
        has_intent = (tx / "COMMIT_INTENT.json").exists()
        return {
            "ok": False,
            "integrity": "NEEDS_RECOVERY",
            "assurance": "pending_tx_recovery",
            "assurance_note": ASSURANCE_NOTE,
            "state_dir": str(state_dir.resolve()),
            "pending_tx_committed": has_intent,
            "errors": [
                "interrupted M3 atomic transaction detected in .tx/; run `mh_state.py recover` (or next commit) to recover"
            ],
            "latest_checkpoint": None,
        }

    errors.extend(_check_unexpected_entries(state_dir))
    errors.extend(_check_permissions(state_dir))

    # Strict verifier key pinning: NEVER fall back to untrusted state_dir/keys/m3-witness.pub
    # when the resolved pinned key path does not exist.
    pub_key: Ed25519PublicKey | None = None
    try:
        if not pub_key_path.exists():
            if require_signature:
                errors.append(f"pinned verifier public key missing: {pub_key_path}")
        else:
            pub_key = _load_public_key(pub_key_path)
    except (OSError, ValueError, StateBoundaryError, StateIntegrityError) as exc:
        errors.append(f"invalid verifier public key: {exc}")

    entries, digests, chain_errs = _load_chain(state_dir)
    errors.extend(chain_errs)

    cps, cp_errs, signed_count = _load_checkpoints(state_dir, pub_key=pub_key)
    errors.extend(cp_errs)

    files_map, scan_errs = _scan_episode_files(state_dir)
    errors.extend(scan_errs)

    mpath = _manifest_path(state_dir)
    manifest: dict[str, Any] | None = None
    manifest_sha: str | None = None
    if mpath.is_symlink() or not mpath.exists():
        errors.append(f"missing or symlinked STATE_MANIFEST.json: {mpath}")
    else:
        try:
            mraw = read_bytes_nofollow(mpath)
            manifest_sha = history_validation.sha256_bytes(mraw)
            parsed = json.loads(mraw.decode("utf-8"))
            if not isinstance(parsed, dict) or parsed.get("schema_version") != SCHEMA_VERSION:
                errors.append("STATE_MANIFEST.json has invalid schema_version")
            else:
                manifest = parsed
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, StateBoundaryError) as exc:
            errors.append(f"corrupted STATE_MANIFEST.json: {exc}")

    if not cps:
        errors.append("missing or empty integrity/checkpoints.jsonl")
    else:
        if require_signature and (signed_count == 0 or "signature" not in cps[-1]):
            errors.append("latest M3 checkpoint is not Ed25519-signed")
        for cp in cps:
            cp_len = cp.get("chain_length")
            if not isinstance(cp_len, int) or cp_len < 0:
                errors.append(f"checkpoint #{cp.get('seq')}: invalid chain_length")
                continue
            if cp_len > len(digests):
                errors.append(
                    f"checkpoint #{cp.get('seq')}: state-chain tail truncation detected "
                    f"(chain has {len(digests)}, checkpoint committed {cp_len})"
                )
                continue
            prefix_root = history_validation.merkle_root(digests[:cp_len])
            if prefix_root != cp.get("chain_merkle_root"):
                errors.append(
                    f"checkpoint #{cp.get('seq')}: state-chain Merkle root mismatch (edit/reorder/fork)"
                )

        latest = cps[-1]
        if latest.get("chain_length") != len(digests):
            errors.append(
                f"uncheckpointed state-chain drift: chain has {len(digests)} entries, "
                f"latest checkpoint committed {latest.get('chain_length')}"
            )
        actual_chain_root = history_validation.merkle_root(digests)
        actual_files_root = _files_merkle_root(files_map)
        actual_combined = history_validation.sha256_bytes(
            f"{actual_chain_root}:{actual_files_root}".encode("ascii")
        )
        if actual_files_root != latest.get("files_merkle_root"):
            errors.append(
                "episode files Merkle root mismatch against latest signed checkpoint (tampered/missing/unlisted file)"
            )
        if actual_combined != latest.get("combined_root"):
            errors.append("combined M3 Merkle root mismatch against latest signed checkpoint")
        if manifest_sha is not None and manifest_sha != latest.get("manifest_sha256"):
            errors.append("STATE_MANIFEST.json SHA-256 differs from latest signed checkpoint")

        # Verify C2SP checkpoint note integrity/latest.checkpoint.txt when signed.
        if require_signature or "signature" in latest:
            c2sp = _c2sp_path(state_dir)
            if c2sp.is_symlink() or not c2sp.exists():
                errors.append("missing or symlinked integrity/latest.checkpoint.txt")
            else:
                try:
                    errors.extend(_verify_c2sp_note(read_bytes_nofollow(c2sp), latest, pub_key))
                except (OSError, StateBoundaryError) as exc:
                    errors.append(f"unreadable integrity/latest.checkpoint.txt: {exc}")

    if manifest is not None:
        m_files = manifest.get("files")
        if not isinstance(m_files, dict):
            errors.append("STATE_MANIFEST.json: files must be an object")
        else:
            for rel, expected_meta in sorted(m_files.items()):
                if rel not in files_map:
                    errors.append(f"missing episode artifact pinned in manifest: {rel}")
                elif files_map[rel] != expected_meta:
                    errors.append(f"modified episode artifact (hash/size mismatch): {rel}")
            for rel in sorted(set(files_map) - set(m_files)):
                errors.append(f"unlisted rogue artifact inside M3 episodes tree: {rel}")

    ok = not errors
    assurance = (
        "local_same_uid_ed25519"
        if (ok and signed_count > 0 and cps and "signature" in cps[-1])
        else ("local_unsigned" if ok else "compromised_or_invalid")
    )
    return {
        "ok": ok,
        "integrity": "VERIFIED" if ok else "CORRUPTED",
        "assurance": assurance,
        "assurance_note": ASSURANCE_NOTE,
        "state_dir": str(state_dir.resolve()),
        "chain_length": len(digests),
        "checkpoint_count": len(cps),
        "signed_checkpoints": signed_count,
        "episode_count": len(manifest.get("episodes") or []) if manifest else 0,
        "diagnosis_count": len(manifest.get("diagnoses") or []) if manifest else 0,
        "knowledge_count": len(manifest.get("knowledge_ids") or []) if manifest else 0,
        "tracked_files": len(files_map),
        "latest_checkpoint": cps[-1] if cps else None,
        "errors": errors,
    }


def verify_state(
    state_dir: Path | None = None,
    *,
    workspace_root: Path | None = CANONICAL_WORKSPACE_ROOT,
    pub_key_path: Path | None = None,
    require_signature: bool = True,
    allow_inside_workspace: bool = False,
) -> dict[str, Any]:
    """Verify M3 state integrity under shared lock; strictly fail-closed."""
    st_dir = (state_dir or default_state_dir()).expanduser()
    if not allow_inside_workspace:
        assert_outside_workspace(st_dir, workspace_root)
    else:
        assert_no_symlinks(st_dir, "M3 state directory")
    if not st_dir.exists():
        return {
            "ok": False,
            "integrity": "MISSING",
            "assurance": "none",
            "assurance_note": ASSURANCE_NOTE,
            "state_dir": str(st_dir),
            "errors": [f"M3 state directory does not exist: {st_dir}"],
            "latest_checkpoint": None,
        }
    eff_pub = _resolve_pub_key_path(st_dir, workspace_root, pub_key_path)
    with state_lock(st_dir, shared=True):
        return _verify_state_locked(
            st_dir, pub_key_path=eff_pub, require_signature=require_signature
        )


def recover_state(
    state_dir: Path | None = None,
    *,
    workspace_root: Path | None = CANONICAL_WORKSPACE_ROOT,
    pub_key_path: Path | None = None,
    allow_inside_workspace: bool = False,
) -> dict[str, Any]:
    """Recover any interrupted atomic transaction under exclusive lock and re-verify."""
    st_dir = (state_dir or default_state_dir()).expanduser()
    if not allow_inside_workspace:
        assert_outside_workspace(st_dir, workspace_root)
    else:
        assert_no_symlinks(st_dir, "M3 state directory")
    eff_pub = _resolve_pub_key_path(st_dir, workspace_root, pub_key_path)
    with state_lock(st_dir, shared=False):
        rec = _recover_pending_tx_locked(st_dir, pub_key_path=eff_pub)
        ver = _verify_state_locked(st_dir, pub_key_path=eff_pub, require_signature=True)
    return {
        **ver,
        "tx_recovery": rec,
    }


def commit_episode_artifacts(
    state_dir: Path,
    *,
    episode_id: str,
    episode_record: dict[str, Any],
    extra_files: dict[str, bytes] | None = None,
    op: str = "episode.ingested",
    summary: str = "",
    workspace_root: Path | None = CANONICAL_WORKSPACE_ROOT,
    pub_key_path: Path | None = None,
    allow_inside_workspace: bool = False,
) -> dict[str, Any]:
    """Crash-safely commit an episode bundle under exclusive lock, verify pre-state, and sign checkpoint."""
    st_dir = state_dir.expanduser()
    if not allow_inside_workspace:
        assert_outside_workspace(st_dir, workspace_root)
    else:
        assert_no_symlinks(st_dir, "M3 state directory")
    if not baseline_common.safe_relative(episode_id) or "/" in episode_id:
        raise StateBoundaryError(f"unsafe episode_id: {episode_id!r}")

    eff_pub = _resolve_pub_key_path(st_dir, workspace_root, pub_key_path)

    if not (st_dir / "STATE_MANIFEST.json").exists() and not (_tx_dir(st_dir) / "COMMIT_INTENT.json").exists():
        init_state(
            st_dir,
            workspace_root=workspace_root,
            pub_key_path=pub_key_path,
            allow_inside_workspace=allow_inside_workspace,
        )

    with state_lock(st_dir, shared=False):
        # Recover any interrupted prior atomic commit before verifying live state.
        _recover_pending_tx_locked(st_dir, pub_key_path=eff_pub)

        pre = _verify_state_locked(st_dir, pub_key_path=eff_pub, require_signature=True)
        if not pre["ok"]:
            raise StateIntegrityError(
                "refusing write: pre-existing M3 state failed integrity verification: "
                + "; ".join(pre["errors"])
            )

        # Preserve hashes of existing sidecar artifacts when extra_files is None
        # (e.g. parent episode metadata update during child linking).
        artifact_hashes: dict[str, str] = {}
        ep_dir = _episodes_dir(st_dir) / episode_id
        if ep_dir.is_dir() and not ep_dir.is_symlink():
            for existing_file in sorted(ep_dir.iterdir()):
                if existing_file.name == "episode.json":
                    continue
                if existing_file.is_symlink():
                    raise StateBoundaryError(f"refusing symlink in episode dir: {existing_file}")
                if existing_file.is_file():
                    artifact_hashes[existing_file.name] = history_validation.sha256_bytes(
                        read_bytes_nofollow(existing_file)
                    )

        staged_files: dict[str, bytes] = {}
        for fname, content in sorted((extra_files or {}).items()):
            if not baseline_common.safe_relative(fname) or "/" in fname or fname == "episode.json":
                raise StateBoundaryError(f"unsafe artifact filename: {fname!r}")
            staged_files[fname] = content
            artifact_hashes[fname] = history_validation.sha256_bytes(content)

        rec_to_write = dict(episode_record)
        rec_to_write["artifact_sha256s"] = dict(sorted(artifact_hashes.items()))
        rec_copy = dict(rec_to_write)
        rec_copy.pop("episode_sha256", None)
        rec_to_write["episode_sha256"] = history_validation.sha256_bytes(
            history_validation.canonical_json_bytes(rec_copy)
        )
        ep_bytes = (json.dumps(rec_to_write, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        ep_sha = history_validation.sha256_bytes(ep_bytes)
        staged_files["episode.json"] = ep_bytes

        priv_key = _load_private_key(st_dir)
        entry, cp = _stage_and_commit_locked(
            st_dir,
            op=op,
            subject_id=episode_id,
            payload_sha256=ep_sha,
            summary=summary or f"Committed {episode_id} ({op})",
            episode_id=episode_id,
            staged_ep_files=staged_files,
            priv_key=priv_key,
            pub_key_path=eff_pub,
        )

    return {
        "ok": True,
        "episode_id": episode_id,
        "episode_path": str((ep_dir / "episode.json").resolve()),
        "episode_sha256": rec_to_write["episode_sha256"],
        "chain_seq": entry["seq"],
        "checkpoint_seq": cp["seq"],
    }


def read_episode_record(state_dir: Path, episode_id: str) -> dict[str, Any] | None:
    """Read an existing EpisodeRecord without following symlinks."""
    if not baseline_common.safe_relative(episode_id) or "/" in episode_id:
        raise StateBoundaryError(f"unsafe episode_id: {episode_id!r}")
    ep_file = _episodes_dir(state_dir) / episode_id / "episode.json"
    if not ep_file.exists():
        return None
    raw = read_bytes_nofollow(ep_file)
    data = json.loads(raw.decode("utf-8"))
    return data if isinstance(data, dict) else None


def list_episode_ids(state_dir: Path) -> list[str]:
    ep_root = _episodes_dir(state_dir)
    if not ep_root.is_dir() or ep_root.is_symlink():
        return []
    out: list[str] = []
    for d in sorted(ep_root.iterdir()):
        if d.is_dir() and not d.is_symlink() and (d / "episode.json").is_file() and not (d / "episode.json").is_symlink():
            out.append(d.name)
    return out


def commit_tracked_json_record(
    state_dir: Path,
    *,
    rel_path: str,
    record: dict[str, Any],
    digest_field: str,
    subject_id: str,
    op: str,
    summary: str = "",
    workspace_root: Path | None = CANONICAL_WORKSPACE_ROOT,
    pub_key_path: Path | None = None,
    allow_inside_workspace: bool = False,
) -> dict[str, Any]:
    """Crash-safely commit a JSON record under diagnoses/ or knowledge/ with full Ed25519 checkpointing."""
    st_dir = state_dir.expanduser()
    if not allow_inside_workspace:
        assert_outside_workspace(st_dir, workspace_root)
    else:
        assert_no_symlinks(st_dir, "M3 state directory")
    if not baseline_common.safe_relative(rel_path) or Path(rel_path).parts[0] not in {"diagnoses", "knowledge"}:
        raise StateBoundaryError(f"unsafe tracked record path: {rel_path!r}")

    eff_pub = _resolve_pub_key_path(st_dir, workspace_root, pub_key_path)
    if not (st_dir / "STATE_MANIFEST.json").exists() and not (_tx_dir(st_dir) / "COMMIT_INTENT.json").exists():
        init_state(
            st_dir,
            workspace_root=workspace_root,
            pub_key_path=pub_key_path,
            allow_inside_workspace=allow_inside_workspace,
        )

    with state_lock(st_dir, shared=False):
        _recover_pending_tx_locked(st_dir, pub_key_path=eff_pub)
        pre = _verify_state_locked(st_dir, pub_key_path=eff_pub, require_signature=True)
        if not pre["ok"]:
            raise StateIntegrityError(
                "refusing write: pre-existing M3 state failed integrity verification: "
                + "; ".join(pre["errors"])
            )

        rec_to_write = dict(record)
        rec_copy = dict(rec_to_write)
        rec_copy.pop(digest_field, None)
        rec_to_write[digest_field] = history_validation.sha256_bytes(
            history_validation.canonical_json_bytes(rec_copy)
        )
        raw_bytes = (json.dumps(rec_to_write, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        payload_sha = history_validation.sha256_bytes(raw_bytes)
        priv_key = _load_private_key(st_dir)
        entry, cp = _stage_and_commit_locked(
            st_dir,
            op=op,
            subject_id=subject_id,
            payload_sha256=payload_sha,
            summary=summary or f"Committed {subject_id} ({op})",
            episode_id=None,
            staged_ep_files=None,
            staged_tracked_files={rel_path: raw_bytes},
            priv_key=priv_key,
            pub_key_path=eff_pub,
        )

    return {
        "ok": True,
        "subject_id": subject_id,
        "path": str((st_dir / rel_path).resolve()),
        digest_field: rec_to_write[digest_field],
        "chain_seq": entry["seq"],
        "checkpoint_seq": cp["seq"],
    }


def commit_diagnosis(
    state_dir: Path,
    *,
    episode_id: str,
    diagnosis_record: dict[str, Any],
    op: str = "diagnosis.recorded",
    summary: str = "",
    workspace_root: Path | None = CANONICAL_WORKSPACE_ROOT,
    pub_key_path: Path | None = None,
    allow_inside_workspace: bool = False,
) -> dict[str, Any]:
    if not baseline_common.safe_relative(episode_id) or "/" in episode_id:
        raise StateBoundaryError(f"unsafe episode_id: {episode_id!r}")
    diag_id = f"diag-{episode_id}"
    return commit_tracked_json_record(
        state_dir,
        rel_path=f"diagnoses/{diag_id}.json",
        record=diagnosis_record,
        digest_field="diagnosis_sha256",
        subject_id=diag_id,
        op=op,
        summary=summary or f"Diagnosed {episode_id}",
        workspace_root=workspace_root,
        pub_key_path=pub_key_path,
        allow_inside_workspace=allow_inside_workspace,
    )


def read_diagnosis(state_dir: Path, episode_id: str) -> dict[str, Any] | None:
    if not baseline_common.safe_relative(episode_id) or "/" in episode_id:
        raise StateBoundaryError(f"unsafe episode_id: {episode_id!r}")
    p = _diagnoses_dir(state_dir) / f"diag-{episode_id}.json"
    if not p.exists():
        return None
    data = json.loads(read_bytes_nofollow(p).decode("utf-8"))
    return data if isinstance(data, dict) else None


def commit_knowledge_unit(
    state_dir: Path,
    *,
    knowledge_id: str,
    unit_record: dict[str, Any],
    op: str = "knowledge.upserted",
    summary: str = "",
    workspace_root: Path | None = CANONICAL_WORKSPACE_ROOT,
    pub_key_path: Path | None = None,
    allow_inside_workspace: bool = False,
) -> dict[str, Any]:
    if not baseline_common.safe_relative(knowledge_id) or "/" in knowledge_id or not knowledge_id.startswith("ku-"):
        raise StateBoundaryError(f"unsafe knowledge_id: {knowledge_id!r}")
    return commit_tracked_json_record(
        state_dir,
        rel_path=f"knowledge/{knowledge_id}.json",
        record=unit_record,
        digest_field="knowledge_sha256",
        subject_id=knowledge_id,
        op=op,
        summary=summary or f"Updated {knowledge_id} ({op})",
        workspace_root=workspace_root,
        pub_key_path=pub_key_path,
        allow_inside_workspace=allow_inside_workspace,
    )


def read_knowledge_unit(state_dir: Path, knowledge_id: str) -> dict[str, Any] | None:
    if not baseline_common.safe_relative(knowledge_id) or "/" in knowledge_id:
        raise StateBoundaryError(f"unsafe knowledge_id: {knowledge_id!r}")
    p = _knowledge_dir(state_dir) / f"{knowledge_id}.json"
    if not p.exists():
        return None
    data = json.loads(read_bytes_nofollow(p).decode("utf-8"))
    return data if isinstance(data, dict) else None


def list_knowledge_units(state_dir: Path) -> list[dict[str, Any]]:
    kroot = _knowledge_dir(state_dir)
    if not kroot.is_dir() or kroot.is_symlink():
        return []
    units: list[dict[str, Any]] = []
    for p in sorted(kroot.iterdir()):
        if p.is_symlink() or not p.is_file() or p.suffix != ".json":
            continue
        data = json.loads(read_bytes_nofollow(p).decode("utf-8"))
        if isinstance(data, dict):
            units.append(data)
    return units


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument(
        "--state-dir",
        default=None,
        help="M3 trusted state directory (default: ~/.local/state/meta-harness).",
    )
    parser.add_argument(
        "--root",
        default=None,
        help="Canonical workspace root (used to enforce outside-workspace boundary and locate pinned public key).",
    )
    parser.add_argument(
        "--pub-key",
        default=None,
        help="Verifier-pinned Ed25519 public key path (defaults to harness/integrity/m3-witness.pub).",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init", help="Initialize M3 state directory, Ed25519 keypair, and genesis checkpoint.", allow_abbrev=False)
    p_ver = sub.add_parser("verify", help="Verify M3 state hashes, chain, permissions, C2SP note, and Ed25519 checkpoints.", allow_abbrev=False)
    p_ver.add_argument("--allow-unsigned", action="store_true", help="Allow unsigned checkpoints (testing only).")
    sub.add_parser("status", help="Show M3 state summary and integrity status.", allow_abbrev=False)
    sub.add_parser("recover", help="Recover an interrupted atomic commit (.tx/) and verify resulting state.", allow_abbrev=False)

    args = parser.parse_args(argv)
    ws_root = Path(args.root).resolve() if args.root else CANONICAL_WORKSPACE_ROOT
    st_dir = Path(args.state_dir).expanduser() if args.state_dir else default_state_dir()
    pub_path = Path(args.pub_key).expanduser() if args.pub_key else None

    try:
        if args.cmd == "init":
            res = init_state(st_dir, workspace_root=ws_root, pub_key_path=pub_path)
            if args.json:
                print(json.dumps(res, indent=2, ensure_ascii=False))
            else:
                print(
                    f"OK: initialized M3 state at {res['state_dir']} "
                    f"(key_id={res['key_id']}, assurance={res['assurance']})"
                )
            return 0

        if args.cmd == "recover":
            res = recover_state(st_dir, workspace_root=ws_root, pub_key_path=pub_path)
            if args.json:
                print(json.dumps(res, indent=2, ensure_ascii=False))
            else:
                tag = "OK" if res["ok"] else "FAIL"
                print(
                    f"{tag}: integrity={res['integrity']} tx_action={res['tx_recovery']['action']} "
                    f"episodes={res.get('episode_count', 0)} chain={res.get('chain_length', 0)}"
                )
            return 0 if res["ok"] else 1

        if args.cmd in {"verify", "status"}:
            req_sig = not getattr(args, "allow_unsigned", False)
            res = verify_state(
                st_dir,
                workspace_root=ws_root,
                pub_key_path=pub_path,
                require_signature=req_sig,
            )
            if args.json:
                print(json.dumps(res, indent=2, ensure_ascii=False))
            else:
                tag = "OK" if res["ok"] else "FAIL"
                print(
                    f"{tag}: integrity={res['integrity']} assurance={res['assurance']} "
                    f"episodes={res.get('episode_count', 0)} diagnoses={res.get('diagnosis_count', 0)} "
                    f"knowledge={res.get('knowledge_count', 0)} chain={res.get('chain_length', 0)} "
                    f"checkpoints={res.get('checkpoint_count', 0)}"
                )
                for err in res.get("errors") or []:
                    print(f"ERROR: {err}", file=sys.stderr)
            return 0 if res["ok"] else 1
    except (StateBoundaryError, StateIntegrityError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
