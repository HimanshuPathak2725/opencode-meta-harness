#!/usr/bin/env python3
"""Idempotent one-command bootstrap for a fresh workspace checkout or tarball.

Initializes local Ed25519 signing/verification keys, trusted external state
stores (~/.local/state/meta-harness/ and ~/.local/state/oss-contribution-harness/),
history index, and optional gitignored contributor identity for OSS publishing
(harness/policy/local-contributor.json). Safe to re-run without overwriting
existing keys.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

import publish_capabilities  # noqa: E402


def _run_py(root: Path, script_name: str, args: list[str]) -> subprocess.CompletedProcess[str]:
    cmd = [sys.executable, "-B", str(root / "scripts" / script_name), *args]
    return subprocess.run(cmd, cwd=str(root), text=True, capture_output=True, check=False)


def _write_local_contributor(root: Path, github_user: str) -> Path:
    owner = publish_capabilities.normalize_valid_fork_owner(github_user)
    if not owner:
        raise ValueError(
            f"invalid GitHub username {github_user!r} (expected alphanumeric/hyphen handle, not a placeholder)"
        )
    dest = root / "harness" / "policy" / "local-contributor.json"
    if dest.is_symlink() or dest.parent.is_symlink():
        raise ValueError(f"refusing to write through symlink: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": "1.0.0",
        "contributor_fork_owner": owner,
    }
    fd, tmp_name = tempfile.mkstemp(prefix=".local-contributor-", dir=str(dest.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
            handle.flush()
            os.fchmod(handle.fileno(), 0o600)
            os.fsync(handle.fileno())
        os.replace(tmp_path, dest)
    finally:
        if tmp_path.exists():
            tmp_path.unlink()
    return dest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--root", default=None, help="Workspace root (default: repository root).")
    parser.add_argument(
        "--github-user",
        default=None,
        help="Optional GitHub username to configure in gitignored harness/policy/local-contributor.json.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON summary.")
    args = parser.parse_args()

    raw_root = Path(args.root) if args.root else Path(__file__).resolve().parent.parent
    if raw_root.is_symlink():
        print(f"ERROR: workspace root is a symlink: {raw_root}", file=sys.stderr)
        return 1
    root = raw_root.resolve()
    steps: list[dict[str, object]] = []

    def record(name: str, ok: bool, detail: str) -> None:
        steps.append({"step": name, "ok": ok, "detail": detail})

    # 1. History Merkle witness key + initial checkpoint.
    witness_pub = root / "harness" / "integrity" / "witness.pub"
    witness_key = Path.home() / ".local" / "state" / "oss-contribution-harness" / "keys" / "witness.key"
    witness_log = Path.home() / ".local" / "state" / "oss-contribution-harness" / "witness" / "history-witness.jsonl"
    if not witness_pub.is_file() or not witness_key.is_file():
        p = _run_py(root, "witness-history.py", ["init-key", "--root", str(root)])
        record("witness_init_key", p.returncode == 0, (p.stdout + p.stderr).strip())
        if p.returncode != 0:
            return _finish(steps, args.json, ok=False)
    else:
        record("witness_init_key", True, "existing witness keypair preserved")

    if not witness_log.is_file():
        p = _run_py(root, "witness-history.py", ["checkpoint", "--root", str(root)])
        record("witness_checkpoint", p.returncode == 0, (p.stdout + p.stderr).strip())
        if p.returncode != 0:
            return _finish(steps, args.json, ok=False)
    else:
        p = _run_py(root, "witness-history.py", ["verify", "--root", str(root), "--require-signature"])
        record("witness_verify", p.returncode == 0, (p.stdout + p.stderr).strip())
        if p.returncode != 0:
            return _finish(steps, args.json, ok=False)

    # 2. Human-approval signing key.
    approval_pub = root / "harness" / "integrity" / "human-approval.pub"
    approval_key = Path.home() / ".local" / "state" / "oss-contribution-harness" / "keys" / "human-approval.key"
    if not approval_pub.is_file() or not approval_key.is_file():
        p = _run_py(root, "sign-approval.py", ["init-key", "--root", str(root)])
        record("approval_init_key", p.returncode == 0, (p.stdout + p.stderr).strip())
        if p.returncode != 0:
            return _finish(steps, args.json, ok=False)
    else:
        record("approval_init_key", True, "existing human-approval keypair preserved")

    # 3. Trusted external M3 state store + Ed25519 witness key.
    p_m3 = _run_py(root, "mh_state.py", ["--root", str(root), "init"])
    record("m3_state_init", p_m3.returncode == 0, (p_m3.stdout + p_m3.stderr).strip())
    if p_m3.returncode != 0:
        return _finish(steps, args.json, ok=False)
    p_m3v = _run_py(root, "mh_state.py", ["--root", str(root), "verify"])
    record("m3_state_verify", p_m3v.returncode == 0, (p_m3v.stdout + p_m3v.stderr).strip())
    if p_m3v.returncode != 0:
        return _finish(steps, args.json, ok=False)

    # 4. Derived history index (preserve clean git working tree if already current).
    p_idx_chk = _run_py(root, "index-history.py", ["--root", str(root), "--check"])
    if p_idx_chk.returncode == 0:
        record("history_index", True, (p_idx_chk.stdout + p_idx_chk.stderr).strip() or "index already current")
    else:
        p_idx = _run_py(root, "index-history.py", ["--root", str(root)])
        record("history_index", p_idx.returncode == 0, (p_idx.stdout + p_idx.stderr).strip())
        if p_idx.returncode != 0:
            return _finish(steps, args.json, ok=False)

    # 5. Optional contributor GitHub handle (gitignored local-contributor.json).
    if args.github_user:
        try:
            written = _write_local_contributor(root, args.github_user)
            record("local_contributor", True, f"configured {written.relative_to(root)}")
        except ValueError as exc:
            record("local_contributor", False, str(exc))
            return _finish(steps, args.json, ok=False)
    else:
        existing = publish_capabilities.default_fork_owner(root)
        if existing:
            record("local_contributor", True, f"existing contributor_fork_owner={existing!r}")
        else:
            record(
                "local_contributor",
                True,
                "unconfigured (OSS publishing stays fail-closed until --github-user <handle> is set)",
            )

    return _finish(steps, args.json, ok=True)


def _finish(steps: list[dict[str, object]], as_json: bool, *, ok: bool) -> int:
    if as_json:
        print(json.dumps({"ok": ok, "steps": steps}, indent=2, ensure_ascii=False))
    else:
        for st in steps:
            tag = "OK" if st["ok"] else "FAIL"
            print(f"{tag:<4} {st['step']}: {st['detail']}")
        if ok:
            print("Bootstrap complete. Run `bash scripts/verify-workspace.sh` to verify.")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
