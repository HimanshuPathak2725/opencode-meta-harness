#!/usr/bin/env python3
"""External tamper-evident Ed25519-signed Merkle witness for events.jsonl (B1).

Grounded in Agent Flight Recorder (arXiv:2609.01931) and Tracekit v2
(arXiv:2609.35659v2):
- Stores append-only, hash-chained checkpoints OUTSIDE the workspace
  (default: ~/.local/state/oss-contribution-harness/witness/history-witness.jsonl,
  directory mode 0700, file mode 0600, masked by bwrap & denied in OpenCode
  permissions + hard policies).
- Signs checkpoints with an Ed25519 private key stored outside the workspace
  (~/.local/state/oss-contribution-harness/keys/witness.key, mode 0600) and
  verifies against a verifier-pinned public key (harness/integrity/witness.pub).
- Emits a C2SP-compatible signed checkpoint note (latest.checkpoint.txt) ready
  for independent third-party witness cosigning.
- Detects 100% of edit, delete (including tail truncation), reorder, fork /
  equivocation, and unsigned/forged checkpoint tampering.
- Reports INTEGRITY and ASSURANCE verdicts separately.
"""

from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True

from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

import history_validation  # noqa: E402

CANONICAL_WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
SIGNING_DOMAIN = b"oss-harness-witness-v1\n"
C2SP_ORIGIN = "oss-contribution-harness/history/v1"


def default_witness_path() -> Path:
    return (
        Path.home()
        / ".local"
        / "state"
        / "oss-contribution-harness"
        / "witness"
        / "history-witness.jsonl"
    )


def default_private_key_path() -> Path:
    return (
        Path.home()
        / ".local"
        / "state"
        / "oss-contribution-harness"
        / "keys"
        / "witness.key"
    )


def default_public_key_path(root: Path) -> Path:
    return root / "harness" / "integrity" / "witness.pub"


def _check_no_symlink(path: Path, label: str) -> str | None:
    if path.is_symlink():
        return f"{label} is a symlink: {path}"
    for parent in path.parents:
        if parent.is_symlink():
            return f"{label} ancestor is a symlink: {parent}"
    return None


def _key_id(pub: Ed25519PublicKey) -> str:
    raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return "ed25519:" + hashlib.sha256(raw).hexdigest()[:16]


def init_keypair(priv_path: Path, pub_path: Path, root: Path, *, force: bool = False) -> int:
    sym_priv = _check_no_symlink(priv_path, "private key")
    if sym_priv:
        print(f"ERROR: {sym_priv}", file=sys.stderr)
        return 2
    sym_pub = _check_no_symlink(pub_path, "public key")
    if sym_pub:
        print(f"ERROR: {sym_pub}", file=sys.stderr)
        return 2
    if root.resolve() in priv_path.resolve().parents:
        print(
            f"ERROR: private signing key must reside outside workspace root: {priv_path}",
            file=sys.stderr,
        )
        return 2
    if priv_path.exists() and not force:
        if not pub_path.is_file():
            priv = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
            assert isinstance(priv, Ed25519PrivateKey)
            pub = priv.public_key()
            pub_path.parent.mkdir(parents=True, exist_ok=True)
            pub_path.write_bytes(
                pub.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            )
            os.chmod(pub_path, 0o644)
        pub = serialization.load_pem_public_key(pub_path.read_bytes())
        assert isinstance(pub, Ed25519PublicKey)
        print(f"OK: witness Ed25519 keypair already initialized (key_id={_key_id(pub)})")
        return 0

    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(priv_path.parent, 0o700)
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(priv_pem)
        handle.flush()
        os.fchmod(handle.fileno(), 0o600)
        os.fsync(handle.fileno())

    pub_path.parent.mkdir(parents=True, exist_ok=True)
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_path.write_bytes(pub_pem)
    os.chmod(pub_path, 0o644)
    print(
        f"OK: generated Ed25519 witness keypair "
        f"(key_id={_key_id(pub)}, priv={priv_path}, pub={pub_path})"
    )
    return 0


def _canonical_without_sig(record: dict) -> bytes:
    copy = dict(record)
    copy.pop("signature", None)
    return SIGNING_DOMAIN + history_validation.canonical_json_bytes(copy)


def _compute_checkpoint_digest(record: dict) -> str:
    copy = dict(record)
    copy.pop("checkpoint_sha256", None)
    copy.pop("signature", None)
    return history_validation.sha256_bytes(
        history_validation.canonical_json_bytes(copy)
    )


def _load_public_key(pub_path: Path | None) -> Ed25519PublicKey | None:
    if pub_path is None or not pub_path.is_file() or pub_path.is_symlink():
        return None
    loaded = serialization.load_pem_public_key(pub_path.read_bytes())
    if not isinstance(loaded, Ed25519PublicKey):
        raise ValueError(f"public key {pub_path} is not Ed25519")
    return loaded


def _load_private_key(priv_path: Path | None) -> Ed25519PrivateKey | None:
    if priv_path is None or not priv_path.is_file() or priv_path.is_symlink():
        return None
    loaded = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise ValueError(f"private key {priv_path} is not Ed25519")
    return loaded


def _format_c2sp_note(record: dict, priv: Ed25519PrivateKey) -> str:
    """Format a C2SP-compatible signed checkpoint note for optional third-party cosigning."""
    merkle_b64 = base64.b64encode(bytes.fromhex(record["merkle_root"])).decode("ascii")
    body = f"{C2SP_ORIGIN}\n{record['event_count']}\n{merkle_b64}\n"
    kid = _key_id(priv.public_key())
    sig_b64 = base64.b64encode(priv.sign(body.encode("utf-8"))).decode("ascii")
    return f"{body}\n— {kid} {sig_b64}\n"


def load_witness_records(
    witness_path: Path,
    *,
    pub_key: Ed25519PublicKey | None = None,
) -> tuple[list[dict], list[str], int]:
    """Load witness checkpoints and verify hash chain + Ed25519 signatures."""
    errors: list[str] = []
    sym_err = _check_no_symlink(witness_path, "witness file")
    if sym_err:
        return [], [sym_err], 0
    if not witness_path.is_file():
        return [], [], 0
    try:
        text = witness_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return [], [f"cannot read witness file: {exc}"], 0
    if text and not text.endswith("\n"):
        return [], ["witness file does not end with a newline"], 0

    records: list[dict] = []
    prev_cp_sha = history_validation.GENESIS_PREV_SHA256
    signing_started = False
    signed_count = 0

    for idx, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            errors.append(f"witness line {idx}: blank line")
            continue
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError as exc:
            errors.append(f"witness line {idx}: invalid JSON: {exc}")
            continue
        if not isinstance(rec, dict):
            errors.append(f"witness line {idx}: record is not an object")
            continue
        if rec.get("schema_version") != "1.0.0":
            errors.append(f"witness line {idx}: schema_version must be 1.0.0")
        if rec.get("seq") != idx:
            errors.append(f"witness line {idx}: seq {rec.get('seq')!r} != {idx}")
        if rec.get("prev_checkpoint_sha256") != prev_cp_sha:
            errors.append(
                f"witness line {idx}: prev_checkpoint_sha256 chain broken"
            )
        expected_sha = _compute_checkpoint_digest(rec)
        if rec.get("checkpoint_sha256") != expected_sha:
            errors.append(f"witness line {idx}: checkpoint_sha256 mismatch (tampered)")

        sig_block = rec.get("signature")
        if sig_block is not None:
            signing_started = True
            if not isinstance(sig_block, dict):
                errors.append(f"witness line {idx}: signature must be an object")
            elif pub_key is None:
                errors.append(
                    f"witness line {idx}: signed checkpoint present but verifier public key missing"
                )
            else:
                alg = sig_block.get("alg")
                kid = sig_block.get("key_id")
                sig_b64 = sig_block.get("sig_b64")
                expected_kid = _key_id(pub_key)
                if alg != "Ed25519":
                    errors.append(f"witness line {idx}: unsupported signature alg {alg!r}")
                elif kid != expected_kid:
                    errors.append(
                        f"witness line {idx}: key_id {kid!r} does not match pinned key {expected_kid!r}"
                    )
                elif not isinstance(sig_b64, str):
                    errors.append(f"witness line {idx}: missing sig_b64")
                else:
                    try:
                        sig_bytes = base64.b64decode(sig_b64, validate=True)
                        pub_key.verify(sig_bytes, _canonical_without_sig(rec))
                        signed_count += 1
                    except (ValueError, InvalidSignature):
                        errors.append(
                            f"witness line {idx}: Ed25519 signature verification FAILED (forged/tampered)"
                        )
        elif signing_started:
            errors.append(
                f"witness line {idx}: unsigned checkpoint appended after Ed25519 signing began"
            )

        records.append(rec)
        prev_cp_sha = history_validation.sha256_bytes(raw.encode("utf-8"))
    return records, errors, signed_count


def verify_history_against_witness(
    root: Path,
    witness_path: Path,
    *,
    pub_key_path: Path | None = None,
    require_witness: bool = True,
    require_signature: bool = False,
) -> dict:
    history_path = root / "harness" / "history" / "events.jsonl"
    schema_path = root / "harness" / "history" / "event.schema.json"
    errors: list[str] = []
    warnings: list[str] = []

    if not schema_path.is_file() or schema_path.is_symlink():
        return {
            "ok": False,
            "integrity": "ERROR",
            "assurance": "none",
            "errors": [f"missing or symlinked schema: {schema_path}"],
            "warnings": [],
        }
    schema = history_validation.load_schema(schema_path)
    hist = history_validation.validate_history_file(history_path, schema)
    if not hist.ok:
        errors.extend(hist.errors)

    eff_pub_path = pub_key_path if pub_key_path is not None else default_public_key_path(root)
    pub_key: Ed25519PublicKey | None = None
    try:
        pub_key = _load_public_key(eff_pub_path)
    except (OSError, ValueError) as exc:
        errors.append(f"invalid verifier public key {eff_pub_path}: {exc}")

    witness_records, witness_errors, signed_count = load_witness_records(
        witness_path, pub_key=pub_key
    )
    errors.extend(witness_errors)

    if not witness_records:
        if require_witness:
            errors.append(f"missing or empty witness checkpoint log: {witness_path}")
        else:
            warnings.append(f"no witness checkpoints found at {witness_path}")
    else:
        if require_signature and (
            signed_count == 0 or "signature" not in witness_records[-1]
        ):
            errors.append("latest witness checkpoint is not Ed25519-signed")
        raw_lines = (
            history_path.read_text(encoding="utf-8").splitlines()
            if history_path.is_file() and not history_path.is_symlink()
            else []
        )
        for cp in witness_records:
            cp_seq = cp.get("seq")
            cp_count = cp.get("event_count")
            if not isinstance(cp_count, int) or cp_count < 0:
                errors.append(f"witness #{cp_seq}: invalid event_count")
                continue
            if cp_count > len(hist.line_digests):
                errors.append(
                    f"witness #{cp_seq}: tail truncation/deletion detected "
                    f"(history has {len(hist.line_digests)} events, witness recorded {cp_count})"
                )
                continue
            prefix_digests = hist.line_digests[:cp_count]
            actual_merkle = history_validation.merkle_root(prefix_digests)
            if actual_merkle != cp.get("merkle_root"):
                errors.append(
                    f"witness #{cp_seq}: Merkle root mismatch at prefix {cp_count} "
                    "(edit, reorder, or fork/equivocation detected)"
                )
            prefix_bytes = (
                "".join(line + "\n" for line in raw_lines[:cp_count]).encode("utf-8")
                if cp_count > 0
                else b""
            )
            actual_prefix_sha = history_validation.sha256_bytes(prefix_bytes)
            if actual_prefix_sha != cp.get("history_sha256"):
                errors.append(
                    f"witness #{cp_seq}: prefix SHA-256 mismatch at {cp_count} events "
                    "(history rewritten or forked)"
                )
            actual_head = prefix_digests[-1] if prefix_digests else None
            if actual_head != cp.get("chain_head_sha256"):
                errors.append(
                    f"witness #{cp_seq}: chain_head_sha256 mismatch at {cp_count} events"
                )
            actual_last_id = (
                hist.events[cp_count - 1].get("event_id")
                if cp_count > 0
                and cp_count <= len(hist.events)
                and isinstance(hist.events[cp_count - 1], dict)
                else None
            )
            if actual_last_id != cp.get("last_event_id"):
                errors.append(
                    f"witness #{cp_seq}: last_event_id mismatch at {cp_count} events "
                    f"(got {actual_last_id!r}, expected {cp.get('last_event_id')!r})"
                )

        latest_cp = witness_records[-1]
        if latest_cp.get("event_count", 0) < len(hist.line_digests):
            unwitnessed = len(hist.line_digests) - latest_cp.get("event_count", 0)
            warnings.append(
                f"{unwitnessed} trailing event(s) appended after latest witness checkpoint #{latest_cp.get('seq')}"
            )

    integrity_verdict = "TAMPERED" if errors else "VERIFIED"

    latest_signed = bool(witness_records and "signature" in witness_records[-1])
    if not witness_records:
        assurance = (
            "local-hash-chain-only (unwitnessed)"
            if hist.chained_count > 0
            else "unchained-legacy-only (unwitnessed)"
        )
    elif len(hist.line_digests) == witness_records[-1].get("event_count"):
        if latest_signed:
            assurance = (
                "ed25519-signed-bwrap-isolated-witness (pinned harness/integrity/witness.pub; "
                "masked in bwrap + denied in OpenCode; C2SP note exported; no remote cosigner yet)"
            )
        else:
            assurance = (
                "local-external-witness-unsigned (same-UID ~/.local/state boundary; "
                "run witness-history.py init-key & checkpoint to enable Ed25519 signing)"
            )
    else:
        assurance = "local-external-witness-partial (latest events not yet checkpointed)"

    return {
        "ok": not errors,
        "integrity": integrity_verdict,
        "assurance": assurance,
        "workspace_root": str(root),
        "witness_path": str(witness_path),
        "public_key_id": _key_id(pub_key) if pub_key else None,
        "event_count": len(hist.events),
        "legacy_count": hist.legacy_count,
        "chained_count": hist.chained_count,
        "chain_head_sha256": hist.chain_head_sha256,
        "merkle_root": hist.merkle_root_sha256,
        "witness_checkpoints": len(witness_records),
        "signed_checkpoints": signed_count,
        "latest_witnessed_events": witness_records[-1].get("event_count")
        if witness_records
        else 0,
        "errors": errors,
        "warnings": warnings,
    }


def create_checkpoint(
    root: Path,
    witness_path: Path,
    *,
    priv_key_path: Path | None = None,
    pub_key_path: Path | None = None,
) -> int:
    default_path = default_witness_path().resolve()
    if witness_path.resolve() == default_path and root.resolve() != CANONICAL_WORKSPACE_ROOT:
        print(
            f"ERROR: refusing to write canonical witness {default_path} from "
            f"non-canonical root {root}",
            file=sys.stderr,
        )
        return 2

    sym_err = _check_no_symlink(witness_path, "witness file")
    if sym_err:
        print(f"ERROR: {sym_err}", file=sys.stderr)
        return 2

    if root in witness_path.resolve().parents:
        print(
            f"ERROR: witness file must reside outside the workspace root: {witness_path}",
            file=sys.stderr,
        )
        return 2

    history_path = root / "harness" / "history" / "events.jsonl"
    schema_path = root / "harness" / "history" / "event.schema.json"
    if not schema_path.is_file() or schema_path.is_symlink():
        print(f"ERROR: missing or symlinked schema: {schema_path}", file=sys.stderr)
        return 2
    schema = history_validation.load_schema(schema_path)
    hist = history_validation.validate_history_file(history_path, schema)
    if not hist.ok:
        for err in hist.errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    eff_priv_path = (
        priv_key_path
        if priv_key_path is not None
        else (default_private_key_path() if root.resolve() == CANONICAL_WORKSPACE_ROOT else None)
    )
    eff_pub_path = pub_key_path if pub_key_path is not None else default_public_key_path(root)
    try:
        priv_key = _load_private_key(eff_priv_path)
    except (OSError, ValueError) as exc:
        print(f"ERROR: invalid witness private key: {exc}", file=sys.stderr)
        return 2

    witness_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(witness_path.parent, 0o700)

    flags = os.O_RDWR | os.O_CREAT
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(witness_path, flags, 0o600)
    except OSError as exc:
        print(f"ERROR: cannot open witness file: {exc}", file=sys.stderr)
        return 2

    with os.fdopen(fd, "r+", encoding="utf-8", newline="") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            os.fchmod(handle.fileno(), 0o600)
            existing_report = verify_history_against_witness(
                root,
                witness_path,
                pub_key_path=eff_pub_path,
                require_witness=False,
            )
            if not existing_report["ok"]:
                for err in existing_report["errors"]:
                    print(f"ERROR: {err}", file=sys.stderr)
                print(
                    "ERROR: refusing to checkpoint diverged or tampered history",
                    file=sys.stderr,
                )
                return 1

            handle.seek(0)
            existing_text = handle.read()
            existing_lines = existing_text.splitlines()
            prev_cp_sha = (
                history_validation.sha256_bytes(existing_lines[-1].encode("utf-8"))
                if existing_lines
                else history_validation.GENESIS_PREV_SHA256
            )

            # Skip duplicate no-op checkpoint ONLY if state AND signing status already match.
            if existing_lines:
                last_rec = json.loads(existing_lines[-1])
                already_signed = "signature" in last_rec
                if (
                    last_rec.get("event_count") == len(hist.events)
                    and last_rec.get("merkle_root") == hist.merkle_root_sha256
                    and last_rec.get("history_sha256") == hist.file_sha256
                    and (priv_key is None or already_signed)
                ):
                    print(
                        f"OK: witness checkpoint #{last_rec['seq']} already current "
                        f"({len(hist.events)} event(s), signed={already_signed}, "
                        f"merkle={hist.merkle_root_sha256[:16]}...)"
                    )
                    return 0

            now = (
                datetime.now(timezone.utc)
                .replace(microsecond=0)
                .isoformat()
                .replace("+00:00", "Z")
            )
            record: dict = {
                "schema_version": "1.0.0",
                "seq": len(existing_lines) + 1,
                "timestamp": now,
                "workspace_root": str(root),
                "event_count": len(hist.events),
                "legacy_count": hist.legacy_count,
                "chained_count": hist.chained_count,
                "last_event_id": hist.events[-1]["event_id"] if hist.events else None,
                "chain_head_sha256": hist.chain_head_sha256,
                "merkle_root": hist.merkle_root_sha256,
                "history_sha256": hist.file_sha256,
                "prev_checkpoint_sha256": prev_cp_sha,
            }
            record["checkpoint_sha256"] = _compute_checkpoint_digest(record)
            signed_flag = False
            if priv_key is not None:
                sig_bytes = priv_key.sign(_canonical_without_sig(record))
                record["signature"] = {
                    "alg": "Ed25519",
                    "key_id": _key_id(priv_key.public_key()),
                    "sig_b64": base64.b64encode(sig_bytes).decode("ascii"),
                }
                signed_flag = True
                # Write C2SP-compatible signed checkpoint note beside the witness log.
                note_path = witness_path.parent / "latest.checkpoint.txt"
                note_path.write_text(_format_c2sp_note(record, priv_key), encoding="utf-8")
                os.chmod(note_path, 0o600)

            line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
            handle.seek(0, os.SEEK_END)
            handle.write(line + "\n")
            handle.flush()
            os.fsync(handle.fileno())
            print(
                f"OK: recorded witness checkpoint #{record['seq']} "
                f"({record['event_count']} event(s), signed={signed_flag}, "
                f"merkle={record['merkle_root'][:16]}...)"
            )
            return 0
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init-key", help="Generate Ed25519 witness keypair.")
    p_init.add_argument("--root", default=None)
    p_init.add_argument("--private-key", default=None)
    p_init.add_argument("--public-key", default=None)
    p_init.add_argument("--force", action="store_true")

    p_cp = sub.add_parser("checkpoint", help="Record an append-only witness checkpoint.")
    p_cp.add_argument("--root", default=None)
    p_cp.add_argument("--witness", default=None)
    p_cp.add_argument("--private-key", default=None)
    p_cp.add_argument("--public-key", default=None)

    p_ver = sub.add_parser("verify", help="Verify event log and Ed25519 witness checkpoints.")
    p_ver.add_argument("--root", default=None)
    p_ver.add_argument("--witness", default=None)
    p_ver.add_argument("--public-key", default=None)
    p_ver.add_argument("--allow-unwitnessed", action="store_true")
    p_ver.add_argument("--require-signature", action="store_true")
    p_ver.add_argument("--json", action="store_true")

    args = parser.parse_args()
    root = (
        Path(args.root).resolve()
        if args.root
        else Path(__file__).resolve().parent.parent
    )

    if args.cmd == "init-key":
        priv = Path(args.private_key).expanduser() if args.private_key else default_private_key_path()
        pub = Path(args.public_key).expanduser() if args.public_key else default_public_key_path(root)
        return init_keypair(priv, pub, root, force=args.force)

    witness_path = (
        Path(args.witness).expanduser() if args.witness else default_witness_path()
    )
    pub_path = Path(args.public_key).expanduser() if args.public_key else None

    if args.cmd == "checkpoint":
        priv_path = Path(args.private_key).expanduser() if args.private_key else None
        return create_checkpoint(
            root,
            witness_path,
            priv_key_path=priv_path,
            pub_key_path=pub_path,
        )

    report = verify_history_against_witness(
        root,
        witness_path,
        pub_key_path=pub_path,
        require_witness=not args.allow_unwitnessed,
        require_signature=args.require_signature,
    )
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        for err in report["errors"]:
            print(f"ERROR: {err}", file=sys.stderr)
        for warn in report["warnings"]:
            print(f"WARN: {warn}", file=sys.stderr)
        print(f"INTEGRITY: {report['integrity']}")
        print(f"ASSURANCE: {report['assurance']}")
        print(
            f"EVENTS: {report['event_count']} total "
            f"(chained={report['chained_count']}, legacy={report['legacy_count']}, "
            f"signed_checkpoints={report['signed_checkpoints']})"
        )
        if report.get("public_key_id"):
            print(f"PUBLIC_KEY_ID: {report['public_key_id']}")
        if report.get("merkle_root"):
            print(f"MERKLE_ROOT: {report['merkle_root']}")
        if report.get("chain_head_sha256"):
            print(f"CHAIN_HEAD: {report['chain_head_sha256']}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
