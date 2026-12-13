#!/usr/bin/env python3
"""Ed25519 cryptographic human-approval receipt minter & verifier (closes B6).

Addresses security backlog B6 (unauthenticated self-declared `human:*` actor
events):
- Generates a dedicated Ed25519 human-approval keypair with private key outside
  the workspace (~/.local/state/oss-contribution-harness/keys/human-approval.key,
  mode 0600, masked inside bwrap sandboxes and denied in OpenCode permissions +
  hard policies) and verifier-pinned public key at
  `harness/integrity/human-approval.pub` (mode 0644).
- Mints canonical Ed25519-signed approval receipts binding:
  {approval_ref, approver, action, target_id, target_sha256, timestamp}.
- Verifies approval receipts offline against the pinned public key; used by
  `scripts/append-event.py --approval-receipt <file>` to cryptographically
  authenticate `human:*` governance events.
"""

from __future__ import annotations

import argparse
import base64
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

APPROVAL_DOMAIN = b"oss-harness-human-approval-v1\n"


def default_private_key_path() -> Path:
    return (
        Path.home()
        / ".local"
        / "state"
        / "oss-contribution-harness"
        / "keys"
        / "human-approval.key"
    )


def default_public_key_path(root: Path) -> Path:
    return root / "harness" / "integrity" / "human-approval.pub"


def _key_id(pub: Ed25519PublicKey) -> str:
    raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return "ed25519:" + hashlib.sha256(raw).hexdigest()[:16]


def _signing_bytes(receipt: dict) -> bytes:
    copy = dict(receipt)
    copy.pop("signature", None)
    return APPROVAL_DOMAIN + history_validation.canonical_json_bytes(copy)


def init_keypair(priv_path: Path, pub_path: Path, root: Path, *, force: bool = False) -> int:
    if priv_path.is_symlink() or pub_path.is_symlink():
        print("ERROR: refusing symlinked key path", file=sys.stderr)
        return 2
    if root.resolve() in priv_path.resolve().parents:
        print(
            f"ERROR: human-approval private key must reside outside workspace: {priv_path}",
            file=sys.stderr,
        )
        return 2
    if priv_path.exists() and not force:
        priv = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
        assert isinstance(priv, Ed25519PrivateKey)
        derived_pub = priv.public_key()
        if not pub_path.is_file():
            pub_path.parent.mkdir(parents=True, exist_ok=True)
            pub_path.write_bytes(
                derived_pub.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            )
            os.chmod(pub_path, 0o644)
        pub = serialization.load_pem_public_key(pub_path.read_bytes())
        assert isinstance(pub, Ed25519PublicKey)
        if _key_id(pub) != _key_id(derived_pub):
            print(
                f"ERROR: pinned {pub_path} ({_key_id(pub)}) does not match private key {priv_path} ({_key_id(derived_pub)})",
                file=sys.stderr,
            )
            return 2
        print(f"OK: human-approval Ed25519 keypair already initialized (key_id={_key_id(pub)})")
        return 0

    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(priv_path.parent, 0o700)
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(
            priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        handle.flush()
        os.fchmod(handle.fileno(), 0o600)
        os.fsync(handle.fileno())

    pub_path.parent.mkdir(parents=True, exist_ok=True)
    pub_path.write_bytes(
        pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    os.chmod(pub_path, 0o644)
    print(f"OK: generated human-approval Ed25519 keypair (key_id={_key_id(pub)})")
    return 0


def mint_receipt(
    *,
    approval_ref: str,
    approver: str,
    action: str,
    target_id: str,
    target_sha256: str | None,
    priv_path: Path,
    out_path: Path,
) -> dict:
    if not approver.startswith("human:"):
        raise ValueError(f"approver must start with 'human:', got {approver!r}")
    if priv_path.is_symlink() or not priv_path.is_file():
        raise ValueError(f"missing private key: {priv_path}")
    priv = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise ValueError("private key is not Ed25519")

    now = (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
    receipt = {
        "schema_version": "1.0.0",
        "approval_ref": approval_ref.strip(),
        "approver": approver.strip(),
        "action": action.strip(),
        "target_id": target_id.strip(),
        "target_sha256": target_sha256.strip() if target_sha256 else None,
        "timestamp": now,
    }
    sig = priv.sign(_signing_bytes(receipt))
    receipt["signature"] = {
        "alg": "Ed25519",
        "key_id": _key_id(priv.public_key()),
        "sig_b64": base64.b64encode(sig).decode("ascii"),
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(receipt, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.chmod(out_path, 0o644)
    return receipt


def verify_receipt(
    receipt_path: Path,
    pub_path: Path,
    *,
    expected_approver: str | None = None,
    expected_action: str | None = None,
) -> tuple[bool, dict | None, str]:
    if receipt_path.is_symlink() or not receipt_path.is_file():
        return False, None, f"missing or symlinked receipt: {receipt_path}"
    if pub_path.is_symlink() or not pub_path.is_file():
        return False, None, f"missing or symlinked public key: {pub_path}"
    try:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        pub = serialization.load_pem_public_key(pub_path.read_bytes())
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return False, None, f"cannot parse receipt or key: {exc}"
    if not isinstance(receipt, dict) or not isinstance(pub, Ed25519PublicKey):
        return False, None, "invalid receipt or non-Ed25519 public key"
    for field in ("schema_version", "approval_ref", "approver", "action", "target_id", "timestamp", "signature"):
        if field not in receipt:
            return False, receipt, f"missing required receipt field {field!r}"
    if expected_approver and receipt.get("approver") != expected_approver:
        return (
            False,
            receipt,
            f"receipt approver {receipt.get('approver')!r} != expected {expected_approver!r}",
        )
    if expected_action and receipt.get("action") != expected_action:
        return (
            False,
            receipt,
            f"receipt action {receipt.get('action')!r} != expected {expected_action!r}",
        )
    sig_block = receipt.get("signature")
    if not isinstance(sig_block, dict) or sig_block.get("alg") != "Ed25519":
        return False, receipt, "invalid signature metadata"
    if sig_block.get("key_id") != _key_id(pub):
        return False, receipt, "signature key_id does not match pinned public key"
    try:
        sig_bytes = base64.b64decode(str(sig_block.get("sig_b64") or ""), validate=True)
        pub.verify(sig_bytes, _signing_bytes(receipt))
    except (ValueError, InvalidSignature):
        return False, receipt, "Ed25519 approval signature verification FAILED"
    return True, receipt, f"verified Ed25519 approval receipt {receipt['approval_ref']} ({sig_block['key_id']})"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init-key")
    p_init.add_argument("--root", default=None)
    p_init.add_argument("--private-key", default=None)
    p_init.add_argument("--public-key", default=None)
    p_init.add_argument("--force", action="store_true")

    p_mint = sub.add_parser("mint")
    p_mint.add_argument("--approval-ref", required=True)
    p_mint.add_argument("--approver", required=True, help="human:<name>")
    p_mint.add_argument("--action", required=True, help="Event type or governance action.")
    p_mint.add_argument("--target-id", required=True)
    p_mint.add_argument("--target-sha256", default=None)
    p_mint.add_argument("--private-key", default=None)
    p_mint.add_argument("--out", required=True)

    p_ver = sub.add_parser("verify")
    p_ver.add_argument("--receipt", required=True)
    p_ver.add_argument("--root", default=None)
    p_ver.add_argument("--public-key", default=None)
    p_ver.add_argument("--expected-approver", default=None)
    p_ver.add_argument("--expected-action", default=None)

    args = parser.parse_args()
    root = (
        Path(getattr(args, "root", None)).resolve()
        if getattr(args, "root", None)
        else Path(__file__).resolve().parent.parent
    )

    if args.cmd == "init-key":
        priv = Path(args.private_key).expanduser() if args.private_key else default_private_key_path()
        pub = Path(args.public_key).expanduser() if args.public_key else default_public_key_path(root)
        return init_keypair(priv, pub, root, force=args.force)

    if args.cmd == "mint":
        priv = Path(args.private_key).expanduser() if args.private_key else default_private_key_path()
        try:
            rec = mint_receipt(
                approval_ref=args.approval_ref,
                approver=args.approver,
                action=args.action,
                target_id=args.target_id,
                target_sha256=args.target_sha256,
                priv_path=priv,
                out_path=Path(args.out),
            )
        except (OSError, ValueError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        print(f"OK: minted signed receipt {rec['approval_ref']} -> {args.out}")
        return 0

    pub = Path(args.public_key).expanduser() if args.public_key else default_public_key_path(root)
    ok, _, msg = verify_receipt(
        Path(args.receipt),
        pub,
        expected_approver=args.expected_approver,
        expected_action=args.expected_action,
    )
    if ok:
        print(f"OK: {msg}")
        return 0
    print(f"ERROR: {msg}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
