#!/usr/bin/env python3
"""Append one validated, hash-chained event to harness/history/events.jsonl.

The log is append-only. Before writing, the existing file is validated; a
malformed record, broken hash chain, or missing final newline is a hard error.
The script never repairs or rewrites earlier records. A successful run adds
exactly one valid, SHA-256 hash-chained JSONL line (with a legacy-prefix
commitment when chaining starts after unchained legacy records) and optionally
updates an external tamper-evident Merkle witness checkpoint.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import posixpath
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True

import baseline_common  # noqa: E402
import history_validation  # noqa: E402

CANONICAL_WORKSPACE_ROOT = Path(__file__).resolve().parent.parent


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_num(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _path_within_root(path_str: str, base_root: Path) -> bool:
    """Return True iff path_str is an absolute path equal to or inside base_root."""
    if not isinstance(path_str, str) or not path_str.strip() or "\x00" in path_str:
        return False
    raw = Path(path_str)
    if not raw.is_absolute():
        return False
    try:
        base_res = base_root.resolve()
        logical_norm = Path(posixpath.normpath(raw.as_posix()))
        resolved = raw.resolve()
    except (OSError, ValueError):
        return False
    return (
        (logical_norm == base_res or base_res in logical_norm.parents)
        and (resolved == base_res or base_res in resolved.parents)
    )

EVENT_TYPES = {
    "workspace.created",
    "harness.baseline.created",
    "harness.baseline.verified",
    "harness.proposal.created",
    "harness.proposal.screened",
    "harness.experiment.started",
    "harness.experiment.completed",
    "harness.decision",
    "harness.activated",
    "harness.rollback",
    "task.started",
    "task.qualified",
    "issue.qualified",
    "task.abandoned",
    "task.completed",
    "contribution.created",
    "contribution.archived",
    "repo.recon.completed",
    "spec.approved",
    "implementation.started",
    "test.executed",
    "review.requested",
    "review.completed",
    "browser.handoff.created",
    "browser.feedback.received",
    "pr.prepared",
    "pr.submitted",
    "model.evaluation.started",
    "model.evaluation.completed",
    "recurrence.observed",
    "evidence.recorded",
    "correction.recorded",
    "human.decision",
    "investigation.started",
    "hypothesis.tested",
    "discovery.recorded",
    "capability.created",
    "memory.recorded",
}

OUTCOME_STATUSES = {
    "completed",
    "failed",
    "blocked",
    "rejected",
    "accepted",
    "in_progress",
    "unknown",
}

MODEL_STATUSES = {"verified", "reported", "unknown"}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def artifact_record(root: Path, spec: str) -> dict:
    if "|" in spec:
        raw_path, kind = spec.rsplit("|", 1)
    else:
        raw_path, kind = spec, "artifact"
    raw_path = raw_path.strip()
    if not raw_path or raw_path in {".", ".."}:
        raise ValueError("artifact path must not be empty")
    kind = kind.strip() or "artifact"
    path = Path(raw_path)
    if not path.is_absolute():
        path = root / path

    if path.is_symlink():
        raise ValueError(f"refusing symlinked artifact path: {raw_path}")
    if path.is_file():
        sha = sha256_file(path)
        status = "verified"
    elif path.exists():
        sha = None
        status = "unknown"
    else:
        sha = None
        status = "missing"

    try:
        display = str(path.resolve().relative_to(root))
    except ValueError:
        display = str(path.resolve())
    return {
        "path": display,
        "kind": kind,
        "sha256": sha,
        "status": status,
    }


def extract_session_telemetry(payload: dict) -> dict:
    """Extract verified model, token/cost measurements, and location from OpenCode session JSON."""
    info = payload.get("info")
    if not isinstance(info, dict):
        raise ValueError("session export JSON missing 'info' object")
    model_info = info.get("model") if isinstance(info.get("model"), dict) else {}
    tokens = info.get("tokens") if isinstance(info.get("tokens"), dict) else {}
    cache = tokens.get("cache") if isinstance(tokens.get("cache"), dict) else {}
    time_info = info.get("time") if isinstance(info.get("time"), dict) else {}
    location = info.get("location") if isinstance(info.get("location"), dict) else {}
    messages = payload.get("messages") if isinstance(payload.get("messages"), list) else []

    wall_seconds: float | None = None
    created_ms = time_info.get("created")
    updated_ms = time_info.get("updated")
    if _is_num(created_ms) and _is_num(updated_ms):
        if updated_ms >= created_ms:
            wall_seconds = round((updated_ms - created_ms) / 1000.0, 3)

    input_tok = tokens.get("input") if _is_int(tokens.get("input")) else None
    output_tok = tokens.get("output") if _is_int(tokens.get("output")) else None
    reasoning_tok = tokens.get("reasoning") if _is_int(tokens.get("reasoning")) else None
    cache_read = cache.get("read") if _is_int(cache.get("read")) else None
    cache_write = cache.get("write") if _is_int(cache.get("write")) else None
    total_policy_tokens: int | None = None
    if input_tok is not None and output_tok is not None:
        total_policy_tokens = int(input_tok) + int(output_tok) + int(reasoning_tok or 0)

    assistant_steps = sum(
        1 for msg in messages if isinstance(msg, dict) and msg.get("type") == "assistant"
    )
    compactions = sum(
        1 for msg in messages if isinstance(msg, dict) and msg.get("type") == "compaction"
    )

    measurements = {
        "tokens_input": {
            "value": input_tok,
            "status": "verified" if input_tok is not None else "unknown",
        },
        "tokens_output": {
            "value": output_tok,
            "status": "verified" if output_tok is not None else "unknown",
        },
        "tokens_reasoning": {
            "value": reasoning_tok,
            "status": "verified" if reasoning_tok is not None else "unknown",
        },
        "tokens_cache_read": {
            "value": cache_read,
            "status": "verified" if cache_read is not None else "unknown",
        },
        "tokens_cache_write": {
            "value": cache_write,
            "status": "verified" if cache_write is not None else "unknown",
        },
        "tokens_total_policy": {
            "value": total_policy_tokens,
            "status": "verified" if total_policy_tokens is not None else "unknown",
        },
        "cost_usd": {
            "value": round(float(info["cost"]), 6)
            if _is_num(info.get("cost"))
            else None,
            "status": "verified"
            if _is_num(info.get("cost"))
            else "unknown",
        },
        "wall_clock_seconds": {
            "value": wall_seconds,
            "status": "verified" if wall_seconds is not None else "unknown",
        },
        "assistant_steps": {
            "value": assistant_steps,
            "status": "verified",
        },
        "compactions": {
            "value": compactions,
            "status": "verified",
        },
    }

    provider_id = model_info.get("providerID") or model_info.get("provider")
    model_id = model_info.get("id")
    variant = model_info.get("variant")
    model = None
    if isinstance(provider_id, str) and provider_id.strip() and isinstance(model_id, str) and model_id.strip():
        model = {
            "provider": provider_id.strip(),
            "id": model_id.strip(),
            "variant": variant if isinstance(variant, str) else None,
            "status": "verified",
        }

    raw_dir = location.get("directory")
    norm_dir = raw_dir.strip() if isinstance(raw_dir, str) and raw_dir.strip() else None
    return {
        "session_id": info.get("id") if isinstance(info.get("id"), str) else None,
        "session_location": norm_dir,
        "model": model,
        "measurements": measurements,
    }


def load_session_telemetry(
    session_id: str | None, session_export: str | None, root: Path
) -> dict | None:
    if session_export:
        path = Path(session_export)
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"invalid --session-export file: {session_export}")
        payload = json.loads(path.read_text(encoding="utf-8"))
        return extract_session_telemetry(payload)
    if session_id:
        proc = subprocess.run(
            ["opencode", "session", "export", session_id],
            cwd=str(root),
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise ValueError(f"opencode session export {session_id!r} failed: {detail}")
        payload = json.loads(proc.stdout)
        return extract_session_telemetry(payload)
    return None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--type", required=True, choices=sorted(EVENT_TYPES))
    parser.add_argument("--task-id", default=None)
    parser.add_argument("--run-id", default=None)
    parser.add_argument(
        "--actor",
        required=True,
        help="human:<name>, agent:<id>, browser:<name>, or system:<id>",
    )
    parser.add_argument("--model-provider", default=None)
    parser.add_argument("--model-id", default=None)
    parser.add_argument("--model-variant", default=None)
    parser.add_argument("--model-status", default="unknown", choices=sorted(MODEL_STATUSES))
    parser.add_argument("--harness-version", required=True)
    parser.add_argument(
        "--allow-historical-version",
        action="store_true",
        help="Explicitly allow recording an event whose --harness-version differs from the latest active baseline snapshot.",
    )
    parser.add_argument("--outcome", required=True, choices=sorted(OUTCOME_STATUSES))
    parser.add_argument("--summary", required=True)
    parser.add_argument("--artifact", action="append", default=[], help="path|kind (repeatable)")
    parser.add_argument("--evidence", action="append", default=[], help="evidence reference (repeatable)")
    parser.add_argument("--measurements-json", default=None, help="JSON object with measurements")
    parser.add_argument("--notes", default="")
    parser.add_argument("--correction-of", default=None)
    parser.add_argument(
        "--session-id",
        default=None,
        help="OpenCode session ID to verify model identity and token/cost telemetry.",
    )
    parser.add_argument(
        "--session-export",
        default=None,
        help="Path to an exported OpenCode session JSON file for offline provenance verification.",
    )
    parser.add_argument(
        "--approval-ref",
        default=None,
        help="Explicit human approval reference (required for human:* governance decisions).",
    )
    parser.add_argument(
        "--approval-receipt",
        default=None,
        help="Path to an Ed25519-signed approval receipt JSON from scripts/sign-approval.py.",
    )
    parser.add_argument(
        "--approval-public-key",
        default=None,
        help="Optional Ed25519 public key path to verify --approval-receipt (defaults to harness/integrity/human-approval.pub).",
    )
    parser.add_argument(
        "--witness",
        default=None,
        help="Optional external witness JSONL path to checkpoint immediately after append.",
    )
    parser.add_argument(
        "--root",
        default=None,
        help="Workspace root; defaults to the script parent's parent",
    )
    return parser


def build_event(
    args,
    root: Path,
    schema: dict,
    existing: history_validation.ValidationResult,
    raw_existing_text: str,
    line_no: int,
    session_telemetry: dict | None = None,
) -> dict:
    approval_ref = (
        args.approval_ref.strip()
        if isinstance(args.approval_ref, str) and args.approval_ref.strip()
        else None
    )
    approval_sig_verified = False
    approval_key_id: str | None = None
    receipt_path_arg = getattr(args, "approval_receipt", None)
    if receipt_path_arg:
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "sign_approval_mod",
            Path(__file__).resolve().parent / "sign-approval.py",
        )
        assert spec and spec.loader
        sa_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sa_mod)
        pub_arg = getattr(args, "approval_public_key", None)
        pub_path = Path(pub_arg).expanduser() if pub_arg else sa_mod.default_public_key_path(root)
        ok, rec, msg = sa_mod.verify_receipt(
            Path(receipt_path_arg),
            pub_path,
            expected_approver=args.actor if str(args.actor).startswith("human:") else None,
            expected_action=args.type,
        )
        if not ok or rec is None:
            raise ValueError(f"invalid --approval-receipt: {msg}")
        approval_ref = rec["approval_ref"]
        approval_sig_verified = True
        approval_key_id = (rec.get("signature") or {}).get("key_id")

    if (
        isinstance(args.actor, str)
        and args.actor.startswith("human:")
        and args.type in history_validation.HUMAN_DECISION_EVENT_TYPES
        and not approval_ref
    ):
        raise ValueError(
            f"actor {args.actor!r} on governance event {args.type!r} requires "
            "a non-empty --approval-ref or verified --approval-receipt"
        )

    measurements: dict = {}
    if session_telemetry and isinstance(session_telemetry.get("measurements"), dict):
        measurements.update(session_telemetry["measurements"])
    if args.measurements_json:
        try:
            cli_measurements = json.loads(args.measurements_json)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid --measurements-json: {exc}") from exc
        if not isinstance(cli_measurements, dict):
            raise ValueError("--measurements-json must be an object")
        measurements.update(cli_measurements)

    now = datetime.now(timezone.utc).replace(microsecond=0)
    if existing.last_timestamp is not None and now < existing.last_timestamp:
        raise ValueError(
            "current time precedes the last recorded event; refusing to append "
            "out of order. Check the system clock or record a correction instead."
        )
    timestamp = now.isoformat().replace("+00:00", "Z")
    event_id = f"evt-{now.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"

    model_verification_source = "none"
    if session_telemetry and session_telemetry.get("model"):
        verified_model = session_telemetry["model"]
        if (
            args.model_provider is not None
            and args.model_provider != verified_model["provider"]
        ) or (
            args.model_id is not None and args.model_id != verified_model["id"]
        ):
            raise ValueError(
                "CLI model flags disagree with verified OpenCode session export: "
                f"cli={args.model_provider}/{args.model_id}, "
                f"session={verified_model['provider']}/{verified_model['id']}"
            )
        model = dict(verified_model)
        model_verification_source = "opencode_session_export"
    elif (
        args.model_provider is not None
        or args.model_id is not None
        or args.model_variant is not None
        or args.model_status != "unknown"
    ):
        model = {
            "provider": args.model_provider,
            "id": args.model_id,
            "variant": args.model_variant,
            "status": args.model_status,
        }
        model_verification_source = "self_declared"
    else:
        model = None

    # Validate --harness-version strict SemVer 2.0.0 format and match against active baseline snapshot (when present).
    hv = args.harness_version if isinstance(args.harness_version, str) else ""
    if not history_validation.SEMVER_RE.fullmatch(hv):
        raise ValueError(
            f"invalid --harness-version {args.harness_version!r}: must be a valid semver string (MAJOR.MINOR.PATCH)"
        )
    latest_snap = baseline_common.latest_snapshot(root)
    active_baseline_version = latest_snap["version"] if latest_snap else None
    allow_hist_ver = bool(getattr(args, "allow_historical_version", False))
    harness_version_override = False
    if latest_snap is not None and hv != active_baseline_version:
        allowed_special = False
        if (
            args.type == "harness.baseline.created"
            and active_baseline_version is not None
            and history_validation.parse_semver(active_baseline_version) is not None
            and history_validation.compare_semver(hv, active_baseline_version) > 0
        ):
            # Creating a strictly newer baseline snapshot before its directory is discovered.
            allowed_special = True
        elif args.type == "correction.recorded" and args.correction_of:
            target_ev = next(
                (
                    ev
                    for ev in existing.events
                    if isinstance(ev, dict) and ev.get("event_id") == args.correction_of
                ),
                None,
            )
            if target_ev is not None and target_ev.get("harness_version") == hv:
                allowed_special = True
        if not allowed_special:
            if allow_hist_ver:
                harness_version_override = True
            else:
                raise ValueError(
                    f"--harness-version {hv!r} disagrees with active baseline snapshot "
                    f"{active_baseline_version!r} (pass --allow-historical-version for intentional backfill)"
                )

    run_id = args.run_id
    if not run_id and session_telemetry and session_telemetry.get("session_id"):
        run_id = session_telemetry["session_id"]

    root_res = root.resolve()
    canonical_res = CANONICAL_WORKSPACE_ROOT.resolve()
    root_matches_canonical = root_res == canonical_res
    raw_session_loc = (session_telemetry or {}).get("session_location")
    session_location = (
        raw_session_loc.strip()
        if isinstance(raw_session_loc, str) and raw_session_loc.strip()
        else None
    )
    if session_telemetry is not None:
        if session_location is not None:
            session_location_match: bool | None = _path_within_root(session_location, root_res)
            canonical_root_match = root_matches_canonical and _path_within_root(
                session_location, canonical_res
            )
        else:
            # Session telemetry was attached but lacked a usable location.directory: fail closed.
            session_location_match = False
            canonical_root_match = False
    else:
        session_location_match = None
        canonical_root_match = root_matches_canonical

    provenance = {
        "workspace_root": str(root),
        "canonical_root_match": canonical_root_match,
        "session_id": (session_telemetry or {}).get("session_id") or args.session_id,
        "session_location": session_location,
        "session_location_match": session_location_match,
        "active_baseline_version": active_baseline_version,
        "harness_version_override": harness_version_override,
        "model_verification_source": model_verification_source,
        "human_approval_ref": approval_ref,
        "approval_signature_verified": approval_sig_verified,
        "approval_key_id": approval_key_id,
    }

    prev_line_sha = (
        existing.line_digests[-1]
        if existing.line_digests
        else history_validation.GENESIS_PREV_SHA256
    )
    integrity: dict = {
        "chain_version": history_validation.CHAIN_VERSION,
        "seq": line_no,
        "prev_line_sha256": prev_line_sha,
    }
    if existing.chained_count == 0 and existing.legacy_count > 0:
        integrity["legacy_prefix_lines"] = existing.legacy_count
        integrity["legacy_prefix_sha256"] = history_validation.sha256_bytes(
            raw_existing_text.encode("utf-8")
        )

    event = {
        "schema_version": "1.0.0",
        "event_id": event_id,
        "timestamp": timestamp,
        "task_id": args.task_id,
        "run_id": run_id,
        "event_type": args.type,
        "actor": args.actor,
        "model": model,
        "harness_version": hv,
        "artifacts": [artifact_record(root, item) for item in args.artifact],
        "outcome": {"status": args.outcome, "summary": args.summary},
        "evidence": args.evidence,
        "measurements": measurements,
        "notes": args.notes,
        "provenance": provenance,
        "integrity": integrity,
    }
    if args.correction_of:
        event["correction_of"] = args.correction_of

    event["integrity"]["entry_sha256"] = history_validation.compute_entry_sha256(event)

    seen_ids = {
        ev["event_id"]
        for ev in existing.events
        if isinstance(ev, dict) and isinstance(ev.get("event_id"), str)
    }
    errors, _ = history_validation.validate_event(
        event, line_no, schema, seen_ids, existing.last_timestamp
    )
    if errors:
        raise ValueError("generated event is invalid: " + "; ".join(errors))
    return event


def recovery_message() -> str:
    return (
        "Recovery: do not edit events.jsonl in place. Preserve the current file, "
        "report the malformed line to the human, and use the documented "
        "correction procedure after an approved repair."
    )


def append_event(args, root: Path, history: Path, schema: dict) -> int:
    if not root.is_dir():
        print(f"error: workspace root is not a directory: {root}", file=sys.stderr)
        return 2
    if root == Path(root.anchor):
        print(
            "error: refusing to use the filesystem root as the workspace root",
            file=sys.stderr,
        )
        return 2
    history.parent.mkdir(parents=True, exist_ok=True)
    if history.is_symlink() or any(p.is_symlink() for p in history.parents):
        print(f"error: refusing to append through symlink: {history}", file=sys.stderr)
        return 2

    session_telemetry = None
    if args is not None and (getattr(args, "session_id", None) or getattr(args, "session_export", None)):
        try:
            session_telemetry = load_session_telemetry(
                args.session_id, args.session_export, root
            )
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    flags = os.O_RDWR | os.O_CREAT
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(history, flags, 0o644)
    except OSError as exc:
        print(f"error: cannot open history: {exc}", file=sys.stderr)
        return 2

    with os.fdopen(descriptor, "r+", encoding="utf-8", newline="") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            handle.seek(0)
            text = handle.read()
            if text.startswith("\ufeff"):
                print(
                    "error: history starts with a UTF-8 BOM; refusing to append. "
                    + recovery_message(),
                    file=sys.stderr,
                )
                return 1
            result = history_validation.validate_history_text(text, schema)
            if not result.final_newline:
                print(
                    "error: history does not end with a newline; refusing to append "
                    "to an incomplete final record. " + recovery_message(),
                    file=sys.stderr,
                )
                return 1
            if result.errors:
                for error in result.errors:
                    print(f"ERROR: {error}", file=sys.stderr)
                print(
                    f"error: existing history is malformed ({len(result.errors)} "
                    "problem(s)); refusing to append. " + recovery_message(),
                    file=sys.stderr,
                )
                return 1

            try:
                event = build_event(
                    args,
                    root,
                    schema,
                    result,
                    text,
                    len(result.events) + 1,
                    session_telemetry=session_telemetry,
                )
            except ValueError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2

            line = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
            original_size = len(text.encode("utf-8"))
            handle.seek(0, os.SEEK_END)
            handle.write(line + "\n")
            handle.flush()
            os.fsync(handle.fileno())

            handle.seek(0)
            new_text = handle.read()
            post = history_validation.validate_history_text(new_text, schema)
            expected_count = len(result.events) + 1
            if not post.ok or len(post.events) != expected_count:
                handle.seek(0)
                handle.truncate(original_size)
                handle.flush()
                os.fsync(handle.fileno())
                for error in post.errors:
                    print(f"ERROR: {error}", file=sys.stderr)
                print(
                    "error: post-append validation failed; the single new record was "
                    "removed and earlier records were left unchanged. "
                    + recovery_message(),
                    file=sys.stderr,
                )
                return 1

            witness_path = getattr(args, "witness", None)
            if witness_path:
                witness_script = Path(__file__).resolve().parent / "witness-history.py"
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(witness_script),
                        "checkpoint",
                        "--root",
                        str(root),
                        "--witness",
                        str(witness_path),
                    ],
                    text=True,
                    capture_output=True,
                    timeout=30,
                    check=False,
                )
                if proc.returncode != 0:
                    print(
                        f"WARNING: event appended but witness checkpoint failed: "
                        f"{(proc.stderr or proc.stdout).strip()}",
                        file=sys.stderr,
                    )

            print(event["event_id"])
            print(history.relative_to(root))
            return 0
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def main() -> int:
    args = build_parser().parse_args()
    root = (
        Path(args.root).resolve()
        if args.root
        else Path(__file__).resolve().parent.parent
    )
    history = root / "harness" / "history" / "events.jsonl"
    schema_path = root / "harness" / "history" / "event.schema.json"

    if args.type == "correction.recorded" and not args.correction_of:
        print(
            "error: --correction-of is required for correction.recorded",
            file=sys.stderr,
        )
        return 2

    if not schema_path.is_file():
        print(f"error: missing event schema {schema_path}", file=sys.stderr)
        return 2
    try:
        schema = history_validation.load_schema(schema_path)
    except (OSError, ValueError) as exc:
        print(f"error: invalid event schema: {exc}", file=sys.stderr)
        return 2

    return append_event(args, root, history, schema)


if __name__ == "__main__":
    raise SystemExit(main())
