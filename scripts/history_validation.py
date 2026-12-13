#!/usr/bin/env python3
"""Schema-driven and hash-chain validation for harness/history/events.jsonl.

The event log is append-only. This module only reads and reports; it never
repairs or rewrites history. It is shared by validate-history.py,
append-event.py, witness-history.py, index-history.py, and regression tests.

Integrity model (v0.2.0):
- Legacy unchained events at the start of an existing log remain valid when
  preserved byte-for-byte.
- Once an event includes an ``integrity`` object, every subsequent event must
  also be hash-chained:
  - ``seq`` must equal the 1-based line number.
  - ``prev_line_sha256`` must equal SHA-256 of the exact UTF-8 bytes of the
    preceding line (without trailing ``\\n``), or 64 zeros for line 1.
  - On the first chained event after legacy unchained lines (``seq > 1``),
    ``legacy_prefix_lines`` and ``legacy_prefix_sha256`` must commit to the
    exact UTF-8 bytes of all preceding legacy lines (each terminated by ``\\n``).
  - ``entry_sha256`` must equal SHA-256 of the canonical JSON serialization of
    the event object with ``integrity.entry_sha256`` omitted.
- RFC-6962-style domain-separated Merkle roots bind the full sequence of line
  digests for external witness checkpoints.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

EVENT_ID_RE = re.compile(r"^evt-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}$")
SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
TIMESTAMP_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
ACTOR_RE = re.compile(r"^(human|agent|browser|system):\S+$")
SEMVER_RE = re.compile(
    r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\Z"
)


def parse_semver(value: str) -> tuple[tuple[int, int, int], tuple[str, ...] | None] | None:
    """Parse strict SemVer 2.0.0 string into ((major, minor, patch), prerelease_parts | None)."""
    if not isinstance(value, str):
        return None
    match = SEMVER_RE.fullmatch(value)
    if not match:
        return None
    core = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    pre = tuple(match.group(4).split(".")) if match.group(4) is not None else None
    return core, pre


def compare_semver(a: str, b: str) -> int:
    """Compare two strict SemVer 2.0.0 strings per SemVer 2.0.0 §11 precedence.

    Returns -1 if a < b, 0 if a == b (ignoring +build metadata), +1 if a > b.
    Raises ValueError if either input is not strict SemVer 2.0.0.
    """
    pa = parse_semver(a)
    pb = parse_semver(b)
    if pa is None or pb is None:
        raise ValueError(f"invalid semver comparison: {a!r} vs {b!r}")
    core_a, pre_a = pa
    core_b, pre_b = pb
    if core_a != core_b:
        return -1 if core_a < core_b else 1
    if pre_a is None and pre_b is None:
        return 0
    if pre_a is None:
        return 1  # release > prerelease
    if pre_b is None:
        return -1  # prerelease < release
    for id_a, id_b in zip(pre_a, pre_b):
        if id_a == id_b:
            continue
        num_a = id_a.isdigit()
        num_b = id_b.isdigit()
        if num_a and num_b:
            return -1 if int(id_a) < int(id_b) else 1
        if num_a != num_b:
            return -1 if num_a else 1  # numeric < non-numeric
        return -1 if id_a < id_b else 1
    if len(pre_a) != len(pre_b):
        return -1 if len(pre_a) < len(pre_b) else 1
    return 0
ARTIFACT_STATUSES = {"verified", "missing", "unknown"}
GENESIS_PREV_SHA256 = "0" * 64
CHAIN_VERSION = "1.0.0"
PROVENANCE_MODEL_SOURCES = {"opencode_session_export", "self_declared", "none"}
HUMAN_DECISION_EVENT_TYPES = {
    "human.decision",
    "harness.decision",
    "harness.activated",
    "harness.rollback",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json_bytes(obj: object) -> bytes:
    """Return canonical UTF-8 JSON bytes with sorted keys and no whitespace."""
    return json.dumps(
        obj, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")


def compute_entry_sha256(event: dict) -> str:
    """Compute canonical SHA-256 of an event excluding integrity.entry_sha256."""
    copy = dict(event)
    integrity = copy.get("integrity")
    if isinstance(integrity, dict):
        int_copy = dict(integrity)
        int_copy.pop("entry_sha256", None)
        copy["integrity"] = int_copy
    return sha256_bytes(canonical_json_bytes(copy))


def _merkle_hash_bytes(leaves: list[bytes]) -> bytes:
    """RFC-6962 Merkle Tree Hash over raw 32-byte leaf digests."""
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return hashlib.sha256(b"\x00" + leaves[0]).digest()
    k = 1 << ((n - 1).bit_length() - 1)
    left = _merkle_hash_bytes(leaves[:k])
    right = _merkle_hash_bytes(leaves[k:])
    return hashlib.sha256(b"\x01" + left + right).digest()


def merkle_root(hex_digests: list[str]) -> str:
    """Compute RFC-6962 domain-separated SHA-256 Merkle root of hex digests."""
    raw_leaves = [bytes.fromhex(digest) for digest in hex_digests]
    return _merkle_hash_bytes(raw_leaves).hex()


@dataclass
class ValidationResult:
    errors: list[str] = field(default_factory=list)
    events: list[dict] = field(default_factory=list)
    last_timestamp: datetime | None = None
    final_newline: bool = True
    line_digests: list[str] = field(default_factory=list)
    chained_count: int = 0
    legacy_count: int = 0
    chain_head_sha256: str | None = None
    merkle_root_sha256: str | None = None
    file_sha256: str | None = None

    @property
    def ok(self) -> bool:
        return not self.errors


def load_schema(schema_path: Path) -> dict:
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    if not isinstance(schema, dict):
        raise ValueError("event schema must be a JSON object")
    for key in ("properties", "required"):
        if key not in schema:
            raise ValueError(f"event schema missing {key!r}")
    props = schema["properties"]
    for key in ("event_type", "outcome", "model"):
        if key not in props:
            raise ValueError(f"event schema missing properties.{key!r}")
    return schema


def parse_timestamp(value: object) -> datetime | None:
    if not isinstance(value, str) or not TIMESTAMP_RE.match(value):
        return None
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None
    return parsed.replace(tzinfo=timezone.utc)


def _is_string_or_null(value: object) -> bool:
    return value is None or isinstance(value, str)


def _check_evidence(event: dict, line: int, errors: list[str]) -> None:
    evidence = event.get("evidence")
    if not isinstance(evidence, list):
        errors.append(f"line {line}: evidence must be an array")
        return
    for index, item in enumerate(evidence):
        if isinstance(item, str):
            if not item.strip():
                errors.append(f"line {line}: evidence item {index} is empty")
        elif isinstance(item, dict):
            for key in ("kind", "ref", "note"):
                if key in item and not isinstance(item[key], str):
                    errors.append(
                        f"line {line}: evidence item {index} field {key!r} "
                        "must be a string"
                    )
        else:
            errors.append(
                f"line {line}: evidence item {index} must be a string or object"
            )


def _check_measurements(event: dict, line: int, errors: list[str]) -> None:
    if "measurements" not in event:
        return
    measurements = event["measurements"]
    if not isinstance(measurements, dict):
        errors.append(f"line {line}: measurements must be an object")
        return
    for name, value in measurements.items():
        if not isinstance(name, str):
            errors.append(f"line {line}: measurement names must be strings")
            continue
        if isinstance(value, dict):
            if "status" in value and not isinstance(value["status"], str):
                errors.append(
                    f"line {line}: measurement {name!r}.status must be a string"
                )


def _check_provenance(event: dict, line: int, errors: list[str]) -> None:
    if "provenance" not in event:
        return
    prov = event["provenance"]
    if not isinstance(prov, dict):
        errors.append(f"line {line}: provenance must be an object")
        return
    for key in (
        "workspace_root",
        "session_id",
        "session_location",
        "human_approval_ref",
        "approval_key_id",
        "active_baseline_version",
    ):
        if key in prov and not _is_string_or_null(prov[key]):
            errors.append(f"line {line}: provenance.{key} must be string or null")
    if "canonical_root_match" in prov and not isinstance(
        prov["canonical_root_match"], bool
    ):
        errors.append(f"line {line}: provenance.canonical_root_match must be boolean")
    if "session_location_match" in prov and not (
        prov["session_location_match"] is None or isinstance(prov["session_location_match"], bool)
    ):
        errors.append(f"line {line}: provenance.session_location_match must be boolean or null")
    if "harness_version_override" in prov and not isinstance(
        prov["harness_version_override"], bool
    ):
        errors.append(f"line {line}: provenance.harness_version_override must be boolean")
    if "approval_signature_verified" in prov and not isinstance(
        prov["approval_signature_verified"], bool
    ):
        errors.append(f"line {line}: provenance.approval_signature_verified must be boolean")
    if prov.get("approval_signature_verified") is True:
        if not (isinstance(prov.get("human_approval_ref"), str) and prov["human_approval_ref"].strip()):
            errors.append(
                f"line {line}: provenance.approval_signature_verified=true requires non-empty human_approval_ref"
            )
        if not (isinstance(prov.get("approval_key_id"), str) and prov["approval_key_id"].startswith("ed25519:")):
            errors.append(
                f"line {line}: provenance.approval_signature_verified=true requires ed25519: approval_key_id"
            )
    if "model_verification_source" in prov and (
        prov["model_verification_source"] not in PROVENANCE_MODEL_SOURCES
    ):
        errors.append(
            f"line {line}: invalid provenance.model_verification_source "
            f"{prov['model_verification_source']!r}"
        )


def _check_integrity_block(
    event: dict,
    line: int,
    *,
    chain_started: bool,
    prev_line_sha: str | None,
    legacy_prefix_bytes: bytes,
    legacy_line_count: int,
    errors: list[str],
) -> bool:
    """Validate optional/required hash-chain integrity block.

    Returns whether chaining is now active after this line.
    """
    has_integrity = "integrity" in event
    if not has_integrity:
        if chain_started:
            errors.append(
                f"line {line}: missing integrity hash-chain record after chaining started"
            )
        return chain_started

    integrity = event["integrity"]
    if not isinstance(integrity, dict):
        errors.append(f"line {line}: integrity must be an object")
        return True

    allowed_keys = {
        "chain_version",
        "seq",
        "prev_line_sha256",
        "entry_sha256",
        "legacy_prefix_lines",
        "legacy_prefix_sha256",
    }
    extra = set(integrity) - allowed_keys
    if extra:
        errors.append(
            f"line {line}: unexpected integrity field(s): {', '.join(sorted(extra))}"
        )

    if integrity.get("chain_version") != CHAIN_VERSION:
        errors.append(f"line {line}: integrity.chain_version must be {CHAIN_VERSION}")

    seq = integrity.get("seq")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq != line:
        errors.append(
            f"line {line}: integrity.seq ({seq!r}) must match line number {line}"
        )

    expected_prev = GENESIS_PREV_SHA256 if line == 1 else prev_line_sha
    actual_prev = integrity.get("prev_line_sha256")
    if not isinstance(actual_prev, str) or not SHA256_RE.match(actual_prev):
        errors.append(f"line {line}: integrity.prev_line_sha256 must be a valid sha256")
    elif expected_prev is not None and actual_prev != expected_prev:
        errors.append(
            f"line {line}: integrity.prev_line_sha256 mismatch "
            f"(got {actual_prev[:12]}..., expected {expected_prev[:12]}...)"
        )

    entry_sha = integrity.get("entry_sha256")
    if not isinstance(entry_sha, str) or not SHA256_RE.match(entry_sha):
        errors.append(f"line {line}: integrity.entry_sha256 must be a valid sha256")
    else:
        expected_entry = compute_entry_sha256(event)
        if entry_sha != expected_entry:
            errors.append(
                f"line {line}: integrity.entry_sha256 mismatch (event payload tampered)"
            )

    if not chain_started and legacy_line_count > 0:
        lp_lines = integrity.get("legacy_prefix_lines")
        lp_sha = integrity.get("legacy_prefix_sha256")
        if (
            not isinstance(lp_lines, int)
            or isinstance(lp_lines, bool)
            or lp_lines != legacy_line_count
        ):
            errors.append(
                f"line {line}: first chained event must set "
                f"integrity.legacy_prefix_lines={legacy_line_count}"
            )
        expected_prefix_sha = sha256_bytes(legacy_prefix_bytes)
        if not isinstance(lp_sha, str) or not SHA256_RE.match(lp_sha):
            errors.append(
                f"line {line}: first chained event must set a valid "
                "integrity.legacy_prefix_sha256"
            )
        elif lp_sha != expected_prefix_sha:
            errors.append(
                f"line {line}: integrity.legacy_prefix_sha256 mismatch "
                "(legacy history lines tampered)"
            )
    else:
        if "legacy_prefix_lines" in integrity or "legacy_prefix_sha256" in integrity:
            errors.append(
                f"line {line}: legacy_prefix_* fields are only valid on the first "
                "chained event following legacy unchained lines"
            )

    return True


def validate_event(
    event: object,
    line: int,
    schema: dict,
    seen_ids: set[str],
    last_timestamp: datetime | None,
) -> tuple[list[str], datetime | None]:
    errors: list[str] = []
    if not isinstance(event, dict):
        return [f"line {line}: event is not an object"], last_timestamp

    props = schema["properties"]
    for key in schema.get("required", []):
        if key not in event:
            errors.append(f"line {line}: missing required field {key!r}")

    if event.get("schema_version") != "1.0.0":
        errors.append(f"line {line}: schema_version must be 1.0.0")

    event_id = event.get("event_id")
    valid_new_event_id = False
    if not isinstance(event_id, str) or not EVENT_ID_RE.match(event_id):
        errors.append(
            f"line {line}: event_id must match evt-YYYYMMDDTHHMMSSZ-<8 hex>"
        )
    elif event_id in seen_ids:
        errors.append(f"line {line}: duplicate event_id {event_id}")
    else:
        valid_new_event_id = True

    timestamp_value = event.get("timestamp")
    timestamp = parse_timestamp(timestamp_value)
    if timestamp is None:
        errors.append(
            f"line {line}: timestamp must be UTC ISO 8601 ending in Z "
            "(YYYY-MM-DDTHH:MM:SSZ)"
        )
    elif last_timestamp is not None and timestamp < last_timestamp:
        errors.append(
            f"line {line}: timestamp {timestamp_value} precedes the previous "
            "event; the authoritative log must be append-only in time order"
        )

    for key in ("task_id", "run_id"):
        value = event.get(key)
        if value is not None:
            if (
                not isinstance(value, str)
                or not value.strip()
                or "/" in value
                or "\\" in value
                or "\x00" in value
                or ".." in value
                or value.strip() in {".", ".."}
            ):
                errors.append(
                    f"line {line}: {key} must be a safe single-component identifier or null"
                )

    event_types = set(props["event_type"]["enum"])
    if event.get("event_type") not in event_types:
        errors.append(f"line {line}: unknown event_type {event.get('event_type')!r}")

    actor = event.get("actor")
    if not isinstance(actor, str) or not ACTOR_RE.match(actor):
        errors.append(
            f"line {line}: actor must be human:<name>, agent:<id>, "
            "browser:<assistant>, or system:<id>"
        )

    harness_version = event.get("harness_version")
    if not isinstance(harness_version, str) or not harness_version.strip():
        errors.append(f"line {line}: harness_version must be a non-empty string")
    elif not SEMVER_RE.fullmatch(harness_version):
        errors.append(
            f"line {line}: harness_version {harness_version!r} must be a valid semver string (MAJOR.MINOR.PATCH)"
        )

    model = event.get("model")
    if model is not None:
        if not isinstance(model, dict):
            errors.append(f"line {line}: model must be an object or null")
        else:
            for key in ("provider", "id", "variant", "status"):
                if key not in model:
                    errors.append(f"line {line}: model missing {key!r}")
            for key in ("provider", "id", "variant"):
                if key in model and not _is_string_or_null(model[key]):
                    errors.append(f"line {line}: model.{key} must be string or null")
            model_statuses = set(
                props["model"]["oneOf"][1]["properties"]["status"]["enum"]
            )
            status = model.get("status")
            if status not in model_statuses:
                errors.append(f"line {line}: invalid model status {status!r}")
            if status == "verified":
                provider_val = model.get("provider")
                id_val = model.get("id")
                if not isinstance(provider_val, str) or not provider_val.strip():
                    errors.append(
                        f"line {line}: verified model requires a provider string"
                    )
                if not isinstance(id_val, str) or not id_val.strip():
                    errors.append(f"line {line}: verified model requires an id string")

    artifacts = event.get("artifacts")
    if not isinstance(artifacts, list):
        errors.append(f"line {line}: artifacts must be an array")
    else:
        for index, artifact in enumerate(artifacts):
            if not isinstance(artifact, dict):
                errors.append(f"line {line}: artifact {index} is not an object")
                continue
            for key in ("path", "kind", "sha256", "status"):
                if key not in artifact:
                    errors.append(f"line {line}: artifact {index} missing {key!r}")
            path = artifact.get("path")
            if not isinstance(path, str) or not path.strip():
                errors.append(f"line {line}: artifact {index} path is empty")
            kind = artifact.get("kind")
            if not isinstance(kind, str) or not kind.strip():
                errors.append(f"line {line}: artifact {index} kind is empty")
            sha = artifact.get("sha256")
            if sha is not None and (not isinstance(sha, str) or not SHA256_RE.match(sha)):
                errors.append(f"line {line}: artifact {index} has invalid sha256")
            status = artifact.get("status")
            if status not in ARTIFACT_STATUSES:
                errors.append(f"line {line}: artifact {index} has invalid status")
            if status == "verified" and sha is None:
                errors.append(
                    f"line {line}: artifact {index} status verified requires sha256"
                )
            if status == "missing" and sha is not None:
                errors.append(
                    f"line {line}: artifact {index} status missing must have null sha256"
                )
            if "note" in artifact and not isinstance(artifact["note"], str):
                errors.append(f"line {line}: artifact {index} note must be a string")

    outcome = event.get("outcome")
    if not isinstance(outcome, dict):
        errors.append(f"line {line}: outcome must be an object")
    else:
        outcome_statuses = set(props["outcome"]["properties"]["status"]["enum"])
        if outcome.get("status") not in outcome_statuses:
            errors.append(
                f"line {line}: invalid outcome status {outcome.get('status')!r}"
            )
        if not isinstance(outcome.get("summary"), str) or not outcome["summary"].strip():
            errors.append(
                f"line {line}: outcome.summary must be a non-empty string"
            )

    _check_evidence(event, line, errors)
    _check_measurements(event, line, errors)
    _check_provenance(event, line, errors)

    if "notes" in event and not isinstance(event["notes"], str):
        errors.append(f"line {line}: notes must be a string")

    event_type = event.get("event_type")
    correction_of = event.get("correction_of")
    if event_type == "correction.recorded":
        if not isinstance(correction_of, str) or not correction_of.strip():
            errors.append(
                f"line {line}: correction.recorded requires a non-empty correction_of"
            )
        elif isinstance(event_id, str) and correction_of == event_id:
            errors.append(
                f"line {line}: correction_of {correction_of!r} is self-referential "
                "and does not reference an earlier event in this history"
            )
        elif correction_of not in seen_ids:
            errors.append(
                f"line {line}: correction_of {correction_of!r} does not reference "
                "an earlier event in this history"
            )
    elif correction_of is not None:
        if not isinstance(correction_of, str) or not correction_of.strip():
            errors.append(f"line {line}: correction_of must be a non-empty string")
        elif isinstance(event_id, str) and correction_of == event_id:
            errors.append(
                f"line {line}: correction_of {correction_of!r} is self-referential "
                "and does not reference an earlier event in this history"
            )
        elif correction_of not in seen_ids:
            errors.append(
                f"line {line}: correction_of {correction_of!r} does not reference "
                "an earlier event in this history"
            )

    if valid_new_event_id and isinstance(event_id, str):
        seen_ids.add(event_id)

    return errors, timestamp


def validate_history_text(
    text: str,
    schema: dict,
    *,
    require_final_newline: bool = True,
) -> ValidationResult:
    result = ValidationResult()
    raw_all_bytes = text.encode("utf-8")
    result.file_sha256 = sha256_bytes(raw_all_bytes)
    result.final_newline = text == "" or text.endswith("\n")
    if require_final_newline and text and not result.final_newline:
        result.errors.append(
            "history does not end with a newline; refusing to treat an "
            "incomplete final record as valid"
        )
    if text.startswith("\ufeff"):
        result.errors.append("history must not start with a UTF-8 BOM")

    seen_ids: set[str] = set()
    last_timestamp: datetime | None = None
    chain_started = False
    prev_line_sha: str | None = None
    legacy_prefix_buf = bytearray()
    legacy_line_count = 0

    for line_no, raw in enumerate(text.splitlines(), 1):
        line_bytes = raw.encode("utf-8")
        line_sha = sha256_bytes(line_bytes)
        result.line_digests.append(line_sha)

        if not raw.strip():
            result.errors.append(f"line {line_no}: blank line")
            prev_line_sha = line_sha
            continue
        try:
            event = json.loads(raw)
        except json.JSONDecodeError as exc:
            result.errors.append(f"line {line_no}: invalid JSON: {exc}")
            prev_line_sha = line_sha
            continue

        errors, timestamp = validate_event(
            event, line_no, schema, seen_ids, last_timestamp
        )
        result.errors.extend(errors)

        if isinstance(event, dict):
            now_chained = _check_integrity_block(
                event,
                line_no,
                chain_started=chain_started,
                prev_line_sha=prev_line_sha,
                legacy_prefix_bytes=bytes(legacy_prefix_buf),
                legacy_line_count=legacy_line_count,
                errors=result.errors,
            )
            if now_chained:
                result.chained_count += 1
            else:
                result.legacy_count += 1
                legacy_prefix_buf.extend(line_bytes + b"\n")
                legacy_line_count += 1
            chain_started = now_chained

        result.events.append(event)
        if timestamp is not None:
            last_timestamp = timestamp
        prev_line_sha = line_sha

    result.last_timestamp = last_timestamp
    result.chain_head_sha256 = result.line_digests[-1] if result.line_digests else None
    result.merkle_root_sha256 = merkle_root(result.line_digests)
    return result


def validate_history_file(path: Path, schema: dict) -> ValidationResult:
    if path.is_symlink() or any(p.is_symlink() for p in path.parents):
        result = ValidationResult()
        result.errors.append(f"refusing to validate symlinked history path: {path}")
        return result
    if not path.is_file():
        result = ValidationResult()
        result.errors.append(f"missing history file: {path}")
        return result
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        result = ValidationResult()
        result.errors.append(f"history is not valid UTF-8: {exc}")
        return result
    return validate_history_text(text, schema)
