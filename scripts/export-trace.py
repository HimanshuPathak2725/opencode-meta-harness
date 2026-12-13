#!/usr/bin/env python3
"""Export and sanitize OpenCode session traces into layered Meta-Harness evidence.

Grounded in Meta-Harness (arXiv:2603.28052), Agentic Harness Engineering
(arXiv:2604.25850v5), Harness-RSI (arXiv:2610.18813), and Oved et al.
(arXiv:2610.23977):
- Captures raw execution trajectories alongside exact runtime-verified tokens,
  cost, timing, tool reliability, skill activations (Skill Load Rate),
  asynchronous subagent/background-shell lifecycles, per-turn child attribution,
  nested untrusted instruction loads, and workspace-boundary compliance.
- Emits a three-layer progressive-disclosure bundle (recursively for linked
  child subagent sessions) so proposers and auditors can drill down from
  summary -> step index -> sanitized raw trace without context rot or
  summary-only information loss:
    1. summary.json       compact verified telemetry + activation + error index
    2. steps.jsonl        per-step execution index (greppable, compact)
    3. raw_sanitized.json full DLP-redacted trace (preserves diagnostic detail)
- Scrubs secret-shaped strings (API keys, tokens, PEM blocks, auth headers,
  URL userinfo credentials, .env secret assignments — across payloads, dict
  keys, and CLI export error messages) BEFORE writing any file to disk.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import posixpath
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

CANONICAL_WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
TRACE_SCHEMA_VERSION = "1.1.0"

SAFE_SESSION_ID_RE = re.compile(r"^ses_[A-Za-z0-9_-]+$")
NESTED_UNTRUSTED_ROOTS = ("repositories", "worktrees", "contributions")

FAILED_STATES = frozenset(
    {"error", "failed", "denied", "rejected", "timed_out", "timeout", "spawn_error"}
)
CANCELLED_STATES = frozenset({"cancelled", "canceled", "aborted", "interrupted"})
SUCCEEDED_STATES = frozenset({"completed", "succeeded", "ok"})

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "private_key_block",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("huggingface_token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("npm_token", re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b")),
    ("pypi_token", re.compile(r"\bpypi-[A-Za-z0-9_-]{20,}\b")),
    (
        "bearer_token",
        re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9._~+/=-]{20,})(?![A-Za-z0-9._~+/=-])"),
    ),
    (
        "auth_header_secret",
        re.compile(
            r"(?i)\b("
            r"(?:Authorization\s*:\s*(?:Basic|Token|ApiKey)\s+)"
            r"|(?:(?:X-API-Key|X-Auth-Token)\s*:\s*(?:(?:Basic|Token|ApiKey)\s+)?)"
            r")([A-Za-z0-9._~+/=-]{12,})(?![A-Za-z0-9._~+/=-])"
        ),
    ),
    (
        "url_userinfo_secret",
        re.compile(r"(https?://[^/\s:@]+:)([^/\s@]{6,})(@)"),
    ),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    (
        "secret_env_assignment",
        re.compile(
            r"(?i)((?:^|[\s\"'`({,;])(?:export\s+)?[A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*\s*=\s*)(?![\"']?\[REDACTED:)([^\s#'\",;)}\]]{8,}|'[^']{8,}'|\"[^\"]{8,}\")"
        ),
    ),
    (
        "json_secret_field",
        re.compile(
            r"(?i)([\"']?(?:[A-Za-z0-9_-]*(?:api[_-]?key|client[_-]?secret|access[_-]?key|secret[_-]?key|aws[_-]?secret[_-]?access[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|bearer[_-]?token|private[_-]?key|password|passwd|api[_-]?token|secret[_-]?token|secret[_-]?value))[\"']?\s*:\s*[\"'])(?!\[REDACTED:)([^\"'\s]{8,})([\"'])"
        ),
    ),
]


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_num(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def scrub_text(text: str, counts: Counter[str]) -> str:
    """Redact secret-shaped substrings in text and increment per-kind counters."""
    result = text
    for kind, pattern in SECRET_PATTERNS:
        if kind in {"url_userinfo_secret", "json_secret_field"}:
            def _repl_userinfo(match: re.Match[str], k: str = kind) -> str:
                counts[k] += 1
                return f"{match.group(1)}[REDACTED:{k}]{match.group(3)}"

            result = pattern.sub(_repl_userinfo, result)
        elif kind in {"bearer_token", "auth_header_secret", "secret_env_assignment"}:
            def _repl_prefix(match: re.Match[str], k: str = kind) -> str:
                counts[k] += 1
                return f"{match.group(1)}[REDACTED:{k}]"

            result = pattern.sub(_repl_prefix, result)
        else:
            def _repl_full(match: re.Match[str], k: str = kind) -> str:
                counts[k] += 1
                return f"[REDACTED:{k}]"

            result = pattern.sub(_repl_full, result)
    return result


def scrub_value(value: Any, counts: Counter[str]) -> Any:
    if isinstance(value, str):
        return scrub_text(value, counts)
    if isinstance(value, list):
        return [scrub_value(item, counts) for item in value]
    if isinstance(value, dict):
        return {
            (scrub_text(k, counts) if isinstance(k, str) else k): scrub_value(v, counts)
            for k, v in value.items()
        }
    return value


def _truncate(text: str, limit: int = 240) -> str:
    clean = " ".join(text.split())
    if len(clean) <= limit:
        return clean
    return clean[: limit - 3] + "..."


def _truncate_tail(text: str, limit: int = 240) -> str:
    clean = " ".join(text.split())
    if len(clean) <= limit:
        return clean
    return "..." + clean[-(limit - 3) :]


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_safe_session_id(value: Any) -> bool:
    return isinstance(value, str) and bool(SAFE_SESSION_ID_RE.match(value))


def _classify_outcome(
    state: str | None,
    *,
    exit_code: int | None = None,
    signal_name: str | None = None,
    is_shell: bool = False,
) -> str:
    """Classify an execution state into {succeeded, failed, cancelled, pending}."""
    norm = state.strip().lower() if isinstance(state, str) else "unknown"
    if norm in FAILED_STATES:
        return "failed"
    if is_shell and ((_is_int(exit_code) and exit_code != 0) or bool(signal_name)):
        return "failed"
    if norm in CANCELLED_STATES:
        return "cancelled"
    if norm in SUCCEEDED_STATES:
        return "succeeded"
    return "pending"


def _strip_xml_wrapper(text: str, *, expected_command: str | None = None) -> str:
    """Strip OpenCode <background-result>, <subagent>, or <shell> XML wrappers."""
    stripped = text.strip()
    tag_match = re.match(r"^<(background-result|subagent|shell)\b", stripped)
    if not tag_match:
        return stripped
    tag = tag_match.group(1)
    closing = f"</{tag}>"
    if not stripped.endswith(closing):
        return stripped
    inner_with_attrs = stripped[: -len(closing)]

    # Exact match against known command attribute from parent tool call avoids
    # any ambiguity when multi-line commands themselves contain `">\n` or quotes.
    if isinstance(expected_command, str) and expected_command:
        for suffix in ('">\n', '">'):
            needle = f'command="{expected_command}{suffix}'
            idx = inner_with_attrs.find(needle)
            if idx != -1:
                return inner_with_attrs[idx + len(needle) :].strip()

    # Standard balanced quoted XML attributes (cleanly handles `2>&1` and newlines).
    attr_match = re.match(
        r'^<(?:background-result|subagent|shell)(?:\s+[A-Za-z0-9_:-]+=(?:"[^"]*"|\'[^\']*\'))*\s*>([\s\S]*)$',
        inner_with_attrs,
    )
    if attr_match:
        return attr_match.group(1).strip()

    # Fallback when command/description contains unescaped double quotes:
    # locate the opening tag terminator `">\n` after the final attribute key.
    last_attr_pos = 0
    for attr_name in ('command="', 'description="', 'state="', 'id="', 'sessionID="'):
        pos = inner_with_attrs.find(attr_name)
        if pos > last_attr_pos:
            last_attr_pos = pos + len(attr_name)
    header_end = inner_with_attrs.find('">\n', last_attr_pos)
    if header_end != -1:
        return inner_with_attrs[header_end + 3 :].strip()
    gt_end = inner_with_attrs.find('">', last_attr_pos)
    if gt_end != -1:
        return inner_with_attrs[gt_end + 2 :].strip()
    return stripped


def _extract_tool_output_text(state: dict) -> str:
    parts: list[str] = []
    content = state.get("content")
    if isinstance(content, list):
        for item in content:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                txt = item["text"].strip()
                if txt:
                    parts.append(txt)
    elif isinstance(content, str) and content.strip():
        parts.append(content.strip())
    output = state.get("output")
    if isinstance(output, str) and output.strip():
        parts.append(output.strip())
    return "\n".join(parts)


def _normalize_error(err: Any) -> dict | None:
    if isinstance(err, dict):
        etype = err.get("type") if isinstance(err.get("type"), str) else None
        msg = err.get("message") if isinstance(err.get("message"), str) else None
        status = err.get("status") if _is_int(err.get("status")) else None
        retry_ms = err.get("retryAfterMs") if _is_int(err.get("retryAfterMs")) else None
        if not msg and isinstance(err.get("response"), dict):
            body = err["response"].get("body")
            if isinstance(body, str) and body.strip():
                msg = body.strip()
        if any(v is not None for v in (etype, msg, status, retry_ms)):
            return {
                "type": etype,
                "status": status,
                "message": _truncate(msg, 320) if msg else None,
                "retry_after_ms": retry_ms,
            }
    elif isinstance(err, str) and err.strip():
        return {
            "type": None,
            "status": None,
            "message": _truncate(err.strip(), 320),
            "retry_after_ms": None,
        }
    return None


def _is_nested_untrusted_instruction(path_str: str, canonical_root: Path) -> bool:
    """Detect instruction paths inside repositories/, worktrees/, or contributions/.

    Checks BOTH the logical normalized path relative to canonical_root (catching
    symlinks placed inside untrusted trees that point outside canonical_root,
    and resolving relative paths against canonical_root rather than process CWD)
    AND the filesystem-resolved path (catching external symlinks into untrusted trees).
    """
    if not isinstance(path_str, str) or not path_str.strip():
        return False
    root_res = canonical_root.resolve()
    raw = Path(path_str)
    logical_abs = raw if raw.is_absolute() else (root_res / raw)
    logical_norm = Path(posixpath.normpath(logical_abs.as_posix()))
    candidates = [logical_norm]
    try:
        candidates.append(logical_abs.resolve())
    except OSError:
        pass
    for candidate in candidates:
        try:
            rel = candidate.relative_to(root_res)
        except ValueError:
            continue
        if rel.parts and rel.parts[0] in NESTED_UNTRUSTED_ROOTS:
            return True
    return False


def _extract_linked_child_ids(payload: dict) -> list[str]:
    """Return ordered unique linked child session IDs found in a raw session payload."""
    seen: set[str] = set()
    ordered: list[str] = []
    info = payload.get("info") if isinstance(payload.get("info"), dict) else {}
    parent_id = info.get("id") if isinstance(info.get("id"), str) else None

    def _add(cid: Any) -> None:
        if _is_safe_session_id(cid) and cid != parent_id and cid not in seen:
            seen.add(cid)
            ordered.append(cid)

    messages = payload.get("messages")
    if not isinstance(messages, list):
        return ordered
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        mtype = msg.get("type")
        if mtype == "assistant":
            content = msg.get("content")
            if not isinstance(content, list):
                continue
            for part in content:
                if not isinstance(part, dict) or part.get("type") != "tool" or part.get("name") != "subagent":
                    continue
                state = part.get("state") if isinstance(part.get("state"), dict) else {}
                meta = state.get("metadata") if isinstance(state.get("metadata"), dict) else {}
                inp = state.get("input") if isinstance(state.get("input"), dict) else {}
                _add(meta.get("sessionID"))
                _add(inp.get("sessionID"))
        elif mtype == "synthetic":
            meta = msg.get("metadata") if isinstance(msg.get("metadata"), dict) else {}
            if meta.get("source") == "subagent":
                _add(meta.get("childID"))
    return ordered


def _export_session_via_cli(session_id: str, canonical_root: Path) -> tuple[dict | None, str | None]:
    if not _is_safe_session_id(session_id):
        return None, f"unsafe session_id {session_id!r}"
    try:
        proc = subprocess.run(
            ["opencode", "session", "export", session_id],
            cwd=str(canonical_root),
            text=True,
            capture_output=True,
            timeout=60,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, f"opencode session export {session_id!r} timed out after 60s"
    except OSError as exc:
        return None, f"opencode session export {session_id!r} OS error: {_truncate(str(exc), 240)}"
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        scrub_counts: Counter[str] = Counter()
        clean_detail = scrub_text(detail, scrub_counts)
        return None, f"opencode session export {session_id!r} failed: {_truncate(clean_detail, 240)}"
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return None, f"invalid JSON from opencode session export {session_id!r}: {exc}"
    if not isinstance(payload, dict):
        return None, f"session export {session_id!r} must be a JSON object"
    return payload, None


def collect_child_payloads(
    parent_payload: dict,
    canonical_root: Path,
    *,
    max_depth: int = 4,
    _visited: set[str] | None = None,
) -> tuple[dict[str, dict], list[dict]]:
    """Recursively export linked child sessions via OpenCode CLI with BFS min-depth and cycle guards.

    Breadth-first traversal ensures shared descendants in asymmetric diamond DAGs
    are always exported at their shallowest depth, preventing false max_depth
    truncation errors on nodes reachable within max_depth via another branch.
    """
    visited = _visited if _visited is not None else set()
    info = parent_payload.get("info") if isinstance(parent_payload.get("info"), dict) else {}
    root_id = info.get("id") if isinstance(info.get("id"), str) else None
    if root_id:
        visited.add(root_id)

    children: dict[str, dict] = {}
    errors: list[dict] = []
    # Queue items: (parent_session_id, parent_payload, current_depth)
    queue: list[tuple[str | None, dict, int]] = [(root_id, parent_payload, 0)]
    queued_or_seen = set(visited)

    while queue:
        cur_parent_id, cur_payload, depth = queue.pop(0)
        linked = _extract_linked_child_ids(cur_payload)
        if depth >= max_depth:
            for cid in linked:
                if cid not in queued_or_seen:
                    errors.append(
                        {
                            "child_session_id": cid,
                            "parent_session_id": cur_parent_id,
                            "error": "max_depth exceeded; child session export truncated",
                            "truncated": True,
                        }
                    )
            continue

        for child_id in linked:
            if child_id in queued_or_seen:
                continue
            queued_or_seen.add(child_id)
            visited.add(child_id)
            child_payload, err = _export_session_via_cli(child_id, canonical_root)
            if err or child_payload is None:
                errors.append(
                    {
                        "child_session_id": child_id,
                        "parent_session_id": cur_parent_id,
                        "error": err or "unknown export error",
                    }
                )
                continue
            children[child_id] = child_payload
            queue.append((child_id, child_payload, depth + 1))

    # Defensive filter: never emit a truncated error for an ID that was exported.
    filtered_errors = [
        err
        for err in errors
        if not (err.get("truncated") is True and err.get("child_session_id") in children)
    ]
    return children, filtered_errors


def _new_tool_record() -> dict[str, int]:
    return {"calls": 0, "succeeded": 0, "failed": 0, "cancelled": 0, "pending": 0}


def _extract_child_descendant_records(csum: dict) -> list[dict]:
    """Return unique descendant summary records reachable from a child summary."""
    out: list[dict] = []
    seen: set[str] = set()

    def _add(rec: dict) -> None:
        sid = rec.get("session_id")
        if isinstance(sid, str) and sid and sid not in seen:
            seen.add(sid)
            out.append(rec)

    sub = csum.get("subagents") if isinstance(csum.get("subagents"), dict) else {}
    for drec in sub.get("descendant_summaries") or []:
        if isinstance(drec, dict):
            _add(drec)
    for crec in sub.get("children") or []:
        if isinstance(crec, dict):
            _add(crec)
    return out


def analyze_session(
    raw_payload: dict,
    *,
    canonical_root: Path = CANONICAL_WORKSPACE_ROOT,
    child_payloads: dict[str, dict] | None = None,
    preanalyzed_children: dict[str, dict] | None = None,
    child_export_errors: list[dict] | None = None,
    parent_session_id: str | None = None,
) -> tuple[dict, list[dict], dict]:
    """Sanitize raw OpenCode session export and extract summary + step index.

    Enforces:
    - Full DLP scrubbing across payload strings, dict keys, and child_export_errors.
    - Four-way execution state accounting (`succeeded`, `failed`, `cancelled`,
      `pending`, plus `joined` for subagent follow-ups joining a running child).
    - Per-turn (`user` -> `idle`) round extraction so multi-invocation child
      sessions attribute step counts and errors to the exact invocation turn.
    - Consistency between `summary.json`, `steps.jsonl`, `tools.by_tool`, and
      `failed_calls_total`.
    """
    redaction_counts: Counter[str] = Counter()
    sanitized = scrub_value(raw_payload, redaction_counts)
    scrubbed_child_errors = scrub_value(list(child_export_errors or []), redaction_counts)

    info = sanitized.get("info") if isinstance(sanitized.get("info"), dict) else {}
    messages = (
        sanitized.get("messages") if isinstance(sanitized.get("messages"), list) else []
    )
    model_raw = info.get("model") if isinstance(info.get("model"), dict) else {}
    tokens_raw = info.get("tokens") if isinstance(info.get("tokens"), dict) else {}
    cache_raw = (
        tokens_raw.get("cache") if isinstance(tokens_raw.get("cache"), dict) else {}
    )
    time_raw = info.get("time") if isinstance(info.get("time"), dict) else {}
    loc_raw = info.get("location") if isinstance(info.get("location"), dict) else {}

    session_id = info.get("id") if isinstance(info.get("id"), str) else None
    # Preserve true parent lineage from info.parentID; only default to caller-provided
    # parent_session_id when info.parentID is absent.
    info_parent_id = info.get("parentID") if isinstance(info.get("parentID"), str) and info.get("parentID") else None
    effective_parent_id = info_parent_id if info_parent_id is not None else parent_session_id

    session_dir = loc_raw.get("directory") if isinstance(loc_raw.get("directory"), str) else None
    canonical_str = str(canonical_root.resolve())
    boundary_ok = False
    if session_dir:
        try:
            resolved_dir = str(Path(session_dir).resolve())
            boundary_ok = (
                resolved_dir == canonical_str
                or resolved_dir.startswith(canonical_str + "/")
            )
        except OSError:
            boundary_ok = session_dir == canonical_str

    created_ms = time_raw.get("created") if _is_num(time_raw.get("created")) else None
    updated_ms = time_raw.get("updated") if _is_num(time_raw.get("updated")) else None
    wall_seconds: float | None = None
    if created_ms is not None and updated_ms is not None and updated_ms >= created_ms:
        wall_seconds = round((updated_ms - created_ms) / 1000.0, 3)

    input_tok = tokens_raw.get("input") if _is_int(tokens_raw.get("input")) else None
    output_tok = tokens_raw.get("output") if _is_int(tokens_raw.get("output")) else None
    reasoning_tok = tokens_raw.get("reasoning") if _is_int(tokens_raw.get("reasoning")) else None
    cache_read = cache_raw.get("read") if _is_int(cache_raw.get("read")) else None
    cache_write = cache_raw.get("write") if _is_int(cache_raw.get("write")) else None
    total_policy_tokens: int | None = None
    if input_tok is not None and output_tok is not None:
        total_policy_tokens = input_tok + output_tok + (reasoning_tok or 0)
    cost_usd = round(float(info["cost"]), 6) if _is_num(info.get("cost")) else None

    steps: list[dict] = []
    tool_totals: dict[str, dict[str, int]] = {}
    skills_loaded: list[str] = []
    subagents_invoked: list[str] = []
    subagent_invocations: list[dict] = []
    linked_child_ids: list[str] = []
    seen_child_ids: set[str] = set()
    early_subagent_results: dict[str, list[dict]] = {}
    pending_shell_calls: dict[str, dict] = {}
    resolved_shell_ids: set[str] = set()
    early_shell_results: dict[str, dict] = {}
    background_shell_failures: list[dict] = []
    background_shell_cancellations: list[dict] = []
    session_errors: list[dict] = []
    instructions_loaded: list[str] = []
    seen_instructions: set[str] = set()
    nested_instructions_loaded: list[str] = []
    failed_calls: list[dict] = []
    files_read: list[str] = []
    files_edited: list[str] = []
    shell_commands: list[str] = []
    turns: list[dict] = []
    current_turn: dict | None = None
    last_msg_asst_error: dict | None = None
    assistant_steps = 0
    compaction_count = 0
    step_idx = 0

    def _register_child_id(cid: Any) -> None:
        if isinstance(cid, str) and cid and cid != session_id and cid not in seen_child_ids:
            seen_child_ids.add(cid)
            linked_child_ids.append(cid)

    def _ensure_turn(msg_time: dict | None = None) -> dict:
        nonlocal current_turn
        if current_turn is None or current_turn.get("closed"):
            t_created = (
                msg_time.get("created")
                if isinstance(msg_time, dict) and _is_num(msg_time.get("created"))
                else None
            )
            current_turn = {
                "turn_index": len(turns) + 1,
                "started_ms": t_created,
                "ended_ms": None,
                "user_messages": 0,
                "assistant_steps": 0,
                "outcome": "pending",
                "error": None,
                "closed": False,
            }
            turns.append(current_turn)
        return current_turn

    def _record_tool_outcome(tool_name: str, outcome_class: str, *, delta_calls: int = 0) -> None:
        rec = tool_totals.setdefault(tool_name, _new_tool_record())
        rec["calls"] += delta_calls
        if outcome_class == "joined":
            rec["joined"] = rec.get("joined", 0) + 1
        elif outcome_class in {"succeeded", "failed", "cancelled", "pending"}:
            rec[outcome_class] += 1

    def _transition_tool_outcome(tool_name: str, from_class: str, to_class: str) -> None:
        rec = tool_totals.setdefault(tool_name, _new_tool_record())
        if from_class == "joined":
            if rec.get("joined", 0) > 0:
                rec["joined"] -= 1
        elif from_class in rec and rec[from_class] > 0:
            rec[from_class] -= 1
        if to_class == "joined":
            rec["joined"] = rec.get("joined", 0) + 1
        elif to_class in rec:
            rec[to_class] += 1

    for msg in messages:
        if not isinstance(msg, dict):
            continue
        mtype = msg.get("type")
        msg_time = msg.get("time") if isinstance(msg.get("time"), dict) else {}

        if mtype == "user":
            last_msg_asst_error = None
            if current_turn is not None and not current_turn["closed"]:
                # Consecutive unclosed user messages belong to the active idle-bounded
                # run (e.g., a joined follow-up sent while a child was still running)
                # and must not shift subsequent turn indices off-by-one.
                current_turn["user_messages"] = current_turn.get("user_messages", 0) + 1
            else:
                current_turn = {
                    "turn_index": len(turns) + 1,
                    "started_ms": msg_time.get("created") if _is_num(msg_time.get("created")) else None,
                    "ended_ms": None,
                    "user_messages": 1,
                    "assistant_steps": 0,
                    "outcome": "pending",
                    "error": None,
                    "closed": False,
                }
                turns.append(current_turn)
            continue

        if mtype == "compaction":
            last_msg_asst_error = None
            compaction_count += 1
            step_idx += 1
            steps.append(
                {
                    "step": step_idx,
                    "kind": "compaction",
                    "reason": msg.get("reason"),
                    "status": msg.get("status"),
                }
            )
            continue

        if mtype == "synthetic":
            last_msg_asst_error = None
            meta = msg.get("metadata") if isinstance(msg.get("metadata"), dict) else {}
            source = meta.get("source")
            if source == "subagent":
                step_idx += 1
                child_id = meta.get("childID") if isinstance(meta.get("childID"), str) else None
                agent_name = meta.get("agent") if isinstance(meta.get("agent"), str) else None
                res_state = str(meta.get("state") or "unknown")
                outcome_cls = _classify_outcome(res_state)
                is_sub_fail = outcome_cls == "failed"
                is_sub_cancel = outcome_cls == "cancelled"
                body_text = _strip_xml_wrapper(str(msg.get("text") or ""))
                err_preview = (
                    _truncate(body_text, 240)
                    if (is_sub_fail or is_sub_cancel) and body_text
                    else None
                )
                _register_child_id(child_id)

                matched_inv = None
                from_bucket = "pending"
                for inv in subagent_invocations:
                    if inv["outcome_class"] == "pending" and inv["child_session_id"] == child_id:
                        matched_inv = inv
                        from_bucket = "pending"
                        break
                if matched_inv is None:
                    # If a follow-up had joined an earlier active run, yet OpenCode actually
                    # delivered a second synthetic completion, promote that joined invocation.
                    for inv in subagent_invocations:
                        if inv["outcome_class"] == "joined" and inv["child_session_id"] == child_id:
                            matched_inv = inv
                            from_bucket = "joined"
                            break

                if matched_inv is not None:
                    matched_inv["state"] = res_state
                    matched_inv["outcome_class"] = outcome_cls
                    matched_inv["result_step"] = step_idx
                    matched_inv["error_preview"] = err_preview
                    if not matched_inv["agent"] and agent_name:
                        matched_inv["agent"] = agent_name
                    _transition_tool_outcome("subagent", from_bucket, outcome_cls)
                else:
                    if agent_name:
                        subagents_invoked.append(agent_name)
                    inv_entry = {
                        "spawn_step": None,
                        "result_step": step_idx,
                        "agent": agent_name,
                        "child_session_id": child_id,
                        "description": None,
                        "is_followup": False,
                        "state": res_state,
                        "outcome_class": outcome_cls,
                        "error_preview": err_preview,
                    }
                    subagent_invocations.append(inv_entry)
                    if child_id:
                        early_subagent_results.setdefault(child_id, []).append(inv_entry)
                    _record_tool_outcome("subagent", outcome_cls, delta_calls=1)

                step_obj: dict[str, Any] = {
                    "step": step_idx,
                    "kind": "subagent_result",
                    "message_id": msg.get("id"),
                    "agent": agent_name,
                    "child_session_id": child_id,
                    "state": res_state,
                    "outcome_class": outcome_cls,
                    "failed": is_sub_fail,
                    "cancelled": is_sub_cancel,
                    "error_preview": err_preview,
                }
                steps.append(step_obj)
                if is_sub_fail:
                    failed_calls.append(
                        {
                            "step": step_idx,
                            "tool": "subagent",
                            "status": res_state,
                            "exit_code": None,
                            "arg_preview": f"agent={agent_name or 'unknown'} child={child_id or 'unknown'}",
                            "child_session_id": child_id,
                            "agent": agent_name,
                            "error_type": "subagent_error",
                            "error_preview": err_preview,
                        }
                    )
            elif source == "shell":
                step_idx += 1
                shell_id = (
                    meta.get("shellID")
                    if isinstance(meta.get("shellID"), str)
                    else (meta.get("jobID") if isinstance(meta.get("jobID"), str) else None)
                )
                res_state = str(meta.get("state") or "unknown")
                exit_code = meta.get("exit") if _is_int(meta.get("exit")) else None
                signal_name = (
                    meta.get("signal")
                    if isinstance(meta.get("signal"), str) and meta.get("signal")
                    else None
                )
                outcome_cls = _classify_outcome(
                    res_state,
                    exit_code=exit_code,
                    signal_name=signal_name,
                    is_shell=True,
                )
                is_bg_fail = outcome_cls == "failed"
                is_bg_cancel = outcome_cls == "cancelled"

                pending = pending_shell_calls.get(shell_id) if shell_id else None
                is_duplicate = bool(shell_id and shell_id in resolved_shell_ids)
                expected_cmd = pending.get("command") if pending else None
                body_text = _strip_xml_wrapper(
                    str(msg.get("text") or ""), expected_command=expected_cmd
                )
                err_preview = (
                    _truncate_tail(body_text, 240)
                    if (is_bg_fail or is_bg_cancel) and body_text
                    else None
                )
                cmd_preview = pending["arg_preview"] if pending else f"shell_id={shell_id or 'unknown'}"

                bg_err_type: str | None = None
                if is_bg_fail:
                    if signal_name:
                        bg_err_type = f"background_shell_signal:{signal_name}"
                    elif exit_code == 124 or res_state.lower() in {"timed_out", "timeout"}:
                        bg_err_type = "background_shell_timeout"
                    elif exit_code is not None and exit_code != 0:
                        bg_err_type = "background_shell_exit"
                    else:
                        bg_err_type = f"background_shell_{res_state}"
                elif is_bg_cancel:
                    bg_err_type = f"background_shell_{res_state.lower()}"

                step_entry_bg: dict[str, Any] = {
                    "step": step_idx,
                    "kind": "background_shell_result",
                    "message_id": msg.get("id"),
                    "shell_id": shell_id,
                    "state": res_state,
                    "outcome_class": outcome_cls,
                    "exit_code": exit_code,
                    "signal": signal_name,
                    "arg_preview": cmd_preview,
                    "failed": is_bg_fail,
                    "cancelled": is_bg_cancel,
                    "error_type": bg_err_type,
                    "error_preview": err_preview,
                }
                if is_duplicate:
                    step_entry_bg["duplicate"] = True
                steps.append(step_entry_bg)

                if is_duplicate:
                    # Do not double-count duplicate synthetic deliveries in tool_totals,
                    # failed_calls, or background_shell_failures.
                    continue

                if shell_id:
                    resolved_shell_ids.add(shell_id)
                if pending is not None and not pending["resolved"]:
                    pending["resolved"] = True
                    _transition_tool_outcome("shell", "pending", outcome_cls)
                else:
                    # Synthetic arrived without a prior spawn (e.g. out-of-order or truncated log).
                    _record_tool_outcome("shell", outcome_cls, delta_calls=1)
                    if shell_id:
                        early_shell_results[shell_id] = {
                            "step": step_idx,
                            "outcome_class": outcome_cls,
                            "bound_to_spawn": False,
                        }

                if is_bg_fail:
                    failure_entry = {
                        "step": step_idx,
                        "tool": "shell",
                        "status": res_state,
                        "outcome_class": outcome_cls,
                        "exit_code": exit_code,
                        "signal": signal_name,
                        "shell_id": shell_id,
                        "arg_preview": cmd_preview,
                        "error_type": bg_err_type,
                        "error_preview": err_preview,
                    }
                    failed_calls.append(failure_entry)
                    background_shell_failures.append(failure_entry)
                elif is_bg_cancel:
                    background_shell_cancellations.append(
                        {
                            "step": step_idx,
                            "tool": "shell",
                            "status": res_state,
                            "outcome_class": outcome_cls,
                            "exit_code": exit_code,
                            "signal": signal_name,
                            "shell_id": shell_id,
                            "arg_preview": cmd_preview,
                            "error_type": bg_err_type,
                            "error_preview": err_preview,
                        }
                    )
            elif isinstance(meta.get("instruction"), dict):
                paths = meta["instruction"].get("paths")
                if isinstance(paths, list):
                    for p in paths:
                        if isinstance(p, str) and p and p not in seen_instructions:
                            seen_instructions.add(p)
                            instructions_loaded.append(p)
                            if _is_nested_untrusted_instruction(p, canonical_root):
                                nested_instructions_loaded.append(p)
            continue

        if mtype == "idle":
            norm_err = _normalize_error(msg.get("error"))
            idle_outcome = msg.get("outcome") if isinstance(msg.get("outcome"), str) else None
            if current_turn is not None and not current_turn["closed"]:
                current_turn["ended_ms"] = (
                    msg_time.get("created") if _is_num(msg_time.get("created")) else None
                )
                if idle_outcome:
                    current_turn["outcome"] = idle_outcome
                elif norm_err is not None:
                    current_turn["outcome"] = "failed"
                elif current_turn["outcome"] == "pending":
                    current_turn["outcome"] = "succeeded"
                if norm_err is not None:
                    current_turn["error"] = norm_err
                current_turn["closed"] = True

            if idle_outcome == "failed" or norm_err is not None:
                entry = {
                    "source": "idle",
                    "message_id": msg.get("id"),
                    "turn_index": current_turn["turn_index"] if current_turn else None,
                    "outcome": idle_outcome,
                    "type": norm_err["type"] if norm_err else None,
                    "status": norm_err["status"] if norm_err else None,
                    "message": norm_err["message"] if norm_err else "session ended with outcome=failed",
                    "retry_after_ms": norm_err["retry_after_ms"] if norm_err else None,
                }
                # Only deduplicate when the IMMEDIATELY preceding message was an assistant
                # error with the exact same (type, status, message); never suppress a
                # genuine repeated error on a later turn.
                is_immediate_dup = bool(
                    last_msg_asst_error is not None
                    and last_msg_asst_error.get("type") == entry["type"]
                    and last_msg_asst_error.get("message") == entry["message"]
                    and last_msg_asst_error.get("status") == entry["status"]
                )
                if not is_immediate_dup:
                    session_errors.append(entry)
                    step_idx += 1
                    steps.append(
                        {
                            "step": step_idx,
                            "kind": "idle_error",
                            "message_id": msg.get("id"),
                            "outcome": idle_outcome,
                            "error_type": entry["type"],
                            "status": entry["status"],
                            "error_preview": entry["message"],
                            "failed": True,
                        }
                    )
            last_msg_asst_error = None
            continue

        if mtype != "assistant":
            last_msg_asst_error = None
            continue

        turn = _ensure_turn(msg_time)
        turn["assistant_steps"] += 1
        assistant_steps += 1
        asst_err = _normalize_error(msg.get("error"))
        if msg.get("finish") == "error" or asst_err is not None:
            err_entry = {
                "source": "assistant",
                "message_id": msg.get("id"),
                "turn_index": turn["turn_index"],
                "agent": msg.get("agent"),
                "finish": msg.get("finish"),
                "type": asst_err["type"] if asst_err else None,
                "status": asst_err["status"] if asst_err else None,
                "message": asst_err["message"] if asst_err else "assistant turn ended with finish=error",
                "retry_after_ms": asst_err["retry_after_ms"] if asst_err else None,
            }
            session_errors.append(err_entry)
            turn["error"] = asst_err or {
                "type": None,
                "status": None,
                "message": err_entry["message"],
                "retry_after_ms": None,
            }
            if asst_err and isinstance(asst_err.get("type"), str) and asst_err["type"].lower() in CANCELLED_STATES:
                turn["outcome"] = "cancelled"
            else:
                turn["outcome"] = "failed"
            last_msg_asst_error = err_entry
            step_idx += 1
            steps.append(
                {
                    "step": step_idx,
                    "kind": "assistant_error",
                    "message_id": msg.get("id"),
                    "agent": msg.get("agent"),
                    "error_type": err_entry["type"],
                    "status": err_entry["status"],
                    "error_preview": err_entry["message"],
                    "failed": True,
                }
            )
        else:
            last_msg_asst_error = None

        content = msg.get("content")
        if not isinstance(content, list):
            continue
        for part in content:
            if not isinstance(part, dict) or part.get("type") != "tool":
                continue
            step_idx += 1
            tool_name = str(part.get("name") or "unknown")
            state = part.get("state") if isinstance(part.get("state"), dict) else {}
            status = str(state.get("status") or "unknown")
            tool_input = state.get("input") if isinstance(state.get("input"), dict) else {}
            metadata = state.get("metadata") if isinstance(state.get("metadata"), dict) else {}
            exit_code = metadata.get("exit") if _is_int(metadata.get("exit")) else None
            signal_name = (
                metadata.get("signal")
                if isinstance(metadata.get("signal"), str) and metadata.get("signal")
                else None
            )

            is_async_subagent = (
                tool_name == "subagent"
                and status == "completed"
                and metadata.get("status") == "running"
            )
            shell_id = (
                metadata.get("shellID")
                if isinstance(metadata.get("shellID"), str)
                else (metadata.get("jobID") if isinstance(metadata.get("jobID"), str) else None)
            )
            is_async_shell = (
                tool_name == "shell"
                and status == "completed"
                and metadata.get("status") == "running"
                and bool(shell_id)
            )

            arg_preview = ""
            child_id: str | None = None
            agent_id: str | None = None
            raw_shell_cmd: str | None = None
            if tool_name == "skill":
                sid = tool_input.get("id")
                if isinstance(sid, str) and sid:
                    skills_loaded.append(sid)
                    arg_preview = f"id={sid}"
            elif tool_name == "subagent":
                aid = tool_input.get("agent")
                if isinstance(aid, str) and aid:
                    agent_id = aid
                    arg_preview = f"agent={aid}"
                raw_cid = metadata.get("sessionID") or tool_input.get("sessionID")
                if isinstance(raw_cid, str) and raw_cid:
                    child_id = raw_cid
                    _register_child_id(child_id)
                    arg_preview = f"{arg_preview} child={child_id}" if arg_preview else f"child={child_id}"
            elif tool_name == "read":
                p = tool_input.get("path")
                if isinstance(p, str) and p:
                    files_read.append(p)
                    arg_preview = _truncate(p, 160)
            elif tool_name in {"edit", "write"}:
                p = tool_input.get("path")
                if isinstance(p, str) and p:
                    files_edited.append(p)
                    arg_preview = _truncate(p, 160)
            elif tool_name == "shell":
                cmd = tool_input.get("command")
                if isinstance(cmd, str) and cmd:
                    raw_shell_cmd = cmd
                    shell_commands.append(cmd)
                    arg_preview = _truncate(cmd, 180)
            else:
                arg_preview = _truncate(json.dumps(tool_input, ensure_ascii=False), 160)

            outcome_cls: str
            is_failed = False
            is_cancelled = False
            err_type: str | None = None
            err_preview: str | None = None
            if is_async_subagent:
                # If an out-of-order synthetic already arrived for this child_id, bind
                # this spawn to it without double-counting calls or subagents_invoked.
                early_list = early_subagent_results.get(child_id) if child_id else None
                if early_list:
                    bound = early_list.pop(0)
                    bound["spawn_step"] = step_idx
                    bound["description"] = (
                        tool_input.get("description")
                        if isinstance(tool_input.get("description"), str)
                        else bound.get("description")
                    )
                    bound["is_followup"] = bool(tool_input.get("sessionID"))
                    if not bound.get("agent") and agent_id:
                        bound["agent"] = agent_id
                        subagents_invoked.append(agent_id)
                    outcome_cls = bound["outcome_class"]
                else:
                    if agent_id:
                        subagents_invoked.append(agent_id)
                    # Per OpenCode V2 semantics, a follow-up to an already-running child
                    # joins its current run rather than spawning a second independent failure.
                    active_running = next(
                        (
                            inv
                            for inv in subagent_invocations
                            if inv["outcome_class"] == "pending"
                            and inv["child_session_id"] == child_id
                            and child_id is not None
                        ),
                        None,
                    )
                    if active_running is not None and bool(tool_input.get("sessionID")):
                        outcome_cls = "joined"
                        subagent_invocations.append(
                            {
                                "spawn_step": step_idx,
                                "result_step": None,
                                "agent": agent_id,
                                "child_session_id": child_id,
                                "description": tool_input.get("description")
                                if isinstance(tool_input.get("description"), str)
                                else None,
                                "is_followup": True,
                                "joined_spawn_step": active_running["spawn_step"],
                                "state": "joined",
                                "outcome_class": "joined",
                                "error_preview": None,
                            }
                        )
                        _record_tool_outcome("subagent", "joined", delta_calls=1)
                    else:
                        outcome_cls = "pending"
                        subagent_invocations.append(
                            {
                                "spawn_step": step_idx,
                                "result_step": None,
                                "agent": agent_id,
                                "child_session_id": child_id,
                                "description": tool_input.get("description")
                                if isinstance(tool_input.get("description"), str)
                                else None,
                                "is_followup": bool(tool_input.get("sessionID")),
                                "state": "pending",
                                "outcome_class": "pending",
                                "error_preview": None,
                            }
                        )
                        _record_tool_outcome("subagent", "pending", delta_calls=1)
            elif is_async_shell and shell_id:
                early_sh = early_shell_results.get(shell_id)
                if early_sh is not None and not early_sh["bound_to_spawn"]:
                    early_sh["bound_to_spawn"] = True
                    outcome_cls = early_sh["outcome_class"]
                else:
                    outcome_cls = "pending"
                    pending_shell_calls[shell_id] = {
                        "step": step_idx,
                        "arg_preview": arg_preview,
                        "command": raw_shell_cmd,
                        "resolved": False,
                    }
                    _record_tool_outcome("shell", "pending", delta_calls=1)
            else:
                effective_status = status
                meta_status = metadata.get("status")
                if (
                    tool_name == "shell"
                    and status.strip().lower() in SUCCEEDED_STATES
                    and isinstance(meta_status, str)
                    and meta_status.strip()
                    and meta_status.strip().lower() not in SUCCEEDED_STATES
                ):
                    effective_status = meta_status.strip()
                outcome_cls = _classify_outcome(
                    effective_status,
                    exit_code=exit_code,
                    signal_name=signal_name,
                    is_shell=(tool_name == "shell"),
                )
                is_failed = outcome_cls == "failed"
                is_cancelled = outcome_cls == "cancelled"
                if is_failed or is_cancelled:
                    state_err = _normalize_error(state.get("error"))
                    if state_err:
                        err_type = state_err["type"] or effective_status
                        err_preview = state_err["message"]
                    elif signal_name:
                        err_type = f"signal:{signal_name}"
                    elif exit_code is not None and exit_code != 0:
                        err_type = "non_zero_exit"
                    else:
                        err_type = effective_status
                    if not err_preview:
                        out_text = _extract_tool_output_text(state)
                        if out_text:
                            err_preview = (
                                _truncate_tail(out_text, 240)
                                if tool_name == "shell"
                                else _truncate(out_text, 240)
                            )
                _record_tool_outcome(tool_name, outcome_cls, delta_calls=1)
                if tool_name == "subagent":
                    if agent_id:
                        subagents_invoked.append(agent_id)
                    inv_state = "spawn_error" if is_failed else effective_status
                    sub_inv_rec: dict[str, Any] = {
                        "spawn_step": step_idx,
                        "result_step": step_idx,
                        "agent": agent_id,
                        "child_session_id": child_id,
                        "description": tool_input.get("description")
                        if isinstance(tool_input.get("description"), str)
                        else None,
                        "is_followup": bool(tool_input.get("sessionID")),
                        "state": inv_state,
                        "outcome_class": outcome_cls,
                        "error_preview": err_preview,
                    }
                    if err_type is not None:
                        sub_inv_rec["error_type"] = err_type
                    subagent_invocations.append(sub_inv_rec)

            step_entry: dict[str, Any] = {
                "step": step_idx,
                "kind": "tool",
                "message_id": msg.get("id"),
                "agent": msg.get("agent"),
                "tool": tool_name,
                "status": status,
                "outcome_class": outcome_cls,
                "exit_code": exit_code,
                "arg_preview": arg_preview,
                "failed": is_failed,
            }
            raw_call_id = part.get("id") or part.get("callID")
            if isinstance(raw_call_id, str) and raw_call_id:
                step_entry["call_id"] = raw_call_id
            if tool_name in {"lab_exec", "shell"}:
                tool_out_txt = _extract_tool_output_text(state)
                if tool_out_txt:
                    first_ln = tool_out_txt.splitlines()[0] if tool_out_txt.splitlines() else ""
                    m_lab = re.match(
                        r"^\[(?:OK|FAIL|TIMEOUT|lab:(?:ok|fail|timeout))\]\s+(?:run_id|run)=([A-Za-z0-9TZ_.-]+)\b",
                        first_ln,
                        re.IGNORECASE,
                    )
                    if m_lab:
                        step_entry["run_id"] = m_lab.group(1)
            if is_cancelled:
                step_entry["cancelled"] = True
            if signal_name:
                step_entry["signal"] = signal_name
            if child_id:
                step_entry["child_session_id"] = child_id
            if is_async_shell and shell_id:
                step_entry["shell_id"] = shell_id
                step_entry["background"] = True
            if is_failed or is_cancelled:
                step_entry["error_type"] = err_type
                if err_preview:
                    step_entry["error_preview"] = err_preview
            steps.append(step_entry)

            if is_failed:
                fc_entry: dict[str, Any] = {
                    "step": step_idx,
                    "tool": tool_name,
                    "status": status,
                    "exit_code": exit_code,
                    "arg_preview": arg_preview,
                    "error_type": err_type,
                    "error_preview": err_preview,
                }
                if signal_name:
                    fc_entry["signal"] = signal_name
                if child_id:
                    fc_entry["child_session_id"] = child_id
                failed_calls.append(fc_entry)

    # Collect unresolved pending background shells for explicit reporting.
    pending_background_shells = [
        {
            "shell_id": sid,
            "spawn_step": info_bg["step"],
            "arg_preview": info_bg["arg_preview"],
        }
        for sid, info_bg in pending_shell_calls.items()
        if not info_bg["resolved"]
    ]

    # Analyze optional direct child session payloads (reusing full DLP pipeline),
    # and aggregate deduplicated descendant telemetry cleanly across arbitrary depth.
    child_summaries: list[dict] = []
    child_summary_by_id: dict[str, dict] = {}
    unique_descendants: dict[str, dict] = {}

    child_source_keys: set[str] = set()
    if isinstance(child_payloads, dict):
        child_source_keys.update(cid for cid in child_payloads if cid != session_id)
    if isinstance(preanalyzed_children, dict):
        child_source_keys.update(cid for cid in preanalyzed_children if cid != session_id)

    if child_source_keys:
        ordered_cids = [cid for cid in linked_child_ids if cid in child_source_keys] + [
            cid for cid in sorted(child_source_keys) if cid not in seen_child_ids
        ]
        for cid in ordered_cids:
            if isinstance(preanalyzed_children, dict) and isinstance(preanalyzed_children.get(cid), dict):
                csum = preanalyzed_children[cid]
            elif isinstance(child_payloads, dict) and isinstance(child_payloads.get(cid), dict):
                csum, _, _ = analyze_session(
                    child_payloads[cid],
                    canonical_root=canonical_root,
                    parent_session_id=session_id,
                )
            else:
                continue
            child_summary_by_id[cid] = csum
            c_meas = csum.get("measurements") if isinstance(csum.get("measurements"), dict) else {}
            c_act = csum.get("activation") if isinstance(csum.get("activation"), dict) else {}
            c_tools = csum.get("tools") if isinstance(csum.get("tools"), dict) else {}
            c_san = csum.get("sanitization") if isinstance(csum.get("sanitization"), dict) else {}
            c_tok = (c_meas.get("tokens_total_policy") or {}).get("value") if isinstance(c_meas.get("tokens_total_policy"), dict) else None
            c_cost = (c_meas.get("cost_usd") or {}).get("value") if isinstance(c_meas.get("cost_usd"), dict) else None
            c_red = c_san.get("redactions_total") if _is_int(c_san.get("redactions_total")) else 0
            c_nested = c_act.get("nested_instructions_loaded") if isinstance(c_act.get("nested_instructions_loaded"), list) else []
            c_sub = csum.get("subagents") if isinstance(csum.get("subagents"), dict) else {}

            c_children_by_id = {
                c.get("session_id"): c
                for c in (c_sub.get("children") or [])
                if isinstance(c, dict) and isinstance(c.get("session_id"), str)
            }
            c_sub_fail_invs = []
            c_sub_cancel_invs = []
            for cinv in c_sub.get("invocations") or []:
                if not isinstance(cinv, dict):
                    continue
                coc = cinv.get("outcome_class")
                if coc not in {"failed", "cancelled"}:
                    continue
                gc_id = cinv.get("child_session_id")
                gc_meta = c_children_by_id.get(gc_id) or {}
                item = {
                    "caller_session_id": csum.get("session_id") or cid,
                    "child_session_id": gc_id,
                    "agent": cinv.get("agent") or gc_meta.get("agent"),
                    "state": cinv.get("state"),
                    "outcome_class": coc,
                    "error_type": cinv.get("error_type"),
                    "error_preview": cinv.get("error_preview"),
                    "turn_assistant_steps": cinv.get("turn_assistant_steps"),
                    "child_assistant_steps": cinv.get("child_assistant_steps")
                    if cinv.get("child_assistant_steps") is not None
                    else gc_meta.get("assistant_steps"),
                    "model": gc_meta.get("model"),
                }
                if coc == "failed":
                    c_sub_fail_invs.append(item)
                else:
                    c_sub_cancel_invs.append(item)

            crec = {
                "session_id": csum.get("session_id") or cid,
                "parent_session_id": csum.get("parent_session_id"),
                "agent": csum.get("agent"),
                "outcome": csum.get("outcome"),
                "model": csum.get("model"),
                "location_directory": csum.get("location_directory"),
                "workspace_boundary_ok": csum.get("workspace_boundary_ok"),
                "assistant_steps": (c_meas.get("assistant_steps") or {}).get("value") if isinstance(c_meas.get("assistant_steps"), dict) else None,
                "turn_count": len(csum.get("turns") or []),
                "tokens_total_policy": c_tok if _is_int(c_tok) else None,
                "cost_usd": c_cost if _is_num(c_cost) else None,
                "tool_calls": c_tools.get("total_calls"),
                "tool_failed": c_tools.get("total_failed"),
                "tool_cancelled": c_tools.get("total_cancelled"),
                "tools_by_tool": c_tools.get("by_tool") or {},
                "session_errors": csum.get("session_errors") or [],
                "background_shell_failures": csum.get("background_shell_failures") or [],
                "background_shell_cancellations": csum.get("background_shell_cancellations") or [],
                "nested_instructions_loaded": list(c_nested),
                "subagent_invocations_total": c_sub.get("total_invocations", 0),
                "subagent_invocations_failed": c_sub.get("failed_invocations", 0),
                "subagent_invocations_cancelled": c_sub.get("cancelled_invocations", 0),
                "subagent_failed_invocations": c_sub_fail_invs,
                "subagent_cancelled_invocations": c_sub_cancel_invs,
                "unexported_child_session_ids": list(c_sub.get("unexported_child_session_ids") or []),
                "descendant_tree_complete": bool(c_sub.get("descendant_tree_complete", True)),
                "depth_truncated": bool(c_sub.get("depth_truncated")),
                "child_export_errors": list(c_sub.get("child_export_errors") or []),
                "redactions_total": c_red,
                "bundle_relpath": None,
            }
            child_summaries.append(crec)
            unique_descendants.setdefault(crec["session_id"], crec)
            for drec in _extract_child_descendant_records(csum):
                dsid = drec.get("session_id")
                if isinstance(dsid, str) and dsid and dsid != session_id:
                    unique_descendants.setdefault(dsid, drec)

        # Align parent invocations to child turns cleanly per child_session_id.
        invs_by_child: dict[str, list[dict]] = {}
        for inv in subagent_invocations:
            cid = inv.get("child_session_id")
            if cid and cid in child_summary_by_id and inv["outcome_class"] not in {"joined"} and inv.get("state") != "spawn_error":
                invs_by_child.setdefault(cid, []).append(inv)

        step_by_num = {st["step"]: st for st in steps if _is_int(st.get("step"))}
        failed_call_by_step = {
            fc["step"]: fc
            for fc in failed_calls
            if fc.get("tool") == "subagent" and _is_int(fc.get("step"))
        }

        for cid, inv_list in invs_by_child.items():
            csum = child_summary_by_id[cid]
            c_turns = csum.get("turns") if isinstance(csum.get("turns"), list) else []
            c_errors = csum.get("session_errors") if isinstance(csum.get("session_errors"), list) else []
            c_total_steps = (
                (csum.get("measurements") or {}).get("assistant_steps", {}).get("value")
                if isinstance(csum.get("measurements"), dict)
                else None
            )

            for idx, inv in enumerate(inv_list):
                matched_turn = c_turns[idx] if idx < len(c_turns) else None
                inv["child_session_assistant_steps"] = c_total_steps
                if matched_turn is not None:
                    inv["child_turn_index"] = matched_turn.get("turn_index")
                    inv["turn_assistant_steps"] = matched_turn.get("assistant_steps")
                    inv["child_assistant_steps"] = matched_turn.get("assistant_steps")
                elif len(inv_list) == 1:
                    inv["child_assistant_steps"] = c_total_steps

                if inv["outcome_class"] == "succeeded":
                    # Completed invocations MUST NEVER receive error_type from later failed turns.
                    continue

                if inv["outcome_class"] == "failed":
                    turn_err = matched_turn.get("error") if isinstance(matched_turn, dict) else None
                    err_type_resolved = turn_err.get("type") if isinstance(turn_err, dict) else None
                    if not err_type_resolved and inv.get("error_preview"):
                        for ce in c_errors:
                            if isinstance(ce, dict) and ce.get("message") and inv["error_preview"] in ce["message"]:
                                err_type_resolved = ce.get("type")
                                break
                    if not err_type_resolved and len(inv_list) == 1 and c_errors:
                        err_type_resolved = c_errors[-1].get("type")
                    if err_type_resolved:
                        inv["error_type"] = err_type_resolved
                        rstep = inv.get("result_step")
                        if _is_int(rstep) and rstep in step_by_num:
                            step_by_num[rstep]["error_type"] = err_type_resolved
                        if _is_int(rstep) and rstep in failed_call_by_step:
                            failed_call_by_step[rstep]["error_type"] = err_type_resolved
                    continue

                if inv["outcome_class"] == "pending":
                    # Reconcile pending invocation strictly against ITS aligned turn (or child
                    # outcome when single-turn/no turn records), NEVER earlier-turn stale errors.
                    target_outcome: str | None = None
                    target_err: dict | None = None
                    if matched_turn is not None:
                        target_outcome = matched_turn.get("outcome")
                        target_err = matched_turn.get("error") if isinstance(matched_turn.get("error"), dict) else None
                    elif not c_turns and len(inv_list) == 1:
                        target_outcome = csum.get("outcome") if isinstance(csum.get("outcome"), str) else None
                        if target_outcome == "failed" and c_errors:
                            target_err = c_errors[-1]

                    reconciled_cls = (
                        _classify_outcome(target_outcome)
                        if target_outcome is not None
                        else "pending"
                    )
                    if reconciled_cls == "pending" and target_err is not None:
                        reconciled_cls = "failed"
                    if reconciled_cls == "pending":
                        continue

                    _transition_tool_outcome("subagent", "pending", reconciled_cls)
                    step_idx += 1
                    inv["result_step"] = step_idx
                    inv["reconciled_from_child"] = True
                    inv["outcome_class"] = reconciled_cls
                    if reconciled_cls == "failed":
                        inv["state"] = "error"
                        err_type_r = (target_err.get("type") if isinstance(target_err, dict) else None) or "subagent_error"
                        err_msg_r = (
                            (target_err.get("message") if isinstance(target_err, dict) else None)
                            or "child session turn ended with outcome=failed"
                        )
                        inv["error_type"] = err_type_r
                        inv["error_preview"] = err_msg_r
                        failed_calls.append(
                            {
                                "step": step_idx,
                                "tool": "subagent",
                                "status": "error",
                                "exit_code": None,
                                "arg_preview": f"agent={inv.get('agent') or 'unknown'} child={cid}",
                                "child_session_id": cid,
                                "agent": inv.get("agent"),
                                "error_type": err_type_r,
                                "error_preview": err_msg_r,
                                "reconciled_from_child": True,
                            }
                        )
                        steps.append(
                            {
                                "step": step_idx,
                                "kind": "subagent_reconciled",
                                "agent": inv.get("agent"),
                                "child_session_id": cid,
                                "state": "error",
                                "outcome_class": "failed",
                                "failed": True,
                                "cancelled": False,
                                "error_type": err_type_r,
                                "error_preview": err_msg_r,
                            }
                        )
                    elif reconciled_cls == "cancelled":
                        inv["state"] = target_outcome or "cancelled"
                        err_msg_r = (
                            (target_err.get("message") if isinstance(target_err, dict) else None)
                            or "child session turn cancelled"
                        )
                        inv["error_preview"] = err_msg_r
                        steps.append(
                            {
                                "step": step_idx,
                                "kind": "subagent_reconciled",
                                "agent": inv.get("agent"),
                                "child_session_id": cid,
                                "state": inv["state"],
                                "outcome_class": "cancelled",
                                "failed": False,
                                "cancelled": True,
                                "error_preview": err_msg_r,
                            }
                        )
                    else:
                        inv["state"] = "completed"
                        steps.append(
                            {
                                "step": step_idx,
                                "kind": "subagent_reconciled",
                                "agent": inv.get("agent"),
                                "child_session_id": cid,
                                "state": "completed",
                                "outcome_class": "succeeded",
                                "failed": False,
                                "cancelled": False,
                            }
                        )

    # Deduplicated aggregate telemetry across all unique exported descendants (direct + deeper).
    total_child_tokens = 0
    total_child_cost = 0.0
    total_child_redactions = 0
    descendant_nested_instructions: list[dict] = []
    descendant_boundary_violations: list[dict] = []
    descendant_tool_failures: Counter[str] = Counter()
    descendant_bg_shell_failures: list[dict] = []
    descendant_bg_shell_cancellations: list[dict] = []
    descendant_subagent_failures: list[dict] = []
    descendant_subagent_cancellations: list[dict] = []
    descendant_session_errors: list[dict] = []
    for dsid, drec in unique_descendants.items():
        dtok = drec.get("tokens_total_policy")
        if _is_int(dtok):
            total_child_tokens += dtok
        dcost = drec.get("cost_usd")
        if _is_num(dcost):
            total_child_cost += float(dcost)
        dred = drec.get("redactions_total")
        if _is_int(dred):
            total_child_redactions += dred
        dnested = drec.get("nested_instructions_loaded") or []
        if isinstance(dnested, list) and dnested:
            descendant_nested_instructions.append(
                {"child_session_id": dsid, "agent": drec.get("agent"), "paths": list(dnested)}
            )
        if drec.get("workspace_boundary_ok") is False:
            descendant_boundary_violations.append(
                {
                    "child_session_id": dsid,
                    "agent": drec.get("agent"),
                    "location_directory": drec.get("location_directory"),
                }
            )
        d_by_tool = drec.get("tools_by_tool")
        if isinstance(d_by_tool, dict):
            for tname, trec in d_by_tool.items():
                if isinstance(trec, dict) and _is_int(trec.get("failed")) and trec["failed"] > 0:
                    descendant_tool_failures[str(tname)] += trec["failed"]
        for bgf in drec.get("background_shell_failures") or []:
            if isinstance(bgf, dict):
                descendant_bg_shell_failures.append({"child_session_id": dsid, **bgf})
        for bgc in drec.get("background_shell_cancellations") or []:
            if isinstance(bgc, dict):
                descendant_bg_shell_cancellations.append({"child_session_id": dsid, **bgc})
        for dsf in drec.get("subagent_failed_invocations") or []:
            if isinstance(dsf, dict):
                descendant_subagent_failures.append(dict(dsf))
        for dsc in drec.get("subagent_cancelled_invocations") or []:
            if isinstance(dsc, dict):
                descendant_subagent_cancellations.append(dict(dsc))
        d_serrs = [e for e in (drec.get("session_errors") or []) if isinstance(e, dict)]
        if d_serrs:
            for dse in d_serrs:
                descendant_session_errors.append(
                    {
                        "child_session_id": dsid,
                        "parent_session_id": drec.get("parent_session_id"),
                        "agent": dse.get("agent") or drec.get("agent"),
                        "source": dse.get("source"),
                        "type": dse.get("type"),
                        "status": dse.get("status"),
                        "message": dse.get("message"),
                    }
                )
        elif drec.get("outcome") == "failed":
            descendant_session_errors.append(
                {
                    "child_session_id": dsid,
                    "parent_session_id": drec.get("parent_session_id"),
                    "agent": drec.get("agent"),
                    "source": "session_outcome",
                    "type": None,
                    "status": None,
                    "message": "child session ended with outcome=failed (no message-level error recorded)",
                }
            )

    completed_sub_inv = sum(1 for inv in subagent_invocations if inv["outcome_class"] == "succeeded")
    failed_sub_inv = sum(1 for inv in subagent_invocations if inv["outcome_class"] == "failed")
    cancelled_sub_inv = sum(1 for inv in subagent_invocations if inv["outcome_class"] == "cancelled")
    pending_sub_inv = sum(1 for inv in subagent_invocations if inv["outcome_class"] == "pending")
    joined_sub_inv = sum(1 for inv in subagent_invocations if inv["outcome_class"] == "joined")

    unexported_child_ids = [cid for cid in linked_child_ids if cid not in child_summary_by_id]
    depth_truncated = any(
        isinstance(e, dict) and e.get("truncated") is True for e in scrubbed_child_errors
    ) or any(
        bool(drec.get("depth_truncated")) for drec in unique_descendants.values()
    )
    all_descendant_export_errors = list(scrubbed_child_errors)
    for drec in unique_descendants.values():
        for derr in drec.get("child_export_errors") or []:
            if isinstance(derr, dict) and derr not in all_descendant_export_errors:
                all_descendant_export_errors.append(derr)

    descendant_tree_complete = (
        not unexported_child_ids
        and not all_descendant_export_errors
        and not depth_truncated
        and all(
            bool(drec.get("descendant_tree_complete", True))
            and not (drec.get("unexported_child_session_ids") or [])
            for drec in unique_descendants.values()
        )
    )
    all_descendants_have_tokens = all(
        _is_int(drec.get("tokens_total_policy")) for drec in unique_descendants.values()
    )
    all_descendants_have_cost = all(
        _is_num(drec.get("cost_usd")) for drec in unique_descendants.values()
    )

    clean_turns = [
        {k: v for k, v in t.items() if k != "closed"}
        for t in turns
    ]

    combined_tokens_complete = (
        total_policy_tokens is not None
        and descendant_tree_complete
        and all_descendants_have_tokens
    )
    combined_cost_complete = (
        cost_usd is not None
        and descendant_tree_complete
        and all_descendants_have_cost
    )
    combined_policy_tokens = (
        total_policy_tokens + total_child_tokens
        if combined_tokens_complete
        else None
    )
    combined_cost_usd = (
        round(cost_usd + total_child_cost, 6)
        if combined_cost_complete
        else None
    )

    provider_id = model_raw.get("providerID") or model_raw.get("provider")
    model_id = model_raw.get("id")
    summary = {
        "schema_version": TRACE_SCHEMA_VERSION,
        "exported_at": datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
        "session_id": session_id,
        "parent_session_id": effective_parent_id,
        "is_child_session": effective_parent_id is not None,
        "title": info.get("title"),
        "agent": info.get("agent"),
        "outcome": info.get("outcome"),
        "location_directory": session_dir,
        "workspace_boundary_ok": boundary_ok,
        "model": {
            "provider": provider_id if isinstance(provider_id, str) else None,
            "id": model_id if isinstance(model_id, str) else None,
            "variant": model_raw.get("variant")
            if isinstance(model_raw.get("variant"), str)
            else None,
            "status": "verified"
            if isinstance(provider_id, str) and isinstance(model_id, str)
            else "unknown",
        },
        "measurements": {
            "tokens_input": {"value": input_tok, "status": "verified" if input_tok is not None else "unknown"},
            "tokens_output": {"value": output_tok, "status": "verified" if output_tok is not None else "unknown"},
            "tokens_reasoning": {"value": reasoning_tok, "status": "verified" if reasoning_tok is not None else "unknown"},
            "tokens_cache_read": {"value": cache_read, "status": "verified" if cache_read is not None else "unknown"},
            "tokens_cache_write": {"value": cache_write, "status": "verified" if cache_write is not None else "unknown"},
            "tokens_total_policy": {
                "value": total_policy_tokens,
                "status": "verified" if total_policy_tokens is not None else "unknown",
            },
            "tokens_combined_policy": {
                "value": combined_policy_tokens,
                "status": "verified" if combined_policy_tokens is not None else "unknown",
            },
            "cost_usd": {
                "value": cost_usd,
                "status": "verified" if cost_usd is not None else "unknown",
            },
            "cost_combined_usd": {
                "value": combined_cost_usd,
                "status": "verified" if combined_cost_usd is not None else "unknown",
            },
            "wall_clock_seconds": {
                "value": wall_seconds,
                "status": "verified" if wall_seconds is not None else "unknown",
            },
            "assistant_steps": {"value": assistant_steps, "status": "verified"},
            "compactions": {"value": compaction_count, "status": "verified"},
        },
        "turns": clean_turns,
        "activation": {
            "skills_loaded": sorted(set(skills_loaded)),
            "skill_load_count": len(skills_loaded),
            "subagents_invoked": sorted(set(subagents_invoked)),
            "subagent_call_count": len(subagents_invoked),
            "instructions_loaded": instructions_loaded,
            "nested_instructions_loaded": nested_instructions_loaded,
        },
        "tools": {
            "total_calls": sum(v["calls"] for v in tool_totals.values()),
            "total_succeeded": sum(v["succeeded"] for v in tool_totals.values()),
            "total_failed": sum(v["failed"] for v in tool_totals.values()),
            "total_cancelled": sum(v["cancelled"] for v in tool_totals.values()),
            "total_pending": sum(v["pending"] for v in tool_totals.values()),
            "total_joined": sum(v.get("joined", 0) for v in tool_totals.values()),
            "by_tool": dict(sorted(tool_totals.items())),
        },
        "subagents": {
            "total_invocations": len(subagent_invocations),
            "completed_invocations": completed_sub_inv,
            "failed_invocations": failed_sub_inv,
            "cancelled_invocations": cancelled_sub_inv,
            "pending_invocations": pending_sub_inv,
            "joined_invocations": joined_sub_inv,
            "unique_child_session_ids": linked_child_ids,
            "unexported_child_session_ids": unexported_child_ids,
            "exported_child_sessions": len(child_summaries),
            "exported_descendant_sessions": len(unique_descendants),
            "descendant_tree_complete": descendant_tree_complete,
            "depth_truncated": depth_truncated,
            "child_export_errors": all_descendant_export_errors,
            "total_child_policy_tokens": total_child_tokens,
            "total_child_cost_usd": round(total_child_cost, 6),
            "total_child_redactions": total_child_redactions,
            "descendant_nested_instructions": descendant_nested_instructions,
            "descendant_boundary_violations": descendant_boundary_violations,
            "descendant_tool_failures_by_tool": dict(sorted(descendant_tool_failures.items())),
            "descendant_background_shell_failures": descendant_bg_shell_failures,
            "descendant_background_shell_cancellations": descendant_bg_shell_cancellations,
            "descendant_subagent_failures": descendant_subagent_failures,
            "descendant_subagent_cancellations": descendant_subagent_cancellations,
            "descendant_session_errors": descendant_session_errors,
            "invocations": subagent_invocations,
            "children": child_summaries,
            "descendant_summaries": list(unique_descendants.values()),
        },
        "session_errors": session_errors,
        "background_shell_failures": background_shell_failures,
        "background_shell_cancellations": background_shell_cancellations,
        "pending_background_shells": pending_background_shells,
        "files_read_count": len(set(files_read)),
        "files_edited": sorted(set(files_edited)),
        "failed_calls_total": len(failed_calls),
        "failed_calls": failed_calls[:100],
        "sanitization": {
            "redactions_total": sum(redaction_counts.values()),
            "by_pattern": dict(sorted(redaction_counts.items())),
        },
    }
    return summary, steps, sanitized


def analyze_session_tree(
    root_payload: dict,
    all_child_payloads: dict[str, dict],
    *,
    canonical_root: Path = CANONICAL_WORKSPACE_ROOT,
    child_export_errors: list[dict] | None = None,
) -> tuple[dict, list[dict], dict, dict[str, dict]]:
    """Recursively analyze a session and its reachable descendant tree bottom-up.

    Returns `(root_summary, root_steps, root_sanitized, direct_child_bundle_tree)`
    where each entry in `direct_child_bundle_tree` has shape:
    `{"summary": ..., "steps": ..., "raw": ..., "children": {...}}`.
    """
    info = root_payload.get("info") if isinstance(root_payload.get("info"), dict) else {}
    root_sid = info.get("id") if isinstance(info.get("id"), str) else None
    all_errors = list(child_export_errors or [])
    errors_by_parent: dict[str | None, list[dict]] = {}
    unscoped_errors: list[dict] = []
    for err in all_errors:
        if isinstance(err, dict) and err.get("parent_session_id"):
            errors_by_parent.setdefault(err["parent_session_id"], []).append(err)
        else:
            unscoped_errors.append(err)

    analyzed_cache: dict[str, tuple[dict, list[dict], dict, dict[str, dict]]] = {}

    def _build_node(
        payload: dict,
        caller_parent_id: str | None,
        stack: set[str],
    ) -> tuple[dict, list[dict], dict, dict[str, dict]]:
        ninfo = payload.get("info") if isinstance(payload.get("info"), dict) else {}
        nid = ninfo.get("id") if isinstance(ninfo.get("id"), str) else None
        if nid and nid in analyzed_cache:
            return analyzed_cache[nid]

        next_stack = set(stack)
        if nid:
            next_stack.add(nid)

        direct_linked = _extract_linked_child_ids(payload)
        direct_tree: dict[str, dict] = {}
        direct_summaries: dict[str, dict] = {}
        for cid in direct_linked:
            if cid in next_stack or cid not in all_child_payloads:
                continue
            csum, csteps, craw, csub = _build_node(
                all_child_payloads[cid], nid, next_stack
            )
            direct_tree[cid] = {
                "summary": csum,
                "steps": csteps,
                "raw": craw,
                "children": csub,
            }
            direct_summaries[cid] = csum

        node_errors = list(errors_by_parent.get(nid, []))
        if caller_parent_id is None:
            # Attach unscoped errors and any nested export errors from unreached parents at root.
            node_errors.extend(unscoped_errors)
            for pid, perrs in errors_by_parent.items():
                if pid != nid and pid not in all_child_payloads:
                    node_errors.extend(perrs)

        nsum, nsteps, nraw = analyze_session(
            payload,
            canonical_root=canonical_root,
            preanalyzed_children=direct_summaries or None,
            child_export_errors=node_errors or None,
            parent_session_id=caller_parent_id,
        )
        result = (nsum, nsteps, nraw, direct_tree)
        if nid:
            analyzed_cache[nid] = result
        return result

    return _build_node(root_payload, None, set())


def _safe_write_bytes(path: Path, data: bytes, mode: int = 0o644) -> None:
    """Write bytes refusing pre-existing target symlinks and symlink ancestors."""
    if path.is_symlink() or any(p.is_symlink() for p in path.parents):
        raise ValueError(f"refusing to write trace file through symlink: {path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags, mode)
    except OSError as exc:
        raise ValueError(f"refusing to write trace file {path}: {exc}") from exc
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fchmod(handle.fileno(), mode)
    except Exception:
        raise


def write_trace_bundle(
    out_dir: Path,
    summary: dict,
    steps: list[dict],
    sanitized_raw: dict,
    *,
    include_raw: bool = True,
    child_bundles: dict[str, Any] | None = None,
) -> dict[str, str]:
    if out_dir.is_symlink() or any(p.is_symlink() for p in out_dir.parents):
        raise ValueError(f"refusing to write trace bundle through symlink: {out_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)
    hashes: dict[str, str] = {}

    summary_with_hashes = json.loads(json.dumps(summary))

    if child_bundles:
        children_dir = out_dir / "children"
        if children_dir.is_symlink():
            raise ValueError(f"refusing to write child traces through symlink: {children_dir}")
        children_dir.mkdir(parents=True, exist_ok=True)
        child_rel_map: dict[str, str] = {}
        descendant_rel_map: dict[str, str] = {}
        for child_id, entry in sorted(child_bundles.items()):
            if not _is_safe_session_id(child_id):
                raise ValueError(f"refusing unsafe child session_id: {child_id!r}")
            if isinstance(entry, dict):
                csum = entry["summary"]
                csteps = entry["steps"]
                craw = entry["raw"]
                csub = entry.get("children") or None
            else:
                csum, csteps, craw = entry
                csub = None
            cdir = children_dir / child_id
            chashes = write_trace_bundle(
                cdir,
                csum,
                csteps,
                craw,
                include_raw=include_raw,
                child_bundles=csub,
            )
            for fname, digest in chashes.items():
                rel_key = f"children/{child_id}/{fname}"
                hashes[rel_key] = digest
                # Track relative summary.json paths for all exported depths.
                if fname == "summary.json":
                    child_rel_map[child_id] = rel_key
                    descendant_rel_map.setdefault(child_id, rel_key)
                elif fname.endswith("/summary.json"):
                    parts = fname.split("/")
                    if len(parts) >= 3 and parts[-1] == "summary.json" and parts[-3] == "children":
                        descendant_rel_map.setdefault(parts[-2], rel_key)
        sub_out = summary_with_hashes.get("subagents") or {}
        for child_rec in sub_out.get("children") or []:
            cid = child_rec.get("session_id")
            if cid in child_rel_map:
                child_rec["bundle_relpath"] = child_rel_map[cid]
        for desc_rec in sub_out.get("descendant_summaries") or []:
            dsid = desc_rec.get("session_id")
            if dsid in descendant_rel_map:
                desc_rec["bundle_relpath"] = descendant_rel_map[dsid]

    steps_bytes = "".join(
        json.dumps(step, ensure_ascii=False, separators=(",", ":")) + "\n"
        for step in steps
    ).encode("utf-8")
    steps_path = out_dir / "steps.jsonl"
    _safe_write_bytes(steps_path, steps_bytes, 0o644)
    hashes["steps.jsonl"] = _sha256_bytes(steps_bytes)

    if include_raw:
        raw_bytes = (
            json.dumps(sanitized_raw, indent=2, ensure_ascii=False) + "\n"
        ).encode("utf-8")
        raw_path = out_dir / "raw_sanitized.json"
        _safe_write_bytes(raw_path, raw_bytes, 0o644)
        hashes["raw_sanitized.json"] = _sha256_bytes(raw_bytes)

    summary_with_hashes["bundle_sha256"] = dict(sorted(hashes.items()))
    summary_bytes = (
        json.dumps(summary_with_hashes, indent=2, ensure_ascii=False) + "\n"
    ).encode("utf-8")
    summary_path = out_dir / "summary.json"
    _safe_write_bytes(summary_path, summary_bytes, 0o644)
    hashes["summary.json"] = _sha256_bytes(summary_bytes)
    return hashes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--session-id", help="OpenCode session ID to export via CLI.")
    src.add_argument("--input", help="Existing OpenCode session export JSON file.")
    parser.add_argument(
        "--out-dir",
        required=True,
        help="Output directory for summary.json, steps.jsonl, and raw_sanitized.json.",
    )
    parser.add_argument(
        "--root",
        default=None,
        help="Canonical workspace root used for boundary checks.",
    )
    parser.add_argument(
        "--no-raw",
        action="store_true",
        help="Omit raw_sanitized.json (write only summary.json and steps.jsonl).",
    )
    parser.add_argument(
        "--no-children",
        action="store_true",
        help="Skip exporting linked child subagent sessions via OpenCode CLI.",
    )
    parser.add_argument(
        "--max-depth",
        type=int,
        default=4,
        help="Maximum recursive depth for exporting linked child sessions (default: 4).",
    )
    parser.add_argument(
        "--child-input",
        action="append",
        default=[],
        help="Optional pre-exported child session JSON file (repeatable; useful with --input).",
    )
    args = parser.parse_args()

    if args.max_depth < 0:
        print("ERROR: --max-depth must be >= 0", file=sys.stderr)
        return 2

    canonical_root = (
        Path(args.root).resolve() if args.root else CANONICAL_WORKSPACE_ROOT
    )
    if args.input:
        in_path = Path(args.input)
        if in_path.is_symlink() or not in_path.is_file():
            print(f"ERROR: invalid input file: {in_path}", file=sys.stderr)
            return 2
        try:
            payload = json.loads(in_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"ERROR: cannot parse session JSON: {exc}", file=sys.stderr)
            return 2
    else:
        payload, err = _export_session_via_cli(args.session_id, canonical_root)
        if err or payload is None:
            print(f"ERROR: {err}", file=sys.stderr)
            return 1

    if not isinstance(payload, dict):
        print("ERROR: session export must be a JSON object", file=sys.stderr)
        return 2

    parent_info = payload.get("info") if isinstance(payload.get("info"), dict) else {}
    parent_sid = parent_info.get("id") if isinstance(parent_info.get("id"), str) else None

    child_payloads: dict[str, dict] = {}
    child_export_errors: list[dict] = []
    for raw_child_path in args.child_input:
        cpath = Path(raw_child_path)
        if cpath.is_symlink() or not cpath.is_file():
            print(f"ERROR: invalid --child-input file: {cpath}", file=sys.stderr)
            return 2
        try:
            cpayload = json.loads(cpath.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"ERROR: cannot parse --child-input JSON {cpath}: {exc}", file=sys.stderr)
            return 2
        if not isinstance(cpayload, dict):
            print(f"ERROR: --child-input {cpath} must be a JSON object", file=sys.stderr)
            return 2
        cinfo = cpayload.get("info")
        if not isinstance(cinfo, dict):
            print(f"ERROR: --child-input {cpath} missing info object", file=sys.stderr)
            return 2
        cid = cinfo.get("id")
        if not _is_safe_session_id(cid):
            print(f"ERROR: --child-input {cpath} missing safe info.id", file=sys.stderr)
            return 2
        if parent_sid and cid == parent_sid:
            print(f"ERROR: --child-input {cpath} references the parent session itself ({cid})", file=sys.stderr)
            return 2
        child_payloads[cid] = cpayload

    if args.session_id and not args.no_children:
        cli_children, cli_errors = collect_child_payloads(
            payload, canonical_root, max_depth=args.max_depth
        )
        for cid, cpayload in cli_children.items():
            if cid != parent_sid:
                child_payloads.setdefault(cid, cpayload)
        child_export_errors.extend(cli_errors)

    summary, steps, sanitized, child_tree = analyze_session_tree(
        payload,
        child_payloads,
        canonical_root=canonical_root,
        child_export_errors=child_export_errors,
    )

    out_dir = Path(args.out_dir)
    if not out_dir.is_absolute():
        out_dir = canonical_root / out_dir
    try:
        hashes = write_trace_bundle(
            out_dir,
            summary,
            steps,
            sanitized,
            include_raw=not args.no_raw,
            child_bundles=child_tree or None,
        )
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(
        f"OK: exported trace bundle to {out_dir} "
        f"(session={summary['session_id']}, steps={len(steps)}, "
        f"tokens={summary['measurements']['tokens_total_policy']['value']}, "
        f"cost_usd={summary['measurements']['cost_usd']['value']}, "
        f"skills={summary['activation']['skills_loaded']}, "
        f"boundary_ok={summary['workspace_boundary_ok']}, "
        f"redactions={summary['sanitization']['redactions_total']}, "
        f"subagent_failed={summary['subagents']['failed_invocations']}, "
        f"children_exported={summary['subagents']['exported_descendant_sessions']}, "
        f"session_errors={len(summary['session_errors'])})"
    )
    for name, digest in sorted(hashes.items()):
        print(f"{digest}  {name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
