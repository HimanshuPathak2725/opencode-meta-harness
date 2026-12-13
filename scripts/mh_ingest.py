#!/usr/bin/env python3
"""Crash-resilient, idempotent EpisodeRecord ingestion into trusted M3 state (v0.8.0-M1).

Ingests untrusted session sources — OpenCode session exports (via export-trace.py)
and/or durable incremental plugin spools (~/.local/state/opencode/harness-spool/) —
into immutable, hash-chained, Ed25519-checkpointed EpisodeRecords under
~/.local/state/meta-harness/episodes/ep-<session_id>/.

Core invariants:
- Treats spools and traces strictly as untrusted ingestion inputs: refuses
  symlinks, tolerates truncated crash lines, cross-checks on-disk RUN.json
  hashes against spool-time evidence snapshots, and applies full recursive
  defense-in-depth DLP scrubbing before trusted persistence.
- Strictly separates environmental/infrastructure failures (HTTP 429/5xx,
  provider content filters, upstream invalid-request errors, OOM/SIGKILL,
  server restarts, user aborts) from agent-originated mistakes.
- Idempotent re-ingestion: identical canonical content produces a zero-write
  no-op; newly arrived turns/children increment `ingestion_revision` atomically.
- Bidirectional, duplicate-free parent <-> child session linkage regardless of
  ingestion order.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

import baseline_common  # noqa: E402
import history_validation  # noqa: E402
import mh_state  # noqa: E402

SCHEMA_VERSION = "1.0.0"
CANONICAL_WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
SAFE_SESSION_ID_RE = re.compile(r"^ses_[A-Za-z0-9_-]{4,120}$")

# Markers that indicate an environmental / infrastructure / provider failure
# rather than an agent reasoning or action mistake.
ENV_ERROR_TYPE_MARKERS = (
    "provider.free-limit",
    "provider.content-filter",
    "provider.invalid-request",
    "provider.no-route",
    "provider.rate-limit",
    "provider.overloaded",
    "provider.unavailable",
    "freeusagelimiterror",
    "resource_exhausted",
    "rate_limit_exceeded",
    "aborted",
    "background_shell_cancelled",
)

ENV_ERROR_TEXT_RE = re.compile(
    r"(?i)(?:"
    r"FreeUsageLimitError|Free usage limit reached|RESOURCE_EXHAUSTED|"
    r"rate_limit_exceeded|Too Many Requests|\bHTTP\s*(?:429|500|502|503|504)\b|"
    r"provider\.content-filter|provider\.free-limit|provider\.invalid-request|"
    r"Requests ending with a model turn are not supported|"
    r"Command cancelled because the server restarted|"
    r"\bECONNRESET\b|\bECONNREFUSED\b|\bETIMEDOUT\b|\bENOTFOUND\b|Connection reset by peer|"
    r"Temporary failure in name resolution|Name or service not known|Could not resolve host|"
    r"No space left on device|\bENOSPC\b|"
    r"bwrap:\s*(?:execvp|Can't|setting up)|"
    r"Projects\s*\(classic\)\s*is\s*being\s*deprecated|GraphQL:.*deprecated|"
    r"\[TIMEOUT\]|timed out after \d+s|"
    r"Cannot allocate memory|MemoryError|SIGKILL|Killed\b|Out of memory|"
    r"std::bad_alloc|failed to map segment|"
    r"Step interrupted"
    r")"
)

HYPOTHESIS_VERDICT_RE = re.compile(
    r"(?im)^\s*HYPOTHESIS_VERDICT\s*:\s*(FALSIFIED|SUPPORTED|CONFIRMED|INCONCLUSIVE|PROBE_ERROR)\b"
)

POLICY_ERROR_TYPE_MARKERS = (
    "permission.rejected",
    "policy.denied",
)

POLICY_ERROR_TEXT_RE = re.compile(
    r"(?i)(?:Permission denied:|Blocked by configuration policy|Blocked by .* policy)"
)

ABORT_MARKERS = ("aborted", "interrupted", "cancelled", "canceled")
QUOTA_OR_PROVIDER_STATUSES = {429, 500, 502, 503, 504, 529}


def _is_policy_or_permission_block(
    *,
    error_type: str | None = None,
    message: str | None = None,
) -> bool:
    et = (error_type or "").strip().lower()
    if any(m in et for m in POLICY_ERROR_TYPE_MARKERS):
        return True
    if message and POLICY_ERROR_TEXT_RE.search(message):
        return True
    return False


def _export_session_tree_via_cli(
    et_mod: Any,
    session_id: str,
    canonical_root: Path,
) -> tuple[dict[str, Any] | None, dict[str, dict[str, Any]], list[dict[str, Any]]]:
    """Export root session + BFS child sessions using export-trace.py's real CLI helpers."""
    root_payload, err = et_mod._export_session_via_cli(session_id, canonical_root)
    if err or not isinstance(root_payload, dict):
        return None, {}, []
    child_payloads, child_errors = et_mod.collect_child_payloads(
        root_payload, canonical_root
    )
    return root_payload, child_payloads, child_errors


def _extract_msg_text(msg: dict[str, Any]) -> str:
    direct = msg.get("text")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()
    chunks: list[str] = []
    for key in ("content", "parts"):
        arr = msg.get(key)
        if isinstance(arr, list):
            for part in arr:
                if isinstance(part, dict) and part.get("type") == "text" and isinstance(part.get("text"), str):
                    t = part["text"].strip()
                    if t:
                        chunks.append(t)
    return "\n".join(chunks).strip()


def _extract_task_context(
    root_payload: dict[str, Any] | None,
    spool_events: list[dict[str, Any]],
    et_mod: Any,
    dlp_counts: Counter[str],
) -> dict[str, Any]:
    """Extract bounded, DLP-scrubbed task prompt and final assistant synthesis for M2 learning."""
    first_prompt: str | None = None
    final_assistant: str | None = None
    user_turn_count = 0

    if isinstance(root_payload, dict) and isinstance(root_payload.get("messages"), list):
        for msg in root_payload["messages"]:
            if not isinstance(msg, dict):
                continue
            mtype = msg.get("type")
            if mtype == "user":
                user_turn_count += 1
                if first_prompt is None:
                    txt = _extract_msg_text(msg)
                    if txt:
                        first_prompt = txt[:1200]
            elif mtype == "assistant":
                txt = _extract_msg_text(msg)
                if txt:
                    final_assistant = txt[:1200]

    if first_prompt is None:
        for ev in spool_events:
            if ev.get("event_type") == "prompt_admitted" and isinstance(ev.get("prompt_preview"), str):
                cand = ev["prompt_preview"].strip()
                if cand:
                    first_prompt = cand[:1200]
                    break
    if user_turn_count == 0:
        user_turn_count = sum(1 for ev in spool_events if ev.get("event_type") == "prompt_admitted")

    return et_mod.scrub_value(
        {
            "first_user_prompt_preview": first_prompt,
            "user_turn_count": user_turn_count,
            "final_assistant_preview": final_assistant,
        },
        dlp_counts,
    )


def _load_export_trace_module():
    spec = importlib.util.spec_from_file_location(
        "export_trace_m1",
        Path(__file__).resolve().parent / "export-trace.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def default_spool_dir() -> Path:
    override = os.environ.get("HARNESS_SPOOL_DIR")
    if override and override.strip():
        return Path(override.strip()).expanduser()
    return Path.home() / ".local" / "state" / "opencode" / "harness-spool"


def _is_safe_session_id(sid: Any) -> bool:
    return isinstance(sid, str) and bool(SAFE_SESSION_ID_RE.fullmatch(sid))


def _pid_is_alive(pid: Any) -> bool:
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        # Process exists under another user.
        return True
    except OSError:
        return False


def _epoch_ms_to_iso(ms: Any) -> str | None:
    if not isinstance(ms, (int, float)) or isinstance(ms, bool) or ms <= 0:
        return None
    sec = ms / 1000.0 if ms > 1e11 else float(ms)
    return (
        datetime.fromtimestamp(sec, tz=timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _is_environmental_error(
    *,
    error_type: str | None = None,
    status: int | None = None,
    message: str | None = None,
    exit_code: int | None = None,
) -> bool:
    et = (error_type or "").strip().lower()
    if any(marker in et for marker in ENV_ERROR_TYPE_MARKERS):
        return True
    if isinstance(status, int) and not isinstance(status, bool) and status in QUOTA_OR_PROVIDER_STATUSES:
        return True
    if exit_code in {-9, -15, 124, 137, 143}:
        return True
    if message and ENV_ERROR_TEXT_RE.search(message):
        return True
    return False


def _read_spool_session(
    spool_session_dir: Path,
    et_mod: Any,
    dlp_counts: Counter[str],
) -> dict[str, Any]:
    """Read an untrusted spool session directory safely, tolerating truncated crash lines."""
    mh_state.assert_no_symlinks(spool_session_dir, "spool session directory")
    meta: dict[str, Any] = {}
    meta_path = spool_session_dir / "meta.json"
    if meta_path.exists():
        raw_meta = mh_state.read_bytes_nofollow(meta_path).decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw_meta)
            if isinstance(parsed, dict):
                meta = et_mod.scrub_value(parsed, dlp_counts)
        except json.JSONDecodeError:
            meta = {"meta_parse_error": True}

    events: list[dict[str, Any]] = []
    truncated_lines = 0
    ev_path = spool_session_dir / "events.jsonl"
    raw_lines_scrubbed: list[str] = []
    if ev_path.exists():
        raw_text = mh_state.read_bytes_nofollow(ev_path).decode("utf-8", errors="replace")
        for line in raw_text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                truncated_lines += 1
                continue
            if not isinstance(obj, dict):
                truncated_lines += 1
                continue
            clean_obj = et_mod.scrub_value(obj, dlp_counts)
            events.append(clean_obj)
            raw_lines_scrubbed.append(
                json.dumps(clean_obj, ensure_ascii=False, separators=(",", ":"))
            )

    last_mtime = 0.0
    for p in (ev_path, meta_path):
        if p.exists() and not p.is_symlink():
            last_mtime = max(last_mtime, p.stat().st_mtime)

    return {
        "present": ev_path.exists() or meta_path.exists(),
        "meta": meta,
        "events": events,
        "truncated_lines": truncated_lines,
        "scrubbed_jsonl": ("\n".join(raw_lines_scrubbed) + "\n") if raw_lines_scrubbed else "",
        "last_mtime": last_mtime,
    }


def _cross_check_run_evidence(
    spool_events: list[dict[str, Any]],
    workspace_root: Path | None,
    et_mod: Any,
    dlp_counts: Counter[str],
    *,
    lab_root: Path | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Extract preserved RUN.json snapshots from spool and cross-check on-disk integrity."""
    preserved: list[dict[str, Any]] = []
    warnings: list[str] = []
    seen_ids: set[str] = set()

    env_lab_root_raw = os.environ.get("HARNESS_LAB_ROOT", "").strip()
    effective_ext_lab_root: Path | None = (
        lab_root.expanduser().resolve()
        if lab_root is not None
        else (Path(env_lab_root_raw).expanduser().resolve() if env_lab_root_raw else None)
    )

    for ev in spool_events:
        if ev.get("event_type") != "run_evidence":
            continue
        rec = ev.get("run_record") if isinstance(ev.get("run_record"), dict) else {}
        rel_path = ev.get("run_json_path") or rec.get("run_json_path")
        run_id = str(rec.get("run_id") or ev.get("run_id") or f"run-{len(preserved) + 1}")
        if run_id in seen_ids:
            continue
        seen_ids.add(run_id)

        spool_sha = ev.get("run_json_sha256")
        is_external_root = bool(ev.get("lab_root_external", False))
        check_root = effective_ext_lab_root if is_external_root else workspace_root
        disk_status = "external_lab_root_unchecked" if is_external_root else "unchecked"
        disk_sha: str | None = None
        if isinstance(rel_path, str) and check_root is not None and baseline_common.safe_relative(rel_path):
            disk_path = check_root / rel_path
            if disk_path.is_symlink():
                disk_status = "symlink_rejected"
                warnings.append(f"on-disk RUN.json is a symlink: {rel_path}")
            elif not disk_path.is_file():
                if is_external_root:
                    disk_status = "external_lab_root_unchecked"
                else:
                    disk_status = "missing_on_disk"
                    warnings.append(f"post_exec_run_json_missing: {rel_path}")
            else:
                try:
                    raw_disk = mh_state.read_bytes_nofollow(disk_path)
                    disk_sha = history_validation.sha256_bytes(raw_disk)
                    if isinstance(spool_sha, str) and spool_sha != disk_sha:
                        disk_status = "modified_after_exec"
                        warnings.append(
                            f"post_exec_run_json_modified: {rel_path} "
                            f"(spool_sha={spool_sha[:12]} vs disk_sha={disk_sha[:12]})"
                        )
                    else:
                        disk_status = "verified_unchanged"
                except (OSError, mh_state.StateBoundaryError) as exc:
                    disk_status = "read_error"
                    warnings.append(f"on-disk RUN.json unreadable ({rel_path}): {exc}")

        clean_rec = et_mod.scrub_value(rec, dlp_counts)
        full_stdout = str(clean_rec.get("stdout_preview") or "")
        # Preserve BOTH head and tail so pytest summary lines at the tail of long runs survive!
        stdout_prev = (
            full_stdout[:1200] + "\n...[truncated]...\n" + full_stdout[-1200:]
            if len(full_stdout) > 2500
            else full_stdout
        )
        full_stderr = str(clean_rec.get("stderr_preview") or "")
        stderr_prev = (
            full_stderr[:600] + "\n...[truncated]...\n" + full_stderr[-600:]
            if len(full_stderr) > 1300
            else full_stderr
        )
        raw_verdict = clean_rec.get("hypothesis_verdict")
        parsed_verdict: str | None = (
            str(raw_verdict).strip().lower()
            if isinstance(raw_verdict, str) and raw_verdict.strip()
            else None
        )
        if parsed_verdict is None:
            # Parse explicit HYPOTHESIS_VERDICT: lines from FULL stdout ONLY (never stderr or bare Verdict:).
            # If conflicting verdicts appear (e.g. both FALSIFIED and SUPPORTED), mark conflicting.
            matches = [m.group(1).lower() for m in HYPOTHESIS_VERDICT_RE.finditer(full_stdout)]
            if matches:
                has_falsified = "falsified" in matches
                has_supported = bool({"supported", "confirmed"} & set(matches))
                parsed_verdict = "conflicting" if (has_falsified and has_supported) else matches[-1]
        preserved.append(
            {
                "run_id": run_id,
                "call_id": ev.get("call_id"),
                "captured_at": ev.get("ts"),
                "step": ev.get("step"),
                "tool": ev.get("tool") or "lab_exec",
                "run_json_path": rel_path,
                "spool_sha256": spool_sha,
                "disk_sha256": disk_sha,
                "disk_integrity": disk_status,
                "exit_code": clean_rec.get("exit_code"),
                "timed_out": bool(clean_rec.get("timed_out", False)),
                "target": clean_rec.get("target"),
                "target_head_sha": clean_rec.get("target_head_sha"),
                "hypothesis": clean_rec.get("hypothesis"),
                "hypothesis_verdict": parsed_verdict,
                "investigation": clean_rec.get("investigation"),
                "command": clean_rec.get("inline_code_preview") or clean_rec.get("command") or clean_rec.get("script"),
                "script_sha256": clean_rec.get("script_sha256"),
                "sandbox": clean_rec.get("sandbox"),
                "stdout_preview": stdout_prev,
                "stderr_preview": stderr_prev,
            }
        )
    return preserved, warnings


def _extract_spool_steps(spool_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build normalized step records from spool events when OpenCode export is unavailable."""
    steps: list[dict[str, Any]] = []
    idx = 0
    for ev in spool_events:
        etype = ev.get("event_type")
        if etype == "tool_after":
            idx += 1
            status = str(ev.get("status") or "unknown")
            exit_code = ev.get("exit_code")
            err_msg = ev.get("error_message")
            failed = status == "error" or (
                isinstance(exit_code, int) and not isinstance(exit_code, bool) and exit_code != 0
            )
            steps.append(
                {
                    "step": idx,
                    "kind": "tool",
                    "call_id": ev.get("call_id"),
                    "turn_step": ev.get("step"),
                    "agent": ev.get("agent"),
                    "tool": ev.get("tool"),
                    "status": status,
                    "outcome_class": "failed" if failed else "succeeded",
                    "exit_code": exit_code,
                    "arg_preview": str(ev.get("input_preview") or "")[:240],
                    "failed": failed,
                    "error_type": ev.get("error_type"),
                    "error_preview": str(err_msg or "")[:240] if err_msg else None,
                    "source": "spool",
                }
            )
        elif etype == "provider_retry":
            idx += 1
            steps.append(
                {
                    "step": idx,
                    "kind": "provider_retry",
                    "turn_step": ev.get("step"),
                    "agent": ev.get("agent"),
                    "tool": None,
                    "status": "error",
                    "outcome_class": "failed",
                    "exit_code": None,
                    "failed": True,
                    "error_type": ev.get("error_type"),
                    "error_status": ev.get("error_status"),
                    "error_preview": str(ev.get("error_message") or "")[:240],
                    "attempt": ev.get("attempt"),
                    "source": "spool",
                }
            )
    return steps


def _classify_failures_and_windows(
    *,
    export_summary: dict[str, Any] | None,
    steps: list[dict[str, Any]],
    spool_events: list[dict[str, Any]],
    run_evidence: list[dict[str, Any]],
    lifecycle_status: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Extract typed failure_events (environment vs agent) and deterministic Transition Windows."""
    failure_events: list[dict[str, Any]] = []
    windows: list[dict[str, Any]] = []
    seen_env_keys: set[tuple[str, str]] = set()

    def add_failure(
        *,
        category: str,
        origin: str,
        step_range: list[int | None],
        summary: str,
        evidence_refs: list[str] | None = None,
        eligible_for_agent_mistake_learning: bool | None = None,
        raw_error_type: str | None = None,
    ) -> None:
        eligible = (
            eligible_for_agent_mistake_learning
            if eligible_for_agent_mistake_learning is not None
            else (origin == "agent")
        )
        failure_events.append(
            {
                "event_idx": len(failure_events) + 1,
                "category": category,
                "origin": origin,
                "eligible_for_agent_mistake_learning": eligible,
                "step_range": step_range,
                "summary": summary[:320],
                "raw_error_type": raw_error_type,
                "evidence_refs": list(evidence_refs or []),
            }
        )

    # 1. Environmental session errors from authoritative export.
    if export_summary:
        for serr in export_summary.get("session_errors") or []:
            if not isinstance(serr, dict):
                continue
            etype = str(serr.get("type") or "")
            status = serr.get("status")
            msg = str(serr.get("message") or "")
            key = (etype, msg[:80])
            if key in seen_env_keys:
                continue
            seen_env_keys.add(key)
            add_failure(
                category="environmental_failure",
                origin="environment",
                step_range=[None, None],
                summary=f"Session error ({etype or 'unknown'}, status={status}): {msg}",
                raw_error_type=etype or None,
                eligible_for_agent_mistake_learning=False,
            )
        for bgc in export_summary.get("background_shell_cancellations") or []:
            if isinstance(bgc, dict):
                add_failure(
                    category="environmental_failure",
                    origin="environment",
                    step_range=[None, None],
                    summary=f"Background shell cancelled: {bgc.get('error_preview') or bgc.get('status')}",
                    raw_error_type=str(bgc.get("error_type") or "background_shell_cancelled"),
                    eligible_for_agent_mistake_learning=False,
                )
        for bgf in export_summary.get("background_shell_failures") or []:
            if not isinstance(bgf, dict):
                continue
            is_env = _is_environmental_error(
                error_type=str(bgf.get("error_type") or ""),
                message=str(bgf.get("error_preview") or ""),
                exit_code=bgf.get("exit_code"),
            ) or bgf.get("exit_code") == 124
            add_failure(
                category="environmental_failure" if is_env else "agent_action_mistake",
                origin="environment" if is_env else "agent",
                step_range=[None, None],
                summary=f"Background shell exit={bgf.get('exit_code')}: {bgf.get('error_preview') or ''}",
                raw_error_type=str(bgf.get("error_type") or "background_shell_exit"),
                eligible_for_agent_mistake_learning=not is_env,
            )

    # 2. Environmental provider retry errors captured live in spool.
    retry_steps: list[int] = []
    for ev in spool_events:
        if ev.get("event_type") == "provider_retry":
            etype = str(ev.get("error_type") or "provider_error")
            status = ev.get("error_status")
            msg = str(ev.get("error_message") or "")
            s_num = ev.get("step") if isinstance(ev.get("step"), int) else None
            if s_num is not None:
                retry_steps.append(s_num)
            key = (etype, msg[:80])
            if key not in seen_env_keys:
                seen_env_keys.add(key)
                add_failure(
                    category="environmental_failure",
                    origin="environment",
                    step_range=[s_num, s_num],
                    summary=f"Provider retry error ({etype}, status={status}, attempt={ev.get('attempt')}): {msg}",
                    raw_error_type=etype,
                    eligible_for_agent_mistake_learning=False,
                )
    if retry_steps:
        windows.append(
            {
                "window_id": f"tw-{len(windows) + 1:02d}",
                "kind": "environmental_interruption",
                "origin": "environment",
                "step_range": [min(retry_steps), max(retry_steps)],
                "run_json_refs": [],
            }
        )

    # 3. Crash / abort lifecycle classification (environmental, never agent mistake).
    if lifecycle_status in {"crashed_timeout_or_oom", "crashed_provider_or_quota", "aborted_user"}:
        if not any(f["category"] == "environmental_failure" for f in failure_events):
            add_failure(
                category="environmental_failure",
                origin="environment",
                step_range=[None, None],
                summary=f"Session terminated with lifecycle_status={lifecycle_status}",
                raw_error_type=lifecycle_status,
                eligible_for_agent_mistake_learning=False,
            )

    # 4. Preserved RUN.json failures (distinguish OOM/timeout/falsified hypothesis vs agent action mistake).
    failed_run_refs: list[str] = []
    failed_run_steps: set[int] = set()
    for rr in run_evidence:
        ec = rr.get("exit_code")
        timed_out = bool(rr.get("timed_out"))
        err_text = f"{rr.get('stderr_preview') or ''}\n{rr.get('stdout_preview') or ''}"
        ref = str(rr.get("run_json_path") or rr.get("run_id"))
        if timed_out or ((ec is None or ec != 0) and _is_environmental_error(message=err_text, exit_code=ec)):
            if isinstance(rr.get("step"), int):
                failed_run_steps.add(rr["step"])
            add_failure(
                category="environmental_failure",
                origin="environment",
                step_range=[rr.get("step"), rr.get("step")],
                summary=f"Sandboxed run {rr.get('run_id')} hit timeout/OOM/env error (exit={ec})",
                evidence_refs=[ref],
                raw_error_type="sandbox_timeout_or_oom" if timed_out else "sandbox_env_error",
                eligible_for_agent_mistake_learning=False,
            )
        elif rr.get("hypothesis") and rr.get("hypothesis_verdict") == "falsified":
            # Support clean exit_code == 0 probes that explicitly emit HYPOTHESIS_VERDICT: FALSIFIED!
            failed_run_refs.append(ref)
            if isinstance(rr.get("step"), int):
                failed_run_steps.add(rr["step"])
            add_failure(
                category="incorrect_hypothesis",
                origin="agent",
                step_range=[rr.get("step"), rr.get("step")],
                summary=f"Hypothesis {rr['hypothesis']!r} explicitly falsified in {rr.get('run_id')} (exit={ec})",
                evidence_refs=[ref],
                eligible_for_agent_mistake_learning=True,
            )
        elif isinstance(ec, int) and ec != 0:
            failed_run_refs.append(ref)
            if isinstance(rr.get("step"), int):
                failed_run_steps.add(rr["step"])
            if rr.get("hypothesis"):
                add_failure(
                    category="incorrect_hypothesis",
                    origin="agent",
                    step_range=[rr.get("step"), rr.get("step")],
                    summary=f"Hypothesis {rr['hypothesis']!r} falsified/failed in {rr.get('run_id')} (exit={ec})",
                    evidence_refs=[ref],
                    eligible_for_agent_mistake_learning=True,
                )
            else:
                add_failure(
                    category="agent_action_mistake",
                    origin="agent",
                    step_range=[rr.get("step"), rr.get("step")],
                    summary=f"Probe/command failed in {rr.get('run_id')} (exit={ec}): {(rr.get('stderr_preview') or '')[:160]}",
                    evidence_refs=[ref],
                    eligible_for_agent_mistake_learning=True,
                )

    # 5. Step-level Transition Windows (fail_to_pass, struggle_loop, environmental_interruption).
    # Classify each failed step cleanly into environment vs policy vs agent so OS
    # kills, provider outages, and policy denials are NEVER merged into agent mistakes.
    def _step_origin_class(step_obj: dict[str, Any]) -> str:
        if _is_environmental_error(
            error_type=str(step_obj.get("error_type") or ""),
            message=str(step_obj.get("error_preview") or ""),
            exit_code=step_obj.get("exit_code"),
        ):
            return "environment"
        if _is_policy_or_permission_block(
            error_type=str(step_obj.get("error_type") or ""),
            message=str(step_obj.get("error_preview") or ""),
        ):
            return "policy"
        return "agent"

    tool_steps = [s for s in steps if s.get("kind") == "tool"]
    i = 0
    while i < len(tool_steps):
        st = tool_steps[i]
        if not bool(st.get("failed")):
            i += 1
            continue
        origin_cls = _step_origin_class(st)
        run_start = i
        while (
            i < len(tool_steps)
            and bool(tool_steps[i].get("failed"))
            and _step_origin_class(tool_steps[i]) == origin_cls
        ):
            i += 1
        run_end = i - 1
        streak_len = run_end - run_start + 1
        s_start = tool_steps[run_start].get("step")
        s_end = tool_steps[run_end].get("step")

        if origin_cls == "environment":
            add_failure(
                category="environmental_failure",
                origin="environment",
                step_range=[s_start, s_end],
                summary=(
                    f"Environmental tool interruption on {st.get('tool')} "
                    f"(exit={st.get('exit_code')}): {(st.get('error_preview') or '')[:160]}"
                ),
                raw_error_type=str(st.get("error_type") or "environmental_tool_failure"),
                eligible_for_agent_mistake_learning=False,
            )
            windows.append(
                {
                    "window_id": f"tw-{len(windows) + 1:02d}",
                    "kind": "environmental_interruption",
                    "origin": "environment",
                    "step_range": [s_start, s_end],
                    "run_json_refs": [],
                }
            )
            continue

        if origin_cls == "policy":
            add_failure(
                category="policy_or_permission_block",
                origin="policy",
                step_range=[s_start, s_end],
                summary=(
                    f"Policy/permission block on {st.get('tool')}: "
                    f"{(st.get('error_preview') or st.get('arg_preview') or '')[:160]}"
                ),
                raw_error_type=str(st.get("error_type") or "permission.rejected"),
                eligible_for_agent_mistake_learning=False,
            )
            continue

        failed_tools = {str(tool_steps[j].get("tool")) for j in range(run_start, run_end + 1)}
        if streak_len >= 2:
            sample_previews = "; ".join(
                f"{tool_steps[j].get('tool')}({(tool_steps[j].get('error_preview') or tool_steps[j].get('arg_preview') or '')[:70]})"
                for j in range(run_start, min(run_end + 1, run_start + 3))
            )
            add_failure(
                category="ineffective_strategy",
                origin="agent",
                step_range=[s_start, s_end],
                summary=(
                    f"Struggle loop: {streak_len} consecutive tool failures "
                    f"(tools={sorted(failed_tools)}): {sample_previews}"
                ),
                eligible_for_agent_mistake_learning=True,
            )
            windows.append(
                {
                    "window_id": f"tw-{len(windows) + 1:02d}",
                    "kind": "struggle_loop",
                    "origin": "agent",
                    "step_range": [s_start, s_end],
                    "run_json_refs": failed_run_refs[:5],
                }
            )
        else:
            step_turn = st.get("turn_step") if isinstance(st.get("turn_step"), int) else s_start
            already_in_run = (
                st.get("tool") == "lab_exec"
                and isinstance(step_turn, int)
                and step_turn in failed_run_steps
            )
            if not already_in_run:
                add_failure(
                    category="agent_action_mistake",
                    origin="agent",
                    step_range=[s_start, s_end],
                    summary=(
                        f"Tool {st.get('tool')} failed (exit={st.get('exit_code')}): "
                        f"{(st.get('error_preview') or st.get('arg_preview') or '')[:160]}"
                    ),
                    raw_error_type=st.get("error_type"),
                    eligible_for_agent_mistake_learning=True,
                )

        # Emit fail_to_pass ONLY when the immediately following succeeding step uses a
        # matching tool (e.g. lab_exec->lab_exec, shell->shell, edit->edit), preventing
        # false positives like shell(fail) -> read(ok).
        if (
            i < len(tool_steps)
            and not bool(tool_steps[i].get("failed"))
            and str(tool_steps[i].get("tool")) in failed_tools
        ):
            windows.append(
                {
                    "window_id": f"tw-{len(windows) + 1:02d}",
                    "kind": "fail_to_pass",
                    "origin": "agent",
                    "step_range": [s_start, tool_steps[i].get("step")],
                    "run_json_refs": failed_run_refs[:5],
                }
            )

    return failure_events, windows


def _evaluate_run_evidence_verification(
    run_evidence: list[dict[str, Any]],
) -> tuple[bool, str | None]:
    """Return (has_verified_target_run, probe_provenance_or_none).

    A session earns `completed_verified` + `target_repo_bwrap_probe` ONLY when at
    least one target-scoped RUN.json exists (non-null `target`), is not tampered
    or missing on disk, AND the LATEST target-scoped RUN.json passed (`exit_code==0`,
    not timed out). Trivial scratch `lab_exec` probes (`target=None`) never
    inflate `completed_verified`.
    """
    invalid_disk = {"modified_after_exec", "symlink_rejected", "missing_on_disk"}
    target_runs = [
        rr for rr in run_evidence
        if isinstance(rr.get("target"), str) and rr["target"].strip()
    ]
    if target_runs:
        valid_target_runs = [
            rr for rr in target_runs if rr.get("disk_integrity") not in invalid_disk
        ]
        if valid_target_runs:
            latest = valid_target_runs[-1]
            verified = (
                (latest.get("exit_code") == 0)
                and (not bool(latest.get("timed_out")))
                and (latest.get("hypothesis_verdict") != "falsified")
            )
            return verified, "target_repo_bwrap_probe"
        return False, None

    valid_scratch_runs = [
        rr for rr in run_evidence
        if rr.get("disk_integrity") not in {"modified_after_exec", "symlink_rejected"}
    ]
    if valid_scratch_runs:
        return False, "scratch_bwrap_probe"
    return False, None


def _spool_terminal_state(
    spool_events: list[dict[str, Any]],
    spool_meta: dict[str, Any],
) -> tuple[bool, bool]:
    """Determine (has_clean_end, has_interrupted_end) from the FINAL lifecycle event.

    In multi-turn sessions, Turn 1's `session.idle` (`session_end`) must NOT mask
    a Turn 2 `prompt_admitted` / `turn_context` that subsequently crashed!
    """
    lifecycle_types = {"prompt_admitted", "turn_context", "tool_after", "provider_retry", "session_end"}
    last_lc: dict[str, Any] | None = None
    for ev in spool_events:
        if ev.get("event_type") in lifecycle_types:
            last_lc = ev

    if last_lc is not None:
        if last_lc.get("event_type") == "session_end":
            out = str(last_lc.get("outcome") or "succeeded").lower()
            if out == "interrupted":
                return False, True
            if out == "failed":
                return False, False
            return True, False
        # Active turn event occurred AFTER any prior session_end -> NOT cleanly ended!
        return False, False

    meta_status = str(spool_meta.get("status") or "").lower()
    if meta_status == "interrupted":
        return False, True
    if meta_status == "completed":
        return True, False
    return False, False


def _determine_lifecycle_status(
    *,
    export_summary: dict[str, Any] | None,
    spool_data: dict[str, Any],
    run_evidence: list[dict[str, Any]],
    abrupt_recovery: bool,
) -> tuple[str, str]:
    """Return (lifecycle_status, outcome_status)."""
    spool_events = spool_data["events"]
    spool_meta = spool_data["meta"]
    has_provider_err = any(
        ev.get("event_type") == "provider_retry" for ev in spool_events
    )
    has_clean_end, has_interrupted_end = _spool_terminal_state(spool_events, spool_meta)
    has_verified_run, _ = _evaluate_run_evidence_verification(run_evidence)

    if export_summary:
        raw_out = str(export_summary.get("outcome") or "").lower()
        sess_errs = export_summary.get("session_errors") or []
        turns = export_summary.get("turns") or []
        has_pending_turn = any(
            isinstance(t, dict) and t.get("outcome") == "pending" for t in turns
        )
        if not raw_out and turns and not has_pending_turn:
            last_turn_out = str(turns[-1].get("outcome") or "").lower()
            if last_turn_out in {"succeeded", "completed", "failed", "aborted", "cancelled", "canceled"}:
                raw_out = last_turn_out

        if raw_out in {"succeeded", "completed"} and not has_pending_turn:
            return ("completed_verified" if has_verified_run else "completed_unverified"), "succeeded"

        for err in sess_errs:
            if not isinstance(err, dict):
                continue
            et = str(err.get("type") or "").lower()
            st = err.get("status")
            msg = str(err.get("message") or "")
            if any(m in et for m in ABORT_MARKERS) or "Step interrupted" in msg:
                return "aborted_user", "aborted"
            if _is_environmental_error(error_type=et, status=st, message=msg):
                return "crashed_provider_or_quota", "failed"
        if raw_out in {"aborted", "cancelled", "canceled"}:
            return "aborted_user", "aborted"
        if has_pending_turn or abrupt_recovery:
            return ("crashed_provider_or_quota" if has_provider_err else "recovered_partial"), "partial"
        if raw_out == "failed":
            return ("crashed_provider_or_quota" if has_provider_err else "completed_unverified"), "failed"

    # Spool-only classification (e.g. abrupt SIGKILL / OOM before export or no OpenCode export).
    if has_interrupted_end:
        return "aborted_user", "aborted"
    if has_provider_err and not has_clean_end:
        return "crashed_provider_or_quota", "failed"
    if has_clean_end:
        return ("completed_verified" if has_verified_run else "completed_unverified"), "succeeded"
    if abrupt_recovery or spool_data["truncated_lines"] > 0:
        pid = spool_meta.get("pid")
        if pid is not None and not _pid_is_alive(pid):
            return "crashed_timeout_or_oom", "partial"
        return "recovered_partial", "partial"
    return "recovered_partial", "partial"


def _compute_content_sha256(episode_record: dict[str, Any]) -> str:
    """Hash stable semantic fields (excluding ingestion timestamps/revisions/self-hashes) for true idempotency."""
    stable = dict(episode_record)
    for volatile_key in (
        "ingested_at",
        "ingestion_revision",
        "episode_sha256",
        "artifact_sha256s",
        "content_sha256",
    ):
        stable.pop(volatile_key, None)
    return history_validation.sha256_bytes(history_validation.canonical_json_bytes(stable))


def _link_child_into_parent(
    state_dir: Path,
    *,
    parent_session_id: str,
    child_episode_id: str,
    workspace_root: Path | None,
    pub_key_path: Path | None,
    allow_inside_workspace: bool,
) -> None:
    """Ensure parent EpisodeRecord lists child_episode_id without duplicates if parent already exists."""
    parent_ep_id = f"ep-{parent_session_id}"
    existing_parent = mh_state.read_episode_record(state_dir, parent_ep_id)
    if not existing_parent:
        return
    children = sorted(set(existing_parent.get("child_episode_ids") or []))
    if child_episode_id in children:
        return
    children.append(child_episode_id)
    children.sort()
    updated = dict(existing_parent)
    updated["child_episode_ids"] = children
    updated["ingested_at"] = mh_state.utc_now()
    updated["ingestion_revision"] = int(existing_parent.get("ingestion_revision") or 1) + 1
    updated["content_sha256"] = _compute_content_sha256(updated)
    mh_state.commit_episode_artifacts(
        state_dir,
        episode_id=parent_ep_id,
        episode_record=updated,
        extra_files=None,
        op="episode.child_linked",
        summary=f"Linked child {child_episode_id} into {parent_ep_id}",
        workspace_root=workspace_root,
        pub_key_path=pub_key_path,
        allow_inside_workspace=allow_inside_workspace,
    )


def ingest_session(
    *,
    session_id: str | None = None,
    export_payload: dict[str, Any] | None = None,
    child_export_payloads: dict[str, dict[str, Any]] | None = None,
    export_json_path: Path | None = None,
    spool_dir: Path | None = None,
    state_dir: Path | None = None,
    workspace_root: Path | None = CANONICAL_WORKSPACE_ROOT,
    pub_key_path: Path | None = None,
    try_opencode_export: bool = True,
    abrupt_recovery: bool = False,
    parent_session_override: str | None = None,
    allow_inside_workspace: bool = False,
    _visited: set[str] | None = None,
) -> dict[str, Any]:
    """Ingest one session (and recursively any linked child sessions) idempotently into M3 state."""
    et_mod = _load_export_trace_module()
    dlp_counts: Counter[str] = Counter()
    visited = set(_visited or set())

    st_dir = (state_dir or mh_state.default_state_dir()).expanduser()
    if not allow_inside_workspace:
        mh_state.assert_outside_workspace(st_dir, workspace_root)
    else:
        mh_state.assert_no_symlinks(st_dir, "M3 state directory")
    sp_root = (spool_dir or default_spool_dir()).expanduser()

    root_payload: dict[str, Any] | None = export_payload
    child_payloads: dict[str, dict[str, Any]] = dict(child_export_payloads or {})
    child_export_errors: list[dict[str, Any]] = []

    if export_json_path is not None:
        raw_exp = mh_state.read_bytes_nofollow(export_json_path)
        root_payload = json.loads(raw_exp.decode("utf-8"))

    if session_id is None and isinstance(root_payload, dict):
        info = root_payload.get("info") if isinstance(root_payload.get("info"), dict) else {}
        if _is_safe_session_id(info.get("id")):
            session_id = info["id"]

    if not _is_safe_session_id(session_id):
        raise ValueError(f"invalid or missing session_id: {session_id!r}")
    assert session_id is not None
    if session_id in visited:
        return {
            "ok": True,
            "status": "cycle_skipped",
            "episode_id": f"ep-{session_id}",
            "session_id": session_id,
            "lifecycle_status": "unknown",
            "ingestion_revision": 0,
            "children_ingested": 0,
            "redactions_total": 0,
        }
    visited.add(session_id)

    if root_payload is None and try_opencode_export:
        canonical_root = (workspace_root or CANONICAL_WORKSPACE_ROOT).resolve()
        try:
            root_payload, child_payloads, child_export_errors = _export_session_tree_via_cli(
                et_mod, session_id, canonical_root
            )
        except (OSError, ValueError, RuntimeError, json.JSONDecodeError):
            # Session may have crashed before OpenCode export could succeed; continue with spool.
            root_payload = None

    # Read untrusted spool if present.
    spool_session_dir = sp_root / session_id
    if spool_session_dir.exists():
        spool_data = _read_spool_session(spool_session_dir, et_mod, dlp_counts)
    else:
        spool_data = {
            "present": False,
            "meta": {},
            "events": [],
            "truncated_lines": 0,
            "scrubbed_jsonl": "",
            "last_mtime": 0.0,
        }

    if root_payload is None and not spool_data["present"]:
        raise FileNotFoundError(
            f"no OpenCode export or spool found for session {session_id!r} (spool={spool_session_dir})"
        )

    export_summary: dict[str, Any] | None = None
    export_steps: list[dict[str, Any]] = []
    direct_child_tree: dict[str, dict[str, Any]] = {}
    if root_payload is not None:
        export_summary, export_steps, _, direct_child_tree = et_mod.analyze_session_tree(
            root_payload,
            child_payloads,
            canonical_root=(workspace_root or CANONICAL_WORKSPACE_ROOT).resolve(),
            child_export_errors=child_export_errors or None,
        )
        # Preserve redaction counts recorded during export-trace sanitization.
        exp_san = (
            (export_summary.get("sanitization") or {}).get("by_pattern")
            if isinstance(export_summary, dict)
            else None
        )
        if isinstance(exp_san, dict):
            for pat_name, cnt in exp_san.items():
                if isinstance(cnt, int) and cnt > 0:
                    dlp_counts[str(pat_name)] += cnt
        # Defense-in-depth re-scrub on analyzed summary & steps.
        export_summary = et_mod.scrub_value(export_summary, dlp_counts)
        export_steps = et_mod.scrub_value(export_steps, dlp_counts)

    # Discover all linked child session IDs (from export tree, spool tool events, and child spool metas).
    linked_child_ids: set[str] = set()
    if export_summary:
        sub = export_summary.get("subagents") or {}
        for cid in sub.get("unique_child_session_ids") or []:
            if _is_safe_session_id(cid) and cid != session_id:
                linked_child_ids.add(cid)
    for ev in spool_data["events"]:
        cid = ev.get("child_session_id")
        if _is_safe_session_id(cid) and cid != session_id:
            linked_child_ids.add(cid)
        for cid2 in ev.get("child_session_ids") or []:
            if _is_safe_session_id(cid2) and cid2 != session_id:
                linked_child_ids.add(cid2)
    if sp_root.is_dir() and not sp_root.is_symlink():
        for cand_dir in sorted(sp_root.iterdir()):
            if not cand_dir.is_dir() or cand_dir.is_symlink() or not _is_safe_session_id(cand_dir.name):
                continue
            if cand_dir.name == session_id:
                continue
            mp = cand_dir / "meta.json"
            if mp.is_file() and not mp.is_symlink():
                try:
                    mobj = json.loads(mh_state.read_bytes_nofollow(mp).decode("utf-8", errors="replace"))
                    if isinstance(mobj, dict) and mobj.get("parent_session_id") == session_id:
                        linked_child_ids.add(cand_dir.name)
                except (OSError, json.JSONDecodeError, mh_state.StateBoundaryError):
                    pass

    # Ingest child sessions first (idempotently, zero duplicates).
    ingested_children: list[dict[str, Any]] = []
    missing_children: list[str] = []
    for cid in sorted(linked_child_ids):
        c_payload = child_payloads.get(cid)
        c_has_spool = (sp_root / cid).is_dir()
        if c_payload is None and not c_has_spool and not try_opencode_export:
            missing_children.append(cid)
            continue
        try:
            cres = ingest_session(
                session_id=cid,
                export_payload=c_payload,
                child_export_payloads=child_payloads,
                spool_dir=sp_root,
                state_dir=st_dir,
                workspace_root=workspace_root,
                pub_key_path=pub_key_path,
                try_opencode_export=(c_payload is None and try_opencode_export),
                abrupt_recovery=abrupt_recovery,
                parent_session_override=session_id,
                allow_inside_workspace=allow_inside_workspace,
                _visited=visited,
            )
            ingested_children.append(cres)
        except FileNotFoundError:
            missing_children.append(cid)

    # Cross-check preserved RUN.json evidence from spool.
    run_evidence, evidence_warnings = _cross_check_run_evidence(
        spool_data["events"], workspace_root, et_mod, dlp_counts
    )

    steps = export_steps if export_steps else _extract_spool_steps(spool_data["events"])
    lifecycle_status, outcome_status = _determine_lifecycle_status(
        export_summary=export_summary,
        spool_data=spool_data,
        run_evidence=run_evidence,
        abrupt_recovery=abrupt_recovery,
    )
    failure_events, transition_windows = _classify_failures_and_windows(
        export_summary=export_summary,
        steps=steps,
        spool_events=spool_data["events"],
        run_evidence=run_evidence,
        lifecycle_status=lifecycle_status,
    )

    # Resolve parent session ID cleanly.
    spool_meta = spool_data["meta"]
    parent_sid = (
        parent_session_override
        or (export_summary.get("parent_session_id") if export_summary else None)
        or spool_meta.get("parent_session_id")
    )
    if parent_sid == session_id or not _is_safe_session_id(parent_sid):
        parent_sid = None

    # Resolve model, agent, tier, and measurements.
    model_info: dict[str, Any] = {"provider": None, "id": None, "variant": None, "status": "unknown"}
    if export_summary and isinstance(export_summary.get("model"), dict):
        model_info = dict(export_summary["model"])
    else:
        for ev in reversed(spool_data["events"]):
            if ev.get("event_type") == "turn_context" and ev.get("model"):
                model_info = {
                    "provider": ev.get("provider"),
                    "id": ev.get("model"),
                    "variant": None,
                    "status": "reported",
                }
                break

    tier: str | None = spool_meta.get("tier")
    tier_source: str | None = spool_meta.get("tier_source")
    for ev in reversed(spool_data["events"]):
        if ev.get("event_type") == "turn_context" and ev.get("tier"):
            tier = ev.get("tier")
            tier_source = ev.get("tier_source")
            break

    agent_name = (
        (export_summary.get("agent") if export_summary else None)
        or spool_meta.get("agent")
        or "unknown"
    )
    meas = (export_summary.get("measurements") if export_summary else None) or {}
    tokens_total = (meas.get("tokens_total_policy") or {}).get("value")
    cost_usd = (meas.get("cost_usd") or {}).get("value")
    wall_seconds = (meas.get("wall_clock_seconds") or {}).get("value")

    started_at = spool_meta.get("started_at")
    ended_at = spool_meta.get("last_seen_at")
    if export_summary and export_summary.get("turns"):
        t0 = export_summary["turns"][0].get("started_ms")
        t1 = export_summary["turns"][-1].get("ended_ms") or export_summary["turns"][-1].get("started_ms")
        started_at = started_at or _epoch_ms_to_iso(t0)
        ended_at = _epoch_ms_to_iso(t1) or ended_at

    # Ensure M3 state store exists before acquiring the cross-process exclusive lock
    # around the entire read-backlink-dedup-commit-parentlink critical section.
    if not (st_dir / "STATE_MANIFEST.json").exists() and not (st_dir / ".tx" / "COMMIT_INTENT.json").exists():
        mh_state.init_state(
            st_dir,
            workspace_root=workspace_root,
            pub_key_path=pub_key_path,
            allow_inside_workspace=allow_inside_workspace,
        )

    task_context = _extract_task_context(root_payload, spool_data["events"], et_mod, dlp_counts)
    _, probe_provenance = _evaluate_run_evidence_verification(run_evidence)

    activation_summary: dict[str, Any] = {
        "files_edited": list(export_summary.get("files_edited") or []) if export_summary else [],
        "files_read_count": export_summary.get("files_read_count") if export_summary else None,
        "skills_loaded": (
            list(((export_summary.get("activation") or {}).get("skills_loaded") or []))
            if export_summary
            else []
        ),
        "subagents_invoked": (
            list(((export_summary.get("subagents") or {}).get("invoked") or []))
            if export_summary
            else []
        ),
        "tools_by_tool": (
            dict(((export_summary.get("tools") or {}).get("by_tool") or {}))
            if export_summary
            else {}
        ),
        "descendant_session_errors": (
            list(((export_summary.get("subagents") or {}).get("descendant_session_errors") or []))
            if export_summary
            else []
        ),
    }

    episode_id = f"ep-{session_id}"
    with mh_state.state_lock(st_dir, shared=False):
        # Preserve existing child links on re-ingestion AND back-link any already-ingested
        # child episodes in M3 state whose parent_session_id == session_id (order-independent).
        existing = mh_state.read_episode_record(st_dir, episode_id) if st_dir.exists() else None
        already_ingested_children: set[str] = set()
        ep_root = st_dir / "episodes"
        if ep_root.is_dir() and not ep_root.is_symlink():
            for cand_ep_dir in sorted(ep_root.iterdir()):
                if not cand_ep_dir.is_dir() or cand_ep_dir.is_symlink() or cand_ep_dir.name == episode_id:
                    continue
                try:
                    cand_rec = mh_state.read_episode_record(st_dir, cand_ep_dir.name)
                    if isinstance(cand_rec, dict) and cand_rec.get("parent_session_id") == session_id:
                        already_ingested_children.add(cand_ep_dir.name)
                except (OSError, json.JSONDecodeError, mh_state.StateBoundaryError):
                    pass
        merged_child_ep_ids = sorted(
            set(f"ep-{cid}" for cid in linked_child_ids if cid not in missing_children)
            | set((existing or {}).get("child_episode_ids") or [])
            | already_ingested_children
        )

        descendant_tree_complete = not missing_children and (
            bool((export_summary.get("subagents") or {}).get("descendant_tree_complete", True))
            if export_summary
            else True
        )

        source_trust = (
            "opencode_export_and_spool"
            if (export_summary is not None and spool_data["present"])
            else ("opencode_export_only" if export_summary is not None else "spool_only_unverified_by_export")
        )

        episode_record: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "episode_id": episode_id,
            "session_id": session_id,
            "title": export_summary.get("title") if export_summary else None,
            "parent_session_id": parent_sid,
            "parent_episode_id": f"ep-{parent_sid}" if parent_sid else None,
            "child_episode_ids": merged_child_ep_ids,
            "missing_child_session_ids": sorted(missing_children),
            "descendant_tree_complete": descendant_tree_complete,
            "lifecycle_status": lifecycle_status,
            "source_trust": source_trust,
            "started_at": started_at,
            "ended_at": ended_at,
            "agent": agent_name,
            "model": model_info,
            "execution_tier": tier,
            "execution_tier_source": tier_source,
            "location_directory": (
                export_summary.get("location_directory")
                if export_summary
                else spool_meta.get("workspace_root")
            ),
            "workspace_boundary_ok": (
                export_summary.get("workspace_boundary_ok")
                if export_summary
                else None
            ),
            "task_context": task_context,
            "activation": activation_summary,
            "outcome": {
                "status": outcome_status,
                "evidence_provenance": (
                    probe_provenance
                    if probe_provenance is not None
                    else ("opencode_export" if export_summary else "spool_partial")
                ),
                "tokens_total_policy": tokens_total,
                "cost_usd": cost_usd,
                "wall_seconds": wall_seconds,
                "step_count": len(steps),
                "spool_event_count": len(spool_data["events"]),
                "truncated_spool_lines_skipped": spool_data["truncated_lines"],
            },
            "membrane2_telemetry": {
                "b3_firewall_hits": max(
                    (int(ev.get("b3_quarantined_unique") or 0) for ev in spool_data["events"]),
                    default=0,
                ),
                "spillover_count": max(
                    (int(ev.get("spillovers_total") or 0) for ev in spool_data["events"]),
                    default=0,
                ),
                "folded_handles_max": max(
                    (int(ev.get("folded_count") or 0) for ev in spool_data["events"]),
                    default=0,
                ),
                "run_evidence_count": len(run_evidence),
            },
            "failure_events": failure_events,
            "transition_windows": transition_windows,
            "evidence_integrity_warnings": evidence_warnings,
        }

        # Final defense-in-depth recursive DLP pass across every field of EpisodeRecord.
        episode_record = et_mod.scrub_value(episode_record, dlp_counts)
        episode_record["sanitization"] = {
            "redactions_total": sum(dlp_counts.values()),
            "by_pattern": dict(sorted(dlp_counts.items())),
        }

        content_sha = _compute_content_sha256(episode_record)
        episode_record["content_sha256"] = content_sha

        # True idempotency under lock: skip commit completely when canonical content is unchanged.
        if existing is not None and existing.get("content_sha256") == content_sha:
            if parent_sid:
                _link_child_into_parent(
                    st_dir,
                    parent_session_id=parent_sid,
                    child_episode_id=episode_id,
                    workspace_root=workspace_root,
                    pub_key_path=pub_key_path,
                    allow_inside_workspace=allow_inside_workspace,
                )
            return {
                "ok": True,
                "status": "unchanged",
                "episode_id": episode_id,
                "session_id": session_id,
                "lifecycle_status": existing.get("lifecycle_status"),
                "ingestion_revision": existing.get("ingestion_revision", 1),
                "children_ingested": len(ingested_children),
                "redactions_total": sum(dlp_counts.values()),
            }

        prev_rev = int(existing.get("ingestion_revision") or 0) if existing else 0
        episode_record["ingestion_revision"] = prev_rev + 1
        episode_record["ingested_at"] = mh_state.utc_now()

        extra_files: dict[str, bytes] = {
            "steps.jsonl": "".join(
                json.dumps(s, ensure_ascii=False, separators=(",", ":")) + "\n"
                for s in steps
            ).encode("utf-8"),
            "run_evidence.json": (
                json.dumps(run_evidence, indent=2, ensure_ascii=False) + "\n"
            ).encode("utf-8"),
        }
        if spool_data["scrubbed_jsonl"]:
            extra_files["spool_snapshot.jsonl"] = spool_data["scrubbed_jsonl"].encode("utf-8")
        if export_summary is not None:
            stable_export_sum = dict(export_summary)
            stable_export_sum.pop("exported_at", None)
            extra_files["export_summary.json"] = (
                json.dumps(stable_export_sum, indent=2, ensure_ascii=False) + "\n"
            ).encode("utf-8")

        op = "episode.ingested" if prev_rev == 0 else "episode.updated"
        commit_res = mh_state.commit_episode_artifacts(
            st_dir,
            episode_id=episode_id,
            episode_record=episode_record,
            extra_files=extra_files,
            op=op,
            summary=f"{op} {episode_id} (status={lifecycle_status}, rev={prev_rev + 1})",
            workspace_root=workspace_root,
            pub_key_path=pub_key_path,
            allow_inside_workspace=allow_inside_workspace,
        )

        # Ensure symmetric parent <-> child linkage atomically under the same lock.
        if parent_sid:
            _link_child_into_parent(
                st_dir,
                parent_session_id=parent_sid,
                child_episode_id=episode_id,
                workspace_root=workspace_root,
                pub_key_path=pub_key_path,
                allow_inside_workspace=allow_inside_workspace,
            )

    return {
        "ok": True,
        "status": "ingested" if prev_rev == 0 else "updated",
        "episode_id": episode_id,
        "session_id": session_id,
        "parent_episode_id": episode_record["parent_episode_id"],
        "child_episode_ids": merged_child_ep_ids,
        "lifecycle_status": lifecycle_status,
        "ingestion_revision": prev_rev + 1,
        "episode_sha256": commit_res["episode_sha256"],
        "chain_seq": commit_res["chain_seq"],
        "checkpoint_seq": commit_res["checkpoint_seq"],
        "failure_events_count": len(failure_events),
        "transition_windows_count": len(transition_windows),
        "run_evidence_count": len(run_evidence),
        "children_ingested": len(ingested_children),
        "redactions_total": sum(dlp_counts.values()),
    }


def recover_incomplete_sessions(
    *,
    spool_dir: Path | None = None,
    state_dir: Path | None = None,
    workspace_root: Path | None = CANONICAL_WORKSPACE_ROOT,
    pub_key_path: Path | None = None,
    stale_seconds: float = 600.0,
    try_opencode_export: bool = True,
    allow_inside_workspace: bool = False,
) -> dict[str, Any]:
    """Scan durable spool directory and idempotently ingest completed, stale, or crashed sessions."""
    sp_root = (spool_dir or default_spool_dir()).expanduser()
    st_dir = (state_dir or mh_state.default_state_dir()).expanduser()
    if sp_root.is_symlink():
        raise mh_state.StateBoundaryError(f"spool directory is a symlink: {sp_root}")
    if not sp_root.is_dir():
        return {"ok": True, "scanned": 0, "recovered": [], "unchanged": [], "skipped_active": [], "errors": []}

    now = time.time()
    recovered: list[dict[str, Any]] = []
    unchanged: list[str] = []
    skipped_active: list[str] = []
    errors: list[dict[str, str]] = []

    candidates: list[Path] = []
    for entry in sorted(sp_root.iterdir()):
        if entry.is_symlink():
            errors.append({"session": entry.name, "error": "refused symlink in spool"})
            continue
        if entry.is_dir() and _is_safe_session_id(entry.name):
            candidates.append(entry)

    # Process parent sessions before children so parent records exist cleanly, while
    # ingest_session also guarantees symmetric linking in any order.
    def _sort_key(d: Path) -> tuple[int, str]:
        mp = d / "meta.json"
        has_parent = 0
        if mp.is_file() and not mp.is_symlink():
            try:
                m = json.loads(mh_state.read_bytes_nofollow(mp).decode("utf-8", errors="replace"))
                if isinstance(m, dict) and m.get("parent_session_id"):
                    has_parent = 1
            except (OSError, json.JSONDecodeError, mh_state.StateBoundaryError):
                pass
        return (has_parent, d.name)

    for sdir in sorted(candidates, key=_sort_key):
        sid = sdir.name
        meta: dict[str, Any] = {}
        mp = sdir / "meta.json"
        if mp.is_file() and not mp.is_symlink():
            try:
                parsed = json.loads(mh_state.read_bytes_nofollow(mp).decode("utf-8", errors="replace"))
                if isinstance(parsed, dict):
                    meta = parsed
            except (OSError, json.JSONDecodeError, mh_state.StateBoundaryError):
                pass

        ev_path = sdir / "events.jsonl"
        mtime = max(
            (p.stat().st_mtime for p in (ev_path, mp) if p.is_file() and not p.is_symlink()),
            default=0.0,
        )
        age = max(0.0, now - mtime)
        pid = meta.get("pid")
        terminal_flag = meta.get("status") in {"completed", "failed", "interrupted"}
        alive = _pid_is_alive(pid)

        if not terminal_flag and alive and age < stale_seconds:
            skipped_active.append(sid)
            continue

        abrupt = not terminal_flag and ((not alive) or age >= stale_seconds)
        try:
            res = ingest_session(
                session_id=sid,
                spool_dir=sp_root,
                state_dir=st_dir,
                workspace_root=workspace_root,
                pub_key_path=pub_key_path,
                try_opencode_export=try_opencode_export,
                abrupt_recovery=abrupt,
                allow_inside_workspace=allow_inside_workspace,
            )
            if res["status"] == "unchanged":
                unchanged.append(sid)
            else:
                recovered.append(res)
        except Exception as exc:
            errors.append({"session": sid, "error": str(exc)})

    return {
        "ok": not errors,
        "scanned": len(candidates),
        "recovered_count": len(recovered),
        "unchanged_count": len(unchanged),
        "skipped_active_count": len(skipped_active),
        "recovered": recovered,
        "unchanged": unchanged,
        "skipped_active": skipped_active,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--state-dir", default=None, help="M3 trusted state directory.")
    parser.add_argument("--spool-dir", default=None, help="Spool directory (default: ~/.local/state/opencode/harness-spool).")
    parser.add_argument("--root", default=None, help="Canonical workspace root.")
    parser.add_argument("--pub-key", default=None, help="Verifier-pinned Ed25519 public key path.")
    parser.add_argument("--no-opencode-export", action="store_true", help="Do not invoke `opencode export`; ingest from provided export/spool only.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")

    sub = parser.add_subparsers(dest="cmd", required=True)
    p_ing = sub.add_parser("ingest", help="Ingest a single session (idempotent).", allow_abbrev=False)
    p_ing.add_argument("--session-id", default=None, help="OpenCode session ID (ses_...).")
    p_ing.add_argument("--export-json", default=None, help="Optional pre-exported OpenCode session JSON.")
    p_ing.add_argument("--abrupt", action="store_true", help="Mark as abrupt/interrupted recovery if no clean completion.")

    p_rec = sub.add_parser("recover", help="Scan spool directory and recover all completed, stale, or crashed sessions.", allow_abbrev=False)
    p_rec.add_argument("--stale-seconds", type=float, default=600.0, help="Seconds of inactivity before treating a live-PID spool as stale (default 600).")

    args = parser.parse_args(argv)
    ws_root = Path(args.root).resolve() if args.root else CANONICAL_WORKSPACE_ROOT
    st_dir = Path(args.state_dir).expanduser() if args.state_dir else mh_state.default_state_dir()
    sp_dir = Path(args.spool_dir).expanduser() if args.spool_dir else default_spool_dir()
    pub_path = Path(args.pub_key).expanduser() if args.pub_key else None

    try:
        if args.cmd == "ingest":
            res = ingest_session(
                session_id=args.session_id,
                export_json_path=Path(args.export_json) if args.export_json else None,
                spool_dir=sp_dir,
                state_dir=st_dir,
                workspace_root=ws_root,
                pub_key_path=pub_path,
                try_opencode_export=not args.no_opencode_export,
                abrupt_recovery=args.abrupt,
            )
            if args.json:
                print(json.dumps(res, indent=2, ensure_ascii=False))
            else:
                print(
                    f"OK: {res['status']} {res['episode_id']} "
                    f"(lifecycle={res['lifecycle_status']}, rev={res['ingestion_revision']}, "
                    f"redactions={res['redactions_total']})"
                )
            return 0

        if args.cmd == "recover":
            res = recover_incomplete_sessions(
                spool_dir=sp_dir,
                state_dir=st_dir,
                workspace_root=ws_root,
                pub_key_path=pub_path,
                stale_seconds=args.stale_seconds,
                try_opencode_export=not args.no_opencode_export,
            )
            if args.json:
                print(json.dumps(res, indent=2, ensure_ascii=False))
            else:
                print(
                    f"OK: scanned={res['scanned']} recovered={res['recovered_count']} "
                    f"unchanged={res['unchanged_count']} skipped_active={res['skipped_active_count']} "
                    f"errors={len(res['errors'])}"
                )
            return 0 if res["ok"] else 1
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
