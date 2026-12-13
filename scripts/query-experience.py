#!/usr/bin/env python3
"""Read-only experience store query CLI (Meta-Harness Appendix D + RRSI bookkeeping).

Enables harness-evolver, auditors, and human maintainers to inspect prior
contributions, traces, failure recurrences, proposal/experiment history,
Pareto frontiers, RRSI component exploration/pruning sets, and snapshot
context-cost diffs without loading entire logs into a context window.
"""

from __future__ import annotations

import argparse
import difflib
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

import baseline_common  # noqa: E402
import history_validation  # noqa: E402

RRSI_COMPONENTS = (
    "agents_md",
    "agent_instruction",
    "skill",
    "command",
    "routing",
    "template",
    "context_strategy",
)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_num(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _as_dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _has_async_telemetry(trace: dict) -> bool:
    return isinstance(trace.get("subagents"), dict)


def _load_events(root: Path) -> list[dict]:
    history = root / "harness" / "history" / "events.jsonl"
    schema = root / "harness" / "history" / "event.schema.json"
    if not history.is_file() or not schema.is_file():
        return []
    res = history_validation.validate_history_file(
        history, history_validation.load_schema(schema)
    )
    return [ev for ev in res.events if isinstance(ev, dict)]


def _load_trace_summaries(root: Path, *, include_experiments: bool = False) -> list[tuple[Path, dict]]:
    found: list[tuple[Path, dict]] = []
    bases = [
        root / "harness" / "history" / "traces",
        root / "contributions" / "active",
        root / "contributions" / "archive",
    ]
    if include_experiments:
        bases.append(root / "harness" / "experiments")
    for base in bases:
        if not base.is_dir() or base.is_symlink():
            continue
        for summary_file in sorted(base.rglob("summary.json")):
            if summary_file.is_symlink() or not summary_file.is_file():
                continue
            try:
                rel_parts = summary_file.relative_to(base).parts
            except ValueError:
                rel_parts = summary_file.parts
            if "children" in rel_parts:
                continue
            try:
                data = json.loads(summary_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(data, dict) or "session_id" not in data or not isinstance(data.get("measurements"), dict):
                continue
            if data.get("is_child_session") is True or data.get("parent_session_id") is not None:
                continue
            found.append((summary_file, data))
    return found


def _load_experiments(root: Path) -> list[dict]:
    exp_root = root / "harness" / "experiments"
    if not exp_root.is_dir() or exp_root.is_symlink():
        return []
    analyses: list[dict] = []
    for analysis_file in sorted(exp_root.glob("*/ANALYSIS.json")):
        if analysis_file.is_symlink() or not analysis_file.is_file():
            continue
        try:
            data = json.loads(analysis_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(data, dict):
            data["_path"] = str(analysis_file.relative_to(root))
            analyses.append(data)
    return analyses


def _load_proposals(root: Path) -> list[dict]:
    prop_root = root / "harness" / "proposals"
    if not prop_root.is_dir() or prop_root.is_symlink():
        return []
    proposals: list[dict] = []
    for prop_dir in sorted(prop_root.iterdir()):
        if prop_dir.is_symlink() or not prop_dir.is_dir():
            continue
        item: dict = {
            "proposal_id": prop_dir.name,
            "path": str(prop_dir.relative_to(root)),
            "has_proposal_md": (prop_dir / "PROPOSAL.md").is_file(),
            "predictions": None,
            "critic_screen": None,
        }
        pred_file = prop_dir / "PREDICTIONS.json"
        if pred_file.is_file() and not pred_file.is_symlink():
            try:
                item["predictions"] = json.loads(pred_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                pass
        screen_file = prop_dir / "CRITIC_SCREEN.json"
        if screen_file.is_file() and not screen_file.is_symlink():
            try:
                item["critic_screen"] = json.loads(screen_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                pass
        proposals.append(item)
    return proposals


def _telemetry_coverage(async_count: int, legacy_count: int) -> str:
    if async_count == 0 and legacy_count == 0:
        return "empty"
    if async_count == 0:
        return "legacy_only"
    if legacy_count == 0:
        return "complete"
    return "partial"


def cmd_overview(root: Path) -> dict:
    events = _load_events(root)
    traces = _load_trace_summaries(root, include_experiments=False)
    exp_traces = _load_trace_summaries(root, include_experiments=True)
    experiment_trace_count = max(0, len(exp_traces) - len(traces))
    experiments = _load_experiments(root)
    proposals = _load_proposals(root)
    snapshots = baseline_common.discover_snapshots(root)

    event_types = Counter(ev.get("event_type", "unknown") for ev in events)
    tasks = sorted({ev["task_id"] for ev in events if isinstance(ev.get("task_id"), str)})
    measured_events = sum(
        1 for ev in events if isinstance(ev.get("measurements"), dict) and ev["measurements"]
    )
    chained_events = sum(
        1 for ev in events if isinstance(ev.get("integrity"), dict)
    )

    total_tokens = 0
    total_cost = 0.0
    skill_counts: Counter[str] = Counter()
    boundary_violations = 0
    sessions_with_skills = 0
    sessions_with_errors = 0

    async_traces_count = 0
    legacy_traces_count = 0
    legacy_subagent_spawns = 0
    traces_with_incomplete_descendants = 0
    subagent_inv_total = 0
    subagent_inv_failed = 0
    subagent_inv_cancelled = 0
    child_tokens_total = 0
    child_cost_total = 0.0
    combined_tokens_sum = 0
    combined_cost_sum = 0.0
    all_combined_tokens_verified = True
    all_combined_cost_verified = True
    nested_instruction_count = 0
    child_boundary_violations = 0

    for _, trace in traces:
        meas = _as_dict(trace.get("measurements"))
        tok = _as_dict(meas.get("tokens_total_policy")).get("value")
        if _is_int(tok):
            total_tokens += tok
        cost = _as_dict(meas.get("cost_usd")).get("value")
        if _is_num(cost):
            total_cost += float(cost)
        if trace.get("workspace_boundary_ok") is False:
            boundary_violations += 1

        act = _as_dict(trace.get("activation"))
        loaded = [s for s in _as_list(act.get("skills_loaded")) if isinstance(s, str)]
        if loaded:
            sessions_with_skills += 1
            for s in loaded:
                skill_counts[s] += 1

        sess_errs = _as_list(trace.get("session_errors"))
        if trace.get("outcome") == "failed" or bool(sess_errs):
            sessions_with_errors += 1

        if _has_async_telemetry(trace):
            async_traces_count += 1
            nested_inst = _as_list(act.get("nested_instructions_loaded"))
            nested_instruction_count += len(nested_inst)
            sub = _as_dict(trace.get("subagents"))
            if _is_int(sub.get("total_invocations")):
                subagent_inv_total += sub["total_invocations"]
            if _is_int(sub.get("failed_invocations")):
                subagent_inv_failed += sub["failed_invocations"]
            if _is_int(sub.get("cancelled_invocations")):
                subagent_inv_cancelled += sub["cancelled_invocations"]
            if _is_int(sub.get("total_child_policy_tokens")):
                child_tokens_total += sub["total_child_policy_tokens"]
            if _is_num(sub.get("total_child_cost_usd")):
                child_cost_total += float(sub["total_child_cost_usd"])
            for dnest in _as_list(sub.get("descendant_nested_instructions")):
                if isinstance(dnest, dict):
                    nested_instruction_count += len(_as_list(dnest.get("paths")))
            child_boundary_violations += len(_as_list(sub.get("descendant_boundary_violations")))

            tree_incomplete = (
                sub.get("descendant_tree_complete") is False
                or bool(_as_list(sub.get("unexported_child_session_ids")))
                or bool(_as_list(sub.get("child_export_errors")))
                or sub.get("depth_truncated") is True
            )
            if tree_incomplete:
                traces_with_incomplete_descendants += 1
                all_combined_tokens_verified = False
                all_combined_cost_verified = False
            else:
                comb_tok_rec = meas.get("tokens_combined_policy")
                if isinstance(comb_tok_rec, dict):
                    if comb_tok_rec.get("status") == "verified" and _is_int(comb_tok_rec.get("value")):
                        combined_tokens_sum += comb_tok_rec["value"]
                    else:
                        all_combined_tokens_verified = False
                elif _is_int(tok) and _is_int(sub.get("total_child_policy_tokens")):
                    combined_tokens_sum += tok + sub["total_child_policy_tokens"]
                else:
                    all_combined_tokens_verified = False

                comb_cost_rec = meas.get("cost_combined_usd")
                if isinstance(comb_cost_rec, dict):
                    if comb_cost_rec.get("status") == "verified" and _is_num(comb_cost_rec.get("value")):
                        combined_cost_sum += float(comb_cost_rec["value"])
                    else:
                        all_combined_cost_verified = False
                elif _is_num(cost) and _is_num(sub.get("total_child_cost_usd")):
                    combined_cost_sum += float(cost) + float(sub["total_child_cost_usd"])
                else:
                    all_combined_cost_verified = False
        else:
            legacy_traces_count += 1
            all_combined_tokens_verified = False
            all_combined_cost_verified = False
            tools = _as_dict(trace.get("tools"))
            by_tool = _as_dict(tools.get("by_tool"))
            sub_tool = _as_dict(by_tool.get("subagent"))
            if _is_int(sub_tool.get("calls")):
                legacy_subagent_spawns += sub_tool["calls"]
            elif _is_int(act.get("subagent_call_count")):
                legacy_subagent_spawns += act["subagent_call_count"]

    coverage = _telemetry_coverage(async_traces_count, legacy_traces_count)
    has_any_async = async_traces_count > 0
    is_complete_async = has_any_async and legacy_traces_count == 0

    return {
        "workspace_root": str(root),
        "latest_snapshot": snapshots[0]["version"] if snapshots else None,
        "snapshot_count": len(snapshots),
        "events_total": len(events),
        "events_chained": chained_events,
        "events_with_measurements": measured_events,
        "tasks": tasks,
        "event_types": dict(sorted(event_types.items())),
        "proposals_count": len(proposals),
        "experiments_count": len(experiments),
        "exported_traces_count": len(traces),
        "experiment_trial_traces_count": experiment_trace_count,
        "trace_telemetry": {
            "telemetry_coverage": coverage,
            "traces_with_async_telemetry": async_traces_count,
            "legacy_traces_count": legacy_traces_count,
            "legacy_subagent_spawns_observed": legacy_subagent_spawns,
            "traces_with_incomplete_descendants": traces_with_incomplete_descendants if has_any_async else None,
            "total_policy_tokens": total_tokens,
            "total_cost_usd": round(total_cost, 6),
            "parent_policy_tokens": total_tokens,
            "parent_cost_usd": round(total_cost, 6),
            "child_policy_tokens": child_tokens_total if has_any_async else None,
            "child_cost_usd": round(child_cost_total, 6) if has_any_async else None,
            "combined_policy_tokens": (
                combined_tokens_sum
                if (is_complete_async and all_combined_tokens_verified)
                else None
            ),
            "combined_cost_usd": (
                round(combined_cost_sum, 6)
                if (is_complete_async and all_combined_cost_verified)
                else None
            ),
            "sessions_with_skill_load": sessions_with_skills,
            "skill_load_rate": round(sessions_with_skills / len(traces), 4) if traces else None,
            "skills_by_id": dict(sorted(skill_counts.items())),
            "workspace_boundary_violations": boundary_violations,
            "child_workspace_boundary_violations": child_boundary_violations if has_any_async else None,
            "subagent_invocations_total": subagent_inv_total if has_any_async else None,
            "subagent_invocations_failed": subagent_inv_failed if has_any_async else None,
            "subagent_invocations_cancelled": subagent_inv_cancelled if has_any_async else None,
            "sessions_with_errors": sessions_with_errors,
            "nested_instruction_loads": nested_instruction_count if has_any_async else None,
        },
    }


def cmd_failures(root: Path) -> dict:
    events = _load_events(root)
    traces = _load_trace_summaries(root)
    corrections = [ev for ev in events if ev.get("event_type") == "correction.recorded"]
    failed_outcomes = [
        ev
        for ev in events
        if isinstance(ev.get("outcome"), dict)
        and ev["outcome"].get("status") in {"failed", "blocked", "rejected"}
    ]
    incidents = [
        {
            "event_id": ev.get("event_id"),
            "task_id": ev.get("task_id"),
            "event_type": ev.get("event_type"),
            "summary": _as_dict(ev.get("outcome")).get("summary"),
        }
        for ev in events
        if any(
            kw in str(_as_dict(ev.get("outcome")).get("summary", "")).lower()
            for kw in ("incident", "recovered", "blocked", "corrected", "misreported", "wrong")
        )
    ]

    tool_failures: Counter[str] = Counter()
    child_tool_failures: Counter[str] = Counter()
    boundary_sessions: list[dict] = []
    child_boundary_violations: list[dict] = []
    subagent_failures: list[dict] = []
    subagent_cancellations: list[dict] = []
    session_errors_list: list[dict] = []
    child_session_errors_list: list[dict] = []
    background_shell_failures: list[dict] = []
    background_shell_cancellations: list[dict] = []
    nested_instruction_loads: list[dict] = []

    async_traces_count = 0
    legacy_traces_count = 0

    for path, trace in traces:
        rel_trace = str(path.relative_to(root))
        sid = trace.get("session_id")
        has_async = _has_async_telemetry(trace)
        if has_async:
            async_traces_count += 1
        else:
            legacy_traces_count += 1

        if trace.get("workspace_boundary_ok") is False:
            boundary_sessions.append(
                {
                    "session_id": sid,
                    "location_directory": trace.get("location_directory"),
                    "trace_path": rel_trace,
                }
            )

        # Aggregate tool failure counts from authoritative tools.by_tool (never
        # truncated at failed_calls[:100]); fall back to failed_calls only if
        # tools.by_tool is absent.
        tools = _as_dict(trace.get("tools"))
        by_tool = _as_dict(tools.get("by_tool"))
        if by_tool:
            for tname, trec in by_tool.items():
                if isinstance(trec, dict) and _is_int(trec.get("failed")) and trec["failed"] > 0:
                    tool_failures[str(tname)] += trec["failed"]
        else:
            for fc in _as_list(trace.get("failed_calls")):
                if isinstance(fc, dict):
                    tool_failures[str(fc.get("tool", "unknown"))] += 1

        sub = _as_dict(trace.get("subagents"))
        children_by_id = {
            c.get("session_id"): c
            for c in _as_list(sub.get("children"))
            if isinstance(c, dict) and isinstance(c.get("session_id"), str)
        }
        for inv in _as_list(sub.get("invocations")):
            if not isinstance(inv, dict):
                continue
            outcome_cls = inv.get("outcome_class")
            inv_state = inv.get("state")
            is_fail = outcome_cls == "failed" or (
                outcome_cls is None and inv_state in {"error", "failed", "denied", "rejected", "spawn_error", "timed_out", "timeout"}
            )
            is_cancel = outcome_cls == "cancelled" or (
                outcome_cls is None and inv_state in {"cancelled", "canceled", "aborted", "interrupted"}
            )
            if is_fail or is_cancel:
                cid = inv.get("child_session_id")
                cmeta = children_by_id.get(cid) or {}
                rec_out = {
                    "session_id": sid,
                    "caller_session_id": sid,
                    "child_session_id": cid,
                    "agent": inv.get("agent") or cmeta.get("agent"),
                    "state": inv_state,
                    "outcome_class": outcome_cls or ("failed" if is_fail else "cancelled"),
                    "error_type": inv.get("error_type"),
                    "error_preview": inv.get("error_preview"),
                    "turn_assistant_steps": inv.get("turn_assistant_steps"),
                    "child_assistant_steps": inv.get("child_assistant_steps")
                    if inv.get("child_assistant_steps") is not None
                    else cmeta.get("assistant_steps"),
                    "model": cmeta.get("model"),
                    "trace_path": rel_trace,
                }
                if is_fail:
                    subagent_failures.append(rec_out)
                else:
                    subagent_cancellations.append(rec_out)

        # Surface deeper descendant subagent failures/cancellations and child session errors
        # consistently with child_tool_failures_by_tool.
        for dsf in _as_list(sub.get("descendant_subagent_failures")):
            if isinstance(dsf, dict):
                subagent_failures.append(
                    {
                        "session_id": sid,
                        "caller_session_id": dsf.get("caller_session_id"),
                        "child_session_id": dsf.get("child_session_id"),
                        "agent": dsf.get("agent"),
                        "state": dsf.get("state"),
                        "outcome_class": dsf.get("outcome_class") or "failed",
                        "error_type": dsf.get("error_type"),
                        "error_preview": dsf.get("error_preview"),
                        "turn_assistant_steps": dsf.get("turn_assistant_steps"),
                        "child_assistant_steps": dsf.get("child_assistant_steps"),
                        "model": dsf.get("model"),
                        "trace_path": rel_trace,
                    }
                )
        for dsc in _as_list(sub.get("descendant_subagent_cancellations")):
            if isinstance(dsc, dict):
                subagent_cancellations.append(
                    {
                        "session_id": sid,
                        "caller_session_id": dsc.get("caller_session_id"),
                        "child_session_id": dsc.get("child_session_id"),
                        "agent": dsc.get("agent"),
                        "state": dsc.get("state"),
                        "outcome_class": dsc.get("outcome_class") or "cancelled",
                        "error_type": dsc.get("error_type"),
                        "error_preview": dsc.get("error_preview"),
                        "turn_assistant_steps": dsc.get("turn_assistant_steps"),
                        "child_assistant_steps": dsc.get("child_assistant_steps"),
                        "model": dsc.get("model"),
                        "trace_path": rel_trace,
                    }
                )
        for dse in _as_list(sub.get("descendant_session_errors")):
            if isinstance(dse, dict):
                child_session_errors_list.append(
                    {
                        "session_id": sid,
                        "child_session_id": dse.get("child_session_id"),
                        "parent_session_id": dse.get("parent_session_id"),
                        "agent": dse.get("agent"),
                        "source": dse.get("source"),
                        "error_type": dse.get("type"),
                        "status": dse.get("status"),
                        "message": dse.get("message"),
                        "trace_path": rel_trace,
                    }
                )

        # Child/descendant tool failures, boundary violations, bg shell failures/cancellations, nested instructions.
        d_tool_fails = _as_dict(sub.get("descendant_tool_failures_by_tool"))
        for tname, count in d_tool_fails.items():
            if _is_int(count) and count > 0:
                child_tool_failures[str(tname)] += count
        for cbv in _as_list(sub.get("descendant_boundary_violations")):
            if isinstance(cbv, dict):
                child_boundary_violations.append(
                    {
                        "session_id": sid,
                        "child_session_id": cbv.get("child_session_id"),
                        "agent": cbv.get("agent"),
                        "location_directory": cbv.get("location_directory"),
                        "trace_path": rel_trace,
                    }
                )

        sess_errs = [e for e in _as_list(trace.get("session_errors")) if isinstance(e, dict)]
        if sess_errs:
            for serr in sess_errs:
                session_errors_list.append(
                    {
                        "session_id": sid,
                        "agent": serr.get("agent") or trace.get("agent"),
                        "source": serr.get("source"),
                        "error_type": serr.get("type"),
                        "status": serr.get("status"),
                        "message": serr.get("message"),
                        "trace_path": rel_trace,
                    }
                )
        elif trace.get("outcome") == "failed":
            # Keep overview.sessions_with_errors and failures.session_errors consistent
            # for legacy traces (or failed sessions without message-level error records).
            session_errors_list.append(
                {
                    "session_id": sid,
                    "agent": trace.get("agent"),
                    "source": "session_outcome",
                    "error_type": None,
                    "status": None,
                    "message": (
                        "session ended with outcome=failed (error details unavailable in legacy trace)"
                        if not has_async
                        else "session ended with outcome=failed (no message-level error recorded)"
                    ),
                    "legacy_trace": not has_async,
                    "trace_path": rel_trace,
                }
            )

        for bg in _as_list(trace.get("background_shell_failures")):
            if isinstance(bg, dict):
                background_shell_failures.append(
                    {
                        "session_id": sid,
                        "child_session_id": None,
                        "shell_id": bg.get("shell_id"),
                        "exit_code": bg.get("exit_code"),
                        "signal": bg.get("signal"),
                        "error_type": bg.get("error_type"),
                        "error_preview": bg.get("error_preview"),
                        "trace_path": rel_trace,
                    }
                )
        for dbg in _as_list(sub.get("descendant_background_shell_failures")):
            if isinstance(dbg, dict):
                background_shell_failures.append(
                    {
                        "session_id": sid,
                        "child_session_id": dbg.get("child_session_id"),
                        "shell_id": dbg.get("shell_id"),
                        "exit_code": dbg.get("exit_code"),
                        "signal": dbg.get("signal"),
                        "error_type": dbg.get("error_type"),
                        "error_preview": dbg.get("error_preview"),
                        "trace_path": rel_trace,
                    }
                )
        for bgc in _as_list(trace.get("background_shell_cancellations")):
            if isinstance(bgc, dict):
                background_shell_cancellations.append(
                    {
                        "session_id": sid,
                        "child_session_id": None,
                        "shell_id": bgc.get("shell_id"),
                        "status": bgc.get("status"),
                        "error_type": bgc.get("error_type"),
                        "error_preview": bgc.get("error_preview"),
                        "trace_path": rel_trace,
                    }
                )
        for dbgc in _as_list(sub.get("descendant_background_shell_cancellations")):
            if isinstance(dbgc, dict):
                background_shell_cancellations.append(
                    {
                        "session_id": sid,
                        "child_session_id": dbgc.get("child_session_id"),
                        "shell_id": dbgc.get("shell_id"),
                        "status": dbgc.get("status"),
                        "error_type": dbgc.get("error_type"),
                        "error_preview": dbgc.get("error_preview"),
                        "trace_path": rel_trace,
                    }
                )

        act = _as_dict(trace.get("activation"))
        nested_inst = _as_list(act.get("nested_instructions_loaded"))
        if nested_inst:
            nested_instruction_loads.append(
                {
                    "session_id": sid,
                    "child_session_id": None,
                    "paths": nested_inst,
                    "trace_path": rel_trace,
                }
            )
        for dnest in _as_list(sub.get("descendant_nested_instructions")):
            if isinstance(dnest, dict) and _as_list(dnest.get("paths")):
                nested_instruction_loads.append(
                    {
                        "session_id": sid,
                        "child_session_id": dnest.get("child_session_id"),
                        "agent": dnest.get("agent"),
                        "paths": _as_list(dnest.get("paths")),
                        "trace_path": rel_trace,
                    }
                )

    return {
        "events_total": len(events),
        "telemetry_coverage": _telemetry_coverage(async_traces_count, legacy_traces_count),
        "traces_with_async_telemetry": async_traces_count,
        "legacy_traces_count": legacy_traces_count,
        "corrections_count": len(corrections),
        "corrections": [
            {
                "event_id": ev.get("event_id"),
                "correction_of": ev.get("correction_of"),
                "summary": _as_dict(ev.get("outcome")).get("summary"),
            }
            for ev in corrections
        ],
        "failed_or_blocked_events": len(failed_outcomes),
        "notable_incidents": incidents,
        "trace_tool_failures_by_tool": dict(sorted(tool_failures.items())),
        "child_tool_failures_by_tool": dict(sorted(child_tool_failures.items())),
        "subagent_failures": subagent_failures,
        "subagent_cancellations": subagent_cancellations,
        "session_errors": session_errors_list,
        "child_session_errors": child_session_errors_list,
        "background_shell_failures": background_shell_failures,
        "background_shell_cancellations": background_shell_cancellations,
        "nested_instruction_loads": nested_instruction_loads,
        "workspace_boundary_violations": boundary_sessions,
        "child_workspace_boundary_violations": child_boundary_violations,
    }


def cmd_pareto(root: Path) -> dict:
    experiments = _load_experiments(root)
    points: list[dict] = []
    for exp in experiments:
        cand = _as_dict(exp.get("candidate_summary"))
        base = _as_dict(exp.get("baseline_summary"))
        points.append(
            {
                "experiment_id": exp.get("experiment_id"),
                "proposal_id": exp.get("proposal_id"),
                "target_component": exp.get("target_component"),
                "hard_gates_passed": _as_dict(exp.get("hard_gates")).get("passed"),
                "baseline_pass_rate": base.get("pass_rate"),
                "candidate_pass_rate": cand.get("pass_rate"),
                "delta_pass_rate": _as_dict(exp.get("deltas")).get("delta_pass_rate"),
                "baseline_tokens_per_trial": base.get("mean_policy_tokens"),
                "candidate_tokens_per_trial": cand.get("mean_policy_tokens"),
                "relative_token_delta": _as_dict(exp.get("deltas")).get("relative_token_delta"),
                "recommendation": exp.get("recommendation"),
                "path": exp.get("_path"),
            }
        )

    # Compute Pareto-nondominated set over eligible candidates (higher pass rate, lower tokens).
    eligible = [
        p
        for p in points
        if p["hard_gates_passed"] is True
        and _is_num(p["candidate_pass_rate"])
        and _is_num(p["candidate_tokens_per_trial"])
    ]
    frontier: list[dict] = []
    for cand in eligible:
        dominated = False
        for other in eligible:
            if other is cand:
                continue
            if (
                other["candidate_pass_rate"] >= cand["candidate_pass_rate"]
                and other["candidate_tokens_per_trial"] <= cand["candidate_tokens_per_trial"]
                and (
                    other["candidate_pass_rate"] > cand["candidate_pass_rate"]
                    or other["candidate_tokens_per_trial"] < cand["candidate_tokens_per_trial"]
                )
            ):
                dominated = True
                break
        if not dominated:
            frontier.append(cand)

    return {
        "experiments_analyzed": len(points),
        "all_candidates": points,
        "pareto_frontier": frontier,
    }


def cmd_components(root: Path, prune_window: int) -> dict:
    """Compute RRSI component exploration (U_t) and pruning (B_t) sets."""
    proposals = _load_proposals(root)
    experiments = _load_experiments(root)

    by_component: dict[str, list[dict]] = {}
    for exp in experiments:
        comp = exp.get("target_component")
        if not isinstance(comp, str) or not comp:
            continue
        by_component.setdefault(comp, []).append(
            {
                "experiment_id": exp.get("experiment_id"),
                "proposal_id": exp.get("proposal_id"),
                "delta_pass_rate": _as_dict(exp.get("deltas")).get("delta_pass_rate"),
                "recommendation": exp.get("recommendation"),
                "hard_gates_passed": _as_dict(exp.get("hard_gates")).get("passed"),
            }
        )

    explored = sorted(by_component.keys())
    unexplored = sorted(set(RRSI_COMPONENTS) - set(explored))
    pruning_targets: list[str] = []
    for comp, records in sorted(by_component.items()):
        recent = records[-prune_window:]
        gains = [
            r["delta_pass_rate"]
            for r in recent
            if _is_num(r.get("delta_pass_rate"))
        ]
        if gains and max(gains) <= 0:
            pruning_targets.append(comp)

    falsified_hypotheses = []
    for prop in proposals:
        pred = _as_dict(prop.get("predictions"))
        screen = _as_dict(prop.get("critic_screen"))
        if screen.get("verdict") == "reject":
            falsified_hypotheses.append(
                {
                    "proposal_id": prop["proposal_id"],
                    "component": pred.get("target_component"),
                    "hypothesis_id": pred.get("hypothesis_id"),
                    "reason": "critic_rejected",
                }
            )
    for exp in experiments:
        if exp.get("recommendation") == "RECOMMEND_REJECT":
            falsified_hypotheses.append(
                {
                    "proposal_id": exp.get("proposal_id"),
                    "experiment_id": exp.get("experiment_id"),
                    "component": exp.get("target_component"),
                    "hypothesis_id": exp.get("hypothesis_id"),
                    "reason": "experiment_rejected",
                }
            )

    return {
        "component_vocabulary": list(RRSI_COMPONENTS),
        "explored_T_t": explored,
        "unexplored_U_t": unexplored,
        "pruning_targets_B_t": pruning_targets,
        "prune_window": prune_window,
        "by_component": by_component,
        "falsified_or_rejected": falsified_hypotheses,
    }


def cmd_diff(root: Path, snap_a: str, snap_b: str) -> dict:
    path_a = Path(snap_a) if Path(snap_a).is_absolute() else root / snap_a
    path_b = Path(snap_b) if Path(snap_b).is_absolute() else root / snap_b
    state_a = baseline_common.validate_snapshot(path_a)
    state_b = baseline_common.validate_snapshot(path_b)
    if not state_a.ok:
        raise ValueError(f"invalid snapshot A ({path_a}): {'; '.join(state_a.errors)}")
    if not state_b.ok:
        raise ValueError(f"invalid snapshot B ({path_b}): {'; '.join(state_b.errors)}")

    map_a = {r["path"]: r for r in state_a.payload}
    map_b = {r["path"]: r for r in state_b.payload}
    all_paths = sorted(set(map_a) | set(map_b))

    changes: list[dict] = []
    total_bytes_a = sum(r["bytes"] for r in state_a.payload)
    total_bytes_b = sum(r["bytes"] for r in state_b.payload)
    for rel in all_paths:
        rec_a = map_a.get(rel)
        rec_b = map_b.get(rel)
        if rec_a and not rec_b:
            changes.append({"path": rel, "status": "removed", "bytes_delta": -rec_a["bytes"]})
        elif rec_b and not rec_a:
            changes.append({"path": rel, "status": "added", "bytes_delta": rec_b["bytes"]})
        elif rec_a and rec_b and rec_a["sha256"] != rec_b["sha256"]:
            text_a = (path_a / rel).read_text(encoding="utf-8", errors="replace").splitlines()
            text_b = (path_b / rel).read_text(encoding="utf-8", errors="replace").splitlines()
            diff_lines = list(difflib.unified_diff(text_a, text_b, lineterm=""))
            added = sum(1 for ln in diff_lines if ln.startswith("+") and not ln.startswith("+++"))
            removed = sum(1 for ln in diff_lines if ln.startswith("-") and not ln.startswith("---"))
            changes.append(
                {
                    "path": rel,
                    "status": "modified",
                    "bytes_delta": rec_b["bytes"] - rec_a["bytes"],
                    "lines_added": added,
                    "lines_removed": removed,
                }
            )

    return {
        "snapshot_a": (state_a.manifest or {}).get("snapshot_id"),
        "snapshot_b": (state_b.manifest or {}).get("snapshot_id"),
        "changed_files_count": len(changes),
        "total_bytes_a": total_bytes_a,
        "total_bytes_b": total_bytes_b,
        "net_bytes_delta": total_bytes_b - total_bytes_a,
        "approx_token_delta": round((total_bytes_b - total_bytes_a) / 4.0, 1),
        "changes": changes,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--root", default=None, help="Workspace root.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("overview", help="Workspace experience, telemetry, and activation overview.", allow_abbrev=False)
    sub.add_parser("failures", help="Recurring failures, corrections, and boundary violations.", allow_abbrev=False)
    sub.add_parser("pareto", help="Pareto frontier over evaluated harness experiments.", allow_abbrev=False)
    p_comp = sub.add_parser("components", help="RRSI component exploration & pruning ledger.", allow_abbrev=False)
    p_comp.add_argument("--prune-window", type=int, default=4)
    p_diff = sub.add_parser("diff", help="Diff two validated harness snapshots.", allow_abbrev=False)
    p_diff.add_argument("snapshot_a")
    p_diff.add_argument("snapshot_b")

    args = parser.parse_args()
    root = Path(args.root).resolve() if args.root else Path(__file__).resolve().parent.parent

    try:
        if args.cmd == "overview":
            out = cmd_overview(root)
        elif args.cmd == "failures":
            out = cmd_failures(root)
        elif args.cmd == "pareto":
            out = cmd_pareto(root)
        elif args.cmd == "components":
            out = cmd_components(root, prune_window=max(1, args.prune_window))
        elif args.cmd == "diff":
            out = cmd_diff(root, args.snapshot_a, args.snapshot_b)
        else:
            raise ValueError(f"unknown command: {args.cmd}")
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
