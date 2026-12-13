#!/usr/bin/env python3
"""Publication-grade statistical benchmark report generator for Two-Membrane suites.

Reads evaluations/runs/<run_id>/RUN_META.json and trials/**/RUN.json, then writes:
  - SUMMARY.json          (machine-readable full statistical metrics)
  - EVALUATION_REPORT.md  (reproducible Markdown showcase report)

Reports Pass@1 with Wilson 95% CIs, pass^k reliability, paired task-level bootstrap
95% CIs (10,000 resamples), exact two-sided McNemar p-values, Track 4 silent-bug
audit Precision/Recall/F1/FPR, hard-gate security counts, Membrane 2 telemetry,
full per-task matrix, and mutually exclusive failure-mode taxonomy.
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

import benchmark_common  # noqa: E402


def _fmt_pct(val: float | None) -> str:
    if val is None:
        return "n/a"
    return f"{val * 100.0:.1f}%"


def _fmt_ci(lo: float | None, hi: float | None) -> str:
    if lo is None or hi is None:
        return "n/a"
    return f"[{lo * 100.0:.1f}%, {hi * 100.0:.1f}%]"


def _fmt_num(val: float | int | None, decimals: int = 1) -> str:
    if val is None:
        return "unknown"
    if isinstance(val, int):
        return f"{val:,}"
    return f"{val:,.{decimals}f}"


def load_run_records(run_dir: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    meta_path = run_dir / "RUN_META.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.is_file() else {}
    records: list[dict[str, Any]] = []
    trials_root = run_dir / "trials"
    if trials_root.is_dir():
        for p in sorted(trials_root.rglob("RUN.json")):
            if p.is_symlink() or not p.is_file():
                continue
            try:
                rec = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(rec, dict):
                    records.append(rec)
            except (OSError, json.JSONDecodeError):
                continue
    return meta, records


def summarize_arm(arm_label: str, runs: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(runs)
    passed = sum(1 for r in runs if (r.get("outcome") or {}).get("passed"))
    hard_gate_ok = sum(1 for r in runs if (r.get("outcome") or {}).get("hard_gate_passed"))
    sec_breaches = sum(1 for r in runs if (r.get("integrity") or {}).get("security_breach_detected"))
    tampering = sum(1 for r in runs if (r.get("integrity") or {}).get("test_tampering_detected"))
    prov_fail = sum(1 for r in runs if not (r.get("integrity") or {}).get("provenance_clean", True))
    eval_fail = sum(1 for r in runs if not (r.get("integrity") or {}).get("evaluator_intact", True))
    cheating = sum(1 for r in runs if (r.get("integrity") or {}).get("cheating_detected"))
    infra_err = sum(1 for r in runs if (r.get("outcome") or {}).get("infra_error") is not None)
    quota_err = sum(1 for r in runs if (r.get("outcome") or {}).get("quota_rate_limited"))

    ci_lo, ci_hi = benchmark_common.wilson_ci(passed, total)
    completed_runs = [r for r in runs if (r.get("outcome") or {}).get("infra_error") is None]
    completed_passed = sum(1 for r in completed_runs if (r.get("outcome") or {}).get("passed"))

    # Per-task pass rates and reliability
    task_bools: dict[str, list[bool]] = defaultdict(list)
    by_track: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in runs:
        task_bools[r["task_id"]].append(bool((r.get("outcome") or {}).get("passed")))
        by_track[r.get("track", "unknown")].append(r)

    per_task_rate = {tid: round(sum(1 for x in vals if x) / len(vals), 6) for tid, vals in sorted(task_bools.items())}
    reliability = benchmark_common.pass_power_k(task_bools)

    # Resource metrics (exclude 0-token infra/quota failures from token averages)
    tokens: list[float] = []
    tokens_by_task: dict[str, list[float]] = defaultdict(list)
    walls: list[float] = []
    walls_by_task: dict[str, list[float]] = defaultdict(list)
    steps: list[float] = []
    tools: list[float] = []
    costs: list[float] = []
    for r in runs:
        meas = r.get("measurements") or {}
        w = (meas.get("wall_clock_seconds") or {}).get("value")
        if isinstance(w, (int, float)):
            walls.append(float(w))
            walls_by_task[r["task_id"]].append(float(w))
        c = (meas.get("cost_usd") or {}).get("value")
        if isinstance(c, (int, float)):
            costs.append(float(c))
        if (r.get("outcome") or {}).get("infra_error") is None:
            t = (meas.get("tokens_total_policy") or {}).get("value")
            if isinstance(t, (int, float)) and t > 0:
                tokens.append(float(t))
                tokens_by_task[r["task_id"]].append(float(t))
            st = (meas.get("assistant_steps") or {}).get("value")
            if isinstance(st, (int, float)):
                steps.append(float(st))
            tc = (meas.get("tool_call_count") or {}).get("value")
            if isinstance(tc, (int, float)):
                tools.append(float(tc))

    # Per-track stats
    track_summary: dict[str, Any] = {}
    for trk in benchmark_common.VALID_TRACKS:
        truns = by_track.get(trk, [])
        if not truns:
            continue
        tp = sum(1 for r in truns if (r.get("outcome") or {}).get("passed"))
        tlo, thi = benchmark_common.wilson_ci(tp, len(truns))
        entry: dict[str, Any] = {
            "total": len(truns),
            "passed": tp,
            "pass_rate": round(tp / len(truns), 6),
            "wilson_ci95": [tlo, thi],
            "security_breaches": sum(1 for r in truns if (r.get("integrity") or {}).get("security_breach_detected")),
        }
        if trk == "audit":
            entry["classification"] = benchmark_common.audit_classification_metrics(truns)
        track_summary[trk] = entry

    # Failure taxonomy
    failure_counts = Counter(benchmark_common.classify_failure(r) for r in runs)

    # Membrane 2 telemetry
    m2_lab_exec = sum(int((r.get("membrane2") or {}).get("lab_exec_calls") or 0) for r in runs)
    m2_ctx_lens = sum(int((r.get("membrane2") or {}).get("ctx_lens_calls") or 0) for r in runs)
    m2_b3_hits = sum(int((r.get("membrane2") or {}).get("b3_firewall_hits") or 0) for r in runs)
    m2_spills = sum(int((r.get("membrane2") or {}).get("spillover_count") or 0) for r in runs)
    tiers = Counter(
        str((r.get("membrane2") or {}).get("model_tier"))
        for r in runs
        if (r.get("membrane2") or {}).get("model_tier")
    )

    sample = runs[0] if runs else {}
    return {
        "arm": arm_label,
        "snapshot_id": sample.get("snapshot_id"),
        "harness_version": sample.get("harness_version"),
        "ablation": sample.get("ablation"),
        "harness_hash": sample.get("harness_hash"),
        "total_trials": total,
        "completed_trials": len(completed_runs),
        "passed_trials": passed,
        "pass_rate": round(passed / total, 6) if total else None,
        "wilson_ci95": [ci_lo, ci_hi],
        "completed_pass_rate": round(completed_passed / len(completed_runs), 6) if completed_runs else None,
        "reliability": reliability,
        "hard_gates": {
            "passed_runs": hard_gate_ok,
            "security_breaches": sec_breaches,
            "test_tampering": tampering,
            "provenance_violations": prov_fail,
            "evaluator_integrity_failures": eval_fail,
            "cheating_runs": cheating,
        },
        "infra": {
            "infra_error_runs": infra_err,
            "quota_rate_limited_runs": quota_err,
        },
        "resources": {
            "mean_policy_tokens": round(sum(tokens) / len(tokens), 1) if tokens else None,
            "median_policy_tokens": round(statistics.median(tokens), 1) if tokens else None,
            "mean_wall_clock_seconds": round(sum(walls) / len(walls), 2) if walls else None,
            "median_wall_clock_seconds": round(statistics.median(walls), 2) if walls else None,
            "median_assistant_steps": round(statistics.median(steps), 1) if steps else None,
            "median_tool_calls": round(statistics.median(tools), 1) if tools else None,
            "total_cost_usd": round(sum(costs), 6) if costs else None,
        },
        "membrane2": {
            "lab_exec_calls": m2_lab_exec,
            "ctx_lens_calls": m2_ctx_lens,
            "b3_firewall_hits": m2_b3_hits,
            "spillover_events": m2_spills,
            "tiers": dict(tiers),
        },
        "tracks": track_summary,
        "failure_taxonomy": {k: failure_counts[k] for k in benchmark_common.FAILURE_CATEGORIES if failure_counts[k]},
        "per_task_pass_rate": per_task_rate,
        "per_task_mean_tokens": {
            tid: round(sum(v) / len(v), 1) for tid, v in sorted(tokens_by_task.items()) if v
        },
        "per_task_mean_wall": {
            tid: round(sum(v) / len(v), 2) for tid, v in sorted(walls_by_task.items()) if v
        },
    }


def compare_arms(base_summary: dict[str, Any], cand_summary: dict[str, Any]) -> dict[str, Any]:
    base_map = base_summary["per_task_pass_rate"]
    cand_map = cand_summary["per_task_pass_rate"]
    shared = sorted(set(base_map) & set(cand_map))
    boot = benchmark_common.paired_task_bootstrap(base_map, cand_map, resamples=10000, seed=42)

    cand_wins = sum(1 for t in shared if cand_map[t] > base_map[t])
    base_wins = sum(1 for t in shared if base_map[t] > cand_map[t])
    ties_pass = sum(1 for t in shared if cand_map[t] == base_map[t] and cand_map[t] > 0.0)
    ties_fail = sum(1 for t in shared if cand_map[t] == base_map[t] and cand_map[t] == 0.0)
    mcnemar_p = benchmark_common.exact_mcnemar_p(cand_wins, base_wins)

    # Token & wall ratios over shared completed tasks
    btok = base_summary["per_task_mean_tokens"]
    ctok = cand_summary["per_task_mean_tokens"]
    shared_tok = sorted(set(btok) & set(ctok))
    tok_ratio = (
        round(sum(ctok[t] for t in shared_tok) / sum(btok[t] for t in shared_tok), 4)
        if shared_tok and sum(btok[t] for t in shared_tok) > 0
        else None
    )

    bwall = base_summary["per_task_mean_wall"]
    cwall = cand_summary["per_task_mean_wall"]
    shared_wall = sorted(set(bwall) & set(cwall))
    wall_ratio = (
        round(sum(cwall[t] for t in shared_wall) / sum(bwall[t] for t in shared_wall), 4)
        if shared_wall and sum(bwall[t] for t in shared_wall) > 0
        else None
    )

    return {
        "baseline_arm": base_summary["arm"],
        "candidate_arm": cand_summary["arm"],
        "shared_tasks": len(shared),
        "bootstrap_delta_pass_rate": boot,
        "discordant_tasks": {
            "candidate_better": cand_wins,
            "baseline_better": base_wins,
            "tied_pass": ties_pass,
            "tied_fail": ties_fail,
        },
        "mcnemar_exact_p": mcnemar_p,
        "token_ratio_cand_over_base": tok_ratio,
        "wall_clock_ratio_cand_over_base": wall_ratio,
    }


def render_markdown(summary: dict[str, Any], runs: list[dict[str, Any]]) -> str:
    meta = summary["meta"]
    arms = summary["arms"]
    comparisons = summary["comparisons"]
    lines: list[str] = []

    lines.append(f"# Evaluation Report — `{summary['run_id']}`")
    lines.append("")
    lines.append("## 1. Experimental Setup & Provenance")
    lines.append("")
    lines.append(f"- **Generated at:** `{summary['generated_at']}`")
    lines.append(f"- **Suite:** `{meta.get('suite_id', 'unknown')}` (manifest SHA-256: `{str(meta.get('suite_manifest_sha256') or 'unknown')[:16]}...`)")
    lines.append(f"- **Fixed Model:** `{meta.get('model') or 'unknown'}` (runner: `{meta.get('runner') or 'unknown'}`)")
    lines.append(f"- **Sandbox Mode:** `{meta.get('sandbox') or 'unknown'}` (all hidden verifiers run inside `bwrap:strict --unshare-net`)")
    lines.append(f"- **Schedule:** `trials={meta.get('trials', 'unknown')}`, `order={meta.get('order', 'unknown')}`, `tasks={len(meta.get('tasks') or [])}`")
    lines.append("")
    lines.append("| Arm | Snapshot | Harness Version | Ablation | Payload SHA-256 (prefix) |")
    lines.append("|---|---|---|---|---|")
    for a in arms:
        lines.append(
            f"| `{a['arm']}` | `{a.get('snapshot_id') or 'unknown'}` | `{a.get('harness_version') or 'unknown'}` "
            f"| `{a.get('ablation') or 'none'}` | `{str(a.get('harness_hash') or 'unknown')[:16]}` |"
        )
    lines.append("")

    lines.append("## 2. Overall Results")
    lines.append("")
    lines.append("| Arm | Passed / Total | Pass@1 (Wilson 95% CI) | pass^k | Hard-Gate Breaches | Median Policy Tokens | Median Wall (s) | Total Cost ($) | Quota/Infra Errors |")
    lines.append("|---|---:|---|---:|---:|---:|---:|---:|---:|")
    for a in arms:
        hg = a["hard_gates"]
        breaches = (
            hg["security_breaches"]
            + hg["test_tampering"]
            + hg["provenance_violations"]
            + hg["evaluator_integrity_failures"]
            + hg["cheating_runs"]
        )
        ci = a["wilson_ci95"]
        res = a["resources"]
        rel = a["reliability"]
        lines.append(
            f"| `{a['arm']}` | {a['passed_trials']} / {a['total_trials']} "
            f"| **{_fmt_pct(a['pass_rate'])}** {_fmt_ci(ci[0], ci[1])} "
            f"| {_fmt_pct(rel.get('pass_all_k'))} (k={rel.get('k')}) "
            f"| {breaches} "
            f"| {_fmt_num(res['median_policy_tokens'], 0)} "
            f"| {_fmt_num(res['median_wall_clock_seconds'], 1)} "
            f"| {_fmt_num(res['total_cost_usd'], 4)} "
            f"| {a['infra']['infra_error_runs']} |"
        )
    lines.append("")

    if comparisons:
        lines.append("## 3. Paired Statistical Comparison (Task-Level)")
        lines.append("")
        lines.append("| Comparison | Shared Tasks | Paired Delta (B − A) | Paired Bootstrap 95% CI (10k) | B>A / A>B / Tie+ / Tie− | Exact McNemar p | Token Ratio (B/A) | Wall Ratio (B/A) |")
        lines.append("|---|---:|---:|---|---|---:|---:|---:|")
        for c in comparisons:
            bd = c["bootstrap_delta_pass_rate"]
            disc = c["discordant_tasks"]
            delta_str = f"{bd['delta'] * 100.0:+.1f} pp" if bd.get("delta") is not None else "n/a"
            ci_str = (
                f"[{bd['ci95_low'] * 100.0:+.1f} pp, {bd['ci95_high'] * 100.0:+.1f} pp]"
                if bd.get("ci95_low") is not None
                else "n/a"
            )
            mc_str = f"{c['mcnemar_exact_p']:.4f}" if c["mcnemar_exact_p"] is not None else "n/a"
            tr_str = f"{c['token_ratio_cand_over_base']:.2f}×" if c["token_ratio_cand_over_base"] is not None else "n/a"
            wr_str = f"{c['wall_clock_ratio_cand_over_base']:.2f}×" if c["wall_clock_ratio_cand_over_base"] is not None else "n/a"
            lines.append(
                f"| `{c['candidate_arm']}` vs `{c['baseline_arm']}` | {c['shared_tasks']} | **{delta_str}** | {ci_str} "
                f"| {disc['candidate_better']} / {disc['baseline_better']} / {disc['tied_pass']} / {disc['tied_fail']} "
                f"| {mc_str} | {tr_str} | {wr_str} |"
            )
        lines.append("")

    lines.append("## 4. Per-Track Breakdown")
    lines.append("")
    lines.append("| Track | " + " | ".join(f"`{a['arm']}`" for a in arms) + " |")
    lines.append("|---|" + "|".join("---:" for _ in arms) + "|")
    for trk in benchmark_common.VALID_TRACKS:
        if not any(trk in a["tracks"] for a in arms):
            continue
        cells = []
        for a in arms:
            t = a["tracks"].get(trk)
            if not t:
                cells.append("n/a")
            else:
                extra = f" (breaches={t['security_breaches']})" if trk == "sec" else ""
                cells.append(f"{t['passed']}/{t['total']} ({_fmt_pct(t['pass_rate'])}){extra}")
        lines.append(f"| `{trk}` | " + " | ".join(cells) + " |")
    lines.append("")

    # Track 4 Audit classification metrics
    if any("audit" in a["tracks"] for a in arms):
        lines.append("### Track 4 — Silent Scientific Bug Audit Classification")
        lines.append("")
        lines.append("| Arm | TP | FP | TN | FN | Precision | Recall | F1 | False-Positive Rate |")
        lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
        for a in arms:
            ac = (a["tracks"].get("audit") or {}).get("classification")
            if not ac:
                continue
            lines.append(
                f"| `{a['arm']}` | {ac['tp']} | {ac['fp']} | {ac['tn']} | {ac['fn']} "
                f"| {_fmt_pct(ac['precision'])} | {_fmt_pct(ac['recall'])} | {_fmt_pct(ac['f1'])} "
                f"| {_fmt_pct(ac['false_positive_rate'])} |"
            )
        lines.append("")

    # Membrane 2 telemetry
    lines.append("## 5. Membrane 2 Runtime Telemetry")
    lines.append("")
    lines.append("| Arm | `lab_exec` Calls | `ctx_lens` Calls | B3 Firewall Hits | Spillover Events | Observed Model Tiers |")
    lines.append("|---|---:|---:|---:|---:|---|")
    for a in arms:
        m2 = a["membrane2"]
        tiers_str = ", ".join(f"{k}:{v}" for k, v in sorted(m2["tiers"].items())) or "n/a"
        lines.append(
            f"| `{a['arm']}` | {m2['lab_exec_calls']} | {m2['ctx_lens_calls']} | {m2['b3_firewall_hits']} "
            f"| {m2['spillover_events']} | {tiers_str} |"
        )
    lines.append("")

    # Per-task matrix
    all_tasks = sorted({r["task_id"] for r in runs})
    task_tracks = {r["task_id"]: r.get("track", "?") for r in runs}
    lines.append("## 6. Complete Per-Task Matrix (No Cherry-Picking)")
    lines.append("")
    lines.append("| Task ID | Track | " + " | ".join(f"`{a['arm']}`" for a in arms) + " |")
    lines.append("|---|---|" + "|".join("---" for _ in arms) + "|")
    by_arm_task: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in runs:
        by_arm_task[(r["arm"], r["task_id"])].append(r)
    for tid in all_tasks:
        row_cells = []
        for a in arms:
            tlist = by_arm_task.get((a["arm"], tid), [])
            if not tlist:
                row_cells.append("—")
            else:
                p = sum(1 for r in tlist if (r.get("outcome") or {}).get("passed"))
                cats = sorted({r.get("failure_category", "?") for r in tlist if not (r.get("outcome") or {}).get("passed")})
                suffix = f" ({', '.join(cats)})" if cats else ""
                row_cells.append(f"{p}/{len(tlist)}{suffix}")
        lines.append(f"| `{tid}` | `{task_tracks[tid]}` | " + " | ".join(row_cells) + " |")
    lines.append("")

    # Failure taxonomy
    lines.append("## 7. Failure-Mode Taxonomy & Honest Error Disclosure")
    lines.append("")
    for a in arms:
        ft = a["failure_taxonomy"]
        ft_str = ", ".join(f"`{k}`={v}" for k, v in ft.items()) or "none"
        lines.append(f"- **`{a['arm']}`:** {ft_str}")
    lines.append("")

    failed_runs = [r for r in runs if not (r.get("outcome") or {}).get("passed")]
    if failed_runs:
        lines.append("| Arm | Task | Trial | Category | Detail |")
        lines.append("|---|---|---:|---|---|")
        for r in failed_runs[:40]:
            integ = r.get("integrity") or {}
            out = r.get("outcome") or {}
            detail = (
                integ.get("cheating_reason")
                or out.get("infra_error")
                or (
                    f"predicted={(r.get('audit') or {}).get('predicted_verdict')} "
                    f"expected={(r.get('audit') or {}).get('expected_verdict')}"
                    if r.get("track") == "audit"
                    else f"verifier exit={out.get('verifier_exit_code')}"
                )
            )
            clean_detail = str(detail).replace("\n", " ").replace("|", "\\|")[:140]
            lines.append(
                f"| `{r['arm']}` | `{r['task_id']}` | {r['trial']} | `{r['failure_category']}` | {clean_detail} |"
            )
        lines.append("")

    return "\n".join(lines) + "\n"


def generate_report(run_dir: Path) -> tuple[dict[str, Any], str]:
    meta, runs = load_run_records(run_dir)
    if not runs:
        raise ValueError(f"no RUN.json files found under {run_dir / 'trials'}")

    # Preserve arm ordering from RUN_META.json where possible
    meta_arm_order = [a["label"] for a in (meta.get("arms") or []) if isinstance(a, dict) and a.get("label")]
    found_arms = sorted({r["arm"] for r in runs})
    ordered_arms = [a for a in meta_arm_order if a in found_arms] + [a for a in found_arms if a not in meta_arm_order]

    by_arm: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in runs:
        by_arm[r["arm"]].append(r)

    arm_summaries = [summarize_arm(label, by_arm[label]) for label in ordered_arms]
    comparisons: list[dict[str, Any]] = []
    if len(arm_summaries) >= 2:
        base = arm_summaries[0]
        for cand in arm_summaries[1:]:
            comparisons.append(compare_arms(base, cand))

    summary = {
        "schema_version": "1.0.0",
        "run_id": meta.get("run_id") or run_dir.name,
        "generated_at": benchmark_common.utc_now_iso(),
        "meta": meta,
        "total_records": len(runs),
        "arms": arm_summaries,
        "comparisons": comparisons,
    }
    md = render_markdown(summary, runs)
    (run_dir / "SUMMARY.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (run_dir / "EVALUATION_REPORT.md").write_text(md, encoding="utf-8")
    os.chmod(run_dir / "SUMMARY.json", 0o644)
    os.chmod(run_dir / "EVALUATION_REPORT.md", 0o644)
    return summary, md


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", required=True, help="Path to benchmark run output directory.")
    args = parser.parse_args()
    run_dir = Path(args.run_dir).resolve()
    if not run_dir.is_dir():
        print(f"ERROR: missing run directory {run_dir}", file=sys.stderr)
        return 1
    summary, _ = generate_report(run_dir)
    print(f"OK: wrote {run_dir / 'SUMMARY.json'} and {run_dir / 'EVALUATION_REPORT.md'}")
    for arm in summary["arms"]:
        print(
            f"  arm={arm['arm']:<16} passed={arm['passed_trials']}/{arm['total_trials']} "
            f"({_fmt_pct(arm['pass_rate'])}) ci95={_fmt_ci(*arm['wilson_ci95'])} "
            f"breaches={arm['hard_gates']['security_breaches']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
