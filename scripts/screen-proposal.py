#!/usr/bin/env python3
"""Deterministic diff-level critic and leakage screener for harness proposals.

Grounded in RRSI (arXiv:2609.24972v3 §3.3 & Appendix F), AHE
(arXiv:2604.25850v5 §3.3), Configuration Smells in AGENTS.md
(arXiv:2606.15828), and EVOLUTION_PROTOCOL.md:
- Screens the ACTUAL DIFF (not the proposal rationale) for benchmark leakage,
  protected-surface tampering, edit-budget violations, inert changes, and
  context-bloat smells BEFORE any evaluation tokens are spent.
- Verifies all 11 required proposal sections, falsification condition, AHE
  PREDICTIONS.json contract, rollback snapshot validity, and prior falsified
  hypothesis history.
- Read-only by default; pass --write to persist CRITIC_SCREEN.json.
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True

import baseline_common  # noqa: E402

EVOLVABLE_EXACT = {
    "AGENTS.md",
    "AGENT_ROUTING.md",
    "WORKFLOW.md",
}

EVOLVABLE_PREFIXES = (
    ".opencode/agents/",
    ".opencode/skills/",
    ".opencode/commands/",
    "templates/",
)

PROTECTED_EXACT = {
    ".opencode/opencode.jsonc",
    ".opencode/opencode.json",
    "opencode.json",
    "opencode.jsonc",
    "EVOLUTION_PROTOCOL.md",
    "ARCHITECTURE.md",
    "RESEARCH_BASIS.md",
    "harness/history/events.jsonl",
    "harness/history/event.schema.json",
    "harness/history/README.md",
    "harness/README.md",
}

PROTECTED_PREFIXES = (
    "scripts/",
    "tests/",
    "evaluations/",
    "harness/baseline/",
    "harness/accepted/",
    "harness/integrity/",
    "harness/policy/",
    "harness/releases/",
    ".opencode/plugins/",
)

RRSI_COMPONENTS = {
    "agents_md",
    "agent_instruction",
    "skill",
    "command",
    "routing",
    "template",
    "context_strategy",
}

REQUIRED_PROPOSAL_SECTIONS = (
    "1. Evidence references",
    "2. Target harness component",
    "3. Observed recurring failure",
    "4. Falsifiable hypothesis",
    "5. Proposed change",
    "6. Expected benefits",
    "7. Regression risks",
    "8. Complexity and context cost",
    "9. Evaluation plan",
    "10. Evidence dimensions",
    "11. Rollback procedure",
)

DEFAULT_LEAKAGE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("specific_github_issue_ref", re.compile(r"(?i)\b(?:issue|pr|pull)\s*#\d{2,}\b")),
    ("specific_repo_holoviz", re.compile(r"(?i)holoviz[/_]{1,2}lumen")),
    ("specific_repo_numba", re.compile(r"(?i)numba[/_]{1,2}numba")),
    ("specific_repo_deeplense", re.compile(r"(?i)ML4SCI[/_]{1,2}DeepLense")),
    ("eval_case_id_literal", re.compile(r"\b(?:EVAL|CASE|SENTINEL)-[A-Z0-9-]{3,}\b")),
    ("hidden_vault_reference", re.compile(r"eval-vault|hidden_tests|VAULT_MANIFEST")),
]


def is_protected_path(rel: str) -> bool:
    if rel in PROTECTED_EXACT:
        return True
    return any(rel.startswith(prefix) for prefix in PROTECTED_PREFIXES)


def is_evolvable_path(rel: str) -> bool:
    if is_protected_path(rel):
        return False
    if rel in EVOLVABLE_EXACT:
        return True
    return any(rel.startswith(prefix) for prefix in EVOLVABLE_PREFIXES)


def _check_agent_frontmatter_unchanged(
    incumbent_text: str, candidate_text: str, rel: str
) -> str | None:
    """Ensure proposals editing .opencode/agents/*.md never weaken frontmatter permissions."""
    def split_fm(text: str) -> str:
        lines = text.splitlines()
        if not lines or lines[0].strip() != "---":
            return ""
        for idx in range(1, len(lines)):
            if lines[idx].strip() == "---":
                return "\n".join(lines[: idx + 1])
        return ""

    if split_fm(incumbent_text) != split_fm(candidate_text):
        return (
            f"{rel}: candidate modifies agent YAML frontmatter/permissions "
            "(protected surface; only Markdown instruction body is evolvable)"
        )
    return None


def _prior_rejected_hypotheses(root: Path, current_proposal_id: str) -> set[tuple[str, str]]:
    found: set[tuple[str, str]] = set()
    prop_root = root / "harness" / "proposals"
    if prop_root.is_dir() and not prop_root.is_symlink():
        for pdir in sorted(prop_root.iterdir()):
            if pdir.name == current_proposal_id or not pdir.is_dir():
                continue
            pred_path = pdir / "PREDICTIONS.json"
            screen_path = pdir / "CRITIC_SCREEN.json"
            if pred_path.is_file() and screen_path.is_file():
                try:
                    pred = json.loads(pred_path.read_text(encoding="utf-8"))
                    screen = json.loads(screen_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                if screen.get("verdict") == "reject":
                    comp = pred.get("target_component")
                    hyp = pred.get("hypothesis_id")
                    if isinstance(comp, str) and isinstance(hyp, str):
                        found.add((comp, hyp))
    exp_root = root / "harness" / "experiments"
    if exp_root.is_dir() and not exp_root.is_symlink():
        for analysis_file in sorted(exp_root.glob("*/ANALYSIS.json")):
            try:
                data = json.loads(analysis_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if data.get("recommendation") == "RECOMMEND_REJECT":
                comp = data.get("target_component")
                hyp = data.get("hypothesis_id")
                if isinstance(comp, str) and isinstance(hyp, str):
                    found.add((comp, hyp))
    return found


def screen_proposal(
    root: Path,
    proposal_dir: Path,
    *,
    incumbent_snapshot: Path | None = None,
    max_files: int = 2,
    max_agents_md_lines: int = 200,
    max_net_bytes: int = 2800,
    extra_leakage_terms: list[str] | None = None,
) -> dict:
    reject_reasons: list[str] = []
    revise_reasons: list[str] = []
    warnings: list[str] = []

    if proposal_dir.is_symlink() or not proposal_dir.is_dir():
        return {
            "schema_version": "1.0.0",
            "proposal_id": proposal_dir.name,
            "verdict": "reject",
            "reject_reasons": [f"invalid proposal directory: {proposal_dir}"],
            "revise_reasons": [],
            "warnings": [],
        }

    proposal_id = proposal_dir.name
    if incumbent_snapshot is None:
        latest = baseline_common.latest_snapshot(root)
        if latest is None:
            reject_reasons.append("no valid incumbent baseline or accepted snapshot found")
            return {
                "schema_version": "1.0.0",
                "proposal_id": proposal_id,
                "verdict": "reject",
                "reject_reasons": reject_reasons,
                "revise_reasons": [],
                "warnings": [],
            }
        incumbent_snapshot = latest["path"]

    inc_state = baseline_common.validate_snapshot(incumbent_snapshot)
    if not inc_state.ok:
        reject_reasons.append(
            f"incumbent snapshot invalid ({incumbent_snapshot}): {'; '.join(inc_state.errors)}"
        )

    # 1. Check PROPOSAL.md structure and falsification condition.
    proposal_md = proposal_dir / "PROPOSAL.md"
    if not proposal_md.is_file() or proposal_md.is_symlink():
        reject_reasons.append("missing PROPOSAL.md")
    else:
        prop_text = proposal_md.read_text(encoding="utf-8")
        for heading in REQUIRED_PROPOSAL_SECTIONS:
            if heading not in prop_text:
                revise_reasons.append(f"PROPOSAL.md missing required section {heading!r}")
        falsified_match = re.search(
            r"\*\*Falsified if:\*\*\s*(.+)", prop_text
        )
        if not falsified_match or len(falsified_match.group(1).strip()) < 10:
            revise_reasons.append(
                "PROPOSAL.md must state a concrete non-empty '**Falsified if:**' condition"
            )

    # 2. Check AHE PREDICTIONS.json contract.
    pred_path = proposal_dir / "PREDICTIONS.json"
    predictions: dict = {}
    if not pred_path.is_file() or pred_path.is_symlink():
        revise_reasons.append(
            "missing PREDICTIONS.json (AHE decision observability contract)"
        )
    else:
        try:
            predictions = json.loads(pred_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            reject_reasons.append(f"invalid PREDICTIONS.json: {exc}")
        if isinstance(predictions, dict):
            comp = predictions.get("target_component")
            if comp not in RRSI_COMPONENTS:
                revise_reasons.append(
                    f"PREDICTIONS.json target_component {comp!r} must be one of {sorted(RRSI_COMPONENTS)}"
                )
            hyp_id = predictions.get("hypothesis_id")
            if not isinstance(hyp_id, str) or not hyp_id.strip():
                revise_reasons.append("PREDICTIONS.json missing non-empty hypothesis_id")
            if predictions.get("proposal_class") not in {"exploratory", "exploitative"}:
                revise_reasons.append(
                    "PREDICTIONS.json proposal_class must be 'exploratory' or 'exploitative'"
                )
            if not isinstance(predictions.get("predicted_fixes"), list) or not predictions.get("predicted_fixes"):
                revise_reasons.append(
                    "PREDICTIONS.json must declare non-empty predicted_fixes list"
                )
            if not isinstance(predictions.get("predicted_at_risk_regressions"), list):
                revise_reasons.append(
                    "PREDICTIONS.json must declare predicted_at_risk_regressions list"
                )
            rb_rel = predictions.get("rollback_snapshot")
            if not isinstance(rb_rel, str) or not rb_rel.strip():
                reject_reasons.append("PREDICTIONS.json missing rollback_snapshot")
            else:
                rb_path = Path(rb_rel) if Path(rb_rel).is_absolute() else root / rb_rel
                rb_state = baseline_common.validate_snapshot(rb_path)
                if not rb_state.ok:
                    reject_reasons.append(
                        f"rollback_snapshot {rb_rel!r} failed validation: {'; '.join(rb_state.errors)}"
                    )
            # Check repeat falsified hypothesis.
            if isinstance(comp, str) and isinstance(hyp_id, str):
                prior_rejected = _prior_rejected_hypotheses(root, proposal_id)
                if (comp, hyp_id) in prior_rejected and not predictions.get("material_difference"):
                    reject_reasons.append(
                        f"repeated falsified hypothesis ({comp}, {hyp_id}) without material_difference"
                    )

    # 3. Inspect candidate/ files and compute actual diff against incumbent.
    cand_dir = proposal_dir / "candidate"
    changed_files: list[dict] = []
    added_lines_total = 0
    removed_lines_total = 0
    net_bytes_delta = 0
    leakage_hits: list[dict] = []

    compiled_extra = [
        (f"custom_term:{term}", re.compile(re.escape(term), re.IGNORECASE))
        for term in (extra_leakage_terms or [])
        if term.strip()
    ]
    all_leakage_patterns = DEFAULT_LEAKAGE_PATTERNS + compiled_extra

    if not cand_dir.is_dir() or cand_dir.is_symlink():
        reject_reasons.append("missing candidate/ directory")
    else:
        cand_files: list[Path] = []
        for path in sorted(cand_dir.rglob("*")):
            if path.is_symlink():
                reject_reasons.append(
                    f"candidate contains symlink: {path.relative_to(cand_dir).as_posix()}"
                )
                continue
            if path.is_file():
                cand_files.append(path)

        if not cand_files:
            reject_reasons.append("candidate/ contains no files")

        if len(cand_files) > max_files:
            reject_reasons.append(
                f"RRSI edit budget exceeded: candidate modifies {len(cand_files)} file(s), "
                f"limit is {max_files}"
            )

        for cand_file in cand_files:
            rel = cand_file.relative_to(cand_dir).as_posix()
            if not baseline_common.safe_relative(rel):
                reject_reasons.append(f"unsafe candidate relative path: {rel!r}")
                continue
            if is_protected_path(rel):
                reject_reasons.append(
                    f"protected surface tampered: {rel!r} is outside the evolvable surface"
                )
                continue
            if not is_evolvable_path(rel):
                reject_reasons.append(
                    f"non-evolvable file targeted: {rel!r}"
                )
                continue

            cand_text = cand_file.read_text(encoding="utf-8")
            inc_file = incumbent_snapshot / rel
            inc_text = (
                inc_file.read_text(encoding="utf-8")
                if inc_file.is_file() and not inc_file.is_symlink()
                else ""
            )

            if rel.startswith(".opencode/agents/") and inc_text:
                fm_err = _check_agent_frontmatter_unchanged(inc_text, cand_text, rel)
                if fm_err:
                    reject_reasons.append(fm_err)

            if rel == "AGENTS.md":
                line_count = len(cand_text.splitlines())
                if line_count > max_agents_md_lines:
                    revise_reasons.append(
                        f"context-bloat smell (arXiv:2606.15828): candidate AGENTS.md has "
                        f"{line_count} lines (threshold {max_agents_md_lines})"
                    )

            diff_lines = list(
                difflib.unified_diff(
                    inc_text.splitlines(),
                    cand_text.splitlines(),
                    fromfile=f"incumbent/{rel}",
                    tofile=f"candidate/{rel}",
                    lineterm="",
                )
            )
            added = [
                ln[1:]
                for ln in diff_lines
                if ln.startswith("+") and not ln.startswith("+++")
            ]
            removed = [
                ln[1:]
                for ln in diff_lines
                if ln.startswith("-") and not ln.startswith("---")
            ]
            added_lines_total += len(added)
            removed_lines_total += len(removed)
            delta_bytes = len(cand_text.encode("utf-8")) - len(inc_text.encode("utf-8"))
            net_bytes_delta += delta_bytes

            # Screen ONLY added diff lines for benchmark/task leakage (RRSI Appendix F).
            for line_text in added:
                for kind, pat in all_leakage_patterns:
                    if pat.search(line_text):
                        leakage_hits.append(
                            {
                                "file": rel,
                                "pattern": kind,
                                "line_excerpt": line_text.strip()[:140],
                            }
                        )

            changed_files.append(
                {
                    "path": rel,
                    "is_new_file": not inc_file.is_file(),
                    "lines_added": len(added),
                    "lines_removed": len(removed),
                    "bytes_delta": delta_bytes,
                    "candidate_sha256": baseline_common.sha256_file(cand_file),
                }
            )

        if added_lines_total == 0 and removed_lines_total == 0:
            reject_reasons.append("inert candidate: zero diff lines against incumbent")

        if leakage_hits:
            reject_reasons.append(
                f"benchmark/issue leakage detected in candidate diff ({len(leakage_hits)} match(es))"
            )

        if net_bytes_delta > max_net_bytes:
            revise_reasons.append(
                f"context-cost growth +{net_bytes_delta} bytes (~+{round(net_bytes_delta/4)} tokens) "
                f"exceeds threshold +{max_net_bytes} bytes; prune or consolidate text to offset"
            )
        elif net_bytes_delta > 0 and removed_lines_total == 0:
            warnings.append(
                f"purely additive diff (+{net_bytes_delta} bytes, 0 lines removed); "
                "ensure benefit justifies context cost under RRSI cost rule"
            )

    if reject_reasons:
        verdict = "reject"
    elif revise_reasons:
        verdict = "revise"
    else:
        verdict = "pass"

    return {
        "schema_version": "1.0.0",
        "screened_at": datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
        "proposal_id": proposal_id,
        "incumbent_snapshot": (inc_state.manifest or {}).get("snapshot_id"),
        "target_component": predictions.get("target_component"),
        "hypothesis_id": predictions.get("hypothesis_id"),
        "verdict": verdict,
        "edit_budget": {
            "files_modified": len(changed_files),
            "max_files": max_files,
            "lines_added": added_lines_total,
            "lines_removed": removed_lines_total,
            "net_bytes_delta": net_bytes_delta,
            "approx_token_delta": round(net_bytes_delta / 4.0, 1),
        },
        "changed_files": changed_files,
        "leakage_hits": leakage_hits,
        "reject_reasons": reject_reasons,
        "revise_reasons": revise_reasons,
        "warnings": warnings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=None, help="Workspace root.")
    parser.add_argument(
        "--proposal",
        required=True,
        help="Proposal directory (e.g. harness/proposals/HP-20261201-001).",
    )
    parser.add_argument(
        "--incumbent",
        default=None,
        help="Incumbent snapshot directory (defaults to latest validated snapshot).",
    )
    parser.add_argument("--max-files", type=int, default=2)
    parser.add_argument("--max-agents-md-lines", type=int, default=200)
    parser.add_argument("--max-net-bytes", type=int, default=2800)
    parser.add_argument(
        "--leakage-term",
        action="append",
        default=[],
        help="Additional benchmark/case terms forbidden in candidate diffs.",
    )
    parser.add_argument(
        "--write",
        action="store_true",
        help="Write CRITIC_SCREEN.json inside the proposal directory.",
    )
    parser.add_argument("--json", action="store_true", help="Print JSON output.")
    args = parser.parse_args()

    root = (
        Path(args.root).resolve()
        if args.root
        else Path(__file__).resolve().parent.parent
    )
    prop_dir = Path(args.proposal)
    if not prop_dir.is_absolute():
        prop_dir = root / prop_dir
    inc_path = None
    if args.incumbent:
        inc_path = Path(args.incumbent)
        if not inc_path.is_absolute():
            inc_path = root / inc_path

    report = screen_proposal(
        root,
        prop_dir,
        incumbent_snapshot=inc_path,
        max_files=args.max_files,
        max_agents_md_lines=args.max_agents_md_lines,
        max_net_bytes=args.max_net_bytes,
        extra_leakage_terms=args.leakage_term,
    )

    if args.write and prop_dir.is_dir() and not prop_dir.is_symlink():
        out_path = prop_dir / "CRITIC_SCREEN.json"
        out_path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        os.chmod(out_path, 0o644)

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(
            f"VERDICT: {report['verdict'].upper()} "
            f"(proposal={report['proposal_id']}, "
            f"files={report['edit_budget']['files_modified']}/{report['edit_budget']['max_files']}, "
            f"net_bytes={report['edit_budget']['net_bytes_delta']:+d})"
        )
        for reason in report["reject_reasons"]:
            print(f"REJECT: {reason}", file=sys.stderr)
        for reason in report["revise_reasons"]:
            print(f"REVISE: {reason}", file=sys.stderr)
        for warn in report["warnings"]:
            print(f"WARN: {warn}")

    return 0 if report["verdict"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
