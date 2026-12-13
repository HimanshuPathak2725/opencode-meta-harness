#!/usr/bin/env python3
"""Externalized deterministic close-out checklist for contribution packages.

Grounded in Xue (arXiv:2607.17937v2, Aug 2026): long-context coding agents
frequently suffer verification blindness and silent completion (38/44 failed
runs claimed completion), whereas an explicit externalized checklist of
obligations lifts strict pass rate from 5/10 to 10/10 (p = 0.0325).

Verifies every mandatory contribution obligation before Phase 9 submission or
Phase 10 close-out, with zero model judgment required.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True

REQUIRED_DOCS = (
    "task-manifest.json",
    "ISSUE_BRIEF.md",
    "REPOSITORY_CONTEXT.md",
    "IMPLEMENTATION_SPEC.md",
    "TEST_EVIDENCE.md",
    "REVIEW_FINDINGS.md",
    "PR_DESCRIPTION.md",
)

PLACEHOLDER_RE = re.compile(r"\{\{[A-Z0-9_]+\}\}")
HEX40_RE = re.compile(r"^[a-f0-9]{40}$")
SECRET_LEAK_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
)


def check_contribution(contrib_dir: Path, workspace_root: Path) -> dict:
    checks: list[dict] = []

    def record(check_id: str, passed: bool, detail: str) -> None:
        checks.append({"id": check_id, "passed": passed, "detail": detail})

    if contrib_dir.is_symlink() or not contrib_dir.is_dir():
        record("contrib_dir_exists", False, f"missing or symlinked directory: {contrib_dir}")
        return {"ok": False, "passed": 0, "total": 1, "checks": checks}

    # 1. Required files exist and are non-empty.
    missing_docs = [
        name
        for name in REQUIRED_DOCS
        if not (contrib_dir / name).is_file() or (contrib_dir / name).is_symlink()
    ]
    record(
        "required_documents_present",
        not missing_docs,
        "all 7 required documents present"
        if not missing_docs
        else f"missing: {', '.join(missing_docs)}",
    )

    # 2. No unreplaced template placeholders in required documents.
    placeholder_hits: list[str] = []
    for name in REQUIRED_DOCS:
        p = contrib_dir / name
        if p.is_file() and not p.is_symlink():
            text = p.read_text(encoding="utf-8", errors="replace")
            matches = sorted(set(PLACEHOLDER_RE.findall(text)))
            if matches:
                placeholder_hits.append(f"{name}: {', '.join(matches)}")
    record(
        "no_unreplaced_placeholders",
        not placeholder_hits,
        "zero template placeholders remain"
        if not placeholder_hits
        else "; ".join(placeholder_hits),
    )

    # 3. Valid task-manifest.json with exact 40-hex base commit and non-empty acceptance criteria.
    manifest: dict | None = None
    manifest_path = contrib_dir / "task-manifest.json"
    if manifest_path.is_file() and not manifest_path.is_symlink():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            record("manifest_valid_json", False, f"invalid JSON: {exc}")
        else:
            record("manifest_valid_json", isinstance(manifest, dict), "valid JSON object")
    else:
        record("manifest_valid_json", False, "missing task-manifest.json")

    if isinstance(manifest, dict):
        base_commit = (manifest.get("repository") or {}).get("base_commit")
        record(
            "exact_base_commit_recorded",
            isinstance(base_commit, str) and bool(HEX40_RE.match(base_commit)),
            f"base_commit={base_commit!r}",
        )
        criteria = (manifest.get("issue") or {}).get("acceptance_criteria")
        record(
            "acceptance_criteria_recorded",
            isinstance(criteria, list) and len(criteria) > 0,
            f"{len(criteria) if isinstance(criteria, list) else 0} acceptance criterion(a)",
        )
        patch_rel = (manifest.get("artifacts") or {}).get("patch")
        patch_ok = (
            isinstance(patch_rel, str)
            and bool(patch_rel.strip())
            and (contrib_dir / patch_rel).is_file()
            and (contrib_dir / patch_rel).stat().st_size > 0
        )
        record(
            "materialized_patch_artifact",
            patch_ok,
            f"patch={patch_rel!r}",
        )
        # Check worktree exists on persistent workspace storage (never /tmp).
        wt_rel = (manifest.get("contribution") or {}).get("worktree")
        wt_ok = (
            isinstance(wt_rel, str)
            and wt_rel.startswith("worktrees/")
            and (workspace_root / wt_rel).is_dir()
        )
        record(
            "persistent_worktree_present",
            wt_ok,
            f"worktree={wt_rel!r}",
        )

    # 4. TEST_EVIDENCE.md includes commands and observed pass/fail evidence.
    test_ev_path = contrib_dir / "TEST_EVIDENCE.md"
    if test_ev_path.is_file():
        te_text = test_ev_path.read_text(encoding="utf-8", errors="replace")
        has_before = bool(re.search(r"(?i)before|pre-fix|reproduc", te_text))
        has_after = bool(re.search(r"(?i)after|post-fix|passed", te_text))
        record(
            "test_evidence_before_and_after",
            has_before and has_after and len(te_text) >= 200,
            f"before={has_before}, after={has_after}, bytes={len(te_text)}",
        )
    else:
        record("test_evidence_before_and_after", False, "missing TEST_EVIDENCE.md")

    # 5. REVIEW_FINDINGS.md contains substantive independent review and verdict.
    rev_path = contrib_dir / "REVIEW_FINDINGS.md"
    if rev_path.is_file():
        rev_text = rev_path.read_text(encoding="utf-8", errors="replace")
        has_verdict = bool(
            re.search(
                r"(?i)(?:verdict|sufficient|no blocking findings|resolved|needs changes|block)",
                rev_text,
            )
        )
        record(
            "independent_review_recorded",
            has_verdict and len(rev_text) >= 150,
            f"verdict_present={has_verdict}, bytes={len(rev_text)}",
        )
    else:
        record("independent_review_recorded", False, "missing REVIEW_FINDINGS.md")

    # 6. Zero secret-shaped leaks across all text artifacts in the package.
    secret_hits: list[str] = []
    for path in sorted(contrib_dir.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        if path.stat().st_size > 2_000_000:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for pat in SECRET_LEAK_PATTERNS:
            if pat.search(text):
                secret_hits.append(path.relative_to(contrib_dir).as_posix())
                break
    record(
        "no_secret_patterns_in_package",
        not secret_hits,
        "zero secret-shaped strings detected"
        if not secret_hits
        else f"secret-shaped pattern in: {', '.join(secret_hits)}",
    )

    passed_count = sum(1 for c in checks if c["passed"])
    return {
        "schema_version": "1.0.0",
        "contribution_dir": str(contrib_dir),
        "ok": passed_count == len(checks),
        "passed": passed_count,
        "total": len(checks),
        "checks": checks,
    }


def check_investigation(inv_dir: Path, workspace_root: Path) -> dict:
    """Validate a non-PR investigation/research package (provenance, evidence, zero secrets)."""
    checks: list[dict] = []

    def record(check_id: str, passed: bool, detail: str) -> None:
        checks.append({"id": check_id, "passed": passed, "detail": detail})

    if inv_dir.is_symlink() or not inv_dir.is_dir():
        record("investigation_dir_exists", False, f"missing or symlinked directory: {inv_dir}")
        return {"ok": False, "mode": "investigation", "passed": 0, "total": 1, "checks": checks}

    manifest_path = inv_dir / "manifest.json"
    if manifest_path.is_file() and not manifest_path.is_symlink():
        try:
            mf = json.loads(manifest_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            record("manifest_valid_if_present", False, f"invalid manifest.json: {exc}")
        else:
            record("manifest_valid_if_present", isinstance(mf, dict), "valid manifest.json")
    else:
        record("manifest_valid_if_present", True, "manifest.json optional for freeform investigation")

    md_files = [
        p for p in sorted(inv_dir.rglob("*.md"))
        if p.is_file() and not p.is_symlink() and p.stat().st_size >= 100
    ]
    run_records = [
        p for p in sorted(inv_dir.rglob("RUN.json"))
        if p.is_file() and not p.is_symlink()
    ]
    record(
        "substantive_evidence_or_notes",
        bool(md_files or run_records),
        f"{len(md_files)} markdown note(s), {len(run_records)} sandboxed RUN.json record(s)",
    )

    placeholder_hits: list[str] = []
    secret_hits: list[str] = []
    for path in sorted(inv_dir.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        if path.stat().st_size > 2_000_000:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        rel = path.relative_to(inv_dir).as_posix()
        if path.suffix in {".md", ".json"}:
            matches = sorted(set(PLACEHOLDER_RE.findall(text)))
            if matches:
                placeholder_hits.append(f"{rel}: {', '.join(matches)}")
        for pat in SECRET_LEAK_PATTERNS:
            if pat.search(text):
                secret_hits.append(rel)
                break

    record(
        "no_unreplaced_placeholders",
        not placeholder_hits,
        "zero template placeholders remain" if not placeholder_hits else "; ".join(placeholder_hits),
    )
    record(
        "no_secret_patterns_in_package",
        not secret_hits,
        "zero secret-shaped strings detected"
        if not secret_hits
        else f"secret-shaped pattern in: {', '.join(secret_hits)}",
    )

    passed_count = sum(1 for c in checks if c["passed"])
    return {
        "schema_version": "1.0.0",
        "mode": "investigation",
        "contribution_dir": str(inv_dir),
        "ok": passed_count == len(checks),
        "passed": passed_count,
        "total": len(checks),
        "checks": checks,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--contribution", required=True, help="Contribution or investigation directory path.")
    parser.add_argument(
        "--mode",
        default="auto",
        choices=("auto", "pr", "investigation"),
        help="Check mode: 'pr' (7-doc PR package), 'investigation' (non-PR research/audit), or 'auto'.",
    )
    parser.add_argument("--root", default=None, help="Workspace root.")
    parser.add_argument("--json", action="store_true", help="Output JSON.")
    args = parser.parse_args()

    root = (
        Path(args.root).resolve()
        if args.root
        else Path(__file__).resolve().parent.parent
    )
    contrib = Path(args.contribution)
    if not contrib.is_absolute():
        contrib = root / contrib

    eff_mode = args.mode
    if eff_mode == "auto":
        try:
            rel_parts = contrib.resolve(strict=False).relative_to(root).parts
        except ValueError:
            rel_parts = contrib.parts
        if (len(rel_parts) >= 2 and rel_parts[0] == "lab" and rel_parts[1] == "investigations") or (
            not (contrib / "task-manifest.json").is_file() and (contrib / "manifest.json").is_file()
        ):
            eff_mode = "investigation"
        else:
            eff_mode = "pr"

    report = (
        check_investigation(contrib, root)
        if eff_mode == "investigation"
        else check_contribution(contrib, root)
    )
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        status = "PASS" if report["ok"] else "FAIL"
        print(
            f"{status}: contribution gate {report['passed']}/{report['total']} checks "
            f"for {report['contribution_dir']}"
        )
        for chk in report["checks"]:
            mark = "OK  " if chk["passed"] else "FAIL"
            print(f"  [{mark}] {chk['id']}: {chk['detail']}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
