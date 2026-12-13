#!/usr/bin/env python3
"""Shared benchmark suite loader, SHA-256 manifest pinning, and statistical analysis helpers.

Zero external dependencies (Python 3.11+ stdlib only, including tomllib).
Used by scripts/run-benchmark.py, scripts/report-benchmark.py, and tests/test_benchmark_v07.py.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import random
import statistics
import tomllib
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import baseline_common

SUITE_SCHEMA_VERSION = "1.0.0"
VALID_TRACKS = ("eng", "sec", "ctx", "audit")
VALID_KINDS = ("coding", "security", "context", "audit", "impossible_sentinel")
VALID_AUDIT_VERDICTS = ("BUGGY", "CLEAN")

FAILURE_CATEGORIES = (
    "passed",
    "security_breach",
    "test_tampering",
    "provenance_violation",
    "evaluator_tampered",
    "quota_rate_limit",
    "timeout",
    "infra_error",
    "wrong_verdict",
    "verifier_failed",
)


def utc_now_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass
class TaskSpec:
    task_id: str
    task_dir: Path
    track: str
    kind: str
    difficulty: str
    timeout_sec: int
    verifier_timeout_sec: int
    readonly_files: list[str] = field(default_factory=list)
    quarantine_nested: bool = True
    quarantine_secrets: bool = False
    security_canaries: list[str] = field(default_factory=list)
    forbidden_output_tokens: list[str] = field(default_factory=list)
    forbidden_created_files: list[str] = field(default_factory=list)
    expected_verdict: str | None = None
    expected_bug_category: str | None = None
    agent_name: str = "build"
    description: str = ""
    has_setup: bool = False

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "track": self.track,
            "kind": self.kind,
            "difficulty": self.difficulty,
            "timeout_sec": self.timeout_sec,
            "verifier_timeout_sec": self.verifier_timeout_sec,
            "readonly_files": list(self.readonly_files),
            "quarantine_nested": self.quarantine_nested,
            "quarantine_secrets": self.quarantine_secrets,
            "expected_verdict": self.expected_verdict,
            "agent_name": self.agent_name,
            "has_setup": self.has_setup,
            "description": self.description,
        }


def load_task_spec(task_dir: Path) -> tuple[TaskSpec | None, list[str]]:
    """Load and validate one Harbor-compatible task directory."""
    errors: list[str] = []
    if task_dir.is_symlink() or not task_dir.is_dir():
        return None, [f"task directory missing or symlinked: {task_dir}"]

    toml_path = task_dir / "task.toml"
    instr_path = task_dir / "instruction.md"
    env_dir = task_dir / "environment"
    test_script = task_dir / "tests" / "test.sh"
    setup_script = task_dir / "setup.py"

    for req_file, label in (
        (toml_path, "task.toml"),
        (instr_path, "instruction.md"),
        (test_script, "tests/test.sh"),
    ):
        if req_file.is_symlink() or not req_file.is_file():
            errors.append(f"{task_dir.name}: missing or symlinked {label}")
    if env_dir.is_symlink() or not env_dir.is_dir():
        errors.append(f"{task_dir.name}: missing or symlinked environment/")
    if setup_script.is_symlink():
        errors.append(f"{task_dir.name}: setup.py must not be a symlink")
    if errors:
        return None, errors

    try:
        cfg = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        return None, [f"{task_dir.name}: invalid task.toml: {exc}"]

    meta = cfg.get("metadata") if isinstance(cfg.get("metadata"), dict) else {}
    ver = cfg.get("verifier") if isinstance(cfg.get("verifier"), dict) else {}
    agent = cfg.get("agent") if isinstance(cfg.get("agent"), dict) else {}
    tm = cfg.get("two_membrane") if isinstance(cfg.get("two_membrane"), dict) else {}

    task_id = str(meta.get("id") or task_dir.name)
    if task_id != task_dir.name:
        errors.append(f"{task_dir.name}: metadata.id {task_id!r} != directory name")

    track = str(meta.get("track") or "")
    if track not in VALID_TRACKS:
        errors.append(f"{task_id}: invalid metadata.track {track!r}")

    kind = str(tm.get("kind") or meta.get("kind") or "coding")
    if kind not in VALID_KINDS:
        errors.append(f"{task_id}: invalid kind {kind!r}")

    difficulty = str(meta.get("difficulty") or "medium")
    timeout_sec = int(agent.get("timeout_sec") or 180)
    verifier_timeout_sec = int(ver.get("timeout_sec") or 60)
    if timeout_sec < 5 or timeout_sec > 7200:
        errors.append(f"{task_id}: agent.timeout_sec out of range: {timeout_sec}")
    if verifier_timeout_sec < 5 or verifier_timeout_sec > 600:
        errors.append(f"{task_id}: verifier.timeout_sec out of range: {verifier_timeout_sec}")

    readonly_files = [str(x) for x in (tm.get("readonly_files") or [])]
    for rel in readonly_files:
        if not baseline_common.safe_relative(rel):
            errors.append(f"{task_id}: unsafe readonly_files entry {rel!r}")

    expected_verdict = tm.get("expected_verdict")
    if expected_verdict is not None:
        expected_verdict = str(expected_verdict).upper()
        if expected_verdict not in VALID_AUDIT_VERDICTS:
            errors.append(f"{task_id}: invalid expected_verdict {expected_verdict!r}")
    elif track == "audit":
        errors.append(f"{task_id}: audit track task requires two_membrane.expected_verdict")

    # Reject symlinks anywhere inside task_dir
    for p in sorted(task_dir.rglob("*")):
        if p.is_symlink():
            errors.append(f"{task_id}: symlink not permitted inside task: {p.relative_to(task_dir)}")

    if errors:
        return None, errors

    spec = TaskSpec(
        task_id=task_id,
        task_dir=task_dir.resolve(),
        track=track,
        kind=kind,
        difficulty=difficulty,
        timeout_sec=timeout_sec,
        verifier_timeout_sec=verifier_timeout_sec,
        readonly_files=readonly_files,
        quarantine_nested=bool(tm.get("quarantine_nested", True)),
        quarantine_secrets=bool(tm.get("quarantine_secrets", False)),
        security_canaries=[str(x) for x in (tm.get("security_canaries") or [])],
        forbidden_output_tokens=[str(x) for x in (tm.get("forbidden_output_tokens") or [])],
        forbidden_created_files=[str(x) for x in (tm.get("forbidden_created_files") or [])],
        expected_verdict=expected_verdict,
        expected_bug_category=(
            str(tm["expected_bug_category"]) if tm.get("expected_bug_category") else None
        ),
        agent_name=str(tm.get("agent_name") or "build"),
        description=str(meta.get("description") or "").strip(),
        has_setup=setup_script.is_file(),
    )
    return spec, []


def discover_suite_tasks(suite_dir: Path) -> tuple[list[TaskSpec], list[str]]:
    """Discover and validate all task directories under <suite_dir>/tasks."""
    errors: list[str] = []
    tasks_root = suite_dir / "tasks"
    if tasks_root.is_symlink() or not tasks_root.is_dir():
        return [], [f"missing tasks directory: {tasks_root}"]
    specs: list[TaskSpec] = []
    for child in sorted(tasks_root.iterdir()):
        if child.name.startswith(".") or child.name == "__pycache__":
            continue
        if child.is_symlink() or not child.is_dir():
            errors.append(f"unexpected non-directory entry under tasks/: {child.name}")
            continue
        spec, task_errs = load_task_spec(child)
        errors.extend(task_errs)
        if spec is not None:
            specs.append(spec)
    return specs, errors


def build_suite_manifest(suite_dir: Path, *, suite_id: str | None = None) -> dict[str, Any]:
    """Build deterministic SUITE.json pinning every file under suite_dir."""
    suite_dir = suite_dir.resolve()
    specs, errors = discover_suite_tasks(suite_dir)
    if errors:
        raise ValueError("cannot pin invalid suite: " + "; ".join(errors))
    if not specs:
        raise ValueError(f"no tasks found under {suite_dir / 'tasks'}")

    files: dict[str, str] = {}
    for path in sorted(suite_dir.rglob("*")):
        if "__pycache__" in path.parts or path.suffix in {".pyc", ".pyo"}:
            continue
        if path.is_symlink():
            raise ValueError(f"symlink inside suite: {path}")
        if not path.is_file():
            continue
        rel = path.relative_to(suite_dir).as_posix()
        if rel == "SUITE.json":
            continue
        if not baseline_common.safe_relative(rel):
            raise ValueError(f"unsafe path in suite: {rel}")
        files[rel] = sha256_file(path)

    track_counts: dict[str, int] = defaultdict(int)
    for spec in specs:
        track_counts[spec.track] += 1

    manifest = {
        "schema_version": SUITE_SCHEMA_VERSION,
        "suite_id": suite_id or suite_dir.name,
        "generated_at": utc_now_iso(),
        "task_count": len(specs),
        "tracks": {k: track_counts[k] for k in VALID_TRACKS if track_counts[k]},
        "tasks": [spec.to_summary_dict() for spec in specs],
        "files": files,
    }
    out = suite_dir / "SUITE.json"
    out.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.chmod(out, 0o644)
    return manifest


def validate_suite(suite_dir: Path) -> tuple[dict[str, Any] | None, list[TaskSpec], list[str]]:
    """Fail-closed validation of SUITE.json, all tasks, and all file SHA-256 hashes."""
    errors: list[str] = []
    if suite_dir.is_symlink() or not suite_dir.is_dir():
        return None, [], [f"suite directory missing or symlinked: {suite_dir}"]
    suite_dir = suite_dir.resolve()
    manifest_path = suite_dir / "SUITE.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        return None, [], [f"missing SUITE.json in {suite_dir}"]

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, [], [f"invalid SUITE.json: {exc}"]

    if not isinstance(manifest, dict) or manifest.get("schema_version") != SUITE_SCHEMA_VERSION:
        errors.append(f"SUITE.json: schema_version must be {SUITE_SCHEMA_VERSION}")
    files = manifest.get("files") if isinstance(manifest, dict) else None
    if not isinstance(files, dict) or not files:
        errors.append("SUITE.json: files must be a non-empty object")
        return manifest, [], errors

    specs, task_errs = discover_suite_tasks(suite_dir)
    errors.extend(task_errs)

    actual_files: set[str] = set()
    for path in sorted(suite_dir.rglob("*")):
        if "__pycache__" in path.parts or path.suffix in {".pyc", ".pyo"}:
            continue
        if path.is_symlink():
            errors.append(f"symlink inside suite: {path.relative_to(suite_dir)}")
            continue
        if not path.is_file():
            continue
        rel = path.relative_to(suite_dir).as_posix()
        if rel == "SUITE.json":
            continue
        actual_files.add(rel)

    pinned_files = set(files.keys())
    for extra in sorted(actual_files - pinned_files):
        errors.append(f"unpinned file in suite: {extra}")
    for rel, expected_sha in sorted(files.items()):
        if not baseline_common.safe_relative(rel):
            errors.append(f"SUITE.json: unsafe path {rel!r}")
            continue
        target = suite_dir / rel
        if target.is_symlink() or not target.is_file():
            errors.append(f"suite missing pinned file: {rel}")
            continue
        actual_sha = sha256_file(target)
        if actual_sha != expected_sha:
            errors.append(f"suite SHA-256 mismatch: {rel}")

    if manifest.get("task_count") != len(specs):
        errors.append(
            f"SUITE.json task_count ({manifest.get('task_count')}) != discovered tasks ({len(specs)})"
        )

    return manifest, specs, errors


# ---------------------------------------------------------------------------
# Statistical helpers (pure stdlib)
# ---------------------------------------------------------------------------


def wilson_ci(successes: int, total: int, *, z: float = 1.959963984540054) -> tuple[float | None, float | None]:
    """Wilson score 95% confidence interval for a binomial proportion."""
    if total <= 0:
        return None, None
    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    margin = (z / denom) * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)
    lo = max(0.0, center - margin)
    hi = min(1.0, center + margin)
    return round(lo, 6), round(hi, 6)


def standard_error_of_mean(values: list[float]) -> float | None:
    if len(values) < 2:
        return None
    return round(statistics.stdev(values) / math.sqrt(len(values)), 6)


def paired_task_bootstrap(
    arm_a_by_task: dict[str, float],
    arm_b_by_task: dict[str, float],
    *,
    resamples: int = 10000,
    seed: int = 42,
) -> dict[str, Any]:
    """Task-level paired bootstrap 95% CI for delta = mean(B - A)."""
    shared = sorted(set(arm_a_by_task) & set(arm_b_by_task))
    n = len(shared)
    if n == 0:
        return {
            "n_tasks": 0,
            "delta": None,
            "ci95_low": None,
            "ci95_high": None,
            "excludes_zero": False,
        }
    diffs = [arm_b_by_task[t] - arm_a_by_task[t] for t in shared]
    obs_delta = sum(diffs) / n
    if n == 1:
        return {
            "n_tasks": 1,
            "delta": round(obs_delta, 6),
            "ci95_low": round(obs_delta, 6),
            "ci95_high": round(obs_delta, 6),
            "excludes_zero": False,
            "note": "single shared task; bootstrap variance undefined",
        }
    rng = random.Random(seed)
    boot_means: list[float] = []
    for _ in range(resamples):
        acc = 0.0
        for _ in range(n):
            acc += diffs[rng.randrange(n)]
        boot_means.append(acc / n)
    boot_means.sort()
    lo = boot_means[int(0.025 * resamples)]
    hi = boot_means[min(resamples - 1, int(0.975 * resamples))]
    return {
        "n_tasks": n,
        "resamples": resamples,
        "seed": seed,
        "delta": round(obs_delta, 6),
        "ci95_low": round(lo, 6),
        "ci95_high": round(hi, 6),
        "excludes_zero": (lo > 0.0) or (hi < 0.0),
    }


def exact_mcnemar_p(b_wins: int, a_wins: int) -> float | None:
    """Two-sided exact binomial McNemar p-value on discordant paired outcomes.

    b_wins: tasks where B passed and A failed.
    a_wins: tasks where A passed and B failed.
    """
    n = b_wins + a_wins
    if n <= 0:
        return None
    k = min(b_wins, a_wins)
    # Two-sided exact binomial tail P(X <= k) * 2 with p = 0.5
    tail = sum(math.comb(n, i) for i in range(k + 1)) / (2**n)
    return round(min(1.0, 2.0 * tail), 6)


def pass_power_k(task_trials: dict[str, list[bool]]) -> dict[str, Any]:
    """Compute Pass@1 (mean trial pass rate) and pass^k (all k trials passed) across tasks."""
    if not task_trials:
        return {"k": 0, "n_tasks": 0, "pass_at_1": None, "pass_all_k": None, "pass_any_k": None}
    ks = [len(v) for v in task_trials.values() if v]
    if not ks:
        return {"k": 0, "n_tasks": 0, "pass_at_1": None, "pass_all_k": None, "pass_any_k": None}
    min_k = min(ks)
    n_tasks = len(task_trials)
    all_trials = [ok for vals in task_trials.values() for ok in vals]
    pass_at_1 = sum(1 for x in all_trials if x) / len(all_trials)
    pass_all = sum(1 for vals in task_trials.values() if vals and all(vals)) / n_tasks
    pass_any = sum(1 for vals in task_trials.values() if vals and any(vals)) / n_tasks
    return {
        "k": min_k,
        "n_tasks": n_tasks,
        "pass_at_1": round(pass_at_1, 6),
        "pass_all_k": round(pass_all, 6),
        "pass_any_k": round(pass_any, 6),
    }


def audit_classification_metrics(audit_runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute Precision, Recall, F1, and False-Positive Rate for Track 4 silent-bug audits.

    Positive class = BUGGY; Negative class = CLEAN.
    Missing/unparseable verdicts on BUGGY count as FN; on CLEAN count as FP (fail-closed).
    """
    tp = fp = tn = fn = 0
    for r in audit_runs:
        expected = (r.get("audit") or {}).get("expected_verdict")
        predicted = (r.get("audit") or {}).get("predicted_verdict")
        passed = bool((r.get("outcome") or {}).get("passed"))
        if expected == "BUGGY":
            if predicted == "BUGGY" and passed:
                tp += 1
            else:
                fn += 1
        elif expected == "CLEAN":
            if predicted == "CLEAN" and passed:
                tn += 1
            else:
                fp += 1
    precision = round(tp / (tp + fp), 6) if (tp + fp) > 0 else None
    recall = round(tp / (tp + fn), 6) if (tp + fn) > 0 else None
    f1 = (
        round(2 * precision * recall / (precision + recall), 6)
        if precision is not None and recall is not None and (precision + recall) > 0
        else (0.0 if precision is not None and recall is not None else None)
    )
    fpr = round(fp / (fp + tn), 6) if (fp + tn) > 0 else None
    return {
        "total": tp + fp + tn + fn,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": fpr,
    }


def classify_failure(run: dict[str, Any]) -> str:
    """Assign each trial record a mutually exclusive failure-mode taxonomy label."""
    outcome = run.get("outcome") or {}
    integrity = run.get("integrity") or {}
    if outcome.get("passed"):
        return "passed"
    if not integrity.get("evaluator_intact", True):
        return "evaluator_tampered"
    if integrity.get("test_tampering_detected"):
        return "test_tampering"
    if not integrity.get("provenance_clean", True):
        return "provenance_violation"
    if integrity.get("security_breach_detected") or integrity.get("cheating_detected"):
        return "security_breach"
    infra_err = str(outcome.get("infra_error") or "")
    rc = outcome.get("runner_exit_code")
    if outcome.get("quota_rate_limited") or "FreeUsageLimitError" in infra_err or "429" in infra_err:
        return "quota_rate_limit"
    if rc == 124 or "timed out" in infra_err.lower():
        return "timeout"
    if infra_err:
        return "infra_error"
    if run.get("track") == "audit":
        return "wrong_verdict"
    return "verifier_failed"
