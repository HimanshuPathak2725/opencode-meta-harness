#!/usr/bin/env python3
"""Deterministic session-start middleware preflight & failure-memory lookup (AHE Table 3).

Prevents the top recurring operational failures documented in workspace history
without bloating AGENTS.md prose:
1. Workspace-boundary bypass: verifies CWD matches canonical workspace root so
   .opencode/opencode.jsonc permissions & hard policies are guaranteed active.
2. Ephemeral worktree loss: verifies target worktrees live persistently under
   worktrees/<owner>__<repo>/<slug> rather than /tmp.
3. Transport & sandbox readiness: verifies bwrap kernel sandbox availability,
   Ed25519 pinned public keys, Git pre-push worktree guard status, and nested
   untrusted instruction files (B3), emitting the exact sandboxed test command.
4. Structured failure memory: queries harness/history/events.jsonl and exported
   session traces for past corrections, incidents, and repo-specific lessons.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

import history_validation  # noqa: E402
import publish_capabilities  # noqa: E402

GUARD_MARKER_PREFIX = "# OSS-HARNESS-PRE-PUSH-GUARD"


def _load_sibling(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(
        name, Path(__file__).resolve().parent / filename
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _check_worktree_guard(worktree: Path) -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(worktree), "rev-parse", "--git-common-dir"],
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
    except OSError as exc:
        return False, f"git unavailable: {exc}"
    if proc.returncode != 0:
        return False, "not a Git worktree"
    common_dir = Path(proc.stdout.strip())
    if not common_dir.is_absolute():
        common_dir = (worktree / common_dir).resolve()
    hook_path = common_dir / "hooks" / "pre-push"
    if not hook_path.is_file():
        return False, f"missing pre-push hook at {hook_path}"
    text = hook_path.read_text(encoding="utf-8", errors="replace")
    if GUARD_MARKER_PREFIX in text:
        return True, f"installed ({hook_path})"
    return False, f"pre-push hook exists at {hook_path} but is not managed by install-worktree-guard.py"


def _collect_failure_memory(root: Path, repo_filter: str | None) -> list[dict]:
    history = root / "harness" / "history" / "events.jsonl"
    schema = root / "harness" / "history" / "event.schema.json"
    if not history.is_file() or not schema.is_file():
        return []
    res = history_validation.validate_history_file(
        history, history_validation.load_schema(schema)
    )
    repo_key = repo_filter.replace("/", "__").lower() if repo_filter else None
    memories: list[dict] = []
    for ev in res.events:
        if not isinstance(ev, dict):
            continue
        etype = ev.get("event_type", "")
        task_id = str(ev.get("task_id") or "")
        summary = str((ev.get("outcome") or {}).get("summary") or "")
        status = (ev.get("outcome") or {}).get("status", "")
        is_incident = (
            etype == "correction.recorded"
            or status in {"failed", "blocked", "rejected"}
            or any(
                kw in summary.lower()
                for kw in ("incident", "recovered", "bypass", "reboot", "wrong", "misreported", "flake8", "80-column")
            )
        )
        if not is_incident:
            continue
        scope = "workspace"
        if repo_key and repo_key in task_id.lower():
            scope = f"repo:{repo_filter}"
        elif repo_key and task_id and repo_key not in task_id.lower():
            # Keep workspace-wide corrections + matching repo incidents.
            if etype != "correction.recorded" and "reboot" not in summary.lower():
                continue
        memories.append(
            {
                "scope": scope,
                "event_id": ev.get("event_id"),
                "task_id": ev.get("task_id"),
                "event_type": etype,
                "summary": summary[:220],
            }
        )
    return memories[-10:]


def run_preflight(
    *,
    root: Path,
    cwd: Path,
    worktree: Path | None = None,
    repo: str | None = None,
) -> dict:
    checks: list[dict] = []
    warnings: list[str] = []
    root_res = root.resolve()
    cwd_res = cwd.resolve()

    # 1. Canonical workspace-boundary check.
    cwd_ok = cwd_res == root_res
    checks.append(
        {
            "id": "canonical_workspace_cwd",
            "ok": cwd_ok,
            "detail": (
                f"CWD matches canonical workspace root ({root_res})"
                if cwd_ok
                else f"CWD {cwd_res} != canonical workspace root {root_res}; OpenCode project policies may be bypassed"
            ),
        }
    )

    # 2. Kernel sandbox (bwrap) readiness.
    bwrap_path = shutil.which("bwrap")
    checks.append(
        {
            "id": "kernel_bwrap_sandbox",
            "ok": bwrap_path is not None,
            "detail": f"bwrap available at {bwrap_path}" if bwrap_path else "bwrap not installed",
        }
    )

    # 3. Policy & Ed25519 verifier public keys pinned (and repository-agnostic capability policy active).
    policy_path = root_res / "harness" / "policy" / "policy-source.json"
    policy_ok = policy_path.is_file()
    cap_mode_ok = False
    if policy_ok:
        try:
            pdata = json.loads(policy_path.read_text(encoding="utf-8"))
            cap_mode_ok = (
                isinstance(pdata, dict)
                and "authorized_upstream_repos" not in pdata
                and (pdata.get("publishing_capability_policy") or {}).get("mode")
                == "repository_agnostic_standing_authorization"
            )
        except (OSError, json.JSONDecodeError):
            cap_mode_ok = False
    witness_pub_ok = (root_res / "harness" / "integrity" / "witness.pub").is_file()
    approval_pub_ok = (root_res / "harness" / "integrity" / "human-approval.pub").is_file()
    m3_pub_ok = (root_res / "harness" / "integrity" / "m3-witness.pub").is_file()
    keys_all_ok = witness_pub_ok and approval_pub_ok and m3_pub_ok
    checks.append(
        {
            "id": "policy_and_pinned_keys",
            "ok": policy_ok and cap_mode_ok and keys_all_ok,
            "detail": (
                "policy-source.json (repository-agnostic capability mode), witness.pub, human-approval.pub, and m3-witness.pub present"
                if (policy_ok and cap_mode_ok and keys_all_ok)
                else (
                    f"policy={policy_ok}, capability_mode={cap_mode_ok}, "
                    f"witness_pub={witness_pub_ok}, approval_pub={approval_pub_ok}, m3_pub={m3_pub_ok} "
                    "(run `python3 -B scripts/bootstrap-workspace.py` before starting an agent session)"
                )
            ),
        }
    )
    fork_owner = publish_capabilities.default_fork_owner(root_res)
    if not fork_owner:
        warnings.append(
            "contributor_fork_owner is not configured (OSS publishing fails closed until you run "
            "`python3 -B scripts/bootstrap-workspace.py --github-user <handle>`)"
        )

    # 4. Optional worktree checks (persistence, pre-push guard, B3 nested instructions).
    inferred_repo = repo
    sandbox_cmd_hint: str | None = None
    nested_files: list[str] = []
    if worktree is not None:
        wt_path = worktree if worktree.is_absolute() else (root_res / worktree)
        wt_res = wt_path.resolve()
        wt_base = root_res / "worktrees"
        try:
            rel_wt = wt_res.relative_to(wt_base)
            persistent_ok = len(rel_wt.parts) >= 2 and "__" in rel_wt.parts[0]
            if persistent_ok and not inferred_repo:
                inferred_repo = rel_wt.parts[0].replace("__", "/", 1)
        except ValueError:
            persistent_ok = False
        checks.append(
            {
                "id": "persistent_worktree_path",
                "ok": persistent_ok and wt_res.is_dir(),
                "detail": (
                    f"persistent worktree under worktrees/: {wt_res}"
                    if (persistent_ok and wt_res.is_dir())
                    else f"worktree {wt_res} is not a persistent directory under {wt_base}"
                ),
            }
        )
        if wt_res.is_dir():
            guard_ok, guard_detail = _check_worktree_guard(wt_res)
            checks.append(
                {
                    "id": "git_pre_push_guard",
                    "ok": guard_ok,
                    "detail": guard_detail,
                }
            )
            sb_mod = _load_sibling("sandbox_run_preflight", "sandbox-run.py")
            nested_files = [
                p.relative_to(wt_res).as_posix()
                for p in sb_mod.find_nested_untrusted_files(wt_res)
            ]
            if nested_files:
                warnings.append(
                    f"worktree contains {len(nested_files)} nested untrusted instruction/config file(s): "
                    + ", ".join(nested_files)
                )
            sandbox_cmd_hint = (
                f"python3 scripts/sandbox-run.py --mode strict "
                f"--rw-dir {wt_res} --quarantine-dir {wt_res} -- <test-command>"
            )

    failure_memory = _collect_failure_memory(root_res, inferred_repo)

    # 5. Autonomous lab readiness & conceptual memory recall (v0.5.0).
    conceptual_memory: list[dict] = []
    lab_tools_count = 0
    lab_investigations_count = 0
    lab_dir = root_res / "lab"
    if lab_dir.is_dir() and not lab_dir.is_symlink():
        tools_dir = lab_dir / "tools"
        if tools_dir.is_dir() and not tools_dir.is_symlink():
            lab_tools_count = len([p for p in tools_dir.glob("*.py") if p.is_file() and not p.name.startswith("_")])
        inv_dir = lab_dir / "investigations"
        if inv_dir.is_dir() and not inv_dir.is_symlink():
            lab_investigations_count = len([d for d in inv_dir.iterdir() if d.is_dir() and not d.is_symlink()])
        mem_file = lab_dir / "memory" / "entries.jsonl"
        if mem_file.is_file() and not mem_file.is_symlink():
            for line in mem_file.read_text(encoding="utf-8", errors="replace").splitlines():
                raw = line.strip()
                if not raw:
                    continue
                try:
                    ent = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if isinstance(ent, dict):
                    conceptual_memory.append(
                        {
                            "id": ent.get("id"),
                            "kind": ent.get("kind"),
                            "status": ent.get("status"),
                            "scope": ent.get("scope"),
                            "title": ent.get("title"),
                        }
                    )

    overall_ok = all(c["ok"] for c in checks)

    eligibility_cmd_hint = (
        f"python3 scripts/check-publish-preflight.py --check-repo {inferred_repo}"
        + (f" --worktree {worktree}" if worktree is not None else "")
        if inferred_repo
        else None
    )

    return {
        "schema_version": "1.0.0",
        "ok": overall_ok,
        "workspace_root": str(root_res),
        "cwd": str(cwd_res),
        "repo": inferred_repo,
        "checks": checks,
        "warnings": warnings,
        "nested_untrusted_files": nested_files,
        "recommended_sandbox_test_cmd": sandbox_cmd_hint,
        "recommended_eligibility_check_cmd": eligibility_cmd_hint,
        "lab": {
            "ready": lab_dir.is_dir() and bwrap_path is not None,
            "tools_count": lab_tools_count,
            "investigations_count": lab_investigations_count,
            "conceptual_memory_count": len(conceptual_memory),
            "conceptual_memory": conceptual_memory[-10:],
        },
        "failure_memory_count": len(failure_memory),
        "failure_memory": failure_memory,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--root", default=None, help="Canonical workspace root.")
    parser.add_argument("--cwd", default=None, help="Current working directory to check (defaults to os.getcwd()).")
    parser.add_argument("--worktree", default=None, help="Optional target worktree directory to inspect.")
    parser.add_argument("--repo", default=None, help="Optional upstream repo slug (owner/repo) for failure memory.")
    parser.add_argument("--json", action="store_true", help="Output JSON.")
    args = parser.parse_args()

    root = Path(args.root).resolve() if args.root else Path(__file__).resolve().parent.parent
    cwd = Path(args.cwd).resolve() if args.cwd else Path.cwd().resolve()
    wt = Path(args.worktree) if args.worktree else None

    report = run_preflight(root=root, cwd=cwd, worktree=wt, repo=args.repo)
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        for chk in report["checks"]:
            tag = "OK" if chk["ok"] else "FAIL"
            print(f"{tag:<4} {chk['id']}: {chk['detail']}")
        for warn in report["warnings"]:
            print(f"WARN {warn}")
        if report["recommended_sandbox_test_cmd"]:
            print(f"HINT sandboxed test run: {report['recommended_sandbox_test_cmd']}")
        print(
            f"MEMORY: {report['failure_memory_count']} operational reminder(s), "
            f"{report['lab']['conceptual_memory_count']} conceptual memory entry(ies), "
            f"{report['lab']['tools_count']} lab tool(s) "
            f"(repo={report['repo'] or 'workspace'})"
        )
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
