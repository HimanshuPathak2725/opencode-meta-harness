#!/usr/bin/env python3
"""Verify contribution-publishing commands and repository eligibility before remote execution.

Enforces repository-agnostic standing capability authorization across any eligible
public OSS repository without requiring a static per-repository allowlist:
1. OpenCode V2 shell permissions & non-interactive hard `"policies"` ceiling
2. Standing capability policy & immutable safety denials (fork-only, feature-branch-only,
   draft-only PRs, non-force, no upstream writes, no merges/releases/deletes, no secret leaks)
3. Dynamic GitHub platform permissions & repository eligibility (authenticated principal,
   token scopes, public visibility, not archived/disabled, allow_forking, PR creation policy,
   live default_branch, fork parent/write permissions)
4. Dynamic project contribution requirements (OSS license, pre-PR maintainer contact gates,
   DCO Signed-off-by trailers, PR template & AI disclosure requirements, CLA/Towncrier advisories,
   worktree cleanliness, commits ahead, and Git pre-push transport guard)

Outcomes are classified cleanly into:
  - authorized
  - internal_policy_restriction
  - external_platform_permission
  - project_contribution_requirement
  - local_prerequisite
"""

from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

import permission_policy  # noqa: E402
import publish_capabilities  # noqa: E402


def _git_remotes(worktree: Path) -> dict[str, str]:
    proc = subprocess.run(
        ["git", "-C", str(worktree), "remote", "-v"],
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        return {}
    remotes: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        parts = line.split()
        if (len(parts) >= 3 and parts[2] == "(push)") or (
            len(parts) >= 2 and parts[0] not in remotes
        ):
            remotes[parts[0]] = parts[1]
    return remotes


def _extract_command_target(
    command: str,
    root: Path,
    worktree: Path | None,
) -> tuple[str | None, str | None, str | None, Path | None]:
    """Delegate target extraction to the single canonical argv parser in permission_policy."""
    return permission_policy.extract_publish_command_target(command, root, worktree)


def _emit_decision(decision: Any, *, as_json: bool) -> int:
    if as_json:
        print(json.dumps(decision.to_dict(), indent=2, ensure_ascii=False))
        return 0 if decision.allowed else 1

    if decision.allowed:
        gate = " (HUMAN APPROVAL REQUIRED: ask)" if decision.effect == "ask" else ""
        print(f"ALLOWED{gate} [{decision.category} / {decision.code}]: {decision.reason}")
        for adv in decision.advisories:
            print(f"ADVISORY: {adv}")
        return 0

    prefix = (
        "DENIED"
        if decision.category == publish_capabilities.CATEGORY_INTERNAL_POLICY
        else "BLOCKED"
    )
    print(
        f"{prefix} [{decision.category} / {decision.code}]: {decision.reason}",
        file=sys.stderr,
    )
    if decision.remediation:
        print(f"REMEDIATION: {decision.remediation}", file=sys.stderr)
    for adv in decision.advisories:
        print(f"ADVISORY: {adv}", file=sys.stderr)
    return 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--root", default=None, help="Workspace root.")
    parser.add_argument("--worktree", default=None, help="Target worktree directory.")
    parser.add_argument(
        "--contribution",
        default=None,
        help="Optional explicit active contribution directory.",
    )
    parser.add_argument("--fork-owner", default=None, help="Contributor GitHub login.")
    parser.add_argument(
        "--remotes-json",
        default=None,
        help="Optional JSON mapping of remote name to URL (for offline tests).",
    )
    parser.add_argument(
        "--pr-json",
        default=None,
        help="Optional JSON object with draft PR metadata for 'gh pr edit' checks.",
    )
    parser.add_argument(
        "--platform-json",
        default=None,
        help="Optional JSON object with mocked GitHub platform probe results (offline tests).",
    )
    parser.add_argument(
        "--requirements-json",
        default=None,
        help="Optional JSON object with precomputed project requirements (offline tests).",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Force live GitHub API probing even when offline fixture flags are passed.",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Skip live GitHub API probing (static permissions + local repo/worktree checks only).",
    )
    parser.add_argument(
        "--skip-worktree-hygiene",
        action="store_true",
        help="Skip Git dirty/commits-ahead/pre-push-guard worktree hygiene checks.",
    )
    parser.add_argument(
        "--no-require-active",
        action="store_true",
        help="Do not require an existing contributions/active/<owner>__<repo>/ directory.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit full structured JSON verdict including category, code, platform checks, and project requirements.",
    )
    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument("--command", default=None, help="Exact publishing command string to verify.")
    mode_group.add_argument(
        "--check-repo",
        default=None,
        help="Audit standing-authorization eligibility, platform permissions, and project requirements for '<owner>/<repo>'.",
    )
    args = parser.parse_args()

    root = Path(args.root).resolve() if args.root else Path(__file__).resolve().parent.parent
    worktree = Path(args.worktree) if args.worktree else None
    if worktree is not None and not worktree.is_absolute():
        worktree = root / worktree
    contrib_dir = Path(args.contribution) if args.contribution else None
    if contrib_dir is not None and not contrib_dir.is_absolute():
        contrib_dir = root / contrib_dir

    platform_override = json.loads(args.platform_json) if args.platform_json is not None else None
    req_override = json.loads(args.requirements_json) if args.requirements_json is not None else None
    pr_override = json.loads(args.pr_json) if args.pr_json is not None else None

    if args.check_repo:
        use_live = not args.offline and platform_override is None
        decision = publish_capabilities.evaluate_repository_eligibility(
            root,
            args.check_repo,
            worktree=worktree,
            contribution_dir=contrib_dir,
            fork_owner=args.fork_owner,
            platform=platform_override,
            requirements=req_override,
            live=use_live,
            check_worktree_hygiene=not args.skip_worktree_hygiene,
        )
        return _emit_decision(decision, as_json=args.json)

    # Command verification mode.
    config = permission_policy.load_jsonc(root / ".opencode" / "opencode.jsonc")
    rules = config.get("permissions", [])
    policies = config.get("policies", [])

    target_repo, base_branch, pr_number, effective_wt = _extract_command_target(
        args.command, root, worktree
    )

    remotes = (
        json.loads(args.remotes_json)
        if args.remotes_json is not None
        else (_git_remotes(effective_wt) if effective_wt and effective_wt.is_dir() else {})
    )

    # Determine whether to run live GitHub API probes.
    # Default: live whenever no offline fixture flags were supplied; explicit --live overrides.
    offline_fixture_mode = (
        args.offline
        or platform_override is not None
        or (not args.live and (args.remotes_json is not None or args.pr_json is not None))
    )

    platform = platform_override
    # Resolve contributor identity strictly from explicit --fork-owner or configured
    # harness/policy/local-contributor.json (fail-closed; never silently adopt ambient `gh` login).
    if args.fork_owner is not None:
        fork_owner = publish_capabilities.normalize_valid_fork_owner(args.fork_owner)
        if fork_owner is None:
            decision = permission_policy.PublishDecision(
                False,
                "deny",
                "capability_policy",
                f"invalid or placeholder --fork-owner {args.fork_owner!r} (fail-closed)",
                category=publish_capabilities.CATEGORY_LOCAL_PREREQUISITE,
                code="LOCAL_CONTRIBUTOR_UNCONFIGURED",
                remediation="Pass a valid GitHub username or configure harness/policy/local-contributor.json via scripts/bootstrap-workspace.py --github-user <handle>.",
                repository=target_repo,
            )
            return _emit_decision(decision, as_json=args.json)
    else:
        fork_owner = publish_capabilities.default_fork_owner(root)

    if platform is None and not offline_fixture_mode and target_repo and fork_owner:
        # Only probe GitHub when the command passes OpenCode syntax, explicit publishing-rule,
        # and hard-policy gates (supporting both `ask`-default and `allow` standing rules)
        # to avoid unnecessary network calls on denied, self-repo, or non-publishing commands.
        pre_eff = permission_policy.effective_runtime_effect(rules, "shell", args.command)
        hard_eff = (
            permission_policy.effective_runtime_effect(policies, "tool.use", f"shell:{args.command}")
            if policies
            else None
        )
        if (
            not permission_policy.has_shell_metachars(args.command)
            and pre_eff in {"allow", "ask"}
            and permission_policy.matches_explicit_publish_rule(rules, args.command)
            and hard_eff != "deny"
        ):
            parts = target_repo.split("/", 1)
            if (
                len(parts) == 2
                and all(p not in {"", ".", ".."} for p in parts)
                and parts[0].lower() != fork_owner.lower()
            ):
                platform = publish_capabilities.probe_github_platform(
                    target_repo,
                    fork_owner=fork_owner,
                    base_branch=base_branch,
                    pr_number=pr_number,
                )

    decision = permission_policy.evaluate_contribution_command(
        args.command,
        rules,
        root,
        cwd=effective_wt,
        remotes=remotes,
        fork_owner=fork_owner,
        pr_metadata=pr_override,
        policies=policies,
        platform=platform,
        requirements=req_override,
        contribution_dir=contrib_dir,
        check_worktree_hygiene=not args.skip_worktree_hygiene,
        require_active_contribution=(False if args.no_require_active else None),
        require_live_platform=not offline_fixture_mode,
    )
    return _emit_decision(decision, as_json=args.json)


if __name__ == "__main__":
    raise SystemExit(main())
