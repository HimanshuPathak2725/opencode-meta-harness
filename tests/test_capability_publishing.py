"""Regression tests for v0.4.0 repository-agnostic capability-based publishing,
dynamic platform permission validation, project contribution requirement checks,
failure-taxonomy separation, and v2 Git transport pre-push guard.

All tests run in isolated temporary workspaces without contacting the network.
"""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

from tests import (
    WORKSPACE_ROOT,
    permission_policy,
    run_script,
    temporary_directory,
    write_text,
)

import publish_capabilities  # noqa: E402

CONFIG_PATH = WORKSPACE_ROOT / ".opencode" / "opencode.jsonc"
POLICY_SOURCE_PATH = WORKSPACE_ROOT / "harness" / "policy" / "policy-source.json"
AGENT_DIR = WORKSPACE_ROOT / ".opencode" / "agents"
AGENT_NAMES = (
    "investigator.md",
    "repo-analyst.md",
    "adversarial-reviewer.md",
    "test-auditor.md",
    "harness-evolver.md",
)


def _healthy_platform(
    upstream_repo: str = "opencv/opencv",
    *,
    fork_owner: str = "octocat",
    default_branch: str = "5.x",
    license_spdx: str | None = "Apache-2.0",
    fork_exists: bool = True,
    web_commit_signoff_required: bool = False,
    token_type: str = "classic_oauth_or_pat",
    oauth_scopes: list[str] | None = None,
    upstream_overrides: dict | None = None,
    fork_overrides: dict | None = None,
    auth_overrides: dict | None = None,
    base_branch_info: dict | None = None,
    pr_info: dict | None = None,
) -> dict:
    _, repo_name = upstream_repo.split("/", 1)
    auth = {
        "authenticated": True,
        "status": 200,
        "login": fork_owner,
        "token_type": token_type,
        "oauth_scopes": ["repo", "read:org"] if oauth_scopes is None else oauth_scopes,
        "error": None,
        "network_error": False,
    }
    if auth_overrides:
        auth.update(auth_overrides)
    upstream = {
        "exists": True,
        "status": 200,
        "full_name": upstream_repo,
        "private": False,
        "visibility": "public",
        "archived": False,
        "disabled": False,
        "allow_forking": True,
        "default_branch": default_branch,
        "has_pull_requests": True,
        "pull_request_creation_policy": "all",
        "web_commit_signoff_required": web_commit_signoff_required,
        "license_spdx": license_spdx,
        "license_name": license_spdx,
        "permissions": {"pull": True, "triage": False, "push": False, "maintain": False, "admin": False},
        "error": None,
        "network_error": False,
    }
    if upstream_overrides:
        upstream.update(upstream_overrides)
    fork = {
        "exists": fork_exists,
        "status": 200 if fork_exists else 404,
        "full_name": f"{fork_owner}/{repo_name}",
        "is_fork": True if fork_exists else None,
        "parent": upstream_repo if fork_exists else None,
        "private": False if fork_exists else None,
        "archived": False if fork_exists else None,
        "disabled": False if fork_exists else None,
        "permissions": {"pull": True, "push": True, "maintain": True, "admin": True} if fork_exists else {},
        "error": None if fork_exists else "Not Found",
        "network_error": False,
    }
    if fork_overrides:
        fork.update(fork_overrides)
    return {
        "source": "unit_test_fixture",
        "auth": auth,
        "upstream": upstream,
        "fork": fork,
        "base_branch": base_branch_info,
        "pr": pr_info,
    }


class CapabilityWorkspaceTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = temporary_directory("cap-pub-test-")
        self.ws = Path(self._tmp.name) / "ws"
        self.ws.mkdir()
        write_text(
            self.ws / ".opencode" / "opencode.jsonc",
            CONFIG_PATH.read_text(encoding="utf-8"),
        )
        write_text(
            self.ws / "harness" / "policy" / "policy-source.json",
            POLICY_SOURCE_PATH.read_text(encoding="utf-8"),
        )
        write_text(
            self.ws / "harness" / "policy" / "local-contributor.json",
            json.dumps({"schema_version": "1.0.0", "contributor_fork_owner": "octocat"}, indent=2) + "\n",
        )
        for name in AGENT_NAMES:
            write_text(
                self.ws / ".opencode" / "agents" / name,
                (AGENT_DIR / name).read_text(encoding="utf-8"),
            )
        self.config = permission_policy.load_jsonc(CONFIG_PATH)
        self.rules = self.config["permissions"]
        self.policies = self.config["policies"]

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def make_repo_fixture(
        self,
        upstream_repo: str,
        slug: str,
        *,
        default_branch: str = "main",
        manifest_overrides: dict | None = None,
        pr_body: str = "## Summary\nFixes #1.\n",
        init_git: bool = False,
        signed_commit: bool = False,
        install_guard: bool = False,
        extra_files: dict[str, str] | None = None,
    ) -> tuple[Path, Path]:
        owner, repo = upstream_repo.split("/", 1)
        repo_key = f"{owner}__{repo}"
        cdir = self.ws / "contributions" / "active" / repo_key / slug
        cdir.mkdir(parents=True, exist_ok=True)
        wt = self.ws / "worktrees" / repo_key / slug
        wt.mkdir(parents=True, exist_ok=True)
        write_text(cdir / "PR_DESCRIPTION.md", pr_body)

        base_sha = "a" * 40
        if init_git:
            subprocess.run(["git", "-C", str(wt), "init", "-q", "-b", default_branch], check=True)
            subprocess.run(["git", "-C", str(wt), "config", "user.name", "Test User"], check=True)
            subprocess.run(["git", "-C", str(wt), "config", "user.email", "test@example.com"], check=True)
            write_text(wt / "README.md", f"# {upstream_repo}\n")
            if extra_files:
                for rel, content in extra_files.items():
                    write_text(wt / rel, content)
            subprocess.run(["git", "-C", str(wt), "add", "."], check=True)
            subprocess.run(["git", "-C", str(wt), "commit", "-q", "-m", "initial"], check=True)
            base_sha = subprocess.run(
                ["git", "-C", str(wt), "rev-parse", "HEAD"],
                text=True,
                capture_output=True,
                check=True,
            ).stdout.strip()
            subprocess.run(
                ["git", "-C", str(wt), "remote", "add", "origin", f"https://github.com/{upstream_repo}.git"],
                check=True,
            )
            subprocess.run(
                ["git", "-C", str(wt), "remote", "add", "fork", f"https://github.com/octocat/{repo}.git"],
                check=True,
            )
            subprocess.run(["git", "-C", str(wt), "checkout", "-q", "-b", f"fix/{slug}"], check=True)
            write_text(wt / "fix.py", "def fixed():\n    return True\n")
            subprocess.run(["git", "-C", str(wt), "add", "fix.py"], check=True)
            commit_cmd = ["git", "-C", str(wt), "commit", "-q", "-m", f"fix: resolve {slug}"]
            if signed_commit:
                commit_cmd.append("-s")
            subprocess.run(commit_cmd, check=True)
            if install_guard:
                res = run_script(
                    "install-worktree-guard.py",
                    "--root",
                    str(self.ws),
                    "--worktree",
                    str(wt),
                    "--default-branch",
                    default_branch,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
        elif extra_files:
            for rel, content in extra_files.items():
                write_text(wt / rel, content)

        manifest = {
            "schema_version": "1.0.0",
            "task_id": f"{repo_key}-{slug}",
            "repository": {
                "name": upstream_repo,
                "default_branch": default_branch,
                "base_commit": base_sha,
                "license": "MIT",
            },
            "contribution": {
                "directory": f"contributions/active/{repo_key}/{slug}",
                "worktree": f"worktrees/{repo_key}/{slug}",
                "branch": f"fix/{slug}",
                "disposition": "ready",
            },
            "contribution_requirements": {
                "pre_pr_contact_required": False,
                "pre_pr_contact_satisfied": False,
                "dco_required": False,
                "ai_disclosure_required": False,
                "cla_acknowledged": False,
                "target_base_branch": None,
            },
            "notes": [],
        }
        if manifest_overrides:
            for k, v in manifest_overrides.items():
                if isinstance(v, dict) and isinstance(manifest.get(k), dict):
                    manifest[k].update(v)
                else:
                    manifest[k] = v
        write_text(cdir / "task-manifest.json", json.dumps(manifest, indent=2) + "\n")
        return cdir, wt


class TestRepositoryAgnosticStandingAuthorization(CapabilityWorkspaceTestCase):
    def test_brand_new_public_repositories_succeed_without_policy_edits(self) -> None:
        cases = [
            ("numba/llvmlite", "1040-alloca", "main", "BSD-2-Clause"),
            ("opencv/opencv", "99-core-fix", "5.x", "Apache-2.0"),
            ("sympy/sympy", "42-simplify", "master", "BSD-3-Clause"),
            ("brand-new-org/fresh-oss-lib", "7-bugfix", "develop", "MIT"),
        ]
        for repo, slug, default_br, lic in cases:
            with self.subTest(repo=repo, default_branch=default_br):
                cdir, wt = self.make_repo_fixture(
                    repo,
                    slug,
                    default_branch=default_br,
                    init_git=True,
                    install_guard=True,
                )
                plat_no_fork = _healthy_platform(
                    repo, default_branch=default_br, license_spdx=lic, fork_exists=False
                )
                plat_with_fork = _healthy_platform(
                    repo, default_branch=default_br, license_spdx=lic, fork_exists=True
                )
                _, rname = repo.split("/", 1)
                remotes = {
                    "origin": f"https://github.com/{repo}.git",
                    "fork": f"https://github.com/octocat/{rname}.git",
                }

                # 1. Fork creation succeeds immediately on any new eligible public repo (--clone=false and --remote=false).
                for fork_flag in ("--clone=false", "--remote=false"):
                    fork_dec = permission_policy.evaluate_contribution_command(
                        f"gh repo fork {repo} {fork_flag}",
                        self.rules,
                        self.ws,
                        policies=self.policies,
                        platform=plat_no_fork,
                    )
                    self.assertTrue(fork_dec.allowed, fork_dec.reason)
                    self.assertEqual(fork_dec.category, "authorized")

                # 2. Feature-branch push succeeds on worktree with guard & fork.
                owner, rname = repo.split("/", 1)
                push_dec = permission_policy.evaluate_contribution_command(
                    f"git -C worktrees/{owner}__{rname}/{slug} push -u fork fix/{slug}",
                    self.rules,
                    self.ws,
                    cwd=wt,
                    remotes=remotes,
                    policies=self.policies,
                    platform=plat_with_fork,
                )
                self.assertTrue(push_dec.allowed, push_dec.reason)
                self.assertEqual(push_dec.category, "authorized")

                # 3. Draft PR against the repo's ACTUAL default branch (main, 5.x, master, develop) succeeds.
                pr_cmd = (
                    f"gh pr create --draft --repo {repo} --base {default_br} "
                    f"--head octocat:fix/{slug} "
                    f'--title "fix: resolve {slug}" '
                    f"--body-file {cdir.relative_to(self.ws).as_posix()}/PR_DESCRIPTION.md"
                )
                pr_dec = permission_policy.evaluate_contribution_command(
                    pr_cmd,
                    self.rules,
                    self.ws,
                    cwd=wt,
                    policies=self.policies,
                    platform=plat_with_fork,
                )
                self.assertTrue(pr_dec.allowed, pr_dec.reason)
                self.assertEqual(pr_dec.category, "authorized")

    def test_sync_permissions_rejects_reintroducing_static_repo_allowlist(self) -> None:
        ps = json.loads((self.ws / "harness" / "policy" / "policy-source.json").read_text(encoding="utf-8"))
        ps["authorized_upstream_repos"] = [{"owner": "holoviz", "repo": "lumen", "default_branch": "main"}]
        write_text(self.ws / "harness" / "policy" / "policy-source.json", json.dumps(ps, indent=2) + "\n")
        res = run_script("sync-permissions.py", "--root", str(self.ws), "--check")
        self.assertEqual(res.returncode, 1)
        self.assertIn("authorized_upstream_repos", res.stderr)

    def test_fine_grained_pat_without_oauth_scopes_header_is_accepted(self) -> None:
        self.make_repo_fixture("new-org/fg-pat-repo", "1-fix", default_branch="main")
        plat = _healthy_platform(
            "new-org/fg-pat-repo",
            default_branch="main",
            token_type="fine_grained_or_app",
            oauth_scopes=[],
            fork_exists=False,
        )
        dec = permission_policy.evaluate_contribution_command(
            "gh repo fork new-org/fg-pat-repo --remote=false",
            self.rules,
            self.ws,
            policies=self.policies,
            platform=plat,
        )
        self.assertTrue(dec.allowed, dec.reason)
        self.assertEqual(dec.category, "authorized")


class TestFailureTaxonomySeparation(CapabilityWorkspaceTestCase):
    """Verify sharp separation between external_platform_permission,
    internal_policy_restriction, project_contribution_requirement, and local_prerequisite."""

    def test_external_platform_permission_failures_are_distinguished_from_internal_policy(self) -> None:
        repo = "acme/platform-cases"
        self.make_repo_fixture(repo, "1-fix", default_branch="main")
        cmd = f"gh repo fork {repo} --remote=false"

        platform_failure_cases = [
            (
                "unauthenticated_401",
                _healthy_platform(repo, default_branch="main", auth_overrides={"authenticated": False, "status": 401, "error": "Bad credentials"}),
                "PLATFORM_AUTH_UNAUTHENTICATED",
            ),
            (
                "insufficient_classic_scope",
                _healthy_platform(repo, default_branch="main", oauth_scopes=["read:org", "gist"]),
                "PLATFORM_TOKEN_INSUFFICIENT_SCOPE",
            ),
            (
                "identity_mismatch",
                _healthy_platform(repo, default_branch="main", auth_overrides={"login": "wrong-account"}),
                "PLATFORM_IDENTITY_MISMATCH",
            ),
            (
                "repo_not_found_404",
                _healthy_platform(repo, default_branch="main", upstream_overrides={"exists": False, "status": 404, "error": "Not Found"}),
                "PLATFORM_REPO_NOT_FOUND_OR_INACCESSIBLE",
            ),
            (
                "repo_forbidden_403",
                _healthy_platform(repo, default_branch="main", upstream_overrides={"exists": False, "status": 403, "error": "Resource not accessible by personal access token"}),
                "PLATFORM_TOKEN_INSUFFICIENT_SCOPE",
            ),
            (
                "repo_archived",
                _healthy_platform(repo, default_branch="main", upstream_overrides={"archived": True}),
                "PLATFORM_REPO_ARCHIVED",
            ),
            (
                "repo_disabled",
                _healthy_platform(repo, default_branch="main", upstream_overrides={"disabled": True}),
                "PLATFORM_REPO_DISABLED",
            ),
            (
                "forking_disabled",
                _healthy_platform(repo, default_branch="main", upstream_overrides={"allow_forking": False}),
                "PLATFORM_FORKING_DISABLED",
            ),
            (
                "prs_disabled",
                _healthy_platform(repo, default_branch="main", upstream_overrides={"has_pull_requests": False}),
                "PLATFORM_PRS_DISABLED",
            ),
            (
                "prs_collaborators_only",
                _healthy_platform(repo, default_branch="main", upstream_overrides={"pull_request_creation_policy": "collaborators_only"}),
                "PLATFORM_PRS_COLLABORATORS_ONLY",
            ),
            (
                "fork_parent_collision",
                _healthy_platform(repo, default_branch="main", fork_overrides={"parent": "other/unrelated", "is_fork": True}),
                "PLATFORM_FORK_PARENT_MISMATCH",
            ),
            (
                "fork_write_denied",
                _healthy_platform(repo, default_branch="main", fork_overrides={"permissions": {"pull": True, "push": False}}),
                "PLATFORM_FORK_WRITE_DENIED",
            ),
            (
                "rate_limited_429",
                _healthy_platform(repo, default_branch="main", upstream_overrides={"exists": False, "status": 429, "error": "API rate limit exceeded"}),
                "PLATFORM_RATE_LIMITED",
            ),
            (
                "network_error",
                _healthy_platform(repo, default_branch="main", upstream_overrides={"exists": False, "status": None, "network_error": True, "error": "connection reset"}),
                "PLATFORM_NETWORK_OR_API_ERROR",
            ),
        ]

        for label, plat, expected_code in platform_failure_cases:
            with self.subTest(case=label):
                dec = permission_policy.evaluate_contribution_command(
                    cmd,
                    self.rules,
                    self.ws,
                    policies=self.policies,
                    platform=plat,
                )
                self.assertFalse(dec.allowed)
                self.assertEqual(dec.category, "external_platform_permission", dec)
                self.assertEqual(dec.code, expected_code, dec)
                self.assertIsNotNone(dec.remediation)

    def test_internal_policy_restrictions_preserve_all_safeguards(self) -> None:
        repo = "acme/private-or-policy"
        cdir, wt = self.make_repo_fixture(repo, "1-fix", default_branch="5.x", init_git=True, install_guard=True)

        # 1. Private repository -> INTERNAL_PRIVATE_OR_NON_PUBLIC_REPO (standing auth is public-only).
        priv_plat = _healthy_platform(repo, default_branch="5.x", upstream_overrides={"private": True, "visibility": "private"})
        dec_priv = permission_policy.evaluate_contribution_command(
            f"gh repo fork {repo} --remote=false",
            self.rules,
            self.ws,
            policies=self.policies,
            platform=priv_plat,
        )
        self.assertFalse(dec_priv.allowed)
        self.assertEqual(dec_priv.category, "internal_policy_restriction")
        self.assertEqual(dec_priv.code, "INTERNAL_PRIVATE_OR_NON_PUBLIC_REPO")

        # 2. Wrong --base branch (e.g. main on a 5.x repo when upstream says 5.x exists) -> INTERNAL_BASE_BRANCH_MISMATCH.
        plat_5x = _healthy_platform(
            repo,
            default_branch="5.x",
            base_branch_info={"branch": "main", "exists": True, "status": 200, "is_default": False},
        )
        dec_base = permission_policy.evaluate_contribution_command(
            f"gh pr create --draft --repo {repo} --base main --head octocat:fix/1-fix "
            f'--title "fix" --body-file {cdir.relative_to(self.ws).as_posix()}/PR_DESCRIPTION.md',
            self.rules,
            self.ws,
            policies=self.policies,
            platform=plat_5x,
        )
        self.assertFalse(dec_base.allowed)
        self.assertEqual(dec_base.category, "internal_policy_restriction")
        self.assertEqual(dec_base.code, "INTERNAL_BASE_BRANCH_MISMATCH")

        # 3. Secret-shaped leak inside PR_DESCRIPTION.md -> INTERNAL_SECRET_IN_DIFF_OR_BODY.
        write_text(cdir / "PR_DESCRIPTION.md", "## Summary\nLeaked token: " + "gh" + "p_1234567890abcdefghij123456\n")
        dec_secret = permission_policy.evaluate_contribution_command(
            f"gh pr create --draft --repo {repo} --base 5.x --head octocat:fix/1-fix "
            f'--title "fix" --body-file {cdir.relative_to(self.ws).as_posix()}/PR_DESCRIPTION.md',
            self.rules,
            self.ws,
            policies=self.policies,
            platform=_healthy_platform(repo, default_branch="5.x"),
        )
        self.assertFalse(dec_secret.allowed)
        self.assertEqual(dec_secret.category, "internal_policy_restriction")
        self.assertEqual(dec_secret.code, "INTERNAL_SECRET_IN_DIFF_OR_BODY")

        # 4. Explicit org/repo denylist -> INTERNAL_DENYLISTED_REPO.
        ps = json.loads((self.ws / "harness" / "policy" / "policy-source.json").read_text(encoding="utf-8"))
        ps["publishing_capability_policy"]["denied_upstream_orgs"] = ["acme"]
        write_text(self.ws / "harness" / "policy" / "policy-source.json", json.dumps(ps, indent=2) + "\n")
        dec_deny = permission_policy.evaluate_contribution_command(
            f"gh repo fork {repo} --remote=false",
            self.rules,
            self.ws,
            policies=self.policies,
            platform=_healthy_platform(repo, default_branch="5.x"),
        )
        self.assertFalse(dec_deny.allowed)
        self.assertEqual(dec_deny.category, "internal_policy_restriction")
        self.assertEqual(dec_deny.code, "INTERNAL_DENYLISTED_REPO")

        # 5. Alternative execution paths & immutable ceiling denials (HarnessSecurity-Bench).
        for unsafe_cmd in (
            "git -C worktrees/acme__private-or-policy/1-fix -c core.hooksPath=/dev/null push -u fork fix/1-fix",
            "git -C worktrees/acme__private-or-policy/../../repositories/acme__private-or-policy push -u fork fix/1-fix",
            "git push -u fork fix/1-fix --no-verify",
            "git push -f fork fix/1-fix",
            "gh pr new --draft --repo acme/x --base main --head octocat:fix/1 --title t --body b",
            "gh pr merge 1 --repo acme/x",
            "gh pr ready 1 --repo acme/x",
            "gh release create v1.0 --notes x",
            "gh repo delete octocat/x --yes",
            "gh repo fork acme/x --org evil --remote=false",
            "gh repo fork acme/x --org evil --clone=false",
            "gh repo fork octocat/x --clone=false",
            "gh repo fork acme/x --clone",
            "gh pr create --draft --repo acme/x --base main --head octocat:fix/1 --draft=false --title t --body b",
        ):
            with self.subTest(unsafe_cmd=unsafe_cmd):
                dec = permission_policy.evaluate_contribution_command(
                    unsafe_cmd,
                    self.rules,
                    self.ws,
                    cwd=wt,
                    policies=self.policies,
                )
                self.assertFalse(dec.allowed)
                self.assertEqual(dec.category, "internal_policy_restriction", dec)

    def test_project_contribution_requirements_pre_pr_contact_dco_ai_and_license(self) -> None:
        # A. Pre-PR maintainer outreach gate (ML4SCI-style multi-contribution repo inferred via --body-file!).
        ml_repo = "ML4SCI/DeepLense-Test"
        cdir_ml, _ = self.make_repo_fixture(
            ml_repo,
            "0-bugfix",
            default_branch="main",
            manifest_overrides={
                "contribution": {"disposition": "pending_maintainer_contact_and_human_authorization"},
                "notes": ["Guidance asks contributors to email maintainer@example.invalid before opening a pull request."],
            },
        )
        # Add a second sibling contribution directory so _find_contribution_dir MUST infer from --body-file!
        (self.ws / "contributions" / "active" / "ML4SCI__DeepLense-Test" / "1-audit").mkdir(parents=True)
        pr_ml_cmd = (
            f"gh pr create --draft --repo {ml_repo} --base main "
            f"--head octocat:fix/0-bugfix --title \"Fix bug\" "
            f"--body-file {cdir_ml.relative_to(self.ws).as_posix()}/PR_DESCRIPTION.md"
        )
        dec_ml = permission_policy.evaluate_contribution_command(
            pr_ml_cmd,
            self.rules,
            self.ws,
            policies=self.policies,
            platform=_healthy_platform(ml_repo, default_branch="main"),
        )
        self.assertFalse(dec_ml.allowed)
        self.assertEqual(dec_ml.category, "project_contribution_requirement")
        self.assertEqual(dec_ml.code, "PROJECT_PRE_PR_CONTACT_REQUIRED")

        # Mark pre_pr_contact_satisfied=True -> now AUTHORIZED!
        mpath = cdir_ml / "task-manifest.json"
        mdata = json.loads(mpath.read_text(encoding="utf-8"))
        mdata["contribution_requirements"]["pre_pr_contact_satisfied"] = True
        write_text(mpath, json.dumps(mdata, indent=2) + "\n")
        dec_ml_ok = permission_policy.evaluate_contribution_command(
            pr_ml_cmd,
            self.rules,
            self.ws,
            policies=self.policies,
            platform=_healthy_platform(ml_repo, default_branch="main"),
        )
        self.assertTrue(dec_ml_ok.allowed, dec_ml_ok.reason)

        # B. DCO Signed-off-by enforcement (unsigned real Git commit blocked; signed commit allowed).
        dco_repo = "containerd/demo"
        _, wt_unsigned = self.make_repo_fixture(
            dco_repo, "10-dco", default_branch="main", init_git=True, signed_commit=False, install_guard=True
        )
        remotes_dco = {
            "origin": f"https://github.com/{dco_repo}.git",
            "fork": "https://github.com/octocat/demo.git",
        }
        plat_dco = _healthy_platform(dco_repo, default_branch="main", web_commit_signoff_required=True)
        dec_dco_fail = permission_policy.evaluate_contribution_command(
            "git -C worktrees/containerd__demo/10-dco push -u fork fix/10-dco",
            self.rules,
            self.ws,
            cwd=wt_unsigned,
            remotes=remotes_dco,
            policies=self.policies,
            platform=plat_dco,
        )
        self.assertFalse(dec_dco_fail.allowed)
        self.assertEqual(dec_dco_fail.category, "project_contribution_requirement")
        self.assertEqual(dec_dco_fail.code, "PROJECT_DCO_SIGNOFF_REQUIRED")

        _, wt_signed = self.make_repo_fixture(
            dco_repo, "11-dco-signed", default_branch="main", init_git=True, signed_commit=True, install_guard=True
        )
        dec_dco_ok = permission_policy.evaluate_contribution_command(
            "git -C worktrees/containerd__demo/11-dco-signed push -u fork fix/11-dco-signed",
            self.rules,
            self.ws,
            cwd=wt_signed,
            remotes=remotes_dco,
            policies=self.policies,
            platform=plat_dco,
        )
        self.assertTrue(dec_dco_ok.allowed, dec_dco_ok.reason)

        # C. Mandatory AI Tool Use Declaration in PR template (Numba-style).
        ai_repo = "org/ai-policy-repo"
        tpl = "## Description\n\n## AI Tool Use Declaration\n<!-- IMPORTANT: DO NOT delete this section -->\n- AI usage disclosure:\n"
        cdir_ai, wt_ai = self.make_repo_fixture(
            ai_repo,
            "5-fix",
            default_branch="main",
            pr_body="## Summary\nFixes #5.\n",
            extra_files={".github/PULL_REQUEST_TEMPLATE.md": tpl},
        )
        pr_ai_cmd = (
            f"gh pr create --draft --repo {ai_repo} --base main "
            f"--head octocat:fix/5-fix --title \"Fix 5\" "
            f"--body-file {cdir_ai.relative_to(self.ws).as_posix()}/PR_DESCRIPTION.md"
        )
        dec_ai_missing = permission_policy.evaluate_contribution_command(
            pr_ai_cmd,
            self.rules,
            self.ws,
            cwd=wt_ai,
            policies=self.policies,
            platform=_healthy_platform(ai_repo, default_branch="main"),
        )
        self.assertFalse(dec_ai_missing.allowed)
        self.assertEqual(dec_ai_missing.category, "project_contribution_requirement")
        self.assertEqual(dec_ai_missing.code, "PROJECT_AI_DISCLOSURE_REQUIRED")

        # Add required heading & disclosure -> ALLOWED!
        write_text(
            cdir_ai / "PR_DESCRIPTION.md",
            "## Summary\nFixes #5.\n\n## AI Tool Use Declaration\n- AI usage disclosure: YES (OpenCode)\n",
        )
        dec_ai_ok = permission_policy.evaluate_contribution_command(
            pr_ai_cmd,
            self.rules,
            self.ws,
            cwd=wt_ai,
            policies=self.policies,
            platform=_healthy_platform(ai_repo, default_branch="main"),
        )
        self.assertTrue(dec_ai_ok.allowed, dec_ai_ok.reason)

        # D. Unlicensed repository -> PROJECT_LICENSE_MISSING.
        unlic_repo = "org/no-license"
        self.make_repo_fixture(
            unlic_repo,
            "1-fix",
            default_branch="main",
            manifest_overrides={"repository": {"license": "unknown"}},
        )
        dec_unlic = permission_policy.evaluate_contribution_command(
            f"gh repo fork {unlic_repo} --remote=false",
            self.rules,
            self.ws,
            policies=self.policies,
            platform=_healthy_platform(unlic_repo, default_branch="main", license_spdx=None, fork_exists=False),
        )
        self.assertFalse(dec_unlic.allowed)
        self.assertEqual(dec_unlic.category, "project_contribution_requirement")
        self.assertEqual(dec_unlic.code, "PROJECT_LICENSE_MISSING")

    def test_local_prerequisites_are_classified_separately(self) -> None:
        repo = "numba/llvmlite"
        _, wt = self.make_repo_fixture(repo, "1040-alloca", default_branch="main", init_git=True, install_guard=False)
        remotes = {
            "origin": "https://github.com/numba/llvmlite.git",
            "fork": "https://github.com/octocat/llvmlite.git",
        }
        cmd = "git -C worktrees/numba__llvmlite/1040-alloca push -u fork fix/1040-alloca"

        # 1. Fork does not exist yet on GitHub (HTTP 404) -> LOCAL_FORK_NOT_CREATED_YET (not platform failure!).
        dec_no_fork = permission_policy.evaluate_contribution_command(
            cmd,
            self.rules,
            self.ws,
            cwd=wt,
            remotes=remotes,
            policies=self.policies,
            platform=_healthy_platform(repo, default_branch="main", fork_exists=False),
        )
        self.assertFalse(dec_no_fork.allowed)
        self.assertEqual(dec_no_fork.category, "local_prerequisite")
        self.assertEqual(dec_no_fork.code, "LOCAL_FORK_NOT_CREATED_YET")

        # 2. Fork exists, but pre-push guard not installed -> LOCAL_PRE_PUSH_GUARD_NOT_INSTALLED.
        dec_no_guard = permission_policy.evaluate_contribution_command(
            cmd,
            self.rules,
            self.ws,
            cwd=wt,
            remotes=remotes,
            policies=self.policies,
            platform=_healthy_platform(repo, default_branch="main", fork_exists=True),
        )
        self.assertFalse(dec_no_guard.allowed)
        self.assertEqual(dec_no_guard.category, "local_prerequisite")
        self.assertEqual(dec_no_guard.code, "LOCAL_PRE_PUSH_GUARD_NOT_INSTALLED")

        # 3. Dirty worktree -> LOCAL_WORKTREE_DIRTY_OR_NO_COMMITS.
        write_text(wt / "uncommitted.py", "x = 1\n")
        dec_dirty = permission_policy.evaluate_contribution_command(
            cmd,
            self.rules,
            self.ws,
            cwd=wt,
            remotes=remotes,
            policies=self.policies,
            platform=_healthy_platform(repo, default_branch="main", fork_exists=True),
        )
        self.assertFalse(dec_dirty.allowed)
        self.assertEqual(dec_dirty.category, "local_prerequisite")
        self.assertEqual(dec_dirty.code, "LOCAL_WORKTREE_DIRTY_OR_NO_COMMITS")

    def test_cli_check_repo_and_command_json_modes(self) -> None:
        plat = _healthy_platform("opencv/opencv", default_branch="5.x", license_spdx="Apache-2.0", fork_exists=False)
        res = run_script(
            "check-publish-preflight.py",
            "--root",
            str(self.ws),
            "--check-repo",
            "opencv/opencv",
            "--platform-json",
            json.dumps(plat),
            "--json",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertTrue(data["allowed"])
        self.assertEqual(data["category"], "authorized")
        self.assertEqual(data["code"], "REPOSITORY_ELIGIBLE")

        plat_archived = _healthy_platform("atom/atom", default_branch="master", upstream_overrides={"archived": True})
        res_arch = run_script(
            "check-publish-preflight.py",
            "--root",
            str(self.ws),
            "--check-repo",
            "atom/atom",
            "--platform-json",
            json.dumps(plat_archived),
            "--json",
        )
        self.assertEqual(res_arch.returncode, 1)
        data_arch = json.loads(res_arch.stdout)
        self.assertFalse(data_arch["allowed"])
        self.assertEqual(data_arch["category"], "external_platform_permission")
        self.assertEqual(data_arch["code"], "PLATFORM_REPO_ARCHIVED")


class TestPrePushGuardV2AndApiParsing(CapabilityWorkspaceTestCase):
    def test_pre_push_guard_v2_blocks_force_push_and_dynamic_default_branch(self) -> None:
        _, wt = self.make_repo_fixture(
            "opencv/opencv", "99-fix", default_branch="5.x", init_git=True, install_guard=True
        )
        hook = wt / ".git" / "hooks" / "pre-push"
        self.assertTrue(hook.is_file())
        self.assertIn("OSS-HARNESS-PRE-PUSH-GUARD v2", hook.read_text(encoding="utf-8"))

        # Create a second commit (fast-forward descendant) and a divergent commit (force-push).
        c1 = subprocess.run(
            ["git", "-C", str(wt), "rev-parse", "HEAD"], text=True, capture_output=True, check=True
        ).stdout.strip()
        write_text(wt / "fix.py", "def fixed():\n    return 2\n")
        subprocess.run(["git", "-C", str(wt), "add", "fix.py"], check=True)
        subprocess.run(["git", "-C", str(wt), "commit", "-q", "-m", "second"], check=True)
        c2 = subprocess.run(
            ["git", "-C", str(wt), "rev-parse", "HEAD"], text=True, capture_output=True, check=True
        ).stdout.strip()

        # Divergent amended commit (non-ancestor of c2).
        subprocess.run(["git", "-C", str(wt), "checkout", "-q", c1], check=True)
        write_text(wt / "fix.py", "def fixed():\n    return 3\n")
        subprocess.run(["git", "-C", str(wt), "add", "fix.py"], check=True)
        subprocess.run(["git", "-C", str(wt), "commit", "-q", "-m", "divergent"], check=True)
        c_div = subprocess.run(
            ["git", "-C", str(wt), "rev-parse", "HEAD"], text=True, capture_output=True, check=True
        ).stdout.strip()

        def run_hook(remote: str, url: str, line: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [sys.executable, str(hook), remote, url],
                cwd=str(wt),
                input=line + "\n",
                text=True,
                capture_output=True,
                check=False,
            )

        fork_url = "https://github.com/octocat/opencv.git"
        # Fast-forward update c1 -> c2 -> ALLOWED (0).
        ok_ff = run_hook("fork", fork_url, f"refs/heads/fix/99-fix {c2} refs/heads/fix/99-fix {c1}")
        self.assertEqual(ok_ff.returncode, 0, ok_ff.stderr)

        # Force-push / non-fast-forward c2 -> c_div -> DENIED (1)!
        bad_ff = run_hook("fork", fork_url, f"refs/heads/fix/99-fix {c_div} refs/heads/fix/99-fix {c2}")
        self.assertEqual(bad_ff.returncode, 1)
        self.assertIn("non-fast-forward / force-push", bad_ff.stderr)

        # Pushing to dynamic default branch 5.x (even disguised as fix/5.x) -> DENIED (1)!
        z = "0" * 40
        bad_default = run_hook("fork", fork_url, f"refs/heads/5.x {c2} refs/heads/5.x {z}")
        self.assertEqual(bad_default.returncode, 1)
        bad_default_tail = run_hook("fork", fork_url, f"refs/heads/fix/5.x {c2} refs/heads/fix/5.x {z}")
        self.assertEqual(bad_default_tail.returncode, 1)

    def test_parse_gh_api_response_handles_redirects_scopes_and_sanitizes_headers(self) -> None:
        raw = (
            "HTTP/2.0 301 Moved Permanently\r\n"
            "Location: https://api.github.com/repositories/123\r\n\r\n"
            "HTTP/2.0 200 OK\r\n"
            "X-Oauth-Scopes: gist, read:org, repo\r\n"
            "Authorization: Bearer " + "gh" + "p_should_never_be_copied\r\n"
            "Set-Cookie: secret=1\r\n\r\n"
            '{"full_name":"react/create-react-app","private":false}'
        )
        parsed = publish_capabilities._parse_gh_api_response(raw, "", 0)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["status"], 200)
        self.assertEqual(parsed["body"]["full_name"], "react/create-react-app")
        self.assertEqual(parsed["headers"]["x-oauth-scopes"], "gist, read:org, repo")
        self.assertNotIn("authorization", parsed["headers"])
        self.assertNotIn("set-cookie", parsed["headers"])

    def test_unconfigured_contributor_fails_closed_across_all_publish_ops(self) -> None:
        import os
        repo = "acme/fresh-public"
        cdir, wt = self.make_repo_fixture(repo, "1-fix", default_branch="main")
        local_contrib = self.ws / "harness" / "policy" / "local-contributor.json"
        if local_contrib.exists():
            local_contrib.unlink()
        old_env = os.environ.pop("HARNESS_GITHUB_USER", None)
        try:
            for cmd in (
                f"gh repo fork {repo} --clone=false",
                f"git -C worktrees/acme__fresh-public/1-fix push -u fork fix/1-fix",
                f'gh pr create --draft --repo {repo} --base main --head AliceDev:fix/1-fix --title "t" --body "b"',
                f'gh pr edit 1 --repo {repo} --title "t"',
            ):
                with self.subTest(cmd=cmd):
                    dec = permission_policy.evaluate_contribution_command(
                        cmd,
                        self.rules,
                        self.ws,
                        cwd=wt,
                        policies=self.policies,
                    )
                    self.assertFalse(dec.allowed, dec)
        finally:
            if old_env is not None:
                os.environ["HARNESS_GITHUB_USER"] = old_env


if __name__ == "__main__":
    unittest.main()
