#!/usr/bin/env python3
"""Repository-agnostic capability policy, live platform validation, and project
contribution-requirements verification for bounded OSS publishing.

Replaces static per-repository allowlists with standing capability authorization
bounded by an immutable safety ceiling (CapScope arXiv:2609.08371, AgentCap
arXiv:2611.00729, ActGov arXiv:2609.24446v2, From Approval to Abuse
arXiv:2610.22987, HarnessSecurity-Bench arXiv:2610.07639, Explicit Authorization
Scope arXiv:2611.39420, The Refusal Loop arXiv:2612.01151).

Every evaluation classifies outcomes into one of five mutually exclusive
categories so external platform permission failures are never confused with
internal harness policy restrictions or project contribution requirements:
  - authorized
  - internal_policy_restriction
  - external_platform_permission
  - project_contribution_requirement
  - local_prerequisite
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
import urllib.parse
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

CATEGORY_AUTHORIZED = "authorized"
CATEGORY_INTERNAL_POLICY = "internal_policy_restriction"
CATEGORY_EXTERNAL_PLATFORM = "external_platform_permission"
CATEGORY_PROJECT_REQUIREMENT = "project_contribution_requirement"
CATEGORY_LOCAL_PREREQUISITE = "local_prerequisite"

GUARD_MARKER_PREFIX = "# OSS-HARNESS-PRE-PUSH-GUARD"

SECRET_LEAK_PATTERNS = (
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b")),
    ("api_key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
)

SIGNED_OFF_BY_RE = re.compile(
    r"^Signed-off-by:\s+.+<[^>\s]+@[^>\s]+>\s*$", re.MULTILINE
)

PRE_PR_CONTACT_PATTERNS = (
    re.compile(r"pending_maintainer_contact", re.IGNORECASE),
    re.compile(
        r"(?:email(?:ing)?|contact(?:ing)?|reach(?:ing)? out|messag(?:e|ing)|notify(?:ing)?|write to)\b[^\n.]{0,120}\b"
        r"(?:before|prior to)\s+(?:opening|submitting|creating)\s+(?:a\s+)?(?:pull request|pr)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:before|prior to)\s+(?:opening|submitting|creating)\s+(?:a\s+)?(?:pull request|pr)\b"
        r"[^\n.]{0,120}\b(?:email(?:ing)?|contact(?:ing)?|reach(?:ing)? out|approval|permission)\b",
        re.IGNORECASE,
    ),
)

DCO_DOC_PATTERNS = (
    re.compile(r"developer certificate of origin", re.IGNORECASE),
    re.compile(r"\bgit\s+commit\s+[^\n]*?(?:-s\b|--signoff\b)", re.IGNORECASE),
    re.compile(r"\bsigned-off-by\b[^\n]{0,80}\b(?:required|must|mandatory|dco)\b", re.IGNORECASE),
    re.compile(r"\b(?:require|requires|must include|enforce)\b[^\n]{0,80}\bsigned-off-by\b", re.IGNORECASE),
)

AI_POLICY_PATTERNS = (
    re.compile(r"ai\s+tool\s+use\s+declaration", re.IGNORECASE),
    re.compile(r"ai\s+usage\s+disclosure", re.IGNORECASE),
    re.compile(r"ai\s+tools?\s+policy", re.IGNORECASE),
    re.compile(
        r"(?:disclose|declare|attribute|label|mention)\b[^\n]{0,80}\b"
        r"(?:ai|llm|generative\s+ai|ai-assisted|ai-generated|tool-generated)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:ai-assisted|ai-generated|llm-generated|tool-generated)\b[^\n]{0,80}\b"
        r"(?:must\s+be\s+)?(?:disclosed|declared|attributed|labeled)\b",
        re.IGNORECASE,
    ),
)

AI_BODY_DISCLOSURE_PATTERNS = (
    re.compile(r"ai\s+tool\s+use\s+declaration", re.IGNORECASE),
    re.compile(r"ai\s+(?:usage|assistance)\s+(?:note|disclosure)", re.IGNORECASE),
    re.compile(r"ai\s+tools?\s+policy", re.IGNORECASE),
    re.compile(r"assisted-by\s*:", re.IGNORECASE),
    re.compile(r"ai\s+coding[- ]assistant", re.IGNORECASE),
    re.compile(r"ai[- ]assisted|ai[- ]generated|llm[- ]assisted", re.IGNORECASE),
    re.compile(r"\bused\s+(?:opencode|claude|chatgpt|gemini|copilot|codex|ai|llm)\b", re.IGNORECASE),
    re.compile(r"ai\s+disclosure\s*:", re.IGNORECASE),
)

CLA_PATTERNS = (
    re.compile(r"contributor\s+license\s+agreement", re.IGNORECASE),
    re.compile(r"cla-assistant|easycla|google\s+cla|apache\s+icla", re.IGNORECASE),
)

DISALLOWED_LICENSE_VALUES = {
    "proprietary",
    "all rights reserved",
    "unlicensed",
    "none",
    "commercial",
}


GITHUB_LOGIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
FORBIDDEN_PLACEHOLDER_OWNERS = {
    "your-github-username",
    "your_github_username",
    "your-username",
    "username",
    "placeholder",
    "changeme",
}


def normalize_valid_fork_owner(raw: object) -> str | None:
    if not isinstance(raw, str):
        return None
    val = raw.strip()
    if not val or not GITHUB_LOGIN_RE.match(val):
        return None
    if val.lower() in FORBIDDEN_PLACEHOLDER_OWNERS:
        return None
    return val


DEFAULT_CAPABILITY_POLICY: dict[str, Any] = {
    "mode": "repository_agnostic_standing_authorization",
    "standing_authorization": {
        "principal_agent": "build",
        "platform": "github.com",
        "contributor_fork_owner": "",
        "shell_effect": "ask",
        "allowed_operations": [
            "fork_create",
            "fork_branch_push",
            "draft_pr_create",
            "draft_pr_metadata_update",
        ],
        "allowed_branch_prefixes": ["fix/", "feat/", "oss/"],
        "draft_only_pr": True,
        "require_active_contribution_package": True,
        "require_worktree_under_workspace": True,
        "require_public_repo": True,
        "require_open_source_license": True,
        "reject_archived_or_disabled": True,
        "require_forking_enabled": True,
        "require_pull_requests_enabled": True,
        "allow_self_repo_upstream": False,
        "base_branch_policy": "upstream_default_or_manifest_verified",
        "worktree_root_rel": "worktrees",
    },
    "denied_upstream_orgs": [],
    "denied_upstream_repos": [],
    "platform_validation": {
        "required_classic_scopes_any": ["repo", "public_repo"],
        "allow_fine_grained_tokens": True,
        "verify_authenticated_user_matches_fork_owner": True,
        "verify_fork_parent_matches_upstream": True,
        "verify_base_branch_exists": True,
    },
    "project_requirements": {
        "enforce_pre_pr_contact_gate": True,
        "enforce_dco_signoff": True,
        "enforce_ai_disclosure_when_required": True,
        "enforce_license_eligibility": True,
        "surface_cla_and_release_notes_advisories": True,
        "scan_diff_and_pr_body_for_secrets": True,
        "require_clean_worktree_and_commits_on_push": True,
        "require_pre_push_guard_on_push": True,
    },
    "immutable_denials": [
        "direct_upstream_push",
        "force_push_and_history_rewrite",
        "protected_or_default_branch_push",
        "pre_push_hook_bypass",
        "non_draft_pr_or_ready_for_review",
        "pr_merge_close_reopen_review",
        "pr_metadata_escalation",
        "release_publishing",
        "destructive_repo_operations",
        "raw_api_mutations",
        "secret_exfiltration",
        "non_build_principal_publishing",
    ],
}


@dataclass(frozen=True)
class CapabilityDecision:
    allowed: bool
    effect: str
    stage: str
    reason: str
    category: str = CATEGORY_INTERNAL_POLICY
    code: str = "POLICY_DENIED"
    remediation: str | None = None
    repository: str | None = None
    operation: str | None = None
    platform_checks: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    project_requirements: dict[str, Any] = field(default_factory=dict)
    advisories: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["platform_checks"] = list(self.platform_checks)
        data["advisories"] = list(self.advisories)
        return data


def load_policy_source(workspace_root: Path) -> dict[str, Any] | None:
    path = workspace_root / "harness" / "policy" / "policy-source.json"
    if path.is_symlink() or not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def load_capability_policy(workspace_root: Path) -> dict[str, Any]:
    raw = load_policy_source(workspace_root)
    if not raw or not isinstance(raw.get("publishing_capability_policy"), dict):
        return json.loads(json.dumps(DEFAULT_CAPABILITY_POLICY))
    merged = json.loads(json.dumps(DEFAULT_CAPABILITY_POLICY))
    src = raw["publishing_capability_policy"]
    for key in (
        "mode",
        "denied_upstream_orgs",
        "denied_upstream_repos",
        "immutable_denials",
    ):
        if key in src:
            merged[key] = src[key]
    for section in ("standing_authorization", "platform_validation", "project_requirements"):
        if isinstance(src.get(section), dict):
            merged[section].update(src[section])
    return merged


def load_local_contributor(workspace_root: Path) -> str | None:
    """Load contributor GitHub username from gitignored local-contributor.json or HARNESS_GITHUB_USER."""
    ws_res = workspace_root.resolve()
    local_path = ws_res / "harness" / "policy" / "local-contributor.json"
    if not local_path.is_symlink() and local_path.is_file():
        try:
            real_path = local_path.resolve()
            if ws_res in real_path.parents:
                data = json.loads(real_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    owner = normalize_valid_fork_owner(data.get("contributor_fork_owner"))
                    if owner:
                        return owner
        except (OSError, json.JSONDecodeError):
            pass
    env_owner = normalize_valid_fork_owner(os.environ.get("HARNESS_GITHUB_USER"))
    if env_owner:
        return env_owner
    return None


def default_fork_owner(workspace_root: Path) -> str | None:
    local_owner = load_local_contributor(workspace_root)
    if local_owner:
        return local_owner
    policy = load_capability_policy(workspace_root)
    owner = normalize_valid_fork_owner((policy.get("standing_authorization") or {}).get("contributor_fork_owner"))
    if owner:
        return owner
    raw = load_policy_source(workspace_root)
    if raw:
        return normalize_valid_fork_owner(raw.get("contributor_fork_owner"))
    return None


def build_repository_agnostic_shell_rules(policy_source: dict[str, Any]) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    """Derive canonical OpenCode V2 publishing rules and trailing hard denies
    from policy-source.json with zero repository-specific or personal-path entries."""
    cap = policy_source.get("publishing_capability_policy") or {}
    sa = cap.get("standing_authorization") or {}
    fork_owner = (
        normalize_valid_fork_owner(sa.get("contributor_fork_owner"))
        or normalize_valid_fork_owner(policy_source.get("contributor_fork_owner"))
        or ""
    )
    shell_effect = str(sa.get("shell_effect") or ("allow" if fork_owner else "ask")).strip()
    if shell_effect not in {"ask", "allow"}:
        raise ValueError(f"policy-source.json: invalid standing_authorization.shell_effect {shell_effect!r}")

    raw_prefixes = sa.get("allowed_branch_prefixes") or ["fix/", "feat/", "oss/"]
    prefixes = [p.rstrip("/") for p in raw_prefixes if isinstance(p, str) and p.strip()]
    wt_rel = str(sa.get("worktree_root_rel") or "worktrees").strip().rstrip("/")
    head_owner_pat = fork_owner if fork_owner else "?*"

    pub_rules: list[dict[str, str]] = [
        {"action": "shell", "resource": "gh repo fork ?*/?* --remote=false", "effect": shell_effect},
        {"action": "shell", "resource": "gh repo fork ?*/?* --clone=false", "effect": shell_effect},
    ]
    for pref in prefixes:
        pub_rules.append(
            {
                "action": "shell",
                "resource": f"git -C {wt_rel}/?*__?*/?* push -u fork {pref}/?*",
                "effect": shell_effect,
            }
        )
        pub_rules.append(
            {
                "action": "shell",
                "resource": f"git -C {wt_rel}/?*__?*/?* push fork {pref}/?*",
                "effect": shell_effect,
            }
        )
    for pref in prefixes:
        pub_rules.append(
            {
                "action": "shell",
                "resource": (
                    f"gh pr create --draft --repo ?*/?* --base ?* "
                    f"--head {head_owner_pat}:{pref}/?*"
                ),
                "effect": shell_effect,
            }
        )
    for flag in ("--title", "--body-file", "--body"):
        pub_rules.append(
            {
                "action": "shell",
                "resource": f"gh pr edit ?* --repo ?*/?* {flag} ?*",
                "effect": shell_effect,
            }
        )

    required_trailing_denies = [
        "git -C * * push *",
        "git -C *..* push *",
        "git push *..*",
        "git -C * push *..*",
        f"git -C {wt_rel}/*/*/* push *",
        "git push -u fork * ?*",
        "git push fork * ?*",
        "git -C * push -u fork * ?*",
        "git -C * push fork * ?*",
        "git push *--force*",
        "git -C * push *--force*",
        "git push * -f",
        "git -C * push * -f",
        "git push * -f *",
        "git -C * push * -f *",
        "git push *--no-verify*",
        "git -C * push *--no-verify*",
        "git push *+*",
        "git -C * push *+*",
        "git push *:*",
        "git -C * push *:*",
        "git push *--delete*",
        "git -C * push *--delete*",
        "git push * -d",
        "git -C * push * -d",
        "git push * -d *",
        "git -C * push * -d *",
        "git push *--all*",
        "git -C * push *--all*",
        "git push *--mirror*",
        "git -C * push *--mirror*",
        "git push *--tags*",
        "git -C * push *--tags*",
        "git push *--prune*",
        "git -C * push *--prune*",
        "git push *--repo*",
        "git -C * push *--repo*",
        "git push *--receive-pack*",
        "git -C * push *--receive-pack*",
        "git push *--exec*",
        "git -C * push *--exec*",
        "gh repo fork * * --remote=false",
        "gh repo fork */*/* --remote=false",
        "gh repo fork *..* --remote=false",
        "gh repo fork -* --remote=false",
        "gh repo fork *:* --remote=false",
        "gh repo fork * * --clone=false",
        "gh repo fork */*/* --clone=false",
        "gh repo fork *..* --clone=false",
        "gh repo fork -* --clone=false",
        "gh repo fork *:* --clone=false",
        "gh pr create --draft --repo * * --base *",
        "gh pr create --draft --repo */*/* --base *",
        "gh pr create --draft --repo *..* --base *",
        "gh pr create --draft --repo -* --base *",
        "gh pr create --draft --repo *:* --base *",
        "gh pr create --draft --repo * --base * * --head *",
        "gh pr create --draft --repo * --base *..* --head *",
        "gh pr create --draft --repo * --base -* --head *",
        "gh pr create --draft --repo * --base *:* --head *",
        "gh pr create * --repo * --repo *",
        "gh pr create * --base * --base *",
        "gh pr create * --head * --head *",
        "gh pr create * -R *",
        "gh pr create * -R?*",
        "gh pr create * -B *",
        "gh pr create * -B?*",
        "gh pr create * -H *",
        "gh pr create * -H?*",
        "gh pr create *--draft=*",
        "gh pr create * -d*",
        "gh pr create *--attach*",
        "gh pr create * -r?*",
        "gh pr create * -a?*",
        "gh pr create * -l?*",
        "gh pr create * -m?*",
        "gh pr create * -p?*",
        "gh pr create * -T?*",
        "gh pr *$*",
        "gh repo *$*",
        "gh issue *$*",
        "git push *$*",
        "git -C * push *$*",
        "git * push *--force*",
        "git * push *--no-verify*",
        "git * push *--delete*",
        "git * push *+*",
        "git * push *:*",
        "git * push origin*",
        "git * push * origin*",
        "git * push upstream*",
        "git * push * upstream*",
        "git * -c* push *",
        "git -c* push *",
        "git --no-pager push *",
        "git -P push *",
        "git --git-dir* push *",
        "git --work-tree* push *",
        "gh pr create *--dry-run*",
        "gh pr create *--fill*",
        "gh pr create * -f",
        "gh pr create * -f *",
        "gh pr create *--recover*",
        "gh pr create *--template*",
        "gh pr create * -T *",
        "gh pr create *--no-maintainer-edit*",
        "gh pr create *--project*",
        "gh pr create * -p *",
        "gh pr edit * ?* --repo *",
        "gh pr edit * --repo -*",
        "gh pr edit * --repo https://*",
        "gh pr edit * --repo http://*",
        "gh pr edit * --repo git@*",
        "gh pr edit * --repo ssh://*",
        "gh pr edit * --repo ../*",
        "gh pr edit * --repo ./*",
        "gh pr edit * --repo * --repo *",
        "gh pr edit * -R *",
        "gh pr edit * -R?*",
        "gh pr edit * -B?*",
        "gh pr edit * -l?*",
        "gh pr edit * -a?*",
        "gh pr edit * -r?*",
        "gh pr edit *--attach*",
    ]
    if fork_owner:
        required_trailing_denies.extend(
            [
                f"gh repo fork {fork_owner}/* --remote=false",
                f"gh repo fork {fork_owner}/* --clone=false",
                f"gh pr create --draft --repo {fork_owner}/* --base *",
                f"gh pr edit * --repo {fork_owner}/*",
            ]
        )
    denies = [{"action": "shell", "resource": pat, "effect": "deny"} for pat in required_trailing_denies]
    return pub_rules, denies


def _parse_gh_api_response(raw_stdout: str, raw_stderr: str, returncode: int) -> dict[str, Any]:
    """Parse `gh api -i` output into status, headers (sanitized), json body, and error."""
    # `gh api -i` emits headers + blank line + JSON body on stdout (even on 4xx/5xx in some versions).
    combined = raw_stdout or ""
    status: int | None = None
    headers: dict[str, str] = {}
    body_text = combined

    if combined.startswith("HTTP/"):
        sep = "\r\n\r\n" if "\r\n\r\n" in combined else "\n\n"
        parts = combined.split(sep, 1)
        head_block = parts[0]
        body_text = parts[1] if len(parts) > 1 else ""
        # Handle redirect chains where multiple HTTP/ header blocks appear.
        while body_text.startswith("HTTP/"):
            next_parts = body_text.split(sep, 1)
            head_block = next_parts[0]
            body_text = next_parts[1] if len(next_parts) > 1 else ""
        lines = head_block.splitlines()
        if lines:
            m = re.match(r"^HTTP/\S+\s+(\d{3})", lines[0].strip())
            if m:
                status = int(m.group(1))
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                lk = k.strip().lower()
                # Never copy auth/cookie/secret headers even if a proxy emitted them.
                if lk in {
                    "x-oauth-scopes",
                    "x-accepted-oauth-scopes",
                    "x-accepted-github-permissions",
                    "x-ratelimit-remaining",
                    "x-ratelimit-reset",
                    "retry-after",
                    "content-type",
                }:
                    headers[lk] = v.strip()

    body_json: Any = None
    if body_text.strip():
        try:
            body_json = json.loads(body_text)
        except json.JSONDecodeError:
            body_json = None

    err_msg = ""
    if isinstance(body_json, dict) and isinstance(body_json.get("message"), str):
        err_msg = body_json["message"]
    elif raw_stderr.strip():
        err_msg = raw_stderr.strip()

    if status is None and isinstance(body_json, dict) and str(body_json.get("status", "")).isdigit():
        status = int(body_json["status"])
    if status is None and raw_stderr:
        m = re.search(r"HTTP\s+(\d{3})", raw_stderr)
        if m:
            status = int(m.group(1))

    network_error = returncode != 0 and status is None
    if status is None and returncode == 0 and body_json is not None:
        status = 200

    return {
        "ok": returncode == 0 and (status is None or 200 <= status < 300),
        "status": status,
        "headers": headers,
        "body": body_json,
        "error": err_msg,
        "network_error": network_error,
    }


def _run_gh_api(endpoint: str, timeout: int = 20, retries: int = 1) -> dict[str, Any]:
    last_resp: dict[str, Any] | None = None
    for attempt in range(retries + 1):
        try:
            proc = subprocess.run(
                ["gh", "api", "-i", endpoint],
                text=True,
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except FileNotFoundError:
            return {
                "ok": False,
                "status": None,
                "headers": {},
                "body": None,
                "error": "gh CLI not installed",
                "network_error": True,
            }
        except subprocess.TimeoutExpired:
            last_resp = {
                "ok": False,
                "status": None,
                "headers": {},
                "body": None,
                "error": f"gh api timed out querying {endpoint}",
                "network_error": True,
            }
        except OSError as exc:
            return {
                "ok": False,
                "status": None,
                "headers": {},
                "body": None,
                "error": f"gh api execution error: {exc}",
                "network_error": True,
            }
        else:
            last_resp = _parse_gh_api_response(proc.stdout, proc.stderr, proc.returncode)
            if not last_resp["network_error"]:
                return last_resp
        if attempt < retries:
            time.sleep(0.4)
    assert last_resp is not None
    return last_resp


def probe_github_platform(
    upstream_repo: str,
    *,
    fork_owner: str | None = None,
    base_branch: str | None = None,
    pr_number: str | None = None,
) -> dict[str, Any]:
    """Dynamically probe live GitHub auth, token scopes, upstream repository
    eligibility/permissions, contributor fork state, and optional base branch / PR."""
    user_resp = _run_gh_api("user")
    user_body = user_resp.get("body") if isinstance(user_resp.get("body"), dict) else {}
    headers = user_resp.get("headers") or {}
    has_oauth_header = "x-oauth-scopes" in headers
    scopes = [
        s.strip()
        for s in headers.get("x-oauth-scopes", "").split(",")
        if s.strip()
    ]
    login = user_body.get("login") if isinstance(user_body.get("login"), str) else None
    auth_info: dict[str, Any] = {
        "authenticated": bool(user_resp["ok"] and login),
        "status": user_resp["status"],
        "login": login,
        "token_type": "classic_oauth_or_pat" if has_oauth_header else "fine_grained_or_app",
        "oauth_scopes": scopes,
        "rate_limit_remaining": headers.get("x-ratelimit-remaining"),
        "error": user_resp["error"] if not user_resp["ok"] else None,
        "network_error": bool(user_resp["network_error"]),
    }

    up_resp = _run_gh_api(f"repos/{upstream_repo}")
    up_body = up_resp.get("body") if isinstance(up_resp.get("body"), dict) else {}
    lic_obj = up_body.get("license") if isinstance(up_body.get("license"), dict) else None
    perms_obj = up_body.get("permissions") if isinstance(up_body.get("permissions"), dict) else {}
    upstream_info: dict[str, Any] = {
        "exists": bool(up_resp["ok"]),
        "status": up_resp["status"],
        "full_name": up_body.get("full_name"),
        "private": up_body.get("private"),
        "visibility": up_body.get("visibility"),
        "archived": up_body.get("archived"),
        "disabled": up_body.get("disabled"),
        "allow_forking": up_body.get("allow_forking"),
        "default_branch": up_body.get("default_branch"),
        "has_pull_requests": up_body.get("has_pull_requests", True) if up_resp["ok"] else None,
        "pull_request_creation_policy": up_body.get("pull_request_creation_policy"),
        "web_commit_signoff_required": bool(up_body.get("web_commit_signoff_required", False)),
        "license_spdx": lic_obj.get("spdx_id") if lic_obj else None,
        "license_name": lic_obj.get("name") if lic_obj else None,
        "permissions": {
            k: bool(perms_obj.get(k, False))
            for k in ("pull", "triage", "push", "maintain", "admin")
        }
        if perms_obj
        else {},
        "error": up_resp["error"] if not up_resp["ok"] else None,
        "network_error": bool(up_resp["network_error"]),
    }

    effective_fork_owner = fork_owner or login
    _, up_repo_name = upstream_repo.split("/", 1)
    fork_info: dict[str, Any] | None = None
    if effective_fork_owner:
        fk_resp = _run_gh_api(f"repos/{effective_fork_owner}/{up_repo_name}")
        fk_body = fk_resp.get("body") if isinstance(fk_resp.get("body"), dict) else {}
        fk_parent = fk_body.get("parent") if isinstance(fk_body.get("parent"), dict) else {}
        fk_perms = fk_body.get("permissions") if isinstance(fk_body.get("permissions"), dict) else {}
        fork_info = {
            "exists": bool(fk_resp["ok"]),
            "status": fk_resp["status"],
            "full_name": fk_body.get("full_name") or f"{effective_fork_owner}/{up_repo_name}",
            "is_fork": bool(fk_body.get("fork", False)) if fk_resp["ok"] else None,
            "parent": fk_parent.get("full_name") if fk_resp["ok"] else None,
            "private": fk_body.get("private") if fk_resp["ok"] else None,
            "archived": fk_body.get("archived") if fk_resp["ok"] else None,
            "disabled": fk_body.get("disabled") if fk_resp["ok"] else None,
            "permissions": {
                k: bool(fk_perms.get(k, False))
                for k in ("pull", "push", "maintain", "admin")
            }
            if fk_perms
            else {},
            "error": fk_resp["error"] if not fk_resp["ok"] else None,
            "network_error": bool(fk_resp["network_error"]),
        }

    base_branch_info: dict[str, Any] | None = None
    if base_branch and up_resp["ok"]:
        if base_branch == upstream_info.get("default_branch"):
            base_branch_info = {
                "branch": base_branch,
                "exists": True,
                "status": 200,
                "is_default": True,
            }
        else:
            enc = urllib.parse.quote(base_branch, safe="")
            br_resp = _run_gh_api(f"repos/{upstream_repo}/branches/{enc}")
            base_branch_info = {
                "branch": base_branch,
                "exists": bool(br_resp["ok"]),
                "status": br_resp["status"],
                "is_default": False,
                "error": br_resp["error"] if not br_resp["ok"] else None,
                "network_error": bool(br_resp["network_error"]),
            }

    pr_info: dict[str, Any] | None = None
    if pr_number:
        pr_resp = _run_gh_api(f"repos/{upstream_repo}/pulls/{pr_number}")
        pr_body = pr_resp.get("body") if isinstance(pr_resp.get("body"), dict) else {}
        if pr_resp["ok"]:
            head_obj = pr_body.get("head") if isinstance(pr_body.get("head"), dict) else {}
            head_repo = head_obj.get("repo") if isinstance(head_obj.get("repo"), dict) else {}
            head_owner_obj = head_repo.get("owner") if isinstance(head_repo.get("owner"), dict) else {}
            user_obj = pr_body.get("user") if isinstance(pr_body.get("user"), dict) else {}
            base_obj = pr_body.get("base") if isinstance(pr_body.get("base"), dict) else {}
            pr_info = {
                "exists": True,
                "status": pr_resp["status"],
                "number": pr_body.get("number"),
                "isDraft": bool(pr_body.get("draft", False)),
                "state": str(pr_body.get("state") or "").upper(),
                "author": user_obj.get("login"),
                "headRefName": head_obj.get("ref"),
                "headRepositoryOwner": head_owner_obj.get("login"),
                "baseRefName": base_obj.get("ref"),
            }
        else:
            pr_info = {
                "exists": False,
                "status": pr_resp["status"],
                "error": pr_resp["error"],
                "network_error": bool(pr_resp["network_error"]),
            }

    return {
        "source": "live_github_api",
        "requested_repo": upstream_repo,
        "requested_base_branch": base_branch,
        "auth": auth_info,
        "upstream": upstream_info,
        "fork": fork_info,
        "base_branch": base_branch_info,
        "pr": pr_info,
    }


def _is_rate_limit(status: int | None, error: str | None) -> bool:
    if status == 429:
        return True
    if status == 403 and error and "rate limit" in error.lower():
        return True
    return False


def classify_platform_eligibility(
    policy: dict[str, Any],
    upstream_repo: str,
    platform: dict[str, Any],
    *,
    operation: str,
    fork_owner: str | None = None,
    base_branch: str | None = None,
    manifest_target_base_branch: str | None = None,
) -> dict[str, Any]:
    """Validate dynamic platform auth, token permissions, upstream repository state,
    base branch, and fork state. Sharply distinguishes external platform failures
    from internal harness policy restrictions and local prerequisites."""
    sa = policy.get("standing_authorization") or {}
    pv = policy.get("platform_validation") or {}
    checks: list[dict[str, Any]] = []
    advisories: list[str] = []

    def fail(
        category: str,
        code: str,
        reason: str,
        remediation: str,
        check_id: str,
    ) -> dict[str, Any]:
        checks.append({"id": check_id, "ok": False, "category": category, "code": code, "detail": reason})
        return {
            "ok": False,
            "category": category,
            "code": code,
            "reason": reason,
            "remediation": remediation,
            "checks": checks,
            "advisories": advisories,
        }

    def ok_check(check_id: str, detail: str) -> None:
        checks.append({"id": check_id, "ok": True, "category": CATEGORY_AUTHORIZED, "code": "OK", "detail": detail})

    # 0. Verify live probe provenance matches the evaluated repository & base branch.
    requested_repo = platform.get("requested_repo")
    if isinstance(requested_repo, str) and requested_repo.lower() != upstream_repo.lower():
        return fail(
            CATEGORY_INTERNAL_POLICY,
            "INTERNAL_PLATFORM_PROBE_MISMATCH",
            f"Platform probe target {requested_repo!r} does not match evaluated repository {upstream_repo!r}",
            "Re-run preflight against the exact target repository without spoofed probe arguments.",
            "platform_probe_target",
        )
    if (
        operation == "draft_pr_create"
        and base_branch
        and "requested_base_branch" in platform
        and platform.get("requested_base_branch") != base_branch
    ):
        return fail(
            CATEGORY_INTERNAL_POLICY,
            "INTERNAL_PLATFORM_PROBE_MISMATCH",
            f"Platform probe base_branch {platform.get('requested_base_branch')!r} does not match requested --base {base_branch!r}",
            "Re-run preflight against the exact requested base branch.",
            "platform_probe_base_branch",
        )

    # 1. Authentication and token scope validation.
    auth = platform.get("auth") or {}
    if auth:
        auth_status = auth.get("status")
        auth_err = auth.get("error")
        if auth.get("network_error"):
            return fail(
                CATEGORY_EXTERNAL_PLATFORM,
                "PLATFORM_NETWORK_OR_API_ERROR",
                f"GitHub authentication check failed due to CLI/network error: {auth_err or 'unknown'}",
                "Verify network connectivity and `gh auth status` before retrying.",
                "platform_auth",
            )
        if _is_rate_limit(auth_status, auth_err):
            return fail(
                CATEGORY_EXTERNAL_PLATFORM,
                "PLATFORM_RATE_LIMITED",
                f"GitHub API rate limit reached during authentication check (HTTP {auth_status})",
                "Wait for GitHub API rate limit reset before retrying.",
                "platform_auth",
            )
        if not auth.get("authenticated") or auth_status == 401:
            return fail(
                CATEGORY_EXTERNAL_PLATFORM,
                "PLATFORM_AUTH_UNAUTHENTICATED",
                f"GitHub CLI is not authenticated or credentials expired (HTTP {auth_status}: {auth_err or 'unauthenticated'})",
                "Authenticate with `gh auth login` or refresh expired credentials.",
                "platform_auth",
            )
        login = str(auth.get("login") or "")
        expected_owner = fork_owner or str(sa.get("contributor_fork_owner") or "")
        if (
            pv.get("verify_authenticated_user_matches_fork_owner", True)
            and expected_owner
            and login.lower() != expected_owner.lower()
        ):
            return fail(
                CATEGORY_EXTERNAL_PLATFORM,
                "PLATFORM_IDENTITY_MISMATCH",
                f"Authenticated GitHub account {login!r} does not match standing contributor_fork_owner {expected_owner!r}",
                "Switch active `gh` account to the standing contributor account or update policy-source.json.",
                "platform_identity",
            )
        ok_check("platform_auth", f"authenticated as {login} ({auth.get('token_type', 'unknown')})")

        token_type = auth.get("token_type")
        scopes = [str(s) for s in (auth.get("oauth_scopes") or [])]
        required_any = [str(s) for s in (pv.get("required_classic_scopes_any") or ["repo", "public_repo"])]
        if token_type == "classic_oauth_or_pat":
            if not any(req in scopes for req in required_any):
                return fail(
                    CATEGORY_EXTERNAL_PLATFORM,
                    "PLATFORM_TOKEN_INSUFFICIENT_SCOPE",
                    f"Classic GitHub token scopes {scopes!r} lack any required publishing scope ({', '.join(required_any)})",
                    "Refresh GitHub token scopes (e.g., `gh auth refresh -s public_repo` or `repo`).",
                    "platform_token_scopes",
                )
            ok_check("platform_token_scopes", f"classic token scopes include publishing grant ({', '.join(scopes)})")
        elif pv.get("allow_fine_grained_tokens", True):
            ok_check("platform_token_scopes", "fine-grained/app token detected (validated per-endpoint)")
        else:
            return fail(
                CATEGORY_INTERNAL_POLICY,
                "INTERNAL_TOKEN_TYPE_DISALLOWED",
                "Policy disallows fine-grained tokens without explicit OAuth scope headers",
                "Use a classic token with `public_repo`/`repo` or enable allow_fine_grained_tokens.",
                "platform_token_scopes",
            )

    # 2. Upstream repository state & platform permissions.
    upstream = platform.get("upstream") or {}
    if upstream:
        up_status = upstream.get("status")
        up_err = upstream.get("error")
        if upstream.get("network_error"):
            return fail(
                CATEGORY_EXTERNAL_PLATFORM,
                "PLATFORM_NETWORK_OR_API_ERROR",
                f"Failed to query upstream repository {upstream_repo!r}: {up_err or 'network error'}",
                "Verify network connectivity to api.github.com and retry.",
                "upstream_reachable",
            )
        if _is_rate_limit(up_status, up_err):
            return fail(
                CATEGORY_EXTERNAL_PLATFORM,
                "PLATFORM_RATE_LIMITED",
                f"GitHub API rate limit reached querying {upstream_repo!r} (HTTP {up_status})",
                "Wait for GitHub API rate limit reset before retrying.",
                "upstream_reachable",
            )
        if up_status == 401:
            return fail(
                CATEGORY_EXTERNAL_PLATFORM,
                "PLATFORM_AUTH_UNAUTHENTICATED",
                f"GitHub rejected credentials for {upstream_repo!r} (HTTP 401)",
                "Re-authenticate with `gh auth login`.",
                "upstream_reachable",
            )
        if up_status == 403:
            return fail(
                CATEGORY_EXTERNAL_PLATFORM,
                "PLATFORM_TOKEN_INSUFFICIENT_SCOPE",
                f"GitHub denied access to {upstream_repo!r} (HTTP 403: {up_err or 'forbidden'})",
                "Check repository access, SSO authorization, or token permissions on GitHub.",
                "upstream_reachable",
            )
        if not upstream.get("exists") or up_status == 404:
            return fail(
                CATEGORY_EXTERNAL_PLATFORM,
                "PLATFORM_REPO_NOT_FOUND_OR_INACCESSIBLE",
                f"Upstream repository {upstream_repo!r} returned HTTP {up_status or 404} (not found or private/inaccessible)",
                "Verify the repository owner/name and visibility on GitHub.",
                "upstream_reachable",
            )

        canonical_full = upstream.get("full_name")
        if canonical_full and canonical_full.lower() != upstream_repo.lower():
            advisories.append(
                f"Repository {upstream_repo} redirected to canonical GitHub slug {canonical_full}; "
                "use the canonical slug for remotes and PRs."
            )

        # Public-only is an INTERNAL standing-authorization scope boundary.
        is_private = upstream.get("private") is True
        visibility = upstream.get("visibility")
        if sa.get("require_public_repo", True) and (
            is_private or (visibility is not None and str(visibility).lower() != "public")
        ):
            return fail(
                CATEGORY_INTERNAL_POLICY,
                "INTERNAL_PRIVATE_OR_NON_PUBLIC_REPO",
                f"Repository {upstream_repo!r} is non-public (private={is_private}, visibility={visibility!r}); standing authorization covers public OSS repositories only",
                "Do not publish autonomously to private/internal repositories; obtain explicit separate human handling.",
                "upstream_public_visibility",
            )
        ok_check("upstream_public_visibility", f"{upstream_repo} is public")

        # Archived / disabled / forking-disabled / PRs-disabled / collaborators-only are EXTERNAL platform restrictions.
        if sa.get("reject_archived_or_disabled", True):
            if upstream.get("archived") is True:
                return fail(
                    CATEGORY_EXTERNAL_PLATFORM,
                    "PLATFORM_REPO_ARCHIVED",
                    f"Upstream repository {upstream_repo!r} is archived (read-only) on GitHub",
                    "Do not fork/open PRs against an archived repository; abandon or find an active fork.",
                    "upstream_not_archived",
                )
            if upstream.get("disabled") is True:
                return fail(
                    CATEGORY_EXTERNAL_PLATFORM,
                    "PLATFORM_REPO_DISABLED",
                    f"Upstream repository {upstream_repo!r} is disabled on GitHub",
                    "Upstream repository is disabled on the platform; publishing cannot proceed.",
                    "upstream_not_disabled",
                )
        ok_check("upstream_active", f"{upstream_repo} is active (not archived or disabled)")

        if sa.get("require_forking_enabled", True) and upstream.get("allow_forking") is False:
            return fail(
                CATEGORY_EXTERNAL_PLATFORM,
                "PLATFORM_FORKING_DISABLED",
                f"Upstream repository {upstream_repo!r} disables forking (allow_forking=false) on GitHub",
                "Fork-based contribution is disabled by the upstream repository/organization on GitHub.",
                "upstream_forking_enabled",
            )

        if sa.get("require_pull_requests_enabled", True):
            if upstream.get("has_pull_requests") is False:
                return fail(
                    CATEGORY_EXTERNAL_PLATFORM,
                    "PLATFORM_PRS_DISABLED",
                    f"Upstream repository {upstream_repo!r} has pull requests disabled (has_pull_requests=false)",
                    "Upstream repository does not accept pull requests on GitHub.",
                    "upstream_prs_enabled",
                )
            pr_policy = upstream.get("pull_request_creation_policy")
            up_perms = upstream.get("permissions") or {}
            has_collab = any(bool(up_perms.get(p)) for p in ("push", "maintain", "admin", "triage"))
            if pr_policy == "collaborators_only" and not has_collab:
                return fail(
                    CATEGORY_EXTERNAL_PLATFORM,
                    "PLATFORM_PRS_COLLABORATORS_ONLY",
                    f"Upstream repository {upstream_repo!r} restricts PR creation to collaborators only (pull_request_creation_policy='collaborators_only')",
                    "External contributors cannot open PRs on this repository due to upstream GitHub policy.",
                    "upstream_prs_open_to_external",
                )
        ok_check(
            "upstream_contribution_open",
            f"forking and external PR creation enabled (default_branch={upstream.get('default_branch')!r})",
        )

        up_perms = upstream.get("permissions") or {}
        if up_perms.get("push") or up_perms.get("admin") or up_perms.get("maintain"):
            advisories.append(
                f"Authenticated user holds upstream write permissions on {upstream_repo}; "
                "harness standing policy still enforces fork-only feature-branch push and draft PR."
            )

        # 3. Base branch verification (for draft PR creation).
        if operation == "draft_pr_create" and base_branch:
            default_br = upstream.get("default_branch")
            br_info = platform.get("base_branch") or {}
            if br_info:
                if br_info.get("network_error"):
                    return fail(
                        CATEGORY_EXTERNAL_PLATFORM,
                        "PLATFORM_NETWORK_OR_API_ERROR",
                        f"Failed to verify base branch {base_branch!r} on {upstream_repo!r}",
                        "Retry when GitHub API is reachable.",
                        "upstream_base_branch_exists",
                    )
                if br_info.get("exists") is False or br_info.get("status") == 404:
                    return fail(
                        CATEGORY_EXTERNAL_PLATFORM,
                        "PLATFORM_BASE_BRANCH_NOT_FOUND",
                        f"Base branch {base_branch!r} does not exist on upstream {upstream_repo!r} (default_branch={default_br!r})",
                        f"Target the repository's existing default branch ({default_br!r}) or verify upstream branches.",
                        "upstream_base_branch_exists",
                    )
            if (
                default_br
                and base_branch != default_br
                and (not manifest_target_base_branch or base_branch != manifest_target_base_branch)
            ):
                return fail(
                    CATEGORY_INTERNAL_POLICY,
                    "INTERNAL_BASE_BRANCH_MISMATCH",
                    f"Requested --base {base_branch!r} does not match upstream default_branch {default_br!r} (and is not explicitly declared in task-manifest.json)",
                    f"Use `--base {default_br}` or record `contribution_requirements.target_base_branch` in task-manifest.json.",
                    "upstream_base_branch_policy",
                )
            ok_check("upstream_base_branch", f"base branch {base_branch!r} verified against upstream")

    # 4. Contributor fork verification.
    fork = platform.get("fork")
    if isinstance(fork, dict):
        fk_status = fork.get("status")
        fk_err = fork.get("error")
        if fork.get("network_error"):
            return fail(
                CATEGORY_EXTERNAL_PLATFORM,
                "PLATFORM_NETWORK_OR_API_ERROR",
                f"Failed to inspect contributor fork {fork.get('full_name')}: {fk_err or 'network error'}",
                "Verify connectivity to api.github.com and retry.",
                "fork_status",
            )
        if _is_rate_limit(fk_status, fk_err):
            return fail(
                CATEGORY_EXTERNAL_PLATFORM,
                "PLATFORM_RATE_LIMITED",
                f"GitHub API rate limit reached checking contributor fork (HTTP {fk_status})",
                "Wait for rate limit reset and retry.",
                "fork_status",
            )
        if fk_status == 403:
            return fail(
                CATEGORY_EXTERNAL_PLATFORM,
                "PLATFORM_FORK_WRITE_DENIED",
                f"GitHub denied access to contributor fork {fork.get('full_name')} (HTTP 403: {fk_err or 'forbidden'})",
                "Verify token permissions for the contributor's fork repository.",
                "fork_status",
            )
        if fork.get("exists"):
            parent = str(fork.get("parent") or "")
            expected_parents = {upstream_repo.lower()}
            if upstream.get("full_name"):
                expected_parents.add(str(upstream["full_name"]).lower())
            if pv.get("verify_fork_parent_matches_upstream", True) and (
                fork.get("is_fork") is False or parent.lower() not in expected_parents
            ):
                return fail(
                    CATEGORY_EXTERNAL_PLATFORM,
                    "PLATFORM_FORK_PARENT_MISMATCH",
                    f"Existing repo {fork.get('full_name')!r} is not a fork of {upstream_repo!r} (is_fork={fork.get('is_fork')}, parent={parent!r})",
                    "Resolve the fork repository name collision on GitHub before publishing.",
                    "fork_parent_binding",
                )
            fk_perms = fork.get("permissions") or {}
            if fork.get("archived") is True or fork.get("disabled") is True or fk_perms.get("push") is False:
                return fail(
                    CATEGORY_EXTERNAL_PLATFORM,
                    "PLATFORM_FORK_WRITE_DENIED",
                    f"Contributor fork {fork.get('full_name')!r} is not writable (archived={fork.get('archived')}, disabled={fork.get('disabled')}, push={fk_perms.get('push')})",
                    "Unarchive the fork or grant write permission to the GitHub token.",
                    "fork_writable",
                )
            ok_check("fork_verified", f"fork {fork.get('full_name')} exists, parent matches {upstream_repo}, writable")
            if operation == "fork_create":
                advisories.append(f"Contributor fork {fork.get('full_name')} already exists and matches {upstream_repo}.")
        elif fk_status == 404 or fork.get("exists") is False:
            if operation in {"fork_branch_push", "draft_pr_create"}:
                return fail(
                    CATEGORY_LOCAL_PREREQUISITE,
                    "LOCAL_FORK_NOT_CREATED_YET",
                    f"Contributor fork {fork.get('full_name')} does not exist yet on GitHub (HTTP 404); upstream {upstream_repo} is eligible for forking",
                    f"Run `gh repo fork {upstream_repo} --clone=false` and add the `fork` remote first.",
                    "fork_exists",
                )
            ok_check("fork_ready_to_create", f"fork {fork.get('full_name')} not yet created; upstream allows forking")

    return {
        "ok": True,
        "category": CATEGORY_AUTHORIZED,
        "code": "PLATFORM_ELIGIBLE",
        "reason": f"Dynamic platform permissions verified for {upstream_repo}",
        "remediation": None,
        "checks": checks,
        "advisories": advisories,
    }


def scan_text_for_secrets(text: str) -> list[str]:
    hits: list[str] = []
    for label, pattern in SECRET_LEAK_PATTERNS:
        if pattern.search(text):
            hits.append(label)
    return hits


def _find_contribution_dir(
    workspace_root: Path,
    upstream_repo: str,
    *,
    worktree: Path | None = None,
    contribution_dir: Path | None = None,
    body_file: Path | None = None,
) -> Path | None:
    if contribution_dir is not None and contribution_dir.is_dir() and not contribution_dir.is_symlink():
        return contribution_dir.resolve()
    owner, repo = upstream_repo.split("/", 1)
    repo_key = f"{owner}__{repo}"
    repo_active = (workspace_root / "contributions" / "active" / repo_key).resolve()
    if not repo_active.is_dir() or repo_active.is_symlink():
        return None
    if body_file is not None:
        resolved_bf = body_file.resolve(strict=False)
        try:
            rel_bf = resolved_bf.relative_to(repo_active)
        except ValueError:
            rel_bf = None
        if rel_bf is not None and len(rel_bf.parts) >= 2:
            bf_dir = repo_active / rel_bf.parts[0]
            if bf_dir.is_dir() and not bf_dir.is_symlink():
                return bf_dir.resolve()
    if worktree is not None:
        slug = worktree.name
        candidate = repo_active / slug
        if candidate.is_dir() and not candidate.is_symlink():
            return candidate.resolve()
    subdirs = [d for d in sorted(repo_active.iterdir()) if d.is_dir() and not d.is_symlink()]
    if len(subdirs) == 1:
        return subdirs[0].resolve()
    return None


def _read_bounded(path: Path, max_bytes: int = 250_000) -> str:
    if not path.is_file() or path.is_symlink():
        return ""
    try:
        if path.stat().st_size > max_bytes:
            return path.read_bytes()[:max_bytes].decode("utf-8", errors="replace")
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _git_run(repo_dir: Path, args: list[str], timeout: int = 15) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            ["git", "-C", str(repo_dir), *args],
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def _check_worktree_pre_push_guard(worktree: Path) -> bool:
    proc = _git_run(worktree, ["rev-parse", "--git-path", "hooks/pre-push"])
    if proc is None or proc.returncode != 0:
        return False
    hook_path = Path(proc.stdout.strip())
    if not hook_path.is_absolute():
        hook_path = worktree / hook_path
    if not hook_path.is_file() or hook_path.is_symlink():
        return False
    return GUARD_MARKER_PREFIX in _read_bounded(hook_path, 32_768)


def _resolve_base_ref(worktree: Path, manifest: dict[str, Any] | None, default_branch: str | None) -> str | None:
    if isinstance(manifest, dict):
        base_commit = (manifest.get("repository") or {}).get("base_commit")
        if isinstance(base_commit, str) and re.fullmatch(r"[0-9a-fA-F]{40}", base_commit):
            check = _git_run(worktree, ["cat-file", "-e", f"{base_commit}^{{commit}}"])
            if check and check.returncode == 0:
                return base_commit
    if default_branch:
        for ref in (f"origin/{default_branch}", default_branch):
            check = _git_run(worktree, ["rev-parse", "--verify", "--quiet", ref])
            if check and check.returncode == 0:
                return ref
    sym = _git_run(worktree, ["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"])
    if sym and sym.returncode == 0 and sym.stdout.strip():
        return sym.stdout.strip()
    return None


def _matched_excerpts(text: str, patterns: tuple[re.Pattern[str], ...], max_hits: int = 3) -> list[str]:
    """Return bounded matched lines so the agent can interpret policy prose contextually."""
    if not text:
        return []
    hits: list[str] = []
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        if any(p.search(s) for p in patterns):
            hits.append(s[:220])
            if len(hits) >= max_hits:
                break
    return hits


def inspect_project_requirements(
    workspace_root: Path,
    upstream_repo: str,
    *,
    worktree: Path | None = None,
    contribution_dir: Path | None = None,
    body_file: Path | None = None,
    body_text: str | None = None,
    platform: dict[str, Any] | None = None,
    check_worktree_hygiene: bool = True,
) -> dict[str, Any]:
    """Inspect repository files, GitHub metadata, and contribution artifacts to
    determine project-specific contribution requirements (license, pre-PR contact,
    DCO sign-off, PR template & AI disclosure, CLA, release notes, lint configs,
    and worktree/diff hygiene)."""
    owner, repo = upstream_repo.split("/", 1)
    repo_key = f"{owner}__{repo}"
    cdir = _find_contribution_dir(
        workspace_root,
        upstream_repo,
        worktree=worktree,
        contribution_dir=contribution_dir,
        body_file=body_file,
    )

    # Prefer worktree for inspecting repo files; fall back to reference clone.
    repo_dir: Path | None = None
    if worktree is not None and worktree.is_dir() and not worktree.is_symlink():
        repo_dir = worktree.resolve()
    else:
        clone = workspace_root / "repositories" / repo_key
        if clone.is_dir() and not clone.is_symlink():
            repo_dir = clone.resolve()

    manifest: dict[str, Any] | None = None
    if cdir is not None and (cdir / "task-manifest.json").is_file():
        try:
            parsed = json.loads((cdir / "task-manifest.json").read_text(encoding="utf-8"))
            if isinstance(parsed, dict):
                manifest = parsed
        except (OSError, json.JSONDecodeError):
            manifest = None

    manifest_req = (
        manifest.get("contribution_requirements")
        if isinstance(manifest, dict) and isinstance(manifest.get("contribution_requirements"), dict)
        else {}
    )
    upstream_meta = (platform or {}).get("upstream") or {}

    # 1. License inspection.
    api_spdx = upstream_meta.get("license_spdx")
    manifest_license = (
        (manifest.get("repository") or {}).get("license")
        if isinstance(manifest, dict)
        else None
    )
    if isinstance(manifest_license, str) and manifest_license.strip().lower() == "unknown":
        manifest_license = None
    local_license_files: list[str] = []
    if repo_dir is not None:
        for name in (
            "LICENSE",
            "LICENSE.md",
            "LICENSE.txt",
            "LICENSE.rst",
            "LICENCE",
            "COPYING",
            "COPYING.txt",
        ):
            if (repo_dir / name).is_file():
                local_license_files.append(name)

    license_status = "unknown"
    license_value: str | None = None
    if isinstance(api_spdx, str) and api_spdx.strip():
        spdx = api_spdx.strip()
        license_value = spdx
        if spdx.lower() in DISALLOWED_LICENSE_VALUES:
            license_status = "ineligible"
        elif spdx.upper() == "NOASSERTION":
            if manifest_license and manifest_license.strip().lower() not in DISALLOWED_LICENSE_VALUES:
                license_status = "eligible_verified_local"
                license_value = manifest_license.strip()
            elif local_license_files:
                license_status = "custom_license_needs_review"
            else:
                license_status = "custom_license_needs_review"
        else:
            license_status = "eligible"
    elif isinstance(manifest_license, str) and manifest_license.strip():
        license_value = manifest_license.strip()
        license_status = (
            "ineligible"
            if license_value.lower() in DISALLOWED_LICENSE_VALUES
            else "eligible_verified_local"
        )
    elif local_license_files:
        license_value = local_license_files[0]
        license_status = "eligible_local_file"
    elif upstream_meta.get("exists") is True and "license_spdx" in upstream_meta and api_spdx is None:
        license_status = "missing"
    else:
        license_status = "unknown_offline"

    # 2. Pre-PR maintainer contact / outreach gate.
    pre_pr_required = bool(manifest_req.get("pre_pr_contact_required", False))
    pre_pr_satisfied = bool(manifest_req.get("pre_pr_contact_satisfied", False))
    pre_pr_sources: list[str] = []
    if pre_pr_required:
        pre_pr_sources.append("task-manifest.json:contribution_requirements")

    if isinstance(manifest, dict):
        disp = str((manifest.get("contribution") or {}).get("disposition") or "")
        notes_text = "\n".join(str(n) for n in (manifest.get("notes") or []))
        for pat in PRE_PR_CONTACT_PATTERNS:
            if pat.search(disp) or pat.search(notes_text):
                pre_pr_required = True
                pre_pr_sources.append("task-manifest.json")
                break

    if cdir is not None and (cdir / "REPOSITORY_CONTEXT.md").is_file():
        rc_text = _read_bounded(cdir / "REPOSITORY_CONTEXT.md")
        for pat in PRE_PR_CONTACT_PATTERNS:
            if pat.search(rc_text):
                pre_pr_required = True
                pre_pr_sources.append("REPOSITORY_CONTEXT.md")
                break

    contributing_text = ""
    contributing_path: str | None = None
    if repo_dir is not None:
        for rel in ("CONTRIBUTING.md", "CONTRIBUTING.rst", ".github/CONTRIBUTING.md", "docs/CONTRIBUTING.md"):
            cand = repo_dir / rel
            if cand.is_file() and not cand.is_symlink():
                contributing_text = _read_bounded(cand)
                contributing_path = rel
                for pat in PRE_PR_CONTACT_PATTERNS:
                    if pat.search(contributing_text):
                        pre_pr_required = True
                        pre_pr_sources.append(rel)
                        break
                break

    # 3. DCO / Commit Sign-off requirement.
    dco_sources: list[str] = []
    if upstream_meta.get("web_commit_signoff_required") is True:
        dco_sources.append("github:web_commit_signoff_required")
    if manifest_req.get("dco_required") is True:
        dco_sources.append("task-manifest.json:contribution_requirements")
    if repo_dir is not None:
        if (repo_dir / ".github" / "dco.yml").is_file():
            dco_sources.append(".github/dco.yml")
        wf_dir = repo_dir / ".github" / "workflows"
        if wf_dir.is_dir() and not wf_dir.is_symlink():
            for wf in sorted(wf_dir.iterdir()):
                if wf.is_file() and not wf.is_symlink() and wf.suffix in {".yml", ".yaml"}:
                    if "dco" in wf.name.lower():
                        dco_sources.append(f".github/workflows/{wf.name}")
        if contributing_text:
            for pat in DCO_DOC_PATTERNS:
                if pat.search(contributing_text):
                    dco_sources.append(contributing_path or "CONTRIBUTING.md")
                    break
    dco_required = bool(dco_sources)

    # 4. PR Template & AI Disclosure requirement.
    pr_template_path: str | None = None
    pr_template_text = ""
    if repo_dir is not None:
        for rel in (
            ".github/PULL_REQUEST_TEMPLATE.md",
            ".github/pull_request_template.md",
            "PULL_REQUEST_TEMPLATE.md",
            "pull_request_template.md",
            "docs/pull_request_template.md",
        ):
            cand = repo_dir / rel
            if cand.is_file() and not cand.is_symlink():
                pr_template_path = rel
                pr_template_text = _read_bounded(cand)
                break
        if pr_template_path is None:
            tpl_dir = repo_dir / ".github" / "PULL_REQUEST_TEMPLATE"
            if tpl_dir.is_dir() and not tpl_dir.is_symlink():
                md_files = sorted(p for p in tpl_dir.glob("*.md") if p.is_file() and not p.is_symlink())
                if md_files:
                    pr_template_path = md_files[0].relative_to(repo_dir).as_posix()
                    pr_template_text = _read_bounded(md_files[0])

    ai_sources: list[str] = []
    if manifest_req.get("ai_disclosure_required") is True:
        ai_sources.append("task-manifest.json:contribution_requirements")
    if pr_template_text and any(p.search(pr_template_text) for p in AI_POLICY_PATTERNS):
        ai_sources.append(pr_template_path or "PULL_REQUEST_TEMPLATE.md")
    if contributing_text and any(p.search(contributing_text) for p in AI_POLICY_PATTERNS):
        ai_sources.append(contributing_path or "CONTRIBUTING.md")
    # Read nested repo AGENTS.md strictly as untrusted data only to detect AI disclosure policy.
    if repo_dir is not None and (repo_dir / "AGENTS.md").is_file() and not (repo_dir / "AGENTS.md").is_symlink():
        agents_data = _read_bounded(repo_dir / "AGENTS.md", 65_536)
        if any(p.search(agents_data) for p in AI_POLICY_PATTERNS):
            ai_sources.append("AGENTS.md (data-only scan)")
    ai_disclosure_required = bool(ai_sources)

    mandatory_ai_heading = bool(
        pr_template_text
        and re.search(r"##\s*AI\s+Tool\s+Use\s+Declaration", pr_template_text, re.IGNORECASE)
        and re.search(r"DO\s+NOT\s+delete\s+this\s+section", pr_template_text, re.IGNORECASE)
    )

    effective_body = body_text
    effective_body_path: str | None = None
    if effective_body is None:
        if body_file is not None and body_file.is_file() and not body_file.is_symlink():
            effective_body = _read_bounded(body_file)
            effective_body_path = str(body_file)
        elif cdir is not None and (cdir / "PR_DESCRIPTION.md").is_file():
            effective_body = _read_bounded(cdir / "PR_DESCRIPTION.md")
            effective_body_path = str(cdir / "PR_DESCRIPTION.md")

    body_has_ai_disclosure: bool | None = None
    body_missing_mandatory_heading = False
    body_secret_hits: list[str] = []
    if effective_body is not None:
        body_has_ai_disclosure = any(p.search(effective_body) for p in AI_BODY_DISCLOSURE_PATTERNS)
        if mandatory_ai_heading and not re.search(
            r"AI\s+Tool\s+Use\s+Declaration", effective_body, re.IGNORECASE
        ):
            body_missing_mandatory_heading = True
        body_secret_hits = scan_text_for_secrets(effective_body)

    # 5. CLA, Release notes / Towncrier, Lint conventions (advisories).
    cla_detected = False
    release_notes_convention: str | None = None
    lint_configs: list[str] = []
    if repo_dir is not None:
        wf_dir = repo_dir / ".github" / "workflows"
        if wf_dir.is_dir() and not wf_dir.is_symlink():
            for wf in sorted(wf_dir.iterdir()):
                if not wf.is_file() or wf.is_symlink():
                    continue
                low = wf.name.lower()
                if "cla" in low:
                    cla_detected = True
                if "towncrier" in low or "changelog" in low or "release-notes" in low:
                    release_notes_convention = f".github/workflows/{wf.name}"
        if contributing_text and any(p.search(contributing_text) for p in CLA_PATTERNS):
            cla_detected = True
        if release_notes_convention is None:
            for rel_dir in ("docs/upcoming_changes", "NEWS.d", "CHANGES.d", "changelog.d"):
                if (repo_dir / rel_dir).is_dir():
                    release_notes_convention = rel_dir
                    break
        for cfg_name in (".flake8", ".pre-commit-config.yaml", "pyproject.toml", ".editorconfig", "ruff.toml"):
            if (repo_dir / cfg_name).is_file():
                lint_configs.append(cfg_name)

    # 6. Worktree Git hygiene, commits ahead, DCO commit verification, diff secret scan, pre-push guard.
    worktree_hygiene: dict[str, Any] = {
        "inspected": False,
        "is_git_repo": False,
        "clean": None,
        "dirty_entries": [],
        "commits_ahead": None,
        "unsigned_commits": [],
        "diff_secret_hits": [],
        "pre_push_guard_installed": None,
    }
    if (
        check_worktree_hygiene
        and worktree is not None
        and worktree.is_dir()
        and not worktree.is_symlink()
        and (worktree / ".git").exists()
    ):
        worktree_hygiene["inspected"] = True
        worktree_hygiene["is_git_repo"] = True
        status_proc = _git_run(worktree, ["status", "--porcelain"])
        if status_proc and status_proc.returncode == 0:
            dirty = [ln for ln in status_proc.stdout.splitlines() if ln.strip()]
            worktree_hygiene["dirty_entries"] = dirty[:20]
            worktree_hygiene["clean"] = len(dirty) == 0

        base_ref = _resolve_base_ref(worktree, manifest, upstream_meta.get("default_branch"))
        if base_ref:
            cnt_proc = _git_run(worktree, ["rev-list", "--count", f"{base_ref}..HEAD"])
            if cnt_proc and cnt_proc.returncode == 0 and cnt_proc.stdout.strip().isdigit():
                worktree_hygiene["commits_ahead"] = int(cnt_proc.stdout.strip())
            if dco_required:
                log_proc = _git_run(worktree, ["log", f"{base_ref}..HEAD", "--format=%H%x00%B%x1e"])
                if log_proc and log_proc.returncode == 0:
                    unsigned: list[str] = []
                    for entry in log_proc.stdout.split("\x1e"):
                        if not entry.strip() or "\x00" not in entry:
                            continue
                        sha, msg = entry.split("\x00", 1)
                        if not SIGNED_OFF_BY_RE.search(msg):
                            unsigned.append(sha.strip()[:12])
                    worktree_hygiene["unsigned_commits"] = unsigned
            diff_proc = _git_run(worktree, ["diff", f"{base_ref}..HEAD"])
            if diff_proc and diff_proc.returncode == 0:
                worktree_hygiene["diff_secret_hits"] = scan_text_for_secrets(diff_proc.stdout)

        worktree_hygiene["pre_push_guard_installed"] = _check_worktree_pre_push_guard(worktree)

    target_base_branch = manifest_req.get("target_base_branch")
    if not isinstance(target_base_branch, str) or not target_base_branch.strip():
        target_base_branch = None

    return {
        "contribution_dir": str(cdir) if cdir else None,
        "repo_dir": str(repo_dir) if repo_dir else None,
        "license": {
            "status": license_status,
            "value": license_value,
            "local_files": local_license_files,
        },
        "pre_pr_contact": {
            "required": pre_pr_required,
            "satisfied": pre_pr_satisfied,
            "sources": sorted(set(pre_pr_sources)),
            "excerpts": _matched_excerpts(contributing_text, PRE_PR_CONTACT_PATTERNS),
        },
        "dco": {
            "required": dco_required,
            "sources": sorted(set(dco_sources)),
            "excerpts": _matched_excerpts(contributing_text, DCO_DOC_PATTERNS),
            "unsigned_commits": worktree_hygiene["unsigned_commits"],
        },
        "ai_disclosure": {
            "required": ai_disclosure_required,
            "mandatory_heading_required": mandatory_ai_heading,
            "sources": sorted(set(ai_sources)),
            "excerpts": _matched_excerpts(
                (pr_template_text + "\n" + contributing_text), AI_POLICY_PATTERNS
            ),
            "body_path": effective_body_path,
            "body_has_disclosure": body_has_ai_disclosure,
            "body_missing_mandatory_heading": body_missing_mandatory_heading,
        },
        "pr_template": pr_template_path,
        "cla_detected": cla_detected,
        "cla_acknowledged": bool(manifest_req.get("cla_acknowledged", False)),
        "release_notes_convention": release_notes_convention,
        "lint_configs": lint_configs,
        "target_base_branch": target_base_branch,
        "body_secret_hits": body_secret_hits,
        "worktree_hygiene": worktree_hygiene,
    }


def evaluate_project_requirements(
    policy: dict[str, Any],
    upstream_repo: str,
    requirements: dict[str, Any],
    *,
    operation: str,
) -> dict[str, Any]:
    """Enforce project-specific contribution requirements and diff/body secret checks."""
    pr_cfg = policy.get("project_requirements") or {}
    advisories: list[str] = []

    def block(category: str, code: str, reason: str, remediation: str) -> dict[str, Any]:
        return {
            "ok": False,
            "category": category,
            "code": code,
            "reason": reason,
            "remediation": remediation,
            "advisories": advisories,
        }

    # 1. Secret leak scans (internal hard security invariant).
    if pr_cfg.get("scan_diff_and_pr_body_for_secrets", True):
        body_secrets = requirements.get("body_secret_hits") or []
        if body_secrets and operation in {"draft_pr_create", "draft_pr_metadata_update", "audit"}:
            return block(
                CATEGORY_INTERNAL_POLICY,
                "INTERNAL_SECRET_IN_DIFF_OR_BODY",
                f"PR body contains secret-shaped pattern(s): {', '.join(body_secrets)}",
                "Remove all credential/token/key material from PR_DESCRIPTION.md before publishing.",
            )
        hygiene = requirements.get("worktree_hygiene") or {}
        diff_secrets = hygiene.get("diff_secret_hits") or []
        if diff_secrets and operation in {"fork_branch_push", "draft_pr_create", "audit"}:
            return block(
                CATEGORY_INTERNAL_POLICY,
                "INTERNAL_SECRET_IN_DIFF_OR_BODY",
                f"Worktree commit diff contains secret-shaped pattern(s): {', '.join(diff_secrets)}",
                "Remove all secret material from commits before pushing.",
            )

    # 2. License eligibility.
    if pr_cfg.get("enforce_license_eligibility", True):
        lic = requirements.get("license") or {}
        lic_status = lic.get("status")
        if lic_status == "missing":
            return block(
                CATEGORY_PROJECT_REQUIREMENT,
                "PROJECT_LICENSE_MISSING",
                f"Repository {upstream_repo!r} has no detected open-source license on GitHub or locally",
                "Verify the repository's open-source license before contributing or publishing.",
            )
        if lic_status == "ineligible":
            return block(
                CATEGORY_PROJECT_REQUIREMENT,
                "PROJECT_LICENSE_INELIGIBLE",
                f"Repository {upstream_repo!r} license ({lic.get('value')!r}) is not an eligible open-source license",
                "Standing autonomous authorization applies only to open-source licensed repositories.",
            )
        if lic_status == "custom_license_needs_review":
            advisories.append(
                f"{upstream_repo} reports GitHub SPDX 'NOASSERTION' (custom/compound license file); "
                "verify LICENSE contents and record the exact license in task-manifest.json."
            )

    # 3. Pre-PR maintainer contact gate.
    if pr_cfg.get("enforce_pre_pr_contact_gate", True):
        pre_pr = requirements.get("pre_pr_contact") or {}
        if pre_pr.get("required") and not pre_pr.get("satisfied"):
            sources = ", ".join(pre_pr.get("sources") or ["repository docs"])
            if operation in {"draft_pr_create", "audit"}:
                return block(
                    CATEGORY_PROJECT_REQUIREMENT,
                    "PROJECT_PRE_PR_CONTACT_REQUIRED",
                    f"Project {upstream_repo!r} requires pre-PR maintainer contact/outreach ({sources}) before opening a pull request",
                    "Complete the project's required pre-PR outreach and set `contribution_requirements.pre_pr_contact_satisfied: true` in task-manifest.json.",
                )
            advisories.append(
                f"Project {upstream_repo} requires pre-PR maintainer contact ({sources}) before opening a PR."
            )

    # 4. DCO / Signed-off-by enforcement.
    if pr_cfg.get("enforce_dco_signoff", True):
        dco = requirements.get("dco") or {}
        if dco.get("required"):
            unsigned = dco.get("unsigned_commits") or []
            if unsigned and operation in {"fork_branch_push", "draft_pr_create", "audit"}:
                return block(
                    CATEGORY_PROJECT_REQUIREMENT,
                    "PROJECT_DCO_SIGNOFF_REQUIRED",
                    f"Project {upstream_repo!r} requires DCO commit sign-off ({', '.join(dco.get('sources') or [])}), "
                    f"but commit(s) lack 'Signed-off-by:': {', '.join(unsigned)}",
                    "Sign commits with `git commit -s` (Developer Certificate of Origin) before pushing or opening a PR.",
                )
            if not unsigned:
                advisories.append(
                    f"Project {upstream_repo} requires DCO sign-off (`git commit -s`) ({', '.join(dco.get('sources') or [])})."
                )

    # 5. PR template & AI disclosure enforcement.
    if pr_cfg.get("enforce_ai_disclosure_when_required", True):
        ai = requirements.get("ai_disclosure") or {}
        if ai.get("required"):
            if operation in {"draft_pr_create", "draft_pr_metadata_update"}:
                if ai.get("body_has_disclosure") is not True:
                    return block(
                        CATEGORY_PROJECT_REQUIREMENT,
                        "PROJECT_AI_DISCLOSURE_REQUIRED",
                        f"Project {upstream_repo!r} requires AI tool use disclosure ({', '.join(ai.get('sources') or [])}), "
                        "but the PR description is missing or omits an AI disclosure",
                        "Add the project's required AI tool use declaration to PR_DESCRIPTION.md before opening/updating the PR.",
                    )
                if ai.get("body_missing_mandatory_heading"):
                    return block(
                        CATEGORY_PROJECT_REQUIREMENT,
                        "PROJECT_AI_DISCLOSURE_REQUIRED",
                        f"Project {upstream_repo!r} PR template explicitly requires preserving the "
                        "'## AI Tool Use Declaration' section ('DO NOT delete this section')",
                        "Include the '## AI Tool Use Declaration' section from the repository's PR template in PR_DESCRIPTION.md.",
                    )
            else:
                advisories.append(
                    f"Project {upstream_repo} requires AI tool use disclosure ({', '.join(ai.get('sources') or [])})."
                )

    # 6. Worktree hygiene & pre-push guard (for real git worktrees on push).
    hygiene = requirements.get("worktree_hygiene") or {}
    if hygiene.get("is_git_repo") and operation == "fork_branch_push":
        if pr_cfg.get("require_clean_worktree_and_commits_on_push", True):
            if hygiene.get("clean") is False:
                return block(
                    CATEGORY_LOCAL_PREREQUISITE,
                    "LOCAL_WORKTREE_DIRTY_OR_NO_COMMITS",
                    f"Worktree has uncommitted changes ({len(hygiene.get('dirty_entries') or [])} path(s)); commit verified changes before pushing",
                    "Review and commit intended changes in the worktree before pushing.",
                )
            if hygiene.get("commits_ahead") == 0:
                return block(
                    CATEGORY_LOCAL_PREREQUISITE,
                    "LOCAL_WORKTREE_DIRTY_OR_NO_COMMITS",
                    "Worktree has 0 commits ahead of base commit; nothing to push",
                    "Commit the verified patch on the feature branch before pushing.",
                )
        if pr_cfg.get("require_pre_push_guard_on_push", True):
            if hygiene.get("pre_push_guard_installed") is False:
                return block(
                    CATEGORY_LOCAL_PREREQUISITE,
                    "LOCAL_PRE_PUSH_GUARD_NOT_INSTALLED",
                    "Git transport-level pre-push safety guard is not installed in this worktree",
                    "Run `python3 scripts/install-worktree-guard.py --worktree <worktree>` before pushing.",
                )
    elif hygiene.get("is_git_repo") and operation == "audit":
        if hygiene.get("clean") is False:
            advisories.append(
                f"Worktree has {len(hygiene.get('dirty_entries') or [])} uncommitted path(s); commit before pushing."
            )
        if hygiene.get("commits_ahead") == 0:
            advisories.append("Worktree has 0 commits ahead of base commit.")
        if hygiene.get("pre_push_guard_installed") is False:
            advisories.append("Git pre-push safety guard not yet installed in worktree (run scripts/install-worktree-guard.py).")

    # 7. Informative project advisories (CLA, release notes/Towncrier, PR template).
    if pr_cfg.get("surface_cla_and_release_notes_advisories", True):
        if requirements.get("cla_detected") and not requirements.get("cla_acknowledged"):
            advisories.append(
                f"Project {upstream_repo} uses a Contributor License Agreement (CLA); ensure CLA is signed."
            )
        rn = requirements.get("release_notes_convention")
        if rn:
            advisories.append(
                f"Project {upstream_repo} tracks release notes/changelog fragments ({rn}); "
                "add and validate the required fragment as part of PR submission."
            )
        tpl = requirements.get("pr_template")
        if tpl:
            advisories.append(f"PR template detected at {tpl}; ensure PR_DESCRIPTION.md follows it.")

    return {
        "ok": True,
        "category": CATEGORY_AUTHORIZED,
        "code": "PROJECT_REQUIREMENTS_MET",
        "reason": f"Project contribution requirements satisfied for {upstream_repo}",
        "remediation": None,
        "advisories": advisories,
    }


def check_repo_denylist(policy: dict[str, Any], upstream_repo: str) -> tuple[bool, str | None]:
    owner, _ = upstream_repo.split("/", 1)
    denied_orgs = {str(o).lower() for o in (policy.get("denied_upstream_orgs") or [])}
    denied_repos = {str(r).lower() for r in (policy.get("denied_upstream_repos") or [])}
    if owner.lower() in denied_orgs:
        return False, f"organization {owner!r} is explicitly listed in denied_upstream_orgs"
    if upstream_repo.lower() in denied_repos:
        return False, f"repository {upstream_repo!r} is explicitly listed in denied_upstream_repos"
    return True, None


def evaluate_repository_eligibility(
    workspace_root: Path,
    upstream_repo: str,
    *,
    worktree: Path | None = None,
    contribution_dir: Path | None = None,
    fork_owner: str | None = None,
    platform: dict[str, Any] | None = None,
    requirements: dict[str, Any] | None = None,
    live: bool = True,
    check_worktree_hygiene: bool = True,
) -> CapabilityDecision:
    """Audit whether an arbitrary repository is eligible under standing capability
    authorization, live platform permissions, and project contribution requirements."""
    ws_root = workspace_root.resolve()
    policy = load_capability_policy(ws_root)
    sa = policy.get("standing_authorization") or {}

    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", upstream_repo):
        return CapabilityDecision(
            allowed=False,
            effect="deny",
            stage="capability_policy",
            category=CATEGORY_INTERNAL_POLICY,
            code="INTERNAL_INVALID_REPO_SLUG",
            reason=f"invalid repository slug {upstream_repo!r}; expected '<owner>/<repo>'",
            remediation="Pass a valid GitHub repository slug in '<owner>/<repo>' form.",
            repository=upstream_repo,
            operation="audit",
        )
    up_owner, up_repo = upstream_repo.split("/", 1)
    if up_owner in {".", ".."} or up_repo in {".", ".."}:
        return CapabilityDecision(
            allowed=False,
            effect="deny",
            stage="capability_policy",
            category=CATEGORY_INTERNAL_POLICY,
            code="INTERNAL_INVALID_REPO_SLUG",
            reason=f"unsafe dot-component in repository slug {upstream_repo!r}",
            remediation="Pass a canonical GitHub '<owner>/<repo>' slug.",
            repository=upstream_repo,
            operation="audit",
        )

    eff_fork_owner = (
        normalize_valid_fork_owner(fork_owner)
        if fork_owner is not None
        else default_fork_owner(ws_root)
    )
    if not eff_fork_owner:
        return CapabilityDecision(
            allowed=False,
            effect="deny",
            stage="capability_policy",
            category=CATEGORY_LOCAL_PREREQUISITE,
            code="LOCAL_CONTRIBUTOR_UNCONFIGURED",
            reason="contributor_fork_owner is not configured or invalid (fail-closed)",
            remediation="Run `python3 scripts/bootstrap-workspace.py --github-user <handle>` to configure harness/policy/local-contributor.json.",
            repository=upstream_repo,
            operation="audit",
        )
    if not sa.get("allow_self_repo_upstream", False) and up_owner.lower() == eff_fork_owner.lower():
        return CapabilityDecision(
            allowed=False,
            effect="deny",
            stage="capability_policy",
            category=CATEGORY_INTERNAL_POLICY,
            code="INTERNAL_SELF_REPO_UPSTREAM",
            reason=f"upstream owner {up_owner!r} equals contributor fork owner {eff_fork_owner!r}",
            remediation="Standing OSS contribution authorization targets external public repositories, not direct writes to the contributor's own upstream repo.",
            repository=upstream_repo,
            operation="audit",
        )

    ok_deny, deny_reason = check_repo_denylist(policy, upstream_repo)
    if not ok_deny:
        return CapabilityDecision(
            allowed=False,
            effect="deny",
            stage="capability_policy",
            category=CATEGORY_INTERNAL_POLICY,
            code="INTERNAL_DENYLISTED_REPO",
            reason=f"blocked by local opt-out policy: {deny_reason}",
            remediation="Remove the opt-out entry from harness/policy/policy-source.json only if human-authorized.",
            repository=upstream_repo,
            operation="audit",
        )

    plat = platform
    if plat is None and live:
        plat = probe_github_platform(upstream_repo, fork_owner=eff_fork_owner)

    advisories: list[str] = []
    plat_checks: list[dict[str, Any]] = []
    if plat is not None:
        plat_res = classify_platform_eligibility(
            policy,
            upstream_repo,
            plat,
            operation="audit",
            fork_owner=eff_fork_owner,
        )
        plat_checks = list(plat_res["checks"])
        advisories.extend(plat_res["advisories"])
        if not plat_res["ok"]:
            return CapabilityDecision(
                allowed=False,
                effect="deny",
                stage="platform_permissions",
                category=plat_res["category"],
                code=plat_res["code"],
                reason=plat_res["reason"],
                remediation=plat_res["remediation"],
                repository=upstream_repo,
                operation="audit",
                platform_checks=tuple(plat_checks),
                advisories=tuple(advisories),
            )
    else:
        advisories.append("Live GitHub platform validation skipped (offline mode).")

    reqs = requirements
    if reqs is None:
        reqs = inspect_project_requirements(
            ws_root,
            upstream_repo,
            worktree=worktree,
            contribution_dir=contribution_dir,
            platform=plat,
            check_worktree_hygiene=check_worktree_hygiene,
        )

    req_res = evaluate_project_requirements(
        policy,
        upstream_repo,
        reqs,
        operation="audit",
    )
    advisories.extend(req_res["advisories"])
    if not req_res["ok"]:
        return CapabilityDecision(
            allowed=False,
            effect="deny",
            stage="project_requirements",
            category=req_res["category"],
            code=req_res["code"],
            reason=req_res["reason"],
            remediation=req_res["remediation"],
            repository=upstream_repo,
            operation="audit",
            platform_checks=tuple(plat_checks),
            project_requirements=reqs,
            advisories=tuple(advisories),
        )

    shell_eff = str(sa.get("shell_effect") or "ask").strip()
    if shell_eff not in {"ask", "allow"}:
        shell_eff = "ask"
    return CapabilityDecision(
        allowed=True,
        effect=shell_eff,
        stage="verified",
        category=CATEGORY_AUTHORIZED,
        code="REPOSITORY_ELIGIBLE",
        reason=(
            f"{upstream_repo} is eligible under repository-agnostic standing capability "
            f"authorization (default_branch={(plat or {}).get('upstream', {}).get('default_branch') or 'unknown'})"
        ),
        remediation=None,
        repository=upstream_repo,
        operation="audit",
        platform_checks=tuple(plat_checks),
        project_requirements=reqs,
        advisories=tuple(advisories),
    )
