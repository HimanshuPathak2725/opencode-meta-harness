#!/usr/bin/env python3
"""Synchronize and verify shared permission rules from harness/policy/policy-source.json.

Maintains single-source parity across `.opencode/opencode.jsonc` and all five
custom subagent Markdown files (`investigator`, `repo-analyst`,
`adversarial-reviewer`, `test-auditor`, `harness-evolver`), enforcing secret
isolation, external vault/witness/keys isolation (B4), explicit skill and
subagent allowlists (B8), kernel-sandboxed lab capability rules (v0.5.0),
repository-agnostic standing publishing capabilities (v0.4.0), and OpenCode V2
hard-deny policies.

Modes:
  --check   Verify all 6 files match policy-source.json (default; read-only).
  --apply   Update the five custom subagent frontmatters from policy-source.json.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True

import permission_policy  # noqa: E402
import publish_capabilities  # noqa: E402

SPECIALIST_AGENTS = (
    "investigator.md",
    "repo-analyst.md",
    "adversarial-reviewer.md",
    "test-auditor.md",
    "harness-evolver.md",
)

SCRIPT_METACHAR_SUFFIXES = (
    " *;*",
    " *&*",
    " *|*",
    " *`*",
    " *$*",
    " *$(*",
    " *${*",
    " *{*",
    " *}*",
    " *>*",
    " *<*",
    " *\t*",
    " *\n*",
    " *\r*",
    " *..*",
    " *--root*",
)

REQUIRED_ISSUE_MUTATION_DENIES = (
    "gh issue new *",
    "?*gh issue new *",
    "gh issue -*",
    "?*gh issue -*",
    "gh issue edit *",
    "?*gh issue edit *",
    "gh issue close *",
    "?*gh issue close *",
    "gh issue reopen *",
    "?*gh issue reopen *",
    "gh issue delete *",
    "?*gh issue delete *",
    "gh issue transfer *",
    "?*gh issue transfer *",
    "gh issue lock *",
    "?*gh issue lock *",
    "gh issue unlock *",
    "?*gh issue unlock *",
    "gh issue pin *",
    "?*gh issue pin *",
    "gh issue unpin *",
    "?*gh issue unpin *",
    "gh issue develop *",
    "?*gh issue develop *",
)

REQUIRED_ISSUE_METACHAR_DENIES = (
    "gh issue *;*",
    "gh issue *&*",
    "gh issue *|*",
    "gh issue *`*",
    "gh issue *$(*",
    "gh issue *>*",
    "gh issue *<*",
    "gh issue *\n*",
    "gh issue *\r*",
)

REQUIRED_COMMENT_MUTATION_FLAG_DENIES = (
    "gh pr comment *--edit-last*",
    "gh pr comment *--delete-last*",
    "gh issue comment *--edit-last*",
    "gh issue comment *--delete-last*",
    "gh pr -*",
    "?*gh pr -*",
)

REQUIRED_PR_METACHAR_DENIES = (
    "gh pr *;*",
    "gh pr *&*",
    "gh pr *|*",
    "gh pr *`*",
    "gh pr *$(*",
    "gh pr *>*",
    "gh pr *<*",
    "gh pr *\n*",
    "gh pr *\r*",
)


def load_policy_source(root: Path) -> dict:
    path = root / "harness" / "policy" / "policy-source.json"
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"missing policy source: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema_version") != "1.0.0":
        raise ValueError("policy-source.json: schema_version must be 1.0.0")
    return data


def build_script_trailing_denies(prefixes: list[str], extra: list[str] | None = None) -> list[dict]:
    rules: list[dict] = []
    seen: set[str] = set()
    for prefix in prefixes:
        for suf in SCRIPT_METACHAR_SUFFIXES:
            pat = f"{prefix}{suf}"
            if pat not in seen:
                seen.add(pat)
                rules.append({"action": "shell", "resource": pat, "effect": "deny"})
    for pat in extra or []:
        if pat not in seen:
            seen.add(pat)
            rules.append({"action": "shell", "resource": pat, "effect": "deny"})
    return rules


def build_specialist_permissions(policy: dict, agent_id: str | None = None) -> list[dict]:
    """Build the canonical ordered permission list for one custom subagent."""
    lab_cfg = policy.get("autonomous_lab_policy") or {}
    profiles = lab_cfg.get("subagent_profiles") or {}
    profile = profiles.get(agent_id or "", {}) if isinstance(profiles, dict) else {}

    edit_allows = [str(p) for p in (profile.get("edit_allows") or [])]
    tool_allows = [str(t) for t in (profile.get("tool_allows") or [])]
    shell_allows = [str(p) for p in (profile.get("shell_allows") or [])]
    deny_prefixes = [str(p) for p in (profile.get("deny_prefixes") or [])]

    rules: list[dict] = [
        {"action": "*", "resource": "*", "effect": "deny"},
        {"action": "read", "resource": "*", "effect": "allow"},
        {"action": "glob", "resource": "*", "effect": "allow"},
        {"action": "grep", "resource": "*", "effect": "allow"},
        {"action": "skill", "resource": "*", "effect": "deny"},
    ]
    for skill_id in policy["allowed_skills"]:
        rules.append({"action": "skill", "resource": skill_id, "effect": "allow"})

    # Scoped harness-kernel plugin tools (e.g. lab_exec, ctx_lens).
    for tool_action in tool_allows:
        rules.append({"action": tool_action, "resource": "*", "effect": "allow"})

    # Scoped lab edit allows (never repositories/, worktrees/, scripts/, .opencode/, harness/).
    for ep in edit_allows:
        rules.append({"action": "edit", "resource": ep, "effect": "allow"})

    # Scoped kernel-sandboxed / read-only shell allows + strict trailing denies.
    for sp in shell_allows:
        rules.append({"action": "shell", "resource": sp, "effect": "allow"})
    if shell_allows:
        rules.extend(build_script_trailing_denies(deny_prefixes))
        for pat in policy["shell_secret_and_vault_deny_patterns"]:
            rules.append({"action": "shell", "resource": pat, "effect": "deny"})

    # Re-apply secret and external-state denials on reads (with .env.example read exception).
    for pat in policy["env_deny_patterns"]:
        rules.append({"action": "read", "resource": pat, "effect": "deny"})
    for pat in policy["env_example_allow_patterns"]:
        rules.append({"action": "read", "resource": pat, "effect": "allow"})
    for pat in policy["secret_deny_patterns"]:
        rules.append({"action": "read", "resource": pat, "effect": "deny"})

    # Re-apply secret and immutable denials on edits (no broad .env.example edit exception!).
    if edit_allows:
        for pat in policy["env_deny_patterns"]:
            rules.append({"action": "edit", "resource": pat, "effect": "deny"})
        for pat in policy["secret_deny_patterns"]:
            rules.append({"action": "edit", "resource": pat, "effect": "deny"})

    for pat in policy["isolated_state_deny_patterns"]:
        rules.append({"action": "read", "resource": pat, "effect": "deny"})
        rules.append({"action": "edit", "resource": pat, "effect": "deny"})
        rules.append({"action": "external_directory", "resource": pat, "effect": "deny"})
        rules.append({"action": "glob", "resource": pat, "effect": "deny"})
        rules.append({"action": "grep", "resource": pat, "effect": "deny"})

    return rules


def parse_agent_frontmatter_permissions(path: Path) -> list[dict]:
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines or lines[0].strip() != "---":
        raise ValueError(f"{path}: missing frontmatter")
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        raise ValueError(f"{path}: incomplete frontmatter")
    entries: list[dict] = []
    current: dict | None = None
    for line in lines[1:end_idx]:
        stripped = line.strip()
        if stripped.startswith("- action:"):
            if current:
                entries.append(current)
            current = {"action": stripped.split(":", 1)[1].strip().strip("\"'")}
        elif current is not None and stripped.startswith("resource:"):
            raw_val = stripped.split(":", 1)[1].strip()
            if raw_val.startswith('"') and raw_val.endswith('"'):
                current["resource"] = json.loads(raw_val)
            else:
                current["resource"] = raw_val.strip("\"'")
        elif current is not None and stripped.startswith("effect:"):
            current["effect"] = stripped.split(":", 1)[1].strip().strip("\"'")
    if current:
        entries.append(current)
    return entries


def rewrite_agent_permissions(path: Path, rules: list[dict]) -> None:
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise ValueError(f"{path}: missing frontmatter")
    end_idx = None
    perm_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
        if lines[idx].strip() == "permissions:":
            perm_idx = idx
    if end_idx is None or perm_idx is None:
        raise ValueError(f"{path}: missing permissions block in frontmatter")

    header = lines[:perm_idx]
    body = lines[end_idx:]
    rendered: list[str] = [
        "permissions:",
        "  # Generated from harness/policy/policy-source.json via scripts/sync-permissions.py.",
    ]
    for rule in rules:
        rendered.append(f'  - action: {json.dumps(rule["action"])}')
        rendered.append(f'    resource: {json.dumps(rule["resource"])}')
        rendered.append(f'    effect: {json.dumps(rule["effect"])}')

    new_text = "\n".join(header + rendered + body) + "\n"
    path.write_text(new_text, encoding="utf-8")


def _extract_subsequence(rules: list[dict], action: str, resources: set[str]) -> list[dict]:
    return [
        r
        for r in rules
        if isinstance(r, dict)
        and r.get("action") == action
        and r.get("resource") in resources
    ]


def verify_all(root: Path, policy: dict) -> list[str]:
    errors: list[str] = []

    # 1. Verify all 5 custom subagent files match single-source permissions exactly.
    for filename in SPECIALIST_AGENTS:
        agent_id = filename[:-3]
        agent_path = root / ".opencode" / "agents" / filename
        if not agent_path.is_file() or agent_path.is_symlink():
            errors.append(f"missing specialist agent: {filename}")
            continue
        expected_spec = build_specialist_permissions(policy, agent_id=agent_id)
        actual = parse_agent_frontmatter_permissions(agent_path)
        if actual != expected_spec:
            errors.append(
                f".opencode/agents/{filename}: permission block diverges from "
                f"harness/policy/policy-source.json (actual {len(actual)} vs expected {len(expected_spec)} rules)"
            )

    # 2. Verify .opencode/opencode.jsonc includes every policy-source rule cleanly.
    config_path = root / ".opencode" / "opencode.jsonc"
    if not config_path.is_file() or config_path.is_symlink():
        return errors + ["missing .opencode/opencode.jsonc"]
    config = permission_policy.load_jsonc(config_path)
    proj_rules = config.get("permissions", [])
    proj_policies = config.get("policies", [])

    # Check read and edit shared secret + isolated-state blocks exist in canonical order.
    expected_read_tail = (
        [{"action": "read", "resource": p, "effect": "deny"} for p in policy["env_deny_patterns"]]
        + [{"action": "read", "resource": p, "effect": "allow"} for p in policy["env_example_allow_patterns"]]
        + [{"action": "read", "resource": p, "effect": "deny"} for p in policy["secret_deny_patterns"]]
        + [{"action": "read", "resource": p, "effect": "deny"} for p in policy["isolated_state_deny_patterns"]]
    )
    read_resources = {r["resource"] for r in expected_read_tail}
    actual_read_seq = _extract_subsequence(proj_rules, "read", read_resources)
    if actual_read_seq != expected_read_tail:
        errors.append(
            ".opencode/opencode.jsonc: read secret/vault denial sequence diverges from policy-source.json"
        )

    expected_edit_secret = (
        [{"action": "edit", "resource": p, "effect": "deny"} for p in policy["env_deny_patterns"]]
        + [{"action": "edit", "resource": p, "effect": "allow"} for p in policy["env_example_allow_patterns"]]
        + [{"action": "edit", "resource": p, "effect": "deny"} for p in policy["secret_deny_patterns"]]
        + [{"action": "edit", "resource": p, "effect": "deny"} for p in policy["isolated_state_deny_patterns"]]
    )
    edit_resources = {r["resource"] for r in expected_edit_secret}
    actual_edit_seq = _extract_subsequence(proj_rules, "edit", edit_resources)
    if actual_edit_seq != expected_edit_secret:
        errors.append(
            ".opencode/opencode.jsonc: edit secret/vault denial sequence diverges from policy-source.json"
        )

    # Check explicit skill allowlist in permissions.
    expected_skills = [{"action": "skill", "resource": "*", "effect": "deny"}] + [
        {"action": "skill", "resource": s, "effect": "allow"}
        for s in policy["allowed_skills"]
    ]
    actual_skills = [
        r for r in proj_rules if isinstance(r, dict) and r.get("action") == "skill"
    ]
    if actual_skills != expected_skills:
        errors.append(
            ".opencode/opencode.jsonc: skill permission block diverges from policy-source.json allowed_skills"
        )

    # Check explicit subagent allowlist in permissions.
    expected_subagents = [{"action": "subagent", "resource": "*", "effect": "deny"}] + [
        {"action": "subagent", "resource": s, "effect": "allow"}
        for s in policy["allowed_subagents"]
    ]
    actual_subagents = [
        r for r in proj_rules if isinstance(r, dict) and r.get("action") == "subagent"
    ]
    if actual_subagents != expected_subagents:
        errors.append(
            ".opencode/opencode.jsonc: subagent permission block diverges from policy-source.json allowed_subagents"
        )

    # Check shell secret & vault denial patterns exist.
    actual_shell_denies = {
        r.get("resource")
        for r in proj_rules
        if isinstance(r, dict) and r.get("action") == "shell" and r.get("effect") == "deny"
    }
    for pat in policy["shell_secret_and_vault_deny_patterns"]:
        if pat not in actual_shell_denies:
            errors.append(
                f".opencode/opencode.jsonc: missing shell deny pattern {pat!r} from policy-source.json"
            )

    # Check autonomous_lab_policy rules in opencode.jsonc (v0.5.0).
    lab_cfg = policy.get("autonomous_lab_policy") or {}
    if lab_cfg.get("mode") != "kernel_sandboxed_capability_lab":
        errors.append(
            "harness/policy/policy-source.json: autonomous_lab_policy.mode must be 'kernel_sandboxed_capability_lab'"
        )
    else:
        for pat in lab_cfg.get("build_edit_allows") or []:
            if not any(
                isinstance(r, dict)
                and r.get("action") == "edit"
                and r.get("resource") == pat
                and r.get("effect") == "allow"
                for r in proj_rules
            ):
                errors.append(f".opencode/opencode.jsonc: missing lab edit allow {pat!r}")
        for sp in lab_cfg.get("primary_safe_shell_allows") or []:
            if not any(
                isinstance(r, dict)
                and r.get("action") == "shell"
                and r.get("resource") == sp
                and r.get("effect") == "allow"
                for r in proj_rules
            ):
                errors.append(f".opencode/opencode.jsonc: missing safe lab/read-only shell allow {sp!r}")
        expected_lab_denies = build_script_trailing_denies(
            list(lab_cfg.get("safe_script_prefixes_for_trailing_denies") or []),
            list(lab_cfg.get("safe_fetch_extra_denies") or []),
        )
        for rule in expected_lab_denies:
            if rule["resource"] not in actual_shell_denies:
                errors.append(
                    f".opencode/opencode.jsonc: missing safe-script trailing deny {rule['resource']!r}"
                )
        agents_cfg = config.get("agents") or {}
        plan_perms = (agents_cfg.get("plan") or {}).get("permissions") or []
        plan_shell_denies = {
            r.get("resource")
            for r in plan_perms
            if isinstance(r, dict) and r.get("action") == "shell" and r.get("effect") == "deny"
        }
        for pat in lab_cfg.get("plan_lab_mutation_denies") or []:
            if pat not in plan_shell_denies:
                errors.append(
                    f".opencode/opencode.jsonc: agents.plan.permissions missing lab mutation deny {pat!r}"
                )
        for tool_action in lab_cfg.get("primary_tool_allows") or []:
            if not any(
                isinstance(r, dict)
                and r.get("action") == tool_action
                and r.get("resource") == "*"
                and r.get("effect") == "allow"
                for r in proj_rules
            ):
                errors.append(f".opencode/opencode.jsonc: missing plugin tool allow {tool_action!r}")
        for tool_action in lab_cfg.get("plan_tool_denies") or []:
            if not any(
                isinstance(r, dict)
                and r.get("action") == tool_action
                and r.get("resource") == "*"
                and r.get("effect") == "deny"
                for r in plan_perms
            ):
                errors.append(
                    f".opencode/opencode.jsonc: agents.plan.permissions missing tool deny {tool_action!r}"
                )
        configured_plugins = config.get("plugins") or []
        for req_plugin in lab_cfg.get("required_plugins") or []:
            if req_plugin not in configured_plugins:
                errors.append(
                    f".opencode/opencode.jsonc: missing required plugin {req_plugin!r} from policy-source.json"
                )

    # Check webfetch allowlist matches allowed_fetch_hosts from policy-source.json (B5).
    if "allowed_fetch_hosts" in policy:
        expected_webfetch = [{"action": "webfetch", "resource": "*", "effect": "ask"}] + [
            {"action": "webfetch", "resource": f"https://{host}/*", "effect": "allow"}
            for host in policy["allowed_fetch_hosts"]
        ]
        actual_webfetch = [
            r for r in proj_rules if isinstance(r, dict) and r.get("action") == "webfetch"
        ]
        if actual_webfetch != expected_webfetch:
            errors.append(
                ".opencode/opencode.jsonc: webfetch permission block diverges from policy-source.json allowed_fetch_hosts"
            )

    # Check OpenCode V2 top-level hard policies match policy-source.json.
    if proj_policies != policy["opencode_hard_policies"]:
        errors.append(
            ".opencode/opencode.jsonc: top-level 'policies' block diverges from policy-source.json"
        )

    # Check repository-agnostic standing capability publishing policy (v0.4.0).
    if "authorized_upstream_repos" in policy:
        errors.append(
            "harness/policy/policy-source.json: legacy static 'authorized_upstream_repos' allowlist "
            "must not be present; use 'publishing_capability_policy'"
        )
    cap_policy = policy.get("publishing_capability_policy")
    if not isinstance(cap_policy, dict) or (
        cap_policy.get("mode") != "repository_agnostic_standing_authorization"
    ):
        errors.append(
            "harness/policy/policy-source.json: publishing_capability_policy.mode must be "
            "'repository_agnostic_standing_authorization'"
        )
    else:
        sa = cap_policy.get("standing_authorization") or {}
        if sa.get("contributor_fork_owner") != policy.get("contributor_fork_owner"):
            errors.append(
                "harness/policy/policy-source.json: contributor_fork_owner diverges from "
                "publishing_capability_policy.standing_authorization.contributor_fork_owner"
            )
        expected_pub_rules, expected_pub_denies = (
            publish_capabilities.build_repository_agnostic_shell_rules(policy)
        )
        expected_pub_effect = expected_pub_rules[0]["effect"] if expected_pub_rules else "ask"
        actual_pub_rules = [
            r
            for r in proj_rules
            if isinstance(r, dict)
            and r.get("action") == "shell"
            and r.get("effect") in {"allow", "ask"}
            and isinstance(r.get("resource"), str)
            and r["resource"].startswith(("gh repo fork ", "git push ", "git -C ", "gh pr create ", "gh pr edit "))
        ]
        if actual_pub_rules != expected_pub_rules:
            errors.append(
                ".opencode/opencode.jsonc: publishing shell capability block diverges from "
                "repository-agnostic capability policy in policy-source.json "
                f"(actual {len(actual_pub_rules)} vs expected {len(expected_pub_rules)} rules; effect={expected_pub_effect})"
            )
        for rule in expected_pub_denies:
            if rule["resource"] not in actual_shell_denies:
                errors.append(
                    f".opencode/opencode.jsonc: missing publishing safety deny pattern "
                    f"{rule['resource']!r} from capability policy"
                )

    # Check human-confirmed standalone issue-creation policy (Alternative B, v0.4.1).
    issue_policy = policy.get("issue_creation_policy")
    if not isinstance(issue_policy, dict) or (
        issue_policy.get("mode") != "human_confirmed_standalone_ask"
    ):
        errors.append(
            "harness/policy/policy-source.json: issue_creation_policy.mode must be "
            "'human_confirmed_standalone_ask'"
        )
    else:
        if issue_policy.get("principal_agent") != "build":
            errors.append(
                "harness/policy/policy-source.json: issue_creation_policy.principal_agent "
                "must be 'build'"
            )
        standalone_rule = issue_policy.get("standalone_create_rule")
        chained_rule = issue_policy.get("chained_create_deny_rule")
        expected_standalone = {
            "action": "shell",
            "resource": "gh issue create *",
            "effect": "ask",
        }
        expected_chained = {
            "action": "shell",
            "resource": "?*gh issue create *",
            "effect": "deny",
        }
        if standalone_rule != expected_standalone:
            errors.append(
                "harness/policy/policy-source.json: issue_creation_policy.standalone_create_rule "
                "must require human confirmation ('ask') for standalone 'gh issue create *' (never 'allow')"
            )
        if chained_rule != expected_chained:
            errors.append(
                "harness/policy/policy-source.json: issue_creation_policy.chained_create_deny_rule "
                "must deny chained '?*gh issue create *'"
            )

        policy_mut_denies = issue_policy.get("denied_issue_mutation_patterns") or []
        for req_mut in REQUIRED_ISSUE_MUTATION_DENIES:
            if req_mut not in policy_mut_denies:
                errors.append(
                    f"harness/policy/policy-source.json: issue_creation_policy missing required "
                    f"mutation deny pattern {req_mut!r}"
                )

        policy_meta_denies = issue_policy.get("shell_metacharacter_deny_patterns") or []
        for req_meta in REQUIRED_ISSUE_METACHAR_DENIES:
            if req_meta not in policy_meta_denies:
                errors.append(
                    f"harness/policy/policy-source.json: issue_creation_policy missing required "
                    f"shell-metacharacter deny pattern {req_meta!r}"
                )

        create_matches = [
            (idx, r)
            for idx, r in enumerate(proj_rules)
            if isinstance(r, dict)
            and r.get("action") == "shell"
            and r.get("resource") == "gh issue create *"
        ]
        if len(create_matches) != 1 or create_matches[0][1] != expected_standalone:
            errors.append(
                ".opencode/opencode.jsonc: standalone 'gh issue create *' rule diverges from "
                "policy-source.json issue_creation_policy (expected single 'ask' rule)"
            )
        chained_matches = [
            (idx, r)
            for idx, r in enumerate(proj_rules)
            if isinstance(r, dict)
            and r.get("action") == "shell"
            and r.get("resource") == "?*gh issue create *"
        ]
        if len(chained_matches) != 1 or chained_matches[0][1] != expected_chained:
            errors.append(
                ".opencode/opencode.jsonc: chained '?*gh issue create *' rule diverges from "
                "policy-source.json issue_creation_policy (expected single 'deny' rule)"
            )

        create_idx = create_matches[0][0] if len(create_matches) == 1 else -1
        chained_idx = chained_matches[0][0] if len(chained_matches) == 1 else -1
        if create_idx >= 0 and chained_idx >= 0 and chained_idx <= create_idx:
            errors.append(
                ".opencode/opencode.jsonc: chained '?*gh issue create *' deny rule must appear "
                "after 'gh issue create *' (last-match-wins ordering)"
            )

        for pat in policy_mut_denies:
            if pat not in actual_shell_denies:
                errors.append(
                    f".opencode/opencode.jsonc: missing issue mutation deny pattern {pat!r} "
                    "from policy-source.json issue_creation_policy"
                )

        for pat in policy_meta_denies:
            meta_indices = [
                idx
                for idx, r in enumerate(proj_rules)
                if isinstance(r, dict)
                and r.get("action") == "shell"
                and r.get("resource") == pat
                and r.get("effect") == "deny"
            ]
            if not meta_indices:
                errors.append(
                    f".opencode/opencode.jsonc: missing issue shell-metacharacter deny pattern "
                    f"{pat!r} from policy-source.json issue_creation_policy"
                )
            elif create_idx >= 0 and max(meta_indices) <= create_idx:
                errors.append(
                    f".opencode/opencode.jsonc: issue shell-metacharacter deny pattern {pat!r} "
                    "must appear after 'gh issue create *' (last-match-wins ordering)"
                )

        # Effective last-match-wins verification (defeats trailing overrides across Build, Plan, Explore, General).
        effective_issue_probes = [
            ('gh issue create --repo holoviz/lumen --title "t" --body "b"', "ask"),
            ('echo hi;gh issue create --repo holoviz/lumen --title "t" --body "b"', "deny"),
            ('echo hi&&gh issue create --repo holoviz/lumen --title "t" --body "b"', "deny"),
            ('(gh issue create --repo holoviz/lumen --title "t" --body "b")', "deny"),
            ('gh issue new --repo holoviz/lumen --title "t" --body "b"', "deny"),
            ('gh issue -R holoviz/lumen delete 1 --yes', "deny"),
            ('gh issue --repo holoviz/lumen comment 1 --body "hi"', "deny"),
            ('gh issue delete 1 --repo holoviz/lumen --yes', "deny"),
            ('gh issue unlock 1 --repo holoviz/lumen', "deny"),
            ('gh issue pin 1 --repo holoviz/lumen', "deny"),
            ('gh issue unpin 1 --repo holoviz/lumen', "deny"),
            ('gh issue develop 1 --repo holoviz/lumen', "deny"),
            ('gh issue create --repo holoviz/lumen --title "t" --body "b"; echo x', "deny"),
            ('gh issue create --repo holoviz/lumen --title "t" --body "`id`"', "deny"),
            ('gh issue create --repo holoviz/lumen --title "t" --body "a>b"', "deny"),
            ('gh issue create --repo holoviz/lumen --title "t" --body "a<b"', "deny"),
            ('gh issue create --repo holoviz/lumen --title "t" --body "a\rb"', "deny"),
            ('gh issue create --repo holoviz/lumen --title "t" --body-file=.env', "deny"),
            ('gh issue create --repo holoviz/lumen --title "t" -F.env', "deny"),
        ]
        for cmd, expected_eff in effective_issue_probes:
            actual_eff = permission_policy.effective_runtime_effect(proj_rules, "shell", cmd)
            if actual_eff != expected_eff:
                errors.append(
                    f".opencode/opencode.jsonc: effective shell effect for {cmd!r} is "
                    f"{actual_eff!r}, expected {expected_eff!r} (check trailing override rules)"
                )

        agents_cfg = config.get("agents") or {}
        for non_build in ("plan", "explore", "general"):
            nb_perms = (agents_cfg.get(non_build) or {}).get("permissions") or []
            merged_nb = list(proj_rules) + [r for r in nb_perms if isinstance(r, dict)]
            for probe in (
                'gh issue create --repo holoviz/lumen --title "t" --body "b"',
                'echo hi;gh issue create --repo holoviz/lumen --title "t" --body "b"',
                '(gh issue create --repo holoviz/lumen --title "t" --body "b")',
            ):
                if permission_policy.effective_runtime_effect(merged_nb, "shell", probe) != "deny":
                    errors.append(
                        f".opencode/opencode.jsonc: agents.{non_build}.permissions must deny {probe!r}"
                    )
                    break
        plan_perms = (agents_cfg.get("plan") or {}).get("permissions") or []
        plan_shell_denies = {
            r.get("resource")
            for r in plan_perms
            if isinstance(r, dict) and r.get("action") == "shell" and r.get("effect") == "deny"
        }
        for req_plan_deny in ("gh issue *", "*gh issue *"):
            if req_plan_deny not in plan_shell_denies:
                errors.append(
                    f".opencode/opencode.jsonc: agents.plan.permissions missing {req_plan_deny!r} deny"
                )

    # Check human-confirmed standalone PR/issue commenting policy (v0.5.1).
    comment_policy = policy.get("comment_policy")
    if not isinstance(comment_policy, dict) or (
        comment_policy.get("mode") != "human_confirmed_standalone_ask"
    ):
        errors.append(
            "harness/policy/policy-source.json: comment_policy.mode must be "
            "'human_confirmed_standalone_ask'"
        )
    else:
        if comment_policy.get("principal_agent") != "build":
            errors.append(
                "harness/policy/policy-source.json: comment_policy.principal_agent "
                "must be 'build'"
            )
        comment_pairs = (
            (
                "standalone_pr_comment_rule",
                "chained_pr_comment_deny_rule",
                "gh pr comment *",
                "?*gh pr comment *",
                "pr_shell_metacharacter_deny_patterns",
                REQUIRED_PR_METACHAR_DENIES,
            ),
            (
                "standalone_issue_comment_rule",
                "chained_issue_comment_deny_rule",
                "gh issue comment *",
                "?*gh issue comment *",
                "issue_shell_metacharacter_deny_patterns",
                REQUIRED_ISSUE_METACHAR_DENIES,
            ),
        )
        ask_indices: dict[str, int] = {}
        for stand_key, chain_key, stand_res, chain_res, meta_key, req_metas in comment_pairs:
            exp_stand = {"action": "shell", "resource": stand_res, "effect": "ask"}
            exp_chain = {"action": "shell", "resource": chain_res, "effect": "deny"}
            if comment_policy.get(stand_key) != exp_stand:
                errors.append(
                    f"harness/policy/policy-source.json: comment_policy.{stand_key} "
                    f"must require human confirmation ('ask') for standalone {stand_res!r} (never 'allow')"
                )
            if comment_policy.get(chain_key) != exp_chain:
                errors.append(
                    f"harness/policy/policy-source.json: comment_policy.{chain_key} "
                    f"must deny chained {chain_res!r}"
                )
            pol_metas = comment_policy.get(meta_key) or []
            for req_meta in req_metas:
                if req_meta not in pol_metas:
                    errors.append(
                        f"harness/policy/policy-source.json: comment_policy.{meta_key} "
                        f"missing required deny pattern {req_meta!r}"
                    )
            stand_matches = [
                (idx, r)
                for idx, r in enumerate(proj_rules)
                if isinstance(r, dict)
                and r.get("action") == "shell"
                and r.get("resource") == stand_res
            ]
            if len(stand_matches) != 1 or stand_matches[0][1] != exp_stand:
                errors.append(
                    f".opencode/opencode.jsonc: standalone {stand_res!r} rule diverges from "
                    "policy-source.json comment_policy (expected single 'ask' rule)"
                )
            chain_matches = [
                (idx, r)
                for idx, r in enumerate(proj_rules)
                if isinstance(r, dict)
                and r.get("action") == "shell"
                and r.get("resource") == chain_res
            ]
            if len(chain_matches) != 1 or chain_matches[0][1] != exp_chain:
                errors.append(
                    f".opencode/opencode.jsonc: chained {chain_res!r} rule diverges from "
                    "policy-source.json comment_policy (expected single 'deny' rule)"
                )
            stand_idx = stand_matches[0][0] if len(stand_matches) == 1 else -1
            chain_idx = chain_matches[0][0] if len(chain_matches) == 1 else -1
            ask_indices[stand_res] = stand_idx
            if stand_idx >= 0 and chain_idx >= 0 and chain_idx <= stand_idx:
                errors.append(
                    f".opencode/opencode.jsonc: chained {chain_res!r} deny rule must appear "
                    f"after {stand_res!r} (last-match-wins ordering)"
                )
            for pat in pol_metas:
                meta_indices = [
                    idx
                    for idx, r in enumerate(proj_rules)
                    if isinstance(r, dict)
                    and r.get("action") == "shell"
                    and r.get("resource") == pat
                    and r.get("effect") == "deny"
                ]
                if not meta_indices:
                    errors.append(
                        f".opencode/opencode.jsonc: missing comment shell-metacharacter deny pattern "
                        f"{pat!r} from policy-source.json comment_policy"
                    )
                elif stand_idx >= 0 and max(meta_indices) <= stand_idx:
                    errors.append(
                        f".opencode/opencode.jsonc: comment shell-metacharacter deny pattern {pat!r} "
                        f"must appear after {stand_res!r} (last-match-wins ordering)"
                    )

        pol_flag_denies = comment_policy.get("denied_comment_mutation_flags") or []
        for req_flag in REQUIRED_COMMENT_MUTATION_FLAG_DENIES:
            if req_flag not in pol_flag_denies:
                errors.append(
                    f"harness/policy/policy-source.json: comment_policy missing required "
                    f"mutation-flag deny pattern {req_flag!r}"
                )
        for pat in pol_flag_denies:
            flag_indices = [
                idx
                for idx, r in enumerate(proj_rules)
                if isinstance(r, dict)
                and r.get("action") == "shell"
                and r.get("resource") == pat
                and r.get("effect") == "deny"
            ]
            if not flag_indices:
                errors.append(
                    f".opencode/opencode.jsonc: missing comment mutation-flag deny pattern "
                    f"{pat!r} from policy-source.json comment_policy"
                )
            elif pat.startswith("gh pr comment ") and ask_indices.get("gh pr comment *", -1) >= 0:
                if max(flag_indices) <= ask_indices["gh pr comment *"]:
                    errors.append(
                        f".opencode/opencode.jsonc: {pat!r} must appear after 'gh pr comment *'"
                    )
            elif pat.startswith("gh issue comment ") and ask_indices.get("gh issue comment *", -1) >= 0:
                if max(flag_indices) <= ask_indices["gh issue comment *"]:
                    errors.append(
                        f".opencode/opencode.jsonc: {pat!r} must appear after 'gh issue comment *'"
                    )

        effective_comment_probes = [
            ('gh pr comment 82 --repo ML4SCI/DeepLense-AI-Scientist --body "Updated"', "ask"),
            ('gh pr comment 82 --repo ML4SCI/DeepLense-AI-Scientist --body-file /tmp/opencode/c.md', "ask"),
            ('gh issue comment 80 --repo ML4SCI/DeepLense-AI-Scientist --body "Heads-up"', "ask"),
            ('gh issue comment 80 --repo ML4SCI/DeepLense-AI-Scientist --body-file /tmp/opencode/c.md', "ask"),
            ('echo hi;gh pr comment 82 --repo ML4SCI/DeepLense-AI-Scientist --body "x"', "deny"),
            ('echo hi && gh pr comment 82 --repo ML4SCI/DeepLense-AI-Scientist --body "x"', "deny"),
            ('(gh pr comment 82 --repo ML4SCI/DeepLense-AI-Scientist --body "x")', "deny"),
            ('gh pr comment 82 --repo ML4SCI/DeepLense-AI-Scientist --edit-last --body "x"', "deny"),
            ('gh pr comment 82 --repo ML4SCI/DeepLense-AI-Scientist --delete-last --yes', "deny"),
            ('gh pr -R ML4SCI/DeepLense-AI-Scientist comment 82 --body "x"', "deny"),
            ('gh pr comment 82 --repo ML4SCI/DeepLense-AI-Scientist --body "x"; echo y', "deny"),
            ('gh pr comment 82 --repo ML4SCI/DeepLense-AI-Scientist --body "$(id)"', "deny"),
            ('gh pr comment 82 --repo ML4SCI/DeepLense-AI-Scientist --body-file=.env', "deny"),
            ('gh pr comment 82 --repo ML4SCI/DeepLense-AI-Scientist -F.env', "deny"),
            ('echo hi;gh issue comment 80 --repo ML4SCI/DeepLense-AI-Scientist --body "x"', "deny"),
            ('(gh issue comment 80 --repo ML4SCI/DeepLense-AI-Scientist --body "x")', "deny"),
            ('gh issue comment 80 --repo ML4SCI/DeepLense-AI-Scientist --edit-last --body "x"', "deny"),
            ('gh issue comment 80 --repo ML4SCI/DeepLense-AI-Scientist --delete-last --yes', "deny"),
            ('gh issue comment 80 --repo ML4SCI/DeepLense-AI-Scientist --body "x"; echo y', "deny"),
            ('gh issue comment 80 --repo ML4SCI/DeepLense-AI-Scientist --body-file=.env', "deny"),
        ]
        for cmd, expected_eff in effective_comment_probes:
            actual_eff = permission_policy.effective_runtime_effect(proj_rules, "shell", cmd)
            if actual_eff != expected_eff:
                errors.append(
                    f".opencode/opencode.jsonc: effective shell effect for {cmd!r} is "
                    f"{actual_eff!r}, expected {expected_eff!r} (check comment_policy ordering)"
                )

        agents_cfg = config.get("agents") or {}
        for non_build in ("plan", "explore", "general"):
            nb_perms = (agents_cfg.get(non_build) or {}).get("permissions") or []
            merged_nb = list(proj_rules) + [r for r in nb_perms if isinstance(r, dict)]
            for probe in (
                'gh pr comment 82 --repo ML4SCI/DeepLense-AI-Scientist --body "x"',
                'echo hi;gh pr comment 82 --repo ML4SCI/DeepLense-AI-Scientist --body "x"',
                '(gh pr comment 82 --repo ML4SCI/DeepLense-AI-Scientist --body "x")',
                'gh issue comment 80 --repo ML4SCI/DeepLense-AI-Scientist --body "x"',
                'echo hi;gh issue comment 80 --repo ML4SCI/DeepLense-AI-Scientist --body "x"',
            ):
                if permission_policy.effective_runtime_effect(merged_nb, "shell", probe) != "deny":
                    errors.append(
                        f".opencode/opencode.jsonc: agents.{non_build}.permissions must deny {probe!r}"
                    )
                    break
        plan_perms = (agents_cfg.get("plan") or {}).get("permissions") or []
        plan_shell_denies = {
            r.get("resource")
            for r in plan_perms
            if isinstance(r, dict) and r.get("action") == "shell" and r.get("effect") == "deny"
        }
        for req_plan_deny in ("gh pr *", "*gh pr *"):
            if req_plan_deny not in plan_shell_denies:
                errors.append(
                    f".opencode/opencode.jsonc: agents.plan.permissions missing {req_plan_deny!r} deny"
                )

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=None, help="Workspace root.")
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Apply single-source specialist permission blocks to .opencode/agents/*.md.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify all 6 permission surfaces match harness/policy/policy-source.json (default).",
    )
    args = parser.parse_args()

    root = (
        Path(args.root).resolve()
        if args.root
        else Path(__file__).resolve().parent.parent
    )
    try:
        policy = load_policy_source(root)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.apply:
        for filename in SPECIALIST_AGENTS:
            agent_id = filename[:-3]
            spec_rules = build_specialist_permissions(policy, agent_id=agent_id)
            rewrite_agent_permissions(root / ".opencode" / "agents" / filename, spec_rules)
        print(f"OK: synced {len(SPECIALIST_AGENTS)} custom subagent files from policy-source.json")

    errors = verify_all(root, policy)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(f"FAILED: {len(errors)} single-source policy check(s)", file=sys.stderr)
        return 1

    print(
        f"OK: all 6 permission surfaces + OpenCode V2 policies match "
        f"harness/policy/policy-source.json (policy v{policy.get('policy_version')})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
