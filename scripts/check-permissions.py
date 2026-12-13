#!/usr/bin/env python3
"""Check effective OpenCode permission ordering and runtime merged agent policy.

Inputs are either the JSON produced by ``opencode debug config`` (use
``--runtime``, optionally paired with ``--agents`` from ``opencode debug agents``)
or a raw project configuration file (use ``--config``). The checker evaluates
rules with last-match-wins semantics across all active configuration documents
and verifies the actual merged runtime permissions for all eight agents:
build, plan, explore, general, repo-analyst, adversarial-reviewer,
test-auditor, and harness-evolver.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

import permission_policy  # noqa: E402


def parse_runtime_documents(
    entries: object, root: Path
) -> tuple[list[dict], dict[str, dict], list[dict]]:
    if not isinstance(entries, list) or not entries:
        raise ValueError("opencode debug config did not return a non-empty list")
    if any(not isinstance(entry, dict) for entry in entries):
        raise ValueError("opencode debug config contains a non-object entry")

    documents = [entry for entry in entries if entry.get("type") == "document"]
    if not documents:
        raise ValueError("opencode debug config contains no active configuration documents")

    project_path = str((root / ".opencode" / "opencode.jsonc").resolve())
    found_project = False
    effective_default_agent: str | None = None
    merged_permissions: list[dict] = []
    merged_policies: list[dict] = []
    merged_agents: dict[str, dict] = {}

    for doc in documents:
        doc_path = doc.get("path")
        if doc_path == project_path or doc_path == f"{root}/.opencode/opencode.jsonc":
            found_project = True
        info = doc.get("info")
        if not isinstance(info, dict):
            raise ValueError(f"config document {doc_path!r} info is not an object")
        if "default_agent" in info:
            effective_default_agent = info.get("default_agent")
        if "permissions" in info:
            perms = info.get("permissions")
            if not isinstance(perms, list):
                raise ValueError(f"config document {doc_path!r} permissions must be a list")
            merged_permissions.extend(perms)
        if "policies" in info:
            pols = info.get("policies")
            if not isinstance(pols, list):
                raise ValueError(f"config document {doc_path!r} policies must be a list")
            merged_policies.extend(pols)
        if "agents" in info:
            agents_cfg = info.get("agents")
            if not isinstance(agents_cfg, dict):
                raise ValueError(f"config document {doc_path!r} agents must be an object")
            for name, agent_info in agents_cfg.items():
                if not isinstance(agent_info, dict):
                    raise ValueError(f"config document {doc_path!r} agents.{name} is not an object")
                existing = dict(merged_agents.get(name, {}))
                if "permissions" in agent_info:
                    agent_perms = agent_info.get("permissions")
                    if not isinstance(agent_perms, list):
                        raise ValueError(
                            f"config document {doc_path!r} agents.{name}.permissions must be a list"
                        )
                    prev_perms = list(existing.get("permissions", []))
                    existing.update(agent_info)
                    existing["permissions"] = prev_perms + list(agent_perms)
                else:
                    existing.update(agent_info)
                merged_agents[name] = existing

    if not found_project:
        raise ValueError(f"project config is not active: {project_path}")
    if effective_default_agent != "build":
        raise ValueError("effective default_agent must be build")
    if not merged_permissions:
        raise ValueError("active configuration permissions must not be empty")
    return merged_permissions, merged_agents, merged_policies


def load_runtime_agents(agents_path: Path | None, root: Path) -> list[dict]:
    if agents_path is not None:
        data = json.loads(agents_path.read_text(encoding="utf-8"))
    else:
        try:
            proc = subprocess.run(
                ["opencode", "debug", "agents"],
                cwd=str(root),
                text=True,
                capture_output=True,
                timeout=30,
                check=False,
            )
        except OSError as exc:
            raise ValueError(f"cannot run 'opencode debug agents': {exc}") from exc
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise ValueError(f"'opencode debug agents' failed: {detail}")
        data = json.loads(proc.stdout)
    if not isinstance(data, list) or not data:
        raise ValueError("opencode debug agents did not return a non-empty list")
    return data


def config_permissions(path: Path) -> tuple[list[dict], dict[str, dict], list[dict]]:
    data = permission_policy.load_jsonc(path)
    if not isinstance(data, dict):
        raise ValueError("configuration must be a JSON object")
    if data.get("default_agent") != "build":
        raise ValueError("default_agent must be build")
    permissions = data.get("permissions")
    if not isinstance(permissions, list):
        raise ValueError("permissions must be a list")
    agents_cfg = data.get("agents")
    if not isinstance(agents_cfg, dict):
        raise ValueError("agents configuration must be an object")
    policies = data.get("policies", [])
    if not isinstance(policies, list):
        raise ValueError("policies must be a list")
    return permissions, agents_cfg, policies


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=None, help="Workspace root.")
    parser.add_argument(
        "--runtime",
        default=None,
        help="JSON file produced by 'opencode debug config'.",
    )
    parser.add_argument(
        "--agents",
        default=None,
        help="Optional JSON file produced by 'opencode debug agents'.",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Raw project configuration file (JSONC).",
    )
    args = parser.parse_args()

    root = Path(args.root).resolve() if args.root else Path(__file__).resolve().parent.parent

    errors: list[str] = []
    try:
        if args.runtime:
            raw_runtime = json.loads(Path(args.runtime).read_text(encoding="utf-8"))
            permissions, agents_cfg, policies = parse_runtime_documents(raw_runtime, root)
            errors.extend(permission_policy.check_project_permissions(permissions))
            errors.extend(permission_policy.check_project_policies(policies))
            errors.extend(
                permission_policy.check_project_agents_config(agents_cfg, permissions)
            )
            agents_payload = load_runtime_agents(
                Path(args.agents) if args.agents else None, root
            )
            errors.extend(permission_policy.check_runtime_agents(agents_payload))
        elif args.config:
            permissions, agents_cfg, policies = config_permissions(Path(args.config))
            errors.extend(permission_policy.check_project_permissions(permissions))
            errors.extend(permission_policy.check_project_policies(policies))
            errors.extend(
                permission_policy.check_project_agents_config(agents_cfg, permissions)
            )
            if args.agents:
                agents_payload = load_runtime_agents(Path(args.agents), root)
                errors.extend(permission_policy.check_runtime_agents(agents_payload))
        else:
            permissions, agents_cfg, policies = config_permissions(
                root / ".opencode" / "opencode.jsonc"
            )
            errors.extend(permission_policy.check_project_permissions(permissions))
            errors.extend(permission_policy.check_project_policies(policies))
            errors.extend(
                permission_policy.check_project_agents_config(agents_cfg, permissions)
            )
            if args.agents:
                agents_payload = load_runtime_agents(Path(args.agents), root)
                errors.extend(permission_policy.check_runtime_agents(agents_payload))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        print(
            f"FAILED: {len(errors)} effective permission check(s)",
            file=sys.stderr,
        )
        return 1

    print(
        f"OK: {len(permissions)} ordered permission rule(s); protected edits ask, "
        "immutable paths and pushes deny, secrets deny, Plan/Explore edit deny, "
        "subagents allowlisted"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
