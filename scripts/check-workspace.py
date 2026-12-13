#!/usr/bin/env python3
"""Static checks for the workspace layout, agents, skills, commands, and links."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

import baseline_common  # noqa: E402
import permission_policy  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent

REQUIRED = [
    "README.md",
    "AGENTS.md",
    "ARCHITECTURE.md",
    "RESEARCH_BASIS.md",
    "WORKFLOW.md",
    "AGENT_ROUTING.md",
    "EVOLUTION_PROTOCOL.md",
    ".opencode/opencode.jsonc",
    ".opencode/plugins/harness-kernel/index.ts",
    ".opencode/agents/investigator.md",
    ".opencode/agents/repo-analyst.md",
    ".opencode/agents/adversarial-reviewer.md",
    ".opencode/agents/test-auditor.md",
    ".opencode/agents/harness-evolver.md",
    ".opencode/skills/issue-qualification/SKILL.md",
    ".opencode/skills/repository-recon/SKILL.md",
    ".opencode/skills/implementation-verification/SKILL.md",
    ".opencode/skills/browser-review-handoff/SKILL.md",
    ".opencode/skills/harness-retrospective/SKILL.md",
    ".opencode/skills/discern/SKILL.md",
    ".opencode/skills/craft/SKILL.md",
    ".opencode/skills/candor/SKILL.md",
    ".opencode/skills/dialogue/SKILL.md",
    ".opencode/skills/trust/SKILL.md",
    ".opencode/skills/steward/SKILL.md",
    ".opencode/skills/continuum/SKILL.md",
    ".opencode/skills/inquiry/SKILL.md",
    ".opencode/commands/explore.md",
    ".opencode/commands/oss-start.md",
    ".opencode/commands/oss-review.md",
    ".opencode/commands/oss-status.md",
    ".opencode/commands/harness-retrospective.md",
    "lab/README.md",
    "repositories/README.md",
    "worktrees/README.md",
    "contributions/README.md",
    "templates/task-manifest.json",
    "templates/issue-brief.md",
    "templates/repository-context.md",
    "templates/implementation-spec.md",
    "templates/test-evidence.md",
    "templates/review-report.md",
    "templates/browser-handoff.md",
    "templates/harness-proposal.md",
    "templates/retrospective.md",
    "templates/pr-description.md",
    "harness/README.md",
    "benchmarks/README.md",
    "benchmarks/two_membrane_v1/SUITE.json",
    "benchmarks/two_membrane_v1/README.md",
    "benchmarks/harbor_adapter/README.md",
    "benchmarks/harbor_adapter/opencode_harness_agent.py",
    "harness/integrity/scripts.json",
    "harness/policy/policy-source.json",
    "harness/history/events.jsonl",
    "harness/history/event.schema.json",
    "harness/history/index.json",
    "harness/history/README.md",
    "tests/README.md",
    "evaluations/README.md",
    "evaluations/protocols/model-comparison.md",
    "evaluations/protocols/harness-evolution.md",
    "evaluations/cases/README.md",
    "evaluations/runs/README.md",
]

PINNED_KEY_FILES = (
    "harness/integrity/witness.pub",
    "harness/integrity/human-approval.pub",
    "harness/integrity/m3-witness.pub",
)

LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
MODEL_LINE_RE = re.compile(r"^\s*model\s*:", re.MULTILINE)


def frontmatter(text: str) -> str:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return ""
    for index in range(1, len(lines)):
        if lines[index].strip() == "---":
            return "\n".join(lines[1:index])
    return ""


def unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def permission_entries(fm: str) -> list[dict]:
    entries: list[dict] = []
    current: dict | None = None
    for line in fm.splitlines():
        stripped = line.strip()
        if stripped.startswith("- action:"):
            if current:
                entries.append(current)
            current = {"action": unquote(stripped.split(":", 1)[1])}
        elif current is not None and stripped.startswith("resource:"):
            raw_val = stripped.split(":", 1)[1].strip()
            if raw_val.startswith('"') and raw_val.endswith('"'):
                try:
                    current["resource"] = json.loads(raw_val)
                except json.JSONDecodeError:
                    current["resource"] = unquote(raw_val)
            else:
                current["resource"] = unquote(raw_val)
        elif current is not None and stripped.startswith("effect:"):
            current["effect"] = unquote(stripped.split(":", 1)[1])
    if current:
        entries.append(current)
    return entries


def check_agents(errors: list[str]) -> None:
    for path in sorted((ROOT / ".opencode" / "agents").glob("*.md")):
        rel = path.relative_to(ROOT)
        text = path.read_text(encoding="utf-8")
        fm = frontmatter(text)
        if not fm:
            errors.append(f"{rel}: missing frontmatter")
            continue
        if not re.search(r"^mode:\s*subagent\s*$", fm, re.MULTILINE):
            errors.append(f"{rel}: mode must be subagent")
        if MODEL_LINE_RE.search(fm):
            errors.append(f"{rel}: model must not be pinned")
        entries = permission_entries(fm)
        if not any(e.get("action") == "*" and e.get("effect") == "deny" for e in entries):
            errors.append(f"{rel}: missing deny-all baseline permission")
        for entry in entries:
            if entry.get("action") == "*" and entry.get("effect") == "allow":
                errors.append(f"{rel}: wildcard allow defeats least-authority subagent policy")
        for error in permission_policy.check_specialist_permissions(entries, agent_id=path.stem):
            errors.append(f"{rel}: {error}")
        if "harness-evolver" in path.name and "zero-edit" not in text.lower() and "read-only" not in text.lower():
            errors.append(f"{rel}: should state its zero-edit/read-only role")


def check_config(errors: list[str]) -> None:
    try:
        config = permission_policy.load_jsonc(ROOT / ".opencode" / "opencode.jsonc")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        errors.append(f".opencode/opencode.jsonc: {exc}")
        return
    if config.get("default_agent") != "build":
        errors.append(".opencode/opencode.jsonc: default_agent must be build")
    for error in permission_policy.check_project_permissions(
        config.get("permissions")
    ):
        errors.append(f".opencode/opencode.jsonc: {error}")
    for error in permission_policy.check_project_policies(
        config.get("policies")
    ):
        errors.append(f".opencode/opencode.jsonc: {error}")
    for error in permission_policy.check_project_agents_config(
        config.get("agents"), config.get("permissions")
    ):
        errors.append(f".opencode/opencode.jsonc: {error}")


def check_skills(errors: list[str]) -> None:
    skill_root = ROOT / ".opencode" / "skills"
    expected = set(permission_policy.ALLOWED_SKILLS)
    actual = {entry.name for entry in skill_root.iterdir() if entry.is_dir()}
    for missing in sorted(expected - actual):
        errors.append(f".opencode/skills: missing skill {missing}")
    for extra in sorted(actual - expected):
        errors.append(f".opencode/skills: unallowlisted skill directory {extra}")
    policy_path = ROOT / "harness" / "policy" / "policy-source.json"
    if policy_path.is_file() and not policy_path.is_symlink():
        try:
            policy_data = json.loads(policy_path.read_text(encoding="utf-8"))
            policy_skills = set(policy_data.get("allowed_skills", []))
            if policy_skills != expected:
                errors.append(
                    ".opencode/skills: policy-source.json allowed_skills diverges from permission_policy.ALLOWED_SKILLS"
                )
        except (OSError, json.JSONDecodeError, TypeError) as exc:
            errors.append(f"harness/policy/policy-source.json: invalid allowed_skills: {exc}")
    for skill in sorted(skill_root.iterdir()):
        if not skill.is_dir():
            continue
        skill_file = skill / "SKILL.md"
        if not skill_file.is_file():
            errors.append(f".opencode/skills/{skill.name}: missing SKILL.md")
            continue
        text = skill_file.read_text(encoding="utf-8")
        fm = frontmatter(text)
        if not re.search(r"^name:\s*\S", fm, re.MULTILINE):
            errors.append(f".opencode/skills/{skill.name}: missing name")
        if not re.search(r"^description:\s*\S", fm, re.MULTILINE):
            errors.append(f".opencode/skills/{skill.name}: missing description")
        if MODEL_LINE_RE.search(fm):
            errors.append(f".opencode/skills/{skill.name}: model must not be pinned")
        body = text.split("---", 2)[2].strip() if text.startswith("---") and len(text.split("---", 2)) >= 3 else ""
        if not body:
            errors.append(f".opencode/skills/{skill.name}: empty skill body")


def check_commands(errors: list[str]) -> None:
    command_root = ROOT / ".opencode" / "commands"
    expected = {"explore", "oss-start", "oss-review", "oss-status", "harness-retrospective"}
    actual = {path.stem for path in command_root.glob("*.md")}
    for missing in expected - actual:
        errors.append(f".opencode/commands: missing command {missing}")
    for path in sorted(command_root.glob("*.md")):
        rel = path.relative_to(ROOT)
        fm = frontmatter(path.read_text(encoding="utf-8"))
        if not re.search(r"^description:\s*\S", fm, re.MULTILINE):
            errors.append(f"{rel}: missing description")
        if not re.search(r"^agent:\s*\S", fm, re.MULTILINE):
            errors.append(f"{rel}: missing agent")
        if MODEL_LINE_RE.search(fm):
            errors.append(f"{rel}: model must not be pinned")


def check_links(errors: list[str]) -> None:
    skip_roots = {
        ROOT / ".harness-restore-backup",
        ROOT / "harness" / "baseline",
        ROOT / "harness" / "accepted",
        ROOT / "harness" / "proposals",
        ROOT / "harness" / "experiments",
        ROOT / "contributions" / "archive",
        ROOT / "evaluations" / "runs",
        ROOT / "repositories",
        ROOT / "worktrees",
        ROOT / "lab" / "scratch",
        ROOT / "lab" / "investigations",
        ROOT / ".git",
    }
    checked = 0
    for path in ROOT.rglob("*.md"):
        if any(skip == path or skip in path.parents for skip in skip_roots):
            continue
        in_fence = False
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped.startswith("```") or stripped.startswith("~~~"):
                in_fence = not in_fence
                continue
            if in_fence:
                continue
            for _, target in LINK_RE.findall(line):
                target = target.strip()
                if not target or target.startswith(("http://", "https://", "mailto:", "#", "skill://")):
                    continue
                target = target.strip("<>")
                target = target.split()[0] if " " in target and not target.startswith("<") else target
                target = target.split("#", 1)[0]
                if not target:
                    continue
                resolved = (path.parent / target).resolve()
                checked += 1
                if not resolved.exists():
                    errors.append(
                        f"{path.relative_to(ROOT)}: broken link {target!r}"
                    )
    print(f"links checked: {checked}")


def check_baselines(errors: list[str]) -> None:
    base_dir = ROOT / "harness" / "baseline"
    if not base_dir.is_dir():
        errors.append("missing directory: harness/baseline")
        return
    snaps = sorted(
        (p for p in base_dir.iterdir() if p.is_dir() and baseline_common.VERSION_DIR_RE.match(p.name)),
        key=lambda p: baseline_common.version_tuple(p.name[len("HARNESS_v") :]),
    )
    if not snaps:
        errors.append("harness/baseline: at least one HARNESS_v* baseline snapshot is required")
        return
    for snap in snaps:
        rel = snap.relative_to(ROOT).as_posix()
        for req in ("MANIFEST.json", "SHA256SUMS"):
            if not (snap / req).is_file():
                errors.append(f"missing required baseline file: {rel}/{req}")


def check_pinned_keys(errors: list[str], *, require_keys: bool) -> None:
    present = [rel for rel in PINNED_KEY_FILES if (ROOT / rel).is_file()]
    missing = [rel for rel in PINNED_KEY_FILES if not (ROOT / rel).is_file()]
    if not missing:
        return
    if not present and not require_keys:
        print(
            "NOTE: local Ed25519 verifier keys not yet initialized "
            "(run `python3 -B scripts/bootstrap-workspace.py` before live sessions)"
        )
        return
    for rel in missing:
        errors.append(f"missing pinned verifier public key: {rel}")


def check_git_layout(errors: list[str], *, standalone_no_git: bool) -> None:
    if not (ROOT / ".git").exists():
        return
    if standalone_no_git:
        errors.append("workspace root must not be a Git repository (--standalone-no-git)")
        return
    try:
        proc = subprocess.run(
            ["git", "-C", str(ROOT), "ls-files", "repositories", "worktrees"],
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
    except OSError as exc:
        errors.append(f"git clone root check failed: {exc}")
        return
    if proc.returncode != 0:
        errors.append(f"git ls-files check failed on workspace root: {proc.stderr.strip()}")
        return
    leaked = [
        line.strip()
        for line in proc.stdout.splitlines()
        if line.strip() and line.strip() not in {"repositories/README.md", "worktrees/README.md"}
    ]
    if leaked:
        errors.append(
            "root .git repository must not track upstream clones or worktrees: "
            + ", ".join(leaked[:5])
        )


def main() -> int:
    global ROOT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=None, help="Workspace root.")
    parser.add_argument(
        "--standalone-no-git",
        action="store_true",
        help="Fail if .git exists at workspace root (strict standalone deployment mode).",
    )
    parser.add_argument(
        "--require-keys",
        action="store_true",
        help="Require all three local Ed25519 verifier .pub keys to be initialized.",
    )
    args = parser.parse_args()
    if args.root:
        ROOT = Path(args.root).resolve()

    errors: list[str] = []

    for rel in REQUIRED:
        if not (ROOT / rel).exists():
            errors.append(f"missing required file: {rel}")

    check_baselines(errors)
    check_pinned_keys(errors, require_keys=args.require_keys)
    check_git_layout(errors, standalone_no_git=args.standalone_no_git)

    if (ROOT / "CLAUDE.md").exists():
        errors.append("do not create CLAUDE.md as an OpenCode instruction substitute")

    check_agents(errors)
    check_skills(errors)
    check_commands(errors)
    check_config(errors)
    check_links(errors)

    try:
        json.loads((ROOT / "templates" / "task-manifest.json").read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        errors.append(f"templates/task-manifest.json: invalid JSON: {exc}")

    try:
        json.loads((ROOT / "harness" / "history" / "event.schema.json").read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        errors.append(f"harness/history/event.schema.json: invalid JSON: {exc}")

    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        print(f"FAILED: {len(errors)} static check(s)", file=sys.stderr)
        return 1

    print("OK: static workspace checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
