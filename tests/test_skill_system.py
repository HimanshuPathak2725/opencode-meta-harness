"""Regression tests for the 11-skill OSS contribution skill system.

Verifies skill discovery layout, frontmatter constraints (no model pinning,
non-empty actionable body), single-source policy/config/specialist parity,
default-deny rejection of unallowlisted skills, and link resolution without
mutating the active workspace.
"""

from __future__ import annotations

import json
import re
import shutil
import unittest
from pathlib import Path

from tests import (
    WORKSPACE_ROOT,
    parse_agent_permissions,
    permission_policy,
    run_script,
    temporary_directory,
)

EXPECTED_HARNESS_SKILLS = (
    "issue-qualification",
    "repository-recon",
    "implementation-verification",
    "browser-review-handoff",
    "harness-retrospective",
)

EXPECTED_DISCIPLINE_SKILLS = (
    "discern",
    "craft",
    "candor",
    "dialogue",
    "trust",
    "steward",
    "continuum",
    "inquiry",
)

EXPECTED_ALL_SKILLS = EXPECTED_HARNESS_SKILLS + EXPECTED_DISCIPLINE_SKILLS

SPECIALIST_AGENTS = (
    "investigator.md",
    "repo-analyst.md",
    "adversarial-reviewer.md",
    "test-auditor.md",
    "harness-evolver.md",
)


def _split_frontmatter(text: str) -> tuple[str, str]:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return "", text
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            return "\n".join(lines[1:idx]), "\n".join(lines[idx + 1 :]).strip()
    return "", text


class TestSkillSystemIntegrity(unittest.TestCase):
    def test_all_eleven_skills_present_with_valid_frontmatter_and_no_model_pin(self) -> None:
        skills_dir = WORKSPACE_ROOT / ".opencode" / "skills"
        actual = sorted(entry.name for entry in skills_dir.iterdir() if entry.is_dir())
        self.assertEqual(actual, sorted(EXPECTED_ALL_SKILLS))

        for skill_id in EXPECTED_ALL_SKILLS:
            skill_path = skills_dir / skill_id / "SKILL.md"
            with self.subTest(skill=skill_id):
                self.assertTrue(skill_path.is_file(), f"missing {skill_path}")
                text = skill_path.read_text(encoding="utf-8")
                fm, body = _split_frontmatter(text)
                self.assertTrue(fm, f"{skill_id}: missing YAML frontmatter")
                self.assertRegex(fm, r"(?m)^name:\s*\S+")
                self.assertRegex(fm, r"(?m)^description:\s*\S+")
                self.assertNotRegex(fm, r"(?m)^\s*model\s*:")
                self.assertGreater(len(body), 500, f"{skill_id}: body unexpectedly short")

    def test_single_source_policy_opencode_config_and_specialists_allow_all_eleven_skills(
        self,
    ) -> None:
        policy = json.loads(
            (WORKSPACE_ROOT / "harness" / "policy" / "policy-source.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(tuple(policy["allowed_skills"]), EXPECTED_ALL_SKILLS)
        self.assertEqual(permission_policy.ALLOWED_SKILLS, EXPECTED_ALL_SKILLS)

        cfg = permission_policy.load_jsonc(WORKSPACE_ROOT / ".opencode" / "opencode.jsonc")
        rules = cfg["permissions"]
        policies = cfg["policies"]

        for skill_id in EXPECTED_ALL_SKILLS:
            with self.subTest(skill=skill_id):
                self.assertEqual(
                    permission_policy.effective_runtime_effect(rules, "skill", skill_id),
                    "allow",
                )
                self.assertEqual(
                    permission_policy.effective_runtime_effect(policies, "skill.use", skill_id),
                    "allow",
                )

        for denied in ("unreviewed-skill", "rogue", "prompt-override"):
            with self.subTest(denied=denied):
                self.assertEqual(
                    permission_policy.effective_runtime_effect(rules, "skill", denied),
                    "deny",
                )
                self.assertEqual(
                    permission_policy.effective_runtime_effect(policies, "skill.use", denied),
                    "deny",
                )

        for agent_name in SPECIALIST_AGENTS:
            agent_perms = parse_agent_permissions(
                WORKSPACE_ROOT / ".opencode" / "agents" / agent_name
            )
            with self.subTest(agent=agent_name):
                for skill_id in EXPECTED_ALL_SKILLS:
                    self.assertEqual(
                        permission_policy.effective_runtime_effect(
                            agent_perms, "skill", skill_id
                        ),
                        "allow",
                        f"{agent_name} should allow {skill_id}",
                    )
                self.assertEqual(
                    permission_policy.effective_runtime_effect(
                        agent_perms, "skill", "unreviewed-skill"
                    ),
                    "deny",
                )

    def test_discipline_skills_have_valid_internal_links_and_bounded_stop_rules(self) -> None:
        link_re = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
        for skill_id in EXPECTED_DISCIPLINE_SKILLS:
            skill_path = WORKSPACE_ROOT / ".opencode" / "skills" / skill_id / "SKILL.md"
            text = skill_path.read_text(encoding="utf-8")
            with self.subTest(skill=skill_id):
                self.assertRegex(text.lower(), r"\b(when to use|trigger)\b")
                self.assertRegex(text.lower(), r"\b(stop|escalate)\b")
                for target in link_re.findall(text):
                    if target.startswith(("http://", "https://", "#", "mailto:")):
                        continue
                    rel_target = target.split("#", 1)[0]
                    resolved = (skill_path.parent / rel_target).resolve()
                    self.assertTrue(
                        resolved.exists(),
                        f"{skill_id}: broken relative link {target!r}",
                    )

    def test_agents_md_stays_under_200_line_context_ceiling(self) -> None:
        lines = (WORKSPACE_ROOT / "AGENTS.md").read_text(encoding="utf-8").splitlines()
        self.assertLessEqual(len(lines), 200, f"AGENTS.md has {len(lines)} lines (>200)")

    def test_check_workspace_rejects_unallowlisted_skill_directory(self) -> None:
        with temporary_directory("skill-unallowlisted-") as tmp_str:
            root = Path(tmp_str)
            # Copy the minimal workspace tree checked by check-workspace.py
            shutil.copytree(WORKSPACE_ROOT / ".opencode", root / ".opencode")
            shutil.copytree(WORKSPACE_ROOT / "templates", root / "templates")
            shutil.copytree(WORKSPACE_ROOT / "evaluations", root / "evaluations")
            shutil.copytree(WORKSPACE_ROOT / "harness" / "policy", root / "harness" / "policy")
            shutil.copytree(WORKSPACE_ROOT / "harness" / "integrity", root / "harness" / "integrity")
            (root / "harness" / "history").mkdir(parents=True)
            for fname in ("events.jsonl", "event.schema.json", "index.json", "README.md"):
                shutil.copy2(
                    WORKSPACE_ROOT / "harness" / "history" / fname,
                    root / "harness" / "history" / fname,
                )
            for rel in (
                "README.md",
                "AGENTS.md",
                "ARCHITECTURE.md",
                "RESEARCH_BASIS.md",
                "WORKFLOW.md",
                "AGENT_ROUTING.md",
                "EVOLUTION_PROTOCOL.md",
                "harness/README.md",
                "lab/README.md",
                "repositories/README.md",
                "worktrees/README.md",
                "contributions/README.md",
                "tests/README.md",
                "benchmarks/README.md",
                "benchmarks/two_membrane_v1/SUITE.json",
                "benchmarks/two_membrane_v1/README.md",
                "benchmarks/harbor_adapter/README.md",
                "benchmarks/harbor_adapter/opencode_harness_agent.py",
            ):
                dst = root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(WORKSPACE_ROOT / rel, dst)
            for ver in ("0.1.0", "0.1.1", "0.1.2", "0.1.3", "0.2.0", "0.3.0", "0.4.0", "0.4.1", "0.4.2", "0.5.0", "0.5.1", "0.6.0", "0.7.0", "0.7.1", "0.8.0"):
                snap = root / "harness" / "baseline" / f"HARNESS_v{ver}"
                snap.mkdir(parents=True, exist_ok=True)
                (snap / "MANIFEST.json").write_text("{}\n", encoding="utf-8")
                (snap / "SHA256SUMS").write_text("", encoding="utf-8")

            # Inject an unallowlisted skill directory -> check-workspace.py MUST fail!
            rogue = root / ".opencode" / "skills" / "rogue-skill" / "SKILL.md"
            rogue.parent.mkdir(parents=True)
            rogue.write_text(
                "---\nname: Rogue\ndescription: Unreviewed skill\n---\n\n# Rogue\n",
                encoding="utf-8",
            )
            res = run_script("check-workspace.py", "--root", str(root))
            self.assertEqual(res.returncode, 1)
            self.assertIn("unallowlisted skill directory rogue-skill", res.stderr)


if __name__ == "__main__":
    unittest.main()
