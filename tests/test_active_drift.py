"""Regression tests for active-payload drift detection.

The tests build a miniature baseline and active workspace in temporary
directories. They verify that governed files are checked while intentional
mutable areas remain outside the drift surface.
"""

from __future__ import annotations

import os
import unittest
from pathlib import Path

from tests import (
    build_snapshot,
    materialize_active,
    run_script,
    temporary_directory,
)

FILES = {
    "AGENTS.md": "workspace instructions\n",
    ".opencode/agents/repo-analyst.md": "agent\n",
    ".opencode/commands/oss-start.md": "command\n",
    ".opencode/skills/repository-recon/SKILL.md": "skill\n",
    "templates/issue-brief.md": "template\n",
    "evaluations/protocols/model-comparison.md": "protocol\n",
    "harness/README.md": "harness guide\n",
}
CATEGORIES = {
    "AGENTS.md": "instruction",
    ".opencode/agents/repo-analyst.md": "agent",
    ".opencode/commands/oss-start.md": "command",
    ".opencode/skills/repository-recon/SKILL.md": "skill",
    "templates/issue-brief.md": "template",
    "evaluations/protocols/model-comparison.md": "evaluation-protocol",
    "harness/README.md": "harness-guide",
}
MUTABLE_FILES = (
    "scripts/local-helper.py",
    "tests/test_local.py",
    "contributions/active/owner__repo/1-fix/ISSUE_BRIEF.md",
    "evaluations/cases/local-case.md",
    "harness/history/events.jsonl",
    "harness/proposals/HP-20261121-001/PROPOSAL.md",
    "harness/releases/v0.1.1/NOTES.md",
    "repositories/owner__repo/README.md",
    "worktrees/owner__repo/1-fix/README.md",
)


class DriftTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = temporary_directory("drift-test-")
        self.root = Path(self._tmp.name)
        self.snapshot = build_snapshot(
            self.root / "HARNESS_v0.1.1", FILES, CATEGORIES
        )
        self.active = self.root / "active"
        materialize_active(self.snapshot, self.active)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def check(self):
        return run_script(
            "check-active-drift.py",
            "--root",
            str(self.active),
            "--baseline",
            str(self.snapshot),
        )

    def write_active(self, rel: str, text: str = "x\n") -> Path:
        path = self.active / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path


class TestDriftDetection(DriftTestCase):
    def test_unmodified_baseline_passes(self) -> None:
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("matches HARNESS_v0.1.1", result.stdout)

    def test_modified_governed_file_is_reported(self) -> None:
        self.write_active("AGENTS.md", "changed\n")
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("modified: AGENTS.md", result.stdout)

    def test_missing_governed_file_is_reported(self) -> None:
        (self.active / "AGENTS.md").unlink()
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("missing: AGENTS.md", result.stdout)

    def test_unexpected_agent_is_reported(self) -> None:
        self.write_active(".opencode/agents/extra.md", "extra\n")
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected agent: .opencode/agents/extra.md", result.stdout)

    def test_unexpected_skill_is_reported(self) -> None:
        self.write_active(".opencode/skills/extra/SKILL.md", "extra\n")
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected skill file", result.stdout)

    def test_unexpected_command_is_reported(self) -> None:
        self.write_active(".opencode/commands/extra.md", "extra\n")
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected command", result.stdout)

    def test_unexpected_template_is_reported(self) -> None:
        self.write_active("templates/extra.md", "extra\n")
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected governed file", result.stdout)

    def test_unexpected_evaluation_protocol_is_reported(self) -> None:
        self.write_active("evaluations/protocols/extra.md", "extra\n")
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected governed file", result.stdout)

    def test_unexpected_symlink_in_managed_directory_is_reported(self) -> None:
        link = self.active / ".opencode/commands/extra-link.md"
        link.symlink_to("oss-start.md")
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected symlink", result.stdout)

    def test_managed_directory_symlink_is_an_error(self) -> None:
        agents = self.active / ".opencode/agents"
        for path in sorted(agents.rglob("*")):
            if path.is_file():
                path.unlink()
        agents.rmdir()
        agents.symlink_to(self.root / "outside-agents", target_is_directory=True)
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("managed directory is a symlink", result.stderr)

    def test_invalid_baseline_is_rejected(self) -> None:
        (self.snapshot / "AGENTS.md").write_text("tampered\n", encoding="utf-8")
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("sha256 differs", result.stderr)

    def test_opencode_ancestor_symlink_is_rejected(self) -> None:
        import shutil
        outside = self.root / "outside-opencode"
        shutil.move(str(self.active / ".opencode"), str(outside))
        (self.active / ".opencode").symlink_to(outside, target_is_directory=True)
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("managed directory is a symlink", result.stderr)

    def test_evaluations_ancestor_symlink_is_rejected(self) -> None:
        import shutil
        outside = self.root / "outside-evaluations"
        shutil.move(str(self.active / "evaluations"), str(outside))
        (self.active / "evaluations").symlink_to(outside, target_is_directory=True)
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("managed directory is a symlink", result.stderr)

    def test_harness_ancestor_symlink_is_rejected(self) -> None:
        import shutil
        outside = self.root / "outside-harness"
        shutil.move(str(self.active / "harness"), str(outside))
        (self.active / "harness").symlink_to(outside, target_is_directory=True)
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("managed directory is a symlink: harness", result.stderr)

    def test_nested_skill_directory_symlink_is_rejected(self) -> None:
        import shutil
        skill_dir = self.active / ".opencode/skills/repository-recon"
        outside = self.root / "outside-skill"
        shutil.move(str(skill_dir), str(outside))
        skill_dir.symlink_to(outside, target_is_directory=True)
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("managed directory is a symlink", result.stderr)

    def test_broken_symlink_in_managed_directory_is_reported(self) -> None:
        broken = self.active / ".opencode/agents/broken.md"
        broken.symlink_to(self.root / "does-not-exist.md")
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected symlink: .opencode/agents/broken.md", result.stdout)

    def test_unexpected_empty_directory_in_managed_root_is_reported(self) -> None:
        (self.active / ".opencode/skills/empty-skill").mkdir(parents=True)
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn(
            "unexpected directory: .opencode/skills/empty-skill", result.stdout
        )


class TestMutableAreas(DriftTestCase):
    def test_mutable_area_changes_are_ignored(self) -> None:
        for rel in MUTABLE_FILES:
            self.write_active(rel)
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("mutable areas ignored", result.stdout)

    def test_mutable_changes_do_not_mask_governed_drift(self) -> None:
        for rel in MUTABLE_FILES:
            self.write_active(rel)
        self.write_active("AGENTS.md", "changed\n")
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("modified: AGENTS.md", result.stdout)

    def test_untracked_file_outside_managed_roots_is_ignored(self) -> None:
        self.write_active("docs/note.md", "note\n")
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
