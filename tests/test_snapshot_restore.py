"""Regression tests for snapshot verification and safe restoration.

All snapshots and targets are temporary fixtures. The active baseline and the
real workspace are never used as mutable inputs.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

from tests import (
    SCRIPTS_DIR,
    baseline_common,
    build_snapshot,
    run_script,
    sha256_bytes,
    sha256_text,
    temporary_directory,
)

PAYLOAD = {
    "AGENTS.md": "fixture instructions\n",
    ".opencode/agents/main.md": "fixture agent\n",
    "templates/issue-brief.md": "fixture template\n",
}
CATEGORIES = {
    "AGENTS.md": "instruction",
    ".opencode/agents/main.md": "agent",
    "templates/issue-brief.md": "template",
}


class SnapshotTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = temporary_directory("snapshot-test-")
        self.root = Path(self._tmp.name)
        self.snapshot = build_snapshot(
            self.root / "HARNESS_v0.1.1", PAYLOAD, CATEGORIES
        )
        self.target = self.root / "target"
        self.target.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def restore(self, *args: str):
        return run_script(
            "restore-snapshot.py",
            "--snapshot",
            str(self.snapshot),
            "--target",
            str(self.target),
            *args,
        )

    def initial_restore(self) -> None:
        result = self.restore("--apply")
        self.assertEqual(result.returncode, 0, result.stderr)


class TestSnapshotVerification(SnapshotTestCase):
    def test_valid_snapshot_verifies(self) -> None:
        result = run_script("check-baseline.py", "--snapshot", str(self.snapshot))
        self.assertEqual(result.returncode, 0, result.stderr)
        state = baseline_common.validate_snapshot(self.snapshot)
        self.assertTrue(state.ok, state.errors)
        self.assertEqual(len(state.payload), len(PAYLOAD))
        self.assertEqual(len(state.metadata), 1)

    def test_modified_payload_is_rejected(self) -> None:
        with (self.snapshot / "AGENTS.md").open("ab") as handle:
            handle.write(b"tampered\n")
        result = run_script("check-baseline.py", "--snapshot", str(self.snapshot))
        self.assertEqual(result.returncode, 1)
        self.assertIn("sha256 differs", result.stderr)
        state = baseline_common.validate_snapshot(self.snapshot)
        self.assertFalse(state.ok)

    def test_manifest_and_sums_disagreement_is_rejected(self) -> None:
        sums_path = self.snapshot / "SHA256SUMS"
        lines = []
        for line in sums_path.read_text(encoding="utf-8").splitlines():
            digest, name = line.split(None, 1)
            if name.strip() == "AGENTS.md":
                digest = "0" * 64
            lines.append(f"{digest}  {name}")
        sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        result = run_script("check-baseline.py", "--snapshot", str(self.snapshot))
        self.assertEqual(result.returncode, 1)
        self.assertIn("disagrees", result.stderr)

    def test_empty_sums_is_rejected(self) -> None:
        (self.snapshot / "SHA256SUMS").write_text("", encoding="utf-8")
        result = run_script("check-baseline.py", "--snapshot", str(self.snapshot))
        self.assertEqual(result.returncode, 1)
        self.assertIn("SHA256SUMS is missing", result.stderr)
        self.assertFalse(baseline_common.validate_snapshot(self.snapshot).ok)

    def test_sums_missing_an_entry_is_rejected(self) -> None:
        sums_path = self.snapshot / "SHA256SUMS"
        lines = [
            line
            for line in sums_path.read_text(encoding="utf-8").splitlines()
            if line.split(None, 1)[1].strip() != "AGENTS.md"
        ]
        sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        result = run_script("check-baseline.py", "--snapshot", str(self.snapshot))
        self.assertEqual(result.returncode, 1)
        self.assertIn("SHA256SUMS is missing AGENTS.md", result.stderr)

    def test_sums_with_an_unmanifested_entry_is_rejected(self) -> None:
        sums_path = self.snapshot / "SHA256SUMS"
        with sums_path.open("a", encoding="utf-8") as handle:
            handle.write(f"{'0' * 64}  rogue.txt\n")

        result = run_script("check-baseline.py", "--snapshot", str(self.snapshot))
        self.assertEqual(result.returncode, 1)
        self.assertIn("SHA256SUMS lists unmanifested rogue.txt", result.stderr)

    def test_unlisted_snapshot_file_is_rejected(self) -> None:
        (self.snapshot / "rogue.txt").write_text("rogue\n", encoding="utf-8")
        result = run_script("check-baseline.py", "--snapshot", str(self.snapshot))
        self.assertEqual(result.returncode, 1)
        self.assertIn("unlisted snapshot file", result.stderr)

    def test_snapshot_symlink_is_rejected(self) -> None:
        (self.snapshot / "link.md").symlink_to("AGENTS.md")
        result = run_script("check-baseline.py", "--snapshot", str(self.snapshot))
        self.assertEqual(result.returncode, 1)
        self.assertIn("symlink", result.stderr)

    def test_unsafe_manifest_path_is_rejected(self) -> None:
        manifest_path = self.snapshot / "MANIFEST.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["files"].append(
            {
                "path": "../escape",
                "category": "payload",
                "restore": True,
                "bytes": 1,
                "sha256": "0" * 64,
            }
        )
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        result = run_script("restore-snapshot.py", "--snapshot", str(self.snapshot))
        self.assertEqual(result.returncode, 1)
        self.assertIn("unsafe path", result.stderr)

    def test_invalid_manifest_schema_version_is_rejected(self) -> None:
        manifest_path = self.snapshot / "MANIFEST.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["schema_version"] = "2.0.0"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        result = run_script("check-baseline.py", "--snapshot", str(self.snapshot))
        self.assertEqual(result.returncode, 1)
        self.assertIn("schema_version must be 1.0.0", result.stderr)

    def test_payload_and_metadata_count_mismatches_are_rejected(self) -> None:
        manifest_path = self.snapshot / "MANIFEST.json"
        original = json.loads(manifest_path.read_text(encoding="utf-8"))

        bad_payload = dict(original, payload_files=99)
        manifest_path.write_text(json.dumps(bad_payload, indent=2) + "\n", encoding="utf-8")
        result = run_script("check-baseline.py", "--snapshot", str(self.snapshot))
        self.assertEqual(result.returncode, 1)
        self.assertIn("payload_files", result.stderr)

        bad_meta = dict(original, metadata_files=99)
        manifest_path.write_text(json.dumps(bad_meta, indent=2) + "\n", encoding="utf-8")
        result_meta = run_script("check-baseline.py", "--snapshot", str(self.snapshot))
        self.assertEqual(result_meta.returncode, 1)
        self.assertIn("metadata_files", result_meta.stderr)

        bool_payload = dict(original, payload_files=True)
        manifest_path.write_text(json.dumps(bool_payload, indent=2) + "\n", encoding="utf-8")
        result_bool = run_script("check-baseline.py", "--snapshot", str(self.snapshot))
        self.assertEqual(result_bool.returncode, 1)
        self.assertIn("payload_files", result_bool.stderr)

    def test_boolean_bytes_field_is_rejected(self) -> None:
        manifest_path = self.snapshot / "MANIFEST.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["files"][0]["bytes"] = True
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        state = baseline_common.validate_snapshot(self.snapshot)
        self.assertFalse(state.ok)
        self.assertTrue(any("invalid bytes" in err for err in state.errors), state.errors)

    def test_symlinked_snapshot_directory_is_rejected(self) -> None:
        link_snap = self.root / "HARNESS_v0.1.9"
        link_snap.symlink_to(self.snapshot, target_is_directory=True)
        result = run_script("check-baseline.py", "--snapshot", str(link_snap))
        self.assertEqual(result.returncode, 1)
        self.assertIn("snapshot directory is a symlink", result.stderr)

    def test_discover_snapshots_skips_corrupt_snapshot(self) -> None:
        ws_root = self.root / "ws"
        valid_dir = ws_root / "harness" / "baseline" / "HARNESS_v0.1.1"
        corrupt_dir = ws_root / "harness" / "baseline" / "HARNESS_v0.9.9"
        build_snapshot(valid_dir, PAYLOAD, CATEGORIES, version="0.1.1")
        build_snapshot(corrupt_dir, PAYLOAD, CATEGORIES, version="0.9.9")
        (corrupt_dir / "AGENTS.md").write_text("corrupted\n", encoding="utf-8")
        found = baseline_common.discover_snapshots(ws_root)
        self.assertEqual([item["version"] for item in found], ["0.1.1"])
        latest = baseline_common.latest_snapshot(ws_root)
        assert latest is not None
        self.assertEqual(latest["version"], "0.1.1")


class TestRestoreSafety(SnapshotTestCase):
    def test_dry_run_changes_nothing(self) -> None:
        result = self.restore()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(list(self.target.iterdir()), [])
        self.assertFalse((self.target / ".harness-restore-backup").exists())

    def test_dry_run_with_conflict_changes_nothing(self) -> None:
        (self.target / "AGENTS.md").write_text("original\n", encoding="utf-8")
        result = self.restore()
        self.assertEqual(result.returncode, 1)
        self.assertIn("conflict", result.stderr)
        self.assertEqual(
            (self.target / "AGENTS.md").read_text(encoding="utf-8"), "original\n"
        )

    def test_overwrite_refused_without_force(self) -> None:
        (self.target / "AGENTS.md").write_text("original\n", encoding="utf-8")
        result = self.restore("--apply")
        self.assertEqual(result.returncode, 1)
        self.assertIn("refusing to apply", result.stderr)
        self.assertEqual(
            (self.target / "AGENTS.md").read_text(encoding="utf-8"), "original\n"
        )
        self.assertFalse((self.target / ".harness-restore-backup").exists())

    def test_forced_overwrite_creates_verified_backup(self) -> None:
        (self.target / "AGENTS.md").write_text("original\n", encoding="utf-8")
        backup = self.root / "backup"
        result = self.restore("--apply", "--force", "--backup-dir", str(backup))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            (self.target / "AGENTS.md").read_text(encoding="utf-8"),
            PAYLOAD["AGENTS.md"],
        )
        self.assertEqual(
            (backup / "AGENTS.md").read_text(encoding="utf-8"), "original\n"
        )
        manifest = json.loads(
            (backup / "BACKUP_MANIFEST.json").read_text(encoding="utf-8")
        )
        entry = next(
            item for item in manifest["entries"] if item["path"] == "AGENTS.md"
        )
        self.assertEqual(entry["reason"], "overwrite")
        self.assertEqual(entry["sha256"], sha256_text("original\n"))

    def test_existing_backup_directory_is_rejected_cleanly(self) -> None:
        (self.target / "AGENTS.md").write_text("original\n", encoding="utf-8")
        backup = self.root / "backup"
        backup.mkdir()
        result = self.restore("--apply", "--force", "--backup-dir", str(backup))
        self.assertEqual(result.returncode, 2)
        self.assertIn("backup directory already exists", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(
            (self.target / "AGENTS.md").read_text(encoding="utf-8"), "original\n"
        )

    def test_apply_requires_target(self) -> None:
        result = run_script(
            "restore-snapshot.py", "--snapshot", str(self.snapshot), "--apply"
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("--apply requires --target", result.stderr)

    def test_restoration_is_complete(self) -> None:
        self.initial_restore()
        state = baseline_common.validate_snapshot(self.snapshot)
        for record in state.payload:
            destination = self.target / record["path"]
            self.assertTrue(destination.is_file(), record["path"])
            self.assertEqual(
                sha256_bytes(destination.read_bytes()), record["sha256"]
            )

    def test_snapshot_metadata_is_not_copied_or_changed(self) -> None:
        before = {
            name: sha256_bytes((self.snapshot / name).read_bytes())
            for name in ("README.md", "MANIFEST.json", "SHA256SUMS")
        }
        self.initial_restore()
        for name in ("README.md", "MANIFEST.json", "SHA256SUMS"):
            self.assertFalse((self.target / name).exists(), name)
            self.assertEqual(
                sha256_bytes((self.snapshot / name).read_bytes()), before[name]
            )

    def test_default_backup_directory_is_outside_target(self) -> None:
        (self.target / "AGENTS.md").write_text("original\n", encoding="utf-8")
        fake_home = self.root / "fake-home"
        fake_home.mkdir()
        result = run_script(
            "restore-snapshot.py",
            "--snapshot",
            str(self.snapshot),
            "--target",
            str(self.target),
            "--apply",
            "--force",
            env={"HOME": str(fake_home)},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.target / ".harness-restore-backup").exists())
        backup_base = (
            fake_home
            / ".local"
            / "state"
            / "oss-contribution-harness"
            / "restore-backups"
        )
        self.assertTrue(backup_base.is_dir())
        backups = list(backup_base.iterdir())
        self.assertEqual(len(backups), 1)
        self.assertTrue((backups[0] / "BACKUP_MANIFEST.json").is_file())
        self.assertEqual(
            (backups[0] / "AGENTS.md").read_text(encoding="utf-8"), "original\n"
        )
        import stat
        self.assertEqual(stat.S_IMODE(backup_base.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(backups[0].stat().st_mode), 0o700)

    def test_backup_directory_inside_target_is_rejected(self) -> None:
        (self.target / "AGENTS.md").write_text("original\n", encoding="utf-8")
        inside_backup = self.target / "my-backup"
        result = self.restore(
            "--apply", "--force", "--backup-dir", str(inside_backup)
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("must be outside the target workspace", result.stderr)
        self.assertEqual(
            (self.target / "AGENTS.md").read_text(encoding="utf-8"), "original\n"
        )

    def test_partial_restore_failure_rolls_back_and_preserves_backup(self) -> None:
        self.initial_restore()
        # Remove .opencode/agents/main.md and its directory so restore must
        # recreate the directory and file ("create"), and modify the other two
        # files ("overwrite").
        (self.target / ".opencode/agents/main.md").unlink()
        (self.target / ".opencode/agents").rmdir()
        (self.target / "AGENTS.md").write_text("modified-agents\n", encoding="utf-8")
        (self.target / "templates/issue-brief.md").write_text(
            "modified-template\n", encoding="utf-8"
        )
        backup = self.root / "rollback-backup"

        spec = importlib.util.spec_from_file_location(
            "restore_snapshot_rollback_mod", SCRIPTS_DIR / "restore-snapshot.py"
        )
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        real_copy = module.copy_file_nofollow
        call_count = 0

        def failing_third_copy(source: Path, destination: Path) -> None:
            nonlocal call_count
            call_count += 1
            if call_count == 3:
                raise OSError("simulated mid-restore disk failure")
            return real_copy(source, destination)

        argv = [
            "restore-snapshot.py",
            "--snapshot",
            str(self.snapshot),
            "--target",
            str(self.target),
            "--apply",
            "--force",
            "--backup-dir",
            str(backup),
        ]
        stderr = io.StringIO()
        stdout = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.object(
            module, "copy_file_nofollow", side_effect=failing_third_copy
        ), contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(stdout):
            return_code = module.main()

        self.assertEqual(return_code, 1)
        self.assertIn("simulated mid-restore disk failure", stderr.getvalue())
        self.assertIn("rolled back", stderr.getvalue())
        # Overwritten files must be restored to their pre-restore contents,
        # and newly created file + parent directory must be removed.
        self.assertEqual(
            (self.target / "AGENTS.md").read_text(encoding="utf-8"),
            "modified-agents\n",
        )
        self.assertEqual(
            (self.target / "templates/issue-brief.md").read_text(encoding="utf-8"),
            "modified-template\n",
        )
        self.assertFalse((self.target / ".opencode/agents/main.md").exists())
        self.assertFalse((self.target / ".opencode/agents").exists())
        manifest = json.loads(
            (backup / "BACKUP_MANIFEST.json").read_text(encoding="utf-8")
        )
        self.assertEqual(manifest.get("restore_status"), "rolled_back")


class TestPruning(SnapshotTestCase):
    def test_unexpected_regular_file_is_pruned_and_backed_up(self) -> None:
        self.initial_restore()
        rogue = self.target / ".opencode/agents/rogue.md"
        rogue.write_text("rogue regular file\n", encoding="utf-8")
        rogue_hash = sha256_text("rogue regular file\n")
        backup = self.root / "backup"

        result = self.restore("--apply", "--prune", "--backup-dir", str(backup))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(rogue.exists(), "pruned file must be absent from target")
        backed_up = backup / ".opencode/agents/rogue.md"
        self.assertTrue(backed_up.is_file())
        self.assertEqual(sha256_bytes(backed_up.read_bytes()), rogue_hash)

        manifest = json.loads(
            (backup / "BACKUP_MANIFEST.json").read_text(encoding="utf-8")
        )
        entry = next(
            item
            for item in manifest["entries"]
            if item["path"] == ".opencode/agents/rogue.md"
        )
        self.assertEqual(entry["reason"], "prune")
        self.assertEqual(entry["sha256"], rogue_hash)

    def test_unexpected_symlink_is_pruned_and_backed_up_safely(self) -> None:
        self.initial_restore()
        rogue = self.target / ".opencode/commands/rogue-link.md"
        rogue.parent.mkdir(parents=True, exist_ok=True)
        rogue.symlink_to("oss-start.md")
        backup = self.root / "backup"

        result = self.restore("--apply", "--prune", "--backup-dir", str(backup))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(rogue.is_symlink(), "pruned symlink must be absent")
        backed_up = backup / ".opencode/commands/rogue-link.md"
        self.assertTrue(backed_up.is_symlink())
        self.assertEqual(os.readlink(backed_up), "oss-start.md")

    def test_prune_without_flag_is_a_conflict(self) -> None:
        self.initial_restore()
        rogue = self.target / ".opencode/agents/rogue.md"
        rogue.write_text("rogue\n", encoding="utf-8")
        result = self.restore("--apply")
        self.assertEqual(result.returncode, 1)
        self.assertTrue(rogue.exists())
        self.assertIn("refusing to apply", result.stderr)

    def test_pruned_file_is_verified_before_removal(self) -> None:
        self.initial_restore()
        rogue = self.target / ".opencode/agents/rogue.md"
        rogue.write_text("rogue\n", encoding="utf-8")
        backup = self.root / "backup"

        spec = importlib.util.spec_from_file_location(
            "restore_snapshot_module", SCRIPTS_DIR / "restore-snapshot.py"
        )
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        original = baseline_common.sha256_file
        expected_backup = (backup / ".opencode/agents/rogue.md").resolve()

        def faulty_backup_hash(path: Path) -> str:
            if Path(path).resolve() == expected_backup:
                return "0" * 64
            return original(path)

        argv = [
            "restore-snapshot.py",
            "--snapshot",
            str(self.snapshot),
            "--target",
            str(self.target),
            "--apply",
            "--prune",
            "--backup-dir",
            str(backup),
        ]
        stderr = io.StringIO()
        stdout = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.object(
            baseline_common, "sha256_file", side_effect=faulty_backup_hash
        ), contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(stdout):
            return_code = module.main()

        self.assertEqual(return_code, 1)
        self.assertTrue(rogue.exists(), "a failed backup must not remove the file")
        self.assertIn("backup hash mismatch", stderr.getvalue())
        self.assertTrue((backup / "BACKUP_MANIFEST.json").is_file())

    def test_nested_skill_prune_removes_empty_parent_directory(self) -> None:
        self.initial_restore()
        rogue_skill = self.target / ".opencode/skills/extra-skill/SKILL.md"
        rogue_skill.parent.mkdir(parents=True, exist_ok=True)
        rogue_skill.write_text("rogue skill\n", encoding="utf-8")
        backup = self.root / "backup"

        result = self.restore("--apply", "--prune", "--backup-dir", str(backup))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(rogue_skill.exists())
        self.assertFalse(
            rogue_skill.parent.exists(),
            "empty pruned skill directory must be removed",
        )
        self.assertTrue((backup / ".opencode/skills/extra-skill/SKILL.md").is_file())

    def test_unexpected_empty_directory_is_detected_and_pruned(self) -> None:
        self.initial_restore()
        empty_dir = self.target / ".opencode/skills/empty-skill"
        empty_dir.mkdir(parents=True)

        conflict = self.restore("--apply")
        self.assertEqual(conflict.returncode, 1)
        self.assertTrue(empty_dir.is_dir())

        backup = self.root / "backup-empty-dir"
        pruned = self.restore("--apply", "--prune", "--backup-dir", str(backup))
        self.assertEqual(pruned.returncode, 0, pruned.stderr)
        self.assertFalse(empty_dir.exists())
        self.assertTrue((backup / ".opencode/skills/empty-skill").is_dir())


class TestCreateSnapshot(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = temporary_directory("create-snapshot-test-")
        self.root = Path(self._tmp.name) / "ws"
        self.baseline = build_snapshot(
            self.root / "harness" / "baseline" / "HARNESS_v0.1.0",
            PAYLOAD,
            CATEGORIES,
            version="0.1.0",
        )
        for rel, content in PAYLOAD.items():
            target = self.root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(str(content), encoding="utf-8")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_create_snapshot_includes_new_governed_file_and_verifies(self) -> None:
        new_skill = self.root / ".opencode/skills/new-skill/SKILL.md"
        new_skill.parent.mkdir(parents=True, exist_ok=True)
        new_skill.write_text("# New skill\n", encoding="utf-8")

        result = run_script(
            "create-snapshot.py",
            "--root",
            str(self.root),
            "--version",
            "0.1.1",
            "--from-manifest",
            "harness/baseline/HARNESS_v0.1.0",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        created = self.root / "harness" / "baseline" / "HARNESS_v0.1.1"
        state = baseline_common.validate_snapshot(created)
        self.assertTrue(state.ok, state.errors)
        payload_paths = {rec["path"] for rec in state.payload}
        self.assertIn(".opencode/skills/new-skill/SKILL.md", payload_paths)

    def test_create_snapshot_refuses_existing_destination(self) -> None:
        result = run_script(
            "create-snapshot.py",
            "--root",
            str(self.root),
            "--version",
            "0.1.0",
            "--from-manifest",
            "harness/baseline/HARNESS_v0.1.0",
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("refusing to overwrite", result.stderr)

    def test_create_snapshot_cleans_staging_on_missing_payload_file(self) -> None:
        (self.root / "AGENTS.md").unlink()
        result = run_script(
            "create-snapshot.py",
            "--root",
            str(self.root),
            "--version",
            "0.1.1",
            "--from-manifest",
            "harness/baseline/HARNESS_v0.1.0",
        )
        self.assertEqual(result.returncode, 1)
        dest = self.root / "harness" / "baseline" / "HARNESS_v0.1.1"
        self.assertFalse(dest.exists())
        staging = list((self.root / "harness" / "baseline").glob(".staging-*"))
        self.assertEqual(staging, [])

    def test_create_snapshot_handles_renamed_managed_file(self) -> None:
        old_tpl = self.root / "templates/issue-brief.md"
        new_tpl = self.root / "templates/issue-brief-v2.md"
        old_tpl.unlink()
        new_tpl.write_text("renamed template\n", encoding="utf-8")

        result = run_script(
            "create-snapshot.py",
            "--root",
            str(self.root),
            "--version",
            "0.1.1",
            "--from-manifest",
            "harness/baseline/HARNESS_v0.1.0",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        created = self.root / "harness" / "baseline" / "HARNESS_v0.1.1"
        state = baseline_common.validate_snapshot(created)
        self.assertTrue(state.ok, state.errors)
        payload_paths = {rec["path"] for rec in state.payload}
        self.assertIn("templates/issue-brief-v2.md", payload_paths)
        self.assertNotIn("templates/issue-brief.md", payload_paths)

    def test_check_workspace_link_checker_excludes_backups_and_clones(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "check_workspace_mod", SCRIPTS_DIR / "check-workspace.py"
        )
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        ws = self.root / "link-ws"
        ws.mkdir()
        (ws / "README.md").write_text(
            "Valid link to [AGENTS](AGENTS.md).\n", encoding="utf-8"
        )
        (ws / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
        for excluded_rel in (
            ".harness-restore-backup/20261122T000000Z/BROKEN.md",
            "repositories/psf__requests/BROKEN.md",
            "worktrees/psf__requests/1-fix/BROKEN.md",
            "harness/accepted/HARNESS_v0.2.0/BROKEN.md",
            "harness/proposals/HP-1/BROKEN.md",
            "harness/experiments/EX-1/BROKEN.md",
        ):
            p = ws / excluded_rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("[broken](does-not-exist.md)\n", encoding="utf-8")

        module.ROOT = ws
        errors: list[str] = []
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            module.check_links(errors)
        self.assertEqual(errors, [])

        # A broken link in an active workspace doc must still be caught.
        (ws / "README.md").write_text(
            "Broken [missing](missing-doc.md).\n", encoding="utf-8"
        )
        errors2: list[str] = []
        with contextlib.redirect_stdout(stdout):
            module.check_links(errors2)
        self.assertEqual(len(errors2), 1)
        self.assertIn("missing-doc.md", errors2[0])


class TestDestinationSafety(SnapshotTestCase):
    def test_destination_symlink_is_rejected(self) -> None:
        outside = self.root / "outside.txt"
        outside.write_text("outside\n", encoding="utf-8")
        (self.target / "AGENTS.md").symlink_to(outside)

        result = self.restore("--apply", "--force")
        self.assertEqual(result.returncode, 1)
        self.assertIn("destination is a symlink", result.stderr)
        self.assertTrue((self.target / "AGENTS.md").is_symlink())
        self.assertEqual(outside.read_text(encoding="utf-8"), "outside\n")

    def test_destination_parent_symlink_is_rejected(self) -> None:
        outside = self.root / "outside-dir"
        outside.mkdir()
        (self.target / ".opencode").symlink_to(outside, target_is_directory=True)

        result = self.restore("--apply", "--force")
        self.assertEqual(result.returncode, 1)
        self.assertIn("parent component is a symlink", result.stderr)
        self.assertFalse((outside / "agents").exists())

    def test_destination_escape_is_rejected(self) -> None:
        manifest_path = self.snapshot / "MANIFEST.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for record in manifest["files"]:
            if record["path"] == "AGENTS.md":
                record["path"] = "../escape.md"
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

        result = self.restore("--apply", "--force")
        self.assertEqual(result.returncode, 1)
        self.assertIn("unsafe path", result.stderr)
        self.assertFalse((self.root / "escape.md").exists())


if __name__ == "__main__":
    unittest.main()
