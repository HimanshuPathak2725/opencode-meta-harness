"""Regression tests for script-integrity manifests and executable bits.

These tests use temporary manifests and a temporary scripts directory so the
active workspace manifest is never mutated during test runs.
"""

from __future__ import annotations

import json
import os
import unittest
from pathlib import Path

from tests import (
    run_script,
    sha256_bytes,
    temporary_directory,
)


class ScriptIntegrityTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = temporary_directory("script-integrity-")
        self.root = Path(self._tmp.name) / "root"
        self.scripts = self.root / "scripts"
        self.scripts.mkdir(parents=True)
        self.entrypoint = self.scripts / "check-permissions.py"
        self.helper = self.scripts / "helper.py"
        self.shell_tool = self.scripts / "run.sh"
        self.entrypoint.write_text("#!/usr/bin/env python3\nprint('entry')\n", encoding="utf-8")
        self.helper.write_text("print('helper')\n", encoding="utf-8")
        self.shell_tool.write_text("#!/usr/bin/env bash\necho run\n", encoding="utf-8")
        self.entrypoint.chmod(0o755)
        self.helper.chmod(0o644)
        self.shell_tool.chmod(0o755)
        self.manifest = self.root / "manifest.json"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def entry(self, path: Path, *, entrypoint: bool | None = None, executable: bool | None = None) -> dict:
        record = {
            "path": path.relative_to(self.root).as_posix(),
            "sha256": sha256_bytes(path.read_bytes()),
            "bytes": path.stat().st_size,
        }
        if entrypoint is not None:
            record["entrypoint"] = entrypoint
        if executable is not None:
            record["executable"] = executable
        else:
            record["executable"] = bool(path.stat().st_mode & 0o111)
        return record

    def write_manifest(
        self,
        entries: list[dict] | None = None,
        schema_version: str = "1.0.0",
        harness_version: str | None = "0.1.1",
    ) -> Path:
        manifest = {
            "schema_version": schema_version,
            "generated_at": "2026-11-21T00:00:00Z",
            "source": "test fixture",
            "scripts": entries
            if entries is not None
            else [
                self.entry(self.entrypoint, entrypoint=True, executable=True),
                self.entry(self.helper, entrypoint=False, executable=False),
                self.entry(self.shell_tool, entrypoint=False, executable=True),
            ],
        }
        if harness_version is not None:
            manifest["harness_version"] = harness_version
        self.manifest.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        return self.manifest

    def check(self, manifest: Path | None = None):
        return run_script(
            "check-scripts.py",
            "--root",
            str(self.root),
            "--manifest",
            str(manifest or self.manifest),
        )


class TestScriptManifest(ScriptIntegrityTestCase):
    def test_correct_manifest_passes(self) -> None:
        self.write_manifest()
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("3 script(s)", result.stdout)

    def test_modified_script_is_rejected(self) -> None:
        self.write_manifest()
        self.helper.write_text("print('changed')\n", encoding="utf-8")
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("modified script: scripts/helper.py", result.stderr)

    def test_missing_script_is_rejected(self) -> None:
        self.write_manifest()
        self.helper.unlink()
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("missing or non-regular script: scripts/helper.py", result.stderr)
        self.assertNotIn("listed script is absent", result.stderr)

    def test_unlisted_script_is_rejected(self) -> None:
        self.write_manifest()
        extra = self.scripts / "extra.py"
        extra.write_text("print('extra')\n", encoding="utf-8")
        extra.chmod(0o644)
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unlisted script: scripts/extra.py", result.stderr)

    def test_missing_executable_bit_is_rejected(self) -> None:
        self.write_manifest()
        self.entrypoint.chmod(0o644)
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("entrypoint is not executable", result.stderr)

    def test_executable_bit_mismatch_is_rejected(self) -> None:
        entries = [
            self.entry(self.entrypoint, entrypoint=True, executable=True),
            self.entry(self.helper, entrypoint=False, executable=True),
            self.entry(self.shell_tool, entrypoint=False, executable=True),
        ]
        self.write_manifest(entries)
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("executable bit differs", result.stderr)

    def test_invalid_schema_version_is_rejected(self) -> None:
        self.write_manifest(schema_version="2.0.0")
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("schema_version must be 1.0.0", result.stderr)

    def test_missing_harness_version_is_rejected(self) -> None:
        self.write_manifest(harness_version=None)
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("harness_version must be a non-empty string", result.stderr)

    def test_empty_manifest_is_rejected(self) -> None:
        self.write_manifest(entries=[])
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("has no scripts", result.stderr)

    def test_entry_without_sha256_is_rejected(self) -> None:
        entry = self.entry(self.helper, entrypoint=False, executable=False)
        entry.pop("sha256")
        self.write_manifest(
            entries=[
                self.entry(self.entrypoint, entrypoint=True, executable=True),
                entry,
                self.entry(self.shell_tool, entrypoint=False, executable=True),
            ]
        )
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("modified script: scripts/helper.py", result.stderr)

    def test_entry_size_mismatch_is_rejected(self) -> None:
        entry = self.entry(self.helper, entrypoint=False, executable=False)
        entry["bytes"] = int(entry["bytes"]) + 1
        self.write_manifest(
            entries=[
                self.entry(self.entrypoint, entrypoint=True, executable=True),
                entry,
                self.entry(self.shell_tool, entrypoint=False, executable=True),
            ]
        )
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("size differs from manifest", result.stderr)

    def test_non_object_entry_is_rejected(self) -> None:
        self.write_manifest(entries=[42])  # type: ignore[list-item]
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("entry 0 is not an object", result.stderr)

    def test_unsafe_path_is_rejected(self) -> None:
        self.write_manifest(
            entries=[
                {
                    "path": "../escape.py",
                    "sha256": "0" * 64,
                    "bytes": 1,
                    "executable": False,
                }
            ]
        )
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unsafe path", result.stderr)

    def test_duplicate_entry_is_rejected(self) -> None:
        entry = self.entry(self.helper, entrypoint=False, executable=False)
        self.write_manifest(entries=[entry, dict(entry)])
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("duplicate script entry", result.stderr)

    def test_missing_manifest_is_rejected(self) -> None:
        result = run_script("check-scripts.py", "--root", str(self.root))
        self.assertEqual(result.returncode, 1)
        self.assertIn("missing script manifest", result.stderr)

    def test_unlisted_non_py_sh_executable_is_rejected(self) -> None:
        self.write_manifest()
        rogue = self.scripts / "backdoor"
        rogue.write_text("#!/bin/sh\necho rogue\n", encoding="utf-8")
        rogue.chmod(0o755)
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unlisted script: scripts/backdoor", result.stderr)

    def test_unexpected_subdirectory_in_scripts_is_rejected(self) -> None:
        self.write_manifest()
        sub = self.scripts / "nested"
        sub.mkdir()
        (sub / "hidden.py").write_text("print(1)\n", encoding="utf-8")
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected directory in scripts: scripts/nested", result.stderr)

    def test_broken_symlink_in_scripts_is_rejected(self) -> None:
        self.write_manifest()
        (self.scripts / "link.py").symlink_to(self.root / "nonexistent.py")
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("symlink in scripts: scripts/link.py", result.stderr)

    def test_entry_missing_bytes_or_boolean_bytes_is_rejected(self) -> None:
        entry_no_bytes = self.entry(self.helper, entrypoint=False, executable=False)
        entry_no_bytes.pop("bytes")
        self.write_manifest(
            entries=[
                self.entry(self.entrypoint, entrypoint=True, executable=True),
                entry_no_bytes,
                self.entry(self.shell_tool, entrypoint=False, executable=True),
            ]
        )
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("missing bytes field", result.stderr)

        entry_bool_bytes = self.entry(self.helper, entrypoint=False, executable=False)
        entry_bool_bytes["bytes"] = True
        self.write_manifest(
            entries=[
                self.entry(self.entrypoint, entrypoint=True, executable=True),
                entry_bool_bytes,
                self.entry(self.shell_tool, entrypoint=False, executable=True),
            ]
        )
        result2 = self.check()
        self.assertEqual(result2.returncode, 1)
        self.assertIn("size differs from manifest", result2.stderr)

    def test_entry_missing_executable_field_is_rejected(self) -> None:
        entry = self.entry(self.helper, entrypoint=False, executable=False)
        entry.pop("executable")
        self.write_manifest(
            entries=[
                self.entry(self.entrypoint, entrypoint=True, executable=True),
                entry,
                self.entry(self.shell_tool, entrypoint=False, executable=True),
            ]
        )
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn("missing or non-boolean executable field", result.stderr)

    def test_known_entrypoint_marked_false_is_rejected(self) -> None:
        self.write_manifest(
            entries=[
                self.entry(self.entrypoint, entrypoint=False, executable=True),
                self.entry(self.helper, entrypoint=False, executable=False),
                self.entry(self.shell_tool, entrypoint=False, executable=True),
            ]
        )
        result = self.check()
        self.assertEqual(result.returncode, 1)
        self.assertIn(
            "known entrypoint must set entrypoint=true: scripts/check-permissions.py",
            result.stderr,
        )

    def test_symlinked_manifest_is_rejected(self) -> None:
        real_manifest = self.write_manifest()
        link_manifest = self.root / "link-manifest.json"
        link_manifest.symlink_to(real_manifest)
        result = self.check(manifest=link_manifest)
        self.assertEqual(result.returncode, 1)
        self.assertIn("script manifest is a symlink", result.stderr)


class TestScriptManifestGenerator(ScriptIntegrityTestCase):
    def test_generator_creates_a_manifest_that_verifies(self) -> None:
        result = run_script(
            "update-script-integrity.py", "--root", str(self.root), "--harness-version", "0.1.1"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest_path = self.root / "harness" / "integrity" / "scripts.json"
        self.assertTrue(manifest_path.is_file())
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], "1.0.0")
        self.assertEqual(manifest["harness_version"], "0.1.1")
        paths = {entry["path"] for entry in manifest["scripts"]}
        self.assertEqual(
            paths,
            {"scripts/check-permissions.py", "scripts/helper.py", "scripts/run.sh"},
        )
        check = run_script("check-scripts.py", "--root", str(self.root))
        self.assertEqual(check.returncode, 0, check.stderr)

    def test_generator_refuses_non_executable_entrypoint(self) -> None:
        self.entrypoint.chmod(0o644)
        result = run_script(
            "update-script-integrity.py", "--root", str(self.root), "--harness-version", "0.1.1"
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("entrypoint is not executable", result.stderr)
        self.assertFalse(
            (self.root / "harness" / "integrity" / "scripts.json").exists()
        )

    def test_generator_rejects_unexpected_file_or_directory_in_scripts(self) -> None:
        rogue = self.scripts / "rogue.bin"
        rogue.write_text("bin\n", encoding="utf-8")
        result = run_script(
            "update-script-integrity.py", "--root", str(self.root), "--harness-version", "0.1.1"
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("unexpected file in scripts: scripts/rogue.bin", result.stderr)
        rogue.unlink()

        subdir = self.scripts / "subdir"
        subdir.mkdir()
        result_dir = run_script(
            "update-script-integrity.py", "--root", str(self.root), "--harness-version", "0.1.1"
        )
        self.assertEqual(result_dir.returncode, 1)
        self.assertIn(
            "unexpected directory in scripts: scripts/subdir", result_dir.stderr
        )

    def test_generator_sets_0644_mode_even_under_restrictive_umask(self) -> None:
        import stat
        import subprocess
        import sys

        from tests import SCRIPTS_DIR

        manifest_path = self.root / "harness" / "integrity" / "scripts.json"
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_path.write_text("{}", encoding="utf-8")
        os.chmod(manifest_path, 0o600)

        code = (
            "import os, subprocess, sys; "
            "os.umask(0o077); "
            "res = subprocess.run([sys.executable, '-B', sys.argv[1], '--root', sys.argv[2]], "
            "capture_output=True, text=True); "
            "raise SystemExit(res.returncode)"
        )
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                "-c",
                code,
                str(SCRIPTS_DIR / "update-script-integrity.py"),
                str(self.root),
            ],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(stat.S_IMODE(manifest_path.stat().st_mode), 0o644)
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["harness_version"], "0.8.2")


if __name__ == "__main__":
    unittest.main()
