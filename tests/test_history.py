"""Regression tests for append-only history validation and appending.

The real events.jsonl is never modified. Append tests operate on a temporary
workspace root containing a copy of the published schema.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import re
import unittest
from pathlib import Path

from tests import (
    FIXED_EVENT_ID,
    SCRIPTS_DIR,
    WORKSPACE_ROOT,
    build_snapshot,
    history_text,
    history_validation,
    load_real_schema,
    run_script,
    sha256_text,
    temporary_directory,
    valid_event,
    write_history_root,
)

EVENT_ID_RE = re.compile(r"^evt-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}$")
SCHEMA = load_real_schema()


def second_event(**overrides: object) -> dict:
    values = {
        "event_id": "evt-20261120T120001Z-bbbbbbbb",
        "timestamp": "2026-11-20T12:00:01Z",
        "event_type": "evidence.recorded",
    }
    values.update(overrides)
    return valid_event(**values)


def validate(events: list[dict]) -> history_validation.ValidationResult:
    return history_validation.validate_history_text(history_text(events), SCHEMA)


class TestHistoryValidation(unittest.TestCase):
    def test_valid_events_pass(self) -> None:
        result = validate([valid_event(), second_event()])
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(len(result.events), 2)

    def test_invalid_event_type_is_rejected(self) -> None:
        result = validate([valid_event(event_type="not.a.real.event")])
        self.assertFalse(result.ok)
        self.assertTrue(any("unknown event_type" in error for error in result.errors))

    def test_duplicate_event_id_is_rejected(self) -> None:
        result = validate(
            [
                valid_event(),
                second_event(event_id=FIXED_EVENT_ID),
            ]
        )
        self.assertFalse(result.ok)
        self.assertTrue(any("duplicate event_id" in error for error in result.errors))

    def test_missing_correction_target_is_rejected(self) -> None:
        result = validate(
            [
                valid_event(
                    event_type="correction.recorded",
                    correction_of="evt-20261120T120000Z-deadbeef",
                )
            ]
        )
        self.assertFalse(result.ok)
        self.assertTrue(
            any("does not reference an earlier event" in error for error in result.errors)
        )

    def test_self_referential_correction_is_rejected(self) -> None:
        result = validate(
            [
                valid_event(
                    event_type="correction.recorded", correction_of=FIXED_EVENT_ID
                )
            ]
        )
        self.assertFalse(result.ok)
        self.assertTrue(any("self-referential" in error for error in result.errors))

    def test_self_referential_correction_on_non_correction_is_rejected(self) -> None:
        result = validate([valid_event(correction_of=FIXED_EVENT_ID)])
        self.assertFalse(result.ok)
        self.assertTrue(any("self-referential" in error for error in result.errors))

    def test_legitimate_correction_of_earlier_event_passes(self) -> None:
        result = validate(
            [
                valid_event(),
                second_event(
                    event_type="correction.recorded", correction_of=FIXED_EVENT_ID
                ),
            ]
        )
        self.assertTrue(result.ok, result.errors)

    def test_correction_of_later_event_is_rejected(self) -> None:
        result = validate(
            [
                valid_event(
                    event_type="correction.recorded",
                    correction_of="evt-20261120T120001Z-bbbbbbbb",
                ),
                second_event(),
            ]
        )
        self.assertFalse(result.ok)
        self.assertTrue(
            any("does not reference an earlier event" in error for error in result.errors)
        )

    def test_invalid_utc_timestamps_are_rejected(self) -> None:
        for timestamp in (
            "2026-11-20T12:00:00+00:00",
            "2026-13-01T00:00:00Z",
            "not-a-date",
            "2026-11-20 12:00:00Z",
        ):
            with self.subTest(timestamp=timestamp):
                result = validate([valid_event(timestamp=timestamp)])
                self.assertFalse(result.ok)
                self.assertTrue(
                    any("timestamp must be UTC" in error for error in result.errors)
                )

    def test_out_of_order_timestamps_are_rejected(self) -> None:
        result = validate(
            [
                second_event(),
                valid_event(),
            ]
        )
        self.assertFalse(result.ok)
        self.assertTrue(any("precedes the previous" in error for error in result.errors))

    def test_missing_trailing_newline_is_rejected(self) -> None:
        result = history_validation.validate_history_text(
            history_text([valid_event()]).rstrip("\n"), SCHEMA
        )
        self.assertFalse(result.ok)
        self.assertTrue(
            any("does not end with a newline" in error for error in result.errors)
        )

    def test_malformed_jsonl_is_rejected(self) -> None:
        result = history_validation.validate_history_text("{not json}\n", SCHEMA)
        self.assertFalse(result.ok)
        self.assertTrue(any("invalid JSON" in error for error in result.errors))

    def test_blank_line_is_rejected(self) -> None:
        result = history_validation.validate_history_text(
            history_text([valid_event()]) + "\n", SCHEMA
        )
        self.assertFalse(result.ok)
        self.assertTrue(any("blank line" in error for error in result.errors))

    def test_utf8_bom_is_rejected(self) -> None:
        result = history_validation.validate_history_text(
            "\ufeff" + history_text([valid_event()]), SCHEMA
        )
        self.assertFalse(result.ok)
        self.assertTrue(any("UTF-8 BOM" in error for error in result.errors))

    def test_missing_required_field_is_rejected(self) -> None:
        event = valid_event()
        del event["outcome"]
        result = validate([event])
        self.assertFalse(result.ok)
        self.assertTrue(
            any("missing required field 'outcome'" in error for error in result.errors)
        )

    def test_incorrect_field_types_are_rejected(self) -> None:
        cases = [
            ("artifacts", {}),
            ("evidence", {}),
            ("measurements", []),
            ("task_id", 123),
            ("run_id", 123),
            ("harness_version", 1),
            ("notes", 1),
            ("model", "not-an-object"),
            ("actor", "nobody"),
            ("schema_version", "2.0.0"),
        ]
        for field, value in cases:
            with self.subTest(field=field):
                result = validate([valid_event(**{field: value})])
                self.assertFalse(result.ok)

    def test_invalid_outcome_is_rejected(self) -> None:
        for outcome in (
            {"status": "bogus", "summary": "x"},
            {"status": "completed", "summary": ""},
            {"status": "completed", "summary": 123},
            "not-an-object",
        ):
            with self.subTest(outcome=outcome):
                result = validate([valid_event(outcome=outcome)])
                self.assertFalse(result.ok)

    def test_invalid_evidence_structures_are_rejected(self) -> None:
        for evidence in (
            [123],
            [{"kind": 1}],
            [{"ref": 1}],
            [{"note": 1}],
            [""],
        ):
            with self.subTest(evidence=evidence):
                result = validate([valid_event(evidence=evidence)])
                self.assertFalse(result.ok)

    def test_invalid_artifact_structures_are_rejected(self) -> None:
        base = {"path": "artifact.txt", "kind": "log", "sha256": None, "status": "unknown"}
        cases = [
            dict(base, sha256="bad"),
            dict(base, status="verified", sha256=None),
            dict(base, status="missing", sha256="a" * 64),
            dict(base, status="bogus"),
            {"kind": "log", "sha256": None, "status": "unknown"},
            {"path": "artifact.txt", "sha256": None, "status": "unknown"},
            dict(base, path=""),
            dict(base, kind=""),
            dict(base, note=1),
        ]
        for artifact in cases:
            with self.subTest(artifact=artifact):
                result = validate([valid_event(artifacts=[artifact])])
                self.assertFalse(result.ok)

    def test_invalid_model_structures_are_rejected(self) -> None:
        cases = [
            {"status": "unknown"},
            {"provider": 1, "id": "x", "variant": None, "status": "unknown"},
            {"provider": "p", "id": 1, "variant": None, "status": "unknown"},
            {"provider": "p", "id": "x", "variant": None, "status": "bogus"},
            {"provider": None, "id": None, "variant": None, "status": "verified"},
            {"provider": "p", "id": None, "variant": None, "status": "verified"},
        ]
        for model in cases:
            with self.subTest(model=model):
                result = validate([valid_event(model=model)])
                self.assertFalse(result.ok)

    def test_invalid_measurements_are_rejected(self) -> None:
        result = validate([valid_event(measurements={"tokens": {"status": 1}})])
        self.assertFalse(result.ok)

    def test_invalid_correction_field_type_is_rejected(self) -> None:
        result = validate([valid_event(correction_of=123)])
        self.assertFalse(result.ok)
        self.assertTrue(
            any("correction_of must be a non-empty string" in error for error in result.errors)
        )


class AppendTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = temporary_directory("history-append-")
        self.root = Path(self._tmp.name)
        self.history = self.root / "harness" / "history" / "events.jsonl"
        write_history_root(self.root, [valid_event(), second_event()])

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def append(self, *args: str, root: Path | None = None):
        return run_script(
            "append-event.py",
            "--root",
            str(root or self.root),
            "--type",
            "evidence.recorded",
            "--actor",
            "system:test",
            "--harness-version",
            "0.1.1",
            "--outcome",
            "completed",
            "--summary",
            "fixture append",
            *args,
        )

    def lines(self) -> list[str]:
        return self.history.read_text(encoding="utf-8").splitlines()

    def test_append_adds_exactly_one_valid_event(self) -> None:
        before = self.history.read_bytes()
        result = self.append()
        self.assertEqual(result.returncode, 0, result.stderr)
        event_id = result.stdout.splitlines()[0]
        self.assertRegex(event_id, EVENT_ID_RE)
        self.assertEqual(result.stdout.splitlines()[1], "harness/history/events.jsonl")
        after = self.history.read_bytes()
        self.assertTrue(after.startswith(before))
        self.assertEqual(len(self.lines()), 3)
        validation = history_validation.validate_history_file(self.history, SCHEMA)
        self.assertTrue(validation.ok, validation.errors)

    def test_repeated_appends_add_one_event_each(self) -> None:
        for expected in (3, 4):
            result = self.append()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(len(self.lines()), expected)

    def test_malformed_history_is_rejected_without_modification(self) -> None:
        self.history.write_text("{broken\n", encoding="utf-8")
        before = self.history.read_bytes()
        result = self.append()
        self.assertEqual(result.returncode, 1)
        self.assertIn("existing history is malformed", result.stderr)
        self.assertEqual(self.history.read_bytes(), before)

    def test_missing_final_newline_is_rejected_without_modification(self) -> None:
        self.history.write_text(
            history_text([valid_event(), second_event()]).rstrip("\n"),
            encoding="utf-8",
        )
        before = self.history.read_bytes()
        result = self.append()
        self.assertEqual(result.returncode, 1)
        self.assertIn("does not end with a newline", result.stderr)
        self.assertEqual(self.history.read_bytes(), before)

    def test_correction_appends_with_earlier_reference(self) -> None:
        result = self.append(
            "--type",
            "correction.recorded",
            "--correction-of",
            FIXED_EVENT_ID,
            "--summary",
            "correct earlier event",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        last = json.loads(self.lines()[-1])
        self.assertEqual(last["correction_of"], FIXED_EVENT_ID)

    def test_unknown_correction_target_is_rejected(self) -> None:
        before = self.history.read_bytes()
        result = self.append(
            "--type",
            "correction.recorded",
            "--correction-of",
            "evt-20261120T120000Z-deadbeef",
            "--summary",
            "bad correction",
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("does not reference an earlier event", result.stderr)
        self.assertEqual(self.history.read_bytes(), before)

    def test_correction_without_target_is_rejected(self) -> None:
        before = self.history.read_bytes()
        result = self.append("--type", "correction.recorded")
        self.assertEqual(result.returncode, 2)
        self.assertIn("--correction-of is required", result.stderr)
        self.assertEqual(self.history.read_bytes(), before)

    def test_out_of_order_append_is_rejected(self) -> None:
        future = valid_event(
            event_id="evt-20990101T000000Z-cccccccc",
            timestamp="2099-01-01T00:00:00Z",
        )
        write_history_root(self.root, [valid_event(), second_event(), future])
        before = self.history.read_bytes()
        result = self.append()
        self.assertEqual(result.returncode, 2)
        self.assertIn("precedes the last recorded event", result.stderr)
        self.assertEqual(self.history.read_bytes(), before)

    def test_symlink_history_is_rejected(self) -> None:
        outside = self.root / "outside.jsonl"
        outside.write_text(history_text([valid_event()]), encoding="utf-8")
        self.history.unlink()
        self.history.symlink_to(outside)
        before = outside.read_bytes()
        result = self.append()
        self.assertEqual(result.returncode, 2)
        self.assertIn("refusing to append through symlink", result.stderr)
        self.assertEqual(outside.read_bytes(), before)

    def test_filesystem_root_is_rejected(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "append_event_module", SCRIPTS_DIR / "append-event.py"
        )
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            return_code = module.append_event(
                None, Path("/"), Path("/harness/history/events.jsonl"), SCHEMA
            )
        self.assertEqual(return_code, 2)
        self.assertIn("filesystem root", stderr.getvalue())

    def test_missing_schema_is_rejected(self) -> None:
        root = Path(self._tmp.name) / "no-schema"
        (root / "harness" / "history").mkdir(parents=True)
        (root / "harness" / "history" / "events.jsonl").write_text("", encoding="utf-8")
        result = self.append(root=root)
        self.assertEqual(result.returncode, 2)
        self.assertIn("missing event schema", result.stderr)

    def test_invalid_measurements_json_is_rejected(self) -> None:
        before = self.history.read_bytes()
        result = self.append("--measurements-json", "{broken}")
        self.assertEqual(result.returncode, 2)
        self.assertIn("invalid --measurements-json", result.stderr)
        self.assertEqual(self.history.read_bytes(), before)

    def test_non_object_measurements_json_is_rejected(self) -> None:
        before = self.history.read_bytes()
        result = self.append("--measurements-json", "[]")
        self.assertEqual(result.returncode, 2)
        self.assertIn("must be an object", result.stderr)
        self.assertEqual(self.history.read_bytes(), before)

    def test_artifact_status_and_hash_are_recorded(self) -> None:
        artifact = self.root / "artifact.txt"
        artifact.write_text("evidence\n", encoding="utf-8")
        result = self.append("--artifact", "artifact.txt|log")
        self.assertEqual(result.returncode, 0, result.stderr)
        last = json.loads(self.lines()[-1])
        self.assertEqual(last["artifacts"][0]["path"], "artifact.txt")
        self.assertEqual(last["artifacts"][0]["kind"], "log")
        self.assertEqual(last["artifacts"][0]["status"], "verified")
        self.assertEqual(
            last["artifacts"][0]["sha256"], sha256_text("evidence\n")
        )

    def test_missing_artifact_is_marked_missing(self) -> None:
        result = self.append("--artifact", "missing.txt|log")
        self.assertEqual(result.returncode, 0, result.stderr)
        last = json.loads(self.lines()[-1])
        self.assertEqual(last["artifacts"][0]["status"], "missing")
        self.assertIsNone(last["artifacts"][0]["sha256"])

    def test_validate_history_cli_passes_and_rejects_malformed(self) -> None:
        ok_res = run_script("validate-history.py", "--root", str(self.root))
        self.assertEqual(ok_res.returncode, 0, ok_res.stderr)
        self.assertIn("2 event(s) validated", ok_res.stdout)

        self.history.write_text("{malformed\n", encoding="utf-8")
        bad_res = run_script("validate-history.py", "--root", str(self.root))
        self.assertEqual(bad_res.returncode, 1)
        self.assertIn("invalid JSON", bad_res.stderr)

    def test_index_history_cli_builds_and_checks_index(self) -> None:
        build_res = run_script("index-history.py", "--root", str(self.root))
        self.assertEqual(build_res.returncode, 0, build_res.stderr)
        check_res = run_script(
            "index-history.py", "--root", str(self.root), "--check"
        )
        self.assertEqual(check_res.returncode, 0, check_res.stderr)

        # Appending an event makes the index stale until rebuilt.
        self.append()
        stale_res = run_script(
            "index-history.py", "--root", str(self.root), "--check"
        )
        self.assertEqual(stale_res.returncode, 1)
        self.assertIn("stale", stale_res.stderr)

    def test_index_history_rejects_invalid_history_and_deduplicates_artifacts(
        self,
    ) -> None:
        dup_artifact = {
            "path": "README.md",
            "kind": "doc",
            "sha256": "a" * 64,
            "status": "verified",
        }
        write_history_root(
            self.root,
            [valid_event(artifacts=[dup_artifact, dict(dup_artifact)])],
        )
        res = run_script("index-history.py", "--root", str(self.root))
        self.assertEqual(res.returncode, 0, res.stderr)
        idx = json.loads(
            (self.root / "harness" / "history" / "index.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(
            idx["artifacts"]["README.md"]["events"], [FIXED_EVENT_ID]
        )

        # Now write an event with an invalid event_type and verify index-history fails.
        write_history_root(
            self.root,
            [valid_event(event_type="invalid.type")],
        )
        bad_idx = run_script("index-history.py", "--root", str(self.root))
        self.assertEqual(bad_idx.returncode, 1)
        self.assertIn("invalid event history", bad_idx.stderr)

    def test_traversal_task_id_and_invalid_append_options_are_rejected(self) -> None:
        for bad_task_id in ("../../../AGENTS", "/tmp/evil", "a/b", ".."):
            with self.subTest(task_id=bad_task_id):
                res = validate([valid_event(task_id=bad_task_id)])
                self.assertFalse(res.ok)
                self.assertTrue(
                    any("single-component identifier" in e for e in res.errors),
                    res.errors,
                )

        bad_model = self.append("--model-status", "verified")
        self.assertEqual(bad_model.returncode, 2)
        self.assertIn("verified model requires a provider string", bad_model.stderr)

        bad_artifact = self.append("--artifact", "|log")
        self.assertEqual(bad_artifact.returncode, 2)
        self.assertIn("artifact path must not be empty", bad_artifact.stderr)

    def test_index_history_sets_0644_mode_even_under_restrictive_umask(self) -> None:
        import os
        import stat
        import subprocess
        import sys

        index_path = self.root / "harness" / "history" / "index.json"
        index_path.write_text("{}", encoding="utf-8")
        os.chmod(index_path, 0o600)

        code = (
            "import os, subprocess, sys; "
            "os.umask(0o077); "
            "res = subprocess.run([sys.executable, '-B', sys.argv[1], '--root', sys.argv[2]], "
            "capture_output=True, text=True); "
            "raise SystemExit(res.returncode)"
        )
        proc = subprocess.run(
            [sys.executable, "-B", "-c", code, str(SCRIPTS_DIR / "index-history.py"), str(self.root)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(stat.S_IMODE(index_path.stat().st_mode), 0o644)


class TestHashChainAndExternalWitness(unittest.TestCase):
    """Regression tests for B1 tamper-evident hash chain, RFC-6962 Merkle witness, and B6 provenance."""

    def setUp(self) -> None:
        self._tmp = temporary_directory("history-witness-")
        self.base = Path(self._tmp.name)
        self.root = self.base / "ws"
        self.witness = self.base / "external-witness" / "history-witness.jsonl"
        self.history = self.root / "harness" / "history" / "events.jsonl"
        write_history_root(self.root, [valid_event(), second_event()])

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _append(self, *args: str):
        return run_script(
            "append-event.py",
            "--root",
            str(self.root),
            "--type",
            "evidence.recorded",
            "--actor",
            "agent:build",
            "--harness-version",
            "0.2.0",
            "--outcome",
            "completed",
            "--summary",
            "chained test event",
            *args,
        )

    def test_append_chains_events_and_commits_legacy_prefix(self) -> None:
        r1 = self._append("--witness", str(self.witness))
        self.assertEqual(r1.returncode, 0, r1.stderr)
        r2 = self._append("--witness", str(self.witness))
        self.assertEqual(r2.returncode, 0, r2.stderr)

        lines = self.history.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 4)
        ev3 = json.loads(lines[2])
        ev4 = json.loads(lines[3])
        self.assertEqual(ev3["integrity"]["seq"], 3)
        self.assertEqual(ev3["integrity"]["legacy_prefix_lines"], 2)
        self.assertEqual(ev4["integrity"]["seq"], 4)
        self.assertNotIn("legacy_prefix_lines", ev4["integrity"])
        self.assertEqual(ev4["integrity"]["prev_line_sha256"], sha256_text(lines[2]))

        ver = run_script(
            "witness-history.py", "verify", "--root", str(self.root), "--witness", str(self.witness)
        )
        self.assertEqual(ver.returncode, 0, ver.stderr)
        self.assertIn("INTEGRITY: VERIFIED", ver.stdout)
        self.assertIn("local-external-witness", ver.stdout)

    def test_four_tamper_classes_are_100_percent_detected(self) -> None:
        # Append 2 chained events and checkpoint to external witness.
        self.assertEqual(self._append("--witness", str(self.witness)).returncode, 0)
        self.assertEqual(self._append("--witness", str(self.witness)).returncode, 0)
        original = self.history.read_bytes()

        # 1. Edit a single byte of legacy line 1 -> caught by legacy_prefix_sha256 AND witness!
        tampered_legacy = original.replace(b"fixture event", b"fixture evenX", 1)
        self.history.write_bytes(tampered_legacy)
        v1 = run_script("validate-history.py", "--root", str(self.root))
        self.assertEqual(v1.returncode, 1)
        self.assertIn("legacy_prefix_sha256 mismatch", v1.stderr)
        self.history.write_bytes(original)

        # 2. Edit a chained event payload -> caught by entry_sha256 & prev_line_sha256 & witness!
        tampered_chained = original.replace(b"chained test event", b"chained test evenX", 1)
        self.history.write_bytes(tampered_chained)
        v2 = run_script("validate-history.py", "--root", str(self.root))
        self.assertEqual(v2.returncode, 1)
        self.assertIn("entry_sha256 mismatch", v2.stderr)
        self.history.write_bytes(original)

        # 3. Delete / truncate tail event -> caught by external witness!
        lines = original.decode("utf-8").splitlines()
        self.history.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
        v3 = run_script(
            "witness-history.py", "verify", "--root", str(self.root), "--witness", str(self.witness)
        )
        self.assertEqual(v3.returncode, 1)
        self.assertIn("tail truncation/deletion detected", v3.stderr)
        self.history.write_bytes(original)

        # 4. Reorder lines 3 and 4 -> caught by seq/prev_line_sha256/Merkle!
        reordered = [lines[0], lines[1], lines[3], lines[2]]
        self.history.write_text("\n".join(reordered) + "\n", encoding="utf-8")
        v4 = run_script(
            "witness-history.py", "verify", "--root", str(self.root), "--witness", str(self.witness)
        )
        self.assertEqual(v4.returncode, 1)
        self.assertIn("INTEGRITY: TAMPERED", v4.stdout)
        self.history.write_bytes(original)

        # 5. Fork / equivocation (re-chain line 4 with different valid chained event) -> caught by witness!
        self.history.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
        fork_res = self._append("--summary", "forked alternate history")
        self.assertEqual(fork_res.returncode, 0, fork_res.stderr)
        # Structurally valid on its own, but witness catches fork/equivocation!
        self.assertEqual(run_script("validate-history.py", "--root", str(self.root)).returncode, 0)
        v5 = run_script(
            "witness-history.py", "verify", "--root", str(self.root), "--witness", str(self.witness)
        )
        self.assertEqual(v5.returncode, 1)
        self.assertIn("fork/equivocation", v5.stderr)

    def test_witness_rejects_path_inside_workspace(self) -> None:
        inside = self.root / "harness" / "history" / "witness.jsonl"
        res = run_script(
            "witness-history.py", "checkpoint", "--root", str(self.root), "--witness", str(inside)
        )
        self.assertEqual(res.returncode, 2)
        self.assertIn("outside the workspace root", res.stderr)

    def test_human_governance_event_requires_approval_ref(self) -> None:
        bad = run_script(
            "append-event.py",
            "--root",
            str(self.root),
            "--type",
            "harness.activated",
            "--actor",
            "human:alice",
            "--harness-version",
            "0.2.0",
            "--outcome",
            "accepted",
            "--summary",
            "forged activation without approval ref",
        )
        self.assertEqual(bad.returncode, 2)
        self.assertIn("--approval-ref", bad.stderr)

        good = run_script(
            "append-event.py",
            "--root",
            str(self.root),
            "--type",
            "harness.activated",
            "--actor",
            "human:alice",
            "--approval-ref",
            "HUMAN-AUTH-20261201-01",
            "--harness-version",
            "0.2.0",
            "--outcome",
            "accepted",
            "--summary",
            "authorized activation",
        )
        self.assertEqual(good.returncode, 0, good.stderr)
        last = json.loads(self.history.read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(last["provenance"]["human_approval_ref"], "HUMAN-AUTH-20261201-01")

    def test_session_export_populates_verified_model_and_rejects_mismatch(self) -> None:
        sess_file = self.base / "session.json"
        sess_payload = {
            "info": {
                "id": "ses_fixture123",
                "agent": "build",
                "location": {"directory": str(self.root)},
                "model": {"providerID": "google", "id": "gemini-4-neon", "variant": "high"},
                "cost": 0.42,
                "tokens": {"input": 1000, "output": 200, "reasoning": 50, "cache": {"read": 500, "write": 0}},
                "time": {"created": 1000000, "updated": 1012500},
            },
            "messages": [{"type": "assistant", "content": []}],
        }
        sess_file.write_text(json.dumps(sess_payload), encoding="utf-8")

        mismatch = self._append(
            "--session-export", str(sess_file),
            "--model-provider", "google",
            "--model-id", "gemini-4-carbon",
            "--model-status", "verified",
        )
        self.assertEqual(mismatch.returncode, 2)
        self.assertIn("disagree with verified OpenCode session export", mismatch.stderr)

        ok = self._append("--session-export", str(sess_file))
        self.assertEqual(ok.returncode, 0, ok.stderr)
        last = json.loads(self.history.read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(last["model"]["id"], "gemini-4-neon")
        self.assertEqual(last["provenance"]["model_verification_source"], "opencode_session_export")
        self.assertEqual(last["measurements"]["tokens_total_policy"]["value"], 1250)
        self.assertEqual(last["measurements"]["cost_usd"]["value"], 0.42)
        self.assertTrue(last["provenance"]["session_location_match"])
        self.assertFalse(last["provenance"]["canonical_root_match"])

    def test_ws1_patch02_semver_validation_and_session_location_provenance(self) -> None:
        # 1. history_validation enforces strict SemVer 2.0.0 format only (never checking against latest_snapshot).
        for bad_ver in (
            "not-a-version",
            "0.4",
            "v0.4.0",
            "1.2.3.4",
            "0.4.0\n",
            " 0.4.0",
            "01.02.03",
            "0.04.01",
            "0.4.1-.",
            "0.4.1+..",
        ):
            with self.subTest(bad_ver=bad_ver):
                res = validate([valid_event(harness_version=bad_ver)])
                self.assertFalse(res.ok)
                self.assertTrue(any("valid semver" in e for e in res.errors), res.errors)

        # Invalid provenance field types for new WS1 Patch 02 fields are rejected.
        for bad_prov in (
            {"session_location_match": "yes"},
            {"active_baseline_version": 123},
            {"harness_version_override": "true"},
        ):
            with self.subTest(bad_prov=bad_prov):
                res = validate([valid_event(provenance=bad_prov)])
                self.assertFalse(res.ok)

        # Real workspace history (56+ events across v0.1.0..v0.4.0) must still validate cleanly.
        real_res = history_validation.validate_history_file(
            WORKSPACE_ROOT / "harness" / "history" / "events.jsonl", SCHEMA
        )
        self.assertTrue(real_res.ok, real_res.errors)

        # 2. append-event.py validates session_location (symlinks, relative, .., NUL, blank/missing fail closed),
        #    while preserving session_location=None events without --session-id/--session-export.
        spec = importlib.util.spec_from_file_location("append_ev_p02", SCRIPTS_DIR / "append-event.py")
        assert spec and spec.loader
        ae = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ae)

        # Direct _path_within_root edge cases
        outside_dir = self.base / "outside_dir"
        outside_dir.mkdir()
        sym_escape = self.root / "sym_out"
        sym_escape.symlink_to(outside_dir)
        sym_in = outside_dir / "sym_in"
        sym_in.symlink_to(self.root)
        self.assertFalse(ae._path_within_root(str(sym_escape), self.root))
        self.assertFalse(ae._path_within_root(str(sym_in), self.root))
        self.assertFalse(ae._path_within_root("worktrees/foo", self.root))
        self.assertFalse(ae._path_within_root(str(self.root / ".." / "outside_dir"), self.root))
        self.assertFalse(ae._path_within_root(str(self.root) + "\x00/foo", self.root))

        orig_canon = ae.CANONICAL_WORKSPACE_ROOT
        try:
            ae.CANONICAL_WORKSPACE_ROOT = self.root.resolve()
            args_base = ae.build_parser().parse_args(
                [
                    "--root", str(self.root),
                    "--type", "evidence.recorded",
                    "--actor", "agent:build",
                    "--harness-version", "0.4.0",
                    "--outcome", "completed",
                    "--summary", "provenance test",
                ]
            )
            existing = history_validation.validate_history_file(self.history, SCHEMA)
            raw_text = self.history.read_text(encoding="utf-8")

            # (a) session_location outside canonical root (e.g. /home/user or prefix sibling) -> False!
            for bad_loc in (str(self.base), str(self.root) + "-sibling"):
                ev_bad = ae.build_event(
                    args_base, self.root, SCHEMA, existing, raw_text, 3,
                    session_telemetry={"session_id": "ses_out", "session_location": bad_loc, "model": None, "measurements": {}},
                )
                self.assertFalse(ev_bad["provenance"]["canonical_root_match"])
                self.assertFalse(ev_bad["provenance"]["session_location_match"])

            # (b) session_telemetry present but missing/blank session_location -> MUST fail closed!
            for blank_loc in (None, "", "   "):
                ev_blank = ae.build_event(
                    args_base, self.root, SCHEMA, existing, raw_text, 3,
                    session_telemetry={"session_id": "ses_blank", "session_location": blank_loc, "model": None, "measurements": {}},
                )
                self.assertIsNone(ev_blank["provenance"]["session_location"])
                self.assertFalse(ev_blank["provenance"]["canonical_root_match"])
                self.assertFalse(ev_blank["provenance"]["session_location_match"])

            # (c) session_location equal to or inside canonical root -> True!
            sub_dir = self.root / "worktrees" / "org__repo"
            sub_dir.mkdir(parents=True)
            for ok_loc in (str(self.root), str(sub_dir)):
                ev_ok = ae.build_event(
                    args_base, self.root, SCHEMA, existing, raw_text, 3,
                    session_telemetry={"session_id": "ses_in", "session_location": ok_loc, "model": None, "measurements": {}},
                )
                self.assertTrue(ev_ok["provenance"]["canonical_root_match"])
                self.assertTrue(ev_ok["provenance"]["session_location_match"])

            # (d) No --session-id/--session-export (session_telemetry=None) -> preserves root match without breaking.
            ev_none = ae.build_event(args_base, self.root, SCHEMA, existing, raw_text, 3, session_telemetry=None)
            self.assertTrue(ev_none["provenance"]["canonical_root_match"])
            self.assertIsNone(ev_none["provenance"]["session_location_match"])
        finally:
            ae.CANONICAL_WORKSPACE_ROOT = orig_canon

        # 3. End-to-end CLI --session-export test with out-of-root location and blank location.
        for fname, loc_val in (("sess_out.json", str(self.base)), ("sess_blank.json", "   ")):
            sf = self.base / fname
            sf.write_text(
                json.dumps({"info": {"id": "ses_cli_loc", "location": {"directory": loc_val}}, "messages": []}),
                encoding="utf-8",
            )
            res_cli = self._append("--session-export", str(sf))
            self.assertEqual(res_cli.returncode, 0, res_cli.stderr)
            ev_cli = json.loads(self.history.read_text(encoding="utf-8").splitlines()[-1])
            self.assertFalse(ev_cli["provenance"]["session_location_match"])
            self.assertFalse(ev_cli["provenance"]["canonical_root_match"])
            if loc_val == "   ":
                self.assertIsNone(ev_cli["provenance"]["session_location"])

    def test_ws1_patch02_harness_version_checked_against_active_baseline(self) -> None:
        # Without any baseline snapshot in temp root: valid semver succeeds with active_baseline_version=None,
        # and invalid semver fails.
        no_snap_ok = self._append("--harness-version", "0.2.0")
        self.assertEqual(no_snap_ok.returncode, 0, no_snap_ok.stderr)
        ev_no_snap = json.loads(self.history.read_text(encoding="utf-8").splitlines()[-1])
        self.assertIsNone(ev_no_snap["provenance"]["active_baseline_version"])
        self.assertFalse(ev_no_snap["provenance"]["harness_version_override"])

        bad_sem = self._append("--harness-version", "not-semver")
        self.assertEqual(bad_sem.returncode, 2)
        self.assertIn("valid semver", bad_sem.stderr)

        # Now install HARNESS_v0.4.0 baseline snapshot inside self.root.
        build_snapshot(
            self.root / "harness" / "baseline" / "HARNESS_v0.4.0",
            files={"AGENTS.md": "# Guidance\n"},
            version="0.4.0",
        )
        before = self.history.read_bytes()

        # Both older (0.3.0) and newer (0.4.1) versions on normal event MUST fail without override.
        for mismatched in ("0.3.0", "0.4.1"):
            res_m = self._append("--harness-version", mismatched)
            self.assertEqual(res_m.returncode, 2)
            self.assertIn("disagrees with active baseline snapshot '0.4.0'", res_m.stderr)
            self.assertEqual(self.history.read_bytes(), before)

        # Exact active version 0.4.0 succeeds and records active_baseline_version.
        exact = self._append("--harness-version", "0.4.0")
        self.assertEqual(exact.returncode, 0, exact.stderr)
        ev_exact = json.loads(self.history.read_text(encoding="utf-8").splitlines()[-1])
        self.assertEqual(ev_exact["provenance"]["active_baseline_version"], "0.4.0")
        self.assertFalse(ev_exact["provenance"]["harness_version_override"])

        # Explicit --allow-historical-version override succeeds and records override=True.
        override = self._append("--harness-version", "0.3.0", "--allow-historical-version")
        self.assertEqual(override.returncode, 0, override.stderr)
        ev_over = json.loads(self.history.read_text(encoding="utf-8").splitlines()[-1])
        self.assertTrue(ev_over["provenance"]["harness_version_override"])
        self.assertEqual(ev_over["provenance"]["active_baseline_version"], "0.4.0")

        # harness.baseline.created enforces strict SemVer 2.0.0 precedence:
        # 0.4.1-rc1 > 0.4.0 and 0.4.1 > 0.4.0 succeed; 0.4.0-rc1 < 0.4.0, 0.4.0+build1 == 0.4.0, and 0.3.0 fail!
        for ok_new_ver in ("0.4.1-rc1", "0.4.1"):
            res_new = run_script(
                "append-event.py", "--root", str(self.root),
                "--type", "harness.baseline.created", "--actor", "agent:build",
                "--harness-version", ok_new_ver, "--outcome", "completed", "--summary", f"mint {ok_new_ver}",
            )
            self.assertEqual(res_new.returncode, 0, res_new.stderr)
        for bad_new_ver in ("0.3.0", "0.4.0-rc1", "0.4.0+build1"):
            res_old = run_script(
                "append-event.py", "--root", str(self.root),
                "--type", "harness.baseline.created", "--actor", "agent:build",
                "--harness-version", bad_new_ver, "--outcome", "completed", "--summary", f"bad {bad_new_ver}",
            )
            self.assertEqual(res_old.returncode, 2, msg=f"expected rejection for {bad_new_ver}")

        # correction.recorded allows target event's historical version (FIXED_EVENT_ID has 0.1.1),
        # while rejecting an unrelated stale version (0.2.0) without --allow-historical-version.
        corr_ok = run_script(
            "append-event.py", "--root", str(self.root),
            "--type", "correction.recorded", "--correction-of", FIXED_EVENT_ID,
            "--actor", "agent:build", "--harness-version", "0.1.1",
            "--outcome", "completed", "--summary", "correct 0.1.1 event",
        )
        self.assertEqual(corr_ok.returncode, 0, corr_ok.stderr)
        corr_bad = run_script(
            "append-event.py", "--root", str(self.root),
            "--type", "correction.recorded", "--correction-of", FIXED_EVENT_ID,
            "--actor", "agent:build", "--harness-version", "0.2.0",
            "--outcome", "completed", "--summary", "wrong version correction",
        )
        self.assertEqual(corr_bad.returncode, 2)


if __name__ == "__main__":
    unittest.main()
