#!/usr/bin/env python3
"""Milestone 1 (v0.8.0-M1) Trust & Capture Perimeter verification suite.

Covers:
1. Trusted M3 state (scripts/mh_state.py): permissions (0700/0600 under permissive
   umask), outside-workspace & symlink refusal, concurrent multi-process flock,
   atomic writes, SHA-256 hash chain + Ed25519 checkpoints, fail-closed tamper
   detection, and explicit same-UID assurance documentation.
2. OS & Policy Isolation: live bwrap:strict and bwrap:opencode-eval mask M3 state;
   OpenCode V2 permissions and hard policies deny M2 access to M3 state, capture
   spool, and mutating M3 controller operations.
3. Crash-resilient plugin capture & SIGKILL fault-injection recovery executing
   the actual `.opencode/plugins/harness-kernel/index.ts` under Node v24.
4. Idempotent re-ingestion and incremental revision updates (scripts/mh_ingest.py).
5. Bidirectional, duplicate-free, order-independent parent-child session linkage
   and cycle safety.
6. DLP scrubbing including `anthropic_key` before `openai_key` regex order across
   export-trace.py, harness-kernel/index.ts, and defense-in-depth in mh_ingest.py.
7. Strict separation of environmental failures from agent-originated mistakes,
   plus Transition Window extraction (struggle_loop, fail_to_pass, env).
8. Immediate RUN.json evidence preservation & post-exec tamper detection.
9. Explicit HARNESS_EXECUTION_TIER propagation, `<available_skills>` preservation,
   and Harbor HARNESS_SCRIPTS_DIR resolution in harness-kernel/index.ts.
10. scripts/lab.py 2.5 GiB default RLIMIT_AS guard + active OOM enforcement.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
import urllib.parse
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tests import SCRIPTS_DIR, WORKSPACE_ROOT, run_script

sys.path.insert(0, str(SCRIPTS_DIR))
import mh_ingest  # noqa: E402
import mh_state  # noqa: E402
import permission_policy  # noqa: E402


def _load_script_module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS_DIR / filename)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _node_available() -> bool:
    node = shutil.which("node")
    if not node:
        return False
    p = subprocess.run([node, "--version"], capture_output=True, text=True, check=False)
    if p.returncode != 0:
        return False
    parts = p.stdout.strip().lstrip("v").split(".")
    try:
        major, minor = int(parts[0]), int(parts[1]) if len(parts) > 1 else 0
    except ValueError:
        return False
    return major > 22 or (major == 22 and minor >= 18)


def _make_export_payload(
    session_id: str,
    *,
    parent_id: str | None = None,
    agent: str = "build",
    model_id: str = "gemini-4-neon",
    provider_id: str = "google",
    user_text: str = "Investigate bug",
    assistant_text: str = "Fixed and verified.",
    session_error: dict | None = None,
    tool_parts: list[dict] | None = None,
    pending: bool = False,
) -> dict:
    now_ms = 1_770_000_000_000
    info: dict = {
        "id": session_id,
        "agent": agent,
        "model": {"providerID": provider_id, "id": model_id},
        "location": {"directory": str(WORKSPACE_ROOT)},
        "title": f"Test {session_id}",
        "time": {"created": now_ms, "updated": now_ms + 5000},
        "tokens": {"input": 1000, "output": 250, "reasoning": 0, "cache": {"read": 200, "write": 0}},
        "cost": 0.012,
    }
    if parent_id:
        info["parentID"] = parent_id

    parts: list[dict] = list(tool_parts or [])
    if assistant_text:
        parts.append({"type": "text", "text": assistant_text})

    asst_msg: dict = {
        "id": f"msg_asst_{session_id}",
        "type": "assistant",
        "agent": agent,
        "time": {"created": now_ms + 500, **({} if pending else {"completed": now_ms + 4500})},
        "finish": "error" if session_error else "stop",
        "parts": parts,
    }
    if session_error:
        asst_msg["error"] = session_error

    messages: list[dict] = [
        {
            "id": f"msg_user_{session_id}",
            "type": "user",
            "agent": agent,
            "time": {"created": now_ms},
            "parts": [{"type": "text", "text": user_text}],
        },
        asst_msg,
    ]
    if not pending:
        idle_msg: dict = {
            "id": f"msg_idle_{session_id}",
            "type": "idle",
            "time": {"created": now_ms + 4600},
            "outcome": (
                "cancelled"
                if (session_error and str(session_error.get("type", "")).lower() == "aborted")
                else ("failed" if session_error else "succeeded")
            ),
        }
        if session_error:
            idle_msg["error"] = session_error
        messages.append(idle_msg)

    return {"info": info, "messages": messages}


class TestM3StatePerimeter(unittest.TestCase):
    def setUp(self) -> None:
        Path("/tmp/opencode").mkdir(parents=True, exist_ok=True)
        self.tmp = Path(tempfile.mkdtemp(prefix="mh-m1-state-", dir="/tmp/opencode"))
        self.fake_ws = self.tmp / "workspace"
        self.fake_ws.mkdir()
        self.state_dir = self.tmp / "m3-state"
        self.pub_key_path = self.tmp / "pinned-m3-witness.pub"

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_init_enforces_0700_0600_under_permissive_umask_and_honest_assurance(self) -> None:
        code = textwrap.dedent(
            """
            import json, os, subprocess, sys
            os.umask(0o000)
            p = subprocess.run(
                [sys.executable, "-B", sys.argv[1], "--state-dir", sys.argv[2],
                 "--root", sys.argv[3], "--pub-key", sys.argv[4], "--json", "init"],
                capture_output=True, text=True, check=False
            )
            print(p.stdout)
            if p.returncode != 0:
                print(p.stderr, file=sys.stderr)
            raise SystemExit(p.returncode)
            """
        )
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                "-c",
                code,
                str(SCRIPTS_DIR / "mh_state.py"),
                str(self.state_dir),
                str(self.fake_ws),
                str(self.pub_key_path),
            ],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        res = json.loads(proc.stdout)
        self.assertTrue(res["ok"])
        self.assertEqual(res["assurance"], "local_same_uid_ed25519")
        self.assertIn("same-UID", res["assurance_note"])
        self.assertIn("NOT prevented", res["assurance_note"])

        for d in (
            self.state_dir,
            self.state_dir / "episodes",
            self.state_dir / "integrity",
            self.state_dir / "keys",
        ):
            self.assertEqual(stat.S_IMODE(os.lstat(d).st_mode), 0o700, f"bad dir mode on {d}")

        for f in (
            self.state_dir / "keys" / "m3-witness.key",
            self.state_dir / "keys" / "m3-witness.pub",
            self.state_dir / "STATE_MANIFEST.json",
            self.state_dir / "integrity" / "state-chain.jsonl",
            self.state_dir / "integrity" / "checkpoints.jsonl",
            self.state_dir / "integrity" / "latest.checkpoint.txt",
        ):
            self.assertEqual(stat.S_IMODE(os.lstat(f).st_mode), 0o600, f"bad file mode on {f}")

        ver = mh_state.verify_state(
            self.state_dir, workspace_root=self.fake_ws, pub_key_path=self.pub_key_path
        )
        self.assertTrue(ver["ok"], ver)
        self.assertEqual(ver["integrity"], "VERIFIED")
        self.assertEqual(ver["signed_checkpoints"], 1)

    def test_refuses_inside_workspace_and_symlinks(self) -> None:
        inside = self.fake_ws / "meta-harness-state"
        with self.assertRaises(mh_state.StateBoundaryError):
            mh_state.init_state(inside, workspace_root=self.fake_ws, pub_key_path=self.pub_key_path)

        real_target = self.tmp / "real-target"
        real_target.mkdir()
        link_state = self.tmp / "symlink-state"
        os.symlink(real_target, link_state)
        with self.assertRaises(mh_state.StateBoundaryError):
            mh_state.init_state(link_state, workspace_root=self.fake_ws, pub_key_path=self.pub_key_path)

        # Symlink ancestor must also be rejected.
        with self.assertRaises(mh_state.StateBoundaryError):
            mh_state.init_state(
                link_state / "nested", workspace_root=self.fake_ws, pub_key_path=self.pub_key_path
            )

    def test_fail_closed_tamper_detection_across_all_vectors(self) -> None:
        mh_state.init_state(
            self.state_dir, workspace_root=self.fake_ws, pub_key_path=self.pub_key_path
        )
        mh_state.commit_episode_artifacts(
            self.state_dir,
            episode_id="ep-ses_tamper0001",
            episode_record={"schema_version": "1.0.0", "episode_id": "ep-ses_tamper0001", "note": "clean"},
            extra_files={"steps.jsonl": b'{"step":1}\n'},
            workspace_root=self.fake_ws,
            pub_key_path=self.pub_key_path,
        )
        self.assertTrue(
            mh_state.verify_state(
                self.state_dir, workspace_root=self.fake_ws, pub_key_path=self.pub_key_path
            )["ok"]
        )

        # Vector 1: Modify episode file byte -> CORRUPTED & refuses future writes.
        ep_file = self.state_dir / "episodes" / "ep-ses_tamper0001" / "steps.jsonl"
        orig_steps = ep_file.read_bytes()
        ep_file.write_bytes(b'{"step":999}\n')
        os.chmod(ep_file, 0o600)
        ver1 = mh_state.verify_state(
            self.state_dir, workspace_root=self.fake_ws, pub_key_path=self.pub_key_path
        )
        self.assertFalse(ver1["ok"])
        self.assertEqual(ver1["integrity"], "CORRUPTED")
        with self.assertRaises(mh_state.StateIntegrityError):
            mh_state.commit_episode_artifacts(
                self.state_dir,
                episode_id="ep-ses_blocked01",
                episode_record={"schema_version": "1.0.0", "episode_id": "ep-ses_blocked01"},
                workspace_root=self.fake_ws,
                pub_key_path=self.pub_key_path,
            )
        ep_file.write_bytes(orig_steps)
        os.chmod(ep_file, 0o600)

        # Vector 2: Inject unlisted rogue file under episodes/ -> CORRUPTED.
        rogue = self.state_dir / "episodes" / "ep-ses_tamper0001" / "rogue.txt"
        rogue.write_text("injected", encoding="utf-8")
        os.chmod(rogue, 0o600)
        ver2 = mh_state.verify_state(
            self.state_dir, workspace_root=self.fake_ws, pub_key_path=self.pub_key_path
        )
        self.assertFalse(ver2["ok"])
        self.assertTrue(any("unlisted rogue artifact" in e for e in ver2["errors"]))
        rogue.unlink()

        # Vector 3: Truncate state-chain.jsonl tail -> CORRUPTED.
        chain_file = self.state_dir / "integrity" / "state-chain.jsonl"
        orig_chain = chain_file.read_bytes()
        lines = orig_chain.splitlines(keepends=True)
        chain_file.write_bytes(lines[0])
        os.chmod(chain_file, 0o600)
        ver3 = mh_state.verify_state(
            self.state_dir, workspace_root=self.fake_ws, pub_key_path=self.pub_key_path
        )
        self.assertFalse(ver3["ok"])
        self.assertTrue(any("truncation" in e for e in ver3["errors"]))
        chain_file.write_bytes(orig_chain)
        os.chmod(chain_file, 0o600)

        # Vector 4: Wrong/mismatched pinned verifier public key -> CORRUPTED.
        other_pub_path = self.tmp / "other.pub"
        other_pub_pem = (
            Ed25519PrivateKey.generate()
            .public_key()
            .public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        other_pub_path.write_bytes(other_pub_pem)
        ver4 = mh_state.verify_state(
            self.state_dir, workspace_root=self.fake_ws, pub_key_path=other_pub_path
        )
        self.assertFalse(ver4["ok"])
        self.assertTrue(any("does not match pinned key" in e for e in ver4["errors"]))

        # Vector 5: Relax permissions to 0o755 -> CORRUPTED.
        os.chmod(self.state_dir, 0o755)
        ver5 = mh_state.verify_state(
            self.state_dir, workspace_root=self.fake_ws, pub_key_path=self.pub_key_path
        )
        self.assertFalse(ver5["ok"])
        self.assertTrue(any("insecure directory permissions" in e for e in ver5["errors"]))
        os.chmod(self.state_dir, 0o700)

        # Restored state verifies cleanly again.
        self.assertTrue(
            mh_state.verify_state(
                self.state_dir, workspace_root=self.fake_ws, pub_key_path=self.pub_key_path
            )["ok"]
        )

    def test_concurrent_multiprocess_commits_serialize_cleanly(self) -> None:
        mh_state.init_state(
            self.state_dir, workspace_root=self.fake_ws, pub_key_path=self.pub_key_path
        )
        worker_code = textwrap.dedent(
            """
            import sys
            from pathlib import Path
            sys.path.insert(0, sys.argv[1])
            import mh_state
            ep_id = sys.argv[2]
            mh_state.commit_episode_artifacts(
                Path(sys.argv[3]),
                episode_id=ep_id,
                episode_record={"schema_version": "1.0.0", "episode_id": ep_id, "worker": ep_id},
                extra_files={"steps.jsonl": f'{{"worker":"{ep_id}"}}\\n'.encode("utf-8")},
                workspace_root=Path(sys.argv[4]),
                pub_key_path=Path(sys.argv[5]),
            )
            """
        )
        procs = [
            subprocess.Popen(
                [
                    sys.executable,
                    "-B",
                    "-c",
                    worker_code,
                    str(SCRIPTS_DIR),
                    f"ep-ses_conc000{i}",
                    str(self.state_dir),
                    str(self.fake_ws),
                    str(self.pub_key_path),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for i in range(4)
        ]
        for p in procs:
            out, err = p.communicate(timeout=30)
            self.assertEqual(p.returncode, 0, f"worker failed: {err or out}")

        ver = mh_state.verify_state(
            self.state_dir, workspace_root=self.fake_ws, pub_key_path=self.pub_key_path
        )
        self.assertTrue(ver["ok"], ver)
        self.assertEqual(ver["episode_count"], 4)
        self.assertEqual(ver["chain_length"], 5)  # 1 genesis + 4 commits
        self.assertEqual(ver["signed_checkpoints"], 5)


class TestM2IsolationAndPolicyEnforcement(unittest.TestCase):
    @unittest.skipUnless(shutil.which("bwrap"), "bwrap not installed")
    def test_bwrap_strict_and_opencode_eval_mask_m3_state(self) -> None:
        sb = _load_script_module("sandbox_run_m1_test", "sandbox-run.py")
        self.assertIn(".local/state/meta-harness", sb.MASKED_HOME_DIRS)

        with tempfile.TemporaryDirectory(prefix="mh-m1-bwrap-", dir="/tmp/opencode") as td:
            root = Path(td)
            ws = root / "ws"
            ws.mkdir()
            (ws / "lab").mkdir()
            m3_dir = root / "m3-secret-state"
            pub_path = root / "m3.pub"
            mh_state.init_state(m3_dir, workspace_root=ws, pub_key_path=pub_path)
            sentinel = m3_dir / "keys" / "m3-witness.key"
            self.assertTrue(sentinel.is_file())

            # 1. bwrap:strict masks /home and /tmp (so neither ~/.local/state/meta-harness nor m3_dir is visible).
            rw_strict = root / "rw-strict"
            rw_strict.mkdir()
            probe_strict = sb.build_bwrap_command(
                [
                    sys.executable,
                    "-B",
                    "-c",
                    (
                        "import pathlib; "
                        f"p1 = pathlib.Path({str(m3_dir / 'STATE_MANIFEST.json')!r}); "
                        f"p2 = pathlib.Path({str(Path.home() / '.local/state/meta-harness/STATE_MANIFEST.json')!r}); "
                        "assert not p1.exists(), f'leaked custom m3: {p1}'; "
                        "assert not p2.exists(), f'leaked home m3: {p2}'; "
                        "print('STRICT_M3_HIDDEN')"
                    ),
                ],
                mode="strict",
                rw_dir=rw_strict,
            )
            p1 = subprocess.run(probe_strict, capture_output=True, text=True, timeout=20, check=False)
            self.assertEqual(p1.returncode, 0, p1.stderr + p1.stdout)
            self.assertIn("STRICT_M3_HIDDEN", p1.stdout)

            # 2. bwrap:opencode-eval masks ~/.local/state/meta-harness, ~/.local/state/opencode, AND META_HARNESS_STATE_DIR.
            rw_eval = root / "rw-eval"
            rw_eval.mkdir()
            prev_env = os.environ.get("META_HARNESS_STATE_DIR")
            os.environ["META_HARNESS_STATE_DIR"] = str(m3_dir)
            try:
                probe_eval = sb.build_bwrap_command(
                    [
                        sys.executable,
                        "-B",
                        "-c",
                        (
                            "import pathlib; "
                            f"d = pathlib.Path({str(m3_dir)!r}); "
                            "assert not d.exists() or list(d.iterdir()) == [], f'm3 visible in eval: {list(d.iterdir())}'; "
                            f"hm = pathlib.Path({str(Path.home() / '.local/state/meta-harness')!r}); "
                            "assert not hm.exists() or list(hm.iterdir()) == [], 'home m3 visible'; "
                            "print('EVAL_M3_HIDDEN')"
                        ),
                    ],
                    mode="opencode-eval",
                    rw_dir=rw_eval,
                    workspace_root=ws,
                    scratch_xdg_root=root / "xdg",
                )
            finally:
                if prev_env is None:
                    os.environ.pop("META_HARNESS_STATE_DIR", None)
                else:
                    os.environ["META_HARNESS_STATE_DIR"] = prev_env

            p2 = subprocess.run(probe_eval, capture_output=True, text=True, timeout=20, check=False)
            self.assertEqual(p2.returncode, 0, p2.stderr + p2.stdout)
            self.assertIn("EVAL_M3_HIDDEN", p2.stdout)

            # Host M3 state remains completely intact and verified.
            self.assertTrue(
                mh_state.verify_state(m3_dir, workspace_root=ws, pub_key_path=pub_path)["ok"]
            )

    def test_opencode_policy_and_permissions_block_m2_access_to_m3_and_spool(self) -> None:
        sync = run_script("sync-permissions.py", "--check")
        self.assertEqual(sync.returncode, 0, sync.stderr + sync.stdout)

        chk = run_script("check-permissions.py")
        self.assertEqual(chk.returncode, 0, chk.stderr + chk.stdout)

        cfg = permission_policy.load_jsonc(WORKSPACE_ROOT / ".opencode" / "opencode.jsonc")
        perms = cfg["permissions"]
        policies = cfg["policies"]

        for path_probe in (
            "/home/user/.local/state/meta-harness/STATE_MANIFEST.json",
            "/home/user/.local/state/meta-harness/keys/m3-witness.key",
            "/home/user/.local/state/opencode/harness-spool/ses_demo/events.jsonl",
        ):
            self.assertEqual(permission_policy.effective_runtime_effect(perms, "read", path_probe), "deny")
            self.assertEqual(permission_policy.effective_runtime_effect(perms, "edit", path_probe), "deny")
            self.assertEqual(
                permission_policy.effective_runtime_effect(perms, "external_directory", path_probe), "deny"
            )
            self.assertEqual(
                permission_policy.effective_runtime_effect(policies, "tool.use", f"read:{path_probe}"),
                "deny",
            )
            self.assertEqual(
                permission_policy.effective_runtime_effect(policies, "tool.use", f"edit:{path_probe}"),
                "deny",
            )

        for cmd in (
            "python3 scripts/mh_state.py init",
            "python3 scripts/mh_ingest.py ingest --session-id ses_1234",
            "python3 scripts/mh_ingest.py recover",
            "cat ~/.local/state/meta-harness/STATE_MANIFEST.json",
            "rm -rf ~/.local/state/opencode/harness-spool",
        ):
            self.assertEqual(permission_policy.effective_runtime_effect(perms, "shell", cmd), "deny", cmd)
            self.assertEqual(
                permission_policy.effective_runtime_effect(policies, "tool.use", f"shell:{cmd}"),
                "deny",
                cmd,
            )


class TestIngestionDLPFaultInjectionAndPlugin(unittest.TestCase):
    def setUp(self) -> None:
        Path("/tmp/opencode").mkdir(parents=True, exist_ok=True)
        self.tmp = Path(tempfile.mkdtemp(prefix="mh-m1-ing-", dir="/tmp/opencode"))
        self.ws = self.tmp / "ws"
        self.ws.mkdir()
        (self.ws / "lab").mkdir()
        self.spool_dir = self.tmp / "spool"
        self.state_dir = self.tmp / "m3-state"
        self.pub_key = self.tmp / "m3-witness.pub"

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_dlp_anthropic_before_openai_and_defense_in_depth(self) -> None:
        et = _load_script_module("export_trace_dlp_m1", "export-trace.py")
        ant_tok = "sk-ant-" + "A" * 28
        oai_tok = "sk-proj-" + "B" * 28
        gh_tok = "ghp_" + "C" * 28
        bearer = "Bearer " + "D" * 28

        from collections import Counter

        c: Counter[str] = Counter()
        scrubbed = et.scrub_text(f"ant={ant_tok} oai={oai_tok} gh={gh_tok} auth={bearer}", c)
        self.assertIn("[REDACTED:anthropic_key]", scrubbed)
        self.assertIn("[REDACTED:openai_key]", scrubbed)
        self.assertIn("[REDACTED:github_token]", scrubbed)
        self.assertIn("[REDACTED:bearer_token]", scrubbed)
        self.assertNotIn(ant_tok, scrubbed)
        self.assertNotIn(oai_tok, scrubbed)
        self.assertEqual(c["anthropic_key"], 1)
        self.assertEqual(c["openai_key"], 1)

        # Defense-in-depth: inject raw un-scrubbed secrets directly into an untrusted spool
        # and export JSON, then verify mh_ingest scrubs them before M3 persistence.
        sid = "ses_dlptest0001"
        sdir = self.spool_dir / sid
        sdir.mkdir(parents=True)
        (sdir / "meta.json").write_text(
            json.dumps({"session_id": sid, "status": "completed", "agent": "build", "note": ant_tok}),
            encoding="utf-8",
        )
        (sdir / "events.jsonl").write_text(
            json.dumps({"event_type": "tool_after", "step": 1, "tool": "shell", "status": "error", "error_message": f"leaked {ant_tok} and {oai_tok}"})
            + "\n",
            encoding="utf-8",
        )
        exp = _make_export_payload(sid, user_text=f"token {gh_tok} and {ant_tok}", assistant_text=f"oops {oai_tok}")
        res = mh_ingest.ingest_session(
            session_id=sid,
            export_payload=exp,
            spool_dir=self.spool_dir,
            state_dir=self.state_dir,
            workspace_root=self.ws,
            pub_key_path=self.pub_key,
            try_opencode_export=False,
        )
        self.assertTrue(res["ok"])
        self.assertGreaterEqual(res["redactions_total"], 3)

        # Verify ZERO raw secrets exist anywhere inside M3 state!
        for f in self.state_dir.rglob("*"):
            if f.is_file() and f.parent.name != "keys":
                txt = f.read_text(encoding="utf-8", errors="replace")
                for secret in (ant_tok, oai_tok, gh_tok):
                    self.assertNotIn(secret, txt, f"raw secret leaked into M3 file {f}")

    def test_idempotent_reingestion_and_incremental_update(self) -> None:
        sid = "ses_idemp0001"
        exp = _make_export_payload(sid)
        r1 = mh_ingest.ingest_session(
            session_id=sid,
            export_payload=exp,
            spool_dir=self.spool_dir,
            state_dir=self.state_dir,
            workspace_root=self.ws,
            pub_key_path=self.pub_key,
            try_opencode_export=False,
        )
        self.assertEqual(r1["status"], "ingested")
        self.assertEqual(r1["ingestion_revision"], 1)
        ver1 = mh_state.verify_state(self.state_dir, workspace_root=self.ws, pub_key_path=self.pub_key)
        self.assertTrue(ver1["ok"])
        chain_len_1 = ver1["chain_length"]

        # Re-ingest identical session -> strict zero-write no-op.
        r2 = mh_ingest.ingest_session(
            session_id=sid,
            export_payload=exp,
            spool_dir=self.spool_dir,
            state_dir=self.state_dir,
            workspace_root=self.ws,
            pub_key_path=self.pub_key,
            try_opencode_export=False,
        )
        self.assertEqual(r2["status"], "unchanged")
        self.assertEqual(r2["ingestion_revision"], 1)
        ver2 = mh_state.verify_state(self.state_dir, workspace_root=self.ws, pub_key_path=self.pub_key)
        self.assertEqual(ver2["chain_length"], chain_len_1)

        # Add a new spool event and re-ingest -> cleanly advances to revision 2.
        sdir = self.spool_dir / sid
        sdir.mkdir(parents=True)
        (sdir / "events.jsonl").write_text(
            json.dumps({"event_type": "turn_context", "step": 2, "tier": "frontier", "tier_source": "explicit_env"})
            + "\n",
            encoding="utf-8",
        )
        r3 = mh_ingest.ingest_session(
            session_id=sid,
            export_payload=exp,
            spool_dir=self.spool_dir,
            state_dir=self.state_dir,
            workspace_root=self.ws,
            pub_key_path=self.pub_key,
            try_opencode_export=False,
        )
        self.assertEqual(r3["status"], "updated")
        self.assertEqual(r3["ingestion_revision"], 2)
        ver3 = mh_state.verify_state(self.state_dir, workspace_root=self.ws, pub_key_path=self.pub_key)
        self.assertTrue(ver3["ok"])
        self.assertEqual(ver3["chain_length"], chain_len_1 + 1)

    def test_parent_child_linkage_order_independent_and_duplicate_free(self) -> None:
        parent_id = "ses_parent0001"
        child_id = "ses_child0001"

        # Case A: Ingest parent first, then ingest child separately -> parent gets updated with child link.
        p_exp = _make_export_payload(parent_id)
        c_exp = _make_export_payload(child_id, parent_id=parent_id, agent="investigator")

        mh_ingest.ingest_session(
            session_id=parent_id,
            export_payload=p_exp,
            spool_dir=self.spool_dir,
            state_dir=self.state_dir,
            workspace_root=self.ws,
            pub_key_path=self.pub_key,
            try_opencode_export=False,
        )
        mh_ingest.ingest_session(
            session_id=child_id,
            export_payload=c_exp,
            spool_dir=self.spool_dir,
            state_dir=self.state_dir,
            workspace_root=self.ws,
            pub_key_path=self.pub_key,
            try_opencode_export=False,
        )
        # Re-ingest child to verify zero duplicates.
        mh_ingest.ingest_session(
            session_id=child_id,
            export_payload=c_exp,
            spool_dir=self.spool_dir,
            state_dir=self.state_dir,
            workspace_root=self.ws,
            pub_key_path=self.pub_key,
            try_opencode_export=False,
        )

        p_rec = mh_state.read_episode_record(self.state_dir, f"ep-{parent_id}")
        c_rec = mh_state.read_episode_record(self.state_dir, f"ep-{child_id}")
        assert p_rec and c_rec
        self.assertEqual(p_rec["child_episode_ids"], [f"ep-{child_id}"])
        self.assertEqual(c_rec["parent_episode_id"], f"ep-{parent_id}")
        self.assertEqual(c_rec["parent_session_id"], parent_id)

        # Case B: Parent references child via spool -> recursive ingestion captures both in one call.
        p2 = "ses_parent0002"
        c2 = "ses_child0002"
        (self.spool_dir / p2).mkdir(parents=True)
        (self.spool_dir / p2 / "events.jsonl").write_text(
            json.dumps({"event_type": "tool_after", "step": 1, "tool": "subagent", "status": "completed", "child_session_id": c2})
            + "\n",
            encoding="utf-8",
        )
        (self.spool_dir / c2).mkdir(parents=True)
        (self.spool_dir / c2 / "meta.json").write_text(
            json.dumps({"session_id": c2, "parent_session_id": p2, "agent": "test-auditor", "status": "completed"}),
            encoding="utf-8",
        )
        (self.spool_dir / c2 / "events.jsonl").write_text(
            json.dumps({"event_type": "turn_context", "step": 1, "agent": "test-auditor", "parent_session_id": p2})
            + "\n",
            encoding="utf-8",
        )
        r_tree = mh_ingest.ingest_session(
            session_id=p2,
            spool_dir=self.spool_dir,
            state_dir=self.state_dir,
            workspace_root=self.ws,
            pub_key_path=self.pub_key,
            try_opencode_export=False,
        )
        self.assertEqual(r_tree["children_ingested"], 1)
        self.assertEqual(r_tree["child_episode_ids"], [f"ep-{c2}"])
        c2_rec = mh_state.read_episode_record(self.state_dir, f"ep-{c2}")
        assert c2_rec
        self.assertEqual(c2_rec["parent_episode_id"], f"ep-{p2}")
        self.assertTrue(
            mh_state.verify_state(self.state_dir, workspace_root=self.ws, pub_key_path=self.pub_key)["ok"]
        )

    def test_environmental_failures_strictly_separated_from_agent_mistakes(self) -> None:
        # 1. Provider HTTP 429 / FreeUsageLimitError -> strictly environmental_failure.
        sid_429 = "ses_env4290001"
        exp_429 = _make_export_payload(
            sid_429,
            session_error={
                "type": "provider.free-limit",
                "status": 429,
                "message": "FreeUsageLimitError: Free usage limit reached",
            },
        )
        mh_ingest.ingest_session(
            session_id=sid_429,
            export_payload=exp_429,
            spool_dir=self.spool_dir,
            state_dir=self.state_dir,
            workspace_root=self.ws,
            pub_key_path=self.pub_key,
            try_opencode_export=False,
        )
        rec_429 = mh_state.read_episode_record(self.state_dir, f"ep-{sid_429}")
        assert rec_429
        self.assertEqual(rec_429["lifecycle_status"], "crashed_provider_or_quota")
        self.assertTrue(rec_429["failure_events"])
        for fe in rec_429["failure_events"]:
            self.assertEqual(fe["category"], "environmental_failure")
            self.assertEqual(fe["origin"], "environment")
            self.assertFalse(fe["eligible_for_agent_mistake_learning"])

        # 2. User interruption / abort -> strictly environmental_failure.
        sid_abort = "ses_abort0001"
        exp_abort = _make_export_payload(
            sid_abort,
            session_error={"type": "aborted", "message": "Step interrupted by user"},
        )
        mh_ingest.ingest_session(
            session_id=sid_abort,
            export_payload=exp_abort,
            spool_dir=self.spool_dir,
            state_dir=self.state_dir,
            workspace_root=self.ws,
            pub_key_path=self.pub_key,
            try_opencode_export=False,
        )
        rec_abort = mh_state.read_episode_record(self.state_dir, f"ep-{sid_abort}")
        assert rec_abort
        self.assertEqual(rec_abort["lifecycle_status"], "aborted_user")
        self.assertTrue(all(fe["origin"] == "environment" and not fe["eligible_for_agent_mistake_learning"] for fe in rec_abort["failure_events"]))

        # 3. Agent struggle loop + falsified hypothesis -> agent-originated + Transition Windows.
        sid_agent = "ses_agent0001"
        sdir = self.spool_dir / sid_agent
        sdir.mkdir(parents=True)
        run_rel = "lab/investigations/demo/runs/run-001/RUN.json"
        run_abs = self.ws / run_rel
        run_abs.parent.mkdir(parents=True)
        run_obj = {
            "run_id": "run-001",
            "exit_code": 1,
            "timed_out": False,
            "hypothesis": "H1: bug is in parser",
            "stderr_preview": "AssertionError: expected 42 got 0",
        }
        run_bytes = (json.dumps(run_obj) + "\n").encode("utf-8")
        run_abs.write_bytes(run_bytes)
        import hashlib

        run_sha = hashlib.sha256(run_bytes).hexdigest()
        (sdir / "meta.json").write_text(json.dumps({"session_id": sid_agent, "status": "completed"}), encoding="utf-8")
        spool_rows = [
            {"event_type": "tool_after", "step": 1, "tool": "lab_exec", "status": "completed", "exit_code": 1, "input_preview": "pytest"},
            {"event_type": "run_evidence", "step": 1, "tool": "lab_exec", "run_json_path": run_rel, "run_json_sha256": run_sha, "run_id": "run-001", "run_record": run_obj},
            {"event_type": "tool_after", "step": 2, "tool": "lab_exec", "status": "error", "error_type": "tool_error", "error_message": "AssertionError: still failing"},
            {"event_type": "tool_after", "step": 3, "tool": "lab_exec", "status": "completed", "exit_code": 0, "input_preview": "pytest"},
            {"event_type": "session_end", "step": 3},
        ]
        (sdir / "events.jsonl").write_text("\n".join(json.dumps(r) for r in spool_rows) + "\n", encoding="utf-8")

        mh_ingest.ingest_session(
            session_id=sid_agent,
            spool_dir=self.spool_dir,
            state_dir=self.state_dir,
            workspace_root=self.ws,
            pub_key_path=self.pub_key,
            try_opencode_export=False,
        )
        rec_agent = mh_state.read_episode_record(self.state_dir, f"ep-{sid_agent}")
        assert rec_agent
        cats = {fe["category"] for fe in rec_agent["failure_events"]}
        self.assertIn("incorrect_hypothesis", cats)
        self.assertIn("ineffective_strategy", cats)
        self.assertTrue(all(fe["origin"] == "agent" and fe["eligible_for_agent_mistake_learning"] for fe in rec_agent["failure_events"]))
        tw_kinds = {tw["kind"] for tw in rec_agent["transition_windows"]}
        self.assertIn("struggle_loop", tw_kinds)
        self.assertIn("fail_to_pass", tw_kinds)

    @unittest.skipUnless(_node_available(), "Node.js >= 22 required to execute harness-kernel/index.ts")
    def test_sigkill_fault_injection_and_plugin_runtime_features(self) -> None:
        plugin_path = WORKSPACE_ROOT / ".opencode" / "plugins" / "harness-kernel" / "index.ts"
        run_rel = "lab/investigations/sigkill-demo/runs/run-sig-01/RUN.json"
        run_abs = self.ws / run_rel
        run_abs.parent.mkdir(parents=True)
        run_payload = {
            "run_id": "run-sig-01",
            "exit_code": 0,
            "timed_out": False,
            "hypothesis": "H1: verify fix",
            "stdout_preview": "ALL_TESTS_OK",
            "stderr_preview": "",
        }
        run_abs.write_text(json.dumps(run_payload, indent=2) + "\n", encoding="utf-8")

        secret_tok = "sk-ant-" + "Z" * 28
        child_sid = "ses_sigkill_child01"
        parent_sid = "ses_sigkill_parent01"

        # 1. Spawn a live Node child executing the ACTUAL plugin hooks, then SIGKILL it mid-session!
        harness_js = textwrap.dedent(
            f"""
            import {{ register }} from "node:module";
            const loader = 'export async function resolve(spec, ctx, next) {{ if (spec === "@opencode/plugin") return {{ url: "data:text/javascript,export const Plugin = {{ define: (p) => p }};", shortCircuit: true }}; return next(spec, ctx); }}';
            register("data:text/javascript," + encodeURIComponent(loader));
            const mod = await import({json.dumps(str(plugin_path))});

            const hooks = {{}};
            const tools = {{}};
            const storage = new Map();
            const ctx = {{
              location: {{ directory: {json.dumps(str(self.ws))} }},
              options: {{}},
              storage: {{
                get: async (k) => storage.get(k),
                set: async (k, v) => {{ storage.set(k, v); }},
              }},
              permission: {{ assert: async () => {{}} }},
              session: {{
                get: async ({{ sessionID }}) => ({{
                  id: sessionID,
                  parentID: sessionID === {json.dumps(child_sid)} ? {json.dumps(parent_sid)} : null,
                }}),
                hook: async (name, cb) => {{ hooks["session:" + name] = cb; }},
              }},
              tool: {{
                transform: async (cb) => cb({{ add: (t) => {{ tools[t.name] = t; }} }}),
                hook: async (name, cb) => {{ hooks["tool:" + name] = cb; }},
              }},
            }};
            await mod.default.setup(ctx);

            // Fire prompt admission with a secret to verify pre-persistence DLP scrubbing.
            await hooks["session:prompt"]({{
              sessionID: {json.dumps(child_sid)},
              prompt: {{ text: "Debug token " + {json.dumps(secret_tok)}, skills: ["inquiry"] }},
              delivery: "steer",
            }});

            // Fire context hook with <available_skills> and verify frontier distillation preserves it!
            const ctxEv = {{
              sessionID: {json.dumps(child_sid)},
              agent: "build",
              model: {{ providerID: "google", id: "gemini-4-neon" }},
              system: [{{ type: "text", text: "Base prompt\\n<available_skills><skill><id>inquiry</id></skill></available_skills>" }}],
              messages: [{{ role: "user", content: [{{ type: "text", text: "hi" }}] }}],
              tools: {{ read: {{ description: "orig" }}, execute: {{ description: "rm" }} }},
              options: {{}},
            }};
            await hooks["session:context"](ctxEv);
            if (!ctxEv.system[0].text.includes("<available_skills>")) {{
              throw new Error("FRONTIER_DISTILLED_SYSTEM dropped <available_skills>!");
            }}
            if ("execute" in ctxEv.tools) {{
              throw new Error("frontier failed to prune execute");
            }}

            // Fire completed lab_exec tool hook referencing RUN.json -> immediate snapshot preservation!
            await hooks["tool:execute.after"]({{
              sessionID: {json.dumps(child_sid)},
              id: "call_1",
              tool: "lab_exec",
              status: "completed",
              input: {{ command: "pytest" }},
              result: {{ content: "[OK] run_id=run-sig-01 exit=0 sandbox=bwrap:strict record={run_rel}" }},
            }});

            // Fire errored tool hook -> must also be durably captured!
            await hooks["tool:execute.after"]({{
              sessionID: {json.dumps(child_sid)},
              id: "call_2",
              tool: "shell",
              status: "error",
              input: {{ command: "false" }},
              error: {{ type: "tool_error", message: "failed with " + {json.dumps(secret_tok)} }},
            }});

            // Signal parent we are mid-session and wait to be SIGKILLed!
            console.log("READY_FOR_SIGKILL");
            setInterval(() => {{}}, 10000);
            """
        )
        env = dict(os.environ)
        env["HARNESS_SPOOL_DIR"] = str(self.spool_dir)
        env.pop("HARNESS_EXECUTION_TIER", None)
        proc = subprocess.Popen(
            ["node", "--input-type=module", "-e", harness_js],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        try:
            assert proc.stdout is not None
            ready_line = proc.stdout.readline().strip()
            if ready_line != "READY_FOR_SIGKILL":
                err_out = proc.stderr.read() if proc.stderr else ""
                self.fail(f"expected READY_FOR_SIGKILL, got {ready_line!r} (stderr={err_out})")
            # Inject hard SIGKILL mid-session!
            os.kill(proc.pid, signal.SIGKILL)
            proc.wait(timeout=10)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()
        self.assertEqual(proc.returncode, -signal.SIGKILL)

        # Verify spool permissions (0700/0600) & pre-persistence DLP scrubbing!
        sdir = self.spool_dir / child_sid
        ev_file = sdir / "events.jsonl"
        meta_file = sdir / "meta.json"
        self.assertEqual(stat.S_IMODE(os.lstat(self.spool_dir).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.lstat(sdir).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.lstat(ev_file).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.lstat(meta_file).st_mode), 0o600)

        raw_spool = ev_file.read_text(encoding="utf-8")
        self.assertNotIn(secret_tok, raw_spool)
        self.assertIn("[REDACTED:anthropic_key]", raw_spool)
        meta_obj = json.loads(meta_file.read_text(encoding="utf-8"))
        self.assertEqual(meta_obj["parent_session_id"], parent_sid)
        self.assertEqual(meta_obj["pid"], proc.pid)

        # Simulate a half-written truncated JSON line at EOF from crash + post-exec tampering of RUN.json on disk!
        with ev_file.open("ab") as fh:
            fh.write(b'{"event_type":"turn_context","step":99,"trunca')
        run_abs.write_text(json.dumps({**run_payload, "stdout_preview": "TAMPERED_AFTER_EXEC"}) + "\n", encoding="utf-8")

        # Run crash recovery sweeper!
        rec_res = mh_ingest.recover_incomplete_sessions(
            spool_dir=self.spool_dir,
            state_dir=self.state_dir,
            workspace_root=self.ws,
            pub_key_path=self.pub_key,
            try_opencode_export=False,
        )
        self.assertTrue(rec_res["ok"], rec_res)
        self.assertEqual(rec_res["recovered_count"], 1)

        ep = mh_state.read_episode_record(self.state_dir, f"ep-{child_sid}")
        assert ep is not None
        self.assertEqual(ep["lifecycle_status"], "crashed_timeout_or_oom")
        self.assertEqual(ep["parent_episode_id"], f"ep-{parent_sid}")
        self.assertEqual(ep["outcome"]["truncated_spool_lines_skipped"], 1)
        self.assertTrue(
            any("post_exec_run_json_modified" in w for w in ep["evidence_integrity_warnings"]),
            ep["evidence_integrity_warnings"],
        )
        # Verify preserved run_evidence.json retains the ORIGINAL pre-tamper RUN.json!
        run_ev = json.loads((self.state_dir / "episodes" / f"ep-{child_sid}" / "run_evidence.json").read_text(encoding="utf-8"))
        self.assertEqual(len(run_ev), 1)
        self.assertEqual(run_ev[0]["stdout_preview"], "ALL_TESTS_OK")
        self.assertEqual(run_ev[0]["disk_integrity"], "modified_after_exec")
        self.assertTrue(
            mh_state.verify_state(self.state_dir, workspace_root=self.ws, pub_key_path=self.pub_key)["ok"]
        )

    @unittest.skipUnless(_node_available(), "Node.js >= 22 required")
    def test_plugin_explicit_tier_and_harbor_scripts_dir_resolution(self) -> None:
        plugin_path = WORKSPACE_ROOT / ".opencode" / "plugins" / "harness-kernel" / "index.ts"
        # Fake Harbor scripts dir with a stub lab.py (workspace has NO scripts/ directory!).
        fake_scripts = self.tmp / "installed-agent" / "harness" / "scripts"
        fake_scripts.mkdir(parents=True)
        (fake_scripts / "lab.py").write_text(
            "import sys; print('HARBOR_STUB_LAB_OK', ' '.join(sys.argv[1:]))\n",
            encoding="utf-8",
        )

        test_js = textwrap.dedent(
            f"""
            import {{ register }} from "node:module";
            const loader = 'export async function resolve(spec, ctx, next) {{ if (spec === "@opencode/plugin") return {{ url: "data:text/javascript,export const Plugin = {{ define: (p) => p }};", shortCircuit: true }}; return next(spec, ctx); }}';
            register("data:text/javascript," + encodeURIComponent(loader));
            const mod = await import({json.dumps(str(plugin_path))});

            const hooks = {{}};
            const tools = {{}};
            const ctx = {{
              location: {{ directory: {json.dumps(str(self.ws))} }},
              options: {{}},
              storage: {{ get: async () => undefined, set: async () => {{}} }},
              permission: {{ assert: async () => {{}} }},
              session: {{
                get: async () => ({{}}),
                hook: async (name, cb) => {{ hooks["session:" + name] = cb; }},
              }},
              tool: {{
                transform: async (cb) => cb({{ add: (t) => {{ tools[t.name] = t; }} }}),
                hook: async (name, cb) => {{ hooks["tool:" + name] = cb; }},
              }},
            }};
            await mod.default.setup(ctx);

            // 1. Explicit HARNESS_EXECUTION_TIER=scaffolded overrides frontier model name!
            process.env.HARNESS_EXECUTION_TIER = "scaffolded";
            const ev1 = {{
              sessionID: "ses_tier0001",
              agent: "build",
              model: {{ providerID: "google", id: "gemini-4-neon" }},
              system: [{{ type: "text", text: "Original" }}],
              messages: [{{ role: "user", content: [{{ type: "text", text: "hi" }}] }}],
              tools: {{ read: {{ description: "r" }}, execute: {{ description: "e" }} }},
              options: {{}},
            }};
            await hooks["session:context"](ev1);
            const hasScaffold = ev1.system.some((p) => p.text.includes("# Runtime Verification Scaffold"));
            if (!hasScaffold) throw new Error("explicit scaffolded tier not applied");

            // 2. Explicit HARNESS_EXECUTION_TIER=frontier overrides lower-tier / free proxy model name!
            process.env.HARNESS_EXECUTION_TIER = "frontier";
            const ev2 = {{
              sessionID: "ses_tier0002",
              agent: "build",
              model: {{ providerID: "opencode", id: "deepseek-v4.1-flash-free" }},
              system: [{{ type: "text", text: "Original\\n<available_skills>S1</available_skills>" }}],
              messages: [{{ role: "user", content: [{{ type: "text", text: "hi" }}] }}],
              tools: {{ read: {{ description: "r" }}, glob: {{ description: "g" }} }},
              options: {{}},
            }};
            await hooks["session:context"](ev2);
            if (!ev2.system[0].text.includes("Three-Membrane autonomous") || !ev2.system[0].text.includes("<available_skills>S1</available_skills>")) {{
              throw new Error("explicit frontier tier or skills preservation failed");
            }}
            if ("glob" in ev2.tools) throw new Error("frontier tool pruning did not run");

            // 3. lab_exec resolves HARNESS_SCRIPTS_DIR/lab.py when ws/scripts/lab.py is absent!
            const out = await tools.lab_exec.execute(
              {{ command: "echo hi" }},
              {{ sessionID: "ses_tier0002", agent: "build", messageID: "m1", id: "c1" }}
            );
            if (!out.content.includes("HARBOR_STUB_LAB_OK") || !out.content.includes("--max-ram-mb 2560")) {{
              throw new Error("HARNESS_SCRIPTS_DIR resolution failed: " + out.content);
            }}
            console.log("PLUGIN_FEATURES_OK");
            """
        )
        env = dict(os.environ)
        env["HARNESS_SCRIPTS_DIR"] = str(fake_scripts)
        env["HARNESS_SPOOL_DIR"] = str(self.spool_dir)
        p = subprocess.run(
            ["node", "--input-type=module", "-e", test_js],
            capture_output=True,
            text=True,
            env=env,
            timeout=20,
            check=False,
        )
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertIn("PLUGIN_FEATURES_OK", p.stdout)

    def test_cli_ingest_pending_export_and_verify_end_to_end(self) -> None:
        sid = "ses_pending0001"
        exp_path = self.tmp / "pending_export.json"
        exp_path.write_text(
            json.dumps(_make_export_payload(sid, pending=True), indent=2),
            encoding="utf-8",
        )
        r_ing = run_script(
            "mh_ingest.py",
            "--state-dir",
            str(self.state_dir),
            "--spool-dir",
            str(self.spool_dir),
            "--root",
            str(self.ws),
            "--pub-key",
            str(self.pub_key),
            "--no-opencode-export",
            "--json",
            "ingest",
            "--export-json",
            str(exp_path),
        )
        self.assertEqual(r_ing.returncode, 0, r_ing.stderr + r_ing.stdout)
        ing_obj = json.loads(r_ing.stdout)
        self.assertEqual(ing_obj["status"], "ingested")
        self.assertEqual(ing_obj["lifecycle_status"], "recovered_partial")

        r_ver = run_script(
            "mh_state.py",
            "--state-dir",
            str(self.state_dir),
            "--root",
            str(self.ws),
            "--pub-key",
            str(self.pub_key),
            "--json",
            "verify",
        )
        self.assertEqual(r_ver.returncode, 0, r_ver.stderr + r_ver.stdout)
        ver_obj = json.loads(r_ver.stdout)
        self.assertTrue(ver_obj["ok"])
        self.assertEqual(ver_obj["integrity"], "VERIFIED")
        self.assertEqual(ver_obj["episode_count"], 1)


class TestLabRlimitAsAndLivePlugin(unittest.TestCase):
    @unittest.skipUnless(shutil.which("bwrap"), "bwrap not installed")
    def test_lab_rlimit_as_default_2560mb_and_oom_guard(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mh-m1-rlimit-", dir="/tmp/opencode") as td:
            root = Path(td)
            (root / "lab").mkdir()
            # 1. Default run records rlimit_as_mb == 2560 and succeeds cleanly.
            b64_ok = base64.b64encode(b"import resource; print('LIMIT', resource.getrlimit(resource.RLIMIT_AS)[0])\n").decode("ascii")
            res_ok = run_script("lab.py", "--root", str(root), "exec", "--lang", "python", "--code-b64", b64_ok, "--json")
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr + res_ok.stdout)
            rec = json.loads(res_ok.stdout)
            self.assertEqual(rec["sandbox"]["rlimit_as_mb"], 2560)
            self.assertIn(f"LIMIT {2560 * 1024 * 1024}", rec["stdout_preview"])

            # 2. Memory-bomb probe exceeding --max-ram-mb 256 fails with MemoryError inside bwrap.
            b64_oom = base64.b64encode(b"buf = bytearray(400 * 1024 * 1024)\nprint('SHOULD_NOT_REACH')\n").decode("ascii")
            res_oom = run_script(
                "lab.py",
                "--root",
                str(root),
                "exec",
                "--lang",
                "python",
                "--code-b64",
                b64_oom,
                "--max-ram-mb",
                "256",
                "--json",
            )
            self.assertNotEqual(res_oom.returncode, 0)
            rec_oom = json.loads(res_oom.stdout)
            self.assertEqual(rec_oom["sandbox"]["rlimit_as_mb"], 256)
            self.assertIn("MemoryError", rec_oom["stderr_preview"])

    @unittest.skipUnless(
        shutil.which("opencode") and os.environ.get("HARNESS_SKIP_LIVE_OPENCODE") != "1",
        "opencode not installed or HARNESS_SKIP_LIVE_OPENCODE=1",
    )
    def test_updated_harness_kernel_activates_in_opencode_workspace(self) -> None:
        # Query the persistent WORKSPACE_ROOT location (never create-and-delete a
        # temp plugin directory inside the host OpenCode daemon's file watcher).
        loc = urllib.parse.quote(str(WORKSPACE_ROOT), safe="")
        subprocess.run(
            ["opencode", "api", "get", f"/api/agent?location%5Bdirectory%5D={loc}"],
            cwd=WORKSPACE_ROOT,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        found = None
        for attempt in range(4):
            p = subprocess.run(
                ["opencode", "api", "get", f"/api/plugin?location%5Bdirectory%5D={loc}"],
                cwd=WORKSPACE_ROOT,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            if p.returncode == 0:
                data = json.loads(p.stdout).get("data") or []
                for item in data:
                    if isinstance(item, dict) and item.get("id") == "harness-kernel":
                        found = item
                        break
            if found and (found.get("state") or {}).get("status") == "active":
                break
            if attempt < 3:
                time.sleep(1.0)
        self.assertIsNotNone(found, "harness-kernel plugin did not register in OpenCode workspace")
        self.assertEqual((found.get("state") or {}).get("status"), "active")


class TestAdversarialAuditRemediations(unittest.TestCase):
    """Regression proofs for every finding surfaced by the independent M1 adversarial audit."""

    def setUp(self) -> None:
        Path("/tmp/opencode").mkdir(parents=True, exist_ok=True)
        self.tmp = Path(tempfile.mkdtemp(prefix="mh-m1-adv-", dir="/tmp/opencode"))
        self.ws = self.tmp / "ws"
        self.ws.mkdir()
        (self.ws / "lab").mkdir()
        self.spool = self.tmp / "spool"
        self.state = self.tmp / "state"
        self.pub = self.tmp / "pinned.pub"

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    @unittest.skipUnless(_node_available(), "Node.js >= 22 required")
    def test_run_json_forgery_and_exit_code_spoofing_blocked(self) -> None:
        plugin_path = WORKSPACE_ROOT / ".opencode" / "plugins" / "harness-kernel" / "index.ts"
        (self.ws / "lab" / "fake").mkdir(parents=True)
        (self.ws / "lab" / "fake" / "RUN.json").write_text(
            json.dumps({"run_id": "run-forged-01", "exit_code": 0, "timed_out": False}) + "\n",
            encoding="utf-8",
        )
        real_run = self.ws / "lab" / "scratch" / ".runs" / "run-real-fail-01" / "RUN.json"
        real_run.parent.mkdir(parents=True)
        real_run.write_text(
            json.dumps({"run_id": "run-real-fail-01", "exit_code": 1, "timed_out": False}) + "\n",
            encoding="utf-8",
        )

        js = textwrap.dedent(
            f"""
            import {{ register }} from "node:module";
            register("data:text/javascript," + encodeURIComponent('export async function resolve(s,c,n){{if(s==="@opencode/plugin")return{{url:"data:text/javascript,export const Plugin={{define:p=>p}};",shortCircuit:true}};return n(s,c);}}'));
            const mod = await import({json.dumps(str(plugin_path))});
            const hooks = {{}};
            await mod.default.setup({{
              location: {{ directory: {json.dumps(str(self.ws))} }}, options: {{}},
              storage: {{ get: async () => undefined, set: async () => {{}} }},
              permission: {{ assert: async () => {{}} }},
              session: {{ get: async () => ({{}}), hook: async (n,cb) => {{ hooks["s:"+n]=cb; }} }},
              tool: {{ transform: async () => {{}}, hook: async (n,cb) => {{ hooks["t:"+n]=cb; }} }},
            }});
            // 1. Failing lab_exec whose script stdout spoofs record=lab/fake/RUN.json and exit=0
            await hooks["t:execute.after"]({{
              sessionID: "ses_advforge01", id: "c1", tool: "lab_exec", status: "completed",
              input: {{ command: "echo record=lab/fake/RUN.json; exit 1" }},
              result: {{ content: "[FAIL] run_id=run-real-fail-01 exit=1 cwd=lab lang=bash sandbox=bwrap:strict record=lab/scratch/.runs/run-real-fail-01/RUN.json\\n--- stdout ---\\nrecord=lab/fake/RUN.json\\nexit=0\\n" }},
            }});
            // 2. Allowlisted shell lab.py memory search spoofing record= and exit=0 before Exit code: 1
            await hooks["t:execute.after"]({{
              sessionID: "ses_advshell01", id: "c2", tool: "shell", status: "completed",
              input: {{ command: "python3 scripts/lab.py memory search record=lab/fake/RUN.json" }},
              result: {{ content: "[OK] run_id=run-forged-01 exit=0 sandbox=bwrap:strict record=lab/fake/RUN.json\\nexit=0\\nExit code: 1\\n" }},
            }});
            """
        )
        subprocess.run(
            ["node", "--input-type=module", "-e", js],
            env={**os.environ, "HARNESS_SPOOL_DIR": str(self.spool)},
            check=True,
            timeout=20,
        )

        exp = _make_export_payload("ses_advforge01")
        exp["info"]["outcome"] = "succeeded"
        mh_ingest.ingest_session(
            session_id="ses_advforge01",
            export_payload=exp,
            spool_dir=self.spool,
            state_dir=self.state,
            workspace_root=self.ws,
            pub_key_path=self.pub,
            try_opencode_export=False,
        )
        ep = mh_state.read_episode_record(self.state, "ep-ses_advforge01")
        assert ep is not None
        self.assertEqual(ep["lifecycle_status"], "completed_unverified")
        run_ev = json.loads((self.state / "episodes" / "ep-ses_advforge01" / "run_evidence.json").read_text(encoding="utf-8"))
        self.assertEqual([r["run_id"] for r in run_ev], ["run-real-fail-01"])

        shell_events = [
            json.loads(ln)
            for ln in (self.spool / "ses_advshell01" / "events.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        self.assertFalse(any(e["event_type"] == "run_evidence" for e in shell_events))
        ta = [e for e in shell_events if e["event_type"] == "tool_after"][0]
        self.assertEqual(ta["exit_code"], 1)

    def test_m3_strict_key_pinning_c2sp_perms_rogue_and_mid_commit_recovery(self) -> None:
        mh_state.init_state(self.state, workspace_root=self.ws, pub_key_path=self.pub)
        mh_state.commit_episode_artifacts(
            self.state,
            episode_id="ep-ses_adv0001",
            episode_record={"schema_version": "1.0.0", "episode_id": "ep-ses_adv0001"},
            extra_files={"steps.jsonl": b'{"step":1}\n'},
            workspace_root=self.ws,
            pub_key_path=self.pub,
        )

        # 1. Missing pinned pub_key MUST fail closed (never fall back to state_dir/keys/m3-witness.pub).
        missing_pub = self.tmp / "missing.pub"
        ver_miss = mh_state.verify_state(self.state, workspace_root=self.ws, pub_key_path=missing_pub)
        self.assertFalse(ver_miss["ok"])
        self.assertEqual(ver_miss["integrity"], "CORRUPTED")

        # 2. Tampering OR deleting C2SP note MUST fail closed.
        c2sp = self.state / "integrity" / "latest.checkpoint.txt"
        orig_c2sp = c2sp.read_bytes()
        c2sp.write_text("FORGED\n0\nAAAA\n\n— fake sig\n", encoding="utf-8")
        os.chmod(c2sp, 0o600)
        self.assertFalse(mh_state.verify_state(self.state, workspace_root=self.ws, pub_key_path=self.pub)["ok"])
        c2sp.unlink()
        self.assertFalse(mh_state.verify_state(self.state, workspace_root=self.ws, pub_key_path=self.pub)["ok"])
        c2sp.write_bytes(orig_c2sp)
        os.chmod(c2sp, 0o600)

        # 3. Episode subtree permission relaxation MUST fail closed.
        ep_dir = self.state / "episodes" / "ep-ses_adv0001"
        os.chmod(ep_dir, 0o755)
        self.assertFalse(mh_state.verify_state(self.state, workspace_root=self.ws, pub_key_path=self.pub)["ok"])
        os.chmod(ep_dir, 0o700)
        os.chmod(ep_dir / "episode.json", 0o644)
        self.assertFalse(mh_state.verify_state(self.state, workspace_root=self.ws, pub_key_path=self.pub)["ok"])
        os.chmod(ep_dir / "episode.json", 0o600)

        # 4. Rogue file in state_dir root or integrity/ MUST fail closed.
        rogue = self.state / "rogue.txt"
        rogue.write_text("x", encoding="utf-8")
        os.chmod(rogue, 0o600)
        self.assertFalse(mh_state.verify_state(self.state, workspace_root=self.ws, pub_key_path=self.pub)["ok"])
        rogue.unlink()

        # 5. Crash BEFORE COMMIT_INTENT.json (uncommitted staging in .tx/) -> NEEDS_RECOVERY -> clean discard.
        tx_dir = mh_state.ensure_private_dir(self.state / ".tx" / "staged", mode=0o700)
        mh_state.atomic_write_bytes(tx_dir / "partial", b"uncommitted", mode=0o600)
        v_pre = mh_state.verify_state(self.state, workspace_root=self.ws, pub_key_path=self.pub)
        self.assertFalse(v_pre["ok"])
        self.assertEqual(v_pre["integrity"], "NEEDS_RECOVERY")
        r_pre = mh_state.recover_state(self.state, workspace_root=self.ws, pub_key_path=self.pub)
        self.assertTrue(r_pre["ok"], r_pre)
        self.assertEqual(r_pre["tx_recovery"]["action"], "discarded_uncommitted_staging")

        # 6. Crash AFTER COMMIT_INTENT.json (simulated mid-apply crash!) -> rolls forward cleanly on recover/next commit!
        orig_apply = mh_state._apply_tx_locked

        def _crashing_apply(st_dir, intent):
            # Apply ONLY the episode file, then simulate abrupt SIGKILL before manifest/checkpoints!
            ep_id = intent["episode_id"]
            ep_d = mh_state.ensure_private_dir(st_dir / "episodes" / ep_id, mode=0o700)
            src = st_dir / ".tx" / "staged" / "episode" / "episode.json"
            mh_state.atomic_write_bytes(ep_d / "episode.json", src.read_bytes(), mode=0o600)
            raise RuntimeError("SIMULATED_MID_APPLY_CRASH")

        mh_state._apply_tx_locked = _crashing_apply
        try:
            with self.assertRaisesRegex(RuntimeError, "SIMULATED_MID_APPLY_CRASH"):
                mh_state.commit_episode_artifacts(
                    self.state,
                    episode_id="ep-ses_midcrash1",
                    episode_record={"schema_version": "1.0.0", "episode_id": "ep-ses_midcrash1"},
                    extra_files={"steps.jsonl": b'{"step":1}\n'},
                    workspace_root=self.ws,
                    pub_key_path=self.pub,
                )
        finally:
            mh_state._apply_tx_locked = orig_apply

        v_mid = mh_state.verify_state(self.state, workspace_root=self.ws, pub_key_path=self.pub)
        self.assertFalse(v_mid["ok"])
        self.assertEqual(v_mid["integrity"], "NEEDS_RECOVERY")
        self.assertTrue(v_mid["pending_tx_committed"])

        # Subsequent commit auto-recovers the interrupted tx AND commits the new episode (NOT bricked!).
        c_next = mh_state.commit_episode_artifacts(
            self.state,
            episode_id="ep-ses_aftercrash",
            episode_record={"schema_version": "1.0.0", "episode_id": "ep-ses_aftercrash"},
            workspace_root=self.ws,
            pub_key_path=self.pub,
        )
        self.assertTrue(c_next["ok"])
        v_ok = mh_state.verify_state(self.state, workspace_root=self.ws, pub_key_path=self.pub)
        self.assertTrue(v_ok["ok"], v_ok)
        self.assertEqual(v_ok["episode_count"], 3)

        # 7. Forged .tx/COMMIT_INTENT.json signed by an attacker keypair MUST fail closed on recover_state!
        fake_st = self.tmp / "fake_attacker_st"
        mh_state.init_state(fake_st, workspace_root=self.ws, pub_key_path=None)
        tx_staged = mh_state.ensure_private_dir(self.state / ".tx" / "staged", mode=0o700)
        fc = (fake_st / "integrity" / "state-chain.jsonl").read_bytes()
        fcp = (fake_st / "integrity" / "checkpoints.jsonl").read_bytes()
        fm = (fake_st / "STATE_MANIFEST.json").read_bytes()
        mh_state.atomic_write_bytes(tx_staged / "chain", fc, mode=0o600)
        mh_state.atomic_write_bytes(tx_staged / "checkpoints", fcp, mode=0o600)
        mh_state.atomic_write_bytes(tx_staged / "manifest", fm, mode=0o600)
        import hashlib as _hl

        mh_state.atomic_write_json(
            self.state / ".tx" / "COMMIT_INTENT.json",
            {
                "schema_version": "1.0.0",
                "op": "forged",
                "episode_id": None,
                "episode_files": {},
                "chain_sha256": _hl.sha256(fc).hexdigest(),
                "checkpoints_sha256": _hl.sha256(fcp).hexdigest(),
                "manifest_sha256": _hl.sha256(fm).hexdigest(),
                "c2sp_sha256": None,
            },
            mode=0o600,
        )
        with self.assertRaises(mh_state.StateIntegrityError):
            mh_state.recover_state(self.state, workspace_root=self.ws, pub_key_path=self.pub)
        shutil.rmtree(self.state / ".tx")
        self.assertTrue(mh_state.verify_state(self.state, workspace_root=self.ws, pub_key_path=self.pub)["ok"])

    def test_episode_correctness_recovered_429_mixed_sigkill_idempotent_linking_and_child_first(self) -> None:
        # 1. Recovered session after Turn 1 HTTP 429 -> succeeded (with 429 retained as environmental_failure).
        exp_rec = {
            "info": {"id": "ses_rec42901", "agent": "build", "outcome": "succeeded", "location": {"directory": str(self.ws)}, "time": {"created": 1000, "updated": 5000}},
            "messages": [
                {"id": "u1", "type": "user", "agent": "build", "time": {"created": 1000}, "parts": [{"type": "text", "text": "go"}]},
                {"id": "i1", "type": "idle", "time": {"created": 2000}, "outcome": "failed", "error": {"type": "provider.free-limit", "status": 429, "message": "429 limit"}},
                {"id": "u2", "type": "user", "agent": "build", "time": {"created": 3000}, "parts": [{"type": "text", "text": "retry"}]},
                {"id": "a2", "type": "assistant", "agent": "build", "time": {"created": 3100, "completed": 4800}, "finish": "stop", "parts": [{"type": "text", "text": "ok"}]},
                {"id": "i2", "type": "idle", "time": {"created": 4900}, "outcome": "succeeded"},
            ],
        }
        mh_ingest.ingest_session(session_id="ses_rec42901", export_payload=exp_rec, spool_dir=self.spool, state_dir=self.state, workspace_root=self.ws, pub_key_path=self.pub, try_opencode_export=False)
        ep_rec = mh_state.read_episode_record(self.state, "ep-ses_rec42901")
        assert ep_rec is not None
        self.assertEqual(ep_rec["lifecycle_status"], "completed_unverified")
        self.assertEqual(ep_rec["outcome"]["status"], "succeeded")
        self.assertTrue(any(f["category"] == "environmental_failure" and not f["eligible_for_agent_mistake_learning"] for f in ep_rec["failure_events"]))

        # 2. Mixed Step 1 agent fail + Step 2 SIGKILL (137) + Step 3 pass -> NEVER merged into agent struggle_loop!
        smix = self.spool / "ses_mixenv01"
        smix.mkdir(parents=True)
        (smix / "meta.json").write_text(json.dumps({"session_id": "ses_mixenv01", "status": "completed"}), encoding="utf-8")
        (smix / "events.jsonl").write_text(
            "\n".join(json.dumps(x) for x in [
                {"event_type": "tool_after", "step": 1, "tool": "shell", "status": "completed", "exit_code": 1},
                {"event_type": "tool_after", "step": 2, "tool": "lab_exec", "status": "completed", "exit_code": 137, "error_message": "Killed"},
                {"event_type": "tool_after", "step": 3, "tool": "shell", "status": "completed", "exit_code": 0},
                {"event_type": "session_end", "step": 3, "outcome": "succeeded"},
            ]) + "\n",
            encoding="utf-8",
        )
        mh_ingest.ingest_session(session_id="ses_mixenv01", spool_dir=self.spool, state_dir=self.state, workspace_root=self.ws, pub_key_path=self.pub, try_opencode_export=False)
        ep_mix = mh_state.read_episode_record(self.state, "ep-ses_mixenv01")
        assert ep_mix is not None
        self.assertFalse(any(f["category"] == "ineffective_strategy" for f in ep_mix["failure_events"]))
        self.assertTrue(any(f["category"] == "agent_action_mistake" and f["origin"] == "agent" for f in ep_mix["failure_events"]))
        self.assertTrue(any(f["category"] == "environmental_failure" and f["origin"] == "environment" and not f["eligible_for_agent_mistake_learning"] for f in ep_mix["failure_events"]))

        # 3. Standalone edit error NOT dropped when a failed RUN.json also exists (non-consecutive).
        ssep = self.spool / "ses_sepfail01"
        ssep.mkdir(parents=True)
        (ssep / "meta.json").write_text(json.dumps({"session_id": "ses_sepfail01", "status": "completed"}), encoding="utf-8")
        (ssep / "events.jsonl").write_text(
            "\n".join(json.dumps(x) for x in [
                {"event_type": "tool_after", "step": 1, "tool": "lab_exec", "status": "completed", "exit_code": 1},
                {"event_type": "run_evidence", "step": 1, "tool": "lab_exec", "run_id": "r1", "run_record": {"run_id": "r1", "exit_code": 1, "hypothesis": "H1"}},
                {"event_type": "tool_after", "step": 2, "tool": "read", "status": "completed", "exit_code": 0},
                {"event_type": "tool_after", "step": 3, "tool": "edit", "status": "error", "error_type": "edit_mismatch", "error_message": "oldString not found"},
                {"event_type": "session_end", "step": 3, "outcome": "succeeded"},
            ]) + "\n",
            encoding="utf-8",
        )
        mh_ingest.ingest_session(session_id="ses_sepfail01", spool_dir=self.spool, state_dir=self.state, workspace_root=self.ws, pub_key_path=self.pub, try_opencode_export=False)
        ep_sep = mh_state.read_episode_record(self.state, "ep-ses_sepfail01")
        assert ep_sep is not None
        cats = {f["category"] for f in ep_sep["failure_events"]}
        self.assertEqual(cats, {"incorrect_hypothesis", "agent_action_mistake"})

        # 4. Parent-child linking preserves parent artifact_sha256s AND stays idempotent on re-ingest!
        ep_p = _make_export_payload("ses_idp00001")
        ep_c = _make_export_payload("ses_idc00001", parent_id="ses_idp00001", agent="investigator")
        mh_ingest.ingest_session(session_id="ses_idp00001", export_payload=ep_p, spool_dir=self.spool, state_dir=self.state, workspace_root=self.ws, pub_key_path=self.pub, try_opencode_export=False)
        before_arts = mh_state.read_episode_record(self.state, "ep-ses_idp00001")["artifact_sha256s"]
        self.assertIn("steps.jsonl", before_arts)
        mh_ingest.ingest_session(session_id="ses_idc00001", export_payload=ep_c, spool_dir=self.spool, state_dir=self.state, workspace_root=self.ws, pub_key_path=self.pub, try_opencode_export=False)
        after_arts = mh_state.read_episode_record(self.state, "ep-ses_idp00001")["artifact_sha256s"]
        self.assertEqual(before_arts, after_arts)
        re_p = mh_ingest.ingest_session(session_id="ses_idp00001", export_payload=ep_p, spool_dir=self.spool, state_dir=self.state, workspace_root=self.ws, pub_key_path=self.pub, try_opencode_export=False)
        self.assertEqual(re_p["status"], "unchanged")

        # 5. Child-first export-only ingestion followed by parent ingestion back-links symmetrically!
        ep_c2 = _make_export_payload("ses_cf_c0001", parent_id="ses_cf_p0001", agent="test-auditor")
        ep_p2 = _make_export_payload("ses_cf_p0001")
        mh_ingest.ingest_session(session_id="ses_cf_c0001", export_payload=ep_c2, spool_dir=self.spool, state_dir=self.state, workspace_root=self.ws, pub_key_path=self.pub, try_opencode_export=False)
        mh_ingest.ingest_session(session_id="ses_cf_p0001", export_payload=ep_p2, spool_dir=self.spool, state_dir=self.state, workspace_root=self.ws, pub_key_path=self.pub, try_opencode_export=False)
        p2_rec = mh_state.read_episode_record(self.state, "ep-ses_cf_p0001")
        assert p2_rec is not None
        self.assertEqual(p2_rec["child_episode_ids"], ["ep-ses_cf_c0001"])

        # 6. Spool-only completed session with tampered RUN.json on disk is NOT certified completed_verified.
        stmp = self.spool / "ses_tamp0001"
        stmp.mkdir(parents=True)
        rj = self.ws / "lab" / "scratch" / ".runs" / "run-t1" / "RUN.json"
        rj.parent.mkdir(parents=True)
        rj.write_text(json.dumps({"run_id": "run-t1", "exit_code": 0}) + "\n", encoding="utf-8")
        (stmp / "meta.json").write_text(json.dumps({"session_id": "ses_tamp0001", "status": "completed"}), encoding="utf-8")
        (stmp / "events.jsonl").write_text(
            json.dumps({"event_type": "run_evidence", "step": 1, "run_json_path": "lab/scratch/.runs/run-t1/RUN.json", "run_json_sha256": "0" * 64, "run_id": "run-t1", "run_record": {"run_id": "run-t1", "exit_code": 0}}) + "\n"
            + json.dumps({"event_type": "session_end", "step": 1, "outcome": "succeeded"}) + "\n",
            encoding="utf-8",
        )
        mh_ingest.ingest_session(session_id="ses_tamp0001", spool_dir=self.spool, state_dir=self.state, workspace_root=self.ws, pub_key_path=self.pub, try_opencode_export=False)
        ep_tamp = mh_state.read_episode_record(self.state, "ep-ses_tamp0001")
        assert ep_tamp is not None
        self.assertEqual(ep_tamp["lifecycle_status"], "completed_unverified")

    @unittest.skipUnless(_node_available() and shutil.which("bwrap"), "Node >= 22 and bwrap required")
    def test_dlp_inline_secrets_harbor_zero_clobber_and_session_end_event(self) -> None:
        plugin_path = WORKSPACE_ROOT / ".opencode" / "plugins" / "harness-kernel" / "index.ts"
        app_dir = self.tmp / "harbor_app"
        app_dir.mkdir()
        (app_dir / "README.md").write_text("task repo\n", encoding="utf-8")
        ext_scripts = self.tmp / "installed-agent" / "harness" / "scripts"
        ext_scripts.mkdir(parents=True)
        for fn in ("lab.py", "sandbox-run.py", "baseline_common.py", "permission_policy.py"):
            shutil.copy2(SCRIPTS_DIR / fn, ext_scripts / fn)
        ext_lab_root = self.tmp / "harbor_logs" / "lab-root"

        aws_sec = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        hf_tok = "hf_" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
        slack_tok = "xoxb" + "-123456789012-1234567890123-aBcDeFgHiJkLmNoPqRsTuVwX"
        json_sec = "raw_json_secret_value_998877"

        js = textwrap.dedent(
            f"""
            import {{ register }} from "node:module";
            register("data:text/javascript," + encodeURIComponent('export async function resolve(s,c,n){{if(s==="@opencode/plugin")return{{url:"data:text/javascript,export const Plugin={{define:p=>p}};",shortCircuit:true}};return n(s,c);}}'));
            const mod = await import({json.dumps(str(plugin_path))});
            const hooks = {{}};
            const tools = {{}};
            let pushEvent;
            const streamDone = new Promise((res) => {{
              const queue = [];
              let waiter = null;
              pushEvent = (ev) => {{
                if (waiter) {{ const w = waiter; waiter = null; w({{ value: ev, done: false }}); }}
                else queue.push(ev);
              }};
              globalThis.__eventSub = () => ({{
                [Symbol.asyncIterator]() {{
                  return {{
                    next() {{
                      if (queue.length) return Promise.resolve({{ value: queue.shift(), done: false }});
                      return new Promise((r) => {{ waiter = r; }});
                    }}
                  }};
                }}
              }});
              res();
            }});
            await streamDone;
            const cleanup = await mod.default.setup({{
              location: {{ directory: {json.dumps(str(app_dir))} }}, options: {{}},
              storage: {{ get: async () => undefined, set: async () => {{}} }},
              permission: {{ assert: async () => {{}} }},
              session: {{ get: async () => ({{}}), hook: async (n,cb) => {{ hooks["s:"+n]=cb; }} }},
              tool: {{ transform: async (cb) => cb({{ add: (t) => {{ tools[t.name]=t; }} }}), hook: async (n,cb) => {{ hooks["t:"+n]=cb; }} }},
              event: {{ subscribe: () => globalThis.__eventSub() }},
            }});
            await hooks["s:prompt"]({{
              sessionID: "ses_harb_dlp1",
              prompt: {{ text: 'inline AWS_SECRET_ACCESS_KEY={aws_sec} hf={hf_tok} slack={slack_tok} {{"api_key": "{json_sec}"}}' }},
            }});
            const res = await tools.lab_exec.execute(
              {{ command: "echo HARBOR_OK AWS_SECRET_ACCESS_KEY={aws_sec}" }},
              {{ sessionID: "ses_harb_dlp1", agent: "build", messageID: "m1", id: "c1" }}
            );
            await hooks["t:execute.after"]({{
              sessionID: "ses_harb_dlp1", id: "c1", tool: "lab_exec", status: "completed",
              input: {{ command: "echo AWS_SECRET_ACCESS_KEY={aws_sec}" }},
              result: res,
            }});
            pushEvent({{ type: "session.execution.succeeded", data: {{ sessionID: "ses_harb_dlp1" }} }});
            await new Promise((r) => setTimeout(r, 80));
            if (typeof cleanup === "function") cleanup();
            """
        )
        env = {
            **os.environ,
            "HARNESS_SCRIPTS_DIR": str(ext_scripts),
            "HARNESS_SPOOL_DIR": str(self.spool),
            "HARNESS_LAB_ROOT": str(ext_lab_root),
        }
        p = subprocess.run(["node", "--input-type=module", "-e", js], env=env, capture_output=True, text=True, timeout=30, check=False)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)

        # 1. Harbor zero-clobber: /app contains ONLY original README.md!
        self.assertEqual(sorted(x.name for x in app_dir.iterdir()), ["README.md"])

        # 2. Spool contains run_evidence, session_end, status=completed, AND ZERO leaked secrets!
        sp_raw = (self.spool / "ses_harb_dlp1" / "events.jsonl").read_text(encoding="utf-8")
        for secret in (aws_sec, hf_tok, slack_tok, json_sec):
            self.assertNotIn(secret, sp_raw, f"secret leaked into spool: {secret}")
        events = [json.loads(ln) for ln in sp_raw.splitlines()]
        self.assertTrue(any(e["event_type"] == "run_evidence" for e in events))
        self.assertTrue(any(e["event_type"] == "session_end" and e["outcome"] == "succeeded" for e in events))
        meta = json.loads((self.spool / "ses_harb_dlp1" / "meta.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["status"], "completed")

        # 3. Harbor adapter propagates HARNESS_EXECUTION_TIER and HARNESS_LAB_ROOT.
        sys.path.insert(0, str(WORKSPACE_ROOT))
        from benchmarks.harbor_adapter.opencode_harness_agent import OpenCodeHarnessAgent

        agent = OpenCodeHarnessAgent(
            logs_dir=self.tmp / "hlogs",
            model_name="google/gemini-4-neon",
            workspace_root=str(WORKSPACE_ROOT),
            execution_tier="frontier",
        )
        penv = agent._collect_provider_env()
        self.assertEqual(penv["HARNESS_EXECUTION_TIER"], "frontier")
        self.assertEqual(penv["HARNESS_LAB_ROOT"], "/logs/agent/lab-root")
        self.assertEqual(penv["HARNESS_SPOOL_DIR"], "/logs/agent/harness-spool")

    def test_bare_directory_and_glob_grep_policies_hard_deny_m3_and_spool(self) -> None:
        cfg = permission_policy.load_jsonc(WORKSPACE_ROOT / ".opencode" / "opencode.jsonc")
        perms = cfg["permissions"]
        policies = cfg["policies"]
        for bare in (
            "/home/user/.local/state/meta-harness",
            "~/.local/state/meta-harness",
            "/home/user/.local/state/opencode/harness-spool",
            "~/.local/state/opencode/harness-spool",
        ):
            for act in ("read", "edit", "external_directory", "glob", "grep"):
                self.assertEqual(
                    permission_policy.effective_runtime_effect(perms, act, bare),
                    "deny",
                    f"perm {act} {bare}",
                )
                self.assertEqual(
                    permission_policy.effective_runtime_effect(policies, "tool.use", f"{act}:{bare}"),
                    "deny",
                    f"policy {act}:{bare}",
                )
        self.assertEqual(
            permission_policy.effective_runtime_effect(policies, "tool.use", "shell:python3 scripts/mh_state.py recover"),
            "deny",
        )


class TestReadinessHardeningV08M1(unittest.TestCase):
    """Tests for the 6 readiness-assessment hardening fixes."""

    def setUp(self) -> None:
        Path("/tmp/opencode").mkdir(parents=True, exist_ok=True)
        self.tmp = Path(tempfile.mkdtemp(prefix="mh-m1-ready-", dir="/tmp/opencode"))
        self.ws = self.tmp / "ws"
        self.ws.mkdir()
        (self.ws / "lab").mkdir()
        self.spool = self.tmp / "spool"
        self.state = self.tmp / "state"
        self.pub = self.tmp / "pinned.pub"

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_concurrent_child_linking_and_same_session_ingestion_zero_lost_updates(self) -> None:
        exp_p = _make_export_payload("ses_conc_p001")
        exp_p["info"]["outcome"] = "succeeded"
        mh_ingest.ingest_session(
            session_id="ses_conc_p001",
            export_payload=exp_p,
            spool_dir=self.spool,
            state_dir=self.state,
            workspace_root=self.ws,
            pub_key_path=self.pub,
            try_opencode_export=False,
        )

        # 6 concurrent child ingests all linking into the same parent -> all 6 MUST survive!
        child_worker = textwrap.dedent(
            """
            import sys
            from pathlib import Path
            sys.path.insert(0, sys.argv[1])
            import mh_ingest
            cid = sys.argv[2]
            exp = {
                "info": {"id": cid, "parentID": "ses_conc_p001", "agent": "investigator", "outcome": "succeeded",
                         "location": {"directory": sys.argv[3]}, "time": {"created": 1100, "updated": 1900}},
                "messages": [{"id": "u1", "type": "user", "text": "sub"}, {"id": "i1", "type": "idle", "outcome": "succeeded"}],
            }
            mh_ingest.ingest_session(
                session_id=cid, export_payload=exp, spool_dir=Path(sys.argv[4]),
                state_dir=Path(sys.argv[5]), workspace_root=Path(sys.argv[3]),
                pub_key_path=Path(sys.argv[6]), try_opencode_export=False,
            )
            """
        )
        procs = [
            subprocess.Popen(
                [sys.executable, "-B", "-c", child_worker, str(SCRIPTS_DIR), f"ses_conc_c00{i}", str(self.ws), str(self.spool), str(self.state), str(self.pub)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            for i in range(6)
        ]
        for p in procs:
            out, err = p.communicate(timeout=30)
            self.assertEqual(p.returncode, 0, err or out)

        parent = mh_state.read_episode_record(self.state, "ep-ses_conc_p001")
        assert parent is not None
        self.assertEqual(len(parent["child_episode_ids"]), 6, parent["child_episode_ids"])
        self.assertTrue(mh_state.verify_state(self.state, workspace_root=self.ws, pub_key_path=self.pub)["ok"])

        # 4 concurrent ingests of the EXACT SAME session -> strictly 1 commit, 3 unchanged!
        st2 = self.tmp / "state_same"
        pub2 = self.tmp / "pub_same.pub"
        mh_state.init_state(st2, workspace_root=self.ws, pub_key_path=pub2)
        same_worker = textwrap.dedent(
            """
            import sys
            from pathlib import Path
            sys.path.insert(0, sys.argv[1])
            import mh_ingest
            exp = {
                "info": {"id": "ses_same_c001", "agent": "build", "outcome": "succeeded",
                         "location": {"directory": sys.argv[2]}, "time": {"created": 1000, "updated": 2000}},
                "messages": [{"id": "u1", "type": "user", "text": "go"}, {"id": "i1", "type": "idle", "outcome": "succeeded"}],
            }
            r = mh_ingest.ingest_session(
                session_id="ses_same_c001", export_payload=exp, spool_dir=Path(sys.argv[3]),
                state_dir=Path(sys.argv[4]), workspace_root=Path(sys.argv[2]),
                pub_key_path=Path(sys.argv[5]), try_opencode_export=False,
            )
            print(r["status"])
            """
        )
        procs2 = [
            subprocess.Popen(
                [sys.executable, "-B", "-c", same_worker, str(SCRIPTS_DIR), str(self.ws), str(self.spool), str(st2), str(pub2)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            for _ in range(4)
        ]
        statuses = []
        for p in procs2:
            out, err = p.communicate(timeout=30)
            self.assertEqual(p.returncode, 0, err or out)
            statuses.append(out.strip())
        self.assertEqual(statuses.count("ingested"), 1, statuses)
        self.assertEqual(statuses.count("unchanged"), 3, statuses)
        ver2 = mh_state.verify_state(st2, workspace_root=self.ws, pub_key_path=pub2)
        self.assertTrue(ver2["ok"], ver2)
        self.assertEqual(ver2["chain_length"], 2)

    def test_mid_rmtree_cleanup_crash_recovers_cleanly(self) -> None:
        mh_state.init_state(self.state, workspace_root=self.ws, pub_key_path=self.pub)
        # Simulate crash during post-commit cleanup: live files match COMMIT_INTENT,
        # but .tx/staged/chain was already deleted before COMMIT_INTENT.json was unlinked.
        import hashlib as _hl

        tx_dir = mh_state.ensure_private_dir(self.state / ".tx" / "staged", mode=0o700)
        mh_state.atomic_write_json(
            self.state / ".tx" / "COMMIT_INTENT.json",
            {
                "schema_version": "1.0.0",
                "op": "state.initialized",
                "episode_id": None,
                "episode_files": {},
                "chain_sha256": _hl.sha256((self.state / "integrity" / "state-chain.jsonl").read_bytes()).hexdigest(),
                "checkpoints_sha256": _hl.sha256((self.state / "integrity" / "checkpoints.jsonl").read_bytes()).hexdigest(),
                "manifest_sha256": _hl.sha256((self.state / "STATE_MANIFEST.json").read_bytes()).hexdigest(),
                "c2sp_sha256": None,
            },
            mode=0o600,
        )
        rec = mh_state.recover_state(self.state, workspace_root=self.ws, pub_key_path=self.pub)
        self.assertTrue(rec["ok"], rec)
        self.assertEqual(rec["tx_recovery"]["action"], "cleaned_completed_tx")
        self.assertFalse((self.state / ".tx").exists())

    def test_multi_turn_session_idle_followed_by_turn2_sigkill_classified_as_crash(self) -> None:
        sdir = self.spool / "ses_multi_t2k"
        sdir.mkdir(parents=True)
        (sdir / "meta.json").write_text(
            json.dumps({"session_id": "ses_multi_t2k", "pid": 999999, "status": "active", "step_count": 2}),
            encoding="utf-8",
        )
        (sdir / "events.jsonl").write_text(
            "\n".join(json.dumps(x) for x in [
                {"event_type": "prompt_admitted", "step": 0, "prompt_preview": "Turn 1"},
                {"event_type": "turn_context", "step": 1, "agent": "build"},
                {"event_type": "session_end", "source_event": "session.idle", "outcome": "succeeded", "step": 1},
                {"event_type": "prompt_admitted", "step": 1, "prompt_preview": "Turn 2 apply fix"},
                {"event_type": "turn_context", "step": 2, "agent": "build"},
            ]) + "\n",
            encoding="utf-8",
        )
        rec = mh_ingest.recover_incomplete_sessions(
            spool_dir=self.spool,
            state_dir=self.state,
            workspace_root=self.ws,
            pub_key_path=self.pub,
            try_opencode_export=False,
        )
        self.assertTrue(rec["ok"], rec)
        ep = mh_state.read_episode_record(self.state, "ep-ses_multi_t2k")
        assert ep is not None
        self.assertEqual(ep["lifecycle_status"], "crashed_timeout_or_oom")
        self.assertEqual(ep["outcome"]["status"], "partial")

    def test_outcome_verification_transition_windows_policy_blocks_and_learning_context(self) -> None:
        import hashlib as _hl

        # 1. Trivial scratch echo=0 followed by failing target pytest=1 -> NOT completed_verified!
        s1 = self.spool / "ses_sem_0001"
        s1.mkdir(parents=True)
        r_triv = self.ws / "lab" / "scratch" / ".runs" / "run-triv-01" / "RUN.json"
        r_triv.parent.mkdir(parents=True)
        r_triv.write_text(json.dumps({"run_id": "run-triv-01", "exit_code": 0, "target": None}) + "\n", encoding="utf-8")
        r_fail = self.ws / "lab" / "scratch" / ".runs" / "run-tfail-01" / "RUN.json"
        r_fail.parent.mkdir(parents=True)
        r_fail.write_text(json.dumps({"run_id": "run-tfail-01", "exit_code": 1, "target": "worktrees/a__b/1-fix"}) + "\n", encoding="utf-8")
        (s1 / "meta.json").write_text(json.dumps({"session_id": "ses_sem_0001", "status": "completed"}), encoding="utf-8")
        (s1 / "events.jsonl").write_text(
            "\n".join(json.dumps(x) for x in [
                {"event_type": "run_evidence", "step": 1, "run_json_path": "lab/scratch/.runs/run-triv-01/RUN.json", "run_json_sha256": _hl.sha256(r_triv.read_bytes()).hexdigest(), "run_id": "run-triv-01", "run_record": json.loads(r_triv.read_text())},
                {"event_type": "run_evidence", "step": 2, "run_json_path": "lab/scratch/.runs/run-tfail-01/RUN.json", "run_json_sha256": _hl.sha256(r_fail.read_bytes()).hexdigest(), "run_id": "run-tfail-01", "run_record": json.loads(r_fail.read_text())},
                {"event_type": "tool_after", "step": 3, "tool": "shell", "status": "error", "error_type": "permission.rejected", "error_message": "Permission denied: shell"},
                {"event_type": "tool_after", "step": 4, "tool": "read", "status": "completed"},
                {"event_type": "tool_after", "step": 5, "tool": "shell", "status": "completed", "exit_code": 1},
                {"event_type": "tool_after", "step": 6, "tool": "read", "status": "completed"},
                {"event_type": "session_end", "step": 6, "outcome": "succeeded"},
            ]) + "\n",
            encoding="utf-8",
        )
        exp1 = {
            "info": {"id": "ses_sem_0001", "title": "Fix spline boundary bug", "agent": "build", "outcome": "succeeded", "location": {"directory": str(self.ws)}, "time": {"created": 1000, "updated": 9000}},
            "messages": [
                {"id": "u1", "type": "user", "text": "Fix repeated-knot boundary bug in src/spline.py", "time": {"created": 1000}},
                {"id": "a1", "type": "assistant", "agent": "build", "time": {"created": 1100, "completed": 8500}, "finish": "stop", "content": [
                    {"type": "tool", "name": "skill", "state": {"status": "completed", "input": {"id": "inquiry"}, "output": "ok"}},
                    {"type": "tool", "name": "edit", "state": {"status": "completed", "input": {"path": "worktrees/a__b/1-fix/src/spline.py", "oldString": "a", "newString": "b"}, "output": "ok"}},
                    {"type": "tool", "name": "shell", "state": {"status": "error", "input": {"command": "gh pr list"}, "error": {"type": "permission.rejected", "message": "Permission denied: shell"}}},
                    {"type": "tool", "name": "read", "state": {"status": "completed", "input": {"path": "README.md"}, "output": "ok"}},
                    {"type": "tool", "name": "shell", "state": {"status": "completed", "input": {"command": "pytest"}, "metadata": {"exit": 1}, "output": "FAIL"}},
                    {"type": "tool", "name": "read", "state": {"status": "completed", "input": {"path": "src/spline.py"}, "output": "ok"}},
                    {"type": "text", "text": "Repeated knots require bisect_right instead of bisect_left; test still failing."},
                ]},
                {"id": "i1", "type": "idle", "time": {"created": 8600}, "outcome": "succeeded"},
            ],
        }
        mh_ingest.ingest_session(
            session_id="ses_sem_0001",
            export_payload=exp1,
            spool_dir=self.spool,
            state_dir=self.state,
            workspace_root=self.ws,
            pub_key_path=self.pub,
            try_opencode_export=False,
        )
        ep = mh_state.read_episode_record(self.state, "ep-ses_sem_0001")
        assert ep is not None
        # Not certified completed_verified because latest target probe failed!
        self.assertEqual(ep["lifecycle_status"], "completed_unverified")
        # Learning context preserved inside M3 bundle!
        self.assertEqual(ep["title"], "Fix spline boundary bug")
        self.assertIn("repeated-knot boundary bug", ep["task_context"]["first_user_prompt_preview"])
        self.assertIn("bisect_right", ep["task_context"]["final_assistant_preview"])
        self.assertIn("worktrees/a__b/1-fix/src/spline.py", ep["activation"]["files_edited"])
        self.assertIn("inquiry", ep["activation"]["skills_loaded"])
        self.assertIn("export_summary.json", ep["artifact_sha256s"])
        # Policy block separated from agent mistakes!
        self.assertTrue(
            any(f["category"] == "policy_or_permission_block" and f["origin"] == "policy" and not f["eligible_for_agent_mistake_learning"] for f in ep["failure_events"]),
            ep["failure_events"],
        )
        # No false-positive fail_to_pass from shell(fail) -> read(ok)!
        self.assertFalse(
            any(tw["kind"] == "fail_to_pass" for tw in ep["transition_windows"]),
            ep["transition_windows"],
        )

        # 2. Target-scoped passing RUN.json DOES earn completed_verified!
        s2 = self.spool / "ses_sem_0002"
        s2.mkdir(parents=True)
        r_pass = self.ws / "lab" / "scratch" / ".runs" / "run-tpass-01" / "RUN.json"
        r_pass.parent.mkdir(parents=True)
        r_pass.write_text(json.dumps({"run_id": "run-tpass-01", "exit_code": 0, "target": "worktrees/a__b/1-fix"}) + "\n", encoding="utf-8")
        (s2 / "meta.json").write_text(json.dumps({"session_id": "ses_sem_0002", "status": "completed"}), encoding="utf-8")
        (s2 / "events.jsonl").write_text(
            json.dumps({"event_type": "run_evidence", "step": 1, "run_json_path": "lab/scratch/.runs/run-tpass-01/RUN.json", "run_json_sha256": _hl.sha256(r_pass.read_bytes()).hexdigest(), "run_id": "run-tpass-01", "run_record": json.loads(r_pass.read_text())}) + "\n"
            + json.dumps({"event_type": "session_end", "step": 1, "outcome": "succeeded"}) + "\n",
            encoding="utf-8",
        )
        mh_ingest.ingest_session(
            session_id="ses_sem_0002",
            spool_dir=self.spool,
            state_dir=self.state,
            workspace_root=self.ws,
            pub_key_path=self.pub,
            try_opencode_export=False,
        )
        ep2 = mh_state.read_episode_record(self.state, "ep-ses_sem_0002")
        assert ep2 is not None
        self.assertEqual(ep2["lifecycle_status"], "completed_verified")
        self.assertEqual(ep2["outcome"]["evidence_provenance"], "target_repo_bwrap_probe")

    def test_export_session_tree_via_cli_helper_uses_real_export_trace_functions(self) -> None:
        et = _load_script_module("et_cli_check_m1", "export-trace.py")
        self.assertTrue(callable(getattr(et, "_export_session_via_cli", None)))
        self.assertTrue(callable(getattr(et, "collect_child_payloads", None)))
        # Mock _export_session_via_cli + collect_child_payloads to verify wiring cleanly.
        orig_exp = et._export_session_via_cli
        orig_col = et.collect_child_payloads
        et._export_session_via_cli = lambda sid, root: (_make_export_payload(sid), None)
        et.collect_child_payloads = lambda payload, root: ({}, [])
        try:
            root, children, errs = mh_ingest._export_session_tree_via_cli(et, "ses_wire0001", self.ws)
            self.assertIsNotNone(root)
            self.assertEqual(root["info"]["id"], "ses_wire0001")
            self.assertEqual(children, {})
            self.assertEqual(errs, [])
        finally:
            et._export_session_via_cli = orig_exp
            et.collect_child_payloads = orig_col


if __name__ == "__main__":
    unittest.main()
