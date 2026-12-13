"""Harbor Framework (v0.28+) custom installed agent adapter for OpenCode V2 + frozen HARNESS_v* snapshots.

Implements Harbor's current BaseInstalledAgent lifecycle (`install`, `configure`,
`@with_prompt_template run`, and `populate_context_post_run`) while remaining
standalone-importable for local unit testing when the optional `harbor` package is
not installed.

Key design guarantees for containerized benchmarks (Terminal-Bench, SWE-bench Pro):
- Stages the frozen HARNESS_v* snapshot (`.opencode/`, `AGENTS.md`, `scripts/`) into
  `/installed-agent/harness` and wires `XDG_CONFIG_HOME=/installed-agent/xdg` so ZERO
  files are added to or clobbered inside the benchmark task's working tree (`/app`).
- Streams the task instruction via stdin file redirection (matching Harbor PR #4615)
  to avoid argv length limits and shell-quoting hazards.
- Parses `/logs/agent/opencode.jsonl` token, cache, step, and cost telemetry directly
  into Harbor's `AgentContext`.

Example:
    PYTHONPATH=. harbor run \\
      -d terminal-bench/terminal-bench@3.0.0 \\
      --agent-import-path benchmarks.harbor_adapter.opencode_harness_agent:OpenCodeHarnessAgent \\
      --agent-kwarg snapshot_dir=harness/baseline/HARNESS_v0.8.2 \\
      -m <provider>/<model> \\
      --n-concurrent 2
"""

from __future__ import annotations

import functools
import json
import os
import shlex
import tarfile
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

try:
    from harbor.agents.installed.base import BaseInstalledAgent, with_prompt_template  # type: ignore
    from harbor.environments.base import BaseEnvironment  # type: ignore
    from harbor.models.agent.context import AgentContext  # type: ignore

    HARBOR_INSTALLED = True
except ImportError:  # pragma: no cover - optional runtime dependency
    HARBOR_INSTALLED = False

    def with_prompt_template(fn: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(fn)
        async def wrapper(self: Any, instruction: str, *args: Any, **kwargs: Any) -> Any:
            return await fn(self, instruction, *args, **kwargs)

        return wrapper

    @dataclass
    class AgentContext:
        n_input_tokens: int | None = None
        n_output_tokens: int | None = None
        n_cache_tokens: int | None = None
        cost_usd: float | None = None
        metadata: dict[str, Any] = field(default_factory=dict)

    class BaseEnvironment:  # minimal structural stub for standalone unit tests
        default_user: str | int | None = None

        async def exec(
            self,
            command: str,
            cwd: str | None = None,
            env: dict[str, str] | None = None,
            timeout_sec: int | None = None,
            user: str | int | None = None,
        ) -> Any:
            raise NotImplementedError

        async def upload_file(self, source_path: Path | str, target_path: str) -> None:
            raise NotImplementedError

    class BaseInstalledAgent:  # minimal structural stub for standalone unit tests
        def __init__(self, logs_dir: Path, model_name: str | None = None, **kwargs: Any) -> None:
            self.logs_dir = Path(logs_dir)
            self.model_name = model_name
            self._kwargs = kwargs

        async def exec_as_root(
            self,
            environment: BaseEnvironment,
            command: str,
            env: dict[str, str] | None = None,
            cwd: str | None = None,
            timeout_sec: int | None = None,
        ) -> Any:
            return await environment.exec(command=command, env=env, cwd=cwd, timeout_sec=timeout_sec, user="root")

        async def exec_as_agent(
            self,
            environment: BaseEnvironment,
            command: str,
            env: dict[str, str] | None = None,
            cwd: str | None = None,
            timeout_sec: int | None = None,
        ) -> Any:
            return await environment.exec(command=command, env=env, cwd=cwd, timeout_sec=timeout_sec, user=None)


RUNTIME_SCRIPTS = (
    "lab.py",
    "sandbox-run.py",
    "baseline_common.py",
    "permission_policy.py",
    "history_validation.py",
    "mh_state.py",
    "mh_retrieve.py",
)

SUPPORTED_PROVIDER_ENV_VARS = (
    "GOOGLE_GENERATIVE_AI_API_KEY",
    "GEMINI_API_KEY",
    "OPENROUTER_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GROQ_API_KEY",
)

HARNESS_REMOTE_ROOT = "/installed-agent/harness"
HARNESS_XDG_CONFIG = "/installed-agent/xdg"


class OpenCodeHarnessAgent(BaseInstalledAgent):
    """Harbor Installed Agent running OpenCode V2 configured with a frozen HARNESS_v* baseline."""

    SUPPORTS_ATIF: bool = False

    def __init__(
        self,
        logs_dir: Path,
        model_name: str | None = None,
        *,
        snapshot_dir: str = "harness/baseline/HARNESS_v0.8.2",
        workspace_root: str | None = None,
        agent_name: str = "build",
        opencode_version: str = "latest",
        execution_tier: str | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(logs_dir=logs_dir, model_name=model_name, **kwargs)
        self.workspace_root = Path(workspace_root).resolve() if workspace_root else Path(__file__).resolve().parents[2]
        snap = Path(snapshot_dir)
        self.snapshot_dir = snap.resolve() if snap.is_absolute() else (self.workspace_root / snap).resolve()
        self.agent_name = agent_name
        self.opencode_version = opencode_version
        self.execution_tier = execution_tier

    @staticmethod
    def name() -> str:
        return "opencode-two-membrane-harness"

    def version(self) -> str:
        manifest_path = self.snapshot_dir / "MANIFEST.json"
        if manifest_path.is_file():
            try:
                doc = json.loads(manifest_path.read_text(encoding="utf-8"))
                return str(doc.get("snapshot_id") or self.snapshot_dir.name)
            except (OSError, json.JSONDecodeError):
                pass
        return self.snapshot_dir.name

    def build_harness_bundle(self, output_tar_gz: Path) -> Path:
        """Package frozen HARNESS_v* interpreted payload (excluding metadata) + runtime scripts."""
        manifest_path = self.snapshot_dir / "MANIFEST.json"
        if not manifest_path.is_file():
            raise FileNotFoundError(f"missing MANIFEST.json in {self.snapshot_dir}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        output_tar_gz.parent.mkdir(parents=True, exist_ok=True)
        with tarfile.open(output_tar_gz, "w:gz") as tar:
            for rec in manifest.get("files") or []:
                if rec.get("category") == "metadata":
                    continue
                rel = rec["path"]
                src = self.snapshot_dir / rel
                if src.is_file():
                    tar.add(src, arcname=rel)
            for script_name in RUNTIME_SCRIPTS:
                src = self.workspace_root / "scripts" / script_name
                if src.is_file():
                    tar.add(src, arcname=f"scripts/{script_name}")
        return output_tar_gz

    def _collect_provider_env(self) -> dict[str, str]:
        env: dict[str, str] = {
            "PYTHONDONTWRITEBYTECODE": "1",
            "XDG_CONFIG_HOME": HARNESS_XDG_CONFIG,
            "HARNESS_SCRIPTS_DIR": f"{HARNESS_REMOTE_ROOT}/scripts",
            "HARNESS_SPOOL_DIR": "/logs/agent/harness-spool",
            "HARNESS_LAB_ROOT": "/logs/agent/lab-root",
            "PATH": "/root/.local/bin:/root/.opencode/bin:/usr/local/bin:/usr/bin:/bin",
        }
        tier = (self.execution_tier or os.environ.get("HARNESS_EXECUTION_TIER") or "").strip().lower()
        if tier in {"frontier", "scaffolded"}:
            env["HARNESS_EXECUTION_TIER"] = tier
        for key in SUPPORTED_PROVIDER_ENV_VARS:
            val = os.environ.get(key)
            if val:
                env[key] = val
        return env

    async def install(self, environment: BaseEnvironment) -> None:
        """Install system utilities (including bubblewrap when available) and OpenCode V2 CLI."""
        await self.exec_as_root(
            environment,
            command=(
                "if command -v apt-get >/dev/null 2>&1; then "
                "DEBIAN_FRONTEND=noninteractive apt-get update -qq && "
                "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates python3 git tar >/dev/null && "
                "(DEBIAN_FRONTEND=noninteractive apt-get install -y -qq bubblewrap >/dev/null || true); "
                "fi"
            ),
        )
        ver_arg = ""
        if self.opencode_version and self.opencode_version.strip().lower() not in {"latest", ""}:
            ver_arg = f" -s -- --version {shlex.quote(self.opencode_version.strip())}"
        await self.exec_as_agent(
            environment,
            command=(
                "if ! command -v opencode >/dev/null 2>&1; then "
                f"curl -fsSL https://opencode.ai/v2/install | bash{ver_arg}; "
                "fi && "
                'export PATH="$HOME/.local/bin:$HOME/.opencode/bin:$PATH" && '
                "opencode --version"
            ),
        )

    async def configure(self, environment: BaseEnvironment) -> None:
        """Stage the frozen HARNESS_v* snapshot into /installed-agent/harness without clobbering /app."""
        with tempfile.TemporaryDirectory(prefix="harbor-harness-stage-") as tmp:
            local_tar = Path(tmp) / "harness-bundle.tar.gz"
            self.build_harness_bundle(local_tar)
            remote_tar = "/installed-agent/harness-bundle.tar.gz"
            await environment.upload_file(local_tar, remote_tar)

        await self.exec_as_root(
            environment,
            command=(
                f"rm -rf {HARNESS_REMOTE_ROOT} {HARNESS_XDG_CONFIG}/opencode && "
                f"mkdir -p {HARNESS_REMOTE_ROOT} {HARNESS_XDG_CONFIG}/opencode /logs/agent/harness-spool /logs/agent/lab-root/lab && "
                f"tar -xzf /installed-agent/harness-bundle.tar.gz -C {HARNESS_REMOTE_ROOT} && "
                f"cp -r {HARNESS_REMOTE_ROOT}/.opencode/. {HARNESS_XDG_CONFIG}/opencode/ && "
                f"if [ -f {HARNESS_REMOTE_ROOT}/AGENTS.md ]; then "
                f"cp {HARNESS_REMOTE_ROOT}/AGENTS.md {HARNESS_XDG_CONFIG}/opencode/AGENTS.md; fi && "
                f"rm -f /installed-agent/harness-bundle.tar.gz"
            ),
        )

    @with_prompt_template
    async def run(
        self,
        instruction: str,
        environment: BaseEnvironment,
        context: AgentContext,
    ) -> None:
        """Execute OpenCode V2 headlessly against the Harbor task instruction (via file/stdin)."""
        if not self.model_name:
            raise ValueError(
                "model_name is required (e.g. 'google/gemini-4-hydrogen#high' or 'google/gemini-3.8-flash#low')"
            )
        with tempfile.TemporaryDirectory(prefix="harbor-instr-") as tmp:
            instr_file = Path(tmp) / "instruction.md"
            instr_file.write_text(instruction, encoding="utf-8")
            await environment.upload_file(instr_file, "/installed-agent/instruction.md")

        escaped_model = shlex.quote(self.model_name)
        escaped_agent = shlex.quote(self.agent_name)
        cmd = (
            'export PATH="$HOME/.local/bin:$HOME/.opencode/bin:$PATH" && '
            "mkdir -p /logs/agent && "
            f"opencode run --standalone --archived --format json --auto "
            f"-m {escaped_model} --agent {escaped_agent} "
            '"$(cat /installed-agent/instruction.md)" '
            "> /logs/agent/opencode.jsonl 2> /logs/agent/opencode.stderr.log"
        )
        await self.exec_as_agent(environment, command=cmd, env=self._collect_provider_env())

    def populate_context_post_run(self, context: AgentContext) -> None:
        log_path = self.logs_dir / "opencode.jsonl"
        if not log_path.is_file():
            return
        tok_in = tok_out = tok_cache = steps = 0
        cost = 0.0
        session_id: str | None = None
        for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
            raw = line.strip()
            if not raw.startswith("{"):
                continue
            try:
                ev = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if not session_id and isinstance(ev.get("sessionID"), str):
                session_id = ev["sessionID"]
            if ev.get("type") == "step_finish":
                steps += 1
                part = ev.get("part") if isinstance(ev.get("part"), dict) else {}
                if isinstance(part.get("cost"), (int, float)):
                    cost += float(part["cost"])
                tok = part.get("tokens") if isinstance(part.get("tokens"), dict) else {}
                tok_in += int(tok.get("input") or 0)
                tok_out += int(tok.get("output") or 0)
                cache = tok.get("cache") if isinstance(tok.get("cache"), dict) else {}
                tok_cache += int(cache.get("read") or 0)
        context.n_input_tokens = tok_in
        context.n_output_tokens = tok_out
        context.n_cache_tokens = tok_cache
        context.cost_usd = round(cost, 6)
        if isinstance(context.metadata, dict):
            context.metadata["harness_snapshot"] = self.version()
            context.metadata["opencode_session_id"] = session_id
            context.metadata["assistant_steps"] = steps
