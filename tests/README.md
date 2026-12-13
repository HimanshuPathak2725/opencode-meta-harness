# Regression Test Suite (`v0.8.3`)

This directory contains the automated `unittest` regression suite verifying all
workspace security boundaries, snapshot/restore integrity, single-source policy
parity, kernel sandbox isolation, benchmarking/Harbor adapters, and M1/M2
Meta-Harness capture, diagnosis, and retrieval invariants.

## Prerequisites & Running the Suite

- **Python `>= 3.11`** with **`cryptography >= 42.0.0`** (`python3 -m pip install -e .`).
- **Git `>= 2.35.2`** (for worktree/hook and `lab.py git` isolation tests).
- **Linux `bubblewrap` (`bwrap`)** (for live kernel namespace isolation tests;
  skipped automatically if unavailable).
- **Node.js `>= 22.18.0` (or `24+`)** (for executing `.opencode/plugins/harness-kernel/index.ts`
  directly via native TypeScript stripping; skipped automatically if unavailable).
- **OpenCode V2 (`>= 2.4.5`)** (optional; used only by live runtime registration tests).

From the workspace root, always invoke Python with `-B` (`PYTHONDONTWRITEBYTECODE=1`)
so `__pycache__` is never created inside `scripts/`:

```bash
python3 -B -m unittest discover -s tests -t .
```

Run a single module or test case:

```bash
python3 -B -m unittest tests.test_permissions
python3 -B -m unittest tests.test_meta_harness_m2_v08
python3 -B -m unittest tests.test_snapshot_restore.TestPruning
```

## Isolation Rules

Every mutable fixture is created under `TMPDIR` (falling back to `/tmp/opencode`)
via `tempfile.TemporaryDirectory`. Tests never mutate the active workspace
baseline, event log, configuration, templates, scripts, or host `~/.local/state/*`
stores. Tests run completely offline with zero live network fetches.

## Coverage (360 test methods in `v0.8.3` / 357 in PR #2 / 353 at `v0.8.2` tag across 16 modules)

| Module | Contract Exercised |
|---|---|
| `test_permissions.py` | Ordered last-match-wins evaluation, `.env.example` placement, scoped Build edit rules, immutable denies (`local-contributor.json`, `harness/integrity/*.pub`, baselines, `events.jsonl`), identity-agnostic `ask` publishing rules & fail-closed preflight (`effect="ask"`), 13-skill allowlist, OpenCode V2 hard `policies` (incl. non-false-positive check for `opencode-meta-harness` workspaces), single-source `sync-permissions.py` parity, and merged runtime verification across all 9 agents (`build`, `plan`, `explore`, `general`, `investigator`, `repo-analyst`, `adversarial-reviewer`, `test-auditor`, `harness-evolver`). |
| `test_capability_publishing.py` | Repository-agnostic publishing across diverse default branches, fine-grained PATs, 5-category failure-taxonomy separation, fail-closed unconfigured/mismatched/self-repo `local-contributor.json` rejection across both offline and isolated fake-`gh` `--live --command`/`--check-repo` paths, `ask`-gate live probing and wrapper resistance, project requirement checks (pre-PR contact, DCO, AI disclosure, OSS license), v2 `pre-push` hook enforcement, and sanitized `gh api -i` parsing. |
| `test_snapshot_restore.py` | Snapshot manifest schema/counts/checksums, symlink rejection, `discover_snapshots()`, atomic `create-snapshot.py`, verified external backups, pruning, and rollback recovery. |
| `test_active_drift.py` | Active payload drift detection against frozen baselines, unexpected managed file detection, symlink refusal, and mutable-area exclusion. |
| `test_script_integrity.py` | Script SHA-256, byte size, executable bits, entrypoint enforcement, symlink refusal, and `0644` manifest generation. |
| `test_history.py` | Append-only event schema, hash chaining, `legacy_prefix_sha256` tamper detection, external Ed25519 RFC-6962 Merkle witness 4-class tamper detection, runtime session model verification, `--approval-ref`, and `index.json` generation. |
| `test_contribution_generator.py` | `new-contribution.sh` argument validation, dynamic harness version discovery, placeholder substitution, `BROWSER_HANDOFF.md`, and paths with spaces. |
| `test_evolution_and_observability.py` | `export-trace.py` DLP scrubbing, `query-experience.py`, `screen-proposal.py`, `eval-harness.py` B4 isolation, `analyze-experiment.py` bootstrap/grading, `check-untrusted-instructions.py`, `install-worktree-guard.py`, and `check-contribution-gate.py`. |
| `test_security_and_sandbox_v03.py` | Live `bwrap` `strict` & `opencode-eval` isolation, B3 0-byte quarantine, Ed25519 witness & human-approval receipts, `safe-fetch.py` allowlist/SSRF/DLP/prompt-injection checks, and fail-closed `check-session-preflight.py` (anti-TOFU key check). |
| `test_lab_and_autonomy_v05.py` | `scripts/lab.py` kernel-sandboxed probes, RO `--venv` binding, read-only `lab.py git`, DLP-scrubbed `lab/memory/`, AST-indexed `lab/tools/`, and non-PR investigation gates. |
| `test_skill_system.py` | Explicit 13-skill allowlist enforcement, frontmatter checks, unallowlisted skill rejection, and dynamic workspace checks. |
| `test_continuum.py` | Read-only live GitHub OSS lifecycle triage (`scripts/oss-status.py`) and error/token sanitization. |
| `test_two_membrane_v06.py` | Single-call `lab.py exec` stdin/base64 execution, `harness-kernel` plugin tool registration, `ctx_lens` folding/restoration, spillover guard, and policy parity. |
| `test_benchmark_v07.py` | `two_membrane_v1` SHA-256 suite validation, interleaved benchmark runner, `strip_plugin` ablation, Harbor v0.28+ `OpenCodeHarnessAgent` bundling & telemetry parsing, and statistical primitives. |
| `test_meta_harness_m1_v08.py` | M1 trusted M3 state (`mh_state.py`), `0700`/`0600` permissions, flock concurrency, crash-safe `.tx/` recovery, Ed25519 checkpoints, live `bwrap` masking, durable `harness-spool/` capture & SIGKILL recovery, idempotent `mh_ingest.py`, parent-child linkage, DLP ordering, and `2.5 GiB` `RLIMIT_AS` OOM enforcement. |
| `test_meta_harness_m2_v08.py` | M2 offline diagnosis (`mh_diagnose.py`), anti-contamination, authoritative root-session counting, prompt-injection quarantine, `mh_retrieve --m2-safe` negation/scope/budget guarantees, all 9 author-run adversarial review rounds (`lab.py git` kernel-overlaid sanitized `.git/config`, zero-trust `harness-kernel` shell/git/gh guards), `v0.8.2` portability & external-user security (`opencode-meta-harness` workspace compatibility, fail-closed dynamic `AliceDev` contributor guard, root-`.git` push & walk-up blocks, `$HOME`-under-`/tmp/opencode` `safe-fetch.py` block, atomic `mh_state.py init`, idempotent `bootstrap-workspace.py`), and `v0.8.3` P1/P2 hardening (`\<LF>`/`\<CRLF>` line continuations, piped/stdin/heredoc/`-s` subshells, `assertSafeGitPushArgs` contributor/self-repo checks, `gh repo fork --clone=false`/`--remote=false`, `gh alias`, bundled `-wF.env`, `python3 -BXimporttime -m`, `mh_diagnose.py` AST dead-code duals, `create-snapshot.py` auto-discovery, and `verify-workspace.sh --require-eval-vault`). |

## Honest Verification Boundaries

A passing test suite verifies deterministic software contracts and regression
invariants — it does not prove that an LLM will obey prose instructions or that
same-UID host controls defend against arbitrary manually approved host shell
commands. See [`../SECURITY.md`](../SECURITY.md) and
[`../harness/releases/v0.8.1/M2_RELEASE_EVIDENCE.md`](../harness/releases/v0.8.1/M2_RELEASE_EVIDENCE.md)
for the explicit threat model and residual limits.
