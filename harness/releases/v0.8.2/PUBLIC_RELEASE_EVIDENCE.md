# HARNESS_v0.8.2 — Public Release Portability, Security & IP Validation Evidence

- **Release:** `v0.8.2` (`HARNESS_v0.8.2`, built directly on top of untouched frozen Milestone 2 baseline `HARNESS_v0.8.1`)
- **Public Repository Target:** `HimanshuPathak2725/opencode-meta-harness` (fresh clean public repository; prior R&D snapshots remain archived in the private development repository)
- **License:** Apache License, Version 2.0 (`LICENSE`, `NOTICE`)
- **Preserved M2 Anchor:** `harness/releases/v0.8.1/M2_RELEASE_EVIDENCE.md` (SHA-256 `bec289d6c1714115502d7037c10207871db8e613f63de10ee79cb43e21c72bf6`, untouched byte-for-byte)

---

## 1. Summary of `HARNESS_v0.8.2` Upgrades Over `HARNESS_v0.8.1`

### 1.1 External-User Security Fixes (Eliminating Hardcoded Identity & Security Inversion)
1. **Identity-agnostic, zero-drift `.opencode/opencode.jsonc`:**
   - Removed hardcoded personal home-directory `external_directory` rules, hardcoded workstation worktree paths, hardcoded author GitHub-handle rules, and bare CWD-relative `git push fork ...` allows.
   - Bounded publishing shell rules (`gh repo fork`, `git -C worktrees/?*__?*/?* push`, `gh pr create --draft`, `gh pr edit`) default to `effect: "ask"` in static `opencode.jsonc` so zero unattended external GitHub mutations can occur even if the plugin is unloaded, while all destructive/force/non-draft/metacharacter rules remain hard-denied.
   - Added hard non-interactive OpenCode V2 `policies` denials on `edit:harness/policy/local-contributor.json`, `edit:**/local-contributor.json`, `edit:harness/integrity/*.pub`, `shell:*local-contributor.json*`, and `shell:*HARNESS_GITHUB_USER*`.
2. **Fail-closed dynamic contributor guard (`.opencode/plugins/harness-kernel/index.ts`, `scripts/publish_capabilities.py`, `scripts/permission_policy.py`):**
   - Loads `contributor_fork_owner` dynamically from gitignored, agent-edit-denied `harness/policy/local-contributor.json` (with validated `HARNESS_GITHUB_USER` parent-env fallback; inline shell `HARNESS_GITHUB_USER=...` overrides are blocked).
   - Fails closed across `gh repo fork`, `gh pr create`, `gh pr edit`, and `git push` whenever `contributor_fork_owner` is unconfigured or a placeholder.
   - Dynamically enforces self-repo denial (`<configured_owner>/*`) and `--head <configured_owner>:(fix|feat|oss)/...` matching for any adopter, eliminating the external-user security inversion present in `v0.8.1`.
3. **Closed root-`.git` Membrane 1 hazards (safe `git clone` workspaces):**
   - Added `GIT_CEILING_DIRECTORIES` and missing-`.git` fail-closed validation in `scripts/lab.py` (`_run_sandboxed_git_cmd`) so sandboxed `lab.py git` cannot walk upward into a cloned workspace root `.git`.
   - Enforced `worktrees/<owner>__<repo>/<slug>` confinement inside `assertSafeGitPushArgs` (`.opencode/plugins/harness-kernel/index.ts`) so `git push` from workspace root is blocked even in a `git clone`.
4. **Fixed `opencode-meta-harness` repo-name false positive in M3 isolation patterns:**
   - Replaced overbroad `*meta-harness*` shell/policy patterns with path-bounded M3 state patterns (`*/meta-harness`, `*/meta-harness/*`, `* meta-harness*`, `*.local/state/meta-harness*`, `*meta-harness/{episodes,diagnoses,knowledge,integrity,keys,STATE_MANIFEST.json}*`) so workspaces cloned as `opencode-meta-harness` execute cleanly while `~/.local/state/meta-harness/` remains strictly blocked.
5. **Hardened `scripts/safe-fetch.py` (`_validate_and_resolve_out_path`):**
   - Explicitly rejects `--out` targeting `$HOME` or `$HOME` dotfiles even when `$HOME` resides under `/tmp/opencode` (common in CI and clean-room sandboxes), preventing `$HOME/.gitconfig` overwrite.
6. **Atomic M3 key-init & anti-TOFU bootstrap boundary (`scripts/mh_state.py`, `scripts/bootstrap-workspace.py`, `scripts/check-session-preflight.py`):**
   - `mh_state.py init` validates pinned verifier public-key compatibility before creating directories or generating private keys, eliminating half-initialized `CORRUPTED` state on key mismatch.
   - Public distribution excludes maintainer `harness/integrity/*.pub` files (`.gitignore`); adopters run idempotent one-command `scripts/bootstrap-workspace.py [--github-user <handle>]`; `scripts/check-session-preflight.py` fails closed until all three `.pub` keys (`witness.pub`, `human-approval.pub`, `m3-witness.pub`) are pinned.

### 1.2 Clean-Room Reproducibility, CI & Packaging
- Added `pyproject.toml` (`requires-python = ">=3.11"`, `cryptography >= 42.0.0`), `LICENSE` (Apache-2.0), `NOTICE`, `SECURITY.md`, `CONTRIBUTING.md`, and `CITATION.cff`.
- Updated `scripts/create-snapshot.py` to record portable workspace-relative `source.root = "."` by default.
- Updated `scripts/check-workspace.py` and `scripts/verify-workspace.sh` to validate all present `HARNESS_v*` baselines dynamically, support both isolated `git clone` workspaces and `--standalone-no-git` exports, support `HARNESS_SKIP_LIVE_OPENCODE=1`, and distinguish uninitialized fresh clones from tampering.
- Fixed clean-clone test issues: split all unbroken synthetic secret tokens (`xoxb-`, `ghp_`, `sk-ant-`, `sk-proj-`) to prevent GitHub Push Protection (`GH013`) false positives; fixed `test_security_and_sandbox_v03.py:506` empty-history assumption; replaced vacuous trace pass in `test_meta_harness_m2_v08.py` with self-contained synthetic fixtures; replaced personal `~/.cache/qcdevs-venv` in `test_lab_and_autonomy_v05.py`; probed Node `>= 22.18` TypeScript stripping cleanly; updated `benchmarks/harbor_adapter/opencode_harness_agent.py` (`bubblewrap` install, `opencode_version`, `HARNESS_v0.8.2` default).
- Updated root and subsystem documentation (`README.md`, `AGENTS.md`, `ARCHITECTURE.md`, `WORKFLOW.md`, `AGENT_ROUTING.md`, `RESEARCH_BASIS.md`, `harness/README.md`, `tests/README.md`, `harness/history/README.md`) to accurately communicate the dual identity (practical engineering harness + M1/M2 self-improving meta-harness research foundation, with live cross-session self-improvement explicitly scoped to future M3+ research).

---

## 2. Historical Baseline & Release Hygiene Disposition

- **Investigation result:** All 16 pre-public immutable baselines (`HARNESS_v0.1.0`–`HARNESS_v0.8.1`) record origin workstation paths and `HARNESS_v0.1.3`–`HARNESS_v0.8.1` embed author-specific GitHub handle rules inside SHA-256-sealed files.
- **Public staging policy:** Pre-public R&D snapshots (`HARNESS_v0.1.0`–`HARNESS_v0.8.1`) remain archived verbatim in the private development repository. The fresh public repository `opencode-meta-harness` starts cleanly at portable `HARNESS_v0.8.2` with zero hardcoded workstation paths, zero personal Gmail, zero maintainer `.pub` keys, zero private traces/holdout runs, zero Terminal-Bench canary artifacts or model weights, and zero third-party/LGPL-3.0 upstream repo dumps.
- **Release tarball scope:** The deterministic release tarball (`opencode-meta-harness-v0.8.2.tar.gz`) is intentionally built as a standalone non-Git runtime workspace archive (omitting `.git/` and `.github/`), whereas GitHub's tag source archive includes `.github/workflows/`.
- **`M2_RELEASE_EVIDENCE.md` errata (preserving SHA-256 immutability):**
  1. `harness/releases/v0.8.1/M2_RELEASE_EVIDENCE.md` lines 51 and 85 state `17` M2 test suites in `tests/test_meta_harness_m2_v08.py`; the actual count at `HARNESS_v0.8.1` freeze was `18` `test_*` methods (expanded to `20` in `v0.8.2`), and the AST line span cited at line 76 is lines `786–854` (vs. `794–833`).
  2. The `ses_*` IDs referenced in `M2_RELEASE_EVIDENCE.md` are opaque local audit provenance identifiers from the private development environment and contain no credentials or personal data.

---

## 3. Apache-2.0 Ownership, Dependency & IP Compliance Validation

- **Authorship & title:** 100% single human author (`Himanshu Pathak`, 13/13 commits in private R&D lineage; zero external contributors, zero third-party CLAs). Author confirms unilateral ownership / absence of conflicting third-party IP assignment before public release.
- **Third-party code & redistribution check:** Zero vendored third-party code or datasets across the staged public repository (`.opencode/` skills verified independent of `janestreet/agent_skills`; `benchmarks/two_membrane_v1/` is 100% original Python stdlib synthetic tasks; `benchmarks/harbor_adapter/` is a clean-room plugin interface implementation). Local runtime directories containing LGPL-3.0 (`theochem/grid`, `theochem/gbasis`) or MIT (`ML4SCI/DeepLense-AI-Scientist`) upstream clones/diffs/traces and personal `website/`/`website-v2/` monographs are strictly excluded via allowlist staging and `.gitignore`.
- **Dependency compatibility with Apache-2.0:**
  - `cryptography` (`Apache-2.0 OR BSD-3-Clause`), Python stdlib (`PSF-2.0`), OpenCode V2 / `@opencode/plugin` (`MIT`), Node.js (`MIT`), `gh` (`MIT`), optional `harbor` (`Apache-2.0`), optional `ruff` (`MIT`): fully compatible with Apache-2.0.
  - `bubblewrap` (`LGPL-2.0-or-later`) and `git` (`GPL-2.0-only`): invoked strictly as external OS CLI subprocesses; no linking or redistribution, imposing zero copyleft obligations on `opencode-meta-harness`.
