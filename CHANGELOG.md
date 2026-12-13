# Changelog

All notable releases of `opencode-meta-harness` are documented in this file.

## [0.8.2] - 2026-12-13 — Initial Public Open-Source Release (Portable Three-Membrane Foundation)

Built cleanly on top of frozen Milestone 2 baseline `HARNESS_v0.8.1` (preserving
`HARNESS_v0.8.1` and `harness/releases/v0.8.1/M2_RELEASE_EVIDENCE.md` untouched).

### Security & External-User Portability
- **Identity-agnostic `.opencode/opencode.jsonc`:** Removed hardcoded personal
  paths (workstation home and worktree paths), personal GitHub owner
  rules, and bare CWD-relative `git push fork ...` allows. Bounded publishing
  rules default to `effect: "ask"` so zero unattended external writes occur even
  if the plugin is unloaded.
- **Fail-closed dynamic contributor guard:** `.opencode/plugins/harness-kernel/index.ts`,
  `scripts/publish_capabilities.py`, and `scripts/permission_policy.py` load
  `contributor_fork_owner` dynamically from gitignored, agent-edit-denied
  `harness/policy/local-contributor.json`, failing closed when unconfigured and
  dynamically enforcing self-repo denial and `--head` owner matching for every
  adopter (eliminating the external-user security inversion in `v0.8.1`).
- **Root-`.git` Membrane 1 hardening:** Added `GIT_CEILING_DIRECTORIES` and
  missing-`.git` refusal in `scripts/lab.py` (`_run_sandboxed_git_cmd`) and
  strict `worktrees/<owner>__<repo>/<slug>` enforcement in `assertSafeGitPushArgs`.
- **`opencode-meta-harness` workspace compatibility:** Replaced overbroad
  `*meta-harness*` shell/policy globs with path-bounded M3 state patterns so
  clones named `opencode-meta-harness` run cleanly while `~/.local/state/meta-harness/`
  remains strictly denied.
- **Hardened `scripts/safe-fetch.py`:** Refuses `--out` targeting `$HOME` or
  dotfiles even when `$HOME` sits under `/tmp/opencode`.
- **Atomic M3 key-init & anti-TOFU bootstrap:** `scripts/mh_state.py init`
  validates pinned `.pub` keys before creating directories/keys; excluded
  maintainer `harness/integrity/*.pub` keys; added idempotent one-command
  `scripts/bootstrap-workspace.py`; `scripts/check-session-preflight.py` fails
  closed until all three local Ed25519 verifier keys are initialized.

### Packaging, Licensing, CI & Documentation
- Licensed under **Apache License 2.0** (`LICENSE`, `NOTICE`, `CITATION.cff`).
- Added `pyproject.toml` (`requires-python >= 3.11`, `cryptography >= 42.0.0`),
  `SECURITY.md`, `CONTRIBUTING.md`, `.github/workflows/ci.yml`,
  `.github/workflows/pages.yml`, `.github/ISSUE_TEMPLATE/*`,
  `.github/PULL_REQUEST_TEMPLATE.md`, and hardened
  `.github/workflows/benchmark-harbor.yml` (sanitized aggregate summary upload only).
- Added the zero-tracking 8-page static website (`site/`), Archival Scientific
  Monograph brand identity (`docs/brand/BRAND_GUIDE.md`), 8 original accessible
  SVG architectural plates (`site/assets/diagrams/`), 7 editable Mermaid sources
  (`docs/diagrams/`), and 3 reproducible `$0` offline CLI demonstrations
  (`docs/demos/reproduce-demos.sh`, transcripts, posters, and animated recordings).
- Rewrote `README.md`, `AGENTS.md`, `ARCHITECTURE.md`, `WORKFLOW.md`,
  `AGENT_ROUTING.md`, `RESEARCH_BASIS.md`, `harness/README.md`, `tests/README.md`,
  and `harness/history/README.md` with honest M1/M2 vs. future M3+ positioning
  and caveated `v0.7.x` empirical results.
- Recorded `harness/releases/v0.8.2/PUBLIC_RELEASE_EVIDENCE.md` (including
  non-mutating errata for `M2_RELEASE_EVIDENCE.md`: `18` M2 test methods at
  freeze vs. prose `17`, AST span lines `786-854`, and local provenance `ses_*` note).

## [0.8.1] - 2026-12-13 — Milestone 2: Offline Episode Diagnosis, Validated Knowledge & Cross-Session Retrieval
- Added `scripts/mh_diagnose.py` (deterministic anti-contaminated offline episode
  diagnosis, `KnowledgeUnit` lifecycle requiring `>= 2` independent authoritative
  root sessions or explicit human validation, zero-width-normalized
  prompt-injection quarantine) and `scripts/mh_retrieve.py` (`--m2-safe`
  validated-only, negation-aware anti-condition retrieval exposed as `mh_retrieve`
  plugin tool).
- Hardened `scripts/lab.py git` with kernel `--ro-bind` allowlist-only sanitized
  `.git/config` overlays and hardened `.opencode/plugins/harness-kernel/index.ts`
  across 9 independent adversarial audit rounds (`harness/releases/v0.8.1/M2_RELEASE_EVIDENCE.md`).

## [0.8.0] - 2026-12-09 — Milestone 1: Trust & Capture Perimeter
- Added `~/.local/state/meta-harness/` Ed25519-pinned external M3 store
  (`scripts/mh_state.py`), crash-resilient DLP-scrubbed turn capture spool
  (`~/.local/state/opencode/harness-spool/`), idempotent `EpisodeRecord`
  ingestion separating environmental failures (`scripts/mh_ingest.py`), and
  `2.5 GiB` default `RLIMIT_AS` enforcement in `lab_exec` / `scripts/lab.py`.

## [0.1.0 - 0.7.1] - Pre-Public R&D Lineage (Archived Privately)
- Established Membrane 1 (`bwrap:strict`, OpenCode V2 `policies`, Ed25519 Merkle
  witness, safe egress, capability-scoped publishing), Membrane 2 (`harness-kernel`
  `lab_exec`, `ctx_lens`, `[meter]`, Runtime B3 firewall, spillover guard), and
  `two_membrane_v1` + Harbor v0.28+ benchmarking (`harness/releases/v0.7.0/EVALUATION_REPORT.md`).
