# Changelog

All notable releases of `opencode-meta-harness` are documented in this file.

## [0.8.3] - 2026-12-13 — Governed Security Hardening, Citation Sync & Maintenance Release (`HARNESS_v0.8.3`)

Built cleanly as a human-authorized successor baseline snapshot (`HARNESS_v0.8.3`,
46 governed payload files) atop preserved immutable `HARNESS_v0.8.2` (untouched
byte-for-byte), `M2_RELEASE_EVIDENCE.md`, `PUBLIC_RELEASE_EVIDENCE.md`, and
`EVALUATION_REPORT.md`.

### P1 & P2 Governed Shell, Plugin & Policy Hardening
- **P1 Backslash-newline (`\<LF>`, `\<CRLF>`) & piped/bare/stdin subshell hardening
  (`.opencode/plugins/harness-kernel/index.ts`, `harness/policy/policy-source.json`,
  `.opencode/opencode.jsonc`):**
  - Added `preprocessBashLineContinuations()` tracking both `inSingle` and
    `inDouble` quote states to normalize POSIX/Bash backslash-newline line
    continuations outside single quotes prior to tokenization and fail closed on
    mid-token line-continuation obfuscation (e.g., `g\<LF>h`, `g\<LF>it`,
    `.en\<LF>v`, `mh_\<LF>retrieve`, even after double-quoted apostrophes like
    `"don't"`), while preserving legitimate multiline commands and single-quoted
    literals.
  - Added piped, bare stdin-reading, redirected, heredoc, `-s`, `source`/`.`,
    `exec <`, `xargs`, and ANSI-C `<<<` subshell guards (`| bash`, `| (bash)`,
    `| { true; bash; }`, `| env -S bash`, `| taskset 1 bash`, `| chrt -o 0 bash`,
    `bash < ...`, `bash << ...`, `bash <&3`, `exec < ...`, `source <(...)`,
    `bash --rcfile ... -s`, `xargs sh -c`, `bash <<<$'...'`) in
    `assertSafeShellCommand()`.
  - Added scanner-compatible OpenCode V2 non-interactive hard `policies` denying
    bare shells (`shell:bash`, `shell:sh`, `shell:*/bash`, `shell:*/sh`, etc.),
    `-s`/`--stdin`/`<` invocations, and space-bounded piped shells
    (`shell:*| bash *`, `shell:*| sh *`, `shell:*| env bash *`, `shell:*| env sh *`,
    `shell:*| */bash *`, `shell:*| */sh *`) with zero false positives on
    `ls /tmp/\nls /var`, `| sha256sum`, `| shuf`, `bash scripts/verify-workspace.sh`,
    and `python3 \<LF>  -m unittest`.
- **P2 `harness-kernel/index.ts` & plugin-unloaded `opencode.jsonc` hardening:**
  - Added `loadConfiguredForkOwner()`, case-folded self-repo worktree checks,
    and `.git` gitfile-to-repository-slug binding inside `assertSafeGitPushArgs()`
    and `assertSafeGitDirChain()`.
  - Required `--clone=false` or `--remote=false` on `gh repo fork`, blocked
    `gh repo -*` and mutating `sync`/`unarchive`/`autolink`/`set-default`/`clone`,
    and blocked `gh alias` in both `harness-kernel` and static rules.
  - Replaced naive short-flag scans on `gh pr comment` / `gh issue comment` /
    `gh issue create` with `assertSafeGhCommentOrIssueArgs()` (stepping over
    value-taking flags, closing `-b --attach --attach` / `-b -F -F` desyncs,
    rejecting stdin `-F -`, and eliminating false positives on `-Rowner/repo` /
    `-b"fix workflow"` / `-Fworktrees/...`).
  - Hardened `python3 -m` scanning against bundled `-X`/`-W` flags and `$VAR`/
    `{a,b}` split module names, and fixed `isDirectLabPyScriptExec` for
    `python3 -X utf8 scripts/lab.py git status`.
  - Hardened static `opencode.jsonc`, `policy-source.json`, `publish_capabilities.py`,
    and `agents.plan` against `/usr/bin/git push`, attached `git -C`/`-c`, `+`
    force refspecs & `:` refspecs, `origin`/`upstream`, `-P`, `--no-pager`,
    `--git-dir=`/`--work-tree=`, `gh pr create --draft=*`/`-d*`/`--attach*` &
    attached short flags, `gh pr edit` attached short flags + `--attach`,
    wrapped `?*gh ...`, and `*$*` variable expansion (`894` ordered permission
    rules + `244` V2 hard policies across all 6 synced surfaces).
  - Updated `FRONTIER_DISTILLED_SYSTEM` wording to `"Three-Membrane"` + `mh_retrieve`.

### Governed Documentation & Non-Governed Maintenance
- **Governed docs synced (`RESEARCH_BASIS.md`, `harness/README.md`, `AGENTS.md`,
  `AGENT_ROUTING.md`, `ARCHITECTURE.md`, `WORKFLOW.md`):** Updated `RESEARCH_BASIS.md`
  with the verified `2025–2026` range, published venues/DOIs (COLM/ICLR/EMNLP/
  NeurIPS/IEEE SaTML/IEEE SCAM/IEEE BCCA/ACM LMPL/REALM/MemAgents), and
  AgentCap, Hodoscope, and Harness-RSI companion-repo precision notes; aligned
  `harness/README.md` review provenance wording.
- **Non-governed CLI & static-analysis maintenance:**
  - `scripts/create-snapshot.py`, `scripts/check-baseline.py`, &
    `scripts/update-script-integrity.py`: defaulted `--from-manifest`,
    `--snapshot`, and `--harness-version` to `baseline_common.latest_snapshot(root)`.
  - `scripts/verify-workspace.sh`: separated optional external B4 eval vault
    enforcement into `--require-eval-vault` so `--strict` passes cleanly on
    bootstrapped external workspaces and CI (`--strict --standalone-no-git`).
  - `scripts/mh_state.py`: surfaced `diagnoses=` and `knowledge=` counts in
    human-readable `verify` / `status` output.
  - `scripts/lab.py`: removed unused `MEM_ID_RE` constant.
  - `scripts/mh_diagnose.py`: closed static dead-code AST duals (`if []:`,
    `if [*[]]:`, `if {**{}}:`, `if set():`, `if +0:`, `if 0 or 0:`, empty
    `range(...)`, `for _ in set():`, comprehension `if False`, unconsumed
    `GeneratorExp`, uncalled `TextTestRunner()`) while preserving live calls
    inside conditions/iterables/variable-bound `TextTestRunner().run(...)`.
  - `pyproject.toml`: bumped to `0.8.3` and gated optional `harbor>=0.28.0` on
    `python_version >= '3.12'`.
- **Verification & release evidence:** Added `3` new regression test methods
  (`360` total across 16 modules, up from `357`), cut immutable
  `harness/baseline/HARNESS_v0.8.3/` (`0` drift; `HARNESS_v0.8.2` preserved
  byte-for-byte), re-hashed all `42` scripts in `harness/integrity/scripts.json`,
  and added [`harness/releases/v0.8.3/RELEASE_EVIDENCE.md`](harness/releases/v0.8.3/RELEASE_EVIDENCE.md).

## [0.8.2-post] — Public Credibility, Evidence Alignment & Mode B Preflight Remediation (PR #2)

Preserves frozen `HARNESS_v0.8.2` (46 governed payload files, tag `v0.8.2`),
`M2_RELEASE_EVIDENCE.md`, `PUBLIC_RELEASE_EVIDENCE.md`, and
`EVALUATION_REPORT.md` untouched byte-for-byte.

### Mode B Publishing Preflight Security & Behavior Fixes
- **`scripts/check-publish-preflight.py`:** Unified command target extraction on
  the single canonical argv parser in `permission_policy` (eliminating
  option-value `--repo`/`--base` live-probe bypass and cross-repo spoofing);
  fixed `--live --command` live GitHub probing gate so explicit `ask`-default
  publishing rules (introduced in `v0.8.2`) run live platform probes and fail
  closed (`require_live_platform=True`) if probing did not run; removed ambient
  `_gh_login()` / `platform["auth"]["login"]` fallback that bypassed
  unconfigured `local-contributor.json`, masked `PLATFORM_IDENTITY_MISMATCH`,
  and allowed self-repo mutations under identity mismatch; added
  `allow_abbrev=False` and explicit `(HUMAN APPROVAL REQUIRED: ask)` CLI output.
- **`scripts/permission_policy.py`:** Added canonical
  `extract_publish_command_target()`, `has_shell_metachars()` (now also blocking
  unbraced `$`, `{`, `}`, and TAB), and `matches_explicit_publish_rule()`;
  hardened `_safe_body_file()` to require an existing regular non-symlink file
  and reject `*.key`/`*.pem`/`*.p12`/`*.pfx`/`id_rsa`/`id_ed25519`; standardized
  missing contributor identity fail-closed responses to
  `LOCAL_CONTRIBUTOR_UNCONFIGURED` across all 4 publishing operations; preserved
  the actual OpenCode runtime effect (`ask` vs `allow`) on authorized
  `PublishDecision` records.
- **`scripts/publish_capabilities.py` & `scripts/install-worktree-guard.py`:**
  Added live-probe `requested_repo`/`requested_base_branch` provenance binding;
  enforced fail-closed `LOCAL_CONTRIBUTOR_UNCONFIGURED` and `effect="ask"` in
  `evaluate_repository_eligibility()` (`--check-repo`); hardened mandatory AI
  disclosure checks (`body_has_disclosure is not True`); validated
  `install-worktree-guard.py --fork-owner` against placeholder/invalid logins.
- **`tests/test_capability_publishing.py` & `tests/test_permissions.py`:** Added
  4 isolated fake-`gh` Mode B regression test methods (`357` total automated
  tests passing, up from `353` at `v0.8.2` tag) and updated
  `harness/integrity/scripts.json` for the 42 verified scripts.

### Public Credibility, Citation Verification & Evidence Consistency
- Replaced "independent audits" / "9 security audits" wording across `README.md`,
  `SECURITY.md`, `CHANGELOG.md`, `docs/`, and all 8 `site/` pages + OpenGraph
  `social-preview.{svg,png}` with accurate provenance ("nine author-run
  adversarial review rounds incorporating parallel reviewer agents, regression
  testing, and live exploit verification"; explicitly disclosing no external
  third-party security audit has been conducted yet).
- Added a version-specific verification ledger distinguishing `HARNESS_v0.8.1`
  (`350` tests, `859` perms, `164` policies, `16` baselines, `41` scripts),
  `HARNESS_v0.8.2` (`353` tests, `855` perms, `175` policies, `17` cumulative /
  `1` portable public baseline, `42` scripts), and current `main` (`357` tests)
  alongside non-mutating errata for frozen `M2_RELEASE_EVIDENCE.md` (including
  exact line 77 and `scripts/mh_diagnose.py:812–870` / `786–870` AST span),
  `RESEARCH_BASIS.md`, and `harness/README.md`.
- Reconciled historical `v0.5.0` vs. `v0.6.0` benchmark tables (exact two-sided
  sign test `p = 0.0078` on 8/8 paired frontier cost/token wins), Terminal-Bench
  3.0 primary scheduled result (`3/5`, with `3/4` executed, `3/3` non-filtered,
  1 provider error, 1 infra skip), separate offline (`$0`) vs. paid LLM
  evaluation costs (`$4.2082` `two_membrane_v1`, `$5.0710` Terminal-Bench,
  incl. clarifying `benchmarks/two_membrane_v1/README.md` + `SUITE.json` re-pin
  and `benchmarks/harbor_adapter/README.md`), and `ctx_lens` evidence
  (`ctx_lens_calls = 0` in paired runs; illustrative simulator disclosure;
  removed unqualified "100% lossless" claims).
- Updated homepage & architecture heading to **"Three Shipped Membranes. One
  Open Research Frontier."** with explicit Implemented / Verified / Demonstrated
  / Proposed separation.
- Expanded `site/research.html` from 13 unlinked rows to all **21 verified
  references** (`2025–2026`, 29 papers / 36 clickable canonical arXiv, DOI,
  proceedings & companion-repo links) with explicit peer-reviewed vs. workshop
  vs. preprint vs. under-review badges.
- Added [`docs/PUBLIC_EVIDENCE_AND_CLAIM_LEDGER.md`](docs/PUBLIC_EVIDENCE_AND_CLAIM_LEDGER.md)
  and clearly disclosed governed-payload `HARNESS_v0.8.3` security release
  candidates (including the newly discovered P1 `\<LF>` bash line-continuation
  parser bypass in frozen `HARNESS_v0.8.2` and warning against `opencode run
  --auto` on untrusted repos until `HARNESS_v0.8.3` ships).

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
  freeze vs. prose `17`, AST span lines `786-854` [corrected in Unreleased to
  line `77`, `_python_c_calls_test_runner` lines `812-870` / helper block
  `786-870`], and local provenance `ses_*` note).

## [0.8.1] - 2026-12-13 — Milestone 2: Offline Episode Diagnosis, Validated Knowledge & Cross-Session Retrieval
- Added `scripts/mh_diagnose.py` (deterministic anti-contaminated offline episode
  diagnosis, `KnowledgeUnit` lifecycle requiring `>= 2` independent authoritative
  root sessions or explicit human validation, zero-width-normalized
  prompt-injection quarantine) and `scripts/mh_retrieve.py` (`--m2-safe`
  validated-only, negation-aware anti-condition retrieval exposed as `mh_retrieve`
  plugin tool).
- Hardened `scripts/lab.py git` with kernel `--ro-bind` allowlist-only sanitized
  `.git/config` overlays and hardened `.opencode/plugins/harness-kernel/index.ts`
  across nine author-run adversarial review rounds incorporating parallel
  reviewer agents, regression testing, and live exploit verification
  (`harness/releases/v0.8.1/M2_RELEASE_EVIDENCE.md`).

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
