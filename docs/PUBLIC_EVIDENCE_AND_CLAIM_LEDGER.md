# Public Credibility, Evidence Errata & Claim Ledger (`HARNESS_v0.8.2` + Post-`v0.8.2` `main`)

This document serves as the canonical public source-of-truth ledger reconciling
every significant numerical, security, benchmark, architectural, and literature
claim across `opencode-meta-harness` without altering frozen historical release
artifacts (`HARNESS_v0.8.0`, `HARNESS_v0.8.1`, `HARNESS_v0.8.2`,
`harness/releases/v0.7.0/EVALUATION_REPORT.md`,
`harness/releases/v0.8.1/M2_RELEASE_EVIDENCE.md`, or
`harness/releases/v0.8.2/PUBLIC_RELEASE_EVIDENCE.md`).

---

## 1. Version-Specific Verification Ledger

Metrics reflect distinct frozen releases and must always be cited with their
relevant version and verification context:

| Metric | M2 / `HARNESS_v0.8.1` *(Private R&D Archive)* | Public Release / `HARNESS_v0.8.2` *(Tag `v0.8.2`)* | Current `main` *(Post-`v0.8.2` Mode B & Evidence Pass)* |
|---|---:|---:|---:|
| **Automated tests (16 modules)** | `350` *(incl. `18` methods in `test_meta_harness_m2_v08.py`)* | `353` *(incl. `20` methods in `test_meta_harness_m2_v08.py`)* | `357` *(+4 Mode B live preflight, identity & spoof-resistance tests)* |
| **Permission rules (`opencode.jsonc`)** | `859` *(+ `164` V2 hard policies)* | `855` *(+ `175` V2 hard policies)* | `855` *(+ `175` V2 hard policies; `0` drift vs. `HARNESS_v0.8.2`)* |
| **Immutable baselines** | `16` (`HARNESS_v0.1.0`–`HARNESS_v0.8.1`) | `17` cumulative in private R&D archive (`1` portable `HARNESS_v0.8.2` in public repo) | `17` cumulative (`1` portable `HARNESS_v0.8.2` in public repo, untouched) |
| **Integrity-verified scripts** | `41` | `42` *(added `scripts/bootstrap-workspace.py`)* | `42` *(re-hashed in `harness/integrity/scripts.json` after Mode B preflight hardening)* |
| **Governed payload files** | `46` | `46` | `46` *(unchanged byte-for-byte against `HARNESS_v0.8.2`)* |

---

## 2. Non-Mutating Errata for Frozen Evidence & Governed Documents

### 2.1 Frozen `harness/releases/v0.8.1/M2_RELEASE_EVIDENCE.md` (and `PUBLIC_RELEASE_EVIDENCE.md` Line 47)
`M2_RELEASE_EVIDENCE.md` is preserved untouched byte-for-byte (SHA-256
`bec289d6c1714115502d7037c10207871db8e613f63de10ee79cb43e21c72bf6`, pinned in
milestone history and witness records), alongside untouched
`harness/releases/v0.8.2/PUBLIC_RELEASE_EVIDENCE.md`. Three clarifications apply:
1. **M2 test count (`M2_RELEASE_EVIDENCE.md` lines 51 & 85):** Prose cites `17`
   M2 test suites in `tests/test_meta_harness_m2_v08.py`; the actual count at
   `HARNESS_v0.8.1` freeze was **`18`** `test_*` methods (expanded to `20` in
   `HARNESS_v0.8.2`).
2. **AST function line span (`M2_RELEASE_EVIDENCE.md` line 77):** Prose cites
   `scripts/mh_diagnose.py:794–833`; in actual source (`scripts/mh_diagnose.py`),
   `_python_c_calls_test_runner` spans lines **`812–870`**, and its surrounding
   static AST helper block (`_is_statically_falsy`, `_is_statically_truthy`,
   `_is_empty_literal_iter`, `_python_c_calls_test_runner`) spans lines
   **`786–870`**. *(Note: frozen `PUBLIC_RELEASE_EVIDENCE.md` line 47 miscited
   this as line 76 / lines `786–854`.)*
3. **Review provenance (`M2_RELEASE_EVIDENCE.md` Section 3):** The heading
   *"Independent Adversarial Audit Ledger"* and prose *"9 iterative independent
   adversarial audit & remediation rounds"* describe **nine author-run
   adversarial review rounds, incorporating parallel reviewer agents, regression
   testing, and live OpenCode `v2.4.5` exploit verification** — not unaffiliated
   external third-party security audits.

### 2.2 Frozen Governed `RESEARCH_BASIS.md` & `harness/README.md` (`HARNESS_v0.8.2` Payload)
Both `RESEARCH_BASIS.md` and `harness/README.md` are part of the 46 governed
payload files pinned in `harness/baseline/HARNESS_v0.8.2/MANIFEST.json` (kept
untouched until a human-authorized `HARNESS_v0.8.3` baseline snapshot so
`check-active-drift.py` remains clean):
1. **`harness/README.md` (lines 29 & 61):** Refers to `M2_RELEASE_EVIDENCE.md`
   as `"9-round adversarial audit ledger"` / `"Milestone 1+2 audit and
   verification ledger"`. Clarified as 9 author-run adversarial review rounds
   (queued for `HARNESS_v0.8.3`).
2. **`RESEARCH_BASIS.md` date range:** All 29 cited papers date from
   **`2025–2026`** (earliest: `arXiv:2503.18813`, 2025-03-24), not `2024–2026`.
3. **`RESEARCH_BASIS.md` published venue, companion-repo & claim-precision updates**
   (already live on [`site/research.html`](../site/research.html) and queued for
   `HARNESS_v0.8.3`):
   - #1 `Meta-Harness` (`arXiv:2603.28052`): published at **COLM 2026**.
   - #3 `Self-Evolving Agent Harness` (`arXiv:2610.18813`): the 4-dimension
     grading (`Selection, Activation, Attribution, Improvement`) lives in the
     authors' companion repo
     [`docs/evidence-criteria.md`](https://github.com/zgcagi/Harness-RSI/blob/main/docs/evidence-criteria.md)
     rather than the 18-page arXiv PDF.
   - #5 `Harness Updating Is Not Harness Benefit` (`arXiv:2605.30621`): accepted
     at **EMNLP 2026 (Main)**.
   - #6 `Darwin Gödel Machine` (`arXiv:2505.22954`): published at **ICLR 2026**.
   - #9 `Evaluating AGENTS.md` (`arXiv:2602.11988`): **MemAgents Workshop @ ICLR
     2026** (Oral & Runner-up Best Paper; arXiv v1 2026-02-12, v3 2026-09-29).
   - #10 `Do Context Files Help Coding Agents?` (`arXiv:2607.27250`): author
     **Prakhar Khatri**; published in **REALM 2026 Workshop** (co-located with
     EMNLP 2026), pp. 57–67, DOI `10.18653/2026.realm-1.5` (not EMNLP main).
   - #11 `Configuration Smells in AGENTS.md Files` (`arXiv:2606.15828`): authors
     **Santos, Costa, Montandon, Silva & Valente**; published at **26th IEEE
     SCAM 2026**.
   - #13 `ImpossibleBench` (`arXiv:2510.20270`): published at **ICLR 2026**
     (`flag_for_human_intervention` reduced cheating strongly on GPT-5
     `54% -> 9%` and o3 `49% -> 12%`, with a smaller effect on Claude Opus 4.1).
   - #14 `CapCode` (`arXiv:2606.07379`): accepted at **NeurIPS 2026**.
   - #15 `Hodoscope` (`arXiv:2604.11072`): explicitly **Preprint, under
     review**; unsquashed git history vulnerability was specifically discovered
     in **Commit0** (while recovering known exploits on ImpossibleBench and
     SWE-bench).
   - #16 `Defeating Prompt Injections by Design` / CaMeL (`arXiv:2503.18813`):
     exact paper title omits `CaMeL:` prefix; published at **IEEE SaTML 2026**,
     DOI `10.1109/SaTML68715.2026.00040`.
   - #17a `Agent Flight Recorder` (`arXiv:2609.01931`): accepted at **IEEE BCCA
     2026**.
   - #18 `CapScope` (`arXiv:2609.08371`): published at **2nd ACM SIGPLAN LMPL
     2026 Workshop** (@ SPLASH/ISSTA 2026), DOI `10.1145/3843750.3843843`.
   - #19a `AGENTCAP` (`arXiv:2611.00729`): accepted at **3rd Workshop on Agents
     in the Wild, NeurIPS 2026 (non-archival)**; exact finding is **0% ASR with
     GPT-5.4** on AgentDojo/InjecAgent and **0% ASR in controlled adversarial
     scenarios**, with utility under attack **within 4.18 percentage points** of
     native agents (not universal 0% ASR + full task utility across every model).

### 2.3 `benchmarks/two_membrane_v1/SUITE.json` Re-Pin Note & `PUBLIC_RELEASE_EVIDENCE.md` Clarification
- Updating `benchmarks/two_membrane_v1/README.md` to separate `$0` offline
  `validate-suite` checks from paid LLM API trials required re-pinning
  `benchmarks/two_membrane_v1/SUITE.json` via `scripts/run-benchmark.py pin-suite`
  (superseding the `v0.8.2` `README.md` hash `d5b40ea1...`, which itself had
  already updated the `v0.7.0` Run 2 `README.md` reference to `HARNESS_v0.8.2`).
  All **20 task definitions and 138 task/verifier file hashes remain 100%
  byte-for-byte identical** to the historical `v0.7.0` Run 2 suite
  (`ca9e0a24cc39d3db...`).
- Frozen `harness/releases/v0.8.2/PUBLIC_RELEASE_EVIDENCE.md` lines 19–20 state
  that the dynamic contributor guard fails closed across `gh repo fork`,
  `gh pr create`, `gh pr edit`, and `git push`. In `HARNESS_v0.8.2`, that
  fail-closed behavior holds in `scripts/check-publish-preflight.py`,
  `scripts/permission_policy.py`, and `scripts/install-worktree-guard.py` (with
  static `ask` in `opencode.jsonc`), while `assertSafeGitPushArgs` in
  `.opencode/plugins/harness-kernel/index.ts` does not yet perform its own
  `loadConfiguredForkOwner` / self-repo check (queued for `HARNESS_v0.8.3`).

---

## 3. Reconciled Historical Benchmark Summary & Cost Separation

All `v0.7.0` / `v0.7.1` evaluations are **historical Membranes 1–2 engineering
pilot evidence** (`HARNESS_v0.5.0` vs. `HARNESS_v0.6.0`), not proof of M2,
`v0.8.2`, or generalizable cross-session self-improvement.

| Evaluation / Activity | Scope & Controls | Result | Cost |
|---|---|---|---|
| **Offline M1/M2 CLI Demos** (`docs/demos/reproduce-demos.sh`) | 3 deterministic offline CLI scripts on `HARNESS_v0.8.2` | 3/3 demos verified | **`$0`** (offline) |
| **Suite Validation** (`run-benchmark.py validate-suite --check-starter-fails`) | 20 tasks in `benchmarks/two_membrane_v1/` inside `bwrap:strict` | 20/20 starter-fail verified | **`$0`** (offline) |
| **Historical `two_membrane_v1` Run 1** (`google/gemini-3.8-flash#low`, `scaffolded`) | 20 tasks × 2 arms × `k=1` (40 trials), `--sandbox verifier-only` | `17/20 (85.0%)` vs. `15/20 (75.0%)`; `+10.0 pp` (exact McNemar `p=0.5000`, 95% CI `[0.0, +25.0 pp]`); `-14.5%` cost (`$0.9647` vs. `$1.1279`); `0.94×` tokens; `0.84×` wall; `ctx_lens_calls=0`; 3 suite bugs fixed post-Run 1 | **`$2.0926`** paid API |
| **Historical `two_membrane_v1` Run 2** (`google/gemini-4-hydrogen#high`, `frontier`) | 8 tasks × 2 arms × `k=1` (16 trials), `--sandbox verifier-only` | `8/8 (100%)` pass parity (McNemar pass/fail `p=n/a`); `-17.1%` cost (`$0.9591` vs. `$1.1565`, `0.829×`); `-19.0%` policy tokens (`0.81×`); `8/8` paired cost & token wins (**exact two-sided sign test `p=0.0078`**); `ctx_lens_calls=0` | **`$2.1156`** paid API *(combined paired: **`$4.2082`**)* |
| **Historical Terminal-Bench 3.0 Pilot** (Harbor Docker, `google/gemini-4-hydrogen#high`) | 5 scheduled tasks, single-arm (`n=5`, no paired control) | **`3/5 (60.0%)` scheduled passed** (`3/4` executed; `3/3` non-filtered; `1` upstream Gemini false-positive `provider.content-filter` error on `ico-path-patch` `$0.1080`; `1` 2-vCPU infra skip on `memcached-backdoor` `$0.00`) | **`$5.0710`** paid API |

### `ctx_lens` Evidence Assessment
- **Benchmark non-attribution:** `ctx_lens_calls = 0` in both paired
  `two_membrane_v1` runs (`SUMMARY.json` Run 1 & Run 2). No paired cost or token
  reduction is attributable to `ctx_lens`.
- **Live demonstration (`terminal-bench/cad-model`, 35 steps, reward `1.0`, `$1.6015`):**
  1. Fold: `ctx_lens(action="fold", handles=["t10","t11","t15","t16","t17"], ...)`
     reported `~122.8K` estimated tokens freed (computed by the plugin's
     `ceil(chars/4) - 40` heuristic in `.opencode/plugins/harness-kernel/index.ts`,
     not exact tokenizer counts).
  2. Restore: `ctx_lens(action="restore", handles=["t15"])` restored **1** of the
     5 folded handles; the other 4 handles were not restored during the run.
  3. **Missing raw trace detail in public repo:** `EVALUATION_REPORT.md` records
     the fold/restore calls and `~122.8K` estimate, but does **not** record
     exact pre-fold (`164K`) or post-fold (`41.2K`) total context sizes or
     per-handle byte counts; the raw Harbor artifact zip is archived privately
     (SHA-256 recorded in `EVALUATION_REPORT.md`). Consequently, unqualified
     `"100% lossless"` claims are removed, and the interactive website widget is
     explicitly labeled an **illustrative simulation** of a **unit-tested,
     live-demonstrated non-destructive folding mechanism** (persisted session DB
     unmodified).

---

## 4. Public Claim Ledger

| Claim | Source of truth | Version | Public location | Verification status |
|---|---|---|---|---|
| Automated regression test count (`350` -> `353` -> `357`) | `python3 -B -m unittest discover -s tests -t .`; `M2_RELEASE_EVIDENCE.md`; `PUBLIC_RELEASE_EVIDENCE.md` | `v0.8.1` (`350`), `v0.8.2` (`353`), `main` (`357`) | `README.md`, `site/index.html`, `site/research.html`, `site/security.html`, `site/get-started.html`, `site/roadmap.html`, `tests/README.md`, `site/assets/brand/social-preview.{svg,png}`, `site/assets/diagrams/08-contributor-journey.svg` | **Verified** (`357/357` passing on `main`) |
| Permission rules & OpenCode V2 hard policies (`859/164` -> `855/175`) | `.opencode/opencode.jsonc`, `harness/policy/policy-source.json`, `scripts/sync-permissions.py --check` | `v0.8.1` (`859/164`), `v0.8.2` & `main` (`855/175`) | `README.md`, `site/index.html`, `site/architecture.html`, `site/research.html`, `site/security.html`, `site/roadmap.html` | **Verified** (exact parity across all 6 surfaces) |
| Immutable baselines (`16` -> `17` cumulative / `1` portable public) | `harness/baseline/HARNESS_v0.8.2/MANIFEST.json`, `PUBLIC_RELEASE_EVIDENCE.md` §2 | `v0.8.1` (`16`), `v0.8.2` & `main` (`17` archive / `1` public) | `README.md`, `site/research.html`, `site/roadmap.html`, `harness/README.md` | **Verified** (`check-baseline.py` + `SHA256SUMS` + `check-active-drift.py`) |
| Integrity-verified scripts (`41` -> `42`) | `harness/integrity/scripts.json`, `scripts/check-scripts.py` | `v0.8.1` (`41`), `v0.8.2` & `main` (`42`) | `README.md`, `site/research.html`, `site/get-started.html`, `site/roadmap.html` | **Verified** (`42/42` SHA-256 + mode checks pass) |
| Nine author-run adversarial review rounds (`0 P0 / 0 P1` at `v0.8.1` freeze; no external audit yet) | `M2_RELEASE_EVIDENCE.md` §3 + Errata §2.1 above | `v0.8.1`–`main` | `README.md`, `SECURITY.md`, `CHANGELOG.md`, `site/index.html`, `site/security.html`, `site/research.html`, `site/roadmap.html`, `site/assets/js/site.js`, `site/assets/brand/social-preview.{svg,png}`, `docs/brand/BRAND_GUIDE.md` | **Corrected & verified** (distinguishes author-run reviews from external audits) |
| Three shipped architectural membranes + one proposed future research frontier (Milestone 3+) | `ARCHITECTURE.md`, `HARNESS_v0.8.2/MANIFEST.json`, `EVOLUTION_PROTOCOL.md` | `v0.8.2` & `main` | `README.md`, `site/index.html`, `site/architecture.html`, `site/roadmap.html`, `site/assets/brand/social-preview.{svg,png}` | **Corrected & verified** ("Three Shipped Membranes. One Open Research Frontier.") |
| Historical `two_membrane_v1` frontier pilot (`-17.1%` cost, `-19.0%` tokens, `8/8` paired cost & token wins, exact two-sided sign test `p=0.0078`, `k=1`, `verifier-only`, `ctx_lens_calls=0`, `$2.1156`) | `harness/releases/v0.7.0/EVALUATION_REPORT.md` §4 & raw `evaluations/runs/v070-frontier-gemini4-hydrogen-high/SUMMARY.json` | `v0.5.0` vs. `v0.6.0` (reported in `v0.7.0`) | `README.md`, `site/index.html`, `site/research.html` | **Verified & caveated** (framed as historical Membranes 1–2 pilot only) |
| Historical `two_membrane_v1` scaffolded pilot (`17/20` vs `15/20`, exact McNemar `p=0.5000`, `-14.5%` cost, `ctx_lens_calls=0`, `$2.0926`, 3 suite bugs fixed post-Run 1) | `harness/releases/v0.7.0/EVALUATION_REPORT.md` §3 & raw `evaluations/runs/v070-full-gemini38-flash-low/SUMMARY.json` | `v0.5.0` vs. `v0.6.0` (reported in `v0.7.0`) | `README.md`, `site/research.html` | **Verified & caveated** |
| Historical Terminal-Bench 3.0 pilot (`3/5` scheduled primary, `3/4` executed, `3/3` non-filtered, 1 provider content-filter error, 1 2-vCPU infra skip, `$5.0710`) | `harness/releases/v0.7.0/EVALUATION_REPORT.md` §5 | `v0.6.0` payload (reported in `v0.7.1`) | `README.md`, `site/index.html`, `site/research.html` | **Corrected & verified** (`3/5` primary; never advertised as 100%) |
| Separate offline demo / suite-validation cost (`$0`) vs. paid historical LLM benchmark costs (`$4.2082` + `$5.0710`) | `docs/demos/reproduce-demos.sh`, `EVALUATION_REPORT.md` §§1,3,4,5 | `v0.7.0`/`v0.7.1` (paid) & `v0.8.2` (offline `$0`) | `README.md`, `benchmarks/README.md`, `benchmarks/two_membrane_v1/README.md`, `benchmarks/harbor_adapter/README.md`, `site/index.html`, `site/research.html`, `site/get-started.html`, `site/assets/brand/social-preview.{svg,png}` | **Corrected & verified** |
| `ctx_lens` non-destructive folding mechanism (`cad-model`: 5 handles folded, `~122.8K` heuristic tok freed, 1 handle `t15` restored; `ctx_lens_calls=0` in paired runs; no unqualified "100% lossless") | `.opencode/plugins/harness-kernel/index.ts`, `tests/test_two_membrane_v06.py`, `EVALUATION_REPORT.md` §5 | `v0.6.0`–`v0.8.2` | `README.md`, `site/index.html`, `site/architecture.html`, `site/research.html`, `site/assets/js/site.js` | **Corrected & verified** |
| All 21 research references (29 arXiv/DOI papers, 36 clickable links incl. Harness-RSI companion repo, `2025–2026`, venue vs. preprint status) | Live arXiv API/HTML, ACL Anthology, IEEE/ACM DOIs, COLM/ICLR/EMNLP/NeurIPS proceedings, Harness-RSI companion repo | Verified 2026-12-13 | `site/research.html` (all 21 clickable rows), `docs/PUBLIC_EVIDENCE_AND_CLAIM_LEDGER.md` | **Verified** (`29/29` papers + companion repo confirmed; `RESEARCH_BASIS.md` errata queued for `v0.8.3`) |
| Mode B publishing-path security & preflight (`--live --command` `ask` probing, canonical parser, fail-closed unconfigured/mismatched/self-repo identity, `effect="ask"`, `--body-file` hardening, plus open P1 `\<LF>` governed `v0.8.3` disclosure) | `scripts/check-publish-preflight.py`, `scripts/permission_policy.py`, `scripts/publish_capabilities.py`, `scripts/install-worktree-guard.py`, `tests/test_capability_publishing.py`, `opencode debug agents` | Preflight remediated on `main`; governed `\<LF>` + plugin gaps queued for `v0.8.3` | `README.md`, `SECURITY.md`, `CHANGELOG.md`, `site/security.html`, `site/roadmap.html` | **Reproduced, remediated (non-governed) & disclosed (governed `v0.8.3`)** |

---

## 5. Mode B Publishing-Path Security Summary & `HARNESS_v0.8.3` Separation

### Defects Reproduced & Remediated on `main` (Non-Governed Scripts; `0` Drift vs. `HARNESS_v0.8.2`)
1. **`--live --command` skipped GitHub probing on `ask`-default rules (`scripts/check-publish-preflight.py:280`):**
   - *Before:* Checked `if pre_eff == "allow"`. Because `v0.8.2` set all 4 bounded publishing rules to `"ask"`, live platform probes never ran in `--command` mode (archived/private repos passed; `gh pr edit` always failed).
   - *Fix:* Gate probing on `not has_shell_metachars(...) and pre_eff in {"allow", "ask"} and matches_explicit_publish_rule(...) and hard_eff != "deny"`, and enforce `require_live_platform=True` in `evaluate_contribution_command()` when not in offline fixture mode.
2. **Duplicate pre-parser enabled option-value target/base spoofing (`scripts/check-publish-preflight.py`, `scripts/permission_policy.py`, `scripts/publish_capabilities.py`):**
   - *Discovery (Reviewer #3 P1):* Payloads like `--body "--repo=invalid"`, `--title "--repo=good/repo"`, or `--body "--base=main"` bypassed or redirected live probing onto unrelated repos.
   - *Fix:* Replaced duplicate `_extract_command_target` with one canonical argv parser (`permission_policy.extract_publish_command_target`) that skips option values for value-taking flags, bound `requested_repo` & `requested_base_branch` inside `probe_github_platform()` / `classify_platform_eligibility()`, and fail closed if `platform is None` in live mode.
3. **Ambient `_gh_login()` bypassed unconfigured, mismatched, and self-repo checks (`scripts/check-publish-preflight.py`, `scripts/publish_capabilities.py`, `scripts/install-worktree-guard.py`):**
   - *Before:* Silently substituted ambient `gh` login when `local-contributor.json` was missing or mismatched — causing unconfigured workspaces, mismatched `--head` owners, and case-folded self-repo targets (`ALICE/demo`) to return `ALLOWED`.
   - *Fix:* Removed `_gh_login()` fallback completely; resolve contributor identity strictly from validated `--fork-owner` or `default_fork_owner(root)` (`local-contributor.json` / `HARNESS_GITHUB_USER`), failing closed with `LOCAL_CONTRIBUTOR_UNCONFIGURED` across all 4 `--command` operations, `--check-repo`, and `install-worktree-guard.py`.
4. **Shell-expansion metacharacters, nonexistent/`*.key` `--body-file`, and `effect="ask"` reporting (`scripts/permission_policy.py`, `scripts/publish_capabilities.py`):**
   - *Fix:* Added `"$"`, `"{"`, `"}"`, `"\t"` to `_SHELL_METACHAR_TOKENS`; required `--body-file` to exist as a regular non-symlink file and rejected `.key`/`.pem`/`.p12`/`.pfx`/`id_rsa`/`id_ed25519`; required `body_has_disclosure is True` for mandatory AI disclosure; preserved `effect="ask"` across both `--command` and `--check-repo`.

### Separate Governed-Payload `HARNESS_v0.8.3` Security & Maintenance Release Candidates (Require Human-Authorized Snapshot)
Modifying any of the 46 governed payload files requires a human-authorized
successor baseline snapshot (`HARNESS_v0.8.3`) under
[`EVOLUTION_PROTOCOL.md`](../EVOLUTION_PROTOCOL.md):
1. **[P1 · Security] `.opencode/plugins/harness-kernel/index.ts` & `.opencode/opencode.jsonc` (`harness/policy/policy-source.json`):**
   - POSIX/GNU Bash backslash-newline (`\<LF>`) line continuation splits tokens across `harness-kernel` and static `opencode.jsonc` `permissions`/`policies`/`agents.plan`, and stdin-piped shells (`| bash`, `| sh`) bypass `harness-kernel`, downgrading hard denies to `ask` (unsafe under `opencode run --auto`). Fix by stripping/rejecting `\\\r?\n` outside single quotes prior to tokenization and hardening stdin-piped shells in `harness-kernel`, plus targeted `shell:*\\\n*` / `shell:*\\\r\n*` handling in V2 `policies`.
2. **[P2 · Security] `.opencode/plugins/harness-kernel/index.ts` & `.opencode/opencode.jsonc`:**
   - Add `loadConfiguredForkOwner(resolvedRoot)` and case-folded self-repo worktree checks inside `assertSafeGitPushArgs`; require `--clone=false`/`--remote=false` on `gh repo fork`; harden bundled `-wF.env` on `gh pr comment`, `gh alias set`, and the `python3 -m` flag-scan edge case; update `FRONTIER_DISTILLED_SYSTEM` wording (line 119) to `"Three-Membrane"` + `mh_retrieve`.
   - Harden plugin-unloaded `opencode.jsonc` / `policy-source.json` against attached `git -C`/`-c`, `--no-pager`/`--git-dir=`, `gh pr create --draft=0`/`-revil`, `bash -c "gh ..."`, and `*$*` trailing denies.
3. **[Docs · Governed] `RESEARCH_BASIS.md` & `harness/README.md`:** Sync the verified `2025–2026` range, published venues/DOIs, AgentCap/Hodoscope/Harness-RSI notes, and `harness/README.md:29,61` review provenance wording from Section 2.2 above.
4. **[CLI · Non-Governed Maintenance]:** `create-snapshot.py:129` `latest_snapshot` default, `verify-workspace.sh` `--require-eval-vault` separation, `mh_state.py` human-readable verify counts, and `pyproject.toml` `[harbor]` extra Python constraint.
