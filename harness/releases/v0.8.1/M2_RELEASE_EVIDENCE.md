# Release `v0.8.1` — Milestone 2 (M2: Diagnosis, Validated Knowledge & Cross-Session Retrieval) Release & Audit Evidence

- **Snapshot ID:** `HARNESS_v0.8.1`
- **Harness Version:** `0.8.1` (Milestone 2 of the v0.8 Three-Membrane Self-Improving Meta-Harness)
- **Supersedes:** `HARNESS_v0.8.0` (Milestone 1: Trust & Capture Perimeter — preserved byte-for-byte alongside immutable `HARNESS_v0.1.0`–`HARNESS_v0.7.1`)
- **Date:** `2026-12-13`
- **OpenCode Runtime Verified:** `opencode v2.4.5`
- **Policy Source Version:** `harness/policy/policy-source.json` (`policy v0.6.0`, `859` ordered permission rules across `.opencode/opencode.jsonc` + 5 custom subagents + OpenCode V2 hard `policies`)
- **Authorization:** Explicit human authorization (`session: ses_dabd1a776ffebBx9AlNjkEOwxm`)

---

## 1. Milestone 2 Scope & Architecture Summary

Milestone 2 builds strictly on top of the frozen Milestone 1 foundation (`HARNESS_v0.8.0`: external Ed25519-verified M3 store `~/.local/state/meta-harness/`, crash-resilient DLP-scrubbed capture spool, idempotent `EpisodeRecord` ingestion, and `bwrap`/policy M3 isolation) to deliver:

1. **Cryptographically Tracked M3 Diagnosis & Knowledge Store (`scripts/mh_state.py`):**
   - Extends `~/.local/state/meta-harness/` (`0700`/`0600`, symlink-free, process-reentrant `flock`, staged `.tx/COMMIT_INTENT.json` atomic commits, SHA-256 chain, Merkle roots, and Ed25519 checkpoints pinned to `harness/integrity/m3-witness.pub`) to track `diagnoses/` and `knowledge/` alongside `episodes/`.
   - Fails closed on every read and write path (including unchanged no-ops and missing directories), enforcing workspace-outside boundary checks prior to acquiring `.lock`.
2. **Offline Episode Diagnosis & Validated `KnowledgeUnit` Lifecycle (`scripts/mh_diagnose.py`):**
   - Deterministically diagnoses verified `EpisodeRecord`s into `diagnoses/` with explicit epistemic uncertainty tracking (`non_learning_exclusions`, `reproduction_probes_excluded`, `inconclusive_signals`, `quarantined_candidates`).
   - Strict anti-contamination: never learns agent mistakes from environmental failures (`429`, `5xx`, timeout/`124`, `ENOSPC`, DNS `\bENOTFOUND\b`, `bwrap: execvp`, GraphQL deprecations), policy blocks, native crashes (`SIGABRT`/`SIGSEGV`), parallel single-turn tool failures, distinct-worktree collection probes, or per-repo pre-edit/read-only reproduction probes (while preserving `site-packages` worktree shadowing as an `operational_discovery`).
   - No single-session epistemic inversion:
     - `falsified_hypothesis` requires an explicit structured stdout `HYPOTHESIS_VERDICT: FALSIFIED` marker (never bare `Verdict:` or stderr), handles clean `exit_code == 0` probes, preserves full-stdout `"conflicting"` verdicts without truncation overwrite, requires a propositional claim, never copies raw untrusted stderr verbatim, and remains `provisional` until corroborated across `>=2` independent authoritative root sessions or explicitly validated.
     - `verified_fix_pattern` correlates `run_evidence` to exact tool-call step indices via `call_id` / `[OK] run_id=...` (avoiding turn-vs-tool coordinate mismatch), requires strict post-edit ordering (`run_step > last_edit_step_by_repo`), AST + `shlex` non-trivial test verification (rejecting heredoc/comment/wrapper/dead-code spoofing and hidden failures while accepting `10`/`20`/`100 passed` and head+tail `stdout_preview`), same-repo non-trivial prior failure, strict single-repo scoping with `target_head_sha`, and remains `provisional` on a single session.
   - Lifecycle & sanitization invariants: authoritative independent root-session counting (collapsing parent+child and orphan sibling subagents; excluding `spool_only` and non-existent IDs), terminal `superseded` immutability, acyclic `supersede`, authoritative-only `contradict` demotion/deprecation, deterministic order-independent merging (`guidance_history`, canonical `title`, per-source `sanitization`, `target_verified_keys`), full DLP scrubbing + strict ID regex/DLP validation, and zero-width-normalized prompt-injection/exfiltration quarantine (with clause-start prohibitive safety-lesson handling and `.env.example` exemption).
3. **Safe Read-Only Cross-Session Retrieval (`scripts/mh_retrieve.py` & `mh_retrieve` Plugin Tool):**
   - Hard-denied on host `shell` (`*mh_retrieve*`, `*mh_diagnose*`, `*mh_ingest*`, `*mh_state*init*`, `*mh_state*recover*`) across `permissions`, OpenCode V2 `policies`, and `harness-kernel` (including `python3 -m mh_*`).
   - Exposed exclusively via the first-class `harness-kernel` plugin tool `mh_retrieve` (`codemode: false`, fail-closed missing agent, `--flag=value` argv for leading-dash queries, 15s timeout + `AbortSignal` cleanup), invoking `scripts/mh_retrieve.py --m2-safe` (validated-only, canonical M3 store only, `LOCK_SH` read-only, capped budget).
   - Whole-word prefix/suffix negation-aware anti-conditions (`=false`, `== false`, `is not true`, `do not pass`, without false negation on `off-by-one`), repo-token flood prevention, improved morphological `_light_stem`, falsy-zero `sessions=0` fix, and middle-first budget truncation preserving `| caveats:` and `| evidence:` even at `max_chars=400`.
4. **Structural Perimeter Hardening Completed During M2 Adversarial Audits:**
   - **Kernel-sandboxed `scripts/lab.py git` & `_git_head_sha`:** Executes strictly inside Linux `bwrap --mode strict` (`--unshare-net`, `--clearenv`, RO repo, 0-byte secret/B3 quarantine) with a kernel `--ro-bind` allowlist-only sanitized `.git/config` overlay (handling `.git/` dirs, gitfiles, bare repos, `commondir`, and `modules/**/config`), strict pointer validation (no symlinks, `>4 KiB`, non-UTF-8, padded whitespace, or internal newlines/control bytes), `--ignore-submodules=all`, and rejection of all forbidden long-flag prefix abbreviations. `$LAB_OUT` artifact copying also strips `.git*`/`.githooks`/bare Git directories.
   - **Zero-trust shell perimeter in `.opencode/plugins/harness-kernel/index.ts`:** Raw-token `unwrapCommandPrefix` (`!`, keywords, prefix redirections, `env -C/-S/-f`, `nice`, `timeout`, `stdbuf`, etc.), FD-safe tokenization (`2>&1`), `cd`/`pushd`/`popd`/`eval` cwd tracking, fail-closed `assertSafeGitDirChain` (rejecting bare repos, `.git` dirs/symlinks under `worktrees/`, invalid gitfiles) + `.git`/`**/.git` edit denials, strict positive allowlists for `git` global flags, `git push` (`[-u] fork (fix|feat|oss)/<branch>`), `gh pr create` (`--draft`), `gh pr edit` (numeric PR ID only + single non-self `--repo`), `gh repo fork`, and `gh api` (blocking leading `gh -*` and bundled `-iX`/`-if`/`-iF`), fail-closed `bash`/`rbash`/`sh` subshell & `<<<` here-string recursion, isolated-state glob/brace/var blocking, and `allow_abbrev=False` across all allowlisted host scripts + `safe-fetch.py --out` strict allowlist (`lab/scratch/` or `/tmp/opencode/`, symlink-free `O_NOFOLLOW`).

---

## 2. Governed Surface Diff (`HARNESS_v0.8.0` → `HARNESS_v0.8.1`)

- **Governed payload count:** `46` files (identical path set to `HARNESS_v0.8.0`; `39` unchanged, `7` modified, `0` missing, `0` unexpected).
- **7 Modified Governed Payload Files:**
  1. `.opencode/agents/adversarial-reviewer.md` (synced with `policy-source.json`: `mh_retrieve` allow, `.git`/`**/.git`, `*$*`, `*{*`/`*}*`, `*\t*`, `*mh_*` denies)
  2. `.opencode/agents/harness-evolver.md` (synced with `policy-source.json`)
  3. `.opencode/agents/investigator.md` (synced with `policy-source.json`)
  4. `.opencode/agents/repo-analyst.md` (synced with `policy-source.json`)
  5. `.opencode/agents/test-auditor.md` (synced with `policy-source.json`)
  6. `.opencode/opencode.jsonc` (`859` ordered permission rules + OpenCode V2 hard `policies` + `plan`/`explore`/`general` overrides)
  7. `.opencode/plugins/harness-kernel/index.ts` (`mh_retrieve` direct tool, `call_id` propagation on `run_evidence`, `--flag=value` `lab_exec` argv, and zero-trust `assertSafeShellCommand` / `assertSafeGitDirChain` / `assertSafeGhCommand` / `assertSafeGitPushArgs`)
- **Non-Payload Tracked Artifacts:**
  - `harness/integrity/scripts.json`: `41` executable/library scripts verified (`scripts/mh_diagnose.py` and `scripts/mh_retrieve.py` added in M2; `scripts/lab.py`, `scripts/safe-fetch.py`, `scripts/mh_state.py`, `scripts/mh_ingest.py`, `scripts/export-trace.py`, `scripts/sync-permissions.py`, `scripts/check-workspace.py`, `scripts/verify-workspace.sh`, and remaining allowlisted scripts hardened with `allow_abbrev=False`).
  - `harness/policy/policy-source.json`: single source of truth verified in parity across all 6 surfaces + OpenCode V2 `policies`.
  - `tests/test_meta_harness_m2_v08.py`: `17` comprehensive M2 regression test suites covering all adversarial audit rounds, the real 97-file `lab/investigations/**/RUN.json` corpus, and the real 493-step Numba production trace (`ses_dc9ed9c3cffeYKpBkYHr4FBrxB` + 3 children).

---

## 3. Independent Adversarial Audit Ledger (Rounds 2–9 → Unanimous GO)

Milestone 2 underwent **9 iterative independent adversarial audit & remediation rounds** (including live OpenCode `v2.4.5` exploit testing without `--auto` in isolated `/tmp/opencode/` mirrors) until every component achieved an independent **GO** verdict with **0 P0** and **0 P1** findings:

| Round / Session | Key Findings Surfaced & Remediated | Final Status |
| :--- | :--- | :--- |
| **Audit #2** (Initial M2 review) | P0-1 (`$LAB_OUT/.git/config` + bare host `git` RCE), P0-2 (flag abbreviations, Bash quote-splitting, `safe-fetch.py` `--root`/`--out`, Plan `lab.py` escape), P0-3 (`verified_fix_pattern` turn-vs-tool step mismatch & trivial `echo '1 passed'`), P0-4 (`falsified_hypothesis` `exit_code==0` drop & bare `Verdict:` spoofing), P1-1..P1-4 (lifecycle immutability, forged `contradict`, pre-lock `.lock`, falsy-zero, order dependence, parallel Numba steps 454–455 `struggle_loop`, per-repo `first_edit_step`, injection evasions, `_light_stem`, repo-token flood, `=false` negation, `max_chars=400` truncation, leading-dash plugin argv) | All remediated & covered in `test_meta_harness_m2_v08.py` |
| **Audit #3** (`ses_d9c2e13a5ffe7KQT8gFlYXYjhD`) | P0-A (`worktrees/**/.git` gitfile RCE), P0-B (`lab.py git` 4 `.git/config` RCEs + `remote show` egress), P0-C (`-$Z-out`/`-$Z-root` unbraced `$VAR` bypass & `safe-fetch.py --out` denylist), P0-D (`lab_exec` `RUN.json` missing `inline_code_preview`), P1-A..P1-F (`\b0\s+passed\b`, head+tail `stdout_preview`, `[OK] run_id=...` regex, full-stdout `"conflicting"` preservation, `\bENOTFOUND\b` vs `ModuleNotFoundError`, double-negative prohibition bypasses, `.env.example` false positive), P2-A/B | All remediated & verified live on `v2.4.5` (`test_audit3_*`) |
| **Audit #4** (`ses_d9c0df33affeJmdSS6pDO3ASl9`) | NEW P0-1 (bare Git repo host RCE under `worktrees/**` & `harness/history/summaries/**`), NEW P0-2 (Bash `{...}` brace expansion bypassing `--out`/`--root`/`--draft=false`), NEW P1-1 (`safe-fetch.py --out` lexical `..` symlink escape), NEW P1-2 (`bash -ec`, non-`$` `meta-""harness`), NEW P1-3 (`lab.py git` `.env` quarantine & `--filters`), NEW P1-4/P1-5 (`transition_windows` trivial fail, comment spoofing, `"expected to "` skip exemption), NEW P2-1/P2-2 | All remediated & verified live on `v2.4.5` (`test_audit4_*`) |
| **Audit #5** (`ses_d9bf87d61ffeWetbqIZOXeMvz8`) | P0-1 (`git push` `\t` + quote-split `--exec`/`--force`/`--no-verify`), P0-2 (`gh pr create`/`edit`/`fork` quote/backslash-split flags & `.env`/`id_rsa` `--body-file`), P1-1..P1-3 (multi-alt brace/glob isolated state, `bash -ce`/`-c --`, `GIT_CONFIG_GLOBAL`, chained `-C`/`cd`, `lab.py git` single-line `[filter]`/`[include]` & `cat-file --textc`, `mh_diagnose` JSON `lab_exec` window & `bash -ec`/`import pytest` spoofs & exfil gaps) | All remediated (`assertSafeGitPushArgs` + `assertSafeGhCommand` positive allowlists) & verified live on `v2.4.5` (`test_audit5_*`) |
| **Audit #6** (`ses_d9be3632cffe6h3U5WkwmCJ34b`) | NEW P0-1 (globbed `git -C worktrees/.../bare_w[t] push`), NEW P0-2 (4 `gh --body-file` bypasses: workdir mismatch, `~dell/...`, glob `.[e]nv`, `.git/config`), NEW P1-1..P1-6 (`(...)` subshells, `git --namespace`, `gh` `-F` attached / `issue create` / `--title -h` / `gh api -XPOST`, `.local/st[a]te` & `bash -c -e`, `lab.py git` escaped subsection & `# [bracket]`, `mh_diagnose` heredoc/env/`ast.parse` spoofs) | All remediated (positive `git` global flags, fail-closed worktree gitfile, `shlex`+`ast.parse` test analyzer) & verified live on `v2.4.5` (`test_audit6_*`) |
| **Audit #7** (`ses_d9bb2f246ffecJcYDJeBSfV4m0`) | **0 P0s**; 5 P1s (`lab.py git` `[filter "a=b"]`, `X=/git` & `X=/gh` env kill-switch, `cd --`/`cd -P`/`pushd`/`~/.local`, `gh api -iX/-if/-iF` & `--help=false` & `--attach`, `bash -c -O` & fail-closed depth `>= 3`) + 4 P2s (`lab.py git --json` false positive, heredoc/AST/exfil polish) | All remediated & verified live on `v2.4.5` (`test_audit7_*`) |
| **Audit #8** (`ses_d9b6a1754ffeRp5yCJ5rtNhmb7`) | P0-1/P0-2 (`! git ...`, `! gh ... --title scripts/lab.py`), P1-1/P1-2 (`lab.py git` non-UTF-8 `[filter "p\xffwn"]` & `--help` `[man]`/`[browser]`), P1-3..P1-5 (`env -C/-S`, `nice`/`timeout`, `cd ~`/bare `cd`/`CDPATH`, `bash -cO`/`-c -`, `gh --attach <path>#<alt>`), P2-1/P2-2 | Replaced `.git/config` blocklist with **kernel `--ro-bind` allowlist-only sanitized `.git/config` overlay** + zero-trust `unwrapCommandPrefix` (`test_audit8_*`) |
| **Audit #9a & Final `lab.py` GO** (`ses_d96dbe378ffewzFuNG7f29dVZO` → `ses_d96caf577ffe3n5fzndac0hEhO`) | Live OpenCode `v2.4.5` PASS; caught & fixed uniform `commondir` + strict non-newline/non-UTF-8/no-symlink pointer validation, `--ignore-submodules=all` + forbidden long-flag prefix rejection (`--ignore-sub=none`, etc.), symlinked `modules/` rejection, and quoted/escaped sanitized config values | **Independent Verdict: GO** (`0 P0`, `0 P1`, `0 blocking P2`) |
| **Audit #9b & Final `harness-kernel` / `mh_diagnose` GO** (`ses_d96dbe200ffentWqVGrC1z0yqt` → `ses_d96cae42dffezscbXvOg7XXA5T`) | `mh_diagnose.py` **GO**; caught & fixed `gh pr edit` numeric PR ID only + leading `gh -*` rejection, `/[h]ome/.../.local/s[t]ate/...` glob guard, `safeNormalizePathToken` raw-token flag/env preservation, `2>&1` FD-safe tokenizer, `<<<`/`rbash`/`bash -cOe`/`eval` cwd propagation/`pushd -n`/bare `pushd`/`env -f`/`env -S` inner flags/`python3 -m<mod>` | **Independent Verdict: GO** (`0 P0`, `0 P1`) |

---

## 4. Documented Non-Blocking P2 Limitations & Deferred Scope

1. **`scripts/lab.py:60` (`MEM_ID_RE`):** Pre-existing unused regex constant outside the Git inspection paths; harmless dead code left untouched during freeze.
2. **`.opencode/plugins/harness-kernel/index.ts:1601-1617` (`python3 -m` scan):** `/^-[a-zA-Z]*?m(.*)$/` matches `-Ximporttime` / `-Wmodule` before a subsequent `-m` and exits the loop on `break` for non-allowlisted `ask`-gated `python3` invocations (`python3 -c` is already `ask`-gated Turing-complete; trivial post-M2 cleanup).
3. **`scripts/mh_diagnose.py:794-833` (uncommon static dead-code AST duals):** Contrived static dead-code forms (`if []:`, `for _ in range(0):`, `[... for _ in [1] if False]`, unconsumed generator expressions) can still satisfy `_python_c_calls_test_runner`; mitigated because single-session `verified_fix_pattern` units remain `provisional` and require `>=2` independent authoritative root sessions plus same-repo fail-to-pass evidence.
4. **Honest same-UID security model (`local_same_uid_ed25519`):** Host M3 state (`~/.local/state/meta-harness/`) and external witness (`~/.local/state/oss-contribution-harness/`) rely on OS-enforced isolation inside `bwrap`, OpenCode V2 permission/hard-policy/plugin denial, and Ed25519 cryptographic tamper-evidence — not separate-UID/root/hardware isolation against an interactive human-approved arbitrary host shell command.
5. **Deferred to M3+ (explicitly out of M2 scope):** Automatic live prompt injection inside `harness-kernel`, counterfactual attribution, strategy bandits, capability distillation/promotion, self-evolution loops, resident daemons, and databases.

---

## 5. Verification Evidence Summary

- **Regression test suite:** `350/350` tests passing across `16` test modules (`python3 -B -m unittest discover -s tests -t .`, including `17` M2 suites in `tests/test_meta_harness_m2_v08.py` and `25` M1 suites in `tests/test_meta_harness_m1_v08.py`).
- **Workspace verification (`bash scripts/verify-workspace.sh`):** Verified end-to-end after freezing `HARNESS_v0.8.1` (all `16/16` immutable baselines `HARNESS_v0.1.0`–`HARNESS_v0.8.1`, `0` active payload drift across `46` governed files, `41/41` scripts matching `harness/integrity/scripts.json`, `859` permission rules across all 6 surfaces + OpenCode V2 `policies`, Ed25519 history witness, host M3 state store `VERIFIED`, B4 holdout vault, `two_membrane_v1` benchmark manifest, and live OpenCode `v2.4.5` API registration).
- **Isolated restoration proof:** Restored `harness/baseline/HARNESS_v0.8.1` into an isolated `/tmp/opencode/` target via `scripts/restore-snapshot.py --apply`, verifying all `46/46` payload SHA-256 digests match `MANIFEST.json` and metadata files (`README.md`, `MANIFEST.json`, `SHA256SUMS`) are excluded, leaving the active workspace untouched.
