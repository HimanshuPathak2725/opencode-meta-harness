# HARNESS_v0.8.3 — Governed Security Hardening, Citation Sync & Maintenance Release Evidence

- **Release:** `v0.8.3` (`HARNESS_v0.8.3`, human-authorized successor baseline built cleanly on top of preserved immutable `HARNESS_v0.8.2` and PR #2 Mode B preflight & credibility remediation)
- **Active Snapshot Anchor:** `harness/baseline/HARNESS_v0.8.3/` (`46` governed payload files, `0` drift):
  - `MANIFEST.json` SHA-256: `6c6d8e88bfc47e495d7410758f1b31e2e3cbe520f7aa2babb972bc542a8f75aa`
  - `SHA256SUMS` SHA-256: `44a473b1fb5030eae32d9102da33d9d0614a13244b6c2f492f9543d598a05eba`
- **Preserved Historical Anchors (Untouched Byte-for-Byte):**
  - `harness/baseline/HARNESS_v0.8.2/MANIFEST.json`: `3e0ed2678b53a42a12aac3283beb3c035d822afec8b1846efcee3a25f2b3fe8c`
  - `harness/baseline/HARNESS_v0.8.2/SHA256SUMS`: `bc7051d20d49dd7ebc410b0ad3603820e676a73393c6e08264e1fa9d6bdc7cc7`
  - `harness/releases/v0.8.2/PUBLIC_RELEASE_EVIDENCE.md`: `1b3de878bc277fafc07bb3cf724cb3b5e12f460ebd9cb21dc0c9f4a8d69c29af`
  - `harness/releases/v0.8.1/M2_RELEASE_EVIDENCE.md`: `bec289d6c1714115502d7037c10207871db8e613f63de10ee79cb43e21c72bf6`
  - `harness/releases/v0.7.0/EVALUATION_REPORT.md`: `92ccf2a7b855008e53ffd35e7f9ca0d12e5a79ae76228287965e05a295e34e32`

---

## 1. Governed Payload Delta (`8 / 46` Payload Files + Single-Source Policy)

`8` of the `46` governed payload files changed between frozen `HARNESS_v0.8.2` and `HARNESS_v0.8.3`, alongside `harness/policy/policy-source.json` (`policy v0.8.3`):

1. `.opencode/plugins/harness-kernel/index.ts` (`63d7124d1421` -> `c8e3930819aa`)
2. `.opencode/opencode.jsonc` (`a4eaa431093f` -> `65267cdc818a`) — `894` ordered permission rules + `244` OpenCode V2 non-interactive hard `policies` (up from `855` / `175` in `v0.8.2`), verified in exact 6-surface parity via `scripts/sync-permissions.py --check`.
3. `RESEARCH_BASIS.md` (`8ebba88d138a` -> `3b16182257ec`) — synced verified `2025–2026` publication span, peer-reviewed venues/DOIs (COLM/ICLR/EMNLP/NeurIPS/IEEE SaTML/IEEE SCAM/IEEE BCCA/ACM LMPL/REALM/MemAgents), and AgentCap, Hodoscope, and Harness-RSI companion-repo precision notes.
4. `harness/README.md` (`a3775a1b44c1` -> `540bc4edd56b`) — documented `HARNESS_v0.8.3` active baseline alongside preserved `HARNESS_v0.8.2`, added `v0.8.3/RELEASE_EVIDENCE.md`, and aligned review provenance wording (`9-round author-run adversarial review ledger`).
5. `AGENTS.md` (`77f61f578ac6` -> `11234ea4909d`), `AGENT_ROUTING.md` (`6b0794dc8017` -> `02aac4276da9`), `ARCHITECTURE.md` (`ec0fb7868e18` -> `afc4ba4fe445`), and `WORKFLOW.md` (`c902ecfd0724` -> `f7d3030b4c26`) — synced version headers and single-source policy reference to `v0.8.3`.

---

## 2. Security Fixes Closed in `HARNESS_v0.8.3`

### 2.1 P1 Parser & Subshell Hardening (Closing `v0.8.2` `\<LF>` and Piped/Stdin-Shell Bypasses)
- **POSIX/Bash backslash-newline (`\<LF>`, `\<CRLF>`) line continuations (`harness-kernel/index.ts`):**
  - Added `preprocessBashLineContinuations()` prior to shell tokenization, tracking `inSingle`, `inDouble`, and ANSI-C `inAnsiSingle` (`$'...'`) quote states (so single quotes inside double quotes like `"don't"` or escaped quotes in `$'\''` never desync quote tracking), stripping backslash-newline sequences outside single/ANSI-C quotes identically to GNU Bash, and failing closed on mid-token continuation obfuscation (`g\<LF>h`, `g\<LF>it`, `.en\<LF>v`, `~/.local/st\<LF>ate/me\<LF>ta-harness/...`, `mh_\<LF>retrieve`), while preserving legitimate whitespace-separated multiline commands (`python3 \<LF>  -m unittest`) and single-quoted literals (`echo "don't" && echo 'a\<LF>b'`).
  - *Static policy note:* OpenCode V2's wildcard matcher normalizes `\` to `/`, so a static `shell:*\\\n*` rule cannot distinguish backslash continuations from benign multiline paths ending in `/` (`ls /tmp/\nls /var`). Accordingly, `\<LF>` normalization and mid-token blocking live in `harness-kernel/index.ts`, while plugin-unloaded sessions fail closed on `ask`-default rules unless `--auto` is passed.
- **Piped, bare stdin-reading, stdin-device, redirected, heredoc, `-s`, `source`/`.`, `exec <`, `xargs`, and ANSI-C `$'...'` subshell hardening:**
  - `harness-kernel/index.ts`: blocks piped shells (`| bash`, `| (bash)`, `| { true; bash; }`, `| env sh`, `| env -S bash`, `| taskset 1 bash`, `| chrt -o 0 bash`), bare and stdin-device shell invocations (`bash`, `bash /dev/stdin`, `bash /proc/self/fd/0`, `busybox sh /dev/stdin`), stdin/heredoc/FD redirections (`bash < /tmp/x.sh`, `(bash) < ...`, `bash << EOF`, `bash <&3`, `exec < /tmp/x.sh`, `exec 3<<<'...'`), `-s`/`--stdin` (including after `--rcfile`/`--init-file`), `source`/`.` with `<(...)`/stdin/external scripts (restricting non-workspace `bin/activate` strictly to `~/.venvs/`, `~/.cache/`, `~/.local/`), `xargs` spawning shell interpreters, and ANSI-C `$'...'` quoting on shell interpreters (`bash -c $'...'`, `busybox sh -c $'...'`, `bash <<<$'...'`) and `eval $'...'` — while preserving legitimate `bash scripts/verify-workspace.sh` and `source ~/.venvs/omh/bin/activate`.
  - `policy-source.json` & `.opencode/opencode.jsonc`: added scanner-compatible OpenCode V2 non-interactive hard `policies` denying bare shells (`shell:bash`, `shell:sh`, `shell:*/bash`, `shell:*/sh`, `rbash`/`zsh`/`dash`/`ash`/`ksh`), `-s`/`--stdin`/`<` forms (`shell:bash -s*`, `shell:*bash * -s *`, `shell:bash *<*`), and space-bounded piped shells (`shell:*| bash *`, `shell:*| sh *`, `shell:*| env bash *`, `shell:*| env sh *`, `shell:*| */bash *`, `shell:*| */sh *`) — verified zero false positives on `ls /tmp/\nls /var`, `cat README.md | sha256sum`, `echo foo | shuf`, `bash scripts/verify-workspace.sh`, and `python3 \<LF>  -m unittest`.

### 2.2 P2 `harness-kernel` & Plugin-Unloaded Policy Hardening
- **`assertSafeGitPushArgs` & `assertSafeGitDirChain` fail-closed contributor, self-repo & gitdir-binding guard:** Loads `contributor_fork_owner` via `loadConfiguredForkOwner(resolvedRoot)`, fails closed when unconfigured/placeholder, denies case-folded self-repo worktree pushes, and verifies that the worktree `.git` gitfile resolves into the matching non-self `repositories/<owner>__<repo>/.git/worktrees/<name>` slug (blocking spoofed worktree-to-self-repo gitfile redirection).
- **`gh repo` hardening:** Requires explicit `--clone=false` or `--remote=false` on `gh repo fork`, blocks leading `-*` subcommand flags, and denies mutating `sync`, `unarchive`, `autolink`, `set-default`, and `clone` subcommands.
- **`gh alias` block:** Blocked in both `harness-kernel` and static `permissions`/`policies`/`agents.plan`.
- **Proper Cobra/pflag option parsing on `gh pr comment`, `gh issue comment`, and `gh issue create` (`assertSafeGhCommentOrIssueArgs`):** Steps cleanly over value-taking long and short flags (`-b`/`--body`, `-R`/`--repo`, `-t`/`--title`, `-a`, `-l`, `-m`, `-p`, `-T`), closing flag-value desync bypasses (`-b --attach --attach /etc/passwd`, `-b -F -F .env`), stdin `-F -` / `--body-file -` rejection in `assertSafeBodyFilePath`, and bundled `-wF.env`/`-iF.env` without false-positiving legitimate `-Rowner/repo`, `-b"fix workflow"`, or `-Fworktrees/...`.
- **`python3 -m` bundled option & expansion scan + `isDirectLabPyScriptExec`:** Fixed `-X`/`-W`/`--check-hash-based-pycs` scanning (`python3 -BXimporttime -m mh_retrieve`, `python3 -Wmodule -m mh_diagnose`, `python3 -X utf8 scripts/lab.py git status`) and blocked `$VAR` / `{a,b}` split M3 module names (`python3 -m mh_$Z""retrieve`, `python3 -m mh_{r,r}etrieve`).
- **Plugin-unloaded `opencode.jsonc` / `publish_capabilities.py` / `agents.plan` hardening:** Added hard denies for `/usr/bin/git push` in `agents.plan`, attached `git -C...`/`-c...`, `git * push *+*` (force refspec) & `*:*`, `git * push origin*`/`upstream*`, `git -P push`, `git --no-pager push`, `git --git-dir*`/`--work-tree* push`, `gh pr create *--draft=*`/`-d*`/`--attach*` and attached short flags (`-R?*`, `-B?*`, `-H?*`, `-r?*`, `-a?*`, `-l?*`, `-m?*`, `-p?*`, `-T?*`), `gh pr edit` attached short flags + `--attach`, wrapped `?*gh ...` (`bash -c "gh repo delete ..."`), and `*$*` variable expansion (`894` ordered permission rules + `244` V2 hard policies across all 6 synced surfaces).
- **`FRONTIER_DISTILLED_SYSTEM` alignment:** Updated distilled system prompt text to `"Three-Membrane autonomous engineering"` and added `mh_retrieve`.

---

## 3. Non-Governed CLI, Static Analysis & Packaging Maintenance

1. **`scripts/create-snapshot.py`, `scripts/check-baseline.py`, & `scripts/update-script-integrity.py`:** Defaulted `--from-manifest`, `--snapshot`, and `--harness-version` to `baseline_common.latest_snapshot(root)` instead of stale `HARNESS_v0.1.0`/`v0.2.0`/`0.8.2`.
2. **`scripts/verify-workspace.sh`:** Separated optional external B4 eval vault enforcement into `--require-eval-vault` so `--strict` passes cleanly on bootstrapped external workspaces and CI (`--strict --standalone-no-git`).
3. **`scripts/mh_state.py`:** Added `diagnoses=` and `knowledge=` counts to human-readable `verify` and `status` output.
4. **`scripts/lab.py`:** Removed unused `MEM_ID_RE` dead regex constant.
5. **`scripts/mh_diagnose.py`:** Closed static dead-code AST duals (`if []:`, `if {}:`, `if [*[]]:`, `if {**{}}:`, `if set():`, `if +0:`, `if 0 or 0:`, empty `range(...)`, `for _ in set():`, comprehension `if False`, unconsumed `GeneratorExp`, uncalled `TextTestRunner()`) while preserving live calls inside conditions/iterables/variable-bound `TextTestRunner().run(...)` (lines `786–1020`, `_python_c_calls_test_runner` at `909–1020`).
6. **`pyproject.toml`:** Bumped package version to `0.8.3` and constrained optional `harbor>=0.28.0` to `python_version >= '3.12'`.
7. **`benchmarks/` & `.github/`:** Updated `opencode_harness_agent.py`, `github-actions-harbor-eval.yml.example`, `.github/workflows/benchmark-harbor.yml`, `.github/ISSUE_TEMPLATE/research_or_benchmark.yml`, `harbor_adapter/README.md`, and `two_membrane_v1/README.md` defaults to `HARNESS_v0.8.3` and re-pinned `benchmarks/two_membrane_v1/SUITE.json` (all 20 task definitions and 138 task/verifier file hashes remain 100% byte-for-byte identical to `v0.7.0` Run 2).

---

## 4. Verification Summary & Honest Provenance

- **Automated test suite:** `360 / 360` tests passing across `16` modules (`23` methods in `tests/test_meta_harness_m2_v08.py`, up from `357` in PR #2, `353` at `v0.8.2` tag, and `350` at `v0.8.1` M2 freeze).
- **Policy & baseline invariants:**
  - `scripts/sync-permissions.py --check`: PASS (`policy v0.8.3`, 6 surfaces + V2 policies).
  - `scripts/check-permissions.py`: PASS (`894` ordered permission rules, `244` V2 hard policies).
  - `scripts/check-baseline.py`: PASS on both preserved `HARNESS_v0.8.2` and active `HARNESS_v0.8.3` (46 payload files each).
  - `scripts/check-active-drift.py`: PASS (`0` drift vs. `HARNESS_v0.8.3`).
  - `scripts/check-scripts.py`: PASS (`42 / 42` scripts verified in `harness/integrity/scripts.json`, `harness_version = "0.8.3"`).
  - `scripts/run-benchmark.py validate-suite`: PASS (`20` tasks, `139` pinned files).
  - `node site/build.mjs --check`: PASS (all 8 HTML pages + search index up to date).
- **Clean-room standalone & live OpenCode verification:** Verified in an isolated non-Git archive export with fresh `$HOME` via `bootstrap-workspace.py` + `verify-workspace.sh --strict --standalone-no-git` and `opencode debug agents`.
- **Assessment provenance:** All security reviews through `v0.8.3` are **author-run adversarial review passes** (9 rounds through `v0.8.2`, PR #2 Mode B reviews, plus dedicated pre-commit adversarial review passes on `release/v0.8.3`) incorporating parallel reviewer agents, automated regression tests, and live OpenCode `v2.4.5` verification. **No unaffiliated external third-party security audit has been conducted yet.**
- **Residual `opencode run --auto` note:** While `HARNESS_v0.8.3` closes the `v0.8.2` P1 `\<LF>` and piped/stdin subshell bypasses, `opencode run --auto` still auto-approves `ask`-level rules (and plugin-unloaded sessions lack `harness-kernel`'s `\<LF>` normalizer); do not run `--auto` against untrusted repositories or with active GitHub credentials.
