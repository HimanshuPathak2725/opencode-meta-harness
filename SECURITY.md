# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.8.x` (`HARNESS_v0.8.3` active; `HARNESS_v0.8.2` preserved rollback) | Yes |
| `< 0.8.2` (historical pre-public baselines) | Archived |

## Reporting a Vulnerability

Please **do not** open public GitHub issues for security vulnerabilities.

Report vulnerabilities privately through **GitHub Private Vulnerability Reporting**
on the repository's Security tab (`Security -> Advisories -> Report a vulnerability`).

Please include:
- Affected component/file (e.g., `scripts/sandbox-run.py`, `scripts/lab.py`,
  `.opencode/plugins/harness-kernel/index.ts`, `scripts/mh_state.py`,
  `.opencode/opencode.jsonc`).
- Reproduction steps or a minimal proof-of-concept command/input.
- Expected security invariant vs. observed behavior.

We aim to acknowledge reports within 72 hours and provide an initial severity
assessment and remediation timeline within 7 days.

## In-Scope Security Boundaries

We treat bypasses of any of the following boundaries as security vulnerabilities:

1. **Kernel Sandbox Isolation (`bwrap:strict` / `bwrap:opencode-eval`):**
   Escaping read-only target mounts, bypassing `--unshare-net`, leaking host
   environment variables or `$HOME` files, or bypassing 0-byte quarantine of
   nested `.env`/keys/`AGENTS.md` inside `scripts/sandbox-run.py` or `scripts/lab.py`.
2. **OpenCode V2 Policy & `harness-kernel` Guardrails:**
   Bypassing hard-denied tool/shell/edit rules in `.opencode/opencode.jsonc` or
   `.opencode/plugins/harness-kernel/index.ts` (including quote/glob/brace/env
   evasions, root-directory `git push`, self-repo publishing inversion, workdir
   hijacks, or direct shell access to `~/.local/state/meta-harness/` or
   `harness/policy/local-contributor.json`).
3. **Runtime B3 Firewall & Prompt-Injection Quarantine:**
   Bypassing nested `AGENTS.md`/`CLAUDE.md` stripping or injecting behavioral
   override instructions into validated `KnowledgeUnit`s (`scripts/mh_diagnose.py`).
4. **DLP Redaction & Safe Egress:**
   Leaking secrets through capture spools, `RUN.json` records, `KnowledgeUnit`s,
   or SSRF / `$HOME`-clobbering `--out` writes in `scripts/safe-fetch.py`.
5. **Cryptographic Integrity (`mh_state.py`, `witness-history.py`, `sign-approval.py`):**
   Tampering with Ed25519-signed checkpoints, C2SP notes, SHA-256 chains, or
   `STATE_MANIFEST.json` without triggering fail-closed verification errors.

## Honest Threat Model & Explicit Non-Claims (`local_same_uid_ed25519`)

- **What is OS-enforced:** Processes executed inside Linux `bwrap:strict`
  (`lab_exec`, `lab.py run`, `lab.py exec`, `lab.py git`, `sandbox-run.py`) and
  `bwrap:opencode-eval` are confined by Linux kernel mount/PID/network
  namespaces, `--clearenv`, read-only mounts, and 0-byte file quarantine.
- **What is application/policy-enforced:** OpenCode V2 `policies`, agent
  `permissions`, and `.opencode/plugins/harness-kernel/index.ts` enforce
  least-authority tool and shell restrictions on host-side OpenCode sessions.
- **Same-UID host compromise (explicitly out of scope):** Local Ed25519 private
  keys (`~/.local/state/meta-harness/keys/`, `~/.local/state/oss-contribution-harness/keys/`)
  live in `0700`/`0600` directories outside the workspace, masked in `bwrap` and
  hard-denied in OpenCode, **but share the host Linux UID**. An arbitrary host
  shell command manually approved by the human outside `bwrap` can bypass
  same-UID file permissions or roll back an entire local directory to an earlier
  validly signed snapshot. Defending against same-UID host compromise requires a
  separate OS service user and/or remote C2SP transparency cosigning (future work).
- **Pre-bootstrap TOFU boundary:** The public repository does not ship the
  maintainer's Ed25519 public keys (`harness/integrity/*.pub` is gitignored).
  Humans **must** run `python3 -B scripts/bootstrap-workspace.py` locally before
  starting any agent session so local keys are generated and pinned under human
  control (`scripts/check-session-preflight.py` fails closed if any of the three
  `.pub` keys is missing).
- **Plugin-unloaded & non-interactive Mode B publishing boundaries (hardened in
  `HARNESS_v0.8.3`):** When `.opencode/plugins/harness-kernel/index.ts` is
  unloaded, static `.opencode/opencode.jsonc` evaluates all bounded publishing
  commands to `ask` (zero auto-`allow`), and non-interactive `opencode run`
  without `--auto` fails closed on `ask` prompts. `HARNESS_v0.8.3` closes both
  P1 governed-payload defects discovered in frozen `HARNESS_v0.8.2` —
  (1) POSIX/Bash backslash-newline (`\<LF>`, `\<CRLF>`) line continuations
  normalized and mid-token blocked in `harness-kernel/index.ts` (tracking both
  single and double quotes), and (2) piped/bare/stdin/heredoc/`-s`/`source`/
  `exec <`/`xargs`/ANSI-C `<<<` subshell execution across `harness-kernel` and
  OpenCode V2 `policies` — alongside all documented P2 `harness-kernel` and
  plugin-unloaded `opencode.jsonc` items (`assertSafeGitPushArgs` +
  `assertSafeGitDirChain` contributor/self-repo/gitdir binding, requiring
  `--clone=false`/`--remote=false` on `gh repo fork`, `gh repo` mutating
  subcommands, `gh alias`, proper pflag parsing + `-F -` rejection on `gh pr` /
  `gh issue`, `python3 -X`/`-W` & `$VAR`/brace `-m` scanning, attached
  `git -C`/`-c`, `+` force refspecs, `--no-pager`, `-P`, `--git-dir=`/
  `--work-tree=`, `--draft=*`, `-d*`, `--attach`, attached short flags, wrapped
  `?*gh ...`, and `*$*` trailing denies; `894` perms / `244` V2 policies).
  **Residual caution on `opencode run --auto`:** even on `HARNESS_v0.8.3`,
  `--auto` auto-approves `ask`-level rules (including bounded publishing rules
  if `local-contributor.json` is configured, and non-denied host commands
  outside `bwrap`; plugin-unloaded sessions also lack `harness-kernel`'s `\<LF>`
  normalizer because OpenCode's wildcard matcher normalizes `\` to `/`), so do
  **not** run `opencode run --auto` against untrusted repositories or with
  active GitHub credentials.
- **Assessment provenance (not an external third-party audit):** Security
  hardening through `v0.8.3` was verified via **author-run adversarial review
  rounds** (9 rounds through `v0.8.2` plus post-`v0.8.2` Mode B and `v0.8.3`
  security review passes) incorporating parallel reviewer agents, automated
  regression testing (`360` tests on `v0.8.3`; `357` on post-`v0.8.2` PR #2;
  `353` at `v0.8.2` tag; `350` at `v0.8.1` M2 freeze), and live OpenCode
  `v2.4.5` exploit verification. **No unaffiliated external third-party security
  audit has been conducted yet.**
- **Documented non-blocking limitations & release evidence:** See
  [harness/releases/v0.8.3/RELEASE_EVIDENCE.md](harness/releases/v0.8.3/RELEASE_EVIDENCE.md),
  [docs/PUBLIC_EVIDENCE_AND_CLAIM_LEDGER.md](docs/PUBLIC_EVIDENCE_AND_CLAIM_LEDGER.md),
  [harness/releases/v0.8.1/M2_RELEASE_EVIDENCE.md](harness/releases/v0.8.1/M2_RELEASE_EVIDENCE.md)
  Section 4, and [harness/releases/v0.8.2/PUBLIC_RELEASE_EVIDENCE.md](harness/releases/v0.8.2/PUBLIC_RELEASE_EVIDENCE.md).
