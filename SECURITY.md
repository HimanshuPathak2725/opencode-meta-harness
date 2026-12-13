# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.8.x` (`HARNESS_v0.8.2`+) | Yes |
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
- **Documented non-blocking P2 limitations:** See
  [harness/releases/v0.8.1/M2_RELEASE_EVIDENCE.md](harness/releases/v0.8.1/M2_RELEASE_EVIDENCE.md)
  Section 4 and [harness/releases/v0.8.2/PUBLIC_RELEASE_EVIDENCE.md](harness/releases/v0.8.2/PUBLIC_RELEASE_EVIDENCE.md).
