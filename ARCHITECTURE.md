# Architecture — Three-Membrane Self-Improving Meta-Harness (`v0.8.2`)

## 1. Core Design Principle: Conservation of Control (Three-Membrane Architecture)

The harness separates control along **three orthogonal membranes** so that
deterministic safety boundaries never degrade internal reasoning fluency,
internal execution freedom never compromises host or external-commitment safety,
and cross-session learning stays cryptographically isolated from untrusted live
agent sessions:

```text
┌────────────────────────────────────────────────────────────────────────────┐
│ MEMBRANE 1 — HARD KERNEL, POLICY & CRYPTOGRAPHIC PERIMETER                 │
│  bwrap:strict (--unshare-net, --clearenv, RO /, 2.5 GiB RLIMIT_AS, 0-byte  │
│  B3 & secret quarantine) · kernel-overlaid sanitized lab.py git            │
│  Runtime B3 instruction firewall · OpenCode V2 hard policies               │
│  fail-closed dynamic contributor publishing · Ed25519 Merkle witnesses     │
├──────────────────────────────────────┬─────────────────────────────────────┤
│ MEMBRANE 2 — FLUID COGNITIVE INTERIOR│ MEMBRANE 3 — TRUSTED LEARNING (M1+2)│
│  · Single-call `lab_exec` (1..7200s) │  · Crash-resilient capture spool    │
│  · Reversible `ctx_lens` folding     │    (`~/.local/state/opencode/       │
│  · Zero-rule per-turn `[meter]`      │     harness-spool/`, 0700/0600)     │
│  · >24 KiB / PDF spillover guard     │  · Idempotent `EpisodeRecord`       │
│  · Capability-tier adaptive engine   │    ingestion (`mh_ingest.py`)       │
│  · Isolated `worktrees/` & 5 least-  │  · Offline anti-contaminated        │
│    authority subagents               │    diagnosis (`mh_diagnose.py`)     │
│                                      │  · Ed25519-pinned `~/.local/state/  │
│                                      │    meta-harness/` + read-only       │
│                                      │    `mh_retrieve` (`--m2-safe`)      │
└──────────────────────────────────────┴─────────────────────────────────────┘
```

Safety lives in **Membrane 1** (Linux namespaces, read-only mounts, capability
checks, cryptographic witnesses)—never as bureaucratic friction inside
**Membrane 2** (reversible thinking, experimentation, and working-memory
management). Experience capture, validation, and retrieval live in **Membrane 3**,
strictly outside the agent-writable workspace.

## 2. The OpenCode V2 Harness Kernel (`.opencode/plugins/harness-kernel/index.ts`)

A zero-dependency OpenCode V2 server plugin implements eight deterministic
mechanisms without breaking persisted audit history:

1. **`lab_exec` (direct tool, `codemode: false`):** Single-call bash or Python
   execution routed over stdin (`shell: false`) to `scripts/lab.py exec` inside
   `bwrap --mode strict` with model-controlled `timeout_s` (`1..7200s`),
   `2.5 GiB` default `RLIMIT_AS` (`max_ram_mb`), process-group `SIGKILL`, and
   head+tail previews. Allowed for `build`, `investigator`, `repo-analyst`,
   `adversarial-reviewer`, and `test-auditor`; denied for `plan`,
   `harness-evolver`, `explore`, and `general`.
2. **`ctx_lens` (reversible working-memory lens):** Assigns stable handles
   (`t1`, `t2`, ...) to tool outputs in outgoing `event.messages`. Models
   inspect heaviest spans (`map`), fold stale outputs into 1-line notes (`fold`)
   without breaking tool pairing or session DB history, and un-fold on demand
   (`restore` / `reset`).
3. **`mh_retrieve` (read-only validated knowledge lookup, M2):** Invokes
   `scripts/mh_retrieve.py --m2-safe` directly (validated-only, scope-isolated,
   whole-word negation-aware anti-condition filtering, capped character budget).
   Allowed for `build`, `plan`, and all 5 custom subagents; direct shell access
   to `scripts/mh_*.py` and `~/.local/state/meta-harness/` is hard-denied.
4. **Zero-rule per-turn `[meter]`:** Appended cleanly at the tail of outgoing
   messages (preserving static system-prefix KV caches and provider role
   alternation), reporting live step count, subagent cap countdown, estimated
   context tokens, heaviest handles, folded savings, B3 firewall hits, elapsed
   time, and active capability tier.
5. **Runtime B3 Untrusted Nested Instruction Firewall:** Strips auto-discovered
   nested `AGENTS.md`/`CLAUDE.md` blocks from `repositories/`, `worktrees/`, and
   `contributions/` before model dispatch.
6. **Deterministic Large-Artifact Spillover Guard (`tool.hook("execute.after")`):**
   Spills oversized outputs (`>24 KiB` text or `>120 KiB` inline PDF) to
   DLP-scrubbed files under `/tmp/opencode/spills/` with head+tail previews.
7. **Durable Crash-Resilient Capture Spool (M1):** Writes DLP-scrubbed per-turn
   context, tool completions/errors, child-session linkage, provider retry
   failures, and immediate `RUN.json` evidence snapshots + SHA-256 hashes under
   `~/.local/state/opencode/harness-spool/` (`0700`/`0600`, `O_NOFOLLOW`, `fsync`).
8. **Zero-Trust Shell, Git, & Dynamic Contributor Guards (`tool.hook("execute.before")`):**
   Parses quote/glob/brace/subshell/wrapper obfuscations, blocks workdir hijacks
   and isolated-state paths (using path-bounded matching compatible with
   `opencode-meta-harness` workspaces), enforces `worktrees/<owner>__<repo>/<slug>`
   confinement on `git push` (preventing root-`.git` pushes), and loads
   `contributor_fork_owner` dynamically from gitignored, agent-edit-denied
   `harness/policy/local-contributor.json`—failing closed if unconfigured and
   dynamically blocking self-repo targets and mismatched `--head` owners.

## 3. Membrane 3: Experience Capture, Offline Diagnosis & Retrieval (M1 + M2)

Membrane 3 separates **live agent execution** from **offline learning**:

1. **Trusted external store (`scripts/mh_state.py`):** Manages
   `~/.local/state/meta-harness/` (`episodes/`, `diagnoses/`, `knowledge/`,
   `integrity/`, `keys/`) strictly outside the workspace with `0700`/`0600`
   modes, `O_NOFOLLOW` symlink checks, `fcntl.flock`, crash-safe `.tx/COMMIT_INTENT.json`
   atomic commits, append-only SHA-256 chain, `STATE_MANIFEST.json`, and
   Ed25519-signed RFC-6962 Merkle checkpoints pinned to local
   `harness/integrity/m3-witness.pub`.
2. **Idempotent ingestion (`scripts/mh_ingest.py`):** Ingests completed OpenCode
   session spools and exports into `EpisodeRecord`s, preserving parent-child
   session trees and strictly separating environmental failures (`429`/`5xx`,
   timeout, OOM, content-filter, sandbox errors) from agent mistakes.
3. **Offline anti-contaminated diagnosis (`scripts/mh_diagnose.py`):** Produces
   `DiagnosisRecord`s and manages the `KnowledgeUnit` lifecycle (`provisional`
   -> `validated` / `deprecated` / `superseded`). Auto-validation requires `>= 2`
   independent authoritative root sessions (preventing parent+child or orphan
   sibling double-counting) or explicit human validation, rejects prompt-injection
   patterns (with zero-width normalization), and scrubs secrets across all fields.
4. **Read-only retrieval (`scripts/mh_retrieve.py --m2-safe`):** Serves only
   `validated` units with scope isolation, whole-word negation-aware
   anti-condition filtering, and capped output budgets. **Automatic live prompt
   injection and measurable multi-session self-improvement remain future M3+
   research.**

### Three Memory & History Surfaces (Why All Three Exist)

| Surface | Location | Writer | Guarantee | Role |
|---|---|---|---|---|
| **Governance Ledger** | `harness/history/events.jsonl` | Human / `append-event.py` | Hash-chained + external Ed25519 witness | Workspace governance, baseline activation, and milestone provenance |
| **Lab Workbench Notes** | `lab/memory/entries.jsonl`, `lab/tools/` | `Build` & `investigator` | DLP-scrubbed, workspace-local mutable | Fast in-project working memory, dead-end pruning, reusable scripts |
| **Trusted M3 Learning Store** | `~/.local/state/meta-harness/` | Offline `mh_*.py` only (hard-denied to agents) | `0700`/`0600`, atomic `.tx/`, Ed25519 checkpoints | Cryptographically verified episodes, diagnoses, and validated `KnowledgeUnit`s |

## 4. Five Distinct Operational Loops

| Loop | Purpose | Primary surface | Output |
|---|---|---|---|
| **0. Discovery & Research** | Enter unfamiliar repos/domains, form competing hypotheses, run kill tests, build tools | `lab/`, `lab_exec`, `scripts/lab.py`, `investigator` | Audit report, bug proof, falsified hypothesis in `lab/memory/`, instrument in `lab/tools/` |
| **1. Convergent Engineering** | Turn a verified discovery or issue into a minimal, reviewed upstream patch | `worktrees/`, `contributions/active/`, `adversarial-reviewer`, `test-auditor` | Verified patch, evidence package, guarded draft PR |
| **2. Experience Accumulation (M1/M2)** | Capture session spools offline, diagnose failures, validate & retrieve `KnowledgeUnit`s | `harness-spool/`, `mh_ingest.py`, `mh_diagnose.py`, `mh_retrieve` | Verified `EpisodeRecord`s, `DiagnosisRecord`s, and validated `KnowledgeUnit`s |
| **3. Model & Harness Evaluation** | Compare models or harness arms reproducibly under matched conditions | `benchmarks/`, `evaluations/`, `scripts/run-benchmark.py`, `eval-harness.py` | Token-matched, provenance-clean benchmark reports |
| **4. System Evolution** | Human-gated refinement of interpreted guidance and tooling | `harness/proposals/`, `EVOLUTION_PROTOCOL.md` | Human-authorized immutable `HARNESS_v*` snapshots |

## 5. The Minimal Capability Kernel (`scripts/lab.py` + `lab/`)

- **`lab.py run` / `lab.py exec`:** Executes probes or inline bash/Python inside
  `bwrap --mode strict` (`--unshare-net`, `--unshare-pid`, `--die-with-parent`,
  `--clearenv`, RO `/`, empty tmpfs `/home`, `2.5 GiB` default `RLIMIT_AS`,
  0-byte quarantine of nested `AGENTS.md`/`.env`/keys, RO `--target`, RO `--venv`,
  writable `LAB_OVERLAY` for `--copy-file`, DLP-scrubbed `RUN.json` and `LAB_OUT`).
- **`lab.py git`:** Strictly read-only Git inspection inside `bwrap --mode strict`
  with a **kernel `--ro-bind` allowlist-only sanitized `.git/config` overlay**,
  `--ignore-submodules=all`, `GIT_CEILING_DIRECTORIES` (blocking upward walk
  into workspace `.git` on cloned repos), and `.env` quarantine.
- **`lab.py memory` / `lab.py tools`:** Conceptual working memory
  (`lab/memory/entries.jsonl`) and AST-indexed, `bwrap`-tested instruments
  (`lab/tools/*.py`).

## 6. Permission & Multi-Agent Security Model

Single-source policy lives in `harness/policy/policy-source.json` (`v0.8.2`)
and is synchronized across `.opencode/opencode.jsonc` and all 5 custom subagents
by `scripts/sync-permissions.py` and `scripts/check-permissions.py`.

- **Build (primary):** Edits `lab/**`, `worktrees/**`, `contributions/active/**`,
  summaries/index; `lab_exec`, `ctx_lens`, `mh_retrieve`; metacharacter-guarded
  `lab.py` and read-only scripts; curated `webfetch` hosts; worktree-scoped
  publishing rules set to `ask` in static `opencode.jsonc` and enforced
  dynamically fail-closed against `harness/policy/local-contributor.json`.
- **Plan (primary, read-only):** `edit: * -> deny`, `lab_exec -> deny`; allowed
  `ctx_lens`, `mh_retrieve`, read-only `lab.py` subcommands, and subagent dispatch.
- **investigator (subagent):** Edits ONLY `lab/{investigations,scratch,tools,memory}/**`;
  `lab_exec`, `ctx_lens`, `mh_retrieve`; zero network, zero publishing.
- **repo-analyst, adversarial-reviewer, test-auditor (subagents):** Edit ONLY
  `lab/scratch/**`; `lab_exec`, `ctx_lens`, `mh_retrieve`; empirical
  counterexamples and mutation probes against RO targets.
- **harness-evolver (subagent):** Strictly zero-edit, zero `lab_exec`; `ctx_lens`,
  `mh_retrieve`, and read-only `query-experience.py` / `lab.py` status queries.
- **explore / general:** Hard-denied via OpenCode V2 `"policies"`.
- **OpenCode V2 `"policies"`:** Non-interactive hard denies block external
  vault/witness/M3/spool stores, `harness/policy/local-contributor.json`,
  `harness/integrity/*.pub`, immutable baselines/history, `lab.py` shell
  metacharacters/`..`/`--root`, `safe-fetch.py --out`, force-pushes,
  `--no-verify`, `core.hooksPath`, non-draft PRs, merges, releases, mutating
  `opencode api`, direct `mh_*.py` shell invocations, and unallowlisted skills.

## 7. Honest Residual Boundaries (`local_same_uid_ed25519`)

- **Same-UID host boundary:** Interactive shell commands manually approved by a
  human outside `bwrap` run under the host Linux UID; local Ed25519 private keys
  (`~/.local/state/meta-harness/keys/`, `~/.local/state/oss-contribution-harness/keys/`)
  are isolated from agents via `bwrap` masks and OpenCode hard policies, but do
  not resist full same-UID host compromise or full-directory rollback without a
  separate OS service user and remote C2SP cosigning.
- **Runtime B3 firewall scope:** The `harness-kernel` B3 firewall strips
  auto-discovered nested `AGENTS.md`/`CLAUDE.md` blocks from `repositories/`,
  `worktrees/`, and `contributions/` before model dispatch, and `bwrap` masks
  them to 0 bytes during sandboxed runs. If a user or agent manually reads an
  untrusted file directly via `read`, its contents are still untrusted data and
  must never override workspace rules (`scripts/check-untrusted-instructions.py`).
- **Pre-bootstrap TOFU boundary:** Humans must run `scripts/bootstrap-workspace.py`
  before starting live OpenCode sessions (`scripts/check-session-preflight.py`
  fails closed if local Ed25519 `.pub` keys are missing).
- **Documented P2 limits:** See [SECURITY.md](SECURITY.md) and
  [harness/releases/v0.8.1/M2_RELEASE_EVIDENCE.md](harness/releases/v0.8.1/M2_RELEASE_EVIDENCE.md)
  Section 4.

## 8. Verification

```bash
python3 -B -m unittest discover -s tests -t .
bash scripts/verify-workspace.sh
```
