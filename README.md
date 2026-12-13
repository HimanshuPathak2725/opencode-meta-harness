<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="site/assets/brand/logo-lockup-dark.svg">
    <img src="site/assets/brand/logo-lockup-light.svg" alt="OpenCode Meta-Harness v0.8.2" width="380">
  </picture>
</p>

# OpenCode Meta-Harness (`v0.8.2`)

**Kernel-Isolated Autonomous Engineering. Verified Foundations for Cross-Session Learning.**

`opencode-meta-harness` is a Three-Membrane execution harness and open research
platform for **OpenCode V2** on Linux and WSL2. It pairs Linux `bwrap:strict`
kernel isolation and reversible working memory with an agent-unreachable,
Ed25519-pinned offline learning architecture—designed to investigate how agents
can accumulate trustworthy experience across independent sessions and turn
validated knowledge into reusable capabilities without prompt bloat or memory
poisoning.

> **Epistemic honesty (`HARNESS_v0.8.2` + post-`v0.8.2` Mode B & evidence pass):**
> Practical autonomous engineering (**Membranes 1 & 2**) plus **Milestone 1
> (`HARNESS_v0.8.0`)** experience capture and **Milestone 2 (`HARNESS_v0.8.1`)**
> offline anti-contaminated diagnosis and read-only retrieval (**Membrane 3**)
> are implemented and verified (`357` automated tests on `main` / `353` at
> `v0.8.2` tag / `350` at `v0.8.1` M2 freeze, plus **nine author-run adversarial
> review rounds** incorporating parallel reviewer agents, regression testing,
> and live OpenCode `v2.4.5` exploit verification — no unaffiliated external
> third-party security audit has been conducted yet). **Statistically
> demonstrated, generalizable improvement in future agent performance from
> applying accumulated knowledge live remains an open Milestone 3+ research
> objective — never claimed complete today.**
>
> *Naming note:* Cryptographic identifiers such as `m3-witness.pub` and
> `meta-harness/m3-state/v1` denote **Membrane 3** (the implemented Trusted
> Learning Store), whereas **Milestone 3+** denotes future live learning
> research.

---

## Why This Project Exists

Most coding-agent harnesses wrap prompt rules around ambient host shell
authority and pair them with either stateless amnesia or agent-editable
markdown memory. Recent empirical studies (`CaMeL`, `CapScope`, `Meta-Harness`,
`AHE`, `RRSI`, `ImpossibleBench`, `ETH Zurich AGENTS.md`) expose three
structural failure modes of that approach:

1. **Prompt-only safety breaks** under indirect prompt injection, while long
   static instruction files (`>= 200` lines) increase token cost without lifting
   resolution rates.
2. **Naive self-improving memory poisons itself**—treating HTTP `429` rate
   limits, OOM kills, and exploratory reproduction probes as agent errors, and
   allowing prompt injections or single-session flukes to persist.
3. **Lossy compaction drops causal traces**, forcing models to re-read bulky
   logs or lose critical debugging details mid-task.

OpenCode Meta-Harness moves safety, working-memory control, and cross-session
learning out of ad-hoc prompt prose into **kernel, policy, and cryptographic
mechanisms**.

## Dual Identity (Complementary, Not Competing)

1. **Practical Autonomous Engineering Harness (Usable Today):** Debug unfamiliar
   repositories, run scientific methodology audits, and open guarded open-source
   draft PRs with Linux `bwrap:strict` isolation (`lab_exec`), reversible
   working-memory folding (`ctx_lens`), Runtime B3 nested-instruction stripping,
   kernel-overlaid read-only `lab.py git`, and fail-closed dynamic contributor
   publishing.
2. **Extensible Meta-Harness Research Platform (Milestones 1 & 2 Shipped):**
   Capture DLP-scrubbed turn spools into an agent-unreachable Ed25519-pinned
   **Trusted Learning Store** (`~/.local/state/meta-harness/`), diagnose
   episodes offline with strict anti-contamination, validate `KnowledgeUnit`s
   with applicability scopes and negation-aware anti-conditions, reproduce the
   offline M1/M2 CLI demos and suite integrity validation at `$0`, and run
   paired LLM evaluations on `benchmarks/two_membrane_v1/` (zero Docker;
   provider API token costs apply) or on Docker via Harbor
   (`benchmarks/harbor_adapter/`).

---

## Architecture Visualization

![Three-Membrane Meta-Harness Architecture](site/assets/diagrams/01-meta-harness-architecture.svg)

*Live interactive website: [meta.latentbuild.me](https://meta.latentbuild.me/) · Local source: [`site/index.html`](site/index.html) · Brand guide: [`docs/brand/BRAND_GUIDE.md`](docs/brand/BRAND_GUIDE.md) · Editable Mermaid sources: [`docs/diagrams/`](docs/diagrams/01-complete-architecture.mmd).*

### The 5-Surface Host Wall (Workspace vs. `~/.local/state/`)

| Zone | Surface & Path | Writer | Agent Access |
|---|---|---|---|
| **Workspace** | **Working Scratchpad** (`lab/memory/entries.jsonl`, `lab/tools/*.py`) | `Build`, `investigator` | Read/Write (DLP-scrubbed) |
| **Workspace** | **Governance Audit Ledger** (`harness/history/events.jsonl`) | Human / `append-event.py` | Read-only (edit hard-denied) |
| **Host Wall** (`~/.local/state/`, `0700`, `bwrap`-masked) | **Raw Capture Drop-Box** (`opencode/harness-spool/`) | `harness-kernel` plugin | Write-only spool; read/shell hard-denied |
| **Host Wall** | **Trusted Learning Store — Membrane 3** (`meta-harness/`) | Offline CLI (`mh_ingest.py`, `mh_diagnose.py`) | Hard-denied; validated-only read via `mh_retrieve --m2-safe` |
| **Host Wall** | **Host Trust Anchor** (`oss-contribution-harness/`) | Human CLI (`bootstrap-workspace.py`, `witness-history.py`) | Completely invisible |

---

## Three Real, Reproducible CLI Demonstrations (`$0`, Offline)

Every recording and transcript below was produced by executing
[`docs/demos/reproduce-demos.sh`](docs/demos/reproduce-demos.sh) in an isolated
clean-room clone and fresh `$HOME` against `HARNESS_v0.8.2` (zero LLM API cost;
zero fabricated output):

```bash
bash docs/demos/reproduce-demos.sh
```

| Demo | What It Proves Verbatim | Walkthrough & Transcript |
|---|---|---|
| **Demo 1 — Experience Capture (Milestone 1)** | `bootstrap-workspace.py` + `mh_ingest.py` root/child linkage, idempotency, live DLP secret redaction (`API_KEY=[REDACTED:...]`), `exit=124` environmental timeout isolation (`origin="environment"`), and Ed25519 verification (`VERIFIED`). | [`demo-01-capture.md`](docs/demos/demo-01-capture.md) · [`transcript`](docs/demos/outputs/demo-01-capture.txt) |
| **Demo 2 — Diagnosis & Validated Knowledge (Milestone 2)** | `mh_diagnose.py all` collapses parent + child into `1` root session (all units stay `provisional`); adding a 2nd independent root session promotes recurring lessons (`ku-0b79a1521466`, `ku-118d05848f6d`) to `validated` while single-session units stay `provisional`. | [`demo-02-diagnosis.md`](docs/demos/demo-02-diagnosis.md) · [`transcript`](docs/demos/outputs/demo-02-diagnosis.txt) |
| **Demo 3 — Cross-Session Retrieval (`--m2-safe`)** | `mh_retrieve.py --m2-safe` returns in-scope validated units within budget (`472/3000c`), fails closed on `--include-provisional` (`EXIT_CODE=2`), isolates cross-repo queries (`scope_mismatch`), and applies negation-aware anti-conditions (`"using replaceAll"` suppressed; `"without replaceAll"` retrieved). | [`demo-03-retrieval.md`](docs/demos/demo-03-retrieval.md) · [`transcript`](docs/demos/outputs/demo-03-retrieval.txt) |

![Demo 2 — Offline Diagnosis & Validated KnowledgeUnit](site/assets/demos/demo-02-diagnosis-poster.png)

---

## Installation & Quick Start (Linux / WSL2)

**Prerequisites:** Linux or WSL2 with `bubblewrap` (`bwrap` + unprivileged user
namespaces; on Ubuntu 24.04+ ensure AppArmor allows `bwrap`), Python `>= 3.11`
+ `cryptography >= 42.0.0`, Node.js `>= 22.18.0` (or `24+`, for plugin tests),
and Git `>= 2.35.2`. OpenCode V2 (`>= 2.4.5`) is required only for live
interactive sessions.

> **No account, star, or fork is required to use the harness.** Always run host
> Python commands with `-B` (`export PYTHONDONTWRITEBYTECODE=1`) so
> `scripts/__pycache__/` is never created (`scripts/check-scripts.py` enforces
> a clean `scripts/` tree).

```bash
# 1. Install bubblewrap & git (Debian/Ubuntu/WSL2)
sudo apt-get update && sudo apt-get install -y bubblewrap git

# 2. Clone upstream directly (or unpack a verified release tarball + sha256sum -c SHA256SUMS)
git clone https://github.com/HimanshuPathak2725/opencode-meta-harness.git
cd opencode-meta-harness

# 3. Install cryptography in a clean virtualenv (avoids Ubuntu 24.04 PEP 668 & keeps repo clean)
python3 -m venv ~/.venvs/omh
source ~/.venvs/omh/bin/activate
export PYTHONDONTWRITEBYTECODE=1
python3 -B -m pip install --no-cache-dir "cryptography>=42.0.0"

# 4. Mandatory human anti-TOFU bootstrap (creates local Ed25519 keys & ~/.local/state/meta-harness/)
python3 -B scripts/bootstrap-workspace.py
# Optional — only if opening draft PRs on external GitHub repositories:
# python3 -B scripts/bootstrap-workspace.py --github-user <your-github-handle>

# 5. Verify workspace, bwrap isolation, cryptographic integrity, and all automated tests (357 on main; 353 in v0.8.2 tarball)
bash scripts/verify-workspace.sh
# Headless CI / without OpenCode V2 installed yet:
# HARNESS_SKIP_LIVE_OPENCODE=1 bash scripts/verify-workspace.sh
```

*(Prefer a strict non-Git runtime deployment? Download
`opencode-meta-harness-v0.8.2.tar.gz` + `SHA256SUMS` from GitHub Releases,
verify `sha256sum -c SHA256SUMS`, unpack, bootstrap, and run
`bash scripts/verify-workspace.sh --standalone-no-git`.)*

---

## Engineering Workflows & Offline Learning Pipeline

### 1. Autonomous Engineering in OpenCode V2 (Modes A & B)
Launch `opencode` from the canonical workspace root (so `.opencode/opencode.jsonc`
policies apply):
- **Mode A (`/explore <target>`):** Competing hypotheses and kill tests inside
  `lab_exec` (`bwrap:strict`, `2.5 GiB RLIMIT_AS`), reversible `ctx_lens`
  working-memory folding, sanitized `lab.py git`, and reusable instruments in
  `lab/tools/`.
- **Mode B (`/oss-start`, `/oss-review`, `/oss-status`):** Clone upstream into
  `repositories/<owner>__<repo>`, scaffold `contributions/active/` via
  `scripts/new-contribution.sh`, isolate changes in `worktrees/`, install the
  v2 `pre-push` hook (`scripts/install-worktree-guard.py`), run parallel
  `adversarial-reviewer` + `test-auditor` counterexample agents, verify live
  preflight via `scripts/check-publish-preflight.py`, and confirm (`ask`)
  draft-only PR publishing guarded fail-closed by `local-contributor.json`.

### 2. Milestones 1 & 2 Offline Experience Pipeline (Mode C — Operator CLI)
Agents never mutate `~/.local/state/meta-harness/` directly. After sessions
complete, the operator runs:
```bash
python3 -B scripts/mh_ingest.py recover        # Ingest all captured spools -> EpisodeRecords
python3 -B scripts/mh_diagnose.py all          # Offline anti-contaminated diagnosis -> KnowledgeUnits
python3 -B scripts/mh_retrieve.py --m2-safe query --repo <owner/repo> --query "<topic>"
python3 -B scripts/mh_state.py verify          # Verify SHA-256 chain, manifest & Ed25519 checkpoint
```

![Milestone 2 KnowledgeUnit Lifecycle](site/assets/diagrams/04-m2-knowledge-lifecycle.svg)

---

## Security & Honest Threat Model (`local_same_uid_ed25519`)

- **OS-enforced:** `lab_exec`, `lab.py run/exec/git`, and `sandbox-run.py` execute in Linux `bwrap:strict` (`--unshare-net`, `--clearenv`, RO `/`, empty tmpfs `/home`, `2.5 GiB RLIMIT_AS`, 0-byte B3/secret quarantine, sanitized `.git/config` overlay, `GIT_CEILING_DIRECTORIES`).
- **Policy & plugin-enforced:** `855` ordered permission rules, `175` OpenCode V2 non-interactive hard `policies`, and `.opencode/plugins/harness-kernel/index.ts` block secret reads, host-state access, root-directory `git push`, and unconfigured or self-repo publishing (`ask` default in `opencode.jsonc`, fail-closed dynamic check in `harness-kernel`).
- **Explicit non-claims:** Local Ed25519 private keys sit outside the workspace in `0700/0600` dirs but share the host Linux UID; they do **not** defend against a human-approved arbitrary host shell command outside `bwrap` or full-directory rollback without remote C2SP cosigning.
- **Vulnerability disclosure:** Report exploitable bypasses privately via GitHub Security Advisories — never public issues/PRs. See [SECURITY.md](SECURITY.md) and [M2_RELEASE_EVIDENCE.md](harness/releases/v0.8.1/M2_RELEASE_EVIDENCE.md).

---

## Research Foundations & Historical Empirical Pilot Evidence (`v0.7.x`, Membranes 1 & 2 Only)

Grounded in **21 verified research references** (29 canonical arXiv/DOI papers,
`2025–2026`, verified on [`site/research.html`](site/research.html) and in
[docs/PUBLIC_EVIDENCE_AND_CLAIM_LEDGER.md](docs/PUBLIC_EVIDENCE_AND_CLAIM_LEDGER.md),
extending frozen `HARNESS_v0.8.2` [RESEARCH_BASIS.md](RESEARCH_BASIS.md)) and
paired with the zero-Docker `two_membrane_v1` benchmark (`20` tasks, `139`
SHA-256-pinned files) and Harbor v0.28+ Docker adapter:

> **Mandatory methodological, cost & mechanism disclosures ([EVALUATION_REPORT.md](harness/releases/v0.7.0/EVALUATION_REPORT.md)):**
> - **Historical Membranes 1–2 pilot only:** All `v0.7.x` paired trials compared
>   frozen `HARNESS_v0.5.0` vs. `HARNESS_v0.6.0` (Membranes 1 & 2 engineering
>   evaluation — **not** proof of M2, `v0.8.2`, or generalizable self-improvement).
> - **Controls & limits:** `k = 1` trial per arm and `--sandbox verifier-only`
>   (hidden verifiers ran in `bwrap:strict`; outer agent used host credentials
>   with `0` provenance violations). Run 1's `+10.0 pp` pass delta has exact
>   McNemar `p = 0.5000` (95% CI `[+0.0 pp, +25.0 pp]`, 3 suite bugs fixed
>   post-Run 1).
> - **`ctx_lens` non-attribution:** `ctx_lens_calls = 0` in **both** paired
>   `two_membrane_v1` runs — zero paired cost/token reductions are attributable
>   to `ctx_lens` folding. `ctx_lens` is a unit-tested, live-demonstrated
>   non-destructive folding mechanism (`cad-model`: 5 handles folded for
>   `~122.8K` heuristic tokens freed, 1 handle `t15` restored; exact total
>   context sizes are not recorded in `EVALUATION_REPORT.md` and raw Harbor
>   traces remain archived privately).
> - **Offline vs. paid evaluation costs:** Offline M1/M2 CLI demos
>   (`reproduce-demos.sh`) and `run-benchmark.py validate-suite` cost **`$0`**.
>   Running the historical paid LLM evaluations cost **`$4.2082` (`~$4.21`)**
>   combined across `two_membrane_v1` (`$2.0926` Run 1 + `$2.1156` Run 2) and
>   **`$5.0710`** for the 5-task Terminal-Bench 3.0 Harbor pilot.
> - **No live Milestone 3+ benchmark has been run yet.**

| Historical Suite · Model & Tier | Scope, Controls & Paid API Cost | Baseline (`v0.5.0`) | Two-Membrane (`v0.6.0`) | Verified Highlights & Limitations |
|---|---|---:|---:|---|
| **`two_membrane_v1`** · `google/gemini-3.8-flash#low` (`scaffolded`) | 20 tasks (40 trials, `k = 1`, `verifier-only`) · **`$2.0926`** | `15/20 (75.0%)` · `$1.1279` · `1` timeout | **`17/20 (85.0%)`** · **`$0.9647`** · **`0` timeouts** | `+10.0 pp` (`McNemar p = 0.5000`, 95% CI `[+0.0, +25.0 pp]`); **`-14.5%` cost** (`0.855×`), `0.94×` tokens, `0.84×` wall time; `ctx_lens_calls = 0`; 3 suite bugs fixed post-Run 1 |
| **`two_membrane_v1`** · `google/gemini-4-hydrogen#high` (`frontier`) | 8 tasks (16 trials, `k = 1`, `verifier-only`) · **`$2.1156`** *(combined `$4.2082`)* | `8/8 (100%)` · `$1.1565` | **`8/8 (100%)`** · **`$0.9591`** | Pass parity (`8/8` both arms; McNemar pass/fail `p = n/a`); **`-17.1%` cost** (`0.829×`), **`-19.0%` tokens** (`0.81×`), **`8/8` paired cost & token wins** (exact two-sided sign test `p = 0.0078`); `ctx_lens_calls = 0` (`lab_exec` filtering + frontier distillation) |
| **Terminal-Bench 3.0** (`harbor` Docker) · `google/gemini-4-hydrogen#high` | 5 scheduled tasks (single-arm pilot, `n = 5`) · **`$5.0710`** | — | **`3/5 (60.0%)` scheduled** (`3/4` executed; `3/3` non-filtered; `$5.0710`) | Primary result: **`3/5`** (never advertised as 100%): `1` upstream Gemini false-positive `provider.content-filter` error (`ico-path-patch`, `$0.1080`) + `1` 2-vCPU runner infra skip (`memcached-backdoor`, `$0.00`). On `cad-model`, `ctx_lens` folded 5 handles (`~122.8K` heuristic tok freed) and restored `1` handle (`t15`). |

---

## Version-Specific Verification Ledger & Capability Distinction

| Metric | M2 / `HARNESS_v0.8.1` *(Private R&D Archive)* | Public Release / `HARNESS_v0.8.2` *(Tag `v0.8.2`)* | Current `main` *(Post-`v0.8.2` Mode B & Evidence Pass)* |
|---|---:|---:|---:|
| **Automated tests (16 modules)** | `350` *(18 in `test_meta_harness_m2_v08.py`; see M2 errata)* | `353` *(20 in `test_meta_harness_m2_v08.py`)* | `357` *(+4 Mode B live preflight, identity & spoof-resistance tests)* |
| **Permission rules (`opencode.jsonc`)** | `859` *(+ 164 V2 policies)* | `855` *(+ 175 V2 policies)* | `855` *(+ 175 V2 policies; 0 drift vs `HARNESS_v0.8.2`)* |
| **Immutable baselines** | `16` (`HARNESS_v0.1.0`–`v0.8.1`) | `17` cumulative (`1` portable `HARNESS_v0.8.2` in public repo) | `17` cumulative (`1` portable `HARNESS_v0.8.2` in public repo) |
| **Integrity-verified scripts** | `41` | `42` | `42` *(re-hashed after Mode B preflight fix)* |

### Three Shipped Membranes vs. One Open Research Frontier

| Evidentiary Tier | Shipped / Verified / Demonstrated Today (`v0.8.2` + `main`) | Proposed Future Research (Milestone 3+ — Not a Shipped Membrane, Not Claimed) |
|---|---|---|
| **Membrane 1 · Implemented & Verified** | `bwrap:strict`, sanitized `lab.py git`, Runtime B3 firewall, `855` perms / `175` V2 policies, fail-closed `local-contributor.json` & remediated Mode B preflight (`357` tests; 9 author-run adversarial review rounds) | Separate-UID signing daemon, remote C2SP cosigning, unaffiliated external security audit |
| **Membrane 2 · Implemented & Demonstrated** | `lab_exec` (exercised in historical `v0.7.x` pilot); `ctx_lens` non-destructive folding & `>24 KiB` spillover (unit-tested & live-demonstrated on `cad-model`, **not** benchmark-attributed) | Multi-trial (`k >= 3`) full-`bwrap` cross-model benchmarks isolating `ctx_lens` on long-horizon tasks |
| **Membrane 3 · Implemented & Offline-Verified (M1+M2)** | DLP capture spool, idempotent `mh_ingest.py`, offline anti-contaminated `mh_diagnose.py` (`>= 2` independent roots), Ed25519 store, read-only `mh_retrieve --m2-safe` | Policy-bounded auto-injection, counterfactual attribution, capability distillation, proven live OOD task lift |

---

## Contributing (Zero-Tracking, Fork-First)

Use the project freely without starring or forking; Star optionally on GitHub; contribute via the explicit 8-step **fork-first** workflow across four tracks (**Engineering & Security**, **Research & Milestone 3+**, **Benchmarks & Evaluations**, and **Documentation & Critique**). See [CONTRIBUTING.md](CONTRIBUTING.md) for copyable commands, surface sync rules, and recommended branch rulesets.

![Zero-Tracking User & 8-Step Fork-First Contributor Journey](site/assets/diagrams/08-contributor-journey.svg)

---

## Roadmap, Limitations & Documentation Index

- **Shipped:** Milestone 1 (`v0.8.0`), Milestone 2 (`v0.8.1`), Portable Public Release (`v0.8.2`, built atop untouched `HARNESS_v0.8.1`), plus post-`v0.8.2` Mode B live preflight remediation & public evidence alignment on `main` (`357` tests, `0` drift vs. `HARNESS_v0.8.2`).
- **Governed `HARNESS_v0.8.3` security & maintenance release candidates (require human-authorized successor snapshot):** **[P1]** strip/reject POSIX/Bash `\<LF>` line continuations and harden stdin-piped shell (`| bash`) in `.opencode/plugins/harness-kernel/index.ts` + targeted `shell:*\\\n*` / `shell:*\\\r\n*` denies in `.opencode/opencode.jsonc` V2 `policies` (do not run `opencode run --auto` against untrusted repos until fixed); **[P2]** add `loadConfiguredForkOwner` + self-repo check to `assertSafeGitPushArgs`, require `--clone=false`/`--remote=false` on `gh repo fork`, close bundled `-wF.env` / `gh alias set` / attached `git -C`/`-c` / `--draft=0` / `*$*` / `FRONTIER_DISTILLED_SYSTEM` / `python3 -m` items; sync governed `RESEARCH_BASIS.md` & `harness/README.md` errata; auto-discover `latest_snapshot` in `create-snapshot.py`; separate `--require-eval-vault` from `--strict` in `verify-workspace.sh`.
- **Open Research (Milestone 3+):** Controlled live knowledge application, counterfactual attribution, capability distillation, multi-trial cross-session benchmarks, and separate-UID / remote C2SP trust anchors.

### Core Documentation & Preserved Evidence
- [AGENTS.md](AGENTS.md) · [ARCHITECTURE.md](ARCHITECTURE.md) · [WORKFLOW.md](WORKFLOW.md) · [AGENT_ROUTING.md](AGENT_ROUTING.md) · [EVOLUTION_PROTOCOL.md](EVOLUTION_PROTOCOL.md) · [RESEARCH_BASIS.md](RESEARCH_BASIS.md)
- [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CHANGELOG.md](CHANGELOG.md) · [CITATION.cff](CITATION.cff)
- [PUBLIC_EVIDENCE_AND_CLAIM_LEDGER.md](docs/PUBLIC_EVIDENCE_AND_CLAIM_LEDGER.md) · [PUBLIC_RELEASE_EVIDENCE.md](harness/releases/v0.8.2/PUBLIC_RELEASE_EVIDENCE.md) · [M2_RELEASE_EVIDENCE.md](harness/releases/v0.8.1/M2_RELEASE_EVIDENCE.md) · [EVALUATION_REPORT.md](harness/releases/v0.7.0/EVALUATION_REPORT.md)
- [Brand Guide](docs/brand/BRAND_GUIDE.md) · [Verified Demos](docs/demos/README.md) · [Static Website Source](site/index.html)

## License & Acknowledgements

Licensed under the [Apache License, Version 2.0](LICENSE) (see [NOTICE](NOTICE)). Built on [OpenCode V2](https://opencode.ai), Linux `bubblewrap`, Python `cryptography`, and the open research literature in [RESEARCH_BASIS.md](RESEARCH_BASIS.md).
