# Contributing to `opencode-meta-harness`

Contributions — engineering fixes, security hardening, Milestone 3+ research
investigations, independent benchmark replications, documentation improvements,
and architectural critique — are welcome under the [Apache License 2.0](LICENSE)
(Section 5: Submission of Contributions).

**Zero-tracking commitment:** You never need a GitHub account, Star, or Fork to
use, test, or benchmark this project. GitHub Stars and Forks are approximate
signals of passive interest — never required gates and never telemetry.

---

## 1. Separate Journeys (Use vs. Follow vs. Contribute)

- **Use the harness:** Clone `https://github.com/HimanshuPathak2725/opencode-meta-harness.git`
  or download and verify `opencode-meta-harness-v0.8.3.tar.gz` + `SHA256SUMS`
  from Releases. No fork or login required.
- **Follow updates (optional):** Star the repository, Watch -> Releases only,
  subscribe to `releases.atom`, or cite via [CITATION.cff](CITATION.cff).
- **Contribute upstream:** Follow the 8-step **fork-first** workflow below.

---

## 2. Prerequisites (Linux / WSL2)

- **OS:** Linux or WSL2 with `bubblewrap` (`bwrap`) and unprivileged user
  namespaces (Ubuntu 24.04+: confirm `bwrap --ro-bind / / -- true` succeeds).
- **Python:** `>= 3.11` with `cryptography >= 42.0.0` (install inside an
  external virtualenv such as `~/.venvs/omh` to satisfy PEP 668 cleanly).
- **Node.js:** `>= 22.18.0` (or `24+`, for native TypeScript stripping in
  plugin tests and `node site/build.mjs --check`).
- **Git:** `>= 2.35.2`.
- **OpenCode V2 (`>= 2.4.5`):** Required only for live agent sessions and
  runtime OpenCode API verification.

---

## 3. 8-Step Fork-First Contribution Workflow

```bash
# 1. Fork HimanshuPathak2725/opencode-meta-harness on GitHub (UI or gh CLI)
gh repo fork HimanshuPathak2725/opencode-meta-harness --clone=false

# 2. Clone YOUR personal fork (replace <your-handle>)
git clone https://github.com/<your-handle>/opencode-meta-harness.git
cd opencode-meta-harness

# 3. Add upstream remote and block accidental direct pushes to upstream
git remote add upstream https://github.com/HimanshuPathak2725/opencode-meta-harness.git
git remote set-url --push upstream DISABLED

# 4. Sync upstream/main, create a feature branch, and bootstrap locally
git fetch upstream
git checkout -b <type>/<short-slug> upstream/main

python3 -m venv ~/.venvs/omh
source ~/.venvs/omh/bin/activate
export PYTHONDONTWRITEBYTECODE=1
python3 -B -m pip install --no-cache-dir "cryptography>=42.0.0" "ruff>=0.8.0"
python3 -B scripts/bootstrap-workspace.py
```

### Surface-Specific Sync Rules

| Modified Surface | Required Local Action Before Verification |
|---|---|
| `scripts/*.py` or `scripts/*.sh` | Keep entrypoints executable (`chmod +x`) and run `python3 -B scripts/update-script-integrity.py` |
| `harness/policy/policy-source.json` or `.opencode/opencode.jsonc` | Run `python3 -B scripts/sync-permissions.py --apply` then `--check` |
| `benchmarks/<suite>/` | Re-pin `SUITE.json` via `python3 -B scripts/run-benchmark.py pin-suite` and run `validate-suite --check-starter-fails` |
| `site/` | Rebuild and verify via `node site/build.mjs --check` |
| **Governed Payload** (`.opencode/**`, `AGENTS.md`, `ARCHITECTURE.md`, `WORKFLOW.md`, `AGENT_ROUTING.md`, `EVOLUTION_PROTOCOL.md`, `RESEARCH_BASIS.md`, `templates/**`, `evaluations/protocols/**`) | **Never edit `harness/baseline/HARNESS_v0.8.3/` or `HARNESS_v0.8.2/` in place.** Open a **Draft PR** with your minimal diff + tests so the maintainer coordinates the authorized successor snapshot without colliding across PRs. |
| Non-governed docs/tests (`README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `docs/**`, `tests/**`, `.github/**`) | No manifest or snapshot update needed; `check-workspace.py` verifies all relative Markdown links. |

### Step 5 — Run the Complete Verification Checklist (Mirrors `.github/workflows/ci.yml`)

```bash
export PYTHONDONTWRITEBYTECODE=1

python3 -B scripts/check-workspace.py
python3 -B scripts/sync-permissions.py --check
python3 -B scripts/check-scripts.py
python3 -B scripts/check-baseline.py --snapshot harness/baseline/HARNESS_v0.8.2
(cd harness/baseline/HARNESS_v0.8.2 && sha256sum --quiet -c SHA256SUMS)
python3 -B scripts/check-baseline.py --snapshot harness/baseline/HARNESS_v0.8.3
(cd harness/baseline/HARNESS_v0.8.3 && sha256sum --quiet -c SHA256SUMS)
python3 -B scripts/check-active-drift.py
python3 -B scripts/validate-history.py
python3 -B scripts/index-history.py --check
python3 -B scripts/run-benchmark.py validate-suite
python3 -B scripts/sandbox-run.py --self-test
python3 -B scripts/lab.py self-test
python3 -B -m unittest discover -s tests -t .
node site/build.mjs --check
HARNESS_SKIP_LIVE_OPENCODE=1 bash scripts/verify-workspace.sh

# Confirm zero local *.pub keys, local-contributor.json, __pycache__, or runtime state are tracked
git status --short
```

### Steps 6–8 — Push to Your Fork, Open a PR, Complete CI & Review

```bash
# 6. Commit & push strictly to your fork (origin)
git add <your-specific-files>
git commit -m "<type>: <concise description>"
git push -u origin <type>/<short-slug>

# 7. Open a Pull Request against upstream/main
gh pr create \
  --repo HimanshuPathak2725/opencode-meta-harness \
  --base main \
  --head "<your-handle>:<type>/<short-slug>" \
  --draft
```

Step 8 runs GitHub Actions `verify` (testing both the Git clone and a fresh
`git archive` standalone non-Git workspace export) followed by maintainer review.

---

## 4. Four Contribution Tracks

1. **Engineering & Security:** Sandbox/egress hardening (`bwrap:strict`, `lab.py git`, `safe-fetch.py`), closing documented P2 items, Linux distro / WSL2 portability, and adversarial tests. *(Exploitable security bypasses must go privately via [SECURITY.md](SECURITY.md), never public PRs.)*
2. **Research & Milestone 3+ Investigations:** Paired cross-session knowledge application experiments, counterfactual attribution ablations, anti-condition precision benchmarks, and tool distillation proposals under [EVOLUTION_PROTOCOL.md](EVOLUTION_PROTOCOL.md). Negative results and falsifications are welcome.
3. **Benchmarks & Replications:** Independent `k >= 3` `two_membrane_v1` (`--sandbox bwrap`) or Harbor Docker replications across models, or new versioned clean-room benchmark suites (never submit raw `jobs/`, third-party benchmark task dumps, canary GUIDs, or model weights).
4. **Documentation & Architectural Critique:** Threat-model reviews, onboarding clean-room bug reports, and conceptual critique via GitHub Issues.

---

## 5. Non-Negotiable Repository Invariants

- Always invoke Python with `-B` (`PYTHONDONTWRITEBYTECODE=1`).
- Never edit frozen baselines (`harness/baseline/HARNESS_v*`) or preserved release evidence (`M2_RELEASE_EVIDENCE.md`) in place.
- Never commit `harness/integrity/*.pub`, `harness/policy/local-contributor.json`, private keys, session traces, holdout vaults, or non-empty local `events.jsonl`.
- Keep all Markdown links repo-relative or full `https://` URLs (never root-relative `/...`), verified by `scripts/check-workspace.py`.
