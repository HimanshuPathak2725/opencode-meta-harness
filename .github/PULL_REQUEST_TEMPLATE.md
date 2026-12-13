## Summary
<!-- 1-3 concise bullets: what changed and why. Link any related Issue. -->

## Contribution Track
- [ ] Engineering & Security (sandbox, policies, plugin, portability)
- [ ] Research & Milestone 3+ Investigations (diagnosis, retrieval, attribution, distillation)
- [ ] Benchmarks & Evaluations (new versioned suite/tasks, Harbor adapter, replications)
- [ ] Documentation, Website & Critique (architecture, threat model, onboarding)

## Surface-Specific Syncs (check all that apply)
- [ ] Edited `scripts/` -> ran `python3 -B scripts/update-script-integrity.py` and verified `check-scripts.py`
- [ ] Edited `harness/policy/policy-source.json` or `.opencode/opencode.jsonc` -> ran `python3 -B scripts/sync-permissions.py --apply` and `--check`
- [ ] Edited `benchmarks/` -> re-pinned `SUITE.json` (`run-benchmark.py pin-suite`) and passed `validate-suite --check-starter-fails`
- [ ] Edited `site/` -> ran `node site/build.mjs --check`
- [ ] Edited **governed payload** (`.opencode/**`, `AGENTS.md`, `ARCHITECTURE.md`, `WORKFLOW.md`, `AGENT_ROUTING.md`, `EVOLUTION_PROTOCOL.md`, `RESEARCH_BASIS.md`, `templates/**`, `evaluations/protocols/**`) -> opened as **Draft PR** for maintainer snapshot coordination (did NOT edit `harness/baseline/HARNESS_v0.8.2/` in place)
- [ ] Non-governed docs/tests only (no manifest or snapshot update needed)

## Local Verification Evidence
- [ ] Ran with `PYTHONDONTWRITEBYTECODE=1` / `python3 -B` (no `__pycache__` under `scripts/`)
- [ ] Passed `python3 -B -m unittest discover -s tests -t .` and `HARNESS_SKIP_LIVE_OPENCODE=1 bash scripts/verify-workspace.sh`
- [ ] Checked `git status` — no local `*.pub` keys, `local-contributor.json`, secrets, `jobs/`, or runtime state committed
- [ ] Submission complies with Apache-2.0 Section 5 and contains no third-party benchmark task dumps or canary artifacts

<!-- For security vulnerabilities, close this PR and report privately via https://github.com/HimanshuPathak2725/opencode-meta-harness/security/advisories/new -->
