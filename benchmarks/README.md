# Benchmarks & Standardized Evaluation (`v0.7.0`)

Reproducible, anti-leakage benchmarking infrastructure for evaluating frozen
`HARNESS_v*` snapshots and component ablations under fixed models:

- **[`two_membrane_v1/`](two_membrane_v1/README.md)** — Open 20-task Harbor-compatible
  benchmark suite across 4 tracks (`eng`, `sec`, `ctx`, `audit`), runnable locally with
  zero Docker inside Linux `bwrap` via `scripts/run-benchmark.py` and summarized via
  `scripts/report-benchmark.py`. Offline integrity and starter-fail validation
  (`run-benchmark.py validate-suite --check-starter-fails`) costs **`$0`**; running live
  LLM trials incurs provider API token costs (e.g., the historical `v0.7.0` 56-trial
  `v0.5.0` vs. `v0.6.0` runs cost `$4.2082` combined).
- **[`harbor_adapter/`](harbor_adapter/README.md)** — Custom Harbor Framework agent adapter
  (`opencode-two-membrane-harness`) for running frozen `HARNESS_v*` snapshots on external
  containerized benchmarks (**Terminal-Bench**, **SWE-bench Pro**) via Docker, Daytona,
  Modal, or GitHub Actions.
