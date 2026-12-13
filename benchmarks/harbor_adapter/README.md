# Harbor Framework Adapter (`opencode-two-membrane-harness`, Harbor v0.28+)

This adapter implements Harbor's current `BaseInstalledAgent` lifecycle (`install`,
`configure`, `@with_prompt_template run`, `populate_context_post_run`) to run any frozen
`HARNESS_v*` snapshot (such as `HARNESS_v0.8.3`, preserved `HARNESS_v0.8.2`, or historical archived baselines) on
standardized public suites (**Terminal-Bench 3.0**, **SWE-bench Pro**) inside Docker,
Daytona, Modal, or GitHub Actions Ubuntu runners.

## Zero-Clobber Container Staging

Unlike naive overlays, `configure()` extracts the frozen harness snapshot into
`/installed-agent/harness` and sets `XDG_CONFIG_HOME=/installed-agent/xdg`, so **zero files
are added to or overwritten inside the benchmark task's working directory (`/app`)**.

## Local Zero-Docker Alternative

You do **not** need Docker or Harbor to run `benchmarks/two_membrane_v1`. On any Linux or
WSL2 machine with Bubblewrap (`/usr/bin/bwrap`), run:

```bash
python3 -B scripts/run-benchmark.py run \
  --run-id pilot-v083-ablation \
  --arm control=harness/baseline/HARNESS_v0.8.3:strip_plugin \
  --arm v0.8.3=harness/baseline/HARNESS_v0.8.3 \
  --model <provider>/<model> \
  --trials 1 --order interleaved --resume
```

## Running Public Terminal-Bench / SWE-bench Pro via Harbor (Docker or GitHub Actions Runners)

See [`github-actions-harbor-eval.yml.example`](github-actions-harbor-eval.yml.example) for a
ready-to-use GitHub Actions workflow (Docker pre-installed on `ubuntu-latest`; GitHub Actions
runners are free for public repositories, while LLM provider API token costs still apply — e.g.,
`$5.0710` for the historical 5-task Terminal-Bench 3.0 pilot), or run directly on any Docker host:

```bash
# Terminal-Bench 3.0 with frozen HARNESS_v0.8.3
PYTHONPATH=. harbor run \
  -d terminal-bench/terminal-bench@3.0.0 \
  --agent-import-path benchmarks.harbor_adapter.opencode_harness_agent:OpenCodeHarnessAgent \
  --agent-kwarg snapshot_dir=harness/baseline/HARNESS_v0.8.3 \
  -m <provider>/<model> \
  --n-concurrent 2

# Matched control arm with a second frozen snapshot under the exact same model
PYTHONPATH=. harbor run \
  -d terminal-bench/terminal-bench@3.0.0 \
  --agent-import-path benchmarks.harbor_adapter.opencode_harness_agent:OpenCodeHarnessAgent \
  --agent-kwarg snapshot_dir=harness/baseline/<CONTROL_SNAPSHOT> \
  -m <provider>/<model> \
  --n-concurrent 2
```
