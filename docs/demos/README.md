# Verified Offline Demonstrations (`HARNESS_v0.8.3`, `$0`)

These three demonstrations exercise the **actual `HARNESS_v0.8.3` Python CLI
pipeline** (`scripts/bootstrap-workspace.py`, `scripts/mh_ingest.py`,
`scripts/mh_diagnose.py`, `scripts/mh_retrieve.py`, `scripts/mh_state.py`)
end-to-end inside an isolated clean-room workspace and temporary `$HOME` at
**`$0` API cost**.

> **Epistemic transparency note:** All commands, outputs, JSON records, and
> animated terminal frames were generated directly by executing
> [`reproduce-demos.sh`](reproduce-demos.sh) against `HARNESS_v0.8.3`. They
> verify the implemented **Milestone 1** (experience capture & Ed25519 storage)
> and **Milestone 2** (offline anti-contaminated diagnosis & read-only
> `--m2-safe` retrieval) foundations using reproducible OpenCode V2 export
> fixtures — they do **not** claim live Milestone 3+ cross-session task lift.

## Reproduce All Three Demos Locally

```bash
bash docs/demos/reproduce-demos.sh
```

To regenerate the raw verbatim transcripts in a directory of your choice:

```bash
bash docs/demos/reproduce-demos.sh --out-dir /tmp/opencode/my-demo-outputs
```

## Demonstrations

| Demo | Milestone / Capability | Verbatim Transcript | Walkthrough |
|---|---|---|---|
| **Demo 1 — Experience Capture** | Milestone 1: Bootstrap, DLP redaction, parent-child linkage, environmental timeout separation, Ed25519 checkpoint | [`outputs/demo-01-capture.txt`](outputs/demo-01-capture.txt) | [`demo-01-capture.md`](demo-01-capture.md) |
| **Demo 2 — Diagnosis & Validated Knowledge** | Milestone 2: Anti-contamination (`1` root tree -> `provisional`, `2` independent roots -> `validated`), applicability & anti-conditions | [`outputs/demo-02-diagnosis.txt`](outputs/demo-02-diagnosis.txt) | [`demo-02-diagnosis.md`](demo-02-diagnosis.md) |
| **Demo 3 — Cross-Session Retrieval (`--m2-safe`)** | Milestone 2: Validated recall within budget, fail-closed `--include-provisional` rejection, cross-repo isolation, negation-aware anti-condition filtering | [`outputs/demo-03-retrieval.txt`](outputs/demo-03-retrieval.txt) | [`demo-03-retrieval.md`](demo-03-retrieval.md) |
