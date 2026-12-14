# Demo 1 — Experience Capture -> Immutable `EpisodeRecord` (Milestone 1)

![Demo 1 — Experience Capture](../../site/assets/demos/demo-01-capture.gif)

*(Static poster: [`demo-01-capture-poster.png`](../../site/assets/demos/demo-01-capture-poster.png) · Full verbatim transcript: [`outputs/demo-01-capture.txt`](outputs/demo-01-capture.txt) · Reproduction script: [`reproduce-demos.sh`](reproduce-demos.sh))*

## What This Demonstrates

1. **Anti-TOFU local bootstrap:** `python3 -B scripts/bootstrap-workspace.py` generates local Ed25519 keys outside the workspace (`0700`/`0600`) and pins their `.pub` verifier keys inside `harness/integrity/`.
2. **Idempotent parent + child ingestion:** `scripts/mh_ingest.py` ingests root session `ses_demo_shadow_01` and its child subagent `ses_demo_shadow_01_sub`, writes bidirectional `child_episode_ids` linkage, and returns `OK: unchanged` on duplicate ingestion.
3. **Live DLP redaction:** A mock `API_KEY=...` assignment in tool stdout is redacted before storage (`API_KEY=[REDACTED:secret_env_assignment]`, `redactions_total: 1`).
4. **Environmental vs. agent failure separation:** An `exit=124` test timeout is classified as `category: "environmental_failure"`, `origin: "environment"`, `eligible_for_agent_mistake_learning: false` — preventing transient infrastructure faults from polluting agent lessons.
5. **Cryptographic verification:** `scripts/mh_state.py verify` confirms `integrity=VERIFIED` (`assurance=local_same_uid_ed25519`, `episodes=2`, `diagnoses=0`, `knowledge=0`, `chain=4`, `checkpoints=4`).
