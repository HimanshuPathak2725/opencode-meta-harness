# Demo 2 — Offline Diagnosis & Validated `KnowledgeUnit` Lifecycle (Milestone 2)

![Demo 2 — Diagnosis and Validated Knowledge](../../site/assets/demos/demo-02-diagnosis.gif)

*(Static poster: [`demo-02-diagnosis-poster.png`](../../site/assets/demos/demo-02-diagnosis-poster.png) · Full verbatim transcript: [`outputs/demo-02-diagnosis.txt`](outputs/demo-02-diagnosis.txt) · Reproduction script: [`reproduce-demos.sh`](reproduce-demos.sh))*

## What This Demonstrates

1. **Anti-contamination on a single root session tree:** Even though `ep-ses_demo_shadow_01` and its child subagent `ep-ses_demo_shadow_01_sub` both hit `site-packages` import shadowing, `scripts/mh_diagnose.py` collapses parent + child episodes to **`1` authoritative root session** — keeping all three extracted `KnowledgeUnit`s in **`provisional`** status (suppressed from `--m2-safe` retrieval).
2. **Cross-session corroboration (`>= 2` independent root sessions):** After ingesting a second independent root session (`ses_demo_shadow_02`) on a separate `numba/numba` worktree, re-running `mh_diagnose.py all` promotes the two recurring lessons to **`validated`** (`ku-0b79a1521466` scoped to `numba/numba`, and `ku-118d05848f6d` general `edit` pattern with `exclude_keywords: ["replaceall"]`), while the single-session lesson (`ku-0062de25ed6b`) stays **`provisional`**.
3. **Environmental exclusion & Ed25519 pin:** The `exit=124` timeout produces zero bogus lessons, and `scripts/mh_state.py verify` confirms `integrity=VERIFIED` (`episodes=3`, `diagnoses=3`, `knowledge=3`, `chain=14`, `checkpoints=14`).
