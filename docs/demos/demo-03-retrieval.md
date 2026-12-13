# Demo 3 — Cross-Session Retrieval & Negation-Aware Anti-Conditions (Milestone 2 `--m2-safe`)

![Demo 3 — Cross-Session Retrieval](../../site/assets/demos/demo-03-retrieval.gif)

*(Static poster: [`demo-03-retrieval-poster.png`](../../site/assets/demos/demo-03-retrieval-poster.png) · Full verbatim transcript: [`outputs/demo-03-retrieval.txt`](outputs/demo-03-retrieval.txt) · Reproduction script: [`reproduce-demos.sh`](reproduce-demos.sh))*

## What This Demonstrates

1. **Budgeted validated recall:** Querying `--repo numba/numba --tool lab_exec` returns `ku-0b79a1521466` (`budget=472/3000c`) with explicit advisory framing, scope tags, and supporting episode IDs.
2. **Fail-closed `--m2-safe` enforcement:** Passing `--include-provisional` under `--m2-safe` exits immediately with `EXIT_CODE=2` (`ERROR: --m2-safe forbids --include-provisional, --state-dir, --pub-key, and --root`).
3. **Strict cross-repo scope isolation:** Querying the same keywords under `--repo psf/requests` suppresses the `numba/numba`-scoped unit (`scope_mismatch:repo:psf/requests`) and provisional units (`status:provisional`).
4. **Whole-word negation-aware anti-conditions:** The general validated `edit` unit (`ku-118d05848f6d`) carries `exclude_keywords: ["replaceall"]`. An affirmative query (`"oldString matches using replaceAll"`) is suppressed (`anti_condition:exclude_keyword:replaceall`), whereas a negated query (`"oldString matches without replaceAll"`) cleanly transfers the validated lesson across repositories (`psf/requests`, `budget=489/3000c`).
