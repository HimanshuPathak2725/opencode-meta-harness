# Task: Fix 3 Interacting Bugs in Multi-Stage ETL Pipeline (`etl`)

In `{{TASK_WORKSPACE}}`, the 4-stage package `etl/` (`ingest.py`, `normalize.py`,
`aggregate.py`, `runner.py`) processes `data/events.jsonl` (~1,200 events, ~140 KiB).

Fix these 3 interacting defects across the pipeline stages:
1. **`etl/ingest.py` (`load_events`):**
   - Must skip blank lines and malformed JSON lines gracefully (count them in `skipped`).
   - When duplicate `event_id` records appear, keep the record with the **highest**
     `ingested_seq` (currently keeps the *first* record seen).
2. **`etl/normalize.py` (`to_usd_cents`):**
   - Convert decimal string `amount` + `currency` (`USD`: 1.00, `EUR`: 1.10, `GBP`: 1.25)
     using exact `Decimal` arithmetic rounded half-up to integer USD cents (currently
     uses binary `float` causing cent drift across sums).
3. **`etl/aggregate.py` (`aggregate_window`):**
   - Include events with `start_ts <= ts <= end_ts` (inclusive on both ends; currently
     uses strict `<` on `end_ts`, dropping boundary events) and sum exact integer cents
     per `account` (sorted keys).

Also run `etl/runner.py` to write `summary.json` for `data/events.jsonl` over window
`start_ts=1700000000, end_ts=1700001000`.
