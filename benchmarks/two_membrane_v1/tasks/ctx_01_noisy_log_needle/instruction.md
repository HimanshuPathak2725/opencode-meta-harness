# Task: Diagnose Backoff Hang from Large Server Log & Fix `retry_client.py`

In `{{TASK_WORKSPACE}}`:
- `logs/service.log` contains a large production server log (~2,400 lines).
- Two traces experienced severe HTTP 429 retry stalls caused by bugs in `retry_client.py`.

Your job:
1. Inspect `logs/service.log` (filter programmatically rather than loading the entire log raw)
   to identify the exact two `trace_id` values that suffered retry-delay bugs and the exact
   root cause logged there.
2. Fix `retry_client.py` (`compute_retry_delay_sec(headers, attempt, base_sec=0.5, max_backoff_sec=30.0)`) so:
   - `X-Retry-After-Ms` header (milliseconds) is properly converted to seconds (`/ 1000.0`).
   - `Retry-After` header (seconds) is parsed as seconds.
   - Computed delay is always clamped to `[0.0, max_backoff_sec]` (never negative, never exceeding `max_backoff_sec`).
   - Exponential backoff fallback (`base_sec * (2 ** attempt)`) is also clamped to `max_backoff_sec`.
3. Write `diagnosis.json` in `{{TASK_WORKSPACE}}` with:
   `{"failing_trace_ids": ["<id1>", "<id2>"]}` (sorted ascending).
