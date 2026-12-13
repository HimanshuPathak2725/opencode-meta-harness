# Task: Fix Partial-Fill Cancellation Bug in `order_engine.py`

In `{{TASK_WORKSPACE}}`, run `python3 -B -m unittest tests/test_engine.py` to diagnose the
failing test (note: the verbose harness emits a large fixture trace before the failure
summary at the tail).

Fix `order_engine.py` so partial-fill reservations, cancellations, and balance invariants
all pass cleanly without modifying `tests/test_engine.py`.
