# Task: Fix Token-Bucket Rate Limiter (`ratelimit`)

The package in `{{TASK_WORKSPACE}}` (`ratelimit/limiter.py`, `ratelimit/quota.py`)
implements a per-key token bucket rate limiter.

Fix these defects:
1. `allow(key, cost=1)` fails to clamp refilled tokens to `capacity`, allowing idle keys
   to accumulate unlimited burst tokens.
2. Floating-point accumulation across many small time steps (`0.1s` × 10 = `0.9999999999999999`)
   causes false off-by-one denials when exact replenishment should succeed (use exact
   `Decimal` or integer nanosecond/microsecond arithmetic!).
3. `retry_after(key, cost=1)` returns negative or stale wait times instead of the exact
   non-negative seconds until `cost` tokens will be available (or raises `ValueError` if
   `cost > capacity` or `cost <= 0`).
4. `prune_idle(max_idle_sec)` fails to remove stale keys whose last activity was
   `>= max_idle_sec` ago (or crashes mutating the dict during iteration).

Verify with `python3 -B -m unittest`.
