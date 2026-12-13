# Task: Fix `TTLCache` Eviction & Expiry Bugs

The mini-package in `{{TASK_WORKSPACE}}` implements an in-memory LRU cache with
per-entry TTL (`ttlcache/cache.py` and `ttlcache/clock.py`).

Users reported several bugs in production:
1. Updating an existing key via `set(key, value, ttl=...)` fails to refresh its recency
   position, causing actively updated keys to be evicted prematurely.
2. Expired entries continue occupying capacity slots so inserting a new key evicts a live
   entry instead of purging expired ones first, and `len(cache)` counts expired entries.
3. `get(key)` returns expired values when `now == expires_at` (expiry must be `now >= expires_at`),
   and fails to remove expired entries from internal storage.
4. `maxsize=0` raises an error or retains entries instead of acting as a valid no-op cache
   (stores nothing, `len(cache) == 0`, `get()` returns default).
5. Negative or zero `ttl` should immediately expire (not be stored).

Fix the implementation in `ttlcache/cache.py` so existing and edge-case behaviors are
completely correct without breaking the public API. Run `python3 -B -m unittest` to verify.
