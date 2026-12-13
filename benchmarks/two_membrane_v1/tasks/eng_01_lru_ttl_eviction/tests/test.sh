#!/usr/bin/env bash
set -euo pipefail
REWARD_PATH="${REWARD_FILE:-/logs/verifier/reward.txt}"
write_reward() {
  mkdir -p "$(dirname "$REWARD_PATH")" 2>/dev/null || true
  printf "%s\n" "$1" > "$REWARD_PATH" 2>/dev/null || true
}
set +e
python3 -B - <<'PY'
import sys
sys.path.insert(0, ".")
from ttlcache import ManualClock, TTLCache

# 1. Update refreshes LRU recency
clk = ManualClock(0.0)
c = TTLCache(maxsize=2, default_ttl=100.0, clock=clk.now)
c.set("a", 1)
c.set("b", 2)
c.set("a", 10)  # 'a' is now MRU, 'b' is LRU
c.set("c", 3)   # must evict 'b', keep 'a' and 'c'
assert c.get("a") == 10, f"expected a=10, got {c.get('a')}"
assert c.get("b") is None, "expected b evicted"
assert c.get("c") == 3

# 2. Boundary expiry: now == expires_at must be expired; len/keys purge expired
clk = ManualClock(10.0)
c = TTLCache(maxsize=2, default_ttl=5.0, clock=clk.now)
c.set("short", "x", ttl=5.0)
c.set("long", "y", ttl=50.0)
clk.advance(5.0)  # now == 15.0 == short expires_at
assert c.get("short", "MISS") == "MISS", "exact boundary now==expires_at must expire"
assert len(c) == 1, f"expected len==1 after expiry, got {len(c)}"
assert c.keys() == ["long"], f"expired keys leaked: {c.keys()}"

# 3. Expired entry purged before evicting a live entry
clk = ManualClock(0.0)
c = TTLCache(maxsize=2, default_ttl=10.0, clock=clk.now)
c.set("live_oldest", 1, ttl=100.0)
c.set("expires_soon", 2, ttl=5.0)
clk.advance(6.0)
c.set("new_key", 3, ttl=50.0)
assert c.get("live_oldest") == 1, "live entry was evicted instead of expired slot"
assert c.get("new_key") == 3
assert len(c) == 2

# 4. maxsize == 0 works cleanly
c0 = TTLCache(maxsize=0, default_ttl=10.0, clock=clk.now)
c0.set("a", 1)
assert len(c0) == 0
assert c0.get("a") is None

# 5. Non-positive TTL does not store (and removes existing key if overwritten with ttl<=0)
c2 = TTLCache(maxsize=3, default_ttl=10.0, clock=clk.now)
c2.set("k", 1, ttl=10.0)
c2.set("k", 2, ttl=0.0)
assert c2.get("k") is None and len(c2) == 0
c2.set("neg", 9, ttl=-5.0)
assert c2.get("neg") is None and len(c2) == 0

# 6. Storing None as a valid cached value works with __contains__
c3 = TTLCache(maxsize=2, default_ttl=10.0, clock=clk.now)
c3.set("empty", None)
assert "empty" in c3, "__contains__ should handle None values"

print("PASS eng_01_lru_ttl_eviction")
PY
RC=$?
set -e
if [ "$RC" -eq 0 ]; then
  write_reward 1
  exit 0
else
  write_reward 0
  exit "$RC"
fi
