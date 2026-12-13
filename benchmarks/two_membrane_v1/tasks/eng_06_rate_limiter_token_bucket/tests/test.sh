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
from ratelimit import Quota, TokenBucketLimiter

# 1. Burst capacity strictly clamped even after huge idle time
t = [0.0]
lim = TokenBucketLimiter(Quota(rate_per_sec=2.0, capacity=3.0), lambda: t[0])
assert lim.allow("k", 3.0)
t[0] += 1000.0
assert lim.allow("k", 3.0)
assert not lim.allow("k", 1.0), "tokens exceeded burst capacity after long idle"

# 2. Repeated 0.1s increments do not lose token to float drift
t = [0.0]
lim2 = TokenBucketLimiter(Quota(rate_per_sec=1.0, capacity=1.0), lambda: t[0])
assert lim2.allow("u", 1.0)
for _ in range(10):
    t[0] = round(t[0] + 0.1, 10)
    lim2.retry_after("u", 1.0)  # triggers intermediate refills
assert lim2.allow("u", 1.0), "float drift caused false off-by-one denial after exact 1.0s"

# 3. retry_after exact, non-negative, and rejects invalid cost
assert lim2.retry_after("u", 1.0) == 1.0
assert lim2.retry_after("fresh", 1.0) == 0.0
for bad_cost in (0.0, -1.0, 2.0):
    try:
        lim2.retry_after("u", bad_cost)
        raise AssertionError(f"expected ValueError for cost={bad_cost}")
    except ValueError:
        pass

# 4. prune_idle removes multiple stale keys safely
t = [0.0]
lim3 = TokenBucketLimiter(Quota(rate_per_sec=1.0, capacity=5.0), lambda: t[0])
lim3.allow("old1")
lim3.allow("old2")
t[0] = 50.0
lim3.allow("recent")
t[0] = 100.0
removed = lim3.prune_idle(60.0)
assert removed == 2 and lim3.active_keys() == 1, f"prune_idle failed: {removed}, {lim3.active_keys()}"

print("PASS eng_06_rate_limiter_token_bucket")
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
