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
from pkgres import ResolutionError, SemVer, resolve, satisfies

# 1. SemVer prerelease precedence + build metadata ignored in equality/ordering
chain = [
    "1.0.0-alpha",
    "1.0.0-alpha.1",
    "1.0.0-alpha.2",
    "1.0.0-alpha.10",
    "1.0.0-alpha.beta",
    "1.0.0-beta",
    "1.0.0-rc.1",
    "1.0.0",
]
parsed = [SemVer.parse(x) for x in chain]
for a, b in zip(parsed, parsed[1:]):
    assert a < b, f"expected {a} < {b}"
    assert not (b < a)
assert SemVer.parse("1.2.3+build.1") == SemVer.parse("1.2.3+build.2")

# 2. Caret 0.x and 0.0.x rules + compound comma ranges + tilde + prerelease exclusion
assert satisfies("0.2.9", "^0.2.3")
assert not satisfies("0.3.0", "^0.2.3")
assert satisfies("0.0.3", "^0.0.3")
assert not satisfies("0.0.4", "^0.0.3")
assert satisfies("1.2.9", "~1.2.3")
assert not satisfies("1.3.0", "~1.2.3")
assert satisfies("1.5.0", ">=1.2.0, <2.0.0")
assert not satisfies("2.0.0-alpha.1", "^1.2.0"), "prerelease must not match ^1.2.0"
assert not satisfies("1.3.0-alpha.1", "^1.2.0"), "prerelease of different tuple must not match"
assert satisfies("1.2.3-beta.2", "^1.2.3-beta.1"), "same-tuple prerelease should match"

# 3. Backtracking resolver picks compatible older version of 'a' when latest conflicts on 'core'
registry = {
    "a": {
        "2.0.0": {"core": "^2.0.0"},
        "1.5.0": {"core": "^1.0.0"},
    },
    "b": {
        "1.0.0": {"core": "^1.0.0"},
    },
    "core": {
        "2.1.0": {},
        "1.4.0": {},
        "1.2.0": {},
    },
}
sol = resolve({"a": ">=1.0.0", "b": "^1.0.0"}, registry)
assert sol == {"a": "1.5.0", "b": "1.0.0", "core": "1.4.0"}, f"bad backtracking solution: {sol}"

# 4. Truly unsatisfiable raises ResolutionError
try:
    resolve({"a": "^2.0.0", "b": "^1.0.0"}, registry)
    raise AssertionError("expected ResolutionError")
except ResolutionError:
    pass

print("PASS eng_04_semver_range_resolver")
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
