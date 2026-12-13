#!/usr/bin/env bash
# Verify the static workspace, OpenCode registration, history, and baseline.
#
# Supports both standalone non-Git workspace deployments and isolated Git source
# clones. Reports honest skips for optional/uninitialized host state unless
# --strict is passed.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PYTHONDONTWRITEBYTECODE=1
cd "$ROOT" || exit 1

STRICT_MODE=0
REQUIRE_EVAL_VAULT=0
STANDALONE_NO_GIT=0
for arg in "$@"; do
  case "$arg" in
    --strict) STRICT_MODE=1 ;;
    --require-eval-vault) REQUIRE_EVAL_VAULT=1 ;;
    --standalone-no-git) STANDALONE_NO_GIT=1 ;;
    -h|--help)
      printf 'Usage: %s [--strict] [--require-eval-vault] [--standalone-no-git]\n' "$0"
      printf '  --strict              Require initialized local Ed25519 keys, M3 store, and witness.\n'
      printf '  --require-eval-vault  Also require the optional external B4 holdout eval vault.\n'
      printf '  --standalone-no-git   Fail if .git exists at workspace root.\n'
      printf '  HARNESS_SKIP_LIVE_OPENCODE=1 skips live OpenCode daemon checks.\n'
      exit 0
      ;;
    *)
      printf 'Unknown argument: %s\n' "$arg" >&2
      exit 2
      ;;
  esac
done

PASS=0
FAIL=0
SKIP=0

pass() { printf 'PASS  %s\n' "$*"; PASS=$((PASS + 1)); }
fail() { printf 'FAIL  %s\n' "$*" >&2; FAIL=$((FAIL + 1)); }
skip() { printf 'SKIP  %s\n' "$*"; SKIP=$((SKIP + 1)); }
section() { printf '\n== %s ==\n' "$*"; }

run_check() {
  local label="$1"
  shift
  local output
  if output="$("$@" 2>&1)"; then
    pass "$label"
    printf '%s\n' "$output" | sed 's/^/      /'
  else
    fail "$label"
    printf '%s\n' "$output" | sed 's/^/      /' >&2
  fi
}

check_git_root() {
  if [[ -e "$ROOT/.git" ]]; then
    if (( STANDALONE_NO_GIT == 1 )); then
      fail "workspace root contains .git (--standalone-no-git)"
      return
    fi
    if ! command -v git >/dev/null 2>&1; then
      fail "workspace root contains .git but git CLI is unavailable"
      return
    fi
    local leaked
    leaked="$(git -C "$ROOT" ls-files repositories worktrees 2>/dev/null | grep -vE '^(repositories|worktrees)/README\.md$' || true)"
    if [[ -n "$leaked" ]]; then
      fail "root .git tracks upstream clones or worktrees"
      printf '%s\n' "$leaked" | sed 's/^/      /' >&2
    else
      pass "workspace root is an isolated Git source clone (repositories/ and worktrees/ untracked)"
    fi
    return
  fi
  if ! command -v git >/dev/null 2>&1; then
    skip "git is not installed; workspace-root check unavailable"
    return
  fi
  local output
  if output="$(git -C "$ROOT" rev-parse --is-inside-work-tree 2>&1)"; then
    if [[ "$output" == "true" ]]; then
      if (( STANDALONE_NO_GIT == 1 )); then
        fail "workspace root is inside a Git work tree (--standalone-no-git)"
      else
        pass "workspace root is inside a parent Git work tree"
      fi
    else
      fail "unexpected git output: $output"
    fi
  elif [[ "$output" == *"not a git repository"* ]]; then
    pass "workspace root is not a Git repository (standalone mode)"
  else
    fail "git check failed: $output"
  fi
}

check_opencode_version() {
  if [[ "${HARNESS_SKIP_LIVE_OPENCODE:-0}" == "1" ]]; then
    skip "OpenCode version check skipped (HARNESS_SKIP_LIVE_OPENCODE=1)"
    return 1
  fi
  if ! command -v opencode >/dev/null 2>&1; then
    skip "opencode is not installed (skipping live OpenCode V2 checks)"
    return 1
  fi
  local version
  version="$(opencode --version 2>&1)"
  if [[ "$version" == *"v2."* ]]; then
    pass "OpenCode V2 is installed ($version)"
  else
    fail "OpenCode V2 is required; got '$version'"
  fi
}

check_runtime_config() {
  local tmp
  local tmp_agents
  tmp="$(mktemp)"
  tmp_agents="$(mktemp)"
  if ! (cd "$ROOT" && timeout 20 opencode debug config >"$tmp" 2>&1); then
    fail "opencode debug config"
    sed 's/^/      /' "$tmp" >&2
    rm -f "$tmp" "$tmp_agents"
    return
  fi
  if ! (cd "$ROOT" && timeout 20 opencode debug agents >"$tmp_agents" 2>&1); then
    fail "opencode debug agents"
    sed 's/^/      /' "$tmp_agents" >&2
    rm -f "$tmp" "$tmp_agents"
    return
  fi
  if python3 -B "$ROOT/scripts/check-permissions.py" --root "$ROOT" --runtime "$tmp" --agents "$tmp_agents"; then
    pass "active project configuration and effective permission ordering"
  else
    fail "active project configuration and effective permission ordering"
  fi
  rm -f "$tmp" "$tmp_agents"
}

check_runtime_agents() {
  local tmp
  tmp="$(mktemp)"
  if ! (cd "$ROOT" && timeout 20 opencode debug agents >"$tmp" 2>&1); then
    fail "opencode debug agents"
    sed 's/^/      /' "$tmp" >&2
    rm -f "$tmp"
    return
  fi
  if python3 -B - "$ROOT" "$tmp" <<'PY'
import json
import sys
from pathlib import Path

root, path = sys.argv[1], sys.argv[2]
sys.path.insert(0, str(Path(root) / "scripts"))
from permission_policy import check_runtime_agents, check_secret_effective

try:
    agents = json.load(open(path, encoding="utf-8"))
except Exception as exc:
    print(f"invalid JSON from opencode debug agents: {exc}")
    raise SystemExit(1)
if not isinstance(agents, list):
    print("opencode debug agents did not return a list")
    raise SystemExit(1)

by_id = {agent.get("id"): agent for agent in agents if isinstance(agent, dict)}
required = [
    "investigator",
    "repo-analyst",
    "adversarial-reviewer",
    "test-auditor",
    "harness-evolver",
]
errors = check_runtime_agents(agents)
for name in required:
    agent = by_id.get(name)
    if agent is None:
        errors.append(f"{name}: not registered")
        continue
    if agent.get("mode") != "subagent":
        errors.append(f"{name}: mode is {agent.get('mode')!r}, expected 'subagent'")
    if agent.get("model"):
        errors.append(f"{name}: model must not be pinned")
    permissions = [
        rule for rule in agent.get("permissions", []) if isinstance(rule, dict)
    ]
    boundaries = [
        index
        for index, rule in enumerate(permissions)
        if rule.get("action") == "*"
        and rule.get("resource") == "*"
        and rule.get("effect") == "deny"
    ]
    if not boundaries:
        errors.append(f"{name}: missing deny-all baseline")
        continue
    boundary = boundaries[-1]
    tail = permissions[boundary:]
    for rule in tail:
        if rule.get("action") == "*" and rule.get("effect") == "allow":
            errors.append(f"{name}: wildcard allow defeats least-authority policy")
    for action in ("read", "glob", "grep"):
        if not any(
            rule.get("action") == action
            and rule.get("resource") == "*"
            and rule.get("effect") == "allow"
            for rule in tail
        ):
            errors.append(f"{name}: missing {action} allow in read-only block")
    for error in check_secret_effective(permissions):
        errors.append(f"{name}: {error}")

if errors:
    for error in errors:
        print(f"ERROR: {error}")
    raise SystemExit(1)
print(f"OK: {len(required)} custom subagents (scoped lab execution) and Plan/Explore/General boundaries verified; secret paths denied; no model pins")
PY
  then
    pass "custom read-only subagents"
  else
    fail "custom read-only subagents"
  fi
  rm -f "$tmp"
}

check_api() {
  local endpoint="$1"
  local field="$2"
  local label="$3"
  shift 3
  local tmp
  tmp="$(mktemp)"
  if ! timeout 20 opencode api get "/api/${endpoint}?location%5Bdirectory%5D=${LOCATION}" >"$tmp" 2>&1; then
    fail "$label"
    sed 's/^/      /' "$tmp" >&2
    rm -f "$tmp"
    return
  fi
  if python3 -B - "$endpoint" "$field" "$ROOT" "$tmp" "$@" <<'PY'
import json
import sys

endpoint, field, root, path = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
required = sys.argv[5:]
try:
    payload = json.load(open(path, encoding="utf-8"))
except Exception as exc:
    print(f"invalid JSON from /api/{endpoint}: {exc}")
    raise SystemExit(1)

location = payload.get("location", {}).get("directory")
if location != root:
    print(f"/api/{endpoint} resolved to {location!r}, expected {root!r}")
    raise SystemExit(1)
data = payload.get("data")
if not isinstance(data, list):
    print(f"/api/{endpoint} did not return a data array")
    raise SystemExit(1)
ids = {
    item.get(field)
    for item in data
    if isinstance(item, dict) and item.get(field)
}
missing = [name for name in required if name not in ids]
if missing:
    print(f"/api/{endpoint} is missing: " + ", ".join(missing))
    raise SystemExit(1)
print(f"OK: /api/{endpoint} at {root} ({len(ids)} registered)")
PY
  then
    pass "$label"
  else
    fail "$label"
  fi
  rm -f "$tmp"
}

check_baseline() {
  local snapshots=()
  local snap
  while IFS= read -r snap; do
    [[ -n "$snap" ]] && snapshots+=("$snap")
  done < <(python3 -B - "$ROOT" <<'PY'
import sys
from pathlib import Path
root = Path(sys.argv[1])
sys.path.insert(0, str(root / "scripts"))
import baseline_common
base = root / "harness" / "baseline"
if base.is_dir():
    snaps = sorted(
        (p for p in base.iterdir() if p.is_dir() and baseline_common.VERSION_DIR_RE.match(p.name)),
        key=lambda p: baseline_common.version_tuple(p.name[len("HARNESS_v"):]),
    )
    for p in snaps:
        print(p)
PY
  )
  if (( ${#snapshots[@]} == 0 )); then
    fail "no HARNESS_v* baseline snapshots found under harness/baseline/"
    return
  fi
  local snapshot
  local label
  for snapshot in "${snapshots[@]}"; do
    label="$(basename "$snapshot")"
    run_check "$label manifest and file hashes" \
      python3 -B "$ROOT/scripts/check-baseline.py" --snapshot "$snapshot"

    local output
    if output="$(cd "$snapshot" && sha256sum --quiet -c SHA256SUMS 2>&1)"; then
      pass "$label sha256sum -c SHA256SUMS"
    else
      fail "$label sha256sum -c SHA256SUMS"
      printf '%s\n' "$output" | sed 's/^/      /' >&2
    fi
  done
}

check_active_drift() {
  run_check "active payload matches the current approved baseline" \
    python3 -B "$ROOT/scripts/check-active-drift.py"
}

check_script_integrity() {
  run_check "workspace script manifest and executable bits" \
    python3 -B "$ROOT/scripts/check-scripts.py"
}

check_regression_tests() {
  run_check "workspace regression test suite" \
    python3 -B -m unittest discover -s "$ROOT/tests" -t "$ROOT"
}

check_scripts_executable() {
  local missing=()
  local path
  for path in \
    scripts/analyze-experiment.py \
    scripts/append-event.py \
    scripts/bootstrap-workspace.py \
    scripts/check-active-drift.py \
    scripts/check-baseline.py \
    scripts/check-contribution-gate.py \
    scripts/check-permissions.py \
    scripts/check-publish-preflight.py \
    scripts/check-scripts.py \
    scripts/check-session-preflight.py \
    scripts/check-untrusted-instructions.py \
    scripts/check-workspace.py \
    scripts/create-snapshot.py \
    scripts/eval-harness.py \
    scripts/export-trace.py \
    scripts/index-history.py \
    scripts/install-worktree-guard.py \
    scripts/lab.py \
    scripts/mh_diagnose.py \
    scripts/mh_ingest.py \
    scripts/mh_retrieve.py \
    scripts/mh_state.py \
    scripts/new-contribution.sh \
    scripts/oss-status.py \
    scripts/query-experience.py \
    scripts/report-benchmark.py \
    scripts/restore-snapshot.py \
    scripts/run-benchmark.py \
    scripts/safe-fetch.py \
    scripts/sandbox-run.py \
    scripts/screen-proposal.py \
    scripts/sign-approval.py \
    scripts/sync-permissions.py \
    scripts/update-script-integrity.py \
    scripts/validate-history.py \
    scripts/verify-workspace.sh \
    scripts/witness-history.py
  do
    [[ -x "$ROOT/$path" ]] || missing+=("$path")
  done
  if (( ${#missing[@]} == 0 )); then
    pass "workspace scripts are executable"
  else
    fail "not executable: ${missing[*]}"
  fi
}

printf 'Workspace verification\n'
printf 'Root: %s\n' "$ROOT"
printf 'Time: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"

section "Environment"
check_opencode_version || true
check_git_root
check_scripts_executable

section "Static workspace"
CHECK_WS_ARGS=()
(( STANDALONE_NO_GIT == 1 )) && CHECK_WS_ARGS+=(--standalone-no-git)
(( STRICT_MODE == 1 )) && CHECK_WS_ARGS+=(--require-keys)
run_check "layout, agent permissions, and links" \
  python3 -B "$ROOT/scripts/check-workspace.py" "${CHECK_WS_ARGS[@]}"
run_check "single-source policy parity across all 6 surfaces" \
  python3 -B "$ROOT/scripts/sync-permissions.py" --check
run_check "untrusted nested instruction and config scan (B3)" \
  python3 -B "$ROOT/scripts/check-untrusted-instructions.py" --fail-on-alerts

if (( STRICT_MODE == 0 )) && [[ ! -f "$ROOT/harness/integrity/witness.pub" && ! -f "$ROOT/harness/integrity/human-approval.pub" && ! -f "$ROOT/harness/integrity/m3-witness.pub" ]]; then
  skip "session preflight skipped before bootstrap (run python3 -B scripts/bootstrap-workspace.py)"
else
  run_check "session preflight middleware and failure memory" \
    python3 -B "$ROOT/scripts/check-session-preflight.py" --cwd "$ROOT"
fi

section "Kernel sandbox, autonomous lab, and egress"
run_check "Linux bwrap kernel namespace isolation and B3 quarantine self-test (B2/B3/B4)" \
  python3 -B "$ROOT/scripts/sandbox-run.py" --self-test
run_check "Autonomous lab kernel-sandboxed execution, env-isolation, and DLP self-test (v0.5.0)" \
  python3 -B "$ROOT/scripts/lab.py" self-test
run_check "safe-fetch allowlist and URL DLP check (B5)" \
  python3 -B "$ROOT/scripts/safe-fetch.py" --check-only --no-dns --url "https://github.com/holoviz/lumen"

M3_DIR="${META_HARNESS_STATE_DIR:-$HOME/.local/state/meta-harness}"
if (( STRICT_MODE == 0 )) && [[ ! -d "$M3_DIR" && ! -f "$ROOT/harness/integrity/m3-witness.pub" ]]; then
  skip "trusted M3 state store not initialized yet (run python3 -B scripts/bootstrap-workspace.py)"
else
  run_check "trusted M3 state store integrity and Ed25519 checkpoints (v0.8.0-M1)" \
    python3 -B "$ROOT/scripts/mh_state.py" verify
fi

section "Event history"
run_check "append-only event log validates (schema + hash chain)" \
  python3 -B "$ROOT/scripts/validate-history.py"
WITNESS_LOG="$HOME/.local/state/oss-contribution-harness/witness/history-witness.jsonl"
if (( STRICT_MODE == 0 )) && [[ ! -f "$WITNESS_LOG" && ! -f "$ROOT/harness/integrity/witness.pub" ]]; then
  skip "external Merkle witness not initialized yet (run python3 -B scripts/bootstrap-workspace.py)"
else
  run_check "external Ed25519-signed RFC-6962 Merkle witness verifies (B1)" \
    python3 -B "$ROOT/scripts/witness-history.py" verify --require-signature
fi
run_check "derived history index is current" \
  python3 -B "$ROOT/scripts/index-history.py" --check

section "Evaluation isolation"
EVAL_VAULT="$HOME/.local/state/oss-contribution-harness/eval-vault"
if (( REQUIRE_EVAL_VAULT == 0 )) && [[ ! -d "$EVAL_VAULT" ]]; then
  skip "optional external B4 eval vault not configured on this host (pass --require-eval-vault to enforce)"
else
  run_check "external B4 eval vault isolation and SHA-256 pins" \
    python3 -B "$ROOT/scripts/eval-harness.py" check-vault
fi
run_check "Two-Membrane benchmark suite SHA-256 manifest (two_membrane_v1)" \
  python3 -B "$ROOT/scripts/run-benchmark.py" validate-suite

section "Baseline"
check_baseline
check_active_drift
check_script_integrity

section "Regression tests"
check_regression_tests

if [[ "${HARNESS_SKIP_LIVE_OPENCODE:-0}" != "1" ]] && command -v opencode >/dev/null 2>&1; then
  LOCATION="$(python3 -B -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$ROOT")"

  section "OpenCode project configuration"
  check_runtime_config
  check_runtime_agents

  section "OpenCode runtime registration"
  check_api "agent" "id" "custom agents discovered by the API" \
    investigator repo-analyst adversarial-reviewer test-auditor harness-evolver
  check_api "skill" "id" "custom skills discovered by the API" \
    issue-qualification repository-recon implementation-verification \
    browser-review-handoff harness-retrospective \
    discern craft candor dialogue trust steward continuum inquiry
  check_api "command" "name" "custom commands discovered by the API" \
    explore oss-start oss-review oss-status harness-retrospective
  check_api "plugin" "id" "custom harness-kernel plugin discovered by the API" \
    harness-kernel
else
  skip "OpenCode runtime checks (opencode unavailable or HARNESS_SKIP_LIVE_OPENCODE=1)"
fi

printf '\n== Summary ==\n'
printf 'PASS=%d FAIL=%d SKIP=%d\n' "$PASS" "$FAIL" "$SKIP"
if (( FAIL > 0 )); then
  printf 'Verification failed.\n' >&2
  exit 1
fi
printf 'Verification passed.\n'
