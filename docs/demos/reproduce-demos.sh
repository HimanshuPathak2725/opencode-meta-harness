#!/usr/bin/env bash
# Reproduce Demos 1, 2, and 3 of OpenCode Meta-Harness (HARNESS_v0.8.2) offline at $0.
# Runs in a completely isolated temporary workspace and temporary HOME so your
# real workstation ~/.local/state/ stores and repository working tree are untouched.
#
# Usage:
#   bash docs/demos/reproduce-demos.sh [--out-dir <dir>]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      printf 'Usage: %s [--out-dir <dir>]\n' "$0"
      exit 0
      ;;
    *)
      printf 'Unknown argument: %s\n' "$1" >&2
      exit 2
      ;;
  esac
done

mkdir -p /tmp/opencode
TMP_WS="$(mktemp -d /tmp/opencode/omh-demo-ws-XXXXXX)"
TMP_EXP="$(mktemp -d /tmp/opencode/omh-demo-exp-XXXXXX)"
TMP_HOME="$(mktemp -d /tmp/omh-demo-home-XXXXXX)"
cleanup() {
  rm -rf "$TMP_WS" "$TMP_EXP" "$TMP_HOME"
}
trap cleanup EXIT

# Export a clean working copy of the current repo (never mutating REPO_ROOT).
if [[ -d "$REPO_ROOT/.git" ]]; then
  git -C "$REPO_ROOT" archive HEAD | tar -x -C "$TMP_WS"
else
  cp -a "$REPO_ROOT/." "$TMP_WS/"
  rm -rf "$TMP_WS/harness/integrity/"*.pub "$TMP_WS/harness/policy/local-contributor.json"
fi

export HOME="$TMP_HOME"
export PYTHONDONTWRITEBYTECODE=1
unset META_HARNESS_STATE_DIR HARNESS_SPOOL_DIR HARNESS_GITHUB_USER || true

if [[ -n "$OUT_DIR" ]]; then
  mkdir -p "$OUT_DIR"
  OUT_DIR="$(cd "$OUT_DIR" && pwd)"
fi

cd "$TMP_WS"

# Generate realistic OpenCode V2 session export JSONs (fixed synthetic fixture data;
# exercises the exact same mh_ingest / mh_diagnose / mh_retrieve / mh_state code paths).
python3 -B - "$TMP_WS" "$TMP_EXP" <<'PY'
import json
import sys
from pathlib import Path

ws = str(Path(sys.argv[1]).resolve())
out = Path(sys.argv[2])

ses1 = {
    "info": {
        "id": "ses_demo_shadow_01",
        "title": "Fix ufunc dispatch regression in numba/numba",
        "agent": "build",
        "model": {"providerID": "google", "id": "gemini-4-neon"},
        "location": {"directory": ws},
        "outcome": "succeeded",
        "time": {"created": 1770000100000, "updated": 1770000145000},
        "tokens": {"input": 4200, "output": 850, "reasoning": 0, "cache": {"read": 1200, "write": 0}},
        "cost": 0.018,
    },
    "messages": [
        {
            "id": "msg_u1",
            "type": "user",
            "text": "Investigate and fix ufunc dispatch failure in worktrees/numba__numba/issue-9812-ufunc.",
            "time": {"created": 1770000100000},
        },
        {
            "id": "msg_a1",
            "type": "assistant",
            "agent": "build",
            "time": {"created": 1770000101000, "completed": 1770000144000},
            "finish": "stop",
            "content": [
                {
                    "type": "tool",
                    "name": "shell",
                    "state": {
                        "status": "completed",
                        "input": {
                            "command": "python3 scripts/lab.py run --script lab/scratch/repro_dufunc.py --target worktrees/numba__numba/issue-9812-ufunc"
                        },
                        "metadata": {"exit": 1},
                        "output": (
                            "AssertionError: site-packages/numba shadowed worktrees/numba__numba/issue-9812-ufunc "
                            "(API_KEY=" + "demo_mock_value_987654321)\nExit code: 1"
                        ),
                    },
                },
                {
                    "type": "tool",
                    "name": "read",
                    "state": {
                        "status": "completed",
                        "input": {"path": "worktrees/numba__numba/issue-9812-ufunc/numba/np/ufunc/dufunc.py"},
                        "output": "def resolve_sig(a, b):\n    return None\n",
                    },
                },
                {
                    "type": "tool",
                    "name": "edit",
                    "state": {
                        "status": "error",
                        "input": {"path": "worktrees/numba__numba/issue-9812-ufunc/numba/np/ufunc/dufunc.py"},
                        "error": {
                            "type": "tool.execution",
                            "message": "Found 3 matches for oldString, but expected exactly one.",
                        },
                    },
                },
                {
                    "type": "tool",
                    "name": "edit",
                    "state": {
                        "status": "completed",
                        "input": {
                            "path": "worktrees/numba__numba/issue-9812-ufunc/numba/np/ufunc/dufunc.py",
                            "oldString": "def resolve_sig(a, b):\n    return None",
                            "newString": "def resolve_sig(a, b):\n    return unify(a, b)",
                        },
                        "output": "Applied edit.",
                    },
                },
                {
                    "type": "tool",
                    "name": "edit",
                    "state": {
                        "status": "error",
                        "input": {"path": "worktrees/numba__numba/issue-9812-ufunc/numba/np/ufunc/dufunc.py"},
                        "error": {
                            "type": "tool.execution",
                            "message": "oldString and newString are identical",
                        },
                    },
                },
                {
                    "type": "tool",
                    "name": "shell",
                    "state": {
                        "status": "completed",
                        "input": {"command": "pytest worktrees/numba__numba/issue-9812-ufunc/numba/tests/test_dufunc.py"},
                        "metadata": {"exit": 124},
                        "output": "[TIMEOUT] timed out after 60s\nExit code: 124",
                    },
                },
                {
                    "type": "tool",
                    "name": "shell",
                    "state": {
                        "status": "completed",
                        "input": {
                            "command": "python3 scripts/lab.py run --script lab/scratch/test_dufunc.py --target worktrees/numba__numba/issue-9812-ufunc"
                        },
                        "metadata": {"exit": 0},
                        "output": "12 passed in 1.42s\nExit code: 0",
                    },
                },
                {"type": "text", "text": "Fixed ufunc signature unification and verified against worktree checkout."},
            ],
        },
        {"id": "msg_i1", "type": "idle", "time": {"created": 1770000145000}, "outcome": "succeeded"},
    ],
}

ses1_child = {
    "info": {
        "id": "ses_demo_shadow_01_sub",
        "parentID": "ses_demo_shadow_01",
        "title": "Investigator subagent repro for ufunc dispatch",
        "agent": "investigator",
        "model": {"providerID": "google", "id": "gemini-4-neon"},
        "location": {"directory": ws},
        "outcome": "succeeded",
        "time": {"created": 1770000105000, "updated": 1770000118000},
        "tokens": {"input": 1400, "output": 300, "reasoning": 0, "cache": {"read": 0, "write": 0}},
        "cost": 0.005,
    },
    "messages": [
        {
            "id": "msg_cu1",
            "type": "user",
            "text": "Reproduce ufunc issue in worktrees/numba__numba/issue-9812-ufunc.",
            "time": {"created": 1770000105000},
        },
        {
            "id": "msg_ca1",
            "type": "assistant",
            "agent": "investigator",
            "time": {"created": 1770000106000, "completed": 1770000117000},
            "finish": "stop",
            "content": [
                {
                    "type": "tool",
                    "name": "shell",
                    "state": {
                        "status": "completed",
                        "input": {
                            "command": "python3 scripts/lab.py run --script lab/scratch/repro_sub.py --target worktrees/numba__numba/issue-9812-ufunc"
                        },
                        "metadata": {"exit": 1},
                        "output": (
                            "RuntimeError: site-packages wheel shadowed worktrees/numba__numba/issue-9812-ufunc\n"
                            "Exit code: 1"
                        ),
                    },
                },
                {"type": "text", "text": "Confirmed worktree import was shadowed by site-packages."},
            ],
        },
        {"id": "msg_ci1", "type": "idle", "time": {"created": 1770000118000}, "outcome": "succeeded"},
    ],
}

ses2 = {
    "info": {
        "id": "ses_demo_shadow_02",
        "title": "Fix JIT cache invalidation in numba/numba",
        "agent": "build",
        "model": {"providerID": "google", "id": "gemini-4-neon"},
        "location": {"directory": ws},
        "outcome": "succeeded",
        "time": {"created": 1770086400000, "updated": 1770086440000},
        "tokens": {"input": 3800, "output": 720, "reasoning": 0, "cache": {"read": 900, "write": 0}},
        "cost": 0.015,
    },
    "messages": [
        {
            "id": "msg_u2",
            "type": "user",
            "text": "Debug stale JIT cache key in worktrees/numba__numba/issue-9940-jit-cache.",
            "time": {"created": 1770086400000},
        },
        {
            "id": "msg_a2",
            "type": "assistant",
            "agent": "build",
            "time": {"created": 1770086401000, "completed": 1770086439000},
            "finish": "stop",
            "content": [
                {
                    "type": "tool",
                    "name": "shell",
                    "state": {
                        "status": "completed",
                        "input": {
                            "command": "python3 scripts/lab.py run --script lab/scratch/repro_cache.py --target worktrees/numba__numba/issue-9940-jit-cache"
                        },
                        "metadata": {"exit": 1},
                        "output": (
                            "AssertionError: site-packages/numba shadowed worktrees/numba__numba/issue-9940-jit-cache\n"
                            "Exit code: 1"
                        ),
                    },
                },
                {
                    "type": "tool",
                    "name": "read",
                    "state": {
                        "status": "completed",
                        "input": {"path": "worktrees/numba__numba/issue-9940-jit-cache/numba/core/caching.py"},
                        "output": "key = (sig, flags)\n",
                    },
                },
                {
                    "type": "tool",
                    "name": "edit",
                    "state": {
                        "status": "error",
                        "input": {"path": "worktrees/numba__numba/issue-9940-jit-cache/numba/core/caching.py"},
                        "error": {
                            "type": "tool.execution",
                            "message": "Found 2 matches for oldString, but expected exactly one.",
                        },
                    },
                },
                {
                    "type": "tool",
                    "name": "edit",
                    "state": {
                        "status": "completed",
                        "input": {
                            "path": "worktrees/numba__numba/issue-9940-jit-cache/numba/core/caching.py",
                            "oldString": "key = (sig, flags)",
                            "newString": "key = (sig, flags, abi_tag)",
                        },
                        "output": "Applied edit.",
                    },
                },
                {"type": "text", "text": "Included abi_tag in cache key and verified with worktree import."},
            ],
        },
        {"id": "msg_i2", "type": "idle", "time": {"created": 1770086440000}, "outcome": "succeeded"},
    ],
}

(out / "ses_demo_shadow_01.json").write_text(json.dumps(ses1, indent=2) + "\n", encoding="utf-8")
(out / "ses_demo_shadow_01_sub.json").write_text(json.dumps(ses1_child, indent=2) + "\n", encoding="utf-8")
(out / "ses_demo_shadow_02.json").write_text(json.dumps(ses2, indent=2) + "\n", encoding="utf-8")
PY

run_demo1() {
  printf '$ python3 -B scripts/bootstrap-workspace.py\n'
  python3 -B scripts/bootstrap-workspace.py | sed "s|$TMP_HOME|\$HOME|g; s|$TMP_WS|<workspace>|g"
  printf '\n$ python3 -B scripts/mh_ingest.py --no-opencode-export ingest --export-json ses_demo_shadow_01.json\n'
  python3 -B scripts/mh_ingest.py --no-opencode-export ingest --export-json "$TMP_EXP/ses_demo_shadow_01.json"
  printf '\n$ python3 -B scripts/mh_ingest.py --no-opencode-export ingest --export-json ses_demo_shadow_01_sub.json\n'
  python3 -B scripts/mh_ingest.py --no-opencode-export ingest --export-json "$TMP_EXP/ses_demo_shadow_01_sub.json"
  printf '\n$ python3 -B scripts/mh_ingest.py --no-opencode-export ingest --export-json ses_demo_shadow_01.json  # idempotency\n'
  python3 -B scripts/mh_ingest.py --no-opencode-export ingest --export-json "$TMP_EXP/ses_demo_shadow_01.json"
  printf '\n$ python3 -B -c "# inspect EpisodeRecord (DLP redaction, child link, env vs. agent split)"\n'
  python3 -B -c '
import json, pathlib
p = pathlib.Path.home() / ".local/state/meta-harness/episodes/ep-ses_demo_shadow_01/episode.json"
d = json.loads(p.read_text())
summary = {
    "episode_id": d["episode_id"],
    "source_trust": d["source_trust"],
    "child_episode_ids": d["child_episode_ids"],
    "sanitization": d["sanitization"],
    "failure_events": [
        {
            "event_idx": fe["event_idx"],
            "category": fe["category"],
            "origin": fe["origin"],
            "eligible_for_agent_mistake_learning": fe["eligible_for_agent_mistake_learning"],
            "summary": fe["summary"],
        }
        for fe in d["failure_events"]
    ],
}
print(json.dumps(summary, indent=2))
'
  printf '\n$ python3 -B scripts/mh_state.py verify\n'
  python3 -B scripts/mh_state.py verify
}

run_demo2() {
  printf '# Step A: Diagnose after 1 root session tree (parent + child subagent = 1 root)\n'
  printf '$ python3 -B scripts/mh_diagnose.py all >/dev/null && python3 -B scripts/mh_diagnose.py list\n'
  python3 -B scripts/mh_diagnose.py all >/dev/null
  python3 -B scripts/mh_diagnose.py list
  printf '\n# Step B: Ingest independent root Session 2 and re-diagnose\n'
  printf '$ python3 -B scripts/mh_ingest.py --no-opencode-export ingest --export-json ses_demo_shadow_02.json\n'
  python3 -B scripts/mh_ingest.py --no-opencode-export ingest --export-json "$TMP_EXP/ses_demo_shadow_02.json"
  printf '\n$ python3 -B scripts/mh_diagnose.py all >/dev/null && python3 -B scripts/mh_diagnose.py list\n'
  python3 -B scripts/mh_diagnose.py all >/dev/null
  python3 -B scripts/mh_diagnose.py list
  printf '\n$ python3 -B scripts/mh_diagnose.py --json list --status validated\n'
  python3 -B -c '
import json, subprocess, sys
out = subprocess.check_output([sys.executable, "-B", "scripts/mh_diagnose.py", "--json", "list", "--status", "validated"], text=True)
data = json.loads(out)
trimmed = [
    {
        "knowledge_id": u["knowledge_id"],
        "status": u["status"],
        "title": u["title"],
        "applicability": u["applicability"],
        "anti_conditions": u["anti_conditions"],
        "independent_root_sessions": u["evidence"]["authoritative_root_sessions"],
        "validation_reason": u["provenance"]["validation_reason"],
    }
    for u in data["units"]
]
print(json.dumps(trimmed, indent=2))
'
  printf '\n$ python3 -B scripts/mh_state.py verify\n'
  python3 -B scripts/mh_state.py verify
}

run_demo3() {
  printf '# (a) Matching in-scope query (numba/numba) -> returns validated KnowledgeUnit within budget\n'
  printf '$ python3 -B scripts/mh_retrieve.py --m2-safe query --repo numba/numba --tool lab_exec --language python --query "site-packages shadowed worktree"\n'
  python3 -B scripts/mh_retrieve.py --m2-safe query --repo numba/numba --tool lab_exec --language python --query "site-packages shadowed worktree"

  printf '\n# (b) Provisional override attempt under --m2-safe -> FAILS CLOSED (exit=2)\n'
  printf '$ python3 -B scripts/mh_retrieve.py --m2-safe query --include-provisional --repo psf/requests --query "identical edit"\n'
  set +e
  python3 -B scripts/mh_retrieve.py --m2-safe query --include-provisional --repo psf/requests --query "identical edit" 2>&1
  rc=$?
  set -e
  printf 'EXIT_CODE=%d\n' "$rc"

  printf '\n# (c) Cross-repo isolation (numba/numba unit excluded when querying psf/requests)\n'
  printf '$ python3 -B scripts/mh_retrieve.py --m2-safe --json query --repo psf/requests --tool lab_exec --query "site-packages shadowed worktree"\n'
  python3 -B -c '
import json, subprocess, sys
out = subprocess.check_output([sys.executable, "-B", "scripts/mh_retrieve.py", "--m2-safe", "--json", "query", "--repo", "psf/requests", "--tool", "lab_exec", "--query", "site-packages shadowed worktree"], text=True)
d = json.loads(out)
print(json.dumps({"returned_count": d["returned_count"], "suppressed": d["suppressed"]}, indent=2))
'

  printf '\n# (d) Negation-aware anti-condition ("using replaceAll" suppressed; "without replaceAll" retrieved!)\n'
  printf '$ python3 -B scripts/mh_retrieve.py --m2-safe --json query --repo psf/requests --tool edit --query "oldString matches using replaceAll"\n'
  python3 -B -c '
import json, subprocess, sys
out = subprocess.check_output([sys.executable, "-B", "scripts/mh_retrieve.py", "--m2-safe", "--json", "query", "--repo", "psf/requests", "--tool", "edit", "--query", "oldString matches using replaceAll"], text=True)
d = json.loads(out)
print(json.dumps({"returned_count": d["returned_count"], "suppressed": d["suppressed"]}, indent=2))
'

  printf '\n$ python3 -B scripts/mh_retrieve.py --m2-safe query --repo psf/requests --tool edit --query "oldString matches without replaceAll"\n'
  python3 -B scripts/mh_retrieve.py --m2-safe query --repo psf/requests --tool edit --query "oldString matches without replaceAll"
}

if [[ -n "$OUT_DIR" ]]; then
  run_demo1 > "$OUT_DIR/demo-01-capture.txt"
  run_demo2 > "$OUT_DIR/demo-02-diagnosis.txt"
  run_demo3 > "$OUT_DIR/demo-03-retrieval.txt"
  printf 'OK: wrote verbatim demo transcripts to %s\n' "$OUT_DIR"
else
  printf '=== DEMO 1: EXPERIENCE CAPTURE (MILESTONE 1) ===\n'
  run_demo1
  printf '\n=== DEMO 2: DIAGNOSIS & VALIDATED KNOWLEDGE (MILESTONE 2) ===\n'
  run_demo2
  printf '\n=== DEMO 3: CROSS-SESSION RETRIEVAL (--m2-safe) ===\n'
  run_demo3
fi
