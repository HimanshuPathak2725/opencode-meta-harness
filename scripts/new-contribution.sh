#!/usr/bin/env bash
# Create a contribution evidence package from templates.
#
# Accepted forms:
#   new-contribution.sh <owner/repo> <issue-number|discovery|none> <short-slug>
#   new-contribution.sh <issue-url> <short-slug>
#
# Use `discovery` or `none` when graduating a self-discovered bug or improvement
# with no pre-existing upstream issue (avoids fake `0` issue IDs). Numeric `0`
# remains accepted for backward compatibility. The repository clone must already
# exist at repositories/<owner>__<repo>.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
usage:
  new-contribution.sh <owner/repo> <issue-number|discovery|none> <short-slug>
  new-contribution.sh <issue-url> <short-slug>
example:
  new-contribution.sh psf/requests 1234 timeout-retry
  new-contribution.sh psf/requests discovery spline-tail-underflow
  new-contribution.sh https://github.com/psf/requests/issues/1234 timeout-retry
EOF
}

if [[ $# -eq 3 ]]; then
  OWNER_REPO="$1"
  ISSUE_NUMBER="$2"
  SLUG="$3"
  ISSUE_URL=""
  REPOSITORY_URL=""
elif [[ $# -eq 2 ]]; then
  INPUT="$1"
  SLUG="$2"
  if [[ "$INPUT" =~ ^(https?)://([A-Za-z0-9.-]+(:[0-9]+)?)/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/issues/([0-9]+)/?$ ]]; then
    SCHEME="${BASH_REMATCH[1]}"
    HOST="${BASH_REMATCH[2]}"
    OWNER="${BASH_REMATCH[4]}"
    REPO="${BASH_REMATCH[5]}"
    ISSUE_NUMBER="${BASH_REMATCH[6]}"
    HOST_ONLY="${HOST%%:*}"
    if [[ "$HOST_ONLY" == .* || "$HOST_ONLY" == *. || "$HOST_ONLY" == -* || "$HOST_ONLY" == *- || "$HOST_ONLY" == *..* ]]; then
      echo "error: invalid host in issue URL: $HOST" >&2
      exit 2
    fi
    OWNER_REPO="${OWNER}/${REPO}"
    ISSUE_URL="$INPUT"
    REPOSITORY_URL="${SCHEME}://${HOST}/${OWNER}/${REPO}"
  else
    echo "error: expected owner/repo or an issue URL ending in /issues/<number>" >&2
    usage
    exit 2
  fi
else
  usage
  exit 2
fi

if [[ ! "$OWNER_REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
  echo "error: owner/repo must look like owner/repo" >&2
  exit 2
fi

# Reject dot-directory components even though they match the character class.
# A repository key is used as a single filesystem component; "." and ".." are
# never valid owner or repository names.
OWNER_COMPONENT="${OWNER_REPO%%/*}"
REPO_COMPONENT="${OWNER_REPO##*/}"
if [[ "$OWNER_COMPONENT" == "." || "$OWNER_COMPONENT" == ".." || \
      "$REPO_COMPONENT" == "." || "$REPO_COMPONENT" == ".." ]]; then
  echo "error: owner/repo must not contain '.' or '..' components" >&2
  exit 2
fi

IS_SELF_DISCOVERED=0
if [[ "$ISSUE_NUMBER" == "discovery" || "$ISSUE_NUMBER" == "none" ]]; then
  IS_SELF_DISCOVERED=1
elif [[ ! "$ISSUE_NUMBER" =~ ^[0-9]+$ ]]; then
  echo "error: issue number must be numeric (or 'discovery'/'none')" >&2
  exit 2
fi

if [[ ! "$SLUG" =~ ^[a-z0-9]+(-[a-z0-9]+)*$ ]]; then
  echo "error: slug must be lowercase kebab-case" >&2
  exit 2
fi

ROOT="${HARNESS_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
if [[ ! -d "$ROOT/templates" ]]; then
  echo "error: workspace root has no templates directory: $ROOT" >&2
  exit 2
fi

OWNER="${OWNER_REPO%%/*}"
REPO="${OWNER_REPO##*/}"
REPO_KEY="${OWNER}__${REPO}"
DIR_KEY="${ISSUE_NUMBER}-${SLUG}"
if [[ "$IS_SELF_DISCOVERED" -eq 1 ]]; then
  DIR_KEY="discovery-${SLUG}"
fi
TASK_ID="${REPO_KEY}-${DIR_KEY}"
CREATED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
if [[ -z "${HARNESS_VERSION:-}" ]]; then
  HARNESS_VERSION="$(python3 -B - "$ROOT" <<'PY' 2>/dev/null || echo "0.8.2"
import sys
from pathlib import Path
root = Path(sys.argv[1])
sys.path.insert(0, str(root / "scripts"))
import baseline_common
latest = baseline_common.latest_snapshot(root)
if latest and latest.get("version"):
    print(latest["version"])
else:
    print("0.8.2")
PY
)"
fi
if [[ ! "$HARNESS_VERSION" =~ ^[0-9]+(\.[0-9]+)*$ ]]; then
  echo "error: HARNESS_VERSION must be numeric dot-separated (e.g. 0.1.1)" >&2
  exit 2
fi
if [[ -z "$REPOSITORY_URL" ]]; then
  REPOSITORY_URL="https://github.com/${OWNER_REPO}"
fi
if [[ -z "$ISSUE_URL" ]]; then
  if [[ "$IS_SELF_DISCOVERED" -eq 1 ]]; then
    ISSUE_URL="none (self-discovered)"
  else
    ISSUE_URL="https://github.com/${OWNER_REPO}/issues/${ISSUE_NUMBER}"
  fi
fi

REPOSITORY_DIR="${ROOT}/repositories/${REPO_KEY}"
if [[ ! -d "$REPOSITORY_DIR" ]]; then
  echo "error: repository clone not found: repositories/${REPO_KEY}" >&2
  echo "clone it first, for example:" >&2
  echo "  git clone <repository-url> ${REPOSITORY_DIR}" >&2
  exit 1
fi

CONTRIB_REL="contributions/active/${REPO_KEY}/${DIR_KEY}"
CONTRIB_DIR="${ROOT}/${CONTRIB_REL}"
REPO_PATH="repositories/${REPO_KEY}"
WORKTREE_PATH="worktrees/${REPO_KEY}/${DIR_KEY}"

if [[ -e "$CONTRIB_DIR" || -L "$CONTRIB_DIR" ]]; then
  echo "error: contribution directory already exists: $CONTRIB_REL" >&2
  exit 1
fi

mkdir -p "$CONTRIB_DIR/artifacts" "$CONTRIB_DIR/runs"

copy_template() {
  local source="$1"
  local target="$2"
  cp "${ROOT}/templates/${source}" "${CONTRIB_DIR}/${target}"
}

copy_template issue-brief.md ISSUE_BRIEF.md
copy_template repository-context.md REPOSITORY_CONTEXT.md
copy_template implementation-spec.md IMPLEMENTATION_SPEC.md
copy_template test-evidence.md TEST_EVIDENCE.md
copy_template review-report.md REVIEW_FINDINGS.md
copy_template browser-handoff.md BROWSER_HANDOFF.md
copy_template pr-description.md PR_DESCRIPTION.md
copy_template task-manifest.json task-manifest.json

python3 -B - "$CONTRIB_DIR" \
  "$TASK_ID" \
  "$CREATED_AT" \
  "$HARNESS_VERSION" \
  "$OWNER_REPO" \
  "$REPOSITORY_URL" \
  "$REPO_PATH" \
  "$WORKTREE_PATH" \
  "$CONTRIB_REL" \
  "$ISSUE_NUMBER" \
  "$ISSUE_URL" \
  "$SLUG" <<'PY'
import sys
from pathlib import Path

contrib_dir = Path(sys.argv[1])
replacements = {
    "{{TASK_ID}}": sys.argv[2],
    "{{CREATED_AT}}": sys.argv[3],
    "{{HARNESS_VERSION}}": sys.argv[4],
    "{{OWNER_REPO}}": sys.argv[5],
    "{{REPOSITORY_URL}}": sys.argv[6],
    "{{REPO_PATH}}": sys.argv[7],
    "{{WORKTREE_PATH}}": sys.argv[8],
    "{{CONTRIBUTION_DIR}}": sys.argv[9],
    "{{ISSUE_NUMBER}}": sys.argv[10],
    "{{ISSUE_URL}}": sys.argv[11],
    "{{SLUG}}": sys.argv[12],
}
for path in sorted(contrib_dir.rglob("*")):
    if not path.is_file() or path.is_symlink():
        continue
    text = path.read_text(encoding="utf-8")
    for key, value in replacements.items():
        text = text.replace(key, value)
    path.write_text(text, encoding="utf-8")
PY

echo "Created ${CONTRIB_REL}"
echo
echo "Next:"
echo "  1. Fill ISSUE_BRIEF.md during read-only qualification."
echo "  2. Fetch and create the worktree only after a human approves the plan:"
echo "     git -C ${REPO_PATH} fetch origin"
echo "     git -C ${REPO_PATH} worktree add ../../${WORKTREE_PATH} -b oss/${ISSUE_NUMBER}-${SLUG} <base-commit>"
echo "  3. Record the exact base commit and model IDs in task-manifest.json."
echo "  4. Do not commit or push without explicit human authorization."
