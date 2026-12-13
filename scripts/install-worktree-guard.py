#!/usr/bin/env python3
"""Install a deterministic Git pre-push safety guard for a contribution worktree (B2).

Enforces repository-agnostic fork-only, feature-branch-only, non-protected,
non-force publishing invariants directly at the Git transport boundary:
- Remote name must be 'fork' and resolve strictly to github.com/<fork_owner>/<repo>
  (never upstream owner or an unrelated repository).
- Ref must be a feature branch under refs/heads/(fix|feat|oss)/* and never the
  repository's dynamically detected default branch or any protected branch
  (main, master, develop, HEAD, release*, branch_*).
- Remote branch deletions and tag pushes are denied.
- Non-fast-forward / force-push history rewrites are denied via
  `git merge-base --is-ancestor <remote_sha> <local_sha>`.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

import publish_capabilities  # noqa: E402

HOOK_MARKER_PREFIX = "# OSS-HARNESS-PRE-PUSH-GUARD"
HOOK_MARKER = "# OSS-HARNESS-PRE-PUSH-GUARD v2"


def _detect_default_branch(worktree: Path) -> str | None:
    proc = subprocess.run(
        ["git", "-C", str(worktree), "symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"],
        text=True,
        capture_output=True,
        timeout=10,
        check=False,
    )
    if proc.returncode == 0 and proc.stdout.strip():
        ref = proc.stdout.strip()
        prefix = "refs/remotes/origin/"
        if ref.startswith(prefix):
            return ref[len(prefix) :].strip() or None
    return None


def render_hook(
    fork_owner: str,
    upstream_owner: str,
    repo_name: str,
    *,
    default_branch: str | None = None,
) -> str:
    protected = {"main", "master", "develop", "head"}
    if default_branch and default_branch.strip():
        protected.add(default_branch.strip().lower())
    protected_literal = repr(sorted(protected))
    return f"""#!/usr/bin/env python3
{HOOK_MARKER}
\"\"\"Enforce fork-only, feature-branch-only, non-force pushing for {upstream_owner}/{repo_name}.\"\"\"
import re
import subprocess
import sys

FORK_OWNER = {fork_owner!r}.lower()
UPSTREAM_OWNER = {upstream_owner!r}.lower()
REPO_NAME = {repo_name!r}.lower()
PROTECTED_BRANCHES = set({protected_literal})
GITHUB_RE = re.compile(
    r"^(?:https://github\\.com/|git@github\\.com:|ssh://git@github\\.com/)"
    r"([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\\.git)?/?$"
)
ALLOWED_BRANCH_RE = re.compile(r"^refs/heads/(?:fix|feat|oss)/[A-Za-z0-9._/-]+$")


def main() -> int:
    if len(sys.argv) < 3:
        print("PRE-PUSH GUARD: missing remote arguments", file=sys.stderr)
        return 1
    remote_name, remote_url = sys.argv[1], sys.argv[2]
    if remote_name != "fork":
        print(
            f"PRE-PUSH GUARD DENIED: remote must be 'fork', got {{remote_name!r}}",
            file=sys.stderr,
        )
        return 1
    match = GITHUB_RE.match(remote_url.strip())
    if not match:
        print(
            f"PRE-PUSH GUARD DENIED: unrecognized GitHub remote URL {{remote_url!r}}",
            file=sys.stderr,
        )
        return 1
    owner, repo = match.group(1).lower(), match.group(2).lower()
    if owner == UPSTREAM_OWNER:
        print(
            f"PRE-PUSH GUARD DENIED: refusing direct push to upstream {{owner}}/{{repo}}",
            file=sys.stderr,
        )
        return 1
    if owner != FORK_OWNER or repo != REPO_NAME:
        print(
            f"PRE-PUSH GUARD DENIED: remote {{owner}}/{{repo}} does not match expected fork {{FORK_OWNER}}/{{REPO_NAME}}",
            file=sys.stderr,
        )
        return 1

    zero_sha = "0" * 40
    for line in sys.stdin.read().splitlines():
        parts = line.split()
        if len(parts) != 4:
            continue
        local_ref, local_sha, remote_ref, remote_sha = parts
        if local_sha == zero_sha or local_ref == "(delete)":
            print(
                f"PRE-PUSH GUARD DENIED: remote branch deletion is forbidden ({{remote_ref}})",
                file=sys.stderr,
            )
            return 1
        if not ALLOWED_BRANCH_RE.match(remote_ref):
            print(
                f"PRE-PUSH GUARD DENIED: protected or non-feature branch {{remote_ref!r}} "
                "(only fix/*, feat/*, oss/* allowed)",
                file=sys.stderr,
            )
            return 1
        branch_short = remote_ref[len("refs/heads/"):].lower()
        tail = remote_ref.split("/", 3)[-1].lower()
        if (
            branch_short in PROTECTED_BRANCHES
            or tail in PROTECTED_BRANCHES
            or tail.startswith(("release", "branch_"))
        ):
            print(
                f"PRE-PUSH GUARD DENIED: protected or default branch target {{remote_ref!r}}",
                file=sys.stderr,
            )
            return 1
        if remote_sha != zero_sha and remote_sha != local_sha:
            anc = subprocess.run(
                ["git", "merge-base", "--is-ancestor", remote_sha, local_sha],
                capture_output=True,
                text=True,
                check=False,
            )
            if anc.returncode != 0:
                print(
                    f"PRE-PUSH GUARD DENIED: non-fast-forward / force-push rewrite blocked "
                    f"({{remote_sha[:12]}} is not an ancestor of {{local_sha[:12]}})",
                    file=sys.stderr,
                )
                return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--worktree",
        required=True,
        help="Worktree path under worktrees/<owner>__<repo>/<slug>.",
    )
    parser.add_argument(
        "--fork-owner",
        default=None,
        help="Contributor GitHub username (defaults to standing policy-source.json contributor_fork_owner).",
    )
    parser.add_argument(
        "--default-branch",
        default=None,
        help="Optional upstream default branch name to protect in addition to main/master/develop (auto-detected from origin/HEAD when omitted).",
    )
    parser.add_argument("--root", default=None, help="Workspace root.")
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing non-harness pre-push hook.",
    )
    args = parser.parse_args()

    root = (
        Path(args.root).resolve()
        if args.root
        else Path(__file__).resolve().parent.parent
    )
    if args.fork_owner is not None:
        fork_owner = publish_capabilities.normalize_valid_fork_owner(args.fork_owner)
        if not fork_owner:
            print(
                f"ERROR: invalid or placeholder --fork-owner {args.fork_owner!r}",
                file=sys.stderr,
            )
            return 2
    else:
        fork_owner = publish_capabilities.default_fork_owner(root)
    if not fork_owner:
        print(
            "ERROR: missing --fork-owner and no contributor_fork_owner configured in local-contributor.json or policy-source.json",
            file=sys.stderr,
        )
        return 2

    wt = Path(args.worktree)
    if not wt.is_absolute():
        wt = root / wt
    if wt.is_symlink() or not wt.is_dir():
        print(f"ERROR: invalid worktree: {wt}", file=sys.stderr)
        return 2
    resolved_wt = wt.resolve()
    try:
        rel_wt = resolved_wt.relative_to(root / "worktrees")
    except ValueError:
        print(f"ERROR: worktree must live under {root / 'worktrees'}", file=sys.stderr)
        return 2
    if len(rel_wt.parts) != 2 or "__" not in rel_wt.parts[0]:
        print(
            f"ERROR: worktree path must match <owner>__<repo>/<slug>, got {rel_wt}",
            file=sys.stderr,
        )
        return 2

    up_owner, up_repo = rel_wt.parts[0].split("__", 1)
    if fork_owner.lower() == up_owner.lower():
        print("ERROR: fork owner must differ from upstream owner", file=sys.stderr)
        return 2

    proc = subprocess.run(
        ["git", "-C", str(resolved_wt), "rev-parse", "--git-path", "hooks/pre-push"],
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        print(
            f"ERROR: not a git worktree: {(proc.stderr or proc.stdout).strip()}",
            file=sys.stderr,
        )
        return 1

    hook_path = Path(proc.stdout.strip())
    if not hook_path.is_absolute():
        hook_path = resolved_wt / hook_path
    if hook_path.exists() and not args.force:
        existing = hook_path.read_text(encoding="utf-8", errors="replace")
        if HOOK_MARKER_PREFIX not in existing:
            print(
                f"ERROR: existing non-harness pre-push hook at {hook_path}; pass --force to replace",
                file=sys.stderr,
            )
            return 1

    default_br = args.default_branch or _detect_default_branch(resolved_wt)
    hook_path.parent.mkdir(parents=True, exist_ok=True)
    hook_path.write_text(
        render_hook(fork_owner, up_owner, up_repo, default_branch=default_br),
        encoding="utf-8",
    )
    os.chmod(hook_path, 0o755)
    extra = f" (default_branch={default_br})" if default_br else ""
    print(
        f"OK: installed pre-push safety guard v2 at {hook_path} for {fork_owner}/{up_repo}{extra}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
