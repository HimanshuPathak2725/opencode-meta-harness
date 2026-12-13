# Worktrees

Contribution branches live here, separated from the reference clone and from the
non-Git workspace root.

## Naming

```text
worktrees/<owner>__<repo>/<issue>-<slug>/
```

Example:

```text
worktrees/psf__requests/1234-timeout-retry/
```

## Create

From the reference clone:

```bash
git -C repositories/<owner>__<repo> fetch origin
git -C repositories/<owner>__<repo> worktree add \
  ../../worktrees/<owner>__<repo>/<issue>-<slug> \
  -b oss/<issue>-<slug> <base-commit>
```

Verify:

```bash
git -C worktrees/<owner>__<repo>/<issue>-<slug> status
git -C worktrees/<owner>__<repo>/<issue>-<slug> rev-parse HEAD
git -C repositories/<owner>__<repo> worktree list
```

Record the path, branch, and base commit in `task-manifest.json`.

## Rules

- Do not edit the reference clone.
- Do not create a branch in the workspace root.
- Use `git -C <worktree>` for all operations.
- Do not commit unless the human authorizes the exact staged changes.
- Do not push. The workspace configuration denies it; the human submits.
- Do not rebase, reset, or force-update a worktree with uncommitted evidence.
- Do not delete a worktree or branch without explicit human confirmation.
- Keep raw logs and patches in the contribution directory, not in the worktree.

## Inspect

```bash
git -C worktrees/<owner>__<repo>/<issue>-<slug> diff
git -C worktrees/<owner>__<repo>/<issue>-<slug> diff --stat
git -C worktrees/<owner>__<repo>/<issue>-<slug> status --short
```

## Cleanup (human-confirmed only)

First check for uncommitted work:

```bash
git -C worktrees/<owner>__<repo>/<issue>-<slug> status --short
```

If the contribution is complete or abandoned and the human confirms:

```bash
git -C repositories/<owner>__<repo> worktree remove \
  ../../worktrees/<owner>__<repo>/<issue>-<slug>
```

If the worktree is locked or contains changes, do not use `--force`. Resolve the
changes or ask the human. After removal, decide separately whether to delete the
branch. Never prune worktrees automatically.
