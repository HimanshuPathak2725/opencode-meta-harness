# Repositories

Upstream clones live here. This directory is a reference library, not an edit
surface.

## Naming

Use:

```text
repositories/<owner>__<repo>/
```

Example:

```text
repositories/psf__requests/
```

The double underscore avoids path nesting and keeps the owner visible.

## Clone

```bash
cd <workspace-root>
git clone https://github.com/<owner>/<repo>.git repositories/<owner>__<repo>
git -C repositories/<owner>__<repo> remote -v
git -C repositories/<owner>__<repo> rev-parse HEAD
```

Record the clone URL, default branch, license, and exact base commit in the
contribution's `task-manifest.json`.

## Rules

- Do not edit files in `repositories/`. Use a worktree under `worktrees/`.
- Use `git -C <repository-path>` (or `scripts/lab.py git`) for all operations.
  Keep clones under `repositories/` untracked and isolated from any parent Git
  checkout (never add them as submodules).
- Fetch updates deliberately:

  ```bash
  git -C repositories/<owner>__<repo> fetch origin
  ```

  Do not reset or clean a reference clone while a contribution worktree depends
  on it.
- Do not clone private, proprietary, or unapproved company repositories.
- Check the license before investing in a contribution.
- Do not store credentials in remotes. Use the human's existing Git credential
  setup, and never print it.
- Do not run untrusted repository scripts as root or with broad environment
  access.

## Multiple repositories

One directory per upstream repository. Do not nest one clone inside another.

## Removal

Removing a reference clone is a human decision. Check dependent worktrees first:

```bash
git -C repositories/<owner>__<repo> worktree list
```

Never delete a repository or worktree just to "clean up" during an agent task.
