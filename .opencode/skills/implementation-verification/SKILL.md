---
name: Implementation and Verification
description: Make a minimal upstream patch, prove the reproduction changes, run relevant regression tests, and report evidence honestly.
---

# Implementation and Verification

Convergent discipline for turning an approved design or verified discovery into
a minimal, well-tested upstream patch inside `worktrees/`. For earlier
exploratory prototyping and hypothesis kill tests, iterate freely in `lab/`
via `scripts/lab.py run` before locking a patch spec.

## 1. Work in isolation

- Edit only the worktree under `worktrees/`.
- Do not edit the reference clone in `repositories/`.
- Do not edit the workspace root.
- Record the worktree path and base commit in `task-manifest.json`.

Check before editing:

```bash
git -C worktrees/<repo>/<issue>-<slug> status
git -C worktrees/<repo>/<issue>-<slug> rev-parse HEAD
```

## 2. Make the smallest change

- Address the root cause identified in the recon.
- Keep unrelated refactoring, formatting, and dependency updates out.
- Preserve local style and conventions.
- Update tests only where they exercise the changed behavior.
- If the root cause differs from the spec, stop and update the spec first.
- If a dependency, permission, or public API change is required, stop and ask a
  human.

Record every command that changes state. Do not commit unless the human
explicitly authorizes the exact staged changes.

## 3. Prove the reproduction

Before claiming a fix:

1. Demonstrate the failing case at the base commit or with the test that fails
   before the change.
2. Apply the patch.
3. Demonstrate the same case passing.

If a failing-before demonstration is impossible, explain why and provide the
strongest available alternative. Do not pretend it happened.

## 4. Run tests in order

1. **Targeted test** for the changed behavior.
2. **Nearest regression suite** for the module or package.
3. **Broader suite** only if feasible and time-bounded.

For each command record:

- Working directory.
- Exact command.
- Exit code.
- Pass/fail counts.
- Relevant output, not the entire log.
- Raw log path.

## 5. Audit the tests

Ask:

- Does the test reach the changed execution path?
- Would it fail if the fix were reverted?
- Does it assert the externally observable contract?
- Is it weakened by mocks, snapshots, or broad exception handling?
- Were any tests skipped, deleted, or marked expected-failure?
- Are there untested boundary and error paths?

Use `test-auditor` for an independent read. It cannot run tests; the Build agent
runs any commands it recommends.

## 6. Analyze failures honestly

For every failure:

- Is it caused by the patch, the environment, or a pre-existing issue?
- Is it deterministic or flaky?
- Does it affect the acceptance criteria?
- What was tried, and what happened?

Do not hide a failure by:

- Deleting or skipping the test.
- Updating a snapshot without review.
- Catching and ignoring the exception.
- Broadening a type or assertion until it passes.
- Running only the happy path.

## 7. Write test evidence and run the externalized close-out gate

Use [templates/test-evidence.md](../../../templates/test-evidence.md). Include:

- Environment and base commit.
- Patch reference and hash.
- Failing-before evidence.
- Passing-after evidence.
- Regression results.
- Skips, flaky tests, and unavailable checks.
- What the tests do and do not prove.
- Raw log paths.

Before claiming completion or preparing submission, run the deterministic
externalized close-out gate and worktree pre-push guard (mitigating long-context
verification blindness and silent completion, Xue 2026 `arXiv:2607.17937v2`):

```bash
python3 scripts/check-contribution-gate.py --contribution contributions/active/<owner>__<repo>/<issue>-<slug>
python3 scripts/install-worktree-guard.py --worktree worktrees/<owner>__<repo>/<issue>-<slug> --fork-owner <github-login>
```

## 8. Stop rules

Stop and ask a human when:

- The patch grows beyond the approved spec.
- A test failure cannot be explained.
- The fix requires weakening a test.
- A security or data-handling issue appears.
- The change requires a dependency update.
- You are about to commit, push, or open a PR.

## Output

- Minimal patch in the worktree.
- `TEST_EVIDENCE.md` with exact commands and results.
- A short note on remaining uncertainty.
- No secret or generated noise in the diff.
