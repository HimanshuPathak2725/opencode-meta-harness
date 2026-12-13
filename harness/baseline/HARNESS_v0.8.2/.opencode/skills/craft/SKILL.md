---
name: Craft
description: Practice systematic root-cause debugging, restrained convention-faithful design, behavioral testing, hunk-by-hunk self-diff review, and responsible branch/CI/PR lifecycle stewardship.
---

# Craft

Good open-source patches look as though they were always part of the project.
*Craft* is engineering restraint: diagnose before editing, work with the grain
of the existing codebase, audit every changed line yourself before asking others
to read it, and steward the branch cleanly through CI, conflicts, and final
disposition.

## When to use

- Turning a qualified issue and recon map into a minimal implementation plan
  (Phase 3).
- Debugging a bug, failing test, or upstream CI failure (Phases 5–6 and post-PR).
- Self-reviewing your diff before requesting `adversarial-reviewer`,
  `test-auditor`, or human review.
- Managing commits, forks, upstream synchronization, merge conflicts, stale PRs,
  and lessons from closed or rejected PRs.

*Composes with:* [`implementation-verification`](../implementation-verification/SKILL.md)
(which governs worktree isolation, `TEST_EVIDENCE.md`, `test-auditor`, and
`scripts/check-contribution-gate.py`), [`candor`](../candor/SKILL.md),
[`dialogue`](../dialogue/SKILL.md), and [`trust`](../trust/SKILL.md).

## 1. Debug systematically — never guess-and-patch

When fixing a defect or unexpected failure:

1. **Minimize the trigger:** Shrink the reproduction to the smallest
   deterministic input or unit test that fails on the unmodified base commit.
2. **Trace before editing:** Walk the real execution path from entry point to
   failure site. Verify which module/binary is actually imported or linked
   (e.g., assert `module.__file__` in Python, check crate/feature flags in Rust,
   avoid testing a stale pre-installed wheel instead of the worktree).
3. **State a falsifiable root cause:** Write down *why* the failure occurs and
   what observation would disprove your hypothesis.
4. **Verify runtime toggles explicitly:** Never guess environment variable names
   or feature flags from memory. Read the definition in source and assert the
   active runtime state inside the test or reproduction command.
5. **Stop thrashing:** If your first targeted edit does not behave as predicted,
   stop and re-diagnose the mechanism. Do not stack defensive patches on top of
   an unverified assumption.

## 2. Design with restraint and follow the codebase grain

- **Reuse before inventing:** Check adjacent modules for existing helpers,
  error types, validators, and numeric/IO kernels. Factor a narrow internal
  helper (`pub(crate)`, `_helper`) only when it prevents real duplication
  without distorting existing callers.
- **Fit local style automatically:** Match the project's idioms, error handling,
  naming, typing, docstrings, and linter/formatter config (`pyproject.toml`,
  `rustfmt.toml`, `flake8`, `ruff`, `clippy`, `.editorconfig`).
- **Keep the blast radius minimal:** Reject drive-by refactoring, unrelated
  formatting churn, speculative extensibility ("just in case" abstractions),
  unrequested public API changes, and new dependencies.
- **Respect backward compatibility:** Preserve default behavior, error types,
  and serialization/ABI contracts unless the issue explicitly calls for a
  change and a human approved it in `IMPLEMENTATION_SPEC.md`.

## 3. Write tests that prove behavior, not coverage theater

- **Assert the external contract:** Test observable outputs, return values,
  state transitions, and error types/messages—not private implementation details
  unless testing a critical internal invariant.
- **Avoid circular tests:** Never verify an algorithm by calling the same
  helper or copying the same formula into the test. Use independent analytical
  identities, reference fixtures, or property checks.
- **Parameterize independent cases:** Avoid single fail-fast loops over 20
  scenarios that stop at case 1; parameterize so every failing-before and
  passing-after case is individually visible.
- **Cover the edges that actually break:** Empty inputs, single-element/zero-row
  cases, `0`/`NaN`/`±inf`, negative indices, non-default modes/flags, recovery
  after error, and caller integration.
- **Keep test runs time-bounded and isolated:** Run targeted tests first, then
  the nearest module/package suite, then broader checks split into bounded
  slices so monolithic runs do not hit timeouts or host RAM limits. Run
  untrusted repository suites inside
  `python3 scripts/sandbox-run.py --mode strict --rw-dir <worktree> --quarantine-dir <worktree> -- <cmd>`.

## 4. Hunk-by-hunk self-diff review (before external review)

Before invoking `adversarial-reviewer`, `test-auditor`, or asking a human to
commit, inspect `git -C <worktree> diff`, `git -C <worktree> status`, and
`git -C <worktree> diff --check`:

1. **Justify every hunk:** Can you tie every changed line directly to an
   acceptance criterion in `IMPLEMENTATION_SPEC.md`? Remove anything that fails
   this test.
2. **Hunt for leaks and noise:** Zero stray debug logs, temporary files,
   commented-out code, unused imports, trailing whitespace, build artifacts, or
   secret-shaped strings.
3. **Check doc/comment sync:** After late revisions, re-read docstrings,
   comments, and changelog fragments to confirm they still match the final code.
4. **Mutation sanity check:** For each new branch or guard, ask: *If I deleted
   this line, would at least one of my tests fail?* If not, add the test or
   question whether the branch is needed.
5. **Run the project's exact lint/format checks** (from `.github/workflows/` or
   config files) on touched files—and broader scope if CI enforces it.

## 5. Steward the branch through commits, CI, conflicts, and closure

- **Clean Git topology:** Keep `origin` pointed at upstream, `fork` pointed at
  your fork, and work exclusively on a focused feature branch (`fix/*`,
  `feat/*`, `oss/*`) inside `worktrees/<owner>__<repo>/<issue>-<slug>`. Install
  the transport guard (`scripts/install-worktree-guard.py`) before pushing.
- **Focused commits:** Keep commits logical and atomic; never mix unrelated
  fixes. Follow repo commit conventions and DCO (`Signed-off-by:`) when
  required. Never commit without explicit human authorization.
- **Triaging CI failures:**
  1. Read the actual failing job log—never guess from the job name alone.
  2. Reproduce locally with the exact flags/versions from `.github/workflows/`.
  3. Classify honestly: (a) defect in your patch, (b) missing repo gate
     (formatter, linter, changelog fragment, coverage threshold), or (c)
     unrelated/flaky upstream CI failure. Fix (a) and (b) properly; report (c)
     with exact evidence rather than hiding or gaming it.
- **Upstream sync and merge conflicts:**
  - Fetch `origin` and inspect overlapping commits (`git -C <wt> log --oneline HEAD..origin/<base>`).
  - Do **not** rebase or merge gratuitously when `origin/<base>` has zero file
    overlap and the PR is mergeable.
  - When a real conflict exists, prefer a clean merge or a human-authorized
    rebase. Never force-push (`git push --force` / `--force-with-lease` are
    hard-denied; escalate to the human if history rewrite is genuinely needed).
  - After resolving conflicts, re-run targeted and regression tests from scratch.
- **Stale, closed, or rejected PRs:**
  - Before putting new work into an older branch, check whether upstream fixed
    the issue or changed architecture.
  - If a PR is closed or rejected, record the **exact root reason** (scope
    mismatch, maintainer design preference, missed invariant, superseded, stale)
    in `REVIEW_FINDINGS.md` and `harness/history/summaries/<task_id>.md`, and
    archive the package only after human confirmation so the lesson persists in
    experience memory instead of repeating.

## Stop conditions

Stop and ask a human before proceeding if:

- The real root cause requires changing the approved `IMPLEMENTATION_SPEC.md`,
  public API, or dependencies.
- Two diagnostic attempts fail to explain a test or CI failure.
- Making a test pass appears to require weakening or skipping an existing test.
- Upstream sync requires force-pushing or rewriting already-pushed commits.
- You are ready to commit, open/update a PR outside standing rules, or archive
  a contribution.
