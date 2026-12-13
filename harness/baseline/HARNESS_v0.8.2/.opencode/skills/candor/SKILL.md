---
name: Candor
description: Write authentic, specific, human-centred PR descriptions, commit messages, issue reports, and documentation from an engineer's point of view—honest about evidence and limits, free of AI filler.
---

# Candor

Maintainers review open-source contributions on scarce volunteer or work time.
*Candor* is respecting that time with plain, specific engineering writing: say
what broke, why it matters, what you changed, why you chose that approach, what
you actually tested, and what remains unverified.

Do **not** optimize for "evading AI detectors." Optimize for honesty, technical
precision, genuine voice, and immediate usefulness to a maintainer who has never
seen your internal notes.

## When to use

- Writing or updating `PR_DESCRIPTION.md` before opening or editing a PR.
- Drafting commit messages for human-authorized commits.
- Drafting upstream issue reports (`ISSUE_DRAFT.md`).
- Writing user-facing docs, docstrings, or changelog entries included in a PR.

*Composes with:* [`dialogue`](../dialogue/SKILL.md) (interactive review
replies), [`trust`](../trust/SKILL.md) (verifying every claim against logs and
diffs), and [`craft`](../craft/SKILL.md) (self-diff check).

## 1. Adapt to the repository first

Before drafting, read the repository's own communication style:

1. Check `.github/pull_request_template.md` (or `.github/ISSUE_TEMPLATE/`),
   `CONTRIBUTING.md`, and 3–5 recent merged PRs from maintainers.
2. Match their structure, tone, length, and commit convention. Do not force a
   10-section harness template onto a repository that expects two short
   paragraphs and a checklist.
3. Honor every required project gate: linked issue syntax (`Fixes #123` /
   `Closes #123`), changelog fragment, DCO `Signed-off-by:`, and any mandatory
   AI tool-use disclosure section (run
   `python3 scripts/check-publish-preflight.py --check-repo <owner>/<repo>` to
   confirm requirements).

## 2. What a genuine PR description should say

Scale length to the change (a 10-line fix deserves 1–2 crisp paragraphs; a new
module deserves clear structure). Answer the questions a maintainer actually has:

1. **The concrete problem:** What fails or is missing, under what conditions,
   and why it matters to users or callers. Include a tiny repro snippet if the
   issue does not already have one.
2. **What changed and why this design:** Name the actual files, functions, or
   invariants changed. If you chose between two reasonable approaches (or left
   something unchanged intentionally), state the trade-off in one sentence.
3. **What you actually verified:** List the exact commands/test targets you ran
   and their real counts/outcomes. Separate what you executed from what you did
   not run (e.g., GPU tests skipped on a CPU-only machine, unrelated timing
   tests noted honestly). Never claim "all tests pass" when you ran a subset.
4. **Risks, limits, or reviewer focus:** Call out subtle edge cases, deliberate
   non-goals, or places where you specifically want maintainer judgment.
5. **Honest AI disclosure (when required or appropriate):** One plain, factual
   sentence stating what tools assisted and what you verified yourself—no
   defensive excuses, no marketing claims.

## 3. Commits, issues, and documentation

- **Commit messages:**
  - Imperative, specific subject line fitting the repo's convention (only use
    Conventional Commits prefixes like `fix(scope):` if the project uses them).
  - Add a short body whenever *why* is not obvious from the diff.
  - Include `Signed-off-by:` if the project enforces DCO.
- **Issue reports (`ISSUE_DRAFT.md`):**
  - Minimal reproducible example, exact commit SHA / version / environment,
    observed vs. expected output.
  - Clearly separate confirmed facts from your hypothesis about the cause.
- **Documentation and changelog entries:**
  - Match surrounding voice and detail level. Document public contracts, units,
    edge cases, and error conditions—never paste PR mechanics into user docs.

## 4. Cut AI filler and boilerplate on a ruthless edit pass

Before finalizing any text, check for—and remove—these specific failure modes:

| Anti-pattern | Example to cut | Plain-engineering replacement |
|---|---|---|
| **Inflated claims** | "Implements a comprehensive, robust, production-ready solution ensuring full correctness across all edge cases." | "Rejects trailing bytes after the first batch in `decode_one_batch_unguarded` and resets the decoder on error." |
| **Repetitive multi-layer summaries** | Repeating the same change in Summary, Overview, Motivation, Key Changes, and Takeaways. | Explain the problem once, the fix once, and verification once. |
| **Performative filler & heading bloat** | 10 headings on a 20-line bugfix; "Key improvements include:"; emoji bullet parades; bold lead-in phrases on every bullet. | Use plain paragraphs or a short list; add a heading only when it helps scanning. |
| **Internal-harness leakage** | Mentioning `ISSUE_BRIEF.md`, `task-manifest.json`, `bwrap`, `test-auditor`, `adversarial-reviewer`, or `check-contribution-gate.py` in an upstream PR. | Refer only to upstream files, commands, and tests a maintainer can recognize and run. |
| **Blurred verification** | "Thoroughly tested locally; CI should pass." | "`pytest tests/test_ir.py` (159 passed under both `TYPED_POINTERS=0` and `=1`); `flake8` clean. Did not run full Numba integration suite." |
| **Dishonest checklists** | Checking `[x] Docs updated` or `[x] Full CI passed` when neither happened. | Check only boxes you genuinely completed; mark inapplicable items `N/A` or explain briefly. |

## 5. Pre-send voice and evidence check

Verify five things before handing `PR_DESCRIPTION.md` (or a commit/issue draft)
to the human or publishing preflight:

1. **Fact match:** Every file path, symbol name, commit SHA, command, and test
   count matches the *current* `git diff` and observed logs (`TEST_EVIDENCE.md`).
2. **Maintainer perspective:** Could a maintainer unfamiliar with your session
   understand *why* the patch exists in under 60 seconds?
3. **Natural contributor voice:** First-person or direct technical voice ("I
   added...", "This fixes..."), concise, calm, and accountable.
4. **Zero leakage:** No secrets, tokens, private URLs, local host paths
   (`/home/<user>/...`), or private harness jargon.
5. **Preflight compatibility:** If the PR body goes into `PR_DESCRIPTION.md`,
   confirm `scripts/check-publish-preflight.py` finds no secret patterns and
   satisfies any repo-required PR template disclosure.

## Stop conditions

Stop and ask the human if:

- The repository's AI-disclosure or attribution policy is ambiguous or
  restrictive.
- A required PR template check could not be run locally and needs human
  decision before opening a PR.
- You are asked to write an upstream issue or public comment (remember:
  `gh issue create` requires human confirmation; public comments are denied to
  agents).
