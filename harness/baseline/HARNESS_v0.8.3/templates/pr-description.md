# Pull Request Description

<!--
Follow `.opencode/skills/candor/SKILL.md`.
Adapt to the target repository's `.github/pull_request_template.md` and house
style. Delete unused headings; scale length to the change; keep private harness
jargon (`ISSUE_BRIEF.md`, `bwrap`, `test-auditor`, etc.) out of upstream prose.
-->

## Title

`<concise imperative title matching repo convention>`

## Body

Fixes #`{{ISSUE_NUMBER}}` (adjust or remove if no issue exists).

State the concrete problem and why it matters in 2–4 plain sentences.

Describe what changed (specific files/functions/invariants) and any non-obvious
design trade-off or alternative you rejected.

### Verification

- Exact command(s) run after the final edit, with observed pass/fail/skip counts
  and relevant flags/environment.
- Note honestly what was *not* run locally (if anything).

### Notes / AI disclosure

- Call out deliberate non-goals, subtle risks, or reviewer questions only if
  meaningful.
- Include any repository-required AI tool-use disclosure concisely and factually.
