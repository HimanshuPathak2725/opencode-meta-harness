# Contributions

One directory per contribution, containing the evidence needed to reconstruct the
work without the original chat.

## Layout

```text
contributions/
├── active/
│   └── <owner>__<repo>/
│       └── <issue>-<slug>/
│           ├── task-manifest.json
│           ├── ISSUE_BRIEF.md
│           ├── REPOSITORY_CONTEXT.md
│           ├── IMPLEMENTATION_SPEC.md
│           ├── TEST_EVIDENCE.md
│           ├── REVIEW_FINDINGS.md
│           ├── PR_DESCRIPTION.md
│           ├── BROWSER_HANDOFF.md      (if used)
│           ├── artifacts/              patches, logs, screenshots
│           └── runs/                   per-run raw evidence
└── archive/
    └── <owner>__<repo>/<issue>-<slug>/
```

Create a package with:

```bash
scripts/new-contribution.sh <owner>/<repo> <issue-number> <short-slug>
```

## Status values

Use these in `task-manifest.json`:

- `investigation`
- `qualified`
- `planned`
- `implementing`
- `verifying`
- `review`
- `submitted`
- `merged`
- `closed`
- `abandoned`

Update the status as the task progresses. The event log records transitions; the
manifest reflects the current state.

## Required evidence

At minimum, a completed contribution has:

- Task manifest with exact repository, base commit, issue, agents, and model IDs.
- Issue brief with acceptance criteria and duplicate search.
- Repository context with execution path and source references.
- Implementation spec.
- Patch/diff artifact with a checksum.
- Test evidence with exact commands and results.
- Review findings with dispositions.
- PR description.
- Final disposition.
- A compact summary in `harness/history/summaries/`.
- Events in `harness/history/events.jsonl`.

A contribution can be abandoned with less, but it still needs a reason and an
event. Failed work is useful evidence.

## Artifact rules

- Store raw logs under `artifacts/` or `runs/`; do not paste them into every
  document.
- Use relative paths from the contribution directory.
- Record SHA-256 for stable artifacts when appending events.
- Do not store secrets, credentials, tokens, private keys, customer data, or
  unapproved private source.
- If an artifact is too large to keep, record its path, hash, and how to
  regenerate it. Do not pretend it exists locally.
- Sanitize browser handoffs before they enter the package.

## Archive

Move a contribution to `archive/` only when:

- The PR is merged or closed, or the task is abandoned.
- The evidence is complete enough to learn from.
- A human confirms the move.

Archiving is a move, not a deletion. Record an `contribution.archived` event with
the old and new paths.

## Naming

- `<owner>__<repo>`: owner and repository, double underscore.
- `<issue>-<slug>`: issue number and a short lowercase slug.
- No spaces, uppercase, or secret information in paths.

## What not to put here

- Upstream clones (use `repositories/`).
- Git worktrees (use `worktrees/`).
- Harness proposals (use `harness/proposals/`).
- Evaluation runs (use `evaluations/runs/`).
- Global notes that are not tied to a task (use the top-level docs).
