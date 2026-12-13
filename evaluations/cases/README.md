# Evaluation Cases

Cases are reusable, controlled tasks. A case is more than an issue link: it
includes the base commit, prompt, acceptance criteria, hidden verification, and
provenance.

## Case types

1. **Comprehension** — explain architecture/execution path with source
   references.
2. **Bug fix** — produce a minimal patch with a regression test.
3. **Code review** — find known defects in a patch without rewriting it.

Start with a small set. Do not create dozens of cases before the first protocol
works.

## Case record

Create `cases/<case_id>/CASE.md`:

```text
Case ID:
Type:
Repository:
Public URL:
Base commit:
Issue/reference:
Prompt:
Acceptance criteria:
Hidden verification:
  - tests or answer key
  - pass/fail rule
Known confounds:
Contamination notes:
Created by/date:
Protocol version:
```

Store hidden tests, reference patches, and answer keys outside the model-visible
workspace. Do not place them in `repositories/` or `worktrees/`.

## Selection rules

- Prefer real issues that were fixed upstream.
- Use the base commit before the fix.
- Do not use a case the proposer has already tuned on for the final decision.
- Keep at least one reporting case the proposer has not seen.
- For transfer, use a different repository or task type.
- Record any overlap between development, reporting, and transfer cases.

## Contamination

A case is contaminated if:

- The fix, hidden test, or answer key is in the model's accessible workspace.
- The prompt contains the expected answer.
- The case was used to write the candidate and also used as reporting evidence
  without disclosure.
- The model can retrieve the upstream fix from the network.
- A previous run's output remains in the session or workspace.

Contaminated cases are still useful for debugging, but not for an improvement
claim.

## Case manifest

Use [templates/task-manifest.json](../../templates/task-manifest.json) for the
provenance fields, with `case_type` added in the case record. The run record in
[protocols/model-comparison.md](../protocols/model-comparison.md#10-run-record)
captures the actual execution.

## Initial recommendation

Build the first cases from contributions that are already complete:

- One comprehension case from a repository you know.
- One bug-fix case with a known upstream patch and hidden test.
- One review case with known findings.

Do not start a model comparison until the cases have a clear pass/fail rule and
the hidden verification runs reliably.
