# Task Summaries

One compact summary per completed or abandoned task:

```text
summaries/<task_id>.md
```

Use [templates/retrospective.md](../../../templates/retrospective.md). Keep it
short enough to read in one context window.

## Include

- Task ID, repository, issue, base commit.
- Harness version and model/provider IDs.
- Final disposition.
- What worked and what failed.
- Recurrence evidence with task IDs.
- Measurements or `unknown`.
- Links to full artifacts.
- Candidate harness improvements, or **No change**.

## Exclude

- Full logs and diffs (reference them).
- Secrets, credentials, private source, customer data.
- Speculation presented as fact.
- A rewritten version of a past decision.

Summaries are derived from the event log and contribution package. If a summary
and the underlying evidence disagree, the evidence wins; record a
`correction.recorded` event and fix the summary.
