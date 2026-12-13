# Evaluations

Evidence for two separate questions:

1. **Model evaluation** — which free OpenCode model performs better on a task
   type under a fixed harness?
2. **Harness evaluation** — does a proposed interpreted-harness change improve
   outcomes under a fixed model and fixed evaluation?

These are not the same experiment. Do not compare two models under two different
harness versions and attribute the difference to either one.

## Layout

```text
evaluations/
├── protocols/
│   ├── model-comparison.md
│   └── harness-evolution.md
├── cases/
│   └── README.md
└── runs/
    └── README.md
```

## Core rules

- Fix every variable except the one under study.
- Use representative tasks, not a single convenient issue.
- Record exact provider/model IDs, dates, harness versions, and base commits.
- Separate development cases from final evaluation cases.
- Repeated runs where feasible; otherwise label results **exploratory**.
- Use hard correctness gates before quality or cost comparisons.
- Do not use a single universal weighted score across all task categories.
- Do not let a candidate modify evaluation code, cases, or verification rules.
- Record unavailable measurements as `unknown`.
- Check provider privacy and retention terms before sending repository code.

## Measurement vocabulary

For each measurement, record either a value with a source, or:

```json
{ "value": null, "status": "unknown" }
```

Allowed statuses: `measured`, `reported`, `estimated`, `unknown`.

Do not infer token counts from character counts unless you label the result
`estimated` and explain the method.

## Reporting

Every run references:

- Experiment/run ID.
- Protocol version.
- Harness version and hash.
- Model provider/ID/variant.
- Task case and base commit.
- Prompt and permission configuration hashes.
- Raw output/artifact paths.
- Outcome and measurements.
- Evidence dimensions where relevant.

A result without provenance is an anecdote.
