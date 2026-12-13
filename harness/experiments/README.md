# Experiments

Each controlled harness comparison gets one directory:

```text
experiments/<experiment_id>/
├── EXPERIMENT.md     design, cases, model, budget, gates
├── baseline/         reference to the baseline version and run outputs
├── candidate/        reference to the candidate version and run outputs
├── runs/             raw run records
└── RESULT.md         measurements, evidence dimensions, recommendation
```

## Requirements

- Fixed base model/provider and exact model ID.
- Fixed cases, prompts, permissions, and budget.
- Baseline and candidate evaluated under the same conditions.
- Hard correctness gates before quality comparison.
- Repeated runs where feasible; otherwise label **exploratory**.
- Candidate cannot modify the evaluator or verification rules.
- Record context/token/cost usage where available; mark unavailable values
  `unknown`.
- No single universal weighted score across all task categories.

## Naming

`EX-YYYYMMDD-NNN`

## Output

`RESULT.md` includes:

- Raw measurements.
- Per-case outcomes.
- Hard-gate results.
- Selection / Activation / Attribution / Improvement assessments.
- Regression and cost analysis.
- Recommendation: accept, reject, revise, or hold.

The experiment record is evidence for a human decision. It is not the decision.
