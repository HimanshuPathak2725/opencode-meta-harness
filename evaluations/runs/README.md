# Evaluation Runs

Raw run evidence lives here. A run is one model/harness arm on one case under the
protocol.

## Layout

```text
runs/<run_id>/
├── RUN.json          machine-readable record
├── PROMPT.md         exact prompt
├── PERMISSIONS.json  permission snapshot or hash
├── transcript.md     full or exported session transcript
├── patch.diff        produced patch, if any
├── test-output.txt   raw test output, if any
├── SCORE.md          independent scoring
└── artifacts/        other evidence
```

## Naming

`run-YYYYMMDD-NNN` for model comparisons.
`exrun-YYYYMMDD-NNN` for harness experiments.

Include the case and arm in `RUN.json`, not only in the directory name.

## Rules

- One fresh session per run.
- Record exact model/provider ID and variant.
- Record harness version and hash.
- Record case ID and base commit.
- Record the budget and whether it was hit.
- Save raw output; do not rewrite it after scoring.
- Score independently of the model under test.
- Mark unavailable measurements `unknown`.
- Do not store secrets or private source.
- Do not select runs after seeing outcomes without recording the selection.

## Retention

Keep completed and failed runs. A failed run is evidence about reliability.
Deleting a run requires human authorization and a recorded reason.

## Linking

Reference runs from:

- `harness/history/events.jsonl` (`model.evaluation.*`,
  `harness.experiment.*`).
- `harness/experiments/<experiment_id>/`.
- The relevant contribution package, if the run used a real contribution case.

Include a checksum for `RUN.json` and any large artifacts when recording an
event.
