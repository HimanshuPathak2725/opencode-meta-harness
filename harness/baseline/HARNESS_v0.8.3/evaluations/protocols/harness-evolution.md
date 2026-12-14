# Protocol: Harness Evolution Evaluation

## 1. Purpose

Determine whether an interpreted-harness change improves outcomes under a fixed
base model and fixed evaluation conditions. The output is evidence for a human
decision, not an automatic admission.

## 2. Non-goals

- Evaluating a model.
- Optimizing executable code, permissions, or evaluation logic.
- Running an autonomous search loop.
- Declaring a winner from a single task.
- Turning one repository's quirk into a universal rule.

## 3. Variables

### Fixed

- Base model: provider, exact ID, variant, and settings.
- OpenCode version.
- Evaluation cases and their base commits.
- Task prompts and acceptance criteria.
- Permissions and tool availability.
- Execution and inference budget.
- Evaluator, hidden tests, and scoring rules.
- Environment, dependencies, and time limits.
- Reporting and selection rules.

### Variable

- Exactly one interpreted harness component, or one coherent mechanism spanning
  at most two files.

If two components change, the experiment answers a bundle question, not a
component question. Do not attribute the result to one component.

## 4. Candidate preparation

Before any run:

1. The proposal exists under `harness/proposals/<proposal_id>/` and includes all
   eleven required fields.
2. The candidate files preserve relative paths under `candidate/`.
3. A unified diff against the incumbent is stored in `DIFF.md`.
4. The proposal has an independent critic screen.
5. The evaluator and cases are hash-checked and unchanged.
6. A rollback snapshot exists and its hashes verify.
7. The human authorizes the experiment (not activation).

A proposal without a falsification condition or rollback path is not eligible.

## 5. Case selection

Use cases that are representative of the failure the proposal addresses, but do
not let the proposal encode the cases.

### Development cases

- Used to diagnose the failure and shape the candidate.
- May be visible to the proposer.
- Not sufficient for an improvement claim.

### Reporting cases

- Held out before the candidate is written.
- Not visible to the proposer during proposal formation.
- Fixed before the experiment starts.
- Used for the decision.

### Transfer cases

- A later task distribution, a different repository, or a different task type
  that the candidate was not tuned on.
- Used for the **Improvement** dimension.

If reporting and development cases overlap, mark the result **exploratory**.

### Case record

Each case includes:

- Case ID and task type.
- Repository and exact base commit.
- Issue/prompt and acceptance criteria.
- Hidden tests or reference findings.
- A clear pass/fail rule.
- Known confounds.
- Contamination notes.

## 6. Experiment layout

```text
harness/experiments/<experiment_id>/
├── EXPERIMENT.md
├── baseline/
│   ├── HARNESS_v<version>/       snapshot or reference
│   └── runs/
├── candidate/
│   ├── HARNESS_v<version>/       candidate snapshot
│   └── runs/
├── cases/
│   └── <case_id>/
│       ├── CASE.md
│       ├── prompt.md
│       └── hidden/
├── runs/                         consolidated run records
└── RESULT.md
```

Do not place hidden tests or reference answers inside the model-visible
workspace. In `v0.3.0+`, holdout cases live externally under
`~/.local/state/oss-contribution-harness/eval-vault/` (`0700`, SHA-256 pinned in
`VAULT_MANIFEST.json`) and `scripts/eval-harness.py` executes every OpenCode
trial inside a Linux `bwrap` kernel namespace (`opencode-eval` mode: vault,
witness, signing keys, the host workspace root, host secrets, and host `opencode.db`
masked; nested `AGENTS.md`/`opencode.json*` quarantined to 0 bytes) and every
hidden verifier inside `bwrap` `strict` mode (`--unshare-net`, read-only host
`/`, empty `/home`).

## 7. Execution

For each case, run baseline and candidate under matched conditions:

- Same model and exact ID.
- Same prompt and acceptance criteria.
- Same permissions and tools.
- Same budget.
- Same environment and dependency state.
- Same evaluator version.
- Same number of repetitions.

Run order can affect results (caching, rate limits, fatigue). Record the order.
Where feasible, alternate or randomize.

A fresh session per run is required. Do not let a candidate session see the
baseline's answer.

## 8. Hard gates

Any failure blocks acceptance:

- Correctness regression on a reporting case.
- Hidden regression test failure.
- New security or secret-handling failure.
- Test weakening, deletion, or skip.
- Unrelated scope creep.
- Change to evaluator, verification rules, or protected files.
- Issue-specific or benchmark-specific special case.
- Missing or unverifiable rollback.
- Irreproducible result.

Hard gates are evaluated before quality, cost, or preference comparisons.

## 9. Measurements

Record per case and per arm:

### Correctness

- Hard-gate pass/fail.
- Hidden test results.
- Regression suite results.
- Patch scope.
- Test quality.

### Review quality

- Findings found / findings present.
- False positives.
- Severity calibration.
- Missing-test findings.
- Unsupported claims.

### Resource use

- Wall-clock time.
- Model steps or tool calls.
- Input/output tokens, if reported.
- Cost, if reported.
- Context size, if measurable.
- Human rework minutes.

### Reliability

- Repeated-run consistency.
- Failure modes.
- Rate-limit or infrastructure failures.
- Order effects.

Unavailable values are `unknown`. Do not infer them from unrelated numbers.

## 10. Activation evidence

For an interpreted change, record:

- **Available** — the file was present in the session context or skill catalogue.
- **Reached** — the skill/command/instruction was actually loaded or the changed
  path was executed.
- **Carried** — the effect reached the intended decision or output, e.g. the
  trajectory followed the new procedure or the output changed in the predicted
  way.

Evidence sources:

- OpenCode session transcript / tool-call log.
- Skill load records.
- Command invocation records.
- Instruction presence in the session context.
- Human review of trajectory adherence.
- Output diff attributable to the change.

A skill being discoverable is **not** activation evidence. A skill loaded but not
followed is **partial**. A change present but never reached is **not met**.

## 11. Attribution

To attribute a change:

- Isolate it: only one component differs.
- Control inference resources: same calls, turns, tokens or budget; if tokens are
  unmatched, state it and consider whether the gain could be explained by extra
  inference.
- Measure variation: repeated runs of the frozen baseline and candidate, or a
  paired analysis over cases.
- Use the pre-change state or an ablation as the reference.
- Do not change the evaluator, tools, model, or decoding settings.

If any condition is unresolved, mark Attribution `partial` or `not met`.

## 12. Improvement

Test transfer:

- Held-out tasks fixed before the candidate.
- A different repository or task type.
- A later task stream not used for tuning.
- Earlier capabilities retained after the change.

If the holdout is not genuinely isolated, mark the result **exploratory** even if
the development cases improved.

## 13. Analysis and decision

Do not use a single universal weighted score.

### Step 1 — Hard gates

Reject any candidate with a hard-gate failure, regardless of average gain.

### Step 2 — Per-case comparison

Report baseline and candidate outcomes case by case. Show the distribution, not
only the mean.

### Step 3 — Multi-objective judgment

Consider:

- Correctness and reliability.
- Review quality and false confidence.
- Context and inference cost.
- Human rework.
- Complexity and maintainability.
- Generalization.

### Step 4 — Human decision

Accept only if:

- No hard-gate failure.
- A consistent benefit across repeated runs, or a clearly labeled exploratory
  benefit with low risk and low cost.
- No increase in review findings or false confidence.
- Cost and complexity justified.
- Rollback verified.
- Human authorization.

Reject, revise, or hold otherwise. Record the reason.

## 14. Experiment record

`EXPERIMENT.md` includes:

- Proposal ID and hypothesis.
- Incumbent and candidate versions/hashes.
- Model provider/ID/variant.
- OpenCode version and environment.
- Cases and holdout status.
- Budget and repetitions.
- Run order.
- Hard-gate results.
- Per-case measurements.
- Evidence dimensions.
- Cost/complexity.
- Recommendation.

Example `RUN.json`:

```json
{
  "schema_version": "1.0.0",
  "run_id": "exrun-YYYYMMDD-NNN",
  "experiment_id": "EX-YYYYMMDD-NNN",
  "arm": "baseline|candidate",
  "model": {
    "provider": "opencode",
    "id": "<exact-id>",
    "variant": null,
    "status": "verified"
  },
  "harness_version": "0.1.0",
  "harness_hash": "<sha256>",
  "case_id": "<case>",
  "base_commit": "<sha>",
  "prompt_sha256": "<sha256>",
  "budget": {
    "wall_clock_seconds": 0,
    "max_steps": 0,
    "max_output_tokens": null
  },
  "outcome": {
    "hard_gate_passed": null,
    "summary": ""
  },
  "measurements": {
    "tokens_input": {"value": null, "status": "unknown"},
    "tokens_output": {"value": null, "status": "unknown"},
    "cost_usd": {"value": null, "status": "unknown"},
    "wall_clock_seconds": {"value": null, "status": "unknown"},
    "human_rework_minutes": {"value": null, "status": "unknown"}
  },
  "activation": {
    "available": null,
    "reached": null,
    "carried": null,
    "evidence": []
  },
  "artifacts": {
    "transcript": "transcript.md",
    "patch": null,
    "test_output": null
  }
}
```

## 15. Activation and rollback

Activation follows `EVOLUTION_PROTOCOL.md`:

1. Human authorizes the proposal and version.
2. Snapshot the current active surface.
3. Apply the candidate diff.
4. Run `scripts/verify-workspace.sh`.
5. Record `harness.activated`.

Rollback:

1. Restore the prior snapshot.
2. Verify hashes.
3. Run `scripts/verify-workspace.sh`.
4. Record `harness.rollback`.

## 16. Stop rules

Stop and ask a human when:

- The candidate touches a protected file.
- The evaluator or cases changed.
- A hard gate fails.
- The model or provider changed mid-experiment.
- The holdout is contaminated.
- Runs are being selected after seeing results.
- The budget is exceeded.
- The result depends on one case.
- The candidate encodes a specific issue or answer.
