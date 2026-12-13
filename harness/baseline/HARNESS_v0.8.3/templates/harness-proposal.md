# Harness Proposal

- **Proposal ID:** `HP-YYYYMMDD-NNN`
- **Status:** draft / critic review / experiment / human decision / accepted / rejected
- **Proposer:** `harness-evolver` (or human)
- **Date:** `{{CREATED_AT}}`
- **Incumbent harness version:** `{{HARNESS_VERSION}}`
- **Proposal class:** exploratory / exploitative
- **Recommendation:** propose / defer / no change
- **Originating task IDs:**
- **Originating run IDs:**

## 1. Evidence references

| Evidence | Type | Path/event ID | Checksum | What it shows |
|---|---|---|---|---|
| | task summary | | | |
| | event | | | |
| | test evidence | | | |
| | review finding | | | |

## 2. Target harness component

- Component: AGENTS.md / agent instruction / skill / command / routing guidance /
  prompt template / context strategy
- Files:
- Why this component:

## 3. Observed recurring failure

- Description:
- Occurrences:
- Task types/repositories:
- Denominator:
- Cost (rework, review findings, failed tests, context):
- What was already tried:
- Why this is a harness problem rather than model/repository/human:

## 4. Falsifiable hypothesis

> If we change **<component>** in **<way>**, then **<observable outcome>** will
> improve under **<conditions>**, because **<mechanism>**.

**Falsified if:**

**Measured indicator:**

**AHE `PREDICTIONS.json` fields:**
- `hypothesis_id`:
- `target_component`:
- `predicted_fixes`: `[]`
- `predicted_at_risk_regressions`: `[]`
- `rollback_snapshot`:

## 5. Proposed change

Describe one principal mechanism. Include the exact diff or file paths.

```diff
<diff against incumbent>
```

What is removed or consolidated to offset added context:

## 6. Expected benefits

| Benefit | Indicator | Current baseline | Expected candidate |
|---|---|---|---|
| | | | |

Do not invent numbers. Use `unknown` where baseline is unavailable.

## 7. Regression risks

| Risk | Affected task types | Likelihood | Impact | Mitigation |
|---|---|---|---|---|
| | | | | |

## 8. Complexity and context cost

- New files:
- New instructions/tokens (estimate):
- New steps or tool calls:
- Maintenance burden:
- Removed/consolidated content:
- Why the benefit justifies the cost:

## 9. Evaluation plan

- Protocol: `evaluations/protocols/harness-evolution.md`
- Fixed model/provider/ID:
- Fixed cases:
- Baseline version:
- Candidate version:
- Repetitions:
- Hard correctness gates:
- Quality/reliability measures:
- Cost measures:
- Holdout separation:
- Exploratory label if isolation is imperfect:
- Stop rule:

## 10. Evidence dimensions

| Dimension | Assessment | Evidence | Unknowns |
|---|---|---|---|
| Selection | met/partial/not met/unknown | | |
| Activation | met/partial/not met/unknown | | |
| Attribution | met/partial/not met/unknown | | |
| Improvement | met/partial/not met/unknown | | |

## 11. Rollback procedure

- Restore from:
- Exact files:
- Verification command:
- Expected hashes:
- Data/artifacts preserved:

## Critic screen

- Critic:
- Date:
- Scope check:
- Evidence check:
- Leakage check:
- Evaluator-tampering check:
- Duplication/history check:
- Rollback check:
- Verdict: pass / revise / reject
- Reasons:

## Human decision

- Decision: accept / reject / revise / hold
- Decided by:
- Date:
- Conditions:
- Activation version:
- Rollback verified: yes/no

## History

| Date | Event | Actor | Note |
|---|---|---|---|
| | | | |
