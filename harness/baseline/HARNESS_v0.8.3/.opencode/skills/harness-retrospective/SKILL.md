---
name: Harness Retrospective
description: Analyze completed contributions for recurring failures and produce evidence-backed, human-gated harness proposals without changing active state.
---

# Harness Retrospective

Analyze accumulated engineering and research experience — traces, conceptual
memory (`lab/memory/`), reusable instruments (`lab/tools/`), and contribution
outcomes — to propose evidence-backed capability or interpreted-harness
improvements without mutating active state.

Remember AHE Table 3: executable instruments, structured memory, and middleware
typically yield stronger, more transferable gains than additive prompt prose.
Prefer proposing reusable tools (`lab/tools/`), pruning unused/bloated prose,
or genuine capability upgrades alongside falsifiable interpreted-harness edits.

## Preconditions

- At least three completed, abandoned, or failed contribution records, unless a
  human explicitly asks for an early retrospective.
- `harness/history/index.json` is current.
- The baseline or accepted harness version is known.
- The retrospective is not being run immediately after a single frustrating task
  with no other evidence.

## Workflow

### 1. Build the evidence view

Start small, then drill down to raw sanitized traces (Meta-Harness `arXiv:2603.28052`
Table 3 shows summaries alone lose critical diagnostic signal):

1. Read `harness/history/index.json` (or ask Build to run `scripts/query-experience.py overview`, `failures`, `components`, and `pareto`).
2. Read the compact summaries for the relevant task IDs.
3. Drill down into exported trace bundles under `harness/history/traces/<session_id>/` (`summary.json`, `steps.jsonl`, and sanitized raw traces) plus only the event lines and contribution artifacts referenced.
4. Read prior proposals (`PROPOSAL.md`, `PREDICTIONS.json`, `CRITIC_SCREEN.json`) and experiments (`ANALYSIS.json`, `RESULT.md`) for the same component.
5. Read the incumbent instructions, skills, commands, and routing guidance.

Do not load the whole event log or every contribution into one context window.

### 2. Diagnose

For each candidate failure, record:

- Task IDs and event IDs.
- Task type, repository, model, harness version.
- What went wrong.
- How often it happened.
- What was tried.
- Whether it was a harness, model, repository, human-process, or unknown cause.
- The cost: rework, review findings, failed tests, wasted context.

### 3. Check for recurrence

A pattern requires:

- Multiple occurrences, or
- One high-severity failure with a clear structural cause and a human decision to
  act early.

State the count and the denominator. "Often" is not evidence.

### 4. Check history

Search `harness/proposals/` and `harness/experiments/` for the same component and
hypothesis. If a prior candidate failed:

- Do not repeat it unchanged.
- Explain what is materially different.
- Consider that the failure may be model- or repository-specific.

### 5. Form a falsifiable hypothesis

Use the form:

> If we change **component X** in **way Y**, then **observable outcome Z** will
> improve under **conditions C**, because **mechanism M**. It is falsified if
> **observation F**.

### 6. Propose one principal mechanism

- One component, one mechanism.
- At most two files for the first candidate.
- Prefer editing existing text over adding a new file.
- State what is removed or consolidated to offset context cost.
- Label exploratory or exploitative.
- Include a rollback path.

### 7. Plan the evaluation

Use [evaluations/protocols/harness-evolution.md](../../../evaluations/protocols/harness-evolution.md):

- Fixed model and exact ID.
- Fixed cases.
- Baseline vs candidate.
- Hard correctness gates.
- Repetitions, or an explicit exploratory label.
- Holdout separation.
- Cost and context measurement, with `unknown` where unavailable.

### 8. Assess evidence dimensions

For the eventual experiment, define what would count as:

- **Selection**: independent reporting evidence.
- **Activation**: loaded, reached, and carried.
- **Attribution**: isolated change, matched compute, margin beyond variation.
- **Improvement**: transfer beyond the development tasks.

### 9. Write the proposal

Use [templates/harness-proposal.md](../../../templates/harness-proposal.md) and
include all eleven required fields from
[EVOLUTION_PROTOCOL.md](../../../EVOLUTION_PROTOCOL.md).

### 10. Recommend

- **Propose** — evidence is sufficient for a controlled experiment.
- **Defer** — record what evidence is missing and how to collect it.
- **No change** — the incumbent is adequate; do not add complexity.

"No change" is a successful outcome when the evidence does not support a change.

## Hard constraints

- Do not edit active harness files.
- Do not create candidate files in `.opencode/` or overwrite `AGENTS.md`.
- Do not run experiments or apply changes.
- Do not change permissions, evaluation logic, security policy, or history
  integrity rules.
- Do not encode issue-specific hacks or benchmark answers.
- Do not claim activation or improvement without evidence.
- Do not invent token, cost, or timing measurements.
- Human approval is required before any candidate is evaluated or activated.

## Output

A structured proposal in the response, plus (after human authorization to record
it) a directory under `harness/proposals/<proposal_id>/` containing:

```text
PROPOSAL.md
PREDICTIONS.json    AHE falsifiable task-level fix & at-risk regression predictions
candidate/          proposed files, preserving paths
evidence/           referenced summaries, trace pointers, and reports
DIFF.md             unified diff against the incumbent
CRITIC_SCREEN.json  generated by scripts/screen-proposal.py before evaluation
```

Recording a proposal is not activation. Before any controlled evaluation via
`scripts/eval-harness.py`, run `scripts/screen-proposal.py --proposal ... --write`
to screen the diff for leakage, protected-surface edits, edit budget, and context
bloat. After evaluation, run `scripts/analyze-experiment.py --write` to compute
RRSI regularized selection, paired bootstrap CIs, AHE attribution, and
Harness-RSI evidence dimensions for explicit human decision.
