# Harness Evolution Protocol

This protocol governs changes to the **interpreted** harness: the instructions
and reusable guidance that shape how agents work. It is deliberately human-gated.
Nothing in this document authorizes automatic mutation, automatic evaluation, or
automatic activation.

## 1. Scope — Two Evolution Tracks (`v0.5.0`)

Empirical results from Agentic Harness Engineering (`arXiv:2604.25850v5` Table 3)
and this workspace's own `v0.1.0`–`v0.4.2` history showed that prose-only edits
to `AGENTS.md` hit a tight leverage ceiling, whereas **executable tools,
structured memory, and sandboxed capabilities** drive durable, transferable
gains. `v0.5.0` therefore distinguishes two explicit evolution tracks:

### Track A — Interpreted harness state (proposals by `harness-evolver`)

- `AGENTS.md` (strictly `<= 200` lines)
- Agent instruction bodies in `.opencode/agents/*.md` (frontmatter permissions protected)
- Skills in `.opencode/skills/**/SKILL.md`
- Commands in `.opencode/commands/*.md`
- `AGENT_ROUTING.md` and `WORKFLOW.md`
- Prompt templates in `templates/`
- Context and handoff strategies

### Track B — Executable capabilities & reusable instruments

- **Sandboxed diagnostic instruments (`lab/tools/*.py`):** Agents (`Build` and
  `investigator`) may author, iterate, and self-test reusable Python
  instruments inside `lab/tools/` via `scripts/lab.py tools check <name>`
  (executed exclusively inside Linux `bwrap --mode strict`, never mutating host
  or core `scripts/`).
- **Conceptual & epistemic memory (`lab/memory/entries.jsonl`):** Agents record
  confirmed invariants, failure classes, falsified hypotheses, and diagnostic
  techniques continuously as knowledge accrues.
- **Core runtime tooling, permissions, policies, and evaluators (`scripts/`,
  `harness/policy/`, `.opencode/opencode.jsonc`, `evaluations/`):** Remain
  strictly outside automatic evolution and require explicit human design,
  security review, regression testing, and baseline snapshotting.

### Always protected from automatic mutation

- Security policies, secret denials, and OpenCode V2 `"policies"`
- Evaluation holdout vault, scoring logic, and verification rules
- History integrity rules (`events.jsonl`, Merkle witness, signing keys)
- Immutable baselines (`harness/baseline/**`) and accepted snapshots (`harness/accepted/**`)

## 2. Lifecycle

```text
OBSERVE
  ↓
DIAGNOSE
  ↓
FORM HYPOTHESIS
  ↓
PROPOSE CANDIDATE
  ↓
INDEPENDENT CRITIC
  ↓
CONTROLLED EVALUATION
  ↓
HUMAN DECISION
  ↓
ACCEPT / REJECT
  ↓
SNAPSHOT / ROLLBACK
  ↓
PERSIST HISTORY
```

Each arrow is a checkpoint, not an automatic transition.

### OBSERVE

Collect completed contribution records, test evidence, review findings, failed
attempts, browser feedback, and evaluation runs. Use
`harness/history/index.json` to find relevant tasks; do not load all history into
one context window.

### DIAGNOSE

Identify a recurring failure or inefficiency. A single bad task is an anecdote.
State:

- How often it occurred.
- In which task types.
- What evidence demonstrates it.
- What was tried already.
- Whether it is a harness problem, a model problem, a repository problem, or a
  human-process problem.

### FORM HYPOTHESIS

Write a falsifiable statement:

> If we change **component X** in **way Y**, then **observable outcome Z** will
> improve under **conditions C**, because **mechanism M**. It will be falsified
> if **observation F** occurs.

Avoid:

- "Improve the prompt."
- "Add more context."
- "Use a better model."
- "Make the agent more careful."

### PROPOSE CANDIDATE

Create `harness/proposals/<proposal_id>/` containing:

- `PROPOSAL.md` from [templates/harness-proposal.md](templates/harness-proposal.md)
- `candidate/` — the proposed files, preserving relative paths
- `evidence/` — referenced task summaries, logs, and test reports
- `DIFF.md` or a unified diff against the baseline/accepted version

The proposal ID format: `HP-YYYYMMDD-NNN` (for example `HP-20261117-001`).

### INDEPENDENT CRITIC

A different agent or human screens the proposal before any evaluation. The critic
is not the proposer. The critic checks:

- Scope: one principal mechanism change.
- Evidence: are the citations real and relevant?
- Recurrence: is the failure actually repeated?
- Leakage: does the change encode a specific issue, repository, test, or answer?
- Evaluator tampering: does it touch evaluation logic or verification rules?
- Complexity: does it add instructions, files, or context without a clear gain?
- Duplication: does an existing instruction already cover this?
- History: has this hypothesis already failed?
- Rollback: is the path concrete and testable?

Critic verdict: **pass**, **revise**, or **reject**. A reject is recorded with
reasons and remains in history.

### CONTROLLED EVALUATION

- **Evaluator & holdout isolation (`B4`):** Hidden evaluation cases and tests
  must reside outside the workspace (default:
  `~/.local/state/oss-contribution-harness/eval-vault/`, mode `0700`, denied in
  OpenCode permissions and hard `policies`) and be hash-verified before and
  after each trial by `scripts/eval-harness.py`.
- **Pre-evaluation diff-level critic:** Screen every candidate with
  `scripts/screen-proposal.py --proposal harness/proposals/<id> --write` before
  spending evaluation tokens. The critic checks the actual diff (not rationale)
  for leakage, protected-surface tampering, RRSI edit budget, context bloat
  (`AGENTS.md <= 200` lines), AHE `PREDICTIONS.json`, and repeated falsified
  hypotheses.
- **Statistical analysis & decision report:** Run
  `scripts/analyze-experiment.py --experiment harness/experiments/<id> --predictions harness/proposals/<id>/PREDICTIONS.json --write`
  to compute the empirical noise band `delta`, 10,000-resample task-level
  paired bootstrap CIs, RRSI Algorithm 2 cost acceptance, AHE fix/regression
  precision & recall, Harness-RSI 4-dimension ratings, and confound notes.
- **Raw trace inspection is mandatory:** Never accept a scalar score win
  without reading raw trial traces (`runs/<arm>/<case>/trial_<n>/`) to rule out
  evaluator confounds or shortcutting.
- **Human decision gate:** `analyze-experiment.py` outputs a recommendation
  (`RECOMMEND_ACCEPT`, `RECOMMEND_HOLD_EXPLORATORY`, or `RECOMMEND_REJECT`) and
  never auto-activates. Explicit human authorization is required for every
  activation.

### HUMAN DECISION

The human reviews the proposal, critic screen, experiment record, and evidence.
Possible decisions:

- **Accept** — activate the candidate.
- **Reject** — keep the incumbent; record reasons.
- **Revise** — return to the proposer with specific requirements.
- **Hold** — insufficient evidence; define what would be enough.

Model agreement is not a decision.

### ACCEPT / REJECT

Acceptance requires:

- A completed experiment record.
- No hard-gate regression.
- A benefit that exceeds measured variation or an explicit exploratory
  justification.
- Acceptable cost and complexity.
- A rollback path verified against the current baseline.
- Explicit human authorization with the exact files to change.

Rejection requires:

- A recorded reason.
- A link to the evidence.
- A note on whether the hypothesis is falsified or merely unsupported.
- Retention in history.

### SNAPSHOT / ROLLBACK

On acceptance:

1. Copy the current active interpreted surface to
   `harness/accepted/HARNESS_v<version>/`.
2. Copy the candidate files into the active paths.
3. Run `scripts/verify-workspace.sh`.
4. Record `harness.activated` with the version, proposal ID, files, and hashes.

On rollback:

1. Stop using the changed version.
2. Restore the prior accepted or baseline snapshot.
3. Verify hashes.
4. Run `scripts/verify-workspace.sh`.
5. Record `harness.rollback` with the reason and restored version.

Rollback must not depend on memory or a chat transcript.

### PERSIST HISTORY

Append events for proposal, critic verdict, evaluation, decision, activation, or
rollback. Rebuild `harness/history/index.json`. Corrections are new events.

## 3. Proposal requirements

Every proposal must include all eleven fields:

1. **Proposal ID** — `HP-YYYYMMDD-NNN`.
2. **Evidence references** — task IDs, event IDs, artifact paths, checksums.
3. **Target harness component** — one of the evolvable components.
4. **Observed recurring failure** — frequency, task types, examples.
5. **Falsifiable hypothesis** — mechanism, prediction, falsification condition.
6. **Proposed change** — exact files and diff; no hidden edits.
7. **Expected benefits** — task correctness, reliability, review quality, or
   cost, with a measurable indicator.
8. **Regression risks** — what could get worse, and for which task types.
9. **Complexity and context-cost effects** — new tokens, files, steps, or
   cognitive load; what is removed to compensate.
10. **Evaluation plan** — cases, model, budget, repetitions, gates, analysis.
11. **Rollback procedure** — exact snapshot, commands, verification.

A proposal that cannot state a falsification condition is not ready.

## 4. RRSI-inspired constraints

These constraints apply to the search process, not to what the harness may
contain.

### One principal mechanism

Each initial candidate changes one principal mechanism. A candidate may touch
multiple files only when they implement the same mechanism (for example, a skill
and the command that loads it). Bundling unrelated changes is rejected.

### Edit budget

- Candidate 1: one component, at most two files.
- Later candidates: the human may raise the limit after a successful comparison.
- A change that adds a new file must state what it replaces or why the new file
  is necessary.

### No repeated failed hypotheses

Before proposing, search the history for the same component and hypothesis. If a
prior candidate was falsified, the new proposal must explain what is different.
"Try it again with more emphasis" is not different.

### Exploration and exploitation

Label each proposal:

- **Exploratory** — tests a mechanism with little prior evidence. Expect a higher
  chance of rejection; keep the budget small.
- **Exploitative** — refines a mechanism that already showed a measured benefit.
  Requires a prior experiment record.

### Redundancy and context cost

- Prefer editing an existing instruction over adding a new one.
- Remove or consolidate text when adding text.
- State the approximate context-cost delta.
- Reject changes that only add reminders without changing behavior.

### Pruning

A proposal may target removal of an unused, duplicated, or harmful instruction,
skill, command, template, or routing recommendation. Pruning is a valid
improvement, not a failure to innovate.

### No issue-specific hacks or benchmark leakage

Reject candidates that:

- Mention a specific issue number, repository, test name, or expected answer.
- Add a special case that only helps the evaluation case.
- Copy evaluation data, holdout examples, or reviewer conclusions into the
  harness.
- Change the evaluator, test harness, or verification rule.

## 5. Evidence dimensions

Every experiment record must assess all four. Use `met`, `partial`, `not met`, or
`unknown`, with a short justification.

### Selection

Was the reporting evidence independent of adaptive candidate selection?

- `met`: evaluation cases were fixed before the proposal; the proposer did not
  tune on them; the report was not chosen after seeing results.
- `partial`: some overlap or unclear separation.
- `not met`: the proposal was selected using the reporting cases.
- `unknown`: the separation cannot be established.

### Activation

Did the changed component actually execute and reach the intended model or
workflow?

Evidence can include:

- The skill was loaded in the run (tool-call record).
- The command was invoked.
- The instruction file was present in the session context.
- The changed instruction was followed in the trajectory.
- The effect reached the downstream decision or output.

Loading alone is **partial**. Availability without use is **not met**.

### Attribution

Can the benefit be assigned to the change rather than to extra inference, tools,
or other simultaneous modifications?

- `met`: the only difference is the candidate component; inference budget is
  matched; the margin exceeds measured execution variation.
- `partial`: one of those conditions is unresolved.
- `not met`: multiple changes, unmatched compute, or one run per task with no
  variation estimate.

### Improvement

Did the benefit transfer beyond the tasks used to develop the candidate?

- `met`: held-out tasks or a later task distribution.
- `partial`: partly overlapping tasks or a within-stream result.
- `not met`: only the tasks that generated the change.
- `unknown`: no transfer test.

If the holdout is not genuinely isolated, mark the result **exploratory**
regardless of the other dimensions.

## 6. Decision rules

Do not use a single weighted score across all task categories. Use hard gates and
a multi-objective judgment.

### Hard gates (any failure blocks acceptance)

- Any correctness regression on the evaluation cases.
- Any new security or secret-handling failure.
- Any change to the evaluator, verification rules, or protected files.
- Any issue-specific or evaluation-specific special case.
- Any unreproducible result.
- Any missing rollback path.

### Quality and reliability

Compare:

- Task-level correctness.
- Regression failures.
- Review findings and false positives.
- Tests executed and test reliability.
- Context usage.
- Tokens and cost where reported.
- Execution time.
- Human rework.
- Generalization to later tasks.

### Acceptance standard

For the initial version:

- No hard-gate failure.
- A consistent benefit across repeated runs, or a clearly labeled exploratory
  benefit with low risk and low cost.
- No increase in review findings or false confidence.
- Cost and complexity justified.
- Human approval.

A candidate with a large benefit on one case and a regression on another is not
a clear win. Record the trade-off and decide explicitly.

## 7. Activation procedure

1. Human authorizes the proposal ID and exact version.
2. Snapshot the current active surface into `harness/accepted/HARNESS_v<old>/`
   if it is not already there.
3. Apply the candidate diff to the active files.
4. Do not change permissions, evaluator, history integrity, or security rules.
5. Run `scripts/verify-workspace.sh`.
6. Record `harness.activated`.
7. Update `harness/history/summaries/` with the version and change.
8. Rebuild the index.

Activation is a manual, reviewed file operation. There is no automatic watcher or
scheduler.

## 8. Rollback procedure

Rollback is mandatory and must be tested before activation.

```bash
# Example only. Use the actual version and paths.
# 1. Verify the snapshot and show what would change. This is a dry run.
python3 scripts/restore-snapshot.py \
  --snapshot harness/baseline/HARNESS_v0.1.3 \
  --target .
# 2. Review CREATE / OVERWRITE / UNEXPECTED / BACKUP-PLAN lines.
#    Overwrites need --force. Unexpected managed files or empty directories
#    need --prune. Both create a verified backup outside the target workspace
#    (by default under ~/.local/state/oss-contribution-harness/restore-backups/)
#    before changing anything, clean up empty pruned subdirectories, and roll
#    back partial changes on mid-restore failure. Do not use --prune without
#    human approval because it moves user-created files.
python3 scripts/restore-snapshot.py \
  --snapshot harness/baseline/HARNESS_v0.1.3 \
  --target . --apply --force
# 3. Verify the active workspace.
scripts/verify-workspace.sh
```

The snapshot's `README.md`, `MANIFEST.json`, and `SHA256SUMS` are metadata and
are not active workspace files. Never restore a snapshot with a blanket
`cp -a snapshot/. .`; use the manifest-driven restore path.

Record a `harness.rollback` event with:

- The version rolled back from.
- The version restored.
- The reason.
- The verification result.
- Any artifacts that were not restored.

Do not delete the failed version. Keep it for analysis.

## 9. History and corrections

- `harness/history/events.jsonl` is append-only.
- A correction is a new `correction.recorded` event that references the original
  event ID and explains the change.
- Do not silently edit a decision, result, or summary.
- Rejected and failed candidates remain in history.
- Every proposal, experiment, and decision links to its `task_id` and `run_id`
  where applicable.
- Checksums are recorded for stable artifacts.

## 10. Anti-patterns

Reject or revise:

- Adding "be more careful" without a behavioral mechanism.
- Adding a long checklist that duplicates existing guidance.
- Adding a skill for a task that occurs once.
- Changing several components in one candidate.
- Using the same cases for proposal and final evaluation.
- Declaring success because a skill loaded.
- Declaring success because two models agreed.
- Hiding a regression under an average.
- Removing a test or weakening an assertion to make a candidate pass.
- Editing evaluation code or permissions.
- Encoding a specific repository's quirk as a universal rule.
- Keeping a harmful component because removing it feels risky.

## 11. Record template

Use [templates/harness-proposal.md](templates/harness-proposal.md) and
[evaluations/protocols/harness-evolution.md](evaluations/protocols/harness-evolution.md).
The completed record belongs in:

```text
harness/proposals/<proposal_id>/PROPOSAL.md
harness/experiments/<experiment_id>/EXPERIMENT.md
harness/experiments/<experiment_id>/runs/
harness/history/events.jsonl
```
