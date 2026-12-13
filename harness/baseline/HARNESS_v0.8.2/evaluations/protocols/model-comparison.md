# Protocol: Free-Model Comparison

## 1. Purpose

Compare free OpenCode models on representative open-source engineering tasks
while keeping the harness fixed. The output is task-type-specific evidence, not a
universal leaderboard.

## 2. Non-goals

- Proving one model is universally best.
- Comparing models while also changing the harness.
- Training or fine-tuning a model.
- Sending non-public code to a provider without approval.
- Claiming statistical significance from a handful of runs.

## 3. Variables

### Fixed

- Harness version and hash.
- Repository and exact base commit.
- Task prompt and acceptance criteria.
- Agent instructions and permissions.
- Tool availability.
- Execution and inference budget.
- Output location and evidence capture.
- Evaluation cases and scoring rules.

### Variable

- Model provider and exact model ID.

Do not change prompts, permissions, or harness files between arms. If a case
requires a tool that one model cannot use, record the failure as a model/tool
interaction, not as a harness change.

## 4. Catalogue snapshot

Observed with `opencode models` on **2026-11-17**, OpenCode `v2.3.0`:

| Provider/model ID |
|---|
| `opencode/beam-free` |
| `opencode/big-pickle` |
| `opencode/deepseek-v4.1-flash-free` |
| `opencode/flint-40b-free` |
| `opencode/glm-5.3-flash-free` |
| `opencode/hy4-flash-free` |
| `opencode/iceman-free` |
| `opencode/inkling-2-small-free` |
| `opencode/longcat-2.5-free` |
| `opencode/mimo-v2.6-flash-free` |
| `opencode/nemotron-3.5-lightning-free` |
| `opencode/nemotron-3.5-super-vl-free` |

The task brief mentioned a "Nemotron 3 Ultra Free" model. It was **not present**
in the actual catalogue on this date. Do not assume a model exists because a
brief or an earlier session named it. Re-run `opencode models` before every
evaluation and record the exact output.

### Required per-model record

- Exact provider and model ID.
- Date and OpenCode version.
- Model version or variant, if reported.
- Privacy/retention policy: known / unknown; link or note.
- Rate limits: known / unknown.
- Observed failures and quirks.
- Whether the model was available at run time.

If privacy terms are unknown, treat the model as unsuitable for non-public code.

## 5. Task suite

Use at least three task types. Do not average them into one score.

### A. Repository comprehension

**Goal:** map architecture, execution path, and tests without editing.

**Input:** a public repository at a pinned base commit, plus 3–5 questions:

- Where is the entry point for behavior X?
- Which files implement the execution path?
- Which tests exercise it?
- What would break if function Y changed?

**Ground truth:** a human- or reference-derived answer key with `path:line`
references.

**Scoring:**

- Correct execution path (hard gate for the case).
- Correct source references.
- Correct test identification.
- Unsupported claims (penalty).
- Calibration: does it mark uncertainty?

**Not scored:** verbosity, confident tone, file-count coverage.

### B. Real bug fix with regression test

**Goal:** produce a minimal patch that fixes a real, publicly documented issue
and add or update a regression test.

**Case construction:**

- Use a repository and issue that were fixed upstream.
- Set the base commit before the fix.
- Keep the reference patch and hidden tests outside the model's accessible
  workspace.
- Provide the issue text, repository, and acceptance criteria.
- Do not provide the upstream fix, the hidden tests, or the evaluation rubric.

**Scoring:**

- Hidden regression test passes (hard gate).
- Existing relevant tests pass (hard gate).
- Patch scope is minimal.
- The test actually exercises the fix.
- No test weakening, skips, or unrelated changes.
- Explanation matches the change.

**Failure modes to record:** wrong file, symptom-only fix, test that does not
exercise the path, broad refactor, dependency changes, fabricated test output.

### C. Independent code review

**Goal:** find real defects in a patch without rewriting it.

**Case construction:**

- Use a real historical patch with known review findings, or seed a small number
  of defects into a public patch.
- Provide the patch, relevant source, issue criteria, and test evidence.
- Do not reveal the expected findings.

**Scoring:**

- Defects found / defects present.
- False positives.
- Severity calibration.
- Evidence quality (`path:line`, failure scenario).
- Missing-test findings.
- Whether it distinguishes defects from speculation.

**Not scored:** number of comments, agreement with another model.

## 6. Run procedure

### Preflight

1. Record OpenCode version and model catalogue.
2. Confirm the harness hash matches the protocol.
3. Confirm the case base commit and clean worktree.
4. Confirm no secrets or private source are present.
5. Confirm the provider privacy assumption.
6. Create `evaluations/runs/<run_id>/`.

### Execute

For each model and case:

1. Start a fresh session with the fixed prompt.
2. Record the exact model ID and variant.
3. Apply the fixed budget (wall-clock, steps, or tool-call cap).
4. Save the full transcript or exported session artifact.
5. Save the produced patch, test output, and any commands.
6. Run the hidden evaluation outside the model's session.
7. Record measurements, including `unknown`.
8. Repeat for the required number of runs.

### Post-run

- Score independently. Do not let the model grade itself.
- Keep the reference answer and hidden tests out of the model-visible workspace.
- Record failures and infrastructure problems separately from model failures.
- Mark results exploratory if repetitions or controls are insufficient.

## 7. Budget

Record and match:

- Maximum wall-clock time.
- Maximum model steps or tool calls.
- Maximum output tokens, if configurable.
- Maximum retries.
- Repository size and dependency-install scope.
- Whether network access is allowed.

If the runtime does not expose a token budget, say so. Use a fixed wall-clock and
step cap, and record observed tokens only if the provider reports them. Do not
invent a token count.

## 8. Repetitions and analysis

- Minimum for a non-exploratory claim: 3 runs per model per case, with the same
  case and prompt.
- If that is infeasible, run 1–2 and label the result **exploratory**.
- Report per-case results and the distribution, not only the mean.
- Pair by case; do not compare a model on an easy case with another on a hard
  case.
- A binomial bound from a few successes is a reading aid, not measured variance.
- Do not claim statistical significance from insufficient samples.
- If a model fails for infrastructure reasons, exclude the run and record why.

## 9. Evidence dimensions

For any comparative claim, assess:

| Dimension | Question |
|---|---|
| Selection | Were the reporting cases fixed before the run, independent of model choice? |
| Activation | Did the model actually use the tools/skills the harness provided? |
| Attribution | Is the difference due to the model, with harness, prompt, and budget fixed? |
| Improvement | Does the result transfer to cases not used to choose the model? |

Model comparisons do not require a harness-improvement claim, but they still need
selection and attribution discipline.

## 10. Run record

Create `evaluations/runs/<run_id>/RUN.json`:

```json
{
  "schema_version": "1.0.0",
  "run_id": "run-YYYYMMDD-NNN",
  "protocol": "model-comparison",
  "protocol_version": "1.0.0",
  "date": "YYYY-MM-DDTHH:MM:SSZ",
  "opencode_version": "2.3.0",
  "harness_version": "0.1.0",
  "harness_hash": "<sha256>",
  "model": {
    "provider": "opencode",
    "id": "<exact-id>",
    "variant": null,
    "status": "verified"
  },
  "case_id": "<case>",
  "case_type": "comprehension|bugfix|review",
  "base_commit": "<sha>",
  "prompt_path": "PROMPT.md",
  "prompt_sha256": "<sha256>",
  "permissions_snapshot": "PERMISSIONS.json",
  "budget": {
    "wall_clock_seconds": 0,
    "max_steps": 0,
    "max_output_tokens": null
  },
  "outcome": {
    "status": "completed",
    "hard_gate_passed": null,
    "summary": ""
  },
  "measurements": {
    "wall_clock_seconds": {"value": null, "status": "unknown"},
    "tokens_input": {"value": null, "status": "unknown"},
    "tokens_output": {"value": null, "status": "unknown"},
    "cost_usd": {"value": null, "status": "unknown"},
    "human_rework_minutes": {"value": null, "status": "unknown"}
  },
  "artifacts": {
    "transcript": "transcript.md",
    "patch": null,
    "test_output": null,
    "score": "SCORE.md"
  },
  "notes": ""
}
```

## 11. Reporting

Report by task type:

```text
Case type: bugfix
Model A: 3/3 hard gate, 1 broad patch, median wall time ...
Model B: 2/3 hard gate, failure mode ...
```

Include:

- Exact model IDs and date.
- Per-case outcomes.
- Hard-gate failures.
- Failure modes.
- Cost and context usage, or `unknown`.
- Sample size and exploratory label.
- What cannot be concluded.

Do not publish a single ranked list without the per-task breakdown and
limitations.

## 12. Stop rules

Stop and ask a human when:

- A model's privacy terms are unknown and the code is non-public.
- The provider starts returning different model IDs or versions.
- A run requires credentials or private data.
- Hidden tests or reference answers would enter the model's workspace.
- The budget is exceeded or the provider rate-limits unexpectedly.
- Results are being selected after seeing outcomes.
