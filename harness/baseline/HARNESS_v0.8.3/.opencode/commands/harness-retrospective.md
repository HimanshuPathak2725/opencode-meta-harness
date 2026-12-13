---
description: Read-only retrospective that proposes evidence-backed harness improvements
agent: harness-evolver
---

Run a read-only harness retrospective. Do not edit, activate, evaluate, commit,
or push anything.

Optional focus: `$ARGUMENTS`

## Required procedure

1. Load the `harness-retrospective` skill.
2. Read `harness/history/index.json` first, then only the relevant summaries,
   event lines, contribution artifacts, proposals, and experiments.
3. Identify recurring failures or inefficiencies. Count occurrences and cite
   task IDs and event IDs. One task is not a trend.
4. Classify the cause as harness, model, repository, human process, or unknown.
5. Check prior proposals and experiments for the same component and hypothesis.
   Do not repeat a falsified hypothesis unchanged.
6. If the evidence supports a candidate, produce a complete proposal using
   `templates/harness-proposal.md`, including all eleven required fields from
   `EVOLUTION_PROTOCOL.md`.
7. Include a Selection / Activation / Attribution / Improvement assessment with
   `unknown` where evidence is insufficient.
8. Recommend: propose, defer, or no change.

## Constraints

- You have no edit and no shell permission.
- Never modify active harness files, permissions, evaluation logic, security
  policy, or history integrity rules.
- One principal mechanism change per candidate.
- No issue-specific hacks or benchmark leakage.
- Do not claim that a loaded skill caused an improvement without activation
  evidence.
- Do not invent measurements.
- Human approval is required before recording, evaluating, or activating a
  proposal.
