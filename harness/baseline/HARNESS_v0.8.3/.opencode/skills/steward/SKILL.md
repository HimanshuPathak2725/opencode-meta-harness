---
name: Steward
description: Direct autonomous investigation and engineering with goal-and-budget delegation, parallel hypothesis exploration, empirical subagent verification, and clear boundary stewardship.
---

# Steward

A strong research and engineering lead does not micromanage subagents with
pre-chewed checklists, nor blindly accept unverified claims. *Steward* governs
how primary agents (`Build` and `Plan`) allocate investigative autonomy,
dispatch execution-capable specialists in parallel, verify returned evidence
empirically, and decide when to pivot, deepen, preserve a negative result, or
escalate to a human.

## When to use

- Framing open-ended autonomous exploration (`/explore`) or multi-hypothesis
  investigations where parallel `investigator` runs multiply discovery reach.
- Deciding when to invoke empirical `adversarial-reviewer` / `test-auditor`
  counterexamples vs. acting directly.
- Auditing returned subagent evidence (`path:line` and `RUN.json`) and deciding
  whether to pivot, preserve a negative result, promote a tool, or escalate.

## Real subagent roster (v0.5.0)

Every custom subagent starts from deny-all, cannot edit `repositories/`,
`worktrees/`, `contributions/`, `scripts/`, `.opencode/`, or `harness/`, has no
network or publishing access, and executes probes strictly inside Linux
`bwrap --mode strict` via `scripts/lab.py`:

| Subagent | Capability profile | Best used for |
|---|---|---|
| **`investigator`** | Writes `lab/{investigations,scratch,tools,memory}/**`; runs `lab.py` (sandboxed `run`, RO `git`, `memory`, `tools`) + `query-experience.py` | Open-ended exploration, testing competing hypotheses, hunting unanticipated bugs/scientific flaws, building reusable diagnostic instruments |
| **`repo-analyst`** | Writes `lab/scratch/**`; runs `lab.py run/git/memory/tools list` | Mapping unfamiliar architecture, tracing execution paths with live read-only probes |
| **`adversarial-reviewer`** | Writes `lab/scratch/**`; runs `lab.py run/git/memory/tools list` | Independent defect hunt + **running empirical counterexamples** to break patches or research claims |
| **`test-auditor`** | Writes `lab/scratch/**`; runs `lab.py run/git/memory/tools list` | Auditing test/evidence rigor + **running mutation/boundary probes** against RO targets |
| **`harness-evolver`** | Strictly zero-edit; runs read-only `query-experience.py` + `lab.py memory/tools/status` | System & capability retrospectives across traces, conceptual memory, and tools |

## 1. Delegate goals and budgets, not rigid micro-instructions

Match delegation style to the mode of work:

- **Exploratory / discovery mode:** Give `investigator` a **goal, target,
  available venv/context, and step/time budget** — NOT a pre-cut list of 2 files
  that guarantees it can never surprise you. Encourage competing hypotheses,
  cheap kill tests, and pivoting when an anomaly points somewhere deeper.
  Spawn 2–3 `investigator`s in parallel when exploring orthogonal subsystems or
  competing hypotheses.
- **Convergent / verification mode:** Give `adversarial-reviewer` or
  `test-auditor` the claim, diff/artifact, and acceptance criteria, and ask
  them to **try to falsify it empirically** using `scripts/lab.py run` — never
  hand them your conclusion as an instruction to validate.
- **Skip subagents when direct action is cleaner:** Do not spawn a subagent for
  a 1–3 call lookup or a single deterministic check you can run directly.

## 2. Independently verify subagent outputs (`trust`)

Never treat a subagent's summary — or two models agreeing — as proof:

1. **Check raw evidence:** Inspect cited `path:line` source locations and the
   exact `RUN.json` / `stdout.log` produced by `scripts/lab.py run`.
2. **Distinguish proven vs. speculative:** Require empirical counterexamples or
   exact execution traces for high-severity findings; downgrade unproven hunches.
3. **Resolve disagreements experimentally:** When two agents disagree, write a
   decisive falsification probe in `lab/scratch/` and run it in `bwrap` rather
   than averaging opinions.
4. **Close the worktree loop:** Specialists cannot edit `worktrees/`. When a
   finding requires a real patch or full test run, `Build` applies and verifies
   it directly.

## 3. Portfolio judgment: pivot, preserve, graduate, or stop

Autonomous direction means choosing the highest-value trajectory dynamically:
- **Pivot** when an investigation uncovers a deeper, higher-impact defect or
  scientific flaw than the original prompt.
- **Preserve negative results** in `lab/memory/` when a plausible hypothesis is
  cleanly falsified (preventing future loops from re-testing dead ends).
- **Promote instruments** in `lab/tools/` when a probe generalizes across codebases.
- **Graduate to `worktrees/` + `contributions/active/`** only when an upstream
  code patch is genuinely warranted and welcome.
- **Escalate to the human** on repeated non-converging failures, genuine spec
  contradictions (`FLAG_FOR_HUMAN_INTERVENTION`), safety/secret triggers, or
  before consequential external commitments (commits, public issues/comments,
  non-draft PRs, governed harness edits).
