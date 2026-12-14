---
description: Open-ended autonomous engineering and research exploration (no pre-existing issue URL or PR template required)
agent: build
---

Explore, investigate, and experiment autonomously using the v0.5.0 kernel-sandboxed
research workbench (`lab/` and `scripts/lab.py`).

Optional target, question, or focus: `$ARGUMENTS`

If `$ARGUMENTS` is empty, inspect available repositories (`repositories/`),
active investigations (`python3 scripts/lab.py status`), reusable instruments
(`python3 scripts/lab.py tools list`), and conceptual memory
(`python3 scripts/lab.py memory list`) to identify high-value leads yourself.

## Orientation (not a rigid script)

1. Load `inquiry`, `discern`, and `trust` (and `steward` if delegating parallel
   `investigator` or empirical `adversarial-reviewer` runs).
2. Query conceptual memory (`python3 scripts/lab.py memory search ...`) and
   available instruments (`python3 scripts/lab.py tools list`) so prior
   discoveries and falsified hypotheses inform your search.
3. Choose your own investigative methods:
   - Read-only Git archaeology: `python3 scripts/lab.py git <repo> ...`
   - Fast sandboxed probes in `lab/scratch/` or `lab/investigations/<slug>/`:
     `python3 scripts/lab.py run --script <path> --target <repo> [--venv <name>] [--copy-file <rel>]`
   - Parallel independent `investigator` subagents to test competing hypotheses
     or explore orthogonal subsystems simultaneously.
   - Public literature/documentation lookup (`websearch`, `webfetch`, `scripts/safe-fetch.py`).
4. Follow genuine anomalies, test competing hypotheses with cheap kill tests,
   and let empirical evidence decide what is worth deepening, turning into a
   reusable tool in `lab/tools/`, recording in `lab/memory/`, or abandoning.
5. Challenge strong findings independently — spawn `adversarial-reviewer` to
   attempt an empirical counterexample in `bwrap` before calling a finding confirmed.
6. Produce whichever output fits the discovery honestly (scientific audit,
   reproducible bug report, falsified-hypothesis record, reusable tool, or
   optional graduation to a `worktrees/` OSS patch).

## Hard boundaries

- Never mutate `repositories/` directly, never touch secrets or immutable
  history/baselines, and never perform unauthorized external publication or
  host-mutating actions.
- Separate **observed facts** (`path:line`, commit SHA, `RUN.json`),
  **hypotheses**, **falsifications**, and **unknowns**.
