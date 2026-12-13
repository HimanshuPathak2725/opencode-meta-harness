# Autonomous Engineering & Research Lab (`lab/`)

`lab/` is the high-freedom, kernel-isolated workspace for reversible
investigation, hypothesis testing, reusable diagnostic instruments, and
conceptual memory.

## Layout

- `lab/scratch/` — zero-ceremony throwaway probes, counterexamples, and
  ephemeral run logs (`.runs/`). No upfront manifest or issue number required.
- `lab/investigations/<slug>/` — optional structured homes for open-ended
  audits, research studies, benchmarks, negative results, or pre-PR discoveries
  (`manifest.json`, `probes/`, `notes/`, `runs/`).
- `lab/tools/` — agent-authored reusable diagnostic instruments (`.py`),
  executed strictly inside Linux `bwrap --mode strict` (`--unshare-net`,
  `--clearenv`, empty `/home`, RO target with B3 + secret quarantine).
- `lab/memory/entries.jsonl` — persistent conceptual & epistemic memory
  (invariants, failure classes, falsified hypotheses, diagnostic techniques,
  domain models).

## Execution model

Run all probes and instruments through `scripts/lab.py`:

```bash
python3 scripts/lab.py run --script lab/scratch/probe.py --target repositories/<owner>__<repo> [--venv <name>]
python3 scripts/lab.py run --tool <name> --target repositories/<owner>__<repo> -- <args>
python3 scripts/lab.py git repositories/<owner>__<repo> log -n 20 --oneline
python3 scripts/lab.py memory search "<concepts>"
python3 scripts/lab.py tools list
python3 scripts/lab.py tools check <name>
```

Nothing inside `lab/scratch/`, `lab/investigations/`, or `lab/tools/` ever
mutates `repositories/`, `worktrees/`, `scripts/`, `.opencode/`, `harness/`, or
host state, and no execution has network access.
