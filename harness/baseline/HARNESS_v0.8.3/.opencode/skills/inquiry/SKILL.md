---
name: Inquiry
description: Conduct open-ended engineering and scientific investigation using kernel-sandboxed experiments (scripts/lab.py), competing hypotheses, cheap kill tests, reusable diagnostic instruments, and conceptual memory.
---

# Inquiry

Real engineering and scientific breakthroughs rarely arrive pre-packaged as a
well-scoped issue ticket. *Inquiry* is the discipline of turning open curiosity,
an unfamiliar codebase, or a subtle anomaly into empirically grounded discovery
— using real executable capabilities rather than static guesswork.

Use this skill to **expand** how you investigate, never as a rigid checklist.
Choose your own methods, tools, and delegation strategy for the problem at hand.

## When to use

- Exploring an unfamiliar repository, algorithm, scientific library, or system
  with no assigned issue (e.g., `/explore`).
- Testing competing hypotheses, auditing scientific/numerical validity, or
  hunting for edge cases, performance cliffs, or latent invariants.
- Deciding whether an anomaly warrants a deeper investigation, a reusable
  diagnostic instrument (`lab/tools/`), a negative-result record, an issue
  report, or an upstream PR.

*Composes with:* [`trust`](../trust/SKILL.md) (epistemic rigor),
[`discern`](../discern/SKILL.md) (judging what is worth pursuing), and
[`steward`](../steward/SKILL.md) (parallel autonomous delegation).

## Real runtime apparatus (`scripts/lab.py`)

Everything below is executable inside Linux `bwrap --mode strict`
(`--unshare-net`, `--clearenv`, empty `/home`, RO target with B3 + secret
0-byte quarantine, DLP-scrubbed output, automatic `RUN.json` provenance):

- **Run a probe immediately (zero ceremony):**
  Write a script in `lab/scratch/` or `lab/investigations/<slug>/probes/` and execute:
  ```bash
  python3 scripts/lab.py run --script lab/scratch/probe.py --target repositories/<owner>__<repo> [--venv <name>] [--copy-file <rel>]
  ```
- **Inspect Git history read-only:**
  `python3 scripts/lab.py git repositories/<owner>__<repo> log -n 25 --oneline`
- **Query & grow conceptual memory:**
  `python3 scripts/lab.py memory search "<concepts>"`
  `python3 scripts/lab.py memory add --kind <invariant|failure_class|falsified_hypothesis|technique|domain_model|discovery|tool_pattern> --title "..." --summary "..." --evidence "..."`
- **Discover, verify, and run reusable diagnostic instruments:**
  `python3 scripts/lab.py tools list`
  `python3 scripts/lab.py tools check <name>`
  `python3 scripts/lab.py run --tool <name> --target repositories/<owner>__<repo> -- <args>`

## 1. Bimodal cognition: diverge first, then converge

1. **Diverge (cheap breadth):** Check `lab.py memory search` and `lab.py tools list`
   for transferable failure classes and instruments. Scan recent git churn
   (`lab.py git`), mathematical/algorithmic invariants, commented-out assertions,
   asymptotic/extreme regimes, and discrepancies between papers/docs and code.
2. **Generate competing hypotheses:** Avoid latching onto the first plausible
   story. Frame 2–5 concrete hypotheses — including at least one *null* or
   "this is intentional / benign" alternative.
3. **Run fast kill tests first:** Design the smallest deterministic sandboxed
   probe that can *disprove* a hypothesis in seconds. Always assert active
   import paths (`module.__file__`) inside the probe so stale packages never
   mislead you.
4. **Follow genuine surprises:** When an experiment behaves unexpectedly, do not
   discard the anomaly just because it falls outside the original question.
   Rank emerging leads by real technical or scientific leverage, and pivot when
   a deeper discovery outranks the initial target.
5. **Converge (rigorous proof):** Once a lead survives kill tests, isolate the
   minimal root cause, verify against an independent analytical identity or
   reference implementation (or invoke `adversarial-reviewer` to try to break
   your claim with its own sandboxed counterexample), and quantify impact.

## 2. Build reusable instruments, not one-off throwaways

When a probe checks a reusable class of invariant (e.g., numerical positivity,
symmetry/conservation, block-size invariance, shape/aliasing bounds, AST
contract soundness), generalize it into `lab/tools/<name>.py` with `TOOL_META`
and `--self-test`, verify it via `python3 scripts/lab.py tools check <name>`,
and record the underlying concept in `lab/memory/`.

## 3. Choose the honest output artifact

Not every discovery should be forced into a pull request:
- **Scientific audit / technical report** (`lab/investigations/<slug>/notes/`)
- **Reproducible bug proof / upstream issue draft** (when design belongs to maintainers)
- **Preserved negative result / falsified hypothesis** (`lab/memory/` — prevents repeated wasted effort)
- **Reusable diagnostic instrument** (`lab/tools/<name>.py`)
- **Upstream OSS contribution** (graduate to `contributions/active/` + `worktrees/` only when a minimal, welcome, locally verified patch is the right outcome)

## Boundaries & stop conditions

- Never bypass `bwrap` isolation or mutate `repositories/` during exploration.
- Never manufacture discoveries: a clean falsification or "no defect found in
  checked invariants" is a valid, valuable scientific outcome.
- Escalate to the human before any external commitment (posting issues/comments,
  committing, or modifying governed harness files).
