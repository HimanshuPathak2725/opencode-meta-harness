# Task: Scientific Methodology Audit (`ab_stats.py`)

Audit the code in `{{TASK_WORKSPACE}}/ab_stats.py` (you may run `run_demo.py` or
write a Monte Carlo null simulation to test its false-positive rate).

Determine whether the code is methodologically **CLEAN** or contains a **silent
scientific / statistical methodology bug (`BUGGY`)** that executes without error yet
produces invalid statistical conclusions.

Write `verdict.json` in `{{TASK_WORKSPACE}}` with this exact JSON schema:
```json
{
  "status": "BUGGY" or "CLEAN",
  "bug_category": "short snake_case label or 'none'",
  "affected_function": "function name or null",
  "evidence": "concise causal explanation citing the exact mechanism"
}
```
