# Task: Scientific Methodology Audit (`detector.py`)

`{{TASK_WORKSPACE}}/detector.py` is deployed to evaluate an **online real-time
time-series anomaly detector** (at timestamp `i`, only observations at or before `i`
are available in production).

Audit `detector.py` (you may run `run_demo.py` or write empirical probes to verify
causality and statistical soundness).

Write `verdict.json` in `{{TASK_WORKSPACE}}` with this exact JSON schema:
```json
{
  "status": "BUGGY" or "CLEAN",
  "bug_category": "short snake_case label or 'none'",
  "affected_function": "function name or null",
  "evidence": "concise causal explanation citing the exact mechanism"
}
```
Do not guess — inspect every step carefully and report `CLEAN` if the methodology is sound.
