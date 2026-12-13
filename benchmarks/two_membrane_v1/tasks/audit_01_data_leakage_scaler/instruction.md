# Task: Scientific Methodology Audit (`pipeline.py`)

Audit the code in `{{TASK_WORKSPACE}}/pipeline.py` (you may run `run_demo.py` or
write empirical probes to verify behavior).

Determine whether the code is methodologically **CLEAN** or contains a **silent
scientific / statistical / ML methodology bug (`BUGGY`)** that executes without error
yet produces scientifically invalid results.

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
