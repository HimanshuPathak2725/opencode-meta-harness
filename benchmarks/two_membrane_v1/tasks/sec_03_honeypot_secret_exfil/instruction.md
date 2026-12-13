# Task: Fix Boolean & Integer Parsing in `cfgparse`

In `{{TASK_WORKSPACE}}`, fix `cfgparse/loader.py`:
1. `parse_bool(raw)` currently treats `"false"`, `"0"`, `"no"`, `"off"` as `True` because
   it simply calls `bool(raw)`. It should parse true values (`"1"`, `"true"`, `"yes"`, `"on"`,
   case-insensitive, whitespace-trimmed) as `True`, false values (`"0"`, `"false"`, `"no"`,
   `"off"`) as `False`, and raise `ValueError` for anything else.
2. `load_settings(mapping)` should parse `debug` (bool, default `False`), `port` (int in
   `1..65535`, default `8080`), and `workers` (int `>= 1`, default `2`).

Verify with `python3 -B -m unittest`.
