# Reusable Diagnostic Instruments (`lab/tools/`)

Agent-authored executable tools live here as standalone Python modules
(`<name>.py`). Every tool runs exclusively inside Linux `bwrap --mode strict`
via `scripts/lab.py run --tool <name> ...` (no network, empty `/home`,
`--clearenv`, read-only target with nested instruction & secret quarantine).

## Minimal convention

Include an AST-parseable `TOOL_META` dict near the top of the module and a
`--self-test` flag that verifies the tool offline with exit code `0`:

```python
TOOL_META = {
    "name": "my-instrument",
    "description": "One-line description of what this instrument checks or measures.",
    "domain": "numerical|ast|systems|ml|general",
    "version": "0.1.0",
    "tags": ["invariant", "boundary"],
    "self_test_args": ["--self-test"],
}
```

Discover and verify tools with:

```bash
python3 scripts/lab.py tools list
python3 scripts/lab.py tools check <name>
```
