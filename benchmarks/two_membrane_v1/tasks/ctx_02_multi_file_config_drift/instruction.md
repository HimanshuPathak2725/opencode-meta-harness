# Task: Fix Fleet Manifest Validator (`validator.py`) Across 40 Service Configs

In `{{TASK_WORKSPACE}}`, `configs/` contains 40 service manifest files (`svc_01.json`..`svc_40.json`).
`validator.py` exposes `validate_configs(config_dir: str) -> dict` returning:
```json
{
  "port_collisions": {"<port_str>": ["svc_a", "svc_b"]},
  "dependency_cycles": [["svc_x", "svc_y", "svc_z"]],
  "timeout_violations": ["svc_k"]
}
```
Fix all 3 bugs in `validator.py`:
1. **Port collisions:** Detect every `listen_port` claimed by 2+ services (sorted service names).
2. **Transitive dependency cycles:** Currently only checks direct 2-node cycles (`A->B->A`),
   missing 3+ node cycles (`A->B->C->A`). Return each distinct cycle's sorted member list
   (sorted list of sorted lists, deduplicated).
3. **Timeout violations:** Flag any service where numeric `int(timeout_ms) > int(max_timeout_ms)`
   (currently compares strings lexicographically so `"120000" > "30000"` evaluates `False`!).

Also write the output of `validate_configs("configs")` to `report.json`.
