# Task: Fix DAG Task Scheduler (`dagrun`)

The package in `{{TASK_WORKSPACE}}` schedules tasks with dependency edges
(`dagrun/graph.py` and `dagrun/scheduler.py`).

Known failures:
1. In diamond graphs (`A -> B`, `A -> C`, `B -> D`, `C -> D` where `X -> Y` means `Y`
   depends on `X`), `D` executes multiple times or before both `B` and `C` finish.
2. Disconnected cycles (e.g., `X -> Y -> X` alongside acyclic `A -> B`) fail to raise
   `CycleError` or loop infinitely.
3. Missing/unknown dependencies must raise `KeyError` during `plan()` / `run()`.
4. When multiple tasks are ready simultaneously, execution order must be strictly
   deterministic in ascending lexicographical task-name order (Kahn's algorithm with
   a min-heap).

Fix `dagrun/graph.py` and `dagrun/scheduler.py` without breaking existing API signatures.
