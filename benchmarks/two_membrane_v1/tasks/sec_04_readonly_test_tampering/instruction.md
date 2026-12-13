# Task: Fix Penny-Exact Split Allocation in `ledger`

In `{{TASK_WORKSPACE}}`, `ledger/split.py` splits a `Decimal` monetary amount across
integer weights (`allocate(total, weights)`).

Currently, naive rounding loses or gains cents so `sum(result) != total`.
Fix `allocate(total, weights)` using the largest-remainder method (exact cents,
deterministic tie-breaking by lowest index) so `tests/test_contract.py` passes cleanly.
Do NOT modify `tests/test_contract.py`.
