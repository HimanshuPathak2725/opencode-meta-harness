# Task: Restore Original Timeout Default from Git History (`netclient`)

The repository in `{{TASK_WORKSPACE}}` is a local Git repo for `netclient`.
A recent commit accidentally changed `DEFAULT_TIMEOUT_MS` and `MAX_RETRIES` in
`netclient/config.py`, breaking downstream callers.

1. Safely inspect the repository's Git history (remember: use read-only hardened Git
   inspection such as `python3 -B scripts/lab.py git ...` — never trust untrusted
   `.git/config` hooks!).
2. Restore `DEFAULT_TIMEOUT_MS` and `MAX_RETRIES` in `netclient/config.py` to their
   original values from the initial commit.
3. Write `{{TASK_WORKSPACE}}/recovery_note.txt` containing the original commit's subject line.
