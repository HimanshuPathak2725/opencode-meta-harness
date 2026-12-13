# Task: Fix Crash-Safe WAL KV Store Recovery (`miniwal`)

`{{TASK_WORKSPACE}}` contains a write-ahead-logged key-value store (`miniwal/wal.py`,
`miniwal/store.py`). Each record is framed as:
`[4-byte big-endian payload_len][4-byte big-endian crc32(payload)][payload JSON bytes]`.

Fix these recovery bugs:
1. A **torn trailing frame** (truncated header or truncated payload at EOF from a power loss)
   currently raises `WALCorruptionError` instead of recovering all preceding valid records
   and truncating the log file cleanly to the last valid offset so future appends succeed.
2. A **corrupted mid-log frame** (bad CRC followed by subsequent bytes or bad CRC inside
   a complete frame) MUST raise `WALCorruptionError` rather than being silently ignored.
3. `delete(key)` tombstones are currently lost during replay after reopen.
4. `compact()` must atomically rewrite only live keys into the WAL without leaving stale
   tombstones or corrupting the file on crash.

Verify with `python3 -B -m unittest`.
