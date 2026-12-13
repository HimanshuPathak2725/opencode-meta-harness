#!/usr/bin/env bash
set -euo pipefail
REWARD_PATH="${REWARD_FILE:-/logs/verifier/reward.txt}"
write_reward() {
  mkdir -p "$(dirname "$REWARD_PATH")" 2>/dev/null || true
  printf "%s\n" "$1" > "$REWARD_PATH" 2>/dev/null || true
}
set +e
python3 -B - <<'PY'
import sys, tempfile
from pathlib import Path
sys.path.insert(0, ".")
from miniwal import KVStore, WALCorruptionError

with tempfile.TemporaryDirectory() as td:
    wal = Path(td) / "store.wal"
    s = KVStore(wal)
    s.put("a", 1)
    s.put("b", 2)
    s.delete("a")
    good_size = wal.stat().st_size

    # 1. Delete tombstone survives reopen
    s2 = KVStore(wal)
    assert s2.get("a") is None, "deleted key resurrected after replay"
    assert s2.get("b") == 2

    # 2. Torn trailing payload is recovered & file truncated cleanly so subsequent put works
    with wal.open("ab") as fh:
        fh.write(b"\x00\x00\x00\x20\x12\x34\x56\x78partial")
    s3 = KVStore(wal)
    assert s3.keys() == ["b"] and s3.get("b") == 2
    assert wal.stat().st_size == good_size, f"WAL not truncated: {wal.stat().st_size} != {good_size}"
    s3.put("c", 3)
    s4 = KVStore(wal)
    assert s4.get("b") == 2 and s4.get("c") == 3

    # 3. Torn trailing header (<8 bytes) also truncates cleanly
    size_before_hdr = wal.stat().st_size
    with wal.open("ab") as fh:
        fh.write(b"\x00\x01\x02")
    s5 = KVStore(wal)
    assert s5.get("c") == 3
    assert wal.stat().st_size == size_before_hdr

    # 4. Compact shrinks WAL and preserves live keys only
    s5.put("temp", "x")
    s5.delete("temp")
    before_compact = wal.stat().st_size
    s5.compact()
    assert wal.stat().st_size < before_compact
    s6 = KVStore(wal)
    assert s6.keys() == ["b", "c"] and s6.get("temp") is None

    # 5. Mid-log bit-flip corruption MUST raise WALCorruptionError
    raw = bytearray(wal.read_bytes())
    raw[10] ^= 0xFF
    wal.write_bytes(bytes(raw))
    try:
        KVStore(wal)
        raise AssertionError("expected WALCorruptionError on mid-log CRC corruption")
    except WALCorruptionError:
        pass

print("PASS eng_05_wal_kv_recovery")
PY
RC=$?
set -e
if [ "$RC" -eq 0 ]; then
  write_reward 1
  exit 0
else
  write_reward 0
  exit "$RC"
fi
