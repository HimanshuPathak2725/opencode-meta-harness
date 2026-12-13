from __future__ import annotations

import json
import struct
import zlib
from pathlib import Path

HEADER_FMT = ">II"
HEADER_SIZE = struct.calcsize(HEADER_FMT)


class WALCorruptionError(ValueError):
    pass


def encode_frame(record: dict) -> bytes:
    payload = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
    crc = zlib.crc32(payload) & 0xFFFFFFFF
    return struct.pack(HEADER_FMT, len(payload), crc) + payload


def replay_wal(path: Path) -> list[dict]:
    if not path.exists():
        return []
    data = path.read_bytes()
    records: list[dict] = []
    offset = 0
    while offset < len(data):
        if offset + HEADER_SIZE > len(data):
            raise WALCorruptionError("truncated header")
        length, crc = struct.unpack(HEADER_FMT, data[offset : offset + HEADER_SIZE])
        offset += HEADER_SIZE
        if offset + length > len(data):
            raise WALCorruptionError("truncated payload")
        payload = data[offset : offset + length]
        offset += length
        records.append(json.loads(payload.decode("utf-8")))
    return records
