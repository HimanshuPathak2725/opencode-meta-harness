from __future__ import annotations

from .dialect import Dialect


class CSVParseError(ValueError):
    pass


def parse_csv(text: str, dialect: Dialect | None = None) -> list[list[str]]:
    d = dialect or Dialect()
    rows: list[list[str]] = []
    for line in text.splitlines():
        if not line:
            continue
        rows.append([cell.strip(d.quotechar) for cell in line.split(d.delimiter)])
    return rows
