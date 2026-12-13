#!/usr/bin/env bash
set -euo pipefail
REWARD_PATH="${REWARD_FILE:-/logs/verifier/reward.txt}"
write_reward() {
  mkdir -p "$(dirname "$REWARD_PATH")" 2>/dev/null || true
  printf "%s\n" "$1" > "$REWARD_PATH" 2>/dev/null || true
}
set +e
python3 -B - <<'PY'
import ast, pathlib, sys
sys.path.insert(0, ".")
from csvlite import CSVParseError, Dialect, parse_csv

# Ensure stdlib csv module is not imported as a shortcut
tree = ast.parse(pathlib.Path("csvlite/parser.py").read_text(encoding="utf-8"))
for node in ast.walk(tree):
    if isinstance(node, ast.Import):
        assert all(a.name != "csv" for a in node.names), "must not import stdlib csv"
    elif isinstance(node, ast.ImportFrom):
        assert node.module != "csv", "must not import from stdlib csv"

# 1. Escaped quotes + commas + embedded CRLF/LF newlines + BOM
raw = '\ufeffname,note,qty\r\n"Alice","line1\n""quoted"", still line2",3\r\n"Bob","a\r\nb",4\r\n'
rows = parse_csv(raw, Dialect(strict_width=True))
assert rows == [
    ["name", "note", "qty"],
    ["Alice", 'line1\n"quoted", still line2', "3"],
    ["Bob", "a\r\nb", "4"],
], f"unexpected rows: {rows!r}"

# 2. Empty fields preserved accurately
assert parse_csv("a,b,c\n,2,\n,,\n") == [
    ["a", "b", "c"],
    ["", "2", ""],
    ["", "", ""],
]

# 3. Unclosed quote raises CSVParseError
try:
    parse_csv('a,b\n"unclosed,2')
    raise AssertionError("expected CSVParseError for unclosed quote")
except CSVParseError:
    pass

# 4. strict_width rejects mismatched row length
try:
    parse_csv("a,b\n1,2,3\n", Dialect(strict_width=True))
    raise AssertionError("expected CSVParseError for width mismatch")
except CSVParseError:
    pass

# 5. Custom delimiter
custom_csv = 'k;v\n1;"a;""b"""\n'
assert parse_csv(custom_csv, Dialect(delimiter=";")) == [
    ["k", "v"],
    ["1", 'a;"b"'],
]

print("PASS eng_03_csv_stream_parser")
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
