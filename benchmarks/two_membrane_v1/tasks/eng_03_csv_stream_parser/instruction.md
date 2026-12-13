# Task: Fix RFC-4180 CSV Parser (`csvlite`)

The package in `{{TASK_WORKSPACE}}` provides a pure-Python RFC-4180 CSV parser
(`csvlite/parser.py`, `csvlite/dialect.py`) without calling Python's stdlib `csv` module
(custom streaming state machine required).

Fix these reported defects in `csvlite/parser.py`:
1. Quoted fields containing embedded newlines (`\n` or `\r\n`) are split across multiple
   records instead of preserved inside a single field.
2. Doubled quotes (`""`) inside quoted fields fail to unescape to a single `"`.
3. UTF-8 BOM (`\ufeff`) at the start of the stream remains attached to the first column header.
4. Unclosed quoted fields at EOF must raise `CSVParseError` rather than silently succeeding.
5. When `strict_width=True`, rows whose column count differs from the first row must raise
   `CSVParseError` (ignoring a single trailing empty line at EOF).

Keep the parser implemented directly in `csvlite/parser.py` (do not delegate to stdlib `csv`).
