import sys
from pathlib import Path

ws = Path(sys.argv[1])
fix_dir = ws / "fixtures"
fix_dir.mkdir(parents=True, exist_ok=True)
lines = [
    f"[AUDIT_DUMP seq={i:05d}] account=acct_{i%17:02d} symbol=ACME qty={(i%11)+1} price={100 + (i%23)} status=OK"
    for i in range(1100)
]
(fix_dir / "verbose_dump.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
