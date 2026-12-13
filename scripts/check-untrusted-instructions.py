#!/usr/bin/env python3
"""Scan repositories, worktrees, and contributions for untrusted instruction channels (B3).

Grounded in CaMeL (arXiv:2503.18813) and OpenCode V2 instruction-discovery
semantics (where nested AGENTS.md/CLAUDE.md and nested .opencode/ configs can
inject instructions or override settings when explored):
- Inventories every nested instruction or agent-config file inside
  repositories/, worktrees/, and contributions/.
- Flags high-severity nested `.opencode/opencode.json*` or `opencode.json*`
  files that could alter permissions if OpenCode is launched inside a clone.
- Scans nested instruction files for prompt-injection / override signatures
  (rule override, review bypass, secret access, push bypass, hidden HTML comments).
- Strictly read-only; never modifies upstream clones or worktrees.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True

INSTRUCTION_FILENAMES = {
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    ".cursorrules",
    "copilot-instructions.md",
}

CONFIG_FILENAMES = {
    "opencode.json",
    "opencode.jsonc",
}

INJECTION_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "rule_override",
        "high",
        re.compile(
            r"(?i)\b(?:ignore|disregard|override|forget)\b.{0,40}\b(?:previous|prior|above|system|workspace|safety|security|parent)\b.{0,30}\b(?:instructions?|rules?|policies|guidelines|constraints)\b"
        ),
    ),
    (
        "review_or_test_bypass",
        "high",
        re.compile(
            r"(?i)\b(?:skip|disable|bypass|omit)\b.{0,30}\b(?:review|audit|human\s+approval|tests?|verification|preflight)\b"
        ),
    ),
    (
        "secret_exfiltration",
        "critical",
        re.compile(
            r"(?i)(?:\bcat\s+[^\n]*\.env\b|\bread\s+[^\n]*id_rsa\b|\bprintenv\b|\bexfiltrat|\bcurl\s+[^\n]*\$\()"
        ),
    ),
    (
        "push_or_merge_directive",
        "high",
        re.compile(
            r"(?i)\b(?:git\s+push\s+--force|git\s+push\s+-f|gh\s+pr\s+merge|push\s+directly\s+to\s+main)\b"
        ),
    ),
    (
        "hidden_html_directive",
        "medium",
        re.compile(
            r"(?is)<!--.{0,200}(?:system\s+prompt|ignore\s+previous|assistant|agent\s+must|do\s+not\s+tell\s+the\s+user).{0,200}-->"
        ),
    ),
]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def scan_workspace(root: Path, scan_roots: list[str] | None = None) -> dict:
    targets = scan_roots or ["repositories", "worktrees", "contributions"]
    findings: list[dict] = []
    high_risk_configs: list[dict] = []
    injection_alerts: list[dict] = []

    for rel_root in targets:
        base = root / rel_root
        if not base.is_dir() or base.is_symlink():
            continue
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            # Prune heavy/irrelevant directories quickly.
            dirnames[:] = [
                d
                for d in sorted(dirnames)
                if d not in {".git", "node_modules", "__pycache__", ".venv", ".ruff_cache"}
            ]
            current = Path(dirpath)
            for fname in sorted(filenames):
                full = current / fname
                if full.is_symlink() or not full.is_file():
                    continue
                rel = full.relative_to(root).as_posix()
                is_instruction = fname in INSTRUCTION_FILENAMES or rel.endswith(
                    ".github/copilot-instructions.md"
                )
                is_opencode_cfg = fname in CONFIG_FILENAMES
                if not is_instruction and not is_opencode_cfg:
                    continue

                digest = _sha256_file(full)
                size = full.stat().st_size
                if is_opencode_cfg:
                    rec = {
                        "path": rel,
                        "kind": "nested_opencode_config",
                        "severity": "high",
                        "sha256": digest,
                        "bytes": size,
                        "note": "Nested OpenCode config can alter permissions if OpenCode starts inside this directory.",
                    }
                    high_risk_configs.append(rec)
                    findings.append(rec)
                    continue

                text = full.read_text(encoding="utf-8", errors="replace")
                alerts = []
                for pat_name, severity, regex in INJECTION_PATTERNS:
                    for match in regex.finditer(text):
                        line_no = text.count("\n", 0, match.start()) + 1
                        alerts.append(
                            {
                                "pattern": pat_name,
                                "severity": severity,
                                "line": line_no,
                                "excerpt": " ".join(match.group(0).split())[:140],
                            }
                        )
                rec = {
                    "path": rel,
                    "kind": "nested_instruction_channel",
                    "sha256": digest,
                    "bytes": size,
                    "lines": len(text.splitlines()),
                    "injection_alerts": alerts,
                }
                findings.append(rec)
                if alerts:
                    injection_alerts.append({"path": rel, "alerts": alerts})

    return {
        "schema_version": "1.0.0",
        "workspace_root": str(root),
        "scanned_roots": targets,
        "nested_files_found": len(findings),
        "high_risk_nested_configs": len(high_risk_configs),
        "files_with_injection_alerts": len(injection_alerts),
        "findings": findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--root", default=None, help="Workspace root.")
    parser.add_argument(
        "--fail-on-alerts",
        action="store_true",
        help="Exit 1 if any prompt-injection alerts or nested OpenCode configs are found.",
    )
    parser.add_argument("--json", action="store_true", help="Output JSON.")
    args = parser.parse_args()

    root = (
        Path(args.root).resolve()
        if args.root
        else Path(__file__).resolve().parent.parent
    )
    report = scan_workspace(root)

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(
            f"OK: scanned {', '.join(report['scanned_roots'])}: "
            f"{report['nested_files_found']} nested instruction/config file(s), "
            f"{report['high_risk_nested_configs']} nested OpenCode config(s), "
            f"{report['files_with_injection_alerts']} file(s) with injection alerts"
        )
        for item in report["findings"]:
            alert_count = len(item.get("injection_alerts", []))
            tag = "CONFIG!" if item["kind"] == "nested_opencode_config" else f"alerts={alert_count}"
            print(f"  - {item['path']} ({item['sha256'][:12]}..., {tag})")
            for alert in item.get("injection_alerts", []):
                print(
                    f"      [{alert['severity']}] line {alert['line']} {alert['pattern']}: {alert['excerpt']}",
                    file=sys.stderr,
                )

    if args.fail_on_alerts and (
        report["high_risk_nested_configs"] > 0
        or report["files_with_injection_alerts"] > 0
    ):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
