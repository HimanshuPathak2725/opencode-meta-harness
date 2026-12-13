# HARNESS_v0.8.2 Baseline Snapshot

Immutable baseline snapshot of the interpreted OSS contribution harness.
This is the active rollback reference for harness version `0.8.2`.

- Created: `2026-12-13T06:38:28Z`
- OpenCode: `v2.4.5`
- Source workspace: `.` (filesystem workspace; not a Git repository)
- Snapshot status: human-authorized public-release portability & external-user security release
- Supersedes: HARNESS_v0.8.1
- Manifest: `MANIFEST.json`
- Checksums: `SHA256SUMS`

## Payload

| Category | Files |
|---|---:|
| `agent` | 5 |
| `architecture` | 1 |
| `command` | 5 |
| `config` | 1 |
| `evaluation-protocol` | 2 |
| `governance` | 1 |
| `harness-guide` | 1 |
| `history-guide` | 1 |
| `history-schema` | 1 |
| `instruction` | 1 |
| `plugin` | 1 |
| `research` | 1 |
| `routing` | 1 |
| `skill` | 13 |
| `template` | 10 |
| `workflow` | 1 |

The full path list, sizes, and SHA-256 values are in `MANIFEST.json`.
Every file in this directory except `MANIFEST.json` and `SHA256SUMS`
is listed there.

## Not captured

| Path | Reason |
|---|---|
| Active root `README.md` | The snapshot root README.md is snapshot metadata. |
| `scripts/**` | Executable tools; tracked in `harness/integrity/scripts.json`. |
| `tests/**` | Regression tests; executable verification surface. |
| `harness/history/events.jsonl` | Append-only history; captured by events. |
| `harness/history/index.json` | Derived cache rebuilt from events.jsonl. |
| `harness/baseline/**` | Snapshot storage. |
| `harness/accepted/**` | Human-approved snapshot storage. |
| `harness/proposals/**`, `harness/experiments/**` | Evolution workspace. |
| `harness/releases/**` | Release evidence. |
| `repositories/**`, `worktrees/**` | Upstream data, not harness state. |
| `contributions/**` | Per-contribution evidence packages. |
| `evaluations/cases/**`, `evaluations/runs/**` | Evaluation data and outputs. |

## Verification

```bash
cd harness/baseline/HARNESS_v0.8.2
sha256sum -c SHA256SUMS
cd -
python3 scripts/check-baseline.py --snapshot harness/baseline/HARNESS_v0.8.2
python3 scripts/restore-snapshot.py --snapshot harness/baseline/HARNESS_v0.8.2 --target /tmp/opencode/restore-check
scripts/verify-workspace.sh
```

`scripts/restore-snapshot.py` verifies the snapshot and, with `--apply
--target <dir>`, copies only manifest payload files. This `README.md`,
`MANIFEST.json`, and `SHA256SUMS` are metadata and are never restored.
Existing files require `--force`; unexpected managed files require
`--prune`; both create verified backups.

## Immutability

Do not edit this directory. Create a newer snapshot after the evolution
protocol or a reviewed maintenance release completes. Rollback restores
the payload, verifies hashes, runs `scripts/verify-workspace.sh`, and
records a `harness.rollback` event.
