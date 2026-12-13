# Experience Store and Event History

`harness/history/` is the long-term engineering memory. It is deliberately
filesystem-based so agents can retrieve evidence without loading every past
conversation.

## Files

| File | Role |
|---|---|
| `events.jsonl` | Authoritative, append-only event log. One JSON object per line. |
| `event.schema.json` | Machine-readable schema for events. |
| `index.json` | Derived retrieval index (cache). Rebuild with `scripts/index-history.py`. |
| `summaries/<task_id>.md` | Compact task summaries, written at close-out. |
| `README.md` | This document. |

`events.jsonl` is protected against direct editing by the `edit` tool. Use
`scripts/append-event.py`. `index.json` is derived and may be regenerated; it is
not authoritative.

## Event schema

Every event contains:

| Field | Meaning |
|---|---|
| `schema_version` | `1.0.0` for this version. |
| `event_id` | `evt-YYYYMMDDTHHMMSSZ-<8 hex>`, unique. |
| `timestamp` | UTC ISO 8601 in the exact form `YYYY-MM-DDTHH:MM:SSZ`; offsets are rejected. |
| `task_id` | Non-empty single-component contribution/task identifier (no `/`, `\`, or `..`), or `null`. |
| `run_id` | Non-empty single-component run/session identifier (no `/`, `\`, or `..`), or `null`. |
| `event_type` | One of the vocabulary below. |
| `actor` | `human:<name>`, `agent:<id>`, `browser:<assistant>`, or `system:<id>`; the value is self-declared, not authenticated. |
| `model` | `{provider, id, variant, status}` or `null` when not applicable. |
| `harness_version` | Strict SemVer 2.0.0 harness version in use, e.g. `0.4.1`. |
| `artifacts` | Array of `{path, kind, sha256, status, note?}` references. |
| `outcome` | `{status, summary}`. |
| `evidence` | Array of strings or `{kind, ref, note?}` references. |
| `measurements` | Optional; unavailable values use `{"value": null, "status": "unknown"}`. |
| `notes` | Optional free text. |
| `correction_of` | For `correction.recorded`, the original `event_id`. |
| `integrity` | SHA-256 hash-chain record (`chain_version`, `seq`, `prev_line_sha256`, `entry_sha256`, plus `legacy_prefix_*` on line 33). |
| `provenance` | Runtime provenance (`workspace_root`, `canonical_root_match`, `session_id`, `session_location`, `session_location_match`, `active_baseline_version`, `harness_version_override`, `model_verification_source`, `human_approval_ref`, `approval_signature_verified`, `approval_key_id`). |

External tamper evidence (`B1`, `B6`):
- `scripts/witness-history.py checkpoint` records an Ed25519-signed RFC-6962
  Merkle checkpoint outside the workspace
  (`~/.local/state/oss-contribution-harness/witness/history-witness.jsonl`) plus
  a C2SP-compatible signed note (`latest.checkpoint.txt`), verified against
  pinned `harness/integrity/witness.pub` via
  `scripts/witness-history.py verify --require-signature`.
- `scripts/sign-approval.py mint` mints Ed25519 human-approval receipts verified
  against pinned `harness/integrity/human-approval.pub` via
  `scripts/append-event.py --approval-receipt <receipt.json>`.

### Model status

- `verified` — exact provider/model ID observed in the runtime or catalogue.
- `reported` — supplied by a person or document, not independently observed.
- `unknown` — unavailable.

Do not guess. A null or `unknown` is more useful than a fabricated value.

### Outcome status

`completed`, `failed`, `blocked`, `rejected`, `accepted`, `in_progress`,
`unknown`.

## Event vocabulary

### Workspace and harness

- `workspace.created`
- `harness.baseline.created`
- `harness.baseline.verified`
- `harness.proposal.created`
- `harness.proposal.screened`
- `harness.experiment.started`
- `harness.experiment.completed`
- `harness.decision`
- `harness.activated`
- `harness.rollback`

### Contribution task

- `task.started`
- `task.qualified`
- `issue.qualified`
- `task.abandoned`
- `task.completed`
- `contribution.created`
- `contribution.archived`
- `repo.recon.completed`
- `spec.approved`
- `implementation.started`
- `test.executed`
- `review.requested`
- `review.completed`
- `browser.handoff.created`
- `browser.feedback.received`
- `pr.prepared`
- `pr.submitted`
- `human.decision`

### Evaluation, discovery, and learning

- `model.evaluation.started`
- `model.evaluation.completed`
- `recurrence.observed`
- `evidence.recorded`
- `correction.recorded`
- `investigation.started`
- `hypothesis.tested`
- `discovery.recorded`
- `capability.created`
- `memory.recorded`

New event types require updating `event.schema.json`, `scripts/append-event.py`,
and this document in the same change. The vocabulary is part of history
integrity, so it requires a human design review, not an autonomous harness
proposal.

> **Scope note (vs. Membrane 3 `~/.local/state/meta-harness/`):**
> `harness/history/` is the workspace-level governance and provenance ledger
> (baselines, approvals, milestones, and exported trace summaries).
> Cross-session M1/M2 learning artifacts (`EpisodeRecord`, `DiagnosisRecord`,
> and validated `KnowledgeUnit`) live strictly outside the workspace in
> `~/.local/state/meta-harness/` (managed offline by `scripts/mh_*.py` and
> read-only via `mh_retrieve --m2-safe`).

## Append an event

```bash
scripts/append-event.py \
  --type task.qualified \
  --task-id psf__requests-1234-timeout-retry \
  --run-id run-20261117-01 \
  --actor agent:plan \
  --model-provider opencode \
  --model-id deepseek-v4.1-flash-free \
  --harness-version 0.1.0 \
  --outcome completed \
  --summary "Issue reproduced; no duplicate PR; scope bounded." \
  --artifact 'contributions/active/psf__requests/1234-timeout-retry/ISSUE_BRIEF.md|issue-brief' \
  --evidence "git -C repositories/psf__requests log --oneline -20"
```

The script:

- Validates the event schema and the existing history before writing.
- Refuses to append if any earlier line is malformed, if event IDs are not
  unique, or if the final record is not newline-terminated.
- Generates `event_id` and a UTC `timestamp` ending in `Z`.
- Computes SHA-256 for artifacts that exist and marks missing artifacts.
- Appends exactly one JSONL line under an exclusive file lock.
- Re-validates after writing; it never rewrites earlier records.

Do not append with a text editor. If `events.jsonl` is malformed or incomplete,
do not silently repair it. Preserve the file, report the exact line, and follow
the correction procedure only after a human approves a documented repair.

## Build the index

```bash
scripts/index-history.py
scripts/index-history.py --check
```

`scripts/index-history.py` validates `events.jsonl` against `event.schema.json`
before indexing, deduplicates repeated artifact references within an event, and
writes `index.json` atomically. The index contains:

- Source hash and event count.
- Event counts by type.
- Task IDs with line numbers, event types, and last timestamp.
- Run IDs with the same.
- Artifact paths and hashes.

Agents should read `index.json` first, then only the relevant event lines and
artifacts. Do not load the full log by default.

## Summaries

At task close-out, write `summaries/<task_id>.md` from
[templates/retrospective.md](../../templates/retrospective.md). Keep it compact:

- Outcome and disposition.
- What worked and what failed.
- Recurrence evidence.
- Measurements or `unknown`.
- Links to full artifacts.
- Candidate harness improvements, or **No change**.

The summary is for retrieval and comparison. The full evidence stays in the
contribution package.

## Append-only convention, hash chaining, and external Merkle witness (v0.2.0)

- New events are appended via `scripts/append-event.py`, which attaches a
  SHA-256 `integrity` hash-chain record (`seq`, `prev_line_sha256`,
  `entry_sha256`, and on the first chained event after legacy lines,
  `legacy_prefix_lines` + `legacy_prefix_sha256` committing to the exact bytes
  of all preceding legacy records).
- Past decisions are never rewritten. Modifying even one byte of any legacy or
  chained event breaks validation.
- Corrections are new `correction.recorded` events referencing an earlier event
  ID. Self-references and missing or later targets are rejected.
- `scripts/append-event.py --session-id <id>` (or `--session-export <json>`)
  populates runtime-verified model IDs and exact token/cost/timing measurements
  directly from OpenCode session data, rejecting CLI/runtime model mismatches.
- `human:*` governance events (`human.decision`, `harness.decision`,
  `harness.activated`, `harness.rollback`) require an explicit `--approval-ref`.
- External tamper-evident RFC-6962 Merkle checkpoints live outside the
  workspace at `~/.local/state/oss-contribution-harness/witness/history-witness.jsonl`
  (mode `0700`/`0600`, denied by OpenCode permissions and hard `policies`). Use
  `scripts/witness-history.py checkpoint` after appending and
  `scripts/witness-history.py verify` to check integrity and assurance
  separately (detecting edit, delete/tail-truncation, reorder, and
  fork/equivocation; see [../../SECURITY.md](../../SECURITY.md)
  for the remaining same-UID host boundary).
- Raw sanitized OpenCode session traces are archived under
  `harness/history/traces/<session_id>/` via `scripts/export-trace.py`
  (`summary.json`, `steps.jsonl`, optional `raw_sanitized.json`).

## Privacy and secrets

- Never store secrets, tokens, credentials, private keys, customer data, or
  unapproved private source.
- Store paths and hashes for sensitive artifacts, not contents.
- Browser handoffs must be sanitized before they are referenced.
- If an event accidentally contains sensitive data, do not silently edit it.
  Stop, report to the human, and follow the correction procedure without
  reproducing the secret.

## Example event

```json
{"schema_version":"1.0.0","event_id":"evt-20261117T190000Z-a1b2c3d4","timestamp":"2026-11-17T19:00:00Z","task_id":"psf__requests-1234-timeout-retry","run_id":"run-20261117-01","event_type":"task.qualified","actor":"agent:plan","model":{"provider":"opencode","id":"deepseek-v4.1-flash-free","variant":null,"status":"verified"},"harness_version":"0.1.0","artifacts":[{"path":"contributions/active/psf__requests/1234-timeout-retry/ISSUE_BRIEF.md","kind":"issue-brief","sha256":"<64 hex>","status":"verified"}],"outcome":{"status":"completed","summary":"Issue reproduced; no duplicate PR; scope bounded."},"evidence":["git -C repositories/psf__requests log --oneline -20"],"measurements":{"tokens":{"value":null,"status":"unknown"}}}
```
