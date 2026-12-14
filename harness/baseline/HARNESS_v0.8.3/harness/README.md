# Harness (`v0.8.3`)

Versioned storage for the interpreted harness, single-source policy, script
integrity manifest, release evidence, and append-only governance history.

## Layout

```text
harness/
├── baseline/
│   ├── HARNESS_v0.8.2/             preserved immutable v0.8.2 rollback baseline
│   └── HARNESS_v0.8.3/             active immutable baseline snapshot + MANIFEST.json + SHA256SUMS
│                                   (historical pre-public snapshots v0.1.0-v0.8.1 archived in private R&D repo)
├── proposals/
│   └── <proposal_id>/              candidate evolution proposals and screening evidence
├── experiments/
│   └── <experiment_id>/            controlled baseline-vs-candidate evaluations
├── accepted/
│   └── HARNESS_v<version>/         human-approved snapshots
├── policy/
│   ├── policy-source.json          single-source security policy (v0.8.3)
│   └── local-contributor.json      (gitignored, agent-edit-denied) local GitHub username for OSS publishing
├── integrity/
│   ├── scripts.json                SHA-256 manifest of all 42 scripts in scripts/
│   ├── witness.pub                 (gitignored, local bootstrap) Ed25519 history witness public key
│   ├── human-approval.pub          (gitignored, local bootstrap) Ed25519 human-approval public key
│   └── m3-witness.pub              (gitignored, local bootstrap) Ed25519 M3 state verifier public key
├── releases/
│   ├── v0.7.0/EVALUATION_REPORT.md Historical Membranes 1-2 paired trials & Harbor Terminal-Bench 3.0 pilot
│   ├── v0.8.1/M2_RELEASE_EVIDENCE.md M1+M2 verification & 9-round author-run adversarial review ledger
│   ├── v0.8.2/PUBLIC_RELEASE_EVIDENCE.md v0.8.2 public-portability, security & Apache-2.0 IP validation record
│   └── v0.8.3/RELEASE_EVIDENCE.md  v0.8.3 P1/P2 shell/plugin/policy security & maintenance release record
└── history/
    ├── events.jsonl                append-only governance event log
    ├── event.schema.json           event schema
    ├── index.json                  derived retrieval index
    ├── summaries/                  compact task summaries (gitignored locally)
    └── README.md                   schema, vocabulary, and M3 disambiguation
```

*External host stores (strictly outside this directory, hard-denied to agents and masked in `bwrap`):*
- `~/.local/state/meta-harness/` — Ed25519-pinned M3 learning store (`episodes/`, `diagnoses/`, `knowledge/`, `integrity/`, `keys/`).
- `~/.local/state/opencode/harness-spool/` — durable crash-resilient DLP-scrubbed turn capture spool.
- `~/.local/state/oss-contribution-harness/` — Merkle witness log, private signing keys, and optional holdout eval vault.

## Versioning & Immutability

- **`HARNESS_v0.8.3`** is the active portable public baseline (46 governed
  payload files), built cleanly on top of preserved immutable **`HARNESS_v0.8.2`**
  and Milestone 2 **`HARNESS_v0.8.1`**.
- `integrity/scripts.json` records the SHA-256, byte size, executable bit, and
  entrypoint status for all **42** scripts in `scripts/`.
- Accepted baselines under `baseline/` and `accepted/` are immutable rollback
  anchors — never edit them in place. Cut a new snapshot with
  `scripts/create-snapshot.py` and verify via `scripts/check-baseline.py` and
  `scripts/check-active-drift.py`.
- Restore payload files only with `scripts/restore-snapshot.py` (never `cp -a`,
  because snapshot `README.md`, `MANIFEST.json`, and `SHA256SUMS` are metadata).
- `history/events.jsonl` is append-only; use `scripts/append-event.py`.

## Key Release Evidence

- [releases/v0.8.3/RELEASE_EVIDENCE.md](releases/v0.8.3/RELEASE_EVIDENCE.md) — `HARNESS_v0.8.3` P1/P2 shell/plugin/policy security hardening, governed doc sync, and maintenance record.
- [releases/v0.8.2/PUBLIC_RELEASE_EVIDENCE.md](releases/v0.8.2/PUBLIC_RELEASE_EVIDENCE.md) — Public release portability, external-user security fixes, clean-room checks, and Apache-2.0 IP validation.
- [releases/v0.8.1/M2_RELEASE_EVIDENCE.md](releases/v0.8.1/M2_RELEASE_EVIDENCE.md) — Untouched Milestone 1+2 verification & 9-round author-run adversarial review ledger (see errata in `docs/PUBLIC_EVIDENCE_AND_CLAIM_LEDGER.md`).
- [releases/v0.7.0/EVALUATION_REPORT.md](releases/v0.7.0/EVALUATION_REPORT.md) — Historical `two_membrane_v1` paired trials and Terminal-Bench 3.0 Harbor pilot.

## Evolution

The human-gated evolution protocol lives in [../EVOLUTION_PROTOCOL.md](../EVOLUTION_PROTOCOL.md):
observe and diagnose -> propose one principal change with a falsifiable
hypothesis -> independent screening -> controlled comparison -> explicit human
authorization -> snapshot, activate, and record (with verified rollback). There
is no automatic mutation or background activation.
