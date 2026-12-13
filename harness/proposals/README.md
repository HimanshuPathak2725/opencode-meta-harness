# Proposals

Each candidate harness change gets one directory:

```text
proposals/<proposal_id>/
├── PROPOSAL.md       completed from templates/harness-proposal.md
├── candidate/        proposed files, preserving relative paths
├── evidence/         referenced task summaries, logs, test reports
└── DIFF.md           unified diff against the incumbent
```

## Rules

- One principal mechanism change per proposal.
- Proposal ID: `HP-YYYYMMDD-NNN`.
- Include all eleven required fields from `EVOLUTION_PROTOCOL.md`.
- Cite task IDs, event IDs, artifact paths, and checksums.
- State what the change removes or consolidates to offset context cost.
- Include a rollback path.
- Do not modify active `.opencode/` files from this directory.
- A proposal is not an experiment and not an activation.

## Lifecycle

```text
draft → critic review → approved for experiment → experiment → human decision
      → accepted (snapshot) or rejected (history)
```

Rejected proposals remain here or move to an archive subdirectory with the
rejection record. Do not delete them.
