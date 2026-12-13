# Accepted Harness Versions

Human-approved snapshots live here:

```text
accepted/HARNESS_v<version>/
├── AGENTS.md
├── AGENT_ROUTING.md
├── WORKFLOW.md
├── .opencode/...
├── MANIFEST.json
├── SHA256SUMS
└── README.md
```

## Rules

- Add a new version; never edit an accepted version in place.
- Include the proposal ID, experiment ID, decision date, and approver in
  `MANIFEST.json`.
- Include a complete `SHA256SUMS` for the snapshot.
- Verify with:

  ```bash
  cd harness/accepted/HARNESS_v<version>
  sha256sum -c SHA256SUMS
  ```

- Activation copies the accepted snapshot into the active paths and records a
  `harness.activated` event.
- Rollback restores a snapshot, verifies hashes, runs
  `scripts/verify-workspace.sh`, and records a `harness.rollback` event.
- The initial `0.1.0` snapshot lives under `baseline/`, not here. It is still the
  first accepted version for rollback purposes.
