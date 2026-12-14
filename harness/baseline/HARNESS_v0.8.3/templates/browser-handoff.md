# Browser Review Handoff

- **Task ID:** `{{TASK_ID}}`
- **Target assistant:** ChatGPT / Claude.ai / Kimi.ai
- **Purpose:** design review / adversarial review / large-context analysis / adjudication
- **Date:** `{{CREATED_AT}}`
- **Transfer method:** manual copy/paste
- **Handoff version:** 1

## Question

State one precise question. A handoff with several unrelated questions is hard to
evaluate.

## Context

- Public repository URL:
- Base commit:
- Language/runtime:
- Relevant issue:
- What the change is trying to do:

## Acceptance criteria

- 
- 

## Evidence

### Patch or diff

```diff
<sanitized diff>
```

### Relevant source

```text
<path:line excerpts>
```

### Test evidence

```text
<commands and observed results>
```

### Review findings so far

```text
<sanitized findings>
```

## Constraints

- Use only the evidence in this handoff.
- Do not assume repository access.
- Do not claim to have run tests.
- Mark unknowns as unknown.
- Do not propose changes to permissions, evaluation logic, or security policy.
- Do not infer private data that is not present.

## Expected output

1. Direct answer to the question.
2. Strongest counterargument.
3. Findings by severity, with file/line references where possible.
4. Missing evidence or tests.
5. Recommendation: proceed, revise, or stop.
6. Confidence and what would change it.

## Sanitization checklist

- [ ] No secrets, tokens, credentials, or private keys.
- [ ] No `.env` contents.
- [ ] No customer or personal data.
- [ ] No private URLs or internal hostnames.
- [ ] No unapproved company source.
- [ ] Only public or approved code excerpts.
- [ ] Provider privacy/retention assumption stated.

## What is not included

- 

## Response record

- Received at:
- Response artifact path:
- Summary:
- Claims requiring local verification:
- Disposition: accepted / rejected / unresolved
