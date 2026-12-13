---
name: Browser Review Handoff
description: Prepare a sanitized, self-contained evidence package for manual review by ChatGPT, Claude.ai, or Kimi.ai.
---

# Browser Review Handoff

Browser assistants have no repository access and no API integration in this
workspace. They receive only what a human explicitly transfers. The handoff must
be self-contained, minimal, and safe to share.

## When to use

- ChatGPT/GPT-6: architecture review, issue qualification, design specification,
  independent final adjudication.
- Claude.ai: adversarial code review, debugging hypotheses, independent
  technical analysis.
- Kimi.ai: large-context repository/documentation analysis, alternative
  approaches.

Do not use a browser assistant as a substitute for tests or upstream CI.

## Sanitization checklist

Before writing the handoff:

- [ ] Remove secrets, tokens, credentials, private keys, and connection strings.
- [ ] Remove `.env` contents, customer data, private URLs, and internal hostnames.
- [ ] Remove unapproved company source or proprietary code.
- [ ] Check that code excerpts are from a public repository or are approved for
      sharing.
- [ ] Replace private identifiers with placeholders when they are not needed.
- [ ] Keep only the files needed to answer the question.
- [ ] State the provider/privacy assumption: if terms are unknown, do not send
      non-public code.

If you cannot sanitize the package, do not create it. Ask a human.

## Package structure

Use [templates/browser-handoff.md](../../../templates/browser-handoff.md). A
handoff should contain:

1. **Question** — one precise question.
2. **Context** — repository name/URL (if public), base commit, language/runtime.
3. **Acceptance criteria** — what a correct answer must satisfy.
4. **Evidence** — focused diff, failing test, relevant source excerpts, test
   output, and review findings.
5. **Constraints** — what the assistant must not assume or propose.
6. **Expected output format** — findings with severity, evidence, and confidence.
7. **What is not included** — so the assistant does not overclaim.

Keep the package under the assistant's practical context limit. Prefer excerpts
with `path:line` references over whole files.

## Prompts

### ChatGPT/GPT-6 — design or adjudication

```text
You are reviewing a proposed open-source change. Use only the evidence below.
Do not assume access to the repository.

Question: <one question>

Acceptance criteria:
<criteria>

Evidence:
<sanitized diff, context, test output>

Return:
1. Whether the design satisfies the criteria, with reasoning.
2. The strongest counterargument.
3. Missing evidence or tests.
4. Risks and unknowns.
5. A recommendation: proceed, revise, or stop.

Do not claim to have run tests. Mark unknowns as unknown.
```

### Claude.ai — adversarial review

```text
Act as an independent adversarial reviewer. Your job is to find defects, not to
agree with the implementer.

Question: <one question>

Patch:
<sanitized diff>

Relevant source and tests:
<excerpts>

Acceptance criteria:
<criteria>

Report findings by severity with file:line references and a concrete failure
scenario. Distinguish defects, risks, and speculation. State what you could not
review. Do not claim to have run tests.
```

### Kimi.ai — large-context analysis

```text
You are analyzing a large public repository context. Use only the material below.

Question: <one question>

Repository and base commit:
<public URL and commit>

Material:
<file tree, selected source, docs, issue text>

Return:
1. The execution path relevant to the question.
2. Contradictions or missing links.
3. Alternative approaches with trade-offs.
4. What cannot be concluded from this material.
```

## Record the result

After manual transfer, record in the contribution directory:

- Assistant name and model/version, if visible.
- Date.
- Handoff file path and checksum.
- The response or a link to it.
- Your disposition: accepted, rejected, or unresolved.
- Any claim that needs local verification.

Do not paste the entire response into the event log. Reference the artifact.

## Constraints

- No automatic browser interaction.
- No APIs, scraping, or session automation.
- No secrets or unapproved private code.
- Do not present assistant output as test evidence.
- Do not let two assistants' agreement substitute for a reproduction.
- If the assistant contradicts local evidence, investigate; do not average the
  opinions.

## Output

`BROWSER_HANDOFF.md` (one file per question) and, if used, a recorded response
artifact. Both live in the contribution directory.
