# Implementation Spec

- **Task ID:** `{{TASK_ID}}`
- **Issue:** `{{ISSUE_URL}}`
- **Base commit:** `unknown`
- **Worktree:** `{{WORKTREE_PATH}}`
- **Status:** draft / approved
- **Approver:** `unknown`
- **Date:** `{{CREATED_AT}}`

## Problem

What is wrong, for whom, and under what conditions. Avoid restating the whole
issue.

## Root-cause hypothesis

State the mechanism you believe causes the behavior. Cite the execution path and
source references.

## Minimal change

Describe the smallest change that addresses the cause.

- Files/functions:
- Behavior change:
- Data/API change:
- Migration/compatibility impact:

## Why this is the right scope

- Why not a local workaround:
- Why not a larger refactor:
- Why not a dependency upgrade:
- What is deliberately left unchanged:

## Test plan

| Test | Purpose | Before behavior | After behavior |
|---|---|---|---|
| | | | |

- Narrow test command:
- Regression suite:
- Boundary/error cases:
- Manual verification:
- Tests that will not be added, and why:

## Non-goals

- 

## Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| | | | |

## Rollback

How to revert the change safely. Include files and commands.

## Falsification

What observation would show the hypothesis is wrong? What would you do then?

## Approval

- [ ] Human approved the spec.
- [ ] Scope and non-goals accepted.
- [ ] Test plan accepted.
- [ ] No dependency, permission, or public-API change without separate approval.

Approval is not commit or push authorization.
