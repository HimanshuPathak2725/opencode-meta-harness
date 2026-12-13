#!/usr/bin/env python3
"""Read-only GitHub factual evidence collector for `continuum`.

Architectural boundary:
  - This script is strictly the DETERMINISTIC FACTUAL LAYER.
  - It verifies GitHub authentication and account identity, enforces read-only
    queries (never mutating GitHub or local files), handles GraphQL pagination,
    rate limits, errors, secret redaction, exact UTC reporting windows, strict
    PR-vs-Issue separation, exact GitHub open/closed-unmerged/merged states,
    verbatim CI/check rollups, complete bounded discussion/review-thread
    context, and read-only reconciliation with local `contributions/active/`
    manifests.
  - It intentionally does NOT hardcode interpretative ownership verdicts,
    keyword/regex closure classifications, or bot-name guesses. Contextual
    interpretation of maintainer discussions, next-action ownership,
    supersession, inactivity, and uncertainty belongs to the agentic
    `continuum` + `trust` workflow reading this factual dossier.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

import publish_capabilities  # noqa: E402

SCHEMA_VERSION = "2.0.0"

# Purely factual GitHub lifecycle states (exact invariants from GitHub metadata).
FACTUAL_STATE_OPEN = "OPEN"
FACTUAL_STATE_CLOSED_UNMERGED = "CLOSED_UNMERGED"
FACTUAL_STATE_MERGED = "MERGED"
FACTUAL_STATE_CLOSED = "CLOSED"
FACTUAL_STATE_UNKNOWN = "UNKNOWN"

VIEW_ALIASES = {
    "all": "all",
    "overview": "all",
    "full": "all",
    "prs": "open-prs",
    "open-prs": "open-prs",
    "open_prs": "open-prs",
    "issues": "open-issues",
    "open-issues": "open-issues",
    "open_issues": "open-issues",
    "closed": "closed-unmerged",
    "closed-unmerged": "closed-unmerged",
    "closed_unmerged": "closed-unmerged",
    "unmerged": "closed-unmerged",
    "merged": "merged",
    "attention": "attention",
    "active": "attention",
    "action": "attention",
    "action-required": "attention",
}

ITEM_REF_RE = re.compile(r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)#([0-9]+)$")

OPEN_PRS_QUERY = """
query($q: String!, $cursor: String) {
  rateLimit { limit cost remaining resetAt }
  search(query: $q, type: ISSUE, first: 25, after: $cursor) {
    issueCount
    pageInfo { hasNextPage endCursor }
    nodes {
      __typename
      ... on PullRequest {
        number
        title
        url
        state
        isDraft
        createdAt
        updatedAt
        closedAt
        merged
        mergedAt
        mergeable
        reviewDecision
        author { __typename login }
        repository { nameWithOwner isArchived isPrivate }
        labels(first: 15) { nodes { name } }
        assignees(first: 10) { nodes { login } }
        reviewRequests(first: 10) {
          nodes {
            requestedReviewer {
              __typename
              ... on User { login }
              ... on Team { slug }
            }
          }
        }
        latestReviews(first: 10) {
          nodes {
            author { __typename login }
            authorAssociation
            state
            submittedAt
            body
          }
        }
        reviews(last: 10) {
          totalCount
          nodes {
            author { __typename login }
            authorAssociation
            state
            submittedAt
            body
          }
        }
        comments(last: 10) {
          totalCount
          nodes {
            author { __typename login }
            authorAssociation
            createdAt
            updatedAt
            body
          }
        }
        reviewThreads(first: 20) {
          totalCount
          nodes {
            isResolved
            isOutdated
            path
            line
            comments(last: 6) {
              totalCount
              nodes {
                author { __typename login }
                authorAssociation
                createdAt
                body
              }
            }
          }
        }
        recentCommits: commits(last: 3) {
          nodes {
            commit {
              oid
              committedDate
              messageHeadline
            }
          }
        }
        commits(last: 1) {
          nodes {
            commit {
              oid
              committedDate
              messageHeadline
              statusCheckRollup {
                state
                contexts(first: 50) {
                  totalCount
                  nodes {
                    __typename
                    ... on CheckRun {
                      name
                      status
                      conclusion
                    }
                    ... on StatusContext {
                      context
                      state
                      description
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  }
}
"""

OPEN_ISSUES_QUERY = """
query($q: String!, $cursor: String) {
  rateLimit { limit cost remaining resetAt }
  search(query: $q, type: ISSUE, first: 40, after: $cursor) {
    issueCount
    pageInfo { hasNextPage endCursor }
    nodes {
      __typename
      ... on Issue {
        number
        title
        url
        state
        stateReason
        createdAt
        updatedAt
        closedAt
        author { __typename login }
        repository { nameWithOwner isArchived isPrivate }
        labels(first: 20) { nodes { name } }
        assignees(first: 10) { nodes { login } }
        comments(last: 10) {
          totalCount
          nodes {
            author { __typename login }
            authorAssociation
            createdAt
            updatedAt
            body
          }
        }
        timelineItems(last: 10, itemTypes: [CROSS_REFERENCED_EVENT]) {
          nodes {
            __typename
            ... on CrossReferencedEvent {
              createdAt
              actor { __typename login }
              source {
                __typename
                ... on PullRequest {
                  number
                  title
                  url
                  state
                  merged
                  repository { nameWithOwner }
                }
                ... on Issue {
                  number
                  title
                  url
                  state
                  repository { nameWithOwner }
                }
              }
            }
          }
        }
      }
    }
  }
}
"""

CLOSED_UNMERGED_PRS_QUERY = """
query($q: String!, $cursor: String) {
  rateLimit { limit cost remaining resetAt }
  search(query: $q, type: ISSUE, first: 25, after: $cursor) {
    issueCount
    pageInfo { hasNextPage endCursor }
    nodes {
      __typename
      ... on PullRequest {
        number
        title
        url
        state
        isDraft
        createdAt
        updatedAt
        closedAt
        merged
        mergedAt
        author { __typename login }
        repository { nameWithOwner isArchived isPrivate }
        labels(first: 15) { nodes { name } }
        latestReviews(first: 10) {
          nodes {
            author { __typename login }
            authorAssociation
            state
            submittedAt
            body
          }
        }
        reviews(last: 10) {
          totalCount
          nodes {
            author { __typename login }
            authorAssociation
            state
            submittedAt
            body
          }
        }
        comments(last: 10) {
          totalCount
          nodes {
            author { __typename login }
            authorAssociation
            createdAt
            updatedAt
            body
          }
        }
        recentCommits: commits(last: 1) {
          nodes {
            commit {
              oid
              committedDate
              messageHeadline
            }
          }
        }
        timelineItems(last: 15, itemTypes: [CLOSED_EVENT, CROSS_REFERENCED_EVENT]) {
          nodes {
            __typename
            ... on ClosedEvent {
              createdAt
              actor { __typename login }
            }
            ... on CrossReferencedEvent {
              createdAt
              actor { __typename login }
              source {
                __typename
                ... on PullRequest {
                  number
                  title
                  url
                  state
                  merged
                  repository { nameWithOwner }
                }
                ... on Issue {
                  number
                  title
                  url
                  state
                  repository { nameWithOwner }
                }
              }
            }
          }
        }
      }
    }
  }
}
"""

MERGED_PRS_QUERY = """
query($q: String!, $cursor: String) {
  rateLimit { limit cost remaining resetAt }
  search(query: $q, type: ISSUE, first: 30, after: $cursor) {
    issueCount
    pageInfo { hasNextPage endCursor }
    nodes {
      __typename
      ... on PullRequest {
        number
        title
        url
        state
        isDraft
        createdAt
        updatedAt
        closedAt
        merged
        mergedAt
        mergedBy { __typename login }
        mergeCommit { oid }
        author { __typename login }
        repository { nameWithOwner isArchived isPrivate }
        timelineItems(last: 10, itemTypes: [CROSS_REFERENCED_EVENT]) {
          nodes {
            __typename
            ... on CrossReferencedEvent {
              createdAt
              source {
                __typename
                ... on PullRequest {
                  number
                  title
                  url
                  state
                  merged
                  repository { nameWithOwner }
                }
              }
            }
          }
        }
      }
    }
  }
}
"""

SINGLE_ITEM_QUERY = """
query($owner: String!, $name: String!, $num: Int!) {
  rateLimit { limit cost remaining resetAt }
  repository(owner: $owner, name: $name) {
    nameWithOwner
    isArchived
    isPrivate
    issueOrPullRequest(number: $num) {
      __typename
      ... on PullRequest {
        number
        title
        url
        state
        isDraft
        createdAt
        updatedAt
        closedAt
        merged
        mergedAt
        mergeable
        reviewDecision
        author { __typename login }
        repository { nameWithOwner isArchived isPrivate }
        labels(first: 20) { nodes { name } }
        assignees(first: 10) { nodes { login } }
        mergedBy { __typename login }
        mergeCommit { oid }
        reviewRequests(first: 15) {
          nodes {
            requestedReviewer {
              __typename
              ... on User { login }
              ... on Team { slug }
            }
          }
        }
        latestReviews(first: 15) {
          nodes {
            author { __typename login }
            authorAssociation
            state
            submittedAt
            body
          }
        }
        reviews(last: 30) {
          totalCount
          nodes {
            author { __typename login }
            authorAssociation
            state
            submittedAt
            body
          }
        }
        comments(last: 40) {
          totalCount
          nodes {
            author { __typename login }
            authorAssociation
            createdAt
            updatedAt
            body
          }
        }
        reviewThreads(first: 40) {
          totalCount
          nodes {
            isResolved
            isOutdated
            path
            line
            comments(last: 10) {
              totalCount
              nodes {
                author { __typename login }
                authorAssociation
                createdAt
                body
              }
            }
          }
        }
        recentCommits: commits(last: 10) {
          nodes {
            commit {
              oid
              committedDate
              messageHeadline
            }
          }
        }
        commits(last: 1) {
          nodes {
            commit {
              oid
              committedDate
              messageHeadline
              statusCheckRollup {
                state
                contexts(first: 60) {
                  totalCount
                  nodes {
                    __typename
                    ... on CheckRun {
                      name
                      status
                      conclusion
                    }
                    ... on StatusContext {
                      context
                      state
                      description
                    }
                  }
                }
              }
            }
          }
        }
        timelineItems(last: 25, itemTypes: [CLOSED_EVENT, REOPENED_EVENT, CROSS_REFERENCED_EVENT]) {
          nodes {
            __typename
            ... on ClosedEvent {
              createdAt
              actor { __typename login }
            }
            ... on ReopenedEvent {
              createdAt
              actor { __typename login }
            }
            ... on CrossReferencedEvent {
              createdAt
              actor { __typename login }
              source {
                __typename
                ... on PullRequest {
                  number
                  title
                  url
                  state
                  merged
                  repository { nameWithOwner }
                }
                ... on Issue {
                  number
                  title
                  url
                  state
                  repository { nameWithOwner }
                }
              }
            }
          }
        }
      }
      ... on Issue {
        number
        title
        url
        state
        stateReason
        createdAt
        updatedAt
        closedAt
        author { __typename login }
        repository { nameWithOwner isArchived isPrivate }
        labels(first: 20) { nodes { name } }
        assignees(first: 10) { nodes { login } }
        comments(last: 40) {
          totalCount
          nodes {
            author { __typename login }
            authorAssociation
            createdAt
            updatedAt
            body
          }
        }
        timelineItems(last: 20, itemTypes: [CLOSED_EVENT, REOPENED_EVENT, CROSS_REFERENCED_EVENT]) {
          nodes {
            __typename
            ... on ClosedEvent {
              createdAt
              actor { __typename login }
            }
            ... on ReopenedEvent {
              createdAt
              actor { __typename login }
            }
            ... on CrossReferencedEvent {
              createdAt
              actor { __typename login }
              source {
                __typename
                ... on PullRequest {
                  number
                  title
                  url
                  state
                  merged
                  repository { nameWithOwner }
                }
                ... on Issue {
                  number
                  title
                  url
                  state
                  repository { nameWithOwner }
                }
              }
            }
          }
        }
      }
    }
  }
}
"""


def parse_iso_utc(raw: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp string into an aware UTC datetime."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_date(dt: datetime | None) -> str:
    return dt.strftime("%Y-%m-%d") if dt is not None else "unknown"


def _bounded_text(text: Any, limit: int = 1200) -> str:
    """Normalize whitespace slightly while preserving conversational fidelity up to `limit`."""
    if not isinstance(text, str):
        return ""
    cleaned = text.replace("\r\n", "\n").strip()
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 16].rstrip() + "\n...[truncated]"


def _single_line(text: Any, limit: int = 400) -> str:
    if not isinstance(text, str):
        return ""
    cleaned = re.sub(r"\s+", " ", text).strip()
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 3].rstrip() + "..."


def _sanitize_error(message: str) -> str:
    """Scrub any token-like strings from API error messages before returning."""
    out = message or ""
    for _, pat in publish_capabilities.SECRET_LEAK_PATTERNS:
        out = pat.sub("<REDACTED>", out)
    return out.strip()


def _nested_nodes(obj: Any) -> list[dict[str, Any]]:
    if not isinstance(obj, dict):
        return []
    nodes = obj.get("nodes")
    if not isinstance(nodes, list):
        return []
    return [n for n in nodes if isinstance(n, dict)]


def _actor_info(actor: Any) -> tuple[str, str]:
    """Return verbatim (login, __typename) from a GitHub GraphQL Actor object."""
    if not isinstance(actor, dict):
        return "unknown", "Unknown"
    login = str(actor.get("login") or "unknown")
    typename = str(actor.get("__typename") or "Unknown")
    return login, typename


class GitHubReadOnlyClient:
    """Strictly read-only GitHub client backed by authenticated `gh` CLI."""

    def __init__(self, *, timeout: int = 25, retries: int = 1) -> None:
        self.timeout = timeout
        self.retries = retries
        self.api_calls = 0
        self.rate_limit: dict[str, Any] = {}

    def get_authenticated_user(self) -> dict[str, Any]:
        self.api_calls += 1
        resp = publish_capabilities._run_gh_api(
            "user", timeout=self.timeout, retries=self.retries
        )
        if not resp.get("ok"):
            return {
                "ok": False,
                "login": None,
                "status": resp.get("status"),
                "error": _sanitize_error(
                    str(resp.get("error") or "GitHub authentication check failed")
                ),
                "network_error": bool(resp.get("network_error")),
                "headers": resp.get("headers") or {},
            }
        body = resp.get("body")
        login = body.get("login") if isinstance(body, dict) else None
        if not isinstance(login, str) or not login.strip():
            return {
                "ok": False,
                "login": None,
                "status": resp.get("status"),
                "error": "GitHub /user response missing login",
                "network_error": False,
                "headers": resp.get("headers") or {},
            }
        return {
            "ok": True,
            "login": login.strip(),
            "status": resp.get("status"),
            "error": "",
            "network_error": False,
            "headers": resp.get("headers") or {},
        }

    def run_graphql_query(
        self, query: str, variables: dict[str, str | int | None]
    ) -> dict[str, Any]:
        """Execute a strictly read-only GraphQL `query` (mutations rejected)."""
        stripped = query.lstrip()
        if not stripped.startswith("query"):
            raise ValueError("Refusing non-query GraphQL operation in read-only client")

        cmd = ["gh", "api", "-i", "graphql", "-f", f"query={query}"]
        for key, val in variables.items():
            if val is None:
                continue
            if isinstance(val, int) and not isinstance(val, bool):
                cmd.extend(["-F", f"{key}={val}"])
            else:
                cmd.extend(["-f", f"{key}={val}"])

        last_resp: dict[str, Any] | None = None
        for attempt in range(self.retries + 1):
            self.api_calls += 1
            try:
                proc = subprocess.run(
                    cmd,
                    text=True,
                    capture_output=True,
                    timeout=self.timeout,
                    check=False,
                )
            except FileNotFoundError:
                return {
                    "ok": False,
                    "status": None,
                    "headers": {},
                    "data": None,
                    "graphql_errors": [],
                    "error": "gh CLI not installed",
                    "rate_limited": False,
                }
            except subprocess.TimeoutExpired:
                last_resp = {
                    "ok": False,
                    "status": None,
                    "headers": {},
                    "data": None,
                    "graphql_errors": [],
                    "error": "gh api graphql timed out",
                    "rate_limited": False,
                    "network_error": True,
                }
            except OSError as exc:
                return {
                    "ok": False,
                    "status": None,
                    "headers": {},
                    "data": None,
                    "graphql_errors": [],
                    "error": _sanitize_error(f"gh api graphql execution error: {exc}"),
                    "rate_limited": False,
                }
            else:
                parsed = publish_capabilities._parse_gh_api_response(
                    proc.stdout, proc.stderr, proc.returncode
                )
                body = parsed.get("body")
                headers = parsed.get("headers") or {}
                gql_errors: list[dict[str, Any]] = []
                data: dict[str, Any] | None = None
                if isinstance(body, dict):
                    if isinstance(body.get("data"), dict):
                        data = body["data"]
                    if isinstance(body.get("errors"), list):
                        gql_errors = [
                            e for e in body["errors"] if isinstance(e, dict)
                        ]
                if isinstance(data, dict) and isinstance(data.get("rateLimit"), dict):
                    self.rate_limit = dict(data["rateLimit"])

                status = parsed.get("status")
                err_text = _sanitize_error(str(parsed.get("error") or ""))
                rate_limited = (
                    status in {403, 429}
                    and (
                        "rate limit" in err_text.lower()
                        or headers.get("x-ratelimit-remaining") == "0"
                        or "retry-after" in headers
                    )
                ) or any(
                    str(e.get("type", "")).upper() == "RATE_LIMITED"
                    or "rate limit" in str(e.get("message", "")).lower()
                    for e in gql_errors
                )
                if rate_limited and not err_text:
                    err_text = "GitHub API rate limit exceeded"

                last_resp = {
                    "ok": bool(parsed.get("ok")) and data is not None and not rate_limited,
                    "status": status,
                    "headers": headers,
                    "data": data,
                    "graphql_errors": [
                        {
                            "type": e.get("type"),
                            "message": _sanitize_error(str(e.get("message") or "")),
                            "path": e.get("path"),
                        }
                        for e in gql_errors
                    ],
                    "error": err_text,
                    "rate_limited": rate_limited,
                    "network_error": bool(parsed.get("network_error")),
                }
                if not last_resp["network_error"]:
                    return last_resp
            if attempt < self.retries:
                time.sleep(0.4)
        assert last_resp is not None
        return last_resp

    def search_paginated(
        self,
        query_doc: str,
        search_string: str,
        *,
        max_pages: int = 20,
    ) -> dict[str, Any]:
        """Paginate a GraphQL search query completely (or flag truncation explicitly)."""
        nodes: list[dict[str, Any]] = []
        warnings: list[str] = []
        errors: list[str] = []
        cursor: str | None = None
        pages_fetched = 0
        reported_total: int | None = None
        truncated = False
        rate_limited = False

        while pages_fetched < max_pages:
            resp = self.run_graphql_query(
                query_doc, {"q": search_string, "cursor": cursor}
            )
            pages_fetched += 1
            for gerr in resp.get("graphql_errors") or []:
                msg = gerr.get("message") or "GraphQL partial error"
                warnings.append(f"GraphQL error ({gerr.get('type') or 'unknown'}): {msg}")

            if resp.get("rate_limited"):
                rate_limited = True
                truncated = True
                errors.append(resp.get("error") or "GitHub API rate limit reached")
                break

            if not resp.get("ok"):
                truncated = True
                errors.append(
                    resp.get("error")
                    or f"GitHub search query failed (HTTP {resp.get('status')})"
                )
                break

            search = (resp.get("data") or {}).get("search")
            if not isinstance(search, dict):
                truncated = True
                errors.append("GitHub GraphQL response missing 'search' object")
                break

            if isinstance(search.get("issueCount"), int):
                reported_total = search["issueCount"]

            raw_nodes = search.get("nodes")
            if isinstance(raw_nodes, list):
                for node in raw_nodes:
                    if isinstance(node, dict) and node:
                        nodes.append(node)
                    elif node is None:
                        warnings.append(
                            "Inaccessible or null node omitted by GitHub API "
                            "(possible repository permission or SAML SSO restriction)"
                        )

            page_info = search.get("pageInfo") or {}
            has_next = bool(page_info.get("hasNextPage"))
            next_cursor = page_info.get("endCursor")
            if not has_next:
                break
            if not isinstance(next_cursor, str) or not next_cursor:
                truncated = True
                warnings.append("Pagination indicated hasNextPage=true without endCursor")
                break
            cursor = next_cursor
        else:
            truncated = True
            warnings.append(
                f"Pagination stopped at max_pages={max_pages} ({len(nodes)} item(s) collected)"
            )

        if reported_total is not None and reported_total > len(nodes) and not truncated:
            truncated = True
            warnings.append(
                f"GitHub reported {reported_total} matching item(s) but returned {len(nodes)} "
                "(GitHub Search caps results at 1,000 items or omits inaccessible nodes)"
            )

        return {
            "ok": not errors,
            "nodes": nodes,
            "reported_total": reported_total,
            "pages_fetched": pages_fetched,
            "truncated": truncated,
            "rate_limited": rate_limited,
            "warnings": warnings,
            "errors": errors,
        }

    def fetch_single_item(self, owner: str, name: str, number: int) -> dict[str, Any]:
        """Targeted read-only deep fetch for a single PR or issue."""
        resp = self.run_graphql_query(
            SINGLE_ITEM_QUERY, {"owner": owner, "name": name, "num": number}
        )
        warnings = [
            f"GraphQL error ({g.get('type') or 'unknown'}): {g.get('message') or 'partial error'}"
            for g in (resp.get("graphql_errors") or [])
        ]
        if resp.get("rate_limited") or not resp.get("ok"):
            return {
                "ok": False,
                "node": None,
                "warnings": warnings,
                "errors": [
                    resp.get("error")
                    or f"Failed to fetch {owner}/{name}#{number} (HTTP {resp.get('status')})"
                ],
            }
        repo = (resp.get("data") or {}).get("repository")
        if not isinstance(repo, dict):
            return {
                "ok": False,
                "node": None,
                "warnings": warnings,
                "errors": [f"Repository {owner}/{name} is inaccessible or not found"],
            }
        node = repo.get("issueOrPullRequest")
        if not isinstance(node, dict) or not node:
            return {
                "ok": False,
                "node": None,
                "warnings": warnings,
                "errors": [f"Item {owner}/{name}#{number} was not found"],
            }
        return {"ok": True, "node": node, "warnings": warnings, "errors": []}


def resolve_reporting_window(
    *,
    now: datetime,
    days: int = 30,
    since_str: str | None = None,
    until_str: str | None = None,
) -> tuple[datetime, datetime]:
    """Compute inclusive UTC reporting window [start, end]."""
    if days < 1:
        raise ValueError("--days must be >= 1")
    if until_str:
        try:
            u_date = date.fromisoformat(until_str)
        except ValueError as exc:
            raise ValueError(f"invalid --until date {until_str!r}; expected YYYY-MM-DD") from exc
        end_dt = datetime(
            u_date.year, u_date.month, u_date.day, 23, 59, 59, tzinfo=timezone.utc
        )
    else:
        end_dt = now.astimezone(timezone.utc)

    if since_str:
        try:
            s_date = date.fromisoformat(since_str)
        except ValueError as exc:
            raise ValueError(f"invalid --since date {since_str!r}; expected YYYY-MM-DD") from exc
        start_dt = datetime(
            s_date.year, s_date.month, s_date.day, 0, 0, 0, tzinfo=timezone.utc
        )
    else:
        start_day = (end_dt - timedelta(days=days)).date()
        start_dt = datetime(
            start_day.year, start_day.month, start_day.day, 0, 0, 0, tzinfo=timezone.utc
        )

    if start_dt > end_dt:
        raise ValueError(
            f"reporting window start ({format_date(start_dt)}) is after end ({format_date(end_dt)})"
        )
    return start_dt, end_dt


def _repo_name(node: dict[str, Any]) -> str:
    repo = node.get("repository")
    if isinstance(repo, dict) and isinstance(repo.get("nameWithOwner"), str):
        return repo["nameWithOwner"]
    url = node.get("url")
    if isinstance(url, str):
        m = re.match(r"^https://github\.com/([^/]+/[^/]+)/", url)
        if m:
            return m.group(1)
    return "unknown/unknown"


def _requested_reviewers(node: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for req in _nested_nodes(node.get("reviewRequests")):
        rv = req.get("requestedReviewer")
        if not isinstance(rv, dict):
            continue
        if rv.get("login"):
            out.append(str(rv["login"]))
        elif rv.get("slug"):
            out.append(f"team:{rv['slug']}")
    return out


def _extract_recent_commits(node: dict[str, Any]) -> list[dict[str, Any]]:
    raw = _nested_nodes(node.get("recentCommits")) or _nested_nodes(node.get("commits"))
    commits: list[dict[str, Any]] = []
    seen_oids: set[str] = set()
    for item in raw:
        cm = item.get("commit") if isinstance(item, dict) else None
        if not isinstance(cm, dict):
            continue
        oid = str(cm.get("oid") or "")
        if oid and oid in seen_oids:
            continue
        if oid:
            seen_oids.add(oid)
        commits.append(
            {
                "oid": oid[:10] if oid else None,
                "committed_at": cm.get("committedDate"),
                "headline": _single_line(cm.get("messageHeadline"), 140) or None,
            }
        )
    return commits


def _extract_ci_facts(node: dict[str, Any]) -> dict[str, Any]:
    """Extract verbatim CI/check rollup facts from head commit (zero ownership verdicts)."""
    commits = _nested_nodes(node.get("commits"))
    if not commits:
        return {
            "available": False,
            "head_commit_oid": None,
            "head_committed_at": None,
            "rollup_state": None,
            "total_contexts": 0,
            "contexts_returned": 0,
            "contexts_truncated": False,
            "counts": {
                "passed_or_neutral": 0,
                "failed": 0,
                "cancelled": 0,
                "action_required": 0,
                "pending": 0,
                "other": 0,
            },
            "non_green_checks": [],
        }

    cm = commits[-1].get("commit") if isinstance(commits[-1], dict) else None
    if not isinstance(cm, dict):
        return {
            "available": False,
            "head_commit_oid": None,
            "head_committed_at": None,
            "rollup_state": None,
            "total_contexts": 0,
            "contexts_returned": 0,
            "contexts_truncated": False,
            "counts": {
                "passed_or_neutral": 0,
                "failed": 0,
                "cancelled": 0,
                "action_required": 0,
                "pending": 0,
                "other": 0,
            },
            "non_green_checks": [],
        }

    head_oid = str(cm.get("oid") or "")[:10] or None
    head_dt = cm.get("committedDate")
    rollup = cm.get("statusCheckRollup")
    if rollup is None:
        return {
            "available": True,
            "head_commit_oid": head_oid,
            "head_committed_at": head_dt,
            "rollup_state": None,
            "total_contexts": 0,
            "contexts_returned": 0,
            "contexts_truncated": False,
            "counts": {
                "passed_or_neutral": 0,
                "failed": 0,
                "cancelled": 0,
                "action_required": 0,
                "pending": 0,
                "other": 0,
            },
            "non_green_checks": [],
        }
    if not isinstance(rollup, dict):
        return {
            "available": False,
            "head_commit_oid": head_oid,
            "head_committed_at": head_dt,
            "rollup_state": None,
            "total_contexts": 0,
            "contexts_returned": 0,
            "contexts_truncated": False,
            "counts": {
                "passed_or_neutral": 0,
                "failed": 0,
                "cancelled": 0,
                "action_required": 0,
                "pending": 0,
                "other": 0,
            },
            "non_green_checks": [],
        }

    rollup_state = str(rollup.get("state") or "").upper() or None
    ctx_obj = rollup.get("contexts") if isinstance(rollup.get("contexts"), dict) else {}
    ctx_nodes = _nested_nodes(ctx_obj)
    total_contexts = (
        ctx_obj.get("totalCount")
        if isinstance(ctx_obj.get("totalCount"), int)
        else len(ctx_nodes)
    )

    counts = {
        "passed_or_neutral": 0,
        "failed": 0,
        "cancelled": 0,
        "action_required": 0,
        "pending": 0,
        "other": 0,
    }
    non_green: list[dict[str, Any]] = []

    for ctx in ctx_nodes:
        typename = ctx.get("__typename")
        if typename == "CheckRun" or ("conclusion" in ctx or "status" in ctx and "name" in ctx):
            name = str(ctx.get("name") or "check")
            status = str(ctx.get("status") or "").upper() or None
            conclusion = str(ctx.get("conclusion") or "").upper() or None
            if status in {"QUEUED", "IN_PROGRESS", "WAITING", "PENDING", "REQUESTED"}:
                counts["pending"] += 1
                non_green.append({"name": name, "status": status, "conclusion": conclusion})
            elif conclusion in {"SUCCESS", "NEUTRAL", "SKIPPED"}:
                counts["passed_or_neutral"] += 1
            elif conclusion == "CANCELLED":
                counts["cancelled"] += 1
                non_green.append({"name": name, "status": status, "conclusion": conclusion})
            elif conclusion == "ACTION_REQUIRED":
                counts["action_required"] += 1
                non_green.append({"name": name, "status": status, "conclusion": conclusion})
            elif conclusion in {"FAILURE", "TIMED_OUT", "STARTUP_FAILURE", "STALE"}:
                counts["failed"] += 1
                non_green.append({"name": name, "status": status, "conclusion": conclusion})
            else:
                counts["other"] += 1
                non_green.append({"name": name, "status": status, "conclusion": conclusion})
        else:
            name = str(ctx.get("context") or "status")
            state = str(ctx.get("state") or "").upper() or None
            desc = _single_line(ctx.get("description"), 120) or None
            if state == "SUCCESS":
                counts["passed_or_neutral"] += 1
            elif state in {"PENDING", "EXPECTED"}:
                counts["pending"] += 1
                non_green.append({"name": name, "status": state, "conclusion": state, "description": desc})
            elif state in {"FAILURE", "ERROR"}:
                counts["failed"] += 1
                non_green.append({"name": name, "status": state, "conclusion": state, "description": desc})
            else:
                counts["other"] += 1
                non_green.append({"name": name, "status": state, "conclusion": state, "description": desc})

    return {
        "available": True,
        "head_commit_oid": head_oid,
        "head_committed_at": head_dt,
        "rollup_state": rollup_state,
        "total_contexts": total_contexts,
        "contexts_returned": len(ctx_nodes),
        "contexts_truncated": total_contexts > len(ctx_nodes),
        "counts": counts,
        "non_green_checks": non_green,
    }


def _extract_review_threads(
    node: dict[str, Any], *, target_account: str, body_limit: int
) -> dict[str, Any]:
    rt = node.get("reviewThreads")
    if not isinstance(rt, dict):
        return {
            "available": False,
            "total_count": 0,
            "returned_count": 0,
            "resolved_count": 0,
            "unresolved_count": 0,
            "truncated": False,
            "unresolved_threads": [],
        }
    nodes = _nested_nodes(rt)
    total = rt.get("totalCount") if isinstance(rt.get("totalCount"), int) else len(nodes)
    resolved = 0
    unresolved = 0
    unresolved_threads: list[dict[str, Any]] = []
    target_low = target_account.lower()

    for th in nodes:
        if th.get("isResolved") is True:
            resolved += 1
            continue
        unresolved += 1
        c_obj = th.get("comments") if isinstance(th.get("comments"), dict) else {}
        c_nodes = _nested_nodes(c_obj)
        c_total = c_obj.get("totalCount") if isinstance(c_obj.get("totalCount"), int) else len(c_nodes)
        thread_comments = []
        for c in c_nodes:
            login, actor_type = _actor_info(c.get("author"))
            thread_comments.append(
                {
                    "author": login,
                    "author_type": actor_type,
                    "author_association": str(c.get("authorAssociation") or "NONE").upper(),
                    "is_contributor": login.lower() == target_low,
                    "created_at": c.get("createdAt"),
                    "body": _bounded_text(c.get("body"), body_limit),
                }
            )
        unresolved_threads.append(
            {
                "path": th.get("path"),
                "line": th.get("line"),
                "is_outdated": bool(th.get("isOutdated")),
                "comments_total": c_total,
                "comments_truncated": c_total > len(c_nodes),
                "comments": thread_comments,
            }
        )

    return {
        "available": True,
        "total_count": total,
        "returned_count": len(nodes),
        "resolved_count": resolved,
        "unresolved_count": unresolved,
        "truncated": total > len(nodes),
        "unresolved_threads": unresolved_threads,
    }


def _extract_discussion(
    node: dict[str, Any],
    *,
    target_account: str,
    include_reviews: bool,
    body_limit: int,
) -> dict[str, Any]:
    """Build a chronological factual discussion timeline preserving full bounded bodies."""
    target_low = target_account.lower()
    comments_obj = node.get("comments") if isinstance(node.get("comments"), dict) else {}
    comment_nodes = _nested_nodes(comments_obj)
    comments_total = (
        comments_obj.get("totalCount")
        if isinstance(comments_obj.get("totalCount"), int)
        else len(comment_nodes)
    )

    reviews_obj = (
        node.get("reviews")
        if include_reviews and isinstance(node.get("reviews"), dict)
        else {}
    )
    review_nodes = _nested_nodes(reviews_obj) if include_reviews else []
    reviews_total = (
        reviews_obj.get("totalCount")
        if isinstance(reviews_obj.get("totalCount"), int)
        else len(review_nodes)
    )

    entries: list[dict[str, Any]] = []
    for c in comment_nodes:
        login, actor_type = _actor_info(c.get("author"))
        entries.append(
            {
                "kind": "comment",
                "author": login,
                "author_type": actor_type,
                "author_association": str(c.get("authorAssociation") or "NONE").upper(),
                "is_contributor": login.lower() == target_low,
                "state": "COMMENTED",
                "at": c.get("createdAt") or c.get("updatedAt"),
                "updated_at": c.get("updatedAt"),
                "body": _bounded_text(c.get("body"), body_limit),
            }
        )

    for r in review_nodes:
        login, actor_type = _actor_info(r.get("author"))
        state = str(r.get("state") or "COMMENTED").upper()
        body = _bounded_text(r.get("body"), body_limit)
        # Skip empty COMMENTED review wrappers (which only carry inline thread comments already captured).
        if state == "COMMENTED" and not body:
            continue
        entries.append(
            {
                "kind": "review",
                "author": login,
                "author_type": actor_type,
                "author_association": str(r.get("authorAssociation") or "NONE").upper(),
                "is_contributor": login.lower() == target_low,
                "state": state,
                "at": r.get("submittedAt"),
                "body": body,
            }
        )

    entries.sort(key=lambda e: str(e.get("at") or ""))
    return {
        "comments_total": comments_total,
        "comments_returned": len(comment_nodes),
        "comments_truncated": comments_total > len(comment_nodes),
        "reviews_total": reviews_total if include_reviews else 0,
        "reviews_returned": len(review_nodes) if include_reviews else 0,
        "reviews_truncated": (reviews_total > len(review_nodes)) if include_reviews else False,
        "entries": entries,
    }


def _extract_latest_reviews(
    node: dict[str, Any], *, target_account: str, body_limit: int
) -> list[dict[str, Any]]:
    target_low = target_account.lower()
    out: list[dict[str, Any]] = []
    for lr in _nested_nodes(node.get("latestReviews")):
        login, actor_type = _actor_info(lr.get("author"))
        out.append(
            {
                "author": login,
                "author_type": actor_type,
                "author_association": str(lr.get("authorAssociation") or "NONE").upper(),
                "is_contributor": login.lower() == target_low,
                "state": str(lr.get("state") or "COMMENTED").upper(),
                "submitted_at": lr.get("submittedAt"),
                "body": _bounded_text(lr.get("body"), body_limit),
            }
        )
    return out


def _extract_timeline_facts(
    node: dict[str, Any], *, self_repo: str, self_number: Any
) -> dict[str, Any]:
    """Extract raw ClosedEvent, ReopenedEvent, and CrossReferencedEvent facts."""
    closed_by: str | None = None
    closed_by_type: str | None = None
    closed_event_at: str | None = None
    reopened_events: list[dict[str, Any]] = []
    cross_refs: list[dict[str, Any]] = []
    seen_refs: set[tuple[str, Any]] = set()

    for item in _nested_nodes(node.get("timelineItems")):
        tname = item.get("__typename")
        if tname == "ClosedEvent":
            login, atype = _actor_info(item.get("actor"))
            closed_by = login if login != "unknown" else None
            closed_by_type = atype if closed_by else None
            closed_event_at = item.get("createdAt")
        elif tname == "ReopenedEvent":
            login, atype = _actor_info(item.get("actor"))
            reopened_events.append(
                {
                    "at": item.get("createdAt"),
                    "actor": login,
                    "actor_type": atype,
                }
            )
        elif tname == "CrossReferencedEvent":
            src = item.get("source")
            if not isinstance(src, dict):
                continue
            src_type = src.get("__typename")
            if src_type not in {"PullRequest", "Issue"}:
                continue
            src_repo = _repo_name(src)
            src_num = src.get("number")
            if src_num is None:
                continue
            if src_repo == self_repo and src_num == self_number:
                continue
            key = (src_repo, src_num)
            if key in seen_refs:
                continue
            seen_refs.add(key)
            cross_refs.append(
                {
                    "kind": "pull_request" if src_type == "PullRequest" else "issue",
                    "repo": src_repo,
                    "number": src_num,
                    "title": src.get("title"),
                    "url": src.get("url"),
                    "state": src.get("state"),
                    "merged": bool(src.get("merged")) if src_type == "PullRequest" else None,
                    "referenced_at": item.get("createdAt"),
                }
            )

    return {
        "closed_by": closed_by,
        "closed_by_type": closed_by_type,
        "closed_event_at": closed_event_at,
        "reopened_events": reopened_events,
        "cross_references": cross_refs,
    }


def extract_pull_request_facts(
    node: dict[str, Any],
    *,
    target_account: str,
    now: datetime,
    stale_days: int = 14,
    body_limit: int = 1200,
) -> dict[str, Any]:
    """Extract exact factual GitHub state & discussion evidence for one PullRequest.

    Produces zero hardcoded ownership verdicts or keyword-regex classifications.
    """
    incomplete: list[str] = []
    repo = _repo_name(node)
    repo_obj = node.get("repository") if isinstance(node.get("repository"), dict) else {}
    repo_owner = repo.split("/", 1)[0] if "/" in repo else ""
    number = node.get("number")
    title = str(node.get("title") or "(missing title)")
    url = str(node.get("url") or "")
    raw_state = node.get("state")
    state = str(raw_state).upper() if isinstance(raw_state, str) and raw_state else None
    is_draft = node.get("isDraft")
    created_dt = parse_iso_utc(node.get("createdAt"))
    updated_dt = parse_iso_utc(node.get("updatedAt"))
    closed_dt = parse_iso_utc(node.get("closedAt"))
    merged_dt = parse_iso_utc(node.get("mergedAt"))
    merged_flag = node.get("merged")

    if state is None:
        incomplete.append("state")
    if created_dt is None:
        incomplete.append("createdAt")
    if updated_dt is None:
        incomplete.append("updatedAt")

    # Exact deterministic GitHub lifecycle invariant:
    # A PR is MERGED iff merged==True or mergedAt!=None or state=="MERGED".
    # A PR is CLOSED_UNMERGED iff state=="CLOSED" and not merged.
    is_merged = merged_flag is True or merged_dt is not None or state == "MERGED"
    if state is None:
        factual_state = FACTUAL_STATE_UNKNOWN
    elif is_merged:
        factual_state = FACTUAL_STATE_MERGED
        if merged_dt is None:
            incomplete.append("mergedAt")
    elif state == "CLOSED":
        factual_state = FACTUAL_STATE_CLOSED_UNMERGED
        if closed_dt is None:
            incomplete.append("closedAt")
    elif state == "OPEN":
        factual_state = FACTUAL_STATE_OPEN
    else:
        factual_state = FACTUAL_STATE_UNKNOWN
        incomplete.append(f"unrecognized_state:{state}")

    closed_after_merge = bool(
        is_merged and closed_dt is not None and merged_dt is not None and closed_dt > merged_dt
    )
    days_since_update = (
        max(0, int((now - updated_dt).total_seconds() // 86400))
        if updated_dt is not None
        else None
    )
    exceeds_inactivity = (
        days_since_update is not None and days_since_update >= stale_days
    )

    labels = [
        str(lb.get("name")) for lb in _nested_nodes(node.get("labels")) if lb.get("name")
    ]
    assignees = [
        str(asg.get("login")) for asg in _nested_nodes(node.get("assignees")) if asg.get("login")
    ]
    review_decision = (
        str(node.get("reviewDecision")).upper()
        if isinstance(node.get("reviewDecision"), str) and node.get("reviewDecision")
        else None
    )
    mergeable = (
        str(node.get("mergeable")).upper()
        if isinstance(node.get("mergeable"), str) and node.get("mergeable")
        else None
    )
    req_reviewers = _requested_reviewers(node)
    recent_commits = _extract_recent_commits(node)
    ci = _extract_ci_facts(node)
    threads = _extract_review_threads(
        node, target_account=target_account, body_limit=body_limit
    )
    latest_reviews = _extract_latest_reviews(
        node, target_account=target_account, body_limit=body_limit
    )
    discussion = _extract_discussion(
        node, target_account=target_account, include_reviews=True, body_limit=body_limit
    )
    timeline = _extract_timeline_facts(node, self_repo=repo, self_number=number)

    if factual_state == FACTUAL_STATE_OPEN:
        if not ci["available"]:
            incomplete.append("commits.statusCheckRollup")
        if not threads["available"]:
            incomplete.append("reviewThreads")

    # Objective temporal/structural factual signals (NOT ownership verdicts).
    head_commit_dt = parse_iso_utc(ci.get("head_committed_at"))
    if head_commit_dt is None and recent_commits:
        head_commit_dt = parse_iso_utc(recent_commits[-1].get("committed_at"))

    non_author_entries = [e for e in discussion["entries"] if not e["is_contributor"]]
    non_bot_other_entries = [
        e for e in non_author_entries if e.get("author_type") != "Bot"
    ]
    latest_non_author_dt = max(
        (dt for e in non_author_entries if (dt := parse_iso_utc(e.get("at"))) is not None),
        default=None,
    )
    latest_non_author_after_last_commit = bool(
        latest_non_author_dt is not None
        and (head_commit_dt is None or latest_non_author_dt > head_commit_dt)
    )

    factual_signals = {
        "is_draft": bool(is_draft) if isinstance(is_draft, bool) else False,
        "has_merge_conflict": mergeable == "CONFLICTING",
        "has_non_green_ci": bool(ci["non_green_checks"])
        or ci.get("rollup_state") in {"FAILURE", "ERROR"},
        "has_unresolved_threads": threads["unresolved_count"] > 0,
        "has_changes_requested_state": review_decision == "CHANGES_REQUESTED"
        or any(r["state"] == "CHANGES_REQUESTED" for r in latest_reviews),
        "has_non_author_discussion": bool(non_author_entries),
        "has_non_bot_other_discussion": bool(non_bot_other_entries),
        "latest_non_author_after_last_commit": latest_non_author_after_last_commit,
        "exceeds_inactivity_threshold": exceeds_inactivity,
        "has_incomplete_fields": bool(incomplete),
    }

    author_login, author_type = _actor_info(node.get("author"))
    record: dict[str, Any] = {
        "kind": "pull_request",
        "repo": repo,
        "repo_archived": bool(repo_obj.get("isArchived")),
        "repo_private": bool(repo_obj.get("isPrivate")),
        "is_self_owned_repo": bool(repo_owner)
        and repo_owner.lower() == target_account.lower(),
        "number": number,
        "title": title,
        "url": url,
        "author": author_login,
        "author_type": author_type,
        "factual_state": factual_state,
        "raw_github_state": state,
        "is_draft": bool(is_draft) if isinstance(is_draft, bool) else None,
        "mergeable": mergeable,
        "review_decision": review_decision,
        "labels": labels,
        "assignees": assignees,
        "review_requests": req_reviewers,
        "created_at": node.get("createdAt"),
        "updated_at": node.get("updatedAt"),
        "closed_at": node.get("closedAt") or timeline["closed_event_at"],
        "merged": is_merged,
        "merged_at": node.get("mergedAt"),
        "closed_after_merge": closed_after_merge,
        "days_since_update": days_since_update,
        "exceeds_inactivity_threshold": exceeds_inactivity,
        "recent_commits": recent_commits,
        "ci": ci,
        "latest_reviews": latest_reviews,
        "review_threads": threads,
        "discussion": discussion,
        "factual_signals": factual_signals,
        "incomplete_fields": incomplete,
    }

    if factual_state == FACTUAL_STATE_CLOSED_UNMERGED:
        closed_by = timeline["closed_by"]
        record["closure"] = {
            "closed_at": record["closed_at"],
            "closed_by": closed_by,
            "closed_by_type": timeline["closed_by_type"],
            "closed_by_is_contributor": bool(
                closed_by and closed_by.lower() == target_account.lower()
            ),
            "cross_references": timeline["cross_references"],
        }

    if factual_state == FACTUAL_STATE_MERGED:
        merged_by, merged_by_type = _actor_info(node.get("mergedBy"))
        merge_oid = (node.get("mergeCommit") or {}).get("oid")
        record["merge"] = {
            "merged_at": node.get("mergedAt"),
            "merged_by": merged_by if merged_by != "unknown" else None,
            "merged_by_type": merged_by_type if merged_by != "unknown" else None,
            "merge_commit_oid": str(merge_oid)[:10] if merge_oid else None,
            "closed_after_merge": closed_after_merge,
            "cross_references": timeline["cross_references"],
        }

    return record


def extract_issue_facts(
    node: dict[str, Any],
    *,
    target_account: str,
    now: datetime,
    stale_days: int = 14,
    body_limit: int = 1200,
) -> dict[str, Any]:
    """Extract exact factual GitHub state & discussion evidence for one non-PR Issue."""
    if node.get("__typename") == "PullRequest" or "pull_request" in node:
        raise ValueError("PullRequest node passed to extract_issue_facts")

    incomplete: list[str] = []
    repo = _repo_name(node)
    repo_obj = node.get("repository") if isinstance(node.get("repository"), dict) else {}
    repo_owner = repo.split("/", 1)[0] if "/" in repo else ""
    number = node.get("number")
    title = str(node.get("title") or "(missing title)")
    url = str(node.get("url") or "")
    raw_state = node.get("state")
    state = str(raw_state).upper() if isinstance(raw_state, str) and raw_state else None
    created_dt = parse_iso_utc(node.get("createdAt"))
    updated_dt = parse_iso_utc(node.get("updatedAt"))

    if state is None:
        incomplete.append("state")
        factual_state = FACTUAL_STATE_UNKNOWN
    elif state in {FACTUAL_STATE_OPEN, FACTUAL_STATE_CLOSED}:
        factual_state = state
    else:
        factual_state = FACTUAL_STATE_UNKNOWN
        incomplete.append(f"unrecognized_state:{state}")
    if created_dt is None:
        incomplete.append("createdAt")
    if updated_dt is None:
        incomplete.append("updatedAt")

    days_since_update = (
        max(0, int((now - updated_dt).total_seconds() // 86400))
        if updated_dt is not None
        else None
    )
    exceeds_inactivity = (
        days_since_update is not None and days_since_update >= stale_days
    )

    labels = [
        str(lb.get("name")) for lb in _nested_nodes(node.get("labels")) if lb.get("name")
    ]
    assignees = [
        str(asg.get("login")) for asg in _nested_nodes(node.get("assignees")) if asg.get("login")
    ]
    discussion = _extract_discussion(
        node, target_account=target_account, include_reviews=False, body_limit=body_limit
    )
    timeline = _extract_timeline_facts(node, self_repo=repo, self_number=number)
    non_author_entries = [e for e in discussion["entries"] if not e["is_contributor"]]
    non_bot_other_entries = [
        e for e in non_author_entries if e.get("author_type") != "Bot"
    ]
    author_login, author_type = _actor_info(node.get("author"))

    return {
        "kind": "issue",
        "repo": repo,
        "repo_archived": bool(repo_obj.get("isArchived")),
        "repo_private": bool(repo_obj.get("isPrivate")),
        "is_self_owned_repo": bool(repo_owner)
        and repo_owner.lower() == target_account.lower(),
        "number": number,
        "title": title,
        "url": url,
        "author": author_login,
        "author_type": author_type,
        "factual_state": factual_state,
        "raw_github_state": state,
        "state_reason": node.get("stateReason"),
        "labels": labels,
        "assignees": assignees,
        "created_at": node.get("createdAt"),
        "updated_at": node.get("updatedAt"),
        "closed_at": node.get("closedAt"),
        "days_since_update": days_since_update,
        "exceeds_inactivity_threshold": exceeds_inactivity,
        "discussion": discussion,
        "cross_references": timeline["cross_references"],
        "factual_signals": {
            "has_non_author_discussion": bool(non_author_entries),
            "has_non_bot_other_discussion": bool(non_bot_other_entries),
            "has_labels": bool(labels),
            "has_cross_references": bool(timeline["cross_references"]),
            "exceeds_inactivity_threshold": exceeds_inactivity,
            "has_incomplete_fields": bool(incomplete),
        },
        "incomplete_fields": incomplete,
    }


def _needs_contextual_review(item: dict[str, Any]) -> bool:
    """Objective filter: does an open item have any factual discussion/CI/conflict/draft/incomplete signal?

    This is NOT an ownership verdict — it simply decides whether to expand full
    conversational & CI details in the compact dossier rather than compressing
    a silent PR/issue into a one-line table row.
    """
    sig = item.get("factual_signals") or {}
    return bool(
        sig.get("is_draft")
        or sig.get("has_merge_conflict")
        or sig.get("has_non_green_ci")
        or sig.get("has_unresolved_threads")
        or sig.get("has_changes_requested_state")
        or sig.get("has_non_author_discussion")
        or sig.get("has_incomplete_fields")
    )


def load_local_active_contributions(root: Path) -> list[dict[str, Any]]:
    """Read-only scan of contributions/active/*/*/task-manifest.json for factual reconciliation."""
    active_dir = root / "contributions" / "active"
    if not active_dir.is_dir() or active_dir.is_symlink():
        return []
    records: list[dict[str, Any]] = []
    for manifest_path in sorted(active_dir.glob("*/*/task-manifest.json")):
        if manifest_path.is_symlink() or not manifest_path.is_file():
            continue
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        contrib = data.get("contribution") if isinstance(data.get("contribution"), dict) else {}
        issue = data.get("issue") if isinstance(data.get("issue"), dict) else {}
        repo = data.get("repository") if isinstance(data.get("repository"), dict) else {}
        records.append(
            {
                "task_id": data.get("task_id"),
                "dir": manifest_path.parent.relative_to(root).as_posix(),
                "repo": repo.get("name"),
                "local_status": data.get("status"),
                "local_disposition": contrib.get("disposition"),
                "pr_url": contrib.get("pr_url"),
                "issue_url": issue.get("url"),
            }
        )
    return records


def reconcile_local_packages(
    local_packages: list[dict[str, Any]],
    *,
    open_prs: list[dict[str, Any]],
    closed_unmerged_prs: list[dict[str, Any]],
    merged_prs: list[dict[str, Any]],
    open_issues: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Factually compare local active manifests against live GitHub states (read-only)."""
    live_by_url: dict[str, dict[str, Any]] = {}
    for rec in (*open_prs, *closed_unmerged_prs, *merged_prs, *open_issues):
        url = rec.get("url")
        if isinstance(url, str) and url:
            live_by_url[url.rstrip("/")] = rec

    matches: list[dict[str, Any]] = []
    for pkg in local_packages:
        pr_url = (pkg.get("pr_url") or "").rstrip("/") if isinstance(pkg.get("pr_url"), str) else ""
        if pr_url and pr_url in live_by_url:
            live = live_by_url[pr_url]
            live_state = live["factual_state"]
            if live_state in {FACTUAL_STATE_MERGED, FACTUAL_STATE_CLOSED_UNMERGED}:
                matches.append(
                    {
                        "task_id": pkg["task_id"],
                        "local_dir": pkg["dir"],
                        "pr_url": pr_url,
                        "live_factual_state": live_state,
                        "local_status": pkg.get("local_status"),
                        "note": (
                            f"Live GitHub PR is {live_state} while local package remains in "
                            f"{pkg['dir']} (local status={pkg.get('local_status')!r})."
                        ),
                    }
                )
    return matches


def filter_by_window(
    items: list[dict[str, Any]],
    *,
    timestamp_field: str,
    window_start: datetime,
    window_end: datetime,
) -> list[dict[str, Any]]:
    """Enforce exact UTC reporting-window boundaries client-side."""
    kept: list[dict[str, Any]] = []
    for item in items:
        dt = parse_iso_utc(item.get(timestamp_field))
        if dt is None:
            # Keep items with missing timestamp so incomplete data is surfaced honestly.
            kept.append(item)
            continue
        if window_start <= dt <= window_end:
            kept.append(item)
    return kept


def collect_single_item(
    client: GitHubReadOnlyClient,
    *,
    root: Path,
    item_ref: str,
    account: str | None = None,
    stale_days: int = 14,
    body_limit: int = 2400,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Deep-fetch complete factual evidence for one specific PR or issue (`owner/repo#N`)."""
    m = ITEM_REF_RE.match(item_ref.strip())
    if not m:
        raise ValueError(f"invalid --item {item_ref!r}; expected owner/repo#number")
    owner, name, num = m.group(1), m.group(2), int(m.group(3))
    now_utc = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)

    configured_account: str | None = None
    try:
        configured_account = publish_capabilities.default_fork_owner(root)
    except (OSError, ValueError, json.JSONDecodeError):
        configured_account = None

    auth = client.get_authenticated_user()
    if not auth.get("ok"):
        return {
            "schema_version": SCHEMA_VERSION,
            "kind": "single_item_evidence",
            "ok": False,
            "source": "github_live",
            "generated_at": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "item_ref": item_ref,
            "account": {
                "configured": configured_account,
                "authenticated": None,
                "target": account or configured_account,
                "identity_matches_configured": False,
            },
            "item": None,
            "warnings": [],
            "errors": [auth.get("error") or "GitHub authentication unavailable"],
            "api_meta": {"calls": client.api_calls, "rate_limit": client.rate_limit},
        }

    auth_login = str(auth["login"])
    target_account = (account or configured_account or auth_login).strip()
    warnings: list[str] = []
    if configured_account and auth_login.lower() != configured_account.lower():
        warnings.append(
            f"Authenticated GitHub user @{auth_login} differs from configured "
            f"contributor_fork_owner @{configured_account}."
        )

    fetched = client.fetch_single_item(owner, name, num)
    warnings.extend(fetched["warnings"])
    errors = list(fetched["errors"])
    extracted: dict[str, Any] | None = None
    if fetched["ok"] and isinstance(fetched["node"], dict):
        node = fetched["node"]
        if node.get("__typename") == "PullRequest":
            extracted = extract_pull_request_facts(
                node,
                target_account=target_account,
                now=now_utc,
                stale_days=stale_days,
                body_limit=body_limit,
            )
        elif node.get("__typename") == "Issue":
            extracted = extract_issue_facts(
                node,
                target_account=target_account,
                now=now_utc,
                stale_days=stale_days,
                body_limit=body_limit,
            )
        else:
            errors.append(f"Unsupported GitHub item type: {node.get('__typename')!r}")

    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "single_item_evidence",
        "ok": not errors and extracted is not None,
        "source": "github_live",
        "generated_at": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "item_ref": f"{owner}/{name}#{num}",
        "account": {
            "configured": configured_account,
            "authenticated": auth_login,
            "target": target_account,
            "identity_matches_configured": bool(
                not configured_account or auth_login.lower() == configured_account.lower()
            ),
        },
        "item": extracted,
        "warnings": warnings,
        "errors": errors,
        "api_meta": {"calls": client.api_calls, "rate_limit": client.rate_limit},
    }


def collect_portfolio(
    client: GitHubReadOnlyClient,
    *,
    root: Path,
    account: str | None = None,
    repo_filter: str | None = None,
    view: str = "all",
    days: int = 30,
    since_str: str | None = None,
    until_str: str | None = None,
    stale_days: int = 14,
    max_pages: int = 20,
    include_local: bool = True,
    body_limit: int = 1200,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Collect exact, paginated factual GitHub evidence for the contributor's portfolio."""
    now_utc = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    window_start, window_end = resolve_reporting_window(
        now=now_utc, days=days, since_str=since_str, until_str=until_str
    )
    start_str = format_date(window_start)
    end_str = format_date(window_end)

    configured_account: str | None = None
    try:
        configured_account = publish_capabilities.default_fork_owner(root)
    except (OSError, ValueError, json.JSONDecodeError):
        configured_account = None

    warnings: list[str] = []
    errors: list[str] = []

    # 1. Verify authenticated GitHub account before searching.
    auth = client.get_authenticated_user()
    if not auth.get("ok"):
        return {
            "schema_version": SCHEMA_VERSION,
            "kind": "factual_evidence_dossier",
            "ok": False,
            "source": "github_live",
            "generated_at": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "reporting_period": {
                "start": start_str,
                "end": end_str,
                "days": days,
                "inactivity_threshold_days": stale_days,
            },
            "account": {
                "configured": configured_account,
                "authenticated": None,
                "target": account or configured_account,
                "identity_verified": False,
            },
            "view": view,
            "repo_filter": repo_filter,
            "repositories_seen": [],
            "errors": [auth.get("error") or "GitHub authentication unavailable"],
            "warnings": warnings,
            "factual_counts": {},
            "open_prs": [],
            "open_issues": [],
            "closed_unmerged_prs": [],
            "merged_prs": [],
            "local_reconciliation": [],
            "api_meta": {
                "calls": client.api_calls,
                "rate_limit": client.rate_limit,
                "truncated_queries": [],
            },
        }

    auth_login = str(auth["login"])
    target_account = (account or configured_account or auth_login).strip()
    identity_mismatch = False
    if configured_account and auth_login.lower() != configured_account.lower():
        identity_mismatch = True
        warnings.append(
            f"Authenticated GitHub user @{auth_login} differs from configured contributor_fork_owner "
            f"@{configured_account} in harness/policy/policy-source.json; querying @{target_account}."
        )
    elif account and account.lower() != auth_login.lower():
        identity_mismatch = True
        warnings.append(
            f"Querying explicit --account @{target_account} while authenticated as @{auth_login}; "
            "only publicly visible or shared-access repositories will be returned."
        )

    repo_clause = f" repo:{repo_filter}" if repo_filter else ""
    date_range = f"{start_str}..{end_str}"

    need_open_prs = view in {"all", "open-prs", "attention"}
    need_open_issues = view in {"all", "open-issues", "attention"}
    need_closed_unmerged = view in {"all", "closed-unmerged", "attention"}
    need_merged = view in {"all", "merged"}

    truncated_queries: list[str] = []
    open_prs: list[dict[str, Any]] = []
    open_issues: list[dict[str, Any]] = []
    closed_unmerged_prs: list[dict[str, Any]] = []
    merged_prs: list[dict[str, Any]] = []

    def _run_bucket(label: str, query_doc: str, search_q: str) -> list[dict[str, Any]]:
        res = client.search_paginated(query_doc, search_q, max_pages=max_pages)
        warnings.extend(f"[{label}] {w}" for w in res["warnings"])
        errors.extend(f"[{label}] {e}" for e in res["errors"])
        if res["truncated"]:
            truncated_queries.append(label)
        return res["nodes"]

    if need_open_prs:
        nodes = _run_bucket(
            "open_prs",
            OPEN_PRS_QUERY,
            f"author:{target_account} is:pr is:open{repo_clause}",
        )
        for n in nodes:
            if n.get("__typename") and n.get("__typename") != "PullRequest":
                continue
            open_prs.append(
                extract_pull_request_facts(
                    n,
                    target_account=target_account,
                    now=now_utc,
                    stale_days=stale_days,
                    body_limit=body_limit,
                )
            )

    if need_open_issues:
        nodes = _run_bucket(
            "open_issues",
            OPEN_ISSUES_QUERY,
            f"author:{target_account} is:issue is:open{repo_clause}",
        )
        for n in nodes:
            if n.get("__typename") == "PullRequest" or "pull_request" in n:
                continue
            open_issues.append(
                extract_issue_facts(
                    n,
                    target_account=target_account,
                    now=now_utc,
                    stale_days=stale_days,
                    body_limit=body_limit,
                )
            )

    if need_closed_unmerged:
        nodes = _run_bucket(
            "closed_unmerged_prs",
            CLOSED_UNMERGED_PRS_QUERY,
            f"author:{target_account} is:pr is:closed is:unmerged closed:{date_range}{repo_clause}",
        )
        extracted_closed: list[dict[str, Any]] = []
        for n in nodes:
            if n.get("__typename") and n.get("__typename") != "PullRequest":
                continue
            rec = extract_pull_request_facts(
                n,
                target_account=target_account,
                now=now_utc,
                stale_days=stale_days,
                body_limit=body_limit,
            )
            # Deterministic invariant: never place a merged PR into closed_unmerged_prs.
            if rec["factual_state"] == FACTUAL_STATE_MERGED:
                merged_prs.append(rec)
            else:
                extracted_closed.append(rec)
        closed_unmerged_prs = filter_by_window(
            extracted_closed,
            timestamp_field="closed_at",
            window_start=window_start,
            window_end=window_end,
        )

    if need_merged:
        nodes = _run_bucket(
            "merged_prs",
            MERGED_PRS_QUERY,
            f"author:{target_account} is:pr is:merged merged:{date_range}{repo_clause}",
        )
        seen_urls = {r["url"] for r in merged_prs if r.get("url")}
        extracted_merged = list(merged_prs)
        for n in nodes:
            if n.get("__typename") and n.get("__typename") != "PullRequest":
                continue
            rec = extract_pull_request_facts(
                n,
                target_account=target_account,
                now=now_utc,
                stale_days=stale_days,
                body_limit=body_limit,
            )
            if rec.get("url") in seen_urls:
                continue
            if rec["factual_state"] == FACTUAL_STATE_MERGED:
                seen_urls.add(rec.get("url", ""))
                extracted_merged.append(rec)
        merged_prs = filter_by_window(
            extracted_merged,
            timestamp_field="merged_at",
            window_start=window_start,
            window_end=window_end,
        )

    # Sort deterministically by most recent timestamp descending.
    open_prs.sort(key=lambda r: str(r.get("updated_at") or ""), reverse=True)
    open_issues.sort(key=lambda r: str(r.get("updated_at") or ""), reverse=True)
    closed_unmerged_prs.sort(
        key=lambda r: str(r.get("closed_at") or r.get("updated_at") or ""), reverse=True
    )
    merged_prs.sort(
        key=lambda r: str(r.get("merged_at") or r.get("updated_at") or ""), reverse=True
    )

    repos_inspected = sorted(
        {
            item["repo"]
            for item in (*open_prs, *open_issues, *closed_unmerged_prs, *merged_prs)
            if item.get("repo") and item["repo"] != "unknown/unknown"
        }
    )

    local_notes: list[dict[str, Any]] = []
    if include_local:
        local_pkgs = load_local_active_contributions(root)
        local_notes = reconcile_local_packages(
            local_pkgs,
            open_prs=open_prs,
            closed_unmerged_prs=closed_unmerged_prs,
            merged_prs=merged_prs,
            open_issues=open_issues,
        )

    open_with_signals = [
        item for item in (*open_prs, *open_issues) if _needs_contextual_review(item)
    ]
    exceeding_inactivity = [
        item for item in (*open_prs, *open_issues) if item.get("exceeds_inactivity_threshold")
    ]

    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "factual_evidence_dossier",
        "ok": not errors,
        "source": "github_live",
        "generated_at": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "reporting_period": {
            "start": start_str,
            "end": end_str,
            "days": days,
            "inactivity_threshold_days": stale_days,
        },
        "account": {
            "configured": configured_account,
            "authenticated": auth_login,
            "target": target_account,
            "identity_verified": not identity_mismatch,
        },
        "view": view,
        "repo_filter": repo_filter,
        "repositories_seen": repos_inspected,
        "errors": errors,
        "warnings": warnings,
        "factual_counts": {
            "open_prs": len(open_prs) if need_open_prs else None,
            "open_issues": len(open_issues) if need_open_issues else None,
            "closed_unmerged_prs": len(closed_unmerged_prs) if need_closed_unmerged else None,
            "merged_prs": len(merged_prs) if need_merged else None,
            "open_items_with_signals": len(open_with_signals)
            if (need_open_prs or need_open_issues)
            else None,
            "open_items_exceeding_inactivity": len(exceeding_inactivity)
            if (need_open_prs or need_open_issues)
            else None,
        },
        "open_prs": open_prs,
        "open_issues": open_issues,
        "closed_unmerged_prs": closed_unmerged_prs,
        "merged_prs": merged_prs,
        "local_reconciliation": local_notes,
        "api_meta": {
            "calls": client.api_calls,
            "rate_limit": client.rate_limit,
            "truncated_queries": truncated_queries,
        },
    }


def _short_date(raw: Any) -> str:
    return format_date(parse_iso_utc(raw))


def _render_pr_evidence_block(pr: dict[str, Any]) -> list[str]:
    """Render full factual context for one PR without imposing an interpretative verdict."""
    lines: list[str] = []
    lines.append(
        f"#### PR `{pr['repo']}#{pr['number']}` — {pr['title']} ([link]({pr['url']}))"
    )
    meta_bits = [
        f"state=`{pr['factual_state']}`",
        f"draft=`{pr.get('is_draft')}`",
        f"mergeable=`{pr.get('mergeable')}`",
        f"reviewDecision=`{pr.get('review_decision')}`",
        f"created=`{_short_date(pr.get('created_at'))}`",
        f"updated=`{_short_date(pr.get('updated_at'))}` ({pr.get('days_since_update')}d ago)",
    ]
    if pr.get("review_requests"):
        meta_bits.append("reviewRequests=" + ", ".join(pr["review_requests"]))
    if pr.get("labels"):
        meta_bits.append("labels=" + ", ".join(pr["labels"]))
    if pr.get("repo_archived"):
        meta_bits.append("ARCHIVED_REPO")
    if pr.get("incomplete_fields"):
        meta_bits.append("incomplete_fields=" + ",".join(pr["incomplete_fields"]))
    lines.append("- **Metadata:** " + "; ".join(meta_bits))

    commits = pr.get("recent_commits") or []
    if commits:
        c_strs = [
            f"`{c['oid']}` ({_short_date(c.get('committed_at'))}): {c.get('headline') or ''}"
            for c in commits
        ]
        lines.append("- **Recent commits:** " + " | ".join(c_strs))

    ci = pr.get("ci") or {}
    if pr["factual_state"] == FACTUAL_STATE_OPEN or ci.get("available"):
        if ci.get("available"):
            counts = ci.get("counts") or {}
            ci_summary = (
                f"rollup=`{ci.get('rollup_state')}` "
                f"(contexts={ci.get('total_contexts')}, passed={counts.get('passed_or_neutral', 0)}, "
                f"failed={counts.get('failed', 0)}, cancelled={counts.get('cancelled', 0)}, "
                f"action_required={counts.get('action_required', 0)}, pending={counts.get('pending', 0)})"
            )
            if ci.get("contexts_truncated"):
                ci_summary += " [contexts truncated]"
            lines.append(f"- **CI (head `{ci.get('head_commit_oid')}`):** {ci_summary}")
            if ci.get("non_green_checks"):
                checks_txt = ", ".join(
                    f"{c['name']} ({c.get('status')}/{c.get('conclusion')})"
                    for c in ci["non_green_checks"][:10]
                )
                lines.append(f"  - Non-green checks: {checks_txt}")
        else:
            lines.append("- **CI:** unavailable (missing `commits.statusCheckRollup`)")

    lrs = pr.get("latest_reviews") or []
    if lrs:
        lr_txt = "; ".join(
            f"@{r['author']} [{r['author_type']}/{r['author_association']}] `{r['state']}` ({_short_date(r.get('submitted_at'))})"
            for r in lrs
        )
        lines.append(f"- **Latest reviews:** {lr_txt}")

    th = pr.get("review_threads") or {}
    if th.get("available") and th.get("total_count", 0) > 0:
        trunc_note = " [threads truncated]" if th.get("truncated") else ""
        lines.append(
            f"- **Review threads:** {th['unresolved_count']} unresolved / "
            f"{th['resolved_count']} resolved (total {th['total_count']}){trunc_note}"
        )
        for idx, uth in enumerate(th.get("unresolved_threads") or [], 1):
            loc = f"{uth.get('path') or '?'}:{uth.get('line') or '?'}"
            out_tag = ", outdated" if uth.get("is_outdated") else ""
            lines.append(f"  - Thread {idx} (`{loc}`{out_tag}):")
            for tc in uth.get("comments") or []:
                lines.append(
                    f"    - @{tc['author']} [{tc['author_type']}/{tc['author_association']}] "
                    f"({tc.get('created_at')}): {_single_line(tc.get('body'), 500)}"
                )

    disc = pr.get("discussion") or {}
    entries = disc.get("entries") or []
    if entries:
        trunc_bits = []
        if disc.get("comments_truncated"):
            trunc_bits.append(f"comments {disc['comments_returned']}/{disc['comments_total']}")
        if disc.get("reviews_truncated"):
            trunc_bits.append(f"reviews {disc['reviews_returned']}/{disc['reviews_total']}")
        t_note = f" [truncated: {', '.join(trunc_bits)}]" if trunc_bits else ""
        lines.append(f"- **Discussion timeline ({len(entries)} entries){t_note}:**")
        for ent in entries:
            tag = f"{ent['kind']}:{ent['state']}" if ent["kind"] == "review" else "comment"
            lines.append(
                f"  - [{tag}] @{ent['author']} [{ent['author_type']}/{ent['author_association']}] "
                f"({ent.get('at')}): {_single_line(ent.get('body'), 600)}"
            )

    if pr["factual_state"] == FACTUAL_STATE_CLOSED_UNMERGED:
        cl = pr.get("closure") or {}
        by = f"@{cl['closed_by']} [{cl.get('closed_by_type')}]" if cl.get("closed_by") else "unknown"
        lines.append(
            f"- **Closure facts:** `merged=false`, `mergedAt=null`, closed `{_short_date(cl.get('closed_at'))}` by {by}"
        )
        if cl.get("cross_references"):
            refs = ", ".join(
                f"`{r['repo']}#{r['number']}` ({r.get('state')}, merged={r.get('merged')}, {r.get('title')!r})"
                for r in cl["cross_references"][:6]
            )
            lines.append(f"  - Cross-referenced items: {refs}")

    if pr["factual_state"] == FACTUAL_STATE_MERGED:
        mg = pr.get("merge") or {}
        by = f"@{mg['merged_by']} [{mg.get('merged_by_type')}]" if mg.get("merged_by") else "unknown"
        lines.append(
            f"- **Merge facts:** merged `{_short_date(mg.get('merged_at'))}` by {by}, "
            f"commit=`{mg.get('merge_commit_oid')}`, closed_after_merge=`{mg.get('closed_after_merge')}`"
        )
        if mg.get("cross_references"):
            refs = ", ".join(
                f"`{r['repo']}#{r['number']}` ({r.get('state')}, merged={r.get('merged')}, {r.get('title')!r})"
                for r in mg["cross_references"][:6]
            )
            lines.append(f"  - Cross-referenced PRs: {refs}")

    lines.append("")
    return lines


def _render_issue_evidence_block(iss: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    lines.append(
        f"#### Issue `{iss['repo']}#{iss['number']}` — {iss['title']} ([link]({iss['url']}))"
    )
    meta_bits = [
        f"state=`{iss['factual_state']}`",
        f"created=`{_short_date(iss.get('created_at'))}`",
        f"updated=`{_short_date(iss.get('updated_at'))}` ({iss.get('days_since_update')}d ago)",
    ]
    if iss.get("labels"):
        meta_bits.append("labels=" + ", ".join(iss["labels"]))
    if iss.get("assignees"):
        meta_bits.append("assignees=" + ", ".join(f"@{a}" for a in iss["assignees"]))
    if iss.get("is_self_owned_repo"):
        meta_bits.append("self_owned_repo=true")
    if iss.get("incomplete_fields"):
        meta_bits.append("incomplete_fields=" + ",".join(iss["incomplete_fields"]))
    lines.append("- **Metadata:** " + "; ".join(meta_bits))

    if iss.get("cross_references"):
        refs = ", ".join(
            f"`{r['repo']}#{r['number']}` ({r['kind']}, {r.get('state')}, merged={r.get('merged')})"
            for r in iss["cross_references"][:6]
        )
        lines.append(f"- **Cross-referenced items:** {refs}")

    disc = iss.get("discussion") or {}
    entries = disc.get("entries") or []
    if entries:
        t_note = (
            f" [truncated: {disc['comments_returned']}/{disc['comments_total']}]"
            if disc.get("comments_truncated")
            else ""
        )
        lines.append(f"- **Discussion timeline ({len(entries)} entries){t_note}:**")
        for ent in entries:
            lines.append(
                f"  - [comment] @{ent['author']} [{ent['author_type']}/{ent['author_association']}] "
                f"({ent.get('at')}): {_single_line(ent.get('body'), 600)}"
            )
    else:
        lines.append("- **Discussion timeline:** no comments")
    lines.append("")
    return lines


def render_dossier(report: dict[str, Any]) -> str:
    """Render a compact, structured factual evidence dossier for agentic interpretation."""
    if report.get("kind") == "single_item_evidence":
        lines = [
            f"### GitHub Factual Evidence — `{report.get('item_ref')}`",
            "",
            f"**Authenticated:** `@{report['account'].get('authenticated') or 'unavailable'}` "
            f"(target: `@{report['account'].get('target') or 'unknown'}`; fetched `{report['generated_at']}`)",
            "",
        ]
        for err in report.get("errors") or []:
            lines.append(f"> **ERROR:** {err}")
        for warn in report.get("warnings") or []:
            lines.append(f"> **WARNING:** {warn}")
        if report.get("errors") or report.get("warnings"):
            lines.append("")
        item = report.get("item")
        if isinstance(item, dict):
            if item.get("kind") == "pull_request":
                lines.extend(_render_pr_evidence_block(item))
            else:
                lines.extend(_render_issue_evidence_block(item))
        meta = report.get("api_meta") or {}
        lines.append(f"_Read-only deep fetch: {meta.get('calls', 0)} API call(s)._")
        return "\n".join(lines) + "\n"

    rp = report["reporting_period"]
    acct = report["account"]
    counts = report.get("factual_counts") or {}
    view = report.get("view", "all")

    lines = [
        "### GitHub Factual Evidence Dossier (`continuum`)",
        "",
        "_Deterministic factual snapshot from live GitHub APIs. Contains exact states, "
        "timestamps, CI check facts, and discussion context — no pre-classified ownership "
        "verdicts or keyword-heuristic labels. Interpret discussions contextually and verify "
        "every claim under `trust`._",
        "",
        f"**Account:** `@{acct.get('target') or 'unknown'}` "
        f"(authenticated: `@{acct.get('authenticated') or 'unavailable'}`; "
        f"configured: `@{acct.get('configured') or 'none'}`; fetched `{report['generated_at']}`)",
        f"**Reporting period (closed/merged window):** `{rp['start']}` to `{rp['end']}` "
        f"({rp['days']} days; inactivity reference: {rp['inactivity_threshold_days']} days)",
    ]
    if report.get("repo_filter"):
        lines.append(f"**Repository filter:** `{report['repo_filter']}`")
    lines.append("")

    if report.get("errors"):
        lines.append("> **Data collection errors (results may be incomplete or unavailable):**")
        for err in report["errors"]:
            lines.append(f"> - {err}")
        lines.append("")
    if report.get("warnings"):
        lines.append("> **Warnings & caveats:**")
        for warn in report["warnings"]:
            lines.append(f"> - {warn}")
        lines.append("")

    def _c(key: str) -> str:
        val = counts.get(key)
        return str(val) if isinstance(val, int) else "not queried"

    lines.extend(
        [
            "| Factual count | Value |",
            "|---|---:|",
            f"| Open PRs | {_c('open_prs')} |",
            f"| Open issues | {_c('open_issues')} |",
            f"| Recently closed unmerged PRs ({rp['start']}..{rp['end']}) | {_c('closed_unmerged_prs')} |",
            f"| Recently merged PRs ({rp['start']}..{rp['end']}) | {_c('merged_prs')} |",
            f"| Open items with discussion/CI/conflict/draft signals | {_c('open_items_with_signals')} |",
            f"| Open items inactive >= {rp['inactivity_threshold_days']} days | {_c('open_items_exceeding_inactivity')} |",
            "",
        ]
    )

    if view in {"all", "open-prs", "attention"}:
        prs = report.get("open_prs") or []
        signaled = [p for p in prs if _needs_contextual_review(p)]
        quiet = [p for p in prs if not _needs_contextual_review(p)]

        lines.append("### Open pull requests — detailed factual context")
        lines.append("")
        if not signaled:
            lines.append("No open PRs with discussion, review, CI, conflict, or draft signals.")
            lines.append("")
        else:
            for pr in signaled:
                lines.extend(_render_pr_evidence_block(pr))

        if view != "attention" and quiet:
            lines.append("### Open pull requests — no discussion, conflicts, or non-green checks")
            lines.append("")
            lines.append("| PR | Title | ReviewDecision | CI rollup | Updated | Days inactive |")
            lines.append("|---|---|---|---|---|---:|")
            for pr in quiet:
                ci_r = (pr.get("ci") or {}).get("rollup_state") or "NONE"
                lines.append(
                    f"| [`{pr['repo']}#{pr['number']}`]({pr['url']}) | {_single_line(pr['title'], 70)} | "
                    f"`{pr.get('review_decision') or 'none'}` | `{ci_r}` | "
                    f"`{_short_date(pr.get('updated_at'))}` | {pr.get('days_since_update')} |"
                )
            lines.append("")

    if view in {"all", "open-issues", "attention"}:
        issues = report.get("open_issues") or []
        with_disc = [i for i in issues if _needs_contextual_review(i)]
        quiet_i = [i for i in issues if not _needs_contextual_review(i)]

        lines.append("### Open issues — factual context")
        lines.append("")
        if not issues:
            lines.append("No open issues found.")
            lines.append("")
        else:
            for iss in with_disc:
                lines.extend(_render_issue_evidence_block(iss))
            if quiet_i and view != "attention":
                lines.append("| Issue | Title | Labels | Assignees | Updated | Days inactive | Self-repo |")
                lines.append("|---|---|---|---|---|---:|---|")
                for iss in quiet_i:
                    lbl = ", ".join(iss.get("labels") or []) or "—"
                    asg = ", ".join(f"@{a}" for a in (iss.get("assignees") or [])) or "—"
                    lines.append(
                        f"| [`{iss['repo']}#{iss['number']}`]({iss['url']}) | {_single_line(iss['title'], 70)} | "
                        f"{lbl} | {asg} | `{_short_date(iss.get('updated_at'))}` | "
                        f"{iss.get('days_since_update')} | {iss.get('is_self_owned_repo')} |"
                    )
                lines.append("")

    if view in {"all", "closed-unmerged", "attention"}:
        closed = report.get("closed_unmerged_prs") or []
        lines.append("### Closed without merge — factual context")
        lines.append("")
        if not closed:
            lines.append(
                f"No pull requests closed without merging between `{rp['start']}` and `{rp['end']}`."
            )
            lines.append("")
        else:
            for pr in closed:
                lines.extend(_render_pr_evidence_block(pr))

    if view in {"all", "merged"}:
        merged = report.get("merged_prs") or []
        lines.append("### Recently merged — factual metadata")
        lines.append("")
        if not merged:
            lines.append(
                f"No pull requests merged between `{rp['start']}` and `{rp['end']}`."
            )
            lines.append("")
        else:
            lines.append("| PR | Title | Merged date | Merged by | Commit | Cross-refs / Notes |")
            lines.append("|---|---|---|---|---|---|")
            for pr in merged:
                mg = pr.get("merge") or {}
                by = f"@{mg['merged_by']}" if mg.get("merged_by") else "unknown"
                notes_bits = []
                if mg.get("closed_after_merge"):
                    notes_bits.append("closedAt > mergedAt")
                for ref in (mg.get("cross_references") or [])[:3]:
                    notes_bits.append(
                        f"ref `{ref['repo']}#{ref['number']}` ({ref.get('state')}, merged={ref.get('merged')}, {ref.get('title')!r})"
                    )
                notes = "; ".join(notes_bits) if notes_bits else "—"
                lines.append(
                    f"| [`{pr['repo']}#{pr['number']}`]({pr['url']}) | {_single_line(pr['title'], 70)} | "
                    f"`{_short_date(pr.get('merged_at'))}` | {by} | `{mg.get('merge_commit_oid') or 'unknown'}` | {notes} |"
                )
            lines.append("")

    inact = [
        i for i in (*(report.get("open_prs") or []), *(report.get("open_issues") or []))
        if i.get("exceeds_inactivity_threshold")
    ]
    if view in {"all", "attention"} and inact:
        lines.append(
            f"### Open items exceeding inactivity threshold (>= {rp['inactivity_threshold_days']} days)"
        )
        lines.append("")
        for item in inact:
            tag = "PR" if item["kind"] == "pull_request" else "Issue"
            extra = " (draft)" if item.get("is_draft") else ""
            lines.append(
                f"- {tag} [`{item['repo']}#{item['number']}`]({item['url']}){extra} — "
                f"last update `{_short_date(item.get('updated_at'))}` ({item.get('days_since_update')}d ago)"
            )
        lines.append("")

    local_notes = report.get("local_reconciliation") or []
    if local_notes:
        lines.append("### Local workspace reconciliation (read-only)")
        lines.append("")
        for note in local_notes:
            lines.append(f"- `{note['task_id']}`: {note['note']}")
        lines.append("")

    meta = report.get("api_meta") or {}
    rl = meta.get("rate_limit") or {}
    rl_str = (
        f"GraphQL rate limit remaining: {rl.get('remaining')}/{rl.get('limit')} (reset {rl.get('resetAt')})"
        if rl
        else "GraphQL rate limit: unknown"
    )
    trunc = meta.get("truncated_queries") or []
    trunc_str = f"; truncated queries: {', '.join(trunc)}" if trunc else ""
    lines.append(
        f"_Read-only query summary: {meta.get('calls', 0)} API call(s); {rl_str}{trunc_str}._"
    )
    return "\n".join(lines) + "\n"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument(
        "view",
        nargs="?",
        default="all",
        help=(
            "Optional portfolio view: all, open-prs (prs), open-issues (issues), "
            "closed-unmerged (closed), merged, or attention."
        ),
    )
    parser.add_argument(
        "--view",
        dest="view_flag",
        default=None,
        help="Explicit view override (same choices as positional view).",
    )
    parser.add_argument(
        "--item",
        default=None,
        help="Targeted read-only deep fetch for one PR or issue (owner/repo#number).",
    )
    parser.add_argument(
        "--account",
        default=None,
        help="GitHub username to inspect (defaults to configured contributor_fork_owner).",
    )
    parser.add_argument(
        "--repo",
        default=None,
        help="Optional single repository filter (owner/repo).",
    )
    parser.add_argument(
        "--days",
        type=int,
        default=30,
        help="Reporting window in days for closed-unmerged and merged PRs (default: 30).",
    )
    parser.add_argument(
        "--since",
        default=None,
        help="Explicit UTC reporting window start date (YYYY-MM-DD).",
    )
    parser.add_argument(
        "--until",
        default=None,
        help="Explicit UTC reporting window end date (YYYY-MM-DD).",
    )
    parser.add_argument(
        "--stale-days",
        type=int,
        default=14,
        help="Factual inactivity reference threshold in days (default: 14).",
    )
    parser.add_argument(
        "--max-pages",
        type=int,
        default=20,
        help="Maximum pages per GitHub search query (default: 20).",
    )
    parser.add_argument(
        "--body-limit",
        type=int,
        default=1200,
        help="Maximum characters retained per comment/review body (default: 1200).",
    )
    parser.add_argument(
        "--format",
        choices=("dossier", "markdown", "json"),
        default="dossier",
        help="Output format: dossier (alias: markdown) or json (default: dossier).",
    )
    parser.add_argument("--root", default=None, help="Workspace root.")
    parser.add_argument(
        "--no-local",
        action="store_true",
        help="Skip read-only reconciliation with local contributions/active/ manifests.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.stale_days < 1:
        print("ERROR: --stale-days must be >= 1", file=sys.stderr)
        return 2
    if args.max_pages < 1:
        print("ERROR: --max-pages must be >= 1", file=sys.stderr)
        return 2
    if args.body_limit < 80:
        print("ERROR: --body-limit must be >= 80", file=sys.stderr)
        return 2

    root = (
        Path(args.root).resolve()
        if args.root
        else Path(__file__).resolve().parent.parent
    )
    client = GitHubReadOnlyClient()

    if args.item:
        try:
            report = collect_single_item(
                client,
                root=root,
                item_ref=args.item,
                account=args.account,
                stale_days=args.stale_days,
                body_limit=max(args.body_limit, 2400),
            )
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
    else:
        raw_view = (args.view_flag or args.view or "all").strip().lower()
        view = VIEW_ALIASES.get(raw_view)
        if view is None:
            print(
                f"ERROR: unknown view {raw_view!r}; expected one of: "
                "all, open-prs (prs), open-issues (issues), closed-unmerged (closed), merged, attention",
                file=sys.stderr,
            )
            return 2
        if args.repo and not re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", args.repo):
            print(f"ERROR: invalid --repo {args.repo!r}; expected owner/repo", file=sys.stderr)
            return 2
        try:
            report = collect_portfolio(
                client,
                root=root,
                account=args.account,
                repo_filter=args.repo,
                view=view,
                days=args.days,
                since_str=args.since,
                until_str=args.until,
                stale_days=args.stale_days,
                max_pages=args.max_pages,
                include_local=not args.no_local,
                body_limit=args.body_limit,
            )
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    if args.format == "json":
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(render_dossier(report), end="")

    return 0 if report.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
