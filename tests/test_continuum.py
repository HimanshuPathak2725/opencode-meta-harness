"""Deterministic regression tests for `continuum` and `scripts/oss-status.py`.

Validates the strict architectural separation between:
  1. Deterministic factual infrastructure (`scripts/oss-status.py`): auth &
     account verification, read-only GraphQL enforcement, secret redaction,
     multi-page pagination, rate-limit/truncation reporting, exact UTC window
     filtering, strict PR-vs-Issue separation, exact GitHub open/closed-
     unmerged/merged/unknown states, verbatim CI check rollups, full bounded
     conversational/thread/commit evidence, single-item deep fetch, and
     read-only local reconciliation — with ZERO hardcoded ownership verdicts,
     bot-login lists, or regex closure classifiers.
  2. Agentic interpretation (`continuum` + `trust` + `/oss-status`): realistic
     conversational evidence preservation across nuanced scenarios so the agent
     has complete context to reason about intent, ownership, and uncertainty.
"""

from __future__ import annotations

import importlib.util
import json
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from tests import SCRIPTS_DIR, WORKSPACE_ROOT, temporary_directory, write_text


def _load_oss_status():
    spec = importlib.util.spec_from_file_location("oss_status", SCRIPTS_DIR / "oss-status.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


oss_status = _load_oss_status()
NOW = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)


class FakeGitHubClient(oss_status.GitHubReadOnlyClient):
    """Deterministic in-memory stand-in for GitHubReadOnlyClient."""

    def __init__(
        self,
        *,
        auth_resp: dict[str, Any] | None = None,
        graphql_pages: dict[str, list[dict[str, Any]]] | None = None,
        single_items: dict[tuple[str, str, int], dict[str, Any]] | None = None,
    ) -> None:
        super().__init__()
        self._auth_resp = auth_resp or {
            "ok": True,
            "login": "octocat",
            "status": 200,
            "error": "",
            "network_error": False,
            "headers": {},
        }
        self._graphql_pages = graphql_pages or {}
        self._single_items = single_items or {}
        self._page_idx: dict[str, int] = {}
        self.queries_executed: list[tuple[str, dict[str, Any]]] = []

    def get_authenticated_user(self) -> dict[str, Any]:
        self.api_calls += 1
        return dict(self._auth_resp)

    def run_graphql_query(
        self, query: str, variables: dict[str, str | int | None]
    ) -> dict[str, Any]:
        stripped = query.lstrip()
        if not stripped.startswith("query"):
            raise ValueError("Refusing non-query GraphQL operation in read-only client")
        self.api_calls += 1
        self.queries_executed.append((query[:40], dict(variables)))

        if "owner" in variables and "name" in variables and "num" in variables:
            key = (str(variables["owner"]), str(variables["name"]), int(variables["num"]))  # type: ignore[arg-type]
            if key in self._single_items:
                resp = self._single_items[key]
                if isinstance(resp.get("data"), dict) and isinstance(
                    resp["data"].get("rateLimit"), dict
                ):
                    self.rate_limit = dict(resp["data"]["rateLimit"])
                return resp
            return {
                "ok": True,
                "status": 200,
                "headers": {},
                "data": {"rateLimit": {"limit": 5000, "cost": 1, "remaining": 4990, "resetAt": "2026-12-06T13:00:00Z"}, "repository": {"issueOrPullRequest": None}},
                "graphql_errors": [],
                "error": "",
                "rate_limited": False,
            }

        q = str(variables.get("q") or "")
        for key, pages in self._graphql_pages.items():
            if key in q:
                idx = self._page_idx.get(key, 0)
                self._page_idx[key] = idx + 1
                resp = pages[min(idx, len(pages) - 1)]
                if isinstance(resp.get("data"), dict) and isinstance(
                    resp["data"].get("rateLimit"), dict
                ):
                    self.rate_limit = dict(resp["data"]["rateLimit"])
                return resp

        return {
            "ok": True,
            "status": 200,
            "headers": {},
            "data": {
                "rateLimit": {
                    "limit": 5000,
                    "cost": 1,
                    "remaining": 4990,
                    "resetAt": "2026-12-06T13:00:00Z",
                },
                "search": {
                    "issueCount": 0,
                    "pageInfo": {"hasNextPage": False, "endCursor": None},
                    "nodes": [],
                },
            },
            "graphql_errors": [],
            "error": "",
            "rate_limited": False,
        }


def _make_pr(
    *,
    repo: str = "org/repo",
    number: int = 1,
    title: str = "Fix bug",
    state: str = "OPEN",
    is_draft: bool = False,
    created_at: str = "2026-12-01T00:00:00Z",
    updated_at: str = "2026-12-05T00:00:00Z",
    closed_at: str | None = None,
    merged: bool = False,
    merged_at: str | None = None,
    mergeable: str | None = "MERGEABLE",
    review_decision: str | None = None,
    labels: list[str] | None = None,
    review_requests: list[str] | None = None,
    latest_reviews: list[dict[str, Any]] | None = None,
    reviews: list[dict[str, Any]] | None = None,
    reviews_total: int | None = None,
    comments: list[dict[str, Any]] | None = None,
    comments_total: int | None = None,
    threads: list[dict[str, Any]] | None = None,
    threads_total: int | None = None,
    recent_commits: list[dict[str, Any]] | None = None,
    ci_state: str | None = "SUCCESS",
    ci_contexts: list[dict[str, Any]] | None = None,
    last_commit_at: str | None = "2026-12-01T01:00:00Z",
    last_commit_headline: str = "fix: address issue",
    timeline_items: list[dict[str, Any]] | None = None,
    merged_by: str | None = None,
) -> dict[str, Any]:
    c_list = comments or []
    r_list = reviews or []
    t_list = threads or []
    node: dict[str, Any] = {
        "__typename": "PullRequest",
        "number": number,
        "title": title,
        "url": f"https://github.com/{repo}/pull/{number}",
        "state": state,
        "isDraft": is_draft,
        "createdAt": created_at,
        "updatedAt": updated_at,
        "closedAt": closed_at,
        "merged": merged,
        "mergedAt": merged_at,
        "mergeable": mergeable,
        "reviewDecision": review_decision,
        "author": {"__typename": "User", "login": "octocat"},
        "repository": {"nameWithOwner": repo, "isArchived": False, "isPrivate": False},
        "labels": {"nodes": [{"name": lb} for lb in (labels or [])]},
        "assignees": {"nodes": []},
        "reviewRequests": {
            "nodes": [
                {"requestedReviewer": {"__typename": "User", "login": r}}
                for r in (review_requests or [])
            ]
        },
        "latestReviews": {"nodes": latest_reviews or []},
        "reviews": {"totalCount": reviews_total if reviews_total is not None else len(r_list), "nodes": r_list},
        "comments": {"totalCount": comments_total if comments_total is not None else len(c_list), "nodes": c_list},
        "reviewThreads": {"totalCount": threads_total if threads_total is not None else len(t_list), "nodes": t_list},
        "timelineItems": {"nodes": timeline_items or []},
    }
    if merged_by:
        node["mergedBy"] = {"__typename": "User", "login": merged_by}
        node["mergeCommit"] = {"oid": "abcdef1234567890abcdef1234567890abcdef12"}
    if recent_commits is not None:
        node["recentCommits"] = {"nodes": [{"commit": c} for c in recent_commits]}
    if ci_state is not None or ci_contexts is not None:
        rollup = None
        if ci_state is not None:
            ctxs = (
                ci_contexts
                if ci_contexts is not None
                else [
                    {
                        "__typename": "CheckRun",
                        "name": "pytest",
                        "status": "COMPLETED",
                        "conclusion": "SUCCESS",
                    }
                ]
            )
            rollup = {
                "state": ci_state,
                "contexts": {"totalCount": len(ctxs), "nodes": ctxs},
            }
        node["commits"] = {
            "nodes": [
                {
                    "commit": {
                        "oid": "1234567890abcdef",
                        "committedDate": last_commit_at,
                        "messageHeadline": last_commit_headline,
                        "statusCheckRollup": rollup,
                    }
                }
            ]
        }
    return node


def _make_issue(
    *,
    repo: str = "org/repo",
    number: int = 10,
    title: str = "Bug report",
    state: str = "OPEN",
    created_at: str = "2026-12-01T00:00:00Z",
    updated_at: str = "2026-12-05T00:00:00Z",
    labels: list[str] | None = None,
    assignees: list[str] | None = None,
    comments: list[dict[str, Any]] | None = None,
    timeline_items: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    c_list = comments or []
    return {
        "__typename": "Issue",
        "number": number,
        "title": title,
        "url": f"https://github.com/{repo}/issues/{number}",
        "state": state,
        "stateReason": None,
        "createdAt": created_at,
        "updatedAt": updated_at,
        "closedAt": None,
        "author": {"__typename": "User", "login": "octocat"},
        "repository": {"nameWithOwner": repo, "isArchived": False, "isPrivate": False},
        "labels": {"nodes": [{"name": lb} for lb in (labels or [])]},
        "assignees": {"nodes": [{"login": a} for a in (assignees or [])]},
        "comments": {"totalCount": len(c_list), "nodes": c_list},
        "timelineItems": {"nodes": timeline_items or []},
    }


class TestArchitecturalSeparation(unittest.TestCase):
    """Ensure deterministic infrastructure never regresses into an interpretative rule engine."""

    def test_collector_contains_no_hardcoded_heuristic_rule_engine(self) -> None:
        source = (SCRIPTS_DIR / "oss-status.py").read_text(encoding="utf-8")
        for forbidden_symbol in (
            "KNOWN_BOT_LOGINS",
            "AUTHOR_NEEDS_INFO_LABELS",
            "SUPERSEDED_RE",
            "REJECTION_RE",
            "ABANDON_RE",
            "REVERT_TITLE_RE",
            "classify_pull_request",
            "classify_issue",
            "STATUS_ACTION_REQUIRED",
        ):
            self.assertNotIn(
                forbidden_symbol,
                source,
                f"scripts/oss-status.py must stay factual; found interpretative rule symbol {forbidden_symbol!r}",
            )

    def test_extracted_records_emit_facts_without_premature_ownership_verdicts(self) -> None:
        pr = _make_pr(
            repo="ML4SCI/DeepLense-AI-Scientist",
            number=47,
            comments=[
                {
                    "author": {"__typename": "User", "login": "aatmaj28"},
                    "authorAssociation": "COLLABORATOR",
                    "createdAt": "2026-12-03T03:35:57Z",
                    "body": "@ShivamBamba could you review this? It removes a second residual add.",
                }
            ],
        )
        facts = oss_status.extract_pull_request_facts(
            pr, target_account="octocat", now=NOW
        )
        self.assertEqual(facts["factual_state"], oss_status.FACTUAL_STATE_OPEN)
        for forbidden_field in ("next_action_owner", "status", "closure_classification", "follow_up"):
            self.assertNotIn(forbidden_field, facts)
        # Full conversational context must be preserved intact for agentic reasoning.
        entries = facts["discussion"]["entries"]
        self.assertEqual(len(entries), 1)
        self.assertIn("@ShivamBamba could you review this?", entries[0]["body"])
        self.assertEqual(entries[0]["author_type"], "User")
        self.assertEqual(entries[0]["author_association"], "COLLABORATOR")

    def test_continuum_skill_and_command_preserve_agentic_separation_and_readonly_posture(self) -> None:
        skill_text = (WORKSPACE_ROOT / ".opencode" / "skills" / "continuum" / "SKILL.md").read_text(
            encoding="utf-8"
        )
        cmd_text = (WORKSPACE_ROOT / ".opencode" / "commands" / "oss-status.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("Deterministic infrastructure", skill_text)
        self.assertIn("Agentic reasoning", skill_text)
        self.assertIn("Epistemic audit", skill_text)
        self.assertIn("--item", skill_text)
        self.assertIn("cannot be determined reliably", skill_text)
        self.assertIn("agent: plan", cmd_text)
        self.assertIn("continuum", cmd_text)
        self.assertIn("trust", cmd_text)
        self.assertIn("candor", cmd_text)
        self.assertIn("scripts/oss-status.py", cmd_text)
        self.assertNotRegex(cmd_text, r"(?m)^\s*model\s*:")


class TestFactualExtractionAndRealisticScenarios(unittest.TestCase):
    """Verify exact factual preservation across realistic OSS lifecycle edge cases."""

    def test_automated_review_under_human_account_and_cancelled_checks_preserved_verbatim(self) -> None:
        """Realistic scenario (mirrors dora-rs/dora#4439): collaborator posts automated
        review finding no issues while 2 CI checks are CANCELLED (0 failed)."""
        node = _make_pr(
            repo="dora-rs/dora",
            number=4439,
            ci_state="FAILURE",
            ci_contexts=[
                {"__typename": "CheckRun", "name": "Rust tests", "status": "COMPLETED", "conclusion": "SUCCESS"},
                {"__typename": "CheckRun", "name": "Clippy", "status": "COMPLETED", "conclusion": "CANCELLED"},
                {"__typename": "CheckRun", "name": "Check", "status": "COMPLETED", "conclusion": "CANCELLED"},
            ],
            reviews=[
                {
                    "author": {"__typename": "User", "login": "phil-opp"},
                    "authorAssociation": "COLLABORATOR",
                    "state": "COMMENTED",
                    "submittedAt": "2026-12-05T21:40:53Z",
                    "body": "> This is a fully automated review by Claude (Claude Code). I found no issues in this change.",
                }
            ],
            comments=[
                {
                    "author": {"__typename": "Bot", "login": "trunk-io"},
                    "authorAssociation": "CONTRIBUTOR",
                    "createdAt": "2026-12-05T12:41:00Z",
                    "body": "Only users that are a part of this repo's Trunk organization can submit to the queue",
                }
            ],
        )
        facts = oss_status.extract_pull_request_facts(
            node, target_account="octocat", now=NOW
        )
        self.assertEqual(facts["factual_state"], oss_status.FACTUAL_STATE_OPEN)
        # CI facts distinguish cancelled (2) from failed (0) verbatim!
        self.assertEqual(facts["ci"]["rollup_state"], "FAILURE")
        self.assertEqual(facts["ci"]["counts"]["failed"], 0)
        self.assertEqual(facts["ci"]["counts"]["cancelled"], 2)
        self.assertEqual(facts["ci"]["counts"]["passed_or_neutral"], 1)
        # Bot vs User actor types preserved directly from GraphQL __typename.
        entries = facts["discussion"]["entries"]
        self.assertEqual(entries[0]["author_type"], "Bot")
        self.assertEqual(entries[1]["author_type"], "User")
        self.assertIn("fully automated review", entries[1]["body"])
        self.assertIn("found no issues", entries[1]["body"])
        self.assertNotIn("next_action_owner", facts)

    def test_changes_requested_preserves_full_thread_qa_and_commit_history_for_context(self) -> None:
        """Realistic scenario contrasting addressed threads+commits (lumen#2485) vs.
        unpushed 'fixing it' promise (unikraft#1851)."""
        addressed = _make_pr(
            repo="holoviz/lumen",
            number=2485,
            review_decision="CHANGES_REQUESTED",
            ci_state=None,
            recent_commits=[
                {"oid": "557ff914df", "committedDate": "2026-12-03T17:10:40Z", "messageHeadline": "Merge branch 'main'"},
                {"oid": "e8371f7634", "committedDate": "2026-12-04T10:48:56Z", "messageHeadline": "refactor(ai): simplify grid review"},
                {"oid": "ef3d651fd9", "committedDate": "2026-12-05T05:09:00Z", "messageHeadline": "Merge branch 'main'"},
            ],
            latest_reviews=[
                {
                    "author": {"__typename": "User", "login": "ghostiee-11"},
                    "authorAssociation": "COLLABORATOR",
                    "state": "CHANGES_REQUESTED",
                    "submittedAt": "2026-12-04T02:46:58Z",
                    "body": "Checks work; comments below on where code can shrink.",
                }
            ],
            threads=[
                {
                    "isResolved": False,
                    "isOutdated": True,
                    "path": "lumen/ai/sql_review.py",
                    "line": None,
                    "comments": {
                        "totalCount": 2,
                        "nodes": [
                            {
                                "author": {"__typename": "User", "login": "ghostiee-11"},
                                "authorAssociation": "COLLABORATOR",
                                "createdAt": "2026-12-04T02:46:58Z",
                                "body": "Could column_coordinates return the final axis directly?",
                            },
                            {
                                "author": {"__typename": "User", "login": "octocat"},
                                "authorAssociation": "NONE",
                                "createdAt": "2026-12-04T10:49:11Z",
                                "body": "Done in e8371f76: moved CoordinateAxis directly into xarray_sql.py.",
                            },
                        ],
                    },
                }
            ],
        )
        facts = oss_status.extract_pull_request_facts(
            addressed, target_account="octocat", now=NOW
        )
        self.assertEqual(facts["review_decision"], "CHANGES_REQUESTED")
        self.assertEqual(len(facts["recent_commits"]), 3)
        self.assertEqual(facts["recent_commits"][1]["oid"], "e8371f7634")
        self.assertEqual(facts["review_threads"]["unresolved_count"], 1)
        th_comments = facts["review_threads"]["unresolved_threads"][0]["comments"]
        self.assertEqual(len(th_comments), 2)
        self.assertIn("Done in e8371f76", th_comments[1]["body"])
        self.assertTrue(facts["review_threads"]["unresolved_threads"][0]["is_outdated"])

        # Dossier must present both the reviewer ask and the contributor's commit-backed reply.
        dossier = "\n".join(oss_status._render_pr_evidence_block(facts))
        self.assertIn("e8371f7634", dossier)
        self.assertIn("Could column_coordinates return the final axis directly?", dossier)
        self.assertIn("Done in e8371f76", dossier)

    def test_closed_without_merge_preserves_facts_and_never_guesses_rejection(self) -> None:
        # 1. Closed without any comment -> closed_by preserved, empty discussion, zero guesses
        silent_closed = _make_pr(
            repo="acme/lib",
            number=42,
            state="CLOSED",
            merged=False,
            merged_at=None,
            closed_at="2026-12-04T10:00:00Z",
            timeline_items=[
                {
                    "__typename": "ClosedEvent",
                    "createdAt": "2026-12-04T10:00:00Z",
                    "actor": {"__typename": "User", "login": "maint"},
                }
            ],
        )
        rec = oss_status.extract_pull_request_facts(
            silent_closed, target_account="octocat", now=NOW
        )
        self.assertEqual(rec["factual_state"], oss_status.FACTUAL_STATE_CLOSED_UNMERGED)
        self.assertFalse(rec["merged"])
        self.assertIsNone(rec["merged_at"])
        self.assertEqual(rec["closure"]["closed_by"], "maint")
        self.assertFalse(rec["closure"]["closed_by_is_contributor"])
        self.assertEqual(rec["discussion"]["entries"], [])

        # 2. Closed with full maintainer explanation + cross-referenced merged PR -> all raw facts kept
        documented_closed = _make_pr(
            repo="kornia/kornia-rs",
            number=1628,
            state="CLOSED",
            merged=False,
            merged_at=None,
            closed_at="2026-12-05T15:51:48Z",
            comments=[
                {
                    "author": {"__typename": "User", "login": "edgarriba"},
                    "authorAssociation": "MEMBER",
                    "createdAt": "2026-12-05T15:51:47Z",
                    "body": "Closing this: #1625 is part of a planned stack; maintainers' implementation is in #1635.",
                }
            ],
            timeline_items=[
                {
                    "__typename": "ClosedEvent",
                    "createdAt": "2026-12-05T15:51:48Z",
                    "actor": {"__typename": "User", "login": "edgarriba"},
                },
                {
                    "__typename": "CrossReferencedEvent",
                    "createdAt": "2026-12-05T16:00:00Z",
                    "source": {
                        "__typename": "PullRequest",
                        "number": 1635,
                        "title": "feat(3d): lidar Scan",
                        "url": "https://github.com/kornia/kornia-rs/pull/1635",
                        "state": "MERGED",
                        "merged": True,
                        "repository": {"nameWithOwner": "kornia/kornia-rs"},
                    },
                },
            ],
        )
        rec2 = oss_status.extract_pull_request_facts(
            documented_closed, target_account="octocat", now=NOW
        )
        self.assertEqual(rec2["factual_state"], oss_status.FACTUAL_STATE_CLOSED_UNMERGED)
        self.assertIn("#1635", rec2["discussion"]["entries"][0]["body"])
        self.assertEqual(len(rec2["closure"]["cross_references"]), 1)
        self.assertEqual(rec2["closure"]["cross_references"][0]["number"], 1635)
        self.assertTrue(rec2["closure"]["cross_references"][0]["merged"])

    def test_merged_pr_and_closed_after_merge_with_revert_crossref(self) -> None:
        merged_pr = _make_pr(
            repo="apache/nuttx",
            number=22832,
            state="MERGED",
            merged=True,
            merged_at="2026-12-04T18:00:00Z",
            closed_at="2026-12-04T18:00:00Z",
            merged_by="xiaoxiang781216",
        )
        rec_m = oss_status.extract_pull_request_facts(
            merged_pr, target_account="octocat", now=NOW
        )
        self.assertEqual(rec_m["factual_state"], oss_status.FACTUAL_STATE_MERGED)
        self.assertTrue(rec_m["merged"])
        self.assertFalse(rec_m["closed_after_merge"])
        self.assertEqual(rec_m["merge"]["merged_by"], "xiaoxiang781216")

        # REST-like state='CLOSED' with non-null mergedAt + later closedAt + revert PR crossref
        reverted_pr = _make_pr(
            repo="org/core",
            number=77,
            state="CLOSED",
            merged=True,
            merged_at="2026-12-01T10:00:00Z",
            closed_at="2026-12-03T12:00:00Z",
            merged_by="lead",
            timeline_items=[
                {
                    "__typename": "CrossReferencedEvent",
                    "createdAt": "2026-12-03T12:00:00Z",
                    "source": {
                        "__typename": "PullRequest",
                        "number": 80,
                        "title": 'Revert "Fix bug (#77)"',
                        "url": "https://github.com/org/core/pull/80",
                        "state": "MERGED",
                        "merged": True,
                        "repository": {"nameWithOwner": "org/core"},
                    },
                },
                # Partial source lacking number (e.g. non-selected Issue fragment) must be skipped cleanly
                {
                    "__typename": "CrossReferencedEvent",
                    "createdAt": "2026-12-03T12:05:00Z",
                    "source": {"__typename": "Issue"},
                },
            ],
        )
        rec_r = oss_status.extract_pull_request_facts(
            reverted_pr, target_account="octocat", now=NOW
        )
        self.assertEqual(rec_r["factual_state"], oss_status.FACTUAL_STATE_MERGED)
        self.assertTrue(rec_r["closed_after_merge"])
        self.assertEqual(len(rec_r["merge"]["cross_references"]), 1)
        self.assertEqual(rec_r["merge"]["cross_references"][0]["number"], 80)

    def test_inactivity_threshold_and_incomplete_api_data_facts(self) -> None:
        old_pr = _make_pr(
            number=14,
            state="OPEN",
            updated_at="2026-11-01T00:00:00Z",
        )
        rec_old = oss_status.extract_pull_request_facts(
            old_pr, target_account="octocat", now=NOW, stale_days=14
        )
        self.assertTrue(rec_old["exceeds_inactivity_threshold"])
        self.assertGreaterEqual(rec_old["days_since_update"], 35)

        sparse = {"number": 5, "title": "Partial payload", "url": "https://github.com/a/b/pull/5"}
        rec_sparse = oss_status.extract_pull_request_facts(
            sparse, target_account="octocat", now=NOW
        )
        self.assertEqual(rec_sparse["factual_state"], oss_status.FACTUAL_STATE_UNKNOWN)
        self.assertIn("state", rec_sparse["incomplete_fields"])
        self.assertTrue(rec_sparse["factual_signals"]["has_incomplete_fields"])

        open_missing_ci = {
            "__typename": "PullRequest",
            "number": 6,
            "title": "Sparse open PR",
            "url": "https://github.com/a/b/pull/6",
            "state": "OPEN",
            "isDraft": False,
            "createdAt": "2026-12-05T00:00:00Z",
            "updatedAt": "2026-12-05T00:00:00Z",
            "repository": {"nameWithOwner": "a/b"},
        }
        rec_open_sparse = oss_status.extract_pull_request_facts(
            open_missing_ci, target_account="octocat", now=NOW
        )
        self.assertEqual(rec_open_sparse["factual_state"], oss_status.FACTUAL_STATE_OPEN)
        self.assertIn("commits.statusCheckRollup", rec_open_sparse["incomplete_fields"])
        self.assertIn("reviewThreads", rec_open_sparse["incomplete_fields"])

    def test_issue_facts_preserve_crossrefs_and_reject_pr_nodes(self) -> None:
        issue = _make_issue(
            repo="ML4SCI/DeepLense-AI-Scientist",
            number=80,
            updated_at="2026-12-05T00:00:00Z",
            timeline_items=[
                {
                    "__typename": "CrossReferencedEvent",
                    "createdAt": "2026-12-05T04:50:00Z",
                    "source": {
                        "__typename": "PullRequest",
                        "number": 82,
                        "title": "feat: E1 v2",
                        "url": "https://github.com/ML4SCI/DeepLense-AI-Scientist/pull/82",
                        "state": "OPEN",
                        "merged": False,
                        "repository": {"nameWithOwner": "ML4SCI/DeepLense-AI-Scientist"},
                    },
                }
            ],
        )
        facts = oss_status.extract_issue_facts(
            issue, target_account="octocat", now=NOW
        )
        self.assertEqual(facts["factual_state"], oss_status.FACTUAL_STATE_OPEN)
        self.assertEqual(facts["discussion"]["entries"], [])
        self.assertEqual(len(facts["cross_references"]), 1)
        self.assertEqual(facts["cross_references"][0]["number"], 82)
        self.assertFalse(facts["is_self_owned_repo"])

        with self.assertRaises(ValueError):
            oss_status.extract_issue_facts(
                _make_pr(number=1), target_account="octocat", now=NOW
            )
        with self.assertRaises(ValueError):
            oss_status.extract_issue_facts(
                {"number": 2, "pull_request": {"url": "https://api.github.com/..."}},
                target_account="octocat",
                now=NOW,
            )


class TestWindowPaginationDeepFetchAndErrors(unittest.TestCase):
    def test_reporting_window_exact_utc_boundaries(self) -> None:
        start, end = oss_status.resolve_reporting_window(
            now=NOW, since_str="2026-11-06", until_str="2026-12-06"
        )
        items = [
            {"id": "before", "closed_at": "2026-11-05T23:59:59Z"},
            {"id": "exact_start", "closed_at": "2026-11-06T00:00:00Z"},
            {"id": "inside", "closed_at": "2026-11-20T12:00:00Z"},
            {"id": "exact_end", "closed_at": "2026-12-06T23:59:59Z"},
            {"id": "after", "closed_at": "2026-12-07T00:00:00Z"},
            {"id": "missing_ts", "closed_at": None},
        ]
        kept = oss_status.filter_by_window(
            items, timestamp_field="closed_at", window_start=start, window_end=end
        )
        self.assertEqual(
            [i["id"] for i in kept],
            ["exact_start", "inside", "exact_end", "missing_ts"],
        )

        with self.assertRaises(ValueError):
            oss_status.resolve_reporting_window(
                now=NOW, since_str="2026-12-10", until_str="2026-12-01"
            )

    def test_multi_page_pagination_multi_repo_and_readonly_local_reconciliation(self) -> None:
        pr_page_1 = {
            "ok": True,
            "status": 200,
            "headers": {},
            "data": {
                "rateLimit": {"limit": 5000, "cost": 1, "remaining": 4995, "resetAt": "2026-12-06T13:00:00Z"},
                "search": {
                    "issueCount": 2,
                    "pageInfo": {"hasNextPage": True, "endCursor": "CURSOR_2"},
                    "nodes": [_make_pr(repo="alpha/one", number=1, updated_at="2026-12-05T10:00:00Z")],
                },
            },
            "graphql_errors": [],
            "error": "",
            "rate_limited": False,
        }
        pr_page_2 = {
            "ok": True,
            "status": 200,
            "headers": {},
            "data": {
                "rateLimit": {"limit": 5000, "cost": 1, "remaining": 4994, "resetAt": "2026-12-06T13:00:00Z"},
                "search": {
                    "issueCount": 2,
                    "pageInfo": {"hasNextPage": False, "endCursor": None},
                    "nodes": [_make_pr(repo="beta/two", number=2, updated_at="2026-12-04T10:00:00Z")],
                },
            },
            "graphql_errors": [],
            "error": "",
            "rate_limited": False,
        }
        closed_page = {
            "ok": True,
            "status": 200,
            "headers": {},
            "data": {
                "rateLimit": {"limit": 5000, "cost": 1, "remaining": 4993, "resetAt": "2026-12-06T13:00:00Z"},
                "search": {
                    "issueCount": 1,
                    "pageInfo": {"hasNextPage": False, "endCursor": None},
                    "nodes": [
                        _make_pr(
                            repo="gamma/three",
                            number=9,
                            state="CLOSED",
                            merged=False,
                            merged_at=None,
                            closed_at="2026-12-05T09:00:00Z",
                        )
                    ],
                },
            },
            "graphql_errors": [],
            "error": "",
            "rate_limited": False,
        }
        client = FakeGitHubClient(
            graphql_pages={
                "is:pr is:open": [pr_page_1, pr_page_2],
                "is:pr is:closed is:unmerged": [closed_page],
            }
        )

        with temporary_directory("continuum-ws-") as tmp:
            root = Path(tmp)
            write_text(
                root / "harness" / "policy" / "policy-source.json",
                json.dumps({"schema_version": "1.0.0", "contributor_fork_owner": "octocat"}),
            )
            manifest_path = (
                root / "contributions" / "active" / "gamma__three" / "9-feature" / "task-manifest.json"
            )
            original_manifest = json.dumps(
                {
                    "task_id": "gamma__three-9-feature",
                    "status": "draft_pr_opened",
                    "repository": {"name": "gamma/three"},
                    "contribution": {"pr_url": "https://github.com/gamma/three/pull/9"},
                }
            )
            write_text(manifest_path, original_manifest)

            report = oss_status.collect_portfolio(
                client, root=root, view="all", days=30, now=NOW
            )
            self.assertTrue(report["ok"], report["errors"])
            self.assertEqual(report["kind"], "factual_evidence_dossier")
            self.assertEqual(report["factual_counts"]["open_prs"], 2)
            self.assertEqual(report["factual_counts"]["closed_unmerged_prs"], 1)
            self.assertEqual(report["repositories_seen"], ["alpha/one", "beta/two", "gamma/three"])
            self.assertEqual(len(report["local_reconciliation"]), 1)
            self.assertEqual(report["local_reconciliation"][0]["live_factual_state"], "CLOSED_UNMERGED")
            # Strictly read-only: local manifest must be byte-for-byte unchanged!
            self.assertEqual(manifest_path.read_text(encoding="utf-8"), original_manifest)

            dossier = oss_status.render_dossier(report)
            self.assertIn("GitHub Factual Evidence Dossier", dossier)
            self.assertIn("gamma/three#9", dossier)
            self.assertNotIn("ACTION_REQUIRED", dossier)

    def test_targeted_single_item_deep_fetch_and_validation(self) -> None:
        pr_node = _make_pr(repo="dora-rs/dora", number=4439)
        issue_node = _make_issue(repo="ML4SCI/DeepLense-AI-Scientist", number=78)
        client = FakeGitHubClient(
            single_items={
                ("dora-rs", "dora", 4439): {
                    "ok": True,
                    "status": 200,
                    "headers": {},
                    "data": {
                        "rateLimit": {"limit": 5000, "cost": 1, "remaining": 4999, "resetAt": "2026-12-06T13:00:00Z"},
                        "repository": {"issueOrPullRequest": pr_node},
                    },
                    "graphql_errors": [],
                    "error": "",
                    "rate_limited": False,
                },
                ("ML4SCI", "DeepLense-AI-Scientist", 78): {
                    "ok": True,
                    "status": 200,
                    "headers": {},
                    "data": {
                        "rateLimit": {"limit": 5000, "cost": 1, "remaining": 4998, "resetAt": "2026-12-06T13:00:00Z"},
                        "repository": {"issueOrPullRequest": issue_node},
                    },
                    "graphql_errors": [],
                    "error": "",
                    "rate_limited": False,
                },
            }
        )
        res_pr = oss_status.collect_single_item(
            client, root=WORKSPACE_ROOT, item_ref="dora-rs/dora#4439", now=NOW
        )
        self.assertTrue(res_pr["ok"], res_pr["errors"])
        self.assertEqual(res_pr["item"]["kind"], "pull_request")
        self.assertIn("dora-rs/dora#4439", oss_status.render_dossier(res_pr))

        res_iss = oss_status.collect_single_item(
            client, root=WORKSPACE_ROOT, item_ref="ML4SCI/DeepLense-AI-Scientist#78", now=NOW
        )
        self.assertTrue(res_iss["ok"], res_iss["errors"])
        self.assertEqual(res_iss["item"]["kind"], "issue")

        with self.assertRaises(ValueError):
            oss_status.collect_single_item(
                client, root=WORKSPACE_ROOT, item_ref="not-a-valid-ref", now=NOW
            )

    def test_rate_limit_null_node_auth_mismatch_redaction_and_mutation_rejection(self) -> None:
        # 1. Rate-limit error + truncation surfaced honestly
        rl_resp = {
            "ok": False,
            "status": 403,
            "headers": {"x-ratelimit-remaining": "0"},
            "data": None,
            "graphql_errors": [{"type": "RATE_LIMITED", "message": "API rate limit exceeded"}],
            "error": "API rate limit exceeded",
            "rate_limited": True,
        }
        client_rl = FakeGitHubClient(graphql_pages={"is:pr is:open": [rl_resp]})
        rep_rl = oss_status.collect_portfolio(
            client_rl, root=WORKSPACE_ROOT, view="open-prs", include_local=False, now=NOW
        )
        self.assertFalse(rep_rl["ok"])
        self.assertIn("open_prs", rep_rl["api_meta"]["truncated_queries"])

        # 2. Inaccessible null node surfaced as warning
        null_node_resp = {
            "ok": True,
            "status": 200,
            "headers": {},
            "data": {
                "rateLimit": {"limit": 5000, "cost": 1, "remaining": 4990, "resetAt": "2026-12-06T13:00:00Z"},
                "search": {
                    "issueCount": 1,
                    "pageInfo": {"hasNextPage": False, "endCursor": None},
                    "nodes": [None],
                },
            },
            "graphql_errors": [],
            "error": "",
            "rate_limited": False,
        }
        client_null = FakeGitHubClient(graphql_pages={"is:pr is:open": [null_node_resp]})
        rep_null = oss_status.collect_portfolio(
            client_null, root=WORKSPACE_ROOT, view="open-prs", include_local=False, now=NOW
        )
        self.assertTrue(any("Inaccessible or null node" in w for w in rep_null["warnings"]))

        # 3. Auth failure aborts cleanly without querying
        bad_auth = FakeGitHubClient(
            auth_resp={
                "ok": False,
                "login": None,
                "status": 401,
                "error": "Bad credentials",
                "network_error": False,
                "headers": {},
            }
        )
        rep_auth = oss_status.collect_portfolio(
            bad_auth, root=WORKSPACE_ROOT, view="all", include_local=False, now=NOW
        )
        self.assertFalse(rep_auth["ok"])
        self.assertEqual(bad_auth.queries_executed, [])

        # 4. Authenticated login differs from configured contributor_fork_owner -> warning
        with temporary_directory("continuum-mismatch-") as td_m:
            m_root = Path(td_m)
            write_text(
                m_root / "harness" / "policy" / "local-contributor.json",
                json.dumps({"schema_version": "1.0.0", "contributor_fork_owner": "octocat"}),
            )
            mismatch = FakeGitHubClient(
                auth_resp={
                    "ok": True,
                    "login": "someone-else",
                    "status": 200,
                    "error": "",
                    "network_error": False,
                    "headers": {},
                }
            )
            rep_m = oss_status.collect_portfolio(
                mismatch, root=m_root, view="merged", include_local=False, now=NOW
            )
            self.assertFalse(rep_m["account"]["identity_verified"])
            self.assertTrue(any("differs from configured" in w for w in rep_m["warnings"]))

        # 5. Secret redaction
        scrubbed = oss_status._sanitize_error("Err " + "gh" + "p_1234567890abcdefghijklmnop123456")
        self.assertNotIn("ghp_", scrubbed)
        self.assertIn("<REDACTED>", scrubbed)

        # 6. Read-only GraphQL client rejects mutations
        ro = oss_status.GitHubReadOnlyClient()
        with self.assertRaises(ValueError):
            ro.run_graphql_query("mutation { addComment(input: {}) { clientMutationId } }", {})

    def test_cost_conscious_view_filtering_skips_unneeded_buckets(self) -> None:
        client = FakeGitHubClient()
        report = oss_status.collect_portfolio(
            client, root=WORKSPACE_ROOT, view="closed-unmerged", include_local=False, now=NOW
        )
        self.assertTrue(report["ok"])
        self.assertEqual(len(client.queries_executed), 1)
        self.assertIn("is:unmerged", client.queries_executed[0][1]["q"])
        self.assertIsNone(report["factual_counts"]["open_prs"])
        self.assertIsNone(report["factual_counts"]["merged_prs"])


if __name__ == "__main__":
    unittest.main()
