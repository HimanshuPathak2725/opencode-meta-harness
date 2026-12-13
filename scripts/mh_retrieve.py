#!/usr/bin/env python3
"""Strictly read-only cross-session knowledge retrieval with anti-condition filtering (v0.8.0-M2).

Serves validated KnowledgeUnits from trusted M3 state (~/.local/state/meta-harness/knowledge/)
with:
- Fail-closed Ed25519 + SHA-256 verification before reading any knowledge unit
  (missing or corrupted state fails closed)
- Validated-only serving by default (deprecated/superseded never returned; provisional
  requires explicit --include-provisional which is blocked in --m2-safe mode and
  unavailable in the M2 plugin tool)
- Strict whole-word, negation-aware anti-condition suppression and repo/tier/language
  scope isolation (no cross-repo leakage, no zero-keyword repo flooding)
- Semantic identifier-splitting & light-stemmed scoring with template boilerplate
  exclusion
- Defense-in-depth prompt-injection scan across ALL fields (including custom_notes)
- Strict item count and character budget enforcement with boundary-preserving advisory
  rendering (including scope, head SHA, anti-conditions, custom_notes, and evidence)

This script is strictly read-only: it acquires only LOCK_SH and contains zero
mutation paths. `allow_abbrev=False` prevents argparse flag-prefix abbreviations.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

import mh_diagnose  # noqa: E402
import mh_state  # noqa: E402

CANONICAL_WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MAX_ITEMS = 5
DEFAULT_MAX_CHARS = 3000
MAX_ITEMS_CAP = 20
MAX_CHARS_CAP = 12000

NEGATION_PREFIX_RE = re.compile(
    r"(?i)(?:\b(?:not|no|never|without|avoid|don't|dont|do\s+not|not\s+using|avoid\s+using)\s+"
    r"(?:use\s+|using\s+|set\s+|setting\s+|pass\s+|passing\s+|enable\s+|enabling\s+)?)$"
)

NEGATION_SUFFIX_RE = re.compile(
    r"(?i)^\s*(?:(?:==|=|:|\bis\b|\bset\s+to\b|\bturned\b)\s*(?:false|0|off|no|none|disabled)\b|"
    r"(?:\bis\s+not\b|!=)\s*(?:true|1|on|enabled)\b|"
    r"\bis\s+disabled\b|\bdisabled\b)"
)


def _norm_repo(raw: str | None) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    s = raw.strip().lower()
    if not s:
        return None
    if "__" in s and "/" not in s:
        s = s.replace("__", "/", 1)
    return s


def _tokenize_query(text: str) -> set[str]:
    return set(mh_diagnose.tokenize_semantic(text or ""))


def _keyword_matched_affirmatively(query_text: str, kw: str) -> bool:
    """Match whole-word/phrase keyword while ignoring explicitly negated mentions (prefix or =false suffix)."""
    q = query_text or ""
    if not q.strip() or not kw.strip():
        return False
    pat = re.compile(rf"(?i)(?<![A-Za-z0-9_]){re.escape(kw.strip())}(?![A-Za-z0-9_])")
    for m in pat.finditer(q):
        prefix = q[max(0, m.start() - 32) : m.start()]
        suffix = q[m.end() : m.end() + 28]
        if NEGATION_PREFIX_RE.search(prefix) or NEGATION_SUFFIX_RE.search(suffix):
            continue
        return True
    return False


def evaluate_anti_conditions_and_scope(
    unit: dict[str, Any],
    *,
    repo: str | None,
    tools: set[str],
    languages: set[str],
    tier: str | None,
    query_text: str,
    query_tokens: set[str],
    environmental_incident: bool = False,
) -> list[str]:
    """Return list of suppression reasons; empty list means unit is eligible."""
    reasons: list[str] = []
    ac = unit.get("anti_conditions") if isinstance(unit.get("anti_conditions"), dict) else {}
    app = unit.get("applicability") if isinstance(unit.get("applicability"), dict) else {}

    # 1. Explicit anti-conditions (always win).
    ex_repos = {_norm_repo(r) for r in (ac.get("exclude_repos") or []) if _norm_repo(r)}
    if repo and repo in ex_repos:
        reasons.append(f"anti_condition:exclude_repo:{repo}")

    ex_tools = {str(t).strip().lower() for t in (ac.get("exclude_tools") or []) if isinstance(t, str) and t.strip()}
    for t in sorted(tools & ex_tools):
        reasons.append(f"anti_condition:exclude_tool:{t}")

    ex_tiers = {str(t).strip().lower() for t in (ac.get("exclude_tiers") or []) if isinstance(t, str) and t.strip()}
    if tier and tier in ex_tiers:
        reasons.append(f"anti_condition:exclude_tier:{tier}")

    ex_kws = {str(k).strip().lower() for k in (ac.get("exclude_keywords") or []) if isinstance(k, str) and k.strip()}
    for kw in sorted(ex_kws):
        if _keyword_matched_affirmatively(query_text, kw):
            reasons.append(f"anti_condition:exclude_keyword:{kw}")

    if environmental_incident and bool(ac.get("require_not_environmental", True)):
        reasons.append("anti_condition:require_not_environmental")

    # 2. Strict repo, tier, and language scope isolation.
    app_repos = {_norm_repo(r) for r in (app.get("repos") or []) if _norm_repo(r)}
    if app_repos:
        if repo and repo not in app_repos:
            reasons.append(f"scope_mismatch:repo:{repo}")
        elif not repo and not query_tokens:
            # Repo-less empty query (e.g. --tool edit alone) must not dump repo-specific lessons.
            reasons.append("scope_mismatch:repo_required_for_empty_query")

    app_tiers = {str(t).strip().lower() for t in (app.get("execution_tiers") or []) if isinstance(t, str) and t.strip()}
    if app_tiers and tier and tier not in app_tiers:
        reasons.append(f"scope_mismatch:tier:{tier}")

    app_langs = {str(l).strip().lower() for l in (app.get("languages") or []) if isinstance(l, str) and l.strip()}
    if app_langs and languages and not (app_langs & languages):
        reasons.append("scope_mismatch:language")

    return reasons


def _score_unit(
    unit: dict[str, Any],
    *,
    repo: str | None,
    tools: set[str],
    languages: set[str],
    query_tokens: set[str],
    kind_filter: str | None,
) -> tuple[float, dict[str, float]]:
    app = unit.get("applicability") if isinstance(unit.get("applicability"), dict) else {}
    app_repos = {_norm_repo(r) for r in (app.get("repos") or []) if _norm_repo(r)}
    app_tools = {str(t).strip().lower() for t in (app.get("tools") or []) if isinstance(t, str)}
    app_langs = {str(l).strip().lower() for l in (app.get("languages") or []) if isinstance(l, str)}
    app_kws: set[str] = set()
    for k in app.get("keywords") or []:
        if isinstance(k, str):
            app_kws.update(mh_diagnose.tokenize_semantic(k))

    text_tokens = _tokenize_query(f"{unit.get('title') or ''} {unit.get('guidance') or ''}") | app_kws
    conf = float(unit.get("confidence") or 0.5)

    if kind_filter and unit.get("kind") != kind_filter:
        return 0.0, {"repo_match": 0.0, "tool_match": 0.0, "language_match": 0.0, "keyword_overlap": 0.0, "confidence": conf, "weighted_total": 0.0}

    kw_score = 0.0
    if query_tokens and text_tokens:
        overlap = len(query_tokens & text_tokens)
        if overlap > 0:
            kw_score = round(5.0 * (overlap / max(1, min(len(query_tokens), 6))), 3)

    # Critical precision rule: when caller supplies a non-empty semantic query,
    # NEVER return a unit with ZERO keyword overlap (prevents repo_score flooding
    # and prevents unrelated repo units from drowning out exact-match general lessons!).
    if query_tokens and kw_score == 0.0:
        return 0.0, {
            "repo_match": 0.0,
            "tool_match": 0.0,
            "language_match": 0.0,
            "keyword_overlap": 0.0,
            "confidence": conf,
            "weighted_total": 0.0,
        }

    repo_score = 2.0 if (repo and repo in app_repos) else 0.0
    tool_score = min(2.0, 1.0 * len(tools & app_tools)) if tools else 0.0
    lang_score = min(1.0, 0.5 * len(languages & app_langs)) if languages else 0.0

    raw_score = kw_score + repo_score + tool_score + lang_score
    if not (repo or tools or languages or query_tokens):
        raw_score = 1.0

    weighted = round(raw_score * (0.5 + 0.5 * conf), 4)
    return weighted, {
        "repo_match": repo_score,
        "tool_match": tool_score,
        "language_match": lang_score,
        "keyword_overlap": kw_score,
        "confidence": conf,
        "weighted_total": weighted,
    }


def _format_unit_line(unit: dict[str, Any], *, max_len: int | None = None) -> str:
    ev = unit.get("evidence") if isinstance(unit.get("evidence"), dict) else {}
    app = unit.get("applicability") if isinstance(unit.get("applicability"), dict) else {}
    ac = unit.get("anti_conditions") if isinstance(unit.get("anti_conditions"), dict) else {}

    eps = ev.get("supporting_episodes") or []
    auth_cnt = ev.get("authoritative_independent_session_count")
    indep = int(auth_cnt) if auth_cnt is not None else int(ev.get("independent_session_count") or 0)
    tv = int(ev.get("target_verified_count") or 0)
    contras = len(ev.get("contradicting_episodes") or [])
    shas = [str(s)[:10] for s in (ev.get("target_head_shas") or []) if isinstance(s, str) and s][:2]

    scope_parts: list[str] = []
    if app.get("repos"):
        scope_parts.append("repos=" + ",".join(app["repos"][:3]))
    else:
        scope_parts.append("repos=general")
    if app.get("tools"):
        scope_parts.append("tools=" + ",".join(app["tools"][:4]))
    if app.get("languages"):
        scope_parts.append("langs=" + ",".join(app["languages"][:3]))
    if app.get("execution_tiers"):
        scope_parts.append("tiers=" + ",".join(app["execution_tiers"][:2]))
    if shas:
        scope_parts.append("head=" + ",".join(shas))

    caveat_parts: list[str] = []
    for k, lbl in (
        ("exclude_repos", "excl_repos"),
        ("exclude_tools", "excl_tools"),
        ("exclude_tiers", "excl_tiers"),
        ("exclude_keywords", "excl_kw"),
    ):
        vals = ac.get(k) or []
        if vals:
            caveat_parts.append(f"{lbl}={','.join(vals[:3])}")
    for note in (ac.get("custom_notes") or [])[:2]:
        caveat_parts.append(str(note)[:140])

    ep_ref = ",".join(eps[:3]) + (f"+{len(eps) - 3}" if len(eps) > 3 else "")
    meta_str = f"{unit['kind']} | status={unit['status']} | conf={unit.get('confidence', 0)} | sessions={indep} | tv={tv}"
    if contras:
        meta_str += f" | contradictions={contras}"
    prefix = f"- [{unit['knowledge_id']}] ({meta_str} | scope: {'; '.join(scope_parts)}) "
    middle = f"{unit['title']} :: {unit['guidance']}"
    caveat_tail = f" | caveats: {'; '.join(caveat_parts)}" if caveat_parts else ""
    evidence_tail = f" | evidence: {ep_ref}" if ep_ref else ""
    full = prefix + middle + caveat_tail + evidence_tail
    if max_len is None or len(full) <= max_len:
        return full

    # Budget-aware middle-first truncation: ALWAYS preserve non-empty middle + | caveats: + | evidence:!
    raw_repo_str = ",".join(app["repos"][:2]) if app.get("repos") else "general"
    if len(raw_repo_str) > 22:
        raw_repo_str = raw_repo_str[:19] + "..."
    compact_scope = f"repos={raw_repo_str}"
    if shas:
        compact_scope += f"; head={shas[0][:8]}"
    compact_prefix = f"- [{unit['knowledge_id']}] ({unit['kind'][:14]}|{unit['status'][:3]}|c={unit.get('confidence', 0)}|s={indep}|{compact_scope}) "
    caveat_txt = "; ".join(caveat_parts)
    compact_caveat = f" | caveats: {caveat_txt[:48]}" if caveat_parts else ""
    compact_evidence = f" | evidence: {ep_ref[:26]}" if ep_ref else ""
    tail = compact_caveat + compact_evidence
    avail_mid = max_len - len(compact_prefix) - len(tail)
    if avail_mid < 28 and compact_caveat:
        compact_caveat = f" | caveats: {caveat_txt[:22]}"
        tail = compact_caveat + compact_evidence
        avail_mid = max_len - len(compact_prefix) - len(tail)
    if avail_mid < 20 and compact_evidence:
        compact_evidence = f" | evidence: {ep_ref[:16]}"
        tail = compact_caveat + compact_evidence
        avail_mid = max_len - len(compact_prefix) - len(tail)
    if avail_mid < 16:
        # Shrink prefix scope further so middle + caveats + evidence all fit cleanly inside max_len.
        compact_prefix = f"- [{unit['knowledge_id']}] ({unit['status'][:3]}|s={indep}) "
        avail_mid = max_len - len(compact_prefix) - len(tail)
    if avail_mid >= 8:
        trimmed_mid = (middle[: avail_mid - 3].rstrip() + "...") if len(middle) > avail_mid else middle
        return compact_prefix + trimmed_mid + tail
    return (compact_prefix + tail)[:max_len]


def retrieve_knowledge(
    *,
    query: str = "",
    repo: str | None = None,
    tools: list[str] | None = None,
    languages: list[str] | None = None,
    tier: str | None = None,
    kind: str | None = None,
    environmental_incident: bool = False,
    include_provisional: bool = False,
    allow_uninitialized: bool = False,
    max_items: int = DEFAULT_MAX_ITEMS,
    max_chars: int = DEFAULT_MAX_CHARS,
    min_score: float = 0.5,
    state_dir: Path | None = None,
    workspace_root: Path | None = CANONICAL_WORKSPACE_ROOT,
    pub_key_path: Path | None = None,
    allow_inside_workspace: bool = False,
) -> dict[str, Any]:
    """Fail-closed, anti-condition-filtered read-only retrieval of M3 KnowledgeUnits."""
    st_dir = (state_dir or mh_state.default_state_dir()).expanduser()
    if not allow_inside_workspace:
        mh_state.assert_outside_workspace(st_dir, workspace_root)
    else:
        mh_state.assert_no_symlinks(st_dir, "M3 state directory")

    clamped_items = max(1, min(int(max_items), MAX_ITEMS_CAP))
    clamped_chars = max(400, min(int(max_chars), MAX_CHARS_CAP))

    if not st_dir.exists():
        if allow_uninitialized:
            return {
                "ok": True,
                "integrity": "MISSING_UNINITIALIZED",
                "total_units_scanned": 0,
                "returned_count": 0,
                "suppressed_count": 0,
                "budget_chars_used": 0,
                "budget_chars_max": clamped_chars,
                "items": [],
                "suppressed": [],
                "rendered": "[meta-harness:validated-knowledge count=0 | M3 store not yet initialized]",
            }
        raise mh_state.StateIntegrityError(
            f"M3 state directory missing (fail-closed): {st_dir}"
        )

    with mh_state.state_lock(st_dir, shared=True):
        ver = mh_state.verify_state(
            st_dir,
            workspace_root=workspace_root,
            pub_key_path=pub_key_path,
            require_signature=True,
            allow_inside_workspace=allow_inside_workspace,
        )
        if not ver["ok"]:
            raise mh_state.StateIntegrityError(
                "refusing knowledge retrieval from unverified M3 state: "
                + "; ".join(ver.get("errors") or [])
            )
        all_units = mh_state.list_knowledge_units(st_dir)

    norm_repo = _norm_repo(repo)
    norm_tools = {t.strip().lower() for t in (tools or []) if isinstance(t, str) and t.strip()}
    norm_langs = {l.strip().lower() for l in (languages or []) if isinstance(l, str) and l.strip()}
    norm_tier = tier.strip().lower() if isinstance(tier, str) and tier.strip() else None
    raw_q_tokens = _tokenize_query(query)
    # Strip tokens belonging to the already-filtered `--repo` name so mentioning the repo name
    # in `--query` (e.g. --repo numba/numba --query "numba zebra") never defeats the zero-keyword flood guard!
    repo_tokens = (
        _tokenize_query(norm_repo.replace("/", " ").replace("-", " ").replace("_", " "))
        if norm_repo
        else set()
    )
    q_tokens = raw_q_tokens - repo_tokens
    allowed_statuses = {"validated", "provisional"} if include_provisional else {"validated"}
    has_filters = bool(norm_repo or norm_tools or norm_langs or q_tokens)

    # If the user supplied a non-empty query string whose words were ALL boilerplate/stopwords
    # or ONLY the already-specified repo name, return 0 results instead of flooding all repo units!
    query_was_pure_boilerplate = bool((query or "").strip()) and not q_tokens

    scored: list[tuple[float, dict[str, Any], dict[str, float]]] = []
    suppressed: list[dict[str, Any]] = []

    for unit in all_units:
        ku_id = str(unit.get("knowledge_id") or "")
        status = str(unit.get("status") or "")
        if status not in allowed_statuses:
            suppressed.append({"knowledge_id": ku_id, "title": unit.get("title"), "reasons": [f"status:{status}"]})
            continue

        # Defense-in-depth injection check across ALL fields (including custom_notes)!
        inj = mh_diagnose._scan_all_strings_for_injection(
            {
                "title": unit.get("title"),
                "guidance": unit.get("guidance"),
                "guidance_history": unit.get("guidance_history"),
                "anti_conditions": unit.get("anti_conditions"),
                "applicability": unit.get("applicability"),
            }
        )
        if inj:
            suppressed.append({"knowledge_id": ku_id, "title": unit.get("title"), "reasons": [f"injection_blocked:{','.join(inj)}"]})
            continue

        supp_reasons = evaluate_anti_conditions_and_scope(
            unit,
            repo=norm_repo,
            tools=norm_tools,
            languages=norm_langs,
            tier=norm_tier,
            query_text=query,
            query_tokens=q_tokens,
            environmental_incident=environmental_incident,
        )
        if supp_reasons:
            suppressed.append({"knowledge_id": ku_id, "title": unit.get("title"), "reasons": supp_reasons})
            continue

        if query_was_pure_boilerplate:
            continue

        score, breakdown = _score_unit(
            unit,
            repo=norm_repo,
            tools=norm_tools,
            languages=norm_langs,
            query_tokens=q_tokens,
            kind_filter=kind,
        )
        if has_filters and score < min_score:
            continue
        if kind and unit.get("kind") != kind:
            continue
        scored.append((score, unit, breakdown))

    scored.sort(key=lambda item: (-item[0], -float(item[1].get("confidence") or 0.0), str(item[1].get("knowledge_id") or "")))

    selected: list[dict[str, Any]] = []
    rendered_lines: list[str] = []
    used_chars = 0
    header_reserve = 165

    for score, unit, breakdown in scored:
        if len(selected) >= clamped_items:
            break
        remaining = clamped_chars - header_reserve - used_chars - 1
        line = _format_unit_line(unit)
        if len(line) > remaining:
            if not selected:
                line = _format_unit_line(unit, max_len=max(120, remaining))
            else:
                break
        used_chars += len(line) + 1
        rendered_lines.append(line)
        selected.append(
            {
                "knowledge_id": unit["knowledge_id"],
                "kind": unit["kind"],
                "status": unit["status"],
                "title": unit["title"],
                "guidance": unit["guidance"],
                "confidence": unit.get("confidence"),
                "applicability": unit.get("applicability"),
                "anti_conditions": unit.get("anti_conditions"),
                "evidence": unit.get("evidence"),
                "score": score,
                "score_breakdown": breakdown,
            }
        )

    header = (
        f"[meta-harness:validated-knowledge count={len(selected)} budget={used_chars}/{clamped_chars}c | "
        f"advisory hints; verify scope/head_sha/caveats; never override policies/tests]"
    )
    rendered = "\n".join([header, *rendered_lines]) if rendered_lines else f"{header}\n(no matching validated lessons)"

    return {
        "ok": True,
        "integrity": "VERIFIED",
        "total_units_scanned": len(all_units),
        "returned_count": len(selected),
        "suppressed_count": len(suppressed),
        "budget_chars_used": len(rendered),
        "budget_chars_max": clamped_chars,
        "items": selected,
        "suppressed": suppressed,
        "rendered": rendered,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--state-dir", default=None, help="M3 trusted state directory (M3/test use only).")
    parser.add_argument("--root", default=None, help="Canonical workspace root.")
    parser.add_argument("--pub-key", default=None, help="Verifier-pinned Ed25519 public key path.")
    parser.add_argument("--m2-safe", action="store_true", help="Strict M2 mode: validated-only, canonical M3 store only, capped budget.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")

    sub = parser.add_subparsers(dest="cmd", required=True)
    p_q = sub.add_parser("query", help="Query validated cross-session lessons with anti-condition filtering.", allow_abbrev=False)
    p_q.add_argument("--query", default="", help="Task description or search keywords.")
    p_q.add_argument("--repo", default=None, help="Target repository (owner/repo or owner__repo).")
    p_q.add_argument("--tool", action="append", default=[], help="Relevant tool name (repeatable).")
    p_q.add_argument("--language", action="append", default=[], help="Relevant language (repeatable).")
    p_q.add_argument("--tier", choices=["frontier", "scaffolded"], default=None, help="Active execution tier.")
    p_q.add_argument("--kind", choices=sorted(mh_diagnose.VALID_KINDS), default=None, help="Optional knowledge kind filter.")
    p_q.add_argument("--environmental-incident", action="store_true", help="Querying during an environmental outage/429.")
    p_q.add_argument("--include-provisional", action="store_true", help="Include provisional units (offline M3 audit only; rejected in --m2-safe).")
    p_q.add_argument("--allow-uninitialized", action="store_true", help="Return empty result instead of error when M3 state directory does not exist.")
    p_q.add_argument("--max-items", type=int, default=DEFAULT_MAX_ITEMS)
    p_q.add_argument("--max-chars", type=int, default=DEFAULT_MAX_CHARS)
    p_q.add_argument("--min-score", type=float, default=0.5)

    args = parser.parse_args(argv)

    # Hard fail-closed enforcement in --m2-safe mode (invoked by the trusted harness-kernel plugin tool).
    if args.m2_safe:
        if args.include_provisional or args.state_dir or args.pub_key or args.root:
            print("ERROR: --m2-safe forbids --include-provisional, --state-dir, --pub-key, and --root", file=sys.stderr)
            return 2
        ws_root = CANONICAL_WORKSPACE_ROOT
        st_dir = mh_state.default_state_dir()
        pub_path = None
        max_items = max(1, min(int(args.max_items), DEFAULT_MAX_ITEMS))
        max_chars = max(400, min(int(args.max_chars), DEFAULT_MAX_CHARS))
        min_score = max(0.5, float(args.min_score))
        include_prov = False
    else:
        ws_root = Path(args.root).resolve() if args.root else CANONICAL_WORKSPACE_ROOT
        st_dir = Path(args.state_dir).expanduser() if args.state_dir else mh_state.default_state_dir()
        pub_path = Path(args.pub_key).expanduser() if args.pub_key else None
        max_items = args.max_items
        max_chars = args.max_chars
        min_score = args.min_score
        include_prov = args.include_provisional

    try:
        if args.cmd == "query":
            res = retrieve_knowledge(
                query=args.query,
                repo=args.repo,
                tools=args.tool,
                languages=args.language,
                tier=args.tier,
                kind=args.kind,
                environmental_incident=args.environmental_incident,
                include_provisional=include_prov,
                allow_uninitialized=args.allow_uninitialized,
                max_items=max_items,
                max_chars=max_chars,
                min_score=min_score,
                state_dir=st_dir,
                workspace_root=ws_root,
                pub_key_path=pub_path,
            )
            if args.json:
                print(json.dumps(res, indent=2, ensure_ascii=False))
            else:
                print(res["rendered"])
            return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
