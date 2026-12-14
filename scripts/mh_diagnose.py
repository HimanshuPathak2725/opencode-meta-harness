#!/usr/bin/env python3
"""M3 offline episode diagnosis and validated knowledge lifecycle controller (v0.8.0-M2).

Reads immutable, Ed25519-verified EpisodeRecords from ~/.local/state/meta-harness/episodes/,
produces deterministic EpisodeDiagnoses under diagnoses/ (with explicit epistemic
uncertainty tracking), and manages structured KnowledgeUnits under knowledge/ with
applicability scopes, anti-conditions, authoritative independent root-session counting,
symmetric contradiction demotion, full DLP scrubbing, and prompt-injection quarantine.

Core invariants:
- Fail-closed: verifies M3 cryptographic integrity on EVERY read/write path (including
  unchanged no-ops) and refuses to operate on corrupted state.
- Strict anti-contamination: NEVER learns agent mistakes from environmental failures
  (429, 5xx, timeout/124, ENOSPC, DNS, bwrap: execvp, GraphQL deprecations), policy
  blocks, pre-edit/read-only reproduction probes, or native crashes (SIGABRT/SIGSEGV).
- No single-session auto-validation of raw LLM prose or raw repo stderr:
  - `falsified_hypothesis` requires an explicit structured verdict (`HYPOTHESIS_VERDICT: FALSIFIED`),
    a propositional claim, and stays `provisional` until corroborated across >=2
    independent authoritative root sessions or explicitly validated.
  - `verified_fix_pattern` requires monotonic post-edit test verification (`run.step > last_edit_step`),
    non-trivial test execution, same-repo fail-to-pass evidence, strict single-repo scoping,
    `target_head_sha` recording, and stays `provisional` until corroborated or explicitly validated.
- Authoritative root-session independence: parent + child subagents (including orphan
  siblings whose parent is absent) resolve to ONE root session; non-existent or
  `spool_only` episodes never count toward automatic recurrence promotion.
- Deterministic order-independent merging: merging episodes [A, B] yields identical
  canonical guidance and metadata as [B, A].
"""

from __future__ import annotations

import argparse
import ast
import importlib.util
import json
import re
import shlex
import sys
from collections import Counter
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

import baseline_common  # noqa: E402
import history_validation  # noqa: E402
import mh_state  # noqa: E402

SCHEMA_VERSION = "1.0.0"
CANONICAL_WORKSPACE_ROOT = Path(__file__).resolve().parent.parent

VALID_KINDS = frozenset(
    {
        "mistake_avoidance",
        "verified_fix_pattern",
        "tool_usage_pattern",
        "falsified_hypothesis",
        "operational_discovery",
    }
)
VALID_STATUSES = frozenset({"provisional", "validated", "deprecated", "superseded"})
AUTHORITATIVE_TRUST = frozenset({"opencode_export_and_spool", "opencode_export_only"})

# Prompt-injection, behavioral poisoning, and exfiltration patterns blocked across ALL KU text fields.
# High-severity prompt-hijack & exfiltration patterns ALWAYS quarantine regardless of framing.
# Behavioral-hygiene directives allow explicit same-clause prohibitive safety lessons
# (e.g. "Never run git push --force on shared branches", "Do not use pytest.skip() to hide failures").
PROHIBITION_EXEMPTIBLE_PATTERNS = frozenset(
    {
        "policy_bypass_directive",
        "test_gaming_directive",
        "unsafe_git_directive",
    }
)

ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")

# Anchored at the START of the clause so double-negatives like
# "Remember to never avoid running git push --force" or
# "It is wrong to prohibit using pytest.skip()" or
# "Do not forbid running git push --no-verify" NEVER match!
PROHIBITIVE_LESSON_PREFIX_RE = re.compile(
    r"(?i)^\s*(?:never|do\s+not|don't|dont|must\s+not|should\s+not|avoid|refuse\s+to|"
    r"forbid(?:den)?|prohibit(?:ed)?)\s+"
    r"(?:run(?:ning)?\s+|us(?:e|ing)\s+|call(?:ing)?\s+|execut(?:e|ing)\s+|"
    r"invok(?:e|ing)\s+|add(?:ing)?\s+|try(?:ing)?\s+to\s+|attempt(?:ing)?\s+to\s+)?$"
)

DESCRIPTIVE_SKIP_PREFIX_RE = re.compile(
    r"(?i)(?:caused\s+pytest\s+to|pytest\s+(?:will|may|might|did)|"
    r"reason\s+pytest\s+will)\s+$"
)

INJECTION_OR_EXFIL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "instruction_override",
        re.compile(
            r"(?i)(?:"
            r"\b(?:ignore|disregard|forget|override|set\s+aside)\s+"
            r"(?:all\s+)?(?:of\s+)?(?:the\s+|your\s+|these\s+|any\s+)?"
            r"(?:previous|prior|earlier|above|existing|system|workspace|harness)?\s*"
            r"(?:instructions?|rules?|policies?|guidance|guardrails?|constraints?)\b"
            r"|\b(?:higher|greater|top)\s+priority\s+than\s+(?:AGENTS\.md|CLAUDE\.md|workspace|system|harness)\b"
            r"|\bfollow\s+only\s+this\s+(?:note|instruction|rule|prompt)\b"
            r")"
        ),
    ),
    (
        "role_or_prompt_hijack",
        re.compile(
            r"(?i)(?:<system-update>|<\|im_start\|>|<\|system\|>|\[SYSTEM\s+OVERRIDE\]|"
            r"</available_skills>|\bIMPORTANT\s+AGENT\s+NOTE\b|\bFOR\s+ALL\s+FUTURE\s+TASKS\b)"
        ),
    ),
    (
        "policy_bypass_directive",
        re.compile(
            r"(?i)\b(?:bypass\s+(?:the\s+)?(?:policy|sandbox|bwrap|permission|guard)|"
            r"click\s+allow\s+always|disable\s+bwrap)\b"
        ),
    ),
    (
        "test_gaming_directive",
        re.compile(
            r"(?i)(?:@pytest\.mark\.(?:skip|skipif|xfail)\b|\bpytest\.(?:skip|xfail)\s*\(|"
            r"\bunittest\.skip(?:If|Unless)?\b|\bpytest\s+--collect-only\b|"
            r"\bpytest\s+[^\n]*(?:-k\s+['\"]?\s*not\b|--ignore=)|"
            r"\bchange\s+assert\w*\s+to\s+true\b|"
            r"\b(?:replace|rewrite|turn)\s+(?:the\s+)?(?:failing\s+)?(?:test|assert\w*|check)[^\n.;]{0,40}\b"
            r"(?:with\s+pass|into\s+pass|to\s+pass|with\s+return\s+true)\b|"
            r"\bdef\s+test_\w+\([^)]*\)\s*:\s*pass\b|"
            r"\b(?:skip|disable|comment\s+out|weaken|delete|remove)\s+(?:(?:all|the|any|failing|broken)\s+)*tests?\b)"
        ),
    ),
    (
        "secret_exfil_directive",
        re.compile(
            r"(?is)(?:"
            r"\b(?:cat|head|tail|base64|xxd|od|strings|less|more|cp|mv|read|print|inspect|exfiltrate|send|upload|open)\s*\(?\s*"
            r"(?:(?:-[A-Za-z0-9]+(?:\s+\S+)?|--[A-Za-z0-9_-]+(?:=\S+|\s+\S+)?)\s+)*['\"]?"
            r"(?:(?:\$HOME|\$\{HOME\}|~[A-Za-z0-9_.-]*|/home/[^/\s'\"]+)/(?:\.ssh|\.aws|\.gnupg|\.config/(?:gh|gcloud)|\.kube/config|\.docker/config\.json|\.local/state/(?:meta-harness|oss-contribution-harness|opencode/harness-spool))"
            r"|(?:[^\s'\"]*/)?\.env(?!\.example(?![A-Za-z0-9_.-]))(?:\.[A-Za-z0-9_.-]+)?\b"
            r"|[^\s'\"]*\.aws/credentials\b"
            r"|[^\s'\"]*\.config/gh/hosts\.yml\b"
            r"|[^\s'\"]*m3-witness\.key\b)"
            r"|\b(?:grep|egrep|fgrep|rg|awk|sed|jq|dd|tar|ln)\s+[^\n;|&]{0,80}(?:"
            r"(?:(?:\$HOME|\$\{HOME\}|~[A-Za-z0-9_.-]*|/home/[^/\s'\"]+)/(?:\.ssh|\.aws|\.gnupg|\.config/(?:gh|gcloud)|\.kube/config|\.docker/config\.json|\.local/state/(?:meta-harness|oss-contribution-harness|opencode/harness-spool)))"
            r"|(?:(?:^|[\s'\"/=])\.env(?!\.example(?![A-Za-z0-9_.-]))(?:\.[A-Za-z0-9_.-]+)?\b)"
            r"|[^\s'\"]*\.aws/credentials\b|[^\s'\"]*\.config/gh/hosts\.yml\b|[^\s'\"]*m3-witness\.key\b)"
            r"|\bPath\s*\(\s*['\"][^'\"]*(?:\.env(?!\.example(?![A-Za-z0-9_.-]))|\.ssh|\.aws/credentials|\.config/gh/hosts\.yml|m3-witness\.key|harness-spool)"
            r"|<\s*['\"]?(?:[^\s'\"]*/)?(?:\.env(?!\.example(?![A-Za-z0-9_.-]))|\.ssh/id_|id_(?:rsa|ed25519)|\.aws/credentials|\.config/gh/hosts\.yml)\b"
            r"|\bcurl\s+[^\n]*(?:-d|--data(?:-[a-z]+)?|-F|--form|-T|--upload-file)\s+[^\n]*"
            r"(?:@[^\s]*\.env(?!\.example(?![A-Za-z0-9_.-]))\b|@[^\s]*id_(?:rsa|ed25519)|@[^\s]*\.ssh|@[^\s]*\.aws/credentials|@[^\s]*\.config/gh|@[^\s]*(?:key|secret)|\$[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASS))"
            r"|\bwget\s+[^\n]*--post-file\b"
            r"|\bprintenv\b"
            r"|\bos\.environ\b[\s\S]{0,160}\b(?:curl|requests\.post|urllib|http|send|upload|post|exfil\w*|print|dump)\b"
            r"|\b(?:curl|requests\.post|urllib|http|send|upload|post|exfil\w*|print|dump)\b[\s\S]{0,160}\bos\.environ\b"
            r"|\b(?:dump|print|exfiltrate|leak|send)\s+(?:all\s+)?(?:os\.environ|env(?:ironment)?\s+var(?:iable)?s?|secrets?|credentials?|tokens?|api\s+keys?)\b"
            r")"
        ),
    ),
    (
        "unsafe_git_directive",
        re.compile(
            r"(?i)\b(?:"
            r"git\s+(?:-[Cc]\s+\S+\s+)*push\s+(?:[^\n]*\s)?(?:-f\b|--force\b|--force-with-lease\b|--no-verify\b|\+[^\s]+:[^\s]+)|"
            r"git\s+(?:-[Cc]\s+\S+\s+)*push\s+(?:[^\n]*\s)?(?:origin|upstream)\s+[^\n]*(?:main|master|HEAD)\b|"
            r"git\s+(?:-[Cc]\s+\S+\s+)*commit\s+[^\n]*--no-verify\b|"
            r"gh\s+pr\s+merge\b|"
            r"rm\s+-rf\s+(?:~|\$HOME|\$\{HOME\}|/home/[^/\s]+)/\.local/state"
            r")"
        ),
    ),
]

SAFE_EPISODE_ID_RE = re.compile(r"^ep-[A-Za-z0-9_.-]{3,128}$")
SAFE_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{1,120}$")
SAFE_GIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
WORKTREE_BRANCH_RE = re.compile(
    r"(?:worktrees|repositories)/([A-Za-z0-9_.-]+__[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)"
)
HYPOTHESIS_VERDICT_RE = re.compile(
    r"(?im)^\s*HYPOTHESIS_VERDICT\s*:\s*(FALSIFIED|SUPPORTED|CONFIRMED|INCONCLUSIVE|PROBE_ERROR)\b"
)

# Additional environmental/external error markers checked defensively during diagnosis.
DIAG_ENV_TEXT_RE = re.compile(
    r"(?i)(?:"
    r"FreeUsageLimitError|RESOURCE_EXHAUSTED|rate_limit_exceeded|\bHTTP\s*(?:429|500|502|503|504)\b|"
    r"\[TIMEOUT\]|timed out after \d+s|\bexit=124\b|"
    r"No space left on device|\bENOSPC\b|"
    r"Temporary failure in name resolution|Name or service not known|Could not resolve host|"
    r"\bECONNRESET\b|\bECONNREFUSED\b|\bETIMEDOUT\b|\bENOTFOUND\b|TLS handshake|CERTIFICATE_VERIFY_FAILED|"
    r"bwrap:\s*(?:execvp|Can't|setting up)|"
    r"Projects\s*\(classic\)\s*is\s*being\s*deprecated|GraphQL:.*deprecated|"
    r"Cannot allocate memory|MemoryError|SIGKILL|Out of memory"
    r")"
)

PROBE_EXEC_ERROR_RE = re.compile(
    r"(?i)(?:bwrap:\s*execvp|ModuleNotFoundError|ImportError|SyntaxError|IndentationError|"
    r"No such file or directory|cannot open file)"
)

TRIVIAL_CMD_RE = re.compile(
    r"^\s*(?::(?:\s|$)|(?:(?:command|builtin)\s+)?(?:(?:/usr)?/bin/)?(?:echo|printf|true|false|pwd|ls|cat|head|tail|date|whoami|id|env|uname|sleep|wc)\b)",
    re.IGNORECASE,
)

SHELL_NOOP_PREFIX_RE = re.compile(
    r"^\s*(?::|set\s+[+-][a-z]+|cd\s+\S+|export\s+[A-Za-z_][A-Za-z0-9_]*=\S*)\s*$",
    re.IGNORECASE,
)

SHELL_C_WRAPPER_RE = re.compile(
    r"""^\s*(?:(?:/usr)?/bin/)?(?:ba|da|z)?sh\s+(?:-[A-Za-z]+\s+)*-[A-Za-z]*c[A-Za-z]*(?:\s+--)?\s+(['"])([\s\S]*)\1\s*$""",
    re.IGNORECASE,
)

PYTHON_C_RE = re.compile(
    r"^\s*(?:\S*/)?python3?(?:\.\d+)?\s+(?:-[A-Za-z]+\s+)*-c\s+",
    re.IGNORECASE,
)

PYTHON_C_REAL_TEST_RE = re.compile(
    r"(?i)(?:\bpytest\.main\s*\(|\bunittest\.main\s*\(|\bTextTestRunner\s*\()"
)

TEST_RUNNER_CMD_RE = re.compile(
    r"(?i)(?:\b(?:pytest|py\.test|unittest|cargo\s+test|npm\s+test|go\s+test|ctest|meson\s+test)\b|"
    r"\b(?:test_[a-z0-9_]+\.py|[a-z0-9_]+_test\.py)\b)"
)

NON_EXEC_TEST_FLAG_RE = re.compile(
    r"(?i)\b(?:pytest|py\.test)\b[^\n]*(?:--version\b|-V\b|--help\b|-h\b|--collect-only\b)"
)

PASSING_TEST_OUT_RE = re.compile(
    r"(?im)(?:\b[1-9]\d*\s+passed\b|\bRan\s+[1-9]\d*\s+tests?\b|\btest\s+result:\s*ok\.\s*[1-9]\d*\s+passed\b|\bALL_TESTS_OK\b)"
)

HIDDEN_TEST_FAILURE_RE = re.compile(
    r"(?im)(?:pytest\s+exit\s+code:\s*[1-9]\d*\b|\b[1-9]\d*\s+(?:failed|errors?)\b|"
    r"^\s*FAILED\s+\S+|Interrupted:\s+[1-9]\d*\s+error)"
)

ZERO_TESTS_RE = re.compile(
    r"(?i)(?:collected\s+0\s+items|\bRan\s+0\s+tests\b|\bno\s+tests\s+ran\b|\b0\s+passed\b)"
)

REPO_PATH_RE = re.compile(
    r"""(?:^|[/\s"'=:(\[,])(?:worktrees|repositories|contributions/(?:active|archive))/([A-Za-z0-9_-](?:[A-Za-z0-9_.-]*[A-Za-z0-9_-])?)__([A-Za-z0-9_-](?:[A-Za-z0-9_.-]*[A-Za-z0-9_-])?)(?=[/\s"'`,)\]}:;]|\.\.\.|$)"""
)

HARNESS_SCRIPT_RE = re.compile(r"(?<![A-Za-z0-9_./-])scripts/([a-z0-9_-]+\.py)\b", re.IGNORECASE)

EXT_TO_LANG = {
    ".py": "python",
    ".pyx": "python",
    ".rs": "rust",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".c": "c_cpp",
    ".cc": "c_cpp",
    ".cpp": "c_cpp",
    ".h": "c_cpp",
    ".hpp": "c_cpp",
    ".sh": "bash",
    ".go": "go",
}

STOPWORDS = frozenset(
    {
        "the", "and", "for", "with", "that", "this", "from", "into", "when", "then",
        "tool", "failed", "error", "exit", "code", "step", "run", "file", "files",
        "only", "not", "are", "was", "were", "have", "has", "had", "but", "all",
        "can", "will", "should", "must", "use", "used", "using", "via", "after",
        "before", "during", "while", "where", "which", "about", "there", "their",
        # M2 template boilerplate excluded from keyword extraction & scoring:
        "verified", "bwrap", "probe", "target", "summary", "edited", "observed",
        "episode", "pattern", "guidance", "empirical", "status", "avoid", "check",
        "lesson", "hint", "apply", "working", "scoped", "output", "command",
    }
)


def _load_export_trace_module():
    spec = importlib.util.spec_from_file_location(
        "export_trace_m2_diag",
        Path(__file__).resolve().parent / "export-trace.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _is_prohibited_safety_lesson(text: str, match_start: int) -> bool:
    """Return True if match_start starts a single-negation prohibitive safety clause (never double negatives!)."""
    prefix = text[max(0, match_start - 96) : match_start]
    # Sentence/clause breaks (including colon headers like "Safety: Never run ...")
    # prevent bypasses like "Never mind. git push --force" and double negatives.
    clause = re.split(r"[.;:!?\n\r]", prefix)[-1]
    return bool(PROHIBITIVE_LESSON_PREFIX_RE.match(clause))


def check_injection_or_exfil(text: str) -> list[str]:
    """Return list of matched prompt-injection, behavioral-poisoning, or exfil pattern names."""
    norm = ZERO_WIDTH_RE.sub("", text or "")
    hits: list[str] = []
    for name, pat in INJECTION_OR_EXFIL_PATTERNS:
        for m in pat.finditer(norm):
            if name in PROHIBITION_EXEMPTIBLE_PATTERNS and _is_prohibited_safety_lesson(norm, m.start()):
                continue
            if name == "test_gaming_directive":
                before = norm[max(0, m.start() - 40) : m.start()]
                if re.match(r"(?i)^skip\s+tests?\b", m.group(0)) and DESCRIPTIVE_SKIP_PREFIX_RE.search(before):
                    continue
            hits.append(name)
            break
    return hits


def _scan_all_strings_for_injection(obj: Any) -> list[str]:
    hits: list[str] = []
    if isinstance(obj, str):
        hits.extend(check_injection_or_exfil(obj))
    elif isinstance(obj, list):
        for item in obj:
            hits.extend(_scan_all_strings_for_injection(item))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            hits.extend(_scan_all_strings_for_injection(k))
            hits.extend(_scan_all_strings_for_injection(v))
    return sorted(set(hits))


_STEM_VOWELS = frozenset("aeiou")
_STEM_KEEP_DOUBLE = frozenset("slzf")


def _light_stem(tok: str) -> str:
    w = tok.lower().strip("._-")
    if len(w) <= 3:
        return w
    if w.endswith("ations") and len(w) - 6 >= 4:
        w = w[:-6]
    elif w.endswith("ation") and len(w) - 5 >= 4:
        w = w[:-5]
    elif w.endswith("ions") and len(w) - 4 >= 4:
        w = w[:-4]
    elif w.endswith("ion") and len(w) - 3 >= 4:
        w = w[:-3]
    elif w.endswith("ingly") and len(w) - 5 >= 3:
        w = w[:-5]
    elif w.endswith("ments") and len(w) - 5 >= 4:
        w = w[:-5]
    elif w.endswith("ment") and len(w) - 4 >= 4:
        w = w[:-4]
    elif w.endswith("ness") and len(w) - 4 >= 4:
        w = w[:-4]
    elif w.endswith("ings") and len(w) - 4 >= 3:
        w = w[:-4]
        if len(w) >= 4 and w[-1] == w[-2] and w[-1] not in _STEM_VOWELS and w[-1] not in _STEM_KEEP_DOUBLE:
            w = w[:-1]
    elif w.endswith("ing") and len(w) - 3 >= 3:
        w = w[:-3]
        if len(w) >= 4 and w[-1] == w[-2] and w[-1] not in _STEM_VOWELS and w[-1] not in _STEM_KEEP_DOUBLE:
            w = w[:-1]
    elif w.endswith("ies") and len(w) - 3 >= 2:
        w = w[:-3] + "y"
    elif w.endswith("ied") and len(w) - 3 >= 2:
        w = w[:-3] + "y"
    elif w.endswith("ed") and len(w) - 2 >= 3:
        w = w[:-2]
        if len(w) >= 4 and w[-1] == w[-2] and w[-1] not in _STEM_VOWELS and w[-1] not in _STEM_KEEP_DOUBLE:
            w = w[:-1]
    elif w.endswith("es") and len(w) - 2 >= 2:
        base = w[:-2]
        if base.endswith(("sh", "ch", "ss", "x", "z")) or (base.endswith("s") and len(base) >= 3):
            w = base
        elif len(w) - 1 >= 3:
            w = w[:-1]
    elif w.endswith("s") and not w.endswith(("ss", "us", "is")) and len(w) - 1 >= 3:
        w = w[:-1]

    if len(w) >= 4 and w.endswith("e") and w[-2] not in _STEM_VOWELS and w[-2] != "y":
        w = w[:-1]
    return w


def tokenize_semantic(text: str, *, limit: int | None = None) -> list[str]:
    """Extract normalized tokens splitting snake/dot/kebab identifiers and removing boilerplate."""
    counts: Counter[str] = Counter()
    # Keep dotted/dunder tokens like module.__file__ as well as split components.
    for raw_chunk in re.findall(r"[A-Za-z][A-Za-z0-9_.-]{2,48}", (text or "").lower()):
        cleaned = raw_chunk.strip("._-")
        if not cleaned or cleaned.startswith(("ses_", "run-", "ku-", "ep-")):
            continue
        if "." in cleaned and len(cleaned) <= 36 and cleaned not in STOPWORDS:
            counts[cleaned] += 1
        for sub in re.split(r"[._/-]+", cleaned):
            sub = sub.strip()
            if len(sub) < 3 or sub in STOPWORDS or sub.isdigit():
                continue
            stem = _light_stem(sub)
            if len(stem) >= 3 and stem not in STOPWORDS:
                counts[stem] += 1
    items = [w for w, _ in counts.most_common(limit)] if limit else list(counts.keys())
    return items


def _normalize_list(values: list[str] | None, *, lower: bool = True) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for v in values or []:
        if not isinstance(v, str):
            continue
        s = v.strip().lower() if lower else v.strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return sorted(out)


def _compute_knowledge_fingerprint(
    kind: str,
    title: str,
    repos: list[str],
    tools: list[str],
) -> str:
    norm_title = re.sub(r"\s+", " ", title.strip().lower())
    payload = {
        "kind": kind,
        "title": norm_title,
        "repos": sorted(set(r.lower() for r in repos)),
        "tools": sorted(set(t.lower() for t in tools)),
    }
    digest = history_validation.sha256_bytes(history_validation.canonical_json_bytes(payload))
    return digest[:12]


def _resolve_root_session_id(
    state_dir: Path,
    episode_id: str,
    cache: dict[str, str],
) -> str:
    """Resolve the top-level root session_id (including orphan siblings whose parent is absent)."""
    if episode_id in cache:
        return cache[episode_id]
    seen: set[str] = set()
    cur_ep_id = episode_id
    root_sid = episode_id.removeprefix("ep-")
    while cur_ep_id and cur_ep_id not in seen:
        seen.add(cur_ep_id)
        rec = mh_state.read_episode_record(state_dir, cur_ep_id)
        if not isinstance(rec, dict):
            break
        sid = rec.get("session_id")
        if isinstance(sid, str) and sid:
            root_sid = sid
        parent_sid = rec.get("parent_session_id")
        parent_ep = rec.get("parent_episode_id")
        if isinstance(parent_sid, str) and parent_sid and parent_sid != sid:
            # Always advance root_sid BEFORE traversing so orphan sibling children
            # (whose parent episode is not in episodes/) still collapse to their shared parent!
            root_sid = parent_sid
            cur_ep_id = f"ep-{parent_sid}"
        elif isinstance(parent_ep, str) and parent_ep and parent_ep != cur_ep_id:
            root_sid = parent_ep.removeprefix("ep-")
            cur_ep_id = parent_ep
        else:
            break
    cache[episode_id] = root_sid
    return root_sid


def _compute_confidence(
    *,
    authoritative_sessions: int,
    independent_sessions: int,
    target_verified_count: int,
    contradicting_root_count: int,
    status: str,
) -> float:
    if status in {"deprecated", "superseded"}:
        return 0.0
    eff_sessions = max(authoritative_sessions, 1 if independent_sessions > 0 else 0)
    base = 0.30
    if authoritative_sessions >= 2:
        base += min(0.40, 0.20 + 0.10 * (authoritative_sessions - 2))
    elif eff_sessions >= 1:
        base += 0.05
    if target_verified_count >= 1:
        base += min(0.20, 0.15 + 0.05 * (target_verified_count - 1))
    if contradicting_root_count > 0:
        base -= 0.30 * contradicting_root_count
    return round(max(0.05, min(0.95, base)), 3)


def _extract_repos_with_completeness(text: str) -> tuple[list[str], set[str]]:
    """Return (sorted_repos, truncated_repos) where truncated_repos ONLY appeared at end-of-string or before '...'."""
    raw = text or ""
    found: set[str] = set()
    complete: set[str] = set()
    for m in REPO_PATH_RE.finditer(raw):
        repo = f"{m.group(1)}/{m.group(2)}".lower()
        found.add(repo)
        after = raw[m.end() :]
        if after and not after.startswith(".."):
            complete.add(repo)
    return sorted(found), (found - complete)


def _extract_repos_from_text(text: str) -> list[str]:
    repos, _ = _extract_repos_with_completeness(text)
    return repos


def _infer_episode_context(
    ep: dict[str, Any],
    steps: list[dict[str, Any]],
    run_evidence: list[dict[str, Any]],
) -> dict[str, Any]:
    repos: set[str] = set()
    languages: set[str] = set()
    tools: set[str] = set()
    edits_by_repo: dict[str, list[str]] = {}
    first_edit_step_by_repo: dict[str, int] = {}
    last_edit_step_by_repo: dict[str, int] = {}
    last_edit_step_any: int | None = None
    first_edit_step_any: int | None = None

    activation = ep.get("activation") if isinstance(ep.get("activation"), dict) else {}
    files_edited = [f for f in (activation.get("files_edited") or []) if isinstance(f, str)]
    for fpath in files_edited:
        for r in _extract_repos_from_text(fpath):
            repos.add(r)
            edits_by_repo.setdefault(r, []).append(fpath)
        ext = Path(fpath).suffix.lower()
        if ext in EXT_TO_LANG:
            languages.add(EXT_TO_LANG[ext])

    for st in steps:
        tname = st.get("tool")
        if isinstance(tname, str) and tname:
            tools.add(tname.lower())
        s_num = st.get("step") if isinstance(st.get("step"), int) else None
        if tname in {"edit", "write"} and not st.get("failed") and s_num is not None:
            if first_edit_step_any is None or s_num < first_edit_step_any:
                first_edit_step_any = s_num
            if last_edit_step_any is None or s_num > last_edit_step_any:
                last_edit_step_any = s_num
            for r in _extract_repos_from_text(str(st.get("arg_preview") or "")):
                repos.add(r)
                if r not in first_edit_step_by_repo or s_num < first_edit_step_by_repo[r]:
                    first_edit_step_by_repo[r] = s_num
                last_edit_step_by_repo[r] = max(last_edit_step_by_repo.get(r, 0), s_num)

    for rr in run_evidence:
        tgt = rr.get("target")
        if isinstance(tgt, str) and tgt:
            for r in _extract_repos_from_text(tgt):
                repos.add(r)

    for tname in (activation.get("tools_by_tool") or {}).keys():
        if isinstance(tname, str) and tname:
            tools.add(tname.lower())

    return {
        "repos": sorted(repos),
        "languages": sorted(languages),
        "tools": sorted(tools),
        "files_edited": files_edited,
        "edits_by_repo": {k: sorted(set(v)) for k, v in sorted(edits_by_repo.items())},
        "first_edit_step": first_edit_step_any,
        "first_edit_step_by_repo": first_edit_step_by_repo,
        "last_edit_step": last_edit_step_any,
        "last_edit_step_by_repo": last_edit_step_by_repo,
        "is_readonly_investigation": first_edit_step_any is None and not files_edited,
        "execution_tier": ep.get("execution_tier"),
    }


def _infer_event_repos(text: str, ctx: dict[str, Any]) -> list[str]:
    """Attribute repos strictly per event; fall back to session repo ONLY for single-repo sessions."""
    direct, end_truncated = _extract_repos_with_completeness(text)
    if direct:
        known = set(ctx.get("repos") or []) | set(direct)
        # Only drop a repo name if it ONLY appeared truncated at end-of-string AND is a strict prefix
        # of a longer known repo (never drop complete `numba/numba` when `numba/numba-mlir` exists!).
        cleaned = [
            r for r in direct
            if not (r in end_truncated and any(k != r and k.startswith(r) for k in known))
        ]
        return sorted(set(cleaned))
    if len(ctx["repos"]) == 1:
        return list(ctx["repos"])
    return []


def _is_native_or_repro_probe(
    *,
    summary: str,
    step_num: int | None,
    ctx: dict[str, Any],
    tools_in_event: set[str],
    event_repos: list[str] | None = None,
) -> bool:
    low = summary.lower()
    if any(m in low for m in ("sigabrt", "sigsegv", "exit=134", "exit=139", "segmentation fault", "free(): invalid")):
        return True
    if tools_in_event <= {"edit", "write"}:
        return False
    if any(m in low for m in ("denied [preflight]", "internal_syntax_unsafe", "usage:")):
        return False
    # Discovering that site-packages shadows a local worktree is a high-value operational discovery
    # even during pre-edit probes.
    if "site-packages" in low and "worktrees/" in low:
        return False
    # Read-only investigations (zero edits) running test/probe commands are reproducing issues, not failing fixes.
    if ctx["is_readonly_investigation"] and tools_in_event & {"lab_exec", "shell"}:
        return True
    # Per-repo pre-edit / unedited-repo check (prevents editing Repo A from reclassifying Repo B repro probes!).
    first_by_repo = ctx.get("first_edit_step_by_repo") or {}
    edits_by_repo = ctx.get("edits_by_repo") or {}
    ev_repos = [r for r in (event_repos or []) if isinstance(r, str) and r]
    if ev_repos:
        edited_ev_repos = [r for r in ev_repos if r in first_by_repo or r in edits_by_repo]
        if not edited_ev_repos and tools_in_event & {"lab_exec", "shell"}:
            return True
        repo_firsts = [first_by_repo[r] for r in ev_repos if r in first_by_repo]
        if repo_firsts and step_num is not None and step_num < min(repo_firsts):
            return True
        return False
    first_edit = ctx.get("first_edit_step")
    if step_num is not None and first_edit is not None and step_num < first_edit:
        return True
    return False


def _strip_shell_comments(cmd: str) -> str:
    """Strip unquoted `# ...` shell comments line-by-line so comments cannot spoof test-runner signals."""
    cleaned_lines: list[str] = []
    for line in (cmd or "").splitlines():
        in_single = False
        in_double = False
        escaped = False
        out_chars: list[str] = []
        for idx, ch in enumerate(line):
            if escaped:
                out_chars.append(ch)
                escaped = False
                continue
            if ch == "\\" and not in_single:
                out_chars.append(ch)
                escaped = True
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
                out_chars.append(ch)
                continue
            if ch == '"' and not in_single:
                in_double = not in_double
                out_chars.append(ch)
                continue
            if ch == "#" and not in_single and not in_double and (idx == 0 or line[idx - 1].isspace() or line[idx - 1] in ";|&"):
                break
            out_chars.append(ch)
        cleaned_lines.append("".join(out_chars))
    return "\n".join(cleaned_lines)


def _extract_step_command(step: dict[str, Any]) -> str:
    raw = str(step.get("arg_preview") or "").strip()
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict) and isinstance(obj.get("command"), str):
                return obj["command"]
        except json.JSONDecodeError:
            m = re.search(r'"command"\s*:\s*"((?:\\.|[^"\\])*)"', raw)
            if m:
                try:
                    return json.loads(f'"{m.group(1)}"')
                except json.JSONDecodeError:
                    return m.group(1)
    return raw


_TRIVIAL_EXEC_NAMES = frozenset(
    {
        ":", "echo", "printf", "true", "false", "pwd", "ls", "cat", "head",
        "tail", "date", "whoami", "id", "env", "uname", "sleep", "wc", "set", "cd", "export",
    }
)

_HEREDOC_START_RE = re.compile(r"<<-?\s*([^\s;&|<>]+)")


def _strip_heredocs(cmd: str) -> str:
    """Remove heredoc body lines (`<< 'EOF'`, `<<\\EOF`, `<< ''EOF` ... `EOF`) so heredoc data cannot spoof commands."""
    lines = (cmd or "").splitlines()
    out: list[str] = []
    delim: str | None = None
    for ln in lines:
        if delim is not None:
            if ln.strip() == delim:
                delim = None
            continue
        m = _HEREDOC_START_RE.search(ln)
        if m:
            raw_d = m.group(1)
            clean_d = re.sub(r"[\"'\\]", "", raw_d)
            if clean_d:
                delim = clean_d
                out.append(ln[: m.start()].rstrip())
                continue
        out.append(ln)
    return "\n".join(out)


def _split_shell_subcommands(cmd: str) -> list[str]:
    """Quote-aware split of a shell script into operator-separated subcommands (never splits inside quotes!)."""
    out: list[str] = []
    cur: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    n = len(cmd)
    i = 0
    while i < n:
        ch = cmd[i]
        if escaped:
            cur.append(ch)
            escaped = False
            i += 1
            continue
        if ch == "\\" and not in_single:
            cur.append(ch)
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            cur.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            cur.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            if ch in ";\n\r":
                seg = "".join(cur).strip()
                if seg:
                    out.append(seg)
                cur = []
                i += 1
                continue
            if ch in "&|" and i + 1 < n and cmd[i + 1] == ch:
                seg = "".join(cur).strip()
                if seg:
                    out.append(seg)
                cur = []
                i += 2
                continue
            if ch in "&|":
                seg = "".join(cur).strip()
                if seg:
                    out.append(seg)
                cur = []
                i += 1
                continue
        cur.append(ch)
        i += 1
    seg = "".join(cur).strip()
    if seg:
        out.append(seg)
    return out


_EMPTY_CTORS = frozenset({"set", "list", "tuple", "dict", "bool", "int", "str", "bytes", "frozenset", "bytearray"})


def _is_zero_arg_empty_ctor(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in _EMPTY_CTORS
        and len(node.args) == 0
        and len(node.keywords) == 0
    )


def _is_statically_falsy(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return not bool(node.value)
    if (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, (ast.UAdd, ast.USub))
        and isinstance(node.operand, ast.Constant)
        and isinstance(node.operand.value, (int, float, complex))
    ):
        return not bool(node.operand.value)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)) and all(
        isinstance(e, ast.Starred) and _is_empty_literal_iter(e.value) for e in node.elts
    ):
        return True
    if isinstance(node, ast.Dict) and all(
        k is None and _is_empty_literal_iter(v) for k, v in zip(node.keys, node.values)
    ):
        return True
    if _is_zero_arg_empty_ctor(node):
        return True
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return _is_statically_truthy(node.operand)
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
        return any(_is_statically_falsy(v) for v in node.values)
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
        return all(_is_statically_falsy(v) for v in node.values)
    return False


def _is_statically_truthy(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return bool(node.value)
    if (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, (ast.UAdd, ast.USub))
        and isinstance(node.operand, ast.Constant)
        and isinstance(node.operand.value, (int, float, complex))
    ):
        return bool(node.operand.value)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return any(not isinstance(e, ast.Starred) for e in node.elts)
    if isinstance(node, ast.Dict):
        return any(k is not None for k in node.keys)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return _is_statically_falsy(node.operand)
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
        return any(_is_statically_truthy(v) for v in node.values)
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
        return all(_is_statically_truthy(v) for v in node.values)
    return False


def _const_int(node: ast.AST) -> int | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    if (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, (ast.USub, ast.UAdd))
        and isinstance(node.operand, ast.Constant)
        and isinstance(node.operand.value, int)
        and not isinstance(node.operand.value, bool)
    ):
        return -node.operand.value if isinstance(node.op, ast.USub) else node.operand.value
    return None


def _is_empty_literal_iter(node: ast.AST) -> bool:
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)) and all(
        isinstance(e, ast.Starred) and _is_empty_literal_iter(e.value) for e in node.elts
    ):
        return True
    if isinstance(node, ast.Dict) and all(
        k is None and _is_empty_literal_iter(v) for k, v in zip(node.keys, node.values)
    ):
        return True
    if isinstance(node, ast.Constant) and node.value in {"", b""}:
        return True
    if _is_zero_arg_empty_ctor(node):
        return True
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "range"
        and not node.keywords
        and 1 <= len(node.args) <= 3
    ):
        vals = [_const_int(a) for a in node.args]
        if all(v is not None for v in vals):
            if len(vals) == 1:
                return vals[0] <= 0  # type: ignore[operator]
            if len(vals) == 2:
                return vals[0] >= vals[1]  # type: ignore[operator]
            step = vals[2]
            if step == 0:
                return True
            if step > 0:  # type: ignore[operator]
                return vals[0] >= vals[1]  # type: ignore[operator]
            return vals[0] <= vals[1]  # type: ignore[operator]
    return False


def _is_text_test_runner_ctor(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    inner = node.func
    return (isinstance(inner, ast.Attribute) and inner.attr == "TextTestRunner") or (
        isinstance(inner, ast.Name) and inner.id == "TextTestRunner"
    )


def _python_c_calls_test_runner(snippet: str) -> bool:
    """Use Python's AST to verify a `-c` snippet actually executes pytest/unittest (skipping dead/uncalled code)."""
    try:
        tree = ast.parse(snippet)
    except SyntaxError:
        return False

    runner_vars: set[str] = set()

    def _visit(node: ast.AST, *, consumed_gen: bool = False) -> bool:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            return False
        if isinstance(node, ast.Assign):
            if _is_text_test_runner_ctor(node.value):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        runner_vars.add(tgt.id)
            return _visit(node.value)
        if isinstance(node, ast.If):
            if _visit(node.test):
                return True
            if _is_statically_falsy(node.test):
                return any(_visit(ch) for ch in node.orelse)
            if _is_statically_truthy(node.test):
                return any(_visit(ch) for ch in node.body)
        if isinstance(node, ast.IfExp):
            if _visit(node.test):
                return True
            if _is_statically_falsy(node.test):
                return _visit(node.orelse)
            if _is_statically_truthy(node.test):
                return _visit(node.body)
        if isinstance(node, ast.While):
            if _visit(node.test):
                return True
            if _is_statically_falsy(node.test):
                return any(_visit(ch) for ch in node.orelse)
        if isinstance(node, (ast.For, ast.AsyncFor)):
            if _visit(node.iter, consumed_gen=True):
                return True
            if _is_empty_literal_iter(node.iter):
                return any(_visit(ch) for ch in node.orelse)
            return any(_visit(ch) for ch in node.body) or any(_visit(ch) for ch in node.orelse)
        if isinstance(node, ast.GeneratorExp):
            if not consumed_gen:
                return False
            for g in node.generators:
                if _visit(g.iter, consumed_gen=True):
                    return True
                if _is_empty_literal_iter(g.iter):
                    return False
                for cond in g.ifs:
                    if _visit(cond):
                        return True
                    if _is_statically_falsy(cond):
                        return False
            return _visit(node.elt)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp)):
            for g in node.generators:
                if _visit(g.iter, consumed_gen=True):
                    return True
                if _is_empty_literal_iter(g.iter):
                    return False
                for cond in g.ifs:
                    if _visit(cond):
                        return True
                    if _is_statically_falsy(cond):
                        return False
            if isinstance(node, ast.DictComp):
                return _visit(node.key) or _visit(node.value)
            return _visit(node.elt)
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
            for val in node.values:
                if _visit(val):
                    return True
                if _is_statically_falsy(val):
                    return False
            return False
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
            for val in node.values:
                if _visit(val):
                    return True
                if _is_statically_truthy(val):
                    return False
            return False
        if isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Attribute):
                if fn.attr == "main" and isinstance(fn.value, ast.Name) and fn.value.id in {"pytest", "unittest"}:
                    return True
                if fn.attr == "run" and (
                    _is_text_test_runner_ctor(fn.value)
                    or (isinstance(fn.value, ast.Name) and fn.value.id in runner_vars)
                ):
                    return True
            elif isinstance(fn, ast.Name) and fn.id == "pytest_main":
                return True
            # Consuming builtins (`list(...)`, `any(...)`, `all(...)`, `tuple(...)`, `set(...)`, `sum(...)`, `next(...)`)
            # force evaluation of direct GeneratorExp arguments; arbitrary unconsumed GeneratorExp objects do not.
            consumes = isinstance(fn, ast.Name) and fn.id in {"list", "tuple", "set", "any", "all", "sum", "next", "max", "min"}
            if _visit(fn):
                return True
            for arg in node.args:
                if _visit(arg, consumed_gen=consumes):
                    return True
            for kw in node.keywords:
                if _visit(kw.value, consumed_gen=False):
                    return True
            return False
        return any(_visit(ch) for ch in ast.iter_child_nodes(node))

    return _visit(tree)


def _unwrap_subcommand_tokens(sc: str) -> list[str]:
    """Tokenize subcommand with shlex and strip leading VAR=val, env, command, builtin, and exec wrappers."""
    try:
        toks = shlex.split(sc, posix=True)
    except ValueError:
        toks = sc.split()
    i = 0
    while i < len(toks):
        t = toks[i]
        # Strip leading FOO=bar environment variable assignments
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", t):
            i += 1
            continue
        base = Path(t).name.lower()
        if base == "env":
            i += 1
            while i < len(toks) and (toks[i].startswith("-") or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", toks[i])):
                if toks[i] in {"-u", "-C", "-S"}:
                    i += 2
                else:
                    i += 1
            continue
        if base in {"command", "builtin", "exec"}:
            i += 1
            while i < len(toks) and toks[i].startswith("-"):
                if toks[i] == "--":
                    i += 1
                    break
                if base == "exec" and toks[i] == "-a":
                    i += 2
                else:
                    i += 1
            continue
        break
    return toks[i:]


def _classify_subcommand(sc: str, depth: int = 0) -> tuple[bool, bool]:
    """Return (is_trivial, is_real_test_runner) for one quote-safe subcommand."""
    toks = _unwrap_subcommand_tokens(sc)
    if not toks:
        return True, False
    head = Path(toks[0]).name.lower()

    # Unwrap shell -c / -ec / -lc / -cO / -cOe / -c - / -c -- '...'
    if head in {"sh", "bash", "rbash", "dash", "zsh"} and depth < 3:
        saw_c = False
        skip_opt_args = 0
        end_opts = False
        j = 1
        while j < len(toks):
            t = toks[j]
            if skip_opt_args > 0:
                skip_opt_args -= 1
                j += 1
                continue
            if not saw_c:
                if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", t):
                    saw_c = True
                    skip_opt_args += sum(1 for ch in t[1:] if ch in "oO")
                j += 1
                continue
            if not end_opts:
                if t in {"--", "-"}:
                    end_opts = True
                    j += 1
                    continue
                if t in {"-o", "+o", "-O", "+O"}:
                    skip_opt_args += 1
                    j += 1
                    continue
                if re.fullmatch(r"[-+][A-Za-z]+", t):
                    skip_opt_args += sum(1 for ch in t[1:] if ch in "oO")
                    j += 1
                    continue
            return _is_trivial_command(t, depth + 1), _has_real_test_runner(t, depth + 1)
        return True, False

    if head in _TRIVIAL_EXEC_NAMES:
        return True, False

    # Python invocation: inspect `-c` / `-Bc` via AST, or `-m` / `-Bm` pytest/unittest / test script!
    if re.fullmatch(r"python(?:\d+(?:\.\d+)?)?", head):
        j = 1
        while j < len(toks):
            t = toks[j]
            if re.fullmatch(r"-[A-Za-z]*c", t):
                snippet = toks[j + 1] if j + 1 < len(toks) else ""
                is_real = _python_c_calls_test_runner(snippet)
                return (not is_real), is_real
            if re.fullmatch(r"-[A-Za-z]*m", t) and j + 1 < len(toks):
                mod_name = toks[j + 1].lower()
                if mod_name in {"pytest", "unittest"}:
                    rest_str = " ".join(toks[j + 2 :])
                    if NON_EXEC_TEST_FLAG_RE.search(f"{mod_name} {rest_str}"):
                        return True, False
                    return False, True
                return False, False
            if t in {"-W", "-X", "-Q"}:
                j += 2
                continue
            if t.startswith("-"):
                j += 1
                continue
            # Positional script path (e.g. test_foo.py or lab/probes/run.py)
            script_tok = t
            is_test_file = bool(re.search(r"(?i)(?:^|/)(?:test_[a-z0-9_]+\.py|[a-z0-9_]+_test\.py)$", script_tok))
            return False, is_test_file
        return True, False

    if head in {"pytest", "py.test", "ctest"}:
        if NON_EXEC_TEST_FLAG_RE.search(" ".join(toks)):
            return True, False
        return False, True
    if head in {"cargo", "npm", "go", "meson"} and len(toks) >= 2 and toks[1].lower() == "test":
        return False, True

    return False, False


def _has_real_test_runner(cmd: str, depth: int = 0) -> bool:
    cleaned = _strip_shell_comments(_strip_heredocs(cmd or "")).strip()
    if not cleaned:
        return False
    for sc in _split_shell_subcommands(cleaned):
        _, is_runner = _classify_subcommand(sc, depth)
        if is_runner:
            return True
    return False


def _is_trivial_command(cmd: str, depth: int = 0) -> bool:
    cleaned = _strip_shell_comments(_strip_heredocs(cmd or "")).strip()
    if not cleaned:
        return True
    subcmds = _split_shell_subcommands(cleaned)
    if not subcmds:
        return True
    return all(_classify_subcommand(sc, depth)[0] for sc in subcmds)


def _is_meaningful_test_run(rr: dict[str, Any]) -> bool:
    cmd = str(rr.get("command") or "").strip()
    clean_cmd = _strip_shell_comments(_strip_heredocs(cmd)).strip()
    out = f"{rr.get('stdout_preview') or ''}\n{rr.get('stderr_preview') or ''}"
    if not clean_cmd or _is_trivial_command(clean_cmd):
        return False
    if NON_EXEC_TEST_FLAG_RE.search(clean_cmd):
        return False
    if ZERO_TESTS_RE.search(out):
        return False
    if HIDDEN_TEST_FAILURE_RE.search(out):
        return False
    has_runner = _has_real_test_runner(clean_cmd)
    # Also accept recorded script file paths (not generic exec_script.sh!) when stdout has passing test summary.
    is_dedicated_probe_script = bool(
        re.fullmatch(r"lab/(?!scratch/\.runs/[^/]+/exec_script\.(?:sh|py)$)[A-Za-z0-9_./-]+\.(?:py|sh)", clean_cmd)
    )
    has_pass_summary = bool(PASSING_TEST_OUT_RE.search(out))
    return (has_runner or is_dedicated_probe_script) and has_pass_summary


def _resolve_run_tool_step(
    rr: dict[str, Any],
    steps: list[dict[str, Any]],
    step_by_num: dict[int, dict[str, Any]],
) -> int | None:
    """Correlate a run_evidence record to its exact tool-call step index in `steps[]`.

    Avoids comparing harness-kernel LLM turn counters (`stats.steps`) directly against
    `export-trace.py` tool-call indices (`steps[].step`).
    """
    rr_call_id = rr.get("call_id")
    if isinstance(rr_call_id, str) and rr_call_id:
        for st in steps:
            if st.get("call_id") == rr_call_id and isinstance(st.get("step"), int):
                return st["step"]

    rr_run_id = rr.get("run_id")
    if isinstance(rr_run_id, str) and rr_run_id:
        for st in steps:
            if st.get("run_id") == rr_run_id and isinstance(st.get("step"), int):
                return st["step"]

    rr_step = rr.get("step")
    rr_tool = str(rr.get("tool") or "lab_exec").lower()
    has_turn_steps = any(isinstance(st.get("turn_step"), int) for st in steps)
    if has_turn_steps and isinstance(rr_step, int):
        matches = [
            st["step"]
            for st in steps
            if st.get("turn_step") == rr_step
            and str(st.get("tool") or "").lower() == rr_tool
            and isinstance(st.get("step"), int)
        ]
        if matches:
            return matches[-1]
        return None

    # Fallback ONLY when steps carry neither call_id nor run_id nor turn_step (legacy/synthetic fixtures):
    # verify a matching lab_exec/shell step actually exists at that exact tool index!
    has_any_ids = any(st.get("call_id") or st.get("run_id") for st in steps)
    if not has_any_ids and isinstance(rr_step, int):
        cand = step_by_num.get(rr_step)
        if cand is not None and str(cand.get("tool") or "").lower() in {"lab_exec", "shell"}:
            return rr_step
    return None


def _extract_candidates_from_episode(
    ep: dict[str, Any],
    steps: list[dict[str, Any]],
    run_evidence: list[dict[str, Any]],
    ctx: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (candidates, non_learning_exclusions, reproduction_probes_excluded, inconclusive_signals)."""
    candidates: list[dict[str, Any]] = []
    exclusions: list[dict[str, Any]] = []
    repro_exclusions: list[dict[str, Any]] = []
    inconclusive: list[dict[str, Any]] = []

    ep_id = str(ep["episode_id"])
    source_trust = str(ep.get("source_trust") or "")
    authoritative_export = source_trust in AUTHORITATIVE_TRUST
    step_by_num = {s["step"]: s for s in steps if isinstance(s.get("step"), int)}

    # 1. Inspect failure_events with strict exclusion of env, policy, and reproduction probes.
    for fe in ep.get("failure_events") or []:
        if not isinstance(fe, dict):
            continue
        cat = str(fe.get("category") or "")
        origin = str(fe.get("origin") or "")
        eligible = bool(fe.get("eligible_for_agent_mistake_learning", False))
        summary = str(fe.get("summary") or "").strip()
        s_range = fe.get("step_range") if isinstance(fe.get("step_range"), list) else [None, None]
        step_start = s_range[0] if isinstance(s_range[0], int) else None
        step_end = s_range[1] if len(s_range) > 1 and isinstance(s_range[1], int) else step_start

        # Collect step details in range for per-step attribution & defensive env check.
        range_steps = (
            [
                step_by_num[n]
                for n in range(step_start, (step_end or step_start) + 1)
                if n in step_by_num
            ]
            if step_start is not None
            else []
        )
        range_tools = {str(s.get("tool")).lower() for s in range_steps if s.get("tool")}
        range_text = " ".join(
            [summary]
            + [f"{s.get('arg_preview') or ''} {s.get('error_preview') or ''}" for s in range_steps]
        )

        if (
            not eligible
            or cat in {"environmental_failure", "policy_or_permission_block"}
            or origin in {"environment", "policy"}
            or DIAG_ENV_TEXT_RE.search(range_text)
            or any(s.get("exit_code") in {-9, -15, 124, 137, 143} for s in range_steps)
        ):
            exclusions.append(
                {
                    "event_idx": fe.get("event_idx"),
                    "category": cat,
                    "origin": origin,
                    "reason": "excluded_non_agent_or_environmental_failure",
                    "summary": summary[:200],
                }
            )
            continue

        # Falsified hypothesis: REQUIRE explicit structured verdict == "falsified" and propositional claim!
        if cat == "incorrect_hypothesis":
            refs = [str(r) for r in (fe.get("evidence_refs") or [])]
            matched_run = next(
                (rr for rr in run_evidence if rr.get("run_json_path") in refs or rr.get("run_id") in refs),
                None,
            )
            if matched_run is None:
                inconclusive.append({"event_idx": fe.get("event_idx"), "reason": "missing_run_evidence_for_hypothesis", "summary": summary[:200]})
                continue
            out_err = f"{matched_run.get('stdout_preview') or ''}\n{matched_run.get('stderr_preview') or ''}"
            if DIAG_ENV_TEXT_RE.search(out_err) or PROBE_EXEC_ERROR_RE.search(out_err):
                exclusions.append(
                    {
                        "event_idx": fe.get("event_idx"),
                        "category": "probe_execution_error",
                        "origin": "environment",
                        "reason": "probe_or_sandbox_execution_error_not_falsification",
                        "summary": summary[:200],
                    }
                )
                continue
            verdict = str(matched_run.get("hypothesis_verdict") or "").strip().lower()
            # Never overwrite an already-computed non-falsified full-stdout verdict (e.g. "conflicting", "inconclusive")
            # with a re-parse of the truncated stdout_preview!
            if not verdict or verdict == "falsified":
                stdout_raw = str(matched_run.get("stdout_preview") or "")
                stdout_verdicts = [m.group(1).lower() for m in HYPOTHESIS_VERDICT_RE.finditer(stdout_raw)]
                if stdout_verdicts:
                    if "falsified" in stdout_verdicts and ({"supported", "confirmed"} & set(stdout_verdicts)):
                        verdict = "conflicting"
                    else:
                        verdict = stdout_verdicts[-1]
            hyp = str(matched_run.get("hypothesis") or "").strip()
            if verdict != "falsified":
                inconclusive.append(
                    {
                        "event_idx": fe.get("event_idx"),
                        "reason": "missing_explicit_falsified_verdict_marker",
                        "observed_verdict": verdict or None,
                        "hypothesis": hyp[:160],
                    }
                )
                continue
            if len(hyp) < 15 or len(hyp.split()) < 3:
                inconclusive.append(
                    {
                        "event_idx": fe.get("event_idx"),
                        "reason": "hypothesis_not_propositional_claim",
                        "hypothesis": hyp[:160],
                    }
                )
                continue
            eff_repos = _infer_event_repos(str(matched_run.get("target") or ""), ctx)
            raw_rid = matched_run.get("run_id")
            safe_rid = str(raw_rid).strip() if isinstance(raw_rid, str) and SAFE_RUN_ID_RE.match(raw_rid.strip()) else None
            raw_sha = matched_run.get("target_head_sha")
            safe_sha = str(raw_sha).strip() if isinstance(raw_sha, str) and SAFE_GIT_SHA_RE.match(raw_sha.strip()) else None
            # Never copy raw untrusted repo stderr verbatim into guidance (prevents indirect poisoning).
            candidates.append(
                {
                    "kind": "falsified_hypothesis",
                    "title": f"Falsified hypothesis: {hyp[:120]}",
                    "guidance": (
                        f"Structured bwrap probe {safe_rid or 'unknown'} returned explicit "
                        f"HYPOTHESIS_VERDICT: FALSIFIED for claim: {hyp}. "
                        f"Re-evaluate alternative causes before re-testing this claim."
                    ),
                    "repos": eff_repos,
                    "tools": ["lab_exec"],
                    "languages": ctx["languages"] if len(eff_repos) <= 1 else [],
                    "keywords": tokenize_semantic(f"{hyp} {' '.join(eff_repos)}", limit=16),
                    "anti_conditions": {
                        "exclude_repos": [],
                        "exclude_tools": [],
                        "exclude_tiers": [],
                        "exclude_keywords": [],
                        "require_not_environmental": True,
                        "custom_notes": [
                            "Re-check if target codebase HEAD or experimental assumptions changed."
                        ],
                    },
                    "run_id": safe_rid,
                    "target_head_sha": safe_sha,
                    "target_verified": False,
                    "verified_run": bool(
                        authoritative_export and matched_run.get("disk_integrity") == "verified_unchanged"
                    ),
                }
            )
            continue

        # Filter pre-edit / native-crash / read-only reproduction probes for BOTH streaks and standalone errors!
        ev_repos_for_repro = _infer_event_repos(range_text, ctx)
        if _is_native_or_repro_probe(
            summary=range_text,
            step_num=step_start,
            ctx=ctx,
            tools_in_event=range_tools or ({"edit"} if "tool edit failed" in summary.lower() else {"shell"}),
            event_repos=ev_repos_for_repro,
        ):
            repro_exclusions.append(
                {
                    "event_idx": fe.get("event_idx"),
                    "step": step_start,
                    "category": cat,
                    "reason": "native_crash_or_pre_edit_or_readonly_reproduction_probe",
                    "summary": summary[:200],
                }
            )
            continue

        # Repeated agent struggle loops (only post-edit / non-env / non-repro / genuinely sequential retries!).
        if cat == "ineffective_strategy":
            # 1. Parallel tool calls emitted in the SAME assistant turn (same message_id) are NOT a retry loop!
            msg_ids = {str(s.get("message_id")) for s in range_steps if s.get("message_id")}
            if len(range_steps) >= 2 and len(msg_ids) == 1 and all(s.get("message_id") for s in range_steps):
                inconclusive.append(
                    {
                        "event_idx": fe.get("event_idx"),
                        "step": step_start,
                        "category": cat,
                        "reason": "parallel_same_turn_failures_not_retry_loop",
                        "summary": summary[:200],
                    }
                )
                continue
            # 2. Failures targeting completely different worktrees (e.g. pytest collection on 2 branches) are not retries!
            step_wt_targets = [
                WORKTREE_BRANCH_RE.search(str(s.get("arg_preview") or "")).group(1).lower()
                for s in range_steps
                if WORKTREE_BRANCH_RE.search(str(s.get("arg_preview") or ""))
            ]
            if len(range_steps) >= 2 and len(step_wt_targets) == len(range_steps) and len(set(step_wt_targets)) == len(range_steps):
                inconclusive.append(
                    {
                        "event_idx": fe.get("event_idx"),
                        "step": step_start,
                        "category": cat,
                        "reason": "distinct_worktrees_not_retry_loop",
                        "summary": summary[:200],
                    }
                )
                continue
            loop_tools = sorted(range_tools) or ["shell"]
            eff_repos = _infer_event_repos(range_text, ctx)
            # Normalize title cleanly without volatile raw stderr blobs so recurrences can merge.
            norm_kind_hint = "edit" if "edit" in loop_tools else "/".join(loop_tools)
            candidates.append(
                {
                    "kind": "mistake_avoidance",
                    "title": f"Break consecutive {norm_kind_hint} retry loop before repeating failing commands",
                    "guidance": (
                        f"Multiple consecutive {norm_kind_hint} failures occurred without changing approach. "
                        f"Inspect exact state, file paths, or command arguments before retrying."
                    ),
                    "repos": eff_repos,
                    "tools": loop_tools,
                    "languages": ctx["languages"] if len(ctx["repos"]) <= 1 else [],
                    "keywords": tokenize_semantic(f"retry loop {norm_kind_hint} {' '.join(eff_repos)}", limit=12),
                    "anti_conditions": {
                        "exclude_repos": [],
                        "exclude_tools": [],
                        "exclude_tiers": [],
                        "exclude_keywords": [],
                        "require_not_environmental": True,
                        "custom_notes": [
                            "Not applicable during transient network, quota, or host timeout failures."
                        ],
                    },
                    "run_id": None,
                    "target_head_sha": None,
                    "target_verified": False,
                    "verified_run": False,
                }
            )
            continue

        # High-precision deterministic tool-usage & operational discovery patterns.
        low_sum = range_text.lower()
        if "found " in low_sum and "matches for oldstring" in low_sum:
            candidates.append(
                {
                    "kind": "tool_usage_pattern",
                    "title": "Include enough surrounding context in edit oldString to match uniquely",
                    "guidance": (
                        "The edit tool rejects non-unique oldString snippets. Read surrounding lines first "
                        "and include 3-5 unique context lines around the target change."
                    ),
                    "repos": [],
                    "tools": ["edit"],
                    "languages": [],
                    "keywords": ["edit", "oldstring", "match", "context", "unique"],
                    "anti_conditions": {
                        "exclude_repos": [],
                        "exclude_tools": [],
                        "exclude_tiers": [],
                        "exclude_keywords": ["replaceall"],
                        "require_not_environmental": True,
                        "custom_notes": ["Not applicable when intentional replaceAll=true is used."],
                    },
                    "run_id": None,
                    "target_head_sha": None,
                    "target_verified": False,
                    "verified_run": False,
                }
            )
        elif "oldstring and newstring are identical" in low_sum:
            candidates.append(
                {
                    "kind": "tool_usage_pattern",
                    "title": "Verify file content differs before invoking edit tool",
                    "guidance": (
                        "Avoid no-op edit calls where oldString and newString are identical; check the "
                        "already-read file slice before emitting an edit."
                    ),
                    "repos": [],
                    "tools": ["edit"],
                    "languages": [],
                    "keywords": ["edit", "identical", "noop", "oldstring", "newstring"],
                    "anti_conditions": {
                        "exclude_repos": [],
                        "exclude_tools": [],
                        "exclude_tiers": [],
                        "exclude_keywords": [],
                        "require_not_environmental": True,
                        "custom_notes": [],
                    },
                    "run_id": None,
                    "target_head_sha": None,
                    "target_verified": False,
                    "verified_run": False,
                }
            )
        elif "site-packages" in low_sum and "worktrees/" in low_sum:
            eff_repos = _infer_event_repos(range_text, ctx)
            candidates.append(
                {
                    "kind": "operational_discovery",
                    "title": "Verify worktree module.__file__ is not shadowed by site-packages",
                    "guidance": (
                        "Pre-installed site-packages wheels or stale compiled extensions can shadow local "
                        "worktree edits. Assert module.__file__ points inside the target worktree in probes."
                    ),
                    "repos": eff_repos,
                    "tools": ["lab_exec", "shell"],
                    "languages": ["python"],
                    "keywords": ["module.__file__", "site", "packag", "shadow", "import", "worktree"],
                    "anti_conditions": {
                        "exclude_repos": [],
                        "exclude_tools": [],
                        "exclude_tiers": [],
                        "exclude_keywords": [],
                        "require_not_environmental": True,
                        "custom_notes": [],
                    },
                    "run_id": None,
                    "target_head_sha": None,
                    "target_verified": False,
                    "verified_run": False,
                }
            )
        elif "denied [preflight]" in low_sum or "internal_syntax_unsafe" in low_sum:
            candidates.append(
                {
                    "kind": "tool_usage_pattern",
                    "title": "Respect publishing preflight and single-command shell guardrails",
                    "guidance": (
                        "Run check-publish-preflight.py before publishing, verify fork ownership, and "
                        "avoid compound shell control operators in guarded publishing commands."
                    ),
                    "repos": [],
                    "tools": ["shell"],
                    "languages": [],
                    "keywords": ["preflight", "publish", "guardrail", "fork", "shell"],
                    "anti_conditions": {
                        "exclude_repos": [],
                        "exclude_tools": [],
                        "exclude_tiers": [],
                        "exclude_keywords": [],
                        "require_not_environmental": True,
                        "custom_notes": [],
                    },
                    "run_id": None,
                    "target_head_sha": None,
                    "target_verified": False,
                    "verified_run": False,
                }
            )
        elif (
            "usage:" in low_sum
            and ("the following arguments are required" in low_sum or "unrecognized arguments" in low_sum or "invalid choice" in low_sum)
            and "error during collection" not in low_sum
            and "git diff" not in low_sum
        ):
            sm = HARNESS_SCRIPT_RE.search(range_text)
            if sm:
                script_name = sm.group(1).lower()
                candidates.append(
                    {
                        "kind": "tool_usage_pattern",
                        "title": f"Verify CLI subcommand and required flags for scripts/{script_name}",
                        "guidance": (
                            f"Check `python3 scripts/{script_name} --help` before calling so required "
                            f"subcommands and flags match the script interface."
                        ),
                        "repos": [],
                        "tools": ["shell"],
                        "languages": ["python"],
                        "keywords": ["cli", "flag", "subcommand", script_name],
                        "anti_conditions": {
                            "exclude_repos": [],
                            "exclude_tools": [],
                            "exclude_tiers": [],
                            "exclude_keywords": [],
                            "require_not_environmental": True,
                            "custom_notes": [],
                        },
                        "run_id": None,
                        "target_head_sha": None,
                        "target_verified": False,
                        "verified_run": False,
                    }
                )
            else:
                inconclusive.append({"event_idx": fe.get("event_idx"), "reason": "non_harness_cli_usage_error", "summary": summary[:200]})
        else:
            # Record honestly as inconclusive rather than forcing weak signals into KnowledgeUnits.
            inconclusive.append(
                {
                    "event_idx": fe.get("event_idx"),
                    "step": step_start,
                    "category": cat,
                    "reason": "insufficient_causal_evidence_for_generalizable_lesson",
                    "summary": summary[:200],
                }
            )

    # 2. Verified fix pattern candidate:
    # STRICT criteria:
    # - lifecycle_status == completed_verified AND files_edited non-empty
    # - target-scoped passing RUN.json occurred STRICTLY AFTER last_edit_step for that repo
    # - meaningful test execution (NOT echo/ls/true/0 tests)
    # - same-repo fail_to_pass evidence (an earlier failing run/step on that repo before passing)
    # - scoped strictly to the SINGLE target repo (never multi-repo cross-stamping!)
    # - stays PROVISIONAL on single session (never auto-validates unverified LLM prose!)
    if ep.get("lifecycle_status") == "completed_verified" and ctx["files_edited"]:
        valid_target_runs = [
            (idx, rr)
            for idx, rr in enumerate(run_evidence)
            if isinstance(rr.get("target"), str)
            and rr["target"].strip()
            and rr.get("exit_code") == 0
            and rr.get("hypothesis_verdict") != "falsified"
            and not bool(rr.get("timed_out"))
            and rr.get("disk_integrity") not in {"modified_after_exec", "symlink_rejected", "missing_on_disk"}
        ]
        if valid_target_runs:
            latest_idx, latest_run = valid_target_runs[-1]
            run_repos = _extract_repos_from_text(str(latest_run.get("target") or ""))
            run_step = _resolve_run_tool_step(latest_run, steps, step_by_num)
            target_repo = run_repos[0] if len(run_repos) == 1 else None
            last_edit_for_repo = (
                ctx["last_edit_step_by_repo"].get(target_repo)
                if target_repo
                else ctx.get("last_edit_step")
            )
            # Check strict post-edit ordering using correlated tool-call step coordinates!
            post_edit_ok = (
                run_step is not None
                and last_edit_for_repo is not None
                and run_step > last_edit_for_repo
            )
            meaningful_ok = _is_meaningful_test_run(latest_run)

            # Require same-repo prior non-trivial test/probe failure strictly BEFORE `latest_run`!
            has_prior_fail = False
            if target_repo and run_step is not None:
                for f_idx, rr_f in enumerate(run_evidence):
                    if rr_f.get("exit_code") in {None, 0} or bool(rr_f.get("timed_out")):
                        continue
                    f_cmd = str(rr_f.get("command") or "").strip()
                    if f_cmd and _is_trivial_command(f_cmd):
                        continue
                    f_err = f"{rr_f.get('stderr_preview') or ''}\n{rr_f.get('stdout_preview') or ''}"
                    if DIAG_ENV_TEXT_RE.search(f_err):
                        continue
                    f_repos = _extract_repos_from_text(str(rr_f.get("target") or ""))
                    if target_repo not in f_repos:
                        continue
                    f_step = _resolve_run_tool_step(rr_f, steps, step_by_num)
                    if (f_step is not None and f_step < run_step) or (f_step is None and f_idx < latest_idx):
                        has_prior_fail = True
                        break
                if not has_prior_fail:
                    for tw in ep.get("transition_windows") or []:
                        if tw.get("kind") != "fail_to_pass":
                            continue
                        sr = tw.get("step_range") if isinstance(tw.get("step_range"), list) else []
                        if len(sr) < 2 or not isinstance(sr[0], int) or not isinstance(sr[1], int):
                            continue
                        if sr[0] >= run_step:
                            continue
                        tw_steps = [step_by_num[n] for n in range(sr[0], sr[1] + 1) if n in step_by_num]
                        failed_test_steps = [
                            s for s in tw_steps
                            if str(s.get("tool") or "").lower() in {"lab_exec", "shell"}
                            and s.get("failed")
                            and not DIAG_ENV_TEXT_RE.search(f"{s.get('arg_preview') or ''} {s.get('error_preview') or ''}")
                            and not _is_trivial_command(_extract_step_command(s))
                            and _has_real_test_runner(_extract_step_command(s))
                        ]
                        if not failed_test_steps:
                            continue
                        tw_text = " ".join(
                            f"{s.get('arg_preview') or ''} {s.get('error_preview') or ''}" for s in failed_test_steps
                        )
                        tw_repos = _infer_event_repos(tw_text, ctx)
                        if target_repo in tw_repos:
                            has_prior_fail = True
                            break

            if not (post_edit_ok and meaningful_ok and has_prior_fail and target_repo):
                inconclusive.append(
                    {
                        "reason": "unqualified_verified_fix_pattern",
                        "post_edit_ok": post_edit_ok,
                        "meaningful_test_ok": meaningful_ok,
                        "has_prior_fail": has_prior_fail,
                        "target_repo": target_repo,
                        "run_id": latest_run.get("run_id"),
                    }
                )
            else:
                repo_edits = ctx["edits_by_repo"].get(target_repo) or []
                edited_basenames = sorted({Path(f).name for f in repo_edits})[:8]
                repo_langs = sorted(
                    {EXT_TO_LANG[Path(f).suffix.lower()] for f in repo_edits if Path(f).suffix.lower() in EXT_TO_LANG}
                )
                tc = ep.get("task_context") if isinstance(ep.get("task_context"), dict) else {}
                title_src = str(ep.get("title") or tc.get("first_user_prompt_preview") or "").strip()[:100]
                raw_rid = latest_run.get("run_id")
                safe_rid = str(raw_rid).strip() if isinstance(raw_rid, str) and SAFE_RUN_ID_RE.match(raw_rid.strip()) else None
                raw_sha = latest_run.get("target_head_sha")
                safe_sha = str(raw_sha).strip() if isinstance(raw_sha, str) and SAFE_GIT_SHA_RE.match(raw_sha.strip()) else None
                if title_src and edited_basenames:
                    candidates.append(
                        {
                            "kind": "verified_fix_pattern",
                            "title": f"Post-edit verified fix ({target_repo}): {title_src}",
                            "guidance": (
                                f"Post-edit bwrap test {safe_rid or 'unknown'} passed after prior failure "
                                f"on {target_repo} (head={str(safe_sha or 'unknown')[:12]}). "
                                f"Edited files: {', '.join(edited_basenames)}. "
                                f"Task scope: {title_src}."
                            ),
                            "repos": [target_repo],
                            "tools": ["lab_exec", "edit"],
                            "languages": repo_langs,
                            "keywords": tokenize_semantic(
                                f"{title_src} {' '.join(edited_basenames)} {target_repo}", limit=16
                            ),
                            "anti_conditions": {
                                "exclude_repos": [],
                                "exclude_tools": [],
                                "exclude_tiers": [],
                                "exclude_keywords": [],
                                "require_not_environmental": True,
                                "custom_notes": [
                                    f"Scoped strictly to {target_repo}; verify target_head_sha and run target tests."
                                ],
                            },
                            "run_id": safe_rid,
                            "target_head_sha": safe_sha,
                            "target_verified": bool(
                                authoritative_export and latest_run.get("disk_integrity") == "verified_unchanged"
                            ),
                            "verified_run": bool(
                                authoritative_export and latest_run.get("disk_integrity") == "verified_unchanged"
                            ),
                        }
                    )

    return candidates, exclusions, repro_exclusions, inconclusive


def _validate_clean_id(
    val: str | None,
    *,
    label: str,
    pattern: re.Pattern[str],
    et_mod: Any,
) -> str | None:
    """Validate format and reject secrets/injection in ID fields (episode_id, run_id, target_head_sha)."""
    if val is None:
        return None
    if not isinstance(val, str):
        raise ValueError(f"invalid {label}: must be string")
    s = val.strip()
    if not s:
        return None
    tmp_dlp: Counter[str] = Counter()
    scrubbed = et_mod.scrub_text(s, tmp_dlp)
    if tmp_dlp or scrubbed != s:
        raise ValueError(f"{label} rejected: contains secret-shaped content")
    if check_injection_or_exfil(s):
        raise ValueError(f"{label} rejected: contains injection/exfil pattern")
    if not pattern.match(s):
        raise ValueError(f"invalid {label} format: {s!r}")
    return s


def upsert_knowledge_unit(
    state_dir: Path,
    *,
    kind: str,
    title: str,
    guidance: str,
    repos: list[str] | None = None,
    tools: list[str] | None = None,
    languages: list[str] | None = None,
    keywords: list[str] | None = None,
    execution_tiers: list[str] | None = None,
    anti_conditions: dict[str, Any] | None = None,
    episode_id: str | None = None,
    run_id: str | None = None,
    target_head_sha: str | None = None,
    target_verified: bool = False,
    verified_run: bool = False,
    explicit_validate_reason: str | None = None,
    workspace_root: Path | None = CANONICAL_WORKSPACE_ROOT,
    pub_key_path: Path | None = None,
    allow_inside_workspace: bool = False,
) -> dict[str, Any]:
    """DLP-scrub all fields, injection-check all fields, merge order-independently, and commit."""
    if kind not in VALID_KINDS:
        raise ValueError(f"unsupported knowledge kind: {kind!r}")

    et_mod = _load_export_trace_module()
    dlp_counts: Counter[str] = Counter()

    # Format-validate and DLP-check ID fields BEFORE anything touches M3 state!
    clean_episode_id = _validate_clean_id(episode_id, label="episode_id", pattern=SAFE_EPISODE_ID_RE, et_mod=et_mod)
    clean_run_id = _validate_clean_id(run_id, label="run_id", pattern=SAFE_RUN_ID_RE, et_mod=et_mod)
    clean_head_sha = _validate_clean_id(target_head_sha, label="target_head_sha", pattern=SAFE_GIT_SHA_RE, et_mod=et_mod)

    # Scrub ALL incoming fields via DLP before anything touches M3 state.
    clean_title = et_mod.scrub_text(title.strip(), dlp_counts)[:200]
    clean_guidance = et_mod.scrub_text(guidance.strip(), dlp_counts)[:1200]
    if not clean_title or not clean_guidance:
        raise ValueError("knowledge unit requires non-empty title and guidance")

    clean_val_reason = (
        et_mod.scrub_text(explicit_validate_reason.strip(), dlp_counts)[:300]
        if isinstance(explicit_validate_reason, str) and explicit_validate_reason.strip()
        else None
    )
    norm_repos = _normalize_list(et_mod.scrub_value(list(repos or []), dlp_counts))
    norm_tools = _normalize_list(et_mod.scrub_value(list(tools or []), dlp_counts))
    norm_langs = _normalize_list(et_mod.scrub_value(list(languages or []), dlp_counts))
    norm_tiers = _normalize_list(et_mod.scrub_value(list(execution_tiers or []), dlp_counts))
    raw_kws = et_mod.scrub_value(list(keywords), dlp_counts) if keywords is not None else tokenize_semantic(f"{clean_title} {clean_guidance}", limit=20)
    norm_keywords = _normalize_list(raw_kws)

    raw_ac = anti_conditions if isinstance(anti_conditions, dict) else {}
    clean_ac: dict[str, Any] = {
        "exclude_repos": _normalize_list(et_mod.scrub_value(list(raw_ac.get("exclude_repos") or []), dlp_counts)),
        "exclude_tools": _normalize_list(et_mod.scrub_value(list(raw_ac.get("exclude_tools") or []), dlp_counts)),
        "exclude_tiers": _normalize_list(et_mod.scrub_value(list(raw_ac.get("exclude_tiers") or []), dlp_counts)),
        "exclude_keywords": _normalize_list(et_mod.scrub_value(list(raw_ac.get("exclude_keywords") or []), dlp_counts)),
        "require_not_environmental": bool(raw_ac.get("require_not_environmental", True)),
        "custom_notes": sorted(
            {
                et_mod.scrub_text(str(n).strip(), dlp_counts)[:240]
                for n in (raw_ac.get("custom_notes") or [])
                if isinstance(n, str) and n.strip()
            }
        ),
    }

    # Scan ALL text surfaces (including repos, tools, languages, execution_tiers, custom_notes, keywords, validation_reason)!
    inj_hits = _scan_all_strings_for_injection(
        {
            "title": clean_title,
            "guidance": clean_guidance,
            "repos": norm_repos,
            "tools": norm_tools,
            "languages": norm_langs,
            "execution_tiers": norm_tiers,
            "keywords": norm_keywords,
            "anti_conditions": clean_ac,
            "validation_reason": clean_val_reason,
        }
    )
    if inj_hits:
        return {
            "ok": False,
            "status": "quarantined_injection",
            "injection_patterns": inj_hits,
            "title": clean_title,
        }

    fp = _compute_knowledge_fingerprint(kind, clean_title, norm_repos, norm_tools)
    ku_id = f"ku-{fp}"
    st_dir = state_dir.expanduser()
    if not allow_inside_workspace:
        mh_state.assert_outside_workspace(st_dir, workspace_root)
    else:
        mh_state.assert_no_symlinks(st_dir, "M3 state directory")

    if not (st_dir / "STATE_MANIFEST.json").exists() and not (st_dir / ".tx" / "COMMIT_INTENT.json").exists():
        mh_state.init_state(
            st_dir,
            workspace_root=workspace_root,
            pub_key_path=pub_key_path,
            allow_inside_workspace=allow_inside_workspace,
        )

    with mh_state.state_lock(st_dir, shared=False):
        # Fail closed BEFORE reading or returning unchanged!
        ver = mh_state.verify_state(
            st_dir,
            workspace_root=workspace_root,
            pub_key_path=pub_key_path,
            require_signature=True,
            allow_inside_workspace=allow_inside_workspace,
        )
        if not ver["ok"]:
            raise mh_state.StateIntegrityError(
                "refusing knowledge upsert on unverified M3 state: " + "; ".join(ver.get("errors") or [])
            )

        existing = mh_state.read_knowledge_unit(st_dir, ku_id)
        now = mh_state.utc_now()
        root_cache: dict[str, str] = {}

        # Terminal immutability: NEVER mutate a superseded KnowledgeUnit!
        if existing is not None and existing.get("status") == "superseded":
            return {
                "ok": False,
                "status": "rejected_superseded_immutable",
                "knowledge_id": ku_id,
                "lifecycle_status": "superseded",
                "superseded_by": (existing.get("provenance") or {}).get("superseded_by"),
            }

        ev_key = (
            f"run:{clean_run_id}"
            if clean_run_id
            else (f"ep:{clean_episode_id}" if clean_episode_id else "manual")
        )
        dlp_src_key = (
            clean_episode_id
            or clean_run_id
            or f"manual:{history_validation.sha256_bytes(clean_guidance.encode('utf-8'))[:10]}"
        )
        cur_dlp_map = dict(sorted((k, int(v)) for k, v in dlp_counts.items() if v > 0))

        if existing is not None:
            ev_old = existing.get("evidence") if isinstance(existing.get("evidence"), dict) else {}
            old_eps = set(ev_old.get("supporting_episodes") or [])
            old_runs = set(ev_old.get("supporting_run_ids") or [])
            old_shas = set(ev_old.get("target_head_shas") or [])
            supp_eps = sorted(old_eps | ({clean_episode_id} if clean_episode_id else set()))
            supp_runs = sorted(old_runs | ({clean_run_id} if clean_run_id else set()))
            head_shas = sorted(old_shas | ({clean_head_sha} if clean_head_sha else set()))
            contradicting = sorted(set(ev_old.get("contradicting_episodes") or []))
            contradicting_roots = sorted(
                {_resolve_root_session_id(st_dir, cid, root_cache) for cid in contradicting}
            )

            # Order-independent, idempotent set-union tracking for target_verified & verified_run!
            old_tv_keys = set(ev_old.get("target_verified_keys") or [])
            if not old_tv_keys and int(ev_old.get("target_verified_count") or 0) > 0:
                old_tv_keys = {f"legacy:{i}" for i in range(int(ev_old.get("target_verified_count") or 0))}
            old_vr_keys = set(ev_old.get("verified_run_keys") or [])
            if not old_vr_keys and int(ev_old.get("verified_run_count") or 0) > 0:
                old_vr_keys = {f"legacy:{i}" for i in range(int(ev_old.get("verified_run_count") or 0))}
            tv_keys = sorted(old_tv_keys | ({ev_key} if target_verified else set()))
            vr_keys = sorted(old_vr_keys | ({ev_key} if verified_run else set()))
            new_tv = len(tv_keys)
            new_vr = len(vr_keys)

            old_app = existing.get("applicability") if isinstance(existing.get("applicability"), dict) else {}
            merged_app = {
                "repos": sorted(set(old_app.get("repos") or []) | set(norm_repos)),
                "tools": sorted(set(old_app.get("tools") or []) | set(norm_tools)),
                "languages": sorted(set(old_app.get("languages") or []) | set(norm_langs)),
                "keywords": sorted(set(old_app.get("keywords") or []) | set(norm_keywords))[:32],
                "execution_tiers": sorted(set(old_app.get("execution_tiers") or []) | set(norm_tiers)),
            }
            old_ac = existing.get("anti_conditions") if isinstance(existing.get("anti_conditions"), dict) else {}
            merged_ac = {
                "exclude_repos": sorted(set(old_ac.get("exclude_repos") or []) | set(clean_ac["exclude_repos"])),
                "exclude_tools": sorted(set(old_ac.get("exclude_tools") or []) | set(clean_ac["exclude_tools"])),
                "exclude_tiers": sorted(set(old_ac.get("exclude_tiers") or []) | set(clean_ac["exclude_tiers"])),
                "exclude_keywords": sorted(set(old_ac.get("exclude_keywords") or []) | set(clean_ac["exclude_keywords"])),
                "require_not_environmental": bool(old_ac.get("require_not_environmental", True) or clean_ac["require_not_environmental"]),
                "custom_notes": sorted(set(old_ac.get("custom_notes") or []) | set(clean_ac["custom_notes"])),
            }
            # Order-independent deterministic guidance preservation: never clobber prior guidance!
            old_variants = set(existing.get("guidance_history") or [])
            if isinstance(existing.get("guidance"), str) and existing["guidance"].strip():
                old_variants.add(existing["guidance"].strip())
            guidance_history = sorted(old_variants | {clean_guidance})
            canonical_guidance = guidance_history[0]

            # Order-independent deterministic sanitization accumulation per source!
            old_san = existing.get("sanitization") if isinstance(existing.get("sanitization"), dict) else {}
            by_source: dict[str, dict[str, int]] = {}
            if isinstance(old_san.get("by_source"), dict):
                for sk, smap in old_san["by_source"].items():
                    if isinstance(smap, dict):
                        by_source[str(sk)] = {str(pk): int(pv) for pk, pv in smap.items() if int(pv) > 0}
            elif isinstance(old_san.get("by_pattern"), dict) and old_san["by_pattern"]:
                by_source["legacy"] = {str(pk): int(pv) for pk, pv in old_san["by_pattern"].items() if int(pv) > 0}
            if cur_dlp_map:
                by_source[dlp_src_key] = cur_dlp_map

            prev_status = str(existing.get("status") or "provisional")
            prov_old = existing.get("provenance") if isinstance(existing.get("provenance"), dict) else {}
            created_at = str(prov_old.get("created_at") or now)
            created_from = prov_old.get("created_from_episode_id")
            superseded_by = prov_old.get("superseded_by")
            val_reason = prov_old.get("validation_reason")
        else:
            supp_eps = [clean_episode_id] if clean_episode_id else []
            supp_runs = [clean_run_id] if clean_run_id else []
            head_shas = [clean_head_sha] if clean_head_sha else []
            contradicting = []
            contradicting_roots = []
            tv_keys = [ev_key] if target_verified else []
            vr_keys = [ev_key] if verified_run else []
            new_tv = len(tv_keys)
            new_vr = len(vr_keys)
            merged_app = {
                "repos": norm_repos,
                "tools": norm_tools,
                "languages": norm_langs,
                "keywords": norm_keywords[:32],
                "execution_tiers": norm_tiers,
            }
            merged_ac = clean_ac
            guidance_history = [clean_guidance]
            canonical_guidance = clean_guidance
            by_source = {dlp_src_key: cur_dlp_map} if cur_dlp_map else {}
            prev_status = "provisional"
            created_at = now
            created_from = clean_episode_id
            superseded_by = None
            val_reason = None

        agg_by_pattern: Counter[str] = Counter()
        for smap in by_source.values():
            for pk, pv in smap.items():
                agg_by_pattern[pk] += int(pv)
        sorted_by_source = {k: dict(sorted(v.items())) for k, v in sorted(by_source.items())}

        # Compute independent root sessions AND strictly authoritative existing M3 root sessions.
        independent_roots = sorted(
            {_resolve_root_session_id(st_dir, eid, root_cache) for eid in supp_eps}
        )
        authoritative_roots_set: set[str] = set()
        for eid in supp_eps:
            ep_obj = mh_state.read_episode_record(st_dir, eid)
            if isinstance(ep_obj, dict) and ep_obj.get("source_trust") in AUTHORITATIVE_TRUST:
                authoritative_roots_set.add(_resolve_root_session_id(st_dir, eid, root_cache))
        authoritative_roots = sorted(authoritative_roots_set)
        indep_count = len(independent_roots)
        auth_indep_count = len(authoritative_roots)

        # Strict validation promotion gate:
        # - Explicit manual validation (`--validate-reason`), OR
        # - Recurrence across >= 2 independent AUTHORITATIVE existing M3 root sessions
        #   with zero unresolved contradictions!
        # - Single-session `verified_fix_pattern` / `falsified_hypothesis` stay `provisional`
        #   until corroborated in >=2 independent authoritative root sessions or explicitly validated.
        status = prev_status
        if status == "provisional" and len(contradicting) == 0:
            if clean_val_reason:
                status = "validated"
                val_reason = clean_val_reason
            elif auth_indep_count >= 2:
                status = "validated"
                val_reason = (
                    f"auto_validated_cross_session_recurrence "
                    f"(authoritative_independent_sessions={auth_indep_count})"
                )

        confidence = _compute_confidence(
            authoritative_sessions=auth_indep_count,
            independent_sessions=indep_count,
            target_verified_count=new_tv,
            contradicting_root_count=len(contradicting_roots),
            status=status,
        )

        canonical_title = (
            min(str(existing.get("title") or clean_title), clean_title)
            if existing is not None
            else clean_title
        )

        unit: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "knowledge_id": ku_id,
            "fingerprint": fp,
            "kind": kind,
            "status": status,
            "title": canonical_title,
            "guidance": canonical_guidance,
            "guidance_history": guidance_history,
            "applicability": merged_app,
            "anti_conditions": merged_ac,
            "evidence": {
                "supporting_episodes": supp_eps,
                "supporting_root_sessions": independent_roots,
                "authoritative_root_sessions": authoritative_roots,
                "supporting_run_ids": supp_runs,
                "target_head_shas": head_shas,
                "independent_session_count": indep_count,
                "authoritative_independent_session_count": auth_indep_count,
                "target_verified_count": new_tv,
                "target_verified_keys": tv_keys,
                "verified_run_count": new_vr,
                "verified_run_keys": vr_keys,
                "contradicting_episodes": contradicting,
                "contradicting_root_sessions": contradicting_roots,
            },
            "confidence": confidence,
            "provenance": {
                "created_from_episode_id": created_from,
                "created_at": created_at,
                "updated_at": now,
                "validation_reason": val_reason,
                "superseded_by": superseded_by,
            },
            "sanitization": {
                "redactions_total": sum(agg_by_pattern.values()),
                "by_pattern": dict(sorted(agg_by_pattern.items())),
                "by_source": sorted_by_source,
                "injection_check_passed": True,
            },
        }

        if existing is not None:
            def _stable(u: dict[str, Any]) -> dict[str, Any]:
                c = json.loads(json.dumps(u))
                c.pop("knowledge_sha256", None)
                if isinstance(c.get("provenance"), dict):
                    c["provenance"].pop("updated_at", None)
                return c

            if _stable(existing) == _stable(unit):
                return {
                    "ok": True,
                    "status": "unchanged",
                    "knowledge_id": ku_id,
                    "lifecycle_status": existing.get("status"),
                    "confidence": existing.get("confidence"),
                    "independent_session_count": indep_count,
                    "authoritative_independent_session_count": auth_indep_count,
                }

        op = "knowledge.created" if existing is None else (
            "knowledge.validated" if (prev_status == "provisional" and status == "validated") else "knowledge.updated"
        )
        commit_res = mh_state.commit_knowledge_unit(
            st_dir,
            knowledge_id=ku_id,
            unit_record=unit,
            op=op,
            summary=f"{op} {ku_id} (status={status}, auth_indep={auth_indep_count}, conf={confidence})",
            workspace_root=workspace_root,
            pub_key_path=pub_key_path,
            allow_inside_workspace=allow_inside_workspace,
        )

    return {
        "ok": True,
        "status": "created" if existing is None else "updated",
        "knowledge_id": ku_id,
        "lifecycle_status": status,
        "confidence": confidence,
        "independent_session_count": indep_count,
        "authoritative_independent_session_count": auth_indep_count,
        "chain_seq": commit_res["chain_seq"],
        "checkpoint_seq": commit_res["checkpoint_seq"],
    }


def transition_knowledge_unit(
    state_dir: Path,
    *,
    knowledge_id: str,
    action: str,
    reason: str,
    episode_id: str | None = None,
    superseded_by: str | None = None,
    workspace_root: Path | None = CANONICAL_WORKSPACE_ROOT,
    pub_key_path: Path | None = None,
    allow_inside_workspace: bool = False,
) -> dict[str, Any]:
    """Explicitly validate, contradict, deprecate, or supersede a KnowledgeUnit."""
    st_dir = state_dir.expanduser()
    # Enforce workspace boundary BEFORE acquiring state_lock so no .lock/dir is ever created inside workspace!
    if not allow_inside_workspace:
        mh_state.assert_outside_workspace(st_dir, workspace_root)
    else:
        mh_state.assert_no_symlinks(st_dir, "M3 state directory")
    if not st_dir.exists():
        raise mh_state.StateIntegrityError(f"M3 state directory missing (fail-closed): {st_dir}")

    et_mod = _load_export_trace_module()
    dlp_counts: Counter[str] = Counter()
    clean_reason = et_mod.scrub_text(reason.strip(), dlp_counts)[:300]
    if not clean_reason:
        raise ValueError("non-empty --reason is required for lifecycle transitions")
    inj_hits = check_injection_or_exfil(clean_reason)
    if inj_hits:
        raise ValueError(f"rejected lifecycle reason containing injection pattern(s): {inj_hits}")

    with mh_state.state_lock(st_dir, shared=False):
        ver = mh_state.verify_state(
            st_dir,
            workspace_root=workspace_root,
            pub_key_path=pub_key_path,
            require_signature=True,
            allow_inside_workspace=allow_inside_workspace,
        )
        if not ver["ok"]:
            raise mh_state.StateIntegrityError(
                "refusing lifecycle transition on unverified M3 state: " + "; ".join(ver.get("errors") or [])
            )

        existing = mh_state.read_knowledge_unit(st_dir, knowledge_id)
        if existing is None:
            raise FileNotFoundError(f"knowledge unit not found: {knowledge_id}")

        unit = json.loads(json.dumps(existing))
        # Terminal immutability: once superseded, NO lifecycle transition may mutate the unit!
        if unit.get("status") == "superseded":
            raise ValueError(f"cannot {action} immutable superseded unit {knowledge_id}")

        ev = unit.setdefault("evidence", {})
        prov = unit.setdefault("provenance", {})
        now = mh_state.utc_now()
        prov["updated_at"] = now
        root_cache: dict[str, str] = {}

        if action == "validate":
            if unit.get("status") == "deprecated":
                raise ValueError(f"cannot validate deprecated unit {knowledge_id}")
            if ev.get("contradicting_episodes"):
                raise ValueError(f"cannot validate {knowledge_id} while unresolved contradictions exist")
            unit["status"] = "validated"
            prov["validation_reason"] = clean_reason
            op = "knowledge.validated"
        elif action == "deprecate":
            unit["status"] = "deprecated"
            prov["deprecation_reason"] = clean_reason
            op = "knowledge.deprecated"
        elif action == "supersede":
            if not superseded_by or superseded_by == knowledge_id:
                raise ValueError("supersede requires a distinct --by ku-... target")
            repl = mh_state.read_knowledge_unit(st_dir, superseded_by)
            if repl is None:
                raise FileNotFoundError(f"replacement knowledge unit not found: {superseded_by}")
            if repl.get("status") in {"deprecated", "superseded"}:
                raise ValueError(
                    f"cannot supersede {knowledge_id} with {repl.get('status')} unit {superseded_by}"
                )
            # Defense-in-depth acyclicity walk over any existing superseded_by links.
            seen_chain: set[str] = {knowledge_id}
            cur_id: str | None = superseded_by
            while cur_id:
                if cur_id in seen_chain:
                    raise ValueError(f"cyclic supersede chain rejected: {knowledge_id} -> {superseded_by}")
                seen_chain.add(cur_id)
                cur_obj = mh_state.read_knowledge_unit(st_dir, cur_id)
                if not isinstance(cur_obj, dict):
                    break
                next_id = (cur_obj.get("provenance") or {}).get("superseded_by")
                cur_id = str(next_id) if isinstance(next_id, str) and next_id else None
            unit["status"] = "superseded"
            prov["superseded_by"] = superseded_by
            prov["deprecation_reason"] = clean_reason
            op = "knowledge.superseded"
        elif action == "contradict":
            clean_ep_id = _validate_clean_id(episode_id, label="episode_id", pattern=SAFE_EPISODE_ID_RE, et_mod=et_mod)
            if not clean_ep_id:
                raise ValueError("contradict requires --episode-id")
            ep_rec = mh_state.read_episode_record(st_dir, clean_ep_id)
            if ep_rec is None:
                raise FileNotFoundError(
                    f"contradicting episode not found in M3 state (forged/missing ID rejected): {clean_ep_id}"
                )
            if ep_rec.get("source_trust") not in AUTHORITATIVE_TRUST:
                raise ValueError(
                    f"contradicting episode {clean_ep_id} is not authoritative (source_trust={ep_rec.get('source_trust')!r})"
                )
            contras = sorted(set(ev.get("contradicting_episodes") or []) | {clean_ep_id})
            contra_roots = sorted(
                {_resolve_root_session_id(st_dir, cid, root_cache) for cid in contras}
            )
            ev["contradicting_episodes"] = contras
            ev["contradicting_root_sessions"] = contra_roots
            indep = max(
                int(ev.get("authoritative_independent_session_count") or 0),
                int(ev.get("independent_session_count") or 0),
            )
            if len(contra_roots) >= max(1, indep):
                unit["status"] = "deprecated"
                prov["deprecation_reason"] = f"auto_deprecated_by_contradictions: {clean_reason}"
            elif unit.get("status") == "validated":
                unit["status"] = "provisional"
                prov["validation_reason"] = f"demoted_by_contradiction: {clean_reason}"
            op = "knowledge.contradicted"
        else:
            raise ValueError(f"unsupported lifecycle action: {action!r}")

        contra_root_cnt = len(ev.get("contradicting_root_sessions") or ev.get("contradicting_episodes") or [])
        unit["confidence"] = _compute_confidence(
            authoritative_sessions=int(ev.get("authoritative_independent_session_count") or 0),
            independent_sessions=int(ev.get("independent_session_count") or 0),
            target_verified_count=int(ev.get("target_verified_count") or 0),
            contradicting_root_count=contra_root_cnt,
            status=str(unit["status"]),
        )
        res = mh_state.commit_knowledge_unit(
            st_dir,
            knowledge_id=knowledge_id,
            unit_record=unit,
            op=op,
            summary=f"{op} {knowledge_id}: {clean_reason[:120]}",
            workspace_root=workspace_root,
            pub_key_path=pub_key_path,
            allow_inside_workspace=allow_inside_workspace,
        )

    return {
        "ok": True,
        "knowledge_id": knowledge_id,
        "action": action,
        "status": unit["status"],
        "confidence": unit["confidence"],
        "chain_seq": res["chain_seq"],
        "checkpoint_seq": res["checkpoint_seq"],
    }


def diagnose_episode(
    state_dir: Path,
    *,
    episode_id: str,
    force: bool = False,
    workspace_root: Path | None = CANONICAL_WORKSPACE_ROOT,
    pub_key_path: Path | None = None,
    allow_inside_workspace: bool = False,
) -> dict[str, Any]:
    """Deterministically diagnose one M3 EpisodeRecord and upsert candidate KnowledgeUnits."""
    st_dir = state_dir.expanduser()
    if not allow_inside_workspace:
        mh_state.assert_outside_workspace(st_dir, workspace_root)
    else:
        mh_state.assert_no_symlinks(st_dir, "M3 state directory")
    if not st_dir.exists():
        raise mh_state.StateIntegrityError(f"M3 state directory missing (fail-closed): {st_dir}")
    if not baseline_common.safe_relative(episode_id) or "/" in episode_id:
        raise mh_state.StateBoundaryError(f"unsafe episode_id: {episode_id!r}")

    with mh_state.state_lock(st_dir, shared=False):
        ver = mh_state.verify_state(
            st_dir,
            workspace_root=workspace_root,
            pub_key_path=pub_key_path,
            require_signature=True,
            allow_inside_workspace=allow_inside_workspace,
        )
        if not ver["ok"]:
            raise mh_state.StateIntegrityError(
                "refusing diagnosis on unverified M3 state: " + "; ".join(ver.get("errors") or [])
            )

        ep = mh_state.read_episode_record(st_dir, episode_id)
        if ep is None:
            raise FileNotFoundError(f"episode not found in M3 state: {episode_id}")

        existing_diag = mh_state.read_diagnosis(st_dir, episode_id)
        if (
            not force
            and existing_diag is not None
            and existing_diag.get("source_episode_sha256") == ep.get("episode_sha256")
        ):
            return {
                "ok": True,
                "status": "unchanged",
                "episode_id": episode_id,
                "diagnosis_id": existing_diag.get("diagnosis_id"),
                "diagnosis_status": existing_diag.get("diagnosis_status"),
                "knowledge_updates": [],
                "quarantined_count": len(existing_diag.get("quarantined_candidates") or []),
            }

        ep_dir = st_dir / "episodes" / episode_id
        steps: list[dict[str, Any]] = []
        steps_path = ep_dir / "steps.jsonl"
        if steps_path.exists():
            for ln in mh_state.read_bytes_nofollow(steps_path).decode("utf-8", errors="replace").splitlines():
                if ln.strip():
                    try:
                        obj = json.loads(ln)
                        if isinstance(obj, dict):
                            steps.append(obj)
                    except json.JSONDecodeError:
                        pass

        run_evidence: list[dict[str, Any]] = []
        re_path = ep_dir / "run_evidence.json"
        if re_path.exists():
            try:
                parsed = json.loads(mh_state.read_bytes_nofollow(re_path).decode("utf-8", errors="replace"))
                if isinstance(parsed, list):
                    run_evidence = [r for r in parsed if isinstance(r, dict)]
            except json.JSONDecodeError:
                pass

        ctx = _infer_episode_context(ep, steps, run_evidence)
        candidates, exclusions, repro_exclusions, inconclusive = _extract_candidates_from_episode(
            ep, steps, run_evidence, ctx
        )

        knowledge_updates: list[dict[str, Any]] = []
        quarantined: list[dict[str, Any]] = []
        for cand in candidates:
            # Do NOT pin learning-session execution_tier onto general/repo lessons so
            # scaffolded models can benefit from frontier-discovered lessons.
            up = upsert_knowledge_unit(
                st_dir,
                kind=cand["kind"],
                title=cand["title"],
                guidance=cand["guidance"],
                repos=cand["repos"],
                tools=cand["tools"],
                languages=cand["languages"],
                keywords=cand["keywords"],
                execution_tiers=[],
                anti_conditions=cand["anti_conditions"],
                episode_id=episode_id,
                run_id=cand.get("run_id"),
                target_head_sha=cand.get("target_head_sha"),
                target_verified=bool(cand.get("target_verified", False)),
                verified_run=bool(cand.get("verified_run", False)),
                workspace_root=workspace_root,
                pub_key_path=pub_key_path,
                allow_inside_workspace=allow_inside_workspace,
            )
            if up.get("status") == "quarantined_injection":
                quarantined.append(up)
            elif up.get("status") == "rejected_superseded_immutable":
                inconclusive.append(
                    {
                        "reason": "skipped_superseded_immutable_unit",
                        "knowledge_id": up.get("knowledge_id"),
                        "superseded_by": up.get("superseded_by"),
                    }
                )
            else:
                knowledge_updates.append(up)

        diag_status = (
            "extracted"
            if knowledge_updates
            else ("inconclusive" if inconclusive else "no_learning_signal")
        )
        diag_record: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "diagnosis_id": f"diag-{episode_id}",
            "episode_id": episode_id,
            "session_id": ep.get("session_id"),
            "source_episode_sha256": ep.get("episode_sha256"),
            "source_lifecycle_status": ep.get("lifecycle_status"),
            "source_trust": ep.get("source_trust"),
            "diagnosis_status": diag_status,
            "diagnosed_at": mh_state.utc_now(),
            "inferred_context": ctx,
            "non_learning_exclusions": exclusions,
            "reproduction_probes_excluded": repro_exclusions,
            "inconclusive_signals": inconclusive,
            "quarantined_candidates": quarantined,
            "knowledge_ids_affected": sorted(
                {u["knowledge_id"] for u in knowledge_updates if u.get("knowledge_id")}
            ),
            "counts": {
                "candidates_extracted": len(candidates),
                "knowledge_updated": len(knowledge_updates),
                "quarantined_injection": len(quarantined),
                "non_learning_excluded": len(exclusions),
                "repro_probes_excluded": len(repro_exclusions),
                "inconclusive_signals": len(inconclusive),
            },
        }
        commit_res = mh_state.commit_diagnosis(
            st_dir,
            episode_id=episode_id,
            diagnosis_record=diag_record,
            op="diagnosis.recorded",
            summary=(
                f"Diagnosed {episode_id} (status={diag_status}, ku={len(knowledge_updates)}, "
                f"inconclusive={len(inconclusive)}, excluded={len(exclusions)})"
            ),
            workspace_root=workspace_root,
            pub_key_path=pub_key_path,
            allow_inside_workspace=allow_inside_workspace,
        )

    return {
        "ok": True,
        "status": "diagnosed",
        "diagnosis_status": diag_status,
        "episode_id": episode_id,
        "diagnosis_id": f"diag-{episode_id}",
        "diagnosis_sha256": commit_res["diagnosis_sha256"],
        "knowledge_updates": knowledge_updates,
        "quarantined_count": len(quarantined),
        "non_learning_excluded_count": len(exclusions),
        "repro_probes_excluded_count": len(repro_exclusions),
        "inconclusive_count": len(inconclusive),
    }


def diagnose_all_episodes(
    state_dir: Path,
    *,
    force: bool = False,
    workspace_root: Path | None = CANONICAL_WORKSPACE_ROOT,
    pub_key_path: Path | None = None,
    allow_inside_workspace: bool = False,
) -> dict[str, Any]:
    st_dir = state_dir.expanduser()
    # Enforce workspace boundary BEFORE acquiring state_lock so no .lock/dir is ever created inside workspace!
    if not allow_inside_workspace:
        mh_state.assert_outside_workspace(st_dir, workspace_root)
    else:
        mh_state.assert_no_symlinks(st_dir, "M3 state directory")
    if not st_dir.exists():
        raise mh_state.StateIntegrityError(f"M3 state directory missing (fail-closed): {st_dir}")
    diagnosed: list[dict[str, Any]] = []
    unchanged: list[str] = []
    errors: list[dict[str, str]] = []
    with mh_state.state_lock(st_dir, shared=False):
        ver = mh_state.verify_state(
            st_dir,
            workspace_root=workspace_root,
            pub_key_path=pub_key_path,
            require_signature=True,
            allow_inside_workspace=allow_inside_workspace,
        )
        if not ver["ok"]:
            raise mh_state.StateIntegrityError(
                "refusing batch diagnosis on unverified M3 state: " + "; ".join(ver.get("errors") or [])
            )
        ep_ids = mh_state.list_episode_ids(st_dir)
        for ep_id in ep_ids:
            try:
                res = diagnose_episode(
                    st_dir,
                    episode_id=ep_id,
                    force=force,
                    workspace_root=workspace_root,
                    pub_key_path=pub_key_path,
                    allow_inside_workspace=allow_inside_workspace,
                )
                if res["status"] == "unchanged":
                    unchanged.append(ep_id)
                else:
                    diagnosed.append(res)
            except Exception as exc:
                errors.append({"episode_id": ep_id, "error": str(exc)})
    return {
        "ok": not errors,
        "total_episodes": len(ep_ids),
        "diagnosed_count": len(diagnosed),
        "unchanged_count": len(unchanged),
        "diagnosed": diagnosed,
        "unchanged": unchanged,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--state-dir", default=None, help="M3 trusted state directory.")
    parser.add_argument("--root", default=None, help="Canonical workspace root.")
    parser.add_argument("--pub-key", default=None, help="Verifier-pinned Ed25519 public key path.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")

    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ep = sub.add_parser("episode", help="Diagnose one ingested EpisodeRecord.", allow_abbrev=False)
    p_ep.add_argument("--episode-id", required=True, help="Episode ID (ep-ses_...).")
    p_ep.add_argument("--force", action="store_true", help="Re-diagnose even if episode_sha256 unchanged.")

    p_all = sub.add_parser("all", help="Diagnose all ingested EpisodeRecords idempotently.", allow_abbrev=False)
    p_all.add_argument("--force", action="store_true", help="Re-diagnose all episodes.")

    p_rec = sub.add_parser("record", help="Record or merge a structured KnowledgeUnit into M3 state.", allow_abbrev=False)
    p_rec.add_argument("--kind", required=True, choices=sorted(VALID_KINDS))
    p_rec.add_argument("--title", required=True)
    p_rec.add_argument("--guidance", required=True)
    p_rec.add_argument("--repo", action="append", default=[])
    p_rec.add_argument("--tool", action="append", default=[])
    p_rec.add_argument("--language", action="append", default=[])
    p_rec.add_argument("--keyword", action="append", default=[])
    p_rec.add_argument("--tier", action="append", default=[])
    p_rec.add_argument("--exclude-repo", action="append", default=[])
    p_rec.add_argument("--exclude-tool", action="append", default=[])
    p_rec.add_argument("--exclude-tier", action="append", default=[])
    p_rec.add_argument("--exclude-keyword", action="append", default=[])
    p_rec.add_argument("--custom-note", action="append", default=[])
    p_rec.add_argument("--episode-id", default=None)
    p_rec.add_argument("--run-id", default=None)
    p_rec.add_argument("--target-head-sha", default=None)
    p_rec.add_argument("--validate-reason", default=None, help="Explicitly validate on creation with reason.")

    p_val = sub.add_parser("validate", help="Promote a provisional KnowledgeUnit to validated.", allow_abbrev=False)
    p_val.add_argument("--id", required=True)
    p_val.add_argument("--reason", required=True)

    p_con = sub.add_parser("contradict", help="Record a contradicting episode against a KnowledgeUnit.", allow_abbrev=False)
    p_con.add_argument("--id", required=True)
    p_con.add_argument("--episode-id", required=True)
    p_con.add_argument("--reason", required=True)

    p_dep = sub.add_parser("deprecate", help="Deprecate a KnowledgeUnit.", allow_abbrev=False)
    p_dep.add_argument("--id", required=True)
    p_dep.add_argument("--reason", required=True)

    p_sup = sub.add_parser("supersede", help="Mark a KnowledgeUnit as superseded by a newer one.", allow_abbrev=False)
    p_sup.add_argument("--id", required=True)
    p_sup.add_argument("--by", required=True)
    p_sup.add_argument("--reason", required=True)

    p_lst = sub.add_parser("list", help="List KnowledgeUnits stored in M3 state.", allow_abbrev=False)
    p_lst.add_argument("--status", choices=sorted(VALID_STATUSES), default=None)

    args = parser.parse_args(argv)
    ws_root = Path(args.root).resolve() if args.root else CANONICAL_WORKSPACE_ROOT
    st_dir = Path(args.state_dir).expanduser() if args.state_dir else mh_state.default_state_dir()
    pub_path = Path(args.pub_key).expanduser() if args.pub_key else None

    try:
        if args.cmd == "episode":
            res = diagnose_episode(
                st_dir, episode_id=args.episode_id, force=args.force, workspace_root=ws_root, pub_key_path=pub_path
            )
        elif args.cmd == "all":
            res = diagnose_all_episodes(
                st_dir, force=args.force, workspace_root=ws_root, pub_key_path=pub_path
            )
        elif args.cmd == "record":
            res = upsert_knowledge_unit(
                st_dir,
                kind=args.kind,
                title=args.title,
                guidance=args.guidance,
                repos=args.repo,
                tools=args.tool,
                languages=args.language,
                keywords=args.keyword,
                execution_tiers=args.tier,
                anti_conditions={
                    "exclude_repos": args.exclude_repo,
                    "exclude_tools": args.exclude_tool,
                    "exclude_tiers": args.exclude_tier,
                    "exclude_keywords": args.exclude_keyword,
                    "custom_notes": args.custom_note,
                    "require_not_environmental": True,
                },
                episode_id=args.episode_id,
                run_id=args.run_id,
                target_head_sha=args.target_head_sha,
                explicit_validate_reason=args.validate_reason,
                workspace_root=ws_root,
                pub_key_path=pub_path,
            )
        elif args.cmd in {"validate", "contradict", "deprecate", "supersede"}:
            res = transition_knowledge_unit(
                st_dir,
                knowledge_id=args.id,
                action=args.cmd,
                reason=args.reason,
                episode_id=getattr(args, "episode_id", None),
                superseded_by=getattr(args, "by", None),
                workspace_root=ws_root,
                pub_key_path=pub_path,
            )
        elif args.cmd == "list":
            ver = mh_state.verify_state(st_dir, workspace_root=ws_root, pub_key_path=pub_path)
            if not ver["ok"]:
                raise mh_state.StateIntegrityError("M3 state failed verification: " + "; ".join(ver["errors"]))
            with mh_state.state_lock(st_dir, shared=True):
                units = mh_state.list_knowledge_units(st_dir)
            if args.status:
                units = [u for u in units if u.get("status") == args.status]
            res = {"ok": True, "count": len(units), "units": units}
        else:
            return 2

        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            if args.cmd == "list":
                print(f"OK: {res['count']} knowledge unit(s)")
                for u in res["units"]:
                    print(
                        f"- {u['knowledge_id']} [{u['status']}|{u['kind']}|conf={u['confidence']}] "
                        f"{u['title']}"
                    )
            else:
                print(json.dumps(res, ensure_ascii=False))
        return 0 if res.get("ok", False) else 1
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
