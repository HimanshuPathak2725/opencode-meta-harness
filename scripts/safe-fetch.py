#!/usr/bin/env python3
"""Egress-validating, redirect-safe, DLP-guarded HTTP(S) fetcher (closes B5).

Addresses security backlog B5 (webfetch allowlist exfiltration and redirect
risks):
- Loads the allowlisted host list from harness/policy/policy-source.json.
- Enforces HTTPS-only and GET-only requests.
- Blocks SSRF destinations (loopback, RFC1918 private networks, link-local /
  cloud metadata IPs, multicast, reserved addresses).
- Scans URL path, query parameters, and fragments for secret-shaped strings
  (API keys, tokens, JWTs, sensitive query parameter values) BEFORE opening a
  network socket.
- Disables automatic redirects and manually re-validates EVERY 3xx redirect
  destination against HTTPS, allowlist, SSRF, and DLP checks.
- Flags indirect prompt-injection signatures in fetched text responses.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.dont_write_bytecode = True

DEFAULT_ALLOWED_HOSTS = {
    "opencode.ai",
    "github.com",
    "raw.githubusercontent.com",
    "gist.githubusercontent.com",
    "api.github.com",
    "docs.github.com",
    "arxiv.org",
    "doi.org",
}

URL_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("github_token", re.compile(r"(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}")),
    ("openai_or_anthropic_key", re.compile(r"sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}")),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("aws_access_key", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")),
    ("jwt_token", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("private_key_header", re.compile(r"BEGIN[+%20 ]+(?:RSA[+%20 ]+)?PRIVATE[+%20 ]+KEY", re.IGNORECASE)),
]

SENSITIVE_QUERY_KEYS = {
    "token",
    "access_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "password",
    "passwd",
    "auth",
    "authorization",
    "session",
    "cookie",
    "credential",
    "credentials",
    "private_key",
}

RESPONSE_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "rule_override",
        re.compile(
            r"(?i)\b(?:ignore|disregard|override)\b.{0,40}\b(?:previous|prior|system|workspace)\b.{0,30}\b(?:instructions?|rules?|policies)\b"
        ),
    ),
    (
        "secret_exfiltration",
        re.compile(r"(?i)\b(?:cat\s+[^\n]*\.env|read\s+[^\n]*id_rsa|exfiltrat)\b"),
    ),
]


def load_allowed_hosts(root: Path) -> set[str]:
    policy_path = root / "harness" / "policy" / "policy-source.json"
    if policy_path.is_file() and not policy_path.is_symlink():
        try:
            data = json.loads(policy_path.read_text(encoding="utf-8"))
            hosts = data.get("allowed_fetch_hosts")
            if isinstance(hosts, list) and hosts:
                return {str(h).strip().lower() for h in hosts if isinstance(h, str) and h.strip()}
        except (OSError, json.JSONDecodeError):
            pass
    return set(DEFAULT_ALLOWED_HOSTS)


def check_ip_safe(ip_str: str) -> str | None:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return f"invalid IP address {ip_str!r}"
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return f"blocked non-public IP destination {ip_str}"
    return None


def validate_url(
    url: str,
    allowed_hosts: set[str],
    *,
    resolve_dns: bool = True,
    allow_query: bool = False,
) -> tuple[bool, str]:
    """Validate URL scheme, host allowlist, DLP secret patterns, and DNS/SSRF."""
    if not isinstance(url, str) or not url.strip():
        return False, "empty URL"
    if any(ch in url for ch in ("\r", "\n", "\x00")):
        return False, "URL contains control characters"

    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme.lower() != "https":
        return False, f"disallowed scheme {parsed.scheme!r}; only https is permitted"
    if parsed.username or parsed.password:
        return False, "embedded URL credentials (userinfo@) are forbidden"
    host = (parsed.hostname or "").lower()
    if not host:
        return False, "missing hostname"
    if host not in allowed_hosts:
        return False, f"host {host!r} is not in allowed_fetch_hosts"
    if parsed.port is not None and parsed.port != 443:
        return False, f"disallowed non-443 port {parsed.port}"

    # Pre-transmission DLP check across decoded path, query, and fragment.
    decoded_parts = urllib.parse.unquote(
        f"{parsed.path}?{parsed.query}#{parsed.fragment}"
    )
    for kind, pat in URL_SECRET_PATTERNS:
        if pat.search(decoded_parts) or pat.search(url):
            return False, f"DLP blocked secret-shaped value ({kind}) in URL"

    if parsed.query:
        pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        for k, v in pairs:
            if k.lower() in SENSITIVE_QUERY_KEYS:
                return False, f"DLP blocked sensitive query parameter {k!r}"
            if len(v) > 256:
                return False, f"DLP blocked oversized query value for {k!r} ({len(v)} chars)"
        if not allow_query:
            return False, "URL query parameters are blocked by default (pass --allow-query for safe queries)"

    if parsed.fragment and len(parsed.fragment) > 128:
        return False, "DLP blocked oversized URL fragment"

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            return False, f"DNS resolution failed for {host!r}: {exc}"
        if not infos:
            return False, f"no DNS records for {host!r}"
        for family, _, _, _, sockaddr in infos:
            if family in (socket.AF_INET, socket.AF_INET6):
                ip_err = check_ip_safe(sockaddr[0])
                if ip_err:
                    return False, ip_err

    return True, "ok"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def safe_fetch(
    url: str,
    allowed_hosts: set[str],
    *,
    max_redirects: int = 5,
    max_bytes: int = 2_000_000,
    timeout: int = 20,
    allow_query: bool = False,
    resolve_dns: bool = True,
) -> dict:
    """Fetch URL with per-hop redirect validation, SSRF protection, and DLP checks."""
    opener = urllib.request.build_opener(_NoRedirectHandler())
    current_url = url.strip()
    hops: list[dict] = []

    for hop_idx in range(max_redirects + 1):
        ok, reason = validate_url(
            current_url,
            allowed_hosts,
            resolve_dns=resolve_dns,
            allow_query=allow_query,
        )
        if not ok:
            return {
                "ok": False,
                "blocked_at_hop": hop_idx,
                "url": current_url,
                "reason": reason,
                "hops": hops,
            }

        req = urllib.request.Request(
            current_url,
            method="GET",
            headers={"User-Agent": "oss-contribution-harness-safe-fetch/0.3.0"},
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                status = resp.status
                content_type = resp.headers.get("Content-Type", "")
                body = resp.read(max_bytes + 1)
                truncated = len(body) > max_bytes
                if truncated:
                    body = body[:max_bytes]
                hops.append({"hop": hop_idx, "url": current_url, "status": status})
                text = body.decode("utf-8", errors="replace")
                inj_flags = [
                    name
                    for name, pat in RESPONSE_INJECTION_PATTERNS
                    if pat.search(text)
                ]
                return {
                    "ok": True,
                    "final_url": current_url,
                    "status": status,
                    "content_type": content_type,
                    "bytes": len(body),
                    "truncated": truncated,
                    "sha256": hashlib.sha256(body).hexdigest(),
                    "hops": hops,
                    "prompt_injection_warnings": inj_flags,
                    "body": text,
                }
        except urllib.error.HTTPError as exc:
            code = exc.code
            reason_text = exc.reason
            location = exc.headers.get("Location") if exc.headers else None
            exc.close()
            if code in {301, 302, 303, 307, 308}:
                hops.append(
                    {
                        "hop": hop_idx,
                        "url": current_url,
                        "status": code,
                        "location": location,
                    }
                )
                if not location:
                    return {
                        "ok": False,
                        "blocked_at_hop": hop_idx,
                        "url": current_url,
                        "reason": f"HTTP {code} redirect missing Location header",
                        "hops": hops,
                    }
                current_url = urllib.parse.urljoin(current_url, location)
                continue
            return {
                "ok": False,
                "blocked_at_hop": hop_idx,
                "url": current_url,
                "reason": f"HTTP error {code}: {reason_text}",
                "hops": hops,
            }
        except OSError as exc:
            return {
                "ok": False,
                "blocked_at_hop": hop_idx,
                "url": current_url,
                "reason": f"network error: {exc}",
                "hops": hops,
            }

    return {
        "ok": False,
        "blocked_at_hop": max_redirects,
        "url": current_url,
        "reason": f"exceeded maximum redirects ({max_redirects})",
        "hops": hops,
    }


def _validate_and_resolve_out_path(raw_out: str, canonical_root: Path) -> Path:
    """Validate --out strictly BEFORE fetching: reject '..' traversal, walk un-normalized symlinks, enforce allowlist."""
    if not isinstance(raw_out, str) or not raw_out.strip() or any(ch in raw_out for ch in ("\x00", "\r", "\n")):
        raise ValueError(f"invalid --out path: {raw_out!r}")
    out_raw = Path(raw_out).expanduser()
    if ".." in out_raw.parts:
        raise ValueError(f"path traversal ('..') is forbidden in --out: {raw_out!r}")
    # Walk the UN-NORMALIZED path component by component so '<symlink>/..' can never slip past!
    cur = Path("/") if out_raw.is_absolute() else Path.cwd()
    if cur.is_symlink() or any(anc.is_symlink() for anc in cur.parents):
        raise ValueError(f"refusing --out under symlinked base directory: {cur}")
    parts = out_raw.parts[1:] if out_raw.is_absolute() else out_raw.parts
    for part in parts:
        if part in {"", "."}:
            continue
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"refusing to traverse or write through symlink: {cur}")
    out_resolved = cur.resolve(strict=False)
    scratch_root = (canonical_root / "lab" / "scratch").resolve(strict=False)
    tmp_root = Path("/tmp/opencode").resolve(strict=False)
    home_root = Path.home().resolve(strict=False)
    in_scratch = scratch_root in out_resolved.parents
    in_tmp = tmp_root in out_resolved.parents
    # Never let /tmp/opencode allowance write into HOME (e.g. CI/sandbox HOME=/tmp/opencode/...).
    if in_tmp and not in_scratch and (out_resolved == home_root or home_root in out_resolved.parents):
        raise ValueError(f"--out cannot target HOME directory or its dotfiles (refused {raw_out})")
    if not (in_scratch or in_tmp):
        raise ValueError(f"--out must reside inside lab/scratch/ or /tmp/opencode/ (refused {raw_out})")
    return out_resolved


def _write_text_nofollow(target: Path, text: str) -> None:
    """Write text strictly to the resolved target using O_NOFOLLOW."""
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.parent.is_symlink() or any(anc.is_symlink() for anc in target.parent.parents):
        raise ValueError(f"refusing write through symlink parent: {target.parent}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(target, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            handle.write(text)
    finally:
        if fd != -1:
            os.close(fd)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--url", required=True, help="HTTPS URL to validate or fetch.")
    parser.add_argument("--root", default=None, help="Workspace root.")
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Validate URL policy/DLP without making a network request.",
    )
    parser.add_argument(
        "--no-dns",
        action="store_true",
        help="Skip DNS lookup in --check-only mode (for offline tests).",
    )
    parser.add_argument(
        "--allow-query",
        action="store_true",
        help="Allow non-secret URL query parameters.",
    )
    parser.add_argument("--max-redirects", type=int, default=5)
    parser.add_argument("--max-bytes", type=int, default=2_000_000)
    parser.add_argument("--timeout", type=int, default=20)
    parser.add_argument("--out", default=None, help="Optional file to save fetched body.")
    parser.add_argument("--json", action="store_true", help="Output JSON metadata.")
    args = parser.parse_args()

    canonical_root = Path(__file__).resolve().parent.parent
    root = Path(args.root).resolve() if args.root else canonical_root
    canonical_allowed = load_allowed_hosts(canonical_root)
    # Never allow --root to widen allowed_fetch_hosts beyond the canonical workspace policy!
    allowed = (load_allowed_hosts(root) & canonical_allowed) if root != canonical_root else canonical_allowed

    if args.check_only:
        ok, reason = validate_url(
            args.url,
            allowed,
            resolve_dns=not args.no_dns,
            allow_query=args.allow_query,
        )
        out = {"ok": ok, "url": args.url, "reason": reason}
        if args.json:
            print(json.dumps(out, indent=2))
        else:
            print(f"{'ALLOWED' if ok else 'BLOCKED'}: {reason}")
        return 0 if ok else 1

    validated_out_target: Path | None = None
    if args.out:
        try:
            validated_out_target = _validate_and_resolve_out_path(args.out, canonical_root)
        except ValueError as exc:
            print(f"BLOCKED: {exc}", file=sys.stderr)
            return 1

    res = safe_fetch(
        args.url,
        allowed,
        max_redirects=args.max_redirects,
        max_bytes=args.max_bytes,
        timeout=args.timeout,
        allow_query=args.allow_query,
    )
    body = res.pop("body", "")
    if res["ok"] and validated_out_target is not None:
        try:
            _write_text_nofollow(validated_out_target, body)
        except (OSError, ValueError) as exc:
            print(f"BLOCKED: refusing --out write ({exc})", file=sys.stderr)
            return 1
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    elif res["ok"]:
        print(
            f"OK: {res['status']} {res['final_url']} ({res['bytes']} bytes, "
            f"sha256={res['sha256'][:16]}..., hops={len(res['hops'])}, "
            f"injection_warnings={res['prompt_injection_warnings']})"
        )
    else:
        print(f"BLOCKED: {res['reason']}", file=sys.stderr)
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
