"""4-stage PII & secret redaction pipeline (Base64 recursive, percent-encoded, standard patterns, 32-hex + headers)."""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

from sentinal_wiki_spider.forensics.decoder import (
    DATA_URI_BASE64_RE,
    HTTPBIN_BASE64_RE,
    JS_ATOB_RE,
    STANDALONE_B64_RE,
    try_decode_base64_blob,
)

B64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+_-])([A-Za-z0-9+/_-]{24,}={0,2})(?![A-Za-z0-9+/_-])"
)

EMAIL_RE = re.compile(r"(?i)(?<![A-Z0-9._%+-])[A-Z0-9._%+-]{1,64}@[A-Z0-9.-]{1,253}\.[A-Z]{2,24}\b")
IPV4_IPV6_RE = re.compile(
    r"(?<![\w./])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|(?<!\w)(?:[a-fA-F0-9]{1,4}:){2,7}[a-fA-F0-9]{1,4}(?!\w)"
)
OPENAI_KEY_RE = re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{16,}\b")
GITHUB_TOKEN_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b")
AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
SLACK_TOKEN_RE = re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b")
BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9._~+/-]{12,})")
URL_USERINFO_RE = re.compile(r"(https?://)([^/\s:@?#]+:[^/\s@?#]+)(@)")
CREDENTIAL_KV_RE = re.compile(
    r"""(?ix)(\b(?:api[-_]?key|apikey|access[-_]?token|refresh[-_]?token|auth[-_]?token|token|auth|password|passwd|pwd|secret|resourcekey|client[-_]?secret|x-proxy-token|key)\b["']?\s*(?:=|:|%3d|%253d)\s*["']?)([^\s&<>"'\]\)]+)"""
)
HEX32_CONTEXT_RE = re.compile(
    r"(?i)((?:[?&][a-zA-Z0-9_.-]{1,24}=|(?:key|token|secret|auth|hash|md5|sig|apikey|api_key|id)[=:%0-9a-zA-Z_-]{1,12}?))(\b[0-9a-fA-F]{32}\b)"
)
STANDALONE_HEX32_RE = re.compile(r"\b[0-9a-fA-F]{32}\b")
SENSITIVE_B64_KEYWORDS = re.compile(
    r"(?i)\b(?:api[-_]?key|apikey|access[-_]?token|secret|password|passwd|bearer\s+[A-Za-z0-9._-]{10,}|sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16})\b"
)


@dataclass
class RedactionResult:
    redacted_text: str
    total_redactions: int
    counts_by_type: dict[str, int] = field(default_factory=dict)


def _contains_secret_or_pii(text: str) -> bool:
    if (
        URL_USERINFO_RE.search(text)
        or EMAIL_RE.search(text)
        or OPENAI_KEY_RE.search(text)
        or GITHUB_TOKEN_RE.search(text)
        or AWS_KEY_RE.search(text)
        or SLACK_TOKEN_RE.search(text)
        or BEARER_RE.search(text)
        or SENSITIVE_B64_KEYWORDS.search(text)
    ):
        return True
    for m in CREDENTIAL_KV_RE.finditer(text):
        if not m.group(2).startswith("[REDACTED"):
            return True
    return False


def _has_nested_base64_secret(blob: str, max_depth: int = 6) -> bool:
    """Recursively decode a Base64 blob up to 6 layers and check if any inner layer contains secrets/PII."""
    queue: list[tuple[str, int]] = [(blob.strip(), 0)]
    visited: set[str] = set()

    while queue:
        current, depth = queue.pop(0)
        if depth >= max_depth or current in visited:
            continue
        visited.add(current)

        decoded = try_decode_base64_blob(current)
        if not decoded:
            continue
        if _contains_secret_or_pii(decoded):
            return True
        stripped = decoded.strip()
        if len(stripped) >= 16:
            queue.append((stripped, depth + 1))
        for inner_m in B64_CANDIDATE_RE.finditer(decoded):
            queue.append((inner_m.group(1), depth + 1))

    return False


def _extract_secret_values(
    text_sample: str,
    *,
    include_ips: bool = False,
    whitelist: set[str] | None = None,
) -> set[str]:
    wl = whitelist or set()
    secret_values: set[str] = set()
    secret_values.update(EMAIL_RE.findall(text_sample))
    secret_values.update(OPENAI_KEY_RE.findall(text_sample))
    secret_values.update(GITHUB_TOKEN_RE.findall(text_sample))
    secret_values.update(AWS_KEY_RE.findall(text_sample))
    secret_values.update(SLACK_TOKEN_RE.findall(text_sample))
    for m in BEARER_RE.finditer(text_sample):
        val = m.group(2)
        if not val.startswith("[REDACTED"):
            secret_values.add(val)
            secret_values.add(m.group(0))
    for m in CREDENTIAL_KV_RE.finditer(text_sample):
        val = m.group(2)
        if not val.startswith("[REDACTED") and len(val) >= 4:
            secret_values.add(val)
    for m in HEX32_CONTEXT_RE.finditer(text_sample):
        token = m.group(2)
        if token.lower() not in wl:
            secret_values.add(token)
    if include_ips:
        for m in IPV4_IPV6_RE.finditer(text_sample):
            start_pos = m.start()
            if start_pos > 0 and text_sample[start_pos - 1] in ("v", "V", "/"):
                continue
            try:
                ipaddress.ip_address(m.group(0))
                secret_values.add(m.group(0))
            except ValueError:
                pass
    return secret_values


def _scrub_percent_encoded_secrets(
    working: str,
    counts: Counter[str],
    *,
    whitelist: set[str],
    include_ips: bool,
    allow_encoded_key_values: bool = False,
) -> str:
    if "%" not in working:
        return working
    decoded_probe = working
    for _ in range(2):
        decoded_probe = unquote(decoded_probe)
        secret_values = _extract_secret_values(
            decoded_probe,
            include_ips=include_ips,
            whitelist=whitelist,
        )
        for value in sorted(secret_values, key=lambda v: (-len(v), v)):
            if not value or value.startswith("[REDACTED"):
                continue
            pattern = "".join(
                f"(?:{re.escape(chr(b))}|%{b:02x}|%25{b:02x}|%2525{b:02x})"
                for b in value.encode("utf-8")
            )

            def _replace_if_encoded(m_enc: re.Match[str], val_ref: str = value) -> str:
                span_txt = m_enc.group(0)
                if "%" in span_txt:
                    counts["ENCODED_KEY"] += 1
                    return "[REDACTED_ENCODED_KEY]"
                if allow_encoded_key_values and not (
                    STANDALONE_HEX32_RE.fullmatch(val_ref) and HEX32_CONTEXT_RE.search(working)
                ):
                    counts["ENCODED_KEY"] += 1
                    return "[REDACTED_ENCODED_KEY]"
                return span_txt

            working = re.sub(pattern, _replace_if_encoded, working, flags=re.IGNORECASE)
    return working


def redact_text_with_audit(
    text: str,
    whitelist_hashes: set[str] | None = None,
    max_b64_depth: int = 6,
    *,
    enabled: bool = True,
) -> RedactionResult:
    """Execute the 4-stage multi-layer PII and secret redaction pipeline."""
    if not text:
        return RedactionResult(redacted_text="", total_redactions=0, counts_by_type={})
    if not enabled:
        return RedactionResult(redacted_text=text, total_redactions=0, counts_by_type={})

    whitelist = {h.lower() for h in (whitelist_hashes or set())}
    counts: Counter[str] = Counter()
    working = text

    def _replace_httpbin_b64(match: re.Match[str]) -> str:
        full = match.group(0)
        candidate = match.group(1)
        if _has_nested_base64_secret(candidate, max_depth=max_b64_depth):
            counts["BASE64_SECRET"] += 1
            return full.replace(candidate, "[REDACTED_BASE64]")
        return full

    working = HTTPBIN_BASE64_RE.sub(_replace_httpbin_b64, working)
    working = DATA_URI_BASE64_RE.sub(_replace_httpbin_b64, working)
    working = JS_ATOB_RE.sub(_replace_httpbin_b64, working)

    def _replace_b64_if_secret(match: re.Match[str]) -> str:
        candidate = match.group(1)
        if _has_nested_base64_secret(candidate, max_depth=max_b64_depth):
            counts["BASE64_SECRET"] += 1
            return "[REDACTED_BASE64]"
        return candidate

    working = STANDALONE_B64_RE.sub(_replace_b64_if_secret, working)

    working = _scrub_percent_encoded_secrets(
        working,
        counts,
        whitelist=whitelist,
        include_ips=False,
    )

    def _replace_userinfo(match: re.Match[str]) -> str:
        counts["URL_CREDENTIAL"] += 1
        return f"{match.group(1)}[REDACTED_KEY]{match.group(3)}"

    working = URL_USERINFO_RE.sub(_replace_userinfo, working)

    working, n = EMAIL_RE.subn("[REDACTED_EMAIL]", working)
    if n:
        counts["EMAIL"] += n

    def _replace_ip(match: re.Match[str]) -> str:
        raw_ip = match.group(0)
        start_pos = match.start()
        if start_pos > 0 and working[start_pos - 1] in ("v", "V", "/"):
            return raw_ip
        try:
            ipaddress.ip_address(raw_ip)
        except ValueError:
            return raw_ip
        counts["IP"] += 1
        return "[REDACTED_IP]"

    working = IPV4_IPV6_RE.sub(_replace_ip, working)

    working, n = OPENAI_KEY_RE.subn("[REDACTED_OPENAI_KEY]", working)
    if n:
        counts["OPENAI_KEY"] += n

    working, n = GITHUB_TOKEN_RE.subn("[REDACTED_GITHUB_TOKEN]", working)
    if n:
        counts["GITHUB_TOKEN"] += n

    working, n = AWS_KEY_RE.subn("[REDACTED_AWS_KEY]", working)
    if n:
        counts["AWS_KEY"] += n

    working, n = SLACK_TOKEN_RE.subn("[REDACTED_SLACK_TOKEN]", working)
    if n:
        counts["SLACK_TOKEN"] += n

    def _replace_bearer(match: re.Match[str]) -> str:
        if match.group(2).startswith("[REDACTED"):
            return match.group(0)
        counts["BEARER_TOKEN"] += 1
        return f"{match.group(1)}[REDACTED_TOKEN]"

    working = BEARER_RE.sub(_replace_bearer, working)

    def _replace_kv(match: re.Match[str]) -> str:
        prefix, val = match.group(1), match.group(2)
        if val.startswith("[REDACTED"):
            return match.group(0)
        counts["QUERY_CREDENTIAL"] += 1
        return f"{prefix}[REDACTED]"

    working = CREDENTIAL_KV_RE.sub(_replace_kv, working)

    working = _scrub_percent_encoded_secrets(
        working,
        counts,
        whitelist=whitelist,
        include_ips=True,
        allow_encoded_key_values=True,
    )

    def _replace_hex32_ctx(match: re.Match[str]) -> str:
        prefix, token = match.group(1), match.group(2)
        if token.lower() in whitelist:
            return match.group(0)
        counts["HEX32"] += 1
        return f"{prefix}[REDACTED_HEX_KEY]"

    working = HEX32_CONTEXT_RE.sub(_replace_hex32_ctx, working)

    total = sum(counts.values())
    return RedactionResult(
        redacted_text=working,
        total_redactions=total,
        counts_by_type=dict(counts),
    )


def redact_text(text: str) -> tuple[str, int]:
    """Convenience tuple wrapper returning `(redacted_text, total_redactions)`."""
    res = redact_text_with_audit(text)
    return res.redacted_text, res.total_redactions


SENSITIVE_NETWORK_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-proxy-token",
    "x-csrf-token",
    "x-xsrf-token",
}
_SENSITIVE_HEADER_SUBSTRINGS = ("token", "secret", "password", "auth", "cookie", "api-key")


def redact_headers_with_audit(headers: dict[str, Any]) -> tuple[dict[str, str], dict[str, int]]:
    """Scrub sensitive auth headers and PII from HTTP headers."""
    safe_headers: dict[str, str] = {}
    counts: dict[str, int] = {}
    for hk, hv in (headers or {}).items():
        key_str = str(hk)
        key_lower = key_str.lower()
        val_str = hv[0] if isinstance(hv, list) and hv else hv
        if key_lower in SENSITIVE_NETWORK_HEADERS or any(
            marker in key_lower for marker in _SENSITIVE_HEADER_SUBSTRINGS
        ):
            safe_headers[key_str] = "[REDACTED_HEADER]"
            counts["AUTH_HEADER"] = counts.get("AUTH_HEADER", 0) + 1
            continue
        red = redact_text_with_audit(str(val_str))
        safe_headers[key_str] = red.redacted_text
        for rt, cnt in red.counts_by_type.items():
            counts[rt] = counts.get(rt, 0) + cnt
    return safe_headers, counts
