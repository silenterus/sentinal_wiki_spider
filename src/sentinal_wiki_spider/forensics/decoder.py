"""Multi-layer payload decoder & encoding normalizer (Latin-1/UTF-8, 5-depth URL unquote, 6-depth Base64)."""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass, field
from urllib.parse import unquote

HTTPBIN_BASE64_RE = re.compile(
    r"(?:(?:httpbin|httpbun)\.(?:org|com)|pie\.dev|nghttp2\.org)/(?:base64/(?=[A-Za-z0-9+/=%_-]{4,})|anything/(?=[A-Za-z0-9+/=%_-]{16,}))([A-Za-z0-9+/=%_-]{4,})",
    re.IGNORECASE,
)
DATA_URI_BASE64_RE = re.compile(
    r"data:[a-zA-Z0-9.+/-]+(?:;[a-zA-Z0-9=-]+)*;base64,([A-Za-z0-9+/=%_-]{4,})",
    re.IGNORECASE,
)
JS_ATOB_RE = re.compile(
    r"""(?:atob|Buffer\.from)\(\s*["'`]([A-Za-z0-9+/=_-]{4,})["'`]""",
    re.IGNORECASE,
)
STANDALONE_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])(?<!==)([A-Za-z0-9+/_-]{24,}={0,2})(?![A-Za-z0-9+/=_-])"
)

MOJIBAKE_MARKERS = (
    "\u00e2\u0080\u0094",  # — (raw latin-1)
    "\u00e2\u20ac\u201d",  # — (WHATWG HTML5 cp1252 browser decoding of charset=latin-1)
    "\u00e2\u0080\u0093",  # –
    "\u00e2\u20ac\u201c",  # – (cp1252)
    "\u00e2\u0086\u0092",  # →
    "\u00e2\u2020\u2019",  # → (cp1252)
    "\u00e2\u0080\u009c",  # “
    "\u00e2\u20ac\u0153",  # “ (cp1252)
    "\u00e2\u0080\u009d",  # ”
    "\u00e2\u20ac\u009d",  # ” (cp1252)
    "\u00e2\u0080\u0099",  # ’
    "\u00e2\u20ac\u2122",  # ’ (cp1252)
    "\u00e2\u0080\u00a6",  # …
    "\u00e2\u20ac\u2026",  # … (cp1252)
    "\u00c3\u00a4",        # ä
    "\u00c3\u00b6",        # ö
    "\u00c3\u00bc",        # ü
    "\u00c3\u009f",        # ß
    "\u00c2\u00b7",        # ·
    "\u00e4\u00b8",        # CJK UTF-8 in Latin-1
    "\u00e9\u00ab",        # CJK UTF-8 in Latin-1
)

EXECUTABLE_JS_RE = re.compile(
    r"<\s*script\b|XMLHttpRequest\.prototype|navigator\.sendBeacon|window\.open\s*\(|document\.createElement\s*\(\s*['\"]iframe['\"]|fetch\s*\(|eval\s*\(|Function\s*\(",
    re.IGNORECASE,
)

ANTIBOT_HARNESS_RE = re.compile(
    r"awsc\.js|baxiaCommon\.js|x5sec|x5secdata|FAIL_SYS_USER_VALIDATE|RGV587_ERROR|__baxia__|getFYModule|_m_h5_tk|punish\?x5sec",
    re.IGNORECASE,
)

# Unicode Tag Block (U+E0000..U+E007F) invisible ASCII smuggling runs
UNICODE_TAG_RUN_RE = re.compile(r"[\U000e0001\U000e0020-\U000e007f]{4,}")


def unwrap_unicode_tag_smuggling(text: str) -> list[tuple[str, str]]:
    """Decode invisible Unicode Tag Block (U+E0020..U+E007E) ASCII-smuggled strings.

    Returns a list of `(raw_span, decoded_ascii)` tuples for each contiguous tag run
    yielding at least 4 printable ASCII characters.
    """
    if not text:
        return []
    results: list[tuple[str, str]] = []
    for m in UNICODE_TAG_RUN_RE.finditer(text):
        raw_span = m.group(0)
        decoded_chars = [
            chr(ord(ch) - 0xE0000)
            for ch in raw_span
            if 0xE0020 <= ord(ch) <= 0xE007E
        ]
        decoded = "".join(decoded_chars).strip()
        if len(decoded) >= 4:
            results.append((raw_span, decoded))
    return results


@dataclass
class DecodedArtifact:
    decode_depth: int
    transform_chain: str
    raw_sha256: str
    decoded_text: str
    source_span: str
    parent_index: int | None = None
    contains_executable_js: bool = False
    contains_antibot_harness: bool = False
    referenced_urls: list[str] = field(default_factory=list)


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8", errors="replace")
    return hashlib.sha256(data).hexdigest()


def normalize_encoding(text: str) -> tuple[str, bool, str]:
    """Repair UTF-8 byte sequences stored as Latin-1 codepoints while preserving original SHA-256."""
    if not text:
        return "", False, sha256_hex(b"")

    try:
        raw_bytes = text.encode("latin-1")
    except UnicodeEncodeError:
        raw_bytes = text.encode("utf-8", errors="replace")
    raw_digest = sha256_hex(raw_bytes)

    has_marker = any(m in text for m in MOJIBAKE_MARKERS) or bool(
        re.search(r"[\u00c2-\u00f4][\u0080-\u00bf]", text)
    )
    if not has_marker:
        return text, False, raw_digest

    for enc in ("latin-1", "cp1252"):
        try:
            candidate = text.encode(enc).decode("utf-8")
            if candidate != text:
                return candidate, True, raw_digest
        except (UnicodeEncodeError, UnicodeDecodeError):
            continue

    def _repair_chunk(match: re.Match[str]) -> str:
        chunk = match.group(0)
        for enc in ("latin-1", "cp1252"):
            try:
                return chunk.encode(enc).decode("utf-8")
            except (UnicodeEncodeError, UnicodeDecodeError):
                continue
        return chunk

    # Include CP1252 printable control-range mappings (€, ‚, ƒ, „, …, †, ‡, ˆ, ‰, Š, ‹, Œ, Ž, ‘, ’, “, ”, •, –, —, ˜, ™, š, ›, œ, ž, Ÿ)
    repaired = re.sub(
        r"[\u0080-\u00ff\u0152\u0153\u0160\u0161\u0178\u017d\u017e\u0192\u02c6\u02dc\u2013\u2014\u2018-\u201a\u201c-\u201e\u2020-\u2022\u2026\u2030\u2039\u203a\u20ac\u2122]{2,}",
        _repair_chunk,
        text,
    )
    return repaired, (repaired != text), raw_digest


def unwrap_percent_encoding(text: str, max_depth: int = 5) -> tuple[str, int, list[str]]:
    """Iteratively unquote percent-encoded strings up to `max_depth`."""
    current = text
    depth = 0
    steps: list[str] = []
    for d in range(1, max_depth + 1):
        if "%" not in current:
            break
        nxt = unquote(current)
        if nxt == current:
            break
        current = nxt
        depth = d
        steps.append(f"url_unquote_d{d}")
    return current, depth, steps


def _is_printable_utf8(
    decoded_bytes: bytes,
    min_printable_ratio: float = 0.85,
    min_bytes: int = 8,
    require_structure_under_16: bool = True,
) -> str | None:
    if not decoded_bytes or len(decoded_bytes) < min_bytes:
        return None
    try:
        text = decoded_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None

    printable = sum(1 for ch in text if ch.isprintable() or ch in ("\n", "\r", "\t"))
    ratio = printable / max(1, len(text))
    if ratio < min_printable_ratio:
        return None
    if require_structure_under_16 and len(text) < 16 and not any(c in text for c in " <>={}[]:;/\\\"'&?_-"):
        return None
    return text


def try_decode_base64_blob(candidate: str, *, explicit_carrier: bool = False) -> str | None:
    """Attempt standard or URL-safe Base64 decoding of a candidate token."""
    cleaned = unquote(candidate).strip()
    min_len = 4 if explicit_carrier else 16
    if len(cleaned) < min_len:
        return None
    if re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", cleaned):
        return None
    if "/" in cleaned and not any(ch in cleaned for ch in "+="):
        if re.fullmatch(r"[A-Za-z0-9/_-]+", cleaned) and cleaned.count("/") > 2:
            return None

    padded = cleaned + "=" * ((4 - len(cleaned) % 4) % 4)
    min_bytes = 3 if explicit_carrier else 8
    has_urlsafe = "-" in padded or "_" in padded
    has_std = "+" in padded or "/" in padded
    if has_urlsafe and has_std:
        return None
    candidate_b64 = padded.replace("-", "+").replace("_", "/") if has_urlsafe else padded
    try:
        raw = base64.b64decode(candidate_b64, validate=True)
        return _is_printable_utf8(
            raw,
            min_bytes=min_bytes,
            require_structure_under_16=not explicit_carrier,
        )
    except Exception:
        return None


LITERAL_URL_RE = re.compile(r"https?://[^\s\"'<>`)\]\[]+", re.IGNORECASE)
EMBEDDED_URL_RE = re.compile(r"(?<=[=?])https?://[^\s\"'<>`)\]\[\&#]+", re.IGNORECASE)
ENCODED_URL_RE = re.compile(
    r"https?(?:%3A%2F%2F|%253A%252F%252F|%25253A%25252F%25252F|%3A//|%253A//)"
    r"[^\s\"'<>`)\]\[\&#]+",
    re.IGNORECASE,
)
QUERY_CHUNK_RE = re.compile(r"[^\s\"'<>`)\]\[\&=#]+")


def _extract_urls_recursive(
    text: str,
    *,
    depth: int,
    cleaned: list[str],
    seen: set[str],
) -> None:
    def _add(raw_url: str) -> None:
        u = raw_url.rstrip(".,;:")
        if u and u not in seen:
            seen.add(u)
            cleaned.append(u)

    for m in LITERAL_URL_RE.findall(text):
        _add(m)
    for m in EMBEDDED_URL_RE.findall(text):
        _add(m)

    if depth >= 5 or "%" not in text:
        return

    candidates: list[str] = list(ENCODED_URL_RE.findall(text))
    for chunk in QUERY_CHUNK_RE.findall(text):
        if "%" in chunk and chunk not in candidates:
            candidates.append(chunk)

    for token in candidates:
        unquoted_tok, unq_depth, _ = unwrap_percent_encoding(token, max_depth=5)
        if unq_depth >= 1 and unquoted_tok != token:
            _extract_urls_recursive(unquoted_tok, depth=depth + 1, cleaned=cleaned, seen=seen)


def extract_urls_from_text(text: str) -> list[str]:
    """Extract literal and nested percent-encoded HTTP(S) URLs without bleeding outer params."""
    if not text:
        return []
    cleaned: list[str] = []
    seen: set[str] = set()
    _extract_urls_recursive(text, depth=0, cleaned=cleaned, seen=seen)
    return cleaned


_PERCENT_HEX_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_PERCENT_TOKEN_RE = re.compile(r"[^\s\"'<>`)\]\[]{8,}")
_MEANINGFUL_UNQUOTE_RE = re.compile(
    r"(?:https?://|data:[a-zA-Z0-9.+/-]+;base64,|<\s*script\b|base64/|webhook\.site|ntfy\.sh|httpbin\.org|httpbun\.com)",
    re.IGNORECASE,
)


def _is_meaningful_unquote(original: str, unquoted: str, depth: int) -> bool:
    """Return True when percent-unquoting reveals nested encoding, a new URL, or a carrier payload."""
    if depth >= 2:
        return True
    orig_hits = len(_MEANINGFUL_UNQUOTE_RE.findall(original))
    new_hits = len(_MEANINGFUL_UNQUOTE_RE.findall(unquoted))
    return new_hits > orig_hits


_BARE_SMUGGLED_DOMAIN_RE = re.compile(
    r"(?<![a-z0-9.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,8}[a-z]{2,24}(?:/[^\s\"'<>`)\]\[]*)?)\b",
    re.IGNORECASE,
)


def decode_recursive_payloads(
    text: str,
    max_b64_depth: int = 6,
    max_unquote_depth: int = 5,
) -> list[DecodedArtifact]:
    """Perform Latin-1/UTF-8 repair, token-scoped URL unquoting, and up to 6-layer recursive Base64 unpacking."""
    if not text:
        return []

    artifacts: list[DecodedArtifact] = []
    seen_hashes: set[str] = set()

    def _record_artifact(
        *,
        decode_depth: int,
        transform_chain: str,
        raw_sha256: str,
        decoded_text: str,
        source_span: str,
        parent_index: int | None,
        url_scan_text: str | None = None,
    ) -> int:
        idx = len(artifacts)
        artifacts.append(
            DecodedArtifact(
                decode_depth=decode_depth,
                transform_chain=transform_chain,
                raw_sha256=raw_sha256,
                decoded_text=decoded_text,
                source_span=source_span,
                parent_index=parent_index,
                contains_executable_js=bool(EXECUTABLE_JS_RE.search(decoded_text)),
                contains_antibot_harness=bool(ANTIBOT_HARNESS_RE.search(decoded_text)),
                referenced_urls=extract_urls_from_text(
                    url_scan_text if url_scan_text is not None else decoded_text
                ),
            )
        )
        return idx

    norm_text, was_repaired, norm_raw_sha = normalize_encoding(text)
    work_text = text
    base_chain_prefix = ""
    root_parent_idx: int | None = None
    depth_offset = 0

    if was_repaired and norm_text != text:
        seen_hashes.add(norm_raw_sha)
        root_parent_idx = _record_artifact(
            decode_depth=1,
            transform_chain="latin1_utf8_fix",
            raw_sha256=norm_raw_sha,
            decoded_text=norm_text,
            source_span=text[:180],
            parent_index=None,
            url_scan_text=norm_text,
        )
        work_text = norm_text
        base_chain_prefix = "latin1_utf8_fix"
        depth_offset = 1

    queue: list[tuple[str, int, str, int | None]] = []

    # Decode invisible Unicode Tag Block (U+E0000..U+E007F) ASCII smuggling runs
    # and feed decoded payloads back into the recursive queue.
    for raw_tag_span, decoded_tag_ascii in unwrap_unicode_tag_smuggling(work_text):
        tag_digest = sha256_hex(decoded_tag_ascii)
        if tag_digest in seen_hashes:
            continue
        seen_hashes.add(tag_digest)
        tag_chain = (
            f"{base_chain_prefix} -> unicode_tag_ascii_smuggling"
            if base_chain_prefix
            else "unicode_tag_ascii_smuggling"
        )
        tag_idx = _record_artifact(
            decode_depth=depth_offset + 1,
            transform_chain=tag_chain,
            raw_sha256=tag_digest,
            decoded_text=decoded_tag_ascii,
            source_span=raw_tag_span[:180],
            parent_index=root_parent_idx,
            url_scan_text=decoded_tag_ascii,
        )
        if not artifacts[tag_idx].referenced_urls:
            bare_domains = list(
                dict.fromkeys(
                    m.group(1).rstrip(".,;:")
                    for m in _BARE_SMUGGLED_DOMAIN_RE.finditer(decoded_tag_ascii)
                )
            )
            if bare_domains:
                artifacts[tag_idx].referenced_urls = bare_domains
        queue.append((decoded_tag_ascii, 0, tag_chain, tag_idx))

    if len(work_text) <= 1024:
        unquoted, unquote_depth, unquote_steps = unwrap_percent_encoding(
            work_text, max_depth=max_unquote_depth
        )
        unquote_chain = " -> ".join(unquote_steps) if unquote_steps else ""
        if base_chain_prefix and unquote_chain:
            unquote_chain = f"{base_chain_prefix} -> {unquote_chain}"
        elif base_chain_prefix:
            unquote_chain = base_chain_prefix

        queue_text = work_text
        queue_chain = base_chain_prefix
        queue_parent_idx = root_parent_idx

        if unquote_depth >= 1 and unquoted != work_text:
            if _is_meaningful_unquote(work_text, unquoted, unquote_depth):
                digest = sha256_hex(unquoted)
                seen_hashes.add(digest)
                queue_parent_idx = _record_artifact(
                    decode_depth=depth_offset + unquote_depth,
                    transform_chain=unquote_chain,
                    raw_sha256=digest,
                    decoded_text=unquoted,
                    source_span=work_text[:180],
                    parent_index=root_parent_idx,
                    url_scan_text=work_text,
                )
            queue_text = unquoted
            queue_chain = unquote_chain
        queue.append((queue_text, 0, queue_chain, queue_parent_idx))
    else:
        # Token-scoped percent unquoting prevents full-page `url_unquote_d1` clones (Gate G1)
        queue.append((work_text, 0, base_chain_prefix, root_parent_idx))
        if "%" in work_text:
            seen_tokens: set[str] = set()
            for tok_m in _PERCENT_TOKEN_RE.finditer(work_text):
                raw_tok = tok_m.group(0).rstrip(".,;:")
                if not raw_tok or raw_tok in seen_tokens or not _PERCENT_HEX_RE.search(raw_tok):
                    continue
                seen_tokens.add(raw_tok)
                unq_tok, tok_depth, tok_steps = unwrap_percent_encoding(
                    raw_tok, max_depth=max_unquote_depth
                )
                if tok_depth < 1 or unq_tok == raw_tok:
                    continue
                tok_chain = " -> ".join(tok_steps)
                if base_chain_prefix:
                    tok_chain = f"{base_chain_prefix} -> {tok_chain}"
                tok_parent_idx = root_parent_idx
                if _is_meaningful_unquote(raw_tok, unq_tok, tok_depth):
                    digest = sha256_hex(unq_tok)
                    if digest not in seen_hashes:
                        seen_hashes.add(digest)
                        tok_parent_idx = _record_artifact(
                            decode_depth=depth_offset + tok_depth,
                            transform_chain=tok_chain,
                            raw_sha256=digest,
                            decoded_text=unq_tok,
                            source_span=raw_tok[:180],
                            parent_index=root_parent_idx,
                            url_scan_text=raw_tok,
                        )
                queue.append((unq_tok, 0, tok_chain, tok_parent_idx))

    while queue:
        current_text, depth, chain_so_far, parent_idx = queue.pop(0)
        if depth >= max_b64_depth:
            continue

        candidates: list[tuple[str, str]] = []
        for m in HTTPBIN_BASE64_RE.finditer(current_text):
            candidates.append(("httpbin_carrier_b64", m.group(1)))
        for m in DATA_URI_BASE64_RE.finditer(current_text):
            candidates.append(("data_uri_b64", m.group(1)))
        for m in JS_ATOB_RE.finditer(current_text):
            candidates.append(("js_atob_b64", m.group(1)))
        for m in STANDALONE_B64_RE.finditer(current_text):
            candidates.append(("base64", m.group(1)))

        for kind, blob in candidates:
            decoded = try_decode_base64_blob(
                blob,
                explicit_carrier=(kind in ("httpbin_carrier_b64", "data_uri_b64", "js_atob_b64")),
            )
            if not decoded:
                continue
            next_depth = depth + 1
            step_label = f"{kind}_d{next_depth}"
            new_chain = f"{chain_so_far} -> {step_label}" if chain_so_far else step_label

            inner_unq, inner_u_depth, _ = unwrap_percent_encoding(decoded, max_depth=3)
            if inner_u_depth > 0 and inner_unq != decoded:
                decoded = inner_unq
                new_chain = f"{new_chain} -> url_unquote_d{inner_u_depth}"

            dec_norm, dec_repaired, _ = normalize_encoding(decoded)
            if dec_repaired and dec_norm != decoded:
                decoded = dec_norm
                new_chain = f"{new_chain} -> latin1_utf8_fix"

            digest = sha256_hex(decoded)
            if digest in seen_hashes:
                continue
            seen_hashes.add(digest)

            artifact_idx = _record_artifact(
                decode_depth=depth_offset + next_depth,
                transform_chain=new_chain,
                raw_sha256=digest,
                decoded_text=decoded,
                source_span=blob[:180],
                parent_index=parent_idx,
                url_scan_text=decoded,
            )
            queue.append((decoded, next_depth, new_chain, artifact_idx))

    return artifacts
