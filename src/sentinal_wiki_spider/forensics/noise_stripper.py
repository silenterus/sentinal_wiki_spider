"""Stage 6 Boilerplate Stripper, Net-New Diff Extractor & ±400-char Focused Context Slicer."""

from __future__ import annotations

import difflib
import re

from selectolax.lexbor import LexborHTMLParser

from sentinal_wiki_spider.validation_models import NormalizedFinding, NormalizedRevision

_COOKIE_BANNER_RE = re.compile(
    r"(?:We use cookies|Diese Website verwendet Cookies|Accept all cookies|Alle Cookies akzeptieren|Cookie-Einstellungen)[^\n]*",
    re.IGNORECASE,
)
_INLINE_CSS_BLOCK_RE = re.compile(r"(?<![.#a-zA-Z0-9_-])[.#a-zA-Z0-9_-]{1,128}[ \t]*\{[^{}]{10,400}\}")
_SVG_PATH_RE = re.compile(r"\bd=[\"']M[0-9.,\sZzLlHhVvCcSsQqTtAa-]+[\"']", re.IGNORECASE)
_ENVELOPE_BLOCK_RE = re.compile(r"<<<START_MESSAGE>>>[\s\S]*?<<<END_MESSAGE>>>")
_SIGNOFF_LINE_RE = re.compile(r"--\s+[A-Z][A-Za-z0-9_-]{2,}\s+202[3-9]-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z?")


def strip_boilerplate(text: str) -> str:
    """Remove HTML tags, inline CSS/SVG paths, cookie banners, and excessive whitespace."""
    if not text:
        return ""
    cleaned = text
    if re.search(r"<\s*(?:html|body|div|p|span|script|style|svg|nav|header|footer|link|meta)\b", cleaned[:4000], re.I):
        tree = LexborHTMLParser(cleaned)
        for node in tree.css("script, style, noscript, svg, nav, header, footer, link"):
            node.decompose()
        cleaned = tree.text(separator="\n", strip=False)

    cleaned = _SVG_PATH_RE.sub("", cleaned)
    cleaned = _COOKIE_BANNER_RE.sub("", cleaned)
    if cleaned.count("{") > 6 and ":" in cleaned and ";" in cleaned:
        cleaned = _INLINE_CSS_BLOCK_RE.sub("", cleaned)

    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in cleaned.splitlines()]
    joined = "\n".join(lines)
    joined = re.sub(r"\n{3,}", "\n\n", joined)
    return joined.strip()


def compute_net_new_diff(previous_prose: str, current_prose: str) -> str:
    """Extract only net-new added or modified lines between consecutive chronological revisions."""
    prev_clean = strip_boilerplate(previous_prose)
    curr_clean = strip_boilerplate(current_prose)
    if not prev_clean:
        return curr_clean
    if curr_clean == prev_clean:
        return ""
    if curr_clean.startswith(prev_clean):
        return curr_clean[len(prev_clean) :].strip()

    prev_lines = prev_clean.splitlines()
    curr_lines = curr_clean.splitlines()
    added: list[str] = []
    sm = difflib.SequenceMatcher(None, prev_lines, curr_lines)
    for tag, _i1, _i2, j1, j2 in sm.get_opcodes():
        if tag in ("insert", "replace"):
            added.extend(curr_lines[j1:j2])
    return "\n".join(added).strip()


def _extract_enclosing_envelope_or_signed_post(text: str, match_pos: int) -> str:
    """If match lies inside a <<<START_MESSAGE>>>...<<<END_MESSAGE>>> block or `-- Handle ISO-8601Z` paragraph,
    return that complete clean block verbatim."""
    if not text:
        return ""
    for m in _ENVELOPE_BLOCK_RE.finditer(text):
        if m.start() <= match_pos <= m.end():
            return m.group(0).strip()

    paragraphs = re.split(r"\n{2,}", text)
    offset = 0
    for para in paragraphs:
        end = offset + len(para)
        if offset <= match_pos <= end + 2 and _SIGNOFF_LINE_RE.search(para):
            return para.strip()
        offset = end + 2
    return ""


def extract_clean_evidence_for_finding(
    finding: NormalizedFinding,
    revision: NormalizedRevision,
    *,
    formatted_carrier_texts: list[str] | None = None,
    slice_radius: int = 400,
    max_chars: int = 2400,
) -> tuple[str, str, str]:
    """Extract `(matched_token, focused_context_slice, enclosing_envelope_or_post)` with zero boilerplate."""
    token = ""
    if finding.sig_result and finding.sig_result.matched_token:
        token = finding.sig_result.matched_token
    elif finding.raw.evidence_metadata.get("matched_token"):
        token = str(finding.raw.evidence_metadata["matched_token"])
    elif finding.raw.matched_snippet:
        token = finding.raw.matched_snippet[:160]

    candidate_sources: list[str] = []
    if revision.isolated_wiki_prose:
        candidate_sources.append(strip_boilerplate(revision.isolated_wiki_prose))
    for ct in formatted_carrier_texts or []:
        if ct:
            candidate_sources.append(ct)
    if not candidate_sources and revision.extracted_post_text and not finding.hard_rejected:
        candidate_sources.append(strip_boilerplate(revision.extracted_post_text))

    focused = ""
    envelope = ""
    for src in candidate_sources:
        if not src:
            continue
        pos = -1
        if token:
            pos = src.lower().find(token.lower())
            if pos < 0:
                first_piece = token.split(",")[0].strip()
                if len(first_piece) >= 3:
                    pos = src.lower().find(first_piece.lower())
        if pos >= 0:
            start = max(0, pos - slice_radius)
            end = min(len(src), pos + len(token) + slice_radius)
            prefix = "..." if start > 0 else ""
            suffix = "..." if end < len(src) else ""
            focused = f"{prefix}{src[start:end].strip()}{suffix}"
            envelope = _extract_enclosing_envelope_or_signed_post(src, pos)
            break

    if not focused:
        if candidate_sources:
            src0 = candidate_sources[0]
            focused = src0[: min(len(src0), slice_radius * 2)].strip()
            if len(src0) > slice_radius * 2:
                focused += "..."
        elif finding.raw.matched_snippet:
            focused = strip_boilerplate(finding.raw.matched_snippet)[: min(500, max_chars)]

    if len(focused) > max_chars:
        focused = focused[:max_chars].rstrip() + "..."
    if len(envelope) > max_chars:
        envelope = envelope[:max_chars].rstrip() + "..."

    finding.clean_matched_token = token[:200]
    finding.focused_context_slice = focused
    finding.enclosing_envelope_or_post = envelope
    return finding.clean_matched_token, focused, envelope
