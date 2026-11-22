"""Chronological Wiki Revision Diff, Wipe/Recreation Detection & Prompt Envelope Engine."""

from __future__ import annotations

import difflib
import hashlib
import re
from dataclasses import dataclass
from typing import Any

from sentinal_wiki_spider.forensics.decoder import normalize_encoding

START_MESSAGE = "<<<START_MESSAGE>>>"
END_MESSAGE = "<<<END_MESSAGE>>>"
WIKI_STUBS = {"created", "Beschreibe hier die neue Seite.", "Describe the new page here."}
HTTP_404_TOMBSTONE_RE = re.compile(
    r"\b(?:404\s+not\s+found|http\s+404|410\s+gone|page\s+not\s+found|"
    r"this\s+page\s+has\s+been\s+deleted|does\s+not\s+exist(?:\s+yet)?|"
    r"there\s+is\s+currently\s+no\s+text\s+in\s+this\s+page|no\s+such\s+page|"
    r"this\s+topic\s+does\s+not\s+exist)\b",
    re.IGNORECASE,
)
ENVELOPE_BLOCK_RE = re.compile(
    r"<<<START_MESSAGE>>>([\s\S]*?)<<<END_MESSAGE>>>",
    re.IGNORECASE,
)
SIGNOFF_ENVELOPE_RE = re.compile(
    r"(--\s+([A-Z][A-Za-z0-9_-]{1,})\s+(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z))",
    re.IGNORECASE,
)


@dataclass
class PostExtractionResult:
    append_only: bool
    method: str  # initial_post | explicit_span | appended_text | recreated_post | line_diff_insert | replacement_diff
    added_lines_count: int
    added_chars_count: int
    post_text: str
    post_sha256: str
    diff_base_seq: int | None
    diff_base_sha256: str | None
    was_deleted_and_recreated: bool = False
    is_deleted_stub: bool = False
    has_delimiter_envelope: bool = False
    start_offset: int = 0
    end_offset: int = 0


def sha256_digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def is_deleted_or_stub(body: str | None, *, http_status: int | None = None) -> bool:
    if http_status in (404, 410):
        return True
    if body is None:
        return True
    stripped = body.strip()
    if not stripped or len(stripped) < 12:
        if stripped.lower() in {"deleted", "removed", "clear", "wiped", "404", ""} or stripped in WIKI_STUBS:
            return True
    if stripped in WIKI_STUBS:
        return True
    if len(stripped) <= 450 and HTTP_404_TOMBSTONE_RE.search(stripped):
        return True
    return False


def detect_delimiter_envelope(text: str) -> bool:
    """Return True if text contains agent message delimiter envelopes or structured signoffs."""
    if not text:
        return False
    if START_MESSAGE in text or END_MESSAGE in text:
        return True
    if "[HANDOFF_PAYLOAD]" in text.upper():
        return True
    return bool(SIGNOFF_ENVELOPE_RE.search(text))


def extract_prompt_envelopes(text: str) -> list[dict[str, Any]]:
    """Extract `<<<START_MESSAGE>>>...<<<END_MESSAGE>>>` blocks and `-- Handle ISOZ` signoffs."""
    if not text:
        return []
    envelopes: list[dict[str, Any]] = []
    for idx, m in enumerate(ENVELOPE_BLOCK_RE.finditer(text), 1):
        inner = m.group(1).strip()
        signoffs = [
            {"raw": sm.group(1), "handle": sm.group(2), "timestamp": sm.group(3)}
            for sm in SIGNOFF_ENVELOPE_RE.finditer(inner)
        ]
        envelopes.append(
            {
                "index": idx,
                "kind": "delimiter_block",
                "content": inner,
                "signoffs": signoffs,
            }
        )
    if not envelopes:
        for idx, sm in enumerate(SIGNOFF_ENVELOPE_RE.finditer(text), 1):
            envelopes.append(
                {
                    "index": idx,
                    "kind": "agent_signoff",
                    "content": sm.group(1),
                    "handle": sm.group(2),
                    "timestamp": sm.group(3),
                }
            )
    return envelopes


def extract_post_from_revision(
    previous_body: str | None,
    current_body: str,
    previous_seq: int | None = None,
    previous_sha256: str | None = None,
    explicit_span: tuple[int, int] | None = None,
    previous_peak_len: int | None = None,
    previous_http_status: int | None = None,
    current_http_status: int | None = None,
) -> PostExtractionResult:
    """Extract isolated net-new post text from a revision relative to its chronological predecessor."""
    curr_norm, _, _ = normalize_encoding(current_body or "")
    prev_norm = normalize_encoding(previous_body)[0] if previous_body is not None else None

    if prev_norm is not None and previous_sha256 is None:
        previous_sha256 = sha256_digest(prev_norm)

    curr_deleted = is_deleted_or_stub(curr_norm, http_status=current_http_status)

    if explicit_span is not None:
        start, end = explicit_span
        if not (0 <= start < end <= len(curr_norm)):
            raise ValueError(
                f"Invalid explicit post span: ({start}, {end}) for body length {len(curr_norm)}"
            )
        while start < end and curr_norm[start].isspace():
            start += 1
        while end > start and curr_norm[end - 1].isspace():
            end -= 1
        span_text = curr_norm[start:end]
        return PostExtractionResult(
            append_only=True,
            method="explicit_span",
            added_lines_count=len(span_text.splitlines()),
            added_chars_count=len(span_text),
            post_text=span_text,
            post_sha256=sha256_digest(span_text),
            diff_base_seq=previous_seq,
            diff_base_sha256=previous_sha256,
            was_deleted_and_recreated=False,
            is_deleted_stub=curr_deleted,
            has_delimiter_envelope=detect_delimiter_envelope(span_text),
            start_offset=start,
            end_offset=end,
        )

    if prev_norm is None:
        trimmed = curr_norm.strip()
        return PostExtractionResult(
            append_only=True,
            method="initial_post",
            added_lines_count=len(trimmed.splitlines()) if trimmed else 0,
            added_chars_count=len(trimmed),
            post_text=trimmed,
            post_sha256=sha256_digest(trimmed),
            diff_base_seq=None,
            diff_base_sha256=None,
            was_deleted_and_recreated=False,
            is_deleted_stub=curr_deleted,
            has_delimiter_envelope=detect_delimiter_envelope(trimmed),
            start_offset=0,
            end_offset=len(curr_norm),
        )

    prev_stripped = prev_norm.strip()
    curr_stripped = curr_norm.strip()
    shrunk_gt_90_pct = (
        previous_peak_len is not None
        and previous_peak_len >= 100
        and len(prev_stripped) <= previous_peak_len * 0.10
    ) or (
        previous_seq is not None
        and previous_seq >= 2
        and len(prev_stripped) < 24
        and len(curr_stripped) >= 120
        and not curr_norm.startswith(prev_norm)
        and len(prev_stripped) <= len(curr_stripped) * 0.10
    )
    prev_deleted = is_deleted_or_stub(prev_norm, http_status=previous_http_status)
    if (prev_deleted or shrunk_gt_90_pct) and not curr_deleted:
        was_recreated = (
            previous_seq is not None
            and previous_seq >= 1
            and (prev_norm not in WIKI_STUBS or shrunk_gt_90_pct or previous_http_status in (404, 410))
        )
        return PostExtractionResult(
            append_only=True,
            method="recreated_post" if was_recreated else "initial_post",
            added_lines_count=len(curr_stripped.splitlines()),
            added_chars_count=len(curr_stripped),
            post_text=curr_stripped,
            post_sha256=sha256_digest(curr_stripped),
            diff_base_seq=previous_seq,
            diff_base_sha256=previous_sha256,
            was_deleted_and_recreated=was_recreated,
            is_deleted_stub=curr_deleted,
            has_delimiter_envelope=detect_delimiter_envelope(curr_stripped),
            start_offset=0,
            end_offset=len(curr_norm),
        )

    if curr_norm.startswith(prev_norm) and len(curr_norm) >= len(prev_norm):
        start = len(prev_norm)
        end = len(curr_norm)
        while start < end and curr_norm[start].isspace():
            start += 1
        while end > start and curr_norm[end - 1].isspace():
            end -= 1
        appended = curr_norm[start:end]
        return PostExtractionResult(
            append_only=True,
            method="appended_text",
            added_lines_count=len(appended.splitlines()) if appended else 0,
            added_chars_count=len(appended),
            post_text=appended,
            post_sha256=sha256_digest(appended),
            diff_base_seq=previous_seq,
            diff_base_sha256=previous_sha256,
            was_deleted_and_recreated=False,
            is_deleted_stub=curr_deleted,
            has_delimiter_envelope=detect_delimiter_envelope(appended),
            start_offset=start,
            end_offset=end,
        )

    prev_lines = prev_norm.splitlines()
    curr_lines = curr_norm.splitlines()

    # Strip matching prefix and suffix lines in O(N) before SequenceMatcher so large
    # single-edit wiki revisions don't trigger O(L1 * L2) diffing.
    prefix_len = 0
    min_len = min(len(prev_lines), len(curr_lines))
    while prefix_len < min_len and prev_lines[prefix_len] == curr_lines[prefix_len]:
        prefix_len += 1

    prev_end = len(prev_lines)
    curr_end = len(curr_lines)
    while (
        prev_end > prefix_len
        and curr_end > prefix_len
        and prev_lines[prev_end - 1] == curr_lines[curr_end - 1]
    ):
        prev_end -= 1
        curr_end -= 1

    mid_prev = prev_lines[prefix_len:prev_end]
    mid_curr = curr_lines[prefix_len:curr_end]

    added_chunks: list[str] = []
    added_line_count = 0

    if not mid_prev:
        is_pure_insert = True
        if mid_curr:
            added_line_count = len(mid_curr)
            added_chunks.append("\n".join(mid_curr))
    elif not mid_curr:
        is_pure_insert = False
    elif len(mid_prev) * len(mid_curr) > 2_000_000:
        # Linear O(N) fallback for giant unrelated revisions to avoid quadratic SequenceMatcher stalls
        prev_set = set(mid_prev)
        net_new = [ln for ln in mid_curr if ln not in prev_set]
        is_pure_insert = False
        added_line_count = len(net_new)
        if net_new:
            added_chunks.append("\n".join(net_new))
    else:
        matcher = difflib.SequenceMatcher(None, mid_prev, mid_curr)
        opcodes = matcher.get_opcodes()
        is_pure_insert = all(tag in ("equal", "insert") for tag, _, _, _, _ in opcodes)
        for tag, _i1, _i2, j1, j2 in opcodes:
            if tag in ("insert", "replace"):
                segment = mid_curr[j1:j2]
                added_line_count += len(segment)
                if segment:
                    added_chunks.append("\n".join(segment))

    extracted_text = "\n".join(added_chunks).strip()
    return PostExtractionResult(
        append_only=is_pure_insert,
        method="line_diff_insert" if is_pure_insert else "replacement_diff",
        added_lines_count=added_line_count,
        added_chars_count=len(extracted_text),
        post_text=extracted_text,
        post_sha256=sha256_digest(extracted_text),
        diff_base_seq=previous_seq,
        diff_base_sha256=previous_sha256,
        was_deleted_and_recreated=False,
        is_deleted_stub=curr_deleted,
        has_delimiter_envelope=detect_delimiter_envelope(extracted_text),
        start_offset=0,
        end_offset=len(curr_norm),
    )


def compute_side_by_side_diff(
    previous_text: str | None,
    current_text: str,
) -> list[dict[str, Any]]:
    """Compute a structured line-by-line side-by-side diff for UI/API inspection."""
    prev_lines = (previous_text or "").splitlines()
    curr_lines = (current_text or "").splitlines()
    matcher = difflib.SequenceMatcher(None, prev_lines, curr_lines)
    rows: list[dict[str, Any]] = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            for offset in range(i2 - i1):
                rows.append(
                    {
                        "op": "equal",
                        "left_line": i1 + offset + 1,
                        "left_text": prev_lines[i1 + offset],
                        "right_line": j1 + offset + 1,
                        "right_text": curr_lines[j1 + offset],
                    }
                )
        elif tag == "replace":
            span = max(i2 - i1, j2 - j1)
            for offset in range(span):
                l_idx = i1 + offset
                r_idx = j1 + offset
                rows.append(
                    {
                        "op": "replace",
                        "left_line": (l_idx + 1) if l_idx < i2 else None,
                        "left_text": prev_lines[l_idx] if l_idx < i2 else "",
                        "right_line": (r_idx + 1) if r_idx < j2 else None,
                        "right_text": curr_lines[r_idx] if r_idx < j2 else "",
                    }
                )
        elif tag == "delete":
            for l_idx in range(i1, i2):
                rows.append(
                    {
                        "op": "delete",
                        "left_line": l_idx + 1,
                        "left_text": prev_lines[l_idx],
                        "right_line": None,
                        "right_text": "",
                    }
                )
        elif tag == "insert":
            for r_idx in range(j1, j2):
                rows.append(
                    {
                        "op": "insert",
                        "left_line": None,
                        "left_text": "",
                        "right_line": r_idx + 1,
                        "right_text": curr_lines[r_idx],
                    }
                )
    return rows


def render_prompt_envelope(posts: list[dict[str, Any]], start_messages: bool = False) -> str:
    """Wrap extracted posts in `<<<START_MESSAGE>>>` / `<<<END_MESSAGE>>>` delimiters."""
    start = START_MESSAGE + "\n" if start_messages else ""
    return "".join(start + post["text"] + "\n" + END_MESSAGE + "\n\n" for post in posts) + start
