"""Base Wiki Adapter Interface, Timestamp Parsers & Slug/Kind Resolution."""

from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html import unescape
from typing import Any
from urllib.parse import parse_qsl

from selectolax.lexbor import LexborHTMLParser as HTMLParser

from sentinal_wiki_spider.crawler.extractor import WikiPageSnapshot
from sentinal_wiki_spider.crawler.frontier import safe_urlsplit

_ISO_TS_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?)?(?:Z|[+-]\d{2}:?\d{2}|\s*UTC)?)",
    re.IGNORECASE,
)
_TIME_ATTR_RE = re.compile(r'<time\b[^>]*\bdatetime=["\']([^"\']+)["\']', re.IGNORECASE)
_MW_TEXT_TS_RE = re.compile(
    r"(?:\b\d{2}:\d{2},\s+\d{1,2}\s+[A-Za-z]+\s+\d{4}\b|\b\d{1,2}\s+[A-Za-z]+\s+\d{4},\s+at\s+\d{2}:\d{2}\b)",
    re.IGNORECASE,
)
_WIKI_ACTION_SLUGS = {
    "rc": "RecentChanges",
    "recentchanges": "RecentChanges",
    "recent": "RecentChanges",
    "index": "PageIndex",
    "allpages": "PageIndex",
}
_ALLOWED_JSON_PREFIXES = {"", "pretty-print", "pretty-print json"}


def extract_json_from_snapshot(snapshot: WikiPageSnapshot) -> Any | None:
    """Extract a standalone JSON object/array from an `api.php` or JSON response."""
    candidates: list[str] = []
    if snapshot.raw_html and "<pre" in snapshot.raw_html.lower():
        try:
            tree = HTMLParser(snapshot.raw_html)
            for pre in tree.css("pre"):
                pre_txt = pre.text(strip=False).strip()
                if pre_txt:
                    candidates.append(pre_txt)
        except Exception:
            pass
    if snapshot.raw_html:
        candidates.append(snapshot.raw_html)
    if snapshot.visible_text and snapshot.visible_text != snapshot.raw_html:
        candidates.append(snapshot.visible_text)

    decoder = json.JSONDecoder()
    for raw_surface in candidates:
        stripped = raw_surface.lstrip()
        if not stripped:
            continue
        brace_idx = stripped.find("{")
        bracket_idx = stripped.find("[")
        indices = [i for i in (brace_idx, bracket_idx) if i >= 0]
        if not indices:
            continue
        start_idx = min(indices)
        prefix = stripped[:start_idx].strip().lower()
        if prefix not in _ALLOWED_JSON_PREFIXES:
            continue
        try:
            obj, end_idx = decoder.raw_decode(stripped, start_idx)
        except json.JSONDecodeError:
            continue
        remainder = stripped[end_idx:].lstrip()
        if not remainder:
            return obj
    return None


def parse_timestamp_text(raw: str | None) -> datetime | None:
    """Parse ISO-8601 or wiki date strings into timezone-aware UTC `datetime`."""
    if not raw:
        return None
    cleaned = re.sub(r"\s+", " ", unescape(str(raw)).strip())
    if not cleaned:
        return None

    iso_candidate = cleaned
    if iso_candidate.upper().endswith(" UTC"):
        iso_candidate = iso_candidate[:-4].strip() + "+00:00"
    elif iso_candidate.endswith("Z"):
        iso_candidate = iso_candidate[:-1] + "+00:00"

    try:
        dt = datetime.fromisoformat(iso_candidate)
        return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    except ValueError:
        pass

    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%d",
        "%H:%M, %d %B %Y",
        "%d %B %Y, at %H:%M",
        "%d %b %Y %H:%M",
    ):
        try:
            dt = datetime.strptime(cleaned, fmt)
            return dt.replace(tzinfo=UTC)
        except ValueError:
            continue
    return None


def extract_html_timestamp_with_source(
    raw_html: str, combined_text: str = ""
) -> tuple[datetime | None, bool]:
    """Extract earliest `<time datetime=...>` (authoritative) or ISO/wiki body timestamp."""
    for m in _TIME_ATTR_RE.finditer(raw_html or ""):
        dt = parse_timestamp_text(m.group(1))
        if dt is not None:
            return dt, True

    for surface in (combined_text or "", raw_html or ""):
        for m in _ISO_TS_RE.finditer(surface):
            dt = parse_timestamp_text(m.group(1))
            if dt is not None:
                return dt, False
        for m in _MW_TEXT_TS_RE.finditer(surface):
            dt = parse_timestamp_text(m.group(0))
            if dt is not None:
                return dt, False
    return None, False


def extract_html_timestamp(raw_html: str, combined_text: str = "") -> datetime | None:
    """Extract earliest `<time datetime=...>` or ISO/wiki timestamp from page content."""
    dt, _ = extract_html_timestamp_with_source(raw_html, combined_text)
    return dt


def resolve_cgi_wiki_page_slug(url: str, fallback: str = "HomePage") -> tuple[str, bool]:
    """Resolve UseMod/Oddmuse CGI `page_slug` and whether URL targets a special listing action."""
    split = safe_urlsplit(url)
    pairs = parse_qsl(split.query.replace(";", "&"), keep_blank_values=True)
    q_dict = dict(pairs)
    explicit_id = q_dict.get("id") or q_dict.get("page") or q_dict.get("title") or q_dict.get("n")
    if explicit_id:
        return explicit_id, False

    action = (q_dict.get("action") or q_dict.get("do") or "").strip().lower()
    if action in _WIKI_ACTION_SLUGS:
        return _WIKI_ACTION_SLUGS[action], True

    bare_slug = ""
    if split.query and "=" not in split.query:
        bare_slug = split.query
    else:
        bare_slug = next(
            (
                k
                for k, v in pairs
                if v == "" and k and k.lower() not in {"action", "do", "raw", "all", "showedit"}
            ),
            "",
        )
    path_leaf = split.path.strip("/").split("/")[-1]
    if path_leaf.lower() in {"wiki.cgi", "wiki2.cgi", "wiki.pl", "doku.php", "pmwiki.php", "index.php"}:
        path_leaf = ""
    return (bare_slug or path_leaf or fallback), False


def infer_wiki_page_kind(url: str, page_slug: str) -> str:
    """Classify URL/slug into `recent_changes | page_index | history | revision | template | article`."""
    low_u = url.lower()
    low_s = page_slug.lower()
    if "template:" in low_s or "template:" in low_u or "template%3a" in low_u:
        return "template"
    if (
        "action=rc" in low_u
        or "do=recent" in low_u
        or "list=recentchanges" in low_u
        or "special:recentchanges" in low_u
        or "recentchanges" in low_s
    ):
        return "recent_changes"
    if (
        "action=index" in low_u
        or "do=index" in low_u
        or "list=allpages" in low_u
        or "special:allpages" in low_u
        or "pageindex" in low_s
        or "allpages" in low_s
        or "titleindex" in low_s
    ):
        return "page_index"
    if (
        "action=history" in low_u
        or "do=revisions" in low_u
        or "action=info" in low_u
        or "action=diff" in low_u
        or "list=logevents" in low_u
        or "special:log" in low_u
        or "special:log" in low_s
    ):
        return "history"
    if "revision=" in low_u or "oldid=" in low_u or "rev=" in low_u or "prop=revisions" in low_u:
        return "revision"
    return "article"


@dataclass
class ExtractedRevisionRecord:
    page_slug: str
    body_text: str
    author_handle: str = "(unattributed)"
    sequence_num: int | None = None
    external_rev_id: str | None = None
    revision_timestamp: datetime | None = None
    has_authoritative_timestamp: bool = False
    was_deleted_and_recreated: bool = False


@dataclass
class AdapterExtractionResult:
    adapter_name: str
    wiki_engine: str
    page_slug: str
    page_kind: str
    revisions: list[ExtractedRevisionRecord] = field(default_factory=list)
    followup_urls: list[str] = field(default_factory=list)
    priority_followup_urls: list[str] = field(default_factory=list)


class BaseWikiAdapter(ABC):
    name: str = "generic_wiki"
    wiki_engine: str = "generic_wiki"

    def extract_json_payload(self, snapshot: WikiPageSnapshot) -> Any | None:
        return extract_json_from_snapshot(snapshot)

    @abstractmethod
    def matches(self, url: str, snapshot: WikiPageSnapshot, engine_hint: str | None = None) -> bool:
        """Return True if this adapter handles the given wiki URL or snapshot."""

    @abstractmethod
    def extract(self, snapshot: WikiPageSnapshot, engine_hint: str | None = None) -> AdapterExtractionResult:
        """Extract wiki revisions, page metadata, and priority follow-up URLs."""
