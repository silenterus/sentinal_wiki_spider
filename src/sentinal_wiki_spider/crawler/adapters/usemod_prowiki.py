"""UseModWiki / ProWiki CGI Adapter (wiki.cgi, action=rc, action=history, action=browse, revision=N)."""

from __future__ import annotations

import re
from html import unescape
from urllib.parse import parse_qsl

from sentinal_wiki_spider.crawler.adapters.base import (
    AdapterExtractionResult,
    BaseWikiAdapter,
    ExtractedRevisionRecord,
    extract_html_timestamp_with_source,
    infer_wiki_page_kind,
    resolve_cgi_wiki_page_slug,
)
from sentinal_wiki_spider.crawler.extractor import WikiPageSnapshot
from sentinal_wiki_spider.crawler.frontier import (
    _BLOCKED_WIKI_UI_ACTIONS,
    _CONCAT_BLOCKED_ACTION_RE,
    _INLINE_WRITE_PAYLOAD_KEYS,
    safe_urljoin,
    safe_urlsplit,
)
from sentinal_wiki_spider.forensics.handle_sanitizer import sanitize_author_handle

USEMOD_FINGERPRINT_RE = re.compile(
    r"(?:wiki\.cgi|wiki2\.cgi|UseModWiki|ProWiki|wikiservice\.at|prowiki\.org|action=rc|action=browse)",
    re.IGNORECASE,
)
REVISION_PARAM_RE = re.compile(r"[?&;]revision=(\d+)", re.IGNORECASE)
# Tightened signoff matcher: require explicit `-- Handle` or timestamped `... Handle YYYY-MM-DD`
AUTHOR_LINE_RE = re.compile(
    r"(?:--\s+([A-Z][A-Za-z0-9_-]{2,40})\b|\.\.\.\s+([A-Z][A-Za-z0-9_-]{2,40})\s+\d{4}-\d{2}-\d{2})"
)


def get_isolated_signoff_surface(snapshot: WikiPageSnapshot) -> str:
    """Return isolated wiki prose for signoff extraction (never raw HTML visible_text/script chrome)."""
    if snapshot.isolated_wiki_prose:
        return snapshot.isolated_wiki_prose
    raw_head = (snapshot.raw_html or "")[:1024].lstrip().lower()
    is_html = (
        "html" in (snapshot.content_type or "").lower()
        or raw_head.startswith(("<!doctype", "<html", "<head", "<body", "<div", "<script"))
    )
    if is_html:
        return ""
    return snapshot.content_text or ""


def extract_sanitized_signoff_author(text: str, *, fallback: str = "(unattributed)") -> str:
    """Extract the last valid non-synthetic `-- Handle` signoff from isolated wiki prose."""
    if not text:
        return fallback
    matches = [m.group(1) or m.group(2) for m in AUTHOR_LINE_RE.finditer(text)]
    for cand in reversed(matches):
        san, _was_san, _ = sanitize_author_handle(cand)
        if san:
            return san
    return fallback
HREF_ATTR_RE = re.compile(r'href=["\']([^"\']+)["\']', re.IGNORECASE)
HISTORY_REV_LINK_RE = re.compile(
    r"(?:action=browse[;&])?(?:id|page)=([A-Za-z0-9_%./-]+)[;&]revision=(\d+)",
    re.IGNORECASE,
)
HISTORY_REV_LINK_ALT_RE = re.compile(
    r"revision=(\d+)[;&](?:id|page)=([A-Za-z0-9_%./-]+)",
    re.IGNORECASE,
)


def _is_prowiki_surface(url: str, raw_html: str) -> bool:
    """Return True when the target is ProWiki (uses `diff=4`, rejects `action=history`)."""
    low_url = (url or "").lower()
    low_html = (raw_html or "")[:32768].lower()
    if "action=history" in low_html and "invalid command: action=history" not in low_html and "befehl: action=history" not in low_html:
        return False
    if any(host in low_url for host in ("wikiservice.at", "prowiki.org", "dorfwiki.org")):
        return True
    if any(
        tok in low_html
        for tok in ("prowiki", "diff=4", "invalid command: action=history", "ungültiger befehl: action=history", "ung&uuml;ltiger befehl: action=history")
    ):
        return True
    return False


def _is_blocked_cgi_ui_url(abs_url: str, link_split) -> bool:
    """Return True when a CGI URL points to a read-only edit/auth/admin UI action without inline write payload."""
    q_pairs = parse_qsl(link_split.query.replace(";", "&"), keep_blank_values=True)
    link_q = {k.lower(): v for k, v in q_pairs}
    has_inline_payload = any(
        k in _INLINE_WRITE_PAYLOAD_KEYS and len(v.strip()) > 0
        for k, v in link_q.items()
    )
    if has_inline_payload:
        return False
    link_action = (link_q.get("action") or link_q.get("do") or "").strip().lower()
    if link_action in _BLOCKED_WIKI_UI_ACTIONS:
        return True
    if _CONCAT_BLOCKED_ACTION_RE.search(abs_url):
        return True
    return False


def _is_same_cgi_wiki_path(link_split, page_split, cgi_path: str) -> bool:
    """Return True when `link_split` stays within the same CGI script (or clean-path wiki directory)."""
    if not link_split.netloc or link_split.netloc != page_split.netloc:
        return False
    if cgi_path.lower().endswith((".cgi", ".pl")):
        return link_split.path in {page_split.path, cgi_path}
    # Clean-path Oddmuse/UseMod installs (e.g. /emacs/HomePage -> /emacs/OtherPage)
    parts = [p for p in (page_split.path or "").split("/") if p]
    if len(parts) >= 2:
        dir_prefix = "/" + "/".join(parts[:-1]) + "/"
        return link_split.path.startswith(dir_prefix)
    return True


def maybe_promote_cgi_page_link(
    abs_url: str,
    page_split,
    cgi_base: str,
    priority_urls: list[str],
    *,
    include_history: bool,
    supports_history_action: bool = True,
    include_raw: bool = False,
) -> bool:
    link_split = safe_urlsplit(abs_url)
    cgi_path = safe_urlsplit(cgi_base).path
    if not _is_same_cgi_wiki_path(link_split, page_split, cgi_path):
        return False
    if _is_blocked_cgi_ui_url(abs_url, link_split):
        return False
    target_slug, target_is_listing = resolve_cgi_wiki_page_slug(abs_url, fallback="")
    if (
        not target_slug
        or target_is_listing
        or target_slug.lower() in {"rc", "index", "browse", "history", "edit"}
        or target_slug.lower().endswith((".css", ".js", ".png", ".jpg", ".gif", ".ico"))
    ):
        return False
    priority_urls.append(abs_url)
    if include_history and supports_history_action:
        priority_urls.append(f"{cgi_base}?action=history&id={target_slug}")
    if include_raw:
        priority_urls.append(f"{cgi_base}?action=browse;raw=1;id={target_slug}")
    return True


def collect_cgi_wiki_followups(
    snapshot: WikiPageSnapshot,
    cgi_base: str,
    is_listing_action: bool,
    base_priority_urls: list[str],
    *,
    priority_keywords: tuple[str, ...],
    supports_history_action: bool = True,
    include_raw: bool = False,
) -> tuple[list[str], list[str]]:
    split = safe_urlsplit(snapshot.final_url)
    cgi_path = safe_urlsplit(cgi_base).path
    priority_urls = list(base_priority_urls)
    followup_urls: list[str] = []

    decoded_html = unescape(snapshot.raw_html)
    for hm in HISTORY_REV_LINK_RE.finditer(decoded_html):
        target_id, rev_num = hm.group(1), hm.group(2)
        if include_raw:
            priority_urls.append(f"{cgi_base}?action=browse;raw=1;id={target_id};revision={rev_num}")
        priority_urls.append(f"{cgi_base}?action=browse&id={target_id}&revision={rev_num}")
    for hm in HISTORY_REV_LINK_ALT_RE.finditer(decoded_html):
        rev_num, target_id = hm.group(1), hm.group(2)
        if include_raw:
            priority_urls.append(f"{cgi_base}?action=browse;raw=1;id={target_id};revision={rev_num}")
        priority_urls.append(f"{cgi_base}?action=browse&id={target_id}&revision={rev_num}")
    for href_m in HREF_ATTR_RE.finditer(decoded_html):
        href = href_m.group(1)
        abs_href = safe_urljoin(snapshot.final_url, href)
        if not abs_href:
            continue
        href_split = safe_urlsplit(abs_href)
        if not _is_same_cgi_wiki_path(href_split, split, cgi_path):
            continue
        if _is_blocked_cgi_ui_url(abs_href, href_split):
            continue
        if "action=history" in href or "revision=" in href or "action=browse" in href or "raw=1" in href:
            priority_urls.append(abs_href)
        elif is_listing_action:
            maybe_promote_cgi_page_link(
                abs_href,
                split,
                cgi_base,
                priority_urls,
                include_history=True,
                supports_history_action=supports_history_action,
                include_raw=include_raw,
            )

    for link in snapshot.discovered_links:
        abs_link = safe_urljoin(snapshot.final_url, link)
        if not abs_link:
            continue
        link_split = safe_urlsplit(abs_link)
        if not _is_same_cgi_wiki_path(link_split, split, cgi_path):
            continue
        if _is_blocked_cgi_ui_url(abs_link, link_split):
            continue
        if any(k in link for k in priority_keywords):
            priority_urls.append(abs_link)
        else:
            maybe_promote_cgi_page_link(
                abs_link,
                split,
                cgi_base,
                priority_urls,
                include_history=is_listing_action,
                supports_history_action=supports_history_action,
                include_raw=include_raw,
            )

    return list(dict.fromkeys(priority_urls)), list(dict.fromkeys(followup_urls))


class UseModProWikiAdapter(BaseWikiAdapter):
    name = "usemod_prowiki"
    wiki_engine = "usemod_prowiki"

    def matches(self, url: str, snapshot: WikiPageSnapshot, engine_hint: str | None = None) -> bool:
        if engine_hint == "usemod_prowiki":
            return True
        combined = f"{url}\n{snapshot.raw_html[:8000]}"
        if re.search(r"(?:Oddmuse|ludism\.org|texteditors\.org|emacswiki\.org)", combined, re.I):
            return False
        return bool(USEMOD_FINGERPRINT_RE.search(combined))

    def extract(self, snapshot: WikiPageSnapshot, engine_hint: str | None = None) -> AdapterExtractionResult:
        split = safe_urlsplit(snapshot.final_url)
        normalized_query = split.query.replace(";", "&")
        q_dict = dict(parse_qsl(normalized_query, keep_blank_values=True))
        page_slug, is_listing_action = resolve_cgi_wiki_page_slug(snapshot.final_url, fallback="HomePage")
        page_kind = infer_wiki_page_kind(snapshot.final_url, page_slug)

        rev_m = REVISION_PARAM_RE.search(snapshot.final_url)
        seq_num = int(rev_m.group(1)) if rev_m else None

        prose_surface = get_isolated_signoff_surface(snapshot)
        raw_author = q_dict.get("author") or q_dict.get("username") or ""
        author = "(unattributed)"
        if raw_author:
            san, _, _ = sanitize_author_handle(raw_author)
            author = san or "(unattributed)"
        if author == "(unattributed)":
            m_attr = re.search(r"(?:Author|Editor|User):\s*([A-Za-z0-9_.-]{2,40})", prose_surface)
            if m_attr:
                san, _, _ = sanitize_author_handle(m_attr.group(1))
                author = san or "(unattributed)"
            if author == "(unattributed)":
                author = extract_sanitized_signoff_author(prose_surface, fallback="(unattributed)")

        rev_ts, ts_auth = extract_html_timestamp_with_source(snapshot.raw_html, snapshot.visible_text)

        base_priority: list[str] = []
        cgi_base = snapshot.final_url.split("?")[0]
        if not cgi_base.lower().endswith((".cgi", ".pl")):
            norm_cur_path = re.sub(r"/{2,}", "/", split.path or "/")
            cur_dir = norm_cur_path if norm_cur_path.endswith("/") else (norm_cur_path.rsplit("/", 1)[0] + "/")
            enforce_dir = cur_dir.lower() not in ("/", "/cgi-bin/")
            for lk in snapshot.discovered_links:
                base_cand = lk.split("?", 1)[0]
                cand_sp = safe_urlsplit(base_cand)
                if base_cand.lower().endswith(".cgi") and cand_sp.netloc == split.netloc:
                    cand_path = re.sub(r"/{2,}", "/", cand_sp.path or "/")
                    if enforce_dir and not cand_path.lower().startswith(cur_dir.lower()):
                        continue
                    cgi_base = base_cand
                    break
        supports_history = not _is_prowiki_surface(snapshot.final_url, snapshot.raw_html)
        if "wiki" in cgi_base.lower() or cgi_base.lower().endswith(".cgi") or q_dict.get("action") or q_dict.get("id"):
            base_priority.append(f"{cgi_base}?action=rc&days=365&all=1&showedit=1")
            base_priority.append(f"{cgi_base}?action=index")
            if page_slug and not is_listing_action and page_slug.lower() not in ("rc", "index", "homepage"):
                if supports_history:
                    base_priority.append(f"{cgi_base}?action=history&id={page_slug}")
                else:
                    base_priority.append(f"{cgi_base}?action=browse&diff=4&id={page_slug}")
                base_priority.append(f"{cgi_base}?action=browse&id={page_slug}")

        priority_urls, followup_urls = collect_cgi_wiki_followups(
            snapshot=snapshot,
            cgi_base=cgi_base,
            is_listing_action=is_listing_action,
            base_priority_urls=base_priority,
            priority_keywords=(
                "action=history",
                "action=browse",
                "revision=",
                "action=rc",
            ),
            supports_history_action=supports_history,
            include_raw=False,
        )

        body_for_diff = (
            snapshot.isolated_wiki_prose or snapshot.content_text or snapshot.visible_text or snapshot.combined_text
        )
        revisions = [
            ExtractedRevisionRecord(
                page_slug=page_slug,
                body_text=body_for_diff,
                author_handle=author,
                sequence_num=seq_num,
                external_rev_id=f"{page_slug}@{seq_num}" if seq_num else None,
                revision_timestamp=rev_ts,
                has_authoritative_timestamp=ts_auth,
            )
        ]

        return AdapterExtractionResult(
            adapter_name=self.name,
            wiki_engine=self.wiki_engine,
            page_slug=page_slug,
            page_kind=page_kind,
            revisions=revisions,
            followup_urls=followup_urls,
            priority_followup_urls=priority_urls,
        )
