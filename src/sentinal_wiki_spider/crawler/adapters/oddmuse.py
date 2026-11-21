"""Oddmuse Wiki CGI Adapter (wiki.pl, action=rc, action=history, raw=1)."""

from __future__ import annotations

import re
from urllib.parse import parse_qsl

from sentinal_wiki_spider.crawler.adapters.base import (
    AdapterExtractionResult,
    BaseWikiAdapter,
    ExtractedRevisionRecord,
    extract_html_timestamp_with_source,
    infer_wiki_page_kind,
    resolve_cgi_wiki_page_slug,
)
from sentinal_wiki_spider.crawler.adapters.usemod_prowiki import (
    collect_cgi_wiki_followups,
    extract_sanitized_signoff_author,
    get_isolated_signoff_surface,
)
from sentinal_wiki_spider.crawler.extractor import WikiPageSnapshot
from sentinal_wiki_spider.crawler.frontier import safe_urlsplit
from sentinal_wiki_spider.forensics.handle_sanitizer import sanitize_author_handle

ODDMUSE_RE = re.compile(
    r"(?:Oddmuse|ludism\.org|texteditors\.org|emacswiki\.org|wiki\.pl|action=browse;id=|action=browse;raw=1)",
    re.IGNORECASE,
)
ODDMUSE_REV_RE = re.compile(r"[?&;]revision=(\d+)", re.IGNORECASE)


class OddmuseAdapter(BaseWikiAdapter):
    name = "oddmuse"
    wiki_engine = "oddmuse"

    def matches(self, url: str, snapshot: WikiPageSnapshot, engine_hint: str | None = None) -> bool:
        if engine_hint == "oddmuse":
            return True
        return bool(ODDMUSE_RE.search(url) or ODDMUSE_RE.search(snapshot.raw_html[:8000]))

    def extract(self, snapshot: WikiPageSnapshot, engine_hint: str | None = None) -> AdapterExtractionResult:
        split = safe_urlsplit(snapshot.final_url)
        norm_query = split.query.replace(";", "&")
        q_dict = dict(parse_qsl(norm_query, keep_blank_values=True))
        page_slug, is_listing_action = resolve_cgi_wiki_page_slug(snapshot.final_url, fallback="HomePage")
        page_kind = infer_wiki_page_kind(snapshot.final_url, page_slug)

        rev_m = ODDMUSE_REV_RE.search(snapshot.final_url)
        seq_num = int(rev_m.group(1)) if rev_m else None

        prose_surface = get_isolated_signoff_surface(snapshot)
        raw_author = q_dict.get("username") or q_dict.get("author") or ""
        author = "(oddmuse-editor)"
        if raw_author:
            san, _, _ = sanitize_author_handle(raw_author)
            author = san or "(oddmuse-editor)"
        if author == "(oddmuse-editor)":
            m_attr = re.search(r"(?:Author|Editor|User):\s*([A-Za-z0-9_.-]{2,40})", prose_surface)
            if m_attr:
                san, _, _ = sanitize_author_handle(m_attr.group(1))
                author = san or "(oddmuse-editor)"
            if author == "(oddmuse-editor)":
                author = extract_sanitized_signoff_author(prose_surface, fallback="(oddmuse-editor)")

        cgi_base = snapshot.final_url.split("?")[0]
        if not cgi_base.lower().endswith((".pl", ".cgi")):
            norm_cur_path = re.sub(r"/{2,}", "/", split.path or "/")
            cur_dir = norm_cur_path if norm_cur_path.endswith("/") else (norm_cur_path.rsplit("/", 1)[0] + "/")
            enforce_dir = cur_dir.lower() not in ("/", "/cgi-bin/")
            for lk in snapshot.discovered_links:
                base_cand = lk.split("?", 1)[0]
                cand_sp = safe_urlsplit(base_cand)
                if base_cand.lower().endswith(".pl") and cand_sp.netloc == split.netloc:
                    cand_path = re.sub(r"/{2,}", "/", cand_sp.path or "/")
                    if enforce_dir and not cand_path.lower().startswith(cur_dir.lower()):
                        continue
                    cgi_base = base_cand
                    break
        base_priority = [
            f"{cgi_base}?action=rc",
            f"{cgi_base}?action=index",
        ]
        if page_slug and not is_listing_action and page_slug.lower() not in ("rc", "index", "homepage"):
            base_priority.append(f"{cgi_base}?action=browse;raw=1;id={page_slug}")
            base_priority.append(f"{cgi_base}?action=history;id={page_slug}")

        priority_urls, followup_urls = collect_cgi_wiki_followups(
            snapshot=snapshot,
            cgi_base=cgi_base,
            is_listing_action=is_listing_action,
            base_priority_urls=base_priority,
            priority_keywords=("revision=", "action=rc", "raw=1", "action=browse", "action=history"),
            supports_history_action=True,
            include_raw=True,
        )

        rev_ts, ts_auth = extract_html_timestamp_with_source(snapshot.raw_html, snapshot.visible_text)
        body_for_diff = (
            snapshot.isolated_wiki_prose or snapshot.content_text or snapshot.visible_text or snapshot.combined_text
        )

        return AdapterExtractionResult(
            adapter_name=self.name,
            wiki_engine=self.wiki_engine,
            page_slug=page_slug,
            page_kind=page_kind,
            revisions=[
                ExtractedRevisionRecord(
                    page_slug=page_slug,
                    body_text=body_for_diff,
                    author_handle=author,
                    sequence_num=seq_num,
                    external_rev_id=f"{page_slug}@{seq_num}" if seq_num else None,
                    revision_timestamp=rev_ts,
                    has_authoritative_timestamp=ts_auth,
                )
            ],
            followup_urls=followup_urls,
            priority_followup_urls=priority_urls,
        )
