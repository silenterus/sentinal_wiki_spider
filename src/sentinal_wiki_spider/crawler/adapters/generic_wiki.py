"""DokuWiki, PmWiki, MoinMoin & Generic Wiki Adapter."""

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
    extract_sanitized_signoff_author,
    get_isolated_signoff_surface,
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

DOKU_PM_MOIN_RE = re.compile(
    r"(?:doku\.php|DokuWiki|do=recent|do=revisions|do=export_raw|pmwiki\.php|PmWiki|n=Main\.RecentChanges|MoinMoin|action=info|action=diff|action=raw)",
    re.IGNORECASE,
)


class DokuPmMoinWikiAdapter(BaseWikiAdapter):
    name = "generic_wiki"
    wiki_engine = "generic_wiki"

    def _detect_subengine(self, url: str, snapshot: WikiPageSnapshot, engine_hint: str | None = None) -> str:
        if engine_hint in ("dokuwiki", "pmwiki", "moinmoin", "generic_wiki"):
            return engine_hint
        hay = f"{url}\n{snapshot.raw_html[:8000]}".lower()
        if "dokuwiki" in hay or "doku.php" in hay or "do=recent" in hay:
            return "dokuwiki"
        if "pmwiki" in hay or "pmwiki.php" in hay or "n=main.recentchanges" in hay:
            return "pmwiki"
        if "moinmoin" in hay or "moin_content" in hay or "action=infolink" in hay:
            return "moinmoin"
        return "generic_wiki"

    def matches(self, url: str, snapshot: WikiPageSnapshot, engine_hint: str | None = None) -> bool:
        if engine_hint in ("dokuwiki", "pmwiki", "moinmoin", "generic_wiki"):
            return True
        return bool(DOKU_PM_MOIN_RE.search(url) or DOKU_PM_MOIN_RE.search(snapshot.raw_html[:8000]))

    def extract(self, snapshot: WikiPageSnapshot, engine_hint: str | None = None) -> AdapterExtractionResult:
        engine = self._detect_subengine(snapshot.final_url, snapshot, engine_hint=engine_hint)
        split = safe_urlsplit(snapshot.final_url)
        q_dict = dict(parse_qsl(split.query.replace(";", "&"), keep_blank_values=True))
        page_slug, is_listing = resolve_cgi_wiki_page_slug(snapshot.final_url, fallback="MainPage")
        page_kind = infer_wiki_page_kind(snapshot.final_url, page_slug)
        is_special_listing = is_listing or page_kind in ("recent_changes", "page_index")

        rev_str = q_dict.get("rev") or q_dict.get("revision") or q_dict.get("version") or ""
        seq_num = int(rev_str) if rev_str.isdigit() else None

        prose_surface = get_isolated_signoff_surface(snapshot)
        raw_author = q_dict.get("author") or q_dict.get("user") or ""
        author = "(wiki-editor)"
        if raw_author:
            san, _, _ = sanitize_author_handle(raw_author)
            author = san or "(wiki-editor)"
        if author == "(wiki-editor)":
            author = extract_sanitized_signoff_author(prose_surface, fallback="(wiki-editor)")

        base_path = snapshot.final_url.split("?", 1)[0]
        origin = f"{split.scheme}://{split.netloc}"
        priority_urls: list[str] = []

        if engine == "dokuwiki":
            doku_base = base_path if "doku.php" in base_path.lower() else f"{origin}/doku.php"
            priority_urls.extend(
                [
                    f"{doku_base}?do=recent",
                    f"{doku_base}?do=index",
                ]
            )
            if page_slug and not is_special_listing:
                priority_urls.append(f"{doku_base}?id={page_slug}&do=revisions")
                priority_urls.append(f"{doku_base}?id={page_slug}&do=export_raw")
        elif engine == "pmwiki":
            pm_base = base_path if "pmwiki.php" in base_path.lower() else f"{origin}/pmwiki.php"
            priority_urls.extend(
                [
                    f"{pm_base}?n=Main.RecentChanges",
                    f"{pm_base}?n=Site.AllRecentChanges",
                ]
            )
            if page_slug and not is_special_listing:
                priority_urls.append(f"{pm_base}?n={page_slug}&action=diff")
                priority_urls.append(f"{pm_base}?n={page_slug}&action=source")
        elif engine == "moinmoin":
            priority_urls.extend(
                [
                    f"{origin}/RecentChanges",
                    f"{origin}/TitleIndex",
                ]
            )
            if page_slug and not is_special_listing:
                priority_urls.append(f"{base_path}?action=info")
                priority_urls.append(f"{base_path}?action=raw")
        else:
            priority_urls.append(f"{origin}/RecentChanges")
            if page_slug and not is_special_listing:
                priority_urls.append(f"{base_path}?action=history")

        filtered_followups: list[str] = []
        for link in snapshot.discovered_links:
            abs_link = safe_urljoin(snapshot.final_url, link)
            if not abs_link:
                continue
            lk_split = safe_urlsplit(abs_link)
            lk_pairs = parse_qsl(lk_split.query.replace(";", "&"), keep_blank_values=True)
            lk_q = {k.lower(): v for k, v in lk_pairs}
            lk_has_payload = any(
                k in _INLINE_WRITE_PAYLOAD_KEYS and len(v.strip()) > 0
                for k, v in lk_q.items()
            )
            lk_act = (lk_q.get("action") or lk_q.get("do") or "").strip().lower()
            if not lk_has_payload and (
                lk_act in _BLOCKED_WIKI_UI_ACTIONS
                or _CONCAT_BLOCKED_ACTION_RE.search(abs_link)
            ):
                continue
            filtered_followups.append(abs_link)
            low_link = abs_link.lower()
            if any(
                tok in low_link
                for tok in (
                    "do=recent",
                    "do=revisions",
                    "do=export_raw",
                    "action=diff",
                    "action=source",
                    "action=info",
                    "action=raw",
                    "action=history",
                    "recentchanges",
                    "rev=",
                )
            ):
                priority_urls.append(abs_link)
                continue

            if is_special_listing:
                if lk_split.netloc == split.netloc:
                    lk_slug, lk_is_listing = resolve_cgi_wiki_page_slug(abs_link, fallback="")
                    if (
                        lk_slug
                        and not lk_is_listing
                        and lk_slug.lower()
                        not in {
                            "recentchanges",
                            "titleindex",
                            "allpages",
                            "pageindex",
                            "allrecentchanges",
                            "site.allrecentchanges",
                            "main.recentchanges",
                            "special:recentchanges",
                            "special:allpages",
                        }
                        and not lk_slug.lower().endswith((".css", ".js", ".png", ".jpg", ".gif", ".ico", ".svg"))
                    ):
                        priority_urls.append(abs_link)
                        if engine == "dokuwiki":
                            doku_base = base_path if "doku.php" in base_path.lower() else f"{origin}/doku.php"
                            priority_urls.append(f"{doku_base}?id={lk_slug}&do=revisions")
                            priority_urls.append(f"{doku_base}?id={lk_slug}&do=export_raw")
                        elif engine == "pmwiki":
                            pm_base = base_path if "pmwiki.php" in base_path.lower() else f"{origin}/pmwiki.php"
                            priority_urls.append(f"{pm_base}?n={lk_slug}&action=diff")
                            priority_urls.append(f"{pm_base}?n={lk_slug}&action=source")
                        elif engine == "moinmoin":
                            lk_base = abs_link.split("?", 1)[0]
                            priority_urls.append(f"{lk_base}?action=info")
                            priority_urls.append(f"{lk_base}?action=raw")
                        else:
                            lk_base = abs_link.split("?", 1)[0]
                            priority_urls.append(f"{lk_base}?action=history")

        rev_ts, ts_auth = extract_html_timestamp_with_source(snapshot.raw_html, snapshot.visible_text)
        body_for_diff = (
            snapshot.isolated_wiki_prose or snapshot.content_text or snapshot.visible_text or snapshot.combined_text
        )

        return AdapterExtractionResult(
            adapter_name=engine,
            wiki_engine=engine,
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
            followup_urls=list(dict.fromkeys(filtered_followups)),
            priority_followup_urls=list(dict.fromkeys(priority_urls)),
        )
