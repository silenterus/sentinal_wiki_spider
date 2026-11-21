"""MediaWiki Adapter (HTML Special:RecentChanges/AllPages/Templates + api.php Batch Harvester)."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from urllib.parse import parse_qsl, quote, unquote

from sentinal_wiki_spider.crawler.adapters.base import (
    AdapterExtractionResult,
    BaseWikiAdapter,
    ExtractedRevisionRecord,
    extract_html_timestamp_with_source,
    infer_wiki_page_kind,
    parse_timestamp_text,
)
from sentinal_wiki_spider.crawler.adapters.usemod_prowiki import (
    extract_sanitized_signoff_author,
    get_isolated_signoff_surface,
)
from sentinal_wiki_spider.crawler.extractor import WikiPageSnapshot
from sentinal_wiki_spider.crawler.frontier import (
    _BLOCKED_WIKI_UI_ACTIONS,
    _INLINE_WRITE_PAYLOAD_KEYS,
    safe_urlsplit,
)
from sentinal_wiki_spider.forensics.handle_sanitizer import sanitize_author_handle

MEDIAWIKI_RE = re.compile(
    r"(?:MediaWiki|Special:RecentChanges|Special:AllPages|publictestwiki\.com|uncyclopedia\.co|[?&]oldid=\d+|(?:/w)?/api\.php)",
    re.IGNORECASE,
)


def _resolve_mediawiki_paths(split_path: str, base_origin: str, mw_meta: dict) -> tuple[str, bool]:
    raw_sp = mw_meta.get("wgScriptPath") if isinstance(mw_meta, dict) else None
    if raw_sp is not None:
        script_path = str(raw_sp).rstrip("/")
        return f"{base_origin}{script_path}", not (script_path == "/w" or script_path.endswith("/w"))
    norm_path = re.sub(r"/{2,}", "/", split_path or "")
    if "/w/" in norm_path or norm_path == "/w" or norm_path.endswith("/w"):
        sub_prefix = norm_path.split("/w/", 1)[0] if "/w/" in norm_path else norm_path[:-2]
        return f"{base_origin}{sub_prefix.rstrip('/')}/w", False
    if norm_path.endswith(("/index.php", "/api.php")):
        inferred = norm_path.rsplit("/", 1)[0].rstrip("/")
        return f"{base_origin}{inferred}", not (inferred == "/w" or inferred.endswith("/w"))
    return f"{base_origin}/w", False


class MediaWikiAdapter(BaseWikiAdapter):
    name = "mediawiki"
    wiki_engine = "mediawiki"

    def matches(self, url: str, snapshot: WikiPageSnapshot, engine_hint: str | None = None) -> bool:
        if engine_hint == "mediawiki":
            return True
        return bool(
            MEDIAWIKI_RE.search(url)
            or MEDIAWIKI_RE.search(snapshot.raw_html[:10000])
            or snapshot.js_globals.get("mw")
        )

    def extract(self, snapshot: WikiPageSnapshot, engine_hint: str | None = None) -> AdapterExtractionResult:
        split = safe_urlsplit(snapshot.final_url)
        q_dict = dict(parse_qsl(split.query, keep_blank_values=True))
        mw_meta = snapshot.js_globals.get("mw") or {}
        raw_slug = split.path.replace("/wiki/", "").strip("/")
        if raw_slug.endswith(("index.php", "api.php")):
            raw_slug = ""
        q_list = (q_dict.get("list") or "").lower()
        q_meta = (q_dict.get("meta") or "").lower()
        default_slug = (
            "Special:RecentChanges"
            if q_list == "recentchanges"
            else (
                "Special:AllPages"
                if q_list == "allpages"
                else (
                    "Special:Log/delete"
                    if q_list == "logevents"
                    else ("Special:SiteInfo" if q_meta == "siteinfo" else "Main_Page")
                )
            )
        )
        page_slug = (
            str(mw_meta.get("wgPageName") or "")
            or q_dict.get("titles")
            or q_dict.get("title")
            or raw_slug
            or default_slug
        )
        page_kind = infer_wiki_page_kind(snapshot.final_url, page_slug)
        oldid = q_dict.get("oldid") or (
            str(mw_meta["wgRevisionId"]) if mw_meta.get("wgRevisionId") else None
        )

        base_origin = f"{split.scheme}://{split.netloc}"
        script_prefix, use_script_article = _resolve_mediawiki_paths(split.path, base_origin, mw_meta)

        def build_article_url(title: str) -> str:
            enc = quote(title, safe=":_")
            if use_script_article:
                return f"{script_prefix}/index.php?title={enc}"
            wiki_root = script_prefix[:-2] if script_prefix.endswith("/w") else base_origin
            return f"{wiki_root}/wiki/{enc}"

        def build_revisions_api_url(title: str) -> str:
            enc = quote(title, safe=":_")
            return (
                f"{script_prefix}/api.php?action=query&prop=revisions&titles={enc}"
                f"&rvprop=ids|timestamp|user|comment|content&rvlimit=50&rvdir=newer&format=json"
            )

        encoded_slug = quote(page_slug, safe=":_")
        priority_urls = [
            build_article_url("Special:RecentChanges"),
            build_article_url("Special:AllPages"),
            f"{script_prefix}/api.php?action=query&list=recentchanges&rcprop=title|ids|sizes|flags|user|timestamp|comment&rclimit=500&format=json",
            f"{script_prefix}/api.php?action=query&list=allpages&aplimit=50&format=json",
            f"{script_prefix}/api.php?action=query&list=logevents&letype=delete&leprop=title|user|timestamp|comment|ids&lelimit=200&format=json",
        ]
        if page_kind not in ("recent_changes", "page_index") and "api.php" not in snapshot.final_url.lower():
            priority_urls.append(f"{script_prefix}/index.php?title={encoded_slug}&action=history")
            priority_urls.append(build_revisions_api_url(page_slug))

        api_json = self.extract_json_payload(snapshot)
        is_listing_html = api_json is None and page_kind in ("recent_changes", "page_index")
        ignored_ns = ("special:", "help:", "user:", "user_talk:", "talk:", "file:", "mediawiki:", "category:")
        filtered_followups: list[str] = []
        for link in snapshot.discovered_links:
            lk_split = safe_urlsplit(link)
            lk_q = {k.lower(): v for k, v in parse_qsl(lk_split.query, keep_blank_values=True)}
            lk_act = (lk_q.get("action") or "").lower()
            lk_has_payload = any(
                k in _INLINE_WRITE_PAYLOAD_KEYS and len(v.strip()) > 0
                for k, v in lk_q.items()
            )
            low_link = link.lower()
            unq_low_link = unquote(low_link)
            is_api_help = (
                lk_act == "help" and "api.php" in unq_low_link
            ) or any(
                doc_ns in unq_low_link
                for doc_ns in ("special:apihelp", "spezial:api-hilfe", "spécial:apihelp", "special:apisandbox")
            )
            if (
                (not lk_has_payload and lk_act in _BLOCKED_WIKI_UI_ACTIONS)
                or is_api_help
                or any(
                    auth in unq_low_link
                    for auth in (
                        "special:userlogin",
                        "special:userlogout",
                        "special:createaccount",
                        "spezial:anmelden",
                        "spécial:connexion",
                        "spécial:se_connecter",
                        "служебная:вход",
                    )
                )
            ):
                continue
            filtered_followups.append(link)
            if any(
                k in link
                for k in (
                    "action=history",
                    "oldid=",
                    "Special:RecentChanges",
                    "Special:AllPages",
                    "Template:",
                    "api.php",
                )
            ):
                priority_urls.append(link)
            elif is_listing_html:
                if lk_split.netloc != split.netloc:
                    continue
                cand_slug = lk_q.get("title") or (
                    lk_split.path.replace("/wiki/", "").strip("/") if "/wiki/" in lk_split.path else ""
                )
                if cand_slug and not cand_slug.lower().startswith(ignored_ns):
                    priority_urls.append(link)
                    priority_urls.append(build_revisions_api_url(cand_slug))

        revisions: list[ExtractedRevisionRecord] = []

        if isinstance(api_json, dict) and ("api.php" in snapshot.final_url or "query" in api_json):
            try:
                query_obj = api_json.get("query") or {}
                for _pid, pdata in (query_obj.get("pages") or {}).items():
                    p_title = str(pdata.get("title") or page_slug)
                    parsed_api_revs: list[tuple[tuple[float, int, int], ExtractedRevisionRecord]] = []
                    for orig_idx, rv in enumerate(pdata.get("revisions") or []):
                        main_slot = rv.get("slots", {}).get("main", {}) if isinstance(rv.get("slots"), dict) else {}
                        has_content_key = (
                            ("*" in rv)
                            or ("content" in rv)
                            or ("*" in main_slot)
                            or ("content" in main_slot)
                        )
                        if "*" in rv:
                            content = rv.get("*")
                        elif "content" in rv:
                            content = rv.get("content")
                        elif "*" in main_slot:
                            content = main_slot.get("*")
                        else:
                            content = main_slot.get("content", "")
                        if not content and not has_content_key:
                            continue
                        user = str(rv.get("user") or "(mediawiki-editor)")
                        raw_revid = rv.get("revid")
                        revid_str = str(raw_revid) if raw_revid is not None else str(orig_idx + 1)
                        revid_sort = int(revid_str) if revid_str.isdigit() else (orig_idx + 1)
                        ts_str = rv.get("timestamp")
                        ts = parse_timestamp_text(str(ts_str)) if ts_str else None
                        ts_auth = ts is not None
                        if ts_str and ts is None:
                            ts = datetime.now(UTC)
                        ts_sort = ts.timestamp() if ts is not None else float("inf")
                        parsed_api_revs.append(
                            (
                                (ts_sort, revid_sort, orig_idx),
                                ExtractedRevisionRecord(
                                    page_slug=p_title,
                                    body_text=str(content or ""),
                                    author_handle=user,
                                    sequence_num=1,
                                    external_rev_id=f"revid-{revid_str}",
                                    revision_timestamp=ts,
                                    has_authoritative_timestamp=ts_auth,
                                ),
                            )
                        )
                    parsed_api_revs.sort(key=lambda item: item[0])
                    for seq_idx, (_key, rec) in enumerate(parsed_api_revs, 1):
                        rec.sequence_num = seq_idx
                        revisions.append(rec)

                for rc in query_obj.get("recentchanges") or []:
                    rc_title = str(rc.get("title") or "")
                    if rc_title:
                        priority_urls.append(build_article_url(rc_title))
                        priority_urls.append(build_revisions_api_url(rc_title))

                for ap in query_obj.get("allpages") or []:
                    ap_title = str(ap.get("title") or "")
                    if ap_title:
                        priority_urls.append(build_article_url(ap_title))
                        priority_urls.append(build_revisions_api_url(ap_title))

                # MediaWiki deletion-log harvester (preserves deleted Template:Nsifilter* /
                # swarm-artifact titles & comments even after wiki admins purge the pages)
                for ev_idx, ev in enumerate(query_obj.get("logevents") or [], 1):
                    if not isinstance(ev, dict):
                        continue
                    ev_action = str(ev.get("action") or "").strip().lower()
                    if ev_action and ev_action != "delete":
                        continue
                    ev_title = str(ev.get("title") or "").strip()
                    if not ev_title:
                        continue
                    ev_user = str(ev.get("user") or "(mediawiki-admin)").strip()
                    ev_comment = str(ev.get("comment") or "").strip()
                    ev_logid = ev.get("logid")
                    ev_ts_raw = ev.get("timestamp")
                    ev_ts = parse_timestamp_text(str(ev_ts_raw)) if ev_ts_raw else None
                    ev_ts_auth = ev_ts is not None
                    ev_body = f"[DELETED_PAGE_LOG] title={ev_title} user={ev_user}"
                    if ev_comment:
                        ev_body += f" comment={ev_comment}"
                    revisions.append(
                        ExtractedRevisionRecord(
                            page_slug=ev_title,
                            body_text=ev_body,
                            author_handle=ev_user,
                            sequence_num=ev_idx,
                            external_rev_id=f"logid-{ev_logid}" if ev_logid is not None else f"log-{ev_idx}",
                            revision_timestamp=ev_ts,
                            has_authoritative_timestamp=ev_ts_auth,
                            was_deleted_and_recreated=True,
                        )
                    )
            except Exception:
                pass

        if not revisions:
            mw_user = str(mw_meta.get("wgUserName") or "") if isinstance(mw_meta, dict) else ""
            html_ts, ts_auth = extract_html_timestamp_with_source(snapshot.raw_html, snapshot.visible_text)
            body_for_diff = (
                snapshot.isolated_wiki_prose or snapshot.content_text or snapshot.visible_text or snapshot.combined_text
            )
            signoff_surface = get_isolated_signoff_surface(snapshot)
            raw_author = q_dict.get("user") or mw_user or ""
            author = "(mediawiki-editor)"
            if raw_author:
                san, _, _ = sanitize_author_handle(raw_author)
                author = san or "(mediawiki-editor)"
            if author == "(mediawiki-editor)":
                m_attr = re.search(r"(?:Author|Editor|User):\s*([A-Za-z0-9_.-]{2,40})", signoff_surface)
                if m_attr:
                    san, _, _ = sanitize_author_handle(m_attr.group(1))
                    author = san or "(mediawiki-editor)"
                if author == "(mediawiki-editor)":
                    author = extract_sanitized_signoff_author(signoff_surface, fallback="(mediawiki-editor)")
            revisions = [
                ExtractedRevisionRecord(
                    page_slug=page_slug,
                    body_text=body_for_diff,
                    author_handle=author,
                    sequence_num=int(oldid) if (oldid and str(oldid).isdigit()) else None,
                    external_rev_id=f"oldid-{oldid}" if oldid else None,
                    revision_timestamp=html_ts,
                    has_authoritative_timestamp=ts_auth,
                )
            ]

        return AdapterExtractionResult(
            adapter_name=self.name,
            wiki_engine=self.wiki_engine,
            page_slug=page_slug,
            page_kind=page_kind,
            revisions=revisions,
            followup_urls=list(dict.fromkeys(filtered_followups)),
            priority_followup_urls=list(dict.fromkeys(priority_urls)),
        )
