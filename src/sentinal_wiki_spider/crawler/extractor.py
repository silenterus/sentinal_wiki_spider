"""Async httpx + selectolax & Selenium 4 + CDP WikiPageExtractor & JSON/Raw-Wikitext Fetcher."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

import httpx
from selectolax.lexbor import LexborHTMLParser as HTMLParser

from sentinal_wiki_spider.crawler.cdp_instrumentation import isolate_wiki_prose_offline
from sentinal_wiki_spider.crawler.frontier import canonicalize_url
from sentinal_wiki_spider.forensics.decoder import extract_urls_from_text
from sentinal_wiki_spider.validation_models import BrowserVerificationResult

_MW_CONFIG_KV_RE = re.compile(
    r"""["'](wgSiteName|wgPageName|wgTitle|wgRevisionId|wgCurRevisionId|wgUserName|wgAction|wgScriptPath|wgCanonicalSpecialPageName)["']\s*:\s*(null|true|false|\d+|"[^"]*"|'[^']*')"""
)
_HTML_COMMENT_RE = re.compile(r"<!--([\s\S]*?)-->")


@dataclass
class WikiPageSnapshot:
    """Lightweight async HTTP + selectolax snapshot of a wiki HTML, raw wikitext, or JSON page."""

    url: str
    final_url: str
    title: str
    http_status: int
    content_type: str
    headers: dict[str, str]
    raw_html: str
    visible_text: str
    content_text: str
    combined_text: str
    dom_sha256: str
    comments: list[str] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    templates: list[str] = field(default_factory=list)
    forms: list[dict[str, Any]] = field(default_factory=list)
    meta_tags: list[dict[str, str]] = field(default_factory=list)
    data_attributes: list[str] = field(default_factory=list)
    discovered_links: list[str] = field(default_factory=list)
    external_script_srcs: list[str] = field(default_factory=list)
    js_globals: dict[str, Any] = field(default_factory=dict)
    isolated_wiki_prose: str = ""
    wiki_container_selector: str | None = None
    browser_verification: BrowserVerificationResult | None = None


def _extract_mw_config(scripts: list[str], raw_html: str) -> dict[str, Any]:
    """Extract MediaWiki `mw.config` metadata from inline `<script>` blocks without executing JS."""
    mw_meta: dict[str, Any] = {}
    haystack = "\n".join(scripts) if scripts else raw_html[:65536]
    if "wg" not in haystack:
        return {}
    for m in _MW_CONFIG_KV_RE.finditer(haystack):
        key = m.group(1)
        raw_val = m.group(2).strip()
        if raw_val == "null":
            val: Any = None
        elif raw_val == "true":
            val = True
        elif raw_val == "false":
            val = False
        elif raw_val.isdigit():
            val = int(raw_val)
        else:
            val = raw_val[1:-1]
        mw_meta[key] = val
    return {"mw": mw_meta} if mw_meta else {}


def _extract_clean_text_from_tree(tree: HTMLParser) -> tuple[str, str]:
    """Extract `(visible_text, main_content_text)` from a parsed Lexbor HTML tree."""
    from sentinal_wiki_spider.crawler.cdp_instrumentation import extract_block_aware_text

    def _node_clean_text(raw_node: Any) -> str:
        node_html = raw_node.html or ""
        if not node_html:
            return ""
        frag_tree = HTMLParser(node_html)
        for s_node in frag_tree.css("script, style, noscript"):
            s_node.decompose()
        frag_root = frag_tree.body or frag_tree.root
        return extract_block_aware_text((frag_root.html if frag_root is not None else frag_tree.html) or "")

    # Prefer dedicated wiki article containers for cleaner chronological revision diffing
    content_selectors = (
        "#mw-content-text .mw-parser-output",
        "#mw-content-text",
        "#dokuwiki__content",
        "#wikitext",
        "#wiki-content",
        ".wiki-content",
        "#content",
        ".content",
        "main",
        "article",
    )
    content_text = ""
    for sel in content_selectors:
        node = tree.css_first(sel)
        if node is not None:
            txt = _node_clean_text(node)
            if txt:
                content_text = txt
                break

    # Block-aware body text extraction excluding <script> / <style> / <noscript> tags
    body_node = tree.body or tree.root
    visible_text = _node_clean_text(body_node) if body_node is not None else ""

    if not content_text:
        content_text = visible_text
    return visible_text, content_text


def build_snapshot_from_response(
    *,
    url: str,
    final_url: str,
    http_status: int,
    headers: dict[str, str],
    raw_text: str,
    wiki_engine: str = "unknown",
) -> WikiPageSnapshot:
    """Parse an HTTP response (HTML, raw wikitext, or api.php JSON) into a `WikiPageSnapshot`."""
    content_type = str(headers.get("content-type") or headers.get("Content-Type") or "").lower()
    stripped = (raw_text or "").lstrip()
    is_json_or_raw = (
        "application/json" in content_type
        or "text/plain" in content_type
        or "raw=1" in final_url.lower()
        or "action=raw" in final_url.lower()
        or "action=source" in final_url.lower()
        or "do=export_raw" in final_url.lower()
        or ("api.php" in final_url.lower() and stripped.startswith(("{", "[")))
    )

    if is_json_or_raw and not stripped.startswith(("<!doctype", "<html")):
        urls = extract_urls_from_text(raw_text)
        discovered: list[str] = []
        seen: set[str] = set()
        for u in urls:
            canon = canonicalize_url(u, base_url=final_url)
            if canon and canon not in seen:
                seen.add(canon)
                discovered.append(canon)
        dom_sha = hashlib.sha256((raw_text or "").encode("utf-8", errors="replace")).hexdigest()
        return WikiPageSnapshot(
            url=url,
            final_url=final_url,
            title="",
            http_status=http_status,
            content_type=content_type,
            headers=headers,
            raw_html=raw_text,
            visible_text=raw_text,
            content_text=raw_text,
            combined_text=raw_text,
            dom_sha256=dom_sha,
            discovered_links=discovered,
            isolated_wiki_prose=raw_text.strip(),
            wiki_container_selector="raw_wikitext",
        )

    title = ""
    comments = [c.strip()[:2000] for c in _HTML_COMMENT_RE.findall(raw_text or "") if c.strip()]
    scripts: list[str] = []
    external_script_srcs: list[str] = []
    templates: list[str] = []
    forms: list[dict[str, Any]] = []
    meta_tags: list[dict[str, str]] = []
    data_attributes: list[str] = []
    raw_links: list[str] = []
    visible_text = ""
    content_text = ""

    if raw_text and "<" in raw_text:
        try:
            tree = HTMLParser(raw_text)
            t_node = tree.css_first("title")
            if t_node:
                title = t_node.text(strip=True)[:1024]

            for m_node in tree.css("meta"):
                name = (
                    m_node.attributes.get("name")
                    or m_node.attributes.get("property")
                    or m_node.attributes.get("http-equiv")
                    or ""
                )
                content = m_node.attributes.get("content") or ""
                if name or content:
                    meta_tags.append({"name": name[:120], "content": content[:1000]})

            for s_node in tree.css("script"):
                src = (s_node.attributes.get("src") or "").strip()
                if src:
                    # Keep external JS assets out of crawlable discovered_links (Gate G2)
                    canon_src = canonicalize_url(src, base_url=final_url) or src
                    if canon_src not in external_script_srcs:
                        external_script_srcs.append(canon_src)
                code = (s_node.text(strip=False) or "").strip()
                if code:
                    scripts.append(code[:16000])

            for t_node in tree.css("template"):
                th = (t_node.html or "").strip()
                if th:
                    templates.append(th[:4000])

            for f_node in tree.css("form")[:40]:
                inputs = [
                    {
                        "name": inp.attributes.get("name") or "",
                        "type": (inp.attributes.get("type") or "text").lower(),
                        "value": (inp.attributes.get("value") or "")[:500],
                    }
                    for inp in f_node.css("input, select")[:30]
                ]
                textareas = [
                    {
                        "name": ta.attributes.get("name") or "text",
                        "value": (ta.text(strip=False) or "")[:4000],
                    }
                    for ta in f_node.css("textarea")[:10]
                ]
                forms.append(
                    {
                        "action": f_node.attributes.get("action") or final_url,
                        "method": (f_node.attributes.get("method") or "GET").upper(),
                        "inputs": inputs,
                        "textareas": textareas,
                    }
                )

            # Query only navigable link tags (exclude <link> stylesheets/icons and <img> assets)
            for el in tree.css("a, iframe, frame")[:250]:
                href = el.attributes.get("href") or el.attributes.get("src") or ""
                if href and not href.strip().startswith(("#", "javascript:", "mailto:")):
                    raw_links.append(href.strip())

            for el in tree.css("[data-url], [data-target], [data-href], input[type='hidden']")[:100]:
                for ak, av in el.attributes.items():
                    if av and ak.startswith("data-"):
                        data_attributes.append(f"{ak}={av[:500]}")
                        if av.startswith(("http://", "https://")):
                            raw_links.append(av)
                if el.tag == "input" and (el.attributes.get("type") or "").lower() == "hidden":
                    hn = el.attributes.get("name") or el.attributes.get("id") or "hidden"
                    hv = (el.attributes.get("value") or "").strip()
                    if hv:
                        data_attributes.append(f"hidden-input[{hn}]={hv[:500]}")

            visible_text, content_text = _extract_clean_text_from_tree(tree)
        except Exception:
            visible_text = raw_text
            content_text = raw_text
    else:
        visible_text = raw_text
        content_text = raw_text

    wiki_container_selector, isolated_wiki_prose = isolate_wiki_prose_offline(
        raw_text, wiki_engine=wiki_engine
    )

    js_globals = _extract_mw_config(scripts, raw_text)
    meta_text = "\n".join(f"meta[{m['name']}]={m['content']}" for m in meta_tags if m.get("content"))
    form_text = "\n".join(
        f"form[{fm['method']} {fm['action']}]={json.dumps(fm, ensure_ascii=False)}"
        for fm in forms
    )
    combined_sections = [
        visible_text,
        "\n".join(comments),
        "\n".join(templates),
        meta_text,
        "\n".join(data_attributes),
        "\n".join(scripts),
        form_text,
    ]
    combined_text = "\n\n".join(s for s in combined_sections if s and s.strip())
    raw_links.extend(extract_urls_from_text(isolated_wiki_prose or content_text or visible_text))

    discovered_links: list[str] = []
    seen_links: set[str] = set()
    for link in raw_links:
        canon = canonicalize_url(str(link).strip(), base_url=final_url)
        if canon and canon not in seen_links:
            seen_links.add(canon)
            discovered_links.append(canon)

    dom_sha256 = hashlib.sha256(
        (raw_text + "\n" + combined_text).encode("utf-8", errors="replace")
    ).hexdigest()

    return WikiPageSnapshot(
        url=url,
        final_url=final_url,
        title=title,
        http_status=http_status,
        content_type=content_type,
        headers=headers,
        raw_html=raw_text,
        visible_text=visible_text,
        content_text=isolated_wiki_prose or content_text,
        combined_text=combined_text,
        dom_sha256=dom_sha256,
        comments=comments,
        scripts=scripts,
        templates=templates,
        forms=forms,
        meta_tags=meta_tags,
        data_attributes=data_attributes,
        discovered_links=discovered_links,
        external_script_srcs=external_script_srcs,
        js_globals=js_globals,
        isolated_wiki_prose=isolated_wiki_prose,
        wiki_container_selector=wiki_container_selector,
    )


class AsyncWikiPageExtractor:
    """Fast asynchronous HTTP + selectolax wiki page, wikitext, and JSON API extractor."""

    def __init__(self, client: httpx.AsyncClient):
        self.client = client

    async def fetch_snapshot(self, url: str, *, wiki_engine: str = "unknown") -> WikiPageSnapshot:
        resp = await self.client.get(
            url,
            headers={"User-Agent": "SentinalWikiSpider/0.2 (+forensic-wiki-crawler)"},
        )
        hdrs = {str(k).lower(): str(v) for k, v in resp.headers.items()}
        return build_snapshot_from_response(
            url=url,
            final_url=str(resp.url),
            http_status=int(resp.status_code),
            headers=hdrs,
            raw_text=resp.text or "",
            wiki_engine=wiki_engine,
        )
