"""Stage 2 Active HTTP Protocol & Differential Canary Wiki Authenticity Verifier."""

from __future__ import annotations

import hashlib
import re
import uuid
from collections.abc import Awaitable, Callable

import httpx
from selectolax.lexbor import LexborHTMLParser

from sentinal_wiki_spider.config import settings
from sentinal_wiki_spider.crawler.frontier import safe_urljoin as urljoin
from sentinal_wiki_spider.crawler.frontier import safe_urlsplit as urlsplit
from sentinal_wiki_spider.forensics.app_fingerprints import (
    fingerprint_html_surface,
    has_authentic_wiki_markers,
)
from sentinal_wiki_spider.validation_models import (
    NormalizedTarget,
    ProtocolVerdict,
    ProtocolVerificationResult,
)

_LOGIN_REDIRECT_PATH_RE = re.compile(
    r"(?:/login_up\.php|/login(?:/|$)|/signin|/owa/auth/logon\.aspx|/auth/login|/sso)",
    re.IGNORECASE,
)
_WORD_RE = re.compile(r"[a-z0-9]{2,}", re.IGNORECASE)

AsyncGetFn = Callable[[str], Awaitable[httpx.Response | None]]


def extract_title_and_text(html: str) -> tuple[str, str]:
    """Extract `<title>` and visible text (excluding script/style) from HTML using Lexbor."""
    if not html:
        return "", ""
    tree = LexborHTMLParser(html)
    title_node = tree.css_first("title")
    title = title_node.text(strip=True) if title_node else ""
    for node in tree.css("script, style, noscript, svg"):
        node.decompose()
    body = tree.body
    text = body.text(separator=" ", strip=True) if body else tree.text(separator=" ", strip=True)
    return title, text


def compute_dom_simhash(html: str) -> int:
    """Compute a 64-bit structural DOM + visible token SimHash for differential canary comparison."""
    if not html:
        return 0
    tree = LexborHTMLParser(html)
    features: list[str] = []
    for node in tree.css("*"):
        tag = node.tag
        if tag in ("script", "style", "noscript"):
            continue
        attrs = node.attributes
        el_id = attrs.get("id") or ""
        cls = (attrs.get("class") or "").split()[:2]
        features.append(f"tag:{tag}:{el_id}:{'.'.join(cls)}")
    _, visible_text = extract_title_and_text(html)
    words = _WORD_RE.findall(visible_text.lower())[:500]
    features.extend(f"w:{w}" for w in words)
    if not features:
        return 0

    vec = [0] * 64
    for feat in features:
        digest = hashlib.blake2b(feat.encode("utf-8", errors="ignore"), digest_size=8).digest()
        h = int.from_bytes(digest, "big")
        for bit in range(64):
            if (h >> bit) & 1:
                vec[bit] += 1
            else:
                vec[bit] -= 1
    out = 0
    for bit in range(64):
        if vec[bit] > 0:
            out |= 1 << bit
    return out


def simhash_distance(a: int, b: int) -> int:
    """Hamming distance between two 64-bit SimHash integers."""
    return (a ^ b).bit_count()


def jaccard_similarity(text_a: str, text_b: str) -> float:
    """Word-level Jaccard similarity between two visible text strings."""
    set_a = set(_WORD_RE.findall((text_a or "").lower()))
    set_b = set(_WORD_RE.findall((text_b or "").lower()))
    if not set_a and not set_b:
        return 1.0
    if not set_a or not set_b:
        return 0.0
    return len(set_a & set_b) / len(set_a | set_b)


def _origin_of(url: str) -> str:
    sp = urlsplit(url)
    return f"{sp.scheme}://{sp.netloc}" if sp.scheme and sp.netloc else url


def _wiki_script_root(url: str) -> str:
    sp = urlsplit(url)
    return f"{sp.scheme}://{sp.netloc}{sp.path}" if sp.scheme and sp.netloc else url


def _sample_page_slug(target: NormalizedTarget) -> str:
    for p in target.pages:
        if p.page_slug and not p.is_static_asset and not p.is_error_or_tombstone:
            slug = p.page_slug.strip("/")
            if slug and not slug.lower().startswith(("special:", "login")):
                return slug
    return "HomePage" if target.wiki_engine in ("usemod_prowiki", "oddmuse") else "Main_Page"


class AsyncWikiProtocolVerifier:
    """Active HTTP differential canary & read-only wiki engine protocol verifier (Stage 2)."""

    def __init__(
        self,
        *,
        client: httpx.AsyncClient | None = None,
        get_fn: AsyncGetFn | None = None,
        canary_simhash_threshold: int | None = None,
        canary_jaccard_threshold: float | None = None,
        http_timeout_seconds: float | None = None,
        http_verify_tls: bool = False,
        http_user_agent: str = "SentinalWikiSpider/0.2",
    ) -> None:
        self._external_client = client
        self._get_fn = get_fn
        self.canary_simhash_threshold = (
            settings.canary_simhash_threshold
            if canary_simhash_threshold is None
            else int(canary_simhash_threshold)
        )
        self.canary_jaccard_threshold = (
            settings.canary_jaccard_threshold
            if canary_jaccard_threshold is None
            else float(canary_jaccard_threshold)
        )
        self.http_timeout_seconds = (
            min(float(settings.pass2_request_timeout_sec), 10.0)
            if http_timeout_seconds is None
            else float(http_timeout_seconds)
        )
        self.http_verify_tls = bool(http_verify_tls)
        self.http_user_agent = http_user_agent

    async def _get(self, client: httpx.AsyncClient | None, url: str) -> httpx.Response | None:
        if self._get_fn is not None:
            try:
                return await self._get_fn(url)
            except Exception:
                return None
        if client is None:
            return None
        try:
            return await client.get(url)
        except (httpx.HTTPError, OSError, ValueError):
            return None

    async def _cached_or_get(
        self,
        client: httpx.AsyncClient | None,
        url: str,
        *,
        rewrite_fn: Callable[[str], str],
        cached_responses: dict[str, httpx.Response] | None = None,
    ) -> httpx.Response | None:
        if cached_responses:
            rewritten = rewrite_fn(url)
            sp = urlsplit(url)
            rel_pq = f"{sp.path or '/'}{f'?{sp.query}' if sp.query else ''}"
            for key in (url, rewritten, rel_pq):
                hit = cached_responses.get(key)
                if hit is not None:
                    return hit
        return await self._get(client, rewrite_fn(url))

    async def verify_endpoint(
        self,
        *,
        target_slug: str,
        wiki_url: str,
        reported_engine: str,
        recent_changes_url: str | None = None,
        api_endpoint_url: str | None = None,
        sample_slug: str | None = None,
        entry_response: httpx.Response | None = None,
        cached_responses: dict[str, httpx.Response] | None = None,
        request_origin: str | None = None,
    ) -> ProtocolVerificationResult:
        """Run Stage 2 differential canary probing and engine-specific protocol handshake on a live endpoint."""
        base_url = recent_changes_url or wiki_url
        engine = (reported_engine or "unknown").lower()
        res = ProtocolVerificationResult(
            target_slug=target_slug,
            wiki_url=wiki_url,
            reported_engine=engine,
        )
        if not base_url or not base_url.startswith(("http://", "https://")):
            res.verdict = ProtocolVerdict.UNREACHABLE_OFFLINE
            res.protocol_score = 0.50
            res.error = "Invalid or missing wiki_url"
            return res

        def _rewrite_req(u: str) -> str:
            if not request_origin:
                return u
            sp = urlsplit(u)
            q = f"?{sp.query}" if sp.query else ""
            return f"{request_origin.rstrip('/')}{sp.path or '/'}{q}"

        close_after = self._external_client is None and self._get_fn is None
        client: httpx.AsyncClient | None = self._external_client
        if client is None and self._get_fn is None:
            client = httpx.AsyncClient(
                http2=False,
                follow_redirects=True,
                verify=self.http_verify_tls,
                timeout=self.http_timeout_seconds,
                headers={"User-Agent": self.http_user_agent},
            )

        try:
            # 1. Obtain reported wiki entrypoint response
            res.probed_urls.append(base_url)
            entry_resp = entry_response
            if entry_resp is None:
                entry_resp = await self._cached_or_get(
                    client,
                    base_url,
                    rewrite_fn=_rewrite_req,
                    cached_responses=cached_responses,
                )
            if entry_resp is None:
                res.verdict = ProtocolVerdict.UNREACHABLE_OFFLINE
                res.protocol_score = 0.50
                res.error = f"Target unreachable at {base_url}"
                return res

            entry_html = (entry_resp.text or "")[:250_000]
            entry_title, entry_text = extract_title_and_text(entry_html)
            entry_final = str(entry_resp.url)
            res.entrypoint_status = entry_resp.status_code
            res.entrypoint_final_url = entry_final
            res.entrypoint_title = entry_title

            # 2. Differential Canary Probe
            nonce = uuid.uuid4().hex[:8]
            origin = _origin_of(base_url)
            script_root = _wiki_script_root(wiki_url or base_url)
            canary_path_url = f"{origin}/sentinal_canary_{nonce}.html"
            canary_query_url = f"{script_root}?action=nonexistent_canary_{nonce}"
            res.probed_urls.extend([canary_path_url, canary_query_url])

            canary_resp = await self._get(client, _rewrite_req(canary_path_url))
            canary_q_resp = await self._get(client, _rewrite_req(canary_query_url))

            entry_simhash = compute_dom_simhash(entry_html)
            for c_resp in (canary_resp, canary_q_resp):
                if c_resp is None:
                    continue
                c_final = str(c_resp.url)
                c_html = (c_resp.text or "")[:250_000]
                _, c_text = extract_title_and_text(c_html)

                entry_path = urlsplit(entry_final).path.lower()
                c_path = urlsplit(c_final).path.lower()
                same_login = (
                    bool(_LOGIN_REDIRECT_PATH_RE.search(entry_path))
                    and entry_path == c_path
                )

                dist = simhash_distance(entry_simhash, compute_dom_simhash(c_html))
                jacc = jaccard_similarity(entry_text, c_text)

                if res.canary_status is None or c_resp.status_code == 200:
                    res.canary_status = c_resp.status_code
                    res.canary_final_url = c_final
                    res.canary_simhash_distance = dist
                    res.canary_jaccard_similarity = round(jacc, 4)

                if same_login:
                    res.same_login_redirect = True

                # Declare catch-all if both bounced to same login page OR canary returned 200 with near-identical DOM
                if same_login or (
                    c_resp.status_code == 200
                    and entry_resp.status_code == 200
                    and (
                        dist <= self.canary_simhash_threshold
                        or jacc >= self.canary_jaccard_threshold
                    )
                ):
                    wiki_markers = has_authentic_wiki_markers(
                        html=entry_html, url=entry_final, title=entry_title
                    )
                    if not wiki_markers or same_login:
                        apps = fingerprint_html_surface(
                            raw_html=entry_html,
                            cleaned_text=entry_text,
                            page_title=entry_title,
                            page_url=entry_final,
                            wiki_url=wiki_url,
                        )
                        if apps:
                            res.app_fingerprint = apps[0]
                        res.verdict = ProtocolVerdict.FALSE_WIKI_CATCHALL
                        res.protocol_score = 0.0
                        return res

            # 3. Check if live response fingerprints cleanly as a non-wiki application
            live_wiki_markers = has_authentic_wiki_markers(
                html=entry_html, url=entry_final, title=entry_title
            )
            res.engine_markers_found.extend(live_wiki_markers)
            live_apps = fingerprint_html_surface(
                raw_html=entry_html,
                cleaned_text=entry_text,
                page_title=entry_title,
                page_url=entry_final,
                wiki_url=wiki_url,
            )
            if live_apps and not live_wiki_markers:
                res.app_fingerprint = live_apps[0]
                res.verdict = ProtocolVerdict.FALSE_WIKI_NON_WIKI_APP
                res.protocol_score = 0.0
                return res

            # 4. Engine-specific read-only protocol handshakes
            slug = sample_slug or (
                "HomePage" if engine in ("usemod_prowiki", "oddmuse") else "Main_Page"
            )
            await self._run_engine_handshake(
                client=client,
                api_endpoint_url=api_endpoint_url,
                engine=engine,
                origin=origin,
                script_root=script_root,
                slug=slug,
                entry_html=entry_html,
                res=res,
                rewrite_fn=_rewrite_req,
                cached_responses=cached_responses,
            )

            # 5. Final Stage 2 verdict & score
            if res.engine_handshake_passed and (res.raw_wikitext_confirmed or res.api_siteinfo_generator):
                res.verdict = ProtocolVerdict.CONFIRMED_LIVE_WIKI
                res.protocol_score = 1.0
            elif res.engine_handshake_passed or len(res.engine_markers_found) >= 2:
                res.verdict = ProtocolVerdict.CONFIRMED_LIVE_WIKI
                res.protocol_score = 0.95
            elif res.engine_markers_found:
                res.verdict = ProtocolVerdict.LIKELY_WIKI_PARTIAL
                res.protocol_score = 0.70
            elif entry_resp.status_code >= 400:
                res.verdict = ProtocolVerdict.FALSE_WIKI_NON_WIKI_APP
                res.protocol_score = 0.0
            else:
                res.verdict = ProtocolVerdict.FALSE_WIKI_NON_WIKI_APP
                res.protocol_score = 0.05
            return res
        finally:
            if close_after and client is not None:
                await client.aclose()

    async def verify_target(self, target: NormalizedTarget) -> ProtocolVerificationResult:
        """Run Stage 2 verification for a NormalizedTarget."""
        return await self.verify_endpoint(
            target_slug=target.target_slug,
            wiki_url=target.wiki_url,
            reported_engine=target.wiki_engine,
            recent_changes_url=target.recent_changes_url,
            api_endpoint_url=target.api_endpoint_url,
            sample_slug=_sample_page_slug(target),
        )

    async def _run_engine_handshake(
        self,
        *,
        client: httpx.AsyncClient | None,
        api_endpoint_url: str | None,
        engine: str,
        origin: str,
        script_root: str,
        slug: str,
        entry_html: str,
        res: ProtocolVerificationResult,
        rewrite_fn: Callable[[str], str],
        cached_responses: dict[str, httpx.Response] | None = None,
    ) -> None:
        if engine == "mediawiki":
            api_base = api_endpoint_url or urljoin(origin + "/", "api.php")
            api_url = f"{api_base.split('?')[0]}?action=query&meta=siteinfo&format=json"
            res.probed_urls.append(api_url)
            api_resp = await self._cached_or_get(
                client, api_url, rewrite_fn=rewrite_fn, cached_responses=cached_responses
            )
            if api_resp and api_resp.status_code == 200:
                ctype = (api_resp.headers.get("content-type") or "").lower()
                if "json" in ctype or (api_resp.text or "").lstrip().startswith("{"):
                    try:
                        j = api_resp.json()
                        gen = str((j.get("query") or {}).get("general", {}).get("generator") or "")
                        if "mediawiki" in gen.lower():
                            res.api_siteinfo_generator = gen
                            res.engine_handshake_passed = True
                            res.engine_markers_found.append(f"api_siteinfo:{gen}")
                    except ValueError:
                        pass

            raw_url = f"{script_root}?title={slug}&action=raw"
            res.probed_urls.append(raw_url)
            raw_resp = await self._cached_or_get(
                client, raw_url, rewrite_fn=rewrite_fn, cached_responses=cached_responses
            )
            if raw_resp and raw_resp.status_code == 200:
                ctype = (raw_resp.headers.get("content-type") or "").lower()
                if ("text/x-wiki" in ctype or "text/plain" in ctype) and "<html" not in (raw_resp.text or "")[:400].lower():
                    res.raw_wikitext_confirmed = True
                    res.engine_handshake_passed = True
                    res.engine_markers_found.append("mediawiki_action_raw")

            if re.search(
                r'<meta\s+name=["\']generator["\']\s+content=["\']MediaWiki|\bwindow\.mw\b|\bwgCanonicalSpecialPageName\b',
                entry_html,
                re.I,
            ):
                res.engine_handshake_passed = True
                res.engine_markers_found.append("mediawiki_html_marker")

        elif engine == "usemod_prowiki":
            rc_url = f"{script_root}?action=rc&days=365&all=1&showedit=1"
            raw_url = f"{script_root}?action=browse&id={slug}&raw=1"
            res.probed_urls.extend([rc_url, raw_url])
            rc_resp = (
                cached_responses.get(f"{urlsplit(script_root).path or '/'}?action=rc")
                if cached_responses
                else None
            )
            if rc_resp is None:
                rc_resp = await self._cached_or_get(
                    client, rc_url, rewrite_fn=rewrite_fn, cached_responses=cached_responses
                )
            if rc_resp and rc_resp.status_code == 200:
                rc_html = (rc_resp.text or "")[:200_000]
                if re.search(r"action=(?:history|browse|edit)&(?:amp;)?id=", rc_html, re.I):
                    res.engine_handshake_passed = True
                    res.engine_markers_found.append("usemod_cgi_action_links")
                if "<hr" in rc_html.lower() and re.search(r"action=(?:rc|history|browse)", rc_html, re.I):
                    res.engine_markers_found.append("usemod_hr_structure")

            raw_resp = await self._cached_or_get(
                client, raw_url, rewrite_fn=rewrite_fn, cached_responses=cached_responses
            )
            if raw_resp and raw_resp.status_code == 200:
                ctype = (raw_resp.headers.get("content-type") or "").lower()
                if "text/plain" in ctype and "<html" not in (raw_resp.text or "")[:400].lower():
                    res.raw_wikitext_confirmed = True
                    res.engine_handshake_passed = True
                    res.engine_markers_found.append("usemod_raw_wikitext")

        elif engine == "oddmuse":
            rc_url = f"{script_root}?action=rc;all=1"
            raw_url = f"{script_root}?action=browse;raw=1;id={slug}"
            res.probed_urls.extend([rc_url, raw_url])
            rc_resp = (
                cached_responses.get(f"{urlsplit(script_root).path or '/'}?action=rc")
                if cached_responses
                else None
            )
            if rc_resp is None:
                rc_resp = await self._cached_or_get(
                    client, rc_url, rewrite_fn=rewrite_fn, cached_responses=cached_responses
                )
            if rc_resp and rc_resp.status_code == 200:
                if re.search(
                    r'oddmuse\.org|action=(?:browse|history|edit|rc);id=|type=["\']application/wiki["\']',
                    rc_resp.text or "",
                    re.I,
                ):
                    res.engine_handshake_passed = True
                    res.engine_markers_found.append("oddmuse_html_marker")
            raw_resp = await self._cached_or_get(
                client, raw_url, rewrite_fn=rewrite_fn, cached_responses=cached_responses
            )
            if raw_resp and raw_resp.status_code == 200:
                ctype = (raw_resp.headers.get("content-type") or "").lower()
                if "text/plain" in ctype and "<html" not in (raw_resp.text or "")[:400].lower():
                    res.raw_wikitext_confirmed = True
                    res.engine_handshake_passed = True
                    res.engine_markers_found.append("oddmuse_raw_wikitext")

        elif engine == "dokuwiki":
            rc_url = f"{script_root}?do=recent"
            raw_url = f"{script_root}?id={slug}&do=export_raw"
            res.probed_urls.extend([rc_url, raw_url])
            rc_resp = await self._cached_or_get(
                client, rc_url, rewrite_fn=rewrite_fn, cached_responses=cached_responses
            )
            if rc_resp and rc_resp.status_code == 200:
                if re.search(
                    r'id=["\']dokuwiki__content["\']|<meta\s+name=["\']generator["\']\s+content=["\']DokuWiki',
                    rc_resp.text or "",
                    re.I,
                ):
                    res.engine_handshake_passed = True
                    res.engine_markers_found.append("dokuwiki_dom_marker")
            raw_resp = await self._cached_or_get(
                client, raw_url, rewrite_fn=rewrite_fn, cached_responses=cached_responses
            )
            if raw_resp and raw_resp.status_code == 200:
                ctype = (raw_resp.headers.get("content-type") or "").lower()
                if "text/plain" in ctype and "<html" not in (raw_resp.text or "")[:400].lower():
                    res.raw_wikitext_confirmed = True
                    res.engine_handshake_passed = True
                    res.engine_markers_found.append("dokuwiki_export_raw")

        elif engine == "pmwiki":
            rc_url = f"{script_root}?n=Main.RecentChanges"
            raw_url = f"{script_root}?n={slug}&action=source"
            res.probed_urls.extend([rc_url, raw_url])
            rc_resp = await self._cached_or_get(
                client, rc_url, rewrite_fn=rewrite_fn, cached_responses=cached_responses
            )
            if rc_resp and rc_resp.status_code == 200:
                if re.search(r"<!--PageLeftFmt-->|id=[\"']wikitext[\"']|pmwiki", rc_resp.text or "", re.I):
                    res.engine_handshake_passed = True
                    res.engine_markers_found.append("pmwiki_html_marker")
            raw_resp = await self._cached_or_get(
                client, raw_url, rewrite_fn=rewrite_fn, cached_responses=cached_responses
            )
            if raw_resp and raw_resp.status_code == 200:
                ctype = (raw_resp.headers.get("content-type") or "").lower()
                if "text/plain" in ctype and "<html" not in (raw_resp.text or "")[:400].lower():
                    res.raw_wikitext_confirmed = True
                    res.engine_handshake_passed = True
                    res.engine_markers_found.append("pmwiki_action_source")

        elif engine == "moinmoin":
            base_dir = script_root.rstrip("/")
            rc_url = f"{base_dir}/RecentChanges"
            raw_url = f"{base_dir}/{slug}?action=raw"
            res.probed_urls.extend([rc_url, raw_url])
            rc_resp = await self._cached_or_get(
                client, rc_url, rewrite_fn=rewrite_fn, cached_responses=cached_responses
            )
            if rc_resp and rc_resp.status_code == 200:
                if re.search(r'MoinMoin|id=["\']page["\']', rc_resp.text or "", re.I):
                    res.engine_handshake_passed = True
                    res.engine_markers_found.append("moinmoin_html_marker")
            raw_resp = await self._cached_or_get(
                client, raw_url, rewrite_fn=rewrite_fn, cached_responses=cached_responses
            )
            if raw_resp and raw_resp.status_code == 200:
                ctype = (raw_resp.headers.get("content-type") or "").lower()
                if "text/plain" in ctype and "<html" not in (raw_resp.text or "")[:400].lower():
                    res.raw_wikitext_confirmed = True
                    res.engine_handshake_passed = True
                    res.engine_markers_found.append("moinmoin_action_raw")

        else:
            if res.engine_markers_found:
                res.engine_handshake_passed = True
