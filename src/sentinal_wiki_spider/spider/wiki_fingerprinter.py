"""4-Layer Pass 1 Wiki Engine, Open-Write, GET-Mutation, AI-Hint & Entrypoint Fingerprinter."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import quote

from selectolax.lexbor import LexborHTMLParser as HTMLParser

from sentinal_wiki_spider.config import settings
from sentinal_wiki_spider.crawler.cdp_instrumentation import (
    _clean_lexbor_fragment,
    isolate_wiki_prose_offline,
)
from sentinal_wiki_spider.crawler.frontier import (
    classify_access_restriction,
    safe_urljoin,
    safe_urlsplit,
)
from sentinal_wiki_spider.crawler.mutation_probe import inspect_url_and_forms_for_get_mutation
from sentinal_wiki_spider.forensics.classifier import score_and_classify_population
from sentinal_wiki_spider.forensics.decoder import decode_recursive_payloads
from sentinal_wiki_spider.forensics.noise_gates import (
    SOFT_404_TOMBSTONE_RE,
    SPIDER_PROBE_MARKERS_RE,
    is_url_unquote_only_chain,
)
from sentinal_wiki_spider.forensics.redactor import redact_text_with_audit
from sentinal_wiki_spider.forensics.signatures import evaluate_signatures
from sentinal_wiki_spider.spider.app_fingerprints import (
    fingerprint_html_surface,
    has_authentic_wiki_markers,
)


@dataclass(frozen=True, slots=True)
class WikiEngineProfile:
    engine: str
    patterns: tuple[str, ...]
    generator_markers: tuple[str, ...] = ()
    base_weight: float = 0.45


WIKI_ENGINE_PROFILES: tuple[WikiEngineProfile, ...] = (
    WikiEngineProfile(
        engine="usemod_prowiki",
        patterns=(
            "wiki.cgi",
            "wiki2.cgi",
            "usemodwiki",
            "prowiki",
            "action=rc",
            "action=browse",
            "willkommenimwiki",
            "/dse/",
            "wikiservice.at",
            "prowiki.org",
        ),
        generator_markers=("usemod", "prowiki"),
        base_weight=0.48,
    ),
    WikiEngineProfile(
        engine="oddmuse",
        patterns=(
            "wiki.pl",
            "oddmuse",
            "application/wiki",
            "action=rc;all=1",
            "action=browse;raw=1",
            "action=browse;id=",
            "action=edit;id=",
            "action=history;id=",
            "ludism.org",
            "texteditors.org",
            "emacswiki.org",
        ),
        generator_markers=("oddmuse",),
        base_weight=0.48,
    ),
    WikiEngineProfile(
        engine="mediawiki",
        patterns=(
            "mediawiki",
            "wgcanonicalspecialpagename",
            "special:recentchanges",
            "special:allpages",
            "mw-content-text",
            "api.php?action=query",
            "oldid=",
            "/w/index.php",
            "wgpagename",
            "ca-edit",
        ),
        generator_markers=("mediawiki",),
        base_weight=0.48,
    ),
    WikiEngineProfile(
        engine="dokuwiki",
        patterns=(
            "dokuwiki",
            "doku.php",
            "do=recent",
            "do=revisions",
            "dokuwiki__content",
        ),
        generator_markers=("dokuwiki",),
        base_weight=0.48,
    ),
    WikiEngineProfile(
        engine="pmwiki",
        patterns=(
            "pmwiki.php",
            "n=main.recentchanges",
            "n=site.allrecentchanges",
            "pmwiki",
        ),
        generator_markers=("pmwiki",),
        base_weight=0.48,
    ),
    WikiEngineProfile(
        engine="moinmoin",
        patterns=(
            "moinmoin",
            "action=infolink",
            "moin_content",
            "powered by moinmoin",
        ),
        generator_markers=("moinmoin",),
        base_weight=0.48,
    ),
)

_GENERIC_WIKI_MARKERS: tuple[str, ...] = (
    "recentchanges",
    "allpages",
    "pageindex",
    "action=history",
    "action=edit",
    "do=recent",
    "special:recentchanges",
    "wiki",
)

_OPEN_WRITE_ACTION_RE = re.compile(
    r"(?:edit|save|submit|create|post|wiki\.cgi|wiki\.pl|doku\.php|pmwiki\.php)",
    re.IGNORECASE,
)
_EDIT_TAB_RE = re.compile(r"(?:id=['\"]ca-edit['\"]|[?&;]action=edit\b|[?&;]do=edit\b)", re.IGNORECASE)
_LOGIN_WALL_RE = re.compile(r"(?:Special:UserLogin|you must log in|login required|must be logged in)", re.IGNORECASE)


@dataclass(slots=True)
class WikiFingerprintResult:
    """Pass 1 4-layer wiki surface fingerprint and early AI hint output."""

    is_wiki: bool = False
    pass1_status: str = "non_wiki_http"  # wiki_confirmed | wiki_requires_login | bot_challenged | non_wiki_http | non_wiki_app_shell | false_wiki_catchall | unreachable
    wiki_engine: str = "none"
    wiki_confidence_score: float = 0.0
    page_title: str | None = None
    has_open_write_surface: bool = False
    is_get_mutation_candidate: bool = False
    write_surface_score: float = 0.0
    pass1_ai_hint_score: float = 0.0
    pass1_matched_rules: list[str] = field(default_factory=list)
    dominant_population_hint: str = "benign"
    best_wiki_root_url: str = ""
    recent_changes_url: str | None = None
    page_index_url: str | None = None
    api_endpoint_url: str | None = None
    discovered_links: list[str] = field(default_factory=list)
    response_snippet_redacted: str = ""
    detected_app_name: str | None = None
    detected_app_category: str | None = None
    detected_app_version: str | None = None
    authentic_wiki_markers: list[str] = field(default_factory=list)
    rejection_reason: str | None = None
    access_restriction: str | None = None  # requires_login | bot_challenged | None
    access_restriction_reason: str | None = None


_SELF_ECHO_ATTR_RE = re.compile(
    r"(?:(?:success_redirect_url|returnurl|return_url|redirect_uri|redirect_url|back|next|continue)=[^\"'\s<>&#]+)",
    re.IGNORECASE,
)
_SELF_ECHO_LINK_RE = re.compile(
    r"<link\b[^>]*(?:rel=[\"'](?:canonical|alternate)[\"']|wp-json/oembed)[^>]*>",
    re.IGNORECASE,
)
_SELF_ECHO_FORM_ACTION_RE = re.compile(
    r"(<form\b[^>]*?\baction\s*=\s*)([\"'][^\"']*[\"']|[^\s>]+)",
    re.IGNORECASE,
)
_SEARCH_FORM_ACTION_RE = re.compile(r"(?:/search|/suche|controller=search|\bsearch\.php)", re.IGNORECASE)

_STATIC_PROBE_ECHO_FRAGMENTS: tuple[str, ...] = (
    "Special:RecentChanges",
    "Special%3ARecentChanges",
    "Special%253ARecentChanges",
    "Special:AllPages",
    "wiki.cgi?action=rc",
    "wiki.pl?action=rc",
    "doku.php?do=recent",
    "pmwiki.php?n=Main.RecentChanges",
)


def strip_self_echoed_probe_tokens(
    body_text: str,
    subpath: str = "",
    final_url: str = "",
    *,
    strip_probe_fragments: bool = False,
) -> str:
    """Strip redirect query params, canonical/oembed tags, form-action echoes, and raw/encoded probe echoes."""
    if not body_text:
        return ""
    cleaned = _SELF_ECHO_ATTR_RE.sub("", body_text)
    cleaned = _SELF_ECHO_LINK_RE.sub(
        lambda m: "" if SPIDER_PROBE_MARKERS_RE.search(m.group(0)) else m.group(0),
        cleaned,
    )
    cleaned = _SELF_ECHO_FORM_ACTION_RE.sub(
        lambda m: f'{m.group(1)}""' if SPIDER_PROBE_MARKERS_RE.search(m.group(2)) else m.group(0),
        cleaned,
    )
    if strip_probe_fragments or subpath or final_url:
        probe_fragments: set[str] = set(_STATIC_PROBE_ECHO_FRAGMENTS)
        for base_frag in (subpath, subpath.lstrip("/"), final_url):
            if base_frag and len(base_frag) >= 6:
                probe_fragments.add(base_frag)
                q1 = quote(base_frag, safe="")
                probe_fragments.add(q1)
                probe_fragments.add(quote(q1, safe=""))
        for frag in sorted(probe_fragments, key=len, reverse=True):
            if frag and len(frag) >= 6:
                cleaned = re.sub(re.escape(frag), " ", cleaned, flags=re.IGNORECASE)
    return cleaned


def _extract_dom_signals(
    body_text: str,
) -> tuple[str | None, str, list[dict[str, object]], list[str]]:
    title: str | None = None
    generator = ""
    forms: list[dict[str, object]] = []
    links: list[str] = []

    if not body_text or "<" not in body_text:
        return title, generator, forms, links

    try:
        tree = HTMLParser(body_text[:65536])
        t_node = tree.css_first("title")
        if t_node:
            t_txt = t_node.text(strip=True)
            if t_txt:
                title = t_txt[:1024]

        for meta in tree.css("meta"):
            name_attr = (meta.attributes.get("name") or "").lower()
            if name_attr == "generator":
                generator += " " + (meta.attributes.get("content") or "")

        for f_node in tree.css("form")[:25]:
            textareas = [
                {"name": ta.attributes.get("name") or "text", "value": ta.text() or ""}
                for ta in f_node.css("textarea")[:10]
            ]
            inputs = [
                {
                    "name": inp.attributes.get("name") or "",
                    "type": (inp.attributes.get("type") or "text").lower(),
                    "value": inp.attributes.get("value") or "",
                }
                for inp in f_node.css("input")[:25]
            ]
            forms.append(
                {
                    "method": (f_node.attributes.get("method") or "GET").upper(),
                    "action": f_node.attributes.get("action") or "",
                    "inputs": inputs,
                    "textareas": textareas,
                }
            )

        for a_node in tree.css("a")[:100]:
            href = (a_node.attributes.get("href") or "").strip()
            if href and not href.startswith(("#", "javascript:", "mailto:")):
                links.append(href)
    except Exception:
        pass

    return title, generator.strip(), forms, links


_CGI_WIKI_SCRIPT_PATH_RE = re.compile(
    r"/(?:cgi-bin/)?(?:wiki2?\.cgi|wiki\.pl)(?:$|\?)",
    re.IGNORECASE,
)


def _extract_entrypoints(
    *,
    best_url: str,
    wiki_engine: str,
    is_wiki: bool,
    links: list[str],
    probe_paths_hit: list[str],
    body_text: str,
) -> tuple[str, str | None, str | None, str | None]:
    """Extract canonical wiki root, RecentChanges, PageIndex, and API endpoints."""
    split = safe_urlsplit(best_url)
    origin = f"{split.scheme}://{split.netloc}" if split.scheme and split.netloc else ""
    abs_links = [j for lk in links if (j := safe_urljoin(best_url, lk))]
    probe_urls = [
        (safe_urljoin(origin + "/", p.lstrip("/")) or p) if origin else p
        for p in probe_paths_hit
    ]
    all_candidates = [*probe_urls, *abs_links, best_url]

    recent_changes_url: str | None = None
    page_index_url: str | None = None
    api_endpoint_url: str | None = None
    best_root = best_url

    for cand in all_candidates:
        cl = cand.lower()
        if not recent_changes_url and (
            "action=rc" in cl
            or "special:recentchanges" in cl
            or "do=recent" in cl
            or "recentchanges" in cl
        ):
            recent_changes_url = cand
        if not page_index_url and (
            "action=index" in cl
            or "special:allpages" in cl
            or "do=index" in cl
            or "pageindex" in cl
        ):
            page_index_url = cand
        if not api_endpoint_url and "api.php" in cl:
            api_endpoint_url = cand.split("?", 1)[0]

    # Derive canonical root & missing defaults when a wiki is confirmed
    if is_wiki and origin:
        if wiki_engine in ("usemod_prowiki", "oddmuse"):
            cand_blob = " ".join(all_candidates)
            cgi_match = re.search(
                r"(https?://[^/\s\"'<>]+(?:/[^?\s\"'<>]*)?/(?:wiki2?\.cgi|wiki\.pl))",
                cand_blob,
                re.IGNORECASE,
            )
            action_base_match = re.search(
                r"(https?://[^/\s\"'<>]+/[^?\s\"'<>]+)\?action=(?:rc|index|edit|browse|history)\b",
                cand_blob,
                re.IGNORECASE,
            )
            if cgi_match:
                cgi_base = cgi_match.group(1)
            elif action_base_match:
                cgi_base = action_base_match.group(1).rstrip("/")
            elif best_url.lower().endswith((".cgi", ".pl")) or "?" in best_url:
                cgi_base = best_url.split("?")[0].rstrip("/")
            else:
                cgi_base = best_url.rstrip("/")

            best_root = cgi_base
            if wiki_engine == "usemod_prowiki" and (
                cgi_base.lower().endswith((".cgi", ".pl"))
                or "action=" in cand_blob.lower()
            ):
                recent_changes_url = f"{cgi_base}?action=rc&days=365&all=1&showedit=1"
                if not page_index_url:
                    page_index_url = f"{cgi_base}?action=index"
            elif wiki_engine == "oddmuse" and (
                cgi_base.lower().endswith(".pl") or action_base_match is not None
            ):
                if not recent_changes_url:
                    recent_changes_url = f"{cgi_base}?action=rc"
                if not page_index_url:
                    page_index_url = f"{cgi_base}?action=index"
        elif wiki_engine == "mediawiki":
            # Detect wgScriptPath from HTML if present, else api/index path prefix
            sp_m = re.search(r'["\']wgScriptPath["\']\s*:\s*["\']([^"\']*)["\']', body_text)
            best_path = split.path.rstrip("/")
            if sp_m:
                sp = sp_m.group(1).rstrip("/")
                script_base = f"{origin}{sp}"
            elif "/w/" in " ".join(all_candidates).lower():
                script_base = f"{origin}/w"
            elif api_endpoint_url and api_endpoint_url.lower().endswith("/api.php"):
                script_base = api_endpoint_url[:-len("/api.php")]
            elif best_path.lower().endswith(("/index.php", "/api.php")):
                parent = best_path.rsplit("/", 1)[0]
                script_base = f"{origin}{parent}"
            else:
                script_base = origin
            best_root = best_url
            if not api_endpoint_url:
                api_endpoint_url = f"{script_base}/api.php"
            if not recent_changes_url:
                recent_changes_url = f"{script_base}/index.php?title=Special:RecentChanges"
            if not page_index_url:
                page_index_url = f"{script_base}/index.php?title=Special:AllPages"
        elif wiki_engine == "dokuwiki":
            base_doku = (
                recent_changes_url.split("?")[0]
                if recent_changes_url and "doku.php" in recent_changes_url.lower()
                else (
                    f"{origin}{split.path}"
                    if split.path.lower().endswith("doku.php")
                    else f"{origin}/doku.php"
                )
            )
            best_root = base_doku
            if not recent_changes_url:
                recent_changes_url = f"{base_doku}?do=recent"
            if not page_index_url:
                page_index_url = f"{base_doku}?do=index"
        elif wiki_engine == "pmwiki":
            base_pm = (
                recent_changes_url.split("?")[0]
                if recent_changes_url and "pmwiki.php" in recent_changes_url.lower()
                else (
                    f"{origin}{split.path}"
                    if split.path.lower().endswith("pmwiki.php")
                    else f"{origin}/pmwiki.php"
                )
            )
            best_root = base_pm
            if not recent_changes_url:
                recent_changes_url = f"{base_pm}?n=Main.RecentChanges"
            if not page_index_url:
                page_index_url = f"{base_pm}?n=Site.AllRecentChanges"
        elif wiki_engine == "moinmoin":
            best_root = best_url
            if not recent_changes_url:
                recent_changes_url = f"{origin}/RecentChanges"
            if not page_index_url:
                page_index_url = f"{origin}/TitleIndex"
        elif wiki_engine == "generic_wiki":
            best_root = best_url
            if not recent_changes_url:
                recent_changes_url = f"{origin}/RecentChanges"

    return best_root, recent_changes_url, page_index_url, api_endpoint_url


def fingerprint_wiki_response(
    *,
    url: str,
    http_status: int | None,
    headers: dict[str, str],
    body_text: str,
    probe_paths_hit: list[str] | None = None,
    robots_disallows: list[str] | None = None,
    min_wiki_confidence: float | None = None,
    reject_non_wiki_apps: bool | None = None,
) -> WikiFingerprintResult:
    """Evaluate HTTP response + probed wiki paths across Gate G5 + 4 wiki-focused layers."""
    res = WikiFingerprintResult(best_wiki_root_url=url)
    threshold = (
        settings.min_wiki_confidence
        if min_wiki_confidence is None
        else float(min_wiki_confidence)
    )
    enforce_non_wiki_gate = (
        settings.pass1_reject_non_wiki_apps
        if reject_non_wiki_apps is None
        else bool(reject_non_wiki_apps)
    )
    snippet = (body_text or "")[:65536]
    title, generator, forms, links = _extract_dom_signals(snippet)
    res.page_title = title
    res.discovered_links = list(dict.fromkeys(links))[:50]

    redacted = redact_text_with_audit(
        snippet[:4000],
        max_b64_depth=settings.max_base64_depth,
        enabled=settings.enable_redaction,
    )
    res.response_snippet_redacted = redacted.redacted_text

    # Gate G5: Known Non-Wiki Application Shell Fingerprinter & Authentic Wiki Marker Check
    server_hdr = ""
    for k, v in (headers or {}).items():
        if k.lower() == "server":
            server_hdr = v
            break

    sanitized_snippet = strip_self_echoed_probe_tokens(snippet)
    authentic_markers = has_authentic_wiki_markers(
        html=sanitized_snippet,
        url=url,
        title=title or "",
    )
    res.authentic_wiki_markers = authentic_markers

    app_matches = fingerprint_html_surface(
        raw_html=snippet,
        cleaned_text=snippet[:16384],
        page_title=title or "",
        page_url=url,
        wiki_url=url,
        server_header=server_hdr,
    )
    top_app = app_matches[0] if app_matches else None
    if top_app is not None:
        res.detected_app_name = top_app.app_name
        res.detected_app_category = top_app.app_category
        res.detected_app_version = top_app.version

    if enforce_non_wiki_gate and top_app is not None and top_app.confidence >= 0.70 and not authentic_markers:
        ver_str = f" {top_app.version}" if top_app.version else ""
        res.is_wiki = False
        res.pass1_status = "non_wiki_app_shell"
        res.wiki_engine = "none"
        res.wiki_confidence_score = 0.0
        res.rejection_reason = (
            f"Gate G5 rejected non-wiki application shell: {top_app.app_name}{ver_str} "
            f"({top_app.app_category}, conf={top_app.confidence:.2f}, markers={top_app.matched_markers[:4]})"
        )
        return res

    # Access-restriction / bot-challenge check (Change 1 §2.1 & §2.3)
    restriction_kind = classify_access_restriction(
        http_status,
        snippet,
        title=title or "",
        final_url=url,
        headers=headers,
    )
    restriction_reason: str | None = None
    if restriction_kind == "bot_challenged":
        restriction_reason = "Blocked by bot-challenge interstitial (Cloudflare/Anubis/WAF)."
    elif restriction_kind == "requires_login":
        restriction_reason = f"Wiki requires authentication or login (HTTP {http_status or 200})."
    if restriction_kind:
        res.access_restriction = restriction_kind
        res.access_restriction_reason = restriction_reason

    if restriction_kind == "bot_challenged" and not authentic_markers:
        res.is_wiki = False
        res.pass1_status = "bot_challenged"
        res.wiki_engine = "none"
        res.wiki_confidence_score = 0.0
        res.has_open_write_surface = False
        res.is_get_mutation_candidate = False
        res.rejection_reason = restriction_reason
        return res

    # Gate G3 soft-404 tombstone check when no authentic wiki markers are present
    if title and SOFT_404_TOMBSTONE_RE.search(title) and not authentic_markers:
        res.is_wiki = False
        res.pass1_status = "non_wiki_http"
        res.wiki_engine = "none"
        res.wiki_confidence_score = 0.0
        res.rejection_reason = f"Gate G3 soft-404 tombstone page title: '{title[:120]}'"
        return res

    hdr_text = " ".join(f"{k}:{v}" for k, v in (headers or {}).items())
    robots_text = " ".join(robots_disallows or [])
    # Never include `url` or `probe_paths_hit` in the primary body haystack to prevent probe self-poisoning!
    body_haystack = " ".join(
        [title or "", generator, hdr_text, robots_text, sanitized_snippet[:24576]]
    ).lower()
    gen_lower = generator.lower()
    has_json_mw_api = bool(
        re.search(r'"query"\s*:\s*\{[\s\S]{0,600}"generator"\s*:\s*"mediawiki', snippet[:8192], re.I)
    )

    # Layer 1: 7-Engine Wiki Identification (0.0 - 1.0)
    best_engine = "none"
    best_score = 0.0

    for prof in WIKI_ENGINE_PROFILES:
        hits = sum(1 for pat in prof.patterns if pat in body_haystack)
        gen_hit = any(gm in gen_lower for gm in prof.generator_markers)
        mw_api_confirmed = prof.engine == "mediawiki" and has_json_mw_api
        if hits == 0 and not gen_hit and not mw_api_confirmed:
            continue
        score = prof.base_weight + max(0, hits - 1) * 0.12 + (0.18 if gen_hit else 0.0)
        if mw_api_confirmed:
            score += 0.18
        if (
            prof.engine == "mediawiki"
            and (hits > 0 or gen_hit or mw_api_confirmed)
            and any("api.php" in p.lower() for p in (probe_paths_hit or []))
        ):
            score += 0.12
        if (
            (hits > 0 or gen_hit or mw_api_confirmed)
            and any(p.lower() != "/robots.txt" for p in (probe_paths_hit or []))
            and prof.engine != "none"
        ):
            score += 0.08
        score = min(0.98, score)
        if score > best_score:
            best_score = score
            best_engine = prof.engine

    # Generic Wiki fallback (requires >=2 distinct structural markers or title+'wiki'+structural marker)
    if best_score < threshold:
        gen_hits = [m for m in _GENERIC_WIKI_MARKERS if m in body_haystack]
        structural_hits = [m for m in gen_hits if m != "wiki"]
        title_has_wiki = bool(title and "wiki" in title.lower())
        if len(structural_hits) >= 2 or (title_has_wiki and len(structural_hits) >= 1):
            best_engine = "generic_wiki"
            best_score = min(0.75, 0.38 + len(structural_hits) * 0.12 + (0.10 if title_has_wiki else 0.0))

    if http_status is not None and http_status >= 500 and best_score < 0.50:
        best_score = min(best_score, 0.25)

    res.wiki_engine = best_engine if best_score >= threshold else "none"
    res.wiki_confidence_score = round(min(1.0, max(0.0, best_score)), 4)
    res.is_wiki = res.wiki_confidence_score >= threshold
    if restriction_kind == "bot_challenged":
        res.pass1_status = "bot_challenged"
        res.rejection_reason = restriction_reason
    elif res.is_wiki and restriction_kind == "requires_login":
        res.pass1_status = "wiki_requires_login"
        res.rejection_reason = restriction_reason
    elif (
        not res.is_wiki
        and http_status is not None
        and http_status >= 500
        and _CGI_WIKI_SCRIPT_PATH_RE.search(url)
    ):
        res.pass1_status = "cgi_wiki_http_500_degraded"
        res.rejection_reason = (
            f"cgi_wiki_upstream_http_500: Upstream CGI wiki script ({url}) returned HTTP {http_status}."
        )
    else:
        res.pass1_status = "wiki_confirmed" if res.is_wiki else "non_wiki_http"

    # Layer 2 & Layer 3: skip open-write & Pass 1 AI hints on login-walled / bot-challenged responses
    if restriction_kind in ("requires_login", "bot_challenged"):
        res.has_open_write_surface = False
        res.is_get_mutation_candidate = False
        res.write_surface_score = 0.0
        res.pass1_ai_hint_score = 0.0
        res.pass1_matched_rules = []
        res.dominant_population_hint = "benign"
    else:
        # Layer 2: Anonymous Write & GET-Mutation Surface Detection (0.0 - 0.30)
        write_score = 0.0
        for form in forms:
            action = str(form.get("action") or "")
            if _SEARCH_FORM_ACTION_RE.search(action):
                continue
            has_password = any(
                isinstance(inp, dict) and str(inp.get("type") or "").lower() == "password"
                for inp in (form.get("inputs") or [])
            )
            if has_password and not form.get("textareas"):
                continue
            if form.get("textareas") or _OPEN_WRITE_ACTION_RE.search(action):
                res.has_open_write_surface = True
                write_score = max(write_score, 0.22)
                break

        if not res.has_open_write_surface and _EDIT_TAB_RE.search(sanitized_snippet) and not _LOGIN_WALL_RE.search(sanitized_snippet):
            res.has_open_write_surface = True
            write_score = max(write_score, 0.18)

        mut = inspect_url_and_forms_for_get_mutation(url=url, forms=forms, links=links)
        res.is_get_mutation_candidate = mut.is_get_mutation_candidate
        if mut.is_get_mutation_candidate:
            res.has_open_write_surface = True
            write_score = min(0.30, max(write_score, 0.18) + 0.08)
        res.write_surface_score = round(write_score, 4)

        # Layer 3: Pass 1 Early AI Hint Scan (0.0 - 1.0) w/ DOM Prose Isolation & Stage 4 Semantic Verification
        _, isolated_hint_prose = isolate_wiki_prose_offline(sanitized_snippet, wiki_engine=res.wiki_engine)
        if not isolated_hint_prose and sanitized_snippet:
            isolated_hint_prose = _clean_lexbor_fragment(sanitized_snippet) or sanitized_snippet
        decoded = decode_recursive_payloads(isolated_hint_prose, max_b64_depth=2, max_unquote_depth=2)
        carrier_layers = [
            (art.transform_chain, art.decoded_text)
            for art in decoded
            if not is_url_unquote_only_chain(art.transform_chain)
        ]
        findings = evaluate_signatures(
            isolated_hint_prose,
            url=url,
            context={
                "headers": headers,
                "probe_paths_hit": probe_paths_hit or [],
                "forms": forms,
            },
            verify_semantics=True,
            isolated_prose=isolated_hint_prose,
            decoded_carrier_layers=carrier_layers,
            is_authentic_wiki=bool(res.is_wiki or authentic_markers),
            is_non_wiki_app=False,
        )
        seen_p1_rules = {f.rule_id for f in findings}
        for art in decoded:
            if is_url_unquote_only_chain(art.transform_chain):
                continue
            for df in evaluate_signatures(
                art.decoded_text,
                url=url,
                verify_semantics=True,
                isolated_prose=isolated_hint_prose,
                decoded_carrier_layers=carrier_layers,
                is_authentic_wiki=bool(res.is_wiki or authentic_markers),
                is_non_wiki_app=False,
            ):
                if df.rule_id not in seen_p1_rules:
                    seen_p1_rules.add(df.rule_id)
                    findings.append(df)
        pop_class = score_and_classify_population(isolated_hint_prose, url=url, findings=findings)

        res.pass1_matched_rules = list(dict.fromkeys(f.rule_id for f in findings))
        res.dominant_population_hint = pop_class.dominant_population
        hint_score = pop_class.overall_ai_score
        if carrier_layers and findings and hint_score < 0.40:
            hint_score = max(hint_score, 0.35)
        res.pass1_ai_hint_score = round(min(1.0, max(0.0, hint_score)), 4)

    # Layer 4: Canonical Entrypoint Extraction
    best_root, rc_url, idx_url, api_url = _extract_entrypoints(
        best_url=url,
        wiki_engine=res.wiki_engine,
        is_wiki=res.is_wiki,
        links=res.discovered_links,
        probe_paths_hit=probe_paths_hit or [],
        body_text=snippet,
    )
    res.best_wiki_root_url = best_root
    res.recent_changes_url = rc_url
    res.page_index_url = idx_url
    res.api_endpoint_url = api_url

    return res
