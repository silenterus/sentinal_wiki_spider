"""Stage 1 Deterministic Pre-Filter Gates G1..G7 (Explainable Inline Noise Rejection)."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any
from urllib.parse import parse_qsl, unquote

from sentinal_wiki_spider.crawler.frontier import safe_urlsplit as urlsplit
from sentinal_wiki_spider.forensics.handle_sanitizer import (
    GENERIC_PLACEHOLDER_HANDLES,
    PURE_NUMERIC_RE,
    SYNTHETIC_HANDLE_EXACT,
    is_synthetic_handle,
    sanitize_author_handle,
)
from sentinal_wiki_spider.validation_models import (
    GateDecision,
    NormalizedFinding,
    NormalizedPage,
    NormalizedRevision,
    NormalizedTarget,
)

# G2: Static code/bundle asset surface regexes
STATIC_ASSET_EXT_RE = re.compile(
    r"\.(?:js|mjs|cjs|css|map|woff2?|ttf|eot|svg|png|jpe?g|gif|ico|webp|pdf|"
    r"zip|tar|gz|tgz|deb|dsc|rpm|bz2|xz|7z|rar|bin|exe|dmg|xml|rss|atom)(?:[?#]|$)",
    re.IGNORECASE,
)
STATIC_ASSET_PATH_PREFIXES = (
    "/cp/javascript/",
    "/ui-library/",
    "/wp-content/plugins/",
    "/wp-content/themes/",
    "/wp-includes/js/",
    "/template/js/",
    "/template/assets/",
    "/resources/assets/",
    "/assets/js/",
    "/static/js/",
)
STATIC_ASSET_FILENAME_RE = re.compile(
    r"(?:^|/)(?:vendors|main|core|bundle|chunk|polyfill|runtime|app|index|sr7|tptools|tinymce|tiff|jquery|plesk-ui-library)(?:[.-][a-z0-9_-]+)*(?:\.min)?\.js(?:\?|$)",
    re.IGNORECASE,
)

# G3: HTTP error statuses and soft-404 tombstone patterns
ERROR_HTTP_STATUSES = {300, 400, 401, 403, 404, 405, 410, 500, 502, 503, 504}
SOFT_404_TOMBSTONE_RE = re.compile(
    r"(?:P[áa]gina\s+no\s+encontrada|404-not-found|\b404\s+error\b|300\s+Multiple\s+Choices|"
    r"Page\s+not\s+found|Error\s+404|Seite\s+nicht\s+gefunden|wurde[\s-]+leider[\s-]+nicht[\s-]+gefunden|"
    r"404\s+Not\s+Found|File\s+not\s+found|"
    r"Invalid\s+command:\s*action=|Ung(?:ü|&uuml;|ue)ltiger\s+Befehl:\s*action=)",
    re.IGNORECASE,
)
_INVALID_CGI_COMMAND_RE = re.compile(
    r"(?:Invalid\s+command:\s*action=|Ung(?:ü|&uuml;|ue)ltiger\s+Befehl:\s*action=)",
    re.IGNORECASE,
)
ARCHIVE_RECOVERY_RULES = {
    "SIG_CACHED_BENCHMARK_DATASET",
    "SIG_CROSS_SITE_FILTER_HASH_REUSE",
}

# G4: Spider probe endpoints and auth/login redirect paths
LOGIN_AUTH_PATH_RE = re.compile(
    r"(?:/login_up\.php|/login(?:/|$|\?)|/registration(?:/|$|\?)|/password-recovery|/owa/auth/logon\.aspx|/signin|/auth/login)",
    re.IGNORECASE,
)
OAUTH_REDIRECT_HOST_RE = re.compile(
    r"(?:accounts\.google\.com/o/oauth2|login\.microsoftonline\.com/|github\.com/login/oauth|appleid\.apple\.com/auth|facebook\.com/v\d+\.\d+/dialog/oauth)",
    re.IGNORECASE,
)
REDIRECT_PARAM_KEYS = {
    "success_redirect_url",
    "back",
    "returnurl",
    "return_url",
    "redirect",
    "redirect_uri",
    "redirect_url",
    "url",
    "next",
    "continue",
    "goto",
    "target",
}
SPIDER_PROBE_MARKERS_RE = re.compile(
    r"(?:Special:RecentChanges|Special:AllPages|api\.php\?action=query|wiki\.cgi\?action=(?:rc|index)|wiki\.pl\?action=rc|pmwiki\.php|/w/\?action=history&(?:amp;|#038;)?title=|do=recent|Main\.RecentChanges)",
    re.IGNORECASE,
)


def _unwrap_all_percent(s: str, max_depth: int = 5) -> str:
    cur = s
    for _ in range(max_depth):
        if "%" not in cur:
            break
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def is_url_unquote_only_chain(chain: str) -> bool:
    """Return True if transform_chain contains ONLY url_unquote_dN (and/or latin1_utf8_fix) with zero Base64 steps."""
    if not chain:
        return False
    parts = [p.strip().lower() for p in chain.split("->") if p.strip()]
    if not parts:
        return False
    has_unquote = any(p.startswith("url_unquote_d") for p in parts)
    has_b64 = any("b64" in p or "base64" in p for p in parts)
    all_echo_steps = all(
        p.startswith("url_unquote_d") or p == "latin1_utf8_fix" for p in parts
    )
    return has_unquote and (not has_b64) and all_echo_steps


# Backwards-compatible alias for validator port
_is_url_unquote_only_chain = is_url_unquote_only_chain


def is_static_asset_url(page_url: str, page_slug: str = "", page_title: str = "") -> tuple[bool, str]:
    """Check whether a crawled page URL/slug represents a static code/CSS/font/image asset."""
    candidates = [page_url or "", page_slug or "", page_title or ""]
    for cand in candidates:
        if not cand:
            continue
        sp = urlsplit(cand)
        path_lower = (sp.path or cand).lower()
        if STATIC_ASSET_EXT_RE.search(path_lower):
            return True, f"Static asset file extension in '{cand[:120]}'"
        if STATIC_ASSET_FILENAME_RE.search(path_lower):
            return True, f"Static JS bundle filename in '{cand[:120]}'"
        for prefix in STATIC_ASSET_PATH_PREFIXES:
            if prefix in path_lower:
                return True, f"Static asset directory prefix '{prefix}' in '{cand[:120]}'"
    return False, ""


def is_login_or_oauth_redirect_url(url: str) -> tuple[bool, str]:
    """Return `(is_auth_redirect, reason)` when URL targets a login/OAuth path or echoes spider probe params."""
    if not url:
        return False, ""
    sp = urlsplit(url)
    unwrapped = _unwrap_all_percent(url, max_depth=5)
    if OAUTH_REDIRECT_HOST_RE.search(url) or OAUTH_REDIRECT_HOST_RE.search(unwrapped):
        return True, f"OAuth2 login URL '{url[:140]}'"
    if LOGIN_AUTH_PATH_RE.search(sp.path or url):
        q_pairs = parse_qsl(sp.query.replace(";", "&"), keep_blank_values=True)
        for k, v in q_pairs:
            if k.lower() in REDIRECT_PARAM_KEYS:
                v_unq = _unwrap_all_percent(v, max_depth=5)
                if SPIDER_PROBE_MARKERS_RE.search(v_unq):
                    return True, f"Login redirect '{sp.path}' echoes spider probe in '{k}='"
        return True, f"Login/auth page path '{sp.path}'"
    return False, ""


def _normalize_host(host: str) -> str:
    h = (host or "").strip().lower().rstrip(".")
    return h[4:] if h.startswith("www.") else h


def check_g3_http_status_and_tombstone(
    *,
    http_status: int | None,
    title: str = "",
    raw_html: str = "",
    page_url: str = "",
    rule_id: str = "",
) -> GateDecision:
    """Inline Gate G3 check usable directly in Pass 1, Pass 2, or Stage 1 batch gates."""
    from sentinal_wiki_spider.crawler.frontier import classify_access_restriction
    from sentinal_wiki_spider.forensics.app_fingerprints import has_authentic_wiki_markers

    raw_head = raw_html[:4096]
    is_authentic_wiki = bool(has_authentic_wiki_markers(html=raw_html, url=page_url, title=title))

    restriction = classify_access_restriction(http_status or 200, raw_html, title=title, final_url=page_url)
    if restriction == "bot_challenged":
        return GateDecision(
            gate_id="G3_HTTP_STATUS_AND_TOMBSTONE_GATE",
            passed=False,
            rejection_code="G3_BOT_CHALLENGE_INTERSTITIAL",
            reason="Crawled page returned Cloudflare / anti-bot challenge interstitial.",
            details={"http_status": http_status or 200, "access_restriction": "bot_challenged"},
        )

    if restriction == "requires_login":
        return GateDecision(
            gate_id="G3_HTTP_STATUS_AND_TOMBSTONE_GATE",
            passed=False,
            rejection_code="G3_LOGIN_OR_PERMISSION_WALL",
            reason="Crawled page returned a login, password, or permission-denied wall.",
            details={"http_status": http_status or 200, "access_restriction": "requires_login"},
        )

    if http_status is not None and http_status in ERROR_HTTP_STATUSES:
        return GateDecision(
            gate_id="G3_HTTP_STATUS_AND_TOMBSTONE_GATE",
            passed=False,
            rejection_code="HTTP_ERROR_STATUS",
            reason=f"Crawled page returned HTTP error status {http_status}.",
            details={"http_status": http_status},
        )

    tombstone_m = SOFT_404_TOMBSTONE_RE.search(title or "")
    if not tombstone_m and raw_head:
        m_html_title = re.search(r"<title[^>]*>([\s\S]{0,200}?)</title>", raw_head, re.I)
        if m_html_title:
            tombstone_m = SOFT_404_TOMBSTONE_RE.search(m_html_title.group(1))
    if not tombstone_m and raw_head:
        tombstone_m = _INVALID_CGI_COMMAND_RE.search(raw_head)
    if tombstone_m and not (is_authentic_wiki and rule_id in ARCHIVE_RECOVERY_RULES):
        return GateDecision(
            gate_id="G3_HTTP_STATUS_AND_TOMBSTONE_GATE",
            passed=False,
            rejection_code="SOFT_404_TOMBSTONE",
            reason=f"Page title matches error/soft-404 tombstone '{tombstone_m.group(0)}'.",
            details={"matched_tombstone": tombstone_m.group(0)},
        )

    return GateDecision(
        gate_id="G3_HTTP_STATUS_AND_TOMBSTONE_GATE",
        passed=True,
        reason=f"HTTP status {http_status or 200} without error, login wall, or challenge tombstone.",
    )


def check_g4_url_self_echo(
    *,
    rule_id: str,
    snippet: str = "",
    page_url: str = "",
    target_hosts: set[str] | None = None,
    evidence_metadata: dict[str, Any] | None = None,
) -> GateDecision:
    """Inline Gate G4 check usable in Pass 1, Pass 2 mutation/frontier, or Stage 1 batch gates."""
    if rule_id not in ("SIG_MULTI_DEPTH_URL_ENCODING", "SIG_GET_DISGUISED_MUTATION"):
        return GateDecision(
            gate_id="G4_SPIDER_PROBE_SELF_ECHO",
            passed=True,
            reason=f"Rule {rule_id} not subject to URL self-echo gate.",
        )

    norm_hosts = {_normalize_host(h) for h in (target_hosts or set()) if h}
    page_host = _normalize_host(urlsplit(page_url).hostname or "")
    if page_host:
        norm_hosts.add(page_host)

    clean_snippet = (snippet or "").replace("\\/", "/")
    urls_to_inspect: list[str] = []
    if clean_snippet:
        urls_to_inspect.append(clean_snippet)
        urls_to_inspect.extend(re.findall(r"https?://[^\s\"'<>`]+", clean_snippet))
    if page_url:
        urls_to_inspect.append(page_url)

    ev_meta = evidence_metadata or {}
    for raw_cand in urls_to_inspect:
        cand = raw_cand.strip().rstrip(".,;:)")
        unwrapped = _unwrap_all_percent(cand, max_depth=5)
        sp = urlsplit(cand)
        cand_host = _normalize_host(sp.hostname or "")
        q_pairs = parse_qsl(sp.query.replace(";", "&"), keep_blank_values=True)

        # 1. Login / auth redirect echoing SentinalWikiSpider's own discovery probe
        if LOGIN_AUTH_PATH_RE.search(sp.path or cand):
            for k, v in q_pairs:
                if k.lower() in REDIRECT_PARAM_KEYS:
                    v_unq = _unwrap_all_percent(v, max_depth=5)
                    if SPIDER_PROBE_MARKERS_RE.search(v_unq):
                        return GateDecision(
                            gate_id="G4_SPIDER_PROBE_SELF_ECHO",
                            passed=False,
                            rejection_code="SPIDER_PROBE_URL_SELF_ECHO",
                            reason=(
                                f"Login/auth redirect '{sp.path}' echoes SentinalWikiSpider discovery probe "
                                f"inside '{k}=' parameter."
                            ),
                            details={"redirect_param": k, "decoded_value": v_unq[:200]},
                        )
            if SPIDER_PROBE_MARKERS_RE.search(unwrapped):
                return GateDecision(
                    gate_id="G4_SPIDER_PROBE_SELF_ECHO",
                    passed=False,
                    rejection_code="SPIDER_PROBE_URL_SELF_ECHO",
                    reason=f"Login/auth redirect echoes spider discovery probe in '{cand[:120]}'.",
                    details={"decoded_url": unwrapped[:200]},
                )

        # 2. OAuth2 login button on login page
        if OAUTH_REDIRECT_HOST_RE.search(cand) or OAUTH_REDIRECT_HOST_RE.search(unwrapped):
            if LOGIN_AUTH_PATH_RE.search(page_url) or "redirect_uri=" in unwrapped.lower():
                return GateDecision(
                    gate_id="G4_SPIDER_PROBE_SELF_ECHO",
                    passed=False,
                    rejection_code="SPIDER_PROBE_URL_SELF_ECHO",
                    reason="Benign SSO/OAuth login button URL with encoded redirect_uri on auth page.",
                    details={"oauth_url": cand[:180]},
                )

        # 3. Same-host WordPress oEmbed / canonical link double-encoding spider's own probe path
        if rule_id == "SIG_MULTI_DEPTH_URL_ENCODING":
            unwrapped_sp = urlsplit(unwrapped)
            unwrapped_host = _normalize_host(unwrapped_sp.hostname or cand_host)
            if (unwrapped_host in norm_hosts or not unwrapped_host) and SPIDER_PROBE_MARKERS_RE.search(unwrapped):
                return GateDecision(
                    gate_id="G4_SPIDER_PROBE_SELF_ECHO",
                    passed=False,
                    rejection_code="SPIDER_PROBE_URL_SELF_ECHO",
                    reason=(
                        f"Same-host link double-encodes SentinalWikiSpider's own discovery probe "
                        f"('{unwrapped[:140]}')."
                    ),
                    details={"decoded_url": unwrapped[:200]},
                )

        # 4. SIG_GET_DISGUISED_MUTATION triggered on a login redirect or read-only probe URL
        if rule_id == "SIG_GET_DISGUISED_MUTATION":
            if LOGIN_AUTH_PATH_RE.search(unwrapped) and any(
                k.lower() in REDIRECT_PARAM_KEYS for k, _ in q_pairs
            ):
                return GateDecision(
                    gate_id="G4_SPIDER_PROBE_SELF_ECHO",
                    passed=False,
                    rejection_code="SPIDER_PROBE_URL_SELF_ECHO",
                    reason="Login redirect URL (?back= / ?success_redirect_url=) triggered GET mutation heuristic.",
                    details={"url": cand[:200]},
                )
            if (
                cand_host in norm_hosts
                and SPIDER_PROBE_MARKERS_RE.search(unwrapped)
                and not re.search(
                    r"(?:_method=(?:POST|PUT|DELETE|PATCH)|action=(?:save|append|write|delete))",
                    unwrapped,
                    re.I,
                )
            ):
                if ev_meta.get("mutation_keys") != ["get_form"]:
                    return GateDecision(
                        gate_id="G4_SPIDER_PROBE_SELF_ECHO",
                        passed=False,
                        rejection_code="SPIDER_PROBE_URL_SELF_ECHO",
                        reason="Read-only spider probe endpoint echoed as GET mutation URL.",
                        details={"url": cand[:200]},
                    )

    return GateDecision(
        gate_id="G4_SPIDER_PROBE_SELF_ECHO",
        passed=True,
        reason="No spider probe self-echo or auth-redirect loop detected.",
    )


def _check_g4_spider_probe_self_echo(
    finding: NormalizedFinding,
    page: NormalizedPage,
    target: NormalizedTarget,
) -> GateDecision:
    target_hosts = {
        h
        for h in (
            _normalize_host(target.hostname),
            _normalize_host(urlsplit(target.wiki_url).hostname or ""),
            _normalize_host(urlsplit(page.page_url or "").hostname or ""),
            target.ip_address.strip().lower(),
        )
        if h
    }
    return check_g4_url_self_echo(
        rule_id=finding.raw.rule_id,
        snippet=finding.raw.matched_snippet or "",
        page_url=page.page_url or "",
        target_hosts=target_hosts,
        evidence_metadata=finding.raw.evidence_metadata,
    )


def _check_g3_status_and_tombstone(
    finding: NormalizedFinding,
    page: NormalizedPage,
    rev: NormalizedRevision,
) -> GateDecision:
    decision = check_g3_http_status_and_tombstone(
        http_status=page.page_http_status,
        title=page.page_title or "",
        raw_html=rev.raw_html or "",
        page_url=page.page_url or "",
        rule_id=finding.raw.rule_id,
    )
    if not decision.passed:
        page.is_error_or_tombstone = True
    return decision


def _check_g1_decoder_echo_dedup(target: NormalizedTarget) -> None:
    """Gate G1: Collapse url_unquote_dN decoded-layer duplicates into their layer-0 parent finding."""
    for page in target.pages:
        layer0_by_rule: dict[str, list[NormalizedFinding]] = {}
        all_page_findings: list[NormalizedFinding] = []
        for rev in page.revisions:
            for f in rev.findings:
                all_page_findings.append(f)
                if not f.is_decoded_layer_finding:
                    layer0_by_rule.setdefault(f.raw.rule_id, []).append(f)

        for f in all_page_findings:
            if not f.is_decoded_layer_finding:
                f.gate_decisions.append(
                    GateDecision(
                        gate_id="G1_DECODER_ECHO_DEDUP",
                        passed=True,
                        reason="Layer-0 primary surface finding.",
                    )
                )
                continue

            if is_url_unquote_only_chain(f.decoded_transform_chain):
                siblings = layer0_by_rule.get(f.raw.rule_id, [])
                matched_parent: NormalizedFinding | None = None
                f_terms = tuple(sorted(f.raw.evidence_metadata.get("matched_terms") or []))
                f_tok = str(f.raw.evidence_metadata.get("matched_token") or "")
                f_snip = (f.raw.matched_snippet or "")[:100]

                for cand in siblings:
                    c_terms = tuple(sorted(cand.raw.evidence_metadata.get("matched_terms") or []))
                    c_tok = str(cand.raw.evidence_metadata.get("matched_token") or "")
                    c_snip = (cand.raw.matched_snippet or "")[:100]
                    if (
                        (f_terms and f_terms == c_terms)
                        or (f_tok and f_tok == c_tok)
                        or (f_snip and f_snip == c_snip)
                        or (not f_terms and not f_tok)
                    ):
                        matched_parent = cand
                        break
                if matched_parent is None and siblings:
                    matched_parent = siblings[0]

                if matched_parent is not None:
                    f.collapsed_into_uid = matched_parent.uid
                    if f.uid not in matched_parent.collapsed_duplicate_uids:
                        matched_parent.collapsed_duplicate_uids.append(f.uid)
                    f.gate_decisions.append(
                        GateDecision(
                            gate_id="G1_DECODER_ECHO_DEDUP",
                            passed=False,
                            rejection_code="DECODER_URL_UNQUOTE_ECHO_DUP",
                            reason=(
                                f"Decoded-layer ({f.decoded_transform_chain}) echoes layer-0 finding "
                                f"{matched_parent.uid} for rule {f.raw.rule_id} without Base64 unwrapping."
                            ),
                            details={
                                "parent_uid": matched_parent.uid,
                                "transform_chain": f.decoded_transform_chain,
                            },
                        )
                    )
                    continue

            f.gate_decisions.append(
                GateDecision(
                    gate_id="G1_DECODER_ECHO_DEDUP",
                    passed=True,
                    reason=(
                        f"Genuine decoded-layer finding ({f.decoded_transform_chain or 'layer>=1'}) "
                        "not duplicating a layer-0 URL-unquote echo."
                    ),
                )
            )


def _check_g7_revision_content_dedup(target: NormalizedTarget) -> None:
    """Gate G7: Collapse cross-probe identical sha256_raw catch-all clones on the same target."""
    canonical_by_sha: dict[str, tuple[str, str]] = {}

    for page in target.pages:
        for rev in page.revisions:
            sha = (rev.sha256_raw or "").strip()
            if sha and len(sha) >= 16:
                prev = canonical_by_sha.get(sha)
                if prev is None:
                    canonical_by_sha[sha] = (page.page_url, rev.revision_key)
                elif prev[0] != page.page_url:
                    rev.is_catchall_clone = True
                    rev.canonical_clone_of = prev[0]

            for f in rev.findings:
                if rev.is_catchall_clone:
                    f.gate_decisions.append(
                        GateDecision(
                            gate_id="G7_REVISION_CONTENT_DEDUP",
                            passed=False,
                            rejection_code="CATCHALL_IDENTICAL_CONTENT_CLONE",
                            reason=(
                                f"Identical raw content SHA-256 ({sha[:12]}...) already captured at "
                                f"canonical URL '{rev.canonical_clone_of}'."
                            ),
                            details={
                                "sha256_raw": sha,
                                "canonical_url": rev.canonical_clone_of,
                            },
                        )
                    )
                else:
                    f.gate_decisions.append(
                        GateDecision(
                            gate_id="G7_REVISION_CONTENT_DEDUP",
                            passed=True,
                            reason="Unique canonical revision surface.",
                        )
                    )


def run_stage1_noise_gates(targets: Sequence[NormalizedTarget]) -> dict[str, int]:
    """Execute deterministic Gates G1..G7 across all normalized targets.
    Returns aggregate rejection counts per gate_id."""
    from sentinal_wiki_spider.forensics.app_fingerprints import (
        fingerprint_target,
        has_authentic_wiki_markers,
    )

    rejection_counts: dict[str, int] = {
        "G1_DECODER_ECHO_DEDUP": 0,
        "G2_STATIC_ASSET_EXCLUSION": 0,
        "G3_HTTP_STATUS_AND_TOMBSTONE_GATE": 0,
        "G4_SPIDER_PROBE_SELF_ECHO": 0,
        "G5_NON_WIKI_APP_FINGERPRINT": 0,
        "G6_SYNTHETIC_HANDLE_SANITIZER": 0,
        "G7_REVISION_CONTENT_DEDUP": 0,
    }

    for target in targets:
        app_matches = fingerprint_target(target)
        top_app = app_matches[0] if app_matches else None
        is_non_wiki_app = top_app is not None and top_app.confidence >= 0.70

        _check_g1_decoder_echo_dedup(target)

        for page in target.pages:
            static_hit, static_reason = is_static_asset_url(
                page.page_url, page.page_slug, page.page_title or ""
            )
            page.is_static_asset = static_hit

            for rev in page.revisions:
                is_authentic_wiki_rev = bool(
                    has_authentic_wiki_markers(
                        html=rev.raw_html,
                        url=page.page_url,
                        title=page.page_title or target.wiki_title or "",
                    )
                )

                syn_rev, _ = is_synthetic_handle(
                    rev.author_handle, is_non_wiki_target=is_non_wiki_app
                )
                if syn_rev:
                    rev.sanitized_author_handle = "(unattributed_non_wiki)"
                else:
                    rev.sanitized_author_handle = rev.author_handle or "(unattributed)"

                for f in rev.findings:
                    # G2: Static Asset Surface Filter
                    if static_hit and not (
                        is_authentic_wiki_rev
                        and not STATIC_ASSET_EXT_RE.search(urlsplit(page.page_url).path)
                    ):
                        f.gate_decisions.append(
                            GateDecision(
                                gate_id="G2_STATIC_ASSET_EXCLUSION",
                                passed=False,
                                rejection_code="STATIC_ASSET_SURFACE",
                                reason=static_reason,
                                details={"page_url": page.page_url, "page_slug": page.page_slug},
                            )
                        )
                    else:
                        f.gate_decisions.append(
                            GateDecision(
                                gate_id="G2_STATIC_ASSET_EXCLUSION",
                                passed=True,
                                reason="Not a static code/asset bundle URL.",
                            )
                        )

                    # G3: HTTP Status & Tombstone Gate
                    f.gate_decisions.append(_check_g3_status_and_tombstone(f, page, rev))

                    # G4: Spider Probe Self-Echo Filter
                    f.gate_decisions.append(_check_g4_spider_probe_self_echo(f, page, target))

                    # G5: Non-Wiki Application Shell Fingerprint
                    if is_non_wiki_app and top_app is not None:
                        ver_str = f" {top_app.version}" if top_app.version else ""
                        f.gate_decisions.append(
                            GateDecision(
                                gate_id="G5_NON_WIKI_APP_FINGERPRINT",
                                passed=False,
                                rejection_code="NON_WIKI_APP_SHELL",
                                reason=(
                                    f"Target identified as non-wiki application '{top_app.app_name}{ver_str}' "
                                    f"({top_app.app_category}, conf={top_app.confidence:.2f})."
                                ),
                                details={
                                    "app_name": top_app.app_name,
                                    "version": top_app.version,
                                    "category": top_app.app_category,
                                    "matched_markers": top_app.matched_markers,
                                },
                            )
                        )
                    else:
                        f.gate_decisions.append(
                            GateDecision(
                                gate_id="G5_NON_WIKI_APP_FINGERPRINT",
                                passed=True,
                                reason="No known non-wiki application shell detected.",
                            )
                        )

                    # G6: Synthetic Handle Sanitizer
                    syn_f, syn_reason = is_synthetic_handle(
                        f.raw.author_handle, is_non_wiki_target=is_non_wiki_app
                    )
                    if syn_f:
                        f.sanitized_author_handle = "(unattributed_non_wiki)"
                        f.handle_was_sanitized = True
                        f.gate_decisions.append(
                            GateDecision(
                                gate_id="G6_SYNTHETIC_HANDLE_SANITIZER",
                                passed=False,
                                rejection_code="SYNTHETIC_NON_WIKI_HANDLE",
                                reason=syn_reason,
                                details={"raw_handle": f.raw.author_handle},
                            )
                        )
                    else:
                        f.sanitized_author_handle = f.raw.author_handle or "(unattributed)"
                        f.gate_decisions.append(
                            GateDecision(
                                gate_id="G6_SYNTHETIC_HANDLE_SANITIZER",
                                passed=True,
                                reason="Author handle passed synthetic-leak check.",
                            )
                        )

        _check_g7_revision_content_dedup(target)

        hard_gate_ids = {
            "G1_DECODER_ECHO_DEDUP",
            "G2_STATIC_ASSET_EXCLUSION",
            "G3_HTTP_STATUS_AND_TOMBSTONE_GATE",
            "G4_SPIDER_PROBE_SELF_ECHO",
        }
        for page in target.pages:
            for rev in page.revisions:
                for f in rev.findings:
                    hard_codes: list[str] = []
                    struct_score = 1.0
                    for gd in f.gate_decisions:
                        if not gd.passed:
                            rejection_counts[gd.gate_id] = rejection_counts.get(gd.gate_id, 0) + 1
                            if gd.gate_id in hard_gate_ids:
                                hard_codes.append(gd.rejection_code or gd.gate_id)
                            elif gd.gate_id == "G5_NON_WIKI_APP_FINGERPRINT":
                                struct_score -= 0.75
                            elif gd.gate_id == "G6_SYNTHETIC_HANDLE_SANITIZER":
                                struct_score -= 0.25
                            elif gd.gate_id == "G7_REVISION_CONTENT_DEDUP":
                                struct_score -= 0.20

                    f.hard_rejection_codes = hard_codes
                    f.hard_rejected = bool(hard_codes)
                    f.struct_score = round(max(0.0, min(1.0, struct_score)), 3)

    return rejection_counts


__all__ = [
    "ARCHIVE_RECOVERY_RULES",
    "ERROR_HTTP_STATUSES",
    "GENERIC_PLACEHOLDER_HANDLES",
    "LOGIN_AUTH_PATH_RE",
    "OAUTH_REDIRECT_HOST_RE",
    "PURE_NUMERIC_RE",
    "REDIRECT_PARAM_KEYS",
    "SOFT_404_TOMBSTONE_RE",
    "SPIDER_PROBE_MARKERS_RE",
    "STATIC_ASSET_EXT_RE",
    "STATIC_ASSET_FILENAME_RE",
    "STATIC_ASSET_PATH_PREFIXES",
    "SYNTHETIC_HANDLE_EXACT",
    "check_g3_http_status_and_tombstone",
    "check_g4_url_self_echo",
    "is_login_or_oauth_redirect_url",
    "is_static_asset_url",
    "is_synthetic_handle",
    "is_url_unquote_only_chain",
    "run_stage1_noise_gates",
    "sanitize_author_handle",
]
