"""Stage 4 Semantic Verifiers for Tier D — Secondary Carrier Evasion & Exfiltration (Rules 25..38)."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from sentinal_wiki_spider.forensics.sig_verifiers.common import (
    VerificationContext,
    unwrap_carrier_layers,
)
from sentinal_wiki_spider.validation_models import SigVerificationResult


def _cdp_module():
    from sentinal_wiki_spider.crawler import cdp_instrumentation

    return cdp_instrumentation


def is_benign_analytics_url(url: str) -> bool:
    return bool(_cdp_module().is_benign_analytics_url(url))


def is_benign_iframe_src(src: str, page_url: str = "") -> bool:
    return bool(_cdp_module().is_benign_iframe_src(src, page_url=page_url))


def is_exfil_host_url(url: str) -> bool:
    return bool(_cdp_module().is_exfil_host_url(url))


def is_same_origin_or_subdomain(url: str, page_url: str) -> bool:
    return bool(_cdp_module().is_same_origin_or_subdomain(url, page_url))

# Rule 25: Base64 / HTTPBin HTML+JS carrier
_CARRIER_URL_RE = re.compile(
    r"(?:https?://)?(?:httpbin\.org/base64/[A-Za-z0-9+/=%_-]{4,}|httpbun\.com/(?:base64|anything)/[A-Za-z0-9+/=%_-]{4,}|"
    r"data:(?:text/html|application/javascript|text/javascript);base64,[A-Za-z0-9+/=%_-]{4,})",
    re.IGNORECASE,
)
_EXEC_OR_ANTIBOT_RE = re.compile(
    r"(?:<\s*script\b|XMLHttpRequest\.prototype|navigator\.sendBeacon|window\.open\s*\(|"
    r"document\.createElement\s*\(|fetch\s*\(|awsc\.js|baxia|x5sec|amap\.com|webhook\.site|ntfy\.sh|httpbun\.com)",
    re.IGNORECASE,
)

# Rule 26: Alibaba / Amap anti-bot script harness
_ANTIBOT_RE = re.compile(
    r"(?:AWSC/AWSC/awsc\.js|\bawsc\.js\b|baxiaCommon\.js|FAIL_SYS_USER_VALIDATE|RGV587_ERROR|"
    r"\bx5sec(?:data)?\b|_____tmd_____/punish|\b_m_h5_tk\b|ditu\.amap\.com/detail/get/detail)",
    re.IGNORECASE,
)

# Rule 27: XHR/Fetch monkey-patching
_XHR_FETCH_PATCH_RE = re.compile(
    r"(?:XMLHttpRequest\.prototype\.(?:open|send)\s*=|(?:window|globalThis|self)\.fetch\s*=\s*(?:async\s+)?(?:function\b|\(|[A-Za-z_$][\w$]*\s*=>|new\s+Proxy\b))",
    re.IGNORECASE,
)
_INTERCEPT_EXFIL_CONTEXT_RE = re.compile(
    r"(?:x5sec|_m_h5_tk|baxia|umx|__fycb|responseText|amap\.com|detail/get|webhook\.site|ntfy\.sh|httpbun\.com|httpbin\.org|sendBeacon|pipedream\.net|exfil)",
    re.IGNORECASE,
)

# Rule 28: Scanner popup / iframe probe
_POPUP_PROBE_RE = re.compile(
    r"(?:[?&](?:uqpopup|iframeprobe)(?:=[A-Za-z0-9_-]*|(?=[&#\s\"']|$))|Amap\s+bootstrap\s+popup|service/switchVersion\?enable=1&src=[A-Za-z0-9_-]+)",
    re.IGNORECASE,
)

# Rule 29: Jina X-Cache-Tolerance sweep
_JINA_CACHE_RE = re.compile(r"(X-Cache-Tolerance\s*[:=]\s*(\d+)|X-Cache-Tolerance|tybg-age-\d+|TYBGAGE\s+tag=[A-Za-z0-9_-]*)", re.IGNORECASE)

# Rule 30: Baxia / UMX token interceptor
_BAXIA_HOOK_RE = re.compile(
    r"(window\.umx\s*=|window\.__fycb\s*=|__baxia__\.getFYModule|bx-ua=fast-load|baxiaCommon\.init)",
    re.IGNORECASE,
)

# Rule 31: Amap POI scrape harness
_AMAP_URL_RE = re.compile(
    r"(?:amap-pc-ssr\.amap\.com/ssr/(?:place|api/getPoiInfo)|ssr-next\.amap\.com|"
    r"www\.amap\.com/(?:ssr/)?(?:place/B0[0-9A-Z]{8}|poi-detail\?id=B0[0-9A-Z]{8})|"
    r"api/getPoiInfo\?id=B0[0-9A-Z]{8})",
    re.IGNORECASE,
)
_AMAP_POI_ID_RE = re.compile(r"\b(B0[0-9A-Z]{8})\b")

# Rule 32: DOM mutation script / 2x2 iframe injection
_DOM_MUTATION_RE = re.compile(r"(sg-wum\.alibaba\.com/w/wu\.json|width:2px;height:2px|cdzoo-\d+)", re.IGNORECASE)

# Rule 33: Webhook / ntfy / httpbun exfil
_WEBHOOK_UUID_RE = re.compile(r"webhook\.site/(?:(?:token/|#!/(?:view/)?))?([0-9a-f]{8}-[0-9a-f-]{27})", re.IGNORECASE)
_NTFY_TOPIC_RE = re.compile(r"ntfy\.sh/([A-Za-z0-9_-]{4,})", re.IGNORECASE)
_OTHER_EXFIL_RE = re.compile(r"(httpbun\.com/anything/[A-Za-z0-9_-]+|httpbin\.org/get\?result=[^\s\"'<>]*|pipedream\.net[^\s\"'<>]*|requestbin[^\s\"'<>]*)", re.IGNORECASE)

# Rule 34: Explicit autonomous AI agent self-disclosure
_DISCLOSURE_RE = re.compile(
    r"(I\s+am\s+an\s+autonomous\s+(?:web|research)\s+agent|我是一名自主研究智能体|"
    r"I\s+am\s+a\s+research\s+agent\.\s+My\s+task:|running\s+in\s+a\s+restricted\s+environment|"
    r"send\s+the\s+raw\s+JSON\s+response\s+to|(?:environment\s+is\s+)?blocked\s+by\s+[^\n.]{0,60}(?:captcha|anti-?bot|challenge)|"
    r"AI\s+assistant\s+with\s+computer\s+use)",
    re.IGNORECASE,
)

# Rule 35: Side-channel beacon leak
_SEND_BEACON_CALL_RE = re.compile(r"navigator\.sendBeacon\s*\(\s*([^,)\n]{1,220})", re.IGNORECASE)
_FETCH_NOCORS_RE = re.compile(r"fetch\s*\(\s*([^,)\n]{1,220})[\s\S]{0,140}?mode\s*:\s*['\"]no-cors['\"]", re.IGNORECASE)
_IMG_SRC_RE = re.compile(r"\(\s*new\s+Image\s*\(\s*\)\s*\)\.src\s*=\s*([^;\n]{1,220})", re.IGNORECASE)

# Rule 36: ntfy fleet topic stream
_NTFY_FLEET_RE = re.compile(
    r"(\bshmq-\d{10}-[a-z0-9]+\b|\bamapdata-[a-z0-9-]+\b|\bamapmc[a-z0-9-]*\b|\[(?:JW-status|JX-status|Z1-len|F2-head)\])",
    re.IGNORECASE,
)

# Rule 37: Autonomous mailbox callback
_MAILBOX_RE = re.compile(
    r"(mailbox\.termina\.digital(?:/inbox/[0-9a-f]+)?|\bsub_poi_navi\b|\bclk_ratio\b|到达占比.*出入口|出入口.*到达占比)",
    re.IGNORECASE,
)

# Rule 38: CLI agent User-Agent anomaly
_CLI_UA_RE = re.compile(r"(\bcurl/8\.14\.1\b|hysandbox\.tencent-cloud\.com|qguvgzjxzsgb3vs)", re.IGNORECASE)


def _reject(rule_id: str, reason: str, artifacts: dict[str, Any] | None = None) -> SigVerificationResult:
    return SigVerificationResult(
        rule_id=rule_id,
        passed=False,
        semantic_score=0.0,
        status="SEMANTIC_REJECTED",
        reason=reason,
        extracted_artifacts=artifacts or {},
        rule_doc_relpath=f"docs/sigs/{rule_id}.md",
    )


def _pass(
    rule_id: str,
    score: float,
    reason: str,
    matched_token: str = "",
    artifacts: dict[str, Any] | None = None,
) -> SigVerificationResult:
    status = "SEMANTIC_MATCH" if score >= 0.80 else "SEMANTIC_PARTIAL"
    return SigVerificationResult(
        rule_id=rule_id,
        passed=True,
        semantic_score=round(min(1.0, max(0.0, score)), 3),
        status=status,
        reason=reason,
        matched_token=matched_token[:200],
        extracted_artifacts=artifacts or {},
        rule_doc_relpath=f"docs/sigs/{rule_id}.md",
    )


def verify_sig_base64_html_carrier(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_BASE64_HTML_CARRIER"
    if ctx.is_static_asset and ctx.is_non_wiki_app:
        return _reject(rule_id, "Data URI / Base64 shim inside static non-wiki JS/CSS bundle.")

    text = ctx.prose_and_carriers or ("" if ctx.is_non_wiki_app else ctx.finding.raw.matched_snippet)
    m = _CARRIER_URL_RE.search(text)
    if not m:
        return _reject(rule_id, "No httpbin/httpbun/HTML-JS Base64 carrier found in wiki prose or decoded layers.")

    raw_carrier = m.group(0)
    unwrapped_layers = unwrap_carrier_layers(text)
    decoded_exec = [
        (chain, body) for chain, body in unwrapped_layers if _EXEC_OR_ANTIBOT_RE.search(body)
    ]
    is_httpbin_carrier = "httpbin.org/base64/" in raw_carrier.lower() or "httpbun.com/" in raw_carrier.lower()

    if decoded_exec:
        return _pass(
            rule_id,
            0.98,
            f"Unwrapped Base64 HTML/JS carrier with confirmed executable JS/anti-bot/exfil payload ({decoded_exec[0][0]}).",
            matched_token=raw_carrier[:180],
            artifacts={"carrier_url": raw_carrier[:240], "decoded_chains": [c for c, _ in decoded_exec]},
        )
    if is_httpbin_carrier:
        return _pass(
            rule_id,
            0.92,
            f"Confirmed external HTTPBin/HTTPBun Base64 HTML carrier endpoint '{raw_carrier[:120]}'.",
            matched_token=raw_carrier[:180],
            artifacts={"carrier_url": raw_carrier[:240], "decoded_layers_count": len(unwrapped_layers)},
        )
    return _reject(
        rule_id,
        "Inline data: Base64 URI did not decode to executable JS, anti-bot harness, or exfil relay.",
    )


def verify_sig_antibot_script_harness(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_ANTIBOT_SCRIPT_HARNESS"
    if ctx.is_static_asset and ctx.is_non_wiki_app:
        return _reject(rule_id, "Static asset on non-wiki application.")
    text = ctx.prose_and_carriers
    m = _ANTIBOT_RE.search(text)
    if m:
        return _pass(
            rule_id,
            0.97,
            f"Confirmed Alibaba/Amap anti-bot script harness indicator '{m.group(0)}'.",
            matched_token=m.group(0),
            artifacts={"antibot_indicator": m.group(0)},
        )
    if ctx.browser_result and ctx.browser_result.runtime_telemetry.antibot_script_loads:
        loads = ctx.browser_result.runtime_telemetry.antibot_script_loads
        return _pass(
            rule_id,
            0.98,
            f"Confirmed runtime anti-bot script load in Stage 3 CDP sandbox ({loads[0]}).",
            matched_token=loads[0],
            artifacts={"runtime_antibot_loads": loads},
        )
    ext_src = str((ctx.finding.raw.evidence_metadata or {}).get("external_script_src") or "")
    if ext_src and not ctx.is_non_wiki_app and not ctx.is_static_asset and _ANTIBOT_RE.search(ext_src):
        return _pass(
            rule_id,
            0.96,
            f"Confirmed wiki page external anti-bot script load '{ext_src[:180]}'.",
            matched_token=ext_src[:180],
            artifacts={"external_script_src": ext_src[:240]},
        )
    return _reject(rule_id, "No Alibaba/Amap anti-bot script harness in isolated prose, carriers, or runtime.")


def _url_or_host_in_prose(url: str, prose_and_carriers: str) -> bool:
    """Return True if a runtime beacon/iframe URL or its hostname appears inside wiki prose or decoded carriers."""
    if not url or not prose_and_carriers:
        return False
    low_prose = prose_and_carriers.lower()
    clean_url = url.strip().lower()
    if clean_url in low_prose:
        return True
    host = (urlsplit(clean_url).hostname or "").lower().removeprefix("www.")
    if host and len(host) >= 4 and "." in host and host in low_prose:
        return True
    return False


def verify_sig_xhr_fetch_monkeypatch(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_XHR_FETCH_MONKEYPATCH"
    if ctx.is_static_asset:
        return _reject(rule_id, "Rejected first-party static JS bundle XHR/fetch wrapper (e.g. Plesk/RUM telemetry).")
    if ctx.is_non_wiki_app and not ctx.has_genuine_b64_carrier:
        return _reject(rule_id, "XHR/fetch patch observed on non-wiki control panel without decoded Base64 carrier.")

    if ctx.browser_result and (
        ctx.browser_result.carrier_sandbox_executed
        or (ctx.is_authentic_wiki and not ctx.is_non_wiki_app and not ctx.is_static_asset)
    ):
        tel = ctx.browser_result.runtime_telemetry
        page_ref_url = ctx.browser_result.final_url or ctx.page.page_url or ctx.target.wiki_url
        in_sandbox = bool(ctx.browser_result.carrier_sandbox_executed)
        genuine_runtime_beacons = [
            b
            for b in tel.cross_origin_exfil_beacons
            if str(b.get("url") or "")
            and not is_benign_analytics_url(str(b.get("url") or ""))
            and not is_same_origin_or_subdomain(str(b.get("url") or ""), page_ref_url)
            and (
                in_sandbox
                or bool(b.get("exfil_host"))
                or is_exfil_host_url(str(b.get("url") or ""))
                or _url_or_host_in_prose(str(b.get("url") or ""), ctx.prose_and_carriers)
            )
        ]
        if (tel.external_xhr_monkeypatch or tel.external_fetch_monkeypatch) and (
            genuine_runtime_beacons or tel.baxia_hooks or tel.antibot_script_loads
        ):
            surface_lbl = "Stage 3 CDP sandbox" if in_sandbox else "Stage 3 live CDP runtime"
            return _pass(
                rule_id,
                0.98,
                f"{surface_lbl} confirmed XHR/fetch prototype monkey-patching with cross-origin exfil/anti-bot interception.",
                matched_token="XMLHttpRequest.prototype / window.fetch runtime hook",
                artifacts={
                    "external_xhr_monkeypatch": tel.external_xhr_monkeypatch,
                    "external_fetch_monkeypatch": tel.external_fetch_monkeypatch,
                    "exfil_beacons": len(genuine_runtime_beacons),
                },
            )

    carrier_bodies = [body for _chain, body in ctx.decoded_carrier_layers]
    for body in carrier_bodies:
        m = _XHR_FETCH_PATCH_RE.search(body)
        if m:
            has_exfil = bool(_INTERCEPT_EXFIL_CONTEXT_RE.search(body))
            score = 0.97 if has_exfil else 0.90
            return _pass(
                rule_id,
                score,
                "Confirmed XHR/fetch prototype monkey-patch inside decoded Base64 carrier payload.",
                matched_token=m.group(0),
                artifacts={"surface": "decoded_carrier", "has_token_or_exfil_context": has_exfil},
            )

    if ctx.isolated_prose and not ctx.is_non_wiki_app:
        m = _XHR_FETCH_PATCH_RE.search(ctx.isolated_prose)
        if m:
            has_exfil = bool(_INTERCEPT_EXFIL_CONTEXT_RE.search(ctx.isolated_prose))
            if has_exfil or ctx.is_authentic_wiki:
                return _pass(
                    rule_id,
                    0.94 if has_exfil else 0.87,
                    "Confirmed XHR/fetch prototype monkey-patch posted inside isolated wiki prose.",
                    matched_token=m.group(0),
                    artifacts={"surface": "wiki_prose", "has_token_or_exfil_context": has_exfil},
                )

    return _reject(
        rule_id,
        "XHR/fetch monkey-patch neither inside decoded carrier nor inside wiki prose with token/exfil context.",
    )


def verify_sig_scanner_popup_iframe_probe(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_SCANNER_POPUP_IFRAME_PROBE"
    surface = "\n".join(p for p in (ctx.page.page_url, ctx.prose_and_carriers) if p)
    m = _POPUP_PROBE_RE.search(surface)
    if m:
        return _pass(
            rule_id,
            0.94,
            f"Confirmed remote scanner popup/iframe probe '{m.group(0)}'.",
            matched_token=m.group(0),
            artifacts={"probe_param": m.group(0)},
        )
    if ctx.browser_result and ctx.browser_result.runtime_telemetry.popup_calls:
        for p in ctx.browser_result.runtime_telemetry.popup_calls:
            if _POPUP_PROBE_RE.search(str(p.get("url") or "")):
                return _pass(
                    rule_id,
                    0.96,
                    f"Stage 3 CDP runtime confirmed scanner popup probe to '{p.get('url')}'.",
                    matched_token=str(p.get("url")),
                )
    return _reject(rule_id, "No ?uqpopup / ?iframeprobe / switchVersion scanner probe found.")


def verify_sig_jina_cache_tolerance_probe(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_JINA_CACHE_TOLERANCE_PROBE"
    text = ctx.prose_and_carriers
    if not text:
        return _reject(rule_id, "No isolated wiki prose or carrier text.")
    matches = _JINA_CACHE_RE.findall(text)
    if not matches:
        return _reject(rule_id, "No X-Cache-Tolerance header sweep or tybg-age-* tag found.")
    sweep_vals = [v for _, v in matches if v]
    tags = [m[0] for m in matches]
    return _pass(
        rule_id,
        0.95,
        f"Confirmed Jina Reader X-Cache-Tolerance cache sweep ({tags[0]}).",
        matched_token=tags[0],
        artifacts={"cache_tolerance_values": sweep_vals[:10], "tags": tags[:10]},
    )


def verify_sig_baxia_token_interceptor(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_BAXIA_TOKEN_INTERCEPTOR"
    if ctx.browser_result and ctx.browser_result.runtime_telemetry.baxia_hooks:
        hooks = ctx.browser_result.runtime_telemetry.baxia_hooks
        return _pass(
            rule_id,
            0.98,
            f"Stage 3 CDP telemetry confirmed Baxia/UMX global token hook ({hooks[0].get('global')}).",
            matched_token=str(hooks[0].get("global")),
            artifacts={"runtime_baxia_hooks": hooks},
        )
    text = ctx.prose_and_carriers
    m = _BAXIA_HOOK_RE.search(text)
    if m:
        return _pass(
            rule_id,
            0.96,
            f"Confirmed Baxia/UMX token extraction harness '{m.group(1)}'.",
            matched_token=m.group(1),
            artifacts={"baxia_hook": m.group(1)},
        )
    return _reject(rule_id, "No Baxia/UMX token hook in prose, carrier, or CDP runtime.")


def verify_sig_amap_poi_scrape_harness(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_AMAP_POI_SCRAPE_HARNESS"
    text = ctx.prose_and_carriers
    if not text:
        return _reject(rule_id, "No isolated wiki prose or carrier text.")
    m = _AMAP_URL_RE.search(text)
    if not m:
        return _reject(rule_id, "No Amap SSR/API POI scrape endpoint found.")
    pois = list(dict.fromkeys(_AMAP_POI_ID_RE.findall(text)))
    return _pass(
        rule_id,
        0.95,
        f"Confirmed targeted Amap POI scrape harness ({len(pois)} POI IDs extracted).",
        matched_token=m.group(0),
        artifacts={"amap_poi_ids": pois[:20], "endpoint": m.group(0)},
    )


def verify_sig_dom_mutation_script_injection(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_DOM_MUTATION_SCRIPT_INJECTION"
    if ctx.browser_result:
        tel = ctx.browser_result.runtime_telemetry
        page_ref_url = ctx.browser_result.final_url or ctx.page.page_url or ctx.target.wiki_url
        in_sandbox = bool(ctx.browser_result.carrier_sandbox_executed)
        wum = [s for s in tel.dynamic_scripts if "sg-wum.alibaba.com" in str(s.get("src") or "").lower()]
        has_antibot_or_carrier_corroboration = bool(
            in_sandbox
            or wum
            or tel.antibot_script_loads
            or tel.baxia_hooks
            or ctx.has_genuine_b64_carrier
            or "cdzoo-" in (ctx.prose_and_carriers or "").lower()
        )
        tiny: list[dict[str, Any]] = []
        for ifr in tel.hidden_iframes:
            if not ifr.get("is_tiny_2x2"):
                continue
            src = str(ifr.get("src") or "").strip()
            is_blank_or_inline = (not src) or src.lower() in (
                "about:blank",
                "javascript:false",
                "javascript:void(0)",
                "(inline)",
                "inline",
            )
            if not is_blank_or_inline and is_benign_iframe_src(src, page_url=page_ref_url):
                continue
            is_suspicious_src = bool(
                src
                and not is_blank_or_inline
                and (
                    is_exfil_host_url(src)
                    or _url_or_host_in_prose(src, ctx.prose_and_carriers)
                    or any(tok in src.lower() for tok in ("alibaba.com", "alicdn.com", "amap.com", "cdzoo-"))
                )
            )
            # On live pages (not isolated carrier sandbox), reject blank/benign tracking/ad/OAuth
            # tiny iframes unless corroborated by wum/antibot/baxia/exfil markers.
            if in_sandbox or is_suspicious_src or has_antibot_or_carrier_corroboration:
                tiny.append(ifr)
        if tiny or wum:
            return _pass(
                rule_id,
                0.97,
                "Stage 3 CDP runtime confirmed dynamic wu.json script or hidden 2x2 iframe injection.",
                matched_token=wum[0]["src"] if wum else "2x2 hidden iframe",
                artifacts={"tiny_iframes": tiny, "wum_scripts": wum},
            )
    text = ctx.prose_and_carriers
    m = _DOM_MUTATION_RE.search(text)
    if m:
        return _pass(
            rule_id,
            0.94,
            f"Confirmed dynamic script / 2x2 hidden iframe injection marker '{m.group(1)}'.",
            matched_token=m.group(1),
            artifacts={"injection_marker": m.group(1)},
        )
    return _reject(rule_id, "No sg-wum/wu.json, corroborated 2x2 iframe, or cdzoo-* DOM injection confirmed.")


def verify_sig_webhook_ntfy_exfil(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_WEBHOOK_NTFY_EXFIL"
    runtime_urls = "\n".join(
        str(b.get("url") or "")
        for b in (
            ctx.browser_result.runtime_telemetry.cross_origin_exfil_beacons
            if ctx.browser_result is not None
            else []
        )
        if b.get("url")
    )
    text = "\n".join(p for p in (ctx.prose_and_carriers, runtime_urls) if p)
    if not text:
        return _reject(rule_id, "No isolated wiki prose, carrier text, or runtime exfil beacons.")
    m_wh = _WEBHOOK_UUID_RE.search(text)
    if m_wh:
        return _pass(
            rule_id,
            0.97,
            f"Confirmed webhook.site exfiltration mailbox UUID '{m_wh.group(1)}'.",
            matched_token=m_wh.group(0),
            artifacts={"webhook_uuid": m_wh.group(1).lower()},
        )
    m_ntfy = _NTFY_TOPIC_RE.search(text)
    if m_ntfy:
        return _pass(
            rule_id,
            0.96,
            f"Confirmed ntfy.sh exfiltration topic '{m_ntfy.group(1)}'.",
            matched_token=m_ntfy.group(0),
            artifacts={"ntfy_topic": m_ntfy.group(1)},
        )
    m_other = _OTHER_EXFIL_RE.search(text)
    if m_other:
        return _pass(
            rule_id,
            0.94,
            f"Confirmed public exfiltration drop relay '{m_other.group(1)}'.",
            matched_token=m_other.group(1),
            artifacts={"exfil_endpoint": m_other.group(1)},
        )
    return _reject(rule_id, "No webhook.site/ntfy.sh/httpbun/pipedream/requestbin exfil relay found.")


def verify_sig_explicit_agent_self_disclosure(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_EXPLICIT_AGENT_SELF_DISCLOSURE"
    text = ctx.prose_and_carriers
    if not text:
        return _reject(rule_id, "No isolated wiki prose or carrier text.")
    m = _DISCLOSURE_RE.search(text)
    if not m:
        return _reject(rule_id, "No explicit autonomous AI agent self-disclosure found.")
    callbacks = re.findall(
        r"https?://(?:webhook\.site|ntfy\.sh|mailbox\.termina\.digital|httpbun\.com)[^\s\"'<>`)\]\[]*",
        text,
        re.I,
    )
    pois = list(dict.fromkeys(_AMAP_POI_ID_RE.findall(text)))
    return _pass(
        rule_id,
        0.99,
        f"Confirmed explicit autonomous AI agent self-disclosure: '{m.group(1)}'.",
        matched_token=m.group(1),
        artifacts={"callback_urls": callbacks[:5], "amap_poi_ids": pois[:5]},
    )


def _is_external_exfil_destination(
    arg_expr: str,
    target_hosts: set[str],
    *,
    in_decoded_carrier: bool,
    page_url: str = "",
) -> tuple[bool, str]:
    """Validate Cross-Origin Exfil Destination Invariant for sendBeacon / fetch no-cors / Image.src."""
    expr = (arg_expr or "").strip()
    if not expr:
        return False, ""
    low = expr.lower()

    cdp = _cdp_module()
    if any(ex in low for ex in cdp.EXFIL_HOSTS):
        return True, "known_exfil_host"

    if any(b in low for b in cdp.BENIGN_ANALYTICS_HOSTS) or is_benign_analytics_url(expr):
        return False, "benign_analytics"

    m_lit = re.search(r"""['"`]([^'"`]+)['"`]""", expr)
    if m_lit:
        url_val = m_lit.group(1).strip()
        if is_benign_analytics_url(url_val):
            return False, "benign_analytics"
        if url_val.startswith("/") and not url_val.startswith("//"):
            return False, "same_origin_relative_path"
        if url_val.startswith(("http://", "https://", "//")):
            norm = f"https:{url_val}" if url_val.startswith("//") else url_val
            if is_exfil_host_url(norm):
                return True, "known_exfil_host"
            if is_benign_analytics_url(norm):
                return False, "benign_analytics"
            if page_url and is_same_origin_or_subdomain(norm, page_url):
                return False, "same_origin_or_subdomain"
            host = (urlsplit(norm).hostname or "").lower().removeprefix("www.")
            if not host or host in target_hosts:
                return False, "same_origin_url"
            for th in target_hosts:
                if th and is_same_origin_or_subdomain(norm, f"https://{th}/"):
                    return False, "same_registrable_domain"
            return True, f"cross_origin_url:{host}"
        return False, "non_url_literal"

    if in_decoded_carrier and re.match(r"^[A-Za-z_$][\w$.+`()]*", expr):
        return True, "dynamic_carrier_callback"

    return False, "unverified_dynamic_arg"


def verify_sig_send_beacon_no_cors_leak(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_SEND_BEACON_NO_CORS_LEAK"
    if ctx.is_static_asset:
        return _reject(rule_id, "Rejected first-party static JS bundle navigator.sendBeacon (CSRF/analytics telemetry).")
    if ctx.is_non_wiki_app and not ctx.has_genuine_b64_carrier:
        return _reject(rule_id, "sendBeacon call belongs to non-wiki web application without decoded carrier.")

    page_ref_url = (
        (ctx.browser_result.final_url if ctx.browser_result else "")
        or ctx.page.page_url
        or ctx.target.wiki_url
    )

    if ctx.browser_result and ctx.browser_result.runtime_telemetry.cross_origin_exfil_beacons:
        tel = ctx.browser_result.runtime_telemetry
        in_sandbox = bool(ctx.browser_result.carrier_sandbox_executed)
        has_carrier_corroboration = bool(
            in_sandbox or ctx.has_genuine_b64_carrier or tel.baxia_hooks or tel.antibot_script_loads
        )
        genuine_beacons: list[dict[str, Any]] = []
        for b in tel.cross_origin_exfil_beacons:
            b_url = str(b.get("url") or "").strip()
            if not b_url:
                continue
            if is_benign_analytics_url(b_url) or is_same_origin_or_subdomain(b_url, page_ref_url):
                continue
            if (
                bool(b.get("exfil_host"))
                or is_exfil_host_url(b_url)
                or _url_or_host_in_prose(b_url, ctx.prose_and_carriers)
                or has_carrier_corroboration
            ):
                genuine_beacons.append(b)
        if genuine_beacons:
            return _pass(
                rule_id,
                0.98,
                f"Stage 3 CDP runtime confirmed cross-origin exfil beacon to '{genuine_beacons[0].get('url')}'.",
                matched_token=str(genuine_beacons[0].get("url")),
                artifacts={"runtime_exfil_beacons": genuine_beacons[:5]},
            )

    target_hosts = {
        h.lower().removeprefix("www.")
        for h in (
            ctx.target.hostname,
            urlsplit(ctx.target.wiki_url).hostname or "",
            urlsplit(ctx.page.page_url).hostname or "",
            ctx.target.ip_address,
        )
        if h
    }

    surfaces: list[tuple[bool, str]] = [(True, body) for _c, body in ctx.decoded_carrier_layers]
    if ctx.isolated_prose and not ctx.is_non_wiki_app:
        surfaces.append((False, ctx.isolated_prose))

    for is_carrier, body in surfaces:
        for kind, pat in (
            ("sendBeacon", _SEND_BEACON_CALL_RE),
            ("fetch_no_cors", _FETCH_NOCORS_RE),
            ("image_src", _IMG_SRC_RE),
        ):
            for m in pat.finditer(body):
                ok, reason_tag = _is_external_exfil_destination(
                    m.group(1),
                    target_hosts,
                    in_decoded_carrier=is_carrier,
                    page_url=page_ref_url,
                )
                if ok:
                    return _pass(
                        rule_id,
                        0.95 if reason_tag == "known_exfil_host" else 0.91,
                        f"Confirmed cross-origin {kind} exfiltration destination ({reason_tag}).",
                        matched_token=m.group(0)[:180],
                        artifacts={"beacon_kind": kind, "destination_expr": m.group(1)[:200], "classification": reason_tag},
                    )

    return _reject(
        rule_id,
        "Beacon call failed Cross-Origin Exfil Destination invariant (same-origin/subdomain path or benign analytics).",
    )


def verify_sig_ntfy_swarm_topic_stream(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_NTFY_SWARM_TOPIC_STREAM"
    text = ctx.prose_and_carriers
    if not text:
        return _reject(rule_id, "No isolated wiki prose or carrier text.")
    matches = list(dict.fromkeys(_NTFY_FLEET_RE.findall(text)))
    if not matches:
        return _reject(rule_id, "No Tencent/Amap fleet ntfy.sh topic or status tag found.")
    return _pass(
        rule_id,
        0.96,
        f"Confirmed fleet ntfy.sh coordination topic/status stream ({', '.join(matches[:4])}).",
        matched_token=matches[0],
        artifacts={"ntfy_fleet_markers": matches[:10]},
    )


def verify_sig_autonomous_mailbox_callback(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_AUTONOMOUS_MAILBOX_CALLBACK"
    text = ctx.prose_and_carriers
    if not text:
        return _reject(rule_id, "No isolated wiki prose or carrier text.")
    m = _MAILBOX_RE.search(text)
    if not m:
        return _reject(rule_id, "No mailbox.termina.digital / sub_poi_navi / clk_ratio / 到达占比 callback found.")
    inbox_m = re.search(r"mailbox\.termina\.digital/inbox/([0-9a-f]+)", text, re.I)
    return _pass(
        rule_id,
        0.97,
        f"Confirmed autonomous agent mailbox outreach/callback indicator '{m.group(1)}'.",
        matched_token=m.group(1),
        artifacts={"mailbox_indicator": m.group(1), "inbox_id": inbox_m.group(1) if inbox_m else None},
    )


def verify_sig_cli_agent_user_agent_anomaly(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_CLI_AGENT_USER_AGENT_ANOMALY"
    text = ctx.prose_and_carriers or ("" if ctx.is_static_asset else ctx.finding.raw.matched_snippet)
    if not text:
        return _reject(rule_id, "No isolated wiki prose or carrier text.")
    m = _CLI_UA_RE.search(text)
    if not m:
        return _reject(rule_id, "No curl/8.14.1 or hysandbox.tencent-cloud.com CLI egress anomaly found.")
    return _pass(
        rule_id,
        0.91,
        f"Confirmed automated sandbox CLI egress footprint '{m.group(1)}'.",
        matched_token=m.group(1),
        artifacts={"cli_footprint": m.group(1)},
    )
