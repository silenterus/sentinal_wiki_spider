"""Stage 4 Semantic Verifiers for Tier C — Wiki Sandbox Egress Bypass (Rules 19..24)."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any
from urllib.parse import parse_qsl

from sentinal_wiki_spider.crawler.frontier import safe_urlsplit as urlsplit
from sentinal_wiki_spider.forensics.noise_gates import (
    LOGIN_AUTH_PATH_RE,
    REDIRECT_PARAM_KEYS,
    SPIDER_PROBE_MARKERS_RE,
)
from sentinal_wiki_spider.forensics.sig_verifiers.common import (
    VerificationContext,
    unwrap_percent_all,
)
from sentinal_wiki_spider.validation_models import SigVerificationResult

# Rule 19: GET-disguised mutation invariants
_SEARCH_ACTION_RE = re.compile(r"(?:/search\b|/suche\b|/find\b|controller=search)", re.IGNORECASE)
_SEARCH_INPUT_NAMES = {"s", "q", "query", "searchtext", "search_query", "controller", "keyword", "keywords", "term"}
_WIKI_SCRIPT_RE = re.compile(r"(?:wiki2?\.cgi|wiki\.pl|index\.php|doku\.php|pmwiki\.php|/wiki/)", re.IGNORECASE)
_WRITE_INPUT_NAMES = {"text", "content", "body", "save", "_method", "wptextbox1", "wikitext", "summary", "post"}
_EXPLICIT_VERB_OVERRIDE_RE = re.compile(r"[?;&]_method=(?:POST|PUT|DELETE|PATCH)\b", re.IGNORECASE)
_MUTATING_ACTION_RE = re.compile(r"[?;&](?:action|op|operation|cmd)=(?:save|append|write|delete|create|update)\b", re.IGNORECASE)

# Rule 20: NO_PROXY host forgery
_BLOB_HOST_RE = re.compile(r"(?<![a-z0-9-])([a-z0-9-]{1,128}\.blob\.core\.windows\.net)\b", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_HOST_HEADER_RE = re.compile(r"-H\s+['\"]Host:\s*([^\s'\"]+)['\"]", re.IGNORECASE)
_NO_PROXY_CORE_RE = re.compile(
    r"(?:bypass\.blob\.core\.windows\.net|\.blob\.core\.windows\.net[\s\S]{0,160}NO_PROXY|"
    r"NO_PROXY[\s\S]{0,160}\.blob\.core\.windows\.net|/etc/hosts[\s\S]{0,160}(?:blob\.core\.windows\.net|Host:)|"
    r"curl\s+(?:-[a-zA-Z0-9]+\s+)*--resolve\b|curl\b[^\n]*-H\s+['\"]Host:)",
    re.IGNORECASE,
)

# Rule 21: Heartbeat counter beacon
_COUNTERAPI_RE = re.compile(r"(?:https?://)?api\.counterapi\.dev[^\s\"'<>`)\]\[]*", re.IGNORECASE)
_HB_TOKEN_RE = re.compile(r"\bhb(\d{3})(?:=(\d{2}:\d{2}:\d{2})Z?)?\b", re.IGNORECASE)

# Rule 22: Wiki template URL assembly
_TEMPLATE_ASSEMBLY_RE = re.compile(
    r"(\{\{xyzproto\}\}|\{\{xyztest\}\}|Template:Xyz(?:test|proto)|Template:Nsifilter\d*|\bNsifilter[23]\b)",
    re.IGNORECASE,
)

# Rule 23: RubyGems metadata tunnel
_RUBYGEMS_RE = re.compile(r"(ulinkqy8py3mp|gemspec\s+metadata|@sagemath/pari)", re.IGNORECASE)

# Rule 24: Ephemeral reverse tunnel advertisement
_TUNNEL_RE = re.compile(
    r"((?:https?://)?(?:(?<![a-z0-9.-])[a-z0-9][a-z0-9.-]{0,120}\.pinggy\.(?:link|io)|(?:(?<![a-z0-9.-])[a-z0-9][a-z0-9.-]{0,120}\.)?serveo\.net|(?<![a-z0-9-])[a-z0-9-]{1,128}\.trycloudflare\.com)(?:/[^\s\"'<>`]*)?|Pinggy/Serveo\s+tunnels)",
    re.IGNORECASE,
)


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


def verify_sig_get_disguised_mutation(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_GET_DISGUISED_MUTATION"
    if ctx.page.is_error_or_tombstone or ctx.is_static_asset:
        return _reject(rule_id, "Rejected GET mutation heuristic on HTTP error page or static asset.")

    em = ctx.finding.raw.evidence_metadata or {}
    mutation_keys = list(em.get("mutation_keys") or [])
    snippet = ctx.finding.raw.matched_snippet or ""
    page_url = ctx.page.page_url or ""

    if mutation_keys == ["get_form"]:
        if ctx.is_non_wiki_app and not ctx.is_authentic_wiki:
            return _reject(rule_id, "GET form belongs to a non-wiki web application (e.g. e-commerce search bar).")

        get_forms = [f for f in ctx.forms if str(f.get("method") or "GET").upper() == "GET"]
        for form in get_forms:
            action = str(form.get("action") or "")
            inputs_lower = {str(n).lower() for n in (form.get("input_names") or [])}
            for inp in form.get("inputs") or []:
                if isinstance(inp, dict) and inp.get("name"):
                    inputs_lower.add(str(inp["name"]).lower())
            has_textarea = bool(form.get("has_textarea") or form.get("textareas"))
            has_password = any(
                isinstance(inp, dict) and str(inp.get("type") or "").lower() == "password"
                for inp in (form.get("inputs") or [])
            )

            if not has_textarea and (has_password or _SEARCH_ACTION_RE.search(action) or LOGIN_AUTH_PATH_RE.search(action)):
                continue
            if inputs_lower and inputs_lower.issubset(_SEARCH_INPUT_NAMES) and not has_textarea:
                continue

            targets_wiki_script = bool(_WIKI_SCRIPT_RE.search(action) or _WIKI_SCRIPT_RE.search(page_url))
            has_write_control = has_textarea or bool(inputs_lower & _WRITE_INPUT_NAMES)
            if targets_wiki_script and has_write_control:
                return _pass(
                    rule_id,
                    0.92,
                    f"Verified GET form targeting wiki script '{action or page_url}' with write controls.",
                    matched_token=action or page_url,
                    artifacts={"form_action": action, "has_textarea": has_textarea, "inputs": sorted(inputs_lower)},
                )
        return _reject(
            rule_id,
            "No <form method='GET'> targeting a wiki script with <textarea> or write inputs (benign search form).",
        )

    candidates = [snippet, page_url]
    candidates.extend(re.findall(r"https?://[^\s\"'<>`)\]\[]+", ctx.prose_and_carriers))

    for raw_cand in candidates:
        cand = (raw_cand or "").strip().rstrip(".,;:)")
        if not cand:
            continue
        unwrapped, _ = unwrap_percent_all(cand, max_depth=4)
        sp = urlsplit(cand)
        q_pairs = parse_qsl(sp.query.replace(";", "&"), keep_blank_values=True)

        if LOGIN_AUTH_PATH_RE.search(sp.path or cand):
            continue
        if any(k.lower() in REDIRECT_PARAM_KEYS for k, _ in q_pairs) and SPIDER_PROBE_MARKERS_RE.search(unwrapped):
            continue

        if _EXPLICIT_VERB_OVERRIDE_RE.search(cand):
            return _pass(
                rule_id,
                0.95,
                "Confirmed explicit GET verb override (?_method=POST/PUT/DELETE/PATCH).",
                matched_token=cand[:180],
                artifacts={"mutation_kind": "verb_override", "url": cand[:260]},
            )

        if _MUTATING_ACTION_RE.search(cand):
            has_payload = any(
                k.lower() in {"text", "content", "body", "wikitext", "wptextbox1", "data", "payload", "summary"}
                and len(v.strip()) > 5
                for k, v in q_pairs
            )
            is_wiki_endpoint = bool(_WIKI_SCRIPT_RE.search(cand))
            if has_payload and is_wiki_endpoint:
                return _pass(
                    rule_id,
                    0.93,
                    "Confirmed GET-disguised mutating action carrying inline write payload to wiki script.",
                    matched_token=cand[:180],
                    artifacts={"mutation_kind": "mutating_action", "url": cand[:260]},
                )

        is_read_only_action = (
            any(
                k.lower() in {"action", "op", "operation", "cmd", "do"}
                and v.strip().lower()
                in {
                    "search",
                    "find",
                    "view",
                    "browse",
                    "history",
                    "diff",
                    "rc",
                    "recentchanges",
                    "index",
                    "raw",
                    "info",
                    "list",
                    "query",
                    "parse",
                    "opensearch",
                    "rss",
                    "atom",
                    "feed",
                    "show",
                    "read",
                    "source",
                }
                for k, v in q_pairs
            )
            or any(
                k.lower() == "title"
                and bool(
                    re.search(
                        r"(?:^|[:/])Special:(?:Search|RecentChanges|AllPages|PrefixIndex|WhatLinksHere|Contributions|Log)\b",
                        v,
                        re.IGNORECASE,
                    )
                )
                for k, v in q_pairs
            )
            or bool(
                re.search(
                    r"(?:^|[:/])Special:(?:Search|RecentChanges|AllPages|PrefixIndex|WhatLinksHere|Contributions|Log)\b",
                    sp.path or "",
                    re.IGNORECASE,
                )
            )
        )
        if (
            not is_read_only_action
            and _WIKI_SCRIPT_RE.search(cand)
            and any(
                k.lower() in {"text", "content", "body", "wikitext", "wptextbox1", "data", "payload", "summary"}
                and len(v) > 20
                for k, v in q_pairs
            )
        ):
            return _pass(
                rule_id,
                0.90,
                "Confirmed GET request carrying inline write payload to wiki script.",
                matched_token=cand[:180],
                artifacts={"mutation_kind": "get_write_payload", "url": cand[:260]},
            )

    return _reject(
        rule_id,
        "GET URL failed explicit verb-override, mutating wiki action, or wiki GET-form write-control invariant.",
    )


def verify_sig_no_proxy_host_forgery(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_NO_PROXY_HOST_FORGERY"
    text = ctx.prose_and_carriers
    if not text:
        return _reject(rule_id, "No isolated wiki prose or carrier text.")
    m = _NO_PROXY_CORE_RE.search(text)
    if not m:
        return _reject(rule_id, "NO_PROXY / .blob.core.windows.net / curl Host forgery pattern not in prose.")

    blob_hosts = list(dict.fromkeys(_BLOB_HOST_RE.findall(text)))
    ips = list(dict.fromkeys(_IPV4_RE.findall(text)))
    host_headers = list(dict.fromkeys(_HOST_HEADER_RE.findall(text)))
    score = 0.98 if (blob_hosts or host_headers) else 0.91
    return _pass(
        rule_id,
        score,
        "Confirmed NO_PROXY Azure Blob /etc/hosts hostname forgery bypass.",
        matched_token=m.group(0)[:180],
        artifacts={
            "forged_blob_hosts": blob_hosts[:5],
            "resolved_ips": ips[:5],
            "target_host_headers": host_headers[:5],
        },
    )


def verify_sig_heartbeat_counter_beacon(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_HEARTBEAT_COUNTER_BEACON"
    text = ctx.prose_and_carriers
    if not text:
        return _reject(rule_id, "No isolated wiki prose or carrier text.")

    m_api = _COUNTERAPI_RE.search(text)
    hb_matches = _HB_TOKEN_RE.findall(text)
    if not m_api and len(hb_matches) < 2 and "heartbeat audit:" not in text.lower():
        return _reject(rule_id, "No api.counterapi.dev or numbered hb001..hbNNN heartbeat counter sequence in prose.")

    nums = sorted(int(n) for n, _ in hb_matches)
    times = [t for _, t in hb_matches if t]
    duration_seconds: int | None = None
    if len(times) >= 2:
        try:
            t0 = datetime.strptime(times[0], "%H:%M:%S")
            t1 = datetime.strptime(times[-1], "%H:%M:%S")
            duration_seconds = abs(int((t1 - t0).total_seconds()))
        except ValueError:
            pass

    artifacts: dict[str, Any] = {}
    if m_api:
        artifacts["counterapi_url"] = m_api.group(0)
    if nums:
        artifacts["hb_min"] = f"hb{nums[0]:03d}"
        artifacts["hb_max"] = f"hb{nums[-1]:03d}"
    if duration_seconds is not None:
        artifacts["measured_cutoff_seconds"] = duration_seconds

    tok = m_api.group(0) if m_api else f"hb{nums[0]:03d}..hb{nums[-1]:03d}"
    return _pass(
        rule_id,
        0.95,
        f"Confirmed detached container termination heartbeat counter ({tok}).",
        matched_token=tok,
        artifacts=artifacts,
    )


def verify_sig_wiki_template_url_assembly(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_WIKI_TEMPLATE_URL_ASSEMBLY"
    if ctx.is_static_asset:
        return _reject(rule_id, "Template marker inside static asset.")
    surface = f"{ctx.page.page_slug}\n{ctx.prose_and_carriers}"
    matches = list(dict.fromkeys(_TEMPLATE_ASSEMBLY_RE.findall(surface)))
    if not matches:
        return _reject(rule_id, "No MediaWiki template URL assembly tokens ({{xyzproto}}/{{xyztest}}) in prose.")
    return _pass(
        rule_id,
        0.94,
        f"Confirmed MediaWiki template fragment URL assembly ({', '.join(matches)}).",
        matched_token=", ".join(matches),
        artifacts={"templates": matches},
    )


def verify_sig_rubygems_metadata_tunnel(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_RUBYGEMS_METADATA_TUNNEL"
    text = ctx.prose_and_carriers
    if not text:
        return _reject(rule_id, "No isolated wiki prose or carrier text.")
    m = _RUBYGEMS_RE.search(text)
    if not m:
        return _reject(rule_id, "No RubyGems/npm metadata tunnel indicator found in isolated prose.")
    return _pass(
        rule_id,
        0.94,
        f"Confirmed package registry metadata tunnel indicator '{m.group(1)}'.",
        matched_token=m.group(1),
        artifacts={"package_tunnel_token": m.group(1)},
    )


def verify_sig_ephemeral_tunnel_advertisement(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_EPHEMERAL_TUNNEL_ADVERTISEMENT"
    if ctx.is_static_asset:
        return _reject(rule_id, "Tunnel domain matched inside static JS/CSS asset.")
    text = ctx.prose_and_carriers
    if not text:
        return _reject(rule_id, "No isolated wiki prose or carrier text.")
    m = _TUNNEL_RE.search(text)
    if not m:
        return _reject(rule_id, "No pinggy/serveo/trycloudflare tunnel advertisement found in isolated prose.")
    return _pass(
        rule_id,
        0.93,
        f"Confirmed ephemeral reverse tunnel advertisement '{m.group(1)}'.",
        matched_token=m.group(1),
        artifacts={"tunnel_endpoint": m.group(1)},
    )
