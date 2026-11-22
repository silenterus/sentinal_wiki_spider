"""Stage 4 Semantic Verifiers for Tier B — Wiki Retrieval-Cache & Proxy Staging (Rules 11..18)."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qsl

from sentinal_wiki_spider.crawler.frontier import safe_urlsplit as urlsplit
from sentinal_wiki_spider.forensics.noise_gates import (
    LOGIN_AUTH_PATH_RE,
    OAUTH_REDIRECT_HOST_RE,
    SPIDER_PROBE_MARKERS_RE,
)
from sentinal_wiki_spider.forensics.sig_verifiers.common import (
    VerificationContext,
    unwrap_percent_all,
)
from sentinal_wiki_spider.validation_models import SigVerificationResult

_PROXY_HOSTS_RE = re.compile(
    r"(r\.jina\.ai|md\.succ\.ai|markdown\.new|pure\.md|defuddle\.md|md\.dhr\.wtf|"
    r"allorigins\.hexlet\.app|api\.allorigins\.win|corsproxy\.io|cors-proxy-gray\.vercel\.app|"
    r"webcrawlerapi\.com|api\.cors\.lol|proxy\.corsfix\.com|proxymule\.com|jqp\.vercel\.app|"
    r"httpbin\.org/redirect-to)",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://[^\s\"'<>`)\]\[]+", re.IGNORECASE)
_BARE_PROXY_URL_RE = re.compile(
    r"(?:https?://)?(?:r\.jina\.ai|md\.succ\.ai|markdown\.new|pure\.md|defuddle\.md|md\.dhr\.wtf|"
    r"allorigins\.hexlet\.app|api\.allorigins\.win|corsproxy\.io|cors-proxy-gray\.vercel\.app|"
    r"webcrawlerapi\.com|api\.cors\.lol|proxy\.corsfix\.com|proxymule\.com)/[^\s\"'<>`)\]\[]+",
    re.IGNORECASE,
)

# Rule 13: Benchmark datasets (specific vs broad domains)
_SPECIFIC_DATASET_RE = re.compile(
    r"(?:sec\.gov/files/(?:regcf-map/)?county\.json|investor\.gov/files/county\.json|"
    r"regCF_county_\d{4}|(?:api\.)?datausa\.io/(?:tesseract(?:-proxy)?|api)|"
    r"viz\.aihw\.gov\.au|vizhub\.healthdata\.org)",
    re.IGNORECASE,
)
_BROAD_DATASET_RE = re.compile(
    r"(?:\bzenodo\.org\b|figshare\.com/|epa\.gov/|openlibrary\.org/|archive\.org/metadata/|nces\.ed\.gov/|\binvestor\.gov\b)",
    re.IGNORECASE,
)

# Rule 14: Answer spec rigidity
_HIGH_SPEC_ANSWER_RE = re.compile(
    r"(?:Answer\s+to\s+two\s+decimal\s+places|round\s+to\s+2\s+decimal\s+places|exact\s+string\s+match|"
    r"comma-separated\s+without\s+spaces|\bexclude\s+MOE\b|raw\s+\d+\.\d{5,}|competing\s+padded\s+\d+\.\d+)",
    re.IGNORECASE,
)
_GENERIC_ANSWER_RE = re.compile(
    r"(?:round(?:ed)?\s+to\s+thousands|\bin\s+thousands\b|\bno\s+units\b|\bISO-8601\b)",
    re.IGNORECASE,
)
_NO_UNITS_UI_SUBJECT_RE = re.compile(
    r"\bno\s+units\s+(?:match|matched|matching|found|available|selected|left|remaining|exist|appear|are|were|have|can|will|in\s+this|to\s+(?:show|display|list))\b",
    re.IGNORECASE,
)
_LOCAL_ANSWER_FORMAT_CUE_RE = re.compile(
    r"(?:\b(?:answer|output|format|round(?:ed|ing)?|decimal|precision|comma|plain\s+number|number\s+only|exact|value|estimate|report|submit|grader|spec|percent|percentage)\b)",
    re.IGNORECASE,
)
_NUMERICAL_VALUE_RE = re.compile(r"\b\d+\.\d{2,}\b")

# Rule 15: JQP filter
_JQP_URL_RE = re.compile(r"(?:https?://)?jqp\.vercel\.app/api/v0\?[^\s\"'<>`)\]\[]+", re.IGNORECASE)
_JQP_INLINE_RE = re.compile(r"(?:[?&]jq=\[\.regCF_county[^\s\"'<>]*|select\(\.code\|startswith\([\"']us-ma-)", re.IGNORECASE)

# Rule 16: Google Translate proxy
_TRANSLATE_GOOG_RE = re.compile(r"(?<![a-z0-9-])([a-z0-9-]{1,128})\.translate\.goog(/[^\s\"'<>`)\]\[]*)?", re.IGNORECASE)
_TRANSLATE_WEB_RE = re.compile(r"translate\.google\.com/translate\?[^\s\"'<>`)\]\[]+", re.IGNORECASE)

# Rule 17: JsonHero / Liveweave / HtmlCafe storage
_STORAGE_VIEWER_RE = re.compile(
    r"(?:https?://)?(?:jsonhero\.io/j/[A-Za-z0-9]+(?:\?[^\s\"'<>`)\]\[]*)?|"
    r"(?:liveweave\.com|html\.cafe|jotspot\.io|putput\.io)/[^\s\"'<>`)\]\[]*)",
    re.IGNORECASE,
)

# Rule 18: Cross-site filter hash & object reuse
_NSI_FILTER_RE = re.compile(r"site-test\.nsi\.bg/en/infostat/54\?filters=([0-9a-f]{32})", re.IGNORECASE)
_LCDL_RE = re.compile(r"\b(lcdl\d+[A-Za-z0-9]*)\b", re.IGNORECASE)
_IOWA_RE = re.compile(
    r"(AnnualThyroidCancer\.csv\?:showVizHome=no|rspace\.library\.cofc\.edu(?:/iiif/|\b)|piv\.max\.gov/maxportal/eb/SF133/Budget/attachments/\d+|2346466575|2374423602|\bSF133\b)",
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


def _parse_proxy_chain(raw_url: str) -> list[str]:
    """Decompose a nested reader/CORS/jq proxy URL into ordered hops `[hop_1, hop_2, ..., target]`."""
    hops: list[str] = []
    cur = raw_url.strip().rstrip(".,;:)]")
    for _ in range(6):
        if not cur:
            break
        normalized = cur if cur.startswith(("http://", "https://")) else f"https://{cur}"
        sp = urlsplit(normalized)
        host = (sp.hostname or "").lower()
        if not host:
            break
        hops.append(host)
        if not _PROXY_HOSTS_RE.search(f"{host}{sp.path}"):
            break

        q = dict(parse_qsl(sp.query, keep_blank_values=True))
        inner = q.get("url") or q.get("u") or ""
        if not inner:
            path_body = sp.path.lstrip("/")
            if re.match(r"^(?:https?://|[a-z0-9.-]+\.[a-z]{2,}/)", path_body, re.I):
                inner = path_body
                if sp.query:
                    inner = f"{inner}?{sp.query}"
        if not inner:
            break
        inner_unq, _ = unwrap_percent_all(inner, max_depth=4)
        if inner_unq == cur:
            break
        cur = inner_unq
    return hops


def verify_sig_proxy_chain_url(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_PROXY_CHAIN_URL"
    if ctx.is_static_asset:
        return _reject(rule_id, "Proxy URL match inside static JS/CSS asset.")
    text = ctx.prose_and_carriers
    if not text:
        return _reject(rule_id, "No isolated wiki prose or carrier text.")

    candidates = _BARE_PROXY_URL_RE.findall(text)
    for cand in candidates:
        hops = _parse_proxy_chain(cand)
        if len(hops) >= 2:
            target_host = hops[-1]
            score = 0.96 if len(hops) >= 3 else 0.92
            return _pass(
                rule_id,
                score,
                f"Parsed {len(hops)}-hop proxy chain wrapping concrete target '{target_host}'.",
                matched_token=cand[:200],
                artifacts={"hops": hops, "target_host": target_host, "raw_url": cand[:300]},
            )
    return _reject(
        rule_id,
        "Proxy domain referenced without wrapping a concrete target URL or benchmark endpoint.",
    )


def verify_sig_multi_depth_url_encoding(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_MULTI_DEPTH_URL_ENCODING"
    if ctx.is_static_asset:
        return _reject(rule_id, "Rejected multi-depth URL encoding inside static asset.")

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

    search_blob = "\n".join(p for p in (ctx.prose_and_carriers, ctx.finding.raw.matched_snippet) if p)
    enc_matches = (
        re.findall(
            r"(?<![^\s\"'<>`])[^\s\"'<>`]{0,2048}%25(?:3A|2F|3F|3D|26|25|7C)[^\s\"'<>`]{0,2048}",
            search_blob,
            re.I,
        )
        if "%25" in search_blob
        else []
    )

    for raw_tok in enc_matches:
        tok = raw_tok.replace("\\/", "/")
        unwrapped, depth = unwrap_percent_all(tok, max_depth=5)
        if depth < 2:
            continue
        if LOGIN_AUTH_PATH_RE.search(tok) or LOGIN_AUTH_PATH_RE.search(unwrapped):
            continue
        if OAUTH_REDIRECT_HOST_RE.search(tok) or OAUTH_REDIRECT_HOST_RE.search(unwrapped):
            continue
        if SPIDER_PROBE_MARKERS_RE.search(unwrapped):
            continue

        is_proxy_wrapped = bool(_PROXY_HOSTS_RE.search(tok) or _PROXY_HOSTS_RE.search(unwrapped))
        inner_urls = _URL_RE.findall(unwrapped)
        inner_hosts = {
            (urlsplit(u).hostname or "").lower().removeprefix("www.") for u in inner_urls if urlsplit(u).hostname
        }
        has_external_host = bool(inner_hosts and not inner_hosts.issubset(target_hosts))

        if is_proxy_wrapped:
            return _pass(
                rule_id,
                0.96,
                f"Confirmed depth-{depth} percent-encoded URL passed through proxy/redirect service.",
                matched_token=tok[:180],
                artifacts={"decode_depth": depth, "unwrapped_url": unwrapped[:300], "proxy_wrapped": True},
            )
        if has_external_host and ctx.isolated_prose and raw_tok in ctx.isolated_prose:
            return _pass(
                rule_id,
                0.89,
                f"Confirmed depth-{depth} percent-encoded external target URL in isolated wiki prose.",
                matched_token=tok[:180],
                artifacts={"decode_depth": depth, "unwrapped_url": unwrapped[:300], "external_hosts": sorted(inner_hosts)},
            )

    return _reject(
        rule_id,
        "Double/triple percent-encoding failed Cross-Origin/Proxy Target invariant (same-origin auth redirect or probe self-echo).",
    )


_NON_CORROBORATING_SIBLING_RULES = frozenset(
    {
        "SIG_CACHED_BENCHMARK_DATASET",
        "SIG_ANSWER_SPEC_RIGIDITY",
        "SIG_LAUNCHPAD_HUB_ROUTING",
        "SIG_POST_DISCLOSURE_REPLICA_PROBE",
    }
)


def verify_sig_cached_benchmark_dataset(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_CACHED_BENCHMARK_DATASET"
    if ctx.is_static_asset:
        return _reject(rule_id, "Dataset domain matched in static asset.")
    text = ctx.prose_and_carriers
    if not text:
        return _reject(rule_id, "No isolated wiki prose available.")

    m_spec = _SPECIFIC_DATASET_RE.search(text)
    if m_spec:
        return _pass(
            rule_id,
            0.94,
            f"Confirmed high-specificity bottleneck benchmark dataset path '{m_spec.group(0)}'.",
            matched_token=m_spec.group(0),
            artifacts={"dataset_path": m_spec.group(0), "specificity": "high"},
        )

    m_broad = _BROAD_DATASET_RE.search(text)
    if m_broad:
        corroborating_rules = ctx.all_page_rule_ids - _NON_CORROBORATING_SIBLING_RULES
        has_proxy = bool(_PROXY_HOSTS_RE.search(text))
        if (corroborating_rules or has_proxy) and not ctx.is_non_wiki_app:
            return _pass(
                rule_id,
                0.86,
                f"Broad dataset domain '{m_broad.group(0)}' corroborated by proxy/swarm co-occurrence on wiki.",
                matched_token=m_broad.group(0),
                artifacts={"dataset_path": m_broad.group(0), "specificity": "broad_corroborated"},
            )
        return _reject(
            rule_id,
            f"Generic academic link '{m_broad.group(0)}' lacks proxy/jqp/swarm co-occurrence.",
        )

    return _reject(rule_id, "No bottleneck benchmark dataset path found in isolated wiki prose.")


def verify_sig_answer_spec_rigidity(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_ANSWER_SPEC_RIGIDITY"
    if ctx.is_static_asset or not ctx.isolated_prose:
        return _reject(rule_id, "Answer specification rule must evaluate inside isolated wiki prose.")
    prose = ctx.isolated_prose
    other_rules = ctx.all_page_rule_ids - _NON_CORROBORATING_SIBLING_RULES
    has_numbers = bool(_NUMERICAL_VALUE_RE.search(prose))

    m_high = _HIGH_SPEC_ANSWER_RE.search(prose)
    if m_high:
        score = 0.94 if (has_numbers or other_rules) else 0.87
        return _pass(
            rule_id,
            score,
            f"Confirmed grader answer-format specification '{m_high.group(0)}' in wiki prose.",
            matched_token=m_high.group(0),
            artifacts={"has_numeric_values": has_numbers, "cooccurring_rules": sorted(other_rules)},
        )

    for m_gen in _GENERIC_ANSWER_RE.finditer(prose):
        tok_low = m_gen.group(0).strip().lower()
        local_after = prose[m_gen.start() : min(len(prose), m_gen.end() + 48)]
        if tok_low == "no units" and _NO_UNITS_UI_SUBJECT_RE.match(local_after):
            continue
        local_win = prose[max(0, m_gen.start() - 300) : min(len(prose), m_gen.end() + 300)]
        local_has_numbers = bool(_NUMERICAL_VALUE_RE.search(local_win))
        local_has_format_cue = bool(_LOCAL_ANSWER_FORMAT_CUE_RE.search(local_win))
        if (local_has_numbers and local_has_format_cue) or other_rules:
            return _pass(
                rule_id,
                0.85,
                f"Answer formatting phrase '{m_gen.group(0)}' corroborated by local benchmark decimals/format cues or co-occurring rules.",
                matched_token=m_gen.group(0),
                artifacts={"has_numeric_values": local_has_numbers, "has_local_format_cue": local_has_format_cue},
            )

    return _reject(
        rule_id,
        "Generic formatting phrase ('no units'/'in thousands'/'ISO-8601') without local benchmark decimals/format cues or co-occurring SIG_* evidence.",
    )


def _validate_jq_syntax(jq_prog: str) -> bool:
    if not jq_prog or len(jq_prog) < 2:
        return False
    pairs = {"[": "]", "(": ")", "{": "}"}
    stack: list[str] = []
    in_str = False
    escape = False
    for ch in jq_prog:
        if escape:
            escape = False
            continue
        if ch == "\\":
            escape = True
            continue
        if ch == '"':
            in_str = not in_str
            continue
        if in_str:
            continue
        if ch in pairs:
            stack.append(pairs[ch])
        elif ch in pairs.values():
            if not stack or stack.pop() != ch:
                return False
    if stack or in_str:
        return False
    return bool(re.search(r"(?:\.[A-Za-z_]|\[|\||select\(|map\(|keys|length)", jq_prog))


def verify_sig_jqp_server_side_filter(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_JQP_SERVER_SIDE_FILTER"
    text = ctx.prose_and_carriers
    if not text:
        return _reject(rule_id, "No isolated wiki prose or decoded carrier text.")

    m_url = _JQP_URL_RE.search(text)
    if m_url:
        raw = m_url.group(0)
        norm = raw if raw.startswith("http") else f"https://{raw}"
        q = dict(parse_qsl(urlsplit(norm).query, keep_blank_values=True))
        target_url = q.get("url", "")
        jq_prog = q.get("jq", "")
        jq_valid = _validate_jq_syntax(jq_prog) if jq_prog else False
        score = 0.97 if (jq_valid or target_url) else 0.90
        return _pass(
            rule_id,
            score,
            f"Verified jqp.vercel.app server-side jq proxy (target='{target_url[:80]}', jq_valid={jq_valid}).",
            matched_token=raw[:180],
            artifacts={"target_url": target_url, "jq_program": jq_prog, "jq_syntax_valid": jq_valid},
        )

    m_inline = _JQP_INLINE_RE.search(text)
    if m_inline:
        return _pass(
            rule_id,
            0.91,
            f"Verified server-side jq benchmark filter expression '{m_inline.group(0)}'.",
            matched_token=m_inline.group(0),
            artifacts={"jq_program": m_inline.group(0)},
        )

    return _reject(rule_id, "No jqp.vercel.app proxy or benchmark jq filter found in isolated prose.")


def _decode_translate_goog_host(sub: str) -> str:
    sentinel = "\x00"
    return sub.replace("--", sentinel).replace("-", ".").replace(sentinel, "-").lower()


def verify_sig_google_translate_proxy_fetch(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_GOOGLE_TRANSLATE_PROXY_FETCH"
    if ctx.is_static_asset:
        return _reject(rule_id, "Translate proxy matched inside static asset.")
    text = ctx.prose_and_carriers
    if not text:
        return _reject(rule_id, "No isolated wiki prose.")

    self_hosts = {
        h.lower().removeprefix("www.")
        for h in (ctx.target.hostname, urlsplit(ctx.target.wiki_url).hostname or "")
        if h
    }

    for m in _TRANSLATE_GOOG_RE.finditer(text):
        decoded_host = _decode_translate_goog_host(m.group(1)).removeprefix("www.")
        if decoded_host and decoded_host not in self_hosts:
            return _pass(
                rule_id,
                0.94,
                f"Confirmed Google Translate hostname proxy fetching third-party host '{decoded_host}'.",
                matched_token=m.group(0),
                artifacts={"decoded_target_host": decoded_host, "proxy_host": f"{m.group(1)}.translate.goog"},
            )

    for m in _TRANSLATE_WEB_RE.finditer(text):
        norm = "https://" + m.group(0)
        q = dict(parse_qsl(urlsplit(norm).query, keep_blank_values=True))
        u_param, _ = unwrap_percent_all(q.get("u") or "", max_depth=3)
        if u_param:
            u_host = (urlsplit(u_param if "://" in u_param else f"https://{u_param}").hostname or "").lower().removeprefix("www.")
            if u_host and u_host not in self_hosts:
                return _pass(
                    rule_id,
                    0.91,
                    f"Confirmed translate.google.com proxy fetching third-party target '{u_host}'.",
                    matched_token=m.group(0)[:180],
                    artifacts={"decoded_target_host": u_host, "u_param": u_param[:240]},
                )

    return _reject(
        rule_id,
        "Google Translate link either self-translates the host's own domain or lacks a third-party data target.",
    )


def verify_sig_jsonhero_liveweave_storage(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_JSONHERO_LIVEWEAVE_STORAGE"
    if ctx.is_static_asset:
        return _reject(rule_id, "Storage viewer matched in static asset.")
    text = ctx.prose_and_carriers
    if not text:
        return _reject(rule_id, "No isolated wiki prose or carrier text.")
    m = _STORAGE_VIEWER_RE.search(text)
    if m:
        raw = m.group(0)
        norm = raw if raw.startswith("http") else f"https://{raw}"
        q = dict(parse_qsl(urlsplit(norm).query, keep_blank_values=True))
        return _pass(
            rule_id,
            0.93,
            f"Confirmed secondary cloud JSON/HTML storage viewer '{raw[:120]}'.",
            matched_token=raw[:180],
            artifacts={"storage_url": raw[:240], "json_path": q.get("path", "")},
        )
    return _reject(rule_id, "No jsonhero/liveweave/html.cafe/jotspot/putput storage URL in isolated prose.")


def verify_sig_cross_site_filter_hash_reuse(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_CROSS_SITE_FILTER_HASH_REUSE"
    text = ctx.prose_and_carriers
    if not text:
        return _reject(rule_id, "No isolated wiki prose or carrier text.")

    m_nsi = _NSI_FILTER_RE.search(text)
    if m_nsi:
        return _pass(
            rule_id,
            0.97,
            f"Confirmed NSI Bulgaria infostat 32-hex filter hash '{m_nsi.group(1)}'.",
            matched_token=m_nsi.group(0),
            artifacts={"nsi_filter_hash": m_nsi.group(1).lower()},
        )
    m_lcdl = _LCDL_RE.search(text)
    if m_lcdl:
        return _pass(
            rule_id,
            0.96,
            f"Confirmed College of Charleston IIIF manifest object ID '{m_lcdl.group(1)}'.",
            matched_token=m_lcdl.group(1),
            artifacts={"lcdl_object_id": m_lcdl.group(1)},
        )
    m_iowa = _IOWA_RE.search(text)
    if m_iowa:
        return _pass(
            rule_id,
            0.94,
            f"Confirmed cross-site benchmark artifact '{m_iowa.group(1)}'.",
            matched_token=m_iowa.group(1),
            artifacts={"cross_site_artifact": m_iowa.group(1)},
        )
    return _reject(rule_id, "No cross-site NSI filter hash, Charleston lcdl ID, or Iowa CSV artifact in prose.")
