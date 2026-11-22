"""Stage 6 Decoded Payload Chain Unwrapper & JavaScript Beautifier (`jsbeautifier`)."""

from __future__ import annotations

import re
from typing import Any

import jsbeautifier

from sentinal_wiki_spider.forensics.sig_verifiers.common import unwrap_carrier_layers
from sentinal_wiki_spider.validation_models import NormalizedFinding, NormalizedRevision

_URL_RE = re.compile(r"https?://[^\s\"'<>`)\]\[]+", re.IGNORECASE)
_BARE_SMUGGLED_DOMAIN_RE = re.compile(
    r"(?<![a-z0-9.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,8}(?:org|com|net|io|ai|site|sh|digital|gov|edu|wiki|de|at|uk|fr|ru|cn|app|dev|xyz|me|gg)\b(?:/[^\s\"'<>`)\]\[]*)?",
    re.IGNORECASE,
)
_JS_INDICATORS_RE = re.compile(
    r"(?:function\s*\(|=>\s*\{|const\s+|let\s+|var\s+|XMLHttpRequest|navigator\.sendBeacon|"
    r"window\.\w+\s*=|document\.createElement|fetch\s*\()",
    re.IGNORECASE,
)
_HTML_INDICATORS_RE = re.compile(r"<\s*(?:!doctype|html|head|body|script|iframe)\b", re.IGNORECASE)


def _is_url_unquote_echo_only(chain: str) -> bool:
    parts = [p.strip().lower() for p in (chain or "").split("->") if p.strip()]
    if not parts:
        return True
    return not any(
        tok in p
        for p in parts
        for tok in ("b64", "base64", "unicode_tag", "httpbin_carrier", "data_uri", "js_atob")
    )


def _beautify_if_js(text: str) -> tuple[str, str]:
    """Return `(formatted_text, file_extension)` using jsbeautifier for JS payloads."""
    stripped = (text or "").strip()
    if not stripped:
        return "", "txt"
    if _HTML_INDICATORS_RE.search(stripped[:400]):
        def _fmt_script(m: re.Match[str]) -> str:
            inner = m.group(2).strip()
            if not inner:
                return m.group(0)
            try:
                opts = jsbeautifier.default_options()
                opts.indent_size = 2
                pretty = jsbeautifier.beautify(inner, opts)
                return f"{m.group(1)}\n{pretty}\n{m.group(3)}"
            except Exception:
                return m.group(0)

        formatted = re.sub(
            r"(<script\b[^>]*>)([\s\S]*?)(</script>)",
            _fmt_script,
            stripped,
            flags=re.IGNORECASE,
        )
        return formatted, "html"

    if _JS_INDICATORS_RE.search(stripped):
        try:
            opts = jsbeautifier.default_options()
            opts.indent_size = 2
            return jsbeautifier.beautify(stripped, opts), "js"
        except Exception:
            return stripped, "js"

    return stripped, "txt"


def format_carrier_chain(
    finding: NormalizedFinding,
    revision: NormalizedRevision,
    *,
    max_layer_chars: int = 16000,
) -> list[dict[str, Any]]:
    """Discard full-page url_unquote echoes and unwrap/beautify genuine Base64 carrier layers."""
    raw_layers: list[tuple[str, str]] = []
    seen: set[str] = set()

    for dp in revision.decoded_payloads:
        if _is_url_unquote_echo_only(dp.transform_chain):
            continue
        txt = (dp.decoded_text_redacted or "").strip()
        if txt and txt not in seen:
            seen.add(txt)
            raw_layers.append((dp.transform_chain, txt))

    for src in (revision.isolated_wiki_prose, finding.raw.matched_snippet):
        if not src:
            continue
        for chain, dec in unwrap_carrier_layers(src):
            dec_s = dec.strip()
            if dec_s and dec_s not in seen:
                seen.add(dec_s)
                raw_layers.append((chain, dec_s))

    formatted: list[dict[str, Any]] = []
    for idx, (chain, content) in enumerate(raw_layers, 1):
        pretty, ext = _beautify_if_js(content)
        if len(pretty) > max_layer_chars:
            pretty = pretty[:max_layer_chars].rstrip() + "\n// ... [truncated for LLM token budget]"
        urls = list(dict.fromkeys(_URL_RE.findall(content)))[:25]
        if "unicode_tag" in (chain or "").lower():
            for dm in _BARE_SMUGGLED_DOMAIN_RE.findall(content):
                cand_u = f"https://{dm.rstrip('.,;:)')}"
                if cand_u not in urls and not any(dm.lower() in u.lower() for u in urls):
                    urls.append(cand_u)
            urls = urls[:25]
        safe_kind = re.sub(r"[^a-z0-9]+", "_", chain.lower()).strip("_")[:36] or "carrier"
        filename = f"layer_{idx}_{safe_kind}.{ext}"
        formatted.append(
            {
                "layer_index": idx,
                "transform_chain": chain,
                "filename": filename,
                "extension": ext,
                "extracted_urls": urls,
                "formatted_text": pretty,
            }
        )

    finding.formatted_decoded_layers = formatted
    return formatted
