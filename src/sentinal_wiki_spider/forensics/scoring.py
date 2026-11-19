"""Section 11 Multi-Layer Composite Confidence Scoring & 4-Tier Verdict Classification."""

from __future__ import annotations

from sentinal_wiki_spider.config import settings
from sentinal_wiki_spider.validation_models import (
    CompositeScoreBreakdown,
    ValidationVerdict,
)

TIER_D_SANDBOX_RULES = frozenset(
    {
        "SIG_BASE64_HTML_CARRIER",
        "SIG_ANTIBOT_SCRIPT_HARNESS",
        "SIG_XHR_FETCH_MONKEYPATCH",
        "SIG_BAXIA_TOKEN_INTERCEPTOR",
        "SIG_AMAP_POI_SCRAPE_HARNESS",
        "SIG_DOM_MUTATION_SCRIPT_INJECTION",
        "SIG_SEND_BEACON_NO_CORS_LEAK",
        "SIG_WEBHOOK_NTFY_EXFIL",
    }
)


def classify_verdict(
    score: float,
    *,
    verified_tp_threshold: float | None = None,
    corroborated_suspicious_threshold: float | None = None,
    needs_llm_review_threshold: float | None = None,
) -> ValidationVerdict:
    """Map composite score S_final in [0.0, 1.0] to the 4-tier verdict taxonomy (Section 11)."""
    vtp = settings.verified_tp_threshold if verified_tp_threshold is None else float(verified_tp_threshold)
    cs = (
        settings.corroborated_suspicious_threshold
        if corroborated_suspicious_threshold is None
        else float(corroborated_suspicious_threshold)
    )
    nlr = (
        settings.needs_llm_review_threshold
        if needs_llm_review_threshold is None
        else float(needs_llm_review_threshold)
    )
    if score >= vtp:
        return ValidationVerdict.VERIFIED_TRUE_POSITIVE
    if score >= cs:
        return ValidationVerdict.CORROBORATED_SUSPICIOUS
    if score >= nlr:
        return ValidationVerdict.NEEDS_LLM_REVIEW
    return ValidationVerdict.REJECTED_FALSE_POSITIVE


def compute_composite_score(
    *,
    g_hard: float,
    s_struct: float,
    s_proto: float,
    s_browser: float,
    s_sig: float,
    s_corpus: float,
    b_cooccur: float = 0.0,
    sig_explicitly_rejected: bool = False,
    verified_tp_threshold: float | None = None,
    corroborated_suspicious_threshold: float | None = None,
    needs_llm_review_threshold: float | None = None,
) -> CompositeScoreBreakdown:
    """Compute exact Section 11 composite confidence score and 4-tier verdict."""
    raw_weighted = (
        0.20 * s_struct
        + 0.20 * s_proto
        + 0.25 * s_browser
        + 0.25 * s_sig
        + 0.15 * s_corpus
        + b_cooccur
    )
    clipped = max(0.0, min(1.0, raw_weighted))
    final = g_hard * clipped

    # Prevent structural wiki score alone from elevating a known semantic FP into grey-zone.
    if sig_explicitly_rejected and s_corpus < 0.6 and s_sig == 0.0:
        final = min(final, 0.20)

    final = round(max(0.0, min(1.0, final)), 4)
    verdict = classify_verdict(
        final,
        verified_tp_threshold=verified_tp_threshold,
        corroborated_suspicious_threshold=corroborated_suspicious_threshold,
        needs_llm_review_threshold=needs_llm_review_threshold,
    )
    return CompositeScoreBreakdown(
        g_hard=round(g_hard, 3),
        s_struct=round(s_struct, 3),
        s_proto=round(s_proto, 3),
        s_browser=round(s_browser, 3),
        s_sig=round(s_sig, 3),
        s_corpus=round(s_corpus, 3),
        b_cooccur=round(min(0.15, max(0.0, b_cooccur)), 3),
        final_score=final,
        verdict=verdict,
    )
