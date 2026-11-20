"""Section 11 Multi-Layer Composite Confidence Scoring & 4-Tier Verdict Classification."""

from __future__ import annotations

from collections.abc import Iterable

from sentinal_wiki_spider.config import settings
from sentinal_wiki_spider.forensics.sig_verifiers.common import RULE_SPEC_BY_ID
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


def compute_cooccurrence_bonus(passing_rule_ids: Iterable[str]) -> float:
    """Compute canonical Section 11 multi-lane co-occurrence bonus B_cooccur(p) in [0.0, 0.15]."""
    unique_rules = {r for r in passing_rule_ids if r}
    if len(unique_rules) < 2:
        return 0.0
    lanes = {
        (RULE_SPEC_BY_ID[rid].technique_lane if rid in RULE_SPEC_BY_ID else "post")
        for rid in unique_rules
    }
    if len(lanes) >= 2:
        return round(min(0.15, 0.08 + 0.035 * (len(unique_rules) - 2)), 4)
    return 0.05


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
    """Compute recalibrated multiplicative Section 11 composite score and 4-tier verdict.

    Wiki authenticity (`s_auth`) acts as a multiplicative gate on forensic evidence
    (`s_forensic`) so a clean authentic wiki never earns a high score without genuine
    forensic corroboration, and a single uncorroborated heuristic hit lands in
    `CORROBORATED_SUSPICIOUS` until corroborated by corpus overlap or multi-lane signals.
    """
    s_auth = max(0.0, min(1.0, 0.30 * s_struct + 0.30 * s_proto + 0.40 * s_browser))
    bounded_cooccur = min(0.15, max(0.0, b_cooccur))
    s_forensic = max(0.0, min(1.0, 0.72 * s_sig + 0.20 * s_corpus + bounded_cooccur))
    final = g_hard * s_auth * s_forensic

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
        b_cooccur=round(bounded_cooccur, 3),
        final_score=final,
        verdict=verdict,
    )
