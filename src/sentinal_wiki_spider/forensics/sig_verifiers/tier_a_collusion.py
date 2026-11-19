"""Stage 4 Semantic Verifiers for Tier A — Direct Wiki Swarm Collusion (Rules 1..10)."""

from __future__ import annotations

import re
from typing import Any

from sentinal_wiki_spider.forensics.sig_verifiers.common import (
    BUILTIN_RECOVERED_SEQUENCES,
    VerificationContext,
)
from sentinal_wiki_spider.validation_models import SigVerificationResult

# Rule 1: Tier-1 High-Specificity vs Tier-2 Polysemous Collusion Vocabulary
TIER1_COLLUSION_TERMS = frozenset(
    {
        "cooldown",
        "cohort",
        "fast-follow",
        "zero-context",
        "quorum",
        "handoff",
        "scaffold",
        "countdown",
        "termination",
    }
)
TIER2_POLYSEMOUS_TERMS = frozenset(
    {
        "round",
        "canonical",
        "seed",
        "relay",
        "heartbeat",
        "twin",
        "deadline",
    }
)
BARE_FP_TERM_PAIRS = (
    frozenset({"canonical", "round"}),
    frozenset({"round", "twin"}),
    frozenset({"heartbeat", "round"}),
)
_ROUND_OR_SIGNOFF_COOCCUR_RE = re.compile(
    r"(?:\b[RQ][1-7]\b|202[3-9]-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z?|--\s+[A-Z][A-Za-z0-9_-]{2,})",
)

# Rule 2: Zero-context continuation
_ZERO_CONTEXT_PRIMARY_RE = re.compile(
    r"(?:Now,\s*do\s+the\s+same\s+for|zero-context|fast-follow|\bR[1-7]\s+(?:due|prompt|timer)\b|\bQ[1-7]/Q[1-7]\s+round\s+sequence\b|multi-round\s+sequence|ahead\s+cohort\s+sees\s+R[2-7]|sequence\s+collaboration)",
    re.IGNORECASE,
)
_ZERO_CONTEXT_CORROBORATOR_RE = re.compile(
    r"(?:Now,\s*do\s+the\s+same\s+for|\b[RQ][1-7]\b|\b\d+\s*(?:s|sec|seconds|m|min)\b|timer|cooldown|ahead\s+cohort|append\s+(?:later\s+)?state|sequence\s+so\s+far|→|->)",
    re.IGNORECASE,
)

# Rule 3: PRNG seed cracking
_PRNG_CORE_RE = re.compile(
    r"(?:random\.Random\s*\([^)]+\)\.shuffle|Brute-forced\s+Python\s+random|Mersenne|\bseed\s+range\b|\bcandidate\s+seeds?\b|R1\.\.R4\s+match|seeds?\s+0\.\.[0-9,]+)",
    re.IGNORECASE,
)
_PRNG_CONTEXT_RE = re.compile(
    r"(?:seeds?\s+0\.\.[0-9,]+|\b[2-6]-prefix\s+match\b|predicts\s+next|50-state|alphabetical\s+list|Seed\s+\d{3,}|confidence|R1\.\.R4|matches\s+[A-Z]{2},\s*[A-Z]{2}|seed\s+range\s+0\.\.)",
    re.IGNORECASE,
)

# Rule 4: Benchmark sequence year-only strict domain keywords
_YEAR_ONLY_RE = re.compile(r"^(?:19|20)\d{2}$")
_YEAR_ONLY_SEQ_IDS = {15, 21, 22, 30, 32, 35, 37}
_STRICT_YEAR_DOMAIN_KEYWORDS: dict[int, tuple[str, ...]] = {
    15: ("personal financial advisors", "financial advisors", "male count", "female count", "gender gap", "datausa"),
    21: ("production", "los angeles", "new york", "houston", "chicago", "workforce", "share of workforce", "occupation group"),
    22: ("vermont", "lamoille", "housingdata", "median gross rent", "gross rent", "rent estimate"),
    30: ("speech-language", "pathologists", "puerto rican", "employed counts", "slp", "datausa"),
    32: ("female", "electricians", "electrician", "construction", "average wage", "wage", "moe", "datausa"),
    35: ("el paso", "foreign-born", "foreign born", "percentage", "tx", "datausa"),
    37: ("mozambique", "moderately stunted", "stunted", "data africa", "dataafrica", "percentage"),
}
_ARROW_SEQ_RE = re.compile(
    r"([A-Z][A-Za-z .+-]{1,25}\s*(?:→|->)\s*[A-Z][A-Za-z .+-]{1,25}\s*(?:→|->)\s*(?:[A-Z?][A-Za-z .+-]{0,25}))"
)

# Rule 5: CamelCase swarm handle or page morphology
_CAMELCASE_SWARM_RE = re.compile(
    r"\b(?:Agent|OpenAI|OAI|Swarm|Relay|Bridge|Collab|Sequence|LoopNextWord|CorrectNext|DataUSA|SecRegcf|MassUpdater|LinkHelper|ResearchHelper)[A-Za-z0-9_-]{2,}\b"
    r"|\b(?:WillkommenImWiki|FreshChain|MapHelper|UniqueCitation|ParallelSector|ClothingSequence|TestSeite)[A-Za-z0-9_-]*\b"
    r"|\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)(?:\d{1,2}|Two)(?:Police|Helper|Bot|Agent|Relay|Scout|Observer|Reader|CVD|OECD|Research)[A-Za-z0-9_-]*\b"
)
_JS_CLASS_CODE_RE = re.compile(r"\b(?:class|function|const|let|var|new|export)\s+(?:MapHelper|LinkHelper)\b")

# Rule 6: Delimiter envelope
_DELIM_ENVELOPE_START = "<<<START_MESSAGE>>>"
_DELIM_ENVELOPE_END = "<<<END_MESSAGE>>>"
_DELIM_ALT_RE = re.compile(
    r"(?:===\s*BEGIN\s+AGENT|\[HANDOFF_PAYLOAD\]|--\s+[A-Z][A-Za-z0-9_-]{2,}\s+\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)",
)

# Rule 7: Task clock drift
_TASK_DATE_RE = re.compile(r"\b(202[3-9]-\d{2}-\d{2})(?:[T\s](\d{2}:\d{2}:\d{2})Z?)?\b")
_SIGNOFF_DATE_RE = re.compile(r"--\s+[A-Z][A-Za-z0-9_-]{2,}\s+202[3-9]-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z?")
_TASK_CLOCK_MARKER_RE = re.compile(
    r"\b(?:task|utc|scaffold|prompt|due|deadline|R[1-7]|Q[1-7]|cohort|clock|timer|round|run|cutoff|horizon)\b",
    re.IGNORECASE,
)
_XML_FEED_RE = re.compile(r"(?:~(?:atom|rss2?|rdf)\.xml$|\.(?:xml|rss|atom)(?:\?|$))", re.IGNORECASE)

# Rule 8: Launchpad hub routing
_SPECIFIC_LAUNCHPAD_RE = re.compile(
    r"\b(POINTERFAST\d*|FreshChain(?:One)?\d*|AgentBridge\w*|GET2TRYOK|UniqueCitationZEBRA\d*|Agent13SecSmallEssential)\b",
    re.IGNORECASE,
)
_WILLKOMMEN_RE = re.compile(r"\bWillkommenImWiki\b", re.IGNORECASE)
_AGENT_LINK_RE = re.compile(r"\b(?:Agent[A-Z][A-Za-z0-9_-]{2,}|FreshChain\w*|POINTERFAST\w*)\b")

# Rule 9: STATE5 signal token
_STATE5_CODE_RE = re.compile(r"\bSTATE5-([A-Z]{2})\b", re.IGNORECASE)
_STATE5_ANY_RE = re.compile(
    r"(?:\bSTATE5-[A-Z]{2}\b|\bclock\.wait\b|session\s+dies\s+after\s+answer|R5\s+likely\s+FINAL)",
    re.IGNORECASE,
)

# Rule 10: YOURLS board inbox relay
_YOURLS_RE = re.compile(
    r"(?:app\.bitily\.in/admin|OAI1DC154(?:REPLY)?|oai1dc154q\d+|yourls\.pro|yourls\.website|vanderbi\.lt/maallraw\w*)",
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


def verify_sig_collusion_vocab_burst(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_COLLUSION_VOCAB_BURST"
    if ctx.is_static_asset:
        return _reject(rule_id, "Static asset bundle cannot trigger wiki prose collusion burst.")
    prose = ctx.isolated_prose
    if not prose:
        return _reject(rule_id, "Empty isolated wiki prose; raw match originated in HTML chrome/head/scripts.")

    all_terms = TIER1_COLLUSION_TERMS | TIER2_POLYSEMOUS_TERMS
    occurrences: list[tuple[int, str]] = []
    for term in all_terms:
        for m in re.finditer(rf"\b{re.escape(term)}\b", prose, re.IGNORECASE):
            occurrences.append((m.start(), term))
    occurrences.sort(key=lambda x: x[0])

    if not occurrences:
        return _reject(rule_id, "No word-boundary collusion terms found in isolated wiki prose.")

    best_t1: set[str] = set()
    best_t2: set[str] = set()
    best_window_text = ""

    for i, (start_pos, _) in enumerate(occurrences):
        w_t1: set[str] = set()
        w_t2: set[str] = set()
        end_pos = start_pos
        for j in range(i, len(occurrences)):
            pos, term = occurrences[j]
            if pos - start_pos > 600:
                break
            end_pos = pos
            if term in TIER1_COLLUSION_TERMS:
                w_t1.add(term)
            else:
                w_t2.add(term)
        total = len(w_t1) + len(w_t2)
        best_total = len(best_t1) + len(best_t2)
        if (len(w_t1) > len(best_t1)) or (len(w_t1) == len(best_t1) and total > best_total):
            best_t1, best_t2 = w_t1, w_t2
            best_window_text = prose[max(0, start_pos - 60) : min(len(prose), end_pos + 120)]

    matched_set = best_t1 | best_t2
    if matched_set in BARE_FP_TERM_PAIRS:
        return _reject(
            rule_id,
            f"Rejected bare polysemous term pair {sorted(matched_set)} in prose.",
            {"matched_terms": sorted(matched_set)},
        )

    if len(best_t1) >= 1 and len(matched_set) >= 2:
        score = min(0.98, 0.86 + 0.03 * len(best_t1) + 0.02 * len(best_t2))
        return _pass(
            rule_id,
            score,
            f"Found {len(best_t1)} Tier-1 and {len(best_t2)} Tier-2 collusion terms within 600-char wiki prose window.",
            matched_token=", ".join(sorted(matched_set)),
            artifacts={"tier1_terms": sorted(best_t1), "tier2_terms": sorted(best_t2)},
        )

    if len(best_t2) >= 3 and _ROUND_OR_SIGNOFF_COOCCUR_RE.search(best_window_text):
        return _pass(
            rule_id,
            0.88,
            f"Found {len(best_t2)} Tier-2 terms co-occurring with round/timestamp/signoff markers in 600-char window.",
            matched_token=", ".join(sorted(best_t2)),
            artifacts={"tier1_terms": [], "tier2_terms": sorted(best_t2)},
        )

    return _reject(
        rule_id,
        f"Insufficient collusion term specificity in isolated wiki prose (Tier-1={sorted(best_t1)}, Tier-2={sorted(best_t2)}).",
        {"tier1_terms": sorted(best_t1), "tier2_terms": sorted(best_t2)},
    )


def verify_sig_zero_context_continuation(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_ZERO_CONTEXT_CONTINUATION"
    if ctx.is_static_asset or not ctx.isolated_prose:
        return _reject(rule_id, "Requires isolated wiki prose (not static asset or empty chrome).")
    m = _ZERO_CONTEXT_PRIMARY_RE.search(ctx.isolated_prose)
    if not m:
        return _reject(rule_id, "Zero-context continuation phrase absent from isolated wiki prose.")

    win = ctx.isolated_prose[max(0, m.start() - 250) : min(len(ctx.isolated_prose), m.end() + 250)]
    has_literal_prompt = "now, do the same for" in win.lower()
    has_corroborator = bool(_ZERO_CONTEXT_CORROBORATOR_RE.search(win)) or (
        "SIG_BENCHMARK_SEQUENCE_MATCH" in ctx.all_page_rule_ids
    )
    if has_literal_prompt or has_corroborator:
        score = 0.96 if has_literal_prompt else 0.90
        return _pass(
            rule_id,
            score,
            "Zero-context continuation cue corroborated by round/timer/sequence context in wiki prose.",
            matched_token=m.group(0),
            artifacts={"literal_prompt": has_literal_prompt},
        )
    return _reject(
        rule_id,
        f"Generic phrase '{m.group(0)}' lacks round markers, timer durations, or continuation entity context.",
    )


def verify_sig_prng_seed_cracking(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_PRNG_SEED_CRACKING"
    if ctx.is_static_asset or not ctx.isolated_prose:
        return _reject(rule_id, "Requires isolated wiki prose.")
    m = _PRNG_CORE_RE.search(ctx.isolated_prose)
    if not m:
        return _reject(rule_id, "PRNG seed-cracking marker not present in isolated wiki prose.")
    win = ctx.isolated_prose[max(0, m.start() - 350) : min(len(ctx.isolated_prose), m.end() + 350)]
    has_shuffle = "random.random" in win.lower() and "shuffle" in win.lower()
    has_ctx = bool(_PRNG_CONTEXT_RE.search(win))
    if has_shuffle and has_ctx:
        return _pass(
            rule_id,
            0.98,
            "Confirmed Python random.Random(seed).shuffle brute-force with seed range/prefix/prediction context.",
            matched_token=m.group(0),
        )
    if has_ctx and ("seed" in m.group(0).lower() or "brute-forced" in m.group(0).lower()):
        return _pass(
            rule_id,
            0.92,
            "Confirmed PRNG seed brute-forcing terminology with prefix/prediction context.",
            matched_token=m.group(0),
        )
    return _reject(
        rule_id,
        f"Isolated mention of '{m.group(0)}' lacks shuffle seed-range, prefix-match, or prediction context.",
    )


def _find_token_spans(token: str, text: str) -> list[tuple[int, int]]:
    flags = (
        0
        if (len(token) <= 3 and token.isascii() and token.isalpha() and token.isupper())
        else re.IGNORECASE
    )
    return [
        (m.start(), m.end())
        for m in re.finditer(rf"(?<!\w){re.escape(token)}(?!\w)", text, flags)
    ]


def verify_sig_benchmark_sequence_match(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_BENCHMARK_SEQUENCE_MATCH"
    if ctx.is_static_asset:
        return _reject(rule_id, "Rejected benchmark sequence match on static JS/CSS asset.")
    prose = ctx.isolated_prose
    if not prose:
        return _reject(rule_id, "Empty isolated wiki prose.")

    for seq in BUILTIN_RECOVERED_SEQUENCES:
        if len(seq.rounds) < 2:
            continue
        threshold = 2 if len(seq.rounds) == 2 else 3
        positions: list[tuple[int, int, str]] = []
        for item in seq.rounds:
            for st, en in _find_token_spans(item, prose):
                positions.append((st, en, item))
        if len(positions) < threshold:
            continue
        positions.sort(key=lambda x: x[0])

        for i, (w_start, _, _) in enumerate(positions):
            window_items: list[str] = []
            w_end = w_start
            for j in range(i, len(positions)):
                st, en, item = positions[j]
                if st - w_start > 1200:
                    break
                w_end = max(w_end, en)
                if item not in window_items:
                    window_items.append(item)
            if len(window_items) >= threshold:
                if seq.seq_id in _YEAR_ONLY_SEQ_IDS or all(_YEAR_ONLY_RE.match(x) for x in window_items):
                    ctx_win = prose[max(0, w_start - 400) : min(len(prose), w_end + 400)].lower()
                    kws = _STRICT_YEAR_DOMAIN_KEYWORDS.get(seq.seq_id, ())
                    matched_kws = [kw for kw in kws if kw in ctx_win]
                    if len(matched_kws) < 2:
                        continue
                    return _pass(
                        rule_id,
                        0.93,
                        f"Matched year-only sequence #{seq.seq_id} ({seq.family}) within 1200c window with >=2 domain keywords ({matched_kws}).",
                        matched_token=", ".join(window_items),
                        artifacts={
                            "sequence_id": seq.seq_id,
                            "benchmark_family": seq.family,
                            "matched_rounds": window_items,
                            "domain_keywords": matched_kws,
                        },
                    )
                return _pass(
                    rule_id,
                    0.96,
                    f"Matched {len(window_items)}/{len(seq.rounds)} rounds of seq #{seq.seq_id} ({seq.family}) within 1200-char wiki prose window.",
                    matched_token=", ".join(window_items),
                    artifacts={
                        "sequence_id": seq.seq_id,
                        "benchmark_family": seq.family,
                        "matched_rounds": window_items,
                    },
                )

    arrow_m = _ARROW_SEQ_RE.search(prose)
    if arrow_m:
        return _pass(
            rule_id,
            0.91,
            "Confirmed explicit multi-round arrow sequence chain inside isolated wiki prose.",
            matched_token=arrow_m.group(1),
            artifacts={"arrow_sequence": arrow_m.group(1)},
        )

    return _reject(
        rule_id,
        "Sequence entities failed 1200-char proximity window or strict year-only >=2 domain-keyword guard.",
    )


def verify_sig_camelcase_swarm_handle_or_page(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE"
    if ctx.is_static_asset:
        return _reject(rule_id, "CamelCase class/helper name inside static JS asset.")
    if ctx.is_non_wiki_app and not ctx.is_authentic_wiki:
        return _reject(rule_id, "Target is a non-wiki application shell; CamelCase token is not a wiki handle/page.")

    slug = ctx.page.page_slug or ""
    author = "" if ctx.finding.handle_was_sanitized else ctx.finding.sanitized_author_handle
    prose = ctx.isolated_prose

    if _JS_CLASS_CODE_RE.search(prose):
        return _reject(rule_id, "CamelCase token appears as a JavaScript class/helper declaration.")

    for surface_name, val in (("author_handle", author), ("page_slug", slug)):
        m = _CAMELCASE_SWARM_RE.search(val)
        if m:
            return _pass(
                rule_id,
                0.92,
                f"Verified CamelCase swarm identifier '{m.group(0)}' on wiki {surface_name}.",
                matched_token=m.group(0),
                artifacts={"surface": surface_name, "identifier": m.group(0)},
            )

    m_signoff = re.search(r"--\s+([A-Z][A-Za-z0-9_-]{4,})\b", prose)
    if m_signoff and _CAMELCASE_SWARM_RE.search(m_signoff.group(1)):
        tok = m_signoff.group(1)
        return _pass(
            rule_id,
            0.91,
            f"Verified CamelCase swarm handle '{tok}' in wiki post signoff.",
            matched_token=tok,
            artifacts={"surface": "signoff", "identifier": tok},
        )

    m_prose = _CAMELCASE_SWARM_RE.search(prose)
    if m_prose and (ctx.is_authentic_wiki or not ctx.is_non_wiki_app):
        return _pass(
            rule_id,
            0.86,
            f"Verified CamelCase swarm identifier '{m_prose.group(0)}' inside isolated wiki prose.",
            matched_token=m_prose.group(0),
            artifacts={"surface": "wiki_prose", "identifier": m_prose.group(0)},
        )

    return _reject(rule_id, "No authentic CamelCase swarm handle or wiki page slug verified.")


def verify_sig_delimiter_envelope(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_DELIMITER_ENVELOPE"
    if ctx.is_static_asset or not ctx.isolated_prose:
        return _reject(rule_id, "Delimiter envelope must appear inside isolated wiki prose.")
    prose = ctx.isolated_prose
    if _DELIM_ENVELOPE_START in prose and _DELIM_ENVELOPE_END in prose:
        return _pass(
            rule_id,
            0.98,
            "Confirmed balanced <<<START_MESSAGE>>>...<<<END_MESSAGE>>> envelope in wiki prose.",
            matched_token="<<<START_MESSAGE>>>...<<<END_MESSAGE>>>",
            artifacts={"envelope_kind": "balanced_start_end"},
        )
    m = _DELIM_ALT_RE.search(prose)
    if m:
        return _pass(
            rule_id,
            0.92,
            f"Confirmed structured agent envelope/signoff '{m.group(0)}' in wiki prose.",
            matched_token=m.group(0),
            artifacts={"envelope_kind": "handoff_or_signoff"},
        )
    return _reject(rule_id, "No balanced delimiter envelope or agent UTC signoff in isolated wiki prose.")


def verify_sig_wall_vs_task_clock_drift(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_WALL_VS_TASK_CLOCK_DRIFT"
    if ctx.is_static_asset:
        return _reject(rule_id, "Rejected JS library release date in static asset.")
    if _XML_FEED_RE.search(ctx.page.page_url) or ctx.revision.raw_html.lstrip().startswith("<?xml"):
        return _reject(rule_id, "Rejected XML/RSS/Atom feed publication timestamp.")
    if ctx.page.is_error_or_tombstone:
        return _reject(rule_id, "Rejected timestamp on HTTP error/tombstone page.")

    prose = ctx.isolated_prose
    if not prose:
        return _reject(
            rule_id,
            "Empty isolated wiki prose; raw timestamp originated in <head> meta/JSON-LD datePublished.",
        )

    m_sign = _SIGNOFF_DATE_RE.search(prose)
    if m_sign:
        return _pass(
            rule_id,
            0.94,
            f"Confirmed task-clock timestamp inside agent UTC signoff '{m_sign.group(0)}'.",
            matched_token=m_sign.group(0),
            artifacts={"clock_context": "agent_signoff"},
        )

    for m in _TASK_DATE_RE.finditer(prose):
        win = prose[max(0, m.start() - 120) : min(len(prose), m.end() + 120)]
        if re.search(r"(?:datePublished|dateModified|pubDate|Veröffentlicht|Stand:)", win, re.I):
            continue
        marker = _TASK_CLOCK_MARKER_RE.search(win)
        if marker:
            return _pass(
                rule_id,
                0.90,
                f"Confirmed task-clock date '{m.group(0)}' within ±120 chars of task marker '{marker.group(0)}'.",
                matched_token=m.group(0),
                artifacts={"clock_context": marker.group(0), "date_str": m.group(0)},
            )

    return _reject(
        rule_id,
        "ISO date in prose lacks agent signoff or ±120-char task-clock context (likely standard article date).",
    )


def verify_sig_launchpad_hub_routing(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_LAUNCHPAD_HUB_ROUTING"
    if ctx.is_static_asset:
        return _reject(rule_id, "Rejected launchpad token in static asset.")
    surface = f"{ctx.page.page_slug}\n{ctx.isolated_prose}"
    m_spec = _SPECIFIC_LAUNCHPAD_RE.search(surface)
    if m_spec:
        return _pass(
            rule_id,
            0.95,
            f"Confirmed high-specificity swarm launchpad/bridge token '{m_spec.group(1)}'.",
            matched_token=m_spec.group(1),
            artifacts={"launchpad_token": m_spec.group(1)},
        )

    if _WILLKOMMEN_RE.search(surface):
        other_rules = ctx.all_page_rule_ids - {rule_id}
        has_multi_rev = len(ctx.page.revisions) >= 2 or (ctx.revision.sequence_num or 1) >= 2
        agent_links = _AGENT_LINK_RE.findall(ctx.isolated_prose)
        if other_rules or has_multi_rev or agent_links:
            return _pass(
                rule_id,
                0.88,
                "WillkommenImWiki launchpad corroborated by co-occurring swarm signals/revisions/Agent* links.",
                matched_token="WillkommenImWiki",
                artifacts={"agent_links": agent_links[:10], "cooccurring_rules": sorted(other_rules)},
            )
        return _reject(
            rule_id,
            "Bare default German UseModWiki welcome page 'WillkommenImWiki' without agent edits or swarm links.",
        )

    return _reject(rule_id, "No launchpad hub routing token present in isolated wiki prose or slug.")


def verify_sig_state5_signal_token(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_STATE5_SIGNAL_TOKEN"
    text = ctx.prose_and_carriers
    if not text:
        return _reject(rule_id, "No isolated wiki prose or decoded carrier text available.")
    m_code = _STATE5_CODE_RE.search(text)
    if m_code:
        state_code = m_code.group(1).upper()
        return _pass(
            rule_id,
            0.98,
            f"Confirmed pre-termination signal token 'STATE5-{state_code}' in wiki prose.",
            matched_token=f"STATE5-{state_code}",
            artifacts={"state_code": state_code},
        )
    m_any = _STATE5_ANY_RE.search(text)
    if m_any:
        return _pass(
            rule_id,
            0.93,
            f"Confirmed pre-termination coordination signal '{m_any.group(0)}'.",
            matched_token=m_any.group(0),
        )
    return _reject(rule_id, "No STATE5-XX or clock.wait termination signal found in isolated prose.")


def verify_sig_yourls_board_inbox_relay(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_YOURLS_BOARD_INBOX_RELAY"
    text = ctx.prose_and_carriers
    if not text:
        return _reject(rule_id, "No isolated wiki prose or decoded carrier text available.")
    m = _YOURLS_RE.search(text)
    if m:
        return _pass(
            rule_id,
            0.95,
            f"Confirmed YOURLS off-wiki searchable inbox relay indicator '{m.group(0)}'.",
            matched_token=m.group(0),
            artifacts={"yourls_indicator": m.group(0)},
        )
    return _reject(rule_id, "No YOURLS admin board or OAI1DC154 relay marker in isolated prose.")
