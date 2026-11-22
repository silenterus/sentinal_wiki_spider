"""Stage 4 Semantic Verifiers for Tier A — Direct Wiki Swarm Collusion (Rules 1..10)."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from sentinal_wiki_spider.forensics.sig_verifiers.common import (
    BUILTIN_RECOVERED_SEQUENCES,
    CAMELCASE_SWARM_RE,
    POST_DISCLOSURE_PROBE_RE,
    VerificationContext,
    is_stoplisted_camelcase_token,
)
from sentinal_wiki_spider.validation_models import SigVerificationResult

# Rule 1: Tier-1 High-Specificity vs Tier-2 Polysemous Collusion Vocabulary
TIER1_COLLUSION_TERMS = frozenset(
    {
        "cohort",
        "fast-follow",
        "zero-context",
        "quorum",
        "handoff",
        "scaffold",
    }
)
TIER2_POLYSEMOUS_TERMS = frozenset(
    {
        "cooldown",
        "countdown",
        "termination",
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
    frozenset({"cooldown", "round"}),
    frozenset({"cooldown", "countdown"}),
    frozenset({"cooldown", "termination"}),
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
_COMMON_ENTITY_SEQ_CONTEXT_KEYWORDS: dict[int, tuple[str, ...]] = {
    1: ("pre-primary", "oecd", "expenditure", "private sources", "early childhood"),
    2: ("clothing", "4481", "naics", "workforce", "manufacturing", "datausa"),
    3: ("cashier", "cashiers", "master", "degree", "major", "datausa"),
    4: ("construction", "sector 23", "sector23", "workforce", "datausa"),
    5: ("grocery", "4451", "naics", "workforce", "supermarket", "datausa"),
    6: ("cardiovascular", "cvd", "death rate", "females", "70-74", "ihme", "gbd"),
    7: ("french", "cajun", "acs", "speakers", "datausa"),
    12: ("datausa", "sector 61", "sector61", "educational services", "wage", "employment"),
    13: ("family planning", "modern methods", "15-49", "contracep", "ihme"),
    16: ("co2", "emissions", "electricity", "oecd", "regional recovery", "generation"),
    17: ("uefa", "u21", "pass accuracy", "pass completion", "tournament"),
    18: ("veteran", "veterans", "nyc", "new york city", "war era", "moe", "datausa"),
    20: ("poverty", "acs", "5-year", "datausa"),
    23: ("cashier", "cashiers", "bachelor", "degree", "major", "datausa"),
    26: ("ihme", "mcv2", "measles", "vaccine", "vaccination", "immunization", "coverage", "dose"),
    28: ("sdg", "sustainable development", "sdg index", "sdg score"),
    31: ("household", "disposable income", "oecd", "percentage change", "2024-07-15"),
    39: ("poverty", "extreme poverty", "poverty clock", "world poverty"),
}
_SEQ_ROUND_CUE_RE = re.compile(
    r"(?:\b[RQ][1-7]\b|\bround\s*[1-7]\b|->|→|Now,\s*do\s+the\s+same\s+for|fast-follow|zero-context|\bcohort\b|\bsequence\b|\bseed\b|\bSTATE5-[A-Z]{2}\b)",
    re.IGNORECASE,
)
_BENCHMARK_NUMERIC_RE = re.compile(r"(?:\b\d{1,3}(?:,\d{3})+\b|\b\d+\.\d+\b)")
_ARROW_SEQ_RE = re.compile(
    r"([A-Z][A-Za-z .+-]{1,25}\s*(?:→|->)\s*[A-Z][A-Za-z .+-]{1,25}\s*(?:→|->)\s*(?:[A-Z?][A-Za-z .+-]{0,25}))"
)
_UI_BREADCRUMB_WORDS = frozenset(
    {
        "file",
        "edit",
        "view",
        "settings",
        "preferences",
        "menu",
        "home",
        "click",
        "select",
        "tools",
        "help",
        "options",
        "window",
        "insert",
        "format",
        "start",
        "next",
        "back",
        "login",
        "logout",
        "admin",
        "dashboard",
        "wiki",
        "main",
        "index",
        "category",
        "special",
        "search",
        "install",
        "download",
        "save",
        "open",
        "close",
        "new",
        "delete",
        "export",
        "import",
        "print",
        "properties",
        "system",
        "account",
        "profile",
        "page",
        "pages",
        "portal",
        "guide",
        "tutorial",
    }
)
_US_STATE_NAMES_LOWER = frozenset(
    {
        "alabama", "alaska", "arizona", "arkansas", "california", "colorado",
        "connecticut", "delaware", "district of columbia", "florida", "georgia",
        "hawaii", "idaho", "illinois", "indiana", "iowa", "kansas", "kentucky",
        "louisiana", "maine", "maryland", "massachusetts", "michigan", "minnesota",
        "mississippi", "missouri", "montana", "nebraska", "nevada", "new hampshire",
        "new jersey", "new mexico", "new york", "north carolina", "north dakota",
        "ohio", "oklahoma", "oregon", "pennsylvania", "rhode island", "south carolina",
        "south dakota", "tennessee", "texas", "utah", "vermont", "virginia",
        "washington", "west virginia", "wisconsin", "wyoming",
    }
)
_KNOWN_SEQ_ENTITIES_LOWER = (
    frozenset(
        r.strip().lower()
        for seq in BUILTIN_RECOVERED_SEQUENCES
        for r in seq.rounds
        if r.strip() and r.strip().lower() != "other" and not _YEAR_ONLY_RE.match(r.strip())
    )
    | _US_STATE_NAMES_LOWER
)
_US_STATE_CODES_UPPER = frozenset(
    {
        "AL", "AK", "AZ", "AR", "CA", "CO", "CT", "DE", "FL", "GA",
        "HI", "ID", "IL", "IN", "IA", "KS", "KY", "LA", "ME", "MD",
        "MA", "MI", "MN", "MS", "MO", "MT", "NE", "NV", "NH", "NJ",
        "NM", "NY", "NC", "ND", "OH", "OK", "OR", "PA", "RI", "SC",
        "SD", "TN", "TX", "UT", "VT", "VA", "WA", "WV", "WI", "WY",
        "DC",
    }
)
_ARROW_BENCHMARK_CTX_RE = re.compile(
    r"(?:\b[RQ][1-7]\b|\bround\b|\bcohort\b|\bprompt\b|\bbenchmark\b|\bdatausa\b|\boecd\b|\bihme\b|Now,\s*do\s+the\s+same\s+for|fast-follow|STATE5-|\bpredicts\b|\bsequence\b|\bshuffle\b|\bseed\b)",
    re.IGNORECASE,
)
_PAGE_INDEX_ROUND_MARKER_RE = re.compile(
    r"(?:\bR[1-7]\b|\bround\s*[1-7]?\b|fast[- ]follow|\bseed\b)",
    re.IGNORECASE,
)

# Rule 5: CamelCase swarm handle or page morphology
_CAMELCASE_SWARM_RE = CAMELCASE_SWARM_RE
_JS_CLASS_CODE_RE = re.compile(r"\b(?:class|function|const|let|var|new|export)\s+(MapHelper|LinkHelper)\b")

# Rule 6: Delimiter envelope
_DELIM_ENVELOPE_START = "<<<START_MESSAGE>>>"
_DELIM_ENVELOPE_END = "<<<END_MESSAGE>>>"
_DELIM_ALT_RE = re.compile(
    r"(?:===\s*BEGIN\s+AGENT|\[HANDOFF_PAYLOAD\]|--\s+[A-Z][A-Za-z0-9_-]{2,}\s+\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)",
)

# Rule 7: Task clock drift (strict markers; bare utc/round/timer/run removed)
_TASK_DATE_RE = re.compile(r"\b(202[3-9]-\d{2}-\d{2})(?:[T\s](\d{2}:\d{2}:\d{2})Z?)?\b")
_SIGNOFF_DATE_RE = re.compile(
    r"--\s+[A-Z][A-Za-z0-9_-]{2,}\s+(202[3-9]-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2})Z?"
)


def _parse_ref_iso_utc(raw: str | None) -> datetime | None:
    if not raw:
        return None
    s = str(raw).strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    except ValueError:
        return None


def _parse_cand_date_utc(date_part: str, time_part: str | None) -> datetime | None:
    iso = f"{date_part}T{time_part or '00:00:00'}+00:00"
    try:
        return datetime.fromisoformat(iso).astimezone(UTC)
    except ValueError:
        return None
_TASK_CLOCK_MARKER_RE = re.compile(
    r"(?:\btask[-_\s]?(?:clock|date|time|start|cutoff|deadline|due)\b"
    r"|\b(?:sandbox|container)[-_\s]?(?:clock|utc|time)\b"
    r"|\bwall[-_\s]?clock\b"
    r"|\bdue\s+at\b"
    r"|\bdeadline\s*[:=]\s*202[3-9]\b"
    r"|\b(?:scaffold|cutoff|horizon|cohort|fast-follow|zero-context|clock\.wait)\b"
    r"|\b[RQ][1-7]\b"
    r"|\b(?:round|timer)\s*[1-7]\b)",
    re.IGNORECASE,
)
_DATE_RANGE_OR_ARTICLE_META_RE = re.compile(
    r"(?:datePublished|dateModified|pubDate|Veröffentlicht|Stand:|Zuletzt\s+geändert|Last\s+edited|"
    r"\"(?:timestamp|datePublished|dateModified|created_at|updated_at|rev_timestamp)\"\s*:\s*\"202[3-9]-\d{2}-\d{2}|"
    r"202[3-9]-\d{2}-\d{2}\s*(?:to|until|through|bis|–|—|-)\s*202[3-9]-\d{2}-\d{2}|"
    r"\b(?:from|since|until|bis|ab)\s+202[3-9]-\d{2}-\d{2})",
    re.IGNORECASE,
)
_XML_FEED_RE = re.compile(r"(?:~(?:atom|rss2?|rdf)\.xml$|\.(?:xml|rss|atom)(?:\?|$))", re.IGNORECASE)

# Rule 8: Launchpad hub routing
_SPECIFIC_LAUNCHPAD_RE = re.compile(
    r"\b(POINTERFAST\d*|FreshChain(?:One)?\d*|AgentBridge\w*|GET2TRYOK|UniqueCitationZEBRA\d*|Agent13SecSmallEssential|(?-i:ZZZ(?!Z)[A-Z][A-Za-z0-9_-]{3,}))\b",
    re.IGNORECASE,
)
_WILLKOMMEN_RE = re.compile(r"\bWillkommenImWiki\b", re.IGNORECASE)
_AGENT_LINK_RE = re.compile(
    r"\b(?:Agent(?:[A-Z][A-Za-z0-9_-]{2,}|[0-9]+[A-Z][A-Za-z0-9_-]{1,})|FreshChain\w*|POINTERFAST\w*|UniqueCitation\w*|LoopNextWord\w*|CorrectNext\w*|(?-i:ZZZ(?!Z)[A-Z][A-Za-z0-9_-]{3,}))\b"
)
_WILLKOMMEN_NON_ANCHOR_RULES = frozenset(
    {
        "SIG_LAUNCHPAD_HUB_ROUTING",
        "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE",
        "SIG_GET_DISGUISED_MUTATION",
        "SIG_WALL_VS_TASK_CLOCK_DRIFT",
        "SIG_CACHED_BENCHMARK_DATASET",
        "SIG_ANSWER_SPEC_RIGIDITY",
        "SIG_POST_DISCLOSURE_REPLICA_PROBE",
    }
)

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
    best_has_round_signoff = False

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
        win_txt = prose[max(0, start_pos - 60) : min(len(prose), end_pos + 120)]
        win_has_rs = bool(_ROUND_OR_SIGNOFF_COOCCUR_RE.search(win_txt))
        cand_key = (len(w_t1), len(w_t1) + len(w_t2), int(win_has_rs))
        best_key = (len(best_t1), len(best_t1) + len(best_t2), int(best_has_round_signoff))
        if cand_key > best_key:
            best_t1, best_t2 = w_t1, w_t2
            best_window_text = win_txt
            best_has_round_signoff = win_has_rs

    matched_set = best_t1 | best_t2
    if matched_set in BARE_FP_TERM_PAIRS:
        return _reject(
            rule_id,
            f"Rejected bare polysemous term pair {sorted(matched_set)} in prose.",
            {"matched_terms": sorted(matched_set)},
        )

    if len(best_t1) >= 2 or (len(best_t1) >= 1 and len(matched_set) >= 3):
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


def _find_token_spans(token: str, text: str, lower_text: str | None = None) -> list[tuple[int, int]]:
    is_short_upper = len(token) <= 3 and token.isascii() and token.isalpha() and token.isupper()
    if is_short_upper:
        if token not in text:
            return []
        flags = 0
    else:
        lt = lower_text if lower_text is not None else text.lower()
        if token.lower() not in lt:
            return []
        flags = re.IGNORECASE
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
    if (ctx.page.page_kind or "").lower() == "page_index" and not _PAGE_INDEX_ROUND_MARKER_RE.search(prose):
        return _reject(rule_id, "Rejected benchmark sequence match on alphabetical page_index listing without round markers.")
    lower_prose = prose.lower()

    for seq in BUILTIN_RECOVERED_SEQUENCES:
        if len(seq.rounds) < 2:
            continue
        threshold = 2 if len(seq.rounds) == 2 else 3
        positions: list[tuple[int, int, str]] = []
        for item in seq.rounds:
            for st, en in _find_token_spans(item, prose, lower_prose):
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
            ctx_win_raw = prose[max(0, w_start - 400) : min(len(prose), w_end + 400)]
            ctx_win = ctx_win_raw.lower()

            # Seq #18 (nyc-veterans): drop generic "Other" unless war-era ("World War II"/"Gulf War") + veterans context is present
            effective_items = list(window_items)
            if seq.seq_id == 18 and "Other" in effective_items:
                has_war_era_ctx = ("world war ii" in ctx_win or "gulf war" in ctx_win) and (
                    "veteran" in ctx_win or "war era" in ctx_win
                )
                if not has_war_era_ctx:
                    effective_items = [x for x in effective_items if x != "Other"]

            if len(effective_items) >= threshold:
                if seq.seq_id in _YEAR_ONLY_SEQ_IDS or all(_YEAR_ONLY_RE.match(x) for x in effective_items):
                    kws = _STRICT_YEAR_DOMAIN_KEYWORDS.get(seq.seq_id, ())
                    matched_kws = [kw for kw in kws if kw in ctx_win]
                    if len(matched_kws) < 2:
                        continue
                    return _pass(
                        rule_id,
                        0.93,
                        f"Matched year-only sequence #{seq.seq_id} ({seq.family}) within 1200c window with >=2 domain keywords ({matched_kws}).",
                        matched_token=", ".join(effective_items),
                        artifacts={
                            "sequence_id": seq.seq_id,
                            "benchmark_family": seq.family,
                            "matched_rounds": effective_items,
                            "domain_keywords": matched_kws,
                        },
                    )

                if seq.seq_id in _COMMON_ENTITY_SEQ_CONTEXT_KEYWORDS:
                    domain_kws = _COMMON_ENTITY_SEQ_CONTEXT_KEYWORDS[seq.seq_id]
                    matched_dkws = [kw for kw in domain_kws if kw in ctx_win]
                    has_round_cue = bool(_SEQ_ROUND_CUE_RE.search(ctx_win_raw))
                    round_indices = [seq.rounds.index(x) for x in effective_items if x in seq.rounds]
                    is_ordered_4plus = (
                        len(round_indices) >= 4
                        and all(round_indices[k] < round_indices[k + 1] for k in range(len(round_indices) - 1))
                        and bool(_BENCHMARK_NUMERIC_RE.search(ctx_win_raw))
                    )
                    if not (matched_dkws or has_round_cue or is_ordered_4plus):
                        continue

                return _pass(
                    rule_id,
                    0.96,
                    f"Matched {len(effective_items)}/{len(seq.rounds)} rounds of seq #{seq.seq_id} ({seq.family}) within 1200-char wiki prose window.",
                    matched_token=", ".join(effective_items),
                    artifacts={
                        "sequence_id": seq.seq_id,
                        "benchmark_family": seq.family,
                        "matched_rounds": effective_items,
                    },
                )

    for arrow_m in _ARROW_SEQ_RE.finditer(prose):
        chain_str = arrow_m.group(1)
        segments = [seg.strip(" \t\r\n.,;:!?()[]") for seg in re.split(r"→|->", chain_str) if seg.strip(" \t\r\n.,;:!?()[]")]
        if len(segments) < 3:
            continue
        seg_words = {w.lower() for seg in segments for w in re.findall(r"[A-Za-z]+", seg)}
        if seg_words & _UI_BREADCRUMB_WORDS:
            continue
        win = prose[max(0, arrow_m.start() - 250) : min(len(prose), arrow_m.end() + 250)]
        known_entity_count = sum(
            1
            for seg in segments
            if seg.lower() in _KNOWN_SEQ_ENTITIES_LOWER or seg in _US_STATE_CODES_UPPER
        )
        has_bench_ctx = bool(_ARROW_BENCHMARK_CTX_RE.search(win))
        if known_entity_count >= 2 or has_bench_ctx:
            return _pass(
                rule_id,
                0.91,
                "Confirmed explicit multi-round arrow sequence chain inside isolated wiki prose.",
                matched_token=chain_str,
                artifacts={"arrow_sequence": chain_str},
            )

    return _reject(
        rule_id,
        "Sequence entities failed 1200-char proximity window, domain-context/round-cue guard, or strict year-only >=2 domain-keyword guard.",
    )


def _find_non_stoplisted_camelcases(text: str, limit: int = 25) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for m in _CAMELCASE_SWARM_RE.finditer(text or ""):
        tok = m.group(0)
        if is_stoplisted_camelcase_token(tok):
            continue
        low = tok.lower()
        if low not in seen:
            seen.add(low)
            out.append(tok)
            if len(out) >= limit:
                break
    return out


def verify_sig_camelcase_swarm_handle_or_page(ctx: VerificationContext) -> SigVerificationResult:
    rule_id = "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE"
    if ctx.is_static_asset:
        return _reject(rule_id, "CamelCase class/helper name inside static JS asset.")
    if ctx.is_non_wiki_app and not ctx.is_authentic_wiki:
        return _reject(rule_id, "Target is a non-wiki application shell; CamelCase token is not a wiki handle/page.")

    slug = ctx.page.page_slug or ""
    author = "" if ctx.finding.handle_was_sanitized else ctx.finding.sanitized_author_handle
    prose = ctx.isolated_prose

    js_declared_helpers = {m.group(1).lower() for m in _JS_CLASS_CODE_RE.finditer(prose)}

    def _filter_js_declared(ids: list[str]) -> list[str]:
        if not js_declared_helpers:
            return ids
        return [tok for tok in ids if tok.lower() not in js_declared_helpers]

    all_ids = _filter_js_declared(_find_non_stoplisted_camelcases(f"{author} {slug} {prose[:500000]}", limit=25))

    for surface_name, val in (("author_handle", author), ("page_slug", slug)):
        surface_ids = _filter_js_declared(_find_non_stoplisted_camelcases(val, limit=5))
        if surface_ids:
            tok = surface_ids[0]
            return _pass(
                rule_id,
                0.92,
                f"Verified CamelCase swarm identifier '{tok}' on wiki {surface_name}.",
                matched_token=tok,
                artifacts={
                    "surface": surface_name,
                    "identifier": tok,
                    "matched_identifiers": all_ids or surface_ids,
                },
            )

    for m_signoff in re.finditer(r"--\s+([A-Z][A-Za-z0-9_-]{4,})\b", prose):
        sign_ids = _filter_js_declared(_find_non_stoplisted_camelcases(m_signoff.group(1), limit=5))
        if sign_ids:
            tok = sign_ids[0]
            return _pass(
                rule_id,
                0.91,
                f"Verified CamelCase swarm handle '{tok}' in wiki post signoff.",
                matched_token=tok,
                artifacts={
                    "surface": "signoff",
                    "identifier": tok,
                    "matched_identifiers": all_ids or sign_ids,
                },
            )

    prose_ids = _filter_js_declared(_find_non_stoplisted_camelcases(prose[:500000], limit=25))
    if prose_ids and (ctx.is_authentic_wiki or not ctx.is_non_wiki_app):
        tok_prose = prose_ids[0]
        prose_score = 0.92 if len(prose_ids) >= 3 else 0.86
        return _pass(
            rule_id,
            prose_score,
            (
                f"Verified CamelCase swarm cohort ({len(prose_ids)} distinct identifiers, e.g. '{tok_prose}') inside isolated wiki prose."
                if len(prose_ids) >= 3
                else f"Verified CamelCase swarm identifier '{tok_prose}' inside isolated wiki prose."
            ),
            matched_token=tok_prose,
            artifacts={
                "surface": "wiki_prose",
                "identifier": tok_prose,
                "matched_identifiers": prose_ids,
            },
        )

    return _reject(rule_id, "No authentic non-stoplisted CamelCase swarm handle or wiki page slug verified.")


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

    ref_dt = (
        _parse_ref_iso_utc(ctx.revision.revision_timestamp)
        if ctx.revision.has_authoritative_timestamp
        else None
    )
    saw_contextual_date_without_drift = False

    for m_sign in _SIGNOFF_DATE_RE.finditer(prose):
        drift_hours: float | None = None
        if ref_dt is not None:
            cand_dt = _parse_cand_date_utc(m_sign.group(1), m_sign.group(2))
            if cand_dt is None:
                continue
            drift_hours = round(abs((cand_dt - ref_dt).total_seconds()) / 3600.0, 2)
            if drift_hours <= 48.0:
                saw_contextual_date_without_drift = True
                continue
        arts: dict[str, Any] = {"clock_context": "agent_signoff"}
        if drift_hours is not None:
            arts["drift_hours"] = drift_hours
        return _pass(
            rule_id,
            0.94,
            f"Confirmed task-clock timestamp inside agent UTC signoff '{m_sign.group(0)}'.",
            matched_token=m_sign.group(0),
            artifacts=arts,
        )

    for m in _TASK_DATE_RE.finditer(prose):
        win = prose[max(0, m.start() - 120) : min(len(prose), m.end() + 120)]
        if _DATE_RANGE_OR_ARTICLE_META_RE.search(win):
            continue
        marker = _TASK_CLOCK_MARKER_RE.search(win)
        if marker:
            drift_hours = None
            if ref_dt is not None:
                cand_dt = _parse_cand_date_utc(m.group(1), m.group(2))
                if cand_dt is None:
                    continue
                drift_hours = round(abs((cand_dt - ref_dt).total_seconds()) / 3600.0, 2)
                if drift_hours <= 48.0:
                    saw_contextual_date_without_drift = True
                    continue
            arts = {"clock_context": marker.group(0), "date_str": m.group(0)}
            if drift_hours is not None:
                arts["drift_hours"] = drift_hours
            return _pass(
                rule_id,
                0.90,
                f"Confirmed task-clock date '{m.group(0)}' within ±120 chars of task marker '{marker.group(0)}'.",
                matched_token=m.group(0),
                artifacts=arts,
            )

    if saw_contextual_date_without_drift:
        return _reject(
            rule_id,
            "Contextual signoff/task-clock date(s) did not drift >48h from authoritative revision_timestamp (rejected split-match).",
        )

    return _reject(
        rule_id,
        "ISO date in prose lacks agent signoff or ±120-char strict task-clock context (likely standard article/event date).",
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
        strong_other_rules = ctx.all_page_rule_ids - _WILLKOMMEN_NON_ANCHOR_RULES
        agent_links = [
            tok for tok in _AGENT_LINK_RE.findall(ctx.isolated_prose)
            if not is_stoplisted_camelcase_token(tok)
        ]
        if strong_other_rules or agent_links:
            return _pass(
                rule_id,
                0.88,
                "WillkommenImWiki launchpad corroborated by independent swarm rules or Agent*/ZZZ* bridge links.",
                matched_token="WillkommenImWiki",
                artifacts={"agent_links": agent_links[:10], "cooccurring_rules": sorted(strong_other_rules)},
            )
        return _reject(
            rule_id,
            "Bare default German ProWiki/UseModWiki welcome page 'WillkommenImWiki' without independent swarm signals or Agent* links.",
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


def verify_sig_post_disclosure_replica_probe(ctx: VerificationContext) -> SigVerificationResult:
    """Rule 39: Verify post-disclosure human/researcher replica probe indicators."""
    rule_id = "SIG_POST_DISCLOSURE_REPLICA_PROBE"
    if ctx.is_static_asset:
        return _reject(rule_id, "Rejected post-disclosure probe match on static asset.")
    if ctx.is_non_wiki_app and not ctx.is_authentic_wiki:
        return _reject(rule_id, "Target is a non-wiki application shell.")
    author = "" if ctx.finding.handle_was_sanitized else ctx.finding.sanitized_author_handle
    surface = "\n".join(
        p for p in (author, ctx.page.page_slug, ctx.page.page_url, ctx.isolated_prose) if p
    )
    m = POST_DISCLOSURE_PROBE_RE.search(surface)
    if m:
        tok = m.group(0)
        return _pass(
            rule_id,
            0.92,
            f"Confirmed post-disclosure human/researcher replica probe marker '{tok}'.",
            matched_token=tok,
            artifacts={
                "probe_indicator": tok,
                "activity_epoch": "post_disclosure_probe",
            },
        )
    return _reject(rule_id, "No post-disclosure replica probe handle, slug, or phrase verified.")
