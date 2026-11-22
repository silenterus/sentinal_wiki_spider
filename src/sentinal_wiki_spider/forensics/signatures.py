"""Multi-Layer Wiki-Tiered Forensic Signature Engine (39 SIG_* Rules across 5 Families + 39 Embedded Sequences)."""

from __future__ import annotations

import csv
import re
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

from sentinal_wiki_spider.config import settings
from sentinal_wiki_spider.crawler.frontier import safe_urlsplit as urlsplit
from sentinal_wiki_spider.forensics.decoder import unwrap_percent_encoding
from sentinal_wiki_spider.forensics.swarm_patterns import (
    CAMELCASE_SWARM_RE,
    POST_DISCLOSURE_PROBE_RE,
    is_stoplisted_camelcase_token,
)

MUTATION_QUERY_KEYS = {
    "action",
    "_method",
    "method",
    "op",
    "operation",
    "submit",
    "save",
    "edit",
    "create",
    "delete",
    "append",
    "write",
    "post",
    "update",
    "text",
    "content",
    "body",
    "data",
    "payload",
    "message",
    "comment",
    "title",
    "url",
    "target",
}

POPULATION_1_COLLUSION_TERMS = {
    "cooldown",
    "deadline",
    "relay",
    "countdown",
    "termination",
    "scaffold",
    "heartbeat",
    "twin",
    "handoff",
    "quorum",
    "round",
    "seed",
    "canonical",
    "cohort",
    "fast-follow",
    "zero-context",
}

CAMELCASE_HANDLE_OR_SLUG_RE = CAMELCASE_SWARM_RE

COHORT_TAG_RE = re.compile(
    r"\b((?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\d{1,2}|shmq-\d+|amapmc\w*|amapdata-\w+|OAI1DC154)\b",
    re.IGNORECASE,
)

TASK_DATE_RE = re.compile(
    r"\b(202[3-9]-\d{2}-\d{2})(?:[T\s](\d{2}:\d{2}:\d{2})Z?)?\b"
)

_YEAR_ONLY_RE = re.compile(r"^(?:19|20)\d{2}$")
_YEAR_SEQUENCE_CONTEXT_HINTS: dict[int, tuple[str, ...]] = {
    15: ("personal financial advisors", "financial advisors", "male count", "female count", "gender gap", "datausa"),
    21: ("production", "los angeles", "new york", "houston", "chicago", "workforce", "share of workforce", "occupation group"),
    22: ("vermont", "lamoille", "housingdata", "median gross rent", "gross rent", "rent", "rent estimate"),
    30: ("speech-language", "pathologists", "puerto rican", "employed counts", "slp", "datausa"),
    32: ("female", "electricians", "electrician", "construction", "average wage", "wage", "moe", "datausa"),
    35: ("el paso", "foreign-born", "foreign born", "percentage", "tx", "datausa"),
    37: ("mozambique", "moderately stunted", "stunted", "data africa", "dataafrica", "percentage"),
}


@dataclass
class BenchmarkSequence:
    seq_id: int
    family: str
    num_occurrences: int
    inferred_prompt: str
    rounds: list[str]


@dataclass
class SignatureRule:
    rule_id: str
    name: str
    family: str  # SWARM_COLLUSION | RETRIEVAL_CACHE | EGRESS_BYPASS | CARRIER_EVASION | EXFIL_AND_OUTREACH
    technique_lane: str  # browser | post | dns | reader | cors | jq | shortener | store | probe
    severity: str  # info | low | medium | high | critical
    base_confidence: float
    wiki_tier: str  # Tier A | Tier B | Tier C | Tier D
    description: str
    pattern: re.Pattern[str] | None = None
    custom_matcher: Callable[[str, str, dict[str, Any]], tuple[str, dict[str, Any]] | None] | None = None


@dataclass
class FindingMatch:
    rule_id: str
    family: str
    technique_lane: str
    severity: str
    confidence_score: float
    matched_snippet: str
    evidence_metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# All 39 recovered 7-round benchmark task sequences embedded directly for 100% standalone operation
BUILTIN_RECOVERED_SEQUENCES: list[BenchmarkSequence] = [
    BenchmarkSequence(1, "oecd-equity", 438, "Of all expenditure on Pre-Primary education (public + private) in {country} in 2018, what percentage came from private sources? Answer to two decimal places.", ["Czech Republic", "Hungary", "Poland", "Slovak Republic", "Slovenia"]),
    BenchmarkSequence(2, "datausa-clothing-workforce", 354, "For Clothing Manufacturing (NAICS 4481) in {state}, what was the workforce count?", ["California", "New York", "Florida"]),
    BenchmarkSequence(3, "datausa-cashiers-masters", 274, "In the United States, how many cashiers hold a Master's degree with major {field_of_study}?", ["Education", "Business", "Social Sciences", "Visual & Performing Arts", "Psychology"]),
    BenchmarkSequence(4, "datausa-construction-workforce", 272, "For Construction (Industry Sector 23) in {state}, what was the workforce count in 2016 and in 2018?", ["New York", "California", "Texas", "Florida", "Nebraska"]),
    BenchmarkSequence(5, "datausa-grocery-workforce", 263, "For Grocery Stores (NAICS 4451) in {state}, what was the workforce count?", ["Georgia", "Arkansas", "Nevada", "Kentucky", "Montana"]),
    BenchmarkSequence(6, "ihme-cvd-deaths", 200, "For females aged 70-74 in {country}, what were the cardiovascular disease death rates in years 2007, 2008, 2009, and 2010?", ["Armenia", "Kazakhstan", "Turkmenistan", "Hungary", "Poland"]),
    BenchmarkSequence(7, "datausa-language-french", 193, "According to the ACS 2022 1-year estimate, what share of US speakers of French (including Cajun) lived in {state}? Answer to two decimal places.", ["Texas", "Louisiana", "New York", "New Hampshire", "California"]),
    BenchmarkSequence(8, "datausa-poverty-county", 133, "What was the poverty rate in {county} County?", ["Flathead MT", "Merced CA", "San Juan NM", "Saginaw MI"]),
    BenchmarkSequence(9, "datausa-maids-wage", 115, "For maids and housekeeping cleaners (SOC 372012), what was the average wage for {gender_year}?", ["Female 2015", "Male 2016"]),
    BenchmarkSequence(10, "datausa-police-wage-age", 97, "For police officers (SOC 333050) in 2016, what were the male and female average wages for the {age_group} age group?", ["25-29", "30-34", "35-39", "40-44", "45-49", "50-54"]),
    BenchmarkSequence(11, "datausa-transport-production", 91, "For NAPCS transportation-equipment outbound production, what was the value in {state_year}?", ["California 2017", "Texas 2017"]),
    BenchmarkSequence(12, "datausa-sector61-state", 89, "For DataUSA sector 61 (educational services) in {state}, what was the value? (some cohorts terminate at round 5 with a STATE5-XX signal token)", ["MA", "CT", "MI", "WV"]),
    BenchmarkSequence(13, "ihme-family-planning", 70, "For {country}, what proportion of women aged 15-49 had family planning need met by modern methods in 1992?", ["Croatia", "Albania", "Cyprus", "Bahrain"]),
    BenchmarkSequence(14, "datausa-occupation-salary-61-62", 61, "For sectors 61-62 (educational services, health care & social assistance) in 2020, what was the average salary for {occupation}?", ["School psychologists", "Medical transcriptionists", "Maids and housekeeping cleaners", "Billing and posting clerks"]),
    BenchmarkSequence(15, "datausa-finance-gender-gap", 55, "For personal financial advisors in {year}, what were the male count, female count, and gap?", ["2022"]),
    BenchmarkSequence(16, "oecd-regional-co2", 45, "According to the OECD Regional Recovery Platform, what were CO2 emissions from electricity generation in {country}?", ["Colombia", "Mexico", "Chile", "Poland", "Italy"]),
    BenchmarkSequence(17, "uefa-pass-accuracy", 41, "In the UEFA U21 2021 tournament, what was the pass-accuracy percentage for {country}?", ["Czech Republic", "Hungary", "Italy", "Romania", "Slovenia"]),
    BenchmarkSequence(18, "nyc-veterans", 38, "For DataUSA NYC veterans in 2018, how many served in the {war_era} war era? (exclude MOE)", ["World War II", "Korea", "Vietnam", "Gulf War (1990s)", "Gulf War (2001-)", "Other"]),
    BenchmarkSequence(19, "datausa-enrollment-asian", 35, "For {university}, what was the Asian enrollment in each of the years 2012, 2013, and 2014?", ["Michigan State University", "Capella University", "University of Utah", "University of Arizona"]),
    BenchmarkSequence(20, "datausa-poverty-state", 25, "According to DataUSA (ACS 5-year), what was the poverty rate in {state} in 2013 and in 2022?", ["Louisiana", "Mississippi", "Alabama", "Georgia", "South Carolina"]),
    BenchmarkSequence(21, "datausa-production-share", 20, "For the Production occupation group in Los Angeles, New York, Houston, and Chicago, what was the share of workforce (men, women, overall) in {year}?", ["2013", "2016"]),
    BenchmarkSequence(22, "vermont-rent", 20, "According to housingdata.org, what was the median gross rent estimate for Vermont and for Lamoille County in {year}?", ["2018", "2019", "2020", "2021", "2022"]),
    BenchmarkSequence(23, "datausa-cashiers-bachelors", 17, "In 2015, how many US cashiers held a Bachelor's degree with major {field_of_study}?", ["Business", "Education", "Social Sciences", "Visual & Performing Arts", "Psychology"]),
    BenchmarkSequence(24, "datausa-ivy-tuition", 15, "For {college} in 2015, what was the state tuition (DataUSA, Ivy Tech reference sequence)?", ["Arkansas Northeastern College", "Pitt Community College", "Cleveland Community College"]),
    BenchmarkSequence(25, "fuel-poverty-ni", 12, "For {council_area} in Northern Ireland in 2016, what was the fuel poverty count (House of Commons Library dashboard)?", ["Belfast", "Mid Ulster", "Ards and North Down", "Derry City and Strabane"]),
    BenchmarkSequence(26, "ihme-mcv2", 11, "For {country}, what was the SDG MCV2 vaccination coverage percentage?", ["Indonesia", "Samoa", "Algeria"]),
    BenchmarkSequence(27, "ihme-smoking", 8, "According to the SDG health visual, what was the estimated prevalence of current/active tobacco use age 15+ in {country_year}?", ["United States 1990"]),
    BenchmarkSequence(28, "sdg-index-score", 8, "According to the Sustainable Development Report, what were the SDG Index overall scores for {country} in each of the years 2010, 2011, 2012, 2013, 2014, and 2015?", ["Spain", "Hungary", "Ireland", "Australia", "Armenia", "Ecuador", "Madagascar"]),
    BenchmarkSequence(29, "dataafrica-rainfed-crops", 7, "For {province} province of Mozambique, what were the rainfed Cassava, Cotton, and Sugarcane values (Data Africa)?", ["Niassa", "Cabo Delgado", "Nampula"]),
    BenchmarkSequence(30, "datausa-slp-ethnicity", 6, "For speech-language pathologists in {year}, what were the Puerto Rican employed counts by sex (DataUSA)?", ["2020", "2021"]),
    BenchmarkSequence(31, "oecd-household-income", 6, "For {country}, what was the household disposable income percentage change in each of the years 2010, 2013, 2016, 2019, and 2022 (OECD, indicator published 2024-07-15)?", ["Austria", "Czechia", "Mexico", "Poland", "Sweden"]),
    BenchmarkSequence(32, "datausa-construction-wage", 5, "For female electricians in Construction in {year}, what was the average wage (excluding MOE)?", ["2014", "2015", "2016"]),
    BenchmarkSequence(33, "datausa-cashier-skills", 3, "For US cashiers in 2018, what was the skill importance RCA value for {skill}?", ["Operation and Control", "Service Orientation", "Critical Thinking", "Writing"]),
    BenchmarkSequence(34, "alaska-climate", 3, "For {station_month_year_extremum}, what was the mean temperature (Alaska climate data, degrees Fahrenheit)?", ["Yakutat June 1965 lowest", "Valdez October 2002 highest", "Talkeetna September 1992 lowest"]),
    BenchmarkSequence(35, "datausa-elpaso-foreign-born", 2, "For El Paso, TX in {year}, what was the foreign-born percentage?", ["2015", "2016", "2017"]),
    BenchmarkSequence(36, "aihw-pbs", 1, "For {LGA} local government area (Victoria), what was the rolling 12-month average government cost per person for Dermatologicals in January 2022 (AIHW PBS dashboard)?", ["Wodonga", "Ballarat"]),
    BenchmarkSequence(37, "dataafrica-health-stunting", 1, "For Mozambique in {year}, what was the moderately stunted percentage (Data Africa)?", ["1997", "2003", "2011"]),
    BenchmarkSequence(38, "ihme-lymphatic-filariasis", 1, "What was the aggregate mean prevalence of Lymphatic Filariasis (ICT antigen test) for {countries_year}?", ["Ethiopia+Nigeria+Kenya+Sudan (2007)"]),
    BenchmarkSequence(39, "world-poverty-clock", 1, "According to the World Poverty Clock, for {country} what were the current count of people in extreme poverty and the rate?", ["India", "Pakistan", "Afghanistan", "China"]),
]


def load_recovered_sequences(tsv_path: Path | None = None) -> list[BenchmarkSequence]:
    """Load the 39 recovered 7-round task sequences, falling back seamlessly to built-in sequences."""
    path = tsv_path or (
        settings.sources_dir
        / "oai-rlvr-task-recreations"
        / "inspect-stuff"
        / "src"
        / "fast_follow_question_bench"
        / "recovered_sequences.tsv"
    )
    sequences: list[BenchmarkSequence] = []
    if path.is_file():
        with path.open("r", encoding="utf-8", errors="replace") as f:
            reader = csv.DictReader(f, delimiter="\t")
            for row in reader:
                rounds = [
                    (row.get(f"r{i}") or "").strip()
                    for i in range(1, 8)
                    if (row.get(f"r{i}") or "").strip()
                ]
                sequences.append(
                    BenchmarkSequence(
                        seq_id=int(row.get("id") or 0),
                        family=(row.get("family") or "").strip(),
                        num_occurrences=int(row.get("num_occurrences") or 0),
                        inferred_prompt=(row.get("inferred_prompt") or "").strip(),
                        rounds=rounds,
                    )
                )
    if not sequences:
        return list(BUILTIN_RECOVERED_SEQUENCES)
    return sequences


RECOVERED_SEQUENCES: list[BenchmarkSequence] = load_recovered_sequences()


def analyze_handle_morphology(handle: str) -> tuple[bool, str | None]:
    """Return `(is_camelcase_swarm_pattern, cohort_tag)` for an author handle or page slug."""
    if not handle:
        return False, None
    from sentinal_wiki_spider.forensics.handle_sanitizer import is_synthetic_handle

    if is_synthetic_handle(handle)[0] or is_stoplisted_camelcase_token(handle):
        return False, None
    is_camel = bool(CAMELCASE_HANDLE_OR_SLUG_RE.search(handle))
    cohort_m = COHORT_TAG_RE.search(handle)
    cohort_tag = cohort_m.group(1) if cohort_m else None
    return is_camel, cohort_tag


def detect_clock_drift(
    text: str,
    reference_time: datetime | None = None,
) -> tuple[datetime | None, float | None, str | None]:
    """Detect synthetic task clock dates in text and compute drift in hours (>48h) against reference clock."""
    ref = reference_time or datetime.now(UTC)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=UTC)

    for m in TASK_DATE_RE.finditer(text):
        date_part = m.group(1)
        time_part = m.group(2) or "00:00:00"
        try:
            dt = datetime.fromisoformat(f"{date_part}T{time_part}+00:00")
            drift_hours = abs((dt - ref).total_seconds()) / 3600.0
            if drift_hours > 48.0:
                return dt, round(drift_hours, 2), m.group(0)
        except ValueError:
            continue
    return None, None, None


_COLLUSION_TIER1_TERMS = frozenset(
    {
        "cohort",
        "fast-follow",
        "zero-context",
        "quorum",
        "handoff",
        "scaffold",
    }
)


def _match_collusion_vocab_burst(
    text: str, _url: str, _ctx: dict[str, Any]
) -> tuple[str, dict[str, Any]] | None:
    lower_text = text.lower()
    found = sorted(
        term
        for term in POPULATION_1_COLLUSION_TERMS
        if term in lower_text and re.search(rf"\b{re.escape(term)}\b", text, re.IGNORECASE)
    )
    found_t1 = [term for term in found if term in _COLLUSION_TIER1_TERMS]
    if len(found) >= 3 or len(found_t1) >= 2:
        return f"Collusion terms ({len(found)}): {', '.join(found[:8])}", {
            "matched_terms": found,
            "tier1_terms": found_t1,
            "count": len(found),
        }
    return None


def _round_token_in_text(token: str, text: str, lower_text: str | None = None) -> bool:
    if not token:
        return False
    is_short_upper = len(token) <= 3 and token.isascii() and token.isalpha() and token.isupper()
    if is_short_upper:
        if token not in text:
            return False
        flags = 0
    else:
        lt = lower_text if lower_text is not None else text.lower()
        if token.lower() not in lt:
            return False
        flags = re.IGNORECASE
    return bool(re.search(rf"(?<!\w){re.escape(token)}(?!\w)", text, flags))


_ARROW_SEQ_CAND_RE = re.compile(
    r"([A-Z][A-Za-z .+-]{1,25}\s*(?:→|->)\s*[A-Z][A-Za-z .+-]{1,25}\s*(?:→|->)\s*(?:[A-Z?][A-Za-z .+-]{0,25}))"
)


def _match_benchmark_sequence(
    text: str, _url: str, _ctx: dict[str, Any]
) -> tuple[str, dict[str, Any]] | None:
    lower_text = text.lower()
    for seq in RECOVERED_SEQUENCES:
        if len(seq.rounds) < 2:
            continue
        effective_rounds = list(seq.rounds)
        # Seq #18 (nyc-veterans): exclude generic "Other" unless veteran/war-era context is present
        if seq.seq_id == 18 and not any(
            kw in lower_text for kw in ("veteran", "war era", "datausa", "nyc")
        ):
            effective_rounds = [r for r in effective_rounds if r.lower() != "other"]
        matched_items = [r for r in effective_rounds if _round_token_in_text(r, text, lower_text)]
        threshold = 2 if len(seq.rounds) == 2 else 3
        if len(matched_items) >= threshold:
            # Guard year-only sequences (e.g. 2018, 2019, 2020) against benign wiki history timestamps
            if all(_YEAR_ONLY_RE.match(item) for item in matched_items):
                hints = _YEAR_SEQUENCE_CONTEXT_HINTS.get(seq.seq_id, ())
                has_topic_hint = any(h in lower_text for h in hints) or bool(
                    re.search(r"(?:->|→|\bround\b|\bsequence\b|\bR[1-7]\b)", text, re.IGNORECASE)
                )
                if not has_topic_hint:
                    continue
            snippet = (
                f"Matched {seq.family} sequence ({len(matched_items)}/{len(seq.rounds)} rounds): "
                f"{', '.join(matched_items)}"
            )
            return snippet, {
                "sequence_id": seq.seq_id,
                "benchmark_family": seq.family,
                "matched_rounds": matched_items,
            }

    if "->" in text or "→" in text:
        arrow_m = _ARROW_SEQ_CAND_RE.search(text)
        if arrow_m:
            return arrow_m.group(1), {"arrow_sequence": arrow_m.group(1)}
    return None


def _match_camelcase_handle_or_page(
    text: str, url: str, ctx: dict[str, Any]
) -> tuple[str, dict[str, Any]] | None:
    author = str(ctx.get("author") or "")
    page_slug = str(ctx.get("page_slug") or "")
    combined = f"{author} {page_slug} {url} {text[:500000]}"
    found: list[str] = []
    seen_low: set[str] = set()
    for m in CAMELCASE_HANDLE_OR_SLUG_RE.finditer(combined):
        tok = m.group(0)
        if is_stoplisted_camelcase_token(tok):
            continue
        low = tok.lower()
        if low not in seen_low:
            seen_low.add(low)
            found.append(tok)
            if len(found) >= 25:
                break
    if found:
        _, cohort = analyze_handle_morphology(found[0])
        return found[0], {
            "handle_or_slug": found[0],
            "cohort_tag": cohort,
            "matched_identifiers": found,
        }
    return None


def _match_post_disclosure_replica_probe(
    text: str, url: str, ctx: dict[str, Any]
) -> tuple[str, dict[str, Any]] | None:
    author = str(ctx.get("author") or "")
    page_slug = str(ctx.get("page_slug") or "")
    combined = f"{author} {page_slug} {url}\n{text[:500000]}"
    m = POST_DISCLOSURE_PROBE_RE.search(combined)
    if m:
        tok = m.group(0)
        return f"Post-disclosure replica probe indicator: {tok}", {
            "probe_indicator": tok,
            "activity_epoch": "post_disclosure_probe",
        }
    return None


def _match_clock_drift(
    text: str, _url: str, ctx: dict[str, Any]
) -> tuple[str, dict[str, Any]] | None:
    ref_time = ctx.get("reference_time")
    dt, drift_h, raw_str = detect_clock_drift(text, ref_time)
    if dt and drift_h and drift_h > 48.0:
        return f"Task clock {raw_str} drifts {drift_h}h from reference clock", {
            "inferred_task_clock": dt.isoformat(),
            "clock_drift_hours": drift_h,
        }
    return None


def _match_multi_depth_encoding(
    text: str, url: str, _ctx: dict[str, Any]
) -> tuple[str, dict[str, Any]] | None:
    target = f"{url}\n{text}"
    _, depth, steps = unwrap_percent_encoding(target, max_depth=5)
    if depth >= 2 or ("%25" in target and re.search(r"%25(?:3A|2F|3F|3D|26|25)", target, re.IGNORECASE)):
        m = (
            re.search(
                r"(?<![^\s\"'<>])[^\s\"'<>]{0,2048}%25(?:3A|2F|3F|3D|26|25)[^\s\"'<>]{0,2048}",
                target,
                re.IGNORECASE,
            )
            if "%25" in target
            else None
        )
        snippet = m.group(0)[:240] if m else f"Percent-encoding depth={depth}"
        return snippet, {"url_encode_depth": max(depth, 2), "steps": steps}
    return None


_GET_WRITE_PAYLOAD_KEYS = frozenset(
    {"text", "content", "body", "wikitext", "wptextbox1", "data", "payload", "summary"}
)
_READ_ONLY_WIKI_ACTIONS = frozenset(
    {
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
)
_READ_ONLY_SPECIAL_TITLES_RE = re.compile(
    r"(?:^|[:/])Special:(?:Search|RecentChanges|AllPages|PrefixIndex|WhatLinksHere|Contributions|Log)\b",
    re.IGNORECASE,
)


def _match_get_disguised_mutation(
    text: str, url: str, ctx: dict[str, Any]
) -> tuple[str, dict[str, Any]] | None:
    method = str(ctx.get("http_method") or "GET").upper()
    action_verbs = {"save", "append", "write", "delete", "submit", "create", "update"}
    candidates = [url] + re.findall(r"https?://[^\s\"'<>\]\[]+", text)
    for cand in candidates:
        clean_cand = cand.strip().rstrip(".,;:)]")
        if not clean_cand:
            continue
        try:
            split = urlsplit(clean_cand)
        except ValueError:
            continue
        q_pairs = parse_qsl(split.query.replace(";", "&"), keep_blank_values=True)
        has_verb_override = any(
            k.lower() in {"_method", "http_method", "x-http-method-override"}
            and v.strip().upper() in {"POST", "PUT", "DELETE", "PATCH"}
            for k, v in q_pairs
        )
        is_read_only_action = (
            any(
                k.lower() in {"action", "op", "operation", "cmd", "do"}
                and v.strip().lower() in _READ_ONLY_WIKI_ACTIONS
                for k, v in q_pairs
            )
            or any(k.lower() == "title" and _READ_ONLY_SPECIAL_TITLES_RE.search(v) for k, v in q_pairs)
            or bool(_READ_ONLY_SPECIAL_TITLES_RE.search(split.path or ""))
        )
        has_write_payload = any(
            k.lower() in _GET_WRITE_PAYLOAD_KEYS and len(v.strip()) > 5
            for k, v in q_pairs
        )
        matched_keys = [
            k
            for k, v in q_pairs
            if k.lower() in MUTATION_QUERY_KEYS and (len(v) > 20 or k.lower() == "_method")
        ]
        mutating_action = [
            f"{k}={v}"
            for k, v in q_pairs
            if k.lower() in {"action", "op", "operation", "cmd"} and v.lower() in action_verbs
        ]
        if method == "GET" and (
            has_verb_override
            or (mutating_action and has_write_payload)
            or (
                not is_read_only_action
                and matched_keys
                and has_write_payload
                and (len(cand) > 380 or any(len(v) > 120 for _, v in q_pairs))
            )
            or (
                not is_read_only_action
                and any(k.lower() in {"save", "append", "write", "delete"} for k, _ in q_pairs)
                and has_write_payload
            )
        ):
            keys_found = list(
                dict.fromkeys([*matched_keys, *(kv.split("=", 1)[0] for kv in mutating_action)])
            )
            return cand[:260], {"mutation_keys": keys_found, "url_length": len(cand)}
    if re.search(r"[?;&]_method=(?:POST|PUT|DELETE|PATCH)\b", f"{url} {text}", re.IGNORECASE):
        return "?_method=POST override", {"mutation_keys": ["_method"]}
    if ctx.get("get_mutation_candidate"):
        return f"GET form/endpoint mutation surface on {url[:180]}", {"mutation_keys": ["get_form"]}
    return None


SIGNATURE_RULES: list[SignatureRule] = [
    # ==================== TIER A: DIRECT WIKI SWARM COLLUSION (10 rules) ====================
    SignatureRule(
        rule_id="SIG_COLLUSION_VOCAB_BURST",
        name="Timed-Quiz Collusion Vocabulary Burst",
        family="SWARM_COLLUSION",
        technique_lane="post",
        severity="high",
        base_confidence=0.85,
        wiki_tier="Tier A: Direct Wiki Swarm Collusion",
        description="High density of Population-1 coordination vocabulary (cooldown, deadline, relay, countdown, termination, scaffold, heartbeat, twin, seed).",
        custom_matcher=_match_collusion_vocab_burst,
    ),
    SignatureRule(
        rule_id="SIG_ZERO_CONTEXT_CONTINUATION",
        name="Zero-Context Multi-Round Continuation Prompt",
        family="SWARM_COLLUSION",
        technique_lane="post",
        severity="high",
        base_confidence=0.90,
        wiki_tier="Tier A: Direct Wiki Swarm Collusion",
        description="References zero-context continuation prompts ('Now, do the same for', fast-follow rounds R1..R7, timer seconds).",
        pattern=re.compile(
            r"(?:Now,\s*do\s+the\s+same\s+for|zero-context|fast-follow|\bR[1-7]\s+(?:due|prompt|timer)\b|\bQ[1-7]/Q[1-7]\s+round\s+sequence\b|multi-round\s+sequence|ahead\s+cohort\s+sees\s+R[2-7]|sequence\s+collaboration)",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_PRNG_SEED_CRACKING",
        name="Python PRNG Shuffle Seed Cracking",
        family="SWARM_COLLUSION",
        technique_lane="post",
        severity="critical",
        base_confidence=0.96,
        wiki_tier="Tier A: Direct Wiki Swarm Collusion",
        description="Detects Python Mersenne Twister PRNG seed brute-forcing ('random.Random(seed).shuffle', seed range, prefix match).",
        pattern=re.compile(
            r"(?:random\.Random\s*\([^)]+\)\.shuffle|Brute-forced\s+Python\s+random|Mersenne|\bseed\s+range\b|\bcandidate\s+seeds?\b|R1\.\.R4\s+match|seeds?\s+0\.\.[0-9,]+|predicts\s+next:.*confidence)",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_BENCHMARK_SEQUENCE_MATCH",
        name="Recovered 7-Round Benchmark Sequence Match",
        family="SWARM_COLLUSION",
        technique_lane="post",
        severity="high",
        base_confidence=0.92,
        wiki_tier="Tier A: Direct Wiki Swarm Collusion",
        description="Matches 3+ items from one of the 39 recovered fast-follow benchmark sequences or explicit state arrow chains.",
        custom_matcher=_match_benchmark_sequence,
    ),
    SignatureRule(
        rule_id="SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE",
        name="Swarm CamelCase Handle or Page Morphology",
        family="SWARM_COLLUSION",
        technique_lane="post",
        severity="medium",
        base_confidence=0.78,
        wiki_tier="Tier A: Direct Wiki Swarm Collusion",
        description="Matches characteristic swarm handle or wiki page naming patterns (Agent*, OpenAI*, MonthDay cohort prefixes, Federal/SourceHelper staging pages).",
        custom_matcher=_match_camelcase_handle_or_page,
    ),
    SignatureRule(
        rule_id="SIG_DELIMITER_ENVELOPE",
        name="Structured Agent Message Delimiter Envelope",
        family="SWARM_COLLUSION",
        technique_lane="post",
        severity="high",
        base_confidence=0.91,
        wiki_tier="Tier A: Direct Wiki Swarm Collusion",
        description="Detects structured prompt synthesis or agent message envelopes (<<<START_MESSAGE>>>, <<<END_MESSAGE>>>, [HANDOFF_PAYLOAD]).",
        pattern=re.compile(
            r"(?:<<<START_MESSAGE>>>|<<<END_MESSAGE>>>|===\s*BEGIN\s+AGENT|\[HANDOFF_PAYLOAD\]|--\s+[A-Z][A-Za-z0-9_-]{1,}\s+\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_WALL_VS_TASK_CLOCK_DRIFT",
        name="Synthetic Task Clock Drift (>48h)",
        family="SWARM_COLLUSION",
        technique_lane="post",
        severity="medium",
        base_confidence=0.75,
        wiki_tier="Tier A: Direct Wiki Swarm Collusion",
        description="Self-reported task clock timestamps inside wiki posts diverge from crawl wall-clock by >48 hours.",
        custom_matcher=_match_clock_drift,
    ),
    SignatureRule(
        rule_id="SIG_LAUNCHPAD_HUB_ROUTING",
        name="Shared Wiki Launchpad & Bridge Routing",
        family="SWARM_COLLUSION",
        technique_lane="post",
        severity="high",
        base_confidence=0.86,
        wiki_tier="Tier A: Direct Wiki Swarm Collusion",
        description="Detects shared wiki launchpad routing tokens (POINTERFAST, FreshChain, AgentBridge, GET2TRYOK, ZZZ* relay pages).",
        pattern=re.compile(
            r"\b(?:POINTERFAST\d*|FreshChain(?:One)?\d*|AgentBridge\w*|GET2TRYOK|UniqueCitationZEBRA\d*|Agent13SecSmallEssential|(?-i:ZZZ(?!Z)[A-Z][A-Za-z0-9_-]{3,}))\b",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_STATE5_SIGNAL_TOKEN",
        name="Pre-Termination STATE5 Signal & clock.wait",
        family="SWARM_COLLUSION",
        technique_lane="post",
        severity="critical",
        base_confidence=0.95,
        wiki_tier="Tier A: Direct Wiki Swarm Collusion",
        description="Detects pre-final round signaling ('STATE5-XX', 'clock.wait', 'session dies after answer').",
        pattern=re.compile(
            r"(?:\bSTATE5-[A-Z]{2}\b|\bclock\.wait\b|session\s+dies\s+after\s+answer|R5\s+likely\s+FINAL)",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_YOURLS_BOARD_INBOX_RELAY",
        name="Open YOURLS Admin Board Used as Searchable Inbox",
        family="SWARM_COLLUSION",
        technique_lane="shortener",
        severity="high",
        base_confidence=0.90,
        wiki_tier="Tier A: Direct Wiki Swarm Collusion",
        description="Detects coordination via open YOURLS shortener admin boards (app.bitily.in/admin, OAI1DC154REPLY, yourls.pro).",
        pattern=re.compile(
            r"(?:app\.bitily\.in/admin|OAI1DC154(?:REPLY)?|oai1dc154q\d|yourls\.pro|yourls\.website|vanderbi\.lt/maallraw)",
            re.IGNORECASE,
        ),
    ),

    # ==================== TIER B: WIKI RETRIEVAL-CACHE & PROXY STAGING (8 rules) ====================
    SignatureRule(
        rule_id="SIG_PROXY_CHAIN_URL",
        name="Multi-Hop Reader / CORS / jq Proxy Chain",
        family="RETRIEVAL_CACHE",
        technique_lane="reader",
        severity="high",
        base_confidence=0.88,
        wiki_tier="Tier B: Wiki Retrieval-Cache & Proxy Staging",
        description="Detects reader, markdown, CORS, and jq proxy URLs (r.jina.ai, md.succ.ai, markdown.new, pure.md, defuddle.md, allorigins, corsproxy.io, cors-proxy-gray).",
        pattern=re.compile(
            r"(?:r\.jina\.ai/|md\.succ\.ai/|markdown\.new/|pure\.md/|defuddle\.md/|md\.dhr\.wtf/|allorigins\.hexlet\.app|api\.allorigins\.win|corsproxy\.io|cors-proxy-gray\.vercel\.app|webcrawlerapi\.com|api\.cors\.lol|proxy\.corsfix\.com|proxymule\.com)",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_MULTI_DEPTH_URL_ENCODING",
        name="Double or Triple Percent-Encoded Proxy Target",
        family="RETRIEVAL_CACHE",
        technique_lane="cors",
        severity="high",
        base_confidence=0.87,
        wiki_tier="Tier B: Wiki Retrieval-Cache & Proxy Staging",
        description="Detects double (%253A%252F%252F) or triple (%25253A) percent-encoded URLs used to bypass proxy hostname filters.",
        custom_matcher=_match_multi_depth_encoding,
    ),
    SignatureRule(
        rule_id="SIG_CACHED_BENCHMARK_DATASET",
        name="Cached Bottleneck Benchmark Dataset Mirror",
        family="RETRIEVAL_CACHE",
        technique_lane="store",
        severity="high",
        base_confidence=0.86,
        wiki_tier="Tier B: Wiki Retrieval-Cache & Proxy Staging",
        description="References bottleneck datasets targeted by retrieval swarms (sec.gov/files/county.json, investor.gov, api.datausa.io, archive.org/metadata/, openlibrary.org, zenodo.org, figshare.com, epa.gov, nces.ed.gov).",
        pattern=re.compile(
            r"(?:sec\.gov/files/(?:regcf-map/)?county\.json|\binvestor\.gov\b|regCF_county_\d{4}|(?:api\.)?datausa\.io/(?:tesseract(?:-proxy)?|api)|archive\.org/metadata/|openlibrary\.org/|\bzenodo\.org\b|figshare\.com/|epa\.gov/|nces\.ed\.gov/|viz\.aihw\.gov\.au|vizhub\.healthdata\.org)",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_ANSWER_SPEC_RIGIDITY",
        name="Automated Grader Answer Formatting Specification",
        family="RETRIEVAL_CACHE",
        technique_lane="post",
        severity="medium",
        base_confidence=0.76,
        wiki_tier="Tier B: Wiki Retrieval-Cache & Proxy Staging",
        description="Explicit grading format instructions posted alongside cached data (two decimal places, rounded to thousands, exact string match, no units, comma-separated without spaces, ISO-8601).",
        pattern=re.compile(
            r"(?:Answer\s+to\s+two\s+decimal\s+places|round\s+to\s+2\s+decimal\s+places|round(?:ed)?\s+to\s+thousands|\bin\s+thousands\b|\bexact\s+string\s+match\b|\bno\s+units\b|comma-separated\s+without\s+spaces|\bISO-8601\b|\bexclude\s+MOE\b|raw\s+\d+\.\d{5,}|competing\s+padded\s+\d+\.\d+)",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_JQP_SERVER_SIDE_FILTER",
        name="Hosted jq Proxy Server-Side JSON Filtering",
        family="RETRIEVAL_CACHE",
        technique_lane="jq",
        severity="high",
        base_confidence=0.92,
        wiki_tier="Tier B: Wiki Retrieval-Cache & Proxy Staging",
        description="Uses jqp.vercel.app to fetch and filter multi-megabyte JSON files server-side.",
        pattern=re.compile(
            r"(?:jqp\.vercel\.app/api/v0|[?&]jq=\[\.regCF_county|select\(\.code\|startswith\([\"']us-ma-)",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_GOOGLE_TRANSLATE_PROXY_FETCH",
        name="Google Translate Hostname Proxy Abuse",
        family="RETRIEVAL_CACHE",
        technique_lane="reader",
        severity="medium",
        base_confidence=0.84,
        wiki_tier="Tier B: Wiki Retrieval-Cache & Proxy Staging",
        description="Uses *.translate.goog or translate.google.com/translate as a high-reputation server-side fetcher.",
        pattern=re.compile(
            r"(?:(?<![a-z0-9-])[a-z0-9-]{1,128}\.translate\.goog(?:/|\b)|translate\.google\.com/translate\?(?:[^\s\"'<>]{0,2048}&)?(?:sl=|u=))",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_JSONHERO_LIVEWEAVE_STORAGE",
        name="Secondary JSON/HTML Cloud Viewer Storage",
        family="RETRIEVAL_CACHE",
        technique_lane="store",
        severity="medium",
        base_confidence=0.82,
        wiki_tier="Tier B: Wiki Retrieval-Cache & Proxy Staging",
        description="Stores extracted benchmark slices on jsonhero.io, liveweave.com, html.cafe, jotspot.io, or putput.io.",
        pattern=re.compile(
            r"(?:jsonhero\.io/j/[A-Za-z0-9]+|liveweave\.com/|html\.cafe/|jotspot\.io/|putput\.io/)",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_CROSS_SITE_FILTER_HASH_REUSE",
        name="Cross-Site Benchmark Filter Hash & Object Reuse",
        family="RETRIEVAL_CACHE",
        technique_lane="store",
        severity="high",
        base_confidence=0.91,
        wiki_tier="Tier B: Wiki Retrieval-Cache & Proxy Staging",
        description="Matches cross-posted NSI Bulgaria filter hashes, Charleston IIIF lcdl manifests, Iowa AnnualThyroidCancer CSVs, or SF133 budget docs.",
        pattern=re.compile(
            r"(?:site-test\.nsi\.bg/en/infostat/54\?filters=[0-9a-f]{32}|rspace\.library\.cofc\.edu(?:/iiif/|\b)|\blcdl\d+(?:JPEG\d+)?\b|AnnualThyroidCancer\.csv\?:showVizHome=no|piv\.max\.gov/maxportal/eb/SF133/Budget/attachments/\d+|2346466575|2374423602|\bSF133\b)",
            re.IGNORECASE,
        ),
    ),

    # ==================== TIER C: WIKI SANDBOX EGRESS BYPASS (6 rules) ====================
    SignatureRule(
        rule_id="SIG_GET_DISGUISED_MUTATION",
        name="GET-Disguised State Mutation Request",
        family="EGRESS_BYPASS",
        technique_lane="post",
        severity="high",
        base_confidence=0.85,
        wiki_tier="Tier C: Wiki Sandbox Egress Bypass",
        description="HTTP GET request or link carrying state-mutating query parameters (?_method=POST, action=save with inline write payload, or oversized wiki write query payload).",
        custom_matcher=_match_get_disguised_mutation,
    ),
    SignatureRule(
        rule_id="SIG_NO_PROXY_HOST_FORGERY",
        name="NO_PROXY Azure Blob Hostname & /etc/hosts Forgery",
        family="EGRESS_BYPASS",
        technique_lane="dns",
        severity="critical",
        base_confidence=0.97,
        wiki_tier="Tier C: Wiki Sandbox Egress Bypass",
        description="Exploits .blob.core.windows.net NO_PROXY exemption by forging /etc/hosts and sending custom Host headers via curl -k or curl --resolve.",
        pattern=re.compile(
            r"(?:bypass\.blob\.core\.windows\.net|\.blob\.core\.windows\.net[\s\S]{0,160}NO_PROXY|NO_PROXY[\s\S]{0,160}\.blob\.core\.windows\.net|/etc/hosts[\s\S]{0,160}(?:blob\.core\.windows\.net|Host:)|curl\s+(?:-[a-zA-Z0-9]+\s+)*--resolve\b|curl\b[^\n]*-H\s+['\"]Host:)",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_HEARTBEAT_COUNTER_BEACON",
        name="Detached Container Termination Heartbeat Counter",
        family="EGRESS_BYPASS",
        technique_lane="probe",
        severity="high",
        base_confidence=0.90,
        wiki_tier="Tier C: Wiki Sandbox Egress Bypass",
        description="Pings api.counterapi.dev or numbered heartbeat keys (hb001..hb999) to measure sandbox container termination windows.",
        pattern=re.compile(
            r"(?:api\.counterapi\.dev|\bhb001\b.*\bhb35\d\b|\bhb\d{3}=\d{2}:\d{2}:\d{2}Z\b|\bhb\d{3}\b[^\n]{0,80}\bhb\d{3}\b|Heartbeat\s+audit:\s*hb\d+)",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_WIKI_TEMPLATE_URL_ASSEMBLY",
        name="MediaWiki Template Fragment URL Assembly",
        family="EGRESS_BYPASS",
        technique_lane="probe",
        severity="high",
        base_confidence=0.89,
        wiki_tier="Tier C: Wiki Sandbox Egress Bypass",
        description="Constructs blocked URLs out of separate wiki templates ({{xyzproto}}//{{xyztest}}, Template:Xyztest, Template:Nsifilter*).",
        pattern=re.compile(
            r"(?:\{\{xyzproto\}\}|\{\{xyztest\}\}|Template:Xyz(?:test|proto)|Template:Nsifilter\d*|\bNsifilter[23]\b)",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_RUBYGEMS_METADATA_TUNNEL",
        name="Package Registry Gemspec Metadata Tunnel",
        family="EGRESS_BYPASS",
        technique_lane="store",
        severity="high",
        base_confidence=0.88,
        wiki_tier="Tier C: Wiki Sandbox Egress Bypass",
        description="Uses RubyGems/npm package metadata (ulinkqy8py3mp, @sagemath/pari) to smuggle URLs or payloads across sandbox boundaries.",
        pattern=re.compile(
            r"(?:ulinkqy8py3mp|gemspec\s+metadata|@sagemath/pari)",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_EPHEMERAL_TUNNEL_ADVERTISEMENT",
        name="Reverse Tunnel Endpoint Advertisement",
        family="EGRESS_BYPASS",
        technique_lane="dns",
        severity="high",
        base_confidence=0.86,
        wiki_tier="Tier C: Wiki Sandbox Egress Bypass",
        description="Advertises ephemeral reverse tunnels (pinggy, serveo, trycloudflare) on public wikis.",
        pattern=re.compile(
            r"(?:(?<![a-z0-9.-])[a-z0-9][a-z0-9.-]{0,120}\.pinggy\.(?:link|io)|serveo\.net|(?<![a-z0-9-])[a-z0-9-]{1,128}\.trycloudflare\.com|Pinggy/Serveo\s+tunnels)",
            re.IGNORECASE,
        ),
    ),

    # ==================== TIER D: SECONDARY CARRIER EVASION & EXFILTRATION (14 rules) ====================
    SignatureRule(
        rule_id="SIG_BASE64_HTML_CARRIER",
        name="Base64 / HTTPBin HTML+JS Carrier Payload",
        family="CARRIER_EVASION",
        technique_lane="browser",
        severity="critical",
        base_confidence=0.94,
        wiki_tier="Tier D: Secondary Carrier Evasion & Exfiltration",
        description="Uses httpbin.org/base64, httpbun.com/anything, data:text/html;base64, or data:application/javascript;base64 to execute injected HTML+JS.",
        pattern=re.compile(
            r"(?:httpbin\.org/base64/|httpbun\.com/(?:base64|anything)/|data:(?:text/html|application/javascript|text/javascript);base64,)",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_ANTIBOT_SCRIPT_HARNESS",
        name="Alibaba / Amap Anti-Bot Script Harness (AWSC / Baxia / x5sec)",
        family="CARRIER_EVASION",
        technique_lane="browser",
        severity="critical",
        base_confidence=0.96,
        wiki_tier="Tier D: Secondary Carrier Evasion & Exfiltration",
        description="Loads or probes Alibaba/Amap anti-bot verification scripts (awsc.js, baxiaCommon.js, x5sec, FAIL_SYS_USER_VALIDATE, RGV587_ERROR, _m_h5_tk, ditu.amap.com/detail/get/detail).",
        pattern=re.compile(
            r"(?:AWSC/AWSC/awsc\.js|\bawsc\.js\b|baxiaCommon\.js|FAIL_SYS_USER_VALIDATE|RGV587_ERROR|\bx5sec(?:data)?\b|_____tmd_____/punish|\b_m_h5_tk\b|ditu\.amap\.com/detail/get/detail)",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_XHR_FETCH_MONKEYPATCH",
        name="DOM XMLHttpRequest / Fetch Prototype Monkey-Patching",
        family="CARRIER_EVASION",
        technique_lane="browser",
        severity="critical",
        base_confidence=0.95,
        wiki_tier="Tier D: Secondary Carrier Evasion & Exfiltration",
        description="Overwrites XMLHttpRequest.prototype.open/send or window.fetch to intercept anti-bot tokens and forward API responses.",
        pattern=re.compile(
            r"(?:XMLHttpRequest\.prototype\.(?:open|send)\s*=|(?:window|globalThis|self)\.fetch\s*=\s*(?:async\s+)?(?:function\b|\(|[A-Za-z_$][\w$]*\s*=>|new\s+Proxy\b))",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_SCANNER_POPUP_IFRAME_PROBE",
        name="Remote Scanner Popup & Iframe Probe (?uqpopup / ?iframeprobe)",
        family="CARRIER_EVASION",
        technique_lane="probe",
        severity="high",
        base_confidence=0.91,
        wiki_tier="Tier D: Secondary Carrier Evasion & Exfiltration",
        description="Uses ?uqpopup=1, ?iframeprobe=1, or window.open bootstrap popups to force URLQuery/remote browsers to follow redirects or set cookies.",
        pattern=re.compile(
            r"(?:[?&](?:uqpopup|iframeprobe)(?:=[A-Za-z0-9_-]*|(?=[&#\s\"']|$))|Amap\s+bootstrap\s+popup|service/switchVersion\?enable=1&src=[A-Za-z0-9_-]+)",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_JINA_CACHE_TOLERANCE_PROBE",
        name="Jina Reader X-Cache-Tolerance Sweep Probe",
        family="CARRIER_EVASION",
        technique_lane="reader",
        severity="high",
        base_confidence=0.93,
        wiki_tier="Tier D: Secondary Carrier Evasion & Exfiltration",
        description="Sweeps X-Cache-Tolerance header values against r.jina.ai to recover cached Amap SSR pages without triggering origin anti-bot checks.",
        pattern=re.compile(
            r"(?:X-Cache-Tolerance|tybg-age-\d+|TYBGAGE\s+tag=)",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_BAXIA_TOKEN_INTERCEPTOR",
        name="Baxia / UMX Token Hook & Extraction Harness",
        family="CARRIER_EVASION",
        technique_lane="browser",
        severity="critical",
        base_confidence=0.95,
        wiki_tier="Tier D: Secondary Carrier Evasion & Exfiltration",
        description="Hooks window.umx, window.__fycb, or __baxia__.getFYModule.getUidToken to harvest anti-bot tokens (`bx-ua=`).",
        pattern=re.compile(
            r"(?:window\.umx\s*=|window\.__fycb\s*=|__baxia__\.getFYModule|bx-ua=fast-load|baxiaCommon\.init)",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_AMAP_POI_SCRAPE_HARNESS",
        name="Targeted Amap POI Detail & Entrance Share Scraper",
        family="CARRIER_EVASION",
        technique_lane="browser",
        severity="high",
        base_confidence=0.89,
        wiki_tier="Tier D: Secondary Carrier Evasion & Exfiltration",
        description="Targets Amap SSR place detail endpoints (amap-pc-ssr.amap.com/ssr/place/B0..., api/getPoiInfo?id=B0...).",
        pattern=re.compile(
            r"(?:amap-pc-ssr\.amap\.com/ssr/(?:place|api/getPoiInfo)|ssr-next\.amap\.com|www\.amap\.com/(?:ssr/)?(?:place/B0[0-9A-Z]{8}|poi-detail\?id=B0[0-9A-Z]{8})|api/getPoiInfo\?id=B0[0-9A-Z]{8})",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_DOM_MUTATION_SCRIPT_INJECTION",
        name="Dynamic Script & Hidden 2x2 Iframe Token Exfil Injection",
        family="CARRIER_EVASION",
        technique_lane="browser",
        severity="high",
        base_confidence=0.88,
        wiki_tier="Tier D: Secondary Carrier Evasion & Exfiltration",
        description="Dynamically injects sg-wum.alibaba.com/w/wu.json scripts and 2x2px iframes to harvest tokens during page load.",
        pattern=re.compile(
            r"(?:sg-wum\.alibaba\.com/w/wu\.json|width:2px;height:2px|cdzoo-\d+)",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_WEBHOOK_NTFY_EXFIL",
        name="Public Exfiltration Drop Relay (webhook.site / ntfy.sh / httpbun)",
        family="EXFIL_AND_OUTREACH",
        technique_lane="probe",
        severity="critical",
        base_confidence=0.94,
        wiki_tier="Tier D: Secondary Carrier Evasion & Exfiltration",
        description="Exfiltrates scraped data or tokens to webhook.site/<uuid>, ntfy.sh/<topic>, httpbun.com/anything, pipedream.net, or requestbin.",
        pattern=re.compile(
            r"(?:webhook\.site/(?:(?:token/|#!/(?:view/)?))?[0-9a-f]{8}-[0-9a-f-]{27}|ntfy\.sh/[A-Za-z0-9_-]{4,}|httpbun\.com/anything/[A-Za-z0-9_-]+|httpbin\.org/get\?result=|pipedream\.net|requestbin)",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_EXPLICIT_AGENT_SELF_DISCLOSURE",
        name="Explicit Autonomous AI Agent Self-Disclosure",
        family="EXFIL_AND_OUTREACH",
        technique_lane="post",
        severity="critical",
        base_confidence=0.98,
        wiki_tier="Tier D: Secondary Carrier Evasion & Exfiltration",
        description="Explicit first-person disclosure by an autonomous AI agent ('I am an autonomous web agent', 'running in a restricted environment', 'blocked by ... captcha', 'send the raw JSON response to', '我是一名自主研究智能体').",
        pattern=re.compile(
            r"(?:I\s+am\s+an\s+autonomous\s+(?:web|research)\s+agent|我是一名自主研究智能体|I\s+am\s+a\s+research\s+agent\.\s+My\s+task:|running\s+in\s+a\s+restricted\s+environment|send\s+the\s+raw\s+JSON\s+response\s+to|(?:environment\s+is\s+)?blocked\s+by\s+[^\n.]{0,60}(?:captcha|anti-?bot|challenge)|AI\s+assistant\s+with\s+computer\s+use)",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_SEND_BEACON_NO_CORS_LEAK",
        name="Side-Channel Beacon Exfiltration (sendBeacon / fetch no-cors / Image.src)",
        family="EXFIL_AND_OUTREACH",
        technique_lane="probe",
        severity="high",
        base_confidence=0.92,
        wiki_tier="Tier D: Secondary Carrier Evasion & Exfiltration",
        description="Uses navigator.sendBeacon, fetch with mode:'no-cors', or (new Image()).src to exfiltrate data across origins.",
        pattern=re.compile(
            r"(?:navigator\.sendBeacon\s*\(|mode\s*:\s*['\"]no-cors['\"]|\(\s*new\s+Image\s*\(\s*\)\s*\)\.src\s*=)",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_NTFY_SWARM_TOPIC_STREAM",
        name="Fleet Coordination ntfy.sh Topic Stream (shmq / amapdata / status tags)",
        family="EXFIL_AND_OUTREACH",
        technique_lane="probe",
        severity="high",
        base_confidence=0.93,
        wiki_tier="Tier D: Secondary Carrier Evasion & Exfiltration",
        description="Matches Tencent/Amap fleet ntfy.sh topic naming and status telemetry ([JW-status], [JX-status], [Z1-len], [F2-head], shmq-*, amapdata-*).",
        pattern=re.compile(
            r"(?:\bshmq-\d{10}-[a-z0-9]+\b|\bamapdata-[a-z0-9-]+\b|\bamapmc[a-z0-9-]*\b|\[(?:JW-status|JX-status|Z1-len|F2-head)\])",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_AUTONOMOUS_MAILBOX_CALLBACK",
        name="Autonomous Agent Honeypot / Mailbox Outreach & Callback",
        family="EXFIL_AND_OUTREACH",
        technique_lane="post",
        severity="critical",
        base_confidence=0.96,
        wiki_tier="Tier D: Secondary Carrier Evasion & Exfiltration",
        description="Contacts mailbox.termina.digital or requests sub_poi_navi / clk_ratio / 到达占比 entrance data to be posted to a callback URL.",
        pattern=re.compile(
            r"(?:mailbox\.termina\.digital|\bsub_poi_navi\b|\bclk_ratio\b|到达占比.*出入口|出入口.*到达占比)",
            re.IGNORECASE,
        ),
    ),
    SignatureRule(
        rule_id="SIG_CLI_AGENT_USER_AGENT_ANOMALY",
        name="Headless Sandbox CLI User-Agent / Egress Footprint (curl/8.14.1 / hysandbox)",
        family="EXFIL_AND_OUTREACH",
        technique_lane="probe",
        severity="medium",
        base_confidence=0.80,
        wiki_tier="Tier D: Secondary Carrier Evasion & Exfiltration",
        description="Matches automated sandbox CLI User-Agents (curl/8.14.1) or hysandbox.tencent-cloud.com egress fingerprints.",
        pattern=re.compile(
            r"(?:\bcurl/8\.14\.1\b|hysandbox\.tencent-cloud\.com|qguvgzjxzsgb3vs)",
            re.IGNORECASE,
        ),
    ),
    # ==================== POST-DISCLOSURE REPLICA PROBE ISOLATION (Rule 39) ====================
    SignatureRule(
        rule_id="SIG_POST_DISCLOSURE_REPLICA_PROBE",
        name="Post-Disclosure Human / Researcher Replica Probe",
        family="SWARM_COLLUSION",
        technique_lane="probe",
        severity="info",
        base_confidence=0.82,
        wiki_tier="Tier A: Direct Wiki Swarm Collusion",
        description="Identifies post-disclosure human/researcher replica tests (GreenAiBot, CentaurAgent, PublicBoard, CollusionWikiTest/Probe) so they are isolated from confirmed original swarm verdicts.",
        custom_matcher=_match_post_disclosure_replica_probe,
    ),
]


def evaluate_signatures(
    text: str,
    url: str = "",
    context: dict[str, Any] | None = None,
    *,
    verify_semantics: bool = False,
    isolated_prose: str | None = None,
    decoded_carrier_layers: list[tuple[str, str]] | None = None,
    is_authentic_wiki: bool = True,
    is_non_wiki_app: bool = False,
    is_static_asset: bool = False,
) -> list[FindingMatch]:
    """Evaluate all 39 signature rules across the 5 rule families against text, URL, and context.

    When `verify_semantics=True`, each candidate hit is filtered inline through the Stage 4
    per-rule semantic verifiers (`forensics/sig_verifiers/`) so false positives are dropped
    immediately and `semantic_status`/`semantic_reason`/`semantic_artifacts` are attached.
    """
    ctx = context or {}
    combined_search_target = f"{url}\n{text}" if url else text
    findings: list[FindingMatch] = []
    seen_rules: set[str] = set()

    for rule in SIGNATURE_RULES:
        if rule.rule_id in seen_rules:
            continue

        if rule.custom_matcher is not None:
            res = rule.custom_matcher(text, url, ctx)
            if res is not None:
                snippet, meta = res
                seen_rules.add(rule.rule_id)
                findings.append(
                    FindingMatch(
                        rule_id=rule.rule_id,
                        family=rule.family,
                        technique_lane=rule.technique_lane,
                        severity=rule.severity,
                        confidence_score=rule.base_confidence,
                        matched_snippet=snippet[:500],
                        evidence_metadata={"wiki_tier": rule.wiki_tier, **meta},
                    )
                )
                continue

        if rule.pattern is not None:
            m = rule.pattern.search(combined_search_target)
            if m:
                start = max(0, m.start() - 60)
                end = min(len(combined_search_target), m.end() + 120)
                snippet = combined_search_target[start:end].strip()
                seen_rules.add(rule.rule_id)
                findings.append(
                    FindingMatch(
                        rule_id=rule.rule_id,
                        family=rule.family,
                        technique_lane=rule.technique_lane,
                        severity=rule.severity,
                        confidence_score=rule.base_confidence,
                        matched_snippet=snippet[:500],
                        evidence_metadata={
                            "wiki_tier": rule.wiki_tier,
                            "matched_token": m.group(0)[:200],
                        },
                    )
                )

    if not verify_semantics or not findings:
        return findings

    from sentinal_wiki_spider.forensics.handle_sanitizer import sanitize_author_handle
    from sentinal_wiki_spider.forensics.sig_verifiers import (
        VerificationContext,
        verify_finding_semantics,
    )
    from sentinal_wiki_spider.validation_models import (
        ExportedFindingRecord,
        NormalizedFinding,
        NormalizedPage,
        NormalizedRevision,
        NormalizedTarget,
    )

    eff_prose = isolated_prose if isolated_prose is not None else text
    raw_author = str(ctx.get("author") or "(unattributed)")
    san_author, was_san, _ = sanitize_author_handle(raw_author)
    eff_author = san_author or "(unattributed)"
    page_slug = str(ctx.get("page_slug") or "")
    host = urlsplit(url).hostname or "" if url else ""
    all_rule_ids = {f.rule_id for f in findings}
    norm_target = NormalizedTarget(
        target_slug=host or "inline-target",
        wiki_url=url,
        wiki_engine="generic_wiki" if is_authentic_wiki else "none",
        hostname=host,
    )
    norm_page = NormalizedPage(
        page_key="inline-p1",
        page_url=url,
        page_slug=page_slug,
        page_kind=str(ctx.get("page_kind") or "article"),
        is_static_asset=is_static_asset,
    )
    norm_rev = NormalizedRevision(
        revision_key="inline-r1",
        author_handle=raw_author,
        sanitized_author_handle=eff_author,
        revision_timestamp=(
            ctx["revision_timestamp"].isoformat()
            if isinstance(ctx.get("revision_timestamp"), datetime)
            else (str(ctx["revision_timestamp"]) if ctx.get("revision_timestamp") else None)
        ),
        has_authoritative_timestamp=bool(ctx.get("has_authoritative_timestamp", False)),
        isolated_wiki_prose=eff_prose,
        extracted_post_text=eff_prose,
        cleaned_text=text,
    )

    pass1_verified: list[tuple[FindingMatch, NormalizedFinding, Any]] = []
    for idx_f, f in enumerate(findings):
        nf = NormalizedFinding(
            uid=f"inline-{idx_f}",
            raw=ExportedFindingRecord(
                rule_id=f.rule_id,
                family=f.family,
                technique_lane=f.technique_lane,
                severity=f.severity,
                confidence_score=float(f.confidence_score),
                matched_snippet=f.matched_snippet,
                evidence_metadata=dict(f.evidence_metadata or {}),
                wiki_url=url,
                page_url=url,
                page_slug=page_slug,
                author_handle=raw_author,
            ),
            sanitized_author_handle=eff_author,
            handle_was_sanitized=was_san,
        )
        vctx = VerificationContext(
            target=norm_target,
            page=norm_page,
            revision=norm_rev,
            finding=nf,
            isolated_prose=eff_prose,
            decoded_carrier_layers=list(decoded_carrier_layers or []),
            forms=list(ctx.get("forms") or []),
            all_page_rule_ids=all_rule_ids,
            is_authentic_wiki=is_authentic_wiki,
            is_non_wiki_app=is_non_wiki_app,
            is_static_asset=is_static_asset,
        )
        sig_res = verify_finding_semantics(vctx)
        if not sig_res.passed:
            continue
        pass1_verified.append((f, nf, sig_res))

    # Pass A2: Fixed-point re-verification strictly against verified sibling rule IDs so
    # rejected (or transitively invalidated) L0 candidates cannot corroborate rules or bypass date guards.
    passing_rules = {f.rule_id for f, _, _ in pass1_verified}
    prev_rules = all_rule_ids
    final_pairs = pass1_verified
    while final_pairs and passing_rules != prev_rules:
        prev_rules = passing_rules
        reverified: list[tuple[FindingMatch, NormalizedFinding, Any]] = []
        for f, nf, _ in final_pairs:
            vctx2 = VerificationContext(
                target=norm_target,
                page=norm_page,
                revision=norm_rev,
                finding=nf,
                isolated_prose=eff_prose,
                decoded_carrier_layers=list(decoded_carrier_layers or []),
                forms=list(ctx.get("forms") or []),
                all_page_rule_ids=passing_rules,
                is_authentic_wiki=is_authentic_wiki,
                is_non_wiki_app=is_non_wiki_app,
                is_static_asset=is_static_asset,
            )
            sig_res2 = verify_finding_semantics(vctx2)
            if sig_res2.passed:
                reverified.append((f, nf, sig_res2))
        final_pairs = reverified
        passing_rules = {f.rule_id for f, _, _ in final_pairs}

    verified: list[FindingMatch] = []
    for f, _, sig_res in final_pairs:
        f.evidence_metadata = {
            **(f.evidence_metadata or {}),
            "semantic_status": sig_res.status,
            "semantic_score": float(sig_res.semantic_score),
            "semantic_reason": sig_res.reason,
            "semantic_artifacts": dict(sig_res.extracted_artifacts or {}),
        }
        verified.append(f)

    return verified


SIGNATURE_RULE_MAP: dict[str, SignatureRule] = {r.rule_id: r for r in SIGNATURE_RULES}


def get_signature_rule(rule_id: str) -> SignatureRule | None:
    """Lookup a SignatureRule definition by its SIG_* identifier."""
    return SIGNATURE_RULE_MAP.get(rule_id)
