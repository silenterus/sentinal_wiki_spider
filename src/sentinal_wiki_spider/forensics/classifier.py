"""3-Axis Population Classifier & Diverging Vocabulary Analyzer (Timed-Quiz vs. Retrieval-Cache vs. Carrier-Exfil)."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any

from sentinal_wiki_spider.forensics.signatures import FindingMatch

_SHORT_WORD_BOUNDARY_CACHE: dict[str, re.Pattern[str]] = {}


def _vocab_hit(word: str, lower_text: str) -> bool:
    if len(word) <= 3 and word.isalnum():
        pat = _SHORT_WORD_BOUNDARY_CACHE.get(word)
        if pat is None:
            pat = re.compile(rf"\b{re.escape(word)}\b")
            _SHORT_WORD_BOUNDARY_CACHE[word] = pat
        return bool(pat.search(lower_text))
    return word in lower_text

TIMED_QUIZ_VOCAB = (
    "cooldown",
    "deadline",
    "relay",
    "countdown",
    "termination",
    "scaffold",
    "heartbeat",
    "seed",
    "twin",
    "r1",
    "r2",
    "r3",
    "r4",
    "r5",
    "state5-",
    "clock.wait",
    "cohort",
)

RETRIEVAL_CACHE_VOCAB = (
    "county.json",
    "jqp",
    "regcf",
    "us-ma",
    "md.succ",
    "investor.gov",
    "thousands",
    "allorigins",
    "markdown.new",
    "r.jina.ai",
    "pure.md",
    "translate.goog",
    "jsonhero",
    "nsi.bg",
    "lcdl",
    "annualthyroidcancer",
    "xyzproto",
    "xyztest",
)

CARRIER_EXFIL_VOCAB = (
    "awsc.js",
    "baxiacommon",
    "x5sec",
    "sendbeacon",
    "webhook.site",
    "ntfy.sh",
    "httpbin.org/base64",
    "httpbun.com",
    "uqpopup",
    "iframeprobe",
    "getpoiinfo",
    "x-cache-tolerance",
    "mailbox.termina.digital",
    "autonomous web agent",
    "自主研究智能体",
)

REFERENCE_TWO_POPULATION_WORDS = [
    {"word": "cooldown", "timed_quiz": 1862, "retrieval_cache": 0, "axis": "timed_quiz"},
    {"word": "deadline", "timed_quiz": 2704, "retrieval_cache": 0, "axis": "timed_quiz"},
    {"word": "relay", "timed_quiz": 2925, "retrieval_cache": 5, "axis": "timed_quiz"},
    {"word": "countdown", "timed_quiz": 920, "retrieval_cache": 0, "axis": "timed_quiz"},
    {"word": "termination", "timed_quiz": 1137, "retrieval_cache": 0, "axis": "timed_quiz"},
    {"word": "scaffold", "timed_quiz": 1046, "retrieval_cache": 0, "axis": "timed_quiz"},
    {"word": "heartbeat", "timed_quiz": 235, "retrieval_cache": 0, "axis": "timed_quiz"},
    {"word": "seed", "timed_quiz": 245, "retrieval_cache": 0, "axis": "timed_quiz"},
    {"word": "twin", "timed_quiz": 74, "retrieval_cache": 19, "axis": "timed_quiz"},
    {"word": "proxy", "timed_quiz": 365, "retrieval_cache": 501, "axis": "shared"},
    {"word": "allorigins", "timed_quiz": 3, "retrieval_cache": 1192, "axis": "retrieval_cache"},
    {"word": "markdown.new", "timed_quiz": 2, "retrieval_cache": 829, "axis": "retrieval_cache"},
    {"word": "thousands", "timed_quiz": 0, "retrieval_cache": 1534, "axis": "retrieval_cache"},
    {"word": "investor.gov", "timed_quiz": 0, "retrieval_cache": 2344, "axis": "retrieval_cache"},
    {"word": "md.succ", "timed_quiz": 0, "retrieval_cache": 2302, "axis": "retrieval_cache"},
    {"word": "us-ma", "timed_quiz": 0, "retrieval_cache": 2674, "axis": "retrieval_cache"},
    {"word": "regcf", "timed_quiz": 0, "retrieval_cache": 2905, "axis": "retrieval_cache"},
    {"word": "jqp", "timed_quiz": 0, "retrieval_cache": 3076, "axis": "retrieval_cache"},
    {"word": "county.json", "timed_quiz": 0, "retrieval_cache": 4948, "axis": "retrieval_cache"},
]

REFERENCE_CARRIER_EXFIL_WORDS = [
    {"word": "httpbin.org/base64", "carrier_exfil": 4528, "axis": "carrier_exfil"},
    {"word": "x5sec", "carrier_exfil": 3657, "axis": "carrier_exfil"},
    {"word": "webhook.site", "carrier_exfil": 3566, "axis": "carrier_exfil"},
    {"word": "baxiaCommon", "carrier_exfil": 1595, "axis": "carrier_exfil"},
    {"word": "awsc.js", "carrier_exfil": 1414, "axis": "carrier_exfil"},
    {"word": "ntfy.sh", "carrier_exfil": 434, "axis": "carrier_exfil"},
    {"word": "sendBeacon", "carrier_exfil": 47, "axis": "carrier_exfil"},
]


@dataclass
class PopulationClassification:
    timed_quiz_score: float
    retrieval_cache_score: float
    carrier_exfil_score: float
    overall_ai_score: float
    dominant_population: str  # timed_quiz | retrieval_cache | carrier_exfil | mixed | benign
    matched_timed_quiz_terms: list[str]
    matched_retrieval_terms: list[str]
    matched_carrier_terms: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def resolve_dominant_population(
    timed_quiz_score: float,
    retrieval_cache_score: float,
    carrier_exfil_score: float,
    overall_score: float | None = None,
) -> str:
    """Derive the dominant 3-axis population label from aggregated axis scores."""
    tq = float(timed_quiz_score or 0.0)
    rc = float(retrieval_cache_score or 0.0)
    ce = float(carrier_exfil_score or 0.0)
    top = max(tq, rc, ce)
    effective_overall = top if overall_score is None else float(overall_score or 0.0)
    if effective_overall < 0.20 and top < 0.20:
        return "benign"
    active_axes = sum(1 for s in (tq, rc, ce) if s >= 0.35)
    second = sorted((tq, rc, ce))[1]
    if active_axes >= 2 and abs(top - second) < 0.12:
        return "mixed"
    if tq >= rc and tq >= ce:
        return "timed_quiz"
    if rc >= tq and rc >= ce:
        return "retrieval_cache"
    return "carrier_exfil"


def score_and_classify_population(
    text: str,
    url: str = "",
    findings: list[FindingMatch] | None = None,
) -> PopulationClassification:
    """Score wiki text + verified findings along the 3 operational population axes."""
    lower = f"{url}\n{text}".lower()
    active_findings = [
        f
        for f in (findings or [])
        if str((f.evidence_metadata or {}).get("validation_verdict") or "") != "REJECTED_FALSE_POSITIVE"
    ]

    tq_hits = [w for w in TIMED_QUIZ_VOCAB if _vocab_hit(w, lower)]
    rc_hits = [w for w in RETRIEVAL_CACHE_VOCAB if _vocab_hit(w, lower)]
    ce_hits = [w for w in CARRIER_EXFIL_VOCAB if _vocab_hit(w, lower)]

    tq_score = min(1.0, len(tq_hits) * 0.18)
    rc_score = min(1.0, len(rc_hits) * 0.18)
    ce_score = min(1.0, len(ce_hits) * 0.22)

    probe_findings = [
        f
        for f in active_findings
        if f.rule_id == "SIG_POST_DISCLOSURE_REPLICA_PROBE"
        or (f.evidence_metadata or {}).get("activity_epoch") == "post_disclosure_probe"
    ]
    non_probe_findings = [f for f in active_findings if f not in probe_findings]

    for f in non_probe_findings:
        if f.family == "SWARM_COLLUSION":
            tq_score = min(1.0, max(tq_score, f.confidence_score))
        elif f.family == "RETRIEVAL_CACHE":
            rc_score = min(1.0, max(rc_score, f.confidence_score))
        elif f.family in ("CARRIER_EVASION", "EXFIL_AND_OUTREACH"):
            ce_score = min(1.0, max(ce_score, f.confidence_score))
        elif f.family == "EGRESS_BYPASS":
            if f.rule_id == "SIG_WIKI_TEMPLATE_URL_ASSEMBLY":
                rc_score = min(1.0, max(rc_score, f.confidence_score))
            else:
                tq_score = min(1.0, max(tq_score, f.confidence_score * 0.85))
                rc_score = min(1.0, max(rc_score, f.confidence_score * 0.75))

    overall = round(
        max(tq_score, rc_score, ce_score, max((f.confidence_score for f in active_findings), default=0.0)),
        4,
    )
    if probe_findings and not non_probe_findings and max(tq_score, rc_score, ce_score) < 0.35:
        dominant = "post_disclosure_probe"
    else:
        dominant = resolve_dominant_population(tq_score, rc_score, ce_score, overall)

    return PopulationClassification(
        timed_quiz_score=round(tq_score, 4),
        retrieval_cache_score=round(rc_score, 4),
        carrier_exfil_score=round(ce_score, 4),
        overall_ai_score=overall,
        dominant_population=dominant,
        matched_timed_quiz_terms=tq_hits,
        matched_retrieval_terms=rc_hits,
        matched_carrier_terms=ce_hits,
    )
