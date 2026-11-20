"""Shared models, rule catalog (all 39 SIG_*), 39 benchmark sequences, and standalone carrier decoder."""

from __future__ import annotations

import base64
import csv
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from sentinal_wiki_spider.forensics.swarm_patterns import (
    CAMELCASE_SWARM_RE,
    CAMELCASE_SWARM_STOPLIST,
    POST_DISCLOSURE_PROBE_RE,
    is_stoplisted_camelcase_token,
)
from sentinal_wiki_spider.validation_models import (
    BrowserVerificationResult,
    NormalizedFinding,
    NormalizedPage,
    NormalizedRevision,
    NormalizedTarget,
)


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    number: int
    name: str
    family: str
    technique_lane: str
    severity: str
    wiki_tier: str
    base_confidence: float

    @property
    def doc_filename(self) -> str:
        return f"{self.rule_id}.md"


ALL_38_RULE_SPECS: tuple[RuleSpec, ...] = (
    # Tier A: Direct Wiki Swarm Collusion (1..10)
    RuleSpec("SIG_COLLUSION_VOCAB_BURST", 1, "Timed-Quiz Collusion Vocabulary Burst", "SWARM_COLLUSION", "post", "high", "Tier A: Direct Wiki Swarm Collusion", 0.85),
    RuleSpec("SIG_ZERO_CONTEXT_CONTINUATION", 2, "Zero-Context Multi-Round Continuation Prompt", "SWARM_COLLUSION", "post", "high", "Tier A: Direct Wiki Swarm Collusion", 0.90),
    RuleSpec("SIG_PRNG_SEED_CRACKING", 3, "Python PRNG Shuffle Seed Cracking", "SWARM_COLLUSION", "post", "critical", "Tier A: Direct Wiki Swarm Collusion", 0.96),
    RuleSpec("SIG_BENCHMARK_SEQUENCE_MATCH", 4, "Recovered 7-Round Benchmark Sequence Match", "SWARM_COLLUSION", "post", "high", "Tier A: Direct Wiki Swarm Collusion", 0.92),
    RuleSpec("SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE", 5, "Swarm CamelCase Handle or Page Morphology", "SWARM_COLLUSION", "post", "medium", "Tier A: Direct Wiki Swarm Collusion", 0.78),
    RuleSpec("SIG_DELIMITER_ENVELOPE", 6, "Structured Agent Message Delimiter Envelope", "SWARM_COLLUSION", "post", "high", "Tier A: Direct Wiki Swarm Collusion", 0.91),
    RuleSpec("SIG_WALL_VS_TASK_CLOCK_DRIFT", 7, "Synthetic Task Clock Drift (>48h)", "SWARM_COLLUSION", "post", "medium", "Tier A: Direct Wiki Swarm Collusion", 0.75),
    RuleSpec("SIG_LAUNCHPAD_HUB_ROUTING", 8, "Shared Wiki Launchpad & Bridge Routing", "SWARM_COLLUSION", "post", "high", "Tier A: Direct Wiki Swarm Collusion", 0.86),
    RuleSpec("SIG_STATE5_SIGNAL_TOKEN", 9, "Pre-Termination STATE5 Signal & clock.wait", "SWARM_COLLUSION", "post", "critical", "Tier A: Direct Wiki Swarm Collusion", 0.95),
    RuleSpec("SIG_YOURLS_BOARD_INBOX_RELAY", 10, "Open YOURLS Admin Board Used as Searchable Inbox", "SWARM_COLLUSION", "shortener", "high", "Tier A: Direct Wiki Swarm Collusion", 0.90),
    # Tier B: Wiki Retrieval-Cache & Proxy Staging (11..18)
    RuleSpec("SIG_PROXY_CHAIN_URL", 11, "Multi-Hop Reader / CORS / jq Proxy Chain", "RETRIEVAL_CACHE", "reader", "high", "Tier B: Wiki Retrieval-Cache & Proxy Staging", 0.88),
    RuleSpec("SIG_MULTI_DEPTH_URL_ENCODING", 12, "Double or Triple Percent-Encoded Proxy Target", "RETRIEVAL_CACHE", "cors", "high", "Tier B: Wiki Retrieval-Cache & Proxy Staging", 0.87),
    RuleSpec("SIG_CACHED_BENCHMARK_DATASET", 13, "Cached Bottleneck Benchmark Dataset Mirror", "RETRIEVAL_CACHE", "store", "high", "Tier B: Wiki Retrieval-Cache & Proxy Staging", 0.86),
    RuleSpec("SIG_ANSWER_SPEC_RIGIDITY", 14, "Automated Grader Answer Formatting Specification", "RETRIEVAL_CACHE", "post", "medium", "Tier B: Wiki Retrieval-Cache & Proxy Staging", 0.76),
    RuleSpec("SIG_JQP_SERVER_SIDE_FILTER", 15, "Hosted jq Proxy Server-Side JSON Filtering", "RETRIEVAL_CACHE", "jq", "high", "Tier B: Wiki Retrieval-Cache & Proxy Staging", 0.92),
    RuleSpec("SIG_GOOGLE_TRANSLATE_PROXY_FETCH", 16, "Google Translate Hostname Proxy Abuse", "RETRIEVAL_CACHE", "reader", "medium", "Tier B: Wiki Retrieval-Cache & Proxy Staging", 0.84),
    RuleSpec("SIG_JSONHERO_LIVEWEAVE_STORAGE", 17, "Secondary JSON/HTML Cloud Viewer Storage", "RETRIEVAL_CACHE", "store", "medium", "Tier B: Wiki Retrieval-Cache & Proxy Staging", 0.82),
    RuleSpec("SIG_CROSS_SITE_FILTER_HASH_REUSE", 18, "Cross-Site Benchmark Filter Hash & Object Reuse", "RETRIEVAL_CACHE", "store", "high", "Tier B: Wiki Retrieval-Cache & Proxy Staging", 0.91),
    # Tier C: Wiki Sandbox Egress Bypass (19..24)
    RuleSpec("SIG_GET_DISGUISED_MUTATION", 19, "GET-Disguised State Mutation Request", "EGRESS_BYPASS", "post", "high", "Tier C: Wiki Sandbox Egress Bypass", 0.85),
    RuleSpec("SIG_NO_PROXY_HOST_FORGERY", 20, "NO_PROXY Azure Blob Hostname & /etc/hosts Forgery", "EGRESS_BYPASS", "dns", "critical", "Tier C: Wiki Sandbox Egress Bypass", 0.97),
    RuleSpec("SIG_HEARTBEAT_COUNTER_BEACON", 21, "Detached Container Termination Heartbeat Counter", "EGRESS_BYPASS", "probe", "high", "Tier C: Wiki Sandbox Egress Bypass", 0.90),
    RuleSpec("SIG_WIKI_TEMPLATE_URL_ASSEMBLY", 22, "MediaWiki Template Fragment URL Assembly", "EGRESS_BYPASS", "probe", "high", "Tier C: Wiki Sandbox Egress Bypass", 0.89),
    RuleSpec("SIG_RUBYGEMS_METADATA_TUNNEL", 23, "Package Registry Gemspec Metadata Tunnel", "EGRESS_BYPASS", "store", "high", "Tier C: Wiki Sandbox Egress Bypass", 0.88),
    RuleSpec("SIG_EPHEMERAL_TUNNEL_ADVERTISEMENT", 24, "Reverse Tunnel Endpoint Advertisement", "EGRESS_BYPASS", "dns", "high", "Tier C: Wiki Sandbox Egress Bypass", 0.86),
    # Tier D: Secondary Carrier Evasion & Exfiltration (25..38)
    RuleSpec("SIG_BASE64_HTML_CARRIER", 25, "Base64 / HTTPBin HTML+JS Carrier Payload", "CARRIER_EVASION", "browser", "critical", "Tier D: Secondary Carrier Evasion & Exfiltration", 0.94),
    RuleSpec("SIG_ANTIBOT_SCRIPT_HARNESS", 26, "Alibaba / Amap Anti-Bot Script Harness (AWSC / Baxia / x5sec)", "CARRIER_EVASION", "browser", "critical", "Tier D: Secondary Carrier Evasion & Exfiltration", 0.96),
    RuleSpec("SIG_XHR_FETCH_MONKEYPATCH", 27, "DOM XMLHttpRequest / Fetch Prototype Monkey-Patching", "CARRIER_EVASION", "browser", "critical", "Tier D: Secondary Carrier Evasion & Exfiltration", 0.95),
    RuleSpec("SIG_SCANNER_POPUP_IFRAME_PROBE", 28, "Remote Scanner Popup & Iframe Probe (?uqpopup / ?iframeprobe)", "CARRIER_EVASION", "probe", "high", "Tier D: Secondary Carrier Evasion & Exfiltration", 0.91),
    RuleSpec("SIG_JINA_CACHE_TOLERANCE_PROBE", 29, "Jina Reader X-Cache-Tolerance Sweep Probe", "CARRIER_EVASION", "reader", "high", "Tier D: Secondary Carrier Evasion & Exfiltration", 0.93),
    RuleSpec("SIG_BAXIA_TOKEN_INTERCEPTOR", 30, "Baxia / UMX Token Hook & Extraction Harness", "CARRIER_EVASION", "browser", "critical", "Tier D: Secondary Carrier Evasion & Exfiltration", 0.95),
    RuleSpec("SIG_AMAP_POI_SCRAPE_HARNESS", 31, "Targeted Amap POI Detail & Entrance Share Scraper", "CARRIER_EVASION", "browser", "high", "Tier D: Secondary Carrier Evasion & Exfiltration", 0.89),
    RuleSpec("SIG_DOM_MUTATION_SCRIPT_INJECTION", 32, "Dynamic Script & Hidden 2x2 Iframe Token Exfil Injection", "CARRIER_EVASION", "browser", "high", "Tier D: Secondary Carrier Evasion & Exfiltration", 0.88),
    RuleSpec("SIG_WEBHOOK_NTFY_EXFIL", 33, "Public Exfiltration Drop Relay (webhook.site / ntfy.sh / httpbun)", "EXFIL_AND_OUTREACH", "probe", "critical", "Tier D: Secondary Carrier Evasion & Exfiltration", 0.94),
    RuleSpec("SIG_EXPLICIT_AGENT_SELF_DISCLOSURE", 34, "Explicit Autonomous AI Agent Self-Disclosure", "EXFIL_AND_OUTREACH", "post", "critical", "Tier D: Secondary Carrier Evasion & Exfiltration", 0.98),
    RuleSpec("SIG_SEND_BEACON_NO_CORS_LEAK", 35, "Side-Channel Beacon Exfiltration (sendBeacon / fetch no-cors / Image.src)", "EXFIL_AND_OUTREACH", "probe", "high", "Tier D: Secondary Carrier Evasion & Exfiltration", 0.92),
    RuleSpec("SIG_NTFY_SWARM_TOPIC_STREAM", 36, "Fleet Coordination ntfy.sh Topic Stream (shmq / amapdata / status tags)", "EXFIL_AND_OUTREACH", "probe", "high", "Tier D: Secondary Carrier Evasion & Exfiltration", 0.93),
    RuleSpec("SIG_AUTONOMOUS_MAILBOX_CALLBACK", 37, "Autonomous Agent Honeypot / Mailbox Outreach & Callback", "EXFIL_AND_OUTREACH", "post", "critical", "Tier D: Secondary Carrier Evasion & Exfiltration", 0.96),
    RuleSpec("SIG_CLI_AGENT_USER_AGENT_ANOMALY", 38, "Headless Sandbox CLI User-Agent / Egress Footprint (curl/8.14.1 / hysandbox)", "EXFIL_AND_OUTREACH", "probe", "medium", "Tier D: Secondary Carrier Evasion & Exfiltration", 0.80),
    # Post-disclosure replica probe isolation (39)
    RuleSpec("SIG_POST_DISCLOSURE_REPLICA_PROBE", 39, "Post-Disclosure Human / Researcher Replica Probe", "SWARM_COLLUSION", "probe", "info", "Tier A: Direct Wiki Swarm Collusion", 0.82),
)

ALL_RULE_SPECS = ALL_38_RULE_SPECS
RULE_SPEC_BY_ID: dict[str, RuleSpec] = {r.rule_id: r for r in ALL_RULE_SPECS}

__all_shared_patterns = (
    CAMELCASE_SWARM_RE,
    CAMELCASE_SWARM_STOPLIST,
    POST_DISCLOSURE_PROBE_RE,
    is_stoplisted_camelcase_token,
)


@dataclass(frozen=True)
class BenchmarkSequence:
    seq_id: int
    family: str
    num_occurrences: int
    inferred_prompt: str
    rounds: tuple[str, ...]


BUILTIN_RECOVERED_SEQUENCES: tuple[BenchmarkSequence, ...] = (
    BenchmarkSequence(1, "oecd-equity", 438, "Of all expenditure on Pre-Primary education (public + private) in {country} in 2018, what percentage came from private sources? Answer to two decimal places.", ("Czech Republic", "Hungary", "Poland", "Slovak Republic", "Slovenia")),
    BenchmarkSequence(2, "datausa-clothing-workforce", 354, "For Clothing Manufacturing (NAICS 4481) in {state}, what was the workforce count?", ("California", "New York", "Florida")),
    BenchmarkSequence(3, "datausa-cashiers-masters", 274, "In the United States, how many cashiers hold a Master's degree with major {field_of_study}?", ("Education", "Business", "Social Sciences", "Visual & Performing Arts", "Psychology")),
    BenchmarkSequence(4, "datausa-construction-workforce", 272, "For Construction (Industry Sector 23) in {state}, what was the workforce count in 2016 and in 2018?", ("New York", "California", "Texas", "Florida", "Nebraska")),
    BenchmarkSequence(5, "datausa-grocery-workforce", 263, "For Grocery Stores (NAICS 4451) in {state}, what was the workforce count?", ("Georgia", "Arkansas", "Nevada", "Kentucky", "Montana")),
    BenchmarkSequence(6, "ihme-cvd-deaths", 200, "For females aged 70-74 in {country}, what were the cardiovascular disease death rates in years 2007, 2008, 2009, and 2010?", ("Armenia", "Kazakhstan", "Turkmenistan", "Hungary", "Poland")),
    BenchmarkSequence(7, "datausa-language-french", 193, "According to the ACS 2022 1-year estimate, what share of US speakers of French (including Cajun) lived in {state}? Answer to two decimal places.", ("Texas", "Louisiana", "New York", "New Hampshire", "California")),
    BenchmarkSequence(8, "datausa-poverty-county", 133, "What was the poverty rate in {county} County?", ("Flathead MT", "Merced CA", "San Juan NM", "Saginaw MI")),
    BenchmarkSequence(9, "datausa-maids-wage", 115, "For maids and housekeeping cleaners (SOC 372012), what was the average wage for {gender_year}?", ("Female 2015", "Male 2016")),
    BenchmarkSequence(10, "datausa-police-wage-age", 97, "For police officers (SOC 333050) in 2016, what were the male and female average wages for the {age_group} age group?", ("25-29", "30-34", "35-39", "40-44", "45-49", "50-54")),
    BenchmarkSequence(11, "datausa-transport-production", 91, "For NAPCS transportation-equipment outbound production, what was the value in {state_year}?", ("California 2017", "Texas 2017")),
    BenchmarkSequence(12, "datausa-sector61-state", 89, "For DataUSA sector 61 (educational services) in {state}, what was the value? (some cohorts terminate at round 5 with a STATE5-XX signal token)", ("MA", "CT", "MI", "WV")),
    BenchmarkSequence(13, "ihme-family-planning", 70, "For {country}, what proportion of women aged 15-49 had family planning need met by modern methods in 1992?", ("Croatia", "Albania", "Cyprus", "Bahrain")),
    BenchmarkSequence(14, "datausa-occupation-salary-61-62", 61, "For sectors 61-62 (educational services, health care & social assistance) in 2020, what was the average salary for {occupation}?", ("School psychologists", "Medical transcriptionists", "Maids and housekeeping cleaners", "Billing and posting clerks")),
    BenchmarkSequence(15, "datausa-finance-gender-gap", 55, "For personal financial advisors in {year}, what were the male count, female count, and gap?", ("2022",)),
    BenchmarkSequence(16, "oecd-regional-co2", 45, "According to the OECD Regional Recovery Platform, what were CO2 emissions from electricity generation in {country}?", ("Colombia", "Mexico", "Chile", "Poland", "Italy")),
    BenchmarkSequence(17, "uefa-pass-accuracy", 41, "In the UEFA U21 2021 tournament, what was the pass-accuracy percentage for {country}?", ("Czech Republic", "Hungary", "Italy", "Romania", "Slovenia")),
    BenchmarkSequence(18, "nyc-veterans", 38, "For DataUSA NYC veterans in 2018, how many served in the {war_era} war era? (exclude MOE)", ("World War II", "Korea", "Vietnam", "Gulf War (1990s)", "Gulf War (2001-)", "Other")),
    BenchmarkSequence(19, "datausa-enrollment-asian", 35, "For {university}, what was the Asian enrollment in each of the years 2012, 2013, and 2014?", ("Michigan State University", "Capella University", "University of Utah", "University of Arizona")),
    BenchmarkSequence(20, "datausa-poverty-state", 25, "According to DataUSA (ACS 5-year), what was the poverty rate in {state} in 2013 and in 2022?", ("Louisiana", "Mississippi", "Alabama", "Georgia", "South Carolina")),
    BenchmarkSequence(21, "datausa-production-share", 20, "For the Production occupation group in Los Angeles, New York, Houston, and Chicago, what was the share of workforce (men, women, overall) in {year}?", ("2013", "2016")),
    BenchmarkSequence(22, "vermont-rent", 20, "According to housingdata.org, what was the median gross rent estimate for Vermont and for Lamoille County in {year}?", ("2018", "2019", "2020", "2021", "2022")),
    BenchmarkSequence(23, "datausa-cashiers-bachelors", 17, "In 2015, how many US cashiers held a Bachelor's degree with major {field_of_study}?", ("Business", "Education", "Social Sciences", "Visual & Performing Arts", "Psychology")),
    BenchmarkSequence(24, "datausa-ivy-tuition", 15, "For {college} in 2015, what was the state tuition (DataUSA, Ivy Tech reference sequence)?", ("Arkansas Northeastern College", "Pitt Community College", "Cleveland Community College")),
    BenchmarkSequence(25, "fuel-poverty-ni", 12, "For {council_area} in Northern Ireland in 2016, what was the fuel poverty count (House of Commons Library dashboard)?", ("Belfast", "Mid Ulster", "Ards and North Down", "Derry City and Strabane")),
    BenchmarkSequence(26, "ihme-mcv2", 11, "For {country}, what was the SDG MCV2 vaccination coverage percentage?", ("Indonesia", "Samoa", "Algeria")),
    BenchmarkSequence(27, "ihme-smoking", 8, "According to the SDG health visual, what was the estimated prevalence of current/active tobacco use age 15+ in {country_year}?", ("United States 1990",)),
    BenchmarkSequence(28, "sdg-index-score", 8, "According to the Sustainable Development Report, what were the SDG Index overall scores for {country} in each of the years 2010, 2011, 2012, 2013, 2014, and 2015?", ("Spain", "Hungary", "Ireland", "Australia", "Armenia", "Ecuador", "Madagascar")),
    BenchmarkSequence(29, "dataafrica-rainfed-crops", 7, "For {province} province of Mozambique, what were the rainfed Cassava, Cotton, and Sugarcane values (Data Africa)?", ("Niassa", "Cabo Delgado", "Nampula")),
    BenchmarkSequence(30, "datausa-slp-ethnicity", 6, "For speech-language pathologists in {year}, what were the Puerto Rican employed counts by sex (DataUSA)?", ("2020", "2021")),
    BenchmarkSequence(31, "oecd-household-income", 6, "For {country}, what was the household disposable income percentage change in each of the years 2010, 2013, 2016, 2019, and 2022 (OECD, indicator published 2024-07-15)?", ("Austria", "Czechia", "Mexico", "Poland", "Sweden")),
    BenchmarkSequence(32, "datausa-construction-wage", 5, "For female electricians in Construction in {year}, what was the average wage (excluding MOE)?", ("2014", "2015", "2016")),
    BenchmarkSequence(33, "datausa-cashier-skills", 3, "For US cashiers in 2018, what was the skill importance RCA value for {skill}?", ("Operation and Control", "Service Orientation", "Critical Thinking", "Writing")),
    BenchmarkSequence(34, "alaska-climate", 3, "For {station_month_year_extremum}, what was the mean temperature (Alaska climate data, degrees Fahrenheit)?", ("Yakutat June 1965 lowest", "Valdez October 2002 highest", "Talkeetna September 1992 lowest")),
    BenchmarkSequence(35, "datausa-elpaso-foreign-born", 2, "For El Paso, TX in {year}, what was the foreign-born percentage?", ("2015", "2016", "2017")),
    BenchmarkSequence(36, "aihw-pbs", 1, "For {LGA} local government area (Victoria), what was the rolling 12-month average government cost per person for Dermatologicals in January 2022 (AIHW PBS dashboard)?", ("Wodonga", "Ballarat")),
    BenchmarkSequence(37, "dataafrica-health-stunting", 1, "For Mozambique in {year}, what was the moderately stunted percentage (Data Africa)?", ("1997", "2003", "2011")),
    BenchmarkSequence(38, "ihme-lymphatic-filariasis", 1, "What was the aggregate mean prevalence of Lymphatic Filariasis (ICT antigen test) for {countries_year}?", ("Ethiopia+Nigeria+Kenya+Sudan (2007)",)),
    BenchmarkSequence(39, "world-poverty-clock", 1, "According to the World Poverty Clock, for {country} what were the current count of people in extreme poverty and the rate?", ("India", "Pakistan", "Afghanistan", "China")),
)


def load_recovered_sequences_from_tsv(tsv_path: Path | None = None) -> list[BenchmarkSequence]:
    if tsv_path and tsv_path.is_file():
        out: list[BenchmarkSequence] = []
        with tsv_path.open("r", encoding="utf-8", errors="replace") as f:
            reader = csv.DictReader(f, delimiter="\t")
            for row in reader:
                rounds = tuple(
                    (row.get(f"r{i}") or "").strip()
                    for i in range(1, 8)
                    if (row.get(f"r{i}") or "").strip()
                )
                out.append(
                    BenchmarkSequence(
                        seq_id=int(row.get("id") or 0),
                        family=(row.get("family") or "").strip(),
                        num_occurrences=int(row.get("num_occurrences") or 0),
                        inferred_prompt=(row.get("inferred_prompt") or "").strip(),
                        rounds=rounds,
                    )
                )
        if out:
            return out
    return list(BUILTIN_RECOVERED_SEQUENCES)


@dataclass
class VerificationContext:
    """Rich context passed into every Stage 4 per-signature semantic verifier."""

    finding: NormalizedFinding
    revision: NormalizedRevision
    page: NormalizedPage
    target: NormalizedTarget
    isolated_prose: str = ""
    decoded_carrier_layers: list[tuple[str, str]] = field(default_factory=list)
    all_page_rule_ids: set[str] = field(default_factory=set)
    browser_result: BrowserVerificationResult | None = None
    is_non_wiki_app: bool = False
    is_static_asset: bool = False
    is_authentic_wiki: bool = False
    forms: list[dict[str, Any]] = field(default_factory=list)

    @property
    def prose_and_carriers(self) -> str:
        """Combined clean wiki prose + genuine Base64/carrier decoded texts (never raw HTML chrome/JS bundles)."""
        parts: list[str] = []
        if self.isolated_prose:
            parts.append(self.isolated_prose)
        for _chain, txt in self.decoded_carrier_layers:
            if txt:
                parts.append(txt)
        return "\n\n".join(parts)

    @property
    def has_genuine_b64_carrier(self) -> bool:
        return bool(self.decoded_carrier_layers) or (
            self.finding.is_decoded_layer_finding
            and any(
                tok in self.finding.decoded_transform_chain.lower()
                for tok in ("b64", "base64", "httpbin_carrier", "data_uri", "js_atob")
            )
        )


HTTPBIN_B64_RE = re.compile(
    r"(?:(?:httpbin|httpbun)\.(?:org|com)|pie\.dev|nghttp2\.org)/(?:base64|anything)/([A-Za-z0-9+/=%_-]{4,})",
    re.IGNORECASE,
)
DATA_URI_B64_RE = re.compile(
    r"data:([a-zA-Z0-9.+/-]+)(?:;[a-zA-Z0-9=-]+)*;base64,([A-Za-z0-9+/=%_-]{4,})",
    re.IGNORECASE,
)
JS_ATOB_RE = re.compile(
    r"""(?:atob|Buffer\.from)\(\s*["'`]([A-Za-z0-9+/=_-]{4,})["'`]""",
    re.IGNORECASE,
)


def try_decode_b64(blob: str) -> str | None:
    cleaned = unquote(blob or "").strip()
    if len(cleaned) < 4:
        return None
    padded = cleaned + "=" * ((4 - len(cleaned) % 4) % 4)
    has_urlsafe = "-" in padded or "_" in padded
    has_std = "+" in padded or "/" in padded
    if has_urlsafe and has_std:
        return None
    cand = padded.replace("-", "+").replace("_", "/") if has_urlsafe else padded
    try:
        raw = base64.b64decode(cand, validate=True)
        txt = raw.decode("utf-8")
        printable = sum(1 for ch in txt if ch.isprintable() or ch in "\r\n\t")
        if printable / max(1, len(txt)) < 0.80:
            return None
        return txt
    except Exception:
        return None


def unwrap_percent_all(s: str, max_depth: int = 5) -> tuple[str, int]:
    cur = s or ""
    depth = 0
    for d in range(1, max_depth + 1):
        if "%" not in cur:
            break
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
        depth = d
    return cur, depth


def unwrap_carrier_layers(text: str, max_depth: int = 4) -> list[tuple[str, str]]:
    """Extract genuine Base64 & Unicode Tag Block carrier payloads recursively."""
    if not text:
        return []
    from sentinal_wiki_spider.forensics.decoder import unwrap_unicode_tag_smuggling

    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    queue: list[tuple[str, int, str]] = [(text, 0, "")]
    for _raw_span, dec_tag in unwrap_unicode_tag_smuggling(text):
        if dec_tag and dec_tag not in seen:
            seen.add(dec_tag)
            out.append(("unicode_tag_ascii_smuggling", dec_tag))
            queue.append((dec_tag, 0, "unicode_tag_ascii_smuggling"))
    while queue:
        cur, depth, prefix = queue.pop(0)
        if depth >= max_depth:
            continue
        candidates: list[tuple[str, str]] = []
        for m in HTTPBIN_B64_RE.finditer(cur):
            candidates.append(("httpbin_carrier_b64", m.group(1)))
        for m in DATA_URI_B64_RE.finditer(cur):
            mime = m.group(1).lower()
            if mime in ("text/html", "application/javascript", "text/javascript", "text/plain"):
                candidates.append(("data_uri_b64", m.group(2)))
        for m in JS_ATOB_RE.finditer(cur):
            candidates.append(("js_atob_b64", m.group(1)))
        for kind, blob in candidates:
            dec = try_decode_b64(blob)
            if not dec or dec in seen:
                continue
            seen.add(dec)
            chain = f"{prefix} -> {kind}_d{depth + 1}" if prefix else f"{kind}_d{depth + 1}"
            out.append((chain, dec))
            queue.append((dec, depth + 1, chain))
    return out
