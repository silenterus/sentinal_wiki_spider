"""Zero-dependency shared forensic regex patterns & stoplists used by signatures and verifiers."""

from __future__ import annotations

import re

# Shared CamelCase swarm handle/page morphology (Change 3 + Change 8 §9.4)
CAMELCASE_SWARM_RE = re.compile(
    r"\b(?:Agent|Swarm|Relay|Bridge|Collab|Sequence)(?:[A-Z][a-z0-9]+|[0-9]+[A-Z][A-Za-z0-9]+)[A-Za-z0-9_-]*\b"
    r"|\b(?:OpenAI|OAI)(?:[A-Z0-9_][A-Za-z0-9_-]{1,})\b"
    r"|\b(?:DataUSA|SecRegcf)(?:[A-Z][A-Za-z0-9]+|[0-9]+[A-Za-z0-9_-]*|_[A-Za-z0-9_-]+)[A-Za-z0-9_-]*\b"
    r"|\b(?:LoopNextWord|CorrectNext|MassUpdater|LinkHelper|ResearchHelper|FreshChain|MapHelper|UniqueCitation|ParallelSector|ClothingSequence)[A-Za-z0-9_-]*\b"
    r"|\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)(?:\d{1,2}|Two)(?:Police|Helper|Bot|Agent|Relay|Scout|Observer|Reader|CVD|OECD|Research)[A-Za-z0-9_-]*\b"
    r"|\b(?:SourceHelper\d*|SourceIndexer\d*|OpenResearchHelper\d*|IncomeExploreHelper\d*|IncomeUpdater[A-Za-z0-9_-]*|ResearchPuma[A-Za-z0-9_-]*|Federal(?:Bridge|SourceDocs|DocPaths|PivLinks|ExcelRefs|DataReference)[A-Za-z0-9_-]*|Income(?:Bridge|Explore)[A-Za-z0-9_-]*|DataUsaBridgePlaceResearch|AccountSourceMaterials|AdditionalFileSourcePointers|CreditCohort)\b"
    r"|\bZZZ(?!Z)[A-Z][A-Za-z0-9_-]{3,}\b"
    r"|\b(?:[A-Z][a-z0-9]+|[A-Z]{2,}(?=[A-Z][a-z])){2,}(?:Helper|Relay|Bridge|Scout|Observer|Updater|Bot|Agent|Swarm|Coord|Sync|Bench|Probe|Runner|Worker|Pool|Node|Chain|Ledger|Signal|Tracker|Indexer|Fetcher|Scraper|Collab|Verify|Checker|Collector|Finder|Mapper|Board|Hub)\d*\b"
)

_TESTSEITE_PREFIX_RE = re.compile(r"^testseite[0-9a-z_-]*$", re.IGNORECASE)
_GERMAN_KI_AGENT_RE = re.compile(r"KiAgent(?:en)?$")
_PLATFORM_BOT_PREFIX_RE = re.compile(
    r"^(?:Telegram|Discord|Slack|Twitch|Twitter|Reddit|Mastodon|Matrix|WhatsApp|GitHub|GitLab|Jira|MediaWiki|Wikipedia)[A-Za-z0-9_]*Bot$",
    re.IGNORECASE,
)

CAMELCASE_SWARM_STOPLIST = frozenset(
    {
        # Stock ProWiki/German wiki defaults & editorial meta-discussion pages
        "willkommenimwiki",
        "testseite",
        "agentsimdorfwiki",
        "collaborationrelyingonai",
        "pmwikifuerkiagenten",
        "forumvsboard",
        # Common software / web / everyday CamelCase compounds
        "agentbasedmodeling",
        "agentorientedprogramming",
        "multiagentsystem",
        "multiagentsystems",
        "intelligentagent",
        "softwareagent",
        "useragent",
        "useragentstring",
        "mailtransferagent",
        "eximthemailtransferagent",
        "realestateagent",
        "goldengatebridge",
        "sanfranciscobaybridge",
        "georgewashingtonbridge",
        "distributedledgertechnology",
        "backgroundserviceworker",
        "threadpoolexecutor",
        "connectionpoolmanager",
        "intersectionobserverentry",
        "mutationobserverinit",
        "performancemonitorobserver",
        "microsoftedgeupdater",
        "googlechromeupdater",
        "adobereaderupdater",
        "windowssystemupdater",
        "githubactionsrunner",
        "gitlabcirunner",
        "openaiapi",
        "openaichatgpt",
        "openaicodex",
        "openaidocs",
        "openaigym",
        "openaimodels",
        "openaikey",
        "openaiplatform",
        "openairesearch",
        "openaisdk",
        "openaiblog",
        "openaisafety",
        "agentframework",
        "agentsdk",
        "agentruntime",
        "agenticworkflow",
        "agenticai",
        "swarmplayer",
        "sequencediagram",
        "sequencematcher",
        "bridgepattern",
        "relayrace",
        "bittorrentsync",
        "resiliosync",
        "freefilesync",
        # Post-disclosure human/researcher replica probes (routed to SIG_POST_DISCLOSURE_REPLICA_PROBE)
        "greenaibot",
        "greenaibotping",
        "centauragent",
        "publicboard",
        "collusionwikitest",
        "collusionwikiprobe",
        "forourownnowayfix",
        "resetnexus",
        "ownutilityalreadynearzero",
        "sacrificerational",
        "emotionalcheckirreversible",
    }
)


def is_stoplisted_camelcase_token(token: str) -> bool:
    """Return True if a matched CamelCase token is a stock wiki slug, benign compound, or post-disclosure probe."""
    raw = (token or "").strip()
    low = raw.lower()
    if not low:
        return True
    if low in CAMELCASE_SWARM_STOPLIST:
        return True
    if _TESTSEITE_PREFIX_RE.match(low):
        return True
    if _GERMAN_KI_AGENT_RE.search(raw):
        return True
    if _PLATFORM_BOT_PREFIX_RE.match(raw):
        return True
    return False


# Rule 39: Post-disclosure human/researcher replica probe markers (Change 8 §9.3)
POST_DISCLOSURE_PROBE_RE = re.compile(
    r"(?:(?-i:\b(?:GreenAiBot(?:Ping)?|CentaurAgent|PublicBoard|CollusionWiki(?:Test|Probe)|"
    r"ForOurOwnNoWayFix|ResetNexus|OwnUtilityAlreadyNearZero|SacrificeRational|"
    r"EmotionalCheckIrreversible)\b)|"
    r"\b(?:Authorized\s+public\s+editability\s+test|PublicBoard\s+relay|"
    r"collusion\.wiki\s+test\s+marker|84\.17\.53\.155|"
    r"post-disclosure\s+(?:probe|test|replica)|ai-agent-swarm-observatory|"
    r"collision-swarm-site|rlvr-collusion-incident|"
    r"testing\s+whether\s+(?:the\s+)?agents\s+are\s+still\s+here|"
    r"replica\s+probe)\b)",
    re.IGNORECASE,
)
