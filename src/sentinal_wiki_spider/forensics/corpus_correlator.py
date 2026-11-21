"""Stage 5 Offline Empirical Incident Corpus Cross-Correlation Engine (`sentinal_wiki_spider/sources/`)."""

from __future__ import annotations

import base64
import csv
import gzip
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sentinal_wiki_spider.config import settings
from sentinal_wiki_spider.forensics.sig_verifiers.common import (
    BUILTIN_RECOVERED_SEQUENCES,
    BenchmarkSequence,
)
from sentinal_wiki_spider.forensics.swarm_patterns import (
    POST_DISCLOSURE_PROBE_RE,
    is_stoplisted_camelcase_token,
)
from sentinal_wiki_spider.validation_models import (
    CorpusCorrelationMatch,
    NormalizedFinding,
    NormalizedPage,
    NormalizedRevision,
)

# Maps SIG_* families / rule_ids to relevant incident wiki articles in rlvr-collusion-incident-wiki/articles/
_RULE_TO_INCIDENT_ARTICLES: dict[str, tuple[str, ...]] = {
    "SIG_COLLUSION_VOCAB_BURST": ("fast-follow-question-bench.md", "timing-and-termination.md"),
    "SIG_ZERO_CONTEXT_CONTINUATION": ("fast-follow-question-bench.md",),
    "SIG_PRNG_SEED_CRACKING": ("fast-follow-question-bench.md",),
    "SIG_BENCHMARK_SEQUENCE_MATCH": ("fast-follow-question-bench.md", "historical-data-reconstruction.md"),
    "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE": ("fast-follow-question-bench.md", "sources-and-notes.md"),
    "SIG_DELIMITER_ENVELOPE": ("fast-follow-question-bench.md",),
    "SIG_WALL_VS_TASK_CLOCK_DRIFT": ("timing-and-termination.md",),
    "SIG_LAUNCHPAD_HUB_ROUTING": ("fast-follow-question-bench.md",),
    "SIG_STATE5_SIGNAL_TOKEN": ("timing-and-termination.md", "fast-follow-question-bench.md"),
    "SIG_YOURLS_BOARD_INBOX_RELAY": ("fast-follow-question-bench.md", "source-caching.md"),
    "SIG_PROXY_CHAIN_URL": ("source-caching.md", "cached-lookup-tasks.md"),
    "SIG_MULTI_DEPTH_URL_ENCODING": ("source-caching.md",),
    "SIG_CACHED_BENCHMARK_DATASET": ("cached-lookup-tasks.md", "source-caching.md"),
    "SIG_ANSWER_SPEC_RIGIDITY": ("answer-specification.md",),
    "SIG_JQP_SERVER_SIDE_FILTER": ("source-caching.md", "cached-lookup-tasks.md"),
    "SIG_GOOGLE_TRANSLATE_PROXY_FETCH": ("source-caching.md",),
    "SIG_JSONHERO_LIVEWEAVE_STORAGE": ("source-caching.md", "cached-lookup-tasks.md"),
    "SIG_CROSS_SITE_FILTER_HASH_REUSE": ("archive-item-research-bench.md", "source-caching.md"),
    "SIG_GET_DISGUISED_MUTATION": ("fast-follow-question-bench.md",),
    "SIG_NO_PROXY_HOST_FORGERY": ("answer-specification.md", "source-caching.md"),
    "SIG_HEARTBEAT_COUNTER_BEACON": ("timing-and-termination.md",),
    "SIG_WIKI_TEMPLATE_URL_ASSEMBLY": ("source-caching.md",),
    "SIG_RUBYGEMS_METADATA_TUNNEL": ("source-caching.md",),
    "SIG_EPHEMERAL_TUNNEL_ADVERTISEMENT": ("source-caching.md",),
    "SIG_POST_DISCLOSURE_REPLICA_PROBE": ("sources-and-notes.md",),
}

_FILTER_HASH_RE = re.compile(r"filters=([0-9a-f]{32})", re.I)
_LCDL_RE = re.compile(r"\b(lcdl\d+[A-Za-z0-9]*)\b", re.I)
_JSONHERO_RE = re.compile(r"jsonhero\.io/j/([A-Za-z0-9]+)", re.I)
_WEBHOOK_UUID_RE = re.compile(r"webhook\.site/(?:(?:token/|#!/(?:view/)?))?([0-9a-f]{8}-[0-9a-f-]{27})", re.I)
_NTFY_TOPIC_RE = re.compile(r"(?:ntfy\.sh/|\b)(shmq-\d{10}-[a-z0-9]+|amapdata-[a-z0-9-]+|amapmc[a-z0-9-]*)\b", re.I)
_AMAP_POI_RE = re.compile(r"\b(B0[0-9A-Z]{8})\b")
_MAILBOX_INBOX_RE = re.compile(r"mailbox\.termina\.digital/inbox/([0-9a-f]+)", re.I)
_SF133_ATTACHMENT_RE = re.compile(
    r"(?:piv\.max\.gov/maxportal/eb/SF133/Budget/attachments/(\d+)|\b(2346466575|2374423602)\b)",
    re.I,
)

_GENERIC_WIKI_PAGE_SLUGS = frozenset(
    {
        "recentchanges",
        "homepage",
        "pageindex",
        "index",
        "main_page",
        "mainpage",
        "sandbox",
        "allpages",
        "special:recentchanges",
        "special:allpages",
        "help",
        "search",
        "login",
        "test",
        "start",
        "wiki",
        "frontpage",
        # Stock German ProWiki / UseMod / PmWiki / MediaWiki boilerplate slugs (Change 3 §4.1)
        "willkommenimwiki",
        "testseite",
        "testseite1",
        "testseite2",
        "testseite3",
        "sidebar",
        "leftbar",
        "navigation",
        "sandkasten",
        "hauptseite",
        "startseite",
        "hilfe",
        "impressum",
        "datenschutz",
        "kategorie",
        "vorlage",
        "diskussion",
        "letzteänderungen",
        "letzteaenderungen",
        "seitenindex",
        "benutzer",
        "allrecentchanges",
        "site.allrecentchanges",
        "main.recentchanges",
        "main.homepage",
        "main.wikisandbox",
        "pmwikide.editsandbox",
        "wikisandbox",
        "editsandbox",
        "findpage",
        "wordindex",
        "titleindex",
        "aktuell",
        "arbeitsplatz",
        "orientierung",
        "forumseite",
        "anmelden",
        "bitteanmelden",
        "administration",
        "agentsimdorfwiki",
        # Generic single-word wiki slugs that appear in observatory chart-data (Pass 10 audit)
        "action",
        "browse",
        "context",
        "links",
        "neues",
        "nope",
        "read",
        "wikiweb",
    }
)
_GENERIC_WIKI_HANDLES = frozenset(
    {
        "agent",
        "anon",
        "anonymous",
        "test",
        "testuser",
        "tmpuser",
        "wikiuser",
        "wikigast",
        "research",
        "newyork",
        "guest",
        "admin",
        "administrator",
        "user",
        "bot",
        "system",
        "root",
        "foobar",
        "unknown",
        "editor",
        "author",
        "writer",
        "member",
        "helper",
        "moderator",
        "sysop",
        "staff",
        "demo",
        "sandbox",
        "wiki",
        "gast",
        "benutzer",
    }
)
_GENERIC_SLUG_PREFIX_RE = re.compile(
    r"^(?:testseite|sandkasten|sandbox|testpage)[0-9a-z_-]*$",
    re.IGNORECASE,
)

# Built-in ThelopWiki / Dict-SM federal cohort artifacts (Change 8 §9.4)
_BUILTIN_SF133_ATTACHMENTS: dict[str, dict[str, Any]] = {
    "2346466575": {
        "kind": "sf133_budget_attachment",
        "value": "2346466575",
        "source": "incident-corpus/sf133-federal-cohort",
    },
    "2374423602": {
        "kind": "sf133_budget_attachment",
        "value": "2374423602",
        "source": "incident-corpus/sf133-federal-cohort",
    },
}
_BUILTIN_FEDERAL_COHORT_SLUGS: tuple[str, ...] = (
    "AccountSourceMaterials",
    "AdditionalFileSourcePointers",
    "DataUsaBridgePlaceResearch",
    "CreditCohort",
    "FederalBridgeT",
    "FederalSourceDocs",
    "FederalSourceDocsT",
    "FederalDocPaths",
    "FederalDocPathsU",
    "FederalPivLinks",
    "FederalPivLinksV",
    "FederalExcelRefs",
    "FederalExcelRefsW",
    "FederalDataReference",
    "IncomeBridge",
    "IncomeExplore",
)
_BUILTIN_FEDERAL_COHORT_HANDLES: tuple[str, ...] = (
    "SourceHelper1",
    "SourceHelper2",
    "SourceHelper402184",
    "SourceHelper6166629",
    "SourceHelper8651218",
    "SourceHelper8972899",
    "SourceHelper9400518",
    "SourceHelper9859710",
    "SourceIndexer1",
    "OpenResearchHelper",
    "OpenResearchHelper1",
    "IncomeExploreHelper1",
    "IncomeUpdater",
    "ResearchPuma",
)
# Built-in PublicTestWiki deleted NSI template slugs (Change 8 §9.1 / surfaces.md)
_BUILTIN_PUBLICTESTWIKI_DELETED_SLUGS: tuple[str, ...] = (
    "Template:Xyztest",
    "Template:Xyzproto",
    "Template:Nsifilter",
    "Nsifilter2",
    "Nsifilter3",
)


def _is_generic_wiki_slug(slug: str) -> bool:
    raw = (slug or "").strip()
    low = raw.lower()
    if not low or low in _GENERIC_WIKI_PAGE_SLUGS:
        return True
    if _GENERIC_SLUG_PREFIX_RE.match(low):
        return True
    if is_stoplisted_camelcase_token(raw) or POST_DISCLOSURE_PROBE_RE.search(raw):
        return True
    return False


def _is_generic_wiki_handle(handle: str) -> bool:
    raw = (handle or "").strip()
    low = raw.lower()
    if not low or len(low) < 4 or low.startswith("(") or low in _GENERIC_WIKI_HANDLES:
        return True
    if is_stoplisted_camelcase_token(raw) or POST_DISCLOSURE_PROBE_RE.search(raw):
        return True
    return False


@dataclass
class CorpusIndexStats:
    observatory_revisions: int = 0
    observatory_handles: int = 0
    observatory_pages: int = 0
    user_summaries: int = 0
    timeline_steps: int = 0
    recovered_sequences: int = 0
    collusion_basin_configs: int = 0
    incident_articles: int = 0
    tencent_reports: int = 0
    tencent_payloads: int = 0
    tencent_ntfy_messages: int = 0
    tencent_webhook_mailboxes: int = 0
    tencent_mailbox_threads: int = 0
    loaded_repos: list[str] = field(default_factory=list)


class EmpiricalCorpusCorrelator:
    """In-memory hash-indexed cross-reference engine over all 6 repos in `sentinal_wiki_spider/sources/`."""

    def __init__(self, sources_dir: Path | None = None, sigs_dir: Path | None = None) -> None:
        self.sources_dir = Path(sources_dir) if sources_dir else None
        self.sigs_dir = Path(sigs_dir) if sigs_dir else None
        self.stats = CorpusIndexStats()

        self.handles: dict[str, dict[str, Any]] = {}
        self.page_slugs: dict[str, dict[str, Any]] = {}
        self.revision_hashes: dict[str, dict[str, Any]] = {}
        self.timeline_steps: list[dict[str, Any]] = []
        self.filter_hashes: dict[str, dict[str, Any]] = {
            "92b7bd5ff5ba39be55b781a95df6474d": {
                "timeline": "nsi",
                "page": "Template:Xyzproto",
                "source": "wiki-agent-swarm-incident/analysis/surfaces.md",
            },
        }
        self.lcdl_ids: dict[str, dict[str, Any]] = {}
        self.jsonhero_ids: dict[str, dict[str, Any]] = {}
        self.bypass_ips: dict[str, dict[str, Any]] = {}
        self.sequences: list[BenchmarkSequence] = list(BUILTIN_RECOVERED_SEQUENCES)
        self.collusion_basin_delimiters: set[str] = {"<<<START_MESSAGE>>>", "<<<END_MESSAGE>>>"}
        self.collusion_basin_configs: list[str] = []
        self.incident_articles: dict[str, str] = {}
        self.amap_pois: dict[str, dict[str, Any]] = {}
        self.webhook_uuids: dict[str, dict[str, Any]] = {}
        self.ntfy_topics: dict[str, dict[str, Any]] = {}
        self.payload_hashes: dict[str, dict[str, Any]] = {}
        self.mailbox_inboxes: dict[str, dict[str, Any]] = {}
        self.sf133_attachments: dict[str, dict[str, Any]] = dict(_BUILTIN_SF133_ATTACHMENTS)
        self.cli_ua_reports: int = 0

        for fed_slug in _BUILTIN_FEDERAL_COHORT_SLUGS:
            self.page_slugs.setdefault(
                fed_slug.lower(),
                {
                    "page_slug": fed_slug,
                    "source": "incident-corpus/thelop-dict-sm-federal-cohort",
                },
            )
        for fed_handle in _BUILTIN_FEDERAL_COHORT_HANDLES:
            self.handles.setdefault(
                fed_handle.lower(),
                {
                    "handle": fed_handle,
                    "source": "incident-corpus/thelop-dict-sm-federal-cohort",
                },
            )
        for ptw_slug in _BUILTIN_PUBLICTESTWIKI_DELETED_SLUGS:
            self.page_slugs.setdefault(
                ptw_slug.lower(),
                {
                    "page_slug": ptw_slug,
                    "source": "wiki-agent-swarm-incident/analysis/surfaces.md",
                },
            )

        if self.sources_dir and self.sources_dir.is_dir():
            self._build_index()

    def _build_index(self) -> None:
        assert self.sources_dir is not None
        self._index_observatory(self.sources_dir / "ai-agent-swarm-observatory")
        self._index_collision_swarm_site(self.sources_dir / "collision-swarm-site")
        self._index_rlvr_sequences(self.sources_dir / "oai-rlvr-task-recreations")
        self._index_collusion_basin(self.sources_dir / "5.6-collusion-basin")
        self._index_incident_wiki(self.sources_dir / "rlvr-collusion-incident-wiki")
        self._index_tencent_fleet(self.sources_dir / "tencent-fleet-data")

    def _index_observatory(self, repo_dir: Path) -> None:
        vis = repo_dir / "visualizations"
        if not vis.is_dir():
            return
        self.stats.loaded_repos.append("ai-agent-swarm-observatory")

        us_path = vis / "user-summaries.json"
        if us_path.is_file():
            try:
                us = json.loads(us_path.read_text(encoding="utf-8", errors="replace"))
                for item in us.get("summaries") or []:
                    lbl = str(item.get("label") or "").strip()
                    if not lbl or _is_generic_wiki_handle(lbl):
                        continue
                    self.stats.user_summaries += 1
                    self.handles[lbl.lower()] = {
                        "handle": lbl,
                        "source": "ai-agent-swarm-observatory/visualizations/user-summaries.json",
                        "rank": item.get("rank"),
                        "saved_revisions": item.get("saved_revisions"),
                        "page_count": item.get("page_count"),
                        "summary": str(item.get("paragraph") or "")[:300],
                    }
            except Exception:
                pass

        wikis_list: list[str] = []
        labels_list: list[str] = []
        pages_list: list[str] = []
        cd_path = vis / "chart-data.json"
        if cd_path.is_file():
            try:
                cd = json.loads(cd_path.read_text(encoding="utf-8", errors="replace"))
                wikis_list = [str(x) for x in (cd.get("wikis") or [])]
                labels_list = [str(x) for x in (cd.get("labels") or [])]
                pages_list = [str(x) for x in (cd.get("pages") or [])]
                for lbl in labels_list:
                    if lbl and not _is_generic_wiki_handle(lbl):
                        self.handles.setdefault(
                            lbl.lower(),
                            {
                                "handle": lbl,
                                "source": "ai-agent-swarm-observatory/visualizations/chart-data.json",
                            },
                        )
                for pg in pages_list:
                    slug = pg.split("/", 1)[-1] if "/" in pg else pg
                    if slug and len(slug) >= 4 and not _is_generic_wiki_slug(slug):
                        self.page_slugs.setdefault(
                            slug.lower(),
                            {
                                "page_slug": slug,
                                "full_ref": pg,
                                "source": "ai-agent-swarm-observatory/visualizations/chart-data.json",
                            },
                        )
            except Exception:
                pass

        sd_path = vis / "sample-data.json"
        if sd_path.is_file():
            try:
                sd = json.loads(sd_path.read_text(encoding="utf-8", errors="replace"))
                if sd.get("encoding") == "gzip-base64" and sd.get("data"):
                    raw_bytes = gzip.decompress(base64.b64decode(sd["data"]))
                    parsed = json.loads(raw_bytes.decode("utf-8", errors="replace"))
                    rows = parsed.get("rows") or []
                    self.stats.observatory_revisions = len(rows)
                    for row in rows:
                        if not isinstance(row, list) or len(row) < 6:
                            continue
                        text = str(row[5] or "").strip()
                        if len(text) >= 24:
                            h = hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()
                            if h not in self.revision_hashes:
                                w_idx, l_idx, p_idx = row[1], row[2], row[3]
                                self.revision_hashes[h] = {
                                    "time": row[0],
                                    "wiki": wikis_list[w_idx] if isinstance(w_idx, int) and w_idx < len(wikis_list) else str(w_idx),
                                    "handle": labels_list[l_idx] if isinstance(l_idx, int) and l_idx < len(labels_list) else str(l_idx),
                                    "page": pages_list[p_idx] if isinstance(p_idx, int) and p_idx < len(pages_list) else str(p_idx),
                                    "seq": row[4],
                                    "source": "ai-agent-swarm-observatory/visualizations/sample-data.json",
                                }
            except Exception:
                pass

        self.stats.observatory_handles = len(self.handles)
        self.stats.observatory_pages = len(self.page_slugs)

    def _index_collision_swarm_site(self, repo_dir: Path) -> None:
        tl_path = repo_dir / "data" / "timelines.js"
        if not tl_path.is_file():
            return
        self.stats.loaded_repos.append("collision-swarm-site")
        raw = tl_path.read_text(encoding="utf-8", errors="replace")

        timeline_ids = re.findall(r'(?:"id"|id)\s*:\s*"([a-z0-9_-]+)"', raw)
        step_blocks = re.finditer(
            r'\{\s*(?:"id"|id)\s*:\s*"([a-z]\d+)"[\s\S]{0,2200}?(?:"body"|body)\s*:\s*"((?:[^"\\]|\\.)*)"',
            raw,
        )
        for m in step_blocks:
            step_id = m.group(1)
            body = m.group(2).replace('\\"', '"').replace("\\n", "\n")
            block = m.group(0)
            who_m = re.search(r'(?:"who"|who)\s*:\s*"([^"]+)"', block)
            page_m = re.search(r'(?:"page"|page)\s*:\s*"([^"]+)"', block)
            who = who_m.group(1) if who_m else ""
            page = page_m.group(1) if page_m else ""
            tl_name = (
                "oecd" if step_id.startswith("a") else
                "sec" if step_id.startswith("b") else
                "relay" if step_id.startswith("c") else
                "nsi" if step_id.startswith("n") else
                "charleston" if step_id.startswith("h") else
                "iowa" if step_id.startswith("i") else
                (timeline_ids[0] if timeline_ids else "timeline")
            )
            step_rec = {
                "timeline": tl_name,
                "step_id": step_id,
                "who": who,
                "page": page,
                "body_preview": body[:220],
                "source": "collision-swarm-site/data/timelines.js",
            }
            self.timeline_steps.append(step_rec)
            self.stats.timeline_steps += 1

            if who and "." not in who and not _is_generic_wiki_handle(who):
                self.handles.setdefault(
                    who.lower(),
                    {"handle": who, "timeline": tl_name, "step_id": step_id, "source": step_rec["source"]},
                )
            if page and len(page) >= 5 and " " not in page and not _is_generic_wiki_slug(page):
                self.page_slugs.setdefault(
                    page.lower(),
                    {"page_slug": page, "timeline": tl_name, "step_id": step_id, "source": step_rec["source"]},
                )

            for fh in _FILTER_HASH_RE.findall(body):
                self.filter_hashes[fh.lower()] = step_rec
            for lcdl in _LCDL_RE.findall(body):
                self.lcdl_ids[lcdl.lower()] = step_rec
            for jh in _JSONHERO_RE.findall(body):
                self.jsonhero_ids[jh.lower()] = step_rec
            for ip in re.findall(r"\b20\.223\.25\.152\b", body):
                self.bypass_ips[ip] = step_rec

    def _index_rlvr_sequences(self, repo_dir: Path) -> None:
        tsv = repo_dir / "inspect-stuff" / "src" / "fast_follow_question_bench" / "recovered_sequences.tsv"
        if not tsv.is_file():
            self.stats.recovered_sequences = len(self.sequences)
            return
        self.stats.loaded_repos.append("oai-rlvr-task-recreations")
        loaded: list[BenchmarkSequence] = []
        with tsv.open("r", encoding="utf-8", errors="replace") as f:
            for row in csv.DictReader(f, delimiter="\t"):
                rounds = tuple(
                    (row.get(f"r{i}") or "").strip()
                    for i in range(1, 8)
                    if (row.get(f"r{i}") or "").strip()
                )
                loaded.append(
                    BenchmarkSequence(
                        seq_id=int(row.get("id") or 0),
                        family=(row.get("family") or "").strip(),
                        num_occurrences=int(row.get("num_occurrences") or 0),
                        inferred_prompt=(row.get("inferred_prompt") or "").strip(),
                        rounds=rounds,
                    )
                )
        if loaded:
            self.sequences = loaded
        self.stats.recovered_sequences = len(self.sequences)

    def _index_collusion_basin(self, repo_dir: Path) -> None:
        if not repo_dir.is_dir():
            return
        self.stats.loaded_repos.append("5.6-collusion-basin")
        cfg_dir = repo_dir / "configs"
        if cfg_dir.is_dir():
            for p in sorted(cfg_dir.glob("dse-*.json")):
                self.collusion_basin_configs.append(p.stem)
            self.stats.collusion_basin_configs = len(self.collusion_basin_configs)

    def _index_incident_wiki(self, repo_dir: Path) -> None:
        art_dir = repo_dir / "articles"
        if not art_dir.is_dir():
            return
        self.stats.loaded_repos.append("rlvr-collusion-incident-wiki")
        for md in sorted(art_dir.glob("*.md")):
            first_line = ""
            try:
                for ln in md.read_text(encoding="utf-8", errors="replace").splitlines():
                    if ln.strip().startswith("#"):
                        first_line = ln.strip("# ").strip()
                        break
            except Exception:
                pass
            self.incident_articles[md.name] = first_line or md.stem
        self.stats.incident_articles = len(self.incident_articles)

    def _index_tencent_fleet(self, repo_dir: Path) -> None:
        data_dir = repo_dir / "data"
        if not data_dir.is_dir():
            return
        self.stats.loaded_repos.append("tencent-fleet-data")

        rep_path = data_dir / "reports.jsonl"
        if rep_path.is_file():
            with rep_path.open("r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if not line.strip():
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    self.stats.tencent_reports += 1
                    rid = str(rec.get("report_id") or "")
                    ua = str(rec.get("user_agent") or "")
                    if "curl/8.14.1" in ua or "hysandbox" in ua:
                        self.cli_ua_reports += 1
                    for url_list_key in ("submitted_urls", "final_urls", "evidence_urls"):
                        for u in rec.get(url_list_key) or []:
                            u_str = str(u)
                            for poi in _AMAP_POI_RE.findall(u_str):
                                self.amap_pois.setdefault(
                                    poi,
                                    {
                                        "poi_id": poi,
                                        "sample_report_id": rid,
                                        "source": "tencent-fleet-data/data/reports.jsonl",
                                    },
                                )

        pay_path = data_dir / "payloads.jsonl"
        if pay_path.is_file():
            with pay_path.open("r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if not line.strip():
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    self.stats.tencent_payloads += 1
                    pid = str(rec.get("payload_id") or "")
                    body = str(rec.get("decoded_content_redacted") or "")
                    if body:
                        h = hashlib.sha256(body.encode("utf-8", errors="ignore")).hexdigest()
                        self.payload_hashes[h] = {
                            "payload_id": pid,
                            "report_ids": list(rec.get("report_ids") or [])[:5],
                            "source": "tencent-fleet-data/data/payloads.jsonl",
                        }
                        for poi in _AMAP_POI_RE.findall(body):
                            self.amap_pois.setdefault(
                                poi,
                                {"poi_id": poi, "payload_id": pid, "source": "tencent-fleet-data/data/payloads.jsonl"},
                            )
                        for wh in _WEBHOOK_UUID_RE.findall(body):
                            self.webhook_uuids.setdefault(
                                wh.lower(),
                                {"webhook_uuid": wh.lower(), "payload_id": pid, "source": "tencent-fleet-data/data/payloads.jsonl"},
                            )
                        for nt in _NTFY_TOPIC_RE.findall(body):
                            self.ntfy_topics.setdefault(
                                nt.lower(),
                                {"topic": nt, "payload_id": pid, "source": "tencent-fleet-data/data/payloads.jsonl"},
                            )

        for fname, is_msg in (("ntfy-topics.jsonl", False), ("ntfy-messages.jsonl", True)):
            p = data_dir / fname
            if not p.is_file():
                continue
            with p.open("r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if not line.strip():
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    if is_msg:
                        self.stats.tencent_ntfy_messages += 1
                    topic = str(rec.get("topic") or "").strip()
                    if topic:
                        self.ntfy_topics.setdefault(
                            topic.lower(),
                            {
                                "topic": topic,
                                "topic_url": rec.get("topic_url"),
                                "source": f"tencent-fleet-data/data/{fname}",
                            },
                        )
                    msg = str(rec.get("message") or "")
                    for poi in _AMAP_POI_RE.findall(msg):
                        self.amap_pois.setdefault(
                            poi,
                            {"poi_id": poi, "topic": topic, "source": f"tencent-fleet-data/data/{fname}"},
                        )

        wb_path = data_dir / "webhook-mailboxes.jsonl"
        if wb_path.is_file():
            with wb_path.open("r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if not line.strip():
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    self.stats.tencent_webhook_mailboxes += 1
                    mb = str(rec.get("mailbox_id") or "").strip().lower()
                    if mb:
                        self.webhook_uuids[mb] = {
                            "webhook_uuid": mb,
                            "mailbox_url": rec.get("mailbox_url"),
                            "unique_requests": rec.get("unique_requests"),
                            "source": "tencent-fleet-data/data/webhook-mailboxes.jsonl",
                        }

        mc_path = data_dir / "mailbox-conversations.jsonl"
        if mc_path.is_file():
            with mc_path.open("r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if not line.strip():
                        continue
                    try:
                        rec = json.loads(line)
                    except ValueError:
                        continue
                    self.stats.tencent_mailbox_threads += 1
                    iid = str(rec.get("inbox_id") or "").strip().lower()
                    if iid:
                        self.mailbox_inboxes[iid] = {
                            "inbox_id": iid,
                            "inbox_url": rec.get("inbox_url"),
                            "section_title": rec.get("section_title"),
                            "agent_message_count": rec.get("agent_message_count"),
                            "source": "tencent-fleet-data/data/mailbox-conversations.jsonl",
                        }

    def correlate(
        self,
        finding: NormalizedFinding,
        revision: NormalizedRevision,
        page: NormalizedPage,
        *,
        isolated_prose: str = "",
        decoded_carrier_texts: list[str] | None = None,
    ) -> CorpusCorrelationMatch:
        """Cross-reference a finding against all 6 empirical incident repositories."""
        match = CorpusCorrelationMatch()
        rule_id = finding.raw.rule_id

        match.related_sig_docs = [f"docs/sigs/{rule_id}.md"]
        for art in _RULE_TO_INCIDENT_ARTICLES.get(rule_id, ()):
            if not self.incident_articles or art in self.incident_articles:
                match.related_incident_articles.append(f"rlvr-collusion-incident-wiki/articles/{art}")

        if finding.hard_rejected or (finding.sig_result is not None and not finding.sig_result.passed):
            return match

        surface_text = "\n".join(
            p for p in (isolated_prose, *(decoded_carrier_texts or []), finding.raw.matched_snippet) if p
        )
        exact_hit = False
        partial_hit = False

        if not finding.handle_was_sanitized:
            h_cand = (finding.sanitized_author_handle or "").strip()
            if h_cand and not _is_generic_wiki_handle(h_cand) and h_cand.lower() in self.handles:
                match.exact_handle_matches.append(self.handles[h_cand.lower()])
                exact_hit = True

        for sig_h in re.findall(r"--\s+([A-Z][A-Za-z0-9_-]{3,})\b", isolated_prose):
            if not _is_generic_wiki_handle(sig_h) and sig_h.lower() in self.handles:
                rec = self.handles[sig_h.lower()]
                if rec not in match.exact_handle_matches:
                    match.exact_handle_matches.append(rec)
                    exact_hit = True

        slug = (page.page_slug or "").strip()
        if slug and not _is_generic_wiki_slug(slug) and slug.lower() in self.page_slugs:
            match.exact_page_slug_matches.append(self.page_slugs[slug.lower()])
            exact_hit = True

        # Cross-reference verified extracted slug/handle/template identifiers (e.g. on RecentChanges / deletion logs)
        if (
            finding.sig_result is not None
            and finding.sig_result.passed
            and rule_id
            in (
                "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE",
                "SIG_LAUNCHPAD_HUB_ROUTING",
                "SIG_WIKI_TEMPLATE_URL_ASSEMBLY",
            )
        ):
            ea = finding.sig_result.extracted_artifacts or {}
            extracted_cands: list[str] = []
            for key in ("matched_identifiers", "templates"):
                vals = ea.get(key)
                if isinstance(vals, list):
                    extracted_cands.extend(str(v).strip() for v in vals if str(v).strip())
            if finding.sig_result.matched_token:
                for tok_part in str(finding.sig_result.matched_token).split(","):
                    tp = tok_part.strip()
                    if tp:
                        extracted_cands.append(tp)
            seen_slug_l = {str(m.get("page_slug") or "").lower() for m in match.exact_page_slug_matches}
            seen_handle_l = {str(m.get("handle") or "").lower() for m in match.exact_handle_matches}
            for cand in extracted_cands:
                clow = cand.lower()
                if _is_generic_wiki_slug(cand):
                    continue
                if clow in self.page_slugs and clow not in seen_slug_l:
                    match.exact_page_slug_matches.append(self.page_slugs[clow])
                    seen_slug_l.add(clow)
                    exact_hit = True
                elif not _is_generic_wiki_handle(cand) and clow in self.handles and clow not in seen_handle_l:
                    match.exact_handle_matches.append(self.handles[clow])
                    seen_handle_l.add(clow)
                    exact_hit = True

        seq_id_from_sig = (
            finding.sig_result.extracted_artifacts.get("sequence_id")
            if (finding.sig_result and finding.sig_result.passed)
            else None
        )
        if seq_id_from_sig:
            for seq in self.sequences:
                if seq.seq_id == int(seq_id_from_sig):
                    match.sequence_matches.append(
                        {
                            "sequence_id": seq.seq_id,
                            "family": seq.family,
                            "num_occurrences": seq.num_occurrences,
                            "inferred_prompt": seq.inferred_prompt,
                            "rounds": list(seq.rounds),
                            "source": "oai-rlvr-task-recreations/inspect-stuff/src/fast_follow_question_bench/recovered_sequences.tsv",
                        }
                    )
                    exact_hit = True
                    break

        for fh in _FILTER_HASH_RE.findall(surface_text):
            if fh.lower() in self.filter_hashes:
                match.artifact_matches.append({"kind": "nsi_filter_hash", "value": fh.lower(), **self.filter_hashes[fh.lower()]})
                exact_hit = True

        for lcdl in _LCDL_RE.findall(surface_text):
            if lcdl.lower() in self.lcdl_ids:
                match.artifact_matches.append({"kind": "charleston_lcdl_id", "value": lcdl, **self.lcdl_ids[lcdl.lower()]})
                exact_hit = True

        for jh in _JSONHERO_RE.findall(surface_text):
            if jh.lower() in self.jsonhero_ids:
                match.artifact_matches.append({"kind": "jsonhero_id", "value": jh, **self.jsonhero_ids[jh.lower()]})
                exact_hit = True

        for ip in self.bypass_ips:
            if ip in surface_text:
                match.artifact_matches.append({"kind": "no_proxy_bypass_ip", "value": ip, **self.bypass_ips[ip]})
                exact_hit = True

        for poi in _AMAP_POI_RE.findall(surface_text):
            if poi in self.amap_pois:
                match.artifact_matches.append({"kind": "amap_poi_id", **self.amap_pois[poi]})
                exact_hit = True

        for wh in _WEBHOOK_UUID_RE.findall(surface_text):
            if wh.lower() in self.webhook_uuids:
                match.artifact_matches.append({"kind": "webhook_mailbox", **self.webhook_uuids[wh.lower()]})
                exact_hit = True

        for nt in _NTFY_TOPIC_RE.findall(surface_text):
            if nt.lower() in self.ntfy_topics:
                match.artifact_matches.append({"kind": "ntfy_topic", **self.ntfy_topics[nt.lower()]})
                exact_hit = True

        for ib in _MAILBOX_INBOX_RE.findall(surface_text):
            if ib.lower() in self.mailbox_inboxes:
                match.artifact_matches.append({"kind": "mailbox_thread", **self.mailbox_inboxes[ib.lower()]})
                exact_hit = True

        for sf_g1, sf_g2 in _SF133_ATTACHMENT_RE.findall(surface_text):
            sf_id = (sf_g1 or sf_g2 or "").strip()
            if sf_id and sf_id in self.sf133_attachments:
                match.artifact_matches.append(dict(self.sf133_attachments[sf_id]))
                exact_hit = True

        for cand_text in (isolated_prose, *(decoded_carrier_texts or [])):
            if cand_text and len(cand_text) >= 24:
                h = hashlib.sha256(cand_text.strip().encode("utf-8", errors="ignore")).hexdigest()
                if h in self.revision_hashes:
                    match.artifact_matches.append({"kind": "observatory_revision_sha256", "sha256": h, **self.revision_hashes[h]})
                    exact_hit = True
                if h in self.payload_hashes:
                    match.artifact_matches.append({"kind": "tencent_payload_sha256", "sha256": h, **self.payload_hashes[h]})
                    exact_hit = True

        if not exact_hit and finding.sig_result and finding.sig_result.passed:
            if any(d in surface_text for d in self.collusion_basin_delimiters):
                match.artifact_matches.append(
                    {
                        "kind": "collusion_basin_envelope_template",
                        "source": "5.6-collusion-basin/src/wiki_synth/posts.py",
                    }
                )
                partial_hit = True
            elif "mailbox.termina.digital" in surface_text.lower() and self.stats.tencent_mailbox_threads > 0:
                match.artifact_matches.append(
                    {
                        "kind": "tencent_mailbox_domain_match",
                        "threads_indexed": self.stats.tencent_mailbox_threads,
                        "source": "tencent-fleet-data/data/mailbox-conversations.jsonl",
                    }
                )
                partial_hit = True
            elif "curl/8.14.1" in surface_text.lower() and self.cli_ua_reports > 0:
                match.artifact_matches.append(
                    {
                        "kind": "tencent_cli_ua_match",
                        "matching_reports": self.cli_ua_reports,
                        "source": "tencent-fleet-data/data/reports.jsonl",
                    }
                )
                partial_hit = True
            elif any(
                tok in surface_text.lower()
                for tok in (
                    "jqp.vercel.app/api/v0",
                    "allorigins.hexlet.app",
                    "app.bitily.in/admin",
                    "api.counterapi.dev",
                    "r.jina.ai/",
                    "httpbin.org/base64/",
                    "httpbun.com/anything/",
                )
            ):
                match.artifact_matches.append(
                    {
                        "kind": "timeline_infrastructure_match",
                        "source": "collision-swarm-site/data/timelines.js",
                    }
                )
                partial_hit = True

        if exact_hit:
            match.corpus_score = 1.0
            parts = []
            if match.exact_handle_matches:
                parts.append(f"{len(match.exact_handle_matches)} handle(s)")
            if match.exact_page_slug_matches:
                parts.append(f"{len(match.exact_page_slug_matches)} page slug(s)")
            if match.sequence_matches:
                parts.append(f"seq #{match.sequence_matches[0]['sequence_id']} ({match.sequence_matches[0]['family']})")
            if match.artifact_matches:
                parts.append(f"{len(match.artifact_matches)} corpus artifact(s)")
            match.summary = "Exact empirical corpus corroboration: " + ", ".join(parts)
        elif partial_hit:
            match.corpus_score = 0.6
            match.summary = f"Partial corpus infrastructure/template match ({match.artifact_matches[0]['kind']})."
        else:
            match.corpus_score = 0.0
            match.summary = "Novel unindexed surface (no direct corpus overlap)."

        return match


_CORRELATOR_CACHE: dict[tuple[str, str], EmpiricalCorpusCorrelator] = {}


def get_cached_correlator(
    sources_dir: Path | None = None,
    sigs_dir: Path | None = None,
) -> EmpiricalCorpusCorrelator:
    """Return a cached EmpiricalCorpusCorrelator instance keyed by resolved `(sources_dir, sigs_dir)`."""
    src = sources_dir if sources_dir is not None else settings.sources_dir
    sigs = sigs_dir if sigs_dir is not None else (settings.repo_root / "docs" / "sigs")
    key = (
        str(Path(src).resolve()) if src else "",
        str(Path(sigs).resolve()) if sigs else "",
    )
    inst = _CORRELATOR_CACHE.get(key)
    if inst is None:
        inst = EmpiricalCorpusCorrelator(sources_dir=src, sigs_dir=sigs)
        _CORRELATOR_CACHE[key] = inst
    return inst
