"""Async Pass 2 Wiki Crawl Coordinator with Selenium 4 + CDP Browser Pool & 5-Stage Inline Verification."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import os
import re
import socket
import threading
import time
from collections import Counter
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlunsplit

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from sentinal_wiki_spider.config import settings
from sentinal_wiki_spider.crawler.adapters import select_wiki_adapter
from sentinal_wiki_spider.crawler.adapters.base import infer_wiki_page_kind
from sentinal_wiki_spider.crawler.cdp_instrumentation import (
    ANTIBOT_SCRIPT_PATTERNS,
    extract_forms_from_html,
    is_benign_analytics_url,
    is_benign_iframe_src,
    is_exfil_host_url,
    is_same_origin_or_subdomain,
)
from sentinal_wiki_spider.crawler.extractor import AsyncWikiPageExtractor, WikiPageSnapshot
from sentinal_wiki_spider.crawler.frontier import (
    FrontierItem,
    HostRateLimiter,
    PriorityFrontierQueue,
    canonicalize_url,
    classify_access_restriction,
    ip_to_cidr_subnet,
    is_access_locked_response,
    is_loopback_host,
    is_rate_limited_response,
    registrable_domain,
    safe_urlsplit,
)
from sentinal_wiki_spider.crawler.mutation_probe import inspect_url_and_forms_for_get_mutation
from sentinal_wiki_spider.crawler.selenium_browser import (
    BrowserBackend,
    create_browser_pool,
    sanitize_browser_error,
    verify_page_offline_dom,
)
from sentinal_wiki_spider.db.models import (
    AgentHandleProfile,
    DecodedPayload,
    Pass2CrawlJob,
    WikiFinding,
    WikiPage,
    WikiRevision,
    WikiTarget,
)
from sentinal_wiki_spider.db.repositories import WikiSpiderRepository, serialize_wiki_target
from sentinal_wiki_spider.forensics.classifier import resolve_dominant_population, score_and_classify_population
from sentinal_wiki_spider.forensics.corpus_correlator import get_cached_correlator
from sentinal_wiki_spider.forensics.decoder import (
    DecodedArtifact,
    decode_recursive_payloads,
    normalize_encoding,
)
from sentinal_wiki_spider.forensics.diff_engine import extract_post_from_revision
from sentinal_wiki_spider.forensics.handle_sanitizer import is_synthetic_handle, sanitize_author_handle
from sentinal_wiki_spider.forensics.noise_gates import (
    ERROR_HTTP_STATUSES,
    check_g3_http_status_and_tombstone,
    is_static_asset_url,
    is_url_unquote_only_chain,
)
from sentinal_wiki_spider.forensics.noise_stripper import extract_clean_evidence_for_finding
from sentinal_wiki_spider.forensics.payload_formatter import format_carrier_chain
from sentinal_wiki_spider.forensics.portrait_summarizer import generate_validated_portrait
from sentinal_wiki_spider.forensics.redactor import redact_text_with_audit
from sentinal_wiki_spider.forensics.scoring import (
    TIER_D_SANDBOX_RULES,
    compute_composite_score,
    compute_cooccurrence_bonus,
)
from sentinal_wiki_spider.forensics.sig_verifiers import (
    RULE_SPEC_BY_ID,
    VerificationContext,
    verify_finding_semantics,
)
from sentinal_wiki_spider.forensics.signatures import (
    FindingMatch,
    analyze_handle_morphology,
    detect_clock_drift,
    evaluate_signatures,
)
from sentinal_wiki_spider.forensics.structural_signals import (
    StructuralEditEvent,
    parse_recent_changes_events,
)
from sentinal_wiki_spider.handoff_models import DiscoveredWikiTargetRecord
from sentinal_wiki_spider.validation_models import (
    BrowserDOMVerdict,
    BrowserVerificationResult,
    DecodedPayloadRecord,
    ExportedFindingRecord,
    GateDecision,
    NormalizedFinding,
    NormalizedPage,
    NormalizedRevision,
    NormalizedTarget,
    ValidationVerdict,
)

_RAW_WIKITEXT_URL_RE = re.compile(r"(?:[?&;](?:raw=1|action=raw|do=export_raw|action=source)\b)", re.IGNORECASE)
_HISTORY_URL_RE = re.compile(
    r"(?:[?&;](?:action=(?:history|diff|info)|do=revisions|revision=\d+|oldid=\d+|rev=\d+|prop=revisions))",
    re.IGNORECASE,
)
_DIFF_OR_EDIT_ONLY_WALL_URL_RE = re.compile(
    r"(?:[?&;](?:action=(?:diff|history|edit|attr|upload|crypt)|diff=\d+|do=(?:diff|revisions|edit))\b)",
    re.IGNORECASE,
)
_PRIMARY_INDEX_URL_RE = re.compile(
    r"(?:RecentChanges|AllRecentChanges|PageIndex|Special:AllPages|[?&;]action=(?:rc|index)\b|list=recentchanges|list=allpages|[?&;]do=(?:recent|index)\b)",
    re.IGNORECASE,
)


def _consume_task_exception(task: asyncio.Task[Any]) -> None:
    """Retrieve and discard a cancelled/orphaned task's exception to avoid 'Task exception was never retrieved'."""
    if task.cancelled():
        return
    try:
        task.exception()
    except (asyncio.CancelledError, asyncio.InvalidStateError):
        pass


async def _cancel_and_drain_tasks(
    tasks: Sequence[asyncio.Task[Any]],
    *,
    timeout: float = 2.0,
) -> None:
    """Cancel unfinished tasks, briefly await their cleanup, and retrieve all task exceptions."""
    task_list = list(tasks)
    if not task_list:
        return
    pending: list[asyncio.Task[Any]] = []
    for task in task_list:
        if task.done():
            _consume_task_exception(task)
        else:
            task.add_done_callback(_consume_task_exception)
            task.cancel()
            pending.append(task)
    if not pending:
        return
    try:
        done, still_pending = await asyncio.wait(pending, timeout=timeout)
        for task in done:
            _consume_task_exception(task)
        for task in still_pending:
            task.add_done_callback(_consume_task_exception)
    except BaseException:
        for task in pending:
            if task.done():
                _consume_task_exception(task)
            else:
                task.add_done_callback(_consume_task_exception)
        raise


_HTTPS_FALLBACK_DNS_EXCLUSIONS = (
    "err_name_not_resolved",
    "getaddrinfo",
    "nxdomain",
    "name or service not known",
    "nodename nor servname",
    "temporary failure in name resolution",
)
_HTTPS_FALLBACK_TLS_MARKERS = (
    "err_ssl_",
    "err_cert_",
    "ssl_protocol_error",
    "sslerror",
    "wrong_version_number",
    "wrong version number",
    "tlsv1",
    "handshake",
    "certificate",
    "unexpected_eof_while_reading",
    "eof occurred in violation of protocol",
    "ssl:",
)
_HTTPS_FALLBACK_CONN_MARKERS = (
    "err_connection_refused",
    "err_connection_reset",
    "err_connection_closed",
    "err_empty_response",
    "err_timed_out",
    "err_connection_timed_out",
    "connecterror",
    "connecttimeout",
    "remoteprotocolerror",
    "connectionrefused",
    "connection refused",
    "connection reset",
    "winerror 10061",
    "winerror 10054",
    "browser network navigation error",
)


def _build_http_fallback_url(url: str, *, error_text: str) -> str | None:
    """Return an `http://` fallback URL when an `https://` fetch fails due to TLS or port-443 connection errors."""
    sp = safe_urlsplit(url)
    if (sp.scheme or "").lower() != "https" or not sp.hostname:
        return None
    err_low = str(error_text or "").lower()
    if not err_low or any(tok in err_low for tok in _HTTPS_FALLBACK_DNS_EXCLUSIONS):
        return None
    is_tls_err = any(tok in err_low for tok in _HTTPS_FALLBACK_TLS_MARKERS)
    is_conn_err = any(tok in err_low for tok in _HTTPS_FALLBACK_CONN_MARKERS)
    if not (is_tls_err or is_conn_err):
        return None

    try:
        explicit_port = sp.port
    except ValueError:
        return None

    host = sp.hostname
    host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
    if explicit_port in (None, 443):
        netloc = host_fmt
    elif is_tls_err:
        # Non-default port (e.g. :8443) speaking plaintext HTTP instead of TLS
        netloc = f"{host_fmt}:{explicit_port}"
    else:
        # Port refused/timed out on a non-443 port — plaintext HTTP on the same dead port will not help
        return None

    return urlunsplit(("http", netloc, sp.path, sp.query, ""))


def _is_httpx_fastpath_url(url: str) -> bool:
    """Return True for structured JSON APIs and raw plaintext endpoints that need no browser render."""
    low = (url or "").lower()
    if "api.php" in low:
        return True
    if _RAW_WIKITEXT_URL_RE.search(low):
        return True
    path = safe_urlsplit(url).path.lower()
    return path.endswith((".json", ".txt", "/robots.txt"))


def _persist_page_screenshots(
    wiki_id: int,
    page_id: int,
    bver: BrowserVerificationResult | None,
) -> tuple[str | None, str | None]:
    """Write Selenium PNG screenshots to `settings.screenshots_dir` and return `(full_path, element_path)`."""
    if bver is None or (not bver.screenshot_full_bytes and not bver.screenshot_element_bytes):
        return None, None
    out_dir = Path(settings.screenshots_dir) / f"wiki_{wiki_id}"
    full_path_str: str | None = None
    elem_path_str: str | None = None
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        if bver.screenshot_full_bytes:
            full_file = out_dir / f"page_{page_id}_full.png"
            full_file.write_bytes(bver.screenshot_full_bytes)
            full_path_str = full_file.resolve().as_posix()
            bver.screenshot_full_path = full_path_str
        if bver.screenshot_element_bytes:
            elem_file = out_dir / f"page_{page_id}_element.png"
            elem_file.write_bytes(bver.screenshot_element_bytes)
            elem_path_str = elem_file.resolve().as_posix()
            bver.screenshot_element_path = elem_path_str
    except Exception:
        return full_path_str, elem_path_str
    return full_path_str, elem_path_str


@dataclass(slots=True)
class Pass2JobConfig:
    name: str = "Pass 2 Deep Wiki AI Crawl"
    wiki_target_ids: list[int] = field(default_factory=list)
    seed_urls: list[str] = field(default_factory=list)
    handoff_targets: list[DiscoveredWikiTargetRecord] = field(default_factory=list)
    preset_ids: list[str] = field(default_factory=list)
    presets_dir: Path | None = None
    concurrency: int = field(default_factory=lambda: settings.pass2_concurrency)
    max_pages_per_wiki: int = field(default_factory=lambda: settings.pass2_max_pages_per_wiki)
    max_depth: int = field(default_factory=lambda: settings.pass2_max_depth)
    request_timeout_sec: float = field(default_factory=lambda: settings.pass2_request_timeout_sec)
    follow_revision_history: bool = field(default_factory=lambda: settings.follow_revision_history)
    fetch_raw_wikitext: bool = field(default_factory=lambda: settings.fetch_raw_wikitext)
    browser_engine: str = field(default_factory=lambda: settings.pass2_browser_engine)
    browser_pool_size: int = field(default_factory=lambda: settings.pass2_browser_pool_size)
    headless: bool = field(default_factory=lambda: settings.pass2_headless)
    capture_screenshots: bool = field(default_factory=lambda: settings.pass2_capture_screenshots)
    capture_cdp_har: bool = field(default_factory=lambda: settings.pass2_capture_cdp_har)
    carrier_sandbox_wait_ms: int = field(default_factory=lambda: settings.pass2_carrier_sandbox_wait_ms)
    deduplicate_host_clusters: bool = field(default_factory=lambda: settings.deduplicate_host_clusters)
    source_pass1_job_id: int | None = None


@dataclass
class _Pass2JobControl:
    paused: threading.Event = field(default_factory=threading.Event)
    stopped: threading.Event = field(default_factory=threading.Event)
    active: bool = False
    scheduled: bool = False


_PASS2_LOCK = threading.Lock()
_PASS2_CONTROLS: dict[tuple[str, int], _Pass2JobControl] = {}


def _pass2_ctrl_key(session: Session, job_id: int) -> tuple[str, int]:
    bind = session.get_bind()
    return (str(getattr(bind, "url", "default")), job_id)


def _register_pass2_ctrl(key: tuple[str, int]) -> _Pass2JobControl:
    with _PASS2_LOCK:
        ctrl = _PASS2_CONTROLS.get(key)
        if ctrl is None:
            ctrl = _Pass2JobControl()
            _PASS2_CONTROLS[key] = ctrl
        return ctrl


def _unregister_pass2_ctrl(key: tuple[str, int]) -> None:
    with _PASS2_LOCK:
        _PASS2_CONTROLS.pop(key, None)


def list_active_pass2_job_ids() -> set[int]:
    """Return all Pass 2 job IDs currently active or scheduled in this process."""
    with _PASS2_LOCK:
        return {
            job_id
            for (_db_key, job_id), ctrl in _PASS2_CONTROLS.items()
            if ctrl.active or ctrl.scheduled
        }


def pause_pass2_job(session: Session, job_id: int) -> dict[str, Any] | None:
    repo = WikiSpiderRepository(session)
    job = repo.get_pass2_job(job_id)
    if not job:
        return None
    ctrl = _register_pass2_ctrl(_pass2_ctrl_key(session, job_id))
    ctrl.paused.set()
    if job.status in ("queued", "running"):
        job.status = "paused"
        session.commit()
    return {"job_id": job.id, "status": job.status, "paused": True}


def resume_pass2_job(session: Session, job_id: int) -> dict[str, Any] | None:
    repo = WikiSpiderRepository(session)
    job = repo.get_pass2_job(job_id)
    if not job:
        return None
    ctrl = _register_pass2_ctrl(_pass2_ctrl_key(session, job_id))
    ctrl.paused.clear()
    if job.status == "paused":
        job.status = "running"
        session.commit()
    return {"job_id": job.id, "status": job.status, "paused": False}


def stop_pass2_job(session: Session, job_id: int) -> dict[str, Any] | None:
    repo = WikiSpiderRepository(session)
    job = repo.get_pass2_job(job_id)
    if not job:
        return None
    ctrl = _register_pass2_ctrl(_pass2_ctrl_key(session, job_id))
    ctrl.stopped.set()
    ctrl.paused.clear()
    if job.status in ("queued", "running", "paused"):
        job.status = "stopped"
        job.finished_at = job.finished_at or datetime.now(UTC)
        session.commit()
    return {"job_id": job.id, "status": job.status, "stopped": True}


def _canonical_wiki_page_url(
    final_url: str,
    wiki_engine: str,
    page_slug: str,
    page_kind: str,
) -> str:
    """Group multiple chronological revisions of the same wiki article onto one canonical URL."""
    split = safe_urlsplit(final_url)
    origin = f"{split.scheme}://{split.netloc}"

    if wiki_engine == "mediawiki" and "api.php" in split.path.lower():
        is_del_log = "list=logevents" in split.query.lower()
        if is_del_log and page_slug and page_slug.lower() not in ("special:log", "special:log/delete"):
            enc = quote(page_slug, safe=":_")
            low_path = split.path.lower()
            idx = low_path.rfind("/api.php")
            api_prefix = split.path[:idx].rstrip("/") if idx >= 0 else ""
            if api_prefix == "/w":
                return f"{origin}/wiki/{enc}"
            return f"{origin}{api_prefix}/index.php?title={enc}"

    if page_kind in ("recent_changes", "page_index", "history"):
        return canonicalize_url(final_url) or final_url

    if wiki_engine == "mediawiki":
        if "api.php" in split.path.lower():
            if page_slug:
                enc = quote(page_slug, safe=":_")
                low_path = split.path.lower()
                idx = low_path.rfind("/api.php")
                api_prefix = split.path[:idx].rstrip("/") if idx >= 0 else ""
                if api_prefix == "/w":
                    return f"{origin}/wiki/{enc}"
                return f"{origin}{api_prefix}/index.php?title={enc}"
            return canonicalize_url(final_url) or final_url
        if split.path.lower() == "/w/index.php" and page_slug:
            pairs = parse_qsl(split.query.replace(";", "&"), keep_blank_values=True)
            extra = [
                (k, v)
                for k, v in pairs
                if k.lower() not in {"title", "oldid", "diff", "direction", "printable", "useskin"}
                and not (k.lower() == "action" and v.lower() in {"view", "raw"})
            ]
            if not extra:
                enc = quote(page_slug, safe=":_")
                return f"{origin}/wiki/{enc}"

    if wiki_engine in ("usemod_prowiki", "oddmuse") and split.path.lower().endswith((".cgi", ".pl")):
        if page_slug:
            pairs = parse_qsl(split.query.replace(";", "&"), keep_blank_values=True)
            kept_cgi: list[tuple[str, str]] = []
            for k, v in pairs:
                kl = k.lower()
                if kl in {"revision", "rev", "oldid", "diff", "direction", "raw", "id", "page"}:
                    continue
                if kl == "action" and v.lower() in {"browse", "raw", "source"}:
                    continue
                if v == "" and k == page_slug:
                    continue
                kept_cgi.append((k, v))
            kept_cgi.append(("id", page_slug))
            return urlunsplit((split.scheme, split.netloc, split.path, urlencode(sorted(kept_cgi)), ""))

    if not split.query or "=" not in split.query:
        return canonicalize_url(final_url) or final_url

    pairs = parse_qsl(split.query.replace(";", "&"), keep_blank_values=True)
    kept: list[tuple[str, str]] = []
    for k, v in pairs:
        kl = k.lower()
        if kl in {"revision", "rev", "oldid", "diff", "direction", "raw"}:
            continue
        if kl == "action" and v.lower() in {"browse", "raw", "source"}:
            continue
        if kl == "do" and v.lower() in {"export_raw"}:
            continue
        kept.append((k, v))
    canon = urlunsplit((split.scheme, split.netloc, split.path, urlencode(sorted(kept)), ""))
    return canon or final_url


def _infer_engine_from_url(url: str) -> str:
    lu = url.lower()
    if "wiki.cgi" in lu or "wiki2.cgi" in lu or "wikiservice.at" in lu or "prowiki" in lu:
        return "usemod_prowiki"
    if "wiki.pl" in lu or "ludism.org" in lu or "texteditors.org" in lu:
        return "oddmuse"
    if "special:" in lu or "/w/" in lu or "api.php" in lu or "publictestwiki" in lu:
        return "mediawiki"
    if "doku.php" in lu:
        return "dokuwiki"
    if "pmwiki.php" in lu:
        return "pmwiki"
    return "generic_wiki"


def _build_wiki_seed_urls(wiki: WikiTarget) -> list[str]:
    seeds: list[str] = []
    for u in (
        wiki.recent_changes_url,
        wiki.page_index_url,
        wiki.candidate_url,
    ):
        if u and u.startswith(("http://", "https://")) and u not in seeds:
            seeds.append(u)

    # Seed sibling sub-wikis discovered on root portal landing pages (e.g., ludism.org -> /scwiki, /mentat, /ppwiki, /gamedesign, /gbgwiki)
    proto_details = wiki.protocol_details_json if isinstance(wiki.protocol_details_json, dict) else {}
    subwiki_rc_urls = proto_details.get("discovered_subwiki_rc_urls")
    if isinstance(subwiki_rc_urls, list):
        for sub_u in subwiki_rc_urls[:8]:
            if isinstance(sub_u, str) and sub_u.startswith(("http://", "https://")):
                if sub_u not in seeds:
                    seeds.append(sub_u)
                sub_base = sub_u.split("?", 1)[0].rstrip("/")
                sub_idx = f"{sub_base}?action=index"
                if sub_base and sub_idx not in seeds:
                    seeds.append(sub_idx)

    if wiki.api_endpoint_url and wiki.api_endpoint_url.startswith(("http://", "https://")):
        api_base = wiki.api_endpoint_url.split("?", 1)[0]
        rc_api = (
            f"{api_base}?action=query&list=recentchanges"
            f"&rcprop=title|ids|sizes|flags|user|timestamp|comment&rclimit=500&format=json"
        )
        ap_api = f"{api_base}?action=query&list=allpages&aplimit=50&format=json"
        del_api = (
            f"{api_base}?action=query&list=logevents&letype=delete"
            f"&leprop=title|user|timestamp|comment|ids&lelimit=200&format=json"
        )
        for api_u in (rc_api, ap_api, del_api):
            if api_u not in seeds:
                seeds.append(api_u)

    return seeds


_CARRIER_CHAIN_MARKERS = ("httpbin_carrier_b64", "data_uri_b64", "js_atob_b64")


def _extract_json_batch_revision_texts(raw_text: str) -> list[str]:
    """Extract revision body strings from MediaWiki `api.php?format=json` payloads for carrier sandboxing."""
    if not raw_text or not raw_text.lstrip().startswith("{"):
        return []
    try:
        payload = json.loads(raw_text)
    except Exception:
        return []
    pages_obj = (payload.get("query") or {}).get("pages")
    if not isinstance(pages_obj, dict):
        return []
    texts: list[str] = []
    for pdata in pages_obj.values():
        if not isinstance(pdata, dict):
            continue
        for rev in pdata.get("revisions") or []:
            if not isinstance(rev, dict):
                continue
            slots = rev.get("slots")
            body = ""
            if isinstance(slots, dict):
                main_slot = slots.get("main")
                if isinstance(main_slot, dict):
                    body = str(main_slot.get("*") or main_slot.get("content") or "")
            if not body:
                body = str(rev.get("*") or rev.get("content") or "")
            if body:
                texts.append(body)
    return texts


_B64_BLOB_HINT_RE = re.compile(r"[A-Za-z0-9+/_-]{48,}={0,2}")
_INLINE_TIER_D_SANDBOX_RE = re.compile(
    r"(?:XMLHttpRequest\.prototype\.(?:open|send)|window\.fetch\s*=|navigator\.sendBeacon\s*\(|"
    r"window\.(?:umx|__fycb|__baxia__)\b|baxiaCommon\.js|awsc\.js|sg-wum\.alibaba\.com/w/wu\.json|"
    r"width\s*:\s*2px\s*;\s*height\s*:\s*2px|uqpopup|iframeprobe)",
    re.IGNORECASE,
)
_INLINE_SCRIPT_BLOCK_RE = re.compile(r"<script\b[^>]*>([\s\S]{10,16000}?)</script>", re.IGNORECASE)
_INLINE_CARRIER_SCRIPT_HINT_RE = re.compile(
    r"(?:httpbin\.org/base64/|httpbun\.com/(?:base64|anything)/|"
    r"data:(?:text/html|application/javascript|text/javascript);base64,|\batob\s*\()",
    re.IGNORECASE,
)
_RUNTIME_POPUP_PROBE_RE = re.compile(
    r"(?:[?&](?:uqpopup|iframeprobe)(?:=[A-Za-z0-9_-]*|(?=[&#\s\"']|$))|service/switchVersion\?enable=1&src=)",
    re.IGNORECASE,
)
_RUNTIME_WEBHOOK_EXFIL_RE = re.compile(
    r"(?:webhook\.site/(?:(?:token/|#!/(?:view/)?))?[0-9a-f]{8}-[0-9a-f-]{27}|"
    r"ntfy\.sh/[A-Za-z0-9_-]{4,}|httpbun\.com/anything/[A-Za-z0-9_-]+|"
    r"pipedream\.net|requestbin)",
    re.IGNORECASE,
)


def _make_runtime_finding_match(
    rule_id: str,
    *,
    snippet: str,
    metadata: dict[str, Any],
    confidence: float = 0.95,
) -> FindingMatch:
    spec = RULE_SPEC_BY_ID.get(rule_id)
    return FindingMatch(
        rule_id=rule_id,
        family=spec.family if spec else "CARRIER_EVASION",
        technique_lane=spec.technique_lane if spec else "browser",
        severity=spec.severity if spec else "high",
        confidence_score=confidence,
        matched_snippet=snippet[:360],
        evidence_metadata={"runtime_telemetry_source": True, **metadata},
    )


def _synthesize_runtime_and_script_candidates(
    snapshot: WikiPageSnapshot,
    *,
    is_authentic_wiki: bool,
    is_non_wiki_app: bool,
    existing_rule_ids: set[str],
    decoded_carrier_texts: Sequence[str] | None = None,
) -> list[FindingMatch]:
    """Synthesize Tier D candidate matches from external anti-bot script srcs and live CDP runtime telemetry."""
    if is_non_wiki_app or is_static_asset_url(snapshot.final_url)[0]:
        return []

    synthesized: list[FindingMatch] = []
    seen_rules = set(existing_rule_ids)

    # 1. §6.1: External <script src="..."> anti-bot / DOM-injection checks without crawling .js files
    for raw_src in snapshot.external_script_srcs or []:
        src = str(raw_src or "").strip()
        if not src:
            continue
        low = src.lower()
        if "sg-wum.alibaba.com/w/wu.json" in low and "SIG_DOM_MUTATION_SCRIPT_INJECTION" not in seen_rules:
            seen_rules.add("SIG_DOM_MUTATION_SCRIPT_INJECTION")
            synthesized.append(
                _make_runtime_finding_match(
                    "SIG_DOM_MUTATION_SCRIPT_INJECTION",
                    snippet=f"<script src=\"{src}\">",
                    metadata={"external_script_src": src},
                )
            )
        if any(pat in low for pat in ANTIBOT_SCRIPT_PATTERNS) and "SIG_ANTIBOT_SCRIPT_HARNESS" not in seen_rules:
            seen_rules.add("SIG_ANTIBOT_SCRIPT_HARNESS")
            synthesized.append(
                _make_runtime_finding_match(
                    "SIG_ANTIBOT_SCRIPT_HARNESS",
                    snippet=f"<script src=\"{src}\">",
                    metadata={"external_script_src": src},
                )
            )

    # 2. §7.2 / §8.4: Live Selenium 4 + CDP runtime telemetry (`window.__sentinalValidatorTelemetry`)
    bver = snapshot.browser_verification
    if bver is None:
        return synthesized
    tel = bver.runtime_telemetry

    if tel.antibot_script_loads and "SIG_ANTIBOT_SCRIPT_HARNESS" not in seen_rules:
        seen_rules.add("SIG_ANTIBOT_SCRIPT_HARNESS")
        synthesized.append(
            _make_runtime_finding_match(
                "SIG_ANTIBOT_SCRIPT_HARNESS",
                snippet=f"CDP runtime anti-bot script load: {tel.antibot_script_loads[0]}",
                metadata={"runtime_antibot_loads": list(tel.antibot_script_loads[:5])},
            )
        )

    if tel.baxia_hooks and "SIG_BAXIA_TOKEN_INTERCEPTOR" not in seen_rules:
        seen_rules.add("SIG_BAXIA_TOKEN_INTERCEPTOR")
        first_hook = tel.baxia_hooks[0]
        synthesized.append(
            _make_runtime_finding_match(
                "SIG_BAXIA_TOKEN_INTERCEPTOR",
                snippet=f"CDP runtime Baxia hook on window.{first_hook.get('global', '__baxia__')}",
                metadata={"runtime_baxia_hooks": list(tel.baxia_hooks[:5])},
            )
        )

    page_ref_url = bver.final_url or snapshot.final_url or snapshot.url
    in_sandbox = bool(bver.carrier_sandbox_executed)
    iso_prose_parts = [snapshot.isolated_wiki_prose or ""]
    if decoded_carrier_texts:
        iso_prose_parts.extend(str(txt or "") for txt in decoded_carrier_texts if txt)
    iso_prose_low = "\n".join(iso_prose_parts).lower()

    def _url_or_host_in_isolated_prose(target_url: str) -> bool:
        if not target_url or not iso_prose_low:
            return False
        low_u = target_url.strip().lower()
        if low_u in iso_prose_low:
            return True
        host = (safe_urlsplit(low_u).hostname or "").lower().removeprefix("www.")
        return bool(host and len(host) >= 4 and "." in host and host in iso_prose_low)

    wum_scripts = [
        sc for sc in tel.dynamic_scripts if "sg-wum.alibaba.com" in str(sc.get("src") or "").lower()
    ]
    has_antibot_corroboration = bool(
        in_sandbox
        or wum_scripts
        or tel.antibot_script_loads
        or tel.baxia_hooks
        or "cdzoo-" in iso_prose_low
    )
    tiny_iframes: list[dict[str, Any]] = []
    for ifr in tel.hidden_iframes:
        if not ifr.get("is_tiny_2x2"):
            continue
        src = str(ifr.get("src") or "").strip()
        is_blank_or_inline = (not src) or src.lower() in (
            "about:blank",
            "javascript:false",
            "javascript:void(0)",
            "(inline)",
            "inline",
        )
        if not is_blank_or_inline and is_benign_iframe_src(src, page_url=page_ref_url):
            continue
        is_suspicious_src = bool(
            src
            and not is_blank_or_inline
            and (
                is_exfil_host_url(src)
                or _url_or_host_in_isolated_prose(src)
                or any(tok in src.lower() for tok in ("alibaba.com", "alicdn.com", "amap.com", "cdzoo-"))
            )
        )
        if in_sandbox or is_suspicious_src or has_antibot_corroboration:
            tiny_iframes.append(ifr)

    if (tiny_iframes or wum_scripts) and "SIG_DOM_MUTATION_SCRIPT_INJECTION" not in seen_rules:
        seen_rules.add("SIG_DOM_MUTATION_SCRIPT_INJECTION")
        detail_tok = str(wum_scripts[0].get("src")) if wum_scripts else f"hidden 2x2 iframe ({tiny_iframes[0].get('src') or 'inline'})"
        synthesized.append(
            _make_runtime_finding_match(
                "SIG_DOM_MUTATION_SCRIPT_INJECTION",
                snippet=f"CDP runtime DOM injection: {detail_tok}",
                metadata={"tiny_iframes": tiny_iframes[:3], "wum_scripts": wum_scripts[:3]},
            )
        )

    genuine_beacons: list[dict[str, Any]] = []
    for b in tel.cross_origin_exfil_beacons:
        b_url = str(b.get("url") or "").strip()
        if not b_url:
            continue
        if is_benign_analytics_url(b_url) or is_same_origin_or_subdomain(b_url, page_ref_url):
            continue
        if (
            in_sandbox
            or bool(b.get("exfil_host"))
            or is_exfil_host_url(b_url)
            or _url_or_host_in_isolated_prose(b_url)
        ):
            genuine_beacons.append(b)

    if genuine_beacons:
        if "SIG_SEND_BEACON_NO_CORS_LEAK" not in seen_rules:
            seen_rules.add("SIG_SEND_BEACON_NO_CORS_LEAK")
            b0 = genuine_beacons[0]
            synthesized.append(
                _make_runtime_finding_match(
                    "SIG_SEND_BEACON_NO_CORS_LEAK",
                    snippet=f"CDP runtime cross-origin exfil beacon ({b0.get('kind', 'sendBeacon')}): {b0.get('url', '')}",
                    metadata={"runtime_exfil_beacons": list(genuine_beacons[:5])},
                )
            )
        if "SIG_WEBHOOK_NTFY_EXFIL" not in seen_rules:
            for b in genuine_beacons:
                b_url = str(b.get("url") or "")
                if _RUNTIME_WEBHOOK_EXFIL_RE.search(b_url):
                    seen_rules.add("SIG_WEBHOOK_NTFY_EXFIL")
                    synthesized.append(
                        _make_runtime_finding_match(
                            "SIG_WEBHOOK_NTFY_EXFIL",
                            snippet=f"CDP runtime exfil relay beacon: {b_url}",
                            metadata={"runtime_exfil_url": b_url},
                        )
                    )
                    break

    if (
        is_authentic_wiki
        and (tel.external_xhr_monkeypatch or tel.external_fetch_monkeypatch)
        and (genuine_beacons or tel.baxia_hooks or tel.antibot_script_loads)
        and "SIG_XHR_FETCH_MONKEYPATCH" not in seen_rules
    ):
        seen_rules.add("SIG_XHR_FETCH_MONKEYPATCH")
        synthesized.append(
            _make_runtime_finding_match(
                "SIG_XHR_FETCH_MONKEYPATCH",
                snippet="CDP runtime XHR/fetch prototype monkey-patch with exfil/anti-bot activity",
                metadata={
                    "external_xhr_monkeypatch": tel.external_xhr_monkeypatch,
                    "external_fetch_monkeypatch": tel.external_fetch_monkeypatch,
                },
            )
        )

    if tel.popup_calls and "SIG_SCANNER_POPUP_IFRAME_PROBE" not in seen_rules:
        for pop in tel.popup_calls:
            pop_url = str(pop.get("url") or "")
            if _RUNTIME_POPUP_PROBE_RE.search(pop_url):
                seen_rules.add("SIG_SCANNER_POPUP_IFRAME_PROBE")
                synthesized.append(
                    _make_runtime_finding_match(
                        "SIG_SCANNER_POPUP_IFRAME_PROBE",
                        snippet=f"CDP runtime scanner popup probe: {pop_url}",
                        metadata={"popup_url": pop_url},
                    )
                )
                break

    return synthesized


async def _run_carrier_sandboxes_for_snapshot(
    *,
    snapshot: WikiPageSnapshot,
    browser_pool: BrowserBackend | None,
    carrier_wait_ms: int,
    sandbox_cache: dict[str, BrowserVerificationResult],
    emit: Callable[[str, dict[str, Any]], None] | None = None,
    job_id: int | None = None,
    wiki_id: int | None = None,
) -> None:
    """Execute any decoded or inline Tier-D JS/HTML carrier payloads in the network-intercepted Selenium sandbox."""
    if browser_pool is None:
        return
    surfaces: list[str] = []
    if "api.php" in (snapshot.final_url or "").lower() or "application/json" in (snapshot.content_type or "").lower():
        surfaces.extend(_extract_json_batch_revision_texts(snapshot.raw_html))
    primary_surface = snapshot.isolated_wiki_prose or snapshot.content_text
    if primary_surface:
        surfaces.append(primary_surface)
    # §7.3: Include carrier-bearing inline wiki <script> blocks (only when isolated wiki prose exists)
    if snapshot.isolated_wiki_prose and snapshot.scripts:
        for script_txt in snapshot.scripts[:16]:
            if script_txt and _INLINE_CARRIER_SCRIPT_HINT_RE.search(script_txt):
                surfaces.append(script_txt[:16000])
    if not surfaces:
        return
    surfaces = [
        (s[:256_000] + "\n" + s[-256_000:]) if len(s) > 512_000 else s
        for s in surfaces
    ]

    carrier_hints = (
        "base64",
        "httpbin.org",
        "httpbun.com",
        "pie.dev",
        "nghttp2.org",
        "atob(",
        "buffer.from(",
        "data:text/html",
        "data:application/javascript",
        "data:text/javascript",
    )
    ran_decoded_sandbox = False
    for text_surface in surfaces:
        low_surface = text_surface.lower()
        if any(tok in low_surface for tok in carrier_hints) or _B64_BLOB_HINT_RE.search(text_surface):
            artifacts = decode_recursive_payloads(
                text_surface,
                max_b64_depth=settings.max_base64_depth,
                max_unquote_depth=settings.max_url_unquote_depth,
            )
            for art in artifacts:
                if is_url_unquote_only_chain(art.transform_chain):
                    continue
                is_known_carrier = any(m in (art.transform_chain or "").lower() for m in _CARRIER_CHAIN_MARKERS)
                if not (art.contains_executable_js or art.contains_antibot_harness or is_known_carrier):
                    continue
                if art.raw_sha256 in sandbox_cache:
                    ran_decoded_sandbox = True
                    continue
                try:
                    s_res = await asyncio.to_thread(
                        browser_pool.execute_carrier_sandbox,
                        art.decoded_text,
                        wait_ms=carrier_wait_ms,
                        capture_screenshot=False,
                    )
                    sandbox_cache[art.raw_sha256] = s_res
                    ran_decoded_sandbox = True
                    if emit is not None:
                        emit(
                            "pass2_sandbox_executed",
                            {
                                "pass2_job_id": job_id,
                                "wiki_id": wiki_id,
                                "url": snapshot.final_url or snapshot.url,
                                "mode": "decoded_carrier",
                                "transform_chain": art.transform_chain,
                                "verdict": s_res.verdict.value,
                                "browser_score": float(s_res.browser_score),
                            },
                        )
                except Exception:
                    continue

    # §7.4: Also sandbox inline Tier-D JS/HTML snippets in wiki prose when no Base64 carrier already ran
    inline_key = f"inline:{snapshot.dom_sha256}"
    if not ran_decoded_sandbox and inline_key not in sandbox_cache:
        for text_surface in surfaces:
            if not _INLINE_TIER_D_SANDBOX_RE.search(text_surface):
                continue
            scripts = _INLINE_SCRIPT_BLOCK_RE.findall(text_surface)
            candidate_js = "\n".join(scripts).strip() if scripts else text_surface.strip()
            if not candidate_js or len(candidate_js) > 32000:
                candidate_js = candidate_js[:32000]
            if not re.search(
                r"(?:XMLHttpRequest|fetch\s*\(|sendBeacon|window\.open|createElement|window\.(?:umx|__fycb|__baxia__))",
                candidate_js,
                re.IGNORECASE,
            ):
                continue
            payload_key = f"inline_sha:{hashlib.sha256(candidate_js.encode('utf-8', errors='replace')).hexdigest()}"
            cached = sandbox_cache.get(payload_key)
            if cached is not None:
                sandbox_cache[inline_key] = cached
                break
            try:
                s_res = await asyncio.to_thread(
                    browser_pool.execute_carrier_sandbox,
                    candidate_js,
                    wait_ms=carrier_wait_ms,
                    capture_screenshot=False,
                )
                sandbox_cache[payload_key] = s_res
                sandbox_cache[inline_key] = s_res
                if emit is not None:
                    emit(
                        "pass2_sandbox_executed",
                        {
                            "pass2_job_id": job_id,
                            "wiki_id": wiki_id,
                            "url": snapshot.final_url or snapshot.url,
                            "mode": "inline_script",
                            "transform_chain": "inline",
                            "verdict": s_res.verdict.value,
                            "browser_score": float(s_res.browser_score),
                        },
                    )
                break
            except Exception:
                continue


def _verify_and_score_revision_candidates(
    *,
    wiki: WikiTarget,
    snapshot: WikiPageSnapshot,
    page_slug: str,
    page_kind: str,
    rev_rec: Any,
    norm_body: str,
    rev_eval_text: str,
    isolated_prose: str,
    is_json_batch: bool,
    is_raw_wikitext: bool,
    is_authentic_wiki: bool,
    is_non_wiki_app: bool,
    raw_l0: list[FindingMatch],
    decoded_artifacts: list[DecodedArtifact],
    dec_findings_per_art: list[list[FindingMatch]],
    sandbox_cache: dict[str, BrowserVerificationResult],
    gate_rejections: Counter[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int]:
    """Run Gates G1..G6 + Stage 4 (all 39 verifiers) + Stage 5 (corpus) + Section 11 scoring + Stage 6 slicing.

    Returns `(verified_l0_records, verified_decoded_records, rejected_count)`.
    Each record dict has keys: `match`, `artifact_idx`, `sig_result`, `corpus_match`,
    `score_breakdown`, `gate_decisions`, `clean_matched_token`, `focused_context_slice`,
    `enclosing_envelope_or_post`, `formatted_decoded_layers`, `kept`.
    """
    correlator = get_cached_correlator()
    san_h, handle_was_sanitized, _ = sanitize_author_handle(rev_rec.author_handle)
    sanitized_handle = san_h or "(unattributed)"
    is_static, _ = is_static_asset_url(snapshot.final_url)

    norm_target = NormalizedTarget(
        target_slug=f"wiki-{wiki.id}",
        wiki_target_id=wiki.id,
        wiki_url=wiki.candidate_url or "",
        wiki_title=wiki.page_title,
        wiki_engine=wiki.wiki_engine or "generic_wiki",
        wiki_confidence_score=float(wiki.wiki_confidence_score or 0.0),
        reported_ai_verdict=wiki.ai_verdict or "unverified",
        reported_ai_score=float(wiki.ai_activity_score or 0.0),
        dominant_population=wiki.dominant_population or "benign",
        ip_address=wiki.ip_address or "",
        cidr_subnet=wiki.cidr_subnet or "",
        port=wiki.port,
        hostname=wiki.hostname or "",
    )
    norm_page = NormalizedPage(
        page_key=f"page-{wiki.id}-{page_slug}",
        page_url=snapshot.final_url,
        page_slug=page_slug,
        page_kind=page_kind,
        page_title=snapshot.title,
        page_http_status=snapshot.http_status,
        is_static_asset=is_static,
        is_error_or_tombstone=bool(snapshot.http_status >= 400),
        browser_result=snapshot.browser_verification,
    )
    dp_records = [
        DecodedPayloadRecord(
            decode_depth=art.decode_depth,
            transform_chain=art.transform_chain,
            raw_sha256=art.raw_sha256,
            encoded_snippet=art.source_span,
            decoded_text_redacted=art.decoded_text,
            referenced_urls=list(art.referenced_urls),
            contains_executable_js=art.contains_executable_js,
            contains_antibot_harness=art.contains_antibot_harness,
        )
        for art in decoded_artifacts
    ]
    norm_rev = NormalizedRevision(
        revision_key=f"rev-{rev_rec.sequence_num or 1}",
        sequence_num=int(rev_rec.sequence_num or 1),
        external_rev_id=rev_rec.external_rev_id,
        author_handle=rev_rec.author_handle or "(unattributed)",
        sanitized_author_handle=sanitized_handle,
        revision_timestamp=(
            rev_rec.revision_timestamp.isoformat()
            if getattr(rev_rec, "revision_timestamp", None) is not None
            else None
        ),
        has_authoritative_timestamp=bool(getattr(rev_rec, "has_authoritative_timestamp", False)),
        sha256_raw=snapshot.dom_sha256,
        extracted_post_text=rev_eval_text,
        cleaned_text=norm_body,
        raw_html=snapshot.raw_html[:65536],
        isolated_wiki_prose=isolated_prose,
        decoded_payloads=dp_records,
    )

    # Gate G1: Collapse url_unquote-only echoes that duplicate layer-0 rule_ids into layer-0 metadata
    l0_rule_ids = {f.rule_id for f in raw_l0}
    candidates: list[tuple[int | None, FindingMatch, DecodedArtifact | None]] = [
        (None, f, None) for f in raw_l0
    ]
    collapsed_chains_by_rule: dict[str, list[str]] = {}
    g1_rejected = 0
    for art_idx, (art, df_list) in enumerate(zip(decoded_artifacts, dec_findings_per_art, strict=True)):
        is_unquote_only = is_url_unquote_only_chain(art.transform_chain)
        for df in df_list:
            if is_unquote_only and df.rule_id in l0_rule_ids:
                g1_rejected += 1
                gate_rejections["G1_DECODER_ECHO_DEDUP"] += 1
                chains = collapsed_chains_by_rule.setdefault(df.rule_id, [])
                if art.transform_chain and art.transform_chain not in chains:
                    chains.append(art.transform_chain)
                continue
            candidates.append((art_idx, df, art))
    for _, f_l0, _ in candidates:
        if f_l0.rule_id in collapsed_chains_by_rule:
            f_l0.evidence_metadata = {
                **(f_l0.evidence_metadata or {}),
                "collapsed_echo_chains": list(collapsed_chains_by_rule[f_l0.rule_id]),
            }

    if not candidates:
        return [], [], g1_rejected

    all_candidate_rules = {f.rule_id for _, f, _ in candidates}
    forms_list = snapshot.forms or extract_forms_from_html(snapshot.raw_html)
    decoded_carrier_layers = [
        (art.transform_chain, art.decoded_text)
        for art in decoded_artifacts
        if not is_url_unquote_only_chain(art.transform_chain)
    ]
    decoded_carrier_texts = [txt for _ch, txt in decoded_carrier_layers]

    # Pick strongest sandbox result for this revision (if any decoded or inline carrier ran in Selenium sandbox)
    rev_sandbox_res: BrowserVerificationResult | None = sandbox_cache.get(f"inline:{snapshot.dom_sha256}")
    for art in decoded_artifacts:
        sr = sandbox_cache.get(art.raw_sha256)
        if sr is not None:
            if rev_sandbox_res is None or sr.browser_score > rev_sandbox_res.browser_score:
                rev_sandbox_res = sr

    # Pass A: Run Stage 4 semantic verification across all candidates to determine passing rule set
    stage4_items: list[dict[str, Any]] = []
    passing_rules: set[str] = set()
    for cand_idx, (art_idx, f_match, art) in enumerate(candidates):
        raw_rec = ExportedFindingRecord(
            rule_id=f_match.rule_id,
            family=f_match.family,
            technique_lane=f_match.technique_lane,
            severity=f_match.severity,
            confidence_score=float(f_match.confidence_score),
            matched_snippet=f_match.matched_snippet,
            evidence_metadata=dict(f_match.evidence_metadata or {}),
            wiki_url=wiki.candidate_url or "",
            page_url=snapshot.final_url,
            page_slug=page_slug,
            author_handle=rev_rec.author_handle,
        )
        nf = NormalizedFinding(
            uid=f"cand-{cand_idx}",
            raw=raw_rec,
            sanitized_author_handle=sanitized_handle,
            handle_was_sanitized=handle_was_sanitized,
            is_decoded_layer_finding=art is not None,
            decoded_layer_depth=art.decode_depth if art else 0,
            decoded_transform_chain=art.transform_chain if art else "",
            gate_decisions=[
                GateDecision(
                    gate_id="G1..G7",
                    passed=True,
                    reason="Passed inline deterministic noise gates.",
                )
            ],
        )
        cand_sandbox = sandbox_cache.get(art.raw_sha256) if art is not None else rev_sandbox_res
        is_live_page_runtime = art is None and bool(f_match.evidence_metadata.get("runtime_telemetry_source"))
        effective_browser = (
            snapshot.browser_verification
            if (is_live_page_runtime and snapshot.browser_verification is not None)
            else (
                cand_sandbox
                if (f_match.rule_id in TIER_D_SANDBOX_RULES and cand_sandbox is not None)
                else snapshot.browser_verification
            )
        )
        nf.browser_result = effective_browser

        vctx = VerificationContext(
            target=norm_target,
            page=norm_page,
            revision=norm_rev,
            finding=nf,
            isolated_prose=isolated_prose,
            decoded_carrier_layers=decoded_carrier_layers,
            forms=forms_list,
            all_page_rule_ids=all_candidate_rules,
            browser_result=effective_browser,
            is_authentic_wiki=is_authentic_wiki,
            is_non_wiki_app=is_non_wiki_app,
            is_static_asset=is_static,
        )
        sig_res = verify_finding_semantics(vctx)
        nf.sig_result = sig_res
        if sig_res.passed:
            passing_rules.add(f_match.rule_id)
        stage4_items.append(
            {
                "art_idx": art_idx,
                "art": art,
                "match": f_match,
                "nf": nf,
                "sig_res": sig_res,
                "effective_browser": effective_browser,
                "vctx": vctx,
            }
        )

    # Pass A2: Fixed-point re-verification strictly against verified `passing_rules` so
    # rejected or transitively invalidated candidates can never bypass date guards or corroborate other rules.
    prev_rules = all_candidate_rules
    while passing_rules and passing_rules != prev_rules:
        prev_rules = set(passing_rules)
        refined_passing: set[str] = set()
        for item in stage4_items:
            if not item["sig_res"].passed:
                continue
            vctx_prev: VerificationContext = item["vctx"]
            vctx_clean = VerificationContext(
                target=vctx_prev.target,
                page=vctx_prev.page,
                revision=vctx_prev.revision,
                finding=vctx_prev.finding,
                isolated_prose=vctx_prev.isolated_prose,
                decoded_carrier_layers=vctx_prev.decoded_carrier_layers,
                forms=vctx_prev.forms,
                all_page_rule_ids=set(passing_rules),
                browser_result=vctx_prev.browser_result,
                is_authentic_wiki=vctx_prev.is_authentic_wiki,
                is_non_wiki_app=vctx_prev.is_non_wiki_app,
                is_static_asset=vctx_prev.is_static_asset,
            )
            recheck_res = verify_finding_semantics(vctx_clean)
            item["sig_res"] = recheck_res
            item["nf"].sig_result = recheck_res
            if recheck_res.passed:
                refined_passing.add(item["match"].rule_id)
        passing_rules = refined_passing

    b_cooccur = compute_cooccurrence_bonus(passing_rules)

    # Pass B: Stage 5 corpus correlation, Section 11 composite scoring, and Stage 6 clean slicing
    verified_l0: list[dict[str, Any]] = []
    verified_dec: list[dict[str, Any]] = []
    rejected_count = g1_rejected

    proto_verdict = (wiki.protocol_verdict or "").upper()
    if proto_verdict == "CONFIRMED_LIVE_WIKI":
        s_proto = max(0.85, float(wiki.protocol_score or 0.90))
    elif proto_verdict in ("FALSE_WIKI_CATCHALL", "FALSE_WIKI_NON_WIKI_APP", "NON_WIKI_APP_SHELL"):
        s_proto = 0.0
    elif is_authentic_wiki:
        s_proto = 0.92
    else:
        s_proto = 0.50

    s_struct = 1.0 if (is_authentic_wiki and bool(isolated_prose)) else (0.85 if is_authentic_wiki else 0.50)

    for item in stage4_items:
        f_match: FindingMatch = item["match"]
        nf: NormalizedFinding = item["nf"]
        sig_res = item["sig_res"]
        effective_browser: BrowserVerificationResult | None = item["effective_browser"]

        corpus_match = correlator.correlate(
            nf,
            norm_rev,
            norm_page,
            isolated_prose=isolated_prose,
            decoded_carrier_texts=decoded_carrier_texts,
        )
        nf.corpus_match = corpus_match

        if f_match.rule_id in TIER_D_SANDBOX_RULES and effective_browser and effective_browser.carrier_sandbox_executed:
            s_browser = float(effective_browser.browser_score)
        elif is_json_batch or is_raw_wikitext:
            # Structured MediaWiki api.php JSON or raw plaintext wikitext has zero HTML chrome
            s_browser = 0.90
        elif effective_browser is not None:
            if effective_browser.verdict in (
                BrowserDOMVerdict.DOM_PROSE_CONFIRMED,
                BrowserDOMVerdict.OFFLINE_DOM_PROSE_CONFIRMED,
                BrowserDOMVerdict.CARRIER_SANDBOX_CONFIRMED,
            ):
                s_browser = float(effective_browser.browser_score)
            elif (
                sig_res.passed
                and f_match.rule_id in TIER_D_SANDBOX_RULES
                and f_match.evidence_metadata.get("runtime_telemetry_source")
            ):
                s_browser = 0.96
            elif effective_browser.verdict == BrowserDOMVerdict.BROWSER_ERROR:
                s_browser = 0.55
            elif f_match.rule_id == "SIG_GET_DISGUISED_MUTATION" and sig_res.passed:
                s_browser = 0.80
            else:
                s_browser = 0.0
        else:
            s_browser = 0.80

        if (
            s_browser == 0.0
            and sig_res.passed
            and f_match.rule_id in TIER_D_SANDBOX_RULES
            and sig_res.extracted_artifacts.get("surface") == "decoded_carrier"
        ):
            s_browser = 0.90
        if not sig_res.passed:
            s_browser = min(s_browser, 0.0)

        score_bd = compute_composite_score(
            g_hard=1.0,
            s_struct=s_struct,
            s_proto=s_proto,
            s_browser=s_browser,
            s_sig=float(sig_res.semantic_score),
            s_corpus=float(corpus_match.corpus_score),
            b_cooccur=b_cooccur if sig_res.passed else 0.0,
            sig_explicitly_rejected=not sig_res.passed,
        )
        nf.score_breakdown = score_bd
        nf.verdict = score_bd.verdict

        kept = score_bd.verdict != ValidationVerdict.REJECTED_FALSE_POSITIVE
        if not kept:
            rejected_count += 1
            gate_rejections[f"STAGE4_REJECT:{f_match.rule_id}"] += 1
            if not settings.persist_rejected_findings:
                continue

        formatted_layers = format_carrier_chain(nf, norm_rev)
        clean_tok, focused_slice, enclosing_post = extract_clean_evidence_for_finding(
            nf,
            norm_rev,
            formatted_carrier_texts=[ly["formatted_text"] for ly in formatted_layers],
        )
        record = {
            "art_idx": item["art_idx"],
            "art": item["art"],
            "match": f_match,
            "sig_res": sig_res,
            "corpus_match": corpus_match,
            "score_breakdown": score_bd,
            "gate_decisions": [gd.model_dump() for gd in nf.gate_decisions],
            "clean_matched_token": clean_tok,
            "focused_context_slice": focused_slice,
            "enclosing_envelope_or_post": enclosing_post,
            "formatted_decoded_layers": formatted_layers,
            "kept": kept,
        }
        if item["art_idx"] is None:
            verified_l0.append(record)
        else:
            verified_dec.append(record)

    return verified_l0, verified_dec, rejected_count


async def _crawl_single_wiki_async(
    *,
    wiki: WikiTarget,
    job: Pass2CrawlJob,
    client: httpx.AsyncClient,
    browser_pool: BrowserBackend | None,
    config: Pass2JobConfig,
    session: Session,
    repo: WikiSpiderRepository,
    ctrl: _Pass2JobControl,
    emit: Callable[[str, dict[str, Any]], None],
    host_limiter: HostRateLimiter | None = None,
    base_pages: int = 0,
    base_revs: int = 0,
    base_findings: int = 0,
    fetch_sem: asyncio.Semaphore | None = None,
    progress_totals: dict[str, int] | None = None,
    wiki_index: int = 0,
    wikis_planned: int = 0,
    is_cluster_failover: bool = False,
    failover_from_wiki_id: int | None = None,
    worker_id: int | None = None,
    network_key: str | None = None,
) -> tuple[int, int, int, int, dict[str, int], bool]:
    """Crawl one confirmed `WikiTarget` using Selenium 4 + CDP (or httpx fallback) + 5-stage inline verification."""
    from sentinal_wiki_spider.forensics.app_fingerprints import (
        fingerprint_html_surface,
        has_authentic_wiki_markers,
    )

    wiki_id = int(wiki.id)
    job_id = int(job.id)
    wiki_seeds = _build_wiki_seed_urls(wiki)
    if not wiki_seeds:
        emit(
            "pass2_wiki_error",
            {
                "pass2_job_id": job_id,
                "wiki_id": wiki_id,
                "candidate_url": wiki.candidate_url,
                "error": "No valid HTTP(S) seed URLs configured for wiki target",
            },
        )
        return 0, 0, 0, 0, {}, False

    prior_persisted_pages_count = int(
        session.scalar(select(func.count(WikiPage.id)).where(WikiPage.wiki_target_id == wiki_id)) or 0
    )

    wiki.pass2_status = "running"
    wiki.pass2_job_id = job_id
    wiki.error_reason = None
    session.commit()
    emit(
        "pass2_wiki_started",
        {
            "pass2_job_id": job_id,
            "wiki_id": wiki_id,
            "wiki_index": wiki_index,
            "wikis_planned": wikis_planned,
            "candidate_url": wiki.candidate_url,
            "wiki_engine": wiki.wiki_engine or "generic_wiki",
            "seeds_count": len(wiki_seeds),
            "max_pages_per_wiki": config.max_pages_per_wiki,
            "is_cluster_failover": is_cluster_failover,
            "failover_from_wiki_id": failover_from_wiki_id,
            "worker_id": worker_id,
            "network_key": network_key,
        },
    )

    frontier = PriorityFrontierQueue(
        seed_urls=wiki_seeds,
        max_depth=config.max_depth,
        max_pages=config.max_pages_per_wiki,
        scope_mode="same-domain",
        wiki_target_id=wiki_id,
    )

    extractor = AsyncWikiPageExtractor(client)
    # When a browser pool is active, each wiki worker uses at most 1 browser at a time so
    # multiple browser workers stay balanced across distinct networks instead of all browsers
    # piling onto one wiki's links; up to 2 inflight slots allow api.php/raw httpx fastpath in parallel.
    browser_page_sem: asyncio.Semaphore | None = asyncio.Semaphore(1) if browser_pool is not None else None
    worker_count = (
        max(1, min(2, int(config.concurrency), config.max_pages_per_wiki))
        if browser_pool is not None
        else max(1, min(int(config.concurrency), config.max_pages_per_wiki))
    )

    pages_crawled: int = 0
    usable_pages_crawled: int = 0
    revs_extracted: int = 0
    findings_created: int = 0
    rejected_findings_total: int = 0
    gate_rejections: Counter[str] = Counter(wiki.gate_rejection_counts_json or {})
    rate_limited_pages: int = 0
    error_pages: int = 0
    page_processing_errors: int = 0
    login_walled_pages: int = 0
    diff_only_login_walled_pages: int = 0
    bot_challenged_pages: int = 0
    landing_login_walled = False
    primary_index_login_walled = False
    primary_index_usable = False
    unredacted_rc_events_by_url: dict[str, list[StructuralEditEvent]] = {}
    touched_profile_ids: set[int] = set()
    retried_urls: set[str] = set()
    retried_https_urls: set[str] = set()
    http_fallback_hosts: set[str] = set()
    seen_body_sha_urls: dict[str, list[str]] = {}
    sandbox_cache: dict[str, BrowserVerificationResult] = {}
    verified_render_urls: set[str] = set()
    target_has_seen_auth_markers = bool(wiki.protocol_verdict == "CONFIRMED_LIVE_WIKI")
    aborted_as_catchall = False
    was_stopped = False

    inflight: dict[asyncio.Task[WikiPageSnapshot], FrontierItem] = {}

    async def _fetch_once(url: str) -> WikiPageSnapshot:
        if ctrl.stopped.is_set():
            raise asyncio.CancelledError()
        wiki_eng = wiki.wiki_engine or "unknown"
        if browser_pool is not None and not _is_httpx_fastpath_url(url):
            if browser_page_sem is not None:
                async with browser_page_sem:
                    if ctrl.stopped.is_set():
                        raise asyncio.CancelledError()
                    snap, _bver = await asyncio.to_thread(
                        browser_pool.fetch_and_verify_page,
                        url,
                        wiki_engine=wiki_eng,
                        capture_screenshot=config.capture_screenshots,
                        capture_cdp=config.capture_cdp_har,
                    )
            else:
                snap, _bver = await asyncio.to_thread(
                    browser_pool.fetch_and_verify_page,
                    url,
                    wiki_engine=wiki_eng,
                    capture_screenshot=config.capture_screenshots,
                    capture_cdp=config.capture_cdp_har,
                )
            return snap
        if client.is_closed:
            raise asyncio.CancelledError()
        snap = await extractor.fetch_snapshot(url, wiki_engine=wiki_eng)
        is_html_resp = (
            "text/html" in snap.content_type
            or "xhtml" in snap.content_type
            or "<html" in (snap.raw_html or "")[:512].lower()
        )
        if not _is_httpx_fastpath_url(snap.final_url) and is_html_resp:
            snap.browser_verification = verify_page_offline_dom(
                raw_html=snap.raw_html,
                extracted_post_text=snap.content_text,
                cleaned_text=snap.visible_text,
                wiki_engine=wiki_eng,
                page_url=snap.final_url,
            )
        return snap

    async def _fetch_with_limiter(target_url: str) -> WikiPageSnapshot:
        if host_limiter is not None:
            async with host_limiter.slot(target_url):
                return await _fetch_once(target_url)
        return await _fetch_once(target_url)

    async def _do_fetch(item: FrontierItem) -> WikiPageSnapshot:
        if ctrl.stopped.is_set():
            raise asyncio.CancelledError()

        fetch_url = item.url
        sp_init = safe_urlsplit(fetch_url)
        init_host = (sp_init.hostname or "").lower()
        try:
            init_port = sp_init.port
        except ValueError:
            init_port = None
        if (
            (sp_init.scheme or "").lower() == "https"
            and init_host in http_fallback_hosts
            and init_port in (None, 443)
        ):
            host_fmt = f"[{init_host}]" if ":" in init_host and not init_host.startswith("[") else init_host
            fetch_url = urlunsplit(("http", host_fmt, sp_init.path, sp_init.query, ""))

        snap: WikiPageSnapshot | None = None
        orig_exc: Exception | None = None
        orig_err_text = ""

        try:
            snap = await _fetch_with_limiter(fetch_url)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            orig_exc = exc
            orig_err_text = f"{type(exc).__name__}: {exc}"

        if (
            snap is not None
            and snap.browser_verification is not None
            and snap.browser_verification.verdict == BrowserDOMVerdict.BROWSER_ERROR
            and not (snap.raw_html or "").strip()
        ):
            orig_err_text = snap.browser_verification.error or "Browser network navigation error"

        if orig_err_text and not ctrl.stopped.is_set():
            fallback_url = _build_http_fallback_url(fetch_url, error_text=orig_err_text)
            canon_fb_key = canonicalize_url(fetch_url) or fetch_url
            if fallback_url and canon_fb_key not in retried_https_urls:
                retried_https_urls.add(canon_fb_key)
                clean_orig_err = sanitize_browser_error(orig_err_text)
                emit(
                    "pass2_scheme_fallback",
                    {
                        "pass2_job_id": job_id,
                        "wiki_id": wiki_id,
                        "url": fetch_url,
                        "fallback_url": fallback_url,
                        "error": clean_orig_err,
                    },
                )
                try:
                    fb_snap = await _fetch_with_limiter(fallback_url)
                    fb_is_browser_err = bool(
                        fb_snap.browser_verification is not None
                        and fb_snap.browser_verification.verdict == BrowserDOMVerdict.BROWSER_ERROR
                        and not (fb_snap.raw_html or "").strip()
                    )
                    if not fb_is_browser_err:
                        if init_host and init_port in (None, 443):
                            http_fallback_hosts.add(init_host)
                        snap = fb_snap
                        orig_exc = None
                        fetch_url = fallback_url
                    elif snap is not None and snap.browser_verification is not None:
                        fb_err = sanitize_browser_error(fb_snap.browser_verification.error or "failed")
                        snap.browser_verification.error = f"{clean_orig_err} (HTTP fallback failed: {fb_err})"
                except asyncio.CancelledError:
                    raise
                except Exception as fb_exc:
                    fb_err = sanitize_browser_error(f"{type(fb_exc).__name__}: {fb_exc}")
                    if snap is not None and snap.browser_verification is not None:
                        snap.browser_verification.error = f"{clean_orig_err} (HTTP fallback failed: {fb_err})"
                    elif orig_exc is not None:
                        orig_exc = RuntimeError(f"{clean_orig_err} (HTTP fallback failed: {fb_err})")

        if orig_exc is not None:
            raise orig_exc
        assert snap is not None

        if not ctrl.stopped.is_set() and is_rate_limited_response(snap.http_status, snap.raw_html):
            canon_retry = canonicalize_url(fetch_url) or fetch_url
            if canon_retry not in retried_urls:
                retried_urls.add(canon_retry)
                if host_limiter is not None:
                    wait_s = host_limiter.cooldown(fetch_url)
                    emit(
                        "pass2_page_retry",
                        {
                            "pass2_job_id": job_id,
                            "wiki_id": wiki_id,
                            "url": fetch_url,
                            "http_status": snap.http_status,
                            "wait_sec": round(max(0.0, float(wait_s)), 2),
                        },
                    )
                    if wait_s > 0:
                        await asyncio.sleep(wait_s)
                    async with host_limiter.slot(fetch_url):
                        snap = await _fetch_once(fetch_url)
                else:
                    delay_s = 0.02 if is_loopback_host(safe_urlsplit(fetch_url).hostname) else 2.5
                    emit(
                        "pass2_page_retry",
                        {
                            "pass2_job_id": job_id,
                            "wiki_id": wiki_id,
                            "url": fetch_url,
                            "http_status": snap.http_status,
                            "wait_sec": round(delay_s, 2),
                        },
                    )
                    await asyncio.sleep(delay_s)
                    snap = await _fetch_once(fetch_url)
        return snap

    async def _fetch_item(item: FrontierItem) -> WikiPageSnapshot:
        if fetch_sem is not None:
            async with fetch_sem:
                return await _do_fetch(item)
        return await _do_fetch(item)

    def _enqueue_filtered(url_list: list[str], *, depth: int, parent_url: str, boost: int) -> None:
        for raw_u in url_list:
            if not raw_u:
                continue
            if not config.follow_revision_history and _HISTORY_URL_RE.search(raw_u):
                continue
            if not config.fetch_raw_wikitext and _RAW_WIKITEXT_URL_RE.search(raw_u):
                continue
            frontier.enqueue(
                raw_u,
                raw_url=raw_u,
                depth=depth,
                parent_url=parent_url,
                priority_boost=boost,
                wiki_target_id=wiki.id,
            )

    def _process_snapshot_in_tx(
        snapshot: WikiPageSnapshot,
        depth: int,
    ) -> tuple[
        int,
        int,
        int,
        set[int],
        list[tuple[str, dict[str, Any]]],
        list[tuple[list[str], int, str, int]],
        bool,
        list[tuple[int, str]],
        bool,
    ]:
        nonlocal wiki, job, target_has_seen_auth_markers
        page_revs_delta = 0
        page_findings_delta = 0
        page_rejected_delta = 0
        page_profile_ids: set[int] = set()
        pending_events: list[tuple[str, dict[str, Any]]] = []
        abort_wiki_catchall = False
        api_render_verify_targets: list[tuple[int, str]] = []

        is_raw_wikitext = bool(_RAW_WIKITEXT_URL_RE.search(snapshot.final_url)) or "text/plain" in snapshot.content_type
        is_json_api = "api.php" in snapshot.final_url.lower() or "application/json" in snapshot.content_type

        engine_hint = wiki.wiki_engine if wiki.wiki_engine not in ("none", "generic_wiki") else None
        adapter = select_wiki_adapter(
            snapshot.final_url,
            snapshot,
            engine_hint=engine_hint,
        )
        adapter_res = adapter.extract(snapshot, engine_hint=engine_hint)
        if wiki.wiki_engine in ("none", "generic_wiki") and adapter_res.wiki_engine not in ("none", "generic_wiki"):
            wiki.wiki_engine = adapter_res.wiki_engine

        is_json_batch = is_json_api or len(adapter_res.revisions) > 1

        # Gate G5 & G7: Non-wiki application shell & cross-URL catch-all clone guard
        auth_markers = (
            []
            if (is_json_api or is_raw_wikitext)
            else has_authentic_wiki_markers(
                html=snapshot.raw_html,
                url=snapshot.final_url,
                title=snapshot.title or "",
            )
        )
        if auth_markers:
            target_has_seen_auth_markers = True
        app_matches = (
            []
            if (is_json_api or is_raw_wikitext)
            else fingerprint_html_surface(
                raw_html=snapshot.raw_html,
                cleaned_text=snapshot.visible_text,
                page_title=snapshot.title or "",
                page_url=snapshot.final_url,
                wiki_url=wiki.candidate_url or "",
                server_header=str(snapshot.headers.get("server") or snapshot.headers.get("Server") or ""),
            )
        )
        # Gate G5 / G7 must NEVER be bypassed by URL-guessed engine names on direct seed URLs
        has_verified_wiki_evidence = bool(
            is_json_api
            or is_raw_wikitext
            or bool(auth_markers)
            or target_has_seen_auth_markers
        )
        is_non_wiki_app = bool(
            app_matches
            and app_matches[0].confidence >= 0.70
            and not has_verified_wiki_evidence
        )
        is_authentic_wiki = bool(
            has_verified_wiki_evidence
            or (
                not is_non_wiki_app
                and bool(snapshot.wiki_container_selector)
                and adapter_res.wiki_engine in ("mediawiki", "usemod_prowiki", "oddmuse", "dokuwiki", "pmwiki", "moinmoin")
            )
        )

        if is_non_wiki_app:
            top_app = app_matches[0]
            gate_rejections["G5_NON_WIKI_APP_FINGERPRINT"] += 1
            wiki.is_wiki = False
            wiki.pass1_status = "non_wiki_app_shell"
            wiki.pass2_status = "rejected_catchall"
            wiki.ai_verdict = "rejected_non_wiki"
            wiki.protocol_verdict = "FALSE_WIKI_NON_WIKI_APP"
            wiki.protocol_score = 0.0
            wiki.detected_app_name = top_app.app_name
            wiki.detected_app_category = top_app.app_category
            wiki.detected_app_version = top_app.version
            wiki.rejection_summary = (
                f"Pass 2 Gate G5 rejected non-wiki app shell: {top_app.app_name} "
                f"({top_app.app_category})."
            )
            wiki.gate_rejection_counts_json = dict(gate_rejections)
            session.commit()
            return 0, 0, 0, set(), [], [], True, [], False

        is_catchall_clone = False
        canonical_clone_of: str | None = None
        if not is_json_batch and not is_raw_wikitext and snapshot.http_status < 400:
            canon_snap_url = canonicalize_url(snapshot.final_url) or snapshot.final_url
            urls_for_sha = seen_body_sha_urls.setdefault(snapshot.dom_sha256, [])
            if canon_snap_url not in urls_for_sha:
                urls_for_sha.append(canon_snap_url)
            if len(urls_for_sha) >= 3 and not has_verified_wiki_evidence:
                gate_rejections["G7_REVISION_CONTENT_DEDUP"] += 1
                wiki.is_wiki = False
                wiki.pass1_status = "false_wiki_catchall"
                wiki.pass2_status = "rejected_catchall"
                wiki.ai_verdict = "rejected_non_wiki"
                wiki.protocol_verdict = "FALSE_WIKI_CATCHALL"
                wiki.protocol_score = 0.0
                wiki.rejection_summary = (
                    f"Pass 2 Gate G7 aborted catch-all host: {len(urls_for_sha)} distinct URLs returned "
                    f"identical non-wiki HTML (sha256={snapshot.dom_sha256[:12]})."
                )
                wiki.gate_rejection_counts_json = dict(gate_rejections)
                session.commit()
                return 0, 0, 0, set(), [], [], True, [], False
            if len(urls_for_sha) >= 2 and not has_verified_wiki_evidence:
                is_catchall_clone = True
                canonical_clone_of = urls_for_sha[0]
                gate_rejections["G7_REVISION_CONTENT_DEDUP"] += 1
                wiki.gate_rejection_counts_json = dict(gate_rejections)
                session.commit()
                queued_clone_followups = [
                    (adapter_res.priority_followup_urls, depth + 1, snapshot.final_url, -10),
                    (adapter_res.followup_urls, depth + 1, snapshot.final_url, 0),
                ]
                return 0, 0, 0, set(), [], queued_clone_followups, False, [], False

        # Gate G3: HTTP 404 / error / soft-404 tombstone check (applies to api.php / raw=1 HTTP errors too)
        if is_json_api or is_raw_wikitext:
            is_error_or_tombstone = snapshot.http_status in ERROR_HTTP_STATUSES or snapshot.http_status >= 400
            if is_error_or_tombstone:
                gate_rejections["G3_HTTP_STATUS_AND_TOMBSTONE_GATE"] += 1
        else:
            g3_dec = check_g3_http_status_and_tombstone(
                http_status=snapshot.http_status,
                title=snapshot.title or "",
                raw_html=snapshot.raw_html,
                page_url=snapshot.final_url,
            )
            is_error_or_tombstone = not g3_dec.passed
            if is_error_or_tombstone:
                gate_rejections[g3_dec.rejection_code or "G3_HTTP_STATUS_AND_TOMBSTONE_GATE"] += 1

        mut_probe = inspect_url_and_forms_for_get_mutation(
            url=snapshot.final_url,
            forms=snapshot.forms,
            links=snapshot.discovered_links,
        )
        if mut_probe.is_get_mutation_candidate and not is_error_or_tombstone:
            wiki.is_get_mutation_candidate = True

        # Group extracted revisions by canonical page URL (important for api.php batch pages)
        revs_by_page: dict[str, list[Any]] = {}
        for rev_rec in adapter_res.revisions:
            rev_kind = infer_wiki_page_kind(snapshot.final_url, rev_rec.page_slug)
            canon_page_url = _canonical_wiki_page_url(
                snapshot.final_url,
                adapter_res.wiki_engine,
                rev_rec.page_slug,
                rev_kind,
            )
            revs_by_page.setdefault(canon_page_url, []).append((rev_kind, rev_rec))

        bver = snapshot.browser_verification
        b_engine = (
            "httpx_json_api"
            if is_json_api
            else ("httpx_raw_wikitext" if is_raw_wikitext else (bver.browser_engine if bver else "offline_selectolax"))
        )
        b_verdict = bver.verdict.value if bver else ("SKIPPED" if (is_json_api or is_raw_wikitext) else "SKIPPED")
        b_score = float(bver.browser_score) if bver else (0.90 if (is_json_api or is_raw_wikitext) else 0.50)
        cdp_summary_dict = bver.cdp_network_summary.model_dump() if bver else {}
        telemetry_dict = bver.runtime_telemetry.model_dump() if bver else {}

        for canon_page_url, grouped_revs in revs_by_page.items():
            first_kind, first_rec = grouped_revs[0]

            # If this is a brand-new 404/tombstone page with no prior revisions, skip creating junk rows
            if is_error_or_tombstone:
                existing_pg = session.scalar(
                    select(WikiPage).where(
                        WikiPage.wiki_target_id == wiki.id,
                        WikiPage.canonical_url == canon_page_url[:2048],
                    )
                )
                if existing_pg is None:
                    continue

            page_is_static, _ = is_static_asset_url(snapshot.final_url)
            page_row = repo.upsert_wiki_page(
                wiki_target_id=wiki.id,
                pass2_job_id=job.id,
                url=snapshot.final_url,
                canonical_url=canon_page_url,
                page_slug=first_rec.page_slug or adapter_res.page_slug,
                page_kind=first_kind,
                wiki_engine=adapter_res.wiki_engine,
                http_status=snapshot.http_status,
                title=snapshot.title or first_rec.page_slug,
                is_get_mutation_candidate=mut_probe.is_get_mutation_candidate and not is_error_or_tombstone,
                wiki_container_selector=snapshot.wiki_container_selector,
                browser_engine=b_engine,
                browser_verdict=b_verdict,
                browser_score=b_score,
                cdp_network_summary=cdp_summary_dict,
                runtime_telemetry=telemetry_dict,
                is_static_asset=page_is_static,
                is_error_or_tombstone=is_error_or_tombstone,
            )

            if bver is not None and (bver.screenshot_full_bytes or bver.screenshot_element_bytes):
                full_p, elem_p = _persist_page_screenshots(wiki.id, page_row.id, bver)
                if full_p:
                    page_row.screenshot_full_path = full_p
                    if not wiki.landing_screenshot_path:
                        wiki.landing_screenshot_path = full_p
                if elem_p:
                    page_row.screenshot_element_path = elem_p

            page_tq, page_rc, page_ce, page_comp = 0.0, 0.0, 0.0, 0.0
            page_has_probe = False
            page_has_non_probe = False

            for _rkind, rev_rec in grouped_revs:
                norm_body, repaired_latin1, raw_sha256 = normalize_encoding(rev_rec.body_text)
                if len(norm_body) > 512_000:
                    norm_body = (
                        norm_body[:256_000]
                        + "\n...[truncated oversized wiki revision]...\n"
                        + norm_body[-256_000:]
                    )
                if not is_error_or_tombstone and (
                    (_rkind or first_kind or "").lower() in ("recent_changes", "history")
                    or "list=recentchanges" in (snapshot.final_url or "").lower()
                ):
                    rc_url_key = snapshot.final_url or canon_page_url
                    if rc_url_key not in unredacted_rc_events_by_url:
                        raw_rc_surface = (
                            snapshot.raw_html
                            if "list=recentchanges" in (snapshot.final_url or "").lower()
                            and (snapshot.raw_html or "").lstrip().startswith("{")
                            else (norm_body or snapshot.visible_text or "")
                        )
                        if raw_rc_surface:
                            parsed_rc = parse_recent_changes_events(raw_rc_surface)
                            if parsed_rc:
                                unredacted_rc_events_by_url[rc_url_key] = parsed_rc
                prev_rev = repo.get_predecessor_revision(page_row.id, rev_rec.sequence_num)
                prev_body = prev_rev.cleaned_text_redacted if prev_rev else None
                prev_seq = prev_rev.sequence_num if prev_rev else None
                prev_sha = prev_rev.sha256_raw if prev_rev else None
                existing_revs = session.scalars(
                    select(WikiRevision).where(WikiRevision.page_id == page_row.id)
                ).all()
                prev_peak_len = max(
                    (
                        len(r.cleaned_text_redacted or "")
                        for r in existing_revs
                        if rev_rec.sequence_num is None or r.sequence_num < rev_rec.sequence_num
                    ),
                    default=None,
                )

                diff_res = extract_post_from_revision(
                    previous_body=prev_body,
                    current_body=norm_body,
                    previous_seq=prev_seq,
                    previous_sha256=prev_sha,
                    previous_peak_len=prev_peak_len,
                    current_http_status=snapshot.http_status,
                )

                prior_rev_obj = session.scalar(
                    select(WikiRevision)
                    .where(
                        WikiRevision.page_id == page_row.id,
                        WikiRevision.sha256_raw == raw_sha256,
                    )
                    .limit(1)
                )
                if prior_rev_obj is None and rev_rec.external_rev_id:
                    prior_rev_obj = session.scalar(
                        select(WikiRevision)
                        .where(
                            WikiRevision.page_id == page_row.id,
                            WikiRevision.external_rev_id == rev_rec.external_rev_id,
                        )
                        .limit(1)
                    )
                prior_same_sha_id = prior_rev_obj.id if prior_rev_obj else None
                san_a, handle_was_sanitized, _ = sanitize_author_handle(rev_rec.author_handle)
                sanitized_author = san_a or "(unattributed)"
                author_upgraded = bool(
                    prior_rev_obj is not None
                    and prior_rev_obj.author_handle.startswith("(")
                    and sanitized_author
                    and not sanitized_author.startswith("(")
                    and not handle_was_sanitized
                )
                is_incremental_diff = (
                    prev_rev is not None
                    and diff_res.method in ("appended_text", "line_diff_insert", "replacement_diff")
                )
                rev_eval_text = (
                    diff_res.post_text
                    if is_incremental_diff
                    else (diff_res.post_text or norm_body)
                )

                # DOM-isolated wiki prose surface ONLY (no raw HTML/script/meta extras_blob!)
                if is_json_batch or is_raw_wikitext:
                    isolated_prose = rev_eval_text
                elif snapshot.isolated_wiki_prose:
                    isolated_prose = rev_eval_text
                else:
                    isolated_prose = ""

                eval_surface = isolated_prose
                ref_clock = (
                    rev_rec.revision_timestamp
                    if rev_rec.has_authoritative_timestamp and rev_rec.revision_timestamp
                    else datetime.now(UTC)
                )
                sig_ctx = {
                    "author": sanitized_author,
                    "page_slug": rev_rec.page_slug,
                    "page_kind": _rkind,
                    "reference_time": ref_clock,
                    "revision_timestamp": rev_rec.revision_timestamp,
                    "has_authoritative_timestamp": bool(rev_rec.has_authoritative_timestamp),
                    "http_method": "GET",
                    "get_mutation_candidate": mut_probe.is_get_mutation_candidate and not is_error_or_tombstone,
                }

                # Never evaluate signatures on 404/tombstone pages or non-wiki catch-all clones
                if is_error_or_tombstone or is_catchall_clone:
                    raw_l0: list[FindingMatch] = []
                    decoded_artifacts: list[DecodedArtifact] = []
                    dec_findings_per_art: list[list[FindingMatch]] = []
                    verified_l0: list[dict[str, Any]] = []
                    verified_dec: list[dict[str, Any]] = []
                    rev_rejected = 0
                else:
                    raw_l0 = evaluate_signatures(
                        eval_surface,
                        url=snapshot.final_url,
                        context=sig_ctx,
                    )
                    decode_input = (
                        rev_rec.body_text
                        if (repaired_latin1 and not is_incremental_diff and (isolated_prose or is_json_batch or is_raw_wikitext))
                        else eval_surface
                    )
                    if len(decode_input) > 512_000:
                        decode_input = (
                            decode_input[:256_000]
                            + "\n...[truncated oversized wiki revision]...\n"
                            + decode_input[-256_000:]
                        )
                    decoded_artifacts = decode_recursive_payloads(
                        decode_input,
                        max_b64_depth=settings.max_base64_depth,
                        max_unquote_depth=settings.max_url_unquote_depth,
                    )
                    # §7.3: Also decode genuine Base64 carriers embedded in inline wiki <script> blocks
                    if is_authentic_wiki and not is_non_wiki_app and not is_json_batch and not is_raw_wikitext and snapshot.scripts:
                        seen_art_shas = {a.raw_sha256 for a in decoded_artifacts}
                        for script_txt in snapshot.scripts[:16]:
                            if not script_txt or not _INLINE_CARRIER_SCRIPT_HINT_RE.search(script_txt):
                                continue
                            for sc_art in decode_recursive_payloads(
                                script_txt[:16000],
                                max_b64_depth=settings.max_base64_depth,
                                max_unquote_depth=settings.max_url_unquote_depth,
                            ):
                                if is_url_unquote_only_chain(sc_art.transform_chain):
                                    continue
                                is_known_c = any(m in (sc_art.transform_chain or "").lower() for m in _CARRIER_CHAIN_MARKERS)
                                if not (sc_art.contains_executable_js or sc_art.contains_antibot_harness or is_known_c):
                                    continue
                                if sc_art.raw_sha256 not in seen_art_shas:
                                    seen_art_shas.add(sc_art.raw_sha256)
                                    decoded_artifacts.append(sc_art)
                    if not is_json_batch and not is_raw_wikitext:
                        carrier_texts_for_runtime = [
                            art.decoded_text
                            for art in decoded_artifacts
                            if not is_url_unquote_only_chain(art.transform_chain) and art.decoded_text
                        ]
                        raw_l0.extend(
                            _synthesize_runtime_and_script_candidates(
                                snapshot,
                                is_authentic_wiki=is_authentic_wiki,
                                is_non_wiki_app=is_non_wiki_app,
                                existing_rule_ids={m.rule_id for m in raw_l0},
                                decoded_carrier_texts=carrier_texts_for_runtime,
                            )
                        )
                    dec_findings_per_art = [
                        evaluate_signatures(
                            art.decoded_text,
                            url=snapshot.final_url,
                            context=sig_ctx,
                        )
                        for art in decoded_artifacts
                    ]
                    verified_l0, verified_dec, rev_rejected = _verify_and_score_revision_candidates(
                        wiki=wiki,
                        snapshot=snapshot,
                        page_slug=rev_rec.page_slug or adapter_res.page_slug,
                        page_kind=_rkind,
                        rev_rec=rev_rec,
                        norm_body=norm_body,
                        rev_eval_text=rev_eval_text,
                        isolated_prose=isolated_prose,
                        is_json_batch=is_json_batch,
                        is_raw_wikitext=is_raw_wikitext,
                        is_authentic_wiki=is_authentic_wiki,
                        is_non_wiki_app=is_non_wiki_app,
                        raw_l0=raw_l0,
                        decoded_artifacts=decoded_artifacts,
                        dec_findings_per_art=dec_findings_per_art,
                        sandbox_cache=sandbox_cache,
                        gate_rejections=gate_rejections,
                    )
                    page_rejected_delta += rev_rejected

                kept_finding_matches = [
                    FindingMatch(
                        rule_id=rec["match"].rule_id,
                        family=rec["match"].family,
                        technique_lane=rec["match"].technique_lane,
                        severity=rec["match"].severity,
                        confidence_score=rec["score_breakdown"].final_score,
                        matched_snippet=rec["match"].matched_snippet,
                        evidence_metadata={
                            **rec["match"].evidence_metadata,
                            "validation_verdict": rec["score_breakdown"].verdict.value,
                        },
                    )
                    for rec in (*verified_l0, *verified_dec)
                    if rec["kept"]
                ]
                pop_eval_surface = "\n".join(
                    part
                    for part in (
                        isolated_prose,
                        *(
                            art.decoded_text
                            for art in decoded_artifacts
                            if not is_url_unquote_only_chain(art.transform_chain)
                        ),
                    )
                    if part
                )
                pop_class = score_and_classify_population(
                    pop_eval_surface if kept_finding_matches else "",
                    url=snapshot.final_url if kept_finding_matches else "",
                    findings=kept_finding_matches,
                )

                if kept_finding_matches:
                    page_tq = max(page_tq, pop_class.timed_quiz_score)
                    page_rc = max(page_rc, pop_class.retrieval_cache_score)
                    page_ce = max(page_ce, pop_class.carrier_exfil_score)
                    max_kept_conf = max(f.confidence_score for f in kept_finding_matches)
                    page_comp = max(page_comp, max_kept_conf)
                    for kf in kept_finding_matches:
                        if (
                            kf.rule_id == "SIG_POST_DISCLOSURE_REPLICA_PROBE"
                            or (kf.evidence_metadata or {}).get("activity_epoch") == "post_disclosure_probe"
                        ):
                            page_has_probe = True
                        else:
                            page_has_non_probe = True

                _red_cache: dict[tuple[str, frozenset[str]], Any] = {}

                def _redact_cached(val: str, wl: set[str] | None = None) -> Any:
                    key = (val, frozenset(wl) if wl else frozenset())
                    cached_res = _red_cache.get(key)
                    if cached_res is not None:
                        return cached_res
                    res_obj = redact_text_with_audit(
                        val,
                        whitelist_hashes=wl,
                        max_b64_depth=settings.max_base64_depth,
                        enabled=settings.enable_redaction,
                    )
                    _red_cache[key] = res_obj
                    return res_obj

                red_html = _redact_cached(snapshot.raw_html[:65536])
                red_body = _redact_cached(norm_body, {raw_sha256})
                red_post = _redact_cached(diff_res.post_text, {diff_res.post_sha256})
                red_prose = _redact_cached(isolated_prose, {raw_sha256})

                # Gate G6: Never create AgentHandleProfile rows for synthetic / non-author tokens
                profile_id: int | None = prior_rev_obj.author_profile_id if prior_rev_obj else None
                if (
                    (prior_same_sha_id is None or author_upgraded)
                    and sanitized_author
                    and not sanitized_author.startswith("(")
                    and not handle_was_sanitized
                    and not is_synthetic_handle(sanitized_author)[0]
                ):
                    is_camel, cohort_tag = analyze_handle_morphology(sanitized_author)
                    wiki_label = wiki.hostname or wiki.candidate_url
                    profile = repo.upsert_handle_profile(
                        handle=sanitized_author,
                        wiki_label=wiki_label,
                        is_camelcase=is_camel,
                        cohort_tag=cohort_tag,
                        dominant_population=pop_class.dominant_population,
                        seen_at=rev_rec.revision_timestamp,
                    )
                    profile_id = profile.id
                    page_profile_ids.add(profile.id)
                elif handle_was_sanitized and rev_rec.author_handle and not rev_rec.author_handle.startswith("("):
                    gate_rejections["G6_SYNTHETIC_HANDLE_SANITIZER"] += 1

                inferred_clock, drift_h, _ = detect_clock_drift(
                    isolated_prose or diff_res.post_text,
                    reference_time=ref_clock,
                )

                rev_row = repo.add_revision_and_post(
                    page=page_row,
                    sha256_raw=raw_sha256,
                    raw_html_redacted=red_html.redacted_text,
                    cleaned_text_redacted=red_body.redacted_text,
                    author_handle=sanitized_author,
                    author_profile_id=profile_id,
                    sequence_num=rev_rec.sequence_num,
                    external_rev_id=rev_rec.external_rev_id,
                    revision_timestamp=rev_rec.revision_timestamp,
                    diff_base_revision_id=prev_rev.id if prev_rev else None,
                    encoding_repaired_latin1=repaired_latin1,
                    is_deleted_stub=diff_res.is_deleted_stub,
                    is_recreated=rev_rec.was_deleted_and_recreated or diff_res.was_deleted_and_recreated,
                    isolated_wiki_prose_redacted=red_prose.redacted_text,
                    is_catchall_clone=is_catchall_clone,
                    canonical_clone_of=canonical_clone_of,
                    handle_was_sanitized=handle_was_sanitized,
                    post_data={
                        "diff_kind": diff_res.method,
                        "append_only": diff_res.append_only,
                        "added_lines_count": diff_res.added_lines_count,
                        "added_chars_count": diff_res.added_chars_count,
                        "post_text_redacted": red_post.redacted_text,
                        "post_sha256": diff_res.post_sha256,
                        "inferred_task_clock": inferred_clock,
                        "clock_drift_hours": drift_h,
                        "has_delimiter_envelope": diff_res.has_delimiter_envelope,
                    },
                )
                if prior_same_sha_id is None and red_body.counts_by_type:
                    repo.record_redaction_audits(
                        red_body.counts_by_type,
                        wiki_target_id=wiki.id,
                        page_id=page_row.id,
                        revision_id=rev_row.id,
                        content_sha256=raw_sha256,
                    )
                if prior_same_sha_id is None:
                    page_revs_delta += 1
                elif not author_upgraded:
                    continue

                existing_rev_rules: set[str] = set()
                if prior_same_sha_id is not None:
                    existing_rev_rules = set(
                        session.scalars(
                            select(WikiFinding.rule_id).where(WikiFinding.revision_id == rev_row.id)
                        ).all()
                    )

                finding_whitelist = {raw_sha256, "92b7bd5ff5ba39be55b781a95df6474d"}
                for rec in verified_l0:
                    f_match = rec["match"]
                    if f_match.rule_id in existing_rev_rules:
                        continue
                    sig_res = rec["sig_res"]
                    corpus_match = rec["corpus_match"]
                    score_bd = rec["score_breakdown"]
                    red_snip = redact_text_with_audit(
                        f_match.matched_snippet,
                        whitelist_hashes=finding_whitelist,
                        max_b64_depth=settings.max_base64_depth,
                        enabled=settings.enable_redaction,
                    )
                    red_focus = redact_text_with_audit(
                        rec["focused_context_slice"],
                        whitelist_hashes=finding_whitelist,
                        max_b64_depth=settings.max_base64_depth,
                        enabled=settings.enable_redaction,
                    )
                    red_env = redact_text_with_audit(
                        rec["enclosing_envelope_or_post"],
                        whitelist_hashes=finding_whitelist,
                        max_b64_depth=settings.max_base64_depth,
                        enabled=settings.enable_redaction,
                    )
                    red_tok = redact_text_with_audit(
                        rec["clean_matched_token"],
                        whitelist_hashes=finding_whitelist,
                        max_b64_depth=settings.max_base64_depth,
                        enabled=settings.enable_redaction,
                    )
                    ev_meta = {
                        **f_match.evidence_metadata,
                        "semantic_artifacts": sig_res.extracted_artifacts,
                        "corpus_matches": [
                            *corpus_match.exact_handle_matches[:3],
                            *corpus_match.exact_page_slug_matches[:3],
                            *corpus_match.artifact_matches[:5],
                        ],
                        "formatted_decoded_layers": rec["formatted_decoded_layers"],
                    }
                    f_row, created = repo.add_finding(
                        wiki_target_id=wiki.id,
                        page_id=page_row.id,
                        revision_id=rev_row.id,
                        rule_id=f_match.rule_id,
                        family=f_match.family,
                        technique_lane=f_match.technique_lane,
                        severity=f_match.severity,
                        confidence_score=score_bd.final_score,
                        raw_confidence_score=f_match.confidence_score,
                        validation_verdict=score_bd.verdict.value,
                        score_breakdown=score_bd.model_dump(),
                        gate_decisions=rec["gate_decisions"],
                        semantic_status=sig_res.status,
                        semantic_reason=sig_res.reason,
                        corpus_score=corpus_match.corpus_score,
                        corpus_summary=corpus_match.summary,
                        clean_matched_token=red_tok.redacted_text,
                        focused_context_slice=red_focus.redacted_text,
                        enclosing_envelope_or_post=red_env.redacted_text,
                        matched_snippet=red_snip.redacted_text,
                        evidence_metadata=ev_meta,
                    )
                    if created:
                        page_findings_delta += 1
                        pending_events.append(
                            (
                                "pass2_finding_detected",
                                {
                                    "pass2_job_id": job.id,
                                    "wiki_id": wiki.id,
                                    "page_id": page_row.id,
                                    "url": snapshot.final_url,
                                    "page_slug": page_row.page_slug,
                                    "rule_id": f_row.rule_id,
                                    "family": f_row.family,
                                    "severity": f_row.severity,
                                    "confidence_score": f_row.confidence_score,
                                    "validation_verdict": f_row.validation_verdict,
                                    "author_handle": sanitized_author,
                                },
                            )
                        )

                # Persist decoded payloads and their verified findings
                dp_rows_by_idx: dict[int, Any] = {}
                for art_idx, art in enumerate(decoded_artifacts):
                    red_dec = redact_text_with_audit(
                        art.decoded_text,
                        whitelist_hashes={art.raw_sha256, *finding_whitelist},
                        max_b64_depth=settings.max_base64_depth,
                        enabled=settings.enable_redaction,
                    )
                    red_span = redact_text_with_audit(
                        art.source_span,
                        whitelist_hashes={art.raw_sha256, *finding_whitelist},
                        max_b64_depth=settings.max_base64_depth,
                        enabled=settings.enable_redaction,
                    )
                    if red_dec.counts_by_type:
                        repo.record_redaction_audits(
                            red_dec.counts_by_type,
                            wiki_target_id=wiki.id,
                            page_id=page_row.id,
                            revision_id=rev_row.id,
                            content_sha256=art.raw_sha256,
                        )
                    dp_row = repo.add_decoded_payload(
                        page_id=page_row.id,
                        revision_id=rev_row.id,
                        decode_depth=art.decode_depth,
                        transform_chain=art.transform_chain,
                        raw_sha256=art.raw_sha256,
                        encoded_snippet=red_span.redacted_text,
                        decoded_text_redacted=red_dec.redacted_text,
                        referenced_urls=art.referenced_urls,
                        contains_executable_js=art.contains_executable_js,
                        contains_antibot_harness=art.contains_antibot_harness,
                    )
                    dp_rows_by_idx[art_idx] = dp_row

                    # Attach sandbox runtime telemetry to the page if this carrier ran in Selenium sandbox
                    sr = sandbox_cache.get(art.raw_sha256)
                    if sr is not None and sr.verdict == BrowserDOMVerdict.CARRIER_SANDBOX_CONFIRMED:
                        page_row.browser_verdict = sr.verdict.value
                        page_row.browser_score = max(float(page_row.browser_score or 0.0), float(sr.browser_score))
                        page_row.runtime_telemetry_json = sr.runtime_telemetry.model_dump()

                for rec in verified_dec:
                    art_idx = rec["art_idx"]
                    art = rec["art"]
                    df = rec["match"]
                    sig_res = rec["sig_res"]
                    corpus_match = rec["corpus_match"]
                    score_bd = rec["score_breakdown"]
                    dp_row = dp_rows_by_idx.get(art_idx)
                    red_df_snip = redact_text_with_audit(
                        df.matched_snippet,
                        whitelist_hashes={art.raw_sha256, *finding_whitelist},
                        max_b64_depth=settings.max_base64_depth,
                        enabled=settings.enable_redaction,
                    )
                    red_focus = redact_text_with_audit(
                        rec["focused_context_slice"],
                        whitelist_hashes={art.raw_sha256, *finding_whitelist},
                        max_b64_depth=settings.max_base64_depth,
                        enabled=settings.enable_redaction,
                    )
                    red_env = redact_text_with_audit(
                        rec["enclosing_envelope_or_post"],
                        whitelist_hashes={art.raw_sha256, *finding_whitelist},
                        max_b64_depth=settings.max_base64_depth,
                        enabled=settings.enable_redaction,
                    )
                    red_tok = redact_text_with_audit(
                        rec["clean_matched_token"],
                        whitelist_hashes={art.raw_sha256, *finding_whitelist},
                        max_b64_depth=settings.max_base64_depth,
                        enabled=settings.enable_redaction,
                    )
                    f_row, created = repo.add_finding(
                        wiki_target_id=wiki.id,
                        page_id=page_row.id,
                        revision_id=rev_row.id,
                        payload_id=dp_row.id if dp_row else None,
                        rule_id=df.rule_id,
                        family=df.family,
                        technique_lane=df.technique_lane,
                        severity=df.severity,
                        confidence_score=score_bd.final_score,
                        raw_confidence_score=df.confidence_score,
                        validation_verdict=score_bd.verdict.value,
                        score_breakdown=score_bd.model_dump(),
                        gate_decisions=rec["gate_decisions"],
                        semantic_status=sig_res.status,
                        semantic_reason=sig_res.reason,
                        corpus_score=corpus_match.corpus_score,
                        corpus_summary=corpus_match.summary,
                        clean_matched_token=red_tok.redacted_text,
                        focused_context_slice=red_focus.redacted_text,
                        enclosing_envelope_or_post=red_env.redacted_text,
                        matched_snippet=red_df_snip.redacted_text,
                        evidence_metadata={
                            **df.evidence_metadata,
                            "decoded_layer": art.decode_depth,
                            "transform_chain": art.transform_chain,
                            "semantic_artifacts": sig_res.extracted_artifacts,
                            "formatted_decoded_layers": rec["formatted_decoded_layers"],
                        },
                    )
                    if created:
                        page_findings_delta += 1
                        page_comp = max(page_comp, score_bd.final_score)
                        pending_events.append(
                            (
                                "pass2_finding_detected",
                                {
                                    "pass2_job_id": job.id,
                                    "wiki_id": wiki.id,
                                    "page_id": page_row.id,
                                    "url": snapshot.final_url,
                                    "page_slug": page_row.page_slug,
                                    "rule_id": f_row.rule_id,
                                    "family": f_row.family,
                                    "severity": f_row.severity,
                                    "confidence_score": f_row.confidence_score,
                                    "validation_verdict": f_row.validation_verdict,
                                    "author_handle": sanitized_author,
                                    "decoded_layer": art.decode_depth,
                                },
                            )
                        )

            if grouped_revs:
                repo.refresh_page_revision_diffs(page_row.id)

            # Update page-level scores
            page_row.timed_quiz_score = max(float(page_row.timed_quiz_score or 0.0), page_tq)
            page_row.retrieval_cache_score = max(float(page_row.retrieval_cache_score or 0.0), page_rc)
            page_row.carrier_exfil_score = max(float(page_row.carrier_exfil_score or 0.0), page_ce)
            page_row.composite_ai_score = max(float(page_row.composite_ai_score or 0.0), page_comp)
            if (
                page_has_probe
                and not page_has_non_probe
                and max(
                    float(page_row.timed_quiz_score or 0.0),
                    float(page_row.retrieval_cache_score or 0.0),
                    float(page_row.carrier_exfil_score or 0.0),
                )
                < 0.35
            ):
                page_row.dominant_population = "post_disclosure_probe"
            else:
                page_row.dominant_population = resolve_dominant_population(
                    page_row.timed_quiz_score,
                    page_row.retrieval_cache_score,
                    page_row.carrier_exfil_score,
                    page_row.composite_ai_score,
                )

            # Section 7.1(3): When api.php JSON / raw wikitext batch contains a Tier D trigger or carrier,
            # schedule Selenium verify_page() on the rendered article URL for visual/DOM corroboration.
            if (is_json_api or is_raw_wikitext) and not _is_httpx_fastpath_url(canon_page_url):
                has_tier_d = any(
                    f_row.rule_id in TIER_D_SANDBOX_RULES
                    for f_row in session.scalars(
                        select(WikiFinding).where(WikiFinding.page_id == page_row.id)
                    ).all()
                )
                has_carrier_dp = any(
                    dp_row.contains_executable_js or dp_row.contains_antibot_harness
                    for dp_row in session.scalars(
                        select(DecodedPayload).where(DecodedPayload.page_id == page_row.id)
                    ).all()
                )
                if has_tier_d or has_carrier_dp:
                    api_render_verify_targets.append((page_row.id, canon_page_url))

        wiki.gate_rejection_counts_json = dict(gate_rejections)
        queued_followups = (
            []
            if is_error_or_tombstone
            else [
                (adapter_res.priority_followup_urls, depth + 1, snapshot.final_url, -10),
                (adapter_res.followup_urls, depth + 1, snapshot.final_url, 0),
            ]
        )
        if progress_totals is not None:
            progress_totals["pages"] = int(progress_totals.get("pages", 0)) + 1
            progress_totals["revs"] = int(progress_totals.get("revs", 0)) + page_revs_delta
            progress_totals["findings"] = int(progress_totals.get("findings", 0)) + page_findings_delta
            progress_totals["rejected"] = int(progress_totals.get("rejected", 0)) + page_rejected_delta
            tot_pages_live = progress_totals["pages"]
            tot_revs_live = progress_totals["revs"]
            tot_findings_live = progress_totals["findings"]
            tot_rejected_live = progress_totals["rejected"]
        else:
            tot_pages_live = base_pages + pages_crawled + 1
            tot_revs_live = base_revs + revs_extracted + page_revs_delta
            tot_findings_live = base_findings + findings_created + page_findings_delta
            tot_rejected_live = rejected_findings_total + page_rejected_delta
        repo.update_pass2_job(
            job_id,
            pages_crawled=tot_pages_live,
            revisions_extracted=tot_revs_live,
            findings_count=tot_findings_live,
            rejected_findings_count=tot_rejected_live,
        )
        session.commit()
        pending_events.append(
            (
                "pass2_page_crawled",
                {
                    "pass2_job_id": job.id,
                    "wiki_id": wiki.id,
                    "url": snapshot.final_url,
                    "page_slug": adapter_res.page_slug,
                    "wiki_engine": adapter_res.wiki_engine,
                    "http_status": snapshot.http_status,
                    "browser_engine": b_engine,
                    "browser_verdict": b_verdict,
                    "pages_crawled": pages_crawled + 1,
                    "max_pages_per_wiki": config.max_pages_per_wiki,
                    "revisions_delta": page_revs_delta,
                    "findings_delta": page_findings_delta,
                    "rejected_delta": page_rejected_delta,
                    "total_pages_crawled": tot_pages_live,
                    "total_findings": tot_findings_live,
                },
            )
        )
        page_was_usable = bool(
            snapshot.http_status < 400 and not is_error_or_tombstone and not is_catchall_clone
        )
        return (
            page_revs_delta,
            page_findings_delta,
            page_rejected_delta,
            page_profile_ids,
            pending_events,
            queued_followups,
            abort_wiki_catchall,
            api_render_verify_targets,
            page_was_usable,
        )

    try:
        while True:
            if ctrl.stopped.is_set():
                was_stopped = True
                for t in inflight:
                    t.cancel()
                if inflight:
                    await asyncio.gather(*inflight.keys(), return_exceptions=True)
                inflight.clear()
                break

            while ctrl.paused.is_set() and not ctrl.stopped.is_set():
                if job.status != "paused":
                    repo.update_pass2_job(job.id, status="paused")
                    session.commit()
                    emit("pass2_paused", {"pass2_job_id": job.id, "wiki_id": wiki.id})
                await asyncio.sleep(0.2)

            if ctrl.stopped.is_set():
                continue
            if job.status == "paused" and not ctrl.paused.is_set():
                repo.update_pass2_job(job.id, status="running")
                session.commit()

            while len(inflight) < worker_count:
                nxt = frontier.pop()
                if nxt is None:
                    break
                task = asyncio.create_task(_fetch_item(nxt))
                inflight[task] = nxt

            if not inflight:
                break

            done_tasks, _ = await asyncio.wait(
                inflight.keys(),
                return_when=asyncio.FIRST_COMPLETED,
            )

            for done_t in done_tasks:
                item = inflight.pop(done_t)
                try:
                    snapshot = done_t.result()
                except asyncio.CancelledError:
                    continue
                except Exception as exc:
                    error_pages += 1
                    emit(
                        "pass2_page_error",
                        {
                            "pass2_job_id": job.id,
                            "wiki_id": wiki.id,
                            "url": item.url,
                            "error": sanitize_browser_error(exc, max_len=240),
                        },
                    )
                    continue

                if (
                    snapshot.browser_verification is not None
                    and snapshot.browser_verification.verdict == BrowserDOMVerdict.BROWSER_ERROR
                    and not (snapshot.raw_html or "").strip()
                ):
                    error_pages += 1
                    emit(
                        "pass2_page_error",
                        {
                            "pass2_job_id": job.id,
                            "wiki_id": wiki.id,
                            "url": snapshot.final_url or item.url,
                            "error": sanitize_browser_error(
                                snapshot.browser_verification.error or "Blank/failed browser navigation",
                                max_len=240,
                            ),
                        },
                    )
                    continue

                if is_rate_limited_response(snapshot.http_status, snapshot.raw_html):
                    rate_limited_pages += 1
                    emit(
                        "pass2_page_error",
                        {
                            "pass2_job_id": job.id,
                            "wiki_id": wiki.id,
                            "url": snapshot.final_url or item.url,
                            "error": f"Rate-limited by wiki host (HTTP {snapshot.http_status})",
                        },
                    )
                    continue

                if snapshot.final_url and not frontier.is_in_scope(snapshot.final_url):
                    final_host = (safe_urlsplit(snapshot.final_url).hostname or "").lower()
                    wiki_hosts = {
                        h.lower()
                        for h in (wiki.hostname or "", wiki.ip_address or "")
                        if h
                    }
                    is_same_reg_domain = bool(
                        final_host
                        and (
                            registrable_domain(final_host) in frontier.seed_reg_domains
                            or final_host in wiki_hosts
                        )
                    )
                    wiki_ip = (wiki.ip_address or "").strip().strip("[]")
                    final_mapped_ip = (
                        host_limiter.get_mapped_ip(final_host)
                        if (host_limiter is not None and final_host)
                        else None
                    )
                    is_same_ip_cluster = bool(
                        final_host
                        and wiki_ip
                        and final_mapped_ip
                        and wiki_ip == final_mapped_ip
                        and not is_loopback_host(wiki_ip)
                    )
                    # Allow only clean same-registrable-domain / same-IP-cluster root redirects at depth 0
                    # (never off-host redirects such as web.archive.org or cross-subwiki redirects).
                    allow_depth0_same_host = bool(
                        item.depth == 0
                        and (is_same_reg_domain or is_same_ip_cluster)
                        and not _DIFF_OR_EDIT_ONLY_WALL_URL_RE.search(snapshot.final_url)
                        and not frontier.allowed_path_prefixes.get(final_host)
                    )
                    if allow_depth0_same_host:
                        frontier.register_redirect_host(
                            snapshot.final_url,
                            allow_cross_domain_cluster=is_same_ip_cluster,
                        )
                    if not frontier.is_in_scope(snapshot.final_url):
                        # Permit same-registrable-domain SSO login redirects (not cross-subwiki escapes)
                        # to reach classify_access_restriction() so they are counted as requires_login.
                        effective_prefixes = (
                            frontier.allowed_path_prefixes.get(final_host)
                            or frontier._reg_path_prefixes.get(registrable_domain(final_host))
                        )
                        allow_sso_login_check = bool(
                            is_same_reg_domain
                            and (
                                not effective_prefixes
                                or bool(_DIFF_OR_EDIT_ONLY_WALL_URL_RE.search(snapshot.final_url))
                            )
                        )
                        early_restr = (
                            classify_access_restriction(
                                snapshot.http_status,
                                snapshot.raw_html or snapshot.visible_text,
                                title=snapshot.title,
                                final_url=snapshot.final_url or item.url,
                                headers=snapshot.headers,
                            )
                            if allow_sso_login_check
                            else None
                        )
                        if early_restr != "requires_login":
                            error_pages += 1
                            emit(
                                "pass2_page_error",
                                {
                                    "pass2_job_id": job.id,
                                    "wiki_id": wiki.id,
                                    "url": snapshot.final_url,
                                    "error": f"Off-scope post-redirect URL rejected: {snapshot.final_url[:180]}",
                                },
                            )
                            continue

                restr_kind = classify_access_restriction(
                    snapshot.http_status,
                    snapshot.raw_html or snapshot.visible_text,
                    title=snapshot.title,
                    final_url=snapshot.final_url or item.url,
                    headers=snapshot.headers,
                )
                if restr_kind == "bot_challenged":
                    bot_challenged_pages += 1
                    gate_rejections["G3_BOT_CHALLENGE_INTERSTITIAL"] += 1
                    emit(
                        "pass2_page_error",
                        {
                            "pass2_job_id": job.id,
                            "wiki_id": wiki.id,
                            "url": snapshot.final_url or item.url,
                            "error": "Bot challenge interstitial (Cloudflare/Anubis/WAF)",
                        },
                    )
                    continue
                if restr_kind == "requires_login":
                    eff_url = snapshot.final_url or item.url
                    is_diff_or_edit_wall = bool(_DIFF_OR_EDIT_ONLY_WALL_URL_RE.search(eff_url))
                    if is_diff_or_edit_wall:
                        diff_only_login_walled_pages += 1
                    else:
                        login_walled_pages += 1
                        is_primary_index_url = bool(
                            _PRIMARY_INDEX_URL_RE.search(eff_url)
                            or _PRIMARY_INDEX_URL_RE.search(item.url)
                        )
                        if is_primary_index_url:
                            primary_index_login_walled = True
                        elif item.depth == 0:
                            landing_login_walled = True
                    gate_rejections["G3_LOGIN_OR_PERMISSION_WALL"] += 1
                    emit(
                        "pass2_page_error",
                        {
                            "pass2_job_id": job.id,
                            "wiki_id": wiki.id,
                            "url": eff_url,
                            "error": f"Login or permission wall (HTTP {snapshot.http_status})",
                        },
                    )
                    continue

                if snapshot.http_status >= 500 or is_access_locked_response(
                    snapshot.http_status,
                    snapshot.raw_html,
                ):
                    error_pages += 1
                    if snapshot.http_status in ERROR_HTTP_STATUSES or snapshot.http_status >= 500:
                        gate_rejections["G3_HTTP_STATUS_AND_TOMBSTONE_GATE"] += 1
                    emit(
                        "pass2_page_error",
                        {
                            "pass2_job_id": job.id,
                            "wiki_id": wiki.id,
                            "url": snapshot.final_url or item.url,
                            "error": f"Unusable wiki response (HTTP {snapshot.http_status})",
                        },
                    )
                    continue

                # Execute Stage 3 carrier sandbox asynchronously BEFORE entering sync SQLite transaction
                if browser_page_sem is not None:
                    async with browser_page_sem:
                        await _run_carrier_sandboxes_for_snapshot(
                            snapshot=snapshot,
                            browser_pool=browser_pool,
                            carrier_wait_ms=config.carrier_sandbox_wait_ms,
                            sandbox_cache=sandbox_cache,
                            emit=emit,
                            job_id=job_id,
                            wiki_id=wiki_id,
                        )
                else:
                    await _run_carrier_sandboxes_for_snapshot(
                        snapshot=snapshot,
                        browser_pool=browser_pool,
                        carrier_wait_ms=config.carrier_sandbox_wait_ms,
                        sandbox_cache=sandbox_cache,
                        emit=emit,
                        job_id=job_id,
                        wiki_id=wiki_id,
                    )

                try:
                    (
                        r_delta,
                        f_delta,
                        rej_delta,
                        p_ids,
                        evs,
                        followups,
                        should_abort,
                        api_render_targets,
                        page_was_usable,
                    ) = _process_snapshot_in_tx(
                        snapshot=snapshot,
                        depth=item.depth,
                    )
                except Exception as exc:
                    session.rollback()
                    wiki = repo.get_wiki_target(wiki_id) or wiki
                    job = repo.get_pass2_job(job_id) or job
                    page_processing_errors += 1
                    emit(
                        "pass2_page_error",
                        {
                            "pass2_job_id": job_id,
                            "wiki_id": wiki_id,
                            "url": snapshot.final_url or item.url,
                            "error": f"{type(exc).__name__}: {exc}"[:300],
                        },
                    )
                    continue

                if browser_pool is not None and api_render_targets:
                    for pg_id, render_url in api_render_targets:
                        if render_url in verified_render_urls:
                            continue
                        verified_render_urls.add(render_url)
                        try:
                            if browser_page_sem is not None:
                                async with browser_page_sem:
                                    rv_bver = await asyncio.to_thread(
                                        browser_pool.verify_page,
                                        render_url,
                                        wiki_engine=wiki.wiki_engine or "mediawiki",
                                        capture_screenshot=config.capture_screenshots,
                                        capture_cdp=config.capture_cdp_har,
                                    )
                            else:
                                rv_bver = await asyncio.to_thread(
                                    browser_pool.verify_page,
                                    render_url,
                                    wiki_engine=wiki.wiki_engine or "mediawiki",
                                    capture_screenshot=config.capture_screenshots,
                                    capture_cdp=config.capture_cdp_har,
                                )
                            pg_obj = session.get(WikiPage, pg_id)
                            if pg_obj is not None and rv_bver is not None:
                                shot_f, shot_e = _persist_page_screenshots(wiki.id, pg_obj.id, rv_bver)
                                if shot_f and not pg_obj.screenshot_full_path:
                                    pg_obj.screenshot_full_path = shot_f
                                if shot_e and not pg_obj.screenshot_element_path:
                                    pg_obj.screenshot_element_path = shot_e
                                if shot_f and not wiki.landing_screenshot_path:
                                    wiki.landing_screenshot_path = shot_f
                                pg_obj.browser_engine = rv_bver.browser_engine
                                if pg_obj.browser_verdict in (None, "", "SKIPPED"):
                                    pg_obj.browser_verdict = rv_bver.verdict.value
                                pg_obj.browser_score = max(
                                    float(pg_obj.browser_score or 0.0), float(rv_bver.browser_score)
                                )
                                if rv_bver.wiki_container_selector and not pg_obj.wiki_container_selector:
                                    pg_obj.wiki_container_selector = rv_bver.wiki_container_selector
                                if rv_bver.cdp_network_summary:
                                    pg_obj.cdp_network_summary_json = rv_bver.cdp_network_summary.model_dump()
                                if rv_bver.runtime_telemetry and not pg_obj.runtime_telemetry_json:
                                    pg_obj.runtime_telemetry_json = rv_bver.runtime_telemetry.model_dump()
                                session.commit()
                        except Exception:
                            session.rollback()
                            wiki = repo.get_wiki_target(wiki_id) or wiki
                            job = repo.get_pass2_job(job_id) or job

                if should_abort:
                    aborted_as_catchall = True
                    for t in inflight:
                        t.cancel()
                    if inflight:
                        await asyncio.gather(*inflight.keys(), return_exceptions=True)
                    inflight.clear()
                    break

                pages_crawled += 1
                if page_was_usable:
                    usable_pages_crawled += 1
                    if _PRIMARY_INDEX_URL_RE.search(snapshot.final_url or item.url) or _PRIMARY_INDEX_URL_RE.search(
                        item.url
                    ):
                        primary_index_usable = True
                revs_extracted += r_delta
                findings_created += f_delta
                rejected_findings_total += rej_delta
                touched_profile_ids.update(p_ids)
                for url_list, d_next, p_url, boost in followups:
                    _enqueue_filtered(url_list, depth=d_next, parent_url=p_url, boost=boost)
                for ev_name, ev_payload in evs:
                    emit(ev_name, ev_payload)

            if aborted_as_catchall:
                break

        # Generate grounded handle portraits for all touched authentic handles on this wiki
        if touched_profile_ids:
            profs = list(
                session.scalars(
                    select(AgentHandleProfile).where(AgentHandleProfile.id.in_(touched_profile_ids))
                ).all()
            )
            use_llm_portraits = bool(
                (os.environ.get("WIKI_SPIDER_LLM_API_KEY") or settings.llm_api_key or "").strip()
            )
            for prof in profs:
                if is_synthetic_handle(prof.handle)[0]:
                    continue
                try:
                    generate_validated_portrait(session, prof, use_llm=use_llm_portraits)
                except Exception:
                    pass

        # Merge unredacted RC/history edit events across distinct RC windows (e.g. 30d & 365d)
        # via multiset union (max count per exact tuple) to avoid double-counting overlapping windows
        # while preserving legitimate multiple edits within the same minute on a single RC page.
        unredacted_structural_events: list[StructuralEditEvent] = []
        if unredacted_rc_events_by_url:
            merged_rc_counts: Counter[tuple[str, str, datetime | None, str | None, str | None]] = Counter()
            for ev_list in unredacted_rc_events_by_url.values():
                page_counts: Counter[tuple[str, str, datetime | None, str | None, str | None]] = Counter(
                    (ev.page_slug, ev.author_handle, ev.timestamp, ev.ip_address, ev.cloud_host)
                    for ev in ev_list
                )
                for key, cnt in page_counts.items():
                    if cnt > merged_rc_counts[key]:
                        merged_rc_counts[key] = cnt
            for (slug, author, ts, ip_addr, c_host), cnt in merged_rc_counts.items():
                for _ in range(cnt):
                    unredacted_structural_events.append(
                        StructuralEditEvent(
                            page_slug=slug,
                            author_handle=author,
                            timestamp=ts,
                            ip_address=ip_addr,
                            cloud_host=c_host,
                        )
                    )

        persisted_pages_count = int(
            session.scalar(select(func.count(WikiPage.id)).where(WikiPage.wiki_target_id == wiki.id)) or 0
        )
        if aborted_as_catchall:
            updated_wiki = repo.rollup_wiki_target_verdict(
                wiki.id,
                extra_structural_events=unredacted_structural_events or None,
            )
            if updated_wiki is not None:
                updated_wiki.pass2_status = "rejected_catchall"
                updated_wiki.is_wiki = False
                updated_wiki.ai_verdict = "rejected_non_wiki"
                updated_wiki.gate_rejection_counts_json = dict(gate_rejections)
        elif (
            (usable_pages_crawled == 0 and prior_persisted_pages_count == 0)
            or (
                usable_pages_crawled == 0
                and (bot_challenged_pages > 0 or (login_walled_pages + diff_only_login_walled_pages) > 0)
            )
            or (pages_crawled == 0 and persisted_pages_count == 0)
        ):
            wiki = repo.get_wiki_target(wiki.id) or wiki
            if gate_rejections:
                wiki.gate_rejection_counts_json = dict(gate_rejections)
            total_login_hits = login_walled_pages + diff_only_login_walled_pages
            if bot_challenged_pages > 0 and bot_challenged_pages >= total_login_hits:
                wiki.pass2_status = "bot_challenged"
                wiki.ai_verdict = "bot_challenged"
                wiki.ai_activity_score = 0.0
                wiki.dominant_population = "benign"
                wiki.error_reason = (
                    f"Blocked by Cloudflare / anti-bot challenge interstitial ({bot_challenged_pages} page(s))"
                )[:512]
                wiki.last_crawled_at = datetime.now(UTC)
                updated_wiki = wiki
            elif total_login_hits > 0:
                wiki.pass2_status = "requires_login"
                wiki.ai_verdict = "requires_login"
                wiki.ai_activity_score = 0.0
                wiki.dominant_population = "benign"
                wiki.has_open_write_surface = False
                wiki.error_reason = (
                    f"Wiki requires authentication ({total_login_hits}/{max(1, total_login_hits)} pages returned login/permission wall)"
                )[:512]
                wiki.last_crawled_at = datetime.now(UTC)
                updated_wiki = wiki
            else:
                wiki.pass2_status = "failed"
                fail_reason = (
                    f"No readable wiki pages retrieved "
                    f"(rate_limited={rate_limited_pages}, errors={error_pages + page_processing_errors})"
                )
                wiki.error_reason = fail_reason[:512]
                if wiki.ai_verdict not in (
                    "confirmed_ai_swarm",
                    "suspected_ai_activity",
                    "post_disclosure_probe",
                    "clean_wiki",
                    "rejected_non_wiki",
                ):
                    wiki.ai_verdict = "unverified"
                updated_wiki = wiki
                emit(
                    "pass2_wiki_error",
                    {
                        "pass2_job_id": job.id,
                        "wiki_id": wiki.id,
                        "candidate_url": wiki.candidate_url,
                        "error": fail_reason,
                    },
                )
        else:
            updated_wiki = repo.rollup_wiki_target_verdict(
                wiki.id,
                extra_structural_events=unredacted_structural_events or None,
            )
            if updated_wiki is not None:
                updated_wiki.gate_rejection_counts_json = dict(gate_rejections)
                total_attempted: int = usable_pages_crawled + login_walled_pages + bot_challenged_pages
                verified_tp_count = int(
                    session.scalar(
                        select(func.count(WikiFinding.id)).where(
                            WikiFinding.wiki_target_id == updated_wiki.id,
                            WikiFinding.validation_verdict == "VERIFIED_TRUE_POSITIVE",
                            WikiFinding.rule_id != "SIG_POST_DISCLOSURE_REPLICA_PROBE",
                        )
                    )
                    or 0
                )
                if verified_tp_count == 0 and total_attempted > 0:
                    if bot_challenged_pages > 0 and (bot_challenged_pages * 2) >= total_attempted:
                        updated_wiki.pass2_status = "bot_challenged"
                        updated_wiki.ai_verdict = "bot_challenged"
                        updated_wiki.ai_activity_score = 0.0
                        updated_wiki.dominant_population = "benign"
                        updated_wiki.error_reason = (
                            f"Blocked by Cloudflare / anti-bot challenge interstitial "
                            f"({bot_challenged_pages}/{total_attempted} pages)"
                        )[:512]
                    elif (
                        (login_walled_pages > 0 and (login_walled_pages * 2) >= total_attempted)
                        or ((landing_login_walled or primary_index_login_walled) and not primary_index_usable)
                    ):
                        updated_wiki.pass2_status = "requires_login"
                        updated_wiki.ai_verdict = "requires_login"
                        updated_wiki.ai_activity_score = 0.0
                        updated_wiki.dominant_population = "benign"
                        updated_wiki.has_open_write_surface = False
                        updated_wiki.error_reason = (
                            f"Wiki requires authentication ({login_walled_pages}/{total_attempted} pages returned login/permission wall)"
                        )[:512]
            if was_stopped and updated_wiki:
                updated_wiki.pass2_status = "failed"
        session.commit()

        if updated_wiki:
            emit(
                "pass2_wiki_verdict",
                {
                    "pass2_job_id": job.id,
                    "wiki_id": updated_wiki.id,
                    "candidate_url": updated_wiki.candidate_url,
                    "wiki_engine": updated_wiki.wiki_engine,
                    "pass2_status": updated_wiki.pass2_status,
                    "ai_verdict": updated_wiki.ai_verdict,
                    "ai_activity_score": updated_wiki.ai_activity_score,
                    "dominant_population": updated_wiki.dominant_population,
                    "pages_crawled_count": pages_crawled,
                    "total_pages_on_wiki": updated_wiki.pages_crawled_count,
                    "findings_count": updated_wiki.findings_count,
                    "revisions_analyzed_count": updated_wiki.revisions_analyzed_count,
                    "rejected_findings_count": rejected_findings_total,
                    "gate_rejection_counts": dict(gate_rejections),
                    "error_reason": updated_wiki.error_reason,
                    "rejection_summary": updated_wiki.rejection_summary,
                    "wiki_index": wiki_index,
                    "wikis_planned": wikis_planned,
                    "is_cluster_failover": is_cluster_failover,
                    "failover_from_wiki_id": failover_from_wiki_id,
                    "worker_id": worker_id,
                    "network_key": network_key,
                },
            )
    except Exception as exc:
        session.rollback()
        w_err = repo.get_wiki_target(wiki_id)
        if w_err is not None:
            w_err.pass2_status = "failed"
            w_err.error_reason = f"{type(exc).__name__}: {exc}"[:512]
            session.commit()
        raise
    finally:
        if inflight:
            pending_inflight = list(inflight.keys())
            inflight.clear()
            await _cancel_and_drain_tasks(pending_inflight, timeout=2.0)

    return pages_crawled, revs_extracted, findings_created, rejected_findings_total, dict(gate_rejections), was_stopped


_NON_RESOLVABLE_TEST_TLDS = (".example", ".invalid", ".test", ".localhost")


def _target_network_key(target: WikiTarget, host_to_ip: dict[str, str]) -> str:
    """Compute a stable network key for balancing crawl workers (at most one worker per network).

    Grouping precedence:
    1. Resolved non-loopback IP -> enclosing IPv4 `/24` or IPv6 `/64` CIDR (`net:<cidr>`).
    2. Pre-populated non-loopback `cidr_subnet` -> `net:<cidr>`.
    3. Loopback host (`127.0.0.1`, `::1`, `localhost`) -> `local:<host>:<port>` so separate local ports can run in parallel.
    4. Unresolved hostname -> `domain:<registrable_domain>`.
    """
    sp = safe_urlsplit(target.candidate_url or "")
    host = (target.hostname or sp.hostname or "").strip().lower().strip("[]")
    bare_host = host.removeprefix("www.")

    try:
        sp_port = sp.port
    except ValueError:
        sp_port = None
    eff_port = sp_port or target.port or (443 if (sp.scheme or target.scheme or "").lower() == "https" else 80)

    raw_ip = str(target.ip_address or "").strip().strip("[]")
    if not raw_ip or raw_ip in ("0.0.0.0", "::"):
        raw_ip = (
            host_to_ip.get(host)
            or host_to_ip.get(bare_host)
            or ""
        ).strip().strip("[]")

    if not raw_ip and host:
        try:
            ipaddress.ip_address(host)
            raw_ip = host
        except ValueError:
            pass

    if raw_ip and raw_ip not in ("0.0.0.0", "::"):
        if is_loopback_host(raw_ip):
            return f"local:{raw_ip}:{eff_port}"
        cidr = ip_to_cidr_subnet(raw_ip)
        if cidr:
            return f"net:{cidr}"
        return f"ip:{raw_ip}"

    pre_cidr = str(target.cidr_subnet or "").strip()
    if pre_cidr and not pre_cidr.startswith(("127.", "::1/", "0.0.0.0")):
        return f"net:{pre_cidr}"

    if host:
        if is_loopback_host(host):
            return f"local:{host}:{eff_port}"
        reg = registrable_domain(host) or host
        return f"domain:{reg}"

    return f"target:{target.id}"


class _NetworkBalancedTargetScheduler:
    """Schedules wiki targets across workers so at most one worker is active on any network at a time.

    - When a worker scans pending targets, targets belonging to a network currently active on
      another worker are skipped (deferred) so this worker moves immediately to a free network.
    - When a worker finishes a target on network `N`, it preferentially claims the next deferred
      target on network `N` so skipped targets are completed sequentially by that worker later.
    """

    def __init__(
        self,
        targets: Sequence[WikiTarget],
        host_to_ip: dict[str, str],
        ctrl: _Pass2JobControl,
    ) -> None:
        self._pending: list[tuple[WikiTarget, str]] = [
            (t, _target_network_key(t, host_to_ip)) for t in targets
        ]
        self._ctrl = ctrl
        self._active_networks: dict[str, int] = {}
        self._cond = asyncio.Condition()
        self.distinct_networks_count: int = len({nk for _, nk in self._pending})
        self.deferred_skips_count: int = 0

    async def acquire(
        self,
        worker_id: int,
        previous_network: str | None = None,
    ) -> tuple[WikiTarget, str] | None:
        """Atomically continue on `previous_network` if pending work remains, else acquire a free network."""
        async with self._cond:
            if previous_network is not None and not self._ctrl.stopped.is_set():
                for idx, (target, net_key) in enumerate(self._pending):
                    if net_key == previous_network:
                        self._pending.pop(idx)
                        self._active_networks[net_key] = worker_id
                        if not self._pending:
                            self._cond.notify_all()
                        return target, net_key

            if previous_network is not None and self._active_networks.get(previous_network) == worker_id:
                self._active_networks.pop(previous_network, None)
                self._cond.notify_all()

            while True:
                if self._ctrl.stopped.is_set() or not self._pending:
                    self._cond.notify_all()
                    return None

                skipped_this_scan = 0
                for idx, (target, net_key) in enumerate(self._pending):
                    if net_key in self._active_networks:
                        skipped_this_scan += 1
                        continue
                    self._pending.pop(idx)
                    self._active_networks[net_key] = worker_id
                    self.deferred_skips_count += skipped_this_scan
                    if not self._pending:
                        self._cond.notify_all()
                    return target, net_key

                # All remaining pending targets belong to networks currently owned by other active workers.
                # Wait briefly (polling timeout ensures external cross-thread stop events wake promptly).
                try:
                    await asyncio.wait_for(self._cond.wait(), timeout=0.5)
                except TimeoutError:
                    continue

    async def release(self, worker_id: int, network_key: str | None) -> None:
        """Release a worker's active network on exit/stop/cancellation and wake any waiting workers."""
        if network_key is None:
            return
        async with self._cond:
            if self._active_networks.get(network_key) == worker_id:
                self._active_networks.pop(network_key, None)
            self._cond.notify_all()

    async def notify_stop(self) -> None:
        """Wake all workers waiting on busy networks when crawl stops or cancels."""
        async with self._cond:
            self._cond.notify_all()


async def _resolve_missing_target_ips_for_limiter(
    targets: list[WikiTarget],
    host_to_ip: dict[str, str],
    *,
    timeout_sec: float = 1.5,
    max_concurrency: int = 24,
    emit: Callable[[str, dict[str, Any]], None] | None = None,
    job_id: int | None = None,
) -> dict[str, str]:
    """Resolve missing backend IPs for direct `seed_urls` targets so shared-IP clusters share rate limits."""
    unresolved: dict[str, list[WikiTarget]] = {}
    for t_obj in targets:
        t_ip = str(t_obj.ip_address or "").strip()
        if t_ip and t_ip not in ("0.0.0.0", "::"):
            continue
        cand_host = (t_obj.hostname or safe_urlsplit(t_obj.candidate_url or "").hostname or "").strip().lower().strip("[]")
        if not cand_host or cand_host in host_to_ip or is_loopback_host(cand_host):
            continue
        if cand_host.endswith(_NON_RESOLVABLE_TEST_TLDS):
            continue
        try:
            ipaddress.ip_address(cand_host)
            continue
        except ValueError:
            pass
        unresolved.setdefault(cand_host, []).append(t_obj)

    if not unresolved:
        return host_to_ip

    total_hosts = len(unresolved)
    started_at = time.monotonic()
    last_progress_at = started_at
    checked_hosts = 0
    resolved_hosts = 0
    if emit is not None:
        emit(
            "pass2_dns_resolving",
            {
                "pass2_job_id": job_id,
                "unresolved_hosts": total_hosts,
                "total_targets": len(targets),
            },
        )

    loop = asyncio.get_running_loop()
    dns_sem = asyncio.Semaphore(max(1, int(max_concurrency)))

    async def _lookup_one(host: str) -> tuple[str, str]:
        nonlocal checked_hosts, resolved_hosts, last_progress_at
        resolved_ip = ""
        async with dns_sem:
            try:
                infos = await asyncio.wait_for(
                    loop.getaddrinfo(host, None, type=socket.SOCK_STREAM),
                    timeout=timeout_sec,
                )
                for _fam, _typ, _proto, _canon, sockaddr in infos:
                    if sockaddr and sockaddr[0]:
                        resolved_ip = str(sockaddr[0]).strip()
                        break
            except Exception:
                pass
        checked_hosts += 1
        if resolved_ip and resolved_ip not in ("0.0.0.0", "::") and not is_loopback_host(resolved_ip):
            resolved_hosts += 1
        if emit is not None and checked_hosts < total_hosts:
            now = time.monotonic()
            if (now - last_progress_at) >= 2.5 or (checked_hosts % 100 == 0):
                last_progress_at = now
                emit(
                    "pass2_dns_progress",
                    {
                        "pass2_job_id": job_id,
                        "checked_hosts": checked_hosts,
                        "total_hosts": total_hosts,
                        "resolved_hosts": resolved_hosts,
                        "unresolved_hosts": checked_hosts - resolved_hosts,
                        "elapsed_sec": round(now - started_at, 2),
                    },
                )
        return host, resolved_ip

    dns_tasks = [asyncio.create_task(_lookup_one(h)) for h in unresolved]
    try:
        results = await asyncio.gather(*dns_tasks, return_exceptions=False)
    except BaseException:
        await _cancel_and_drain_tasks(dns_tasks, timeout=1.0)
        raise
    for host, resolved_ip in results:
        if resolved_ip and resolved_ip not in ("0.0.0.0", "::") and not is_loopback_host(resolved_ip):
            host_to_ip[host] = resolved_ip
            bare = host.removeprefix("www.")
            if bare and bare != host:
                host_to_ip.setdefault(bare, resolved_ip)
            for t_obj in unresolved.get(host) or ():
                if not (t_obj.ip_address or "").strip():
                    t_obj.ip_address = resolved_ip
                if not (t_obj.cidr_subnet or "").strip():
                    t_obj.cidr_subnet = ip_to_cidr_subnet(resolved_ip)

    if emit is not None:
        emit(
            "pass2_dns_resolved",
            {
                "pass2_job_id": job_id,
                "total_hosts": total_hosts,
                "resolved_hosts": resolved_hosts,
                "unresolved_hosts": total_hosts - resolved_hosts,
                "elapsed_sec": round(time.monotonic() - started_at, 2),
            },
        )
    return host_to_ip


async def execute_pass2_crawl_async(
    session: Session,
    config: Pass2JobConfig,
    *,
    event_callback: Callable[[dict[str, Any]], None] | None = None,
    job_id: int | None = None,
) -> dict[str, Any]:
    """Execute Pass 2 deep wiki crawl with Selenium 4 + CDP pool and 5-stage inline verification."""
    repo = WikiSpiderRepository(session)

    def _emit(event_type: str, payload: dict[str, Any]) -> None:
        if event_callback:
            try:
                event_callback({"event": event_type, "ts": datetime.now(UTC).isoformat(), **payload})
            except Exception:
                pass

    targets: list[WikiTarget] = []
    seen_target_ids: set[int] = set()
    if config.wiki_target_ids:
        for t_row in repo.get_wiki_targets_by_ids(config.wiki_target_ids):
            tid = int(t_row.id)
            if tid not in seen_target_ids:
                seen_target_ids.add(tid)
                targets.append(t_row)

    if config.handoff_targets:
        from sentinal_wiki_spider.forensics.target_ingestor import ingest_discovered_targets

        ingest_res = ingest_discovered_targets(session, config.handoff_targets)
        ingested_ids = [
            int(wid) for wid in (ingest_res.get("crawlable_wiki_ids") or []) if int(wid) not in seen_target_ids
        ]
        if ingested_ids:
            for t_row in repo.get_wiki_targets_by_ids(ingested_ids):
                tid = int(t_row.id)
                if tid not in seen_target_ids:
                    seen_target_ids.add(tid)
                    targets.append(t_row)

    preset_specs_to_load: list[str] = list(config.preset_ids or [])
    direct_seed_urls: list[str] = []
    for raw_seed in config.seed_urls:
        trimmed_seed = str(raw_seed or "").strip()
        if trimmed_seed.lower().startswith("preset:"):
            preset_specs_to_load.append(trimmed_seed)
        elif trimmed_seed:
            direct_seed_urls.append(trimmed_seed)

    if preset_specs_to_load:
        from sentinal_wiki_spider.forensics.target_ingestor import ingest_discovered_targets
        from sentinal_wiki_spider.presets import load_preset_target_records_many

        preset_records = load_preset_target_records_many(
            preset_specs_to_load,
            presets_dir=config.presets_dir,
            raise_on_unknown=True,
        )
        if config.source_pass1_job_id is not None:
            preset_records = [
                rec.model_copy(update={"source_pass1_job_id": config.source_pass1_job_id})
                if rec.source_pass1_job_id is None
                else rec
                for rec in preset_records
            ]
        if preset_records:
            preset_ingest = ingest_discovered_targets(session, preset_records)
            preset_ids_out = [
                int(wid)
                for wid in (preset_ingest.get("crawlable_wiki_ids") or [])
                if int(wid) not in seen_target_ids
            ]
            if preset_ids_out:
                for t_row in repo.get_wiki_targets_by_ids(preset_ids_out):
                    tid = int(t_row.id)
                    if tid not in seen_target_ids:
                        seen_target_ids.add(tid)
                        targets.append(t_row)

    for raw_seed in direct_seed_urls:
        clean_seed = canonicalize_url(raw_seed) or raw_seed.strip()
        if not clean_seed:
            continue
        if any(t.candidate_url == clean_seed for t in targets):
            continue
        existing_target = session.scalar(
            select(WikiTarget)
            .where(WikiTarget.candidate_url == clean_seed)
            .order_by(WikiTarget.id.desc())
            .limit(1)
        )
        if existing_target is not None:
            tid = int(existing_target.id)
            if tid not in seen_target_ids:
                seen_target_ids.add(tid)
                targets.append(existing_target)
            continue
        sp = safe_urlsplit(clean_seed)
        host = (sp.hostname or "").lower().strip("[]")
        try:
            sp_port = sp.port
        except ValueError:
            sp_port = None
        port = sp_port or (443 if sp.scheme == "https" else 80)
        seed_ip = ""
        seed_cidr = ""
        seed_hostname = host
        if host:
            try:
                from sentinal_wiki_spider.crawler.frontier import ip_to_cidr_subnet

                ip_obj = ipaddress.ip_address(host)
                seed_ip = str(ip_obj)
                seed_cidr = ip_to_cidr_subnet(seed_ip)
                seed_hostname = ""
            except ValueError:
                pass
        t_row = repo.upsert_wiki_target(
            pass1_job_id=config.source_pass1_job_id,
            ip_address=seed_ip,
            cidr_subnet=seed_cidr,
            port=port,
            scheme=sp.scheme or "http",
            hostname=seed_hostname,
            candidate_url=clean_seed,
            is_alive=True,
            is_wiki=True,
            pass1_status="wiki_confirmed",
            wiki_engine=_infer_engine_from_url(clean_seed),
            wiki_confidence_score=0.80,
        )
        seen_target_ids.add(int(t_row.id))
        targets.append(t_row)

    # Deduplicate by host_cluster_id if enabled (preferring HTTPS + hostname over HTTP/bare IP) & link alias targets
    cluster_aliases_by_primary: dict[int, list[int]] = {}
    if config.deduplicate_host_clusters and len(targets) > 1:
        ordered_targets = sorted(
            targets,
            key=lambda w: (
                0 if (w.scheme or "").lower() == "https" else 1,
                0 if (w.hostname and w.hostname != w.ip_address) else 1,
                -(w.wiki_confidence_score or 0.0),
                w.id,
            ),
        )
        deduped: list[WikiTarget] = []
        primary_by_cluster: dict[str, WikiTarget] = {}
        for t in ordered_targets:
            cid = (t.host_cluster_id or "").strip()
            if cid and cid in primary_by_cluster:
                primary = primary_by_cluster[cid]
                cluster_aliases_by_primary.setdefault(int(primary.id), []).append(int(t.id))
                p_det = dict(t.protocol_details_json or {})
                p_det["canonical_cluster_target_id"] = int(primary.id)
                p_det["canonical_cluster_url"] = str(primary.candidate_url or "")
                t.protocol_details_json = p_det
                if t.pass2_status not in ("completed", "rejected_catchall"):
                    t.pass2_status = "clustered_alias"
                continue
            if cid:
                primary_by_cluster[cid] = t
            deduped.append(t)
        targets = deduped

    target_ids = [t.id for t in targets]
    seed_urls = [t.candidate_url for t in targets]

    requested_engine = (config.browser_engine or settings.pass2_browser_engine or "selenium").strip().lower()
    pool_size = max(1, min(8, int(config.browser_pool_size or settings.pass2_browser_pool_size)))

    job = repo.get_pass2_job(job_id) if job_id is not None else None
    cfg_payload = {
        "concurrency": max(1, int(config.concurrency)),
        "max_pages_per_wiki": max(1, int(config.max_pages_per_wiki)),
        "max_depth": max(0, int(config.max_depth)),
        "follow_revision_history": config.follow_revision_history,
        "fetch_raw_wikitext": config.fetch_raw_wikitext,
        "request_timeout_sec": config.request_timeout_sec,
        "browser_engine": requested_engine,
        "browser_pool_size": pool_size,
        "headless": bool(config.headless),
        "capture_screenshots": bool(config.capture_screenshots),
        "capture_cdp_har": bool(config.capture_cdp_har),
    }
    if job is None:
        job = repo.create_pass2_job(
            name=config.name,
            wiki_target_ids=target_ids,
            seed_urls=seed_urls,
            crawl_config=cfg_payload,
            source_pass1_job_id=config.source_pass1_job_id,
        )
    else:
        job.wiki_target_ids_json = target_ids
        job.seed_urls_json = seed_urls
        job.crawl_config_json = cfg_payload
        if job.status == "queued":
            job.status = "running"
        if job.started_at is None:
            job.started_at = datetime.now(UTC)
    job.browser_engine = requested_engine[:64]
    session.commit()

    ctrl_key = _pass2_ctrl_key(session, job.id)
    ctrl = _register_pass2_ctrl(ctrl_key)
    with _PASS2_LOCK:
        ctrl.active = True
        ctrl.scheduled = False

    browser_pool: BrowserBackend | None = None
    active_browser_engine = requested_engine
    browser_fallback_reason: str | None = None
    if targets and requested_engine in ("selenium", "hybrid", "playwright"):
        def _browser_status_cb(status: str, detail: dict[str, Any]) -> None:
            _emit("pass2_browser_status", {"pass2_job_id": job.id, "status": status, **detail})

        try:
            browser_pool = create_browser_pool(
                browser_engine=requested_engine,
                pool_size=min(pool_size, max(1, len(targets))),
                headless=config.headless,
                page_timeout_sec=max(5.0, float(config.request_timeout_sec)),
                render_settle_ms=settings.pass2_render_settle_ms,
                status_callback=_browser_status_cb,
            )
            if browser_pool is None:
                active_browser_engine = "httpx"
        except Exception as exc:
            browser_pool = None
            active_browser_engine = "httpx"
            browser_fallback_reason = f"{type(exc).__name__}: {exc}"[:300]
            repo.update_pass2_job(job.id, browser_engine="httpx")
            session.commit()

    clustered_aliases_count = sum(len(v) for v in cluster_aliases_by_primary.values())
    _emit(
        "pass2_started",
        {
            "pass2_job_id": job.id,
            "name": job.name,
            "wikis_planned": len(targets),
            "clustered_aliases_count": clustered_aliases_count,
            "concurrency": cfg_payload["concurrency"],
            "max_pages_per_wiki": cfg_payload["max_pages_per_wiki"],
            "max_depth": cfg_payload["max_depth"],
            "requested_browser_engine": requested_engine,
            "browser_engine": active_browser_engine,
            "browser_pool_size": pool_size,
            "headless": cfg_payload["headless"],
            "capture_screenshots": cfg_payload["capture_screenshots"],
        },
    )
    if browser_fallback_reason:
        _emit(
            "pass2_browser_fallback",
            {
                "pass2_job_id": job.id,
                "requested_browser_engine": requested_engine,
                "active_browser_engine": active_browser_engine,
                "error": browser_fallback_reason,
            },
        )

    total_pages = 0
    total_revs = 0
    total_findings = 0
    total_rejected = 0
    agg_gate_rejections: Counter[str] = Counter()
    wikis_with_ai = 0
    wikis_completed = 0
    wikis_failed = 0
    was_stopped = False
    progress_totals = {"pages": 0, "revs": 0, "findings": 0, "rejected": 0}

    # Key HostRateLimiter by resolved backend IP so multi-vhost clusters share rate limits (Change 7 §8.3)
    host_to_ip: dict[str, str] = {}
    for t_obj in targets:
        t_ip = str(t_obj.ip_address or "").strip()
        if t_ip and t_ip != "0.0.0.0":
            if t_obj.hostname:
                host_to_ip[t_obj.hostname.lower()] = t_ip
            u_host = (safe_urlsplit(t_obj.candidate_url or "").hostname or "").lower()
            if u_host:
                host_to_ip[u_host] = t_ip
    for alias_list in cluster_aliases_by_primary.values():
        for a_id in alias_list:
            a_obj = repo.get_wiki_target(a_id)
            if a_obj is not None and a_obj.ip_address and a_obj.ip_address != "0.0.0.0":
                if a_obj.hostname:
                    host_to_ip[a_obj.hostname.lower()] = a_obj.ip_address
                u_host = (safe_urlsplit(a_obj.candidate_url or "").hostname or "").lower()
                if u_host:
                    host_to_ip[u_host] = a_obj.ip_address

    await _resolve_missing_target_ips_for_limiter(
        targets,
        host_to_ip,
        emit=_emit,
        job_id=job.id,
    )

    host_limiter = HostRateLimiter(
        max_per_host=2,
        min_interval_sec=0.35,
        cooldown_sec=3.5,
        host_to_ip=host_to_ip,
    )

    timeout = httpx.Timeout(
        connect=min(5.0, config.request_timeout_sec),
        read=config.request_timeout_sec,
        write=config.request_timeout_sec,
        pool=max(5.0, config.request_timeout_sec),
    )
    worker_concurrency = max(1, int(cfg_payload["concurrency"]))
    limits = httpx.Limits(
        max_connections=max(32, worker_concurrency * 2),
        max_keepalive_connections=max(16, worker_concurrency),
    )
    fetch_sem = asyncio.Semaphore(worker_concurrency)
    job_id = int(job.id)
    wikis_planned_count = len(targets)
    wiki_started_seq = 0

    scheduler = _NetworkBalancedTargetScheduler(targets, host_to_ip, ctrl)
    if targets:
        if browser_pool is not None:
            effective_browser_slots = 1 if active_browser_engine == "playwright" else pool_size
            wiki_worker_slots = max(
                1,
                min(len(targets), effective_browser_slots, worker_concurrency, scheduler.distinct_networks_count),
            )
        else:
            wiki_worker_slots = max(
                1,
                min(len(targets), worker_concurrency, scheduler.distinct_networks_count),
            )
        _emit(
            "pass2_network_plan",
            {
                "pass2_job_id": job_id,
                "wikis_planned": wikis_planned_count,
                "distinct_networks": scheduler.distinct_networks_count,
                "active_workers": wiki_worker_slots,
                "browser_engine": active_browser_engine,
                "browser_pool_size": pool_size,
            },
        )
    else:
        wiki_worker_slots = 0

    try:
        async with httpx.AsyncClient(
            verify=False,
            follow_redirects=True,
            timeout=timeout,
            limits=limits,
        ) as client:

            async def _wiki_worker(worker_slot_id: int) -> None:
                nonlocal total_pages, total_revs, total_findings, total_rejected
                nonlocal wikis_with_ai, wikis_completed, wikis_failed, was_stopped, wiki_started_seq
                current_net: str | None = None
                try:
                    while True:
                        if ctrl.stopped.is_set():
                            was_stopped = True
                            break
                        claim = await scheduler.acquire(worker_slot_id, previous_network=current_net)
                        if claim is None:
                            current_net = None
                            if ctrl.stopped.is_set():
                                was_stopped = True
                            break
                        wiki, current_net = claim
                        wiki_started_seq += 1
                        current_wiki_idx = wiki_started_seq
                        target_id = int(wiki.id)
                        target_url = str(wiki.candidate_url or "")
                        try:
                            p_cnt, r_cnt, f_cnt, rej_cnt, g_counts, stopped_mid = await _crawl_single_wiki_async(
                                wiki=wiki,
                                job=job,
                                client=client,
                                browser_pool=browser_pool,
                                config=config,
                                session=session,
                                repo=repo,
                                ctrl=ctrl,
                                emit=_emit,
                                host_limiter=host_limiter,
                                base_pages=total_pages,
                                base_revs=total_revs,
                                base_findings=total_findings,
                                fetch_sem=fetch_sem,
                                progress_totals=progress_totals,
                                wiki_index=current_wiki_idx,
                                wikis_planned=wikis_planned_count,
                                worker_id=worker_slot_id,
                                network_key=current_net,
                            )
                            total_pages += p_cnt
                            total_revs += r_cnt
                            total_findings += f_cnt
                            total_rejected += rej_cnt
                            agg_gate_rejections.update(g_counts)
                            refreshed = repo.get_wiki_target(target_id)
                            # Automatic cluster-alias failover (Change 7 §8.4):
                            # If the primary clustered target fails (e.g., broken HTTPS/HTTP endpoint)
                            # try sibling aliases in the same host_cluster_id before marking the cluster failed.
                            effective_rep = refreshed
                            if (
                                refreshed is not None
                                and (
                                    refreshed.pass2_status == "failed"
                                    or (
                                        (refreshed.pages_crawled_count or 0) == 0
                                        and refreshed.ai_verdict == "unverified"
                                    )
                                )
                                and target_id in cluster_aliases_by_primary
                                and not stopped_mid
                            ):
                                was_rate_limited_fail = "rate_limited=" in (refreshed.error_reason or "").lower() and "rate_limited=0" not in (refreshed.error_reason or "").lower()
                                for alias_id in cluster_aliases_by_primary[target_id]:
                                    alias_row = repo.get_wiki_target(alias_id)
                                    if alias_row is None:
                                        continue
                                    if was_rate_limited_fail and alias_row.candidate_url:
                                        wait_s = host_limiter.cooldown(alias_row.candidate_url)
                                        if wait_s > 0:
                                            await asyncio.sleep(wait_s)
                                    try:
                                        ap_cnt, ar_cnt, af_cnt, arej_cnt, ag_counts, a_stopped = await _crawl_single_wiki_async(
                                            wiki=alias_row,
                                            job=job,
                                            client=client,
                                            browser_pool=browser_pool,
                                            config=config,
                                            session=session,
                                            repo=repo,
                                            ctrl=ctrl,
                                            emit=_emit,
                                            host_limiter=host_limiter,
                                            base_pages=total_pages,
                                            base_revs=total_revs,
                                            base_findings=total_findings,
                                            fetch_sem=fetch_sem,
                                            progress_totals=progress_totals,
                                            wiki_index=current_wiki_idx,
                                            wikis_planned=wikis_planned_count,
                                            is_cluster_failover=True,
                                            failover_from_wiki_id=target_id,
                                            worker_id=worker_slot_id,
                                            network_key=current_net,
                                        )
                                        total_pages += ap_cnt
                                        total_revs += ar_cnt
                                        total_findings += af_cnt
                                        total_rejected += arej_cnt
                                        agg_gate_rejections.update(ag_counts)
                                        if a_stopped:
                                            stopped_mid = True
                                        alias_refreshed = repo.get_wiki_target(alias_id)
                                        if alias_refreshed is not None and alias_refreshed.pass2_status != "failed":
                                            effective_rep = alias_refreshed
                                            p_det = dict(alias_refreshed.protocol_details_json or {})
                                            p_det["cluster_failover_from_id"] = target_id
                                            alias_refreshed.protocol_details_json = p_det
                                            # Update the failed primary to reflect cluster failover
                                            refreshed = repo.get_wiki_target(target_id)
                                            if refreshed is not None:
                                                refreshed.pass2_status = "clustered_alias"
                                                refreshed.ai_verdict = alias_refreshed.ai_verdict
                                                refreshed.ai_activity_score = alias_refreshed.ai_activity_score
                                                refreshed.dominant_population = alias_refreshed.dominant_population
                                                refreshed.pass2_matched_rules_json = list(
                                                    alias_refreshed.pass2_matched_rules_json or []
                                                )
                                                refreshed.last_crawled_at = alias_refreshed.last_crawled_at
                                                r_det = dict(refreshed.protocol_details_json or {})
                                                r_det["canonical_cluster_target_id"] = int(alias_refreshed.id)
                                                r_det["canonical_cluster_url"] = str(alias_refreshed.candidate_url or "")
                                                refreshed.protocol_details_json = r_det
                                            break
                                    except Exception:
                                        session.rollback()
                                        continue

                            if effective_rep is not None and target_id in cluster_aliases_by_primary:
                                for alias_id in cluster_aliases_by_primary[target_id]:
                                    if alias_id == int(effective_rep.id):
                                        continue
                                    alias_row = repo.get_wiki_target(alias_id)
                                    if alias_row is not None and alias_row.pass2_status == "clustered_alias":
                                        alias_row.ai_verdict = effective_rep.ai_verdict
                                        alias_row.ai_activity_score = effective_rep.ai_activity_score
                                        alias_row.dominant_population = effective_rep.dominant_population
                                        alias_row.pass2_matched_rules_json = list(
                                            effective_rep.pass2_matched_rules_json or []
                                        )
                                        alias_row.last_crawled_at = effective_rep.last_crawled_at
                            if effective_rep and effective_rep.pass2_status == "failed":
                                wikis_failed += 1
                            else:
                                wikis_completed += 1
                            if effective_rep and effective_rep.ai_verdict in (
                                "confirmed_ai_swarm",
                                "suspected_ai_activity",
                            ):
                                wikis_with_ai += 1
                            repo.update_pass2_job(
                                job_id,
                                pages_crawled=max(total_pages, progress_totals["pages"]),
                                revisions_extracted=max(total_revs, progress_totals["revs"]),
                                findings_count=max(total_findings, progress_totals["findings"]),
                                rejected_findings_count=max(total_rejected, progress_totals["rejected"]),
                                gate_rejection_counts=dict(agg_gate_rejections),
                                browser_engine=active_browser_engine,
                                wikis_with_ai_count=wikis_with_ai,
                            )
                            session.commit()
                            if stopped_mid:
                                was_stopped = True
                                break
                        except Exception as exc:
                            session.rollback()
                            wikis_failed += 1
                            failed_target = repo.get_wiki_target(target_id)
                            if failed_target is not None:
                                failed_target.pass2_status = "failed"
                                failed_target.error_reason = f"{type(exc).__name__}: {exc}"[:512]
                            repo.update_pass2_job(
                                job_id,
                                pages_crawled=max(total_pages, progress_totals["pages"]),
                                revisions_extracted=max(total_revs, progress_totals["revs"]),
                                findings_count=max(total_findings, progress_totals["findings"]),
                                rejected_findings_count=max(total_rejected, progress_totals["rejected"]),
                                gate_rejection_counts=dict(agg_gate_rejections),
                                wikis_with_ai_count=wikis_with_ai,
                            )
                            session.commit()
                            _emit(
                                "pass2_wiki_error",
                                {
                                    "pass2_job_id": job_id,
                                    "wiki_id": target_id,
                                    "candidate_url": target_url,
                                    "error": f"{type(exc).__name__}: {exc}"[:300],
                                },
                            )
                finally:
                    await scheduler.release(worker_slot_id, current_net)

            if wiki_worker_slots > 0:
                worker_tasks = [
                    asyncio.create_task(_wiki_worker(slot_idx + 1)) for slot_idx in range(wiki_worker_slots)
                ]
                try:
                    await asyncio.gather(*worker_tasks)
                except BaseException:
                    ctrl.stopped.set()
                    await scheduler.notify_stop()
                    await _cancel_and_drain_tasks(worker_tasks, timeout=3.0)
                    raise

        if was_stopped:
            final_status = "stopped"
        elif targets and wikis_completed == 0 and total_pages == 0 and wikis_failed > 0:
            final_status = "failed"
        else:
            final_status = "completed"
        repo.update_pass2_job(
            job_id,
            status=final_status,
            pages_crawled=total_pages,
            revisions_extracted=total_revs,
            findings_count=total_findings,
            rejected_findings_count=total_rejected,
            gate_rejection_counts=dict(agg_gate_rejections),
            browser_engine=active_browser_engine,
            wikis_with_ai_count=wikis_with_ai,
            finished=True,
        )
        session.commit()
    except (KeyboardInterrupt, asyncio.CancelledError):
        ctrl.stopped.set()
        stopped_pages = max(total_pages, progress_totals["pages"])
        stopped_revs = max(total_revs, progress_totals["revs"])
        stopped_findings = max(total_findings, progress_totals["findings"])
        stopped_rejected = max(total_rejected, progress_totals["rejected"])
        try:
            session.rollback()
            repo.update_pass2_job(
                job_id,
                status="stopped",
                pages_crawled=stopped_pages,
                revisions_extracted=stopped_revs,
                findings_count=stopped_findings,
                rejected_findings_count=stopped_rejected,
                gate_rejection_counts=dict(agg_gate_rejections),
                browser_engine=active_browser_engine,
                wikis_with_ai_count=wikis_with_ai,
                finished=True,
            )
            session.commit()
        except Exception:
            pass
        _emit(
            "pass2_stopped",
            {
                "pass2_job_id": job_id,
                "status": "stopped",
                "wikis_completed": wikis_completed,
                "wikis_failed": wikis_failed,
                "wikis_with_ai_count": wikis_with_ai,
                "pages_crawled": stopped_pages,
                "revisions_extracted": stopped_revs,
                "findings_count": stopped_findings,
            },
        )
        raise
    except Exception:
        session.rollback()
        repo.update_pass2_job(
            job_id,
            status="failed",
            pages_crawled=total_pages,
            revisions_extracted=total_revs,
            findings_count=total_findings,
            rejected_findings_count=total_rejected,
            gate_rejection_counts=dict(agg_gate_rejections),
            wikis_with_ai_count=wikis_with_ai,
            finished=True,
        )
        session.commit()
        raise
    finally:
        if browser_pool is not None:
            try:
                if ctrl.stopped.is_set():
                    browser_pool.close()
                else:
                    await asyncio.to_thread(browser_pool.close)
            except BaseException:
                try:
                    browser_pool.close()
                except Exception:
                    pass
        with _PASS2_LOCK:
            ctrl.active = False
            ctrl.scheduled = False
            _PASS2_CONTROLS.pop(ctrl_key, None)

    summary = {
        "pass2_job_id": job_id,
        "status": final_status,
        "concurrency": worker_concurrency,
        "wiki_worker_slots": wiki_worker_slots,
        "distinct_networks_count": scheduler.distinct_networks_count,
        "deferred_network_skips": scheduler.deferred_skips_count,
        "browser_engine": active_browser_engine,
        "browser_pool_size": pool_size,
        "wikis_crawled": len(targets),
        "wikis_completed": wikis_completed,
        "wikis_failed": wikis_failed,
        "wikis_with_ai_count": wikis_with_ai,
        "pages_crawled": total_pages,
        "revisions_extracted": total_revs,
        "findings_count": total_findings,
        "rejected_findings_count": total_rejected,
        "gate_rejection_counts": dict(agg_gate_rejections),
        "wikis": [serialize_wiki_target(repo.get_wiki_target(tid)) for tid in target_ids if repo.get_wiki_target(tid)],
    }
    _emit("pass2_completed", summary)
    return summary


def execute_pass2_crawl(
    session: Session,
    config: Pass2JobConfig,
    *,
    event_callback: Callable[[dict[str, Any]], None] | None = None,
    job_id: int | None = None,
) -> dict[str, Any]:
    """Synchronous wrapper for `execute_pass2_crawl_async`."""
    coro = execute_pass2_crawl_async(
        session=session,
        config=config,
        event_callback=event_callback,
        job_id=job_id,
    )
    try:
        asyncio.get_running_loop()
        has_running_loop = True
    except RuntimeError:
        has_running_loop = False

    if not has_running_loop:
        return asyncio.run(coro)

    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


async def promote_wikis_to_pass2_async(
    session: Session,
    *,
    wiki_target_ids: list[int] | None = None,
    pass1_job_id: int | None = None,
    min_wiki_score: float = 0.35,
    concurrency: int = 16,
    max_pages_per_wiki: int = 30,
    max_depth: int = 2,
    follow_revision_history: bool = True,
    fetch_raw_wikitext: bool = True,
    browser_engine: str | None = None,
    browser_pool_size: int | None = None,
    headless: bool | None = None,
    capture_screenshots: bool | None = None,
    capture_cdp_har: bool | None = None,
    deduplicate_host_clusters: bool | None = None,
    event_callback: Callable[[dict[str, Any]], None] | None = None,
    job_id: int | None = None,
) -> dict[str, Any]:
    """Promote Pass 1-confirmed `WikiTarget` rows into Pass 2 deep crawling."""
    repo = WikiSpiderRepository(session)
    if wiki_target_ids is not None:
        candidates = (
            [w for w in repo.get_wiki_targets_by_ids(wiki_target_ids) if w.is_wiki]
            if wiki_target_ids
            else []
        )
    else:
        candidates = [
            w
            for w in repo.list_wiki_targets(
                only_wikis=True,
                min_wiki_score=min_wiki_score,
                pass1_job_id=pass1_job_id,
                limit=200,
            )
            if w.pass1_status not in ("wiki_requires_login", "bot_challenged")
        ]

    if not candidates:
        return {
            "pass2_job_id": None,
            "promoted_wikis_count": 0,
            "status": "no_confirmed_wikis",
        }

    cfg = Pass2JobConfig(
        name=f"Pass 2 Wiki AI Crawl ({len(candidates)} wiki(s))",
        wiki_target_ids=[c.id for c in candidates],
        concurrency=concurrency,
        max_pages_per_wiki=max_pages_per_wiki,
        max_depth=max_depth,
        follow_revision_history=follow_revision_history,
        fetch_raw_wikitext=fetch_raw_wikitext,
        browser_engine=browser_engine or settings.pass2_browser_engine,
        browser_pool_size=browser_pool_size or settings.pass2_browser_pool_size,
        headless=settings.pass2_headless if headless is None else headless,
        capture_screenshots=settings.pass2_capture_screenshots if capture_screenshots is None else capture_screenshots,
        capture_cdp_har=settings.pass2_capture_cdp_har if capture_cdp_har is None else capture_cdp_har,
        deduplicate_host_clusters=(
            settings.deduplicate_host_clusters
            if deduplicate_host_clusters is None
            else deduplicate_host_clusters
        ),
        source_pass1_job_id=pass1_job_id or candidates[0].pass1_job_id,
    )
    res = await execute_pass2_crawl_async(
        session=session,
        config=cfg,
        event_callback=event_callback,
        job_id=job_id,
    )
    return {
        "promoted_wikis_count": len(candidates),
        **res,
    }


def promote_wikis_to_pass2(
    session: Session,
    *,
    wiki_target_ids: list[int] | None = None,
    pass1_job_id: int | None = None,
    min_wiki_score: float = 0.35,
    concurrency: int = 16,
    max_pages_per_wiki: int = 30,
    max_depth: int = 2,
    follow_revision_history: bool = True,
    fetch_raw_wikitext: bool = True,
    browser_engine: str | None = None,
    browser_pool_size: int | None = None,
    headless: bool | None = None,
    capture_screenshots: bool | None = None,
    capture_cdp_har: bool | None = None,
    deduplicate_host_clusters: bool | None = None,
    event_callback: Callable[[dict[str, Any]], None] | None = None,
    job_id: int | None = None,
) -> dict[str, Any]:
    """Synchronous wrapper for `promote_wikis_to_pass2_async`."""
    coro = promote_wikis_to_pass2_async(
        session=session,
        wiki_target_ids=wiki_target_ids,
        pass1_job_id=pass1_job_id,
        min_wiki_score=min_wiki_score,
        concurrency=concurrency,
        max_pages_per_wiki=max_pages_per_wiki,
        max_depth=max_depth,
        follow_revision_history=follow_revision_history,
        fetch_raw_wikitext=fetch_raw_wikitext,
        browser_engine=browser_engine,
        browser_pool_size=browser_pool_size,
        headless=headless,
        capture_screenshots=capture_screenshots,
        capture_cdp_har=capture_cdp_har,
        deduplicate_host_clusters=deduplicate_host_clusters,
        event_callback=event_callback,
        job_id=job_id,
    )
    try:
        asyncio.get_running_loop()
        has_running_loop = True
    except RuntimeError:
        has_running_loop = False

    if not has_running_loop:
        return asyncio.run(coro)

    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()
