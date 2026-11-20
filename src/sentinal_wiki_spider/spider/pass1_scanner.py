"""Pass 1: Async IP-Range Wiki Surface Prober, TLS SAN/rDNS Inspector & Pass 2 Auto-Promoter."""

from __future__ import annotations

import asyncio
import hashlib
import heapq
import ipaddress
import re
import socket
import ssl
import threading
from collections.abc import AsyncGenerator, Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from sentinal_wiki_spider.config import settings
from sentinal_wiki_spider.crawler.frontier import (
    HostRateLimiter,
    classify_access_restriction,
    is_rate_limited_response,
    safe_urljoin,
    safe_urlsplit,
)
from sentinal_wiki_spider.crawler.pass2_orchestrator import promote_wikis_to_pass2_async
from sentinal_wiki_spider.db.models import Pass1Job, WikiTarget
from sentinal_wiki_spider.db.repositories import Pass1ProcessedTracker, WikiSpiderRepository
from sentinal_wiki_spider.forensics.noise_gates import (
    ERROR_HTTP_STATUSES,
    LOGIN_AUTH_PATH_RE,
    OAUTH_REDIRECT_HOST_RE,
    SOFT_404_TOMBSTONE_RE,
    is_login_or_oauth_redirect_url,
)
from sentinal_wiki_spider.forensics.redactor import redact_text_with_audit
from sentinal_wiki_spider.spider.app_fingerprints import (
    fingerprint_html_surface,
    has_authentic_wiki_markers,
)
from sentinal_wiki_spider.spider.protocol_verifier import AsyncWikiProtocolVerifier
from sentinal_wiki_spider.spider.ranges import (
    SpiderEndpoint,
    ip_to_cidr_subnet,
    is_disallowed_ip,
    iter_indexed_target_endpoints,
    normalize_ports,
    plan_target_specifications,
)
from sentinal_wiki_spider.spider.wiki_fingerprinter import (
    fingerprint_wiki_response,
    strip_self_echoed_probe_tokens,
)
from sentinal_wiki_spider.validation_models import ProtocolVerdict

WIKI_DISCOVERY_PATHS: tuple[str, ...] = (
    "/robots.txt",
    "/wiki.cgi?action=rc",
    "/dse/wiki.cgi?action=rc",
    "/cgi-bin/wiki.cgi?action=rc",
    "/cgi-bin/wiki.pl?action=rc",
    "/wiki.pl?action=rc",
    "/w/index.php?title=Special:RecentChanges",
    "/wiki/Special:RecentChanges",
    "/index.php?title=Special:RecentChanges",
    "/w/api.php?action=query&meta=siteinfo&format=json",
    "/api.php?action=query&meta=siteinfo&format=json",
    "/doku.php?do=recent",
    "/pmwiki.php?n=Main.RecentChanges",
)

_ROBOTS_DISALLOW_RE = re.compile(r"(?im)^Disallow:\s*(/\S*)")
_ROBOTS_WIKI_HINT_RE = re.compile(
    r"(?:/wiki|/w/|/dse/|wiki\.cgi|wiki\.pl|doku\.php|pmwiki\.php|Special:)",
    re.IGNORECASE,
)
_WIKI_BODY_HINT_RE = re.compile(
    r"(?:recentchanges|pageindex|allpages|action=(?:rc|browse|history|edit)|"
    r"do=(?:recent|revisions|edit|index)|wgcanonicalspecialpagename|mw-content-text|"
    r"dokuwiki|pmwiki|moinmoin|usemod|prowiki|oddmuse|oldid=|revision=|Special:(?:RecentChanges|AllPages))",
    re.IGNORECASE,
)
_HTML_TITLE_RE = re.compile(r"<title[^>]*>([\s\S]{0,200}?)</title>", re.IGNORECASE)
_META_REFRESH_URL_RE = re.compile(
    r"""<meta\b[^>]*http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*["'][^"']*url\s*=\s*([^"';\s>]+)""",
    re.IGNORECASE,
)
_JS_LOCATION_REDIRECT_RE = re.compile(
    r"""(?:window\.)?location(?:\.href|\.replace|\.assign)?\s*(?:=|\()\s*["']([^"']{2,512})["']""",
    re.IGNORECASE,
)
_CGI_WIKI_SCRIPT_PATH_RE = re.compile(
    r"/(?:cgi-bin/)?(?:wiki2?\.cgi|wiki\.pl)(?:$|\?)",
    re.IGNORECASE,
)
_MAX_SNIPPET_BYTES = 65536


_WIKI_DNS_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)


def _is_valid_vhost_candidate(host: str, *, allow_private_ips: bool) -> bool:
    if not host or any(c.isspace() for c in host):
        return False
    if host == "localhost":
        return allow_private_ips
    return bool(_WIKI_DNS_HOST_RE.match(host))


def _normalize_body_ws(text: str | None) -> str:
    return re.sub(r"\s+", " ", (text or "").strip())


def _is_valid_api_probe_response(resp: httpx.Response) -> bool:
    if int(resp.status_code) != 200:
        return False
    ctype = (resp.headers.get("content-type") or "").lower()
    stripped = (resp.text or "").lstrip()
    if not stripped.startswith("{") and "application/json" not in ctype:
        return False
    low = stripped[:4096].lower()
    return any(tok in low for tok in ('"query"', '"general"', '"batchcomplete"', '"warnings"', '"error"'))


def _is_valid_wiki_probe_response(
    subpath: str,
    resp: httpx.Response,
    *,
    root_status: int,
    root_is_wiki: bool,
    root_body_norm: str,
    reject_non_wiki_apps: bool = True,
) -> bool:
    status = int(resp.status_code)
    if status >= 400 or status in ERROR_HTTP_STATUSES:
        return False
    body_text = resp.text or ""
    if is_rate_limited_response(status, body_text):
        return False
    # Gate G4: Reject login / SSO / OAuth redirect destinations (HTTP 30x, <meta refresh>, or JS location.href)
    final_url = str(resp.url)
    final_path = safe_urlsplit(final_url).path or ""
    if LOGIN_AUTH_PATH_RE.search(final_path) or is_login_or_oauth_redirect_url(final_url)[0]:
        return False
    head_slice = body_text[:8192]
    for redir_re in (_META_REFRESH_URL_RE, _JS_LOCATION_REDIRECT_RE):
        m_redir = redir_re.search(head_slice)
        if m_redir:
            redir_target = m_redir.group(1).strip()
            redir_path = safe_urlsplit(redir_target).path or redir_target
            if (
                LOGIN_AUTH_PATH_RE.search(redir_path)
                or OAUTH_REDIRECT_HOST_RE.search(redir_target)
                or is_login_or_oauth_redirect_url(redir_target)[0]
            ):
                return False
    if "api.php" in subpath.lower():
        return _is_valid_api_probe_response(resp)
    if root_status < 400 and not root_is_wiki and _normalize_body_ws(body_text) == root_body_norm:
        return False

    # Gate G3: Reject soft-404 tombstone titles unless authentic wiki markers exist
    m_title = _HTML_TITLE_RE.search(head_slice)
    title_str = m_title.group(1).strip() if m_title else ""
    sanitized_body = strip_self_echoed_probe_tokens(
        body_text,
        subpath=subpath,
        final_url=final_url,
        strip_probe_fragments=True,
    )
    auth_markers = has_authentic_wiki_markers(html=sanitized_body, url=final_url, title=title_str)
    if title_str and SOFT_404_TOMBSTONE_RE.search(title_str) and not auth_markers:
        return False

    # Gate G5: Reject known non-wiki web application shells
    if reject_non_wiki_apps and not auth_markers:
        apps = fingerprint_html_surface(
            raw_html=body_text,
            page_title=title_str,
            page_url=final_url,
            server_header=resp.headers.get("server") or "",
        )
        if apps and apps[0].confidence >= 0.70:
            return False

    hdr_blob = " ".join(f"{k}:{v}" for k, v in resp.headers.items())
    return bool(auth_markers or _WIKI_BODY_HINT_RE.search(sanitized_body) or _WIKI_BODY_HINT_RE.search(hdr_blob))


@dataclass(slots=True)
class Pass1JobConfig:
    """Configuration for Pass 1 IP-range wiki discovery (with optional Pass 2 handoff)."""

    name: str = "Pass 1 IP-Range Wiki Discovery"
    ranges: list[str] = field(default_factory=list)
    ports: list[int] | None = None
    concurrency: int = field(default_factory=lambda: settings.pass1_concurrency)
    connect_timeout_sec: float = field(default_factory=lambda: settings.pass1_connect_timeout_sec)
    read_timeout_sec: float = field(default_factory=lambda: settings.pass1_read_timeout_sec)
    probe_wiki_paths: bool = field(default_factory=lambda: settings.probe_wiki_paths)
    resolve_tls_and_rdns: bool = field(default_factory=lambda: settings.resolve_tls_and_rdns)
    allow_private_ips: bool = field(default_factory=lambda: settings.allow_private_ips)
    max_hosts: int | None = field(default_factory=lambda: settings.pass1_max_hosts)
    min_wiki_confidence: float = field(default_factory=lambda: settings.min_wiki_confidence)
    verify_protocol_canary: bool = field(default_factory=lambda: settings.pass1_verify_protocol_canary)
    reject_non_wiki_apps: bool = field(default_factory=lambda: settings.pass1_reject_non_wiki_apps)
    deduplicate_host_clusters: bool = field(default_factory=lambda: settings.deduplicate_host_clusters)
    store_non_wikis: bool = True
    auto_pass2: bool = True
    pass2_concurrency: int = field(default_factory=lambda: settings.pass2_concurrency)
    pass2_max_pages_per_wiki: int = field(default_factory=lambda: settings.pass2_max_pages_per_wiki)
    pass2_max_depth: int = field(default_factory=lambda: settings.pass2_max_depth)
    follow_revision_history: bool = field(default_factory=lambda: settings.follow_revision_history)
    fetch_raw_wikitext: bool = field(default_factory=lambda: settings.fetch_raw_wikitext)
    pass2_browser_engine: str = field(default_factory=lambda: settings.pass2_browser_engine)
    pass2_browser_pool_size: int = field(default_factory=lambda: settings.pass2_browser_pool_size)
    pass2_headless: bool = field(default_factory=lambda: settings.pass2_headless)
    pass2_capture_screenshots: bool = field(default_factory=lambda: settings.pass2_capture_screenshots)
    pass2_capture_cdp_har: bool = field(default_factory=lambda: settings.pass2_capture_cdp_har)
    skip_processed: bool = field(default_factory=lambda: settings.pass1_skip_processed)
    nat_safe_mode: bool = field(default_factory=lambda: settings.pass1_nat_safe_mode)
    resume_job_id: int | None = None
    presets_dir: Path | None = None
    sources_dir: Path | None = None

    def __post_init__(self) -> None:
        self.concurrency = max(1, int(self.concurrency))
        self.pass2_concurrency = max(1, int(self.pass2_concurrency))
        self.pass2_max_pages_per_wiki = max(1, int(self.pass2_max_pages_per_wiki))


@dataclass
class _Pass1JobControl:
    paused: threading.Event = field(default_factory=threading.Event)
    stopped: threading.Event = field(default_factory=threading.Event)
    active: bool = False
    scheduled: bool = False
    done_event: threading.Event = field(default_factory=threading.Event)

    def __post_init__(self) -> None:
        self.done_event.set()


_PASS1_LOCK = threading.Lock()
_PASS1_CONTROLS: dict[tuple[str, int], _Pass1JobControl] = {}


def _pass1_ctrl_key(session: Session, job_id: int) -> tuple[str, int]:
    bind = session.get_bind()
    return (str(getattr(bind, "url", "default")), job_id)


def _register_pass1_ctrl(key: tuple[str, int]) -> _Pass1JobControl:
    with _PASS1_LOCK:
        ctrl = _PASS1_CONTROLS.get(key)
        if ctrl is None:
            ctrl = _Pass1JobControl()
            _PASS1_CONTROLS[key] = ctrl
        return ctrl


def _unregister_pass1_ctrl(key: tuple[str, int]) -> None:
    with _PASS1_LOCK:
        _PASS1_CONTROLS.pop(key, None)


def is_pass1_job_active(session: Session, job_id: int) -> bool:
    """Return True if a worker/background thread owns `job_id` right now."""
    key = _pass1_ctrl_key(session, job_id)
    with _PASS1_LOCK:
        ctrl = _PASS1_CONTROLS.get(key)
        return bool(ctrl is not None and (ctrl.active or ctrl.scheduled))


def list_active_pass1_job_ids() -> set[int]:
    """Return all Pass 1 job IDs currently active or scheduled in this process."""
    with _PASS1_LOCK:
        return {
            job_id
            for (_db_key, job_id), ctrl in _PASS1_CONTROLS.items()
            if ctrl.active or ctrl.scheduled
        }


def mark_pass1_job_scheduled(session: Session, job_id: int) -> None:
    """Reserve `job_id` before launching its background execution thread."""
    key = _pass1_ctrl_key(session, job_id)
    with _PASS1_LOCK:
        ctrl = _PASS1_CONTROLS.get(key)
        if ctrl is None:
            ctrl = _Pass1JobControl()
            _PASS1_CONTROLS[key] = ctrl
        ctrl.stopped.clear()
        ctrl.paused.clear()
        ctrl.scheduled = True


def clear_pass1_job_scheduled(session: Session, job_id: int) -> None:
    """Release reservation if background launch failed before entering the runner."""
    key = _pass1_ctrl_key(session, job_id)
    with _PASS1_LOCK:
        ctrl = _PASS1_CONTROLS.get(key)
        if ctrl is not None:
            ctrl.scheduled = False
            if not ctrl.active:
                _PASS1_CONTROLS.pop(key, None)


class _AsyncSynPacer:
    """Bounded half-open TCP SYN concurrency and pacing limiter to prevent NAT/conntrack saturation."""

    def __init__(self, *, max_concurrent: int, max_rate_per_sec: float) -> None:
        self._sem = asyncio.Semaphore(max(1, int(max_concurrent)))
        self._interval = 1.0 / max(1.0, float(max_rate_per_sec))
        self._next_at = 0.0

    @asynccontextmanager
    async def slot(self) -> AsyncGenerator[None, None]:
        await self._sem.acquire()
        try:
            loop = asyncio.get_running_loop()
            now = loop.time()
            target = max(now, self._next_at)
            wait_s = target - now
            self._next_at = target + self._interval
            if wait_s > 0.0:
                await asyncio.sleep(wait_s)
            yield
        finally:
            self._sem.release()


def build_pass1_config_from_job(
    job: Pass1Job,
    *,
    concurrency_override: int | None = None,
    pass2_concurrency_override: int | None = None,
    skip_processed_override: bool | None = None,
    nat_safe_mode_override: bool | None = None,
) -> Pass1JobConfig:
    """Reconstruct a `Pass1JobConfig` from a persisted `Pass1Job` row."""
    cfg_raw = dict(job.config_json or {})
    ranges = [str(r) for r in (job.target_ranges_json or []) if str(r).strip()]
    ports_raw = list(job.ports_json or []) if job.ports_json is not None else None
    conc = (
        max(1, int(concurrency_override))
        if concurrency_override is not None
        else max(1, int(cfg_raw.get("concurrency", settings.pass1_concurrency)))
    )
    p2_conc = (
        max(1, int(pass2_concurrency_override))
        if pass2_concurrency_override is not None
        else max(1, int(cfg_raw.get("pass2_concurrency", settings.pass2_concurrency)))
    )
    skip_proc = (
        bool(skip_processed_override)
        if skip_processed_override is not None
        else bool(cfg_raw.get("skip_processed", settings.pass1_skip_processed))
    )
    nat_safe = (
        bool(nat_safe_mode_override)
        if nat_safe_mode_override is not None
        else bool(cfg_raw.get("nat_safe_mode", settings.pass1_nat_safe_mode))
    )
    max_hosts_raw = cfg_raw.get("max_hosts", settings.pass1_max_hosts)
    return Pass1JobConfig(
        name=str(job.name or "Pass 1 IP-Range Wiki Discovery"),
        ranges=ranges,
        ports=ports_raw,
        concurrency=conc,
        connect_timeout_sec=float(
            cfg_raw.get("connect_timeout_sec", settings.pass1_connect_timeout_sec)
        ),
        read_timeout_sec=float(
            cfg_raw.get("read_timeout_sec", settings.pass1_read_timeout_sec)
        ),
        probe_wiki_paths=bool(cfg_raw.get("probe_wiki_paths", settings.probe_wiki_paths)),
        resolve_tls_and_rdns=bool(
            cfg_raw.get("resolve_tls_and_rdns", settings.resolve_tls_and_rdns)
        ),
        allow_private_ips=bool(cfg_raw.get("allow_private_ips", settings.allow_private_ips)),
        max_hosts=int(max_hosts_raw) if max_hosts_raw is not None else None,
        min_wiki_confidence=float(
            cfg_raw.get("min_wiki_confidence", settings.min_wiki_confidence)
        ),
        verify_protocol_canary=bool(
            cfg_raw.get("verify_protocol_canary", settings.pass1_verify_protocol_canary)
        ),
        reject_non_wiki_apps=bool(
            cfg_raw.get("reject_non_wiki_apps", settings.pass1_reject_non_wiki_apps)
        ),
        deduplicate_host_clusters=bool(
            cfg_raw.get("deduplicate_host_clusters", settings.deduplicate_host_clusters)
        ),
        store_non_wikis=bool(cfg_raw.get("store_non_wikis", True)),
        auto_pass2=bool(
            job.auto_pass2
            if job.auto_pass2 is not None
            else cfg_raw.get("auto_pass2", True)
        ),
        pass2_concurrency=p2_conc,
        pass2_max_pages_per_wiki=int(
            cfg_raw.get("pass2_max_pages_per_wiki", settings.pass2_max_pages_per_wiki)
        ),
        pass2_max_depth=int(cfg_raw.get("pass2_max_depth", settings.pass2_max_depth)),
        follow_revision_history=bool(
            cfg_raw.get("follow_revision_history", settings.follow_revision_history)
        ),
        fetch_raw_wikitext=bool(
            cfg_raw.get("fetch_raw_wikitext", settings.fetch_raw_wikitext)
        ),
        pass2_browser_engine=str(
            cfg_raw.get("pass2_browser_engine", settings.pass2_browser_engine)
        ),
        pass2_browser_pool_size=int(
            cfg_raw.get("pass2_browser_pool_size", settings.pass2_browser_pool_size)
        ),
        pass2_headless=bool(cfg_raw.get("pass2_headless", settings.pass2_headless)),
        pass2_capture_screenshots=bool(
            cfg_raw.get("pass2_capture_screenshots", settings.pass2_capture_screenshots)
        ),
        pass2_capture_cdp_har=bool(
            cfg_raw.get("pass2_capture_cdp_har", settings.pass2_capture_cdp_har)
        ),
        skip_processed=skip_proc,
        nat_safe_mode=nat_safe,
        resume_job_id=int(job.id),
    )


def pause_pass1_job(session: Session, job_id: int) -> dict[str, Any] | None:
    repo = WikiSpiderRepository(session)
    job = repo.get_pass1_job(job_id)
    if not job:
        return None
    ctrl = _register_pass1_ctrl(_pass1_ctrl_key(session, job_id))
    ctrl.paused.set()
    if job.status in ("queued", "running"):
        job.status = "paused"
        session.commit()
    return {"job_id": job.id, "status": job.status, "paused": True}


def resume_pass1_job(
    session: Session,
    job_id: int,
    *,
    concurrency: int | None = None,
    pass2_concurrency: int | None = None,
    skip_processed: bool | None = None,
    nat_safe_mode: bool | None = None,
    spawn_if_stopped: bool = True,
    event_callback: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any] | None:
    """Resume a live paused Pass 1 job or relaunch a stopped/failed job from checkpoint."""
    repo = WikiSpiderRepository(session)
    job = repo.get_pass1_job(job_id)
    if not job:
        return None

    key = _pass1_ctrl_key(session, job_id)
    # If an old worker is winding down from Stop, wait briefly for its final DB flush.
    wait_event: threading.Event | None = None
    with _PASS1_LOCK:
        existing_ctrl = _PASS1_CONTROLS.get(key)
        if existing_ctrl is not None and existing_ctrl.active and existing_ctrl.stopped.is_set():
            wait_event = existing_ctrl.done_event
    if wait_event is not None:
        wait_event.wait(timeout=5.0)
        session.expire_all()
        job = repo.get_pass1_job(job_id)
        if not job:
            return None

    if job.status == "completed":
        return {"job_id": job.id, "status": job.status, "paused": False, "resumed": False}

    # Apply requested worker/skip overrides to persisted config immediately
    if (
        concurrency is not None
        or pass2_concurrency is not None
        or skip_processed is not None
        or nat_safe_mode is not None
    ):
        cfg_updated = dict(job.config_json or {})
        if concurrency is not None:
            cfg_updated["concurrency"] = max(1, int(concurrency))
        if pass2_concurrency is not None:
            cfg_updated["pass2_concurrency"] = max(1, int(pass2_concurrency))
        if skip_processed is not None:
            cfg_updated["skip_processed"] = bool(skip_processed)
        if nat_safe_mode is not None:
            cfg_updated["nat_safe_mode"] = bool(nat_safe_mode)
        job.config_json = cfg_updated

    # Live job (paused or active/scheduled): just clear paused flag and update DB
    if is_pass1_job_active(session, job_id):
        ctrl = _register_pass1_ctrl(key)
        ctrl.paused.clear()
        if job.status == "paused":
            job.status = "running"
        session.commit()
        return {"job_id": job.id, "status": job.status, "paused": False, "resumed": False}

    # Not live in memory -> stopped, failed, or interrupted (e.g., server restart while paused/running)
    if job.status in ("stopped", "failed", "paused") and spawn_if_stopped:
        cfg = build_pass1_config_from_job(
            job,
            concurrency_override=concurrency,
            pass2_concurrency_override=pass2_concurrency,
            skip_processed_override=skip_processed,
            nat_safe_mode_override=nat_safe_mode,
        )
        job.status = "running"
        job.finished_at = None
        session.commit()
        bind = session.get_bind()
        session_factory = sessionmaker(
            bind=bind,
            autocommit=False,
            autoflush=False,
            expire_on_commit=False,
        )
        mark_pass1_job_scheduled(session, job_id)

        def _runner() -> None:
            try:
                with session_factory() as bg_session:
                    execute_pass1_scan(
                        bg_session,
                        cfg,
                        job_id=job_id,
                        event_callback=event_callback,
                    )
            except Exception:
                clear_pass1_job_scheduled(session, job_id)

        t = threading.Thread(
            target=_runner,
            name=f"pass1-resume-{job_id}",
            daemon=True,
        )
        t.start()
        return {
            "job_id": job.id,
            "status": "running",
            "paused": False,
            "resumed": True,
            "concurrency": cfg.concurrency,
            "pass2_concurrency": cfg.pass2_concurrency,
        }

    session.commit()
    return {"job_id": job.id, "status": job.status, "paused": False, "resumed": False}


def stop_pass1_job(session: Session, job_id: int) -> dict[str, Any] | None:
    repo = WikiSpiderRepository(session)
    job = repo.get_pass1_job(job_id)
    if not job:
        return None
    ctrl = _register_pass1_ctrl(_pass1_ctrl_key(session, job_id))
    ctrl.stopped.set()
    ctrl.paused.clear()
    if job.status in ("queued", "running", "paused"):
        job.status = "stopped"
        job.finished_at = job.finished_at or datetime.now(UTC)
        session.commit()
    return {"job_id": job.id, "status": job.status, "stopped": True}


def _parse_der_cert_names(der_bytes: bytes) -> tuple[str | None, list[str]]:
    """Extract CN and X.509 v3 SAN DNSNames (OID 2.5.29.17 / 2.5.4.3) from raw DER cert bytes."""
    if not der_bytes:
        return None, []
    san_dns: list[str] = []
    cn_val: str | None = None

    san_oid = b"\x06\x03\x55\x1d\x11"
    idx = der_bytes.find(san_oid)
    if idx != -1:
        search_slice = der_bytes[idx + len(san_oid) : idx + len(san_oid) + 1024]
        cursor = 0
        if cursor + 2 <= len(search_slice) and search_slice[cursor] == 0x01:
            cursor += 2 + search_slice[cursor + 1]
        if cursor + 2 <= len(search_slice) and search_slice[cursor] == 0x04:
            oct_len_byte = search_slice[cursor + 1]
            if oct_len_byte & 0x80:
                cursor += 2 + (oct_len_byte & 0x7F)
            else:
                cursor += 2
        seq_pos = cursor if (cursor < len(search_slice) and search_slice[cursor] == 0x30) else search_slice.find(b"\x30", cursor)
        if seq_pos != -1 and seq_pos + 2 <= len(search_slice):
            seq_len_byte = search_slice[seq_pos + 1]
            if seq_len_byte & 0x80:
                num_len_bytes = seq_len_byte & 0x7F
                pos = seq_pos + 2 + num_len_bytes
                seq_len = int.from_bytes(search_slice[seq_pos + 2 : pos], "big") if pos <= len(search_slice) else 512
            else:
                pos = seq_pos + 2
                seq_len = seq_len_byte
            end_limit = min(len(search_slice), pos + seq_len, pos + 512)
            while pos + 2 <= end_limit:
                tag = search_slice[pos]
                length = search_slice[pos + 1]
                pos += 2
                if length & 0x80:
                    num_lb = length & 0x7F
                    if pos + num_lb > end_limit:
                        break
                    length = int.from_bytes(search_slice[pos : pos + num_lb], "big")
                    pos += num_lb
                val = search_slice[pos : pos + length]
                pos += length
                if tag == 0x82 and val:
                    decoded = val.decode("ascii", errors="ignore").strip()
                    if decoded and decoded not in san_dns:
                        san_dns.append(decoded)

    cn_oid = b"\x06\x03\x55\x04\x03"
    cn_pos = der_bytes.rfind(cn_oid)
    if cn_pos != -1:
        after = der_bytes[cn_pos + len(cn_oid) : cn_pos + len(cn_oid) + 128]
        if len(after) >= 2 and after[0] in (0x0C, 0x13, 0x16):
            length = after[1]
            if not (length & 0x80) and 2 + length <= len(after):
                cn_val = after[2 : 2 + length].decode("utf-8", errors="ignore").strip() or None

    return cn_val, san_dns[:20]


def _inspect_tls_cert_sync(ip: str, port: int, server_name: str | None, timeout: float) -> tuple[str | None, list[str]]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw_sock:
            sni = server_name if (server_name and "*" not in server_name) else None
            with ctx.wrap_socket(raw_sock, server_hostname=sni) as tls_sock:
                der = tls_sock.getpeercert(binary_form=True)
                if der:
                    return _parse_der_cert_names(der)
    except Exception:
        return None, []
    return None, []


def _reverse_dns_sync(ip: str) -> str | None:
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host.lower().strip(".") or None
    except Exception:
        return None


_MAX_HTTP_BODY_BYTES = 262_144
_MAX_REDIRECTS = 5


async def _is_safe_redirect_url(
    url: str,
    *,
    allow_private_ips: bool,
    connect_timeout_sec: float,
) -> bool:
    split = safe_urlsplit(url)
    if split.scheme.lower() not in ("http", "https"):
        return False
    host = (split.hostname or "").lower().strip("[]")
    if not host:
        return False
    if allow_private_ips:
        try:
            ip_obj = ipaddress.ip_address(host)
            return not ip_obj.is_multicast
        except ValueError:
            return True
    if host in ("localhost", "localhost.localdomain"):
        return False
    try:
        ip_obj = ipaddress.ip_address(host)
        return is_disallowed_ip(ip_obj, allow_private_ips=False) is None
    except ValueError:
        pass
    try:
        loop = asyncio.get_running_loop()
        addr_info = await asyncio.wait_for(
            loop.getaddrinfo(host, split.port or (443 if split.scheme == "https" else 80), type=socket.SOCK_STREAM),
            timeout=min(2.0, max(0.5, float(connect_timeout_sec))),
        )
        if not addr_info:
            return False
        for entry in addr_info[:4]:
            cand_ip = ipaddress.ip_address(str(entry[4][0]).strip("[]"))
            if is_disallowed_ip(cand_ip, allow_private_ips=False) is not None:
                return False
        return True
    except Exception:
        return False


async def _fetch_capped_get(
    client: httpx.AsyncClient,
    url: str,
    *,
    headers: dict[str, str],
    extensions: dict[str, Any] | None,
    allow_private_ips: bool,
    connect_timeout_sec: float,
    total_timeout_sec: float,
    request_timeout: httpx.Timeout | None = None,
) -> httpx.Response | None:
    """Execute a streaming HTTP GET with redirect SSRF validation and 256 KB body cap."""

    async def _run() -> httpx.Response | None:
        cur_url = url
        cur_headers = dict(headers)
        cur_ext = dict(extensions) if extensions else None
        orig_host = (safe_urlsplit(url).hostname or "").lower()

        for _ in range(_MAX_REDIRECTS + 1):
            stream_kwargs: dict[str, Any] = {
                "headers": cur_headers,
                "extensions": cur_ext,
            }
            if request_timeout is not None:
                stream_kwargs["timeout"] = request_timeout
            async with client.stream("GET", cur_url, **stream_kwargs) as stream_resp:
                status = int(stream_resp.status_code)
                loc = stream_resp.headers.get("location")
                if status in (301, 302, 303, 307, 308) and loc:
                    next_url = safe_urljoin(cur_url, loc)
                    if not next_url:
                        return None
                    next_split = safe_urlsplit(next_url)
                    next_host = (next_split.hostname or "").lower()
                    if next_host != orig_host:
                        if not await _is_safe_redirect_url(
                            next_url,
                            allow_private_ips=allow_private_ips,
                            connect_timeout_sec=connect_timeout_sec,
                        ):
                            return None
                        cur_headers = {
                            k: v for k, v in cur_headers.items() if k.lower() != "host"
                        }
                        cur_ext = None
                    cur_url = next_url
                    continue

                chunks: list[bytes] = []
                total_len = 0
                async for chunk in stream_resp.aiter_bytes():
                    if not chunk:
                        continue
                    remaining = _MAX_HTTP_BODY_BYTES - total_len
                    if remaining <= 0:
                        break
                    if len(chunk) > remaining:
                        chunks.append(chunk[:remaining])
                        total_len += remaining
                        break
                    chunks.append(chunk)
                    total_len += len(chunk)

                body_bytes = b"".join(chunks)
                # stream_resp.aiter_bytes() already decompressed the payload; strip
                # content-encoding / transfer-encoding / content-length so httpx.Response
                # does not attempt a second decompression pass and throw httpx.DecodingError.
                sanitized_headers = [
                    (k, v)
                    for k, v in stream_resp.headers.multi_items()
                    if k.lower() not in ("content-encoding", "transfer-encoding", "content-length")
                ]
                return httpx.Response(
                    status_code=status,
                    headers=sanitized_headers,
                    content=body_bytes,
                    request=httpx.Request("GET", cur_url),
                )
        return None

    try:
        return await asyncio.wait_for(_run(), timeout=total_timeout_sec)
    except Exception:
        return None


async def _probe_single_endpoint(
    endpoint: SpiderEndpoint,
    client: httpx.AsyncClient,
    config: Pass1JobConfig,
    *,
    host_limiter: HostRateLimiter | None = None,
    tls_executor: ThreadPoolExecutor | None = None,
    rdns_executor: ThreadPoolExecutor | None = None,
    rdns_sem: asyncio.Semaphore | None = None,
    syn_pacer: _AsyncSynPacer | None = None,
) -> dict[str, Any] | None:
    """Probe one `(ip/host, port)` endpoint for HTTP/TLS/wiki surface fingerprints."""
    loop = asyncio.get_running_loop()
    now_ts = datetime.now(UTC)

    resolved_ip = endpoint.ip_address
    hostname = endpoint.hostname.lower().strip()
    candidate_ips: list[str] = []

    if not resolved_ip or resolved_ip == "0.0.0.0":
        if not hostname:
            return None
        try:
            addr_info = await asyncio.wait_for(
                loop.getaddrinfo(hostname, endpoint.port, type=socket.SOCK_STREAM),
                timeout=config.connect_timeout_sec,
            )
            if not addr_info:
                raise OSError("empty DNS response")
            for entry in addr_info:
                cand = str(entry[4][0])
                if cand not in candidate_ips:
                    candidate_ips.append(cand)
            resolved_ip = candidate_ips[0]
        except Exception as exc:
            if endpoint.seed_url:
                return {
                    "ip_address": "0.0.0.0",
                    "cidr_subnet": endpoint.cidr_subnet,
                    "port": endpoint.port,
                    "scheme": endpoint.scheme,
                    "hostname": hostname,
                    "candidate_url": endpoint.candidate_url,
                    "is_alive": False,
                    "is_wiki": False,
                    "pass1_status": "unreachable",
                    "wiki_engine": "none",
                    "error_reason": f"DNS resolution failed: {exc}"[:500],
                    "last_probed_at": now_ts,
                }
            return None
    else:
        candidate_ips = [resolved_ip]

    allowed_ips: list[str] = []
    for cand in candidate_ips:
        try:
            ip_obj = ipaddress.ip_address(cand.strip("[]"))
            if not is_disallowed_ip(ip_obj, allow_private_ips=config.allow_private_ips):
                allowed_ips.append(cand)
        except ValueError:
            continue
    if not allowed_ips:
        return {"_blocked_private": True}

    # 1. Fast TCP reachability probe across all resolved candidate IPs (Happy Eyeballs)
    # Explicit seed URLs receive an elevated connect budget and one transient retry so
    # slow public wikis (e.g. pmwiki.org, publictestwiki.com) are not dropped prematurely.
    eff_tcp_timeout = (
        max(float(config.connect_timeout_sec), 6.0)
        if (endpoint.seed_url and float(config.connect_timeout_sec) >= 1.5)
        else float(config.connect_timeout_sec)
    )
    last_exc: Exception | None = None
    connected_ip: str | None = None

    def _is_loopback_ip(ip_str: str) -> bool:
        try:
            return ipaddress.ip_address(ip_str.strip("[]")).is_loopback
        except ValueError:
            return False

    async def _try_tcp_connect(cand_ip: str) -> str:
        writer = None
        is_loopback = _is_loopback_ip(cand_ip)
        try:
            if syn_pacer is not None and not is_loopback:
                async with syn_pacer.slot():
                    _, writer = await asyncio.wait_for(
                        asyncio.open_connection(cand_ip, endpoint.port),
                        timeout=eff_tcp_timeout,
                    )
            else:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(cand_ip, endpoint.port),
                    timeout=eff_tcp_timeout,
                )
            return cand_ip
        finally:
            if writer is not None:
                writer.close()
                try:
                    await asyncio.wait_for(writer.wait_closed(), timeout=0.35)
                except Exception:
                    pass

    async def _probe_tcp_once() -> tuple[str | None, Exception | None]:
        conn_ip: str | None = None
        exc_out: Exception | None = None
        if len(allowed_ips) == 1:
            try:
                conn_ip = await _try_tcp_connect(allowed_ips[0])
            except Exception as exc:
                exc_out = exc
        else:
            probe_tasks = {asyncio.create_task(_try_tcp_connect(ip_c)): ip_c for ip_c in allowed_ips[:4]}
            pending = set(probe_tasks.keys())
            while pending:
                done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                for dt in done:
                    try:
                        conn_ip = dt.result()
                        break
                    except Exception as exc:
                        exc_out = exc
                if conn_ip is not None:
                    for p_task in pending:
                        p_task.cancel()
                    if pending:
                        await asyncio.gather(*pending, return_exceptions=True)
                    break
        return conn_ip, exc_out

    connected_ip, last_exc = await _probe_tcp_once()
    if (
        connected_ip is None
        and endpoint.seed_url
        and not (
            isinstance(last_exc, ConnectionRefusedError)
            and all(_is_loopback_ip(ip_c) for ip_c in allowed_ips)
        )
    ):
        await asyncio.sleep(0.35)
        connected_ip, retry_exc = await _probe_tcp_once()
        if retry_exc is not None:
            last_exc = retry_exc

    if connected_ip is None:
        if endpoint.seed_url:
            return {
                "ip_address": allowed_ips[0],
                "cidr_subnet": endpoint.cidr_subnet or ip_to_cidr_subnet(allowed_ips[0]),
                "port": endpoint.port,
                "scheme": endpoint.scheme,
                "hostname": hostname,
                "candidate_url": endpoint.candidate_url,
                "is_alive": False,
                "is_wiki": False,
                "pass1_status": "unreachable",
                "wiki_engine": "none",
                "error_reason": f"TCP unreachable ({type(last_exc).__name__}): {last_exc}"[:500],
                "last_probed_at": now_ts,
            }
        if isinstance(last_exc, (TimeoutError, asyncio.TimeoutError)):
            return {"_tcp_outcome": "timeout"}
        if isinstance(last_exc, ConnectionRefusedError):
            return {"_tcp_outcome": "refused"}
        return None

    resolved_ip = connected_ip
    cidr = endpoint.cidr_subnet or ip_to_cidr_subnet(resolved_ip)

    # 2. TLS SAN/CN + non-blocking reverse DNS
    scheme = endpoint.scheme
    tls_cn: str | None = None
    tls_sans: list[str] = []
    reverse_dns: str | None = None

    async def _inspect_tls(sni_name: str | None) -> tuple[str | None, list[str]]:
        try:
            if tls_executor is not None:
                fut = loop.run_in_executor(
                    tls_executor,
                    _inspect_tls_cert_sync,
                    resolved_ip,
                    endpoint.port,
                    sni_name,
                    config.connect_timeout_sec,
                )
            else:
                fut = asyncio.to_thread(
                    _inspect_tls_cert_sync,
                    resolved_ip,
                    endpoint.port,
                    sni_name,
                    config.connect_timeout_sec,
                )
            return await asyncio.wait_for(fut, timeout=float(config.connect_timeout_sec) + 1.5)
        except Exception:
            return None, []

    if config.resolve_tls_and_rdns:
        if scheme == "https" or endpoint.port in (443, 8443):
            tls_cn, tls_sans = await _inspect_tls(hostname or None)
        if rdns_sem is None or not rdns_sem.locked():
            try:
                if rdns_sem is not None:
                    async with rdns_sem:
                        fut = (
                            loop.run_in_executor(rdns_executor, _reverse_dns_sync, resolved_ip)
                            if rdns_executor is not None
                            else asyncio.to_thread(_reverse_dns_sync, resolved_ip)
                        )
                        reverse_dns = await asyncio.wait_for(fut, timeout=0.8)
                else:
                    reverse_dns = await asyncio.wait_for(
                        asyncio.to_thread(_reverse_dns_sync, resolved_ip),
                        timeout=0.8,
                    )
            except Exception:
                reverse_dns = None

    def _build_base_url(eff_scheme: str, host_label: str | None = None) -> str:
        default_p = 443 if eff_scheme == "https" else 80
        net_host = host_label or (f"[{resolved_ip}]" if ":" in resolved_ip else resolved_ip)
        return (
            f"{eff_scheme}://{net_host}"
            if endpoint.port == default_p
            else f"{eff_scheme}://{net_host}:{endpoint.port}"
        )

    def _is_valid_sni(host: str) -> bool:
        if not host or any(c.isspace() for c in host):
            return False
        try:
            ipaddress.ip_address(host.strip("[]"))
            return False
        except ValueError:
            return "." in host or host.isascii()

    def _resolve_vhost_routing(eff_scheme: str) -> tuple[str, str, str, dict[str, str]]:
        hosts: list[str] = []
        if hostname:
            hosts.append(hostname)
        for candidate_h in [*tls_sans, tls_cn or "", reverse_dns or ""]:
            clean_h = candidate_h.lower().strip().lstrip("*.")
            if (
                clean_h
                and clean_h not in hosts
                and _is_valid_vhost_candidate(clean_h, allow_private_ips=config.allow_private_ips)
            ):
                hosts.append(clean_h)
        pri_vhost = hostname or (hosts[0] if hosts else "")
        pri_url = endpoint.seed_url or f"{_build_base_url(eff_scheme, pri_vhost or None)}/"
        req_url = endpoint.seed_url or f"{_build_base_url(eff_scheme, hostname or None)}/"
        hdrs: dict[str, str] = {"User-Agent": "SentinalWikiSpider/0.2"}
        default_p = 443 if eff_scheme == "https" else 80
        if pri_vhost and not hostname and not endpoint.seed_url:
            hdrs["Host"] = pri_vhost if endpoint.port == default_p else f"{pri_vhost}:{endpoint.port}"
        return pri_vhost, pri_url, req_url, hdrs

    primary_vhost, primary_url, request_target_url, req_headers = _resolve_vhost_routing(scheme)
    if host_limiter is not None and resolved_ip:
        if hostname:
            host_limiter.register_host_ip(hostname, resolved_ip)
        if primary_vhost:
            host_limiter.register_host_ip(primary_vhost, resolved_ip)

    eff_connect_timeout = (
        max(float(config.connect_timeout_sec), 8.0)
        if (endpoint.seed_url and float(config.connect_timeout_sec) >= 1.5)
        else float(config.connect_timeout_sec)
    )
    eff_read_timeout = (
        max(float(config.read_timeout_sec), 18.0)
        if (endpoint.seed_url and float(config.read_timeout_sec) >= 2.0)
        else float(config.read_timeout_sec)
    )
    seed_req_timeout = (
        httpx.Timeout(
            connect=eff_connect_timeout,
            read=eff_read_timeout,
            write=eff_read_timeout,
            pool=max(5.0, eff_connect_timeout * 2.0),
        )
        if (eff_read_timeout > float(config.read_timeout_sec) or eff_connect_timeout > float(config.connect_timeout_sec))
        else None
    )
    total_req_timeout = max(3.0, eff_connect_timeout + eff_read_timeout * 2.0)

    async def _safe_get(target_u: str, hdrs: dict[str, str] | None = None) -> httpx.Response | None:
        async def _do_once() -> httpx.Response | None:
            ext: dict[str, Any] | None = None
            if (
                target_u.startswith("https://")
                and not hostname
                and not endpoint.seed_url
                and primary_vhost
                and _is_valid_sni(primary_vhost)
            ):
                ext = {"sni_hostname": primary_vhost}
            eff_hdrs = hdrs or req_headers
            if host_limiter is not None:
                async with host_limiter.slot(target_u):
                    return await _fetch_capped_get(
                        client,
                        target_u,
                        headers=eff_hdrs,
                        extensions=ext,
                        allow_private_ips=config.allow_private_ips,
                        connect_timeout_sec=eff_connect_timeout,
                        total_timeout_sec=total_req_timeout,
                        request_timeout=seed_req_timeout,
                    )
            return await _fetch_capped_get(
                client,
                target_u,
                headers=eff_hdrs,
                extensions=ext,
                allow_private_ips=config.allow_private_ips,
                connect_timeout_sec=eff_connect_timeout,
                total_timeout_sec=total_req_timeout,
                request_timeout=seed_req_timeout,
            )

        try:
            resp = await _do_once()
            if resp is not None and is_rate_limited_response(resp.status_code, resp.text or ""):
                wait_s = host_limiter.cooldown(target_u) if host_limiter is not None else 0.0
                if wait_s > 0:
                    await asyncio.sleep(wait_s)
                resp = await _do_once()
            return resp
        except Exception:
            return None

    # 3. HTTP Root Request + Transient Seed Retries + SSL Upgrade Retry
    root_resp = await _safe_get(request_target_url)
    if root_resp is None and endpoint.seed_url:
        for backoff_s in (0.4, 0.8):
            await asyncio.sleep(backoff_s)
            root_resp = await _safe_get(request_target_url)
            if root_resp is not None:
                break
    if root_resp is not None and scheme == "http" and root_resp.status_code == 400:
        low_txt = (root_resp.text or "")[:1024].lower()
        if "ssl" in low_txt or "https" in low_txt:
            scheme = "https"
            if config.resolve_tls_and_rdns and not tls_cn and not tls_sans:
                tls_cn, tls_sans = await _inspect_tls(primary_vhost or hostname or None)
            primary_vhost, primary_url, request_target_url, req_headers = _resolve_vhost_routing(scheme)
            if host_limiter is not None and resolved_ip and primary_vhost:
                host_limiter.register_host_ip(primary_vhost, resolved_ip)
            root_resp = await _safe_get(request_target_url)

    if root_resp is None:
        if endpoint.seed_url:
            return {
                "ip_address": resolved_ip,
                "cidr_subnet": cidr,
                "port": endpoint.port,
                "scheme": scheme,
                "hostname": primary_vhost,
                "candidate_url": primary_url,
                "tls_subject_cn": tls_cn,
                "tls_san_dns": tls_sans,
                "reverse_dns": reverse_dns,
                "is_alive": False,
                "is_wiki": False,
                "pass1_status": "unreachable",
                "wiki_engine": "none",
                "error_reason": "HTTP handshake failed after TCP connect",
                "last_probed_at": now_ts,
            }
        return None

    root_status = int(root_resp.status_code)
    best_resp = root_resp
    final_root_split = safe_urlsplit(str(root_resp.url))
    if not primary_vhost:
        best_url = str(root_resp.url)
    elif final_root_split.path not in ("", "/") or final_root_split.query:
        if final_root_split.hostname and final_root_split.hostname.lower() == primary_vhost.lower():
            best_url = str(root_resp.url)
        else:
            p_base = _build_base_url(final_root_split.scheme or scheme, primary_vhost)
            q_part = f"?{final_root_split.query}" if final_root_split.query else ""
            best_url = f"{p_base}{final_root_split.path or '/'}{q_part}"
    else:
        best_url = primary_url
    discovered_urls: list[str] = [primary_url]
    if best_url not in discovered_urls:
        discovered_urls.append(best_url)
    probe_paths_hit: list[str] = []
    robots_disallows: list[str] = []
    root_text_cap = (root_resp.text or "")[:_MAX_SNIPPET_BYTES]
    leading_probe_snippets: list[str] = []
    trailing_probe_snippets: list[str] = []
    root_body_norm = _normalize_body_ws(root_resp.text)

    base_req = _build_base_url(scheme, hostname or None)
    base_display = _build_base_url(scheme, primary_vhost or None)

    fp_initial = fingerprint_wiki_response(
        url=best_url,
        http_status=root_status,
        headers=dict(root_resp.headers),
        body_text=root_resp.text or "",
        min_wiki_confidence=config.min_wiki_confidence,
        reject_non_wiki_apps=config.reject_non_wiki_apps,
    )
    for rel_href in fp_initial.discovered_links[:25]:
        joined = safe_urljoin(best_url, rel_href)
        if joined.startswith(("http://", "https://")) and joined not in discovered_urls:
            discovered_urls.append(joined)

    # 4. Probe WIKI_DISCOVERY_PATHS (scoped when seed_url targets an explicit subpath)
    cached_probe_responses: dict[str, httpx.Response] = {}
    discovered_subwiki_rc_urls: list[str] = []
    if config.probe_wiki_paths:
        seed_path = safe_urlsplit(endpoint.seed_url).path.rstrip("/") if endpoint.seed_url else ""
        seed_scope_prefix = ""
        dynamic_subwiki_rc_set: set[str] = set()
        if seed_path:
            seed_scope_prefix = seed_path.rsplit("/", 1)[0] or seed_path
            paths_to_probe = ["/robots.txt"]
            if seed_path.lower().endswith((".cgi", ".pl")):
                paths_to_probe.extend([f"{seed_path}?action=rc", f"{seed_path}?action=index"])
            elif seed_path.lower().endswith(".php"):
                parent_dir = seed_path.rsplit("/", 1)[0]
                if seed_path.lower().endswith("doku.php"):
                    paths_to_probe.extend([f"{seed_path}?do=recent", f"{seed_path}?do=index"])
                elif seed_path.lower().endswith("pmwiki.php"):
                    paths_to_probe.append(f"{seed_path}?n=Main.RecentChanges")
                else:
                    paths_to_probe.extend(
                        [
                            f"{seed_path}?title=Special:RecentChanges",
                            f"{parent_dir}/api.php?action=query&meta=siteinfo&format=json",
                        ]
                    )
            else:
                scoped_other = [
                    f"{seed_path}?action=rc",
                    f"{seed_path}/wiki.cgi?action=rc",
                    f"{seed_path}/wiki.pl?action=rc",
                    f"{seed_path}/doku.php?do=recent",
                    f"{seed_path}/index.php?title=Special:RecentChanges",
                    f"{seed_path}/api.php?action=query&meta=siteinfo&format=json",
                ]
                if seed_path.lower().startswith("/wiki"):
                    scoped_other.extend(
                        [
                            "/w/index.php?title=Special:RecentChanges",
                            "/w/api.php?action=query&meta=siteinfo&format=json",
                        ]
                    )
                paths_to_probe.extend(scoped_other)
        else:
            # Build dynamic discovery paths from same-host subpaths linked on portal landing pages
            # (e.g. https://ludism.org/ linking to /scwiki/, /mentat/, /ppwiki/, /gamedesign/, /gbgwiki/)
            dynamic_subwiki_rc_paths: list[str] = []
            best_path_low = (safe_urlsplit(best_url).path or "").lower()
            allow_portal_subwiki_probe = (
                fp_initial.wiki_engine not in ("mediawiki", "dokuwiki", "pmwiki", "moinmoin")
                and not best_path_low.endswith((".cgi", ".pl", ".php"))
                and "action=" not in (safe_urlsplit(best_url).query or "").lower()
            )
            if allow_portal_subwiki_probe:
                root_host = (safe_urlsplit(str(root_resp.url)).hostname or primary_vhost or "").lower()
                for raw_link in (fp_initial.discovered_links or [])[:32]:
                    joined = safe_urljoin(best_url, raw_link)
                    if not joined:
                        continue
                    lsplit = safe_urlsplit(joined)
                    lhost = (lsplit.hostname or "").lower()
                    if (
                        root_host
                        and lhost != root_host
                        and not lhost.endswith(f".{root_host}")
                        and not root_host.endswith(f".{lhost}")
                    ):
                        continue
                    lpath = (lsplit.path or "").strip("/")
                    if (
                        not lpath
                        or "/" in lpath
                        or lpath.lower().endswith(
                            (
                                ".css",
                                ".js",
                                ".png",
                                ".jpg",
                                ".jpeg",
                                ".gif",
                                ".ico",
                                ".svg",
                                ".html",
                                ".htm",
                                ".xml",
                                ".pdf",
                                ".zip",
                            )
                        )
                    ):
                        continue
                    cand_rc = f"/{lpath}?action=rc"
                    if cand_rc not in dynamic_subwiki_rc_paths:
                        dynamic_subwiki_rc_paths.append(cand_rc)
                dynamic_subwiki_rc_set = set(dynamic_subwiki_rc_paths[:6])

            paths_to_probe = list(
                dict.fromkeys([*dynamic_subwiki_rc_paths[:6], *WIKI_DISCOVERY_PATHS])
            )

        extra_robot_paths: list[str] = []
        promoted_subpath_html = False
        public_subpath_rescued_restricted_root = False
        consecutive_none = 0
        for subpath in paths_to_probe:
            p_req = f"{base_req}{subpath}"
            p_display = f"{base_display}{subpath}"
            p_resp = await _safe_get(p_req)
            if p_resp is None:
                consecutive_none += 1
                if consecutive_none >= 2:
                    break
                continue
            consecutive_none = 0
            p_status = int(p_resp.status_code)
            if subpath == "/robots.txt" and p_status == 200:
                p_ctype = (p_resp.headers.get("content-type") or "").lower()
                p_strip = (p_resp.text or "").lstrip().lower()
                if "text/html" in p_ctype or p_strip.startswith(("<!doctype", "<html")):
                    continue
                disallows = _ROBOTS_DISALLOW_RE.findall(p_resp.text or "")[:20]
                robots_disallows.extend(disallows)
                probe_paths_hit.append(subpath)
                for d_path in disallows:
                    if (
                        _ROBOTS_WIKI_HINT_RE.search(d_path)
                        and (not seed_scope_prefix or d_path.startswith(seed_scope_prefix))
                        and d_path not in paths_to_probe
                        and d_path not in extra_robot_paths
                    ):
                        extra_robot_paths.append(d_path)
                continue
            if _is_valid_wiki_probe_response(
                subpath,
                p_resp,
                root_status=root_status,
                root_is_wiki=fp_initial.is_wiki,
                root_body_norm=root_body_norm,
                reject_non_wiki_apps=config.reject_non_wiki_apps,
            ):
                cached_probe_responses[p_req] = p_resp
                cached_probe_responses[p_display] = p_resp
                cached_probe_responses[subpath] = p_resp
                probe_paths_hit.append(subpath)
                if p_display not in discovered_urls:
                    discovered_urls.append(p_display)
                if subpath in dynamic_subwiki_rc_set and p_display not in discovered_subwiki_rc_urls:
                    discovered_subwiki_rc_urls.append(p_display)
                p_text = (p_resp.text or "")[:16384]
                p_restriction = classify_access_restriction(
                    p_status,
                    p_text,
                    final_url=p_display,
                    headers=dict(p_resp.headers),
                )
                # Do not let a restricted subpath (e.g. login-gated Special:RecentChanges on an
                # otherwise public wiki like bg3.wiki) poison `combined_body` into wiki_requires_login.
                root_is_public_wiki = fp_initial.is_wiki and fp_initial.access_restriction is None
                if p_restriction is not None and (root_is_public_wiki or public_subpath_rescued_restricted_root):
                    continue
                rescues_restricted_root = (
                    fp_initial.access_restriction is not None
                    and p_restriction is None
                    and p_status < 400
                )
                if p_status < 400 and (
                    root_status >= 400
                    or rescues_restricted_root
                    or (
                        not promoted_subpath_html
                        and "api.php" not in subpath.lower()
                        and (not fp_initial.is_wiki or subpath in dynamic_subwiki_rc_set)
                    )
                ):
                    best_resp = p_resp
                    best_url = p_display
                    root_status = p_status
                    if "api.php" not in subpath.lower():
                        promoted_subpath_html = True
                    if rescues_restricted_root:
                        public_subpath_rescued_restricted_root = True
                    if p_text:
                        leading_probe_snippets.insert(0, f"--- [{subpath}] ---\n{p_text}")
                elif p_text:
                    trailing_probe_snippets.append(f"\n--- [{subpath}] ---\n{p_text}")

        for r_path in extra_robot_paths[:10]:
            p_resp = await _safe_get(f"{base_req}{r_path}")
            if p_resp is not None and _is_valid_wiki_probe_response(
                r_path,
                p_resp,
                root_status=root_status,
                root_is_wiki=fp_initial.is_wiki,
                root_body_norm=root_body_norm,
                reject_non_wiki_apps=config.reject_non_wiki_apps,
            ):
                p_status = int(p_resp.status_code)
                probe_paths_hit.append(r_path)
                p_disp = f"{base_display}{r_path}"
                if p_disp not in discovered_urls:
                    discovered_urls.append(p_disp)
                p_text = (p_resp.text or "")[:16384]
                p_restriction = classify_access_restriction(
                    p_status,
                    p_text,
                    final_url=p_disp,
                    headers=dict(p_resp.headers),
                )
                if p_restriction is not None and (
                    (fp_initial.is_wiki and fp_initial.access_restriction is None)
                    or public_subpath_rescued_restricted_root
                ):
                    continue
                rescues_restricted_root = (
                    fp_initial.access_restriction is not None
                    and p_restriction is None
                    and p_status < 400
                )
                if p_status < 400 and (
                    root_status >= 400
                    or rescues_restricted_root
                    or (not fp_initial.is_wiki and not promoted_subpath_html and "api.php" not in r_path.lower())
                ):
                    best_resp = p_resp
                    best_url = p_disp
                    root_status = p_status
                    if "api.php" not in r_path.lower():
                        promoted_subpath_html = True
                    if rescues_restricted_root:
                        public_subpath_rescued_restricted_root = True
                    if p_text:
                        leading_probe_snippets.insert(0, f"--- [{r_path}] ---\n{p_text}")
                elif p_text:
                    trailing_probe_snippets.append(f"\n--- [{r_path}] ---\n{p_text}")

    best_status = int(best_resp.status_code)
    is_degraded_cgi_wiki_500 = best_status >= 500 and bool(_CGI_WIKI_SCRIPT_PATH_RE.search(best_url))
    host_responded_alive = best_status < 400 or best_status in (401, 403, 405) or bool(probe_paths_hit)
    if not host_responded_alive:
        if endpoint.seed_url:
            if is_degraded_cgi_wiki_500:
                return {
                    "ip_address": resolved_ip,
                    "cidr_subnet": cidr,
                    "port": endpoint.port,
                    "scheme": scheme,
                    "hostname": primary_vhost,
                    "candidate_url": best_url,
                    "http_status": best_status,
                    "server_header": best_resp.headers.get("server"),
                    "is_alive": True,
                    "is_wiki": False,
                    "pass1_status": "cgi_wiki_http_500_degraded",
                    "wiki_engine": "oddmuse" if best_url.lower().endswith(".pl") else "usemod_prowiki",
                    "wiki_confidence_score": 0.25,
                    "error_reason": f"cgi_wiki_upstream_http_500 (HTTP {best_status})",
                    "rejection_summary": f"cgi_wiki_upstream_http_500: Upstream CGI wiki script ({best_url}) returned HTTP {best_status}.",
                    "last_probed_at": now_ts,
                }
            return {
                "ip_address": resolved_ip,
                "cidr_subnet": cidr,
                "port": endpoint.port,
                "scheme": scheme,
                "hostname": primary_vhost,
                "candidate_url": primary_url,
                "http_status": best_status,
                "server_header": best_resp.headers.get("server"),
                "is_alive": False,
                "is_wiki": False,
                "pass1_status": "unreachable",
                "wiki_engine": "none",
                "error_reason": f"HTTP {best_status}",
                "last_probed_at": now_ts,
            }
        return None

    if leading_probe_snippets or trailing_probe_snippets:
        if public_subpath_rescued_restricted_root:
            # Exclude login-walled/challenged root HTML when a public wiki subpath (e.g. RecentChanges)
            # rescued the target so classify_access_restriction() evaluates the readable public surface.
            body_parts = [*leading_probe_snippets]
        else:
            root_head = root_text_cap[:16384]
            root_tail = root_text_cap[16384:]
            body_parts = [
                *leading_probe_snippets,
                root_head,
                *trailing_probe_snippets,
                root_tail,
            ]
        combined_body = "\n".join(part for part in body_parts if part)[:_MAX_SNIPPET_BYTES]
    else:
        combined_body = root_text_cap
    fp = fingerprint_wiki_response(
        url=best_url,
        http_status=best_status,
        headers=dict(best_resp.headers),
        body_text=combined_body,
        probe_paths_hit=probe_paths_hit,
        robots_disallows=robots_disallows,
        min_wiki_confidence=config.min_wiki_confidence,
        reject_non_wiki_apps=config.reject_non_wiki_apps,
    )

    candidate_url = (
        fp.best_wiki_root_url
        if (fp.is_wiki and fp.best_wiki_root_url and primary_url.endswith("/") and len(fp.best_wiki_root_url) > len(primary_url))
        else (best_url if (primary_url.endswith("/") and len(best_url) > len(primary_url)) else primary_url)
    )

    # Stage 2 Active Differential Canary & Engine Protocol Handshake (inline Pass 1 gate)
    protocol_verdict = "UNVERIFIED"
    protocol_score = 0.5
    protocol_details: dict[str, Any] = {}
    detected_app_name = fp.detected_app_name
    detected_app_category = fp.detected_app_category
    detected_app_version = fp.detected_app_version
    rejection_summary = fp.rejection_reason or ""
    final_is_wiki = fp.is_wiki
    final_pass1_status = fp.pass1_status
    final_wiki_engine = fp.wiki_engine
    final_wiki_conf = fp.wiki_confidence_score
    final_ai_verdict = (
        "rejected_non_wiki"
        if fp.pass1_status == "non_wiki_app_shell"
        else (
            "requires_login"
            if fp.pass1_status == "wiki_requires_login"
            else ("bot_challenged" if fp.pass1_status == "bot_challenged" else None)
        )
    )

    if not final_is_wiki and fp.pass1_status == "non_wiki_app_shell":
        protocol_verdict = ProtocolVerdict.FALSE_WIKI_NON_WIKI_APP.value
        protocol_score = 0.0
    elif fp.pass1_status in ("wiki_requires_login", "bot_challenged"):
        protocol_verdict = (
            ProtocolVerdict.LIKELY_WIKI_PARTIAL.value
            if fp.pass1_status == "wiki_requires_login"
            else ProtocolVerdict.UNREACHABLE_OFFLINE.value
        )
        protocol_score = 0.65 if fp.pass1_status == "wiki_requires_login" else 0.0
        protocol_details["access_restriction"] = fp.access_restriction
        protocol_details["access_restriction_reason"] = fp.access_restriction_reason
    elif final_is_wiki and config.verify_protocol_canary:
        target_slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", primary_vhost or resolved_ip or "target")[:80]
        verifier = AsyncWikiProtocolVerifier(get_fn=_safe_get)
        proto_res = await verifier.verify_endpoint(
            target_slug=target_slug,
            wiki_url=candidate_url,
            reported_engine=fp.wiki_engine,
            recent_changes_url=fp.recent_changes_url,
            api_endpoint_url=fp.api_endpoint_url,
            entry_response=best_resp if (fp.recent_changes_url or candidate_url) == best_url else None,
            cached_responses=cached_probe_responses or None,
            request_origin=base_req if (primary_vhost and not hostname and not endpoint.seed_url) else None,
        )
        protocol_verdict = proto_res.verdict.value
        protocol_score = proto_res.protocol_score
        protocol_details = proto_res.model_dump(mode="json")
        if proto_res.app_fingerprint is not None:
            detected_app_name = proto_res.app_fingerprint.app_name
            detected_app_category = proto_res.app_fingerprint.app_category
            detected_app_version = proto_res.app_fingerprint.version

        if proto_res.verdict == ProtocolVerdict.FALSE_WIKI_CATCHALL:
            final_is_wiki = False
            final_pass1_status = "false_wiki_catchall"
            final_wiki_engine = "none"
            final_wiki_conf = 0.0
            final_ai_verdict = "rejected_non_wiki"
            rejection_summary = (
                f"Stage 2 Differential Canary rejected catch-all/login-redirect target "
                f"(canary_status={proto_res.canary_status}, simhash_dist={proto_res.canary_simhash_distance}, "
                f"jaccard={proto_res.canary_jaccard_similarity}, same_login={proto_res.same_login_redirect})."
            )
        elif proto_res.verdict == ProtocolVerdict.FALSE_WIKI_NON_WIKI_APP:
            final_is_wiki = False
            final_pass1_status = "false_wiki_non_wiki_app"
            final_wiki_engine = "none"
            final_wiki_conf = 0.0
            final_ai_verdict = "rejected_non_wiki"
            app_lbl = (
                f"{detected_app_name} {detected_app_version or ''}".strip()
                if detected_app_name
                else "non-wiki endpoint"
            )
            rejection_summary = (
                f"Stage 2 Protocol Handshake rejected target as {app_lbl} "
                f"(no authentic {fp.wiki_engine} markers or handshake)."
            )

    if discovered_subwiki_rc_urls:
        protocol_details["discovered_subwiki_rc_urls"] = list(discovered_subwiki_rc_urls)

    best_sha_short = hashlib.sha256((best_resp.text or "").encode("utf-8", errors="ignore")).hexdigest()[:16]
    host_cluster_id = (
        f"ip:{resolved_ip}:{best_sha_short}"
        if resolved_ip
        else f"host:{primary_vhost or 'unknown'}:{best_sha_short}"
    )

    raw_srv = best_resp.headers.get("server")
    red_srv = (
        redact_text_with_audit(raw_srv, enabled=settings.enable_redaction).redacted_text
        if raw_srv
        else None
    )

    return {
        "ip_address": resolved_ip,
        "cidr_subnet": cidr,
        "port": endpoint.port,
        "scheme": scheme,
        "hostname": primary_vhost,
        "candidate_url": candidate_url,
        "discovered_urls": discovered_urls[:40],
        "tls_subject_cn": tls_cn,
        "tls_san_dns": tls_sans,
        "reverse_dns": reverse_dns,
        "http_status": best_status,
        "server_header": red_srv,
        "is_alive": True,
        "is_wiki": final_is_wiki,
        "pass1_status": final_pass1_status,
        "wiki_engine": final_wiki_engine,
        "wiki_confidence_score": final_wiki_conf,
        "host_cluster_id": host_cluster_id,
        "detected_app_name": detected_app_name,
        "detected_app_category": detected_app_category,
        "detected_app_version": detected_app_version,
        "protocol_verdict": protocol_verdict,
        "protocol_score": protocol_score,
        "protocol_details": protocol_details,
        "rejection_summary": rejection_summary,
        "ai_verdict": final_ai_verdict,
        "page_title": fp.page_title,
        "has_open_write_surface": fp.has_open_write_surface if final_is_wiki else False,
        "is_get_mutation_candidate": fp.is_get_mutation_candidate if final_is_wiki else False,
        "recent_changes_url": fp.recent_changes_url if final_is_wiki else None,
        "page_index_url": fp.page_index_url if final_is_wiki else None,
        "api_endpoint_url": fp.api_endpoint_url if final_is_wiki else None,
        "probe_paths_hit": probe_paths_hit,
        "pass1_ai_hint_score": fp.pass1_ai_hint_score if final_is_wiki else 0.0,
        "pass1_matched_rules": fp.pass1_matched_rules if final_is_wiki else [],
        "response_snippet_redacted": fp.response_snippet_redacted,
        "last_probed_at": now_ts,
    }


async def execute_pass1_scan_async(
    session: Session,
    config: Pass1JobConfig,
    *,
    event_callback: Callable[[dict[str, Any]], None] | None = None,
    job_id: int | None = None,
) -> dict[str, Any]:
    """Execute Pass 1 async IP-range wiki discovery and optionally trigger Pass 2."""
    repo = WikiSpiderRepository(session)
    explicit_ports = normalize_ports(config.ports) if config.ports is not None else None

    def _emit(event_type: str, payload: dict[str, Any]) -> None:
        if event_callback:
            try:
                event_callback({"event": event_type, "ts": datetime.now(UTC).isoformat(), **payload})
            except Exception:
                pass

    plan = await asyncio.to_thread(
        plan_target_specifications,
        config.ranges,
        ports=explicit_ports,
        allow_private_ips=config.allow_private_ips,
        max_hosts=config.max_hosts,
        presets_dir=config.presets_dir,
        sources_dir=config.sources_dir,
    )
    rejected_targets = plan.rejected_targets
    target_ranges = list(dict.fromkeys(plan.normalized_ranges)) or list(config.ranges)
    planned_total = int(plan.planned_endpoints_count)
    pool_ports: set[int] = set()
    for p in plan.v4_pools:
        pool_ports.update(p.ports)
    for p in plan.v6_pools:
        pool_ports.update(p.ports)
    ports = sorted(pool_ports) or normalize_ports(config.ports)

    worker_count = max(1, int(config.concurrency))
    nat_safe_active = bool(config.nat_safe_mode and not config.allow_private_ips)
    eff_worker_count = (
        min(worker_count, max(int(settings.pass1_safe_syn_limit) * 2, 256))
        if nat_safe_active
        else worker_count
    )
    syn_pacer = (
        _AsyncSynPacer(
            max_concurrent=min(eff_worker_count, max(1, int(settings.pass1_safe_syn_limit))),
            max_rate_per_sec=float(settings.pass1_safe_syn_rate_per_sec),
        )
        if nat_safe_active
        else None
    )
    cfg_payload = {
        "concurrency": worker_count,
        "effective_workers": eff_worker_count,
        "nat_safe_mode": bool(config.nat_safe_mode),
        "connect_timeout_sec": config.connect_timeout_sec,
        "read_timeout_sec": config.read_timeout_sec,
        "probe_wiki_paths": config.probe_wiki_paths,
        "resolve_tls_and_rdns": config.resolve_tls_and_rdns,
        "allow_private_ips": config.allow_private_ips,
        "max_hosts": config.max_hosts,
        "store_non_wikis": config.store_non_wikis,
        "min_wiki_confidence": config.min_wiki_confidence,
        "verify_protocol_canary": bool(config.verify_protocol_canary),
        "reject_non_wiki_apps": bool(config.reject_non_wiki_apps),
        "deduplicate_host_clusters": bool(config.deduplicate_host_clusters),
        "auto_pass2": config.auto_pass2,
        "pass2_concurrency": config.pass2_concurrency,
        "pass2_max_pages_per_wiki": config.pass2_max_pages_per_wiki,
        "pass2_max_depth": config.pass2_max_depth,
        "follow_revision_history": config.follow_revision_history,
        "fetch_raw_wikitext": config.fetch_raw_wikitext,
        "pass2_browser_engine": config.pass2_browser_engine,
        "pass2_browser_pool_size": config.pass2_browser_pool_size,
        "pass2_headless": bool(config.pass2_headless),
        "pass2_capture_screenshots": bool(config.pass2_capture_screenshots),
        "pass2_capture_cdp_har": bool(config.pass2_capture_cdp_har),
        "skip_processed": bool(config.skip_processed),
        "rejected_targets": rejected_targets[:100],
    }

    target_job_id = job_id if job_id is not None else config.resume_job_id
    job = repo.get_pass1_job(target_job_id) if target_job_id is not None else None
    is_explicit_resume = bool(job is not None and config.resume_job_id == job.id)
    is_resuming = bool(
        job is not None
        and (
            is_explicit_resume
            or int(job.resume_cursor or 0) > 0
            or job.last_checkpoint_at is not None
            or (
                job.status in ("stopped", "failed", "paused")
                and int(job.endpoints_probed or 0) > 0
            )
        )
    )

    start_index = 0
    initial_completed_ahead: list[int] = []
    endpoints_probed = 0
    endpoints_skipped = 0
    live_hosts_found = 0
    wikis_confirmed = 0

    if job is None:
        job = repo.create_pass1_job(
            name=config.name,
            target_ranges=target_ranges,
            ports=ports,
            config=cfg_payload,
            total_endpoints_planned=planned_total,
            auto_pass2=config.auto_pass2,
        )
    else:
        prior_cfg = dict(job.config_json or {})
        prior_probed = int(job.endpoints_probed or 0)
        prior_skipped = int(job.endpoints_skipped or 0)
        prior_cursor = int(job.resume_cursor or 0)
        prior_ahead = [int(x) for x in (job.completed_ahead_json or [])]
        if is_resuming:
            endpoints_probed = prior_probed
            endpoints_skipped = prior_skipped
            live_hosts_found = int(job.live_hosts_found or 0)
            wikis_confirmed = int(job.wikis_confirmed or 0)
            if prior_cursor > 0 or job.last_checkpoint_at is not None:
                start_index = max(0, prior_cursor)
                initial_completed_ahead = [x for x in prior_ahead if x > start_index]
            elif prior_probed > 0:
                prev_conc = max(1, int(prior_cfg.get("concurrency") or worker_count))
                start_index = max(0, prior_probed - prev_conc)

        job.target_ranges_json = target_ranges
        job.ports_json = ports
        job.total_endpoints_planned = planned_total
        job.config_json = cfg_payload
        job.auto_pass2 = config.auto_pass2
        if is_explicit_resume:
            job.status = "running"
            job.finished_at = None
        elif job.status == "queued":
            job.status = "running"
        if job.started_at is None:
            job.started_at = datetime.now(UTC)
    session.commit()
    active_job_id = int(job.id)
    active_job_name = str(job.name)
    current_job_status = str(job.status)
    session.expunge_all()

    ctrl_key = _pass1_ctrl_key(session, active_job_id)
    ctrl = _register_pass1_ctrl(ctrl_key)

    with _PASS1_LOCK:
        if not is_explicit_resume and (ctrl.stopped.is_set() or current_job_status == "stopped"):
            ctrl.active = False
            ctrl.scheduled = False
            ctrl.done_event.set()
            _PASS1_CONTROLS.pop(ctrl_key, None)
            repo.update_pass1_job(active_job_id, status="stopped", finished=True)
            session.commit()
            return {
                "pass1_job_id": active_job_id,
                "status": "stopped",
                "concurrency": worker_count,
                "pass2_concurrency": config.pass2_concurrency,
                "total_endpoints_planned": planned_total,
                "endpoints_probed": endpoints_probed,
                "endpoints_skipped": endpoints_skipped,
                "resume_cursor": start_index,
                "live_hosts_found": live_hosts_found,
                "wikis_confirmed": wikis_confirmed,
                "confirmed_wiki_ids": [],
                "target_ids": [],
                "rejected_targets": rejected_targets,
                "promoted_pass2_job_id": None,
                "pass2_summary": None,
            }
        if is_explicit_resume:
            ctrl.stopped.clear()
            ctrl.paused.clear()
        ctrl.active = True
        ctrl.scheduled = False
        ctrl.done_event.clear()

    _emit(
        "pass1_started",
        {
            "pass1_job_id": active_job_id,
            "name": active_job_name,
            "concurrency": worker_count,
            "effective_workers": eff_worker_count,
            "nat_safe_mode": bool(config.nat_safe_mode),
            "nat_safe_active": nat_safe_active,
            "pass2_concurrency": config.pass2_concurrency,
            "skip_processed": bool(config.skip_processed),
            "is_resuming": is_resuming,
            "resume_cursor": start_index,
            "endpoints_probed": endpoints_probed,
            "endpoints_skipped": endpoints_skipped,
            "total_endpoints_planned": planned_total,
            "auto_pass2": config.auto_pass2,
            "rejected_targets": rejected_targets[:50],
        },
    )

    limits = httpx.Limits(
        max_connections=max(64, min(2048, worker_count * 2)),
        max_keepalive_connections=max(20, min(256, worker_count)),
        keepalive_expiry=15.0,
    )
    timeout = httpx.Timeout(
        connect=config.connect_timeout_sec,
        read=config.read_timeout_sec,
        write=config.read_timeout_sec,
        pool=max(5.0, float(config.connect_timeout_sec) * 2.0),
    )

    discovered_target_ids: list[int] = []
    confirmed_wiki_ids: list[int] = []
    confirmed_wiki_id_set: set[int] = set()
    if is_resuming:
        prior_wiki_ids = [
            int(wid)
            for wid in session.scalars(
                select(WikiTarget.id)
                .where(
                    WikiTarget.pass1_job_id == active_job_id,
                    WikiTarget.is_wiki.is_(True),
                    WikiTarget.pass1_status.notin_(("wiki_requires_login", "bot_challenged")),
                )
                .order_by(WikiTarget.id.asc())
                .limit(100_000)
            ).all()
        ]
        for wid in prior_wiki_ids:
            if wid not in confirmed_wiki_id_set:
                confirmed_wiki_id_set.add(wid)
                confirmed_wiki_ids.append(wid)

    was_stopped = False
    resume_cursor = start_index
    completed_ahead: set[int] = set(initial_completed_ahead)
    while resume_cursor in completed_ahead:
        completed_ahead.remove(resume_cursor)
        resume_cursor += 1
    ahead_heap: list[int] = sorted(completed_ahead)

    def _mark_seq_complete(seq_idx: int) -> None:
        nonlocal resume_cursor
        if seq_idx < resume_cursor:
            return
        if seq_idx == resume_cursor:
            resume_cursor += 1
            while ahead_heap and ahead_heap[0] <= resume_cursor:
                top = heapq.heappop(ahead_heap)
                if top == resume_cursor:
                    completed_ahead.discard(top)
                    resume_cursor += 1
                else:
                    completed_ahead.discard(top)
        elif seq_idx not in completed_ahead:
            completed_ahead.add(seq_idx)
            heapq.heappush(ahead_heap, seq_idx)

    tracker = Pass1ProcessedTracker(session)
    subnet_sha_clusters: dict[tuple[str, str], str] = {}

    def _record_probe_outcome(res: dict[str, Any] | None) -> None:
        nonlocal endpoints_probed, live_hosts_found, wikis_confirmed
        endpoints_probed += 1
        if res is None:
            return
        if res.get("is_alive"):
            live_hosts_found += 1
        is_wiki_flag = bool(res.get("is_wiki"))
        is_walled_or_challenged = str(res.get("pass1_status") or "") in ("wiki_requires_login", "bot_challenged")
        if not config.store_non_wikis and not is_wiki_flag and not is_walled_or_challenged:
            return
        # Secondary host cluster consolidation (§5.4): unify targets on the same /24 returning identical root sha256
        res_cidr = str(res.get("cidr_subnet") or "")
        res_cid = str(res.get("host_cluster_id") or "")
        if res_cidr and res_cid and ":" in res_cid:
            sha_part = res_cid.rsplit(":", 1)[-1]
            snip_len = len(str(res.get("response_snippet_redacted") or ""))
            if len(sha_part) == 16 and snip_len >= 64:
                key = (res_cidr, sha_part)
                existing_cid = subnet_sha_clusters.get(key)
                if existing_cid is None:
                    db_match = session.scalar(
                        select(WikiTarget.host_cluster_id)
                        .where(
                            WikiTarget.cidr_subnet == res_cidr,
                            WikiTarget.host_cluster_id.like(f"%:{sha_part}"),
                        )
                        .limit(1)
                    )
                    existing_cid = str(db_match) if db_match else res_cid
                    subnet_sha_clusters[key] = existing_cid
                if existing_cid and existing_cid != res_cid:
                    res = {**res, "host_cluster_id": existing_cid}
        row = repo.upsert_wiki_target(pass1_job_id=active_job_id, **res)
        row_id = int(row.id)
        if len(discovered_target_ids) < 10_000:
            discovered_target_ids.append(row_id)
        if row.is_wiki:
            wikis_confirmed += 1
            if (
                row.pass1_status not in ("wiki_requires_login", "bot_challenged")
                and row_id not in confirmed_wiki_id_set
                and len(confirmed_wiki_ids) < 100_000
            ):
                confirmed_wiki_id_set.add(row_id)
                confirmed_wiki_ids.append(row_id)
            _emit(
                "pass1_wiki_found",
                {
                    "pass1_job_id": active_job_id,
                    "wiki_id": row_id,
                    "ip_address": row.ip_address,
                    "port": row.port,
                    "candidate_url": row.candidate_url,
                    "wiki_engine": row.wiki_engine,
                    "wiki_confidence_score": row.wiki_confidence_score,
                    "has_open_write_surface": row.has_open_write_surface,
                    "pass1_ai_hint_score": row.pass1_ai_hint_score,
                },
            )
        _emit(
            "pass1_host_probed",
            {
                "pass1_job_id": active_job_id,
                "wiki_id": row_id,
                "ip_address": row.ip_address,
                "port": row.port,
                "candidate_url": row.candidate_url,
                "is_wiki": row.is_wiki,
                "wiki_engine": row.wiki_engine,
                "http_status": row.http_status,
                "endpoints_probed": endpoints_probed,
                "endpoints_skipped": endpoints_skipped,
                "resume_cursor": resume_cursor,
                "total_endpoints_planned": planned_total,
            },
        )

    host_limiter = HostRateLimiter(
        max_per_host=3,
        min_interval_sec=0.05,
        cooldown_sec=3.0,
        max_tracked_hosts=8192,
    )
    tls_executor = ThreadPoolExecutor(
        max_workers=min(128, max(16, worker_count)),
        thread_name_prefix="pass1-tls",
    )
    rdns_executor = ThreadPoolExecutor(max_workers=16, thread_name_prefix="pass1-rdns")
    rdns_sem = asyncio.Semaphore(16)

    has_targets = bool(plan.direct_items or plan.v4_pools or plan.v6_pools)

    try:
        async with httpx.AsyncClient(
            verify=False,
            follow_redirects=False,
            timeout=timeout,
            limits=limits,
        ) as client:
            if has_targets and not ctrl.stopped.is_set():
                queue_cap = max(256, min(4096, eff_worker_count * 4))
                work_queue: asyncio.Queue[tuple[int, SpiderEndpoint] | None] = asyncio.Queue(
                    maxsize=queue_cap
                )
                result_queue: asyncio.Queue[Any] = asyncio.Queue(maxsize=max(1024, queue_cap * 2))
                sentinel = object()

                remaining_est = max(1, planned_total - start_index) if planned_total > 0 else 0
                num_workers = (
                    min(eff_worker_count, remaining_est)
                    if planned_total > 0 and remaining_est < eff_worker_count
                    else eff_worker_count
                )
                dirty = 0
                tcp_timeouts = 0
                tcp_refused = 0
                win_probes = 0
                win_timeouts = 0
                win_live = 0

                async def _producer() -> None:
                    nonlocal endpoints_skipped, dirty
                    skip_yield = 0
                    try:
                        for seq_idx, ep in iter_indexed_target_endpoints(plan, start_index=start_index):
                            if ctrl.stopped.is_set():
                                break
                            while ctrl.paused.is_set() and not ctrl.stopped.is_set():
                                await asyncio.sleep(0.2)
                            if ctrl.stopped.is_set():
                                break
                            if seq_idx in completed_ahead:
                                skip_yield += 1
                                if skip_yield >= 512:
                                    skip_yield = 0
                                    await asyncio.sleep(0)
                                continue
                            if (
                                config.skip_processed
                                and not getattr(ep, "seed_url", None)
                                and tracker.is_processed(ep)
                            ):
                                if config.auto_pass2:
                                    existing_wid = None
                                    if ep.hostname:
                                        existing_wid = session.scalar(
                                            select(WikiTarget.id)
                                            .where(
                                                WikiTarget.hostname == ep.hostname.lower(),
                                                WikiTarget.port == int(ep.port),
                                                WikiTarget.is_wiki.is_(True),
                                                WikiTarget.pass1_status.notin_(("wiki_requires_login", "bot_challenged")),
                                            )
                                            .order_by(WikiTarget.id.asc())
                                            .limit(1)
                                        )
                                    elif ep.ip_address:
                                        existing_wid = session.scalar(
                                            select(WikiTarget.id)
                                            .where(
                                                WikiTarget.ip_address == ep.ip_address,
                                                WikiTarget.port == int(ep.port),
                                                WikiTarget.is_wiki.is_(True),
                                                WikiTarget.pass1_status.notin_(("wiki_requires_login", "bot_challenged")),
                                            )
                                            .order_by(WikiTarget.id.asc())
                                            .limit(1)
                                        )
                                    if (
                                        existing_wid is not None
                                        and int(existing_wid) not in confirmed_wiki_id_set
                                        and len(confirmed_wiki_ids) < 100_000
                                    ):
                                        confirmed_wiki_id_set.add(int(existing_wid))
                                        confirmed_wiki_ids.append(int(existing_wid))
                                _mark_seq_complete(seq_idx)
                                endpoints_skipped += 1
                                dirty += 1
                                skip_yield += 1
                                if skip_yield >= 512:
                                    skip_yield = 0
                                    await asyncio.sleep(0)
                                continue
                            skip_yield = 0
                            await work_queue.put((seq_idx, ep))
                    except asyncio.CancelledError:
                        raise
                    finally:
                        for _ in range(num_workers):
                            while True:
                                try:
                                    work_queue.put_nowait(None)
                                    break
                                except asyncio.QueueFull:
                                    if ctrl.stopped.is_set():
                                        try:
                                            work_queue.get_nowait()
                                        except asyncio.QueueEmpty:
                                            pass
                                        break
                                    await asyncio.sleep(0.02)

                async def _worker() -> None:
                    try:
                        while True:
                            if ctrl.stopped.is_set():
                                break
                            while ctrl.paused.is_set() and not ctrl.stopped.is_set():
                                await asyncio.sleep(0.2)
                            if ctrl.stopped.is_set():
                                break
                            item = await work_queue.get()
                            if item is None:
                                break
                            seq_idx, ep = item
                            try:
                                res = await _probe_single_endpoint(
                                    ep,
                                    client,
                                    config,
                                    host_limiter=host_limiter,
                                    tls_executor=tls_executor,
                                    rdns_executor=rdns_executor,
                                    rdns_sem=rdns_sem,
                                    syn_pacer=syn_pacer,
                                )
                            except asyncio.CancelledError:
                                raise
                            except Exception:
                                res = None
                            await result_queue.put((seq_idx, ep, res))
                    finally:
                        if ctrl.stopped.is_set():
                            try:
                                result_queue.put_nowait(sentinel)
                            except asyncio.QueueFull:
                                pass
                        else:
                            await result_queue.put(sentinel)

                producer_task = asyncio.create_task(_producer())
                worker_tasks = [asyncio.create_task(_worker()) for _ in range(num_workers)]
                active_workers = num_workers
                loop = asyncio.get_running_loop()
                last_commit_at = loop.time()

                def _handle_result_msg(msg_item: tuple[int, SpiderEndpoint, dict[str, Any] | None]) -> None:
                    nonlocal dirty, tcp_timeouts, tcp_refused, win_probes, win_timeouts, win_live
                    seq_idx, ep, res = msg_item
                    blocked_private = bool(isinstance(res, dict) and res.get("_blocked_private"))
                    tcp_outcome = res.get("_tcp_outcome") if isinstance(res, dict) else None
                    probe_res = None if (blocked_private or tcp_outcome is not None) else res
                    _record_probe_outcome(probe_res)
                    _mark_seq_complete(seq_idx)
                    if not blocked_private:
                        tracker.record_completed(
                            ep,
                            was_alive=bool(probe_res and probe_res.get("is_alive")),
                            is_wiki=bool(probe_res and probe_res.get("is_wiki")),
                            job_id=active_job_id,
                        )
                    if tcp_outcome == "timeout":
                        tcp_timeouts += 1
                        win_timeouts += 1
                    elif tcp_outcome == "refused":
                        tcp_refused += 1
                    if not blocked_private:
                        win_probes += 1
                        if probe_res and probe_res.get("is_alive"):
                            win_live += 1
                        if win_probes >= 4096:
                            if not nat_safe_active and not config.allow_private_ips and win_live == 0 and win_timeouts >= 4000:
                                _emit(
                                    "pass1_congestion_warning",
                                    {
                                        "pass1_job_id": active_job_id,
                                        "window_probes": win_probes,
                                        "window_timeouts": win_timeouts,
                                        "window_live": win_live,
                                        "concurrency": worker_count,
                                        "message": (
                                            f"High TCP timeout rate ({win_timeouts}/{win_probes}) with 0 live hosts "
                                            f"at unthrottled concurrency={worker_count}; router NAT/SYN table may be saturated."
                                        ),
                                    },
                                )
                            win_probes = 0
                            win_timeouts = 0
                            win_live = 0
                    dirty += 1

                def _flush(*, status_override: str | None = None) -> None:
                    nonlocal dirty, last_commit_at, current_job_status
                    if status_override is not None:
                        current_job_status = status_override
                    if tracker.has_pending():
                        tracker.flush()
                    repo.update_pass1_job(
                        active_job_id,
                        status=status_override,
                        endpoints_probed=endpoints_probed,
                        endpoints_skipped=endpoints_skipped,
                        resume_cursor=resume_cursor,
                        completed_ahead_json=sorted(completed_ahead)[:50_000],
                        live_hosts_found=live_hosts_found,
                        wikis_confirmed=wikis_confirmed,
                        checkpointed=True,
                    )
                    session.commit()
                    session.expunge_all()
                    dirty = 0
                    last_commit_at = loop.time()
                    _emit(
                        "pass1_checkpoint",
                        {
                            "pass1_job_id": active_job_id,
                            "status": current_job_status,
                            "endpoints_probed": endpoints_probed,
                            "endpoints_skipped": endpoints_skipped,
                            "total_endpoints_planned": planned_total,
                            "live_hosts_found": live_hosts_found,
                            "wikis_confirmed": wikis_confirmed,
                            "tcp_timeouts": tcp_timeouts,
                            "resume_cursor": resume_cursor,
                        },
                    )

                try:
                    while active_workers > 0:
                        if ctrl.stopped.is_set():
                            was_stopped = True
                            if not producer_task.done():
                                producer_task.cancel()
                            while not work_queue.empty():
                                try:
                                    work_queue.get_nowait()
                                except asyncio.QueueEmpty:
                                    break
                            for t in worker_tasks:
                                if not t.done():
                                    t.cancel()
                            await asyncio.gather(producer_task, *worker_tasks, return_exceptions=True)
                            while not result_queue.empty():
                                pending = result_queue.get_nowait()
                                if pending is sentinel:
                                    active_workers = max(0, active_workers - 1)
                                else:
                                    _handle_result_msg(pending)
                            break

                        try:
                            msg = await asyncio.wait_for(result_queue.get(), timeout=0.25)
                        except TimeoutError:
                            if dirty > 0:
                                _flush()
                            if ctrl.paused.is_set() and not ctrl.stopped.is_set():
                                if current_job_status != "paused":
                                    _flush(status_override="paused")
                            elif current_job_status == "paused" and not ctrl.paused.is_set():
                                _flush(status_override="running")
                            continue

                        if msg is sentinel:
                            active_workers -= 1
                        else:
                            if current_job_status == "paused" and not ctrl.paused.is_set():
                                current_job_status = "running"
                                repo.update_pass1_job(active_job_id, status="running")
                            _handle_result_msg(msg)

                        drained = 0
                        while drained < 63 and not result_queue.empty():
                            nxt = result_queue.get_nowait()
                            if nxt is sentinel:
                                active_workers -= 1
                            else:
                                _handle_result_msg(nxt)
                            drained += 1

                        now_t = loop.time()
                        if dirty >= 64 or (
                            dirty > 0 and (now_t - last_commit_at >= 0.45 or active_workers == 0)
                        ):
                            _flush()
                finally:
                    if not producer_task.done():
                        producer_task.cancel()
                    for t in worker_tasks:
                        if not t.done():
                            t.cancel()
                    await asyncio.gather(producer_task, *worker_tasks, return_exceptions=True)
                    while not result_queue.empty():
                        try:
                            pending = result_queue.get_nowait()
                        except asyncio.QueueEmpty:
                            break
                        if pending is sentinel:
                            active_workers = max(0, active_workers - 1)
                        else:
                            _handle_result_msg(pending)

        if ctrl.stopped.is_set():
            was_stopped = True
        if tracker.has_pending():
            tracker.flush()
        final_status = "stopped" if was_stopped else "completed"
        current_job_status = final_status
        total_touched = endpoints_probed + endpoints_skipped
        final_planned = (
            max(planned_total, total_touched)
            if (not was_stopped and total_touched > planned_total)
            else planned_total
        )
        job_row = repo.get_pass1_job(active_job_id)
        if job_row is not None and final_planned != job_row.total_endpoints_planned:
            job_row.total_endpoints_planned = final_planned
        repo.update_pass1_job(
            active_job_id,
            status=final_status,
            endpoints_probed=endpoints_probed,
            endpoints_skipped=endpoints_skipped,
            resume_cursor=resume_cursor,
            completed_ahead_json=sorted(completed_ahead)[:50_000],
            live_hosts_found=live_hosts_found,
            wikis_confirmed=wikis_confirmed,
            checkpointed=True,
            finished=True,
        )
        session.commit()
    except (asyncio.CancelledError, KeyboardInterrupt):
        was_stopped = True
        current_job_status = "stopped"
        try:
            if tracker.has_pending():
                tracker.flush()
            repo.update_pass1_job(
                active_job_id,
                status="stopped",
                endpoints_probed=endpoints_probed,
                endpoints_skipped=endpoints_skipped,
                resume_cursor=resume_cursor,
                completed_ahead_json=sorted(completed_ahead)[:50_000],
                live_hosts_found=live_hosts_found,
                wikis_confirmed=wikis_confirmed,
                checkpointed=True,
                finished=True,
            )
            session.commit()
        except Exception:
            session.rollback()
        raise
    except Exception:
        current_job_status = "failed"
        try:
            if tracker.has_pending():
                tracker.flush()
            repo.update_pass1_job(
                active_job_id,
                status="failed",
                endpoints_probed=endpoints_probed,
                endpoints_skipped=endpoints_skipped,
                resume_cursor=resume_cursor,
                completed_ahead_json=sorted(completed_ahead)[:50_000],
                live_hosts_found=live_hosts_found,
                wikis_confirmed=wikis_confirmed,
                checkpointed=True,
                finished=True,
            )
            session.commit()
        except Exception:
            session.rollback()
        raise
    finally:
        with _PASS1_LOCK:
            ctrl.active = False
            ctrl.scheduled = False
            ctrl.done_event.set()
            _PASS1_CONTROLS.pop(ctrl_key, None)
        tls_executor.shutdown(wait=False, cancel_futures=True)
        rdns_executor.shutdown(wait=False, cancel_futures=True)

    _emit(
        "pass1_completed",
        {
            "pass1_job_id": active_job_id,
            "status": current_job_status,
            "concurrency": worker_count,
            "pass2_concurrency": config.pass2_concurrency,
            "endpoints_probed": endpoints_probed,
            "endpoints_skipped": endpoints_skipped,
            "resume_cursor": resume_cursor,
            "total_endpoints_planned": final_planned,
            "live_hosts_found": live_hosts_found,
            "wikis_confirmed": wikis_confirmed,
            "confirmed_wiki_ids": confirmed_wiki_ids,
        },
    )

    promoted_pass2_job_id: int | None = None
    pass2_summary: dict[str, Any] | None = None
    pass2_error: str | None = None
    if config.auto_pass2 and not was_stopped and confirmed_wiki_ids:
        promotion_wiki_ids = list(confirmed_wiki_ids)
        try:
            pass2_summary = await promote_wikis_to_pass2_async(
                session,
                wiki_target_ids=promotion_wiki_ids,
                pass1_job_id=active_job_id,
                min_wiki_score=config.min_wiki_confidence,
                concurrency=config.pass2_concurrency,
                max_pages_per_wiki=config.pass2_max_pages_per_wiki,
                max_depth=config.pass2_max_depth,
                follow_revision_history=config.follow_revision_history,
                fetch_raw_wikitext=config.fetch_raw_wikitext,
                browser_engine=config.pass2_browser_engine,
                browser_pool_size=config.pass2_browser_pool_size,
                headless=config.pass2_headless,
                capture_screenshots=config.pass2_capture_screenshots,
                capture_cdp_har=config.pass2_capture_cdp_har,
                deduplicate_host_clusters=config.deduplicate_host_clusters,
                event_callback=event_callback,
            )
            promoted_pass2_job_id = pass2_summary.get("pass2_job_id")
            if promoted_pass2_job_id:
                repo.update_pass1_job(active_job_id, promoted_pass2_job_id=promoted_pass2_job_id)
                session.commit()
        except Exception as exc:
            session.rollback()
            pass2_error = f"{type(exc).__name__}: {exc}"[:400]
            _emit(
                "pass2_failed",
                {
                    "pass1_job_id": active_job_id,
                    "pass2_job_id": promoted_pass2_job_id,
                    "error": pass2_error,
                },
            )

    return {
        "pass1_job_id": active_job_id,
        "status": current_job_status,
        "concurrency": worker_count,
        "effective_workers": eff_worker_count,
        "nat_safe_mode": bool(config.nat_safe_mode),
        "nat_safe_active": nat_safe_active,
        "pass2_concurrency": config.pass2_concurrency,
        "total_endpoints_planned": final_planned,
        "endpoints_probed": endpoints_probed,
        "endpoints_skipped": endpoints_skipped,
        "resume_cursor": resume_cursor,
        "live_hosts_found": live_hosts_found,
        "wikis_confirmed": wikis_confirmed,
        "confirmed_wiki_ids": confirmed_wiki_ids,
        "target_ids": discovered_target_ids,
        "rejected_targets": rejected_targets,
        "promoted_pass2_job_id": promoted_pass2_job_id,
        "pass2_summary": pass2_summary,
        **({"pass2_error": pass2_error} if pass2_error is not None else {}),
    }


def execute_pass1_scan(
    session: Session,
    config: Pass1JobConfig,
    *,
    event_callback: Callable[[dict[str, Any]], None] | None = None,
    job_id: int | None = None,
) -> dict[str, Any]:
    """Synchronous entrypoint wrapping `execute_pass1_scan_async` safely."""
    coro = execute_pass1_scan_async(
        session=session,
        config=config,
        event_callback=event_callback,
        job_id=job_id,
    )
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)

    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()
