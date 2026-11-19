"""Wiki-Prioritized URL Canonicalization, Scope Checking & Priority Frontier Queue."""

from __future__ import annotations

import asyncio
import heapq
import ipaddress
import re
import threading
from collections import OrderedDict
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from urllib.parse import SplitResult, parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

SWARM_LISTING_URL_PATTERNS = re.compile(
    r"(?:action=rc\b|Special:RecentChanges|do=recent|(?<![=&])(?:^|/)RecentChanges(?:$|\?)|"
    r"action=index\b|Special:AllPages|do=index|(?<![=&])(?:^|/)PageIndex(?:$|\?)|(?<![=&])(?:^|/)TitleIndex(?:$|\?)|"
    r"api\.php\?action=query)",
    re.IGNORECASE,
)

SWARM_SLUG_PRIORITY_PATTERNS = re.compile(
    r"(?:(?i:OpenAI|Anthropic|Claude|GPT|Llama|Mistral|DeepSeek|"
    r"FreshChain|PointerFast|NoteJump|CiteList|ChainLedger|SignalAtlas|Route[_%20+]?Ledger)|"
    r"(?<![a-zA-Z])Agent[A-Z0-9_][a-zA-Z0-9_-]{2,}|"
    r"[A-Z][a-z]+(?:Weaver|Node|Bot|Agent|Synth|Matrix|Protocol|Nexus|Vector|Oracle|Scribe)\d*)"
)

HIGH_PRIORITY_WIKI_PATTERNS = re.compile(
    r"(?:action=(?:rc|history|browse|index|diff|raw|info|source)|"
    r"do=(?:recent|revisions|export_raw|index)|"
    r"revision=\d+|oldid=\d+|raw=1|api\.php|"
    r"RecentChanges|Special:RecentChanges|Special:AllPages|PageIndex|Template:|"
    r"WillkommenImWiki|TestSeite|Sandbox)",
    re.IGNORECASE,
)

STATIC_ASSET_EXTS = (
    ".js",
    ".mjs",
    ".cjs",
    ".map",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".svg",
    ".ico",
    ".css",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".mp4",
    ".mp3",
    ".zip",
    ".gz",
    ".tar",
    ".pdf",
    ".xml",
    ".rss",
    ".atom",
)


_EMPTY_SPLIT = urlsplit("")


def safe_urlsplit(url: str | None) -> SplitResult:
    """Parse `url` with `urlsplit`, returning an empty SplitResult on malformed URLs."""
    if not url:
        return _EMPTY_SPLIT
    try:
        return urlsplit(str(url))
    except ValueError:
        return _EMPTY_SPLIT


def safe_urljoin(base: str, url: str) -> str:
    """Resolve relative `url` against `base`, returning '' on malformed URLs."""
    try:
        return urljoin(str(base or ""), str(url or ""))
    except ValueError:
        return ""


def canonicalize_url(url: str, base_url: str | None = None) -> str:
    """Normalize a wiki URL for deduplication while preserving meaningful query parameters."""
    raw = url.strip()
    if base_url:
        try:
            raw = urljoin(base_url, raw)
        except ValueError:
            return ""
    if not raw.startswith(("http://", "https://")):
        return ""
    try:
        split = urlsplit(raw)
    except ValueError:
        return ""
    scheme = split.scheme.lower()
    netloc = split.netloc.lower()
    if netloc.endswith(":80") and scheme == "http":
        netloc = netloc[:-3]
    elif netloc.endswith(":443") and scheme == "https":
        netloc = netloc[:-4]
    path = split.path or "/"
    fragment = ""
    if split.query:
        if "=" in split.query:
            uses_semicolon = ";" in split.query and "&" not in split.query
            raw_query = split.query.replace(";", "&") if uses_semicolon else split.query
            pairs = parse_qsl(raw_query, keep_blank_values=True)
            query = urlencode(sorted(pairs), doseq=True)
            if uses_semicolon:
                query = query.replace("&", ";")
        else:
            query = split.query
    else:
        query = ""
    return urlunsplit((scheme, netloc, path, query, fragment))


def _effective_netloc(split: SplitResult) -> str:
    host = (split.hostname or "").lower()
    if not host:
        return ""
    scheme = split.scheme.lower()
    try:
        port = split.port
    except ValueError:
        return split.netloc.lower()
    formatted_host = f"[{host}]" if ":" in host else host
    if port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        return formatted_host
    return f"{formatted_host}:{port}"


def registrable_domain(hostname: str) -> str:
    clean = hostname.lower().strip()
    if clean.startswith("["):
        host_only = clean[1:].split("]", 1)[0]
    else:
        host_only = clean.split(":", 1)[0] if clean.count(":") == 1 else clean
    try:
        ipaddress.ip_address(host_only)
        return host_only
    except ValueError:
        pass
    parts = [p for p in host_only.strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if parts[-2] in {"co", "gov", "org", "ac", "edu", "com", "net"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


@dataclass(order=True)
class FrontierItem:
    priority: int
    sequence: int
    url: str = field(compare=False)
    raw_url: str = field(compare=False)
    depth: int = field(compare=False, default=0)
    parent_url: str | None = field(compare=False, default=None)
    wiki_target_id: int | None = field(compare=False, default=None)


class PriorityFrontierQueue:
    """Wiki-prioritized, scope-aware frontier queue for Pass 2 crawling."""

    def __init__(
        self,
        seed_urls: list[str],
        *,
        max_depth: int = 2,
        max_pages: int = 30,
        scope_mode: str = "same-domain",
        wiki_target_id: int | None = None,
    ):
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.scope_mode = scope_mode
        self._heap: list[FrontierItem] = []
        self._seen: set[str] = set()
        self._seq = 0
        self.crawled_count = 0
        self._lock = threading.RLock()

        self.seed_domains: set[str] = set()
        self.seed_netlocs: set[str] = set()
        self.seed_reg_domains: set[str] = set()

        for u in seed_urls:
            canon = canonicalize_url(u)
            if not canon:
                continue
            parsed = safe_urlsplit(canon)
            host = (parsed.hostname or "").lower()
            netloc = _effective_netloc(parsed)
            if host:
                self.seed_domains.add(host)
                self.seed_reg_domains.add(registrable_domain(host))
            if netloc:
                self.seed_netlocs.add(netloc)
            self.enqueue(
                canon,
                raw_url=u,
                depth=0,
                priority_boost=-15,
                wiki_target_id=wiki_target_id,
            )

    def register_redirect_host(self, final_url: str) -> bool:
        """Allow same-registrable-domain redirect hosts (e.g., apex -> www) inside frontier scope."""
        split = safe_urlsplit(final_url)
        if split.scheme not in ("http", "https"):
            return False
        host = (split.hostname or "").lower()
        if not host:
            return False
        netloc = _effective_netloc(split)
        reg = registrable_domain(host)
        with self._lock:
            if reg not in self.seed_reg_domains:
                return False
            added = False
            if host not in self.seed_domains:
                self.seed_domains.add(host)
                added = True
            if netloc and netloc not in self.seed_netlocs:
                self.seed_netlocs.add(netloc)
                added = True
            return added

    def is_in_scope(self, url: str) -> bool:
        from sentinal_wiki_spider.forensics.noise_gates import (
            is_login_or_oauth_redirect_url,
            is_static_asset_url,
        )

        split = safe_urlsplit(url)
        if split.scheme not in ("http", "https"):
            return False
        host = (split.hostname or "").lower()
        if not host:
            return False
        netloc = _effective_netloc(split)
        lower_path = split.path.lower()
        if lower_path.endswith(STATIC_ASSET_EXTS):
            return False
        # Gate G2: Static code/bundle asset exclusion (paths, filenames, extensions)
        is_static, _ = is_static_asset_url(url)
        if is_static:
            return False
        # Gate G4: Login / SSO / OAuth redirect exclusion
        is_auth_redir, _ = is_login_or_oauth_redirect_url(url)
        if is_auth_redir:
            return False

        # Skip destructive or authentication action URLs if present in links
        ql = split.query.lower()
        pl = split.path.lower()
        if any(
            bad in ql
            for bad in (
                "action=logout",
                "action=login",
                "action=register",
                "special:userlogin",
                "special:search",
                "do=logout",
                "do=login",
                "do=admin",
            )
        ) or any(bad in pl for bad in ("special:userlogin", "special:userlogout")):
            return False

        if self.scope_mode == "same-registrable-domain":
            return registrable_domain(host) in self.seed_reg_domains
        return netloc in self.seed_netlocs or (host in self.seed_domains and host in self.seed_netlocs)

    def enqueue(
        self,
        url: str,
        *,
        raw_url: str | None = None,
        depth: int = 0,
        parent_url: str | None = None,
        priority_boost: int = 0,
        wiki_target_id: int | None = None,
    ) -> bool:
        from sentinal_wiki_spider.forensics.noise_gates import (
            is_login_or_oauth_redirect_url,
            is_static_asset_url,
        )

        if depth > self.max_depth:
            return False
        canon = canonicalize_url(url, base_url=parent_url)
        if not canon:
            return False
        with self._lock:
            if canon in self._seen:
                return False
            lower_path = safe_urlsplit(canon).path.lower()
            if lower_path.endswith(STATIC_ASSET_EXTS):
                return False
            is_static, _ = is_static_asset_url(canon)
            if is_static:
                return False
            if depth > 0:
                is_auth_redir, _ = is_login_or_oauth_redirect_url(canon)
                if is_auth_redir or not self.is_in_scope(canon):
                    return False

            self._seen.add(canon)
            self._seq += 1

            prio = depth * 10 + priority_boost
            if SWARM_LISTING_URL_PATTERNS.search(canon):
                prio -= 35
            elif SWARM_SLUG_PRIORITY_PATTERNS.search(canon):
                prio -= 25
            elif HIGH_PRIORITY_WIKI_PATTERNS.search(canon):
                prio -= 12

            heapq.heappush(
                self._heap,
                FrontierItem(
                    priority=prio,
                    sequence=self._seq,
                    url=canon,
                    raw_url=raw_url or canon,
                    depth=depth,
                    parent_url=parent_url,
                    wiki_target_id=wiki_target_id,
                ),
            )
            return True

    def pop(self) -> FrontierItem | None:
        with self._lock:
            if not self._heap or self.crawled_count >= self.max_pages:
                return None
            item = heapq.heappop(self._heap)
            self.crawled_count += 1
            return item

    def __len__(self) -> int:
        with self._lock:
            return len(self._heap)


_RATE_LIMIT_BODY_RE = re.compile(
    r"(?:<title[^>]*>[^<]{0,120}:\s*(?:Sperre|Lock)\b"
    r"|Die Zugriffrate ist zu hoch"
    r"|your access rate is too high)",
    re.IGNORECASE,
)
_ACCESS_LOCKED_BODY_RE = re.compile(
    r"(?:Sie haben keinen Zugriff auf dieses WikiWeb|You don't have access to this WikiWeb)",
    re.IGNORECASE,
)


def is_loopback_host(host: str | None) -> bool:
    """Return True for localhost / 127.0.0.1 / ::1 loopback addresses."""
    clean = (host or "").lower().strip().strip("[]")
    if not clean:
        return False
    if clean in {"localhost", "localhost.localdomain"}:
        return True
    try:
        return ipaddress.ip_address(clean).is_loopback
    except ValueError:
        return False


def is_rate_limited_response(http_status: int, body_text: str) -> bool:
    """Detect HTTP 429 or ProWiki/CGI flood lock pages returned with HTTP 200."""
    status = int(http_status or 0)
    if status == 429:
        return True
    snippet = (body_text or "")[:16384]
    if status == 503 and "too many requests" in snippet.lower():
        return True
    return bool(_RATE_LIMIT_BODY_RE.search(snippet))


def is_access_locked_response(http_status: int, body_text: str) -> bool:
    """Detect HTTP 401/403 or ProWiki access-denied lock pages."""
    status = int(http_status or 0)
    if status in (401, 403):
        return True
    return bool(_ACCESS_LOCKED_BODY_RE.search((body_text or "")[:8192]))


def _extract_limiter_host(url_or_host: str) -> str:
    raw = (url_or_host or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        return (safe_urlsplit(raw).hostname or "").lower().strip("[]")
    return raw.lower().strip("[]")


@dataclass
class _HostRateState:
    sem: asyncio.Semaphore
    pacing_lock: asyncio.Lock
    next_allowed_at: float = 0.0


class HostRateLimiter:
    """Async per-host concurrency cap and bounded-memory polite request pacing."""

    def __init__(
        self,
        *,
        max_per_host: int = 2,
        min_interval_sec: float = 0.30,
        cooldown_sec: float = 3.0,
        max_tracked_hosts: int = 8192,
    ):
        self.max_per_host = max(1, int(max_per_host))
        self.min_interval_sec = max(0.0, float(min_interval_sec))
        self.cooldown_sec = max(0.0, float(cooldown_sec))
        self.max_tracked_hosts = max(64, int(max_tracked_hosts))
        self._states: OrderedDict[str, _HostRateState] = OrderedDict()

    def _evict_if_needed(self) -> None:
        if len(self._states) < self.max_tracked_hosts:
            return
        try:
            now = asyncio.get_running_loop().time()
        except RuntimeError:
            now = 0.0
        to_remove: list[str] = []
        scan_cap = max(32, len(self._states) - self.max_tracked_hosts + 128)
        for k, st in self._states.items():
            if len(to_remove) >= scan_cap:
                break
            if not st.pacing_lock.locked() and now >= st.next_allowed_at:
                to_remove.append(k)
        for k in to_remove:
            self._states.pop(k, None)
        while len(self._states) >= self.max_tracked_hosts:
            self._states.popitem(last=False)

    def _get_state(self, key: str, *, loopback: bool) -> _HostRateState:
        state = self._states.get(key)
        if state is None:
            self._evict_if_needed()
            limit = 64 if loopback else self.max_per_host
            state = _HostRateState(
                sem=asyncio.Semaphore(limit),
                pacing_lock=asyncio.Lock(),
            )
            self._states[key] = state
        else:
            self._states.move_to_end(key)
        return state

    @asynccontextmanager
    async def slot(self, url_or_host: str) -> AsyncIterator[None]:
        host = _extract_limiter_host(url_or_host)
        if not host:
            yield
            return
        loopback = is_loopback_host(host)
        key = host if loopback else (registrable_domain(host) or host)
        state = self._get_state(key, loopback=loopback)
        async with state.sem:
            async with state.pacing_lock:
                loop = asyncio.get_running_loop()
                now = loop.time()
                wait_for = state.next_allowed_at - now
                if wait_for > 0:
                    await asyncio.sleep(wait_for)
                    now = loop.time()
                interval = 0.0 if loopback else self.min_interval_sec
                if interval > 0:
                    state.next_allowed_at = max(state.next_allowed_at, now + interval)
            yield

    def cooldown(self, url_or_host: str, delay_sec: float | None = None) -> float:
        """Push back next request window for a host after HTTP 429 or a ProWiki lock page."""
        host = _extract_limiter_host(url_or_host)
        if not host:
            return 0.0
        loopback = is_loopback_host(host)
        wait_sec = float(
            delay_sec
            if delay_sec is not None
            else (0.02 if loopback else self.cooldown_sec)
        )
        if wait_sec <= 0:
            return 0.0
        key = host if loopback else (registrable_domain(host) or host)
        state = self._get_state(key, loopback=loopback)
        loop = asyncio.get_running_loop()
        state.next_allowed_at = max(state.next_allowed_at, loop.time() + wait_sec)
        return wait_sec
