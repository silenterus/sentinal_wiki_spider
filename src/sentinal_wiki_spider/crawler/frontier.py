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
from urllib.parse import SplitResult, parse_qsl, unquote, urlencode, urljoin, urlsplit, urlunsplit

SWARM_LISTING_URL_PATTERNS = re.compile(
    r"(?:action=rc\b|Special:RecentChanges|do=recent|(?<![=&])(?:^|/)RecentChanges(?:$|\?)|"
    r"action=index\b|Special:AllPages|do=index|(?<![=&])(?:^|/)PageIndex(?:$|\?)|(?<![=&])(?:^|/)TitleIndex(?:$|\?)|"
    r"api\.php\?action=query)",
    re.IGNORECASE,
)

SWARM_SLUG_PRIORITY_PATTERNS = re.compile(
    r"(?:(?i:OpenAI|Anthropic|Claude|GPT|Llama|Mistral|DeepSeek|"
    r"FreshChain|PointerFast|NoteJump|CiteList|ChainLedger|SignalAtlas|Route[_%20+]?Ledger|"
    r"DataUsaBridge|AccountSourceMaterials|AdditionalFileSourcePointers|CreditCohort|"
    r"LoopNextWord|CorrectNext|UniqueCitation|ParallelSector|ClothingSequence|Nsifilter|Xyzproto|Xyztest)|"
    r"(?<![a-zA-Z])(?:SourceHelper|SourceIndexer|OpenResearchHelper|Federal(?:Bridge|SourceDocs|DocPaths|PivLinks|ExcelRefs|DataReference)|Income(?:Bridge|Explore|Updater))[A-Za-z0-9_-]*|"
    r"(?<![a-zA-Z])(?:Agent|ZZZ)[A-Z0-9_][a-zA-Z0-9_-]{2,}|"
    r"[A-Z][a-z]+(?:Weaver|Node|Bot|Agent|Synth|Matrix|Protocol|Nexus|Vector|Oracle|Scribe)\d*)"
)

HIGH_PRIORITY_WIKI_PATTERNS = re.compile(
    r"(?:action=(?:rc|history|browse|index|diff|raw|info|source)|"
    r"do=(?:recent|revisions|export_raw|index)|"
    r"revision=\d+|oldid=\d+|raw=1|api\.php|"
    r"RecentChanges|Special:RecentChanges|Special:AllPages|PageIndex|Template:|"
    r"Sandbox)",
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
    ".tar.gz",
    ".tgz",
    ".deb",
    ".dsc",
    ".rpm",
    ".bz2",
    ".xz",
    ".7z",
    ".rar",
    ".bin",
    ".exe",
    ".dmg",
    ".pdf",
    ".xml",
    ".rss",
    ".atom",
)

_BLOCKED_WIKI_UI_ACTIONS = frozenset(
    {
        "login",
        "logout",
        "register",
        "createaccount",
        "userlogin",
        "prefs",
        "preferences",
        "edit",
        "editprefs",
        "passwd",
        "admin",
        "attr",
        "upload",
        "crypt",
        "purge",
        "watch",
        "unwatch",
        "delete",
        "rollback",
        "protect",
        "block",
    }
)
_INLINE_WRITE_PAYLOAD_KEYS = frozenset({"text", "content", "wikitext", "_method", "wptextbox1"})
_CONCAT_BLOCKED_ACTION_RE = re.compile(
    r"[?&;](?:action|do)=(?:edit|editprefs|login|logout|register|passwd|admin|attr|crypt|upload|purge|watch|unwatch|delete|rollback|protect|block)\b",
    re.IGNORECASE,
)
_SUBWIKI_SCRIPT_PREFIX_RE = re.compile(
    r"^(/[^?#]+)/(?:wiki2?\.cgi|wiki\.pl|pmwiki\.php|doku\.php|index\.php|api\.php)$",
    re.IGNORECASE,
)
_SUBWIKI_WIKI_PATH_PREFIX_RE = re.compile(
    r"^(/[^/?#]+(?:/[^/?#]+)*)/wiki(?:/.*)?$",
    re.IGNORECASE,
)


def _extract_subwiki_path_prefix(path: str) -> str | None:
    """Return `/subwiki/` prefix when a URL targets a sub-wiki on a shared farm, else `None`."""
    clean_path = re.sub(r"/{2,}", "/", (path or "").strip())
    if not clean_path or clean_path == "/":
        return None
    m_script = _SUBWIKI_SCRIPT_PREFIX_RE.match(clean_path)
    if m_script:
        dir_part = m_script.group(1).rstrip("/")
        low_dir = dir_part.lower()
        if not dir_part or low_dir in {"/w", "/cgi-bin"}:
            return None
        for suffix in ("/cgi-bin", "/w"):
            if low_dir.endswith(suffix):
                parent = dir_part[: -len(suffix)].rstrip("/")
                return f"{parent}/" if parent else None
        return f"{dir_part}/"
    m_wiki = _SUBWIKI_WIKI_PATH_PREFIX_RE.match(clean_path)
    if m_wiki:
        dir_part = m_wiki.group(1).rstrip("/")
        if dir_part and dir_part.lower() not in {"/w"}:
            return f"{dir_part}/"
    return None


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
    if not raw.lower().startswith(("http://", "https://")):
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


def ip_to_cidr_subnet(ip_str: str) -> str:
    """Return the enclosing /24 (IPv4) or /64 (IPv6) CIDR string for grouping."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return ""
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return str(ipaddress.ip_network(f"{ip_obj}/24", strict=False))
    return str(ipaddress.ip_network(f"{ip_obj}/64", strict=False))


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
    if parts[-2] in {"co", "gov", "org", "ac", "edu", "com", "net", "pro"} and len(parts[-1]) == 2:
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
        self.allowed_path_prefixes: dict[str, set[str] | None] = {}
        self._reg_path_prefixes: dict[str, set[str] | None] = {}

        for u in seed_urls:
            canon = canonicalize_url(u)
            if not canon:
                continue
            parsed = safe_urlsplit(canon)
            host = (parsed.hostname or "").lower()
            netloc = _effective_netloc(parsed)
            if host:
                self.seed_domains.add(host)
                reg = registrable_domain(host)
                self.seed_reg_domains.add(reg)
                prefix = _extract_subwiki_path_prefix(parsed.path)
                if prefix is None:
                    self.allowed_path_prefixes[host] = None
                    self._reg_path_prefixes[reg] = None
                else:
                    low_pref = prefix.lower()
                    if host not in self.allowed_path_prefixes:
                        self.allowed_path_prefixes[host] = {low_pref}
                    elif self.allowed_path_prefixes[host] is not None:
                        self.allowed_path_prefixes[host].add(low_pref)
                    if reg not in self._reg_path_prefixes:
                        self._reg_path_prefixes[reg] = {low_pref}
                    elif self._reg_path_prefixes[reg] is not None:
                        self._reg_path_prefixes[reg].add(low_pref)
            if netloc:
                self.seed_netlocs.add(netloc)
            self.enqueue(
                canon,
                raw_url=u,
                depth=0,
                priority_boost=-15,
                wiki_target_id=wiki_target_id,
            )

    def register_redirect_host(
        self,
        final_url: str,
        *,
        allow_cross_domain_cluster: bool = False,
    ) -> bool:
        """Allow same-registrable-domain (or same-IP-cluster) redirect hosts inside frontier scope."""
        split = safe_urlsplit(final_url)
        if split.scheme not in ("http", "https"):
            return False
        host = (split.hostname or "").lower()
        if not host:
            return False
        netloc = _effective_netloc(split)
        reg = registrable_domain(host)
        norm_final_path = re.sub(r"/{2,}", "/", (split.path or "/").lower())
        with self._lock:
            is_same_reg = reg in self.seed_reg_domains
            if not is_same_reg and not allow_cross_domain_cluster:
                return False

            inherited_prefixes: set[str] | None
            if is_same_reg:
                reg_prefs = self._reg_path_prefixes.get(reg)
                inherited_prefixes = set(reg_prefs) if reg_prefs is not None else None
            else:
                has_unscoped_seed = any(v is None for v in self.allowed_path_prefixes.values())
                if has_unscoped_seed or not self.allowed_path_prefixes:
                    inherited_prefixes = None
                else:
                    merged_prefs: set[str] = set()
                    for v in self.allowed_path_prefixes.values():
                        if v:
                            merged_prefs.update(v)
                    inherited_prefixes = merged_prefs or None
                # Cross-domain cluster redirects must stay within inherited subwiki prefix(es)
                if inherited_prefixes and not any(
                    norm_final_path.startswith(pref) or norm_final_path == pref.rstrip("/")
                    for pref in inherited_prefixes
                ):
                    return False

            added = False
            if host not in self.seed_domains:
                self.seed_domains.add(host)
                added = True
            if reg and reg not in self.seed_reg_domains:
                self.seed_reg_domains.add(reg)
                added = True
            if netloc and netloc not in self.seed_netlocs:
                self.seed_netlocs.add(netloc)
                added = True
            if host not in self.allowed_path_prefixes:
                self.allowed_path_prefixes[host] = (
                    set(inherited_prefixes) if inherited_prefixes is not None else None
                )
            if reg and reg not in self._reg_path_prefixes:
                self._reg_path_prefixes[reg] = (
                    set(inherited_prefixes) if inherited_prefixes is not None else None
                )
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

        # Skip edit/auth/admin/destructive UI action URLs unless carrying an inline write payload
        ql = split.query.lower()
        pl = split.path.lower()
        unq_ql = unquote(ql)
        unq_pl = unquote(pl)
        q_pairs = parse_qsl(split.query.replace(";", "&"), keep_blank_values=True)
        has_inline_write_payload = any(
            k.lower() in _INLINE_WRITE_PAYLOAD_KEYS and bool(v.strip())
            for k, v in q_pairs
        ) or bool(re.search(r"[?&;]_method=(?:POST|PUT|PATCH|DELETE)\b", url, re.IGNORECASE))

        _blocked_special_q = (
            "special:userlogin",
            "special:userlogout",
            "special:createaccount",
            "special:search",
            "special:apihelp",
            "special:apisandbox",
            "spezial:anmelden",
            "spezial:benutzerkonto_anlegen",
            "spezial:api-hilfe",
            "spécial:connexion",
            "spécial:se_connecter",
            "spécial:apihelp",
            "служебная:вход",
        )
        _blocked_special_p = (
            "special:userlogin",
            "special:userlogout",
            "special:createaccount",
            "special:apihelp",
            "special:apisandbox",
            "spezial:anmelden",
            "spezial:benutzerkonto_anlegen",
            "spezial:api-hilfe",
            "spécial:connexion",
            "spécial:se_connecter",
            "spécial:apihelp",
            "служебная:вход",
        )
        if any(bad in unq_ql for bad in _blocked_special_q) or any(bad in unq_pl for bad in _blocked_special_p):
            return False

        if not has_inline_write_payload:
            for k, v in q_pairs:
                val_low = v.strip().lower()
                if k.lower() in {"action", "do"} and (
                    val_low in _BLOCKED_WIKI_UI_ACTIONS
                    or (val_low == "help" and "api.php" in unq_pl)
                ):
                    return False
            if _CONCAT_BLOCKED_ACTION_RE.search(url):
                return False

        if self.scope_mode == "same-registrable-domain":
            in_host = registrable_domain(host) in self.seed_reg_domains
        else:
            in_host = netloc in self.seed_netlocs or (host in self.seed_domains and host in self.seed_netlocs)
        if not in_host:
            return False

        # Enforce wiki installation subpath prefix scoping on shared wiki-farm domains (e.g. wikiservice.at/<subwiki>/)
        prefixes = self.allowed_path_prefixes.get(host)
        if prefixes is None and host not in self.allowed_path_prefixes:
            prefixes = self._reg_path_prefixes.get(registrable_domain(host))
        if prefixes:
            norm_path = re.sub(r"/{2,}", "/", lower_path or "/")
            if not any(
                norm_path.startswith(pref) or norm_path == pref.rstrip("/")
                for pref in prefixes
            ):
                return False
        return True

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
_LOGIN_OR_PERMISSION_TITLE_RE = re.compile(
    r"(?:"
    r":\s*(?:Bitte\s+anmelden|Please\s+login|Bitte\s+Benutzername\s+eingeben|Anmeldung|Connexion\s+requise|Authentification\s+requise)\b"
    r"|^\s*(?:Anmelden|Log\s+in|Sign\s+in|Connexion|Se\s+connecter|Войти)\s*(?:[–—|-]|$)"
    r"|\b(?:Anmeldung\s+erforderlich|Login\s+required|Permission\s+error|Berechtigungsfehler|Connexion\s+requise|Authentification\s+requise|Erreur\s+de\s+permissions?|Veuillez\s+vous\s+connecter)\b"
    r"|\b(?:Editing\s+Denied|Access\s+Denied|Zugriff\s+verweigert|Acc(?:è|&egrave;)s\s+refus(?:é|&eacute;)|Modification\s+refus(?:é|&eacute;)e|Требуется\s+авторизация)\b"
    r"|\b(?:Special:UserLogin|Spezial:Anmelden|Sp(?:é|&eacute;|e)cial:(?:Connexion|Se_connecter)|Служебная:Вход|Special:Badtitle)\b"
    r")",
    re.IGNORECASE,
)
_LOGIN_OR_PERMISSION_BODY_RE = re.compile(
    r"(?:"
    r"Sie\s+haben\s+keinen\s+Zugriff\s+auf\s+dieses\s+WikiWeb"
    r"|You\s+don't\s+have\s+access\s+to\s+this\s+WikiWeb"
    r"|Vous\s+n['’]avez\s+pas\s+acc(?:è|&egrave;)s\s+(?:à|&agrave;)\s+ce\s+WikiWeb"
    r"|Diese\s+Funktion\s+erfordert\s+(?:einen\s+g(?:ü|&uuml;)ltigen\s+Benutzernamen|eine\s+Berechtigung\s+als)"
    r"|Bitte\s+Benutzername\s+eingeben\s*:"
    r"|This\s+function\s+requires\s+(?:a\s+valid\s+user\s*name|authorization\s+as)"
    r"|Cette\s+fonction\s+n(?:é|&eacute;)cessite\s+(?:un\s+nom\s+d['’]utilisateur\s+valide|une\s+autorisation)"
    r"|You\s+do\s+not\s+have\s+permission\s+to\s+(?:read|view|edit)\s+this\s+page"
    r"|Vous\s+n['’]avez\s+pas\s+la\s+permission\s+de\s+(?:lire|voir|consulter|modifier)\s+cette\s+page"
    r"|The\s+action\s+you\s+have\s+requested\s+is\s+limited\s+to\s+users\s+in\s+the\s+group"
    r"|L['’]action\s+que\s+vous\s+essayez\s+de\s+r(?:é|&eacute;)aliser\s+n['’]est\s+accessible\s+qu['’]aux\s+utilisateurs"
    r"|Bitte\s+melde\s+dich\s+an,\s+um\s+andere\s+Seiten\s+zu\s+sehen"
    r"|Du\s+musst\s+dich\s+anmelden,\s+um\s+Seiten\s+(?:lesen|bearbeiten)\s+zu\s+k(?:ö|&ouml;)nnen"
    r"|Editing\s+not\s+allowed\s*:\s*[^\n<]{0,80}\bis\s+read-only"
    r"|Mot\s+de\s+passe\s+requis"
    r"|Требуется\s+авторизация"
    r"|\"code\"\s*:\s*\"readapidenied\""
    r"|You\s+need\s+read\s+permission\s+to\s+use\s+this\s+module"
    r")",
    re.IGNORECASE,
)
_BOT_CHALLENGE_INTERSTITIAL_RE = re.compile(
    r"(?:"
    r"<title[^>]*>\s*(?:Just\s+a\s+moment|Nur\s+einen\s+Moment|Attention\s+Required!?\s*\|\s*Cloudflare|Verify\s+you\s+are\s+human|Making\s+sure\s+you(?:'|&#39;)re\s+not\s+a\s+bot)"
    r"|cf-browser-verification|cf_chl_opt|challenge-platform/h/[bg]/orchestrate"
    r"|id=['\"]anubis_(?:challenge|version)['\"]|anubis_challenge"
    r"|Bevor\s+wir\s+fortfahren,\s+m(?:ü|&uuml;)ssen\s+wir\s+die\s+Sicherheit\s+Ihres\s+Browsers"
    r"|Checking\s+if\s+the\s+site\s+connection\s+is\s+secure"
    r")",
    re.IGNORECASE,
)
_PASSWORD_FORM_RE = re.compile(
    r"<input\b[^>]*\btype\s*=\s*['\"]?password['\"]?[^>]*>",
    re.IGNORECASE,
)
_PASSWORD_PROMPT_KW_RE = re.compile(
    r"\b(?:Password\s+required|Enter\s+password|Mot\s+de\s+passe(?:\s+requis)?|Passwort|Kennwort|authpw|upname)\b",
    re.IGNORECASE,
)
_STRONG_PASSWORD_PROMPT_RE = re.compile(
    r"\b(?:Password\s+required|Enter\s+password|Mot\s+de\s+passe\s+requis|authpw|upname)\b",
    re.IGNORECASE,
)
_HTML_TITLE_TAG_RE = re.compile(r"<title[^>]*>([\s\S]{0,300}?)</title>", re.IGNORECASE)
_HTML_H1_TAG_RE = re.compile(r"<h1[^>]*>([\s\S]{0,200}?)</h1>", re.IGNORECASE)
_HTML_TAG_STRIP_RE = re.compile(r"<[^>]+>")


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


_LOGIN_URL_RE = re.compile(
    r"(?:Special:UserLogin|Spezial:Anmelden|Sp(?:é|e)cial:(?:Connexion|Se_connecter)|Служебная:Вход|[?&;]action=login\b|[?&;]do=login\b)",
    re.IGNORECASE,
)
_JSON_OBJECT_PREFIX_RE = re.compile(r'^\{\s*"')
_JSON_API_AUTH_ERROR_RE = re.compile(
    r'(?:"code"\s*:\s*"(?:readapidenied|permissiondenied|mustbeloggedin|notloggedin|loginrequired|unauthorized)"'
    r'|You\s+need\s+read\s+permission\s+to\s+use\s+this\s+module)',
    re.IGNORECASE,
)


def classify_access_restriction(
    http_status: int | None,
    raw_html: str = "",
    title: str = "",
    *,
    final_url: str = "",
    headers: dict[str, str] | None = None,
) -> str | None:
    """Return `'bot_challenged'`, `'requires_login'`, or `None` for login/permission walls and bot challenges."""
    if headers:
        low_hdrs = {str(k).lower(): str(v).lower() for k, v in headers.items()}
        if low_hdrs.get("cf-mitigated") == "challenge":
            return "bot_challenged"
    head_slice = (raw_html or "")[:24576]
    stripped_head = head_slice.lstrip()
    # MediaWiki / wiki JSON API responses must only trigger requires_login on HTTP 401/403
    # or explicit API permission error codes — never from article wikitext mentioning Special:UserLogin.
    if stripped_head.startswith("{") and _JSON_OBJECT_PREFIX_RE.match(stripped_head):
        if int(http_status or 0) in (401, 403) or _JSON_API_AUTH_ERROR_RE.search(head_slice):
            return "requires_login"
        return None
    if _BOT_CHALLENGE_INTERSTITIAL_RE.search(head_slice):
        return "bot_challenged"
    if int(http_status or 0) in (401, 403):
        return "requires_login"
    if final_url and (_LOGIN_URL_RE.search(final_url) or _LOGIN_URL_RE.search(unquote(final_url))):
        return "requires_login"
    if title and _LOGIN_OR_PERMISSION_TITLE_RE.search(title):
        return "requires_login"
    title_head = head_slice[:8192]
    m_title = _HTML_TITLE_TAG_RE.search(title_head)
    if m_title and _LOGIN_OR_PERMISSION_TITLE_RE.search(m_title.group(1)):
        return "requires_login"
    m_h1 = _HTML_H1_TAG_RE.search(title_head)
    if m_h1:
        h1_txt = _HTML_TAG_STRIP_RE.sub(" ", m_h1.group(1))
        if _LOGIN_OR_PERMISSION_TITLE_RE.search(h1_txt):
            return "requires_login"
    if not m_title and "<html" not in title_head[:512].lower() and "<body" not in title_head[:512].lower():
        if _LOGIN_OR_PERMISSION_TITLE_RE.search(head_slice[:1024]):
            return "requires_login"
    if _LOGIN_OR_PERMISSION_BODY_RE.search(head_slice):
        return "requires_login"
    # PmWiki / UseMod password prompt pages where the main body is a password prompt form
    if _PASSWORD_FORM_RE.search(head_slice) and _PASSWORD_PROMPT_KW_RE.search(head_slice):
        if _STRONG_PASSWORD_PROMPT_RE.search(head_slice):
            return "requires_login"
        no_scripts = re.sub(r"<(script|style)\b[\s\S]*?</\1>", " ", head_slice, flags=re.IGNORECASE)
        plain = re.sub(r"\s+", " ", _HTML_TAG_STRIP_RE.sub(" ", no_scripts)).strip()
        if len(plain) < 1800:
            return "requires_login"
    return None


def is_access_locked_response(http_status: int, body_text: str, title: str = "") -> bool:
    """Detect HTTP 401/403, login/permission walls, password prompts, or anti-bot challenge interstitials."""
    return classify_access_restriction(http_status, body_text, title=title) is not None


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
    """Async per-host/shared-IP concurrency cap and bounded-memory polite request pacing."""

    def __init__(
        self,
        *,
        max_per_host: int = 2,
        min_interval_sec: float = 0.30,
        cooldown_sec: float = 3.0,
        max_tracked_hosts: int = 8192,
        host_to_ip: dict[str, str] | None = None,
    ):
        self.max_per_host = max(1, int(max_per_host))
        self.min_interval_sec = max(0.0, float(min_interval_sec))
        self.cooldown_sec = max(0.0, float(cooldown_sec))
        self.max_tracked_hosts = max(64, int(max_tracked_hosts))
        self._states: OrderedDict[str, _HostRateState] = OrderedDict()
        self._host_to_ip: dict[str, str] = {}
        for h, ip in (host_to_ip or {}).items():
            self.register_host_ip(h, ip)

    def register_host_ip(self, host_or_url: str, ip_address: str | None) -> None:
        """Map a hostname (and apex/www variant) to its resolved backend IP for shared-IP throttling."""
        clean_ip = (ip_address or "").strip().strip("[]")
        if not clean_ip or clean_ip in ("0.0.0.0", "::"):
            return
        host = _extract_limiter_host(host_or_url)
        if not host:
            return
        self._host_to_ip[host] = clean_ip
        bare = host.removeprefix("www.")
        if bare and bare != host:
            self._host_to_ip.setdefault(bare, clean_ip)

    def get_mapped_ip(self, url_or_host: str) -> str | None:
        """Return the registered backend IP for a host or URL, if known."""
        host = _extract_limiter_host(url_or_host)
        if not host:
            return None
        return self._host_to_ip.get(host) or self._host_to_ip.get(host.removeprefix("www."))

    def _host_key(self, url_or_host: str) -> tuple[str, bool]:
        """Return `(limiter_key, is_loopback)` keyed by backend `ip:<ip>` when shared IP is known."""
        host = _extract_limiter_host(url_or_host)
        if not host:
            return "", False
        loopback = is_loopback_host(host)
        if loopback:
            return host, True
        mapped_ip = self._host_to_ip.get(host) or self._host_to_ip.get(host.removeprefix("www."))
        if mapped_ip and not is_loopback_host(mapped_ip):
            return f"ip:{mapped_ip}", False
        return (registrable_domain(host) or host), False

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
        key, loopback = self._host_key(url_or_host)
        if not key:
            yield
            return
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
        """Push back next request window for a host/shared-IP after HTTP 429 or a ProWiki lock page."""
        key, loopback = self._host_key(url_or_host)
        if not key:
            return 0.0
        wait_sec = float(
            delay_sec
            if delay_sec is not None
            else (0.02 if loopback else self.cooldown_sec)
        )
        if wait_sec <= 0:
            return 0.0
        state = self._get_state(key, loopback=loopback)
        loop = asyncio.get_running_loop()
        state.next_allowed_at = max(state.next_allowed_at, loop.time() + wait_sec)
        return wait_sec
