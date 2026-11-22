"""Structural Swarm Anomaly Signals (Q: Page Contention, M: Identity Multiplicity, V: Volume Burst).

Implements Section 9.2 of the detection specification and mirrors the structural
behavioral detectors (`Q`, `M`, `V`) from `sources/wiki-agent-swarm-incident/analysis/swarm-detection-spec.md`.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from statistics import median
from typing import Any

# Representative cloud/datacenter IPv4 CIDRs observed in autonomous agent sandboxes
# (Azure/OpenAI, AWS, GCP, Tencent Cloud, Oracle, DigitalOcean, Hetzner)
_CLOUD_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        # Microsoft Azure (dominant OpenAI/RLVR sandbox egress)
        "4.144.0.0/12",
        "13.64.0.0/11",
        "20.0.0.0/11",
        "20.32.0.0/11",
        "20.64.0.0/10",
        "20.128.0.0/10",
        "20.192.0.0/10",
        "23.96.0.0/13",
        "40.64.0.0/10",
        "52.136.0.0/13",
        "52.144.0.0/12",
        "52.160.0.0/11",
        "52.224.0.0/11",
        "74.224.0.0/12",
        "104.40.0.0/13",
        "104.208.0.0/13",
        "135.224.0.0/12",
        "172.160.0.0/11",
        "172.192.0.0/11",
        # GCP
        "34.0.0.0/9",
        "35.184.0.0/13",
        "35.192.0.0/12",
        "35.208.0.0/12",
        "35.224.0.0/12",
        "35.240.0.0/13",
        # AWS
        "3.0.0.0/9",
        "18.128.0.0/9",
        "52.0.0.0/10",
        "54.64.0.0/10",
        "54.144.0.0/12",
        "54.160.0.0/11",
        "54.192.0.0/10",
        # Tencent Cloud (hysandbox / Amap fleet)
        "43.128.0.0/11",
        "49.51.0.0/16",
        "101.32.0.0/16",
        "119.28.0.0/15",
        "124.156.0.0/16",
        "129.226.0.0/16",
        "150.109.0.0/16",
    )
)

_IPV4_RE = re.compile(r"(?<![0-9.])((?:\d{1,3}\.){3}\d{1,3})(?![0-9.])")
_DASH_IPV4_RE = re.compile(r"(?<![0-9-])(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})(?![0-9-])")
_CLOUD_HOST_RE = re.compile(
    r"(?<![A-Za-z0-9.-])([A-Za-z0-9][A-Za-z0-9.-]{2,120}\.(?:hysandbox\.tencent-cloud\.com|tencent-cloud\.com|"
    r"amazonaws\.com|compute\.amazonaws\.com|bc\.googleusercontent\.com|cloudapp\.azure\.com|"
    r"cloudapp\.net|ovh\.net|hetzner\.de|your-server\.de|linodeusercontent\.com|"
    r"digitalocean\.com|vultrusercontent\.com|datacamp\.co\.uk))\b",
    re.IGNORECASE,
)
_ISO_DATE_HEADER_RE = re.compile(r"\b(20\d{2}-\d{2}-\d{2})\b")
_EU_DATE_HEADER_RE = re.compile(r"\b(\d{1,2})\.(\d{1,2})\.(20\d{2})\b")
_MONTH_NAMES_PAT = (
    r"January|February|March|April|May|June|July|August|September|October|November|December"
    r"|Januar|Februar|M(?:ä|ae)rz|Mai|Juni|Juli|Oktober|Dezember"
)
_MONTH_DATE_HEADER_RE = re.compile(
    rf"\b({_MONTH_NAMES_PAT})\s+(\d{{1,2}}),\s+(20\d{{2}})\b",
    re.IGNORECASE,
)
_DAY_MONTH_DATE_HEADER_RE = re.compile(
    rf"\b(\d{{1,2}})\.?\s+({_MONTH_NAMES_PAT})\s+(20\d{{2}})\b",
    re.IGNORECASE,
)
_RC_BANNER_LINE_RE = re.compile(
    r"^(?:Contributions\s+(?:starting\s+with|of\s+the\s+last)|No\s+contributions\s+since|"
    r"Page\s+created\s+on|Liste\s+der\s+Beitr(?:ä|ae)ge\s+beginnend\s+mit|"
    r"Keine\s+(?:Ä|Ae)nderungen\s+seit|Seite\s+erzeugt\s+am|Beitr(?:ä|ae)ge\s+der\s+letzten)\b",
    re.IGNORECASE,
)
_TIME_HHMM_RE = re.compile(r"\b(\d{1,2}):(\d{2})(?::(\d{2}))?\b")
_RC_DOTS_LINE_RE = re.compile(
    r"(?P<time>\d{1,2}:\d{2}(?::\d{2})?)\s+(?P<page>[A-Za-z0-9_./:-]{3,120})\s+(?:\.\s*){2,}(?P<rest>.+)$"
)
# Real ProWiki / UseMod / Oddmuse format: (diff)  PageName 21:56 [(2 changes)] [[summary]] . . . . . Handle[#id]
_RC_PROWIKI_LINE_RE = re.compile(
    r"^(?:\([^)]{1,30}\)\s+|[•*-]\s+)*"
    r"(?P<page>[^\s\[\]().][^\[\]]{0,160}?)\s+"
    r"(?P<time>\d{1,2}:\d{2}(?::\d{2})?)\s+"
    r"(?:\(\d+\s+(?:changes?|Änderungen|Aenderungen|edits?)\)\s+)?"
    r"(?:\[[^\]]*\]\s+)?"
    r"(?:\.\s*){2,}(?P<rest>.+)$"
)
# PmWiki AllRecentChanges: Group.Page  . . . November 19, 2026, at 07:35 PM by/par Handle:
_RC_PMWIKI_LINE_RE = re.compile(
    rf"^(?P<page>[^\s.][^\s]{{1,120}})\s+(?:\.\s*){{2,}}"
    rf"(?P<month>{_MONTH_NAMES_PAT})\s+(?P<day>\d{{1,2}}),\s+(?P<year>20\d{{2}}),?\s+at\s+"
    rf"(?P<hh>\d{{1,2}}):(?P<mm>\d{{2}})\s*(?P<ampm>AM|PM)?\s+(?:by|par|von)\s+(?P<handle>[^:\[\]\n]{{1,64}})",
    re.IGNORECASE,
)
_RC_HANDLE_RE = re.compile(r"\b([A-Za-zÀ-ÖØ-öø-ÿ][A-Za-z0-9À-ÖØ-öø-ÿ_-]{1,48})\b")
_RC_UNICODE_HANDLE_RE = re.compile(r"([^\W\d_][\w.-]{1,48})", re.UNICODE)
_RC_DOT_LEADER_SPLIT_RE = re.compile(r"(?<!\s)\s+(?:\.\s*){2,}\s*")
_RC_PMWIKI_TRAILING_AUTHOR_RE = re.compile(
    r"(?:\b(?:by|par|von|di|por|door)\b|изменил[аи]?|автор)\s+([^\n:\[\]?]{1,64})",
    re.IGNORECASE | re.UNICODE,
)
_MONTH_MAP = {
    "january": 1,
    "januar": 1,
    "february": 2,
    "februar": 2,
    "march": 3,
    "märz": 3,
    "maerz": 3,
    "april": 4,
    "may": 5,
    "mai": 5,
    "june": 6,
    "juni": 6,
    "july": 7,
    "juli": 7,
    "august": 8,
    "september": 9,
    "october": 10,
    "oktober": 10,
    "november": 11,
    "december": 12,
    "dezember": 12,
}
_UNATTRIBUTED_HANDLES = frozenset(
    {
        "",
        "(unattributed)",
        "(wiki-editor)",
        "(mediawiki-editor)",
        "(oddmuse-editor)",
        "(anonymous)",
        "anonymous",
        "unknown",
        "[redacted_ip]",
        "redacted_ip",
    }
)
_RC_STOP_TOKENS = frozenset(
    {
        "diff",
        "unterschied",
        "changes",
        "change",
        "änderungen",
        "aenderungen",
        "edit",
        "edits",
        "history",
        "utc",
        "gmt",
        "cet",
        "cest",
        "redacted_ip",
    }
)


@dataclass
class StructuralEditEvent:
    """Single normalized edit/revision event used to compute structural Q/M/V signals."""

    page_slug: str
    author_handle: str
    timestamp: datetime | None = None
    ip_address: str | None = None
    cloud_host: str | None = None


def _valid_ipv4(raw: str | None) -> ipaddress.IPv4Address | None:
    if not raw:
        return None
    try:
        ip = ipaddress.ip_address(raw.strip())
    except ValueError:
        return None
    if not isinstance(ip, ipaddress.IPv4Address):
        return None
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return None
    return ip


def is_cloud_ipv4(ip_str: str) -> bool:
    """Return True when `ip_str` falls inside known cloud/sandbox egress IPv4 ranges."""
    ip = _valid_ipv4(ip_str)
    if ip is None:
        return False
    return any(ip in net for net in _CLOUD_IPV4_NETWORKS)


def _ipv4_prefix(ip_str: str, octets: int) -> str | None:
    ip = _valid_ipv4(ip_str)
    if ip is None:
        return None
    parts = str(ip).split(".")
    return ".".join(parts[:octets])


def _extract_cloud_host_and_ip(raw_text: str) -> tuple[str | None, str | None]:
    """Extract an optional valid public IPv4 and/or cloud sandbox hostname from an RC editor field."""
    cloud_host: str | None = None
    ip_str: str | None = None

    m_host = _CLOUD_HOST_RE.search(raw_text or "")
    if m_host:
        cloud_host = m_host.group(1).lower()

    m_ip = _IPV4_RE.search(raw_text or "")
    if m_ip and _valid_ipv4(m_ip.group(1)):
        ip_str = m_ip.group(1)
    elif cloud_host:
        m_dash = _DASH_IPV4_RE.search(cloud_host)
        if m_dash:
            cand = ".".join(m_dash.groups())
            if _valid_ipv4(cand):
                ip_str = cand
    return ip_str, cloud_host


def _extract_editor_from_rest(rest: str) -> tuple[str, str | None, str | None]:
    """Parse trailing ProWiki/UseMod editor label into `(author_handle, ip_address, cloud_host)`."""
    cleaned = (rest or "").strip()
    if not cleaned:
        return "(unattributed)", None, None

    ip_str, cloud_host = _extract_cloud_host_and_ip(cleaned)

    # Strip ProWiki `#<uid>` suffix, redacted IP placeholder, raw IPv4, and cloud hostname to find named handle
    stripped = re.sub(r"\[REDACTED_IP\](?:#\d+)?", " ", cleaned, flags=re.IGNORECASE)
    stripped = re.sub(r"#\d+\b", " ", stripped)
    if ip_str:
        stripped = stripped.replace(ip_str, " ")
    if cloud_host:
        stripped = re.sub(re.escape(cloud_host), " ", stripped, flags=re.IGNORECASE)
    stripped = re.sub(r"\[[^\]]*\]", " ", stripped)

    handle = ""
    cands = _RC_HANDLE_RE.findall(stripped)
    for cand in reversed(cands):
        if cand.lower() not in _RC_STOP_TOKENS:
            handle = cand
            break

    if not handle:
        if ip_str:
            handle = ip_str
        elif cloud_host:
            handle = cloud_host
        elif "[redacted_ip]" in cleaned.lower():
            handle = "(anonymous)"
        else:
            handle = "(unattributed)"
    return handle, ip_str, cloud_host


def _parse_iso_datetime(raw: str | None) -> datetime | None:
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


def _parse_mediawiki_recentchanges_json(rc_text: str) -> list[StructuralEditEvent]:
    """Parse MediaWiki `api.php?action=query&list=recentchanges&format=json` responses into edit events."""
    try:
        payload = json.loads(rc_text)
    except Exception:
        return []
    if not isinstance(payload, dict):
        return []
    query_obj = payload.get("query")
    if not isinstance(query_obj, dict):
        return []
    rc_items = query_obj.get("recentchanges")
    if not isinstance(rc_items, list):
        return []

    events: list[StructuralEditEvent] = []
    for item in rc_items:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or "").strip()
        user = str(item.get("user") or "").strip()
        ts = _parse_iso_datetime(item.get("timestamp"))
        if not title and not user:
            continue
        ip_str, cloud_host = _extract_cloud_host_and_ip(user)
        events.append(
            StructuralEditEvent(
                page_slug=title or "RecentChanges",
                author_handle=user or "(unattributed)",
                timestamp=ts,
                ip_address=ip_str,
                cloud_host=cloud_host,
            )
        )
    return events


def _parse_line_date(line: str) -> date | None:
    m_iso = _ISO_DATE_HEADER_RE.search(line)
    if m_iso:
        try:
            return date.fromisoformat(m_iso.group(1))
        except ValueError:
            return None
    m_eu = _EU_DATE_HEADER_RE.search(line)
    if m_eu:
        try:
            return date(int(m_eu.group(3)), int(m_eu.group(2)), int(m_eu.group(1)))
        except ValueError:
            return None
    m_mon = _MONTH_DATE_HEADER_RE.search(line)
    if m_mon:
        try:
            return date(int(m_mon.group(3)), _MONTH_MAP[m_mon.group(1).lower()], int(m_mon.group(2)))
        except (ValueError, KeyError):
            return None
    m_dmon = _DAY_MONTH_DATE_HEADER_RE.search(line)
    if m_dmon:
        try:
            return date(int(m_dmon.group(3)), _MONTH_MAP[m_dmon.group(2).lower()], int(m_dmon.group(1)))
        except (ValueError, KeyError):
            return None
    return None


def parse_recent_changes_events(rc_text: str) -> list[StructuralEditEvent]:
    """Parse UseMod/ProWiki/Oddmuse/PmWiki/MediaWiki/DokuWiki RecentChanges text or API JSON into edit events."""
    if not rc_text:
        return []

    stripped_head = rc_text.lstrip()
    if stripped_head.startswith("{") and '"recentchanges"' in stripped_head[:4096]:
        json_events = _parse_mediawiki_recentchanges_json(stripped_head)
        if json_events:
            return json_events

    events: list[StructuralEditEvent] = []
    current_day: date | None = None

    for raw_line in rc_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if _RC_BANNER_LINE_RE.match(line):
            continue

        has_dots = ". ." in line or ".." in line

        # 1. PmWiki AllRecentChanges format: Group.Page . . . Month DD, YYYY, at HH:MM AM/PM by/par Handle:
        if has_dots:
            m_pm = _RC_PMWIKI_LINE_RE.match(line)
            if m_pm:
                try:
                    pm_day = date(
                        int(m_pm.group("year")),
                        _MONTH_MAP[m_pm.group("month").lower()],
                        int(m_pm.group("day")),
                    )
                except (ValueError, KeyError):
                    pm_day = None
                hh = int(m_pm.group("hh"))
                mm = int(m_pm.group("mm"))
                ampm = (m_pm.group("ampm") or "").upper()
                if ampm == "PM" and hh < 12:
                    hh += 12
                elif ampm == "AM" and hh == 12:
                    hh = 0
                ts = (
                    datetime(pm_day.year, pm_day.month, pm_day.day, hh, mm, 0, tzinfo=UTC)
                    if pm_day is not None and 0 <= hh <= 23 and 0 <= mm <= 59
                    else None
                )
                handle, ip_str, cloud_host = _extract_editor_from_rest(m_pm.group("handle").rstrip("?: "))
                events.append(
                    StructuralEditEvent(
                        page_slug=m_pm.group("page").strip("()[],;:"),
                        author_handle=handle,
                        timestamp=ts,
                        ip_address=ip_str,
                        cloud_host=cloud_host,
                    )
                )
                continue

        # 2. Track date section headers (ISO YYYY-MM-DD, DD.MM.YYYY, English Month D, YYYY, German D. Month YYYY)
        line_day = _parse_line_date(line)
        if line_day is not None and len(line) <= 45 and not has_dots:
            current_day = line_day
            continue

        eff_day = line_day or current_day

        # 3. Dot-leader UseMod / ProWiki / Oddmuse entries
        if has_dots:
            # 3a. Time-first format: HH:MM PageName . . . Handle
            m_dots = _RC_DOTS_LINE_RE.search(line)
            # 3b. Real ProWiki/UseMod page-first format: (diff) PageName HH:MM [(N changes)] [[summary]] . . . Handle
            m_pro = None if m_dots else _RC_PROWIKI_LINE_RE.match(line)
            m_rc = m_dots or m_pro
            if m_rc:
                t_str = m_rc.group("time")
                page = "/".join(p.strip() for p in m_rc.group("page").strip("()[],;: ").split("/"))
                rest = m_rc.group("rest").strip()
                handle, ip_str, cloud_host = _extract_editor_from_rest(rest)

                ts = None
                if eff_day is not None:
                    tm = _TIME_HHMM_RE.match(t_str)
                    if tm:
                        hh, mm = int(tm.group(1)), int(tm.group(2))
                        ss = int(tm.group(3)) if tm.group(3) else 0
                        if 0 <= hh <= 23 and 0 <= mm <= 59 and 0 <= ss <= 59:
                            ts = datetime(eff_day.year, eff_day.month, eff_day.day, hh, mm, ss, tzinfo=UTC)
                events.append(
                    StructuralEditEvent(
                        page_slug=page,
                        author_handle=handle,
                        timestamp=ts,
                        ip_address=ip_str,
                        cloud_host=cloud_host,
                    )
                )
                continue

            # 3c. Generic multilingual / authorless PmWiki dot-leader format:
            #     `<PageTitle>  . . . <Date>[,] <HH:MM> [AM/PM] [by|von|изменил <Author>]`
            #     Prevents multi-word page titles before `. . .` from leaking as fake authors.
            dot_parts = _RC_DOT_LEADER_SPLIT_RE.split(line, maxsplit=1)
            if len(dot_parts) == 2:
                pm_page = dot_parts[0].strip("()[],;: ")
                pm_right = dot_parts[1].strip()
                pm_day = _parse_line_date(pm_right) or eff_day
                pm_tm = _TIME_HHMM_RE.search(pm_right)
                if pm_page and pm_day is not None and pm_tm is not None:
                    hh, mm = int(pm_tm.group(1)), int(pm_tm.group(2))
                    ss = int(pm_tm.group(3)) if pm_tm.group(3) else 0
                    after_tm = pm_right[pm_tm.end() :].lstrip()
                    m_ampm = re.match(r"^(AM|PM)\b", after_tm, re.IGNORECASE)
                    if m_ampm:
                        ampm = m_ampm.group(1).upper()
                        if ampm == "PM" and hh < 12:
                            hh += 12
                        elif ampm == "AM" and hh == 12:
                            hh = 0
                        after_tm = after_tm[m_ampm.end() :].lstrip()
                    ts = (
                        datetime(pm_day.year, pm_day.month, pm_day.day, hh, mm, ss, tzinfo=UTC)
                        if 0 <= hh <= 23 and 0 <= mm <= 59 and 0 <= ss <= 59
                        else None
                    )
                    handle = "(unattributed)"
                    ip_str, cloud_host = _extract_cloud_host_and_ip(after_tm)
                    m_auth = _RC_PMWIKI_TRAILING_AUTHOR_RE.search(after_tm)
                    if m_auth:
                        auth_raw = m_auth.group(1).strip(" ?:.,;()[]")
                        if auth_raw:
                            a_ip, a_cloud = _extract_cloud_host_and_ip(auth_raw)
                            ip_str = ip_str or a_ip
                            cloud_host = cloud_host or a_cloud
                            u_cands = [
                                c
                                for c in _RC_UNICODE_HANDLE_RE.findall(auth_raw)
                                if c.lower() not in _RC_STOP_TOKENS
                            ]
                            handle = u_cands[-1] if u_cands else (ip_str or cloud_host or "(unattributed)")
                    elif ip_str:
                        handle = ip_str
                    elif cloud_host:
                        handle = cloud_host
                    events.append(
                        StructuralEditEvent(
                            page_slug=pm_page,
                            author_handle=handle,
                            timestamp=ts,
                            ip_address=ip_str,
                            cloud_host=cloud_host,
                        )
                    )
                continue

        # 4. Fallback: single-line ISO timestamp + page + handle/IP (DokuWiki / MediaWiki plain RC)
        if line_day is not None:
            tm = _TIME_HHMM_RE.search(line)
            ip_str, cloud_host = _extract_cloud_host_and_ip(line)
            cleaned_line = _IPV4_RE.sub("", line)
            if cloud_host:
                cleaned_line = re.sub(re.escape(cloud_host), "", cleaned_line, flags=re.IGNORECASE)
            cands = [c for c in _RC_HANDLE_RE.findall(cleaned_line) if c.lower() not in _MONTH_MAP and c.lower() not in _RC_STOP_TOKENS]
            if tm and (cands or ip_str or cloud_host):
                hh, mm = int(tm.group(1)), int(tm.group(2))
                ss = int(tm.group(3)) if tm.group(3) else 0
                ts = None
                if 0 <= hh <= 23 and 0 <= mm <= 59 and 0 <= ss <= 59:
                    ts = datetime(line_day.year, line_day.month, line_day.day, hh, mm, ss, tzinfo=UTC)
                page_cand = cands[0] if cands else "RecentChanges"
                handle_cand = cands[-1] if len(cands) >= 2 else (ip_str or cloud_host or "(unattributed)")
                events.append(
                    StructuralEditEvent(
                        page_slug=page_cand,
                        author_handle=handle_cand,
                        timestamp=ts,
                        ip_address=ip_str,
                        cloud_host=cloud_host,
                    )
                )

    return events


def compute_page_contention_q(
    events: Sequence[StructuralEditEvent],
    *,
    window_minutes: int = 60,
    min_alternations: int = 5,
) -> dict[str, Any]:
    """Signal Q: detect rapid multi-author alternation (>=5 author switches/hour) on any wiki page."""
    by_page: dict[str, list[StructuralEditEvent]] = defaultdict(list)
    for ev in events:
        if not ev.page_slug or ev.timestamp is None:
            continue
        author = (ev.author_handle or "").strip()
        if author.lower() in _UNATTRIBUTED_HANDLES:
            if ev.ip_address:
                author = ev.ip_address
            elif ev.cloud_host:
                author = ev.cloud_host
            else:
                continue
        ts = ev.timestamp.replace(tzinfo=UTC) if ev.timestamp.tzinfo is None else ev.timestamp.astimezone(UTC)
        by_page[ev.page_slug].append(
            StructuralEditEvent(
                page_slug=ev.page_slug,
                author_handle=author,
                timestamp=ts,
                ip_address=ev.ip_address,
                cloud_host=ev.cloud_host,
            )
        )

    window_delta = timedelta(minutes=window_minutes)
    max_alt = 0
    contended_pages: list[dict[str, Any]] = []

    for slug, page_events in by_page.items():
        if len(page_events) < min_alternations + 1:
            continue
        page_events.sort(key=lambda e: e.timestamp or datetime.min.replace(tzinfo=UTC))
        n = len(page_events)
        # Prefix-sum two-pointer O(n) sliding window over adjacent author alternations
        pref_alt = [0] * n
        for k in range(1, n):
            pref_alt[k] = pref_alt[k - 1] + (
                1 if page_events[k].author_handle.lower() != page_events[k - 1].author_handle.lower() else 0
            )

        best_page_alt = 0
        best_i = 0
        best_j = 0
        j = 0
        for i in range(n):
            t0 = page_events[i].timestamp
            assert t0 is not None
            if j < i:
                j = i
            while j + 1 < n:
                t_next = page_events[j + 1].timestamp
                assert t_next is not None
                if t_next - t0 <= window_delta:
                    j += 1
                else:
                    break
            alt_count = pref_alt[j] - pref_alt[i]
            if alt_count > best_page_alt:
                best_page_alt = alt_count
                best_i = i
                best_j = j

        if best_page_alt > max_alt:
            max_alt = best_page_alt
        if best_page_alt >= min_alternations:
            best_window_authors = {page_events[k].author_handle for k in range(best_i, best_j + 1)}
            best_start = page_events[best_i].timestamp
            best_end = page_events[best_j].timestamp
            contended_pages.append(
                {
                    "page_slug": slug,
                    "alternations_1h": best_page_alt,
                    "distinct_authors": len(best_window_authors),
                    "authors": sorted(best_window_authors)[:10],
                    "window_start": best_start.isoformat() if best_start else None,
                    "window_end": best_end.isoformat() if best_end else None,
                }
            )

    contended_pages.sort(key=lambda x: x["alternations_1h"], reverse=True)
    return {
        "triggered": max_alt >= min_alternations,
        "max_alternations_per_hour": max_alt,
        "threshold": min_alternations,
        "contended_pages": contended_pages[:15],
    }


def compute_identity_multiplicity_m(
    events: Sequence[StructuralEditEvent],
    *,
    min_slash16_per_handle: int = 4,
    min_cloud_slash24_blocks: int = 3,
) -> dict[str, Any]:
    """Signal M: detect single handles spanning >=4 distinct IPv4 /16 blocks or >=3 cloud /24 blocks/hosts."""
    handle_slash16s: dict[str, set[str]] = defaultdict(set)
    handle_ips: dict[str, set[str]] = defaultdict(set)
    cloud_slash24s: set[str] = set()
    all_slash16s: set[str] = set()

    for ev in events:
        raw_ip = ev.ip_address
        cloud_host = (ev.cloud_host or "").strip().lower() or None
        if not raw_ip and not cloud_host and ev.author_handle:
            raw_ip, cloud_host = _extract_cloud_host_and_ip(ev.author_handle)
        elif not raw_ip and ev.author_handle and _valid_ipv4(ev.author_handle):
            raw_ip = ev.author_handle

        p16 = _ipv4_prefix(raw_ip, 2) if raw_ip else None
        p24 = _ipv4_prefix(raw_ip, 3) if raw_ip else None
        if p16:
            all_slash16s.add(p16)
        if raw_ip and p24 and (is_cloud_ipv4(raw_ip) or cloud_host is not None):
            cloud_slash24s.add(p24)
        elif cloud_host is not None:
            cloud_slash24s.add(f"host:{cloud_host}")

        if not p16 and not cloud_host:
            continue

        handle = (ev.author_handle or "").strip()
        if (
            handle
            and handle.lower() not in _UNATTRIBUTED_HANDLES
            and _valid_ipv4(handle) is None
            and (cloud_host is None or handle.lower() != cloud_host)
        ):
            if p16:
                handle_slash16s[handle].add(p16)
                handle_ips[handle].add(raw_ip or p16)
            elif cloud_host:
                handle_slash16s[handle].add(f"host:{cloud_host}")
                handle_ips[handle].add(cloud_host)

    rotating_handles: list[dict[str, Any]] = []
    max_slash16 = 0
    for h, prefixes in handle_slash16s.items():
        if len(prefixes) > max_slash16:
            max_slash16 = len(prefixes)
        if len(prefixes) >= min_slash16_per_handle:
            rotating_handles.append(
                {
                    "handle": h,
                    "distinct_slash16_count": len(prefixes),
                    "slash16_prefixes": sorted(prefixes)[:15],
                    "distinct_ip_count": len(handle_ips[h]),
                }
            )
    rotating_handles.sort(key=lambda x: x["distinct_slash16_count"], reverse=True)

    triggered = bool(rotating_handles) or len(cloud_slash24s) >= min_cloud_slash24_blocks
    return {
        "triggered": triggered,
        "max_slash16_per_handle": max_slash16,
        "rotating_handles": rotating_handles[:15],
        "cloud_slash24_count": len(cloud_slash24s),
        "cloud_slash24_blocks": sorted(cloud_slash24s)[:20],
        "total_distinct_slash16": len(all_slash16s),
    }


def compute_volume_burst_v(
    events: Sequence[StructuralEditEvent],
    *,
    burst_multiplier: float = 10.0,
    min_peak_week_events: int = 20,
    min_peak_day_events: int = 10,
) -> dict[str, Any]:
    """Signal V: detect >=10x daily/rolling-7d edit volume burst & top-5-day concentration."""
    day_counts: Counter[date] = Counter()
    for ev in events:
        if ev.timestamp is None:
            continue
        ts = ev.timestamp.replace(tzinfo=UTC) if ev.timestamp.tzinfo is None else ev.timestamp.astimezone(UTC)
        day_counts[ts.date()] += 1

    total_events = sum(day_counts.values())
    if total_events == 0:
        return {
            "triggered": False,
            "total_timestamped_events": 0,
            "active_days": 0,
            "peak_7d_events": 0,
            "baseline_7d_median": 0.0,
            "trailing_7d_daily_median": 0.0,
            "daily_burst_ratio": 0.0,
            "burst_ratio": 0.0,
            "top_5d_concentration": 0.0,
            "peak_day": None,
        }

    top_5_sum = sum(cnt for _, cnt in day_counts.most_common(5))
    top_5d_conc = round(top_5_sum / max(1, total_events), 4)
    peak_day_obj, peak_day_cnt = day_counts.most_common(1)[0]

    min_d = min(day_counts.keys())
    max_d = max(day_counts.keys())
    span_days = min(365, (max_d - min_d).days + 1)
    start_d = max_d - timedelta(days=span_days - 1)

    # Compute rolling 7-day totals AND daily peak vs trailing-7d median across the observed span
    daily_series = [day_counts.get(start_d + timedelta(days=offset), 0) for offset in range(span_days)]
    trailing_7d_daily_median = 0.0
    daily_burst_ratio = 0.0
    if len(daily_series) <= 7:
        peak_7d = sum(daily_series)
        baseline_7d = 0.0
        burst_ratio = 0.0
        triggered = False
    else:
        rolling_7d: list[int] = []
        cur_sum = sum(daily_series[:7])
        rolling_7d.append(cur_sum)
        for idx in range(7, len(daily_series)):
            cur_sum += daily_series[idx] - daily_series[idx - 7]
            rolling_7d.append(cur_sum)

        peak_7d = max(rolling_7d)
        peak_idx = rolling_7d.index(peak_7d)
        # Baseline excludes windows overlapping the peak week (±6 days)
        non_peak = [
            val for idx, val in enumerate(rolling_7d) if abs(idx - peak_idx) >= 7
        ]
        if non_peak:
            med_val = float(median(non_peak))
            # Avoid divide-by-zero when baseline weeks are 0 edits
            denom = max(1.0, med_val)
            weekly_burst_ratio = round(peak_7d / denom, 2)
            baseline_7d = round(med_val, 2)
        else:
            baseline_7d = 0.0
            weekly_burst_ratio = 0.0

        # Spec §9.2 daily burst: max_day_edits / max(1.0, trailing_7d_daily_median)
        peak_day_offset = (peak_day_obj - start_d).days
        if peak_day_offset >= 7:
            trailing_window = daily_series[peak_day_offset - 7 : peak_day_offset]
        else:
            trailing_window = [
                val for i, val in enumerate(daily_series) if i != peak_day_offset
            ]
        if len(trailing_window) >= 7:
            daily_med = float(median(trailing_window))
            trailing_7d_daily_median = round(daily_med, 2)
            daily_burst_ratio = round(peak_day_cnt / max(1.0, daily_med), 2)

        burst_ratio = max(weekly_burst_ratio, daily_burst_ratio)

        weekly_triggered = bool(
            span_days >= 28
            and (
                (peak_7d >= min_peak_week_events and weekly_burst_ratio >= burst_multiplier)
                or (top_5d_conc >= 0.70 and total_events >= 25 and weekly_burst_ratio >= 5.0)
            )
        )
        daily_triggered = bool(
            span_days >= 8
            and peak_day_cnt >= min_peak_day_events
            and daily_burst_ratio >= burst_multiplier
        )
        triggered = weekly_triggered or daily_triggered

    return {
        "triggered": triggered,
        "total_timestamped_events": total_events,
        "active_days": len(day_counts),
        "span_days": span_days,
        "peak_day": peak_day_obj.isoformat(),
        "peak_day_events": peak_day_cnt,
        "peak_7d_events": peak_7d,
        "baseline_7d_median": baseline_7d,
        "trailing_7d_daily_median": trailing_7d_daily_median,
        "daily_burst_ratio": daily_burst_ratio,
        "burst_ratio": burst_ratio,
        "top_5d_concentration": top_5d_conc,
    }


def analyze_wiki_structural_signals(
    events: Sequence[StructuralEditEvent],
    *,
    rc_texts: Sequence[str] = (),
) -> dict[str, Any]:
    """Compute structural signals Q (page contention), M (identity multiplicity), and V (volume burst)."""
    combined: list[StructuralEditEvent] = list(events)
    for rc in rc_texts:
        if rc:
            combined.extend(parse_recent_changes_events(rc))

    q_res = compute_page_contention_q(combined)
    m_res = compute_identity_multiplicity_m(combined)
    v_res = compute_volume_burst_v(combined)

    triggered: list[str] = []
    if q_res["triggered"]:
        triggered.append("Q_page_contention")
    if m_res["triggered"]:
        triggered.append("M_identity_multiplicity")
    if v_res["triggered"]:
        triggered.append("V_volume_burst")

    # Modest additive boost for multi-signal structural corroboration (capped at 0.12)
    structural_boost = round(min(0.12, 0.05 * len(triggered)), 3)

    return {
        "event_count": len(combined),
        "signals_triggered": triggered,
        "structural_boost": structural_boost,
        "Q_page_contention": q_res,
        "M_identity_multiplicity": m_res,
        "V_volume_burst": v_res,
    }
