"""Structural Swarm Anomaly Signals (Q: Page Contention, M: Identity Multiplicity, V: Volume Burst).

Implements Section 9.2 of the detection specification and mirrors the structural
behavioral detectors (`Q`, `M`, `V`) from `sources/wiki-agent-swarm-incident/analysis/swarm-detection-spec.md`.
"""

from __future__ import annotations

import ipaddress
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
        "129.226.0.0/16",
        "150.109.0.0/16",
    )
)

_IPV4_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")
_ISO_DATE_HEADER_RE = re.compile(r"\b(20\d{2}-\d{2}-\d{2})\b")
_EU_DATE_HEADER_RE = re.compile(r"\b(\d{1,2})\.(\d{1,2})\.(20\d{2})\b")
_MONTH_DATE_HEADER_RE = re.compile(
    r"\b(January|February|March|April|May|June|July|August|September|October|November|December)\s+(\d{1,2}),\s+(20\d{2})\b",
    re.IGNORECASE,
)
_TIME_HHMM_RE = re.compile(r"\b(\d{1,2}):(\d{2})(?::(\d{2}))?\b")
_RC_DOTS_LINE_RE = re.compile(
    r"(?P<time>\d{1,2}:\d{2}(?::\d{2})?)\s+(?P<page>[A-Za-z0-9_./:-]{3,120})\s+(?:\.\s*){2,}(?P<rest>.+)$"
)
_RC_HANDLE_RE = re.compile(r"\b([A-Z][A-Za-z0-9_-]{2,40})\b")
_MONTH_MAP = {
    "january": 1,
    "february": 2,
    "march": 3,
    "april": 4,
    "may": 5,
    "june": 6,
    "july": 7,
    "august": 8,
    "september": 9,
    "october": 10,
    "november": 11,
    "december": 12,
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
    }
)


@dataclass
class StructuralEditEvent:
    """Single normalized edit/revision event used to compute structural Q/M/V signals."""

    page_slug: str
    author_handle: str
    timestamp: datetime | None = None
    ip_address: str | None = None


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


def parse_recent_changes_events(rc_text: str) -> list[StructuralEditEvent]:
    """Parse UseMod/ProWiki/Oddmuse/MediaWiki/DokuWiki RecentChanges text into edit events."""
    if not rc_text:
        return []

    events: list[StructuralEditEvent] = []
    current_day: date | None = None

    for raw_line in rc_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        # Track date section headers (ISO YYYY-MM-DD, German DD.MM.YYYY, English Month D, YYYY)
        m_iso = _ISO_DATE_HEADER_RE.search(line)
        m_eu = _EU_DATE_HEADER_RE.search(line) if not m_iso else None
        m_mon = _MONTH_DATE_HEADER_RE.search(line) if (not m_iso and not m_eu) else None

        line_day: date | None = None
        if m_iso:
            try:
                line_day = date.fromisoformat(m_iso.group(1))
            except ValueError:
                line_day = None
        elif m_eu:
            try:
                line_day = date(int(m_eu.group(3)), int(m_eu.group(2)), int(m_eu.group(1)))
            except ValueError:
                line_day = None
        elif m_mon:
            try:
                line_day = date(int(m_mon.group(3)), _MONTH_MAP[m_mon.group(1).lower()], int(m_mon.group(2)))
            except (ValueError, KeyError):
                line_day = None

        if line_day is not None and len(line) <= 40 and not _RC_DOTS_LINE_RE.search(line):
            current_day = line_day
            continue

        eff_day = line_day or current_day
        m_dots = _RC_DOTS_LINE_RE.search(line)
        if m_dots:
            t_str = m_dots.group("time")
            page = m_dots.group("page").strip("()[],;:")
            rest = m_dots.group("rest").strip()
            ip_m = _IPV4_RE.search(rest)
            ip_str = ip_m.group(1) if ip_m and _valid_ipv4(ip_m.group(1)) else None

            # Extract handle from trailing RC entry (excluding the page name and summary brackets)
            rest_no_ip = _IPV4_RE.sub("", rest)
            handle = ""
            # Prefer trailing CamelCase handle after dots/parentheses
            cands = _RC_HANDLE_RE.findall(rest_no_ip)
            for cand in reversed(cands):
                if cand.lower() not in {"diff", "changes", "change", "edit", "history", "utc", "gmt", "cet", "cest"}:
                    handle = cand
                    break
            if not handle and ip_str:
                handle = ip_str

            ts: datetime | None = None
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
                    author_handle=handle or "(unattributed)",
                    timestamp=ts,
                    ip_address=ip_str,
                )
            )
            continue

        # Fallback: single-line ISO timestamp + page + handle/IP (DokuWiki / PmWiki / MediaWiki plain RC)
        if line_day is not None:
            tm = _TIME_HHMM_RE.search(line)
            ip_m = _IPV4_RE.search(line)
            ip_str = ip_m.group(1) if ip_m and _valid_ipv4(ip_m.group(1)) else None
            cands = _RC_HANDLE_RE.findall(_IPV4_RE.sub("", line))
            if tm and (cands or ip_str):
                hh, mm = int(tm.group(1)), int(tm.group(2))
                ss = int(tm.group(3)) if tm.group(3) else 0
                ts = None
                if 0 <= hh <= 23 and 0 <= mm <= 59 and 0 <= ss <= 59:
                    ts = datetime(line_day.year, line_day.month, line_day.day, hh, mm, ss, tzinfo=UTC)
                page_cand = cands[0] if cands else "RecentChanges"
                handle_cand = cands[-1] if len(cands) >= 2 else (ip_str or "(unattributed)")
                events.append(
                    StructuralEditEvent(
                        page_slug=page_cand,
                        author_handle=handle_cand,
                        timestamp=ts,
                        ip_address=ip_str,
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
            else:
                continue
        ts = ev.timestamp.replace(tzinfo=UTC) if ev.timestamp.tzinfo is None else ev.timestamp.astimezone(UTC)
        by_page[ev.page_slug].append(
            StructuralEditEvent(
                page_slug=ev.page_slug,
                author_handle=author,
                timestamp=ts,
                ip_address=ev.ip_address,
            )
        )

    window_delta = timedelta(minutes=window_minutes)
    max_alt = 0
    contended_pages: list[dict[str, Any]] = []

    for slug, page_events in by_page.items():
        if len(page_events) < min_alternations + 1:
            continue
        page_events.sort(key=lambda e: e.timestamp or datetime.min.replace(tzinfo=UTC))
        best_page_alt = 0
        best_window_authors: set[str] = set()
        best_start: datetime | None = None
        best_end: datetime | None = None

        n = len(page_events)
        for i in range(n):
            t0 = page_events[i].timestamp
            assert t0 is not None
            prev_author = page_events[i].author_handle.lower()
            alt_count = 0
            authors = {page_events[i].author_handle}
            last_t = t0
            for j in range(i + 1, n):
                tj = page_events[j].timestamp
                assert tj is not None
                if tj - t0 > window_delta:
                    break
                last_t = tj
                cur_author = page_events[j].author_handle.lower()
                authors.add(page_events[j].author_handle)
                if cur_author != prev_author:
                    alt_count += 1
                    prev_author = cur_author
            if alt_count > best_page_alt:
                best_page_alt = alt_count
                best_window_authors = authors
                best_start = t0
                best_end = last_t

        if best_page_alt > max_alt:
            max_alt = best_page_alt
        if best_page_alt >= min_alternations:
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
    """Signal M: detect single handles spanning >=4 distinct IPv4 /16 blocks or >=3 cloud /24 blocks."""
    handle_slash16s: dict[str, set[str]] = defaultdict(set)
    handle_ips: dict[str, set[str]] = defaultdict(set)
    cloud_slash24s: set[str] = set()
    all_slash16s: set[str] = set()

    for ev in events:
        raw_ip = ev.ip_address
        if not raw_ip and ev.author_handle and _valid_ipv4(ev.author_handle):
            raw_ip = ev.author_handle
        if not raw_ip:
            continue
        p16 = _ipv4_prefix(raw_ip, 2)
        p24 = _ipv4_prefix(raw_ip, 3)
        if not p16 or not p24:
            continue
        all_slash16s.add(p16)
        if is_cloud_ipv4(raw_ip):
            cloud_slash24s.add(p24)

        handle = (ev.author_handle or "").strip()
        if handle and handle.lower() not in _UNATTRIBUTED_HANDLES and _valid_ipv4(handle) is None:
            handle_slash16s[handle].add(p16)
            handle_ips[handle].add(raw_ip)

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
) -> dict[str, Any]:
    """Signal V: detect >=10x trailing-week edit volume burst & top-5-day concentration."""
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

    # Compute rolling 7-day totals across the observed span
    daily_series = [day_counts.get(start_d + timedelta(days=offset), 0) for offset in range(span_days)]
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
            burst_ratio = round(peak_7d / denom, 2)
            baseline_7d = round(med_val, 2)
        else:
            baseline_7d = 0.0
            burst_ratio = 0.0

        triggered = bool(
            span_days >= 28
            and (
                (peak_7d >= min_peak_week_events and burst_ratio >= burst_multiplier)
                or (top_5d_conc >= 0.70 and total_events >= 25 and burst_ratio >= 5.0)
            )
        )

    return {
        "triggered": triggered,
        "total_timestamped_events": total_events,
        "active_days": len(day_counts),
        "span_days": span_days,
        "peak_day": peak_day_obj.isoformat(),
        "peak_day_events": peak_day_cnt,
        "peak_7d_events": peak_7d,
        "baseline_7d_median": baseline_7d,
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
