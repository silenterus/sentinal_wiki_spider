"""Target Range Expansion, Bogon Exclusion, and O(1)-Memory Internet-Scale Streaming."""

from __future__ import annotations

import ipaddress
import re
from bisect import bisect_right
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from sentinal_wiki_spider.config import settings
from sentinal_wiki_spider.spider.presets import (
    is_wildcard_preset_spec,
    iter_preset_target_tokens,
    resolve_matching_presets,
)

IPAddr = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNet = ipaddress.IPv4Network | ipaddress.IPv6Network

_SHORTHAND_V4_RANGE_RE = re.compile(
    r"^(\d{1,3}\.\d{1,3}\.\d{1,3})\.(\d{1,3})-(\d{1,3})$"
)
_BRACKETED_V6_PORT_RE = re.compile(r"^\[([0-9a-fA-F:]+)\](?::(\d{1,5}))?$")
_HOST_PORT_RE = re.compile(r"^([a-zA-Z0-9.-]+):(\d{1,5})$")
_DNS_HOST_RE = re.compile(
    r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9-]{1,63})*$"
)

_MAX_SQLITE_INT64 = (1 << 62) - 1
_FEISTEL_THRESHOLD = 4096
_V6_CANONICAL_HOST_OFFSETS: tuple[int, ...] = (
    1,
    2,
    3,
    4,
    5,
    10,
    0x50,
    0x80,
    0x100,
    0x443,
    0x1000,
    0x8080,
)
_V6_SUPERNET_HOST_OFFSETS: tuple[int, ...] = (1, 2, 0x80, 0x443)
_V6_SUPERNET_SAMPLE_CAP = 65536

_DISALLOWED_V4_NETS: tuple[ipaddress.IPv4Network, ...] = tuple(
    ipaddress.collapse_addresses(
        [
            ipaddress.IPv4Network("0.0.0.0/8"),
            ipaddress.IPv4Network("10.0.0.0/8"),
            ipaddress.IPv4Network("127.0.0.0/8"),
            ipaddress.IPv4Network("169.254.0.0/16"),
            ipaddress.IPv4Network("172.16.0.0/12"),
            ipaddress.IPv4Network("192.0.0.0/29"),
            ipaddress.IPv4Network("192.0.0.170/31"),
            ipaddress.IPv4Network("192.0.2.0/24"),
            ipaddress.IPv4Network("192.168.0.0/16"),
            ipaddress.IPv4Network("198.18.0.0/15"),
            ipaddress.IPv4Network("198.51.100.0/24"),
            ipaddress.IPv4Network("203.0.113.0/24"),
            ipaddress.IPv4Network("224.0.0.0/4"),
            ipaddress.IPv4Network("240.0.0.0/4"),
        ]
    )
)
_MULTICAST_V4_NET = ipaddress.IPv4Network("224.0.0.0/4")

_DISALLOWED_V6_NETS: tuple[ipaddress.IPv6Network, ...] = tuple(
    ipaddress.collapse_addresses(
        [
            ipaddress.IPv6Network("::/128"),
            ipaddress.IPv6Network("::1/128"),
            ipaddress.IPv6Network("::ffff:0:0/96"),
            ipaddress.IPv6Network("100::/64"),
            ipaddress.IPv6Network("2001::/23"),
            ipaddress.IPv6Network("2001:2::/48"),
            ipaddress.IPv6Network("2001:10::/28"),
            ipaddress.IPv6Network("2001:db8::/32"),
            ipaddress.IPv6Network("fc00::/7"),
            ipaddress.IPv6Network("fe80::/10"),
            ipaddress.IPv6Network("ff00::/8"),
        ]
    )
)
_MULTICAST_V6_NET = ipaddress.IPv6Network("ff00::/8")


@dataclass(slots=True)
class SpiderEndpoint:
    """Normalized network probe endpoint produced from an IP range, hostname, URL, or preset."""

    ip_address: str
    port: int
    scheme: str
    hostname: str = ""
    cidr_subnet: str = ""
    seed_url: str | None = None
    is_explicit_single: bool = False

    @property
    def host_or_ip(self) -> str:
        if self.hostname:
            return self.hostname
        if ":" in self.ip_address and not self.ip_address.startswith("["):
            return f"[{self.ip_address}]"
        return self.ip_address

    @property
    def candidate_url(self) -> str:
        if self.seed_url:
            return self.seed_url
        default_port = 443 if self.scheme == "https" else 80
        host_part = self.host_or_ip
        if self.port == default_port:
            return f"{self.scheme}://{host_part}/"
        return f"{self.scheme}://{host_part}:{self.port}/"


@dataclass(slots=True)
class TargetExpansionResult:
    """Expanded endpoints plus targets rejected by RFC1918 guardrails or host caps."""

    endpoints: list[SpiderEndpoint] = field(default_factory=list)
    rejected_targets: list[dict[str, str]] = field(default_factory=list)
    normalized_ranges: list[str] = field(default_factory=list)
    unique_hosts_count: int = 0
    truncated: bool = False


@dataclass(frozen=True, slots=True)
class _V4Block:
    host_start: int
    host_count: int
    cum_start: int
    cidr: str


@dataclass(slots=True)
class _V4Pool:
    ports: tuple[int, ...]
    blocks: list[_V4Block]
    cum_ends: list[int]
    total_hosts: int
    shuffle: bool


@dataclass(slots=True)
class _V6Pool:
    ports: tuple[int, ...]
    nets: list[ipaddress.IPv6Network]
    estimated_hosts: int


@dataclass(slots=True)
class TargetStreamPlan:
    """Memory-bounded execution plan for streaming small, all-preset, or internet-wide scans."""

    host_cap: int | None
    allow_private_ips: bool
    direct_items: list[tuple[str, list[int] | None, bool, bool]] = field(default_factory=list)
    v4_pools: list[_V4Pool] = field(default_factory=list)
    v6_pools: list[_V6Pool] = field(default_factory=list)
    default_ports: list[int] = field(default_factory=list)
    explicit_ports_supplied: bool = False
    rejected_targets: list[dict[str, str]] = field(default_factory=list)
    normalized_ranges: list[str] = field(default_factory=list)
    planned_hosts_estimate: int = 0
    planned_endpoints_count: int = 0
    unique_hosts_emitted: int = 0
    truncated: bool = False


def resolve_host_cap(max_hosts: int | None) -> int | None:
    """Resolve host cap where `0` or negative means unlimited (`None`)."""
    raw = settings.pass1_max_hosts if max_hosts is None else int(max_hosts)
    return None if raw <= 0 else raw


def normalize_ports(ports: Sequence[int] | str | None) -> list[int]:
    """Validate and deduplicate TCP ports while preserving order."""
    if ports is None:
        raw_ports = list(settings.pass1_default_ports)
    elif isinstance(ports, str):
        raw_ports = [int(p.strip()) for p in re.split(r"[,\s]+", ports) if p.strip()]
    else:
        raw_ports = [int(p) for p in ports]

    valid: list[int] = []
    seen: set[int] = set()
    for p in raw_ports:
        if 1 <= p <= 65535 and p not in seen:
            seen.add(p)
            valid.append(p)
    return valid or [80, 443]


def ip_to_cidr_subnet(ip_str: str) -> str:
    """Return the enclosing /24 (IPv4) or /64 (IPv6) CIDR string for grouping."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return ""
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return str(ipaddress.ip_network(f"{ip_obj}/24", strict=False))
    return str(ipaddress.ip_network(f"{ip_obj}/64", strict=False))


def is_disallowed_ip(ip_obj: IPAddr, *, allow_private_ips: bool = False) -> str | None:
    """Return rejection reason if IP falls in loopback/link-local/multicast/RFC1918 when disallowed."""
    if allow_private_ips:
        if ip_obj.is_multicast:
            return "multicast"
        return None
    if ip_obj.is_loopback:
        return "loopback"
    if ip_obj.is_link_local:
        return "link-local"
    if ip_obj.is_multicast:
        return "multicast"
    if ip_obj.is_unspecified:
        return "unspecified"
    if ip_obj.is_private:
        return "private (RFC1918)"
    if ip_obj.is_reserved:
        return "reserved"
    return None


def _preferred_scheme(port: int, explicit_scheme: str | None = None) -> str:
    if explicit_scheme in ("http", "https"):
        return explicit_scheme
    return "https" if port in (443, 8443) else "http"


def _split_target_tokens(specs: Sequence[str] | str) -> list[str]:
    if isinstance(specs, str):
        items = [specs]
    else:
        items = list(specs)
    tokens: list[str] = []
    for item in items:
        for part in re.split(r"[\r\n,;\s]+", str(item).strip()):
            clean = part.strip()
            if clean:
                tokens.append(clean)
    return tokens


_PRESET_FILE_EXTS: tuple[str, ...] = (
    ".txt",
    ".list",
    ".preset",
    ".urls",
    ".json",
    ".yaml",
    ".yml",
    ".zone",
    ".cidr",
    ".ips",
)


def _is_preset_token(tok: str, presets_dir: Path | None = None) -> bool:
    raw = tok.strip()
    if not raw or "://" in raw:
        return False
    low = raw.lower().replace("\\", "/")
    while low.startswith("./"):
        low = low[2:]
    if low.startswith(("preset:", "@", "presets/")) or "/presets/" in low:
        return True
    if low.endswith(_PRESET_FILE_EXTS):
        return True
    if low == "localhost" or ":" in raw or "." in raw or "/" in raw:
        return False
    try:
        from sentinal_wiki_spider.spider.presets import get_wiki_preset

        return get_wiki_preset(raw, presets_dir=presets_dir, include_ranges=False) is not None
    except Exception:
        return False


def _feistel_round(r: int, key: int, half_bits: int, mask: int) -> int:
    x = ((r ^ key) * 0x9E3779B1 + 0x85EBCA6B) & mask
    shift = max(1, half_bits // 2)
    return (x ^ (x >> shift)) & mask


def _feistel_perm(i: int, n: int) -> int:
    """Deterministic cycle-walking 4-round Feistel bijection on `[0, n)` in O(1) memory."""
    if n <= 1:
        return 0
    total_bits = (n - 1).bit_length()
    if total_bits % 2 == 1:
        total_bits += 1
    half_bits = max(2, total_bits // 2)
    mask = (1 << half_bits) - 1
    keys = (0xA5A5A5A5, 0x3C6EF372, 0x510E527F, 0x9B05688C)
    x = i
    while True:
        left = (x >> half_bits) & mask
        right = x & mask
        for k in keys:
            left, right = right, left ^ _feistel_round(right, k, half_bits, mask)
        x = (left << half_bits) | right
        if x < n:
            return x


def _filter_public_cidrs(
    net: IPNet,
    *,
    allow_private_ips: bool,
) -> tuple[list[IPNet], str | None]:
    """Subtract disallowed/bogon blocks from a CIDR; reject only when zero allowed space remains."""
    if allow_private_ips:
        mcast = _MULTICAST_V4_NET if net.version == 4 else _MULTICAST_V6_NET
        if net.subnet_of(mcast):  # type: ignore[arg-type]
            return [], "blocked network (multicast)"
        if mcast.subnet_of(net):  # type: ignore[arg-type]
            return list(net.address_exclude(mcast)), None  # type: ignore[arg-type]
        return [net], None

    disallowed = _DISALLOWED_V4_NETS if net.version == 4 else _DISALLOWED_V6_NETS
    for bad in disallowed:
        if net.subnet_of(bad):  # type: ignore[arg-type]
            reason = (
                is_disallowed_ip(net.network_address, allow_private_ips=False)
                or is_disallowed_ip(net.broadcast_address, allow_private_ips=False)
                or "disallowed"
            )
            return [], f"blocked network ({reason})"

    remaining: list[IPNet] = [net]
    for bad in disallowed:
        if not remaining:
            break
        next_remaining: list[IPNet] = []
        for blk in remaining:
            if blk.subnet_of(bad):  # type: ignore[arg-type]
                continue
            if bad.subnet_of(blk):  # type: ignore[arg-type]
                next_remaining.extend(blk.address_exclude(bad))  # type: ignore[arg-type]
            else:
                next_remaining.append(blk)
        remaining = next_remaining

    if not remaining:
        reason = is_disallowed_ip(net.network_address, allow_private_ips=False) or "disallowed"
        return [], f"blocked network ({reason})"
    return remaining, None


def _parse_ip_range_bounds(token: str) -> tuple[IPAddr, IPAddr, int] | None:
    """Return `(start_ip, end_ip, count)` for full (`A-B`) or shorthand (`A.B.C.1-254`) ranges."""
    m_short = _SHORTHAND_V4_RANGE_RE.match(token)
    if m_short:
        prefix, s_oct, e_oct = m_short.group(1), int(m_short.group(2)), int(m_short.group(3))
        if not (0 <= s_oct <= 255 and 0 <= e_oct <= 255 and s_oct <= e_oct):
            raise ValueError(f"Invalid IPv4 shorthand range: {token}")
        start_ip = ipaddress.IPv4Address(f"{prefix}.{s_oct}")
        end_ip = ipaddress.IPv4Address(f"{prefix}.{e_oct}")
        return start_ip, end_ip, int(end_ip) - int(start_ip) + 1

    if "-" in token and not token.startswith(("http://", "https://")) and token.count("-") == 1:
        left, right = token.split("-", 1)
        try:
            start_ip = ipaddress.ip_address(left.strip("[]"))
            end_ip = ipaddress.ip_address(right.strip("[]"))
        except ValueError:
            return None
        if start_ip.version != end_ip.version or int(start_ip) > int(end_ip):
            raise ValueError(f"Invalid IP range bounds: {token}")
        return start_ip, end_ip, int(end_ip) - int(start_ip) + 1
    return None


def _v4_net_host_span(net: ipaddress.IPv4Network) -> tuple[int, int]:
    if net.prefixlen >= 31:
        return int(net.network_address), net.num_addresses
    return int(net.network_address) + 1, max(0, net.num_addresses - 2)


def _estimate_v6_net_hosts(net: ipaddress.IPv6Network) -> int:
    if net.prefixlen >= 112:
        if net.num_addresses <= 2:
            return net.num_addresses
        return net.num_addresses - 1
    if net.prefixlen >= 32:
        return len(_V6_CANONICAL_HOST_OFFSETS)
    num_slash32 = 1 << (32 - net.prefixlen)
    return min(num_slash32, _V6_SUPERNET_SAMPLE_CAP) * len(_V6_SUPERNET_HOST_OFFSETS)


def _iter_v6_cidr_hosts(
    net: ipaddress.IPv6Network,
    *,
    allow_private_ips: bool,
) -> Iterator[ipaddress.IPv6Address]:
    """Yield hosts for a small IPv6 CIDR, or canonical server IIDs for large prefixes."""
    if net.prefixlen >= 112:
        hosts_iter = (
            [net.network_address]
            if net.num_addresses == 1
            else (list(net) if net.num_addresses == 2 else net.hosts())
        )
        for ip_obj in hosts_iter:
            if not is_disallowed_ip(ip_obj, allow_private_ips=allow_private_ips):
                yield ip_obj
        return

    base_int = int(net.network_address)
    end_int = int(net.broadcast_address)

    if net.prefixlen >= 32:
        for off in _V6_CANONICAL_HOST_OFFSETS:
            cand = base_int + off
            if cand > end_int:
                break
            ip_obj = ipaddress.IPv6Address(cand)
            if not is_disallowed_ip(ip_obj, allow_private_ips=allow_private_ips):
                yield ip_obj
        return

    num_slash32 = 1 << (32 - net.prefixlen)
    sample_count = min(num_slash32, _V6_SUPERNET_SAMPLE_CAP)
    for k in range(sample_count):
        slot = _feistel_perm(k, num_slash32) if num_slash32 > 1 else 0
        prefix_base = base_int + (slot << 96)
        for off in _V6_SUPERNET_HOST_OFFSETS:
            ip_obj = ipaddress.IPv6Address(prefix_base + off)
            if not is_disallowed_ip(ip_obj, allow_private_ips=allow_private_ips):
                yield ip_obj


def _build_v4_pool(
    nets: list[ipaddress.IPv4Network],
    ports: tuple[int, ...],
) -> _V4Pool | None:
    if not nets:
        return None
    collapsed = list(ipaddress.collapse_addresses(nets))
    blocks: list[_V4Block] = []
    cum_ends: list[int] = []
    total = 0
    for net in collapsed:
        h_start, h_count = _v4_net_host_span(net)
        if h_count <= 0:
            continue
        blocks.append(_V4Block(host_start=h_start, host_count=h_count, cum_start=total, cidr=str(net)))
        total += h_count
        cum_ends.append(total)
    if total <= 0:
        return None
    return _V4Pool(
        ports=ports,
        blocks=blocks,
        cum_ends=cum_ends,
        total_hosts=total,
        shuffle=total > _FEISTEL_THRESHOLD,
    )


def _iter_v4_pool_hosts(pool: _V4Pool, *, start_offset: int = 0) -> Iterator[tuple[str, str]]:
    """Yield `(ip_str, cidr_str)` across collapsed IPv4 blocks, using Feistel spread above 4096 hosts."""
    n = pool.total_hosts
    blocks = pool.blocks
    cum_ends = pool.cum_ends
    use_perm = pool.shuffle
    for i in range(max(0, start_offset), n):
        idx = _feistel_perm(i, n) if use_perm else i
        b_idx = bisect_right(cum_ends, idx)
        blk = blocks[b_idx]
        ip_int = blk.host_start + (idx - blk.cum_start)
        yield str(ipaddress.IPv4Address(ip_int)), blk.cidr


def _iter_v6_pool_hosts(
    pool: _V6Pool,
    *,
    allow_private_ips: bool,
) -> Iterator[tuple[str, str]]:
    """Yield `(ip_str, cidr_str)` round-robin across IPv6 prefixes."""
    for net in pool.nets:
        cidr_str = str(net)
        for ip_obj in _iter_v6_cidr_hosts(net, allow_private_ips=allow_private_ips):
            yield str(ip_obj), cidr_str


def plan_target_specifications(
    specs: Sequence[str] | str,
    ports: Sequence[int] | str | None = None,
    *,
    allow_private_ips: bool | None = None,
    max_hosts: int | None = None,
    resolve_presets: bool = True,
    presets_dir: Path | None = None,
    sources_dir: Path | None = None,  # noqa: ARG001 - kept for signature compatibility
) -> TargetStreamPlan:
    """Build a memory-bounded `TargetStreamPlan` supporting single CIDRs, `preset:all`, and `0.0.0.0/0`."""
    effective_allow_private = (
        settings.allow_private_ips if allow_private_ips is None else bool(allow_private_ips)
    )
    host_cap = resolve_host_cap(max_hosts)
    default_ports = normalize_ports(ports)
    explicit_ports_supplied = ports is not None
    raw_tokens = _split_target_tokens(specs)

    plan = TargetStreamPlan(
        host_cap=host_cap,
        allow_private_ips=effective_allow_private,
        default_ports=default_ports,
        explicit_ports_supplied=explicit_ports_supplied,
    )

    v4_nets_by_ports: dict[tuple[int, ...], list[ipaddress.IPv4Network]] = {}
    v6_nets_by_ports: dict[tuple[int, ...], list[ipaddress.IPv6Network]] = {}
    v6_seen_by_ports: dict[tuple[int, ...], set[ipaddress.IPv6Network]] = {}

    small_cidr_count = 0

    def _enqueue_cidr_for_pool(
        net: IPNet,
        active_ports_tuple: tuple[int, ...],
        *,
        spec_label: str,
        prefer_direct: bool,
    ) -> None:
        nonlocal small_cidr_count
        if prefer_direct and net.num_addresses <= 4096 and small_cidr_count < 32:
            public_nets, err_reason = _filter_public_cidrs(
                net, allow_private_ips=effective_allow_private
            )
            if err_reason:
                plan.rejected_targets.append({"spec": spec_label, "reason": err_reason})
                return
            if len(public_nets) == 1 and public_nets[0].num_addresses <= 4096:
                small_cidr_count += 1
                plan.direct_items.append((str(public_nets[0]), list(active_ports_tuple), True, True))
                return
            for p_net in public_nets:
                if isinstance(p_net, ipaddress.IPv4Network):
                    v4_nets_by_ports.setdefault(active_ports_tuple, []).append(p_net)
                else:
                    seen_v6 = v6_seen_by_ports.setdefault(active_ports_tuple, set())
                    if p_net not in seen_v6:
                        seen_v6.add(p_net)
                        v6_nets_by_ports.setdefault(active_ports_tuple, []).append(p_net)
            return

        if isinstance(net, ipaddress.IPv4Network):
            v4_nets_by_ports.setdefault(active_ports_tuple, []).append(net)
            return

        # Fast-path IPv6: only run expensive supernet exclusion when disallowed or < /24
        if (
            net.prefixlen < 24
            or is_disallowed_ip(net.network_address, allow_private_ips=effective_allow_private) is not None
            or is_disallowed_ip(net.broadcast_address, allow_private_ips=effective_allow_private) is not None
        ):
            public_v6, err_reason = _filter_public_cidrs(
                net, allow_private_ips=effective_allow_private
            )
            if err_reason:
                plan.rejected_targets.append({"spec": spec_label, "reason": err_reason})
                return
        else:
            public_v6 = [net]

        seen_v6 = v6_seen_by_ports.setdefault(active_ports_tuple, set())
        for p_net in public_v6:
            assert isinstance(p_net, ipaddress.IPv6Network)
            if p_net not in seen_v6:
                seen_v6.add(p_net)
                v6_nets_by_ports.setdefault(active_ports_tuple, []).append(p_net)

    def _classify_token(
        tok: str,
        *,
        item_ports: list[int] | None,
        from_preset: bool,
        has_preset_ports: bool,
        prefer_direct_small_cidr: bool,
    ) -> None:
        active_ports_tuple = tuple(item_ports or default_ports)
        if tok.startswith(("http://", "https://")):
            plan.direct_items.append((tok, list(active_ports_tuple) if from_preset else None, from_preset, has_preset_ports))
            return
        if "/" in tok:
            try:
                net = ipaddress.ip_network(tok, strict=False)
            except ValueError as exc:
                plan.rejected_targets.append({"spec": tok, "reason": f"invalid CIDR ({exc})"})
                return
            if not from_preset:
                plan.normalized_ranges.append(str(net))
            _enqueue_cidr_for_pool(
                net,
                active_ports_tuple,
                spec_label=tok,
                prefer_direct=prefer_direct_small_cidr and not (
                    net.num_addresses > 4096 or (len(raw_tokens) == 1 and net.prefixlen == 0)
                ),
            )
            return

        try:
            bounds = _parse_ip_range_bounds(tok)
        except ValueError as exc:
            plan.rejected_targets.append({"spec": tok, "reason": str(exc)})
            return
        if bounds is not None:
            start_ip, end_ip, count = bounds
            if not from_preset:
                plan.normalized_ranges.append(tok)
            if count <= 4096:
                plan.direct_items.append(
                    (tok, list(active_ports_tuple) if from_preset else None, from_preset, has_preset_ports)
                )
            else:
                for net in ipaddress.summarize_address_range(start_ip, end_ip):  # type: ignore[arg-type]
                    _enqueue_cidr_for_pool(
                        net,
                        active_ports_tuple,
                        spec_label=tok,
                        prefer_direct=False,
                    )
            return

        plan.direct_items.append(
            (tok, list(active_ports_tuple) if from_preset else None, from_preset, has_preset_ports)
        )

    for tok in raw_tokens:
        if _is_preset_token(tok, presets_dir=presets_dir) and resolve_presets:
            matched_presets = resolve_matching_presets(
                tok, presets_dir=presets_dir, include_ranges=False
            )
            if not matched_presets:
                plan.rejected_targets.append({"spec": tok, "reason": "unknown or empty preset"})
                continue
            is_wild = is_wildcard_preset_spec(tok)
            plan.normalized_ranges.append(tok)
            added_any_from_preset = False
            for preset in matched_presets:
                has_preset_ports = bool(preset.ports)
                eff_ports = (
                    default_ports
                    if explicit_ports_supplied
                    else (preset.ports or default_ports)
                )
                prefer_direct_cidr = (preset.group == "") and not (is_wild and preset.group != "")
                had_tokens_in_file = False
                for pr in iter_preset_target_tokens(preset, presets_dir=presets_dir):
                    had_tokens_in_file = True
                    added_any_from_preset = True
                    _classify_token(
                        pr,
                        item_ports=eff_ports,
                        from_preset=True,
                        has_preset_ports=has_preset_ports,
                        prefer_direct_small_cidr=prefer_direct_cidr,
                    )
                if not had_tokens_in_file and not is_wild:
                    plan.rejected_targets.append({"spec": tok, "reason": "unknown or empty preset"})
            if not added_any_from_preset and is_wild:
                plan.rejected_targets.append({"spec": tok, "reason": "unknown or empty preset"})
        else:
            _classify_token(
                tok,
                item_ports=None,
                from_preset=False,
                has_preset_ports=False,
                prefer_direct_small_cidr=True,
            )

    for p_tuple, nets in v4_nets_by_ports.items():
        # Collapse raw CIDRs first (e.g. 264k zone CIDRs -> ~128 blocks) before subtracting bogons
        collapsed_raw = list(ipaddress.collapse_addresses(nets))
        filtered_v4: list[ipaddress.IPv4Network] = []
        for c_net in collapsed_raw:
            pub_nets, err_reason = _filter_public_cidrs(
                c_net, allow_private_ips=effective_allow_private
            )
            if err_reason:
                if len(collapsed_raw) <= 32:
                    plan.rejected_targets.append({"spec": str(c_net), "reason": err_reason})
                continue
            for pn in pub_nets:
                if isinstance(pn, ipaddress.IPv4Network):
                    filtered_v4.append(pn)
        pool = _build_v4_pool(filtered_v4, p_tuple)
        if pool is not None:
            plan.v4_pools.append(pool)

    for p_tuple, v6_nets in v6_nets_by_ports.items():
        if v6_nets:
            est_v6 = sum(_estimate_v6_net_hosts(n) for n in v6_nets)
            plan.v6_pools.append(_V6Pool(ports=p_tuple, nets=v6_nets, estimated_hosts=est_v6))

    # Compute fast planned hosts/endpoints estimate
    direct_hosts_est = 0
    direct_eps_est = 0
    for d_tok, d_ports, _, has_p_ports in plan.direct_items:
        p_cnt = len(d_ports or default_ports)
        if "/" in d_tok and not d_tok.startswith(("http://", "https://")):
            try:
                net = ipaddress.ip_network(d_tok, strict=False)
                h_cnt = net.num_addresses if net.prefixlen >= 31 else max(1, net.num_addresses - 2)
                direct_hosts_est += h_cnt
                direct_eps_est += h_cnt * p_cnt
                continue
            except ValueError:
                pass
        bounds = _parse_ip_range_bounds(d_tok)
        if bounds is not None:
            direct_hosts_est += bounds[2]
            direct_eps_est += bounds[2] * p_cnt
        else:
            direct_hosts_est += 1
            if d_tok.startswith(("http://", "https://")):
                direct_eps_est += 1
            elif not explicit_ports_supplied and not has_p_ports and not d_tok.endswith("]"):
                direct_eps_est += p_cnt
            else:
                direct_eps_est += p_cnt

    v4_hosts_est = sum(pool.total_hosts for pool in plan.v4_pools)
    v4_eps_est = sum(pool.total_hosts * len(pool.ports) for pool in plan.v4_pools)
    v6_hosts_est = sum(pool.estimated_hosts for pool in plan.v6_pools)
    v6_eps_est = sum(pool.estimated_hosts * len(pool.ports) for pool in plan.v6_pools)

    total_hosts_est = direct_hosts_est + v4_hosts_est + v6_hosts_est
    total_eps_est = direct_eps_est + v4_eps_est + v6_eps_est

    if host_cap is not None and total_hosts_est > host_cap:
        avg_ports = max(1, len(default_ports))
        plan.planned_hosts_estimate = host_cap
        plan.planned_endpoints_count = min(_MAX_SQLITE_INT64, max(host_cap, host_cap * avg_ports))
    else:
        plan.planned_hosts_estimate = total_hosts_est
        plan.planned_endpoints_count = min(_MAX_SQLITE_INT64, total_eps_est)

    return plan


def iter_indexed_target_endpoints(
    plan: TargetStreamPlan,
    *,
    start_index: int = 0,
) -> Iterator[tuple[int, SpiderEndpoint]]:
    """Stream `(seq_index, SpiderEndpoint)` pairs from `TargetStreamPlan` with O(1) seek support."""
    host_cap = plan.host_cap
    effective_allow_private = plan.allow_private_ips
    default_ports = plan.default_ports
    explicit_ports_supplied = plan.explicit_ports_supplied
    start_idx = max(0, int(start_index))

    seen_direct_hosts: set[str] = set()
    seen_direct_endpoints: set[tuple[str, int, str, str]] = set()
    hosts_emitted = 0
    seq_idx = 0

    def _emit_direct_host(
        *,
        host_key: str,
        ip_str: str,
        ports_list: list[int],
        scheme_override: str | None = None,
        hostname: str = "",
        cidr: str = "",
        seed_url: str | None = None,
        is_explicit_single: bool = False,
    ) -> Iterator[tuple[int, SpiderEndpoint]]:
        nonlocal hosts_emitted, seq_idx
        if host_key not in seen_direct_hosts:
            if host_cap is not None and hosts_emitted >= host_cap:
                plan.truncated = True
                return
            seen_direct_hosts.add(host_key)
            hosts_emitted += 1
        for p in ports_list:
            ep_key = (ip_str, p, hostname.lower(), seed_url or "")
            if ep_key in seen_direct_endpoints:
                continue
            seen_direct_endpoints.add(ep_key)
            cur_idx = seq_idx
            seq_idx += 1
            if cur_idx >= start_idx:
                yield cur_idx, SpiderEndpoint(
                    ip_address=ip_str,
                    port=p,
                    scheme=_preferred_scheme(p, scheme_override),
                    hostname=hostname.lower(),
                    cidr_subnet=cidr or (ip_to_cidr_subnet(ip_str) if ip_str else ""),
                    seed_url=seed_url,
                    is_explicit_single=is_explicit_single,
                )

    # Phase 1: Direct / Curated targets
    for tok, item_ports, from_preset, has_preset_ports in plan.direct_items:
        if host_cap is not None and hosts_emitted >= host_cap:
            plan.truncated = True
            break
        active_ports = item_ports or default_ports

        # 1. Full URL
        if tok.startswith(("http://", "https://")):
            try:
                split = urlsplit(tok)
                host = (split.hostname or "").lower().strip("[]")
                scheme = split.scheme.lower()
                port = split.port or (443 if scheme == "https" else 80)
            except ValueError as exc:
                plan.rejected_targets.append({"spec": tok, "reason": f"invalid URL ({exc})"})
                continue
            if not host:
                plan.rejected_targets.append({"spec": tok, "reason": "missing host in URL"})
                continue
            try:
                ip_obj = ipaddress.ip_address(host)
                reason = is_disallowed_ip(ip_obj, allow_private_ips=effective_allow_private)
                if reason:
                    plan.rejected_targets.append({"spec": tok, "reason": f"blocked IP ({reason})"})
                    continue
                yield from _emit_direct_host(
                    host_key=str(ip_obj),
                    ip_str=str(ip_obj),
                    ports_list=[port],
                    scheme_override=scheme,
                    seed_url=tok,
                    is_explicit_single=True,
                )
            except ValueError:
                if host == "localhost" and not effective_allow_private:
                    plan.rejected_targets.append({"spec": tok, "reason": "blocked IP (loopback localhost)"})
                    continue
                yield from _emit_direct_host(
                    host_key=host,
                    ip_str="",
                    ports_list=[port],
                    scheme_override=scheme,
                    hostname=host,
                    seed_url=tok,
                    is_explicit_single=True,
                )
            if not from_preset:
                plan.normalized_ranges.append(tok)
            continue

        # 2. Small direct CIDR
        if "/" in tok:
            net = ipaddress.ip_network(tok, strict=False)
            hosts_iter = (
                [net.network_address]
                if net.num_addresses == 1
                else (list(net) if net.num_addresses == 2 else net.hosts())
            )
            cidr_str = str(net)
            for ip_obj in hosts_iter:
                if host_cap is not None and hosts_emitted >= host_cap and str(ip_obj) not in seen_direct_hosts:
                    plan.truncated = True
                    break
                if is_disallowed_ip(ip_obj, allow_private_ips=effective_allow_private):
                    continue
                ip_str = str(ip_obj)
                yield from _emit_direct_host(
                    host_key=ip_str,
                    ip_str=ip_str,
                    ports_list=active_ports,
                    cidr=cidr_str,
                )
            continue

        # 3. Hyphenated IP range (small <= 4096)
        bounds = _parse_ip_range_bounds(tok)
        if bounds is not None:
            start_ip, _end_ip, count = bounds
            start_int = int(start_ip)
            for offset in range(count):
                if host_cap is not None and hosts_emitted >= host_cap:
                    plan.truncated = True
                    break
                ip_obj = (
                    ipaddress.IPv4Address(start_int + offset)
                    if start_ip.version == 4
                    else ipaddress.IPv6Address(start_int + offset)
                )
                reason = is_disallowed_ip(ip_obj, allow_private_ips=effective_allow_private)
                if reason:
                    plan.rejected_targets.append({"spec": str(ip_obj), "reason": f"blocked IP ({reason})"})
                    continue
                ip_str = str(ip_obj)
                yield from _emit_direct_host(
                    host_key=ip_str,
                    ip_str=ip_str,
                    ports_list=active_ports,
                )
            continue

        # 4. Bracketed IPv6[:port], bare IP, IP:port, or hostname[:port]
        explicit_port: int | None = None
        host_token = tok
        m_v6 = _BRACKETED_V6_PORT_RE.match(tok)
        if m_v6:
            host_token = m_v6.group(1)
            if m_v6.group(2):
                explicit_port = int(m_v6.group(2))
        else:
            m_hp = _HOST_PORT_RE.match(tok)
            if m_hp:
                host_token = m_hp.group(1)
                explicit_port = int(m_hp.group(2))

        if explicit_port is not None and not (1 <= explicit_port <= 65535):
            plan.rejected_targets.append({"spec": tok, "reason": f"invalid port {explicit_port}"})
            continue

        try:
            ip_obj = ipaddress.ip_address(host_token.strip("[]"))
        except ValueError:
            ip_obj = None

        if ip_obj is not None:
            reason = is_disallowed_ip(ip_obj, allow_private_ips=effective_allow_private)
            if reason:
                plan.rejected_targets.append({"spec": tok, "reason": f"blocked IP ({reason})"})
                continue
            ip_str = str(ip_obj)
            target_ports = [explicit_port] if explicit_port is not None else active_ports
            yield from _emit_direct_host(
                host_key=ip_str,
                ip_str=ip_str,
                ports_list=target_ports,
                is_explicit_single=True,
            )
            if not from_preset:
                plan.normalized_ranges.append(tok)
            continue

        clean_host = host_token.lower().strip(".")
        if clean_host == "localhost" or (
            _DNS_HOST_RE.match(clean_host) and not clean_host.endswith(_PRESET_FILE_EXTS)
        ):
            if clean_host == "localhost" and not effective_allow_private:
                plan.rejected_targets.append({"spec": tok, "reason": "blocked IP (loopback localhost)"})
                continue
            target_ports = (
                [explicit_port]
                if explicit_port is not None
                else (
                    default_ports
                    if explicit_ports_supplied
                    else (item_ports if (item_ports is not None and has_preset_ports) else [443, 80])
                )
            )
            yield from _emit_direct_host(
                host_key=clean_host,
                ip_str="127.0.0.1" if clean_host == "localhost" else "",
                ports_list=target_ports,
                hostname=clean_host,
                is_explicit_single=True,
            )
            if not from_preset:
                plan.normalized_ranges.append(tok)
            continue

        plan.rejected_targets.append({"spec": tok, "reason": "unrecognized target format"})

    # Phase 2: Interleaved O(1)-memory bulk IPv4 (Feistel-permuted) & IPv6 streams
    v4_idx = 0
    v6_idx = 0

    if start_idx > seq_idx and not seen_direct_hosts and not plan.v6_pools and plan.v4_pools:
        if len(plan.v4_pools) == 1:
            pool = plan.v4_pools[0]
            p_len = len(pool.ports)
            rem_eps = start_idx - seq_idx
            avail_hosts = pool.total_hosts
            if host_cap is not None:
                avail_hosts = min(avail_hosts, max(0, host_cap - hosts_emitted))
            skip_hosts = min(avail_hosts, rem_eps // p_len)
            hosts_emitted += skip_hosts
            seq_idx += skip_hosts * p_len
            v4_iters: list[tuple[Iterator[tuple[str, str]], tuple[int, ...]]] = (
                [(_iter_v4_pool_hosts(pool, start_offset=skip_hosts), pool.ports)]
                if skip_hosts < pool.total_hosts
                else []
            )
        else:
            pool_states: list[list[Any]] = [[pool, 0] for pool in plan.v4_pools]
            while pool_states and seq_idx < start_idx and (host_cap is None or hosts_emitted < host_cap):
                if v4_idx == 0:
                    min_rem = min(st[0].total_hosts - st[1] for st in pool_states)
                    round_eps = sum(len(st[0].ports) for st in pool_states)
                    m = len(pool_states)
                    if min_rem > 1 and round_eps > 0:
                        max_rounds = min(min_rem - 1, (start_idx - seq_idx) // round_eps)
                        if host_cap is not None:
                            max_rounds = min(max_rounds, max(0, host_cap - hosts_emitted) // m)
                        if max_rounds > 0:
                            for st in pool_states:
                                st[1] += max_rounds
                            hosts_emitted += max_rounds * m
                            seq_idx += max_rounds * round_eps
                            continue
                pos = v4_idx % len(pool_states)
                st = pool_states[pos]
                p_obj = st[0]
                if st[1] >= p_obj.total_hosts:
                    pool_states.pop(pos)
                    if pool_states:
                        v4_idx = pos % len(pool_states)
                    continue
                if seq_idx + len(p_obj.ports) > start_idx:
                    break
                st[1] += 1
                hosts_emitted += 1
                seq_idx += len(p_obj.ports)
                v4_idx = (pos + 1) % len(pool_states)
            v4_iters = [
                (_iter_v4_pool_hosts(st[0], start_offset=st[1]), st[0].ports)
                for st in pool_states
            ]
    else:
        v4_iters = [
            (_iter_v4_pool_hosts(pool), pool.ports) for pool in plan.v4_pools
        ]

    v6_iters: list[tuple[Iterator[tuple[str, str]], tuple[int, ...]]] = [
        (_iter_v6_pool_hosts(pool, allow_private_ips=effective_allow_private), pool.ports)
        for pool in plan.v6_pools
    ]

    def _next_from_pool(
        pool_list: list[tuple[Iterator[tuple[str, str]], tuple[int, ...]]],
        idx: int,
    ) -> tuple[str | None, str, tuple[int, ...], int]:
        while pool_list:
            pos = idx % len(pool_list)
            it, p_ports = pool_list[pos]
            try:
                ip_str, cidr_str = next(it)
                return ip_str, cidr_str, p_ports, (pos + 1) % len(pool_list)
            except StopIteration:
                pool_list.pop(pos)
                if pool_list:
                    idx = pos % len(pool_list)
        return None, "", (), 0

    while (v4_iters or v6_iters) and (host_cap is None or hosts_emitted < host_cap):
        # Emit up to 16 IPv4 hosts per 1 IPv6 host so IPv4 & IPv6 progress concurrently
        v4_burst = 16 if v6_iters else 64
        for _ in range(v4_burst):
            if not v4_iters:
                break
            if host_cap is not None and hosts_emitted >= host_cap:
                plan.truncated = True
                break
            ip_str, cidr_str, p_ports, v4_idx = _next_from_pool(v4_iters, v4_idx)
            if ip_str is None:
                break
            if ip_str in seen_direct_hosts:
                continue
            hosts_emitted += 1
            for p in p_ports:
                cur_idx = seq_idx
                seq_idx += 1
                if cur_idx >= start_idx:
                    yield cur_idx, SpiderEndpoint(
                        ip_address=ip_str,
                        port=p,
                        scheme=_preferred_scheme(p),
                        cidr_subnet=cidr_str,
                    )

        if v6_iters:
            if host_cap is not None and hosts_emitted >= host_cap:
                plan.truncated = True
                break
            ip_str, cidr_str, p_ports, v6_idx = _next_from_pool(v6_iters, v6_idx)
            if ip_str is not None and ip_str not in seen_direct_hosts:
                hosts_emitted += 1
                for p in p_ports:
                    cur_idx = seq_idx
                    seq_idx += 1
                    if cur_idx >= start_idx:
                        yield cur_idx, SpiderEndpoint(
                            ip_address=ip_str,
                            port=p,
                            scheme=_preferred_scheme(p),
                            cidr_subnet=cidr_str,
                        )

    if (v4_iters or v6_iters) and host_cap is not None and hosts_emitted >= host_cap:
        plan.truncated = True

    if plan.truncated and host_cap is not None:
        if not any(r.get("spec") == "host_cap" for r in plan.rejected_targets):
            plan.rejected_targets.append(
                {"spec": "host_cap", "reason": f"truncated expansion at max_hosts={host_cap}"}
            )
    plan.unique_hosts_emitted = hosts_emitted


def iter_target_endpoints(plan: TargetStreamPlan) -> Iterator[SpiderEndpoint]:
    """Stream `SpiderEndpoint` instances from `TargetStreamPlan` with bounded memory."""
    for _idx, ep in iter_indexed_target_endpoints(plan, start_index=0):
        yield ep


def expand_target_specifications(
    specs: Sequence[str] | str,
    ports: Sequence[int] | str | None = None,
    *,
    allow_private_ips: bool | None = None,
    max_hosts: int | None = None,
    resolve_presets: bool = True,
    presets_dir: Path | None = None,
    sources_dir: Path | None = None,
) -> TargetExpansionResult:
    """Expand CIDRs, IP ranges, IP:port, URLs, hostnames, and `preset:*` into probe endpoints."""
    plan = plan_target_specifications(
        specs,
        ports=ports,
        allow_private_ips=allow_private_ips,
        max_hosts=max_hosts,
        resolve_presets=resolve_presets,
        presets_dir=presets_dir,
        sources_dir=sources_dir,
    )
    endpoints = list(iter_target_endpoints(plan))
    return TargetExpansionResult(
        endpoints=endpoints,
        rejected_targets=list(plan.rejected_targets),
        normalized_ranges=list(dict.fromkeys(plan.normalized_ranges)),
        unique_hosts_count=plan.unique_hosts_emitted,
        truncated=plan.truncated,
    )
