"""File-based target presets loaded dynamically from the workspace `presets/` directory."""

from __future__ import annotations

import json
import re
import threading
from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sentinal_wiki_spider.config import settings

SUPPORTED_PRESET_EXTENSIONS: tuple[str, ...] = (
    ".txt",
    ".zone",
    ".list",
    ".cidr",
    ".ips",
    ".preset",
    ".json",
)

_META_LINE_RE = re.compile(
    r"^#\s*(label|name|description|desc|ports|category)\s*:\s*(.+)$",
    re.IGNORECASE,
)
_INLINE_COMMENT_RE = re.compile(r"\s+#.*$")

_META_CACHE_LOCK = threading.Lock()
_META_CACHE: dict[tuple[str, int, int, str], tuple[str, str, list[int], str, int, list[str]]] = {}


@dataclass(frozen=True, slots=True)
class WikiPreset:
    """Target preset parsed from a file inside the configured `presets/` directory."""

    preset_id: str
    label: str
    description: str
    ranges: list[str]
    ports: list[int]
    category: str = "preset"
    group: str = ""
    relative_path: str = ""
    file_size_bytes: int = 0
    target_count: int = 0
    sample_ranges: list[str] = field(default_factory=list)


def _resolve_presets_root(presets_dir: Path | None = None) -> Path:
    return Path(presets_dir) if presets_dir is not None else Path(settings.presets_dir)


def _is_preset_file(path: Path) -> bool:
    if not path.is_file():
        return False
    name_lower = path.name.lower()
    return any(name_lower.endswith(ext) for ext in SUPPORTED_PRESET_EXTENSIONS)


def _strip_preset_extension(filename: str) -> str:
    lower = filename.lower()
    for ext in SUPPORTED_PRESET_EXTENSIONS:
        if lower.endswith(ext):
            stem = filename[: -len(ext)]
            return stem if stem else filename
    return filename


def _parse_ports_value(raw: Any) -> list[int]:
    if raw is None:
        return []
    items = raw if isinstance(raw, (list, tuple)) else re.split(r"[,\s]+", str(raw).strip())
    valid: list[int] = []
    seen: set[int] = set()
    for item in items:
        s = str(item).strip()
        if not s:
            continue
        try:
            port = int(s)
        except ValueError:
            continue
        if 1 <= port <= 65535 and port not in seen:
            seen.add(port)
            valid.append(port)
    return valid


@dataclass(frozen=True, slots=True)
class _DiscoveredPresetFile:
    path: Path
    rel_posix: str
    group: str
    slug: str
    preset_id: str
    aliases: tuple[str, ...]


def _discover_preset_files(root: Path) -> list[_DiscoveredPresetFile]:
    if not root.is_dir():
        return []
    root_resolved = root.resolve()
    candidates: list[tuple[Path, str, str, str]] = []
    for path in root.rglob("*"):
        if not _is_preset_file(path):
            continue
        try:
            resolved = path.resolve()
            if not resolved.is_relative_to(root_resolved):
                continue
        except OSError:
            continue
        rel_posix = path.relative_to(root).as_posix()
        parent_posix = path.parent.relative_to(root).as_posix()
        group = "" if parent_posix == "." else parent_posix
        base_name = _strip_preset_extension(path.name)
        base_slug = f"{group}/{base_name}" if group else base_name
        candidates.append((path, rel_posix, group, base_slug))

    slug_counts = Counter(base_slug.lower() for _, _, _, base_slug in candidates)
    discovered: list[_DiscoveredPresetFile] = []
    for path, rel_posix, group, base_slug in candidates:
        collides = slug_counts[base_slug.lower()] > 1
        slug = rel_posix if collides else base_slug
        preset_id = f"preset:{slug}"
        aliases = [
            preset_id.lower(),
            slug.lower(),
            f"preset:{rel_posix}".lower(),
            rel_posix.lower(),
            f"presets/{rel_posix}".lower(),
            f"preset:presets/{rel_posix}".lower(),
        ]
        discovered.append(
            _DiscoveredPresetFile(
                path=path,
                rel_posix=rel_posix,
                group=group,
                slug=slug,
                preset_id=preset_id,
                aliases=tuple(dict.fromkeys(aliases)),
            )
        )
    return discovered


def _parse_json_preset(
    raw_text: str,
) -> tuple[str, str, list[int], str, list[str]]:
    data = json.loads(raw_text)
    meta_label = ""
    meta_desc = ""
    meta_ports: list[int] = []
    meta_cat = ""
    raw_items: list[str] = []

    if isinstance(data, list):
        raw_items = [str(x).strip() for x in data if str(x).strip()]
    elif isinstance(data, dict):
        meta_label = str(data.get("label") or data.get("name") or "").strip()
        meta_desc = str(data.get("description") or data.get("desc") or "").strip()
        meta_ports = _parse_ports_value(data.get("ports"))
        meta_cat = str(data.get("category") or "").strip()
        raw_seq = data.get("ranges") if data.get("ranges") is not None else data.get("targets")
        if isinstance(raw_seq, list):
            raw_items = [str(x).strip() for x in raw_seq if str(x).strip()]
    else:
        raise ValueError("JSON preset must be an object or array of target strings")

    deduped: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        if item not in seen:
            seen.add(item)
            deduped.append(item)
    return meta_label, meta_desc, meta_ports, meta_cat, deduped


def _parse_text_preset_lines(
    raw_text: str,
    *,
    collect_all_ranges: bool,
) -> tuple[str, str, list[int], str, int, list[str], list[str]]:
    meta_label = ""
    meta_desc = ""
    meta_ports: list[int] = []
    meta_cat = ""
    seen: set[str] = set()
    ranges: list[str] = []
    samples: list[str] = []

    for idx, raw_line in enumerate(raw_text.splitlines()):
        line = raw_line.lstrip("\ufeff").strip() if idx == 0 else raw_line.strip()
        if not line:
            continue
        if line.startswith("#"):
            m = _META_LINE_RE.match(line)
            if m:
                key = m.group(1).lower()
                val = m.group(2).strip()
                if key in ("label", "name") and not meta_label:
                    meta_label = val
                elif key in ("description", "desc") and not meta_desc:
                    meta_desc = val
                elif key == "ports" and not meta_ports:
                    meta_ports = _parse_ports_value(val)
                elif key == "category" and not meta_cat:
                    meta_cat = val
            continue

        cleaned = _INLINE_COMMENT_RE.sub("", line).strip()
        if not cleaned:
            continue
        for token in re.split(r"[,\s]+", cleaned):
            tok = token.strip()
            if not tok or tok in seen:
                continue
            seen.add(tok)
            if len(samples) < 5:
                samples.append(tok)
            if collect_all_ranges:
                ranges.append(tok)

    return meta_label, meta_desc, meta_ports, meta_cat, len(seen), samples, ranges


def _build_preset_from_file(
    entry: _DiscoveredPresetFile,
    *,
    include_ranges: bool,
) -> WikiPreset:
    stat = entry.path.stat()
    size_bytes = int(stat.st_size)
    mtime_ns = int(stat.st_mtime_ns)
    resolved_str = str(entry.path.resolve())
    cache_key = (resolved_str, mtime_ns, size_bytes, entry.preset_id)

    if not include_ranges and size_bytes > 65536:
        with _META_CACHE_LOCK:
            cached = _META_CACHE.get(cache_key)
        if cached is not None:
            label, description, ports, category, target_count, samples = cached
            return WikiPreset(
                preset_id=entry.preset_id,
                label=label,
                description=description,
                ranges=[],
                ports=list(ports),
                category=category,
                group=entry.group,
                relative_path=entry.rel_posix,
                file_size_bytes=size_bytes,
                target_count=target_count,
                sample_ranges=list(samples),
            )

    raw_text = entry.path.read_text(encoding="utf-8", errors="replace")
    fallback_label = _strip_preset_extension(entry.path.name)
    default_cat = entry.group.split("/", 1)[0] if entry.group else "custom"

    if entry.path.name.lower().endswith(".json"):
        try:
            meta_label, meta_desc, meta_ports, meta_cat, deduped = _parse_json_preset(raw_text)
            target_count = len(deduped)
            samples = deduped[:5]
            ranges = deduped if include_ranges else []
        except Exception as exc:
            meta_label = ""
            meta_desc = f"Invalid JSON preset ({exc})"
            meta_ports = []
            meta_cat = ""
            target_count = 0
            samples = []
            ranges = []
    else:
        meta_label, meta_desc, meta_ports, meta_cat, target_count, samples, ranges = (
            _parse_text_preset_lines(raw_text, collect_all_ranges=include_ranges)
        )

    label = meta_label or fallback_label
    category = meta_cat or default_cat
    description = meta_desc or (
        f"Preset file presets/{entry.rel_posix} ({target_count:,} unique target(s))"
    )

    if not include_ranges and size_bytes > 65536:
        with _META_CACHE_LOCK:
            if len(_META_CACHE) > 2048:
                _META_CACHE.clear()
            _META_CACHE[cache_key] = (
                label,
                description,
                list(meta_ports),
                category,
                target_count,
                list(samples),
            )

    return WikiPreset(
        preset_id=entry.preset_id,
        label=label,
        description=description,
        ranges=ranges,
        ports=meta_ports,
        category=category,
        group=entry.group,
        relative_path=entry.rel_posix,
        file_size_bytes=size_bytes,
        target_count=target_count,
        sample_ranges=samples,
    )


def get_wiki_presets(
    presets_dir: Path | None = None,
    *,
    include_ranges: bool = True,
    group: str | None = None,
    query: str | None = None,
) -> list[WikiPreset]:
    """Discover and return target presets from `presets/` on disk."""
    root = _resolve_presets_root(presets_dir)
    entries = _discover_preset_files(root)

    group_filter: str | None = None
    if group is not None:
        g_norm = group.strip().lower()
        if g_norm not in ("all", "*"):
            group_filter = "" if g_norm in ("", "root", "__root__") else g_norm

    q_norm = (query or "").strip().lower()

    results: list[WikiPreset] = []
    for entry in entries:
        if group_filter is not None and entry.group.lower() != group_filter:
            continue
        preset = _build_preset_from_file(entry, include_ranges=include_ranges)
        if q_norm:
            haystack = " ".join(
                (
                    preset.preset_id,
                    preset.label,
                    preset.description,
                    preset.relative_path,
                    preset.group,
                    preset.category,
                )
            ).lower()
            if q_norm not in haystack:
                continue
        results.append(preset)

    results.sort(
        key=lambda p: (
            0 if not p.group else 1,
            p.group.lower(),
            p.label.lower(),
            p.preset_id.lower(),
        )
    )
    return results


def _normalize_preset_needle(preset_spec: str) -> tuple[str, str, str] | None:
    """Normalize a preset token (`preset:foo`, `@foo.txt`, `presets/foo.txt`, `./presets/foo.txt`, or `/.../presets/foo.txt`)."""
    raw = (preset_spec or "").strip().replace("\\", "/")
    if not raw:
        return None
    if ".." in raw.split("/"):
        return None
    needle = raw.lower()
    if needle.startswith("preset:"):
        needle_bare = needle[len("preset:") :].strip()
    elif needle.startswith("@"):
        needle_bare = needle[1:].strip()
    else:
        needle_bare = needle
    while needle_bare.startswith("./"):
        needle_bare = needle_bare[2:]
    if needle_bare.startswith("presets/"):
        needle_bare = needle_bare[len("presets/") :].strip()
    elif "/presets/" in needle_bare:
        idx = needle_bare.rfind("/presets/")
        needle_bare = needle_bare[idx + len("/presets/") :].strip()
    needle_bare = needle_bare.strip("/")
    if not needle_bare:
        return None
    needle_prefixed = f"preset:{needle_bare}"
    return needle, needle_bare, needle_prefixed


def is_wildcard_preset_spec(preset_spec: str) -> bool:
    """Return True when `preset_spec` selects all presets (`preset:all` / `preset:*`) or a folder (`preset:ipv4/*`)."""
    norm = _normalize_preset_needle(preset_spec)
    if norm is None:
        return False
    _, needle_bare, _ = norm
    return needle_bare in ("all", "all-presets", "*") or needle_bare.endswith("/*")


def get_wiki_preset(
    preset_spec: str,
    presets_dir: Path | None = None,
    *,
    include_ranges: bool = True,
) -> WikiPreset | None:
    """Resolve a single preset specification (e.g. `preset:ipv4/de`, `./presets/foo.txt`, or direct preset path)."""
    norm = _normalize_preset_needle(preset_spec)
    if norm is None:
        return None
    needle, needle_bare, needle_prefixed = norm

    root = _resolve_presets_root(presets_dir)
    entries = _discover_preset_files(root)
    for entry in entries:
        if needle in entry.aliases or needle_bare in entry.aliases or needle_prefixed in entry.aliases:
            return _build_preset_from_file(entry, include_ranges=include_ranges)

    # Fallback: resolve direct file path pointing to a file inside the configured presets root
    raw_stripped = (preset_spec or "").strip()
    if raw_stripped and ".." not in raw_stripped.replace("\\", "/").split("/"):
        try:
            cand_path = Path(raw_stripped)
            if cand_path.is_file():
                cand_resolved = cand_path.resolve()
                root_resolved = root.resolve()
                if cand_resolved.is_relative_to(root_resolved):
                    for entry in entries:
                        if entry.path.resolve() == cand_resolved:
                            return _build_preset_from_file(entry, include_ranges=include_ranges)
        except OSError:
            pass
    return None


def resolve_matching_presets(
    preset_spec: str,
    presets_dir: Path | None = None,
    *,
    include_ranges: bool = False,
) -> list[WikiPreset]:
    """Resolve a single preset (`preset:ipv4/de`) or wildcard (`preset:all`, `preset:ipv4/*`) to matching presets."""
    norm = _normalize_preset_needle(preset_spec)
    if norm is None:
        return []
    _, needle_bare, _ = norm

    if needle_bare in ("all", "all-presets", "*"):
        return get_wiki_presets(presets_dir=presets_dir, include_ranges=include_ranges)

    if needle_bare.endswith("/*"):
        grp_raw = needle_bare[:-2].strip("/")
        if grp_raw in ("", "root", "__root__"):
            return get_wiki_presets(presets_dir=presets_dir, include_ranges=include_ranges, group="root")
        all_p = get_wiki_presets(presets_dir=presets_dir, include_ranges=include_ranges)
        return [
            p
            for p in all_p
            if p.group.lower() == grp_raw or p.group.lower().startswith(f"{grp_raw}/")
        ]

    single = get_wiki_preset(preset_spec, presets_dir=presets_dir, include_ranges=include_ranges)
    return [single] if single is not None else []


def iter_preset_target_tokens(
    preset: WikiPreset | str,
    presets_dir: Path | None = None,
) -> Iterator[str]:
    """Stream unique target tokens from one `WikiPreset` or a `preset:*` spec."""
    if isinstance(preset, str):
        seen_all: set[str] = set()
        for matched in resolve_matching_presets(preset, presets_dir=presets_dir, include_ranges=False):
            for tok in iter_preset_target_tokens(matched, presets_dir=presets_dir):
                if tok not in seen_all:
                    seen_all.add(tok)
                    yield tok
        return
    if preset.ranges:
        yield from preset.ranges
        return
    if not preset.relative_path:
        return
    root = _resolve_presets_root(presets_dir)
    path = root / preset.relative_path
    if not path.is_file():
        return
    raw_text = path.read_text(encoding="utf-8", errors="replace")
    if path.name.lower().endswith(".json"):
        try:
            _, _, _, _, deduped = _parse_json_preset(raw_text)
            yield from deduped
        except Exception:
            return
        return
    seen: set[str] = set()
    for idx, raw_line in enumerate(raw_text.splitlines()):
        line = raw_line.lstrip("\ufeff").strip() if idx == 0 else raw_line.strip()
        if not line or line.startswith("#"):
            continue
        cleaned = _INLINE_COMMENT_RE.sub("", line).strip()
        if not cleaned:
            continue
        for token in re.split(r"[,\s]+", cleaned):
            tok = token.strip()
            if tok and tok not in seen:
                seen.add(tok)
                yield tok


def resolve_preset_targets(
    preset_spec: str,
    presets_dir: Path | None = None,
    *,
    sources_dir: Path | None = None,  # noqa: ARG001 - kept for backward call compatibility
) -> tuple[list[str], list[int]]:
    """Resolve `preset:<id>` (or wildcard `preset:all` / `preset:ipv4/*`) into `(ranges, ports)`."""
    matched = resolve_matching_presets(preset_spec, presets_dir=presets_dir, include_ranges=True)
    if not matched:
        return [], []
    if len(matched) == 1:
        return matched[0].ranges, matched[0].ports
    combined_ranges: list[str] = []
    seen_ranges: set[str] = set()
    combined_ports: list[int] = []
    seen_ports: set[int] = set()
    for p in matched:
        for r in p.ranges:
            if r not in seen_ranges:
                seen_ranges.add(r)
                combined_ranges.append(r)
        for port in p.ports:
            if port not in seen_ports:
                seen_ports.add(port)
                combined_ports.append(port)
    return combined_ranges, combined_ports


def summarize_preset_groups(presets: Sequence[WikiPreset]) -> list[dict[str, Any]]:
    """Return sorted folder/group counts for UI and API filter dropdowns."""
    counts: Counter[str] = Counter()
    for p in presets:
        counts[p.group] += 1
    groups: list[dict[str, Any]] = []
    for grp in sorted(counts.keys(), key=lambda g: (0 if not g else 1, g.lower())):
        groups.append(
            {
                "group": grp,
                "value": "__root__" if not grp else grp,
                "label": "presets/ (root)" if not grp else grp,
                "count": counts[grp],
            }
        )
    return groups


def serialize_wiki_preset(
    preset: WikiPreset,
    *,
    include_ranges: bool = False,
) -> dict[str, Any]:
    """Serialize a `WikiPreset` into JSON-friendly API dictionary."""
    return {
        "preset_id": preset.preset_id,
        "label": preset.label,
        "description": preset.description,
        "ports": list(preset.ports),
        "category": preset.category,
        "group": preset.group,
        "relative_path": preset.relative_path,
        "file_size_bytes": preset.file_size_bytes,
        "target_count": preset.target_count,
        "sample_ranges": list(preset.sample_ranges),
        "ranges": list(preset.ranges) if include_ranges else [],
    }
