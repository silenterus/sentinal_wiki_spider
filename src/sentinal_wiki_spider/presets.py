"""File-based Pass 2 wiki target presets loaded dynamically from the workspace `presets/` directory."""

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
from sentinal_wiki_spider.forensics.target_ingestor import (
    _coerce_dict_to_handoff_record,
    _record_from_plain_url,
    _reject_json_constant,
    parse_handoff_payload,
    validate_and_normalize_http_url,
)
from sentinal_wiki_spider.handoff_models import DiscoveredWikiTargetRecord

SUPPORTED_PRESET_EXTENSIONS: tuple[str, ...] = (
    ".txt",
    ".urls",
    ".url",
    ".list",
    ".preset",
    ".json",
    ".jsonl",
    ".ndjson",
    ".csv",
    ".zone",
    ".cidr",
    ".ips",
)

_KNOWN_WIKI_ENGINES: frozenset[str] = frozenset(
    {
        "usemod_prowiki",
        "oddmuse",
        "mediawiki",
        "dokuwiki",
        "pmwiki",
        "moinmoin",
    }
)

_META_LINE_RE = re.compile(
    r"^#\s*(label|name|description|desc|ports|category|generated_by)\s*:\s*(.+)$",
    re.IGNORECASE,
)
_INLINE_COMMENT_RE = re.compile(r"(?<!\s)\s+#.*$")

_META_CACHE_LOCK = threading.Lock()
_META_CACHE: dict[
    tuple[str, int, int, str],
    tuple[str, str, list[int], str, str, int, list[str]],
] = {}


@dataclass(frozen=True, slots=True)
class WikiPreset:
    """Pass 2 wiki target preset discovered from a file inside the configured `presets/` directory."""

    preset_id: str
    label: str
    description: str
    urls: list[str]
    ports: list[int] = field(default_factory=list)
    category: str = "preset"
    generated_by: str = ""
    group: str = ""
    relative_path: str = ""
    file_size_bytes: int = 0
    target_count: int = 0
    sample_urls: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class _DiscoveredPresetFile:
    path: Path
    rel_posix: str
    group: str
    slug: str
    preset_id: str
    aliases: tuple[str, ...]


def _resolve_presets_root(presets_dir: Path | None = None) -> Path:
    return Path(presets_dir) if presets_dir is not None else Path(settings.presets_dir)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _is_preset_file(path: Path) -> bool:
    if not path.is_file() or path.name.startswith("."):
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


def _humanize_stem(stem: str) -> str:
    parts = [tok for tok in re.split(r"[_-]+", stem.strip()) if tok]
    if not parts:
        return stem
    return " ".join(tok.capitalize() if tok.islower() else tok for tok in parts)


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
        rel_parts = path.relative_to(root).parts
        if any(part.startswith(".") for part in rel_parts):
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


def _apply_category_engine_hint(
    records: list[DiscoveredWikiTargetRecord],
    category: str,
) -> list[DiscoveredWikiTargetRecord]:
    cat_low = (category or "").strip().lower()
    if cat_low not in _KNOWN_WIKI_ENGINES:
        return records
    updated: list[DiscoveredWikiTargetRecord] = []
    for rec in records:
        if rec.is_wiki and (rec.wiki_engine or "generic_wiki").lower() in ("", "generic_wiki"):
            updated.append(rec.model_copy(update={"wiki_engine": cat_low}))
        else:
            updated.append(rec)
    return updated


def _parse_json_preset(
    raw_text: str,
) -> tuple[str, str, list[int], str, str, list[DiscoveredWikiTargetRecord]]:
    data = json.loads(raw_text, parse_constant=_reject_json_constant)
    meta_label = ""
    meta_desc = ""
    meta_ports: list[int] = []
    meta_cat = ""
    meta_gen = ""
    raw_seq: list[Any] = []

    if isinstance(data, list):
        raw_seq = data
    elif isinstance(data, dict):
        meta_label = str(data.get("label") or data.get("name") or "").strip()
        meta_desc = str(data.get("description") or data.get("desc") or "").strip()
        meta_ports = _parse_ports_value(data.get("ports"))
        meta_cat = str(data.get("category") or "").strip()
        meta_gen = str(data.get("generated_by") or data.get("source_service") or "").strip()
        found_seq: Any = None
        for key in ("targets", "wikis", "urls", "seed_urls", "ranges"):
            if isinstance(data.get(key), list):
                found_seq = data[key]
                break
        if found_seq is not None:
            raw_seq = found_seq
        elif any(k in data for k in ("candidate_url", "wiki_url", "url", "seed_url")):
            raw_seq = [data]
    else:
        raise ValueError("JSON preset must be an object or array of URLs/targets.")

    records: list[DiscoveredWikiTargetRecord] = []
    seen: set[str] = set()
    for item in raw_seq:
        rec: DiscoveredWikiTargetRecord | None = None
        if isinstance(item, dict):
            try:
                rec = _coerce_dict_to_handoff_record(item)
            except ValueError:
                rec = None
        elif isinstance(item, str):
            tok = item.strip()
            if tok.lower().startswith(("http://", "https://")):
                rec = _record_from_plain_url(tok)
        if rec is not None and rec.candidate_url not in seen:
            seen.add(rec.candidate_url)
            records.append(rec)

    records = _apply_category_engine_hint(records, meta_cat)
    return meta_label, meta_desc, meta_ports, meta_cat, meta_gen, records


def _parse_text_preset_lines(
    raw_text: str,
    *,
    collect_all_urls: bool,
) -> tuple[str, str, list[int], str, str, int, list[str], list[str]]:
    meta_label = ""
    meta_desc = ""
    meta_ports: list[int] = []
    meta_cat = ""
    meta_gen = ""
    seen: set[str] = set()
    urls: list[str] = []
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
                elif key == "generated_by" and not meta_gen:
                    meta_gen = val
            continue

        cleaned = _INLINE_COMMENT_RE.sub("", line).strip()
        if not cleaned:
            continue
        for token in re.split(r"[,\s]+", cleaned):
            tok = token.strip()
            if not tok or not tok.lower().startswith(("http://", "https://")):
                continue
            try:
                norm_url = validate_and_normalize_http_url(tok, canonicalize=True)
            except ValueError:
                continue
            if norm_url in seen:
                continue
            seen.add(norm_url)
            if len(samples) < 5:
                samples.append(norm_url)
            if collect_all_urls:
                urls.append(norm_url)

    return meta_label, meta_desc, meta_ports, meta_cat, meta_gen, len(seen), samples, urls


def _parse_structured_handoff_preset(
    raw_text: str,
    *,
    ext: str,
) -> tuple[str, str, list[int], str, str, list[DiscoveredWikiTargetRecord]]:
    hint = "jsonl" if ext in (".jsonl", ".ndjson") else "csv"
    records = parse_handoff_payload(raw_text, format_hint=hint)
    deduped: list[DiscoveredWikiTargetRecord] = []
    seen: set[str] = set()
    ports_seen: set[int] = set()
    ports: list[int] = []
    for rec in records:
        if rec.candidate_url in seen:
            continue
        seen.add(rec.candidate_url)
        deduped.append(rec)
        if 1 <= rec.port <= 65535 and rec.port not in ports_seen:
            ports_seen.add(rec.port)
            ports.append(rec.port)
    return "", "", ports, "handoff", "", deduped


def _load_records_from_preset_entry(entry: _DiscoveredPresetFile) -> list[DiscoveredWikiTargetRecord]:
    raw_text = entry.path.read_text(encoding="utf-8", errors="replace")
    lower_name = entry.path.name.lower()

    if lower_name.endswith(".json"):
        _, _, _, _, _, records = _parse_json_preset(raw_text)
        return records
    if lower_name.endswith((".jsonl", ".ndjson")):
        _, _, _, _, _, records = _parse_structured_handoff_preset(raw_text, ext=".jsonl")
        return records
    if lower_name.endswith(".csv"):
        _, _, _, _, _, records = _parse_structured_handoff_preset(raw_text, ext=".csv")
        return records

    _, _, _, meta_cat, _, _, _, urls = _parse_text_preset_lines(raw_text, collect_all_urls=True)
    records: list[DiscoveredWikiTargetRecord] = []
    for url in urls:
        rec = _record_from_plain_url(url)
        if rec is not None:
            records.append(rec)
    return _apply_category_engine_hint(records, meta_cat)


def _build_preset_from_file(
    entry: _DiscoveredPresetFile,
    *,
    include_targets: bool,
) -> WikiPreset:
    stat = entry.path.stat()
    size_bytes = int(stat.st_size)
    mtime_ns = int(stat.st_mtime_ns)
    resolved_str = str(entry.path.resolve())
    cache_key = (resolved_str, mtime_ns, size_bytes, entry.preset_id)

    if not include_targets and size_bytes > 65536:
        with _META_CACHE_LOCK:
            cached = _META_CACHE.get(cache_key)
        if cached is not None:
            label, description, ports, category, generated_by, target_count, samples = cached
            return WikiPreset(
                preset_id=entry.preset_id,
                label=label,
                description=description,
                urls=[],
                ports=list(ports),
                category=category,
                generated_by=generated_by,
                group=entry.group,
                relative_path=entry.rel_posix,
                file_size_bytes=size_bytes,
                target_count=target_count,
                sample_urls=list(samples),
            )

    raw_text = entry.path.read_text(encoding="utf-8", errors="replace")
    stem = _strip_preset_extension(entry.path.name)
    fallback_label = _humanize_stem(stem)
    default_cat = entry.group.split("/", 1)[0] if entry.group else "wiki_preset"
    lower_name = entry.path.name.lower()

    if lower_name.endswith(".json"):
        try:
            meta_label, meta_desc, meta_ports, meta_cat, meta_gen, recs = _parse_json_preset(raw_text)
            deduped_urls = [r.candidate_url for r in recs]
            target_count = len(deduped_urls)
            samples = deduped_urls[:5]
            urls = deduped_urls if include_targets else []
        except Exception as exc:
            meta_label = ""
            meta_desc = f"Invalid JSON preset ({exc})"
            meta_ports = []
            meta_cat = ""
            meta_gen = ""
            target_count = 0
            samples = []
            urls = []
    elif lower_name.endswith((".jsonl", ".ndjson", ".csv")):
        try:
            ext = ".csv" if lower_name.endswith(".csv") else ".jsonl"
            meta_label, meta_desc, meta_ports, meta_cat, meta_gen, recs = (
                _parse_structured_handoff_preset(raw_text, ext=ext)
            )
            deduped_urls = [r.candidate_url for r in recs]
            target_count = len(deduped_urls)
            samples = deduped_urls[:5]
            urls = deduped_urls if include_targets else []
        except Exception as exc:
            meta_label = ""
            meta_desc = f"Invalid structured preset ({exc})"
            meta_ports = []
            meta_cat = ""
            meta_gen = ""
            target_count = 0
            samples = []
            urls = []
    else:
        (
            meta_label,
            meta_desc,
            meta_ports,
            meta_cat,
            meta_gen,
            target_count,
            samples,
            urls,
        ) = _parse_text_preset_lines(raw_text, collect_all_urls=include_targets)

    label = meta_label or fallback_label
    category = meta_cat or default_cat
    description = meta_desc or (
        f"Preset file presets/{entry.rel_posix} ({target_count:,} unique wiki URL(s))"
    )

    if not include_targets and size_bytes > 65536:
        with _META_CACHE_LOCK:
            if len(_META_CACHE) > 2048:
                _META_CACHE.clear()
            _META_CACHE[cache_key] = (
                label,
                description,
                list(meta_ports),
                category,
                meta_gen,
                target_count,
                list(samples),
            )

    return WikiPreset(
        preset_id=entry.preset_id,
        label=label,
        description=description,
        urls=urls,
        ports=meta_ports,
        category=category,
        generated_by=meta_gen,
        group=entry.group,
        relative_path=entry.rel_posix,
        file_size_bytes=size_bytes,
        target_count=target_count,
        sample_urls=samples,
    )


def get_wiki_presets(
    presets_dir: Path | None = None,
    *,
    include_targets: bool = True,
    group: str | None = None,
    query: str | None = None,
) -> list[WikiPreset]:
    """Discover and return wiki target presets from `presets/` on disk."""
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
        preset = _build_preset_from_file(entry, include_targets=include_targets)
        if q_norm:
            haystack = " ".join(
                (
                    preset.preset_id,
                    preset.label,
                    preset.description,
                    preset.relative_path,
                    preset.group,
                    preset.category,
                    preset.generated_by,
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
    """Normalize a preset token (`preset:foo`, `@foo.txt`, `presets/foo.txt`, `./presets/foo.txt`)."""
    raw_orig = str(preset_spec or "")
    if _has_control_chars(raw_orig):
        return None
    raw = raw_orig.strip().replace("\\", "/")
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
    if not needle_bare or ".." in needle_bare.split("/"):
        return None
    needle_prefixed = f"preset:{needle_bare}"
    return needle, needle_bare, needle_prefixed


def is_preset_spec(token: str) -> bool:
    """Return True when `token` is an explicit `preset:<spec>` reference."""
    raw = str(token or "")
    if _has_control_chars(raw):
        return False
    return raw.strip().lower().startswith("preset:")


def is_wildcard_preset_spec(preset_spec: str) -> bool:
    """Return True when `preset_spec` selects all presets (`preset:all` / `preset:*`) or a folder (`preset:dir/*`)."""
    norm = _normalize_preset_needle(preset_spec)
    if norm is None:
        return False
    _, needle_bare, _ = norm
    return needle_bare in ("all", "all-presets", "*") or needle_bare.endswith("/*")


def _resolve_matching_entries(
    preset_spec: str,
    presets_dir: Path | None = None,
) -> list[_DiscoveredPresetFile]:
    norm = _normalize_preset_needle(preset_spec)
    if norm is None:
        return []
    needle, needle_bare, needle_prefixed = norm
    root = _resolve_presets_root(presets_dir)
    entries = _discover_preset_files(root)

    if needle_bare in ("all", "all-presets", "*"):
        return sorted(entries, key=lambda e: (0 if not e.group else 1, e.group.lower(), e.rel_posix.lower()))

    if needle_bare.endswith("/*"):
        grp_raw = needle_bare[:-2].strip("/")
        if grp_raw in ("", "root", "__root__"):
            matched = [e for e in entries if e.group == ""]
        else:
            matched = [
                e
                for e in entries
                if e.group.lower() == grp_raw or e.group.lower().startswith(f"{grp_raw}/")
            ]
        return sorted(matched, key=lambda e: (0 if not e.group else 1, e.group.lower(), e.rel_posix.lower()))

    for entry in entries:
        if needle in entry.aliases or needle_bare in entry.aliases or needle_prefixed in entry.aliases:
            return [entry]

    # Fallback: resolve direct file path pointing to a file strictly inside the configured presets root
    raw_stripped = str(preset_spec or "").strip()
    if raw_stripped and not _has_control_chars(raw_stripped) and ".." not in raw_stripped.replace("\\", "/").split("/"):
        try:
            cand_path = Path(raw_stripped)
            if cand_path.is_file():
                cand_resolved = cand_path.resolve()
                root_resolved = root.resolve()
                if cand_resolved.is_relative_to(root_resolved):
                    for entry in entries:
                        if entry.path.resolve() == cand_resolved:
                            return [entry]
        except OSError:
            pass
    return []


def get_wiki_preset(
    preset_spec: str,
    presets_dir: Path | None = None,
    *,
    include_targets: bool = True,
) -> WikiPreset | None:
    """Resolve a single preset specification (e.g. `preset:prowiki-wikiservice`, `presets/oddmuse-wikis.txt`)."""
    if is_wildcard_preset_spec(preset_spec):
        return None
    entries = _resolve_matching_entries(preset_spec, presets_dir=presets_dir)
    if not entries:
        return None
    return _build_preset_from_file(entries[0], include_targets=include_targets)


def resolve_matching_presets(
    preset_spec: str,
    presets_dir: Path | None = None,
    *,
    include_targets: bool = False,
) -> list[WikiPreset]:
    """Resolve a single preset (`preset:oddmuse-wikis`) or wildcard (`preset:all`, `preset:root/*`) to matching presets."""
    entries = _resolve_matching_entries(preset_spec, presets_dir=presets_dir)
    presets = [_build_preset_from_file(e, include_targets=include_targets) for e in entries]
    presets.sort(
        key=lambda p: (
            0 if not p.group else 1,
            p.group.lower(),
            p.label.lower(),
            p.preset_id.lower(),
        )
    )
    return presets


def validate_preset_spec_syntax(preset_spec: str) -> str:
    """Validate preset specification syntax and reject control chars or path traversal."""
    raw = str(preset_spec or "")
    if _has_control_chars(raw):
        raise ValueError(f"Invalid preset specification (contains control characters): {preset_spec!r}")
    norm = _normalize_preset_needle(raw)
    if norm is None:
        raise ValueError(f"Invalid preset specification: {preset_spec!r}")
    return raw.strip()


def load_preset_target_records(
    preset_spec: str,
    presets_dir: Path | None = None,
    *,
    raise_on_unknown: bool = True,
) -> list[DiscoveredWikiTargetRecord]:
    """Load deduplicated `DiscoveredWikiTargetRecord` objects from a preset or wildcard spec."""
    clean_spec = validate_preset_spec_syntax(preset_spec)
    entries = _resolve_matching_entries(clean_spec, presets_dir=presets_dir)
    if not entries:
        if raise_on_unknown:
            raise ValueError(f"Preset not found: {clean_spec!r}")
        return []

    combined: list[DiscoveredWikiTargetRecord] = []
    seen: set[str] = set()
    for entry in entries:
        for rec in _load_records_from_preset_entry(entry):
            if rec.candidate_url not in seen:
                seen.add(rec.candidate_url)
                combined.append(rec)
    return combined


def load_preset_target_records_many(
    preset_specs: Sequence[str],
    presets_dir: Path | None = None,
    *,
    raise_on_unknown: bool = True,
) -> list[DiscoveredWikiTargetRecord]:
    """Load and deduplicate `DiscoveredWikiTargetRecord` objects across multiple preset specs."""
    combined: list[DiscoveredWikiTargetRecord] = []
    seen: set[str] = set()
    for spec in preset_specs:
        for rec in load_preset_target_records(
            spec,
            presets_dir=presets_dir,
            raise_on_unknown=raise_on_unknown,
        ):
            if rec.candidate_url not in seen:
                seen.add(rec.candidate_url)
                combined.append(rec)
    return combined


def iter_preset_urls(
    preset: WikiPreset | str,
    presets_dir: Path | None = None,
) -> Iterator[str]:
    """Yield unique canonical HTTP(S) wiki URLs from one `WikiPreset` or a `preset:*` spec."""
    if isinstance(preset, str):
        for rec in load_preset_target_records(preset, presets_dir=presets_dir, raise_on_unknown=False):
            yield rec.candidate_url
        return
    if preset.urls:
        yield from preset.urls
        return
    if not preset.relative_path:
        return
    for rec in load_preset_target_records(preset.preset_id, presets_dir=presets_dir, raise_on_unknown=False):
        yield rec.candidate_url


def resolve_preset_urls(
    preset_spec: str,
    presets_dir: Path | None = None,
    *,
    raise_on_unknown: bool = False,
) -> list[str]:
    """Resolve `preset:<id>` (or wildcard `preset:all` / `preset:<dir>/*`) into unique HTTP(S) URLs."""
    records = load_preset_target_records(
        preset_spec,
        presets_dir=presets_dir,
        raise_on_unknown=raise_on_unknown,
    )
    return [r.candidate_url for r in records]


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
    include_targets: bool = False,
) -> dict[str, Any]:
    """Serialize a `WikiPreset` into a JSON-friendly API dictionary."""
    return {
        "preset_id": preset.preset_id,
        "label": preset.label,
        "description": preset.description,
        "ports": list(preset.ports),
        "category": preset.category,
        "generated_by": preset.generated_by,
        "group": preset.group,
        "relative_path": preset.relative_path,
        "file_size_bytes": preset.file_size_bytes,
        "target_count": preset.target_count,
        "sample_urls": list(preset.sample_urls),
        "urls": list(preset.urls) if include_targets else [],
    }


__all__ = [
    "SUPPORTED_PRESET_EXTENSIONS",
    "WikiPreset",
    "get_wiki_preset",
    "get_wiki_presets",
    "is_preset_spec",
    "is_wildcard_preset_spec",
    "iter_preset_urls",
    "load_preset_target_records",
    "load_preset_target_records_many",
    "resolve_matching_presets",
    "resolve_preset_urls",
    "serialize_wiki_preset",
    "summarize_preset_groups",
    "validate_preset_spec_syntax",
]
