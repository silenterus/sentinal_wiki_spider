"""Universal Export & SQLite Ingestor + Canonical 4-Level Hierarchy Normalizer for Evidence Vault Compilation."""

from __future__ import annotations

import csv
import hashlib
import json
import re
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from typing import Any

from selectolax.lexbor import LexborHTMLParser as HTMLParser

from sentinal_wiki_spider.crawler.adapters.base import infer_wiki_page_kind
from sentinal_wiki_spider.crawler.frontier import safe_urlsplit as urlsplit
from sentinal_wiki_spider.validation_models import (
    DecodedPayloadRecord,
    ExportedFindingRecord,
    HostCluster,
    NormalizedFinding,
    NormalizedPage,
    NormalizedRevision,
    NormalizedTarget,
)

SUPPORTED_EXTENSIONS = {
    ".json",
    ".jsonl",
    ".ndjson",
    ".csv",
    ".sarif",
    ".md",
    ".markdown",
    ".html",
    ".htm",
    ".db",
    ".sqlite",
    ".sqlite3",
}


@dataclass
class IngestStats:
    """Summary metrics for an ingestion batch."""

    files_loaded: list[str] = field(default_factory=list)
    total_bytes: int = 0
    total_records: int = 0
    records_by_file: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


def discover_export_files(input_path: Path | Sequence[Path]) -> list[Path]:
    """Resolve a single file, directory, or sequence of paths into sorted export file paths."""
    raw_paths: list[Path] = (
        [Path(input_path)] if isinstance(input_path, (str, Path)) else [Path(p) for p in input_path]
    )
    discovered: list[Path] = []
    seen: set[Path] = set()
    for p in raw_paths:
        resolved = p.resolve()
        if resolved.is_file():
            if resolved not in seen:
                seen.add(resolved)
                discovered.append(resolved)
        elif resolved.is_dir():
            for child in sorted(resolved.iterdir()):
                if child.is_file() and child.suffix.lower() in SUPPORTED_EXTENSIONS:
                    c_res = child.resolve()
                    if c_res not in seen:
                        seen.add(c_res)
                        discovered.append(c_res)
    return discovered


def _coerce_int(val: Any) -> int | None:
    if val is None or val == "":
        return None
    if isinstance(val, bool):
        return int(val)
    if isinstance(val, int):
        return val
    try:
        return int(float(str(val).strip()))
    except (ValueError, TypeError):
        return None


def _coerce_float(val: Any, default: float = 0.0) -> float:
    if val is None or val == "":
        return default
    if isinstance(val, (int, float)):
        return float(val)
    try:
        return float(str(val).strip())
    except (ValueError, TypeError):
        return default


def _coerce_opt_float(val: Any) -> float | None:
    if val is None or val == "":
        return None
    if isinstance(val, (int, float)):
        return float(val)
    try:
        return float(str(val).strip())
    except (ValueError, TypeError):
        return None


def _coerce_bool(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if val is None:
        return False
    if isinstance(val, (int, float)):
        return bool(val)
    return str(val).strip().lower() in {"true", "1", "yes", "y"}


def _coerce_json_obj(val: Any) -> dict[str, Any]:
    if isinstance(val, dict):
        return val
    if isinstance(val, str) and val.strip():
        try:
            parsed = json.loads(val)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
    return {}


def _coerce_str_list(val: Any) -> list[str]:
    if isinstance(val, list):
        return [str(x) for x in val if x is not None]
    if isinstance(val, str) and val.strip():
        try:
            parsed = json.loads(val)
            if isinstance(parsed, list):
                return [str(x) for x in parsed if x is not None]
        except json.JSONDecodeError:
            return [x.strip() for x in val.split(",") if x.strip()]
    return []


def _coerce_decoded_payloads(val: Any) -> list[DecodedPayloadRecord]:
    raw_list: list[Any] = []
    if isinstance(val, list):
        raw_list = val
    elif isinstance(val, str) and val.strip():
        try:
            parsed = json.loads(val)
            if isinstance(parsed, list):
                raw_list = parsed
        except json.JSONDecodeError:
            return []

    out: list[DecodedPayloadRecord] = []
    for item in raw_list:
        if isinstance(item, DecodedPayloadRecord):
            out.append(item)
        elif isinstance(item, dict):
            urls = item.get("referenced_urls")
            if urls is None:
                urls = item.get("referenced_urls_json")
            out.append(
                DecodedPayloadRecord(
                    payload_id=_coerce_int(item.get("id") or item.get("payload_id")),
                    decode_depth=_coerce_int(item.get("decode_depth")) or 1,
                    transform_chain=str(item.get("transform_chain") or ""),
                    raw_sha256=str(item.get("raw_sha256") or ""),
                    encoded_snippet=str(item.get("encoded_snippet") or ""),
                    decoded_text_redacted=str(
                        item.get("decoded_text_redacted") or item.get("decoded_text") or ""
                    ),
                    referenced_urls=_coerce_str_list(urls),
                    contains_executable_js=_coerce_bool(item.get("contains_executable_js")),
                    contains_antibot_harness=_coerce_bool(item.get("contains_antibot_harness")),
                )
            )
    return out


def _record_from_dict(
    row: dict[str, Any],
    *,
    source_file: str,
    source_format: str,
    source_index: int,
    fallback_wiki_summary: dict[str, Any] | None = None,
) -> ExportedFindingRecord:
    fb = fallback_wiki_summary or {}
    wiki_url = str(row.get("wiki_url") or fb.get("wiki_url") or "")
    page_url = str(row.get("page_url") or row.get("url") or "")
    hostname = str(row.get("hostname") or "")
    if not hostname and wiki_url:
        hostname = urlsplit(wiki_url).hostname or ""
    ip_address = str(row.get("ip_address") or fb.get("ip_address") or "")
    port = _coerce_int(row.get("port"))
    if port is None and wiki_url:
        sp = urlsplit(wiki_url)
        try:
            sp_port = sp.port
        except ValueError:
            sp_port = None
        if sp_port:
            port = sp_port
        elif sp.scheme == "https":
            port = 443
        elif sp.scheme == "http":
            port = 80

    finding_id = _coerce_int(row.get("finding_id") if "finding_id" in row else row.get("id"))
    page_http_status = _coerce_int(
        row.get("page_http_status") if "page_http_status" in row else row.get("http_status")
    )

    return ExportedFindingRecord(
        source_file=source_file,
        source_format=source_format,
        source_index=source_index,
        finding_id=finding_id,
        finding_fingerprint=str(row.get("finding_fingerprint") or ""),
        rule_id=str(row.get("rule_id") or ""),
        rule_name=str(row.get("rule_name") or ""),
        wiki_tier=str(row.get("wiki_tier") or ""),
        family=str(row.get("family") or ""),
        technique_lane=str(row.get("technique_lane") or "post"),
        severity=str(row.get("severity") or "medium").lower(),
        confidence_score=_coerce_float(row.get("confidence_score"), 0.0),
        matched_snippet=str(row.get("matched_snippet") or ""),
        evidence_metadata=_coerce_json_obj(
            row.get("evidence_metadata")
            if "evidence_metadata" in row
            else row.get("evidence_metadata_json")
        ),
        created_at=str(row["created_at"]) if row.get("created_at") is not None else None,
        priority_tag=str(row["priority_tag"]) if row.get("priority_tag") is not None else None,
        reviewer_note=str(row["reviewer_note"]) if row.get("reviewer_note") is not None else None,
        wiki_target_id=_coerce_int(row.get("wiki_target_id") or fb.get("wiki_target_id")),
        wiki_url=wiki_url,
        wiki_title=str(row.get("wiki_title") or fb.get("wiki_title"))
        if (row.get("wiki_title") or fb.get("wiki_title")) is not None
        else None,
        wiki_engine=str(row.get("wiki_engine") or fb.get("wiki_engine") or "unknown"),
        wiki_confidence_score=_coerce_float(row.get("wiki_confidence_score"), 0.0),
        ai_verdict=str(row.get("ai_verdict") or fb.get("ai_verdict") or "unverified"),
        ai_activity_score=_coerce_float(row.get("ai_activity_score"), 0.0),
        dominant_population=str(row.get("dominant_population") or "benign"),
        ip_address=ip_address,
        cidr_subnet=str(row.get("cidr_subnet") or ""),
        port=port,
        hostname=hostname,
        reverse_dns=str(row["reverse_dns"]) if row.get("reverse_dns") is not None else None,
        tls_subject_cn=str(row["tls_subject_cn"]) if row.get("tls_subject_cn") is not None else None,
        tls_san_dns=_coerce_str_list(row.get("tls_san_dns") or row.get("tls_san_dns_json")),
        server_header=str(row["server_header"]) if row.get("server_header") is not None else None,
        has_open_write_surface=_coerce_bool(row.get("has_open_write_surface")),
        is_get_mutation_candidate=_coerce_bool(row.get("is_get_mutation_candidate")),
        recent_changes_url=str(row["recent_changes_url"]) if row.get("recent_changes_url") is not None else None,
        page_index_url=str(row["page_index_url"]) if row.get("page_index_url") is not None else None,
        api_endpoint_url=str(row["api_endpoint_url"]) if row.get("api_endpoint_url") is not None else None,
        probe_paths_hit=_coerce_str_list(row.get("probe_paths_hit") or row.get("probe_paths_hit_json")),
        page_id=_coerce_int(row.get("page_id")),
        page_url=page_url,
        page_slug=str(row.get("page_slug") or ""),
        page_kind=str(row.get("page_kind") or "article"),
        page_title=str(row["page_title"]) if row.get("page_title") is not None else None,
        page_http_status=page_http_status,
        was_deleted_and_recreated=_coerce_bool(row.get("was_deleted_and_recreated")),
        recreation_count=_coerce_int(row.get("recreation_count")) or 0,
        revision_id=_coerce_int(row.get("revision_id")),
        sequence_num=_coerce_int(row.get("sequence_num")),
        external_rev_id=str(row["external_rev_id"]) if row.get("external_rev_id") is not None else None,
        author_handle=str(row["author_handle"]) if row.get("author_handle") is not None else None,
        revision_timestamp=str(row["revision_timestamp"]) if row.get("revision_timestamp") is not None else None,
        sha256_raw=str(row.get("sha256_raw") or ""),
        diff_kind=str(row.get("diff_kind") or "initial_post"),
        clock_drift_hours=_coerce_opt_float(row.get("clock_drift_hours")),
        has_delimiter_envelope=_coerce_bool(row.get("has_delimiter_envelope")),
        extracted_post_text=str(row.get("extracted_post_text") or row.get("post_text_redacted") or ""),
        cleaned_text=str(row.get("cleaned_text") or row.get("cleaned_text_redacted") or ""),
        raw_html=str(row.get("raw_html") or row.get("raw_html_redacted") or ""),
        decoded_payloads=_coerce_decoded_payloads(row.get("decoded_payloads")),
        handle_role=str(row["handle_role"]) if row.get("handle_role") is not None else None,
        handle_cohort_tag=str(row["handle_cohort_tag"]) if row.get("handle_cohort_tag") is not None else None,
        handle_portrait=str(row["handle_portrait"]) if row.get("handle_portrait") is not None else None,
    )


def _parse_sarif_doc(doc: dict[str, Any], *, source_file: str) -> list[ExportedFindingRecord]:
    records: list[ExportedFindingRecord] = []
    idx = 0
    for run in doc.get("runs") or []:
        if not isinstance(run, dict):
            continue
        for res in run.get("results") or []:
            if not isinstance(res, dict):
                continue
            props = dict(res.get("properties") or {})
            props.setdefault("rule_id", res.get("ruleId") or "")
            msg = (res.get("message") or {}).get("text") or ""
            if not props.get("matched_snippet"):
                props["matched_snippet"] = re.sub(r"^\[[A-Z0-9_]+\]\s*", "", str(msg))
            if not props.get("page_url") and not props.get("url"):
                locs = res.get("locations") or []
                if locs and isinstance(locs[0], dict):
                    uri = locs[0].get("physicalLocation", {}).get("artifactLocation", {}).get("uri")
                    if uri and uri != "unknown":
                        props["page_url"] = uri
            if not props.get("severity"):
                lvl = str(res.get("level") or "warning").lower()
                props["severity"] = "high" if lvl == "error" else ("medium" if lvl == "warning" else "low")
            records.append(
                _record_from_dict(props, source_file=source_file, source_format="sarif", source_index=idx)
            )
            idx += 1
    return records


def _load_json_file(path: Path) -> list[ExportedFindingRecord]:
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    records: list[ExportedFindingRecord] = []
    source_name = path.name
    if isinstance(data, dict) and data.get("version") == "2.1.0" and "runs" in data:
        return _parse_sarif_doc(data, source_file=source_name)
    if isinstance(data, dict):
        if isinstance(data.get("results"), list):
            for idx, item in enumerate(data["results"]):
                if isinstance(item, dict):
                    records.append(
                        _record_from_dict(item, source_file=source_name, source_format="json", source_index=idx)
                    )
            return records
        if isinstance(data.get("grouped_results"), dict):
            summaries = data.get("wiki_summaries") or {}
            grouped_by = str(data.get("grouped_by") or "")
            idx = 0
            for group_key, items in data["grouped_results"].items():
                if not isinstance(items, list):
                    continue
                fb = dict(summaries.get(group_key) or {})
                if grouped_by == "wiki" and not fb.get("wiki_url"):
                    fb["wiki_url"] = group_key
                for item in items:
                    if isinstance(item, dict):
                        records.append(
                            _record_from_dict(
                                item,
                                source_file=source_name,
                                source_format="json_grouped",
                                source_index=idx,
                                fallback_wiki_summary=fb,
                            )
                        )
                        idx += 1
            return records
        if "rule_id" in data:
            return [_record_from_dict(data, source_file=source_name, source_format="json", source_index=0)]
    if isinstance(data, list):
        for idx, item in enumerate(data):
            if isinstance(item, dict):
                records.append(
                    _record_from_dict(item, source_file=source_name, source_format="json_list", source_index=idx)
                )
    return records


def _load_jsonl_file(path: Path) -> list[ExportedFindingRecord]:
    records: list[ExportedFindingRecord] = []
    with path.open("r", encoding="utf-8", errors="replace") as f:
        for idx, line in enumerate(f):
            s = line.strip()
            if not s:
                continue
            item = json.loads(s)
            if isinstance(item, dict):
                records.append(
                    _record_from_dict(item, source_file=path.name, source_format="jsonl", source_index=idx)
                )
    return records


def _load_csv_file(path: Path) -> list[ExportedFindingRecord]:
    records: list[ExportedFindingRecord] = []
    csv.field_size_limit(min(2**30, 100 * 1024 * 1024))
    with path.open("r", encoding="utf-8", errors="replace", newline="") as f:
        for idx, row in enumerate(csv.DictReader(f)):
            records.append(
                _record_from_dict(dict(row), source_file=path.name, source_format="csv", source_index=idx)
            )
    return records


def _load_sarif_file(path: Path) -> list[ExportedFindingRecord]:
    doc = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    return _parse_sarif_doc(doc, source_file=path.name) if isinstance(doc, dict) else []


_MD_FINDING_HEADER_RE = re.compile(r"^###\s+\d+\.\s+([^\s—]+)(?:\s+—\s+`([^`]+)`)?\s*$")
_MD_BULLET_RE = re.compile(r"^-\s+\*\*[^*]+\*\*\s+\(`([^`]+)`\):\s+`(.*)`\s*$")
_MD_BLOCK_HEADER_RE = re.compile(r"^\*\*[^*]+\(`([^`]+)`\):\*\*\s*$")


def _load_markdown_file(path: Path) -> list[ExportedFindingRecord]:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    records: list[ExportedFindingRecord] = []
    current: dict[str, Any] | None = None
    pending_block_key: str | None = None
    in_fence = False
    fence_buf: list[str] = []
    current_group_wiki = ""
    idx = 0

    def _flush() -> None:
        nonlocal current, idx
        if current and (current.get("rule_id") or current.get("wiki_url")):
            if current_group_wiki and not current.get("wiki_url"):
                current["wiki_url"] = current_group_wiki
            records.append(
                _record_from_dict(current, source_file=path.name, source_format="markdown", source_index=idx)
            )
            idx += 1
        current = None

    for line in lines:
        if in_fence:
            if line.strip().startswith("```"):
                if current is not None and pending_block_key:
                    raw_val = "\n".join(fence_buf)
                    if pending_block_key in ("evidence_metadata", "decoded_payloads"):
                        try:
                            current[pending_block_key] = json.loads(raw_val)
                        except json.JSONDecodeError:
                            current[pending_block_key] = raw_val
                    else:
                        current[pending_block_key] = raw_val
                in_fence = False
                pending_block_key = None
                fence_buf = []
            else:
                fence_buf.append(line)
            continue
        if line.startswith("## ") and not line.startswith("## Notes"):
            m_grp = re.match(r"^##\s+(https?://\S+)", line)
            if m_grp:
                current_group_wiki = m_grp.group(1)
            continue
        m_hdr = _MD_FINDING_HEADER_RE.match(line)
        if m_hdr:
            _flush()
            current = {"rule_id": m_hdr.group(1)}
            if m_hdr.group(2):
                current["wiki_url"] = m_hdr.group(2)
            pending_block_key = None
            continue
        if current is None:
            continue
        m_bul = _MD_BULLET_RE.match(line)
        if m_bul:
            current[m_bul.group(1)] = m_bul.group(2)
            continue
        m_blk = _MD_BLOCK_HEADER_RE.match(line)
        if m_blk:
            pending_block_key = m_blk.group(1)
            continue
        if pending_block_key and line.strip().startswith("```"):
            in_fence = True
            fence_buf = []
    _flush()
    return records


_HTML_HEADER_ALIAS_MAP = {
    "id": "finding_id",
    "finding id": "finding_id",
    "rule id": "rule_id",
    "rule name": "rule_name",
    "wiki tier": "wiki_tier",
    "family": "family",
    "technique lane": "technique_lane",
    "severity": "severity",
    "confidence score": "confidence_score",
    "matched snippet": "matched_snippet",
    "matched snippet (redacted)": "matched_snippet",
    "evidence metadata": "evidence_metadata",
    "wiki endpoint url": "wiki_url",
    "wiki engine": "wiki_engine",
    "pass 2 ai verdict": "ai_verdict",
    "canonical page url": "page_url",
    "page slug": "page_slug",
    "author handle": "author_handle",
    "extracted post diff text": "extracted_post_text",
    "full cleaned revision text": "cleaned_text",
    "raw captured html / wikitext": "raw_html",
    "decoded payload layers": "decoded_payloads",
    "page http status": "page_http_status",
    "ip address": "ip_address",
}


def _load_html_file(path: Path) -> list[ExportedFindingRecord]:
    tree = HTMLParser(path.read_text(encoding="utf-8", errors="replace"))
    records: list[ExportedFindingRecord] = []
    idx = 0
    for table in tree.css("table"):
        headers = [th.text(strip=True).lower() for th in table.css("thead th")]
        if not headers or ("rule id" not in headers and "rule_id" not in headers):
            continue
        mapped_keys = [_HTML_HEADER_ALIAS_MAP.get(h, h.replace(" ", "_")) for h in headers]
        for tr in table.css("tbody tr"):
            cells = [td.text(strip=True) for td in tr.css("td")]
            if len(cells) != len(mapped_keys):
                continue
            row: dict[str, Any] = {}
            for key, cell in zip(mapped_keys, cells, strict=True):
                if key == "finding_id" and cell.startswith("#"):
                    cell = cell[1:]
                elif key == "severity" and "(" in cell and cell.endswith(")"):
                    m_sev = re.match(r"^([A-Za-z]+)[ \t]*\(([0-9.]+)\)$", cell)
                    if m_sev:
                        row["severity"] = m_sev.group(1).lower()
                        row["confidence_score"] = float(m_sev.group(2))
                        continue
                elif key == "wiki_/_page_/_handle":
                    parts = [p.strip() for p in cell.split("·")]
                    if parts:
                        row["wiki_url"] = parts[0]
                    continue
                row[key] = cell
            if row.get("rule_id"):
                records.append(
                    _record_from_dict(row, source_file=path.name, source_format="html", source_index=idx)
                )
                idx += 1
    return records


def _load_sqlite_file(path: Path, *, curated_only: bool = False) -> list[ExportedFindingRecord]:
    resolved = path.resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"SQLite database not found: {resolved}")
    wal_path = Path(f"{resolved}-wal")
    has_active_wal = wal_path.is_file() and wal_path.stat().st_size > 0
    query_mode = "mode=ro" if has_active_wal else "mode=ro&immutable=1"
    uri = f"{resolved.as_uri()}?{query_mode}"
    con = sqlite3.connect(uri, uri=True)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA query_only = ON;")
    try:
        cur = con.cursor()
        tables = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "wiki_findings" not in tables:
            return []
        join_curated = "INNER JOIN" if curated_only else "LEFT JOIN"
        curated_select = (
            "cr.priority_tag AS priority_tag, cr.reviewer_note AS reviewer_note,"
            if "curated_results" in tables
            else "NULL AS priority_tag, NULL AS reviewer_note,"
        )
        curated_clause = (
            f"{join_curated} curated_results cr ON cr.finding_id = f.id"
            if "curated_results" in tables
            else ""
        )
        dp_by_rev: dict[int, list[dict[str, Any]]] = {}
        dp_by_page: dict[int, list[dict[str, Any]]] = {}
        if "decoded_payloads" in tables:
            for dp in cur.execute("SELECT * FROM decoded_payloads").fetchall():
                dp_d = dict(dp)
                if dp_d.get("revision_id") is not None:
                    dp_by_rev.setdefault(int(dp_d["revision_id"]), []).append(dp_d)
                if dp_d.get("page_id") is not None:
                    dp_by_page.setdefault(int(dp_d["page_id"]), []).append(dp_d)

        query = f"""
            SELECT
                f.id AS finding_id, f.finding_fingerprint, f.rule_id, f.family, f.technique_lane,
                f.severity, f.confidence_score, f.matched_snippet, f.evidence_metadata_json, f.created_at,
                {curated_select}
                t.id AS wiki_target_id, t.candidate_url AS wiki_url, t.page_title AS wiki_title,
                t.wiki_engine, t.wiki_confidence_score, t.ai_verdict, t.ai_activity_score,
                t.dominant_population, t.ip_address, t.cidr_subnet, t.port, t.hostname,
                t.reverse_dns, t.tls_subject_cn, t.tls_san_dns_json, t.server_header,
                t.has_open_write_surface, t.is_get_mutation_candidate, t.recent_changes_url,
                t.page_index_url, t.api_endpoint_url, t.probe_paths_hit_json,
                p.id AS page_id, p.canonical_url AS page_url, p.page_slug, p.page_kind,
                p.title AS page_title, p.http_status AS page_http_status,
                p.was_deleted_and_recreated, p.recreation_count,
                r.id AS revision_id, r.sequence_num, r.external_rev_id, r.author_handle,
                r.revision_timestamp, r.sha256_raw, r.raw_html_redacted, r.cleaned_text_redacted,
                ep.diff_kind, ep.clock_drift_hours, ep.has_delimiter_envelope, ep.post_text_redacted,
                hp.role_classification AS handle_role, hp.cohort_tag AS handle_cohort_tag,
                hp.validated_portrait_md AS handle_portrait
            FROM wiki_findings f
            JOIN wiki_targets t ON t.id = f.wiki_target_id
            JOIN wiki_pages p ON p.id = f.page_id
            LEFT JOIN wiki_revisions r ON r.id = f.revision_id
            LEFT JOIN extracted_wiki_posts ep ON ep.revision_id = r.id
            LEFT JOIN agent_handle_profiles hp ON hp.id = r.author_profile_id
            {curated_clause}
            ORDER BY f.id ASC
        """
        records: list[ExportedFindingRecord] = []
        for idx, sql_row in enumerate(cur.execute(query).fetchall()):
            row = dict(sql_row)
            rev_id = row.get("revision_id")
            page_id = row.get("page_id")
            if rev_id is not None and int(rev_id) in dp_by_rev:
                row["decoded_payloads"] = dp_by_rev[int(rev_id)]
            elif page_id is not None and int(page_id) in dp_by_page:
                row["decoded_payloads"] = dp_by_page[int(page_id)]
            records.append(
                _record_from_dict(row, source_file=path.name, source_format="sqlite", source_index=idx)
            )
        return records
    finally:
        con.close()


def load_exports_with_stats(
    input_path: Path | Sequence[Path],
    *,
    sqlite_curated_only: bool = False,
) -> tuple[list[ExportedFindingRecord], IngestStats]:
    """Load all supported export files from a path or list of paths and return `(records, stats)`."""
    files = discover_export_files(input_path)
    stats = IngestStats()
    all_records: list[ExportedFindingRecord] = []
    for fpath in files:
        ext = fpath.suffix.lower()
        try:
            fsize = fpath.stat().st_size
            if ext == ".json":
                recs = _load_json_file(fpath)
            elif ext in (".jsonl", ".ndjson"):
                recs = _load_jsonl_file(fpath)
            elif ext == ".csv":
                recs = _load_csv_file(fpath)
            elif ext == ".sarif":
                recs = _load_sarif_file(fpath)
            elif ext in (".md", ".markdown"):
                recs = _load_markdown_file(fpath)
            elif ext in (".html", ".htm"):
                recs = _load_html_file(fpath)
            elif ext in (".db", ".sqlite", ".sqlite3"):
                recs = _load_sqlite_file(fpath, curated_only=sqlite_curated_only)
            else:
                continue
            stats.files_loaded.append(str(fpath))
            stats.total_bytes += fsize
            stats.total_records += len(recs)
            stats.records_by_file[fpath.name] = len(recs)
            all_records.extend(recs)
        except Exception as exc:
            stats.errors.append(f"{fpath.name}: {exc}")
    return all_records, stats


_WINDOWS_RESERVED_SLUGS = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


def make_target_slug(wiki_url: str, fallback_id: int | None = None) -> str:
    sp = urlsplit(str(wiki_url or "").strip())
    raw = f"{sp.netloc}{sp.path}" if sp.netloc else str(wiki_url or "target")
    slug = re.sub(r"[^A-Za-z0-9]+", "_", raw).strip("_").lower()
    slug = (slug or f"target_{fallback_id or 'unknown'}")[:80].rstrip("_.")
    stem = slug.split(".", 1)[0].rstrip(" ").upper()
    if not slug or stem in _WINDOWS_RESERVED_SLUGS or PureWindowsPath(slug).is_reserved():
        slug = f"target_{slug or (fallback_id or 'unknown')}"[:80].rstrip("_.")
    return slug or "target"


def _normalize_host(host: str) -> str:
    h = host.strip().lower().rstrip(".")
    return h[4:] if h.startswith("www.") else h


def _extract_effective_host(url: str) -> str:
    if not url:
        return ""
    try:
        return _normalize_host(urlsplit(url).hostname or "")
    except ValueError:
        return ""


def _finding_uid(rec: ExportedFindingRecord, seq_idx: int) -> str:
    if rec.finding_id is not None:
        return f"f{rec.finding_id}_{rec.rule_id or 'UNK'}_{seq_idx}"
    base = f"{rec.finding_fingerprint}:{rec.wiki_url}:{rec.page_url}:{rec.rule_id}:{rec.matched_snippet[:80]}:{seq_idx}"
    digest = hashlib.sha256(base.encode("utf-8", errors="ignore")).hexdigest()[:12]
    return f"f_{digest}_{seq_idx}"


class _UnionFind:
    def __init__(self, items: Sequence[str]) -> None:
        self.parent: dict[str, str] = {x: x for x in items}

    def find(self, x: str) -> str:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            if ra < rb:
                self.parent[rb] = ra
            else:
                self.parent[ra] = rb


def normalize_findings_hierarchy(
    records: Sequence[ExportedFindingRecord],
) -> tuple[list[HostCluster], list[NormalizedTarget]]:
    """Convert flat ExportedFindingRecords into deduplicated Target -> Page -> Revision -> Finding trees."""
    targets_by_slug: dict[str, NormalizedTarget] = {}
    pages_by_target: dict[str, dict[str, NormalizedPage]] = {}
    revs_by_page: dict[tuple[str, str], dict[str, NormalizedRevision]] = {}
    seen_finding_keys: set[tuple[str, str, str, str, str, str]] = set()

    for idx, rec in enumerate(records):
        target_slug = make_target_slug(
            rec.wiki_url or rec.page_url or rec.hostname or rec.ip_address,
            rec.wiki_target_id,
        )
        dedup_key = (
            target_slug,
            str(rec.finding_id) if rec.finding_id is not None else "",
            rec.finding_fingerprint or "",
            rec.page_url or rec.page_slug,
            rec.rule_id,
            f"{rec.evidence_metadata.get('decoded_layer', '')}:{rec.matched_snippet[:120]}",
        )
        if rec.finding_id is not None and dedup_key in seen_finding_keys:
            continue
        seen_finding_keys.add(dedup_key)

        target = targets_by_slug.get(target_slug)
        if target is None:
            sp = urlsplit(rec.wiki_url or rec.page_url)
            eff_host = rec.hostname or (sp.hostname or "")
            target = NormalizedTarget(
                target_slug=target_slug,
                wiki_target_id=rec.wiki_target_id,
                wiki_url=rec.wiki_url or rec.page_url,
                wiki_title=rec.wiki_title,
                wiki_engine=rec.wiki_engine or "unknown",
                wiki_confidence_score=rec.wiki_confidence_score,
                reported_ai_verdict=rec.ai_verdict or "unverified",
                reported_ai_score=rec.ai_activity_score,
                dominant_population=rec.dominant_population or "benign",
                ip_address=rec.ip_address,
                cidr_subnet=rec.cidr_subnet,
                port=rec.port,
                hostname=eff_host,
                reverse_dns=rec.reverse_dns,
                tls_subject_cn=rec.tls_subject_cn,
                tls_san_dns=list(rec.tls_san_dns),
                server_header=rec.server_header,
                recent_changes_url=rec.recent_changes_url,
                page_index_url=rec.page_index_url,
                api_endpoint_url=rec.api_endpoint_url,
                probe_paths_hit=list(rec.probe_paths_hit),
                source_files=[rec.source_file] if rec.source_file else [],
            )
            targets_by_slug[target_slug] = target
            pages_by_target[target_slug] = {}
        else:
            if rec.source_file and rec.source_file not in target.source_files:
                target.source_files.append(rec.source_file)
            if not target.ip_address and rec.ip_address:
                target.ip_address = rec.ip_address
            if not target.wiki_title and rec.wiki_title:
                target.wiki_title = rec.wiki_title
            if not target.api_endpoint_url and rec.api_endpoint_url:
                target.api_endpoint_url = rec.api_endpoint_url
            if not target.recent_changes_url and rec.recent_changes_url:
                target.recent_changes_url = rec.recent_changes_url

        page_key = f"pid:{rec.page_id}" if rec.page_id is not None else f"url:{rec.page_url or rec.page_slug or 'root'}"
        t_pages = pages_by_target[target_slug]
        page = t_pages.get(page_key)
        if page is None:
            page = NormalizedPage(
                page_key=page_key,
                page_id=rec.page_id,
                page_url=rec.page_url or rec.wiki_url,
                page_slug=rec.page_slug or "",
                page_kind=rec.page_kind or infer_wiki_page_kind(rec.page_url or rec.wiki_url, rec.page_slug or ""),
                page_title=rec.page_title,
                page_http_status=rec.page_http_status,
                was_deleted_and_recreated=rec.was_deleted_and_recreated,
                recreation_count=rec.recreation_count,
            )
            t_pages[page_key] = page
            target.pages.append(page)
            revs_by_page[(target_slug, page_key)] = {}

        rev_key = (
            f"rid:{rec.revision_id}"
            if rec.revision_id is not None
            else f"seq:{rec.sequence_num or 1}:{rec.sha256_raw[:16] or 'nosha'}"
        )
        p_revs = revs_by_page[(target_slug, page_key)]
        rev = p_revs.get(rev_key)
        if rev is None:
            author = rec.author_handle or "(unattributed)"
            has_auth_ts = bool(
                rec.revision_timestamp
                and (
                    bool(rec.external_rev_id)
                    or "api.php" in (rec.page_url or "").lower()
                    or "<time" in (rec.raw_html or "").lower()
                    or (rec.wiki_engine or "").lower() == "mediawiki"
                )
            )
            rev = NormalizedRevision(
                revision_key=rev_key,
                revision_id=rec.revision_id,
                sequence_num=rec.sequence_num or 1,
                external_rev_id=rec.external_rev_id,
                author_handle=author,
                sanitized_author_handle=author,
                revision_timestamp=rec.revision_timestamp,
                has_authoritative_timestamp=has_auth_ts,
                sha256_raw=rec.sha256_raw or "",
                diff_kind=rec.diff_kind or "initial_post",
                clock_drift_hours=rec.clock_drift_hours,
                has_delimiter_envelope=rec.has_delimiter_envelope,
                extracted_post_text=rec.extracted_post_text or "",
                cleaned_text=rec.cleaned_text or "",
                raw_html=rec.raw_html or "",
                decoded_payloads=list(rec.decoded_payloads),
            )
            p_revs[rev_key] = rev
            page.revisions.append(rev)
        else:
            if not rev.raw_html and rec.raw_html:
                rev.raw_html = rec.raw_html
            if not rev.cleaned_text and rec.cleaned_text:
                rev.cleaned_text = rec.cleaned_text
            if not rev.extracted_post_text and rec.extracted_post_text:
                rev.extracted_post_text = rec.extracted_post_text
            if not rev.decoded_payloads and rec.decoded_payloads:
                rev.decoded_payloads = list(rec.decoded_payloads)

        em = rec.evidence_metadata or {}
        dl_raw = em.get("decoded_layer")
        transform_chain = str(em.get("transform_chain") or "")
        is_decoded_layer = dl_raw is not None or bool(transform_chain)
        decoded_depth = int(dl_raw) if isinstance(dl_raw, (int, float)) else (1 if transform_chain else 0)

        finding = NormalizedFinding(
            uid=_finding_uid(rec, idx),
            raw=rec,
            sanitized_author_handle=rec.author_handle or "(unattributed)",
            is_decoded_layer_finding=is_decoded_layer,
            decoded_layer_depth=decoded_depth,
            decoded_transform_chain=transform_chain,
        )
        rev.findings.append(finding)

    targets = sorted(targets_by_slug.values(), key=lambda t: t.target_slug)
    for t in targets:
        t.pages.sort(key=lambda p: (p.page_id or 0, p.page_url))
        for p in t.pages:
            p.revisions.sort(key=lambda r: (r.sequence_num, r.revision_id or 0))

    slugs = [t.target_slug for t in targets]
    uf = _UnionFind(slugs)
    ip_index: dict[str, list[str]] = {}
    host_index: dict[str, list[str]] = {}
    sha_index: dict[str, list[str]] = {}

    for t in targets:
        if t.ip_address:
            ip_index.setdefault(t.ip_address.strip(), []).append(t.target_slug)
        eff_hosts: set[str] = set()
        if t.hostname:
            eff_hosts.add(_normalize_host(t.hostname))
        if t.wiki_url:
            h = _extract_effective_host(t.wiki_url)
            if h:
                eff_hosts.add(h)
        for p in t.pages:
            ph = _extract_effective_host(p.page_url)
            if ph:
                eff_hosts.add(ph)
            for r in p.revisions:
                if r.sha256_raw and len(r.sha256_raw) >= 16:
                    sha_index.setdefault(r.sha256_raw, []).append(t.target_slug)
        for h in eff_hosts:
            if h:
                host_index.setdefault(h, []).append(t.target_slug)

    for bucket in (*ip_index.values(), *host_index.values(), *sha_index.values()):
        uniq = list(dict.fromkeys(bucket))
        for other in uniq[1:]:
            uf.union(uniq[0], other)

    clusters_map: dict[str, list[NormalizedTarget]] = {}
    for t in targets:
        clusters_map.setdefault(uf.find(t.target_slug), []).append(t)

    host_clusters: list[HostCluster] = []
    for c_idx, (_root, members) in enumerate(sorted(clusters_map.items()), 1):
        members_sorted = sorted(members, key=lambda t: t.target_slug)
        ips = sorted({m.ip_address for m in members_sorted if m.ip_address})
        hosts: set[str] = set()
        shas_count: dict[str, set[str]] = {}
        for m in members_sorted:
            if m.hostname:
                hosts.add(_normalize_host(m.hostname))
            for p in m.pages:
                ph = _extract_effective_host(p.page_url)
                if ph:
                    hosts.add(ph)
                for r in p.revisions:
                    if r.sha256_raw:
                        shas_count.setdefault(r.sha256_raw, set()).add(m.target_slug)
        shared_shas = sorted(sha for sha, ts in shas_count.items() if len(ts) >= 2)
        cluster_label = ips[0] if ips else (sorted(hosts)[0] if hosts else members_sorted[0].target_slug)
        cluster_id = f"cluster_{c_idx:02d}_" + re.sub(r"[^A-Za-z0-9]+", "_", cluster_label).strip("_")
        member_slugs = [m.target_slug for m in members_sorted]
        for m in members_sorted:
            m.host_cluster_id = cluster_id
            m.linked_target_slugs = [s for s in member_slugs if s != m.target_slug]
        host_clusters.append(
            HostCluster(
                cluster_id=cluster_id,
                ip_addresses=ips,
                hostnames=sorted(hosts),
                shared_sha256_hashes=shared_shas,
                target_slugs=member_slugs,
                primary_target_slug=member_slugs[0],
            )
        )

    return host_clusters, targets
