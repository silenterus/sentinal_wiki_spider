"""Universal Pass 1 -> Pass 2 Wiki Target Ingestor (JSONL, JSON, CSV, URLs, Pass 1 SQLite & REST API)."""

from __future__ import annotations

import asyncio
import csv
import io
import ipaddress
import json
import math
import re
import sqlite3
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlunsplit

import httpx
from sqlalchemy.orm import Session

from sentinal_wiki_spider.crawler.frontier import (
    canonicalize_url,
    ip_to_cidr_subnet,
    safe_urlsplit,
)
from sentinal_wiki_spider.db.repositories import WikiSpiderRepository
from sentinal_wiki_spider.handoff_models import (
    DiscoveredWikiTargetRecord,
    Pass1HandoffBundle,
)

_RESTRICTED_PASS1_STATUSES = frozenset({"wiki_requires_login", "bot_challenged"})
_REJECTED_PASS1_STATUSES = frozenset(
    {"non_wiki_app_shell", "false_wiki_catchall", "false_wiki_non_wiki_app"}
)
_BOOL_FIELDS = frozenset(
    {"is_alive", "is_wiki", "has_open_write_surface", "is_get_mutation_candidate"}
)
_INT_FIELDS = frozenset({"source_pass1_target_id", "source_pass1_job_id", "port", "http_status"})
_FLOAT_FIELDS = frozenset({"wiki_confidence_score", "protocol_score", "pass1_ai_hint_score"})
_JSON_CONTAINER_FIELDS = frozenset(
    {
        "discovered_urls",
        "tls_san_dns",
        "protocol_details",
        "gate_rejection_counts",
        "probe_paths_hit",
        "pass1_matched_rules",
    }
)
_JSON_DB_COLUMN_MAP: tuple[tuple[str, str, Any], ...] = (
    ("discovered_urls_json", "discovered_urls", list),
    ("tls_san_dns_json", "tls_san_dns", list),
    ("protocol_details_json", "protocol_details", dict),
    ("gate_rejection_counts_json", "gate_rejection_counts", dict),
    ("probe_paths_hit_json", "probe_paths_hit", list),
    ("pass1_matched_rules_json", "pass1_matched_rules", list),
)


def _infer_engine_from_url(url: str) -> str:
    low = (url or "").lower()
    if "wiki.cgi" in low or "wiki2.cgi" in low or "wikiservice.at" in low or "prowiki" in low:
        return "usemod_prowiki"
    if "wiki.pl" in low or "ludism.org" in low or "texteditors.org" in low:
        return "oddmuse"
    if "doku.php" in low:
        return "dokuwiki"
    if "pmwiki.php" in low:
        return "pmwiki"
    if "index.php" in low or "api.php" in low or "/wiki/" in low or "special:" in low or "/w/" in low or "publictestwiki" in low:
        return "mediawiki"
    return "generic_wiki"


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant is not allowed: {token!r}")


def _parse_bool(val: Any) -> bool | Any:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("true", "1", "yes", "y", "on"):
            return True
        if low in ("false", "0", "no", "n", "off"):
            return False
    return val


def _extract_network_defaults_from_url(url: str) -> dict[str, Any]:
    sp = safe_urlsplit(url)
    scheme = (sp.scheme or "http").lower()
    host = (sp.hostname or "").lower().strip("[]")
    try:
        sp_port = sp.port
    except ValueError:
        sp_port = None
    port = sp_port or (443 if scheme == "https" else 80)
    ip_address = ""
    cidr_subnet = ""
    hostname = host
    if host:
        try:
            ip_obj = ipaddress.ip_address(host)
            ip_address = str(ip_obj)
            cidr_subnet = ip_to_cidr_subnet(ip_address)
            hostname = ""
        except ValueError:
            pass
    return {
        "scheme": scheme,
        "port": port,
        "ip_address": ip_address,
        "cidr_subnet": cidr_subnet,
        "hostname": hostname,
    }


def _validate_and_normalize_http_url(raw_url: str, *, canonicalize: bool = False) -> str:
    """Validate an HTTP(S) target URL has a valid scheme, host, and optional port."""
    raw_str = str(raw_url or "")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_str):
        raise ValueError(f"Invalid target URL (contains control characters): {raw_url!r}")
    trimmed = raw_str.strip()
    if not trimmed:
        raise ValueError("Missing candidate_url in handoff target record.")
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in trimmed):
        raise ValueError(f"Invalid target URL (contains whitespace or control characters): {raw_url!r}")
    sp = safe_urlsplit(trimmed)
    scheme_low = (sp.scheme or "").lower()
    if scheme_low not in ("http", "https") or not sp.hostname or not sp.netloc:
        raise ValueError(
            f"Invalid target URL (expected http:// or https:// with hostname): {raw_url!r}"
        )
    # Validate port range / syntax if explicitly present
    parsed_port = sp.port
    if parsed_port is not None and not (1 <= parsed_port <= 65535):
        raise ValueError(f"Invalid target URL port (out of range 1-65535): {raw_url!r}")
    if canonicalize:
        clean = canonicalize_url(trimmed)
        sp_clean = safe_urlsplit(clean)
        if (sp_clean.scheme or "").lower() not in ("http", "https") or not sp_clean.hostname:
            raise ValueError(
                f"Invalid target URL after canonicalization: {raw_url!r}"
            )
        return clean
    return scheme_low + trimmed[len(sp.scheme) :]


validate_and_normalize_http_url = _validate_and_normalize_http_url


def _coerce_dict_to_handoff_record(raw: dict[str, Any]) -> DiscoveredWikiTargetRecord:
    """Normalize a Pass 1 JSON/JSONL/CSV/legacy target dict into a `DiscoveredWikiTargetRecord`."""
    data = dict(raw)

    # Map legacy serialize_wiki_target() & CSV column aliases
    if "candidate_url" not in data or not str(data.get("candidate_url") or "").strip():
        for alias in ("wiki_url", "url", "seed_url"):
            if data.get(alias) and str(data[alias]).strip():
                data["candidate_url"] = str(data[alias])
                break
    if "source_pass1_target_id" not in data and data.get("id") not in (None, ""):
        data["source_pass1_target_id"] = data["id"]
    if "source_pass1_job_id" not in data and data.get("pass1_job_id") not in (None, ""):
        data["source_pass1_job_id"] = data["pass1_job_id"]

    # Map *_json DB-style keys if present
    for db_col, field_name, expected_type in _JSON_DB_COLUMN_MAP:
        if field_name not in data and db_col in data:
            val = data[db_col]
            if isinstance(val, str):
                try:
                    parsed = json.loads(val, parse_constant=_reject_json_constant) if val.strip() else expected_type()
                    data[field_name] = parsed if isinstance(parsed, expected_type) else expected_type()
                except json.JSONDecodeError:
                    data[field_name] = expected_type()
            elif isinstance(val, expected_type):
                data[field_name] = val
            else:
                data[field_name] = expected_type()

    # Coerce stringified CSV values cleanly
    for field_name in _JSON_CONTAINER_FIELDS:
        val = data.get(field_name)
        if isinstance(val, str):
            stripped = val.strip()
            if not stripped:
                data.pop(field_name, None)
            else:
                try:
                    data[field_name] = json.loads(stripped, parse_constant=_reject_json_constant)
                except json.JSONDecodeError:
                    if field_name in ("discovered_urls", "tls_san_dns", "probe_paths_hit", "pass1_matched_rules"):
                        data[field_name] = [tok.strip() for tok in stripped.split("|") if tok.strip()]
                    else:
                        data.pop(field_name, None)

    for b_field in _BOOL_FIELDS:
        if b_field in data:
            if isinstance(data[b_field], str) and not data[b_field].strip():
                data.pop(b_field, None)
            else:
                data[b_field] = _parse_bool(data[b_field])

    for i_field in _INT_FIELDS:
        if i_field in data and isinstance(data[i_field], str):
            s = data[i_field].strip()
            if not s:
                if i_field == "port":
                    data.pop(i_field, None)
                else:
                    data[i_field] = None
            else:
                data[i_field] = int(s)

    for f_field in _FLOAT_FIELDS:
        if f_field in data:
            val = data[f_field]
            if isinstance(val, str):
                s = val.strip()
                if not s:
                    data.pop(f_field, None)
                    continue
                fval = float(s)
            elif isinstance(val, (int, float)) and not isinstance(val, bool):
                fval = float(val)
            else:
                continue
            if not math.isfinite(fval):
                raise ValueError(f"Non-finite float value for {f_field!r}: {val!r}")
            data[f_field] = fval

    for dt_field in ("last_probed_at", "first_seen_at"):
        if dt_field in data and isinstance(data[dt_field], str) and not data[dt_field].strip():
            data[dt_field] = None

    for opt_str in (
        "tls_subject_cn",
        "reverse_dns",
        "server_header",
        "error_reason",
        "detected_app_name",
        "detected_app_category",
        "detected_app_version",
        "page_title",
        "recent_changes_url",
        "page_index_url",
        "api_endpoint_url",
    ):
        if opt_str in data and isinstance(data[opt_str], str) and not data[opt_str].strip():
            data[opt_str] = None

    # Normalize blank CSV/legacy string status/verdict fields so empty strings don't mask defaults
    if (
        isinstance(data.get("pass1_status"), str) and not data["pass1_status"].strip()
    ) or (data.get("is_wiki") is False and not data.get("pass1_status")):
        data["pass1_status"] = "non_wiki_http" if data.get("is_wiki") is False else "wiki_confirmed"
    if isinstance(data.get("protocol_verdict"), str) and not data["protocol_verdict"].strip():
        data["protocol_verdict"] = "UNVERIFIED"
        if "protocol_score" not in data:
            data["protocol_score"] = 0.5
    elif data.get("protocol_verdict") == "UNVERIFIED" and "protocol_score" not in data:
        data["protocol_score"] = 0.5

    cand_url = _validate_and_normalize_http_url(str(data.get("candidate_url") or ""), canonicalize=False)
    data["candidate_url"] = cand_url
    net_defaults = _extract_network_defaults_from_url(cand_url)
    for k, v in net_defaults.items():
        if not data.get(k) and v:
            data[k] = v
    if isinstance(data.get("scheme"), str) and data["scheme"].strip():
        data["scheme"] = data["scheme"].strip().lower()
    if not str(data.get("wiki_engine") or "").strip():
        data["wiki_engine"] = "none" if data.get("is_wiki") is False else _infer_engine_from_url(cand_url)

    return DiscoveredWikiTargetRecord.model_validate(data)


def _record_from_plain_url(raw_url: str) -> DiscoveredWikiTargetRecord | None:
    try:
        clean = _validate_and_normalize_http_url(raw_url, canonicalize=True)
    except ValueError:
        return None
    net = _extract_network_defaults_from_url(clean)
    return DiscoveredWikiTargetRecord(
        ip_address=net["ip_address"],
        cidr_subnet=net["cidr_subnet"],
        port=net["port"],
        scheme=net["scheme"],
        hostname=net["hostname"],
        candidate_url=clean,
        is_alive=True,
        is_wiki=True,
        pass1_status="wiki_confirmed",
        wiki_engine=_infer_engine_from_url(clean),
        wiki_confidence_score=0.80,
        protocol_verdict="UNVERIFIED",
        protocol_score=0.5,
    )


def _extract_records_from_json_obj(obj: Any) -> list[DiscoveredWikiTargetRecord]:
    if isinstance(obj, dict):
        if "targets" in obj and isinstance(obj["targets"], list):
            if obj.get("schema_version") and obj.get("source_service"):
                # Validate envelope metadata while still passing each target through full coercion/URL validation
                Pass1HandoffBundle.model_validate({**obj, "targets": []})
            bundle_job_id = obj.get("pass1_job_id")
            if isinstance(bundle_job_id, str) and bundle_job_id.strip().isdigit():
                bundle_job_id = int(bundle_job_id.strip())
            elif not isinstance(bundle_job_id, int) or isinstance(bundle_job_id, bool):
                bundle_job_id = None
            records: list[DiscoveredWikiTargetRecord] = []
            for item in obj["targets"]:
                if not isinstance(item, dict):
                    raise ValueError(
                        f"Expected JSON object in 'targets' array, got {type(item).__name__}"
                    )
                if (
                    bundle_job_id is not None
                    and item.get("source_pass1_job_id") is None
                    and item.get("pass1_job_id") is None
                ):
                    item = {**item, "source_pass1_job_id": bundle_job_id}
                records.append(_coerce_dict_to_handoff_record(item))
            return records
        if "wikis" in obj and isinstance(obj["wikis"], list):
            return [_coerce_dict_to_handoff_record(item) for item in obj["wikis"] if isinstance(item, dict)]
        if any(k in obj for k in ("candidate_url", "wiki_url", "url", "seed_url")):
            return [_coerce_dict_to_handoff_record(obj)]
        raise ValueError("JSON object does not contain 'targets', 'wikis', or 'candidate_url'.")
    if isinstance(obj, list):
        records = []
        for item in obj:
            if isinstance(item, dict):
                records.append(_coerce_dict_to_handoff_record(item))
            elif isinstance(item, str):
                rec = _record_from_plain_url(item)
                if rec is not None:
                    records.append(rec)
        return records
    raise ValueError(f"Unsupported JSON handoff top-level type: {type(obj).__name__}")


def _parse_csv_payload(text: str) -> list[DiscoveredWikiTargetRecord]:
    reader = csv.DictReader(io.StringIO(text), restval="")
    if not reader.fieldnames:
        return []
    records: list[DiscoveredWikiTargetRecord] = []
    for row in reader:
        if not any(str(v or "").strip() for k, v in row.items() if k is not None):
            continue
        cleaned = {str(k).strip(): ("" if v is None else v) for k, v in row.items() if k is not None}
        records.append(_coerce_dict_to_handoff_record(cleaned))
    return records


def _parse_jsonl_payload(text: str) -> list[DiscoveredWikiTargetRecord]:
    records: list[DiscoveredWikiTargetRecord] = []
    for line_no, raw_line in enumerate(text.splitlines(), 1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped, parse_constant=_reject_json_constant)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSONL at line {line_no}: {exc}") from exc
        if isinstance(obj, dict):
            records.append(_coerce_dict_to_handoff_record(obj))
        else:
            raise ValueError(f"Expected JSON object on JSONL line {line_no}, got {type(obj).__name__}")
    return records


def _parse_plain_urls_payload(text: str) -> list[DiscoveredWikiTargetRecord]:
    records: list[DiscoveredWikiTargetRecord] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        cleaned = re.sub(r"(?<!\s)\s+#.*$", "", line).strip()
        if not cleaned:
            continue
        if (
            cleaned.lower().startswith("preset:")
            and "," not in cleaned
            and not re.search(r"(?<!\s)\s+(?:https?://|preset:)", cleaned, re.IGNORECASE)
        ):
            from sentinal_wiki_spider.presets import load_preset_target_records

            for rec in load_preset_target_records(cleaned, raise_on_unknown=True):
                if rec.candidate_url not in seen:
                    seen.add(rec.candidate_url)
                    records.append(rec)
            continue
        for token in re.split(r"[\s,]+", cleaned):
            tok = token.strip()
            if not tok:
                continue
            if tok.lower().startswith("preset:"):
                from sentinal_wiki_spider.presets import load_preset_target_records

                for rec in load_preset_target_records(tok, raise_on_unknown=True):
                    if rec.candidate_url not in seen:
                        seen.add(rec.candidate_url)
                        records.append(rec)
                continue
            if not tok.lower().startswith(("http://", "https://")):
                continue
            rec = _record_from_plain_url(tok)
            if rec is not None and rec.candidate_url not in seen:
                seen.add(rec.candidate_url)
                records.append(rec)
    return records


def _looks_like_csv_header(first_line: str) -> bool:
    low = first_line.strip().lower()
    if not low or "://" in low or low.startswith(("{", "[", "#")):
        return False
    cols = [c.strip().strip('"').strip("'") for c in low.split(",")]
    return any(c in ("candidate_url", "wiki_url", "url", "seed_url") for c in cols)


def parse_handoff_payload(
    raw_content: str | bytes,
    *,
    format_hint: str = "auto",
) -> list[DiscoveredWikiTargetRecord]:
    """Parse Pass 1 handoff targets from JSONL, JSON bundle/list, CSV, or plain URL list."""
    if isinstance(raw_content, bytes):
        text = raw_content.decode("utf-8", errors="replace")
    else:
        text = str(raw_content or "")
    text = text.lstrip("\ufeff").strip()
    if not text:
        return []

    hint = (format_hint or "auto").strip().lower().lstrip(".")
    if hint in ("jsonl", "ndjson"):
        return _parse_jsonl_payload(text)
    if hint == "json":
        try:
            parsed = json.loads(text, parse_constant=_reject_json_constant)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON handoff payload: {exc}") from exc
        return _extract_records_from_json_obj(parsed)
    if hint == "csv":
        return _parse_csv_payload(text)
    if hint in ("urls", "txt", "url"):
        return _parse_plain_urls_payload(text)
    if hint != "auto":
        raise ValueError(f"Unsupported handoff format_hint: {format_hint!r}")

    # Auto-detect format
    if text[0] in ("{", "["):
        try:
            parsed = json.loads(text, parse_constant=_reject_json_constant)
        except json.JSONDecodeError:
            return _parse_jsonl_payload(text)
        return _extract_records_from_json_obj(parsed)

    first_non_empty = next((ln for ln in text.splitlines() if ln.strip()), "")
    if _looks_like_csv_header(first_non_empty):
        return _parse_csv_payload(text)

    return _parse_plain_urls_payload(text)


def load_targets_from_file(
    input_path: Path,
    *,
    format_hint: str = "auto",
) -> list[DiscoveredWikiTargetRecord]:
    """Load Pass 1 targets from a local JSONL, JSON, CSV, or URL file."""
    path = Path(input_path)
    if not path.is_file():
        raise FileNotFoundError(f"Target handoff file not found: {path}")
    eff_hint = format_hint
    if eff_hint == "auto":
        ext = path.suffix.lower().lstrip(".")
        if ext in ("jsonl", "ndjson", "json", "csv", "urls", "txt"):
            eff_hint = ext
    return parse_handoff_payload(path.read_bytes(), format_hint=eff_hint)


def _open_readonly_sqlite(db_path: Path) -> sqlite3.Connection:
    """Open a Pass 1 SQLite database strictly read-only without touching `-shm` when no active WAL exists."""
    resolved = db_path.resolve()
    wal_path = Path(f"{resolved}-wal")
    has_active_wal = wal_path.is_file() and wal_path.stat().st_size > 0
    query = "mode=ro" if has_active_wal else "mode=ro&immutable=1"
    conn = sqlite3.connect(f"{resolved.as_uri()}?{query}", uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON;")
    return conn


def load_targets_from_pass1_sqlite(
    sqlite_path: Path,
    *,
    only_wikis: bool = True,
    min_wiki_score: float = 0.0,
    pass1_job_id: int | None = None,
    exclude_restricted: bool = False,
) -> list[DiscoveredWikiTargetRecord]:
    """Read discovered wiki targets read-only from a Pass 1 SQLite database file."""
    path = Path(sqlite_path).resolve()
    if not path.is_file():
        raise FileNotFoundError(f"Pass 1 SQLite database not found: {path}")

    conn = _open_readonly_sqlite(path)
    try:
        cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(wiki_targets)").fetchall()
        }
        if not cols:
            raise ValueError(f"SQLite database has no `wiki_targets` table: {path}")

        clauses: list[str] = []
        params: list[Any] = []
        if only_wikis and "is_wiki" in cols:
            clauses.append("is_wiki = 1")
        if min_wiki_score > 0.0 and "wiki_confidence_score" in cols:
            clauses.append("wiki_confidence_score >= ?")
            params.append(float(min_wiki_score))
        if pass1_job_id is not None and "pass1_job_id" in cols:
            clauses.append("pass1_job_id = ?")
            params.append(int(pass1_job_id))
        if exclude_restricted and "pass1_status" in cols:
            clauses.append(
                "(pass1_status IS NULL OR pass1_status NOT IN ('wiki_requires_login', 'bot_challenged'))"
            )

        where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        order_sql = " ORDER BY id ASC" if "id" in cols else ""
        rows = conn.execute(f"SELECT * FROM wiki_targets{where_sql}{order_sql}", params).fetchall()

        records: list[DiscoveredWikiTargetRecord] = []
        for r in rows:
            raw_dict = dict(r)
            if not str(raw_dict.get("candidate_url") or "").strip():
                continue
            # Coalesce NULL values on legacy/migrated SQLite rows before Pydantic validation
            is_wiki_val = bool(raw_dict["is_wiki"]) if raw_dict.get("is_wiki") is not None else False
            raw_dict["is_wiki"] = is_wiki_val
            raw_dict["is_alive"] = bool(raw_dict["is_alive"]) if raw_dict.get("is_alive") is not None else False
            raw_dict["has_open_write_surface"] = (
                bool(raw_dict["has_open_write_surface"])
                if raw_dict.get("has_open_write_surface") is not None
                else False
            )
            raw_dict["is_get_mutation_candidate"] = (
                bool(raw_dict["is_get_mutation_candidate"])
                if raw_dict.get("is_get_mutation_candidate") is not None
                else False
            )
            if not raw_dict.get("pass1_status"):
                raw_dict["pass1_status"] = "wiki_confirmed" if is_wiki_val else "non_wiki_http"
            if not raw_dict.get("wiki_engine"):
                raw_dict["wiki_engine"] = "" if is_wiki_val else "none"
            if raw_dict.get("wiki_confidence_score") is None:
                raw_dict["wiki_confidence_score"] = 0.0
            if not raw_dict.get("protocol_verdict"):
                raw_dict["protocol_verdict"] = "UNVERIFIED"
            if raw_dict.get("protocol_score") is None:
                raw_dict["protocol_score"] = 0.5
            if raw_dict.get("pass1_ai_hint_score") is None:
                raw_dict["pass1_ai_hint_score"] = 0.0
            if raw_dict.get("port") in (None, "", 0):
                raw_dict.pop("port", None)
            if not raw_dict.get("scheme"):
                raw_dict.pop("scheme", None)
            records.append(_coerce_dict_to_handoff_record(raw_dict))
        return records
    finally:
        conn.close()


def _merge_query_params(
    existing_query: str,
    defaults: dict[str, Any],
) -> list[tuple[str, str]]:
    """Preserve explicit query params from caller URL and append defaults only when absent."""
    existing = parse_qsl(existing_query, keep_blank_values=True)
    existing_keys = {k for k, _ in existing}
    merged = list(existing)
    for k, v in defaults.items():
        if k not in existing_keys:
            merged.append((k, str(v)))
    return merged


def _build_pass1_api_fetch_urls(
    api_base_url: str,
    *,
    only_wikis: bool,
    min_wiki_score: float,
    pass1_job_id: int | None,
    exclude_restricted: bool,
) -> tuple[str, str | None, list[tuple[str, str]], list[tuple[str, str]]]:
    raw_str = str(api_base_url or "")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_str):
        raise ValueError(
            f"Invalid Pass 1 API URL (contains control characters): {api_base_url!r}"
        )
    clean = raw_str.strip()
    if not clean or any(ord(ch) <= 32 or ord(ch) == 127 for ch in clean):
        raise ValueError(
            f"Invalid Pass 1 API URL (contains whitespace or control characters): {api_base_url!r}"
        )
    split = safe_urlsplit(clean)
    if split.scheme.lower() not in ("http", "https") or not split.netloc or not split.hostname:
        raise ValueError(
            f"Invalid Pass 1 API URL (expected http:// or https:// with host): {api_base_url!r}"
        )
    try:
        parsed_port = split.port
    except ValueError as exc:
        raise ValueError(f"Invalid Pass 1 API URL port: {api_base_url!r}") from exc
    if parsed_port is not None and not (1 <= parsed_port <= 65535):
        raise ValueError(f"Pass 1 API URL port out of range (1-65535): {api_base_url!r}")

    base_params: dict[str, Any] = {
        "only_wikis": "true" if only_wikis else "false",
    }
    if pass1_job_id is not None:
        base_params["pass1_job_id"] = int(pass1_job_id)

    export_defaults: dict[str, Any] = {
        **base_params,
        "format": "json",
        "exclude_restricted": "true" if exclude_restricted else "false",
    }
    wikis_defaults: dict[str, Any] = {
        **base_params,
        "limit": 5000,
    }
    if min_wiki_score > 0.0:
        wikis_defaults["min_wiki_score"] = float(min_wiki_score)

    norm_path = split.path.rstrip("/")
    if norm_path.endswith(("/api/export", "/api/targets/export")):
        primary = urlunsplit((split.scheme.lower(), split.netloc, split.path, "", ""))
        fallback = None
        primary_params = _merge_query_params(split.query, export_defaults)
        fallback_params: list[tuple[str, str]] = []
    elif norm_path.endswith(("/api/wikis", "/api/targets")):
        primary = urlunsplit((split.scheme.lower(), split.netloc, split.path, "", ""))
        fallback = None
        primary_params = _merge_query_params(split.query, wikis_defaults)
        fallback_params = []
    else:
        prefix = norm_path  # "" for root or "/pass1" for subpath proxy mount
        primary = urlunsplit((split.scheme.lower(), split.netloc, f"{prefix}/api/export", "", ""))
        fallback = urlunsplit((split.scheme.lower(), split.netloc, f"{prefix}/api/wikis", "", ""))
        primary_params = _merge_query_params(split.query, export_defaults)
        fallback_params = _merge_query_params(split.query, wikis_defaults)

    try:
        httpx.URL(primary)
        if fallback is not None:
            httpx.URL(fallback)
    except httpx.InvalidURL as exc:
        raise ValueError(f"Invalid Pass 1 API URL: {api_base_url!r}") from exc

    return primary, fallback, primary_params, fallback_params


async def fetch_targets_from_pass1_api_async(
    api_base_url: str,
    *,
    only_wikis: bool = True,
    min_wiki_score: float = 0.35,
    pass1_job_id: int | None = None,
    exclude_restricted: bool = False,
    timeout_sec: float = 15.0,
) -> list[DiscoveredWikiTargetRecord]:
    """Fetch discovered wiki targets asynchronously from a running Pass 1 REST API."""
    primary_url, fallback_url, primary_params, fallback_params = _build_pass1_api_fetch_urls(
        api_base_url,
        only_wikis=only_wikis,
        min_wiki_score=min_wiki_score,
        pass1_job_id=pass1_job_id,
        exclude_restricted=exclude_restricted,
    )
    timeout = httpx.Timeout(
        connect=min(5.0, float(timeout_sec)),
        read=float(timeout_sec),
        write=min(10.0, float(timeout_sec)),
        pool=min(5.0, float(timeout_sec)),
    )
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        resp = await client.get(primary_url, params=primary_params)
        if resp.status_code == 404 and fallback_url is not None:
            resp = await client.get(fallback_url, params=fallback_params)
        resp.raise_for_status()
        raw_bytes = resp.content
        records = parse_handoff_payload(raw_bytes, format_hint="auto")

    decoded_head = raw_bytes.decode("utf-8", errors="replace").lstrip("\ufeff").strip()
    first_line = next((ln for ln in decoded_head.splitlines() if ln.strip()), "")
    is_plain_urls_response = (
        bool(decoded_head)
        and decoded_head[0] not in ("{", "[")
        and not _looks_like_csv_header(first_line)
    )

    filtered: list[DiscoveredWikiTargetRecord] = []
    for rec in records:
        if only_wikis and not rec.is_wiki:
            continue
        if min_wiki_score > 0.0 and float(rec.wiki_confidence_score) < float(min_wiki_score):
            continue
        if pass1_job_id is not None:
            if is_plain_urls_response:
                if rec.source_pass1_job_id not in (None, int(pass1_job_id)):
                    continue
            elif rec.source_pass1_job_id != int(pass1_job_id):
                continue
        if exclude_restricted and rec.pass1_status in _RESTRICTED_PASS1_STATUSES:
            continue
        filtered.append(rec)
    return filtered


def fetch_targets_from_pass1_api(
    api_base_url: str,
    *,
    only_wikis: bool = True,
    min_wiki_score: float = 0.35,
    pass1_job_id: int | None = None,
    exclude_restricted: bool = False,
    timeout_sec: float = 15.0,
) -> list[DiscoveredWikiTargetRecord]:
    """Synchronous wrapper around `fetch_targets_from_pass1_api_async`."""
    coro = fetch_targets_from_pass1_api_async(
        api_base_url,
        only_wikis=only_wikis,
        min_wiki_score=min_wiki_score,
        pass1_job_id=pass1_job_id,
        exclude_restricted=exclude_restricted,
        timeout_sec=timeout_sec,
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


def ingest_discovered_targets(
    session: Session,
    records: Sequence[DiscoveredWikiTargetRecord],
    *,
    only_wikis: bool = False,
    min_wiki_score: float = 0.0,
    exclude_restricted: bool = False,
) -> dict[str, Any]:
    """Upsert `DiscoveredWikiTargetRecord` objects into Pass 2's `wiki_targets` table."""
    repo = WikiSpiderRepository(session)
    upserted_rows: dict[int, Any] = {}
    upserted_order: list[int] = []
    excluded_restricted_urls: set[str] = set()

    for rec in records:
        if only_wikis and not rec.is_wiki:
            continue
        if min_wiki_score > 0.0 and float(rec.wiki_confidence_score) < float(min_wiki_score):
            continue

        clean_url = rec.candidate_url.strip()
        is_restricted = rec.pass1_status in _RESTRICTED_PASS1_STATUSES
        if is_restricted and exclude_restricted:
            excluded_restricted_urls.add(clean_url)
            continue

        row = repo.import_handoff_target(rec)
        rid = int(row.id)
        if rid not in upserted_rows:
            upserted_order.append(rid)
        upserted_rows[rid] = row
        excluded_restricted_urls.discard(clean_url)

    session.flush()

    crawlable_ids: list[int] = []
    skipped_restricted_count = len(excluded_restricted_urls)
    for rid in upserted_order:
        row = upserted_rows[rid]
        row_is_restricted = (
            row.pass1_status in _RESTRICTED_PASS1_STATUSES
            or row.pass2_status in ("requires_login", "bot_challenged")
            or row.ai_verdict in ("requires_login", "bot_challenged")
        )
        if row_is_restricted:
            skipped_restricted_count += 1
            continue
        if (
            row.is_wiki
            and row.pass1_status not in _REJECTED_PASS1_STATUSES
            and row.pass2_status not in ("rejected_catchall", "clustered_alias")
            and row.ai_verdict != "rejected_non_wiki"
        ):
            crawlable_ids.append(rid)

    return {
        "imported_count": len(upserted_order),
        "crawlable_wiki_ids": crawlable_ids,
        "wiki_target_ids": upserted_order,
        "skipped_restricted_count": skipped_restricted_count,
    }


__all__ = [
    "fetch_targets_from_pass1_api",
    "fetch_targets_from_pass1_api_async",
    "ingest_discovered_targets",
    "load_targets_from_file",
    "load_targets_from_pass1_sqlite",
    "parse_handoff_payload",
    "validate_and_normalize_http_url",
]
