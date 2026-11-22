"""REST API Routes for SentinalWikiSpider (Pass 2 Target Ingestion, Deep Crawl, Diffs, Forensics & Exports)."""

from __future__ import annotations

import asyncio
import json
import queue
import re
import sqlite3
import threading
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path, PureWindowsPath
from typing import Annotated, Any, Literal
from urllib.parse import quote

import httpx
from fastapi import APIRouter, Body, HTTPException, Query
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field

from sentinal_wiki_spider.config import settings
from sentinal_wiki_spider.crawler.adapters.base import infer_wiki_page_kind
from sentinal_wiki_spider.crawler.cdp_instrumentation import extract_forms_from_html
from sentinal_wiki_spider.crawler.mutation_probe import inspect_url_and_forms_for_get_mutation
from sentinal_wiki_spider.crawler.pass2_orchestrator import (
    Pass2JobConfig,
    execute_pass2_crawl,
    pause_pass2_job,
    resume_pass2_job,
    stop_pass2_job,
)
from sentinal_wiki_spider.crawler.selenium_browser import verify_page_offline_dom
from sentinal_wiki_spider.db.engine import export_sqlite_snapshot_bytes, get_session
from sentinal_wiki_spider.db.repositories import (
    WikiSpiderRepository,
    serialize_pass2_job,
    serialize_wiki_target,
)
from sentinal_wiki_spider.forensics.app_fingerprints import (
    fingerprint_html_surface,
    has_authentic_wiki_markers,
)
from sentinal_wiki_spider.forensics.classifier import score_and_classify_population
from sentinal_wiki_spider.forensics.corpus_correlator import get_cached_correlator
from sentinal_wiki_spider.forensics.decoder import (
    decode_recursive_payloads,
    extract_urls_from_text,
    normalize_encoding,
)
from sentinal_wiki_spider.forensics.diff_engine import extract_prompt_envelopes
from sentinal_wiki_spider.forensics.exporter import (
    EXPORT_FIELD_CATALOG,
    EXPORT_PRESETS,
    build_customized_export,
    export_findings_csv,
    export_findings_jsonl,
    export_findings_sarif,
    normalize_export_fields,
    render_wiki_html_report,
    wiki_export_slug,
)
from sentinal_wiki_spider.forensics.handle_sanitizer import is_synthetic_handle, sanitize_author_handle
from sentinal_wiki_spider.forensics.noise_gates import (
    check_g3_http_status_and_tombstone,
    check_g4_url_self_echo,
    is_static_asset_url,
    is_url_unquote_only_chain,
)
from sentinal_wiki_spider.forensics.noise_stripper import extract_clean_evidence_for_finding
from sentinal_wiki_spider.forensics.payload_formatter import format_carrier_chain
from sentinal_wiki_spider.forensics.portrait_summarizer import summarize_handle_cohort_metrics
from sentinal_wiki_spider.forensics.redactor import redact_text_with_audit
from sentinal_wiki_spider.forensics.scoring import (
    compute_composite_score,
    compute_cooccurrence_bonus,
)
from sentinal_wiki_spider.forensics.sig_verifiers import VerificationContext, verify_finding_semantics
from sentinal_wiki_spider.forensics.signatures import (
    RECOVERED_SEQUENCES,
    SIGNATURE_RULES,
    analyze_handle_morphology,
    detect_clock_drift,
    evaluate_signatures,
)
from sentinal_wiki_spider.forensics.target_ingestor import (
    _coerce_dict_to_handoff_record,
    fetch_targets_from_pass1_api_async,
    ingest_discovered_targets,
    load_targets_from_pass1_sqlite,
    parse_handoff_payload,
    validate_and_normalize_http_url,
)
from sentinal_wiki_spider.forensics.vault_compiler import compile_vault_from_db
from sentinal_wiki_spider.handoff_models import DiscoveredWikiTargetRecord
from sentinal_wiki_spider.presets import (
    get_wiki_preset,
    get_wiki_presets,
    is_preset_spec,
    load_preset_target_records_many,
    serialize_wiki_preset,
    summarize_preset_groups,
    validate_preset_spec_syntax,
)
from sentinal_wiki_spider.validation_models import (
    BrowserDOMVerdict,
    DecodedPayloadRecord,
    ExportedFindingRecord,
    GateDecision,
    NormalizedFinding,
    NormalizedPage,
    NormalizedRevision,
    NormalizedTarget,
)

router = APIRouter(prefix="/api", tags=["wiki-spider"])

TELEMETRY_EVENTS: list[dict[str, Any]] = []
TELEMETRY_SUBSCRIBERS: list[queue.Queue[dict[str, Any]]] = []
_TELEMETRY_LOCK = threading.Lock()
_SQLITE_MAGIC = b"SQLite format 3\x00"


def broadcast_telemetry_event(event: dict[str, Any]) -> None:
    with _TELEMETRY_LOCK:
        TELEMETRY_EVENTS.append(event)
        if len(TELEMETRY_EVENTS) > 300:
            del TELEMETRY_EVENTS[:-300]
        for q in list(TELEMETRY_SUBSCRIBERS):
            try:
                q.put_nowait(event)
            except Exception:
                pass


class Pass2CrawlRequest(BaseModel):
    name: str = "Pass 2 Deep Wiki AI Crawl"
    wiki_target_ids: list[Annotated[int, Field(ge=1)]] = Field(default_factory=list)
    seed_urls: list[str] = Field(default_factory=list)
    preset_ids: list[str] = Field(default_factory=list)
    only_unverified: bool = False
    retry_failed: bool = False
    min_wiki_score: float = Field(default=0.35, ge=0.0, le=1.0, allow_inf_nan=False)
    concurrency: int = Field(default=16, ge=1, le=512)
    pass2_workers: int | None = Field(default=None, ge=1, le=512)
    workers: int | None = Field(default=None, ge=1, le=512)
    max_pages_per_wiki: int = Field(default=30, ge=1, le=500)
    max_depth: int = Field(default=2, ge=0, le=6)
    follow_revision_history: bool = True
    fetch_raw_wikitext: bool = True
    browser_engine: Literal["selenium", "hybrid", "playwright", "httpx"] = Field(
        default_factory=lambda: settings.pass2_browser_engine  # type: ignore[arg-type]
    )
    browser_pool_size: int = Field(default_factory=lambda: settings.pass2_browser_pool_size, ge=1, le=8)
    headless: bool = Field(default_factory=lambda: settings.pass2_headless)
    capture_screenshots: bool = Field(default_factory=lambda: settings.pass2_capture_screenshots)
    capture_cdp_har: bool = Field(default_factory=lambda: settings.pass2_capture_cdp_har)
    deduplicate_host_clusters: bool = Field(default_factory=lambda: settings.deduplicate_host_clusters)
    source_pass1_job_id: int | None = None
    sync: bool = False


class ImportTargetsRequest(BaseModel):
    targets: list[DiscoveredWikiTargetRecord] = Field(default_factory=list)
    preset_ids: list[str] = Field(default_factory=list)
    raw_content: str | None = None
    format_hint: str = "auto"
    pass1_sqlite_path: str | None = None
    pass1_api_url: str | None = None
    pass1_job_id: int | None = None
    only_wikis: bool = True
    min_wiki_score: float = Field(default=0.35, ge=0.0, le=1.0, allow_inf_nan=False)
    exclude_restricted: bool = False
    auto_crawl: bool = False
    crawl_config: Pass2CrawlRequest | None = None


class CompileVaultRequest(BaseModel):
    output_subdir: str | None = None
    wiki_ids: list[Annotated[int, Field(ge=1)]] | None = None
    curated_only: bool = False


class InspectPayloadRequest(BaseModel):
    url: str = "https://wikiservice.at/dse/wiki.cgi?WillkommenImWiki"
    text: str = ""
    body_text: str | None = None
    author_handle: str = "(dry-run-probe)"


class ReviewFilterParams(BaseModel):
    wiki_id: int | None = None
    page_id: int | None = None
    rule_id: str | None = None
    family: str | None = None
    severity: str | None = None
    technique_lane: str | None = None
    in_results: Literal["all", "in_results", "not_in_results"] = "all"
    q: str | None = None


class AddResultsItemsRequest(BaseModel):
    finding_ids: list[int] = Field(default_factory=list)
    reviewer_note: str | None = None
    priority_tag: str | None = None
    add_all_matching: bool = False
    filters: ReviewFilterParams | None = None


class UpdateResultItemRequest(BaseModel):
    reviewer_note: str | None = None
    priority_tag: str | None = None


class RemoveResultsItemsRequest(BaseModel):
    finding_ids: list[int] = Field(default_factory=list)
    wiki_id: int | None = None
    clear_all: bool = False


class CustomResultsExportRequest(BaseModel):
    format: Literal["json", "jsonl", "csv", "markdown", "md", "html", "sarif"] = "json"
    fields: list[str] | None = None
    report_title: str = "SentinalWikiSpider — Curated Forensic Results"
    analyst_name: str = ""
    report_notes: str = ""
    sort_by: Literal["added_desc", "added_asc", "severity", "confidence", "rule_id", "wiki_url"] = "added_desc"
    group_by: Literal["none", "wiki", "rule", "severity"] = "none"
    snippet_max_chars: int = Field(default=0, ge=0, le=500000)
    finding_ids: list[int] | None = None
    wiki_id: int | None = None
    filename: str | None = None
    include_rejected: bool = False


class SavePerWikiExportRequest(BaseModel):
    format: Literal["json", "jsonl", "csv", "markdown", "md", "html", "sarif"] = "json"
    fields: list[str] | None = None
    report_title: str = "SentinalWikiSpider — Curated Forensic Results"
    analyst_name: str = ""
    report_notes: str = ""
    sort_by: Literal["added_desc", "added_asc", "severity", "confidence", "rule_id", "wiki_url"] = "added_desc"
    snippet_max_chars: int = Field(default=0, ge=0, le=500000)
    wiki_ids: list[Annotated[int, Field(ge=1)]] | None = None
    directory_prefix: str = ""
    include_rejected: bool = False


def _validate_sqlite_import_path(raw_path: str) -> Path:
    raw = str(raw_path or "")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise HTTPException(status_code=400, detail="Invalid Pass 1 SQLite path.")
    cleaned = raw.strip()
    if not cleaned:
        raise HTTPException(status_code=400, detail="Invalid Pass 1 SQLite path.")
    candidate = Path(cleaned)
    for part in candidate.parts:
        if part in (candidate.anchor, candidate.drive):
            continue
        if any(ch in '<>:"|?*' for ch in part):
            raise HTTPException(status_code=400, detail="Invalid Pass 1 SQLite path.")
    try:
        path = candidate.resolve()
    except OSError as exc:
        raise HTTPException(status_code=400, detail="Invalid Pass 1 SQLite path.") from exc
    if not path.is_file():
        raise HTTPException(status_code=404, detail=f"Pass 1 SQLite database not found: {cleaned}")
    try:
        with path.open("rb") as fh:
            header = fh.read(len(_SQLITE_MAGIC))
    except OSError as exc:
        raise HTTPException(status_code=400, detail=f"Cannot read Pass 1 SQLite database: {exc}") from exc
    if header != _SQLITE_MAGIC:
        raise HTTPException(status_code=400, detail="Provided pass1_sqlite_path is not a valid SQLite 3 database.")
    return path


def _validate_seed_urls_and_presets(
    seed_urls: list[str] | None,
    preset_ids: list[str] | None = None,
) -> tuple[list[str], list[str], list[DiscoveredWikiTargetRecord]]:
    validated_urls: list[str] = []
    collected_preset_specs: list[str] = []

    for raw_pid in preset_ids or []:
        raw_str = str(raw_pid or "")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_str):
            raise HTTPException(
                status_code=400,
                detail=f"Invalid preset_id (contains control characters): {raw_pid!r}",
            )
        trimmed = raw_str.strip()
        if not trimmed:
            raise HTTPException(status_code=400, detail="Preset ID cannot be empty.")
        try:
            clean_pid = validate_preset_spec_syntax(trimmed)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if clean_pid not in collected_preset_specs:
            collected_preset_specs.append(clean_pid)

    for raw in seed_urls or []:
        raw_str = str(raw or "")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_str):
            raise HTTPException(
                status_code=400,
                detail=f"Invalid seed URL (contains control characters): {raw!r}",
            )
        trimmed = raw_str.strip()
        if not trimmed:
            continue
        if is_preset_spec(trimmed):
            try:
                clean_pid = validate_preset_spec_syntax(trimmed)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            if clean_pid not in collected_preset_specs:
                collected_preset_specs.append(clean_pid)
            continue
        try:
            clean = validate_and_normalize_http_url(trimmed, canonicalize=True)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if clean not in validated_urls:
            validated_urls.append(clean)

    preset_records: list[DiscoveredWikiTargetRecord] = []
    if collected_preset_specs:
        try:
            preset_records = load_preset_target_records_many(
                collected_preset_specs,
                raise_on_unknown=True,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    return validated_urls, collected_preset_specs, preset_records


def _launch_pass2_crawl(req: Pass2CrawlRequest) -> dict[str, Any]:
    clean_seeds, preset_specs, preset_records = _validate_seed_urls_and_presets(
        req.seed_urls,
        req.preset_ids,
    )
    if any(int(x) <= 0 for x in req.wiki_target_ids):
        raise HTTPException(
            status_code=400,
            detail="wiki_target_ids must contain only positive integer IDs (>= 1).",
        )
    had_explicit_targets = bool(req.wiki_target_ids) or bool(clean_seeds) or bool(preset_specs)
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        target_ids = list(dict.fromkeys(int(x) for x in req.wiki_target_ids))
        if preset_records:
            if req.source_pass1_job_id is not None:
                preset_records = [
                    rec.model_copy(update={"source_pass1_job_id": req.source_pass1_job_id})
                    if rec.source_pass1_job_id is None
                    else rec
                    for rec in preset_records
                ]
            preset_ingest = ingest_discovered_targets(
                session,
                preset_records,
                only_wikis=False,
                min_wiki_score=0.0,
            )
            session.commit()
            skip_statuses = ("running", "queued") if req.retry_failed else ("running", "queued", "failed")
            for wid in preset_ingest["crawlable_wiki_ids"]:
                row = repo.get_wiki_target(wid)
                if row is None:
                    continue
                if req.only_unverified and (
                    row.ai_verdict != "unverified" or row.pass2_status in skip_statuses
                ):
                    continue
                if wid not in target_ids:
                    target_ids.append(wid)
        if not had_explicit_targets and not target_ids and not clean_seeds:
            skip_statuses = ("running", "queued") if req.retry_failed else ("running", "queued", "failed")
            confirmed = repo.list_wiki_targets(
                only_wikis=True,
                min_wiki_score=req.min_wiki_score,
                ai_verdict="unverified" if req.only_unverified else None,
                limit=5000,
            )
            target_ids = [
                w.id
                for w in confirmed
                if not (req.only_unverified and w.pass2_status in skip_statuses)
                and w.pass1_status not in ("wiki_requires_login", "bot_challenged", "non_wiki_app_shell", "false_wiki_catchall", "false_wiki_non_wiki_app")
                and w.pass2_status not in ("requires_login", "bot_challenged", "rejected_catchall")
                and w.ai_verdict not in ("requires_login", "bot_challenged", "rejected_non_wiki")
            ]

        if not target_ids and not clean_seeds:
            return {
                "pass2_job_id": None,
                "status": "no_qualifying_wikis",
                "wikis_planned": 0,
            }

        p2_workers = (
            req.pass2_workers
            if req.pass2_workers is not None
            else (req.workers if req.workers is not None else req.concurrency)
        )
        cfg = Pass2JobConfig(
            name=req.name,
            wiki_target_ids=target_ids,
            seed_urls=clean_seeds,
            concurrency=p2_workers,
            max_pages_per_wiki=req.max_pages_per_wiki,
            max_depth=req.max_depth,
            follow_revision_history=req.follow_revision_history,
            fetch_raw_wikitext=req.fetch_raw_wikitext,
            browser_engine=req.browser_engine,
            browser_pool_size=req.browser_pool_size,
            headless=req.headless,
            capture_screenshots=req.capture_screenshots,
            capture_cdp_har=req.capture_cdp_har,
            deduplicate_host_clusters=req.deduplicate_host_clusters,
            source_pass1_job_id=req.source_pass1_job_id,
        )

        if req.sync:
            return execute_pass2_crawl(session, cfg, event_callback=broadcast_telemetry_event)

        job = repo.create_pass2_job(
            name=req.name,
            wiki_target_ids=target_ids,
            seed_urls=clean_seeds,
            source_pass1_job_id=req.source_pass1_job_id,
            browser_engine=req.browser_engine,
            crawl_config={
                "concurrency": p2_workers,
                "max_pages_per_wiki": req.max_pages_per_wiki,
                "max_depth": req.max_depth,
                "follow_revision_history": req.follow_revision_history,
                "fetch_raw_wikitext": req.fetch_raw_wikitext,
                "browser_engine": req.browser_engine,
                "browser_pool_size": req.browser_pool_size,
                "headless": req.headless,
                "capture_screenshots": req.capture_screenshots,
                "capture_cdp_har": req.capture_cdp_har,
            },
        )
        job.status = "queued"
        session.commit()
        job_id = job.id

    def _run_bg() -> None:
        try:
            with get_session() as bg_session:
                execute_pass2_crawl(
                    bg_session,
                    cfg,
                    event_callback=broadcast_telemetry_event,
                    job_id=job_id,
                )
        except Exception as exc:
            with get_session() as err_session:
                err_repo = WikiSpiderRepository(err_session)
                err_repo.update_pass2_job(job_id, status="failed", finished=True)
                err_session.commit()
            broadcast_telemetry_event(
                {"event": "pass2_failed", "pass2_job_id": job_id, "error": str(exc)[:300]}
            )

    threading.Thread(target=_run_bg, daemon=True, name=f"pass2-job-{job_id}").start()
    return {
        "pass2_job_id": job_id,
        "status": "queued",
        "concurrency": p2_workers,
        "wiki_target_ids": target_ids,
        "seed_urls": clean_seeds,
    }


@router.get("/overview")
def api_overview() -> dict[str, Any]:
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        return repo.get_overview()


@router.get("/presets")
def api_presets(
    group: str | None = Query(default=None),
    q: str | None = Query(default=None),
    include_targets: bool = Query(default=False),
) -> dict[str, Any]:
    """List dynamically discovered wiki preset files from `settings.presets_dir`."""
    all_presets = get_wiki_presets(include_targets=False)
    groups = summarize_preset_groups(all_presets)
    if group is None and not (q or "").strip() and not include_targets:
        filtered = all_presets
    else:
        filtered = get_wiki_presets(
            include_targets=include_targets,
            group=group,
            query=q,
        )
    return {
        "presets_dir": str(Path(settings.presets_dir).resolve()),
        "total": len(filtered),
        "total_all": len(all_presets),
        "total_targets": sum(p.target_count for p in filtered),
        "groups": groups,
        "presets": [
            serialize_wiki_preset(p, include_targets=include_targets)
            for p in filtered
        ],
    }


@router.get("/presets/detail")
def api_preset_detail(preset_id: str = Query(..., min_length=1)) -> dict[str, Any]:
    """Return full metadata and target URL list for one wiki preset file."""
    try:
        clean_id = validate_preset_spec_syntax(preset_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    preset = get_wiki_preset(clean_id, include_targets=True)
    if preset is None:
        raise HTTPException(status_code=404, detail=f"Preset not found: {preset_id}")
    return serialize_wiki_preset(preset, include_targets=True)


@router.post("/targets/import")
async def api_import_targets(req: ImportTargetsRequest) -> dict[str, Any]:
    """Import discovered wiki targets from Pass 1 JSONL/JSON/CSV/URLs, presets, Pass 1 SQLite, or Pass 1 API."""
    if not (
        req.targets
        or req.preset_ids
        or (req.raw_content and req.raw_content.strip())
        or (req.pass1_sqlite_path and req.pass1_sqlite_path.strip())
        or (req.pass1_api_url and req.pass1_api_url.strip())
    ):
        raise HTTPException(
            status_code=400,
            detail="Provide at least one of targets, preset_ids, raw_content, pass1_sqlite_path, or pass1_api_url.",
        )

    # Validate crawl_config.seed_urls & preset_ids upfront before committing imported rows
    if req.auto_crawl and req.crawl_config and (req.crawl_config.seed_urls or req.crawl_config.preset_ids):
        _validate_seed_urls_and_presets(req.crawl_config.seed_urls, req.crawl_config.preset_ids)

    collected: list[DiscoveredWikiTargetRecord] = []

    try:
        for item in req.targets:
            item_dict = item.model_dump(mode="python", exclude_unset=True)
            if req.pass1_job_id is not None and item_dict.get("source_pass1_job_id") is None:
                item_dict["source_pass1_job_id"] = req.pass1_job_id
            collected.append(_coerce_dict_to_handoff_record(item_dict))

        if req.preset_ids:
            for raw_pid in req.preset_ids:
                if any(ord(ch) < 32 or ord(ch) == 127 for ch in str(raw_pid or "")):
                    raise ValueError(f"Invalid preset_id (contains control characters): {raw_pid!r}")
                if not str(raw_pid or "").strip():
                    raise ValueError("Preset ID cannot be empty.")
            preset_records = load_preset_target_records_many(req.preset_ids, raise_on_unknown=True)
            if req.pass1_job_id is not None:
                preset_records = [
                    rec.model_copy(update={"source_pass1_job_id": req.pass1_job_id})
                    if rec.source_pass1_job_id is None
                    else rec
                    for rec in preset_records
                ]
            collected.extend(preset_records)

        if req.raw_content and req.raw_content.strip():
            raw_records = parse_handoff_payload(req.raw_content, format_hint=req.format_hint)
            if req.pass1_job_id is not None:
                raw_records = [
                    rec.model_copy(update={"source_pass1_job_id": req.pass1_job_id})
                    if rec.source_pass1_job_id is None
                    else rec
                    for rec in raw_records
                ]
            collected.extend(raw_records)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if req.pass1_sqlite_path and req.pass1_sqlite_path.strip():
        sqlite_path = _validate_sqlite_import_path(req.pass1_sqlite_path)
        try:
            sqlite_records = await asyncio.to_thread(
                load_targets_from_pass1_sqlite,
                sqlite_path,
                only_wikis=req.only_wikis,
                min_wiki_score=req.min_wiki_score,
                pass1_job_id=req.pass1_job_id,
                exclude_restricted=req.exclude_restricted,
            )
        except (ValueError, sqlite3.Error) as exc:
            raise HTTPException(status_code=400, detail=f"Failed reading Pass 1 SQLite DB: {exc}") from exc
        collected.extend(sqlite_records)

    if req.pass1_api_url and req.pass1_api_url.strip():
        try:
            api_records = await fetch_targets_from_pass1_api_async(
                req.pass1_api_url,
                only_wikis=req.only_wikis,
                min_wiki_score=req.min_wiki_score,
                pass1_job_id=req.pass1_job_id,
                exclude_restricted=req.exclude_restricted,
            )
        except (ValueError, httpx.InvalidURL) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except httpx.HTTPError as exc:
            raise HTTPException(
                status_code=502,
                detail=f"Failed to fetch targets from Pass 1 API ({req.pass1_api_url}): {exc}",
            ) from exc
        collected.extend(api_records)

    def _ingest_sync() -> dict[str, Any]:
        with get_session() as session:
            res = ingest_discovered_targets(
                session,
                collected,
                only_wikis=req.only_wikis,
                min_wiki_score=req.min_wiki_score,
                exclude_restricted=req.exclude_restricted,
            )
            session.commit()
            return res

    ingest_res = await asyncio.to_thread(_ingest_sync)
    broadcast_telemetry_event(
        {
            "event": "targets_imported",
            "ts": datetime.now(UTC).isoformat(),
            "imported_count": ingest_res["imported_count"],
            "crawlable_count": len(ingest_res["crawlable_wiki_ids"]),
            "skipped_restricted_count": ingest_res["skipped_restricted_count"],
            "auto_crawl": bool(req.auto_crawl),
        }
    )

    response_payload: dict[str, Any] = {
        "ok": True,
        **ingest_res,
        "pass2_job_id": None,
        "crawl": None,
    }

    if req.auto_crawl:
        crawlable = ingest_res["crawlable_wiki_ids"]
        if crawlable:
            base_cfg = req.crawl_config or Pass2CrawlRequest()
            merged_cfg = base_cfg.model_copy(
                update={
                    "wiki_target_ids": list(
                        dict.fromkeys([*(base_cfg.wiki_target_ids or []), *crawlable])
                    ),
                    "source_pass1_job_id": base_cfg.source_pass1_job_id or req.pass1_job_id,
                }
            )
            crawl_res = await asyncio.to_thread(_launch_pass2_crawl, merged_cfg)
            response_payload["crawl"] = crawl_res
            response_payload["pass2_job_id"] = crawl_res.get("pass2_job_id")
        else:
            response_payload["crawl"] = {
                "pass2_job_id": None,
                "status": "no_qualifying_wikis",
                "wikis_planned": 0,
            }

    return response_payload


@router.get("/wikis")
def api_list_wikis(
    only_wikis: bool = Query(default=True),
    ai_verdict: str | None = Query(default=None),
    wiki_engine: str | None = Query(default=None),
    min_wiki_score: float | None = Query(default=None, ge=0.0, le=1.0),
    min_ai_score: float | None = Query(default=None, ge=0.0, le=1.0),
    pass1_job_id: int | None = Query(default=None),
    pass2_status: str | None = Query(default=None),
    q: str | None = Query(default=None),
    limit: int = Query(default=500, ge=1, le=5000),
) -> dict[str, Any]:
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        rows = repo.list_wiki_targets(
            only_wikis=only_wikis,
            ai_verdict=ai_verdict,
            wiki_engine=wiki_engine,
            min_wiki_score=min_wiki_score,
            min_ai_score=min_ai_score,
            pass1_job_id=pass1_job_id,
            pass2_status=pass2_status,
            q=q,
            limit=limit,
        )
        return {"wikis": [serialize_wiki_target(w) for w in rows]}


@router.get("/wikis/{wiki_id}")
def api_wiki_detail(wiki_id: int) -> dict[str, Any]:
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        detail = repo.get_wiki_detail(wiki_id)
        if detail is None:
            raise HTTPException(status_code=404, detail=f"WikiTarget #{wiki_id} not found")
        return detail


@router.post("/pass2/crawl")
@router.post("/crawl")
def api_pass2_crawl(req: Pass2CrawlRequest) -> dict[str, Any]:
    return _launch_pass2_crawl(req)


@router.get("/pass2/jobs")
@router.get("/jobs")
def api_pass2_jobs(limit: int = Query(default=30, ge=1, le=200)) -> dict[str, Any]:
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        jobs = repo.list_pass2_jobs(limit=limit)
        return {"jobs": [serialize_pass2_job(j) for j in jobs]}


@router.post("/pass2/jobs/{job_id}/{action}")
@router.post("/jobs/{job_id}/{action}")
def api_pass2_job_control(
    job_id: int,
    action: Literal["pause", "resume", "stop"],
) -> dict[str, Any]:
    with get_session() as session:
        if action == "pause":
            res = pause_pass2_job(session, job_id)
        elif action == "resume":
            res = resume_pass2_job(session, job_id)
        else:
            res = stop_pass2_job(session, job_id)
        if res is None:
            raise HTTPException(status_code=404, detail=f"Pass 2 job #{job_id} not found")
        broadcast_telemetry_event({"event": f"pass2_{action}", **res})
        return res


@router.get("/pages/{page_id}")
def api_page_detail(page_id: int) -> dict[str, Any]:
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        detail = repo.get_page_detail(page_id)
        if detail is None:
            raise HTTPException(status_code=404, detail=f"WikiPage #{page_id} not found")
        return detail


def _read_safe_screenshot_bytes(raw_path: str | None) -> bytes:
    if not raw_path:
        raise HTTPException(status_code=404, detail="No screenshot captured for this resource.")
    p = Path(raw_path).resolve()
    shots_root = Path(settings.screenshots_dir).resolve()
    if not p.is_file() or not p.is_relative_to(shots_root):
        raise HTTPException(status_code=404, detail="Screenshot file unavailable on disk.")
    return p.read_bytes()


@router.get("/pages/{page_id}/screenshot")
def api_page_screenshot(
    page_id: int,
    kind: Literal["full", "element"] = Query(default="full"),
) -> Response:
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        detail = repo.get_page_detail(page_id)
        if detail is None:
            raise HTTPException(status_code=404, detail=f"WikiPage #{page_id} not found")
        pg = detail["page"]
        raw_path = (
            pg.get("screenshot_element_path") or pg.get("screenshot_full_path")
            if kind == "element"
            else pg.get("screenshot_full_path")
        )
    data = _read_safe_screenshot_bytes(raw_path)
    return Response(content=data, media_type="image/png")


@router.get("/wikis/{wiki_id}/screenshot")
def api_wiki_screenshot(wiki_id: int) -> Response:
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        detail = repo.get_wiki_detail(wiki_id)
        if detail is None:
            raise HTTPException(status_code=404, detail=f"WikiTarget #{wiki_id} not found")
        raw_path = detail["wiki"].get("landing_screenshot_path")
        if not raw_path:
            for pg in detail.get("pages") or []:
                if pg.get("screenshot_full_path"):
                    raw_path = pg["screenshot_full_path"]
                    break
    data = _read_safe_screenshot_bytes(raw_path)
    return Response(content=data, media_type="image/png")


@router.get("/revisions/{rev_id}/diff")
def api_revision_diff(rev_id: int) -> dict[str, Any]:
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        diff = repo.get_revision_diff_detail(rev_id)
        if diff is None:
            raise HTTPException(status_code=404, detail=f"WikiRevision #{rev_id} not found")
        return diff


@router.get("/findings")
def api_findings(
    wiki_id: int | None = Query(default=None),
    page_id: int | None = Query(default=None),
    rule_id: str | None = Query(default=None),
    family: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    technique_lane: str | None = Query(default=None),
    in_results: Literal["all", "in_results", "not_in_results"] = Query(default="all"),
    q: str | None = Query(default=None),
    sort_by: Literal["confidence", "severity", "newest", "rule_id"] = Query(default="confidence"),
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=500, ge=1, le=5000),
) -> dict[str, Any]:
    in_res_flag = True if in_results == "in_results" else (False if in_results == "not_in_results" else None)
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        items = repo.list_findings(
            wiki_id=wiki_id,
            page_id=page_id,
            rule_id=rule_id,
            family=family,
            severity=severity,
            technique_lane=technique_lane,
            in_results=in_res_flag,
            q=q,
            sort_by=sort_by,
            offset=offset,
            limit=limit,
        )
        return {"findings": items, "total": len(items)}


@router.get("/review/findings")
def api_review_findings(
    wiki_id: int | None = Query(default=None),
    page_id: int | None = Query(default=None),
    rule_id: str | None = Query(default=None),
    family: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    technique_lane: str | None = Query(default=None),
    in_results: Literal["all", "in_results", "not_in_results"] = Query(default="all"),
    q: str | None = Query(default=None),
    sort_by: Literal["confidence", "severity", "newest", "rule_id"] = Query(default="confidence"),
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=250, ge=1, le=5000),
) -> dict[str, Any]:
    in_res_flag = True if in_results == "in_results" else (False if in_results == "not_in_results" else None)
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        return repo.query_review_findings(
            wiki_id=wiki_id,
            page_id=page_id,
            rule_id=rule_id,
            family=family,
            severity=severity,
            technique_lane=technique_lane,
            in_results=in_res_flag,
            q=q,
            sort_by=sort_by,
            offset=offset,
            limit=limit,
        )


@router.get("/findings/{finding_id}")
def api_finding_dossier(finding_id: int) -> dict[str, Any]:
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        dossier = repo.get_finding_dossier(finding_id)
        if dossier is None:
            raise HTTPException(status_code=404, detail=f"WikiFinding #{finding_id} not found")
        return dossier


@router.get("/handles")
def api_handles(
    wiki_id: int | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
) -> dict[str, Any]:
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        profiles = repo.list_handle_profiles(wiki_id=wiki_id, limit=limit)
        handles = repo.list_handles(wiki_id=wiki_id, limit=limit)
        cohort_summary = summarize_handle_cohort_metrics(profiles)
        return {"handles": handles, "total": len(handles), "cohort_summary": cohort_summary}


@router.get("/rules")
def api_rules() -> dict[str, Any]:
    rules = [
        {
            "rule_id": r.rule_id,
            "name": r.name,
            "family": r.family,
            "technique_lane": r.technique_lane,
            "severity": r.severity,
            "base_confidence": r.base_confidence,
            "wiki_tier": r.wiki_tier,
            "description": r.description,
        }
        for r in SIGNATURE_RULES
    ]
    sequences = [asdict(s) for s in RECOVERED_SEQUENCES]
    return {
        "rules": rules,
        "sequences": sequences,
        "rules_count": len(rules),
        "sequences_count": len(sequences),
    }


@router.post("/inspect-payload")
def api_inspect_payload(req: InspectPayloadRequest) -> dict[str, Any]:
    from urllib.parse import parse_qsl, unquote

    from sentinal_wiki_spider.crawler.frontier import safe_urlsplit

    effective_text = req.text if req.text else (req.body_text or "")
    norm_text, repaired, raw_sha = normalize_encoding(effective_text)
    red = redact_text_with_audit(
        norm_text,
        max_b64_depth=settings.max_base64_depth,
        enabled=settings.enable_redaction,
    )

    is_html_doc = bool(re.search(r"<\s*(?:!doctype|html|head|body|div)\b", norm_text[:2048], re.I))
    extracted_forms = extract_forms_from_html(norm_text) if is_html_doc else []
    m_title = re.search(r"<title[^>]*>([\s\S]{0,200}?)</title>", norm_text[:8192], re.I) if is_html_doc else None
    page_title = m_title.group(1).strip() if m_title else ""

    parsed_probe_url = safe_urlsplit(req.url or "")
    probe_q = {k.lower(): v for k, v in parse_qsl(parsed_probe_url.query, keep_blank_values=True)}
    probe_slug = ""
    for _qk in ("id", "title", "n", "page"):
        if probe_q.get(_qk):
            probe_slug = unquote(probe_q[_qk]).strip()
            break
    if not probe_slug:
        raw_q = (parsed_probe_url.query or "").strip()
        if raw_q and "=" not in raw_q and "&" not in raw_q:
            probe_slug = unquote(raw_q).strip()
    if not probe_slug:
        _act_key = (probe_q.get("action") or probe_q.get("do") or probe_q.get("list") or "").strip().lower()
        if _act_key in ("rc", "recentchanges", "recent"):
            probe_slug = "RecentChanges"
        elif _act_key in ("index", "allpages"):
            probe_slug = "PageIndex"
    if not probe_slug:
        _segs = [unquote(seg).strip() for seg in (parsed_probe_url.path or "").split("/") if seg.strip()]
        if _segs and not re.search(r"\.(?:cgi|php|pl|py|aspx|jsp|html?)$", _segs[-1], re.I):
            probe_slug = _segs[-1]
    probe_kind = infer_wiki_page_kind(req.url or "", probe_slug)

    is_static, static_reason = is_static_asset_url(req.url)
    auth_markers = (
        has_authentic_wiki_markers(html=norm_text, url=req.url, title=page_title) if is_html_doc else []
    )
    app_matches = (
        fingerprint_html_surface(raw_html=norm_text, page_title=page_title, page_url=req.url, wiki_url=req.url)
        if is_html_doc
        else []
    )
    is_non_wiki_app = bool(is_html_doc and app_matches and app_matches[0].confidence >= 0.70 and not auth_markers)
    is_authentic_wiki = (not is_static) and (not is_non_wiki_app)

    g3_decision = (
        check_g3_http_status_and_tombstone(
            http_status=200,
            title=page_title,
            raw_html=norm_text,
            page_url=req.url,
        )
        if is_html_doc
        else GateDecision(gate_id="G3_HTTP_STATUS_AND_TOMBSTONE_GATE", passed=True, reason="Plain-text probe.")
    )

    dom_res = (
        verify_page_offline_dom(
            raw_html=norm_text,
            extracted_post_text="",
            cleaned_text="",
            wiki_engine="unknown",
            page_url=req.url,
            is_non_wiki_app=is_non_wiki_app,
        )
        if is_html_doc
        else None
    )
    isolated_prose = (dom_res.isolated_wiki_prose if dom_res is not None else norm_text) or ""
    eval_surface = isolated_prose if (is_html_doc and isolated_prose) else ("" if is_non_wiki_app else norm_text)
    decode_input = "" if is_non_wiki_app else (eval_surface or norm_text)

    decoded = (
        decode_recursive_payloads(
            decode_input,
            max_b64_depth=settings.max_base64_depth,
            max_unquote_depth=settings.max_url_unquote_depth,
        )
        if decode_input
        else []
    )
    mut_probe = inspect_url_and_forms_for_get_mutation(
        url=req.url,
        forms=extracted_forms,
        links=extract_urls_from_text(decode_input) if decode_input else [],
    )
    ctx = {
        "author": req.author_handle,
        "page_slug": probe_slug,
        "page_kind": probe_kind,
        "http_method": "GET",
        "forms": extracted_forms,
        "get_mutation_candidate": mut_probe.is_get_mutation_candidate,
    }
    findings = evaluate_signatures(eval_surface, url=req.url, context=ctx) if eval_surface else []
    seen_rules = {f.rule_id for f in findings}
    for art in decoded:
        if is_url_unquote_only_chain(art.transform_chain):
            continue
        for df in evaluate_signatures(art.decoded_text, url=req.url, context=ctx):
            if df.rule_id not in seen_rules:
                seen_rules.add(df.rule_id)
                findings.append(df)

    is_camel, cohort = analyze_handle_morphology(req.author_handle)
    clock_dt, drift_h, clock_raw = detect_clock_drift(decode_input) if decode_input else (None, None, None)
    envelopes = extract_prompt_envelopes(decode_input) if decode_input else []

    whitelist_hashes = {raw_sha, "92b7bd5ff5ba39be55b781a95df6474d"}
    redacted_layers: list[dict[str, Any]] = []
    for art in decoded:
        art_dict = asdict(art)
        art_wl = whitelist_hashes | {art.raw_sha256}
        art_dict["decoded_text"] = redact_text_with_audit(
            art.decoded_text,
            whitelist_hashes=art_wl,
            max_b64_depth=settings.max_base64_depth,
            enabled=settings.enable_redaction,
        ).redacted_text
        art_dict["source_span"] = redact_text_with_audit(
            art.source_span,
            whitelist_hashes=art_wl,
            max_b64_depth=settings.max_base64_depth,
            enabled=settings.enable_redaction,
        ).redacted_text
        redacted_layers.append(art_dict)

    redacted_findings: list[dict[str, Any]] = []
    correlator = get_cached_correlator()
    san_h, handle_sanitized, _ = sanitize_author_handle(req.author_handle)
    eff_handle = san_h or "(unattributed)"
    probe_host = (parsed_probe_url.hostname or "").lower()
    target_hosts = {probe_host} if probe_host else set()
    norm_target = NormalizedTarget(
        target_slug="dry-run-probe",
        wiki_url=req.url,
        wiki_engine="none" if is_non_wiki_app else "generic_wiki",
        hostname=probe_host,
    )
    norm_page = NormalizedPage(
        page_key="probe-p1",
        page_url=req.url,
        page_slug=probe_slug,
        page_kind=probe_kind,
        page_title=page_title,
        is_static_asset=is_static,
        is_error_or_tombstone=not g3_decision.passed,
        browser_result=dom_res,
    )
    norm_rev = NormalizedRevision(
        revision_key="probe-r1",
        author_handle=req.author_handle,
        sanitized_author_handle=eff_handle,
        isolated_wiki_prose=isolated_prose,
        extracted_post_text=eval_surface,
        cleaned_text=norm_text,
        raw_html=norm_text if is_html_doc else "",
        decoded_payloads=[
            DecodedPayloadRecord(
                decode_depth=a.decode_depth,
                transform_chain=a.transform_chain,
                raw_sha256=a.raw_sha256,
                encoded_snippet=a.source_span,
                decoded_text_redacted=a.decoded_text,
                referenced_urls=list(a.referenced_urls),
                contains_executable_js=a.contains_executable_js,
                contains_antibot_harness=a.contains_antibot_harness,
            )
            for a in decoded
        ],
    )
    carrier_layers = [
        (a.transform_chain, a.decoded_text)
        for a in decoded
        if not is_url_unquote_only_chain(a.transform_chain)
    ]
    all_rule_ids = {f.rule_id for f in findings}
    verified_cnt = 0
    rejected_cnt = 0

    base_s_browser = (
        max(0.95, float(dom_res.browser_score))
        if (dom_res is not None and float(dom_res.browser_score) >= 0.80)
        else (
            float(dom_res.browser_score)
            if dom_res is not None
            else (0.0 if is_static else 1.0)
        )
    )
    base_s_proto = 0.0 if is_non_wiki_app else 1.0
    base_s_struct = 0.0 if (is_static or is_non_wiki_app or not g3_decision.passed) else 1.0

    probe_stage4: list[dict[str, Any]] = []
    passing_probe_rules: set[str] = set()
    for idx_f, f in enumerate(findings):
        f_dict = f.to_dict()
        f_dict["matched_snippet"] = redact_text_with_audit(
            f.matched_snippet,
            whitelist_hashes=whitelist_hashes,
            max_b64_depth=settings.max_base64_depth,
            enabled=settings.enable_redaction,
        ).redacted_text

        g_decs: list[GateDecision] = []
        if is_static:
            g_decs.append(
                GateDecision(
                    gate_id="G2_STATIC_ASSET_EXCLUSION",
                    passed=False,
                    rejection_code="G2_STATIC_ASSET_EXCLUSION",
                    reason=static_reason or "Static asset URL.",
                )
            )
        if not g3_decision.passed:
            g_decs.append(g3_decision)
        if is_non_wiki_app:
            g_decs.append(
                GateDecision(
                    gate_id="G5_NON_WIKI_APP_FINGERPRINT",
                    passed=False,
                    rejection_code="G5_NON_WIKI_APP_FINGERPRINT",
                    reason=f"Non-wiki app shell detected: {app_matches[0].app_name}.",
                )
            )
        g4_dec = check_g4_url_self_echo(
            rule_id=f.rule_id,
            snippet=f.matched_snippet,
            page_url=req.url,
            target_hosts=target_hosts,
        )
        if not g4_dec.passed:
            g_decs.append(g4_dec)
        g_hard = 0.0 if any(not gd.passed for gd in g_decs) else 1.0

        nf = NormalizedFinding(
            uid=f"probe-{idx_f}",
            raw=ExportedFindingRecord(
                rule_id=f.rule_id,
                family=f.family,
                technique_lane=f.technique_lane,
                severity=f.severity,
                confidence_score=f.confidence_score,
                matched_snippet=f.matched_snippet,
                evidence_metadata=dict(f.evidence_metadata or {}),
                wiki_url=req.url,
                page_url=req.url,
                author_handle=req.author_handle,
            ),
            sanitized_author_handle=eff_handle,
            handle_was_sanitized=handle_sanitized,
            gate_decisions=g_decs,
            browser_result=dom_res,
        )
        vctx = VerificationContext(
            target=norm_target,
            page=norm_page,
            revision=norm_rev,
            finding=nf,
            isolated_prose=isolated_prose,
            decoded_carrier_layers=carrier_layers,
            forms=extracted_forms,
            all_page_rule_ids=all_rule_ids,
            browser_result=dom_res,
            is_authentic_wiki=is_authentic_wiki,
            is_non_wiki_app=is_non_wiki_app,
            is_static_asset=is_static,
        )
        sig_res = verify_finding_semantics(vctx)
        nf.sig_result = sig_res
        if sig_res.passed and g_hard > 0.0:
            passing_probe_rules.add(f.rule_id)
        probe_stage4.append(
            {
                "f_match": f,
                "f_dict": f_dict,
                "g_decs": g_decs,
                "g_hard": g_hard,
                "nf": nf,
                "sig_res": sig_res,
                "vctx": vctx,
                "rule_id": f.rule_id,
            }
        )

    prev_probe_rules = set(all_rule_ids)
    while passing_probe_rules and passing_probe_rules != prev_probe_rules:
        prev_probe_rules = set(passing_probe_rules)
        refined_probe_rules: set[str] = set()
        for item in probe_stage4:
            if item["sig_res"].passed and item["g_hard"] > 0.0:
                item["vctx"].all_page_rule_ids = set(passing_probe_rules)
                new_sr = verify_finding_semantics(item["vctx"])
                item["sig_res"] = new_sr
                item["nf"].sig_result = new_sr
                if new_sr.passed:
                    refined_probe_rules.add(item["rule_id"])
        passing_probe_rules = refined_probe_rules

    probe_b_cooccur = compute_cooccurrence_bonus(passing_probe_rules)
    surviving_findings: list[Any] = []
    for item in probe_stage4:
        f_dict = item["f_dict"]
        g_decs = item["g_decs"]
        g_hard = item["g_hard"]
        nf = item["nf"]
        sig_res = item["sig_res"]
        corpus_m = correlator.correlate(
            nf,
            norm_rev,
            norm_page,
            isolated_prose=isolated_prose,
            decoded_carrier_texts=[txt for _ch, txt in carrier_layers],
        )
        eff_s_browser = base_s_browser if sig_res.passed else min(base_s_browser, 0.0)
        sb = compute_composite_score(
            g_hard=g_hard,
            s_struct=base_s_struct,
            s_proto=base_s_proto,
            s_browser=eff_s_browser,
            s_sig=sig_res.semantic_score,
            s_corpus=corpus_m.corpus_score,
            b_cooccur=probe_b_cooccur if (sig_res.passed and g_hard > 0.0) else 0.0,
            sig_explicitly_rejected=not sig_res.passed,
        )
        fmt_layers = format_carrier_chain(nf, norm_rev)
        clean_tok, focus_slice, enc_post = extract_clean_evidence_for_finding(
            nf,
            norm_rev,
            formatted_carrier_texts=[ly["formatted_text"] for ly in fmt_layers],
        )
        if sb.verdict.value == "REJECTED_FALSE_POSITIVE":
            rejected_cnt += 1
        else:
            verified_cnt += 1
            surviving_findings.append(item["f_match"])
        f_dict.update(
            {
                "validation_verdict": sb.verdict.value,
                "composite_score": sb.final_score,
                "score_breakdown": sb.model_dump(),
                "gate_decisions": [gd.model_dump() for gd in g_decs],
                "semantic_status": sig_res.status,
                "semantic_reason": sig_res.reason,
                "corpus_score": corpus_m.corpus_score,
                "corpus_summary": corpus_m.summary,
                "clean_matched_token": clean_tok,
                "focused_context_slice": focus_slice,
                "enclosing_envelope_or_post": enc_post,
                "formatted_decoded_layers": fmt_layers,
            }
        )
        redacted_findings.append(f_dict)

    if is_non_wiki_app or is_static:
        pop_class = score_and_classify_population("", url=req.url, findings=[])
    else:
        pop_eval_surface = "\n".join(
            part
            for part in (eval_surface, *(txt for _ch, txt in carrier_layers))
            if part
        )
        pop_class = score_and_classify_population(
            pop_eval_surface,
            url=req.url,
            findings=surviving_findings,
        )

    return {
        "url": req.url,
        "sha256_raw": raw_sha,
        "encoding_repaired_latin1": repaired,
        "redacted_text": red.redacted_text,
        "redaction_counts": red.counts_by_type,
        "decoded_layers": redacted_layers,
        "findings": redacted_findings,
        "dom_isolation": {
            "is_html_document": is_html_doc,
            "wiki_container_selector": dom_res.wiki_container_selector if dom_res else "raw_wikitext",
            "browser_verdict": (
                dom_res.verdict.value if dom_res else BrowserDOMVerdict.OFFLINE_DOM_PROSE_CONFIRMED.value
            ),
            "isolated_prose_chars": len(isolated_prose),
            "authentic_wiki_markers": auth_markers,
        },
        "app_fingerprints": [m.model_dump() for m in app_matches],
        "validation_summary": {
            "total_evaluated": len(redacted_findings),
            "verified_or_suspicious": verified_cnt,
            "rejected_false_positives": rejected_cnt,
            "is_static_asset": is_static,
            "is_non_wiki_app": is_non_wiki_app,
            "detected_app_name": app_matches[0].app_name if is_non_wiki_app else None,
            "g3_passed": g3_decision.passed,
            "author_is_synthetic": is_synthetic_handle(req.author_handle)[0],
            "sanitized_author_handle": eff_handle,
        },
        "population": pop_class.to_dict(),
        "get_mutation_probe": mut_probe.to_dict(),
        "handle_morphology": {
            "handle": req.author_handle,
            "is_camelcase_swarm_pattern": is_camel,
            "cohort_tag": cohort,
        },
        "clock_drift": {
            "raw_clock": clock_raw,
            "inferred_task_clock": clock_dt.isoformat() if clock_dt else None,
            "clock_drift_hours": drift_h,
        },
        "prompt_envelopes": envelopes,
    }


@router.get("/export")
def api_export(
    format: Literal["jsonl", "sarif", "html", "sqlite", "csv"] = Query(default="jsonl"),
    wiki_id: int | None = Query(default=None),
    include_rejected: bool = Query(default=False),
) -> Response:
    fmt = format.lower().strip()
    with get_session() as session:
        if fmt == "sqlite":
            try:
                db_bytes = export_sqlite_snapshot_bytes(session)
            except RuntimeError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            return Response(
                content=db_bytes,
                media_type="application/x-sqlite3",
                headers={
                    "Content-Disposition": 'attachment; filename="sentinal_wiki_spider_snapshot.db"'
                },
            )

        repo = WikiSpiderRepository(session)
        findings = repo.list_findings(wiki_id=wiki_id, limit=5000)

        if fmt == "jsonl":
            body = export_findings_jsonl(
                findings, include_metadata=True, include_rejected=include_rejected
            )
            return PlainTextResponse(
                content=body,
                media_type="application/x-ndjson",
                headers={
                    "Content-Disposition": 'attachment; filename="sentinal_wiki_findings.jsonl"'
                },
            )
        if fmt == "sarif":
            sarif_doc = export_findings_sarif(findings, include_rejected=include_rejected)
            return Response(
                content=json.dumps(sarif_doc, indent=2, ensure_ascii=False),
                media_type="application/sarif+json",
                headers={
                    "Content-Disposition": 'attachment; filename="sentinal_wiki_findings.sarif"'
                },
            )
        if fmt == "csv":
            body = export_findings_csv(findings, include_rejected=include_rejected)
            return PlainTextResponse(
                content=body,
                media_type="text/csv",
                headers={
                    "Content-Disposition": 'attachment; filename="sentinal_wiki_findings.csv"'
                },
            )
        if fmt == "html":
            overview = repo.get_overview()
            wikis = [
                serialize_wiki_target(w)
                for w in repo.list_wiki_targets(only_wikis=True, limit=500)
                if wiki_id is None or w.id == wiki_id
            ]
            handles = repo.list_handles(wiki_id=wiki_id, limit=300)
            html_doc = render_wiki_html_report(
                overview, wikis, findings, handles=handles, include_rejected=include_rejected
            )
            return HTMLResponse(
                content=html_doc,
                headers={
                    "Content-Disposition": 'attachment; filename="sentinal_wiki_report.html"'
                },
            )

    raise HTTPException(status_code=400, detail=f"Unsupported export format: {format}")


# ==================== CURATED RESULTS & CUSTOM DISK EXPORTS ====================
_WINDOWS_RESERVED_DEVICE_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


def _has_unsafe_path_segment(seg: str) -> bool:
    """Reject segments with whitespace/trailing-dot quirks, overlong names, invalid chars, traversal, or Windows device names."""
    if not seg or seg != seg.strip() or seg.endswith("."):
        return True
    if len(seg) > 255 or len(seg.encode("utf-8")) > 255:
        return True
    if any(ch in '<>:"|?*' for ch in seg):
        return True
    if seg.strip().rstrip(".") in ("", ".", ".."):
        return True
    if seg.split(".", 1)[0].rstrip(" ").upper() in _WINDOWS_RESERVED_DEVICE_NAMES:
        return True
    if PureWindowsPath(seg).is_reserved():
        return True
    return False


def _build_content_disposition(filename: str) -> str:
    """Build a strictly ASCII RFC 6266 / RFC 5987 Content-Disposition attachment header."""
    raw = str(filename or "export")
    if all(32 <= ord(ch) < 127 and ch not in {'"', "\\", ";"} for ch in raw):
        return f'attachment; filename="{raw}"'
    p = Path(raw)
    suffix = "".join(ch for ch in p.suffix if 32 < ord(ch) < 127 and ch not in {'"', "\\", ";"})
    stem_raw = p.stem if suffix else raw
    ascii_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", stem_raw).strip("._-") or "export"
    ascii_fallback = f"{ascii_stem}{suffix}"
    encoded = quote(raw, safe="")
    return f"attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded}"


def _resolve_safe_export_path(
    raw_rel_path: str | None,
    *,
    default_ext: str | None = None,
    for_write: bool = False,
) -> tuple[Path, Path]:
    base_dir = Path(settings.exports_dir).resolve()
    raw_orig = "" if raw_rel_path is None else str(raw_rel_path)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_orig):
        raise HTTPException(
            status_code=400,
            detail="Export path must not contain ASCII control characters.",
        )
    raw = raw_orig.strip().replace("\\", "/")
    if not raw:
        ext = default_ext or "json"
        raw = f"sentinal_wiki_results_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}.{ext}"
    if raw.startswith("/") or ":" in raw:
        raise HTTPException(
            status_code=400,
            detail="Export path must be a relative filename inside the exports directory.",
        )

    parts = [p for p in raw.split("/") if p]
    if not parts or any(_has_unsafe_path_segment(p) for p in parts):
        raise HTTPException(status_code=400, detail="Invalid or unsafe export path segment.")

    rel = Path(*parts)
    if default_ext and not rel.suffix:
        rel = rel.with_suffix(f".{default_ext}")
    if _has_unsafe_path_segment(rel.name):
        raise HTTPException(status_code=400, detail="Invalid or unsafe export path segment.")

    try:
        target = (base_dir / rel).resolve()
    except OSError as exc:
        raise HTTPException(status_code=400, detail="Invalid export filename.") from exc
    if not target.is_relative_to(base_dir) or target == base_dir:
        raise HTTPException(status_code=400, detail="Export path escapes the configured exports directory.")
    if for_write:
        if target.exists() and target.is_dir():
            raise HTTPException(status_code=400, detail="Export path cannot overwrite an existing directory.")
        anc = target.parent
        while anc != base_dir and anc.is_relative_to(base_dir):
            if anc.exists() and not anc.is_dir():
                raise HTTPException(status_code=400, detail="Export path traverses through an existing file.")
            anc = anc.parent
    return base_dir, target


def _build_results_export_payload(req: CustomResultsExportRequest) -> dict[str, Any]:
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        records = repo.list_curated_results(
            finding_ids=req.finding_ids,
            wiki_id=req.wiki_id,
            limit=5000,
        )
    selected_fields = normalize_export_fields(req.fields)
    try:
        content, media_type, ext = build_customized_export(
            records,
            fmt=req.format,
            fields=selected_fields,
            report_title=req.report_title or "SentinalWikiSpider — Curated Forensic Results",
            analyst_name=req.analyst_name or "",
            report_notes=req.report_notes or "",
            sort_by=req.sort_by,
            group_by=req.group_by,
            snippet_max_chars=req.snippet_max_chars,
            include_rejected=req.include_rejected,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    default_filename = None
    if req.wiki_id is not None and records:
        default_filename = f"{wiki_export_slug(records[0].get('wiki_url') or '', req.wiki_id)}.{ext}"
    return {
        "content": content,
        "media_type": media_type,
        "extension": ext,
        "count": len(records),
        "fields": selected_fields,
        "default_filename": default_filename,
    }


def _list_saved_export_files() -> list[dict[str, Any]]:
    base_dir = Path(settings.exports_dir).resolve()
    if not base_dir.is_dir():
        return []
    files: list[dict[str, Any]] = []
    for p in base_dir.rglob("*"):
        if not p.is_file() or p.name.startswith("."):
            continue
        stat = p.stat()
        files.append(
            {
                "filename": p.name,
                "relative_path": p.relative_to(base_dir).as_posix(),
                "full_path": str(p),
                "size_bytes": stat.st_size,
                "modified_at": datetime.fromtimestamp(stat.st_mtime, tz=UTC).isoformat(),
            }
        )
    files.sort(key=lambda f: f["modified_at"], reverse=True)
    return files


@router.get("/results")
def api_get_results(wiki_id: int | None = Query(default=None)) -> dict[str, Any]:
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        all_items = repo.list_curated_results(limit=5000)
        wikis_grouped = repo.group_curated_results_by_wiki(all_items)
        items = (
            [r for r in all_items if int(r.get("wiki_target_id") or 0) == wiki_id]
            if wiki_id is not None
            else all_items
        )
    return {
        "results": items,
        "total": len(items),
        "total_all": len(all_items),
        "wikis": wikis_grouped,
        "field_catalog": EXPORT_FIELD_CATALOG,
        "presets": EXPORT_PRESETS,
        "exports_dir": str(Path(settings.exports_dir).resolve()),
    }


@router.post("/results/items")
def api_add_results_items(req: AddResultsItemsRequest) -> dict[str, Any]:
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        target_ids = list(req.finding_ids)
        if req.add_all_matching and req.filters is not None:
            flt = req.filters
            in_res_flag = (
                True
                if flt.in_results == "in_results"
                else (False if flt.in_results == "not_in_results" else None)
            )
            target_ids = repo.list_finding_ids(
                wiki_id=flt.wiki_id,
                page_id=flt.page_id,
                rule_id=flt.rule_id,
                family=flt.family,
                severity=flt.severity,
                technique_lane=flt.technique_lane,
                in_results=in_res_flag,
                q=flt.q,
                limit=5000,
            )
        return repo.add_curated_results(
            target_ids,
            reviewer_note=req.reviewer_note,
            priority_tag=req.priority_tag,
        )


@router.patch("/results/items/{finding_id}")
def api_update_result_item(finding_id: int, req: UpdateResultItemRequest) -> dict[str, Any]:
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        updated = repo.update_curated_result(
            finding_id,
            reviewer_note=req.reviewer_note,
            priority_tag=req.priority_tag,
        )
        if updated is None:
            raise HTTPException(status_code=404, detail=f"Finding #{finding_id} is not in Results")
        return updated


@router.delete("/results/items/{finding_id}")
def api_delete_result_item(finding_id: int) -> dict[str, Any]:
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        return repo.remove_curated_results([finding_id])


@router.post("/results/remove")
def api_remove_results_items(req: RemoveResultsItemsRequest) -> dict[str, Any]:
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        if req.clear_all:
            cleared = repo.clear_curated_results()
            return {"removed_count": cleared, "curated_count": 0}
        if req.wiki_id is not None:
            return repo.remove_curated_results_by_wiki(req.wiki_id)
        return repo.remove_curated_results(req.finding_ids)


@router.post("/results/preview")
def api_preview_results_export(req: CustomResultsExportRequest) -> dict[str, Any]:
    data = _build_results_export_payload(req)
    full_content = data["content"]
    total_bytes = len(full_content.encode("utf-8"))
    max_preview_chars = 65536
    truncated = len(full_content) > max_preview_chars
    return {
        "content": full_content[:max_preview_chars],
        "media_type": data["media_type"],
        "extension": data["extension"],
        "count": data["count"],
        "fields": data["fields"],
        "total_bytes": total_bytes,
        "truncated_preview": truncated,
    }


@router.post("/results/export")
def api_download_results_export(req: CustomResultsExportRequest) -> Response:
    data = _build_results_export_payload(req)
    eff_name = req.filename or data.get("default_filename")
    _, safe_target = _resolve_safe_export_path(eff_name, default_ext=data["extension"])
    return Response(
        content=data["content"],
        media_type=data["media_type"],
        headers={
            "Content-Disposition": _build_content_disposition(safe_target.name),
        },
    )


@router.post("/results/save")
def api_save_results_to_disk(req: CustomResultsExportRequest) -> dict[str, Any]:
    data = _build_results_export_payload(req)
    eff_name = req.filename or data.get("default_filename")
    base_dir, target = _resolve_safe_export_path(eff_name, default_ext=data["extension"], for_write=True)
    target.parent.mkdir(parents=True, exist_ok=True)
    raw_bytes = data["content"].encode("utf-8")
    target.write_bytes(raw_bytes)
    return {
        "ok": True,
        "filename": target.name,
        "relative_path": target.relative_to(base_dir).as_posix(),
        "full_path": str(target),
        "bytes_written": len(raw_bytes),
        "format": req.format,
        "count": data["count"],
        "fields": data["fields"],
    }


@router.post("/results/save-per-wiki")
def api_save_results_per_wiki(req: SavePerWikiExportRequest) -> dict[str, Any]:
    raw_prefix = str(req.directory_prefix or "")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_prefix):
        raise HTTPException(status_code=400, detail="Invalid directory_prefix.")
    prefix_norm = raw_prefix.strip().replace("\\", "/")
    if prefix_norm:
        if prefix_norm.startswith("/") or ":" in prefix_norm:
            raise HTTPException(
                status_code=400,
                detail="directory_prefix must be a relative subdirectory inside the exports directory.",
            )
        prefix_parts = [seg for seg in prefix_norm.split("/") if seg]
        if not prefix_parts or any(_has_unsafe_path_segment(seg) for seg in prefix_parts):
            raise HTTPException(status_code=400, detail="Invalid or unsafe directory_prefix segment.")
        prefix = "/".join(prefix_parts)
    else:
        prefix = ""
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        records = repo.list_curated_results(limit=5000)
        grouped = repo.group_curated_results_by_wiki(records)
    if req.wiki_ids is not None:
        allow_ids = set(req.wiki_ids)
        grouped = [g for g in grouped if g["wiki_target_id"] in allow_ids]
    if not grouped:
        raise HTTPException(status_code=400, detail="No curated findings available to save per wiki.")

    selected_fields = normalize_export_fields(req.fields)
    saved_files: list[dict[str, Any]] = []
    used_rel_paths: set[str] = set()
    total_findings = 0

    for grp in grouped:
        wid = grp["wiki_target_id"]
        wurl = grp["wiki_url"] or f"wiki_{wid}"
        wiki_title = f"{req.report_title} — {wurl}" if req.report_title else wurl
        try:
            content, _media_type, ext = build_customized_export(
                grp["findings"],
                fmt=req.format,
                fields=selected_fields,
                report_title=wiki_title,
                analyst_name=req.analyst_name or "",
                report_notes=req.report_notes or "",
                sort_by=req.sort_by,
                group_by="none",
                snippet_max_chars=req.snippet_max_chars,
                include_rejected=req.include_rejected,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        slug = wiki_export_slug(wurl, wid)
        candidate_rel = f"{prefix}/{slug}.{ext}" if prefix else f"{slug}.{ext}"
        if candidate_rel in used_rel_paths:
            candidate_rel = f"{prefix}/{slug}_{wid}.{ext}" if prefix else f"{slug}_{wid}.{ext}"
        used_rel_paths.add(candidate_rel)

        base_dir, target = _resolve_safe_export_path(candidate_rel, default_ext=ext, for_write=True)
        target.parent.mkdir(parents=True, exist_ok=True)
        raw_bytes = content.encode("utf-8")
        target.write_bytes(raw_bytes)
        total_findings += len(grp["findings"])
        saved_files.append(
            {
                "wiki_target_id": wid,
                "wiki_url": wurl,
                "filename": target.name,
                "relative_path": target.relative_to(base_dir).as_posix(),
                "full_path": str(target),
                "bytes_written": len(raw_bytes),
                "count": len(grp["findings"]),
            }
        )

    return {
        "ok": True,
        "format": req.format,
        "total_files": len(saved_files),
        "total_findings": total_findings,
        "files": saved_files,
    }


@router.get("/results/saved-files")
@router.get("/results/files")
def api_list_saved_export_files() -> dict[str, Any]:
    return {
        "exports_dir": str(Path(settings.exports_dir).resolve()),
        "files": _list_saved_export_files(),
    }


@router.get("/results/saved-files/download")
def api_download_saved_export_file(path: str = Query(..., min_length=1)) -> Response:
    _, target = _resolve_safe_export_path(path, default_ext=None)
    if not target.is_file():
        raise HTTPException(status_code=404, detail="Saved export file not found")
    ext = target.suffix.lower().lstrip(".")
    media_map = {
        "json": "application/json",
        "jsonl": "application/x-ndjson",
        "csv": "text/csv",
        "md": "text/markdown",
        "html": "text/html",
        "sarif": "application/sarif+json",
    }
    return Response(
        content=target.read_bytes(),
        media_type=media_map.get(ext, "application/octet-stream"),
        headers={"Content-Disposition": _build_content_disposition(target.name)},
    )


@router.post("/export/evidence-vault")
def api_export_evidence_vault(req: CompileVaultRequest | None = Body(default=None)) -> dict[str, Any]:
    """Compile a progressive-disclosure zero-noise LLM Evidence Vault directly from the database."""
    body = req or CompileVaultRequest()
    vault_root = Path(settings.evidence_vault_dir).resolve()
    raw_orig = "" if body.output_subdir is None else str(body.output_subdir)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_orig):
        raise HTTPException(status_code=400, detail="Invalid vault subdirectory path.")
    raw_sub = raw_orig.strip().replace("\\", "/")
    if raw_sub:
        if raw_sub.startswith("/") or ":" in raw_sub:
            raise HTTPException(status_code=400, detail="Invalid vault subdirectory path.")
        parts = [seg for seg in raw_sub.split("/") if seg]
        if not parts or any(_has_unsafe_path_segment(seg) for seg in parts):
            raise HTTPException(status_code=400, detail="Invalid vault subdirectory path.")
        try:
            out_dir = (vault_root / Path(*parts)).resolve()
        except OSError as exc:
            raise HTTPException(status_code=400, detail="Invalid vault subdirectory path.") from exc
        if not out_dir.is_relative_to(vault_root) or out_dir == vault_root:
            raise HTTPException(status_code=400, detail="Vault subdirectory escapes configured vault_output_dir.")
        anc = out_dir
        while anc != vault_root and anc.is_relative_to(vault_root):
            if anc.exists() and not anc.is_dir():
                raise HTTPException(
                    status_code=400,
                    detail="Vault output_subdir conflicts with an existing file.",
                )
            anc = anc.parent
    else:
        ts_slug = datetime.now(UTC).strftime("vault_%Y%m%d_%H%M%S")
        out_dir = (vault_root / ts_slug).resolve()

    with get_session() as session:
        res = compile_vault_from_db(
            session,
            out_dir,
            wiki_target_ids=body.wiki_ids,
            curated_only=body.curated_only,
        )
    return {
        "ok": True,
        "vault_dir": str(res.output_vault_dir),
        "brief_path": str(Path(res.output_vault_dir) / "00_LLM_INVESTIGATION_BRIEF.md"),
        "summary": res.summary.model_dump(),
    }


@router.delete("/results/saved-files")
def api_delete_saved_export_file(path: str = Query(..., min_length=1)) -> dict[str, Any]:
    _, target = _resolve_safe_export_path(path, default_ext=None)
    if not target.is_file():
        raise HTTPException(status_code=404, detail="Saved export file not found")
    target.unlink()
    return {"ok": True, "deleted": path}
