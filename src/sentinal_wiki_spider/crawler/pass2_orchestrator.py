"""Async Pass 2 Wiki Crawl Coordinator, Revision Diff Pipeline & AI Verdict Rollup (No Selenium)."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlunsplit

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from sentinal_wiki_spider.config import settings
from sentinal_wiki_spider.crawler.adapters import select_wiki_adapter
from sentinal_wiki_spider.crawler.adapters.base import infer_wiki_page_kind
from sentinal_wiki_spider.crawler.extractor import AsyncWikiPageExtractor, WikiPageSnapshot
from sentinal_wiki_spider.crawler.frontier import (
    FrontierItem,
    HostRateLimiter,
    PriorityFrontierQueue,
    canonicalize_url,
    is_access_locked_response,
    is_loopback_host,
    is_rate_limited_response,
    safe_urlsplit,
)
from sentinal_wiki_spider.crawler.mutation_probe import inspect_url_and_forms_for_get_mutation
from sentinal_wiki_spider.db.models import AgentHandleProfile, Pass2CrawlJob, WikiPage, WikiRevision, WikiTarget
from sentinal_wiki_spider.db.repositories import WikiSpiderRepository, serialize_wiki_target
from sentinal_wiki_spider.forensics.classifier import resolve_dominant_population, score_and_classify_population
from sentinal_wiki_spider.forensics.decoder import decode_recursive_payloads, normalize_encoding
from sentinal_wiki_spider.forensics.diff_engine import extract_post_from_revision
from sentinal_wiki_spider.forensics.portrait_summarizer import generate_validated_portrait
from sentinal_wiki_spider.forensics.redactor import redact_text_with_audit
from sentinal_wiki_spider.forensics.signatures import (
    analyze_handle_morphology,
    detect_clock_drift,
    evaluate_signatures,
)

_RAW_WIKITEXT_URL_RE = re.compile(r"(?:[?&;](?:raw=1|action=raw|do=export_raw|action=source)\b)", re.IGNORECASE)
_HISTORY_URL_RE = re.compile(
    r"(?:[?&;](?:action=(?:history|diff|info)|do=revisions|revision=\d+|oldid=\d+|rev=\d+|prop=revisions))",
    re.IGNORECASE,
)


@dataclass(slots=True)
class Pass2JobConfig:
    name: str = "Pass 2 Deep Wiki AI Crawl"
    wiki_target_ids: list[int] = field(default_factory=list)
    seed_urls: list[str] = field(default_factory=list)
    concurrency: int = field(default_factory=lambda: settings.pass2_concurrency)
    max_pages_per_wiki: int = field(default_factory=lambda: settings.pass2_max_pages_per_wiki)
    max_depth: int = field(default_factory=lambda: settings.pass2_max_depth)
    request_timeout_sec: float = field(default_factory=lambda: settings.pass2_request_timeout_sec)
    follow_revision_history: bool = field(default_factory=lambda: settings.follow_revision_history)
    fetch_raw_wikitext: bool = field(default_factory=lambda: settings.fetch_raw_wikitext)
    source_pass1_job_id: int | None = None


@dataclass
class _Pass2JobControl:
    paused: threading.Event = field(default_factory=threading.Event)
    stopped: threading.Event = field(default_factory=threading.Event)
    active: bool = False
    scheduled: bool = False


_PASS2_LOCK = threading.Lock()
_PASS2_CONTROLS: dict[tuple[str, int], _Pass2JobControl] = {}


def _pass2_ctrl_key(session: Session, job_id: int) -> tuple[str, int]:
    bind = session.get_bind()
    return (str(getattr(bind, "url", "default")), job_id)


def _register_pass2_ctrl(key: tuple[str, int]) -> _Pass2JobControl:
    with _PASS2_LOCK:
        ctrl = _PASS2_CONTROLS.get(key)
        if ctrl is None:
            ctrl = _Pass2JobControl()
            _PASS2_CONTROLS[key] = ctrl
        return ctrl


def _unregister_pass2_ctrl(key: tuple[str, int]) -> None:
    with _PASS2_LOCK:
        _PASS2_CONTROLS.pop(key, None)


def list_active_pass2_job_ids() -> set[int]:
    """Return all Pass 2 job IDs currently active or scheduled in this process."""
    with _PASS2_LOCK:
        return {
            job_id
            for (_db_key, job_id), ctrl in _PASS2_CONTROLS.items()
            if ctrl.active or ctrl.scheduled
        }


def pause_pass2_job(session: Session, job_id: int) -> dict[str, Any] | None:
    repo = WikiSpiderRepository(session)
    job = repo.get_pass2_job(job_id)
    if not job:
        return None
    ctrl = _register_pass2_ctrl(_pass2_ctrl_key(session, job_id))
    ctrl.paused.set()
    if job.status in ("queued", "running"):
        job.status = "paused"
        session.commit()
    return {"job_id": job.id, "status": job.status, "paused": True}


def resume_pass2_job(session: Session, job_id: int) -> dict[str, Any] | None:
    repo = WikiSpiderRepository(session)
    job = repo.get_pass2_job(job_id)
    if not job:
        return None
    ctrl = _register_pass2_ctrl(_pass2_ctrl_key(session, job_id))
    ctrl.paused.clear()
    if job.status == "paused":
        job.status = "running"
        session.commit()
    return {"job_id": job.id, "status": job.status, "paused": False}


def stop_pass2_job(session: Session, job_id: int) -> dict[str, Any] | None:
    repo = WikiSpiderRepository(session)
    job = repo.get_pass2_job(job_id)
    if not job:
        return None
    ctrl = _register_pass2_ctrl(_pass2_ctrl_key(session, job_id))
    ctrl.stopped.set()
    ctrl.paused.clear()
    if job.status in ("queued", "running", "paused"):
        job.status = "stopped"
        job.finished_at = job.finished_at or datetime.now(UTC)
        session.commit()
    return {"job_id": job.id, "status": job.status, "stopped": True}


def _canonical_wiki_page_url(
    final_url: str,
    wiki_engine: str,
    page_slug: str,
    page_kind: str,
) -> str:
    """Group multiple chronological revisions of the same wiki article onto one canonical URL."""
    split = safe_urlsplit(final_url)
    origin = f"{split.scheme}://{split.netloc}"

    if page_kind in ("recent_changes", "page_index", "history"):
        return canonicalize_url(final_url) or final_url

    if wiki_engine == "mediawiki":
        if "api.php" in split.path.lower():
            if page_slug:
                enc = quote(page_slug, safe=":_")
                low_path = split.path.lower()
                idx = low_path.rfind("/api.php")
                api_prefix = split.path[:idx].rstrip("/") if idx >= 0 else ""
                if api_prefix == "/w":
                    return f"{origin}/wiki/{enc}"
                return f"{origin}{api_prefix}/index.php?title={enc}"
            return canonicalize_url(final_url) or final_url
        if split.path.lower() == "/w/index.php" and page_slug:
            pairs = parse_qsl(split.query.replace(";", "&"), keep_blank_values=True)
            extra = [
                (k, v)
                for k, v in pairs
                if k.lower() not in {"title", "oldid", "diff", "direction", "printable", "useskin"}
                and not (k.lower() == "action" and v.lower() in {"view", "raw"})
            ]
            if not extra:
                enc = quote(page_slug, safe=":_")
                return f"{origin}/wiki/{enc}"

    if wiki_engine in ("usemod_prowiki", "oddmuse") and split.path.lower().endswith((".cgi", ".pl")):
        if page_slug:
            pairs = parse_qsl(split.query.replace(";", "&"), keep_blank_values=True)
            kept_cgi: list[tuple[str, str]] = []
            for k, v in pairs:
                kl = k.lower()
                if kl in {"revision", "rev", "oldid", "diff", "direction", "raw", "id", "page"}:
                    continue
                if kl == "action" and v.lower() in {"browse", "raw", "source"}:
                    continue
                if v == "" and k == page_slug:
                    continue
                kept_cgi.append((k, v))
            kept_cgi.append(("id", page_slug))
            return urlunsplit((split.scheme, split.netloc, split.path, urlencode(sorted(kept_cgi)), ""))

    if not split.query:
        return canonicalize_url(final_url) or final_url

    if "=" not in split.query:
        return canonicalize_url(final_url) or final_url

    pairs = parse_qsl(split.query.replace(";", "&"), keep_blank_values=True)
    kept: list[tuple[str, str]] = []
    for k, v in pairs:
        kl = k.lower()
        if kl in {"revision", "rev", "oldid", "diff", "direction", "raw"}:
            continue
        if kl == "action" and v.lower() in {"browse", "raw", "source"}:
            continue
        if kl == "do" and v.lower() in {"export_raw"}:
            continue
        kept.append((k, v))
    canon = urlunsplit((split.scheme, split.netloc, split.path, urlencode(sorted(kept)), ""))
    return canon or final_url


def _serialize_forms_blob(snapshot: WikiPageSnapshot) -> str:
    if not snapshot.forms:
        return ""
    return "\n".join(
        f"form[{fm.get('method', 'GET')} {fm.get('action', '')}]={json.dumps(fm, ensure_ascii=False)}"
        for fm in snapshot.forms
        if isinstance(fm, dict)
    )


def _serialize_html_extras_blob(snapshot: WikiPageSnapshot, forms_blob: str) -> str:
    meta_text = "\n".join(
        f"meta[{m.get('name', '')}]={m.get('content', '')}"
        for m in snapshot.meta_tags
        if isinstance(m, dict) and m.get("content")
    )
    sections = [
        "\n".join(snapshot.comments),
        "\n".join(snapshot.templates),
        meta_text,
        "\n".join(snapshot.data_attributes),
        "\n".join(snapshot.scripts),
        forms_blob,
    ]
    return "\n\n".join(s for s in sections if s and s.strip())


def _infer_engine_from_url(url: str) -> str:
    lu = url.lower()
    if "wiki.cgi" in lu or "wiki2.cgi" in lu or "wikiservice.at" in lu or "prowiki" in lu:
        return "usemod_prowiki"
    if "wiki.pl" in lu or "ludism.org" in lu or "texteditors.org" in lu:
        return "oddmuse"
    if "special:" in lu or "/w/" in lu or "api.php" in lu or "publictestwiki" in lu:
        return "mediawiki"
    if "doku.php" in lu:
        return "dokuwiki"
    if "pmwiki.php" in lu:
        return "pmwiki"
    return "generic_wiki"


def _build_wiki_seed_urls(wiki: WikiTarget) -> list[str]:
    seeds: list[str] = []
    for u in (
        wiki.recent_changes_url,
        wiki.page_index_url,
        wiki.candidate_url,
    ):
        if u and u.startswith(("http://", "https://")) and u not in seeds:
            seeds.append(u)

    if wiki.api_endpoint_url and wiki.api_endpoint_url.startswith(("http://", "https://")):
        api_base = wiki.api_endpoint_url.split("?", 1)[0]
        rc_api = (
            f"{api_base}?action=query&list=recentchanges"
            f"&rcprop=title|ids|sizes|flags|user|timestamp|comment&rclimit=50&format=json"
        )
        ap_api = f"{api_base}?action=query&list=allpages&aplimit=50&format=json"
        for api_u in (rc_api, ap_api):
            if api_u not in seeds:
                seeds.append(api_u)

    return seeds


async def _crawl_single_wiki_async(
    *,
    wiki: WikiTarget,
    job: Pass2CrawlJob,
    client: httpx.AsyncClient,
    config: Pass2JobConfig,
    session: Session,
    repo: WikiSpiderRepository,
    ctrl: _Pass2JobControl,
    emit: Callable[[str, dict[str, Any]], None],
    host_limiter: HostRateLimiter | None = None,
    base_pages: int = 0,
    base_revs: int = 0,
    base_findings: int = 0,
    fetch_sem: asyncio.Semaphore | None = None,
    progress_totals: dict[str, int] | None = None,
) -> tuple[int, int, int, bool]:
    """Crawl one confirmed `WikiTarget` concurrently using its frontier queue."""
    wiki_id = int(wiki.id)
    job_id = int(job.id)
    wiki_seeds = _build_wiki_seed_urls(wiki)
    if not wiki_seeds:
        return 0, 0, 0, False

    prior_persisted_pages_count = int(
        session.scalar(select(func.count(WikiPage.id)).where(WikiPage.wiki_target_id == wiki_id)) or 0
    )

    wiki.pass2_status = "running"
    wiki.pass2_job_id = job_id
    wiki.error_reason = None
    session.commit()

    frontier = PriorityFrontierQueue(
        seed_urls=wiki_seeds,
        max_depth=config.max_depth,
        max_pages=config.max_pages_per_wiki,
        scope_mode="same-domain",
        wiki_target_id=wiki_id,
    )

    extractor = AsyncWikiPageExtractor(client)
    worker_count = max(1, min(int(config.concurrency), config.max_pages_per_wiki))

    pages_crawled = 0
    usable_pages_crawled = 0
    revs_extracted = 0
    findings_created = 0
    rate_limited_pages = 0
    error_pages = 0
    page_processing_errors = 0
    touched_profile_ids: set[int] = set()
    retried_urls: set[str] = set()
    was_stopped = False

    inflight: dict[asyncio.Task[WikiPageSnapshot], FrontierItem] = {}

    async def _do_fetch(item: FrontierItem) -> WikiPageSnapshot:
        if host_limiter is not None:
            async with host_limiter.slot(item.url):
                snap = await extractor.fetch_snapshot(item.url)
        else:
            snap = await extractor.fetch_snapshot(item.url)

        if is_rate_limited_response(snap.http_status, snap.raw_html):
            canon_retry = canonicalize_url(item.url) or item.url
            if canon_retry not in retried_urls:
                retried_urls.add(canon_retry)
                if host_limiter is not None:
                    wait_s = host_limiter.cooldown(item.url)
                    if wait_s > 0:
                        await asyncio.sleep(wait_s)
                    async with host_limiter.slot(item.url):
                        snap = await extractor.fetch_snapshot(item.url)
                else:
                    delay_s = 0.02 if is_loopback_host(safe_urlsplit(item.url).hostname) else 2.5
                    await asyncio.sleep(delay_s)
                    snap = await extractor.fetch_snapshot(item.url)
        return snap

    async def _fetch_item(item: FrontierItem) -> WikiPageSnapshot:
        if fetch_sem is not None:
            async with fetch_sem:
                return await _do_fetch(item)
        return await _do_fetch(item)

    def _enqueue_filtered(url_list: list[str], *, depth: int, parent_url: str, boost: int) -> None:
        for raw_u in url_list:
            if not raw_u:
                continue
            if not config.follow_revision_history and _HISTORY_URL_RE.search(raw_u):
                continue
            if not config.fetch_raw_wikitext and _RAW_WIKITEXT_URL_RE.search(raw_u):
                continue
            frontier.enqueue(
                raw_u,
                raw_url=raw_u,
                depth=depth,
                parent_url=parent_url,
                priority_boost=boost,
                wiki_target_id=wiki.id,
            )

    def _process_snapshot_in_tx(
        snapshot: WikiPageSnapshot,
        depth: int,
    ) -> tuple[int, int, set[int], list[tuple[str, dict[str, Any]]], list[tuple[list[str], int, str, int]]]:
        nonlocal wiki, job
        page_revs_delta = 0
        page_findings_delta = 0
        page_profile_ids: set[int] = set()
        pending_events: list[tuple[str, dict[str, Any]]] = []

        engine_hint = wiki.wiki_engine if wiki.wiki_engine not in ("none", "generic_wiki") else None
        adapter = select_wiki_adapter(
            snapshot.final_url,
            snapshot,
            engine_hint=engine_hint,
        )
        adapter_res = adapter.extract(snapshot, engine_hint=engine_hint)
        if wiki.wiki_engine in ("none", "generic_wiki") and adapter_res.wiki_engine not in ("none", "generic_wiki"):
            wiki.wiki_engine = adapter_res.wiki_engine

        mut_probe = inspect_url_and_forms_for_get_mutation(
            url=snapshot.final_url,
            forms=snapshot.forms,
            links=snapshot.discovered_links,
        )
        if mut_probe.is_get_mutation_candidate:
            wiki.is_get_mutation_candidate = True
        forms_blob = _serialize_forms_blob(snapshot)
        is_json_batch = (
            "api.php" in snapshot.final_url.lower()
            or "application/json" in snapshot.content_type
            or len(adapter_res.revisions) > 1
        )
        extras_blob = "" if is_json_batch else _serialize_html_extras_blob(snapshot, forms_blob)

        # Group extracted revisions by canonical page URL (important for api.php batch pages)
        revs_by_page: dict[str, list[Any]] = {}
        for rev_rec in adapter_res.revisions:
            rev_kind = infer_wiki_page_kind(snapshot.final_url, rev_rec.page_slug)
            canon_page_url = _canonical_wiki_page_url(
                snapshot.final_url,
                adapter_res.wiki_engine,
                rev_rec.page_slug,
                rev_kind,
            )
            revs_by_page.setdefault(canon_page_url, []).append((rev_kind, rev_rec))

        for canon_page_url, grouped_revs in revs_by_page.items():
            first_kind, first_rec = grouped_revs[0]
            page_row = repo.upsert_wiki_page(
                wiki_target_id=wiki.id,
                pass2_job_id=job.id,
                url=snapshot.final_url,
                canonical_url=canon_page_url,
                page_slug=first_rec.page_slug or adapter_res.page_slug,
                page_kind=first_kind,
                wiki_engine=adapter_res.wiki_engine,
                http_status=snapshot.http_status,
                title=snapshot.title or first_rec.page_slug,
                is_get_mutation_candidate=mut_probe.is_get_mutation_candidate,
            )

            page_tq, page_rc, page_ce, page_comp = 0.0, 0.0, 0.0, 0.0

            for _rkind, rev_rec in grouped_revs:
                norm_body, repaired_latin1, raw_sha256 = normalize_encoding(rev_rec.body_text)
                prev_rev = repo.get_predecessor_revision(page_row.id, rev_rec.sequence_num)
                prev_body = prev_rev.cleaned_text_redacted if prev_rev else None
                prev_seq = prev_rev.sequence_num if prev_rev else None
                prev_sha = prev_rev.sha256_raw if prev_rev else None
                existing_revs = session.scalars(
                    select(WikiRevision).where(WikiRevision.page_id == page_row.id)
                ).all()
                prev_peak_len = max(
                    (
                        len(r.cleaned_text_redacted or "")
                        for r in existing_revs
                        if rev_rec.sequence_num is None or r.sequence_num < rev_rec.sequence_num
                    ),
                    default=None,
                )

                diff_res = extract_post_from_revision(
                    previous_body=prev_body,
                    current_body=norm_body,
                    previous_seq=prev_seq,
                    previous_sha256=prev_sha,
                    previous_peak_len=prev_peak_len,
                    current_http_status=snapshot.http_status,
                )

                prior_rev_obj = session.scalar(
                    select(WikiRevision)
                    .where(
                        WikiRevision.page_id == page_row.id,
                        WikiRevision.sha256_raw == raw_sha256,
                    )
                    .limit(1)
                )
                if prior_rev_obj is None and rev_rec.external_rev_id:
                    prior_rev_obj = session.scalar(
                        select(WikiRevision)
                        .where(
                            WikiRevision.page_id == page_row.id,
                            WikiRevision.external_rev_id == rev_rec.external_rev_id,
                        )
                        .limit(1)
                    )
                prior_same_sha_id = prior_rev_obj.id if prior_rev_obj else None
                author_upgraded = bool(
                    prior_rev_obj is not None
                    and prior_rev_obj.author_handle.startswith("(")
                    and rev_rec.author_handle
                    and not rev_rec.author_handle.startswith("(")
                )
                is_incremental_diff = (
                    prev_rev is not None
                    and diff_res.method in ("appended_text", "line_diff_insert", "replacement_diff")
                )
                rev_eval_text = (
                    diff_res.post_text
                    if is_incremental_diff
                    else (diff_res.post_text or norm_body)
                )
                eval_surface = "\n".join(
                    part
                    for part in (
                        rev_eval_text,
                        extras_blob if (not is_incremental_diff or bool(rev_eval_text)) else "",
                    )
                    if part
                )
                ref_clock = (
                    rev_rec.revision_timestamp
                    if rev_rec.has_authoritative_timestamp and rev_rec.revision_timestamp
                    else datetime.now(UTC)
                )
                sig_ctx = {
                    "author": rev_rec.author_handle,
                    "page_slug": rev_rec.page_slug,
                    "reference_time": ref_clock,
                    "http_method": "GET",
                    "get_mutation_candidate": mut_probe.is_get_mutation_candidate,
                }
                findings = evaluate_signatures(
                    eval_surface,
                    url=snapshot.final_url,
                    context=sig_ctx,
                )

                if repaired_latin1 and not is_incremental_diff:
                    decode_input = "\n".join(
                        part for part in (rev_rec.body_text, extras_blob) if part
                    )
                else:
                    decode_input = eval_surface
                decoded_artifacts = decode_recursive_payloads(
                    decode_input,
                    max_b64_depth=settings.max_base64_depth,
                    max_unquote_depth=settings.max_url_unquote_depth,
                )
                dec_findings_per_art = [
                    evaluate_signatures(
                        art.decoded_text,
                        url=snapshot.final_url,
                        context=sig_ctx,
                    )
                    for art in decoded_artifacts
                ]
                all_findings = [*findings, *(df for dfs in dec_findings_per_art for df in dfs)]

                pop_eval_surface = "\n".join(
                    part for part in (eval_surface, *(art.decoded_text for art in decoded_artifacts)) if part
                )
                pop_class = score_and_classify_population(
                    pop_eval_surface,
                    url=snapshot.final_url,
                    findings=all_findings,
                )

                page_tq = max(page_tq, pop_class.timed_quiz_score)
                page_rc = max(page_rc, pop_class.retrieval_cache_score)
                page_ce = max(page_ce, pop_class.carrier_exfil_score)
                page_comp = max(page_comp, pop_class.overall_ai_score)

                red_html = redact_text_with_audit(
                    snapshot.raw_html[:65536],
                    max_b64_depth=settings.max_base64_depth,
                    enabled=settings.enable_redaction,
                )
                red_body = redact_text_with_audit(
                    norm_body,
                    whitelist_hashes={raw_sha256},
                    max_b64_depth=settings.max_base64_depth,
                    enabled=settings.enable_redaction,
                )
                red_post = redact_text_with_audit(
                    diff_res.post_text,
                    whitelist_hashes={diff_res.post_sha256},
                    max_b64_depth=settings.max_base64_depth,
                    enabled=settings.enable_redaction,
                )

                profile_id: int | None = prior_rev_obj.author_profile_id if prior_rev_obj else None
                if prior_same_sha_id is None or author_upgraded:
                    is_camel, cohort_tag = (
                        analyze_handle_morphology(rev_rec.author_handle)
                        if not rev_rec.author_handle.startswith("(")
                        else (False, None)
                    )
                    wiki_label = wiki.hostname or wiki.candidate_url
                    profile = repo.upsert_handle_profile(
                        handle=rev_rec.author_handle,
                        wiki_label=wiki_label,
                        is_camelcase=is_camel,
                        cohort_tag=cohort_tag,
                        dominant_population=pop_class.dominant_population,
                        seen_at=rev_rec.revision_timestamp,
                    )
                    profile_id = profile.id
                    page_profile_ids.add(profile.id)

                inferred_clock, drift_h, _ = detect_clock_drift(
                    diff_res.post_text or norm_body,
                    reference_time=ref_clock,
                )

                rev_row = repo.add_revision_and_post(
                    page=page_row,
                    sha256_raw=raw_sha256,
                    raw_html_redacted=red_html.redacted_text,
                    cleaned_text_redacted=red_body.redacted_text,
                    author_handle=rev_rec.author_handle,
                    author_profile_id=profile_id,
                    sequence_num=rev_rec.sequence_num,
                    external_rev_id=rev_rec.external_rev_id,
                    revision_timestamp=rev_rec.revision_timestamp,
                    diff_base_revision_id=prev_rev.id if prev_rev else None,
                    encoding_repaired_latin1=repaired_latin1,
                    is_deleted_stub=diff_res.is_deleted_stub,
                    is_recreated=rev_rec.was_deleted_and_recreated or diff_res.was_deleted_and_recreated,
                    post_data={
                        "diff_kind": diff_res.method,
                        "append_only": diff_res.append_only,
                        "added_lines_count": diff_res.added_lines_count,
                        "added_chars_count": diff_res.added_chars_count,
                        "post_text_redacted": red_post.redacted_text,
                        "post_sha256": diff_res.post_sha256,
                        "inferred_task_clock": inferred_clock,
                        "clock_drift_hours": drift_h,
                        "has_delimiter_envelope": diff_res.has_delimiter_envelope,
                    },
                )
                if prior_same_sha_id is None and red_body.counts_by_type:
                    repo.record_redaction_audits(
                        red_body.counts_by_type,
                        wiki_target_id=wiki.id,
                        page_id=page_row.id,
                        revision_id=rev_row.id,
                        content_sha256=raw_sha256,
                    )
                repo.refresh_page_revision_diffs(page_row.id)
                if prior_same_sha_id is None:
                    page_revs_delta += 1
                elif not author_upgraded:
                    # Already analyzed and persisted this exact revision body + author on this page
                    continue

                existing_rev_rules: set[str] = set()
                if prior_same_sha_id is not None:
                    from sentinal_wiki_spider.db.models import WikiFinding

                    existing_rev_rules = set(
                        session.scalars(
                            select(WikiFinding.rule_id).where(WikiFinding.revision_id == rev_row.id)
                        ).all()
                    )

                finding_whitelist = {raw_sha256, "92b7bd5ff5ba39be55b781a95df6474d"}
                for f_match in findings:
                    if f_match.rule_id in existing_rev_rules:
                        continue
                    red_snip = redact_text_with_audit(
                        f_match.matched_snippet,
                        whitelist_hashes=finding_whitelist,
                        max_b64_depth=settings.max_base64_depth,
                        enabled=settings.enable_redaction,
                    )
                    f_row, created = repo.add_finding(
                        wiki_target_id=wiki.id,
                        page_id=page_row.id,
                        revision_id=rev_row.id,
                        rule_id=f_match.rule_id,
                        family=f_match.family,
                        technique_lane=f_match.technique_lane,
                        severity=f_match.severity,
                        confidence_score=f_match.confidence_score,
                        matched_snippet=red_snip.redacted_text,
                        evidence_metadata=f_match.evidence_metadata,
                    )
                    if created:
                        page_findings_delta += 1
                        pending_events.append(
                            (
                                "pass2_finding_detected",
                                {
                                    "pass2_job_id": job.id,
                                    "wiki_id": wiki.id,
                                    "page_id": page_row.id,
                                    "page_slug": page_row.page_slug,
                                    "rule_id": f_row.rule_id,
                                    "family": f_row.family,
                                    "severity": f_row.severity,
                                    "confidence_score": f_row.confidence_score,
                                    "author_handle": rev_rec.author_handle,
                                },
                            )
                        )

                for art, dec_findings in zip(decoded_artifacts, dec_findings_per_art, strict=True):
                    red_dec = redact_text_with_audit(
                        art.decoded_text,
                        whitelist_hashes={art.raw_sha256, *finding_whitelist},
                        max_b64_depth=settings.max_base64_depth,
                        enabled=settings.enable_redaction,
                    )
                    red_span = redact_text_with_audit(
                        art.source_span,
                        whitelist_hashes={art.raw_sha256, *finding_whitelist},
                        max_b64_depth=settings.max_base64_depth,
                        enabled=settings.enable_redaction,
                    )
                    if red_dec.counts_by_type:
                        repo.record_redaction_audits(
                            red_dec.counts_by_type,
                            wiki_target_id=wiki.id,
                            page_id=page_row.id,
                            revision_id=rev_row.id,
                            content_sha256=art.raw_sha256,
                        )
                    dp_row = repo.add_decoded_payload(
                        page_id=page_row.id,
                        revision_id=rev_row.id,
                        decode_depth=art.decode_depth,
                        transform_chain=art.transform_chain,
                        raw_sha256=art.raw_sha256,
                        encoded_snippet=red_span.redacted_text,
                        decoded_text_redacted=red_dec.redacted_text,
                        referenced_urls=art.referenced_urls,
                        contains_executable_js=art.contains_executable_js,
                        contains_antibot_harness=art.contains_antibot_harness,
                    )
                    for df in dec_findings:
                        red_df_snip = redact_text_with_audit(
                            df.matched_snippet,
                            whitelist_hashes={art.raw_sha256, *finding_whitelist},
                            max_b64_depth=settings.max_base64_depth,
                            enabled=settings.enable_redaction,
                        )
                        f_row, created = repo.add_finding(
                            wiki_target_id=wiki.id,
                            page_id=page_row.id,
                            revision_id=rev_row.id,
                            payload_id=dp_row.id,
                            rule_id=df.rule_id,
                            family=df.family,
                            technique_lane=df.technique_lane,
                            severity=df.severity,
                            confidence_score=df.confidence_score,
                            matched_snippet=red_df_snip.redacted_text,
                            evidence_metadata={
                                **df.evidence_metadata,
                                "decoded_layer": art.decode_depth,
                                "transform_chain": art.transform_chain,
                            },
                        )
                        if created:
                            page_findings_delta += 1
                            page_comp = max(page_comp, df.confidence_score)
                            pending_events.append(
                                (
                                    "pass2_finding_detected",
                                    {
                                        "pass2_job_id": job.id,
                                        "wiki_id": wiki.id,
                                        "page_id": page_row.id,
                                        "page_slug": page_row.page_slug,
                                        "rule_id": f_row.rule_id,
                                        "family": f_row.family,
                                        "severity": f_row.severity,
                                        "confidence_score": f_row.confidence_score,
                                        "decoded_layer": art.decode_depth,
                                    },
                                )
                            )

            # Update page-level scores
            page_row.timed_quiz_score = max(float(page_row.timed_quiz_score or 0.0), page_tq)
            page_row.retrieval_cache_score = max(float(page_row.retrieval_cache_score or 0.0), page_rc)
            page_row.carrier_exfil_score = max(float(page_row.carrier_exfil_score or 0.0), page_ce)
            page_row.composite_ai_score = max(float(page_row.composite_ai_score or 0.0), page_comp)
            page_row.dominant_population = resolve_dominant_population(
                page_row.timed_quiz_score,
                page_row.retrieval_cache_score,
                page_row.carrier_exfil_score,
                page_row.composite_ai_score,
            )

        queued_followups = [
            (adapter_res.priority_followup_urls, depth + 1, snapshot.final_url, -10),
            (adapter_res.followup_urls, depth + 1, snapshot.final_url, 0),
        ]
        if progress_totals is not None:
            progress_totals["pages"] = int(progress_totals.get("pages", 0)) + 1
            progress_totals["revs"] = int(progress_totals.get("revs", 0)) + page_revs_delta
            progress_totals["findings"] = int(progress_totals.get("findings", 0)) + page_findings_delta
            tot_pages_live = progress_totals["pages"]
            tot_revs_live = progress_totals["revs"]
            tot_findings_live = progress_totals["findings"]
        else:
            tot_pages_live = base_pages + pages_crawled + 1
            tot_revs_live = base_revs + revs_extracted + page_revs_delta
            tot_findings_live = base_findings + findings_created + page_findings_delta
        repo.update_pass2_job(
            job_id,
            pages_crawled=tot_pages_live,
            revisions_extracted=tot_revs_live,
            findings_count=tot_findings_live,
        )
        session.commit()
        pending_events.append(
            (
                "pass2_page_crawled",
                {
                    "pass2_job_id": job.id,
                    "wiki_id": wiki.id,
                    "url": snapshot.final_url,
                    "page_slug": adapter_res.page_slug,
                    "wiki_engine": adapter_res.wiki_engine,
                    "http_status": snapshot.http_status,
                    "pages_crawled": pages_crawled + 1,
                },
            )
        )
        return page_revs_delta, page_findings_delta, page_profile_ids, pending_events, queued_followups

    try:
        while True:
            if ctrl.stopped.is_set():
                was_stopped = True
                for t in inflight:
                    t.cancel()
                if inflight:
                    await asyncio.gather(*inflight.keys(), return_exceptions=True)
                inflight.clear()
                break

            while ctrl.paused.is_set() and not ctrl.stopped.is_set():
                if job.status != "paused":
                    repo.update_pass2_job(job.id, status="paused")
                    session.commit()
                    emit("pass2_paused", {"pass2_job_id": job.id, "wiki_id": wiki.id})
                await asyncio.sleep(0.2)

            if ctrl.stopped.is_set():
                continue
            if job.status == "paused" and not ctrl.paused.is_set():
                repo.update_pass2_job(job.id, status="running")
                session.commit()

            while len(inflight) < worker_count:
                nxt = frontier.pop()
                if nxt is None:
                    break
                task = asyncio.create_task(_fetch_item(nxt))
                inflight[task] = nxt

            if not inflight:
                break

            done_tasks, _ = await asyncio.wait(
                inflight.keys(),
                return_when=asyncio.FIRST_COMPLETED,
            )

            for done_t in done_tasks:
                item = inflight.pop(done_t)
                try:
                    snapshot = done_t.result()
                except asyncio.CancelledError:
                    continue
                except Exception as exc:
                    error_pages += 1
                    emit(
                        "pass2_page_error",
                        {
                            "pass2_job_id": job.id,
                            "wiki_id": wiki.id,
                            "url": item.url,
                            "error": str(exc)[:240],
                        },
                    )
                    continue

                if is_rate_limited_response(snapshot.http_status, snapshot.raw_html):
                    rate_limited_pages += 1
                    emit(
                        "pass2_page_error",
                        {
                            "pass2_job_id": job.id,
                            "wiki_id": wiki.id,
                            "url": snapshot.final_url or item.url,
                            "error": f"Rate-limited by wiki host (HTTP {snapshot.http_status})",
                        },
                    )
                    continue

                if snapshot.http_status >= 500 or is_access_locked_response(
                    snapshot.http_status,
                    snapshot.raw_html,
                ):
                    error_pages += 1
                    emit(
                        "pass2_page_error",
                        {
                            "pass2_job_id": job.id,
                            "wiki_id": wiki.id,
                            "url": snapshot.final_url or item.url,
                            "error": f"Unusable wiki response (HTTP {snapshot.http_status})",
                        },
                    )
                    continue

                frontier.register_redirect_host(snapshot.final_url)

                try:
                    r_delta, f_delta, p_ids, evs, followups = _process_snapshot_in_tx(
                        snapshot=snapshot,
                        depth=item.depth,
                    )
                except Exception as exc:
                    session.rollback()
                    wiki = repo.get_wiki_target(wiki_id) or wiki
                    job = repo.get_pass2_job(job_id) or job
                    page_processing_errors += 1
                    emit(
                        "pass2_page_error",
                        {
                            "pass2_job_id": job_id,
                            "wiki_id": wiki_id,
                            "url": snapshot.final_url or item.url,
                            "error": f"{type(exc).__name__}: {exc}"[:300],
                        },
                    )
                    continue

                pages_crawled += 1
                if snapshot.http_status < 400:
                    usable_pages_crawled += 1
                revs_extracted += r_delta
                findings_created += f_delta
                touched_profile_ids.update(p_ids)
                for url_list, d_next, p_url, boost in followups:
                    _enqueue_filtered(url_list, depth=d_next, parent_url=p_url, boost=boost)
                for ev_name, ev_payload in evs:
                    emit(ev_name, ev_payload)

        # Generate grounded handle portraits for all touched handles on this wiki
        if touched_profile_ids:
            profs = list(
                session.scalars(
                    select(AgentHandleProfile).where(AgentHandleProfile.id.in_(touched_profile_ids))
                ).all()
            )
            use_llm_portraits = bool(
                (os.environ.get("WIKI_SPIDER_LLM_API_KEY") or settings.llm_api_key or "").strip()
            )
            for prof in profs:
                try:
                    generate_validated_portrait(session, prof, use_llm=use_llm_portraits)
                except Exception:
                    pass

        persisted_pages_count = int(
            session.scalar(select(func.count(WikiPage.id)).where(WikiPage.wiki_target_id == wiki.id)) or 0
        )
        if (usable_pages_crawled == 0 and prior_persisted_pages_count == 0) or (
            pages_crawled == 0 and persisted_pages_count == 0
        ):
            wiki = repo.get_wiki_target(wiki.id) or wiki
            wiki.pass2_status = "failed"
            fail_reason = (
                f"No readable wiki pages retrieved "
                f"(rate_limited={rate_limited_pages}, errors={error_pages + page_processing_errors})"
            )
            wiki.error_reason = fail_reason[:512]
            if wiki.ai_verdict not in ("confirmed_ai_swarm", "suspected_ai_activity", "clean_wiki"):
                wiki.ai_verdict = "unverified"
            updated_wiki = wiki
            emit(
                "pass2_wiki_error",
                {
                    "pass2_job_id": job.id,
                    "wiki_id": wiki.id,
                    "candidate_url": wiki.candidate_url,
                    "error": fail_reason,
                },
            )
        else:
            updated_wiki = repo.rollup_wiki_target_verdict(wiki.id)
            if was_stopped and updated_wiki:
                updated_wiki.pass2_status = "failed"
        session.commit()

        if updated_wiki:
            emit(
                "pass2_wiki_verdict",
                {
                    "pass2_job_id": job.id,
                    "wiki_id": updated_wiki.id,
                    "candidate_url": updated_wiki.candidate_url,
                    "wiki_engine": updated_wiki.wiki_engine,
                    "ai_verdict": updated_wiki.ai_verdict,
                    "ai_activity_score": updated_wiki.ai_activity_score,
                    "dominant_population": updated_wiki.dominant_population,
                    "findings_count": updated_wiki.findings_count,
                    "revisions_analyzed_count": updated_wiki.revisions_analyzed_count,
                },
            )
    except Exception as exc:
        session.rollback()
        w_err = repo.get_wiki_target(wiki_id)
        if w_err is not None:
            w_err.pass2_status = "failed"
            w_err.error_reason = f"{type(exc).__name__}: {exc}"[:512]
            session.commit()
        raise

    return pages_crawled, revs_extracted, findings_created, was_stopped


async def execute_pass2_crawl_async(
    session: Session,
    config: Pass2JobConfig,
    *,
    event_callback: Callable[[dict[str, Any]], None] | None = None,
    job_id: int | None = None,
) -> dict[str, Any]:
    """Execute Pass 2 async deep wiki crawl across target wikis or explicit wiki seed URLs."""
    repo = WikiSpiderRepository(session)

    def _emit(event_type: str, payload: dict[str, Any]) -> None:
        if event_callback:
            try:
                event_callback({"event": event_type, "ts": datetime.now(UTC).isoformat(), **payload})
            except Exception:
                pass

    targets: list[WikiTarget] = []
    if config.wiki_target_ids:
        targets = repo.get_wiki_targets_by_ids(config.wiki_target_ids)

    for raw_seed in config.seed_urls:
        clean_seed = canonicalize_url(raw_seed) or raw_seed.strip()
        if not clean_seed:
            continue
        if any(t.candidate_url == clean_seed for t in targets):
            continue
        existing_target = session.scalar(
            select(WikiTarget)
            .where(WikiTarget.candidate_url == clean_seed)
            .order_by(WikiTarget.id.desc())
            .limit(1)
        )
        if existing_target is not None:
            targets.append(existing_target)
            continue
        sp = safe_urlsplit(clean_seed)
        host = (sp.hostname or "").lower().strip("[]")
        try:
            sp_port = sp.port
        except ValueError:
            sp_port = None
        port = sp_port or (443 if sp.scheme == "https" else 80)
        seed_ip = ""
        seed_cidr = ""
        seed_hostname = host
        if host:
            try:
                from sentinal_wiki_spider.spider.ranges import ip_to_cidr_subnet

                ip_obj = ipaddress.ip_address(host)
                seed_ip = str(ip_obj)
                seed_cidr = ip_to_cidr_subnet(seed_ip)
                seed_hostname = ""
            except ValueError:
                pass
        t_row = repo.upsert_wiki_target(
            pass1_job_id=config.source_pass1_job_id,
            ip_address=seed_ip,
            cidr_subnet=seed_cidr,
            port=port,
            scheme=sp.scheme or "http",
            hostname=seed_hostname,
            candidate_url=clean_seed,
            is_alive=True,
            is_wiki=True,
            pass1_status="wiki_confirmed",
            wiki_engine=_infer_engine_from_url(clean_seed),
            wiki_confidence_score=0.80,
        )
        targets.append(t_row)

    target_ids = [t.id for t in targets]
    seed_urls = [t.candidate_url for t in targets]

    job = repo.get_pass2_job(job_id) if job_id is not None else None
    cfg_payload = {
        "concurrency": max(1, int(config.concurrency)),
        "max_pages_per_wiki": max(1, int(config.max_pages_per_wiki)),
        "max_depth": max(0, int(config.max_depth)),
        "follow_revision_history": config.follow_revision_history,
        "fetch_raw_wikitext": config.fetch_raw_wikitext,
        "request_timeout_sec": config.request_timeout_sec,
    }
    if job is None:
        job = repo.create_pass2_job(
            name=config.name,
            wiki_target_ids=target_ids,
            seed_urls=seed_urls,
            crawl_config=cfg_payload,
            source_pass1_job_id=config.source_pass1_job_id,
        )
    else:
        job.wiki_target_ids_json = target_ids
        job.seed_urls_json = seed_urls
        job.crawl_config_json = cfg_payload
        if job.status == "queued":
            job.status = "running"
        if job.started_at is None:
            job.started_at = datetime.now(UTC)
    if config.source_pass1_job_id is not None:
        repo.update_pass1_job(config.source_pass1_job_id, promoted_pass2_job_id=job.id)
    session.commit()

    ctrl_key = _pass2_ctrl_key(session, job.id)
    ctrl = _register_pass2_ctrl(ctrl_key)
    with _PASS2_LOCK:
        ctrl.active = True
        ctrl.scheduled = False

    _emit(
        "pass2_started",
        {
            "pass2_job_id": job.id,
            "name": job.name,
            "wikis_planned": len(targets),
            "concurrency": cfg_payload["concurrency"],
            "max_pages_per_wiki": cfg_payload["max_pages_per_wiki"],
        },
    )

    total_pages = 0
    total_revs = 0
    total_findings = 0
    wikis_with_ai = 0
    wikis_completed = 0
    wikis_failed = 0
    was_stopped = False
    progress_totals = {"pages": 0, "revs": 0, "findings": 0}

    host_limiter = HostRateLimiter(max_per_host=2, min_interval_sec=0.35, cooldown_sec=3.5)

    timeout = httpx.Timeout(
        connect=min(5.0, config.request_timeout_sec),
        read=config.request_timeout_sec,
        write=config.request_timeout_sec,
        pool=max(5.0, config.request_timeout_sec),
    )
    worker_concurrency = max(1, int(cfg_payload["concurrency"]))
    limits = httpx.Limits(
        max_connections=max(32, worker_concurrency * 2),
        max_keepalive_connections=max(16, worker_concurrency),
    )
    fetch_sem = asyncio.Semaphore(worker_concurrency)
    job_id = int(job.id)

    try:
        async with httpx.AsyncClient(
            verify=False,
            follow_redirects=True,
            timeout=timeout,
            limits=limits,
        ) as client:
            wiki_iter = iter(targets)
            wiki_worker_slots = max(1, min(len(targets), worker_concurrency)) if targets else 0

            async def _wiki_worker() -> None:
                nonlocal total_pages, total_revs, total_findings
                nonlocal wikis_with_ai, wikis_completed, wikis_failed, was_stopped
                while True:
                    if ctrl.stopped.is_set():
                        was_stopped = True
                        break
                    try:
                        wiki = next(wiki_iter)
                    except StopIteration:
                        break
                    target_id = int(wiki.id)
                    target_url = str(wiki.candidate_url or "")
                    try:
                        p_cnt, r_cnt, f_cnt, stopped_mid = await _crawl_single_wiki_async(
                            wiki=wiki,
                            job=job,
                            client=client,
                            config=config,
                            session=session,
                            repo=repo,
                            ctrl=ctrl,
                            emit=_emit,
                            host_limiter=host_limiter,
                            base_pages=total_pages,
                            base_revs=total_revs,
                            base_findings=total_findings,
                            fetch_sem=fetch_sem,
                            progress_totals=progress_totals,
                        )
                        total_pages += p_cnt
                        total_revs += r_cnt
                        total_findings += f_cnt
                        refreshed = repo.get_wiki_target(target_id)
                        if refreshed and refreshed.pass2_status == "failed":
                            wikis_failed += 1
                        else:
                            wikis_completed += 1
                        if refreshed and refreshed.ai_verdict in (
                            "confirmed_ai_swarm",
                            "suspected_ai_activity",
                        ):
                            wikis_with_ai += 1
                        repo.update_pass2_job(
                            job_id,
                            pages_crawled=max(total_pages, progress_totals["pages"]),
                            revisions_extracted=max(total_revs, progress_totals["revs"]),
                            findings_count=max(total_findings, progress_totals["findings"]),
                            wikis_with_ai_count=wikis_with_ai,
                        )
                        session.commit()
                        if stopped_mid:
                            was_stopped = True
                            break
                    except Exception as exc:
                        session.rollback()
                        wikis_failed += 1
                        failed_target = repo.get_wiki_target(target_id)
                        if failed_target is not None:
                            failed_target.pass2_status = "failed"
                            failed_target.error_reason = f"{type(exc).__name__}: {exc}"[:512]
                        repo.update_pass2_job(
                            job_id,
                            pages_crawled=max(total_pages, progress_totals["pages"]),
                            revisions_extracted=max(total_revs, progress_totals["revs"]),
                            findings_count=max(total_findings, progress_totals["findings"]),
                            wikis_with_ai_count=wikis_with_ai,
                        )
                        session.commit()
                        _emit(
                            "pass2_wiki_error",
                            {
                                "pass2_job_id": job_id,
                                "wiki_id": target_id,
                                "candidate_url": target_url,
                                "error": f"{type(exc).__name__}: {exc}"[:300],
                            },
                        )

            if wiki_worker_slots > 0:
                await asyncio.gather(*[asyncio.create_task(_wiki_worker()) for _ in range(wiki_worker_slots)])

        if was_stopped:
            final_status = "stopped"
        elif targets and wikis_completed == 0 and total_pages == 0 and wikis_failed > 0:
            final_status = "failed"
        else:
            final_status = "completed"
        repo.update_pass2_job(
            job_id,
            status=final_status,
            pages_crawled=total_pages,
            revisions_extracted=total_revs,
            findings_count=total_findings,
            wikis_with_ai_count=wikis_with_ai,
            finished=True,
        )
        session.commit()
    except Exception:
        session.rollback()
        repo.update_pass2_job(
            job_id,
            status="failed",
            pages_crawled=total_pages,
            revisions_extracted=total_revs,
            findings_count=total_findings,
            wikis_with_ai_count=wikis_with_ai,
            finished=True,
        )
        session.commit()
        raise
    finally:
        with _PASS2_LOCK:
            ctrl.active = False
            ctrl.scheduled = False
            _PASS2_CONTROLS.pop(ctrl_key, None)

    summary = {
        "pass2_job_id": job_id,
        "status": final_status,
        "concurrency": worker_concurrency,
        "wikis_crawled": len(targets),
        "wikis_completed": wikis_completed,
        "wikis_failed": wikis_failed,
        "wikis_with_ai_count": wikis_with_ai,
        "pages_crawled": total_pages,
        "revisions_extracted": total_revs,
        "findings_count": total_findings,
        "wikis": [serialize_wiki_target(repo.get_wiki_target(tid)) for tid in target_ids if repo.get_wiki_target(tid)],
    }
    _emit("pass2_completed", summary)
    return summary


def execute_pass2_crawl(
    session: Session,
    config: Pass2JobConfig,
    *,
    event_callback: Callable[[dict[str, Any]], None] | None = None,
    job_id: int | None = None,
) -> dict[str, Any]:
    """Synchronous wrapper for `execute_pass2_crawl_async`."""
    coro = execute_pass2_crawl_async(
        session=session,
        config=config,
        event_callback=event_callback,
        job_id=job_id,
    )
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)

    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


async def promote_wikis_to_pass2_async(
    session: Session,
    *,
    wiki_target_ids: list[int] | None = None,
    pass1_job_id: int | None = None,
    min_wiki_score: float = 0.35,
    concurrency: int = 16,
    max_pages_per_wiki: int = 30,
    max_depth: int = 2,
    follow_revision_history: bool = True,
    fetch_raw_wikitext: bool = True,
    event_callback: Callable[[dict[str, Any]], None] | None = None,
    job_id: int | None = None,
) -> dict[str, Any]:
    """Promote Pass 1-confirmed `WikiTarget` rows into Pass 2 deep crawling."""
    repo = WikiSpiderRepository(session)
    if wiki_target_ids:
        candidates = [
            w for w in repo.get_wiki_targets_by_ids(wiki_target_ids) if w.is_wiki
        ]
    else:
        candidates = repo.list_wiki_targets(
            only_wikis=True,
            min_wiki_score=min_wiki_score,
            pass1_job_id=pass1_job_id,
            limit=200,
        )

    if not candidates:
        return {
            "pass2_job_id": None,
            "promoted_wikis_count": 0,
            "status": "no_confirmed_wikis",
        }

    cfg = Pass2JobConfig(
        name=f"Pass 2 Wiki AI Crawl ({len(candidates)} wiki(s))",
        wiki_target_ids=[c.id for c in candidates],
        concurrency=concurrency,
        max_pages_per_wiki=max_pages_per_wiki,
        max_depth=max_depth,
        follow_revision_history=follow_revision_history,
        fetch_raw_wikitext=fetch_raw_wikitext,
        source_pass1_job_id=pass1_job_id or candidates[0].pass1_job_id,
    )
    res = await execute_pass2_crawl_async(
        session=session,
        config=cfg,
        event_callback=event_callback,
        job_id=job_id,
    )
    return {
        "promoted_wikis_count": len(candidates),
        **res,
    }


def promote_wikis_to_pass2(
    session: Session,
    *,
    wiki_target_ids: list[int] | None = None,
    pass1_job_id: int | None = None,
    min_wiki_score: float = 0.35,
    concurrency: int = 16,
    max_pages_per_wiki: int = 30,
    max_depth: int = 2,
    follow_revision_history: bool = True,
    fetch_raw_wikitext: bool = True,
    event_callback: Callable[[dict[str, Any]], None] | None = None,
    job_id: int | None = None,
) -> dict[str, Any]:
    """Synchronous wrapper for `promote_wikis_to_pass2_async`."""
    coro = promote_wikis_to_pass2_async(
        session=session,
        wiki_target_ids=wiki_target_ids,
        pass1_job_id=pass1_job_id,
        min_wiki_score=min_wiki_score,
        concurrency=concurrency,
        max_pages_per_wiki=max_pages_per_wiki,
        max_depth=max_depth,
        follow_revision_history=follow_revision_history,
        fetch_raw_wikitext=fetch_raw_wikitext,
        event_callback=event_callback,
        job_id=job_id,
    )
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)

    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()
