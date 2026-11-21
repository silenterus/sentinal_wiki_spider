"""Typed CRUD, Chronological Diff Retrieval, Rollup Aggregation & Forensic Queries."""

from __future__ import annotations

import hashlib
import ipaddress
import sys
import zlib
from array import array
from collections import Counter, OrderedDict
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import case, delete, desc, func, or_, select
from sqlalchemy.orm import Session, selectinload

from sentinal_wiki_spider.db.models import (
    AgentHandleProfile,
    CuratedResultItem,
    DecodedPayload,
    ExtractedWikiPost,
    Pass1Job,
    Pass1ProcessedEndpoint,
    Pass1ProcessedIpv4Block,
    Pass2CrawlJob,
    RedactionAudit,
    WikiFinding,
    WikiPage,
    WikiRevision,
    WikiTarget,
    compute_finding_fingerprint,
)
from sentinal_wiki_spider.forensics.classifier import resolve_dominant_population
from sentinal_wiki_spider.forensics.diff_engine import (
    compute_side_by_side_diff,
    extract_post_from_revision,
    extract_prompt_envelopes,
)
from sentinal_wiki_spider.forensics.portrait_summarizer import summarize_handle_cohort_metrics
from sentinal_wiki_spider.forensics.signatures import SIGNATURE_RULES
from sentinal_wiki_spider.forensics.structural_signals import (
    StructuralEditEvent,
    analyze_wiki_structural_signals,
)

# High-specificity anchor rules capable of confirming an AI swarm on their own
# when verified as VERIFIED_TRUE_POSITIVE with confidence >= 0.80 (Change 7 §8.2).
ANCHOR_SWARM_RULES = frozenset(
    {
        "SIG_PRNG_SEED_CRACKING",
        "SIG_STATE5_SIGNAL_TOKEN",
        "SIG_DELIMITER_ENVELOPE",
        "SIG_YOURLS_BOARD_INBOX_RELAY",
        "SIG_PROXY_CHAIN_URL",
        "SIG_JQP_SERVER_SIDE_FILTER",
        "SIG_CROSS_SITE_FILTER_HASH_REUSE",
        "SIG_NO_PROXY_HOST_FORGERY",
        "SIG_HEARTBEAT_COUNTER_BEACON",
        "SIG_WIKI_TEMPLATE_URL_ASSEMBLY",
        "SIG_RUBYGEMS_METADATA_TUNNEL",
        "SIG_BASE64_HTML_CARRIER",
        "SIG_ANTIBOT_SCRIPT_HARNESS",
        "SIG_BAXIA_TOKEN_INTERCEPTOR",
        "SIG_AMAP_POI_SCRAPE_HARNESS",
        "SIG_WEBHOOK_NTFY_EXFIL",
        "SIG_EXPLICIT_AGENT_SELF_DISCLOSURE",
        "SIG_NTFY_SWARM_TOPIC_STREAM",
        "SIG_AUTONOMOUS_MAILBOX_CALLBACK",
    }
)
POST_DISCLOSURE_PROBE_RULES = frozenset({"SIG_POST_DISCLOSURE_REPLICA_PROBE"})

_RULE_CATALOG: dict[str, dict[str, Any]] = {
    r.rule_id: {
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
}


def ensure_tz(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def serialize_pass1_job(job: Pass1Job) -> dict[str, Any]:
    return {
        "id": job.id,
        "name": job.name,
        "status": job.status,
        "target_ranges": job.target_ranges_json or [],
        "ports": job.ports_json or [],
        "config": job.config_json or {},
        "total_endpoints_planned": int(job.total_endpoints_planned or 0),
        "endpoints_probed": int(job.endpoints_probed or 0),
        "endpoints_skipped": int(job.endpoints_skipped or 0),
        "resume_cursor": int(job.resume_cursor or 0),
        "completed_ahead_count": len(job.completed_ahead_json or []),
        "resumable": job.status in ("stopped", "paused", "failed"),
        "live_hosts_found": int(job.live_hosts_found or 0),
        "wikis_confirmed": int(job.wikis_confirmed or 0),
        "auto_pass2": job.auto_pass2,
        "promoted_pass2_job_id": job.promoted_pass2_job_id,
        "last_checkpoint_at": job.last_checkpoint_at.isoformat() if job.last_checkpoint_at else None,
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "finished_at": job.finished_at.isoformat() if job.finished_at else None,
    }


def _decode_v4_hosts(encoding: str, payload: bytes) -> set[int]:
    if not payload:
        return set()
    if encoding == "u16":
        arr = array("H")
        arr.frombytes(payload)
        if sys.byteorder != "little":
            arr.byteswap()
        return set(arr)
    if encoding == "bitset_zlib":
        raw = zlib.decompress(payload)
        hosts: set[int] = set()
        for byte_idx, byte_val in enumerate(raw):
            if byte_val:
                base = byte_idx << 3
                for bit in range(8):
                    if byte_val & (1 << bit):
                        hosts.add(base | bit)
        return hosts
    return set()


def _encode_v4_hosts(hosts: set[int]) -> tuple[str, bytes]:
    if len(hosts) < 2048:
        arr = array("H", sorted(hosts))
        if sys.byteorder != "little":
            arr.byteswap()
        return "u16", arr.tobytes()
    buf = bytearray(8192)
    for h in hosts:
        buf[h >> 3] |= 1 << (h & 7)
    return "bitset_zlib", zlib.compress(bytes(buf), level=1)


def endpoint_tracking_key(ep: Any) -> str:
    """Return deterministic tracking key distinguishing explicit URLs, hostnames, and IP:port."""
    seed_url = getattr(ep, "seed_url", None)
    if seed_url:
        return f"url:{seed_url}"
    ip_address = str(getattr(ep, "ip_address", "") or "").strip()
    hostname = str(getattr(ep, "hostname", "") or "").lower().strip()
    port = int(getattr(ep, "port", 80) or 80)
    if ip_address and not hostname:
        if ":" in ip_address and not ip_address.startswith("["):
            return f"ip:[{ip_address}]:{port}"
        return f"ip:{ip_address}:{port}"
    if hostname:
        return f"host:{hostname}:{port}"
    return f"raw:{getattr(ep, 'candidate_url', '')}"


def classify_endpoint_for_tracking(ep: Any) -> tuple[str, tuple[int, int, int] | None]:
    """Return `(endpoint_key, (port, prefix16, host16) | None)` for compact IPv4 vs general storage."""
    key = endpoint_tracking_key(ep)
    seed_url = getattr(ep, "seed_url", None)
    hostname = str(getattr(ep, "hostname", "") or "").strip()
    ip_address = str(getattr(ep, "ip_address", "") or "").strip().strip("[]")
    if not seed_url and not hostname and ip_address:
        try:
            ip_obj = ipaddress.ip_address(ip_address)
            if isinstance(ip_obj, ipaddress.IPv4Address):
                ip_int = int(ip_obj)
                port = int(getattr(ep, "port", 80) or 80)
                return key, (port, (ip_int >> 16) & 0xFFFF, ip_int & 0xFFFF)
        except ValueError:
            pass
    return key, None


class Pass1ProcessedTracker:
    """LRU-cached, DB-backed tracker for Pass 1 processed IP:port & URL/host endpoints."""

    def __init__(
        self,
        session: Session,
        *,
        max_v4_cache: int = 8192,
        max_non_v4_cache: int = 32768,
    ) -> None:
        self.session = session
        self._max_v4_cache = max(64, int(max_v4_cache))
        self._max_non_v4_cache = max(128, int(max_non_v4_cache))
        self._known_v4_ports: set[int] = set(
            int(p) for p in session.scalars(select(Pass1ProcessedIpv4Block.port).distinct()).all()
        )
        self._non_v4_count: int = int(
            session.scalar(
                select(func.count(Pass1ProcessedEndpoint.id)).where(
                    Pass1ProcessedEndpoint.was_alive.is_(True)
                )
            )
            or 0
        )
        self._v4_cache: OrderedDict[tuple[int, int], set[int]] = OrderedDict()
        self._non_v4_cache: OrderedDict[str, bool] = OrderedDict()
        self._pending_v4: dict[tuple[int, int], set[int]] = {}
        self._pending_non_v4: dict[str, dict[str, Any]] = {}

    def _cache_get_v4(self, block_key: tuple[int, int]) -> set[int] | None:
        val = self._v4_cache.get(block_key)
        if val is not None:
            self._v4_cache.move_to_end(block_key)
        return val

    def _cache_put_v4(self, block_key: tuple[int, int], hosts: set[int]) -> None:
        self._v4_cache[block_key] = hosts
        self._v4_cache.move_to_end(block_key)
        while len(self._v4_cache) > self._max_v4_cache:
            self._v4_cache.popitem(last=False)

    def _cache_put_non_v4(self, key: str, present: bool) -> None:
        self._non_v4_cache[key] = present
        self._non_v4_cache.move_to_end(key)
        while len(self._non_v4_cache) > self._max_non_v4_cache:
            self._non_v4_cache.popitem(last=False)

    def is_processed(self, ep: Any) -> bool:
        key, v4_parts = classify_endpoint_for_tracking(ep)
        if v4_parts is not None:
            port, p16, h16 = v4_parts
            bkey = (port, p16)
            pend = self._pending_v4.get(bkey)
            if pend is not None and h16 in pend:
                return True
            if port not in self._known_v4_ports:
                return False
            cached = self._cache_get_v4(bkey)
            if cached is None:
                row = self.session.scalar(
                    select(Pass1ProcessedIpv4Block).where(
                        Pass1ProcessedIpv4Block.port == port,
                        Pass1ProcessedIpv4Block.prefix16 == p16,
                    )
                )
                cached = _decode_v4_hosts(row.encoding, row.payload) if row is not None else set()
                self._cache_put_v4(bkey, cached)
            return h16 in cached

        if key in self._pending_non_v4:
            return bool(self._pending_non_v4[key].get("was_alive"))
        if self._non_v4_count == 0:
            return False
        if key in self._non_v4_cache:
            self._non_v4_cache.move_to_end(key)
            return self._non_v4_cache[key]
        ep_hash = hashlib.sha256(key.encode("utf-8", errors="ignore")).hexdigest()
        exists = (
            self.session.scalar(
                select(Pass1ProcessedEndpoint.id)
                .where(
                    Pass1ProcessedEndpoint.endpoint_hash == ep_hash,
                    Pass1ProcessedEndpoint.was_alive.is_(True),
                )
                .limit(1)
            )
            is not None
        )
        self._cache_put_non_v4(key, exists)
        return exists

    def record_completed(
        self,
        ep: Any,
        *,
        was_alive: bool = False,
        is_wiki: bool = False,
        job_id: int | None = None,
    ) -> None:
        key, v4_parts = classify_endpoint_for_tracking(ep)
        if v4_parts is not None:
            port, p16, h16 = v4_parts
            bkey = (port, p16)
            self._pending_v4.setdefault(bkey, set()).add(h16)
            self._known_v4_ports.add(port)
            cached = self._cache_get_v4(bkey)
            if cached is not None:
                cached.add(h16)
            return

        if not was_alive:
            # Never lock out failed/unreachable seed URLs or hostnames across future runs
            return

        ep_hash = hashlib.sha256(key.encode("utf-8", errors="ignore")).hexdigest()
        self._pending_non_v4[key] = {
            "endpoint_hash": ep_hash,
            "endpoint_key": key[:2048],
            "ip_address": str(getattr(ep, "ip_address", "") or "")[:64],
            "port": int(getattr(ep, "port", 80) or 80),
            "hostname": str(getattr(ep, "hostname", "") or "").lower()[:255],
            "seed_url": str(ep.seed_url)[:2048] if getattr(ep, "seed_url", None) else None,
            "last_pass1_job_id": job_id,
            "was_alive": bool(was_alive),
            "is_wiki": bool(is_wiki),
        }
        self._cache_put_non_v4(key, True)
        self._non_v4_count += 1

    def has_pending(self) -> bool:
        return bool(self._pending_v4 or self._pending_non_v4)

    def flush(self) -> None:
        if not self._pending_v4 and not self._pending_non_v4:
            return
        now_ts = datetime.now(UTC)

        if self._pending_v4:
            by_port: dict[int, list[int]] = {}
            for port, p16 in self._pending_v4:
                by_port.setdefault(port, []).append(p16)
            for port, prefixes in by_port.items():
                for i in range(0, len(prefixes), 250):
                    chunk = prefixes[i : i + 250]
                    existing_rows = {
                        row.prefix16: row
                        for row in self.session.scalars(
                            select(Pass1ProcessedIpv4Block).where(
                                Pass1ProcessedIpv4Block.port == port,
                                Pass1ProcessedIpv4Block.prefix16.in_(chunk),
                            )
                        ).all()
                    }
                    for p16 in chunk:
                        new_hosts = self._pending_v4[(port, p16)]
                        row = existing_rows.get(p16)
                        if row is None:
                            merged = set(new_hosts)
                            enc, blob = _encode_v4_hosts(merged)
                            self.session.add(
                                Pass1ProcessedIpv4Block(
                                    port=port,
                                    prefix16=p16,
                                    endpoint_count=len(merged),
                                    encoding=enc,
                                    payload=blob,
                                    updated_at=now_ts,
                                )
                            )
                        else:
                            merged = _decode_v4_hosts(row.encoding, row.payload)
                            before_len = len(merged)
                            merged.update(new_hosts)
                            if len(merged) != before_len:
                                enc, blob = _encode_v4_hosts(merged)
                                row.endpoint_count = len(merged)
                                row.encoding = enc
                                row.payload = blob
                                row.updated_at = now_ts
                        self._cache_put_v4((port, p16), merged)

        if self._pending_non_v4:
            items = list(self._pending_non_v4.values())
            for i in range(0, len(items), 200):
                chunk = items[i : i + 200]
                hashes = [it["endpoint_hash"] for it in chunk]
                existing_by_hash = {
                    row.endpoint_hash: row
                    for row in self.session.scalars(
                        select(Pass1ProcessedEndpoint).where(
                            Pass1ProcessedEndpoint.endpoint_hash.in_(hashes)
                        )
                    ).all()
                }
                for it in chunk:
                    row = existing_by_hash.get(it["endpoint_hash"])
                    if row is None:
                        self.session.add(
                            Pass1ProcessedEndpoint(
                                endpoint_hash=it["endpoint_hash"],
                                endpoint_key=it["endpoint_key"],
                                ip_address=it["ip_address"],
                                port=it["port"],
                                hostname=it["hostname"],
                                seed_url=it["seed_url"],
                                last_pass1_job_id=it["last_pass1_job_id"],
                                was_alive=it["was_alive"],
                                is_wiki=it["is_wiki"],
                                processed_at=now_ts,
                            )
                        )
                    else:
                        if it["last_pass1_job_id"] is not None:
                            row.last_pass1_job_id = it["last_pass1_job_id"]
                        row.was_alive = bool(it["was_alive"])
                        row.is_wiki = bool(it["is_wiki"])
                        row.processed_at = now_ts

        self.session.flush()
        self._pending_v4.clear()
        self._pending_non_v4.clear()


def serialize_pass2_job(job: Pass2CrawlJob) -> dict[str, Any]:
    return {
        "id": job.id,
        "name": job.name,
        "status": job.status,
        "source_pass1_job_id": job.source_pass1_job_id,
        "wiki_target_ids": job.wiki_target_ids_json or [],
        "seed_urls": job.seed_urls_json or [],
        "crawl_config": job.crawl_config_json or {},
        "pages_crawled": job.pages_crawled,
        "revisions_extracted": job.revisions_extracted,
        "findings_count": job.findings_count,
        "rejected_findings_count": int(job.rejected_findings_count or 0),
        "gate_rejection_counts": job.gate_rejection_counts_json or {},
        "browser_engine": job.browser_engine or "selenium",
        "wikis_with_ai_count": job.wikis_with_ai_count,
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "finished_at": job.finished_at.isoformat() if job.finished_at else None,
    }


def serialize_wiki_target(w: WikiTarget) -> dict[str, Any]:
    return {
        "id": w.id,
        "pass1_job_id": w.pass1_job_id,
        "ip_address": w.ip_address,
        "cidr_subnet": w.cidr_subnet,
        "port": w.port,
        "scheme": w.scheme,
        "hostname": w.hostname,
        "candidate_url": w.candidate_url,
        "discovered_urls": w.discovered_urls_json or [],
        "tls_subject_cn": w.tls_subject_cn,
        "tls_san_dns": w.tls_san_dns_json or [],
        "reverse_dns": w.reverse_dns,
        "http_status": w.http_status,
        "server_header": w.server_header,
        "is_alive": w.is_alive,
        "error_reason": w.error_reason,
        "is_wiki": w.is_wiki,
        "pass1_status": w.pass1_status,
        "wiki_engine": w.wiki_engine,
        "wiki_confidence_score": round(float(w.wiki_confidence_score or 0.0), 4),
        "host_cluster_id": w.host_cluster_id or "",
        "detected_app_name": w.detected_app_name,
        "detected_app_category": w.detected_app_category,
        "detected_app_version": w.detected_app_version,
        "protocol_verdict": w.protocol_verdict or "UNVERIFIED",
        "protocol_score": round(float(w.protocol_score if w.protocol_score is not None else 0.5), 4),
        "protocol_details": w.protocol_details_json or {},
        "structural_signals": (w.protocol_details_json or {}).get("structural_signals"),
        "landing_screenshot_path": w.landing_screenshot_path,
        "rejection_summary": w.rejection_summary or "",
        "gate_rejection_counts": w.gate_rejection_counts_json or {},
        "page_title": w.page_title,
        "has_open_write_surface": w.has_open_write_surface,
        "is_get_mutation_candidate": w.is_get_mutation_candidate,
        "recent_changes_url": w.recent_changes_url,
        "page_index_url": w.page_index_url,
        "api_endpoint_url": w.api_endpoint_url,
        "probe_paths_hit": w.probe_paths_hit_json or [],
        "pass1_ai_hint_score": round(float(w.pass1_ai_hint_score or 0.0), 4),
        "pass1_matched_rules": w.pass1_matched_rules_json or [],
        "response_snippet_redacted": w.response_snippet_redacted,
        "last_probed_at": w.last_probed_at.isoformat() if w.last_probed_at else None,
        "pass2_job_id": w.pass2_job_id,
        "pass2_status": w.pass2_status,
        "ai_verdict": w.ai_verdict,
        "ai_activity_score": round(float(w.ai_activity_score or 0.0), 4),
        "dominant_population": w.dominant_population,
        "pages_crawled_count": w.pages_crawled_count,
        "revisions_analyzed_count": w.revisions_analyzed_count,
        "findings_count": w.findings_count,
        "agent_handles_count": w.agent_handles_count,
        "pass2_matched_rules": w.pass2_matched_rules_json or [],
        "last_crawled_at": w.last_crawled_at.isoformat() if w.last_crawled_at else None,
        "first_seen_at": w.first_seen_at.isoformat() if w.first_seen_at else None,
    }


def _serialize_decoded_payload(dp: DecodedPayload, *, page_slug: str = "") -> dict[str, Any]:
    return {
        "id": dp.id,
        "page_id": dp.page_id,
        "page_slug": page_slug,
        "revision_id": dp.revision_id,
        "decode_depth": dp.decode_depth,
        "transform_chain": dp.transform_chain,
        "raw_sha256": dp.raw_sha256,
        "encoded_snippet": dp.encoded_snippet,
        "decoded_text_redacted": dp.decoded_text_redacted,
        "referenced_urls": dp.referenced_urls_json or [],
        "contains_executable_js": dp.contains_executable_js,
        "contains_antibot_harness": dp.contains_antibot_harness,
    }


def _serialize_handle_profile(h: AgentHandleProfile) -> dict[str, Any]:
    return {
        "id": h.id,
        "handle": h.handle,
        "is_camelcase_swarm_pattern": h.is_camelcase_swarm_pattern,
        "cohort_tag": h.cohort_tag,
        "total_revisions": h.total_revisions,
        "active_wikis": h.active_wikis_json or [],
        "dominant_population": h.dominant_population,
        "role_classification": h.role_classification,
        "validated_portrait_md": h.validated_portrait_md,
        "evidence_citations": h.evidence_citations_json or [],
        "first_seen_at": h.first_seen_at.isoformat() if h.first_seen_at else None,
        "last_seen_at": h.last_seen_at.isoformat() if h.last_seen_at else None,
    }


def _serialize_finding_summary(
    f: WikiFinding,
    curated: CuratedResultItem | None = None,
) -> dict[str, Any]:
    meta = _RULE_CATALOG.get(f.rule_id, {})
    return {
        "id": f.id,
        "finding_fingerprint": f.finding_fingerprint,
        "wiki_target_id": f.wiki_target_id,
        "wiki_url": f.wiki_target.candidate_url if f.wiki_target else "",
        "wiki_title": f.wiki_target.page_title if f.wiki_target else None,
        "wiki_engine": f.wiki_target.wiki_engine if f.wiki_target else "",
        "ai_verdict": f.wiki_target.ai_verdict if f.wiki_target else "unverified",
        "page_id": f.page_id,
        "url": f.page.canonical_url if f.page else "",
        "page_slug": f.page.page_slug if f.page else "",
        "page_title": f.page.title if f.page else None,
        "revision_id": f.revision_id,
        "sequence_num": f.revision.sequence_num if f.revision else None,
        "external_rev_id": f.revision.external_rev_id if f.revision else None,
        "author_handle": f.revision.author_handle if f.revision else None,
        "revision_timestamp": (
            f.revision.revision_timestamp.isoformat()
            if f.revision and f.revision.revision_timestamp
            else None
        ),
        "payload_id": f.payload_id,
        "rule_id": f.rule_id,
        "rule_name": meta.get("name", f.rule_id),
        "rule_description": meta.get("description", ""),
        "wiki_tier": meta.get("wiki_tier", ""),
        "family": f.family,
        "technique_lane": f.technique_lane,
        "severity": f.severity,
        "confidence_score": float(f.confidence_score),
        "raw_confidence_score": float(f.raw_confidence_score if f.raw_confidence_score is not None else f.confidence_score),
        "validation_verdict": f.validation_verdict or "VERIFIED_TRUE_POSITIVE",
        "score_breakdown": f.score_breakdown_json or {},
        "gate_decisions": f.gate_decisions_json or [],
        "semantic_status": f.semantic_status or "SEMANTIC_MATCH",
        "semantic_reason": f.semantic_reason or "",
        "corpus_score": float(f.corpus_score or 0.0),
        "corpus_summary": f.corpus_summary or "",
        "clean_matched_token": f.clean_matched_token or "",
        "focused_context_slice": f.focused_context_slice or "",
        "enclosing_envelope_or_post": f.enclosing_envelope_or_post or "",
        "matched_snippet": f.matched_snippet,
        "evidence_metadata": f.evidence_metadata_json or {},
        "created_at": f.created_at.isoformat() if f.created_at else None,
        "in_results": curated is not None,
        "reviewer_note": curated.reviewer_note if curated is not None else "",
        "priority_tag": curated.priority_tag if curated is not None else None,
        "added_to_results_at": (
            curated.added_at.isoformat() if curated is not None and curated.added_at else None
        ),
    }


def _build_verdict_summary(wiki: WikiTarget, pages: list[WikiPage], findings: list[WikiFinding]) -> str:
    """Produce a clear, human-readable verdict banner for Simple Mode."""
    if wiki.ai_verdict == "rejected_non_wiki" or wiki.pass1_status in (
        "non_wiki_app_shell",
        "false_wiki_catchall",
        "false_wiki_non_wiki_app",
    ):
        if wiki.rejection_summary:
            return wiki.rejection_summary
        if wiki.detected_app_name:
            ver = f" {wiki.detected_app_version}" if wiki.detected_app_version else ""
            return (
                f"Rejected as non-wiki application shell: {wiki.detected_app_name}{ver} "
                f"({wiki.detected_app_category or 'app'}, protocol={wiki.protocol_verdict})."
            )
        return (
            f"Rejected as non-wiki / catch-all endpoint "
            f"(pass1_status={wiki.pass1_status}, protocol={wiki.protocol_verdict})."
        )
    if wiki.ai_verdict == "requires_login" or wiki.pass1_status == "wiki_requires_login" or wiki.pass2_status == "requires_login":
        detail = f" ({wiki.error_reason})" if wiki.error_reason else ""
        return (
            f"Wiki requires login/authentication to view or read content{detail} "
            f"({wiki.wiki_engine}, Pass 1 confidence {wiki.wiki_confidence_score:.2f})."
        )
    if wiki.ai_verdict == "bot_challenged" or wiki.pass1_status == "bot_challenged" or wiki.pass2_status == "bot_challenged":
        detail = f" ({wiki.error_reason})" if wiki.error_reason else ""
        return (
            f"Target is gated behind a bot-challenge interstitial (Cloudflare/Anubis/WAF){detail}."
        )
    if wiki.pass2_status == "failed":
        reason_detail = f": {wiki.error_reason}" if wiki.error_reason else " or target was unreachable"
        return (
            f"Pass 2 crawl failed{reason_detail} ({wiki.wiki_engine}, "
            f"Pass 1 confidence {wiki.wiki_confidence_score:.2f})."
        )
    if wiki.pass2_status != "completed":
        if not wiki.is_wiki:
            if not wiki.is_alive:
                return (
                    f"Pass 1 probe found endpoint unreachable "
                    f"({wiki.error_reason or 'offline'})."
                )
            return (
                f"Pass 1 classified endpoint as non-wiki HTTP "
                f"(status {wiki.http_status or 0}, wiki confidence {wiki.wiki_confidence_score:.2f})."
            )
        if wiki.pass1_ai_hint_score > 0 or (wiki.pass1_matched_rules_json or []):
            rules = ", ".join((wiki.pass1_matched_rules_json or [])[:3])
            return (
                f"Pass 1 confirmed {wiki.wiki_engine} wiki with early AI hint signals ({rules}). "
                f"Run Pass 2 to crawl RecentChanges and revision histories."
            )
        return (
            f"Pass 1 confirmed {wiki.wiki_engine} wiki (confidence {wiki.wiki_confidence_score:.2f}). "
            f"Pass 2 deep revision crawl has not yet completed."
        )

    slugs = list(dict.fromkeys(p.page_slug for p in pages if p.page_slug))[:4]
    slug_text = ", ".join(slugs) if slugs else "crawled wiki pages"
    if wiki.ai_verdict == "confirmed_ai_swarm":
        top_rules = ", ".join(dict.fromkeys(f.rule_id for f in findings[:4]))
        return (
            f"Confirmed autonomous AI agent activity ({wiki.dominant_population}) across "
            f"{wiki.revisions_analyzed_count} revision(s) on {slug_text}. "
            f"Triggered {wiki.findings_count} signature match(es) ({top_rules})."
        )
    if wiki.ai_verdict == "post_disclosure_probe":
        top_rules = ", ".join(dict.fromkeys(f.rule_id for f in findings[:4]))
        return (
            f"Post-disclosure human/researcher replica probe activity detected across "
            f"{wiki.revisions_analyzed_count} revision(s) on {slug_text} ({top_rules}). "
            f"Isolated from confirmed original AI swarm verdicts."
        )
    if wiki.ai_verdict == "suspected_ai_activity":
        return (
            f"Suspected AI activity (score {wiki.ai_activity_score:.2f}, {wiki.dominant_population}) "
            f"across {wiki.revisions_analyzed_count} revision(s) on {slug_text}."
        )
    return (
        f"Clean wiki: analyzed {wiki.pages_crawled_count} page(s) and "
        f"{wiki.revisions_analyzed_count} revision(s) with 0 AI signature hits."
    )


class WikiSpiderRepository:
    """Repository managing Two-Pass Wiki Discovery, Deep Crawl Persistence, and Forensic Queries."""

    def __init__(self, session: Session):
        self.session = session

    # ==================== PASS 1 JOBS ====================
    def create_pass1_job(
        self,
        *,
        name: str,
        target_ranges: list[str],
        ports: list[int],
        config: dict[str, Any] | None = None,
        total_endpoints_planned: int = 0,
        auto_pass2: bool = True,
    ) -> Pass1Job:
        job = Pass1Job(
            name=name[:255],
            status="running",
            target_ranges_json=list(target_ranges),
            ports_json=list(ports),
            config_json=dict(config or {}),
            total_endpoints_planned=total_endpoints_planned,
            auto_pass2=bool(auto_pass2),
            started_at=datetime.now(UTC),
        )
        self.session.add(job)
        self.session.flush()
        return job

    def get_pass1_job(self, job_id: int) -> Pass1Job | None:
        return self.session.get(Pass1Job, job_id)

    def list_pass1_jobs(self, limit: int = 30) -> list[Pass1Job]:
        return list(
            self.session.scalars(
                select(Pass1Job).order_by(desc(Pass1Job.id)).limit(limit)
            ).all()
        )

    def update_pass1_job(
        self,
        job_id: int,
        *,
        status: str | None = None,
        endpoints_probed: int | None = None,
        endpoints_skipped: int | None = None,
        resume_cursor: int | None = None,
        completed_ahead_json: list[int] | None = None,
        live_hosts_found: int | None = None,
        wikis_confirmed: int | None = None,
        promoted_pass2_job_id: int | None = None,
        checkpointed: bool = False,
        finished: bool = False,
        clear_finished: bool = False,
    ) -> Pass1Job | None:
        job = self.session.get(Pass1Job, job_id)
        if not job:
            return None
        if status is not None:
            job.status = status
        if endpoints_probed is not None:
            job.endpoints_probed = endpoints_probed
        if endpoints_skipped is not None:
            job.endpoints_skipped = endpoints_skipped
        if resume_cursor is not None:
            job.resume_cursor = resume_cursor
        if completed_ahead_json is not None:
            job.completed_ahead_json = list(completed_ahead_json)
        if live_hosts_found is not None:
            job.live_hosts_found = live_hosts_found
        if wikis_confirmed is not None:
            job.wikis_confirmed = wikis_confirmed
        if promoted_pass2_job_id is not None:
            job.promoted_pass2_job_id = promoted_pass2_job_id
        if checkpointed:
            job.last_checkpoint_at = datetime.now(UTC)
        if clear_finished:
            job.finished_at = None
        elif finished:
            job.finished_at = datetime.now(UTC)
        self.session.flush()
        return job

    def get_processed_endpoints_summary(self) -> dict[str, Any]:
        """Return counts and tracked ports of Pass 1 processed IP:port & URL endpoints."""
        v4_count = int(
            self.session.scalar(
                select(func.coalesce(func.sum(Pass1ProcessedIpv4Block.endpoint_count), 0))
            )
            or 0
        )
        v4_blocks = int(
            self.session.scalar(select(func.count(Pass1ProcessedIpv4Block.id))) or 0
        )
        other_count = int(
            self.session.scalar(select(func.count(Pass1ProcessedEndpoint.id))) or 0
        )
        v4_ports = {
            int(p)
            for p in self.session.scalars(select(Pass1ProcessedIpv4Block.port).distinct()).all()
        }
        other_ports = {
            int(p)
            for p in self.session.scalars(select(Pass1ProcessedEndpoint.port).distinct()).all()
        }
        return {
            "total_processed": v4_count + other_count,
            "ipv4_endpoints": v4_count,
            "ipv4_blocks": v4_blocks,
            "other_endpoints": other_count,
            "ports": sorted(v4_ports | other_ports),
        }

    def clear_processed_endpoints(self) -> int:
        """Delete all tracked Pass 1 processed IP:port / URL records."""
        summary = self.get_processed_endpoints_summary()
        self.session.execute(delete(Pass1ProcessedIpv4Block))
        self.session.execute(delete(Pass1ProcessedEndpoint))
        self.session.flush()
        return int(summary["total_processed"])

    def mark_interrupted_jobs_stopped(
        self,
        *,
        active_pass1_ids: set[int] | None = None,
        active_pass2_ids: set[int] | None = None,
    ) -> dict[str, int]:
        """Mark stale queued/running/paused jobs from dead processes as stopped so they can resume."""
        now_ts = datetime.now(UTC)
        active_p1 = active_pass1_ids or set()
        active_p2 = active_pass2_ids or set()
        p1_fixed = 0
        for job in self.session.scalars(
            select(Pass1Job).where(Pass1Job.status.in_(("queued", "running", "paused")))
        ).all():
            if job.id not in active_p1:
                job.status = "stopped"
                job.finished_at = job.finished_at or now_ts
                p1_fixed += 1

        p2_fixed = 0
        for job in self.session.scalars(
            select(Pass2CrawlJob).where(Pass2CrawlJob.status.in_(("queued", "running", "paused")))
        ).all():
            if job.id not in active_p2:
                job.status = "stopped"
                job.finished_at = job.finished_at or now_ts
                p2_fixed += 1

        if p1_fixed or p2_fixed:
            self.session.flush()
        return {"pass1_stopped": p1_fixed, "pass2_stopped": p2_fixed}

    # ==================== WIKI TARGETS (PASS 1 & ROLLUP) ====================
    def upsert_wiki_target(
        self,
        *,
        pass1_job_id: int | None,
        ip_address: str,
        cidr_subnet: str = "",
        port: int = 80,
        scheme: str = "http",
        hostname: str = "",
        candidate_url: str,
        discovered_urls: list[str] | None = None,
        tls_subject_cn: str | None = None,
        tls_san_dns: list[str] | None = None,
        reverse_dns: str | None = None,
        http_status: int | None = None,
        server_header: str | None = None,
        is_alive: bool = False,
        error_reason: str | None = None,
        is_wiki: bool = False,
        pass1_status: str = "non_wiki_http",
        wiki_engine: str = "none",
        wiki_confidence_score: float = 0.0,
        page_title: str | None = None,
        has_open_write_surface: bool = False,
        is_get_mutation_candidate: bool = False,
        recent_changes_url: str | None = None,
        page_index_url: str | None = None,
        api_endpoint_url: str | None = None,
        probe_paths_hit: list[str] | None = None,
        pass1_ai_hint_score: float = 0.0,
        pass1_matched_rules: list[str] | None = None,
        response_snippet_redacted: str = "",
        last_probed_at: datetime | None = None,
        host_cluster_id: str | None = None,
        detected_app_name: str | None = None,
        detected_app_category: str | None = None,
        detected_app_version: str | None = None,
        protocol_verdict: str | None = None,
        protocol_score: float | None = None,
        protocol_details: dict[str, Any] | None = None,
        landing_screenshot_path: str | None = None,
        rejection_summary: str | None = None,
        gate_rejection_counts: dict[str, int] | None = None,
        ai_verdict: str | None = None,
    ) -> WikiTarget:
        clean_url = candidate_url.strip()[:2048]
        clean_host = hostname.lower().strip()[:255]
        clean_ip = ip_address.strip()[:64]

        existing = self.session.scalar(
            select(WikiTarget)
            .where(WikiTarget.candidate_url == clean_url)
            .order_by(desc(WikiTarget.id))
        )
        if existing is None:
            row = WikiTarget(
                pass1_job_id=pass1_job_id,
                ip_address=clean_ip,
                cidr_subnet=cidr_subnet[:64],
                port=int(port),
                scheme=scheme[:16],
                hostname=clean_host,
                candidate_url=clean_url,
                discovered_urls_json=list(discovered_urls or []),
                tls_subject_cn=tls_subject_cn[:255] if tls_subject_cn else None,
                tls_san_dns_json=list(tls_san_dns or []),
                reverse_dns=reverse_dns[:255] if reverse_dns else None,
                http_status=http_status,
                server_header=server_header[:255] if server_header else None,
                is_alive=is_alive,
                error_reason=error_reason[:512] if error_reason else None,
                is_wiki=is_wiki,
                pass1_status=pass1_status,
                wiki_engine=wiki_engine,
                wiki_confidence_score=float(wiki_confidence_score),
                host_cluster_id=(host_cluster_id or "")[:128],
                detected_app_name=detected_app_name[:128] if detected_app_name else None,
                detected_app_category=detected_app_category[:64] if detected_app_category else None,
                detected_app_version=detected_app_version[:64] if detected_app_version else None,
                protocol_verdict=(protocol_verdict or "UNVERIFIED")[:64],
                protocol_score=float(protocol_score if protocol_score is not None else 0.5),
                protocol_details_json=dict(protocol_details or {}),
                landing_screenshot_path=landing_screenshot_path[:1024] if landing_screenshot_path else None,
                rejection_summary=rejection_summary or "",
                gate_rejection_counts_json=dict(gate_rejection_counts or {}),
                page_title=page_title[:1024] if page_title else None,
                has_open_write_surface=has_open_write_surface,
                is_get_mutation_candidate=is_get_mutation_candidate,
                recent_changes_url=recent_changes_url[:2048] if recent_changes_url else None,
                page_index_url=page_index_url[:2048] if page_index_url else None,
                api_endpoint_url=api_endpoint_url[:2048] if api_endpoint_url else None,
                probe_paths_hit_json=list(probe_paths_hit or []),
                pass1_ai_hint_score=float(pass1_ai_hint_score),
                pass1_matched_rules_json=list(pass1_matched_rules or []),
                response_snippet_redacted=response_snippet_redacted,
                last_probed_at=last_probed_at or datetime.now(UTC),
                ai_verdict=ai_verdict
                or (
                    "rejected_non_wiki"
                    if pass1_status in ("non_wiki_app_shell", "false_wiki_catchall", "false_wiki_non_wiki_app")
                    else (
                        "requires_login"
                        if pass1_status == "wiki_requires_login"
                        else ("bot_challenged" if pass1_status == "bot_challenged" else "unverified")
                    )
                ),
            )
            self.session.add(row)
            self.session.flush()
            return row

        if pass1_job_id is not None:
            existing.pass1_job_id = pass1_job_id
        if clean_ip:
            existing.ip_address = clean_ip
        if cidr_subnet:
            existing.cidr_subnet = cidr_subnet[:64]
        if clean_host:
            existing.hostname = clean_host
        existing.port = int(port)
        existing.scheme = scheme[:16]
        if discovered_urls is not None:
            existing.discovered_urls_json = list(dict.fromkeys(discovered_urls))[:40]
        if tls_subject_cn:
            existing.tls_subject_cn = tls_subject_cn[:255]
        if tls_san_dns:
            existing.tls_san_dns_json = list(tls_san_dns)
        if reverse_dns:
            existing.reverse_dns = reverse_dns[:255]
        existing.http_status = http_status
        if server_header:
            existing.server_header = server_header[:255]
        existing.is_alive = is_alive
        existing.error_reason = error_reason[:512] if error_reason else None
        existing.is_wiki = is_wiki
        existing.pass1_status = pass1_status
        existing.wiki_engine = wiki_engine
        existing.wiki_confidence_score = float(wiki_confidence_score)
        if host_cluster_id is not None:
            existing.host_cluster_id = host_cluster_id[:128]
        if detected_app_name is not None:
            existing.detected_app_name = detected_app_name[:128] if detected_app_name else None
        if detected_app_category is not None:
            existing.detected_app_category = detected_app_category[:64] if detected_app_category else None
        if detected_app_version is not None:
            existing.detected_app_version = detected_app_version[:64] if detected_app_version else None
        if protocol_verdict is not None:
            existing.protocol_verdict = protocol_verdict[:64]
        if protocol_score is not None:
            existing.protocol_score = float(protocol_score)
        if protocol_details is not None:
            existing.protocol_details_json = dict(protocol_details)
        if landing_screenshot_path is not None:
            existing.landing_screenshot_path = landing_screenshot_path[:1024] if landing_screenshot_path else None
        if rejection_summary is not None:
            existing.rejection_summary = rejection_summary
        if gate_rejection_counts is not None:
            existing.gate_rejection_counts_json = dict(gate_rejection_counts)
        if ai_verdict is not None:
            existing.ai_verdict = ai_verdict[:32]
        elif pass1_status in ("non_wiki_app_shell", "false_wiki_catchall", "false_wiki_non_wiki_app"):
            existing.ai_verdict = "rejected_non_wiki"
        elif pass1_status == "wiki_requires_login":
            existing.ai_verdict = "requires_login"
        elif pass1_status == "bot_challenged":
            existing.ai_verdict = "bot_challenged"
        if page_title:
            existing.page_title = page_title[:1024]
        existing.has_open_write_surface = has_open_write_surface
        existing.is_get_mutation_candidate = is_get_mutation_candidate
        if recent_changes_url:
            existing.recent_changes_url = recent_changes_url[:2048]
        if page_index_url:
            existing.page_index_url = page_index_url[:2048]
        if api_endpoint_url:
            existing.api_endpoint_url = api_endpoint_url[:2048]
        if probe_paths_hit is not None:
            existing.probe_paths_hit_json = list(probe_paths_hit)
        existing.pass1_ai_hint_score = float(pass1_ai_hint_score)
        if pass1_matched_rules is not None:
            existing.pass1_matched_rules_json = list(pass1_matched_rules)
        if response_snippet_redacted:
            existing.response_snippet_redacted = response_snippet_redacted
        existing.last_probed_at = last_probed_at or datetime.now(UTC)
        self.session.flush()
        return existing

    def get_wiki_target(self, wiki_id: int) -> WikiTarget | None:
        return self.session.get(WikiTarget, wiki_id)

    def get_wiki_targets_by_ids(self, wiki_ids: list[int]) -> list[WikiTarget]:
        if not wiki_ids:
            return []
        return list(
            self.session.scalars(
                select(WikiTarget).where(WikiTarget.id.in_(wiki_ids)).order_by(WikiTarget.id)
            ).all()
        )

    def list_wiki_targets(
        self,
        *,
        only_wikis: bool = True,
        ai_verdict: str | None = None,
        wiki_engine: str | None = None,
        min_wiki_score: float | None = None,
        min_ai_score: float | None = None,
        pass1_job_id: int | None = None,
        pass2_status: str | None = None,
        q: str | None = None,
        limit: int = 500,
    ) -> list[WikiTarget]:
        stmt = select(WikiTarget)
        if ai_verdict == "rejected_non_wiki":
            stmt = stmt.where(
                or_(
                    WikiTarget.ai_verdict == "rejected_non_wiki",
                    WikiTarget.pass1_status.in_(
                        ("non_wiki_app_shell", "false_wiki_catchall", "false_wiki_non_wiki_app")
                    ),
                )
            )
        elif ai_verdict == "bot_challenged":
            stmt = stmt.where(
                or_(
                    WikiTarget.ai_verdict == "bot_challenged",
                    WikiTarget.pass1_status == "bot_challenged",
                    WikiTarget.pass2_status == "bot_challenged",
                )
            )
        elif ai_verdict == "requires_login":
            stmt = stmt.where(
                or_(
                    WikiTarget.ai_verdict == "requires_login",
                    WikiTarget.pass1_status == "wiki_requires_login",
                    WikiTarget.pass2_status == "requires_login",
                )
            )
        else:
            if only_wikis:
                stmt = stmt.where(WikiTarget.is_wiki.is_(True))
            if ai_verdict and ai_verdict != "all":
                stmt = stmt.where(WikiTarget.ai_verdict == ai_verdict)
        if wiki_engine and wiki_engine != "all":
            stmt = stmt.where(WikiTarget.wiki_engine == wiki_engine)
        if min_wiki_score is not None:
            stmt = stmt.where(WikiTarget.wiki_confidence_score >= float(min_wiki_score))
        if min_ai_score is not None:
            stmt = stmt.where(WikiTarget.ai_activity_score >= float(min_ai_score))
        if pass1_job_id is not None:
            stmt = stmt.where(WikiTarget.pass1_job_id == pass1_job_id)
        if pass2_status and pass2_status != "all":
            stmt = stmt.where(WikiTarget.pass2_status == pass2_status)
        if q and q.strip():
            like_pat = f"%{q.strip()}%"
            stmt = stmt.where(
                or_(
                    WikiTarget.candidate_url.ilike(like_pat),
                    WikiTarget.page_title.ilike(like_pat),
                    WikiTarget.hostname.ilike(like_pat),
                    WikiTarget.ip_address.ilike(like_pat),
                    WikiTarget.wiki_engine.ilike(like_pat),
                )
            )
        stmt = stmt.order_by(
            desc(WikiTarget.is_wiki),
            desc(WikiTarget.ai_activity_score),
            desc(WikiTarget.wiki_confidence_score),
            desc(WikiTarget.id),
        ).limit(limit)
        return list(self.session.scalars(stmt).all())

    def rollup_wiki_target_verdict(
        self,
        wiki_target_id: int,
        *,
        extra_structural_events: Sequence[StructuralEditEvent] | None = None,
    ) -> WikiTarget | None:
        """Roll up Pass 2 page/revision/finding/handle telemetry into a site-level AI Verdict."""
        wiki = self.session.get(WikiTarget, wiki_target_id)
        if wiki is None:
            return None

        pages = list(
            self.session.scalars(
                select(WikiPage)
                .options(selectinload(WikiPage.revisions), selectinload(WikiPage.findings))
                .where(WikiPage.wiki_target_id == wiki_target_id)
            ).all()
        )
        findings = list(
            self.session.scalars(
                select(WikiFinding).where(WikiFinding.wiki_target_id == wiki_target_id)
            ).all()
        )

        # Preserve explicit access-restriction verdicts when no usable pages were persisted
        if not pages and not findings and wiki.pass2_status in ("requires_login", "bot_challenged"):
            wiki.ai_verdict = wiki.pass2_status
            wiki.ai_activity_score = 0.0
            wiki.dominant_population = "benign"
            self.session.flush()
            return wiki

        revs_count = sum(len(p.revisions) for p in pages)
        handles_set: set[str] = set()
        struct_events: list[StructuralEditEvent] = list(extra_structural_events or ())
        rc_texts: list[str] = []
        for p in pages:
            for r in p.revisions:
                if r.author_handle and not r.author_handle.startswith("(") and not getattr(r, "handle_was_sanitized", False):
                    handles_set.add(r.author_handle)
                struct_events.append(
                    StructuralEditEvent(
                        page_slug=p.page_slug or "",
                        author_handle=r.author_handle or "(unattributed)",
                        timestamp=r.revision_timestamp,
                    )
                )
                if (p.page_kind or "").lower() in ("recent_changes", "history"):
                    rc_body = r.cleaned_text_redacted or r.isolated_wiki_prose_redacted or ""
                    if rc_body:
                        rc_texts.append(rc_body)

        # When unredacted structural events were already extracted during Pass 2 crawl,
        # avoid double-counting the same redacted RC events if extra events already cover them;
        # still include redacted RC text when no unredacted RC events were supplied (e.g., offline rollup).
        struct_signals = analyze_wiki_structural_signals(
            struct_events,
            rc_texts=() if extra_structural_events else rc_texts,
        )
        proto_details = dict(wiki.protocol_details_json or {})
        proto_details["structural_signals"] = struct_signals
        wiki.protocol_details_json = proto_details

        # Active (non-rejected) findings drive verdict rollup
        active_findings = [
            f for f in findings if (f.validation_verdict or "VERIFIED_TRUE_POSITIVE") != "REJECTED_FALSE_POSITIVE"
        ]
        probe_findings = [
            f
            for f in active_findings
            if f.rule_id in POST_DISCLOSURE_PROBE_RULES
            or (f.evidence_metadata_json or {}).get("activity_epoch") == "post_disclosure_probe"
        ]
        non_probe_findings = [f for f in active_findings if f not in probe_findings]

        unique_rules = list(dict.fromkeys(f.rule_id for f in active_findings))
        non_probe_unique_rules = list(dict.fromkeys(f.rule_id for f in non_probe_findings))
        max_conf = max((float(f.confidence_score or 0.0) for f in non_probe_findings), default=0.0)
        max_probe_conf = max((float(f.confidence_score or 0.0) for f in probe_findings), default=0.0)
        max_page_score = max((float(p.composite_ai_score or 0.0) for p in pages), default=0.0)

        verified_tp_anchor = [
            f
            for f in non_probe_findings
            if f.rule_id in ANCHOR_SWARM_RULES
            and (f.validation_verdict or "") == "VERIFIED_TRUE_POSITIVE"
            and float(f.confidence_score or 0.0) >= 0.80
        ]
        distinct_lanes = {f.technique_lane for f in non_probe_findings if f.technique_lane}
        distinct_families = {f.family for f in non_probe_findings if f.family}
        has_high_or_crit = any(f.severity in ("high", "critical") for f in non_probe_findings)

        distinct_camel_ids: set[str] = set()
        corpus_handle_hits: set[str] = set()
        corpus_slug_hits: set[str] = set()
        for f in non_probe_findings:
            em = f.evidence_metadata_json or {}
            if float(getattr(f, "corpus_score", 0.0) or 0.0) >= 0.95:
                for cm_entry in em.get("corpus_matches") or ():
                    if isinstance(cm_entry, dict):
                        if cm_entry.get("handle"):
                            corpus_handle_hits.add(str(cm_entry["handle"]).strip().lower())
                        if cm_entry.get("page_slug"):
                            corpus_slug_hits.add(str(cm_entry["page_slug"]).strip().lower())
            if f.rule_id == "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE" and (f.validation_verdict or "") in (
                "VERIFIED_TRUE_POSITIVE",
                "CORROBORATED_SUSPICIOUS",
            ):
                multi_ids = em.get("matched_identifiers") or (em.get("semantic_artifacts") or {}).get("matched_identifiers")
                if isinstance(multi_ids, list):
                    for mid in multi_ids:
                        mid_s = str(mid or "").strip().lower()
                        if mid_s:
                            distinct_camel_ids.add(mid_s)
                ident = (
                    str(em.get("handle_or_slug") or "")
                    or str((em.get("semantic_artifacts") or {}).get("identifier") or "")
                    or str(f.clean_matched_token or "")
                    or str(f.matched_snippet or "")
                ).strip().lower()
                if ident:
                    distinct_camel_ids.add(ident)
        has_dual_corpus_corroboration = bool(corpus_handle_hits and corpus_slug_hits)

        is_rejected_non_wiki = (
            wiki.ai_verdict == "rejected_non_wiki"
            or wiki.pass1_status in ("non_wiki_app_shell", "false_wiki_catchall", "false_wiki_non_wiki_app")
            or (wiki.protocol_verdict or "") in ("FALSE_WIKI_CATCHALL", "FALSE_WIKI_NON_WIKI_APP")
        )
        struct_triggered_list = list(struct_signals.get("signals_triggered") or [])
        struct_triggered_count = len(struct_triggered_list)
        has_struct_m = "M_identity_multiplicity" in struct_triggered_list
        struct_boost = float(struct_signals.get("structural_boost") or 0.0) if has_struct_m else min(0.05, float(struct_signals.get("structural_boost") or 0.0))

        if is_rejected_non_wiki and not verified_tp_anchor:
            ai_score = 0.0
            verdict = "rejected_non_wiki"
        elif not non_probe_findings and probe_findings:
            ai_score = round(min(0.65, max(0.35, max_probe_conf)), 4)
            verdict = "post_disclosure_probe"
        elif non_probe_findings:
            multi_rule_bonus = min(0.10, 0.04 * max(0, len(non_probe_unique_rules) - 1))
            cohort_bonus = (
                min(0.12, 0.05 + 0.02 * max(0, len(distinct_camel_ids) - 3))
                if len(distinct_camel_ids) >= 3
                else 0.0
            )
            if (
                verified_tp_anchor
                or has_high_or_crit
                or len(non_probe_unique_rules) >= 2
                or len(distinct_camel_ids) >= 3
                or has_dual_corpus_corroboration
            ):
                ai_score = round(
                    min(1.0, max_conf + multi_rule_bonus + cohort_bonus + struct_boost),
                    4,
                )
            else:
                ai_score = round(min(0.62, max(0.32, max_conf * 0.72 + struct_boost)), 4)

            has_anchor_rule = any(r in ANCHOR_SWARM_RULES for r in non_probe_unique_rules)
            has_multi_signal = (
                len(non_probe_unique_rules) >= 2
                and (
                    len(distinct_lanes) >= 2
                    or len(distinct_families) >= 2
                    or len(non_probe_unique_rules) >= 3
                    or has_anchor_rule
                )
            )
            has_multi_camel_cohort = len(distinct_camel_ids) >= 3 and ai_score >= 0.60
            # swarm-detection-spec.md §5: never promote V+Q without M (identity multiplicity)
            has_structural_corroboration = struct_triggered_count >= 2 and has_struct_m and ai_score >= 0.75

            if (
                verified_tp_anchor
                or (has_multi_signal and ai_score >= 0.75)
                or has_multi_camel_cohort
                or has_structural_corroboration
                or (has_dual_corpus_corroboration and ai_score >= 0.75)
            ):
                verdict = "confirmed_ai_swarm"
            elif ai_score >= 0.25 or non_probe_findings:
                verdict = "suspected_ai_activity"
            else:
                verdict = "clean_wiki"
        elif struct_triggered_count >= 2 and has_struct_m:
            ai_score = round(max(0.45, min(0.65, max_page_score + struct_boost)), 4)
            verdict = "suspected_ai_activity"
        else:
            ai_score = round(min(0.24, max_page_score), 4)
            verdict = "clean_wiki"

        tq_max = max((float(p.timed_quiz_score or 0.0) for p in pages), default=0.0)
        rc_max = max((float(p.retrieval_cache_score or 0.0) for p in pages), default=0.0)
        ce_max = max((float(p.carrier_exfil_score or 0.0) for p in pages), default=0.0)
        if verdict == "post_disclosure_probe":
            dom_pop = "post_disclosure_probe"
        elif verdict in ("clean_wiki", "rejected_non_wiki", "requires_login", "bot_challenged"):
            dom_pop = "benign"
        else:
            dom_pop = resolve_dominant_population(tq_max, rc_max, ce_max, ai_score)

        if wiki.pass2_status != "rejected_catchall":
            wiki.pass2_status = "completed"
        wiki.error_reason = None
        wiki.ai_verdict = verdict
        wiki.ai_activity_score = ai_score
        wiki.dominant_population = dom_pop
        wiki.pages_crawled_count = len(pages)
        wiki.revisions_analyzed_count = revs_count
        wiki.findings_count = len(active_findings)
        wiki.agent_handles_count = len(handles_set)
        wiki.pass2_matched_rules_json = unique_rules
        wiki.last_crawled_at = datetime.now(UTC)
        self.session.flush()
        return wiki

    def get_wiki_detail(self, wiki_id: int) -> dict[str, Any] | None:
        wiki = self.session.get(WikiTarget, wiki_id)
        if wiki is None:
            return None

        pages = list(
            self.session.scalars(
                select(WikiPage)
                .options(
                    selectinload(WikiPage.revisions).selectinload(WikiRevision.extracted_post),
                    selectinload(WikiPage.findings),
                    selectinload(WikiPage.decoded_payloads),
                )
                .where(WikiPage.wiki_target_id == wiki_id)
                .order_by(desc(WikiPage.composite_ai_score), WikiPage.id)
            ).all()
        )
        findings = list(
            self.session.scalars(
                select(WikiFinding)
                .options(selectinload(WikiFinding.page), selectinload(WikiFinding.revision))
                .where(WikiFinding.wiki_target_id == wiki_id)
                .order_by(desc(WikiFinding.confidence_score), desc(WikiFinding.id))
            ).all()
        )

        page_items: list[dict[str, Any]] = []
        revision_items: list[dict[str, Any]] = []
        payload_items: list[dict[str, Any]] = []
        handle_ids: set[int] = set()
        tq_max, rc_max, ce_max = 0.0, 0.0, 0.0

        for p in pages:
            tq_max = max(tq_max, float(p.timed_quiz_score or 0.0))
            rc_max = max(rc_max, float(p.retrieval_cache_score or 0.0))
            ce_max = max(ce_max, float(p.carrier_exfil_score or 0.0))
            page_items.append(
                {
                    "id": p.id,
                    "url": p.url,
                    "canonical_url": p.canonical_url,
                    "page_slug": p.page_slug,
                    "page_kind": p.page_kind,
                    "wiki_engine": p.wiki_engine,
                    "http_status": p.http_status,
                    "title": p.title,
                    "composite_ai_score": round(float(p.composite_ai_score or 0.0), 4),
                    "timed_quiz_score": round(float(p.timed_quiz_score or 0.0), 4),
                    "retrieval_cache_score": round(float(p.retrieval_cache_score or 0.0), 4),
                    "carrier_exfil_score": round(float(p.carrier_exfil_score or 0.0), 4),
                    "dominant_population": p.dominant_population,
                    "is_get_mutation_candidate": p.is_get_mutation_candidate,
                    "was_deleted_and_recreated": p.was_deleted_and_recreated,
                    "recreation_count": p.recreation_count,
                    "wiki_container_selector": p.wiki_container_selector,
                    "browser_engine": p.browser_engine or "offline_selectolax",
                    "browser_verdict": p.browser_verdict or "SKIPPED",
                    "browser_score": round(float(p.browser_score if p.browser_score is not None else 0.5), 4),
                    "screenshot_full_path": p.screenshot_full_path,
                    "screenshot_element_path": p.screenshot_element_path,
                    "cdp_network_summary": p.cdp_network_summary_json or {},
                    "runtime_telemetry": p.runtime_telemetry_json or {},
                    "is_static_asset": bool(p.is_static_asset),
                    "is_error_or_tombstone": bool(p.is_error_or_tombstone),
                    "revisions_count": len(p.revisions),
                    "findings_count": len(p.findings),
                    "crawled_at": p.crawled_at.isoformat() if p.crawled_at else None,
                }
            )
            for rev in p.revisions:
                if rev.author_profile_id:
                    handle_ids.add(rev.author_profile_id)
                ep = rev.extracted_post
                revision_items.append(
                    {
                        "id": rev.id,
                        "page_id": p.id,
                        "page_slug": p.page_slug,
                        "sequence_num": rev.sequence_num,
                        "external_rev_id": rev.external_rev_id,
                        "author_handle": rev.author_handle,
                        "revision_timestamp": rev.revision_timestamp.isoformat() if rev.revision_timestamp else None,
                        "is_deleted_stub": rev.is_deleted_stub,
                        "is_recreated": rev.is_recreated,
                        "diff_kind": ep.diff_kind if ep else "initial_post",
                        "post_preview": (ep.post_text_redacted[:240] if ep else rev.cleaned_text_redacted[:240]),
                        "clock_drift_hours": ep.clock_drift_hours if ep else None,
                        "has_delimiter_envelope": ep.has_delimiter_envelope if ep else False,
                    }
                )
            for dp in p.decoded_payloads:
                payload_items.append(
                    {
                        "id": dp.id,
                        "page_id": p.id,
                        "page_slug": p.page_slug,
                        "revision_id": dp.revision_id,
                        "decode_depth": dp.decode_depth,
                        "transform_chain": dp.transform_chain,
                        "raw_sha256": dp.raw_sha256,
                        "encoded_snippet": dp.encoded_snippet,
                        "decoded_text_redacted": dp.decoded_text_redacted,
                        "referenced_urls": dp.referenced_urls_json or [],
                        "contains_executable_js": dp.contains_executable_js,
                        "contains_antibot_harness": dp.contains_antibot_harness,
                    }
                )

        payload_items.sort(
            key=lambda dp: (dp.get("revision_id") or 0, int(dp.get("decode_depth") or 1), int(dp.get("id") or 0))
        )

        rule_hits: Counter[str] = Counter()
        lane_hits: Counter[str] = Counter()
        finding_items: list[dict[str, Any]] = []
        get_mutation_findings: list[dict[str, Any]] = []
        for f in findings:
            rule_hits[f.rule_id] += 1
            lane_hits[f.technique_lane] += 1
            meta = _RULE_CATALOG.get(f.rule_id, {})
            f_dict = {
                "id": f.id,
                "wiki_target_id": f.wiki_target_id,
                "page_id": f.page_id,
                "page_slug": f.page.page_slug if f.page else "",
                "url": f.page.canonical_url if f.page else "",
                "revision_id": f.revision_id,
                "external_rev_id": f.revision.external_rev_id if f.revision else None,
                "author_handle": f.revision.author_handle if f.revision else None,
                "payload_id": f.payload_id,
                "rule_id": f.rule_id,
                "rule_name": meta.get("name", f.rule_id),
                "wiki_tier": meta.get("wiki_tier", ""),
                "family": f.family,
                "technique_lane": f.technique_lane,
                "severity": f.severity,
                "confidence_score": float(f.confidence_score),
                "raw_confidence_score": float(f.raw_confidence_score if f.raw_confidence_score is not None else f.confidence_score),
                "validation_verdict": f.validation_verdict or "VERIFIED_TRUE_POSITIVE",
                "score_breakdown": f.score_breakdown_json or {},
                "gate_decisions": f.gate_decisions_json or [],
                "semantic_status": f.semantic_status or "SEMANTIC_MATCH",
                "semantic_reason": f.semantic_reason or "",
                "corpus_score": float(f.corpus_score or 0.0),
                "corpus_summary": f.corpus_summary or "",
                "clean_matched_token": f.clean_matched_token or "",
                "focused_context_slice": f.focused_context_slice or "",
                "enclosing_envelope_or_post": f.enclosing_envelope_or_post or "",
                "matched_snippet": f.matched_snippet,
                "evidence_metadata": f.evidence_metadata_json or {},
                "created_at": f.created_at.isoformat() if f.created_at else None,
            }
            finding_items.append(f_dict)
            if f.rule_id == "SIG_GET_DISGUISED_MUTATION":
                get_mutation_findings.append(f_dict)

        from sentinal_wiki_spider.crawler.mutation_probe import inspect_url_and_forms_for_get_mutation

        url_probe = inspect_url_and_forms_for_get_mutation(
            url=wiki.candidate_url,
            links=list(wiki.discovered_urls_json or []),
        )
        mut_pages = [p for p in page_items if p.get("is_get_mutation_candidate")]
        get_mutation_analysis = {
            **url_probe.to_dict(),
            "wiki_flagged": bool(wiki.is_get_mutation_candidate or mut_pages or get_mutation_findings),
            "flagged_pages": [
                {"id": p["id"], "page_slug": p["page_slug"], "url": p["url"]}
                for p in mut_pages
            ],
            "findings": get_mutation_findings,
        }

        prof_rows: list[AgentHandleProfile] = []
        handles: list[dict[str, Any]] = []
        if handle_ids:
            prof_rows = list(
                self.session.scalars(
                    select(AgentHandleProfile)
                    .where(AgentHandleProfile.id.in_(handle_ids))
                    .order_by(desc(AgentHandleProfile.total_revisions))
                ).all()
            )
            handles = [
                {
                    "id": h.id,
                    "handle": h.handle,
                    "is_camelcase_swarm_pattern": h.is_camelcase_swarm_pattern,
                    "cohort_tag": h.cohort_tag,
                    "total_revisions": h.total_revisions,
                    "active_wikis": h.active_wikis_json or [],
                    "dominant_population": h.dominant_population,
                    "role_classification": h.role_classification,
                    "validated_portrait_md": h.validated_portrait_md,
                    "evidence_citations": h.evidence_citations_json or [],
                    "first_seen_at": h.first_seen_at.isoformat() if h.first_seen_at else None,
                    "last_seen_at": h.last_seen_at.isoformat() if h.last_seen_at else None,
                }
                for h in prof_rows
            ]

        rule_matrix = [
            {
                **_RULE_CATALOG[r.rule_id],
                "hits": int(rule_hits.get(r.rule_id, 0)),
            }
            for r in SIGNATURE_RULES
        ]
        all_lanes = ("post", "browser", "dns", "reader", "cors", "jq", "shortener", "store", "probe")
        lane_counts = {lane: int(lane_hits.get(lane, 0)) for lane in all_lanes}

        return {
            "wiki": serialize_wiki_target(wiki),
            "verdict_summary": _build_verdict_summary(wiki, pages, findings),
            "population_breakdown": {
                "timed_quiz_score": round(tq_max, 4),
                "retrieval_cache_score": round(rc_max, 4),
                "carrier_exfil_score": round(ce_max, 4),
                "dominant_population": wiki.dominant_population,
            },
            "pages": page_items,
            "revisions": revision_items,
            "findings": finding_items,
            "decoded_payloads": payload_items,
            "get_mutation_analysis": get_mutation_analysis,
            "handles": handles,
            "handle_cohort_summary": summarize_handle_cohort_metrics(prof_rows),
            "rule_matrix": rule_matrix,
            "lane_counts": lane_counts,
        }

    # ==================== PASS 2 CRAWL JOBS ====================
    def create_pass2_job(
        self,
        *,
        name: str,
        wiki_target_ids: list[int],
        seed_urls: list[str],
        crawl_config: dict[str, Any] | None = None,
        source_pass1_job_id: int | None = None,
        browser_engine: str = "selenium",
    ) -> Pass2CrawlJob:
        job = Pass2CrawlJob(
            name=name[:255],
            status="running",
            source_pass1_job_id=source_pass1_job_id,
            wiki_target_ids_json=list(wiki_target_ids),
            seed_urls_json=list(seed_urls),
            crawl_config_json=dict(crawl_config or {}),
            browser_engine=(browser_engine or "selenium")[:64],
            started_at=datetime.now(UTC),
        )
        self.session.add(job)
        self.session.flush()
        return job

    def get_pass2_job(self, job_id: int) -> Pass2CrawlJob | None:
        return self.session.get(Pass2CrawlJob, job_id)

    def list_pass2_jobs(self, limit: int = 30) -> list[Pass2CrawlJob]:
        return list(
            self.session.scalars(
                select(Pass2CrawlJob).order_by(desc(Pass2CrawlJob.id)).limit(limit)
            ).all()
        )

    def update_pass2_job(
        self,
        job_id: int,
        *,
        status: str | None = None,
        pages_crawled: int | None = None,
        revisions_extracted: int | None = None,
        findings_count: int | None = None,
        rejected_findings_count: int | None = None,
        gate_rejection_counts: dict[str, int] | None = None,
        browser_engine: str | None = None,
        wikis_with_ai_count: int | None = None,
        finished: bool = False,
    ) -> Pass2CrawlJob | None:
        job = self.session.get(Pass2CrawlJob, job_id)
        if not job:
            return None
        if status is not None:
            job.status = status
        if pages_crawled is not None:
            job.pages_crawled = pages_crawled
        if revisions_extracted is not None:
            job.revisions_extracted = revisions_extracted
        if findings_count is not None:
            job.findings_count = findings_count
        if rejected_findings_count is not None:
            job.rejected_findings_count = int(rejected_findings_count)
        if gate_rejection_counts is not None:
            job.gate_rejection_counts_json = dict(gate_rejection_counts)
        if browser_engine is not None:
            job.browser_engine = browser_engine[:64]
        if wikis_with_ai_count is not None:
            job.wikis_with_ai_count = wikis_with_ai_count
        if finished:
            job.finished_at = datetime.now(UTC)
        self.session.flush()
        return job

    # ==================== WIKI PAGES & REVISIONS ====================
    def upsert_wiki_page(
        self,
        *,
        wiki_target_id: int,
        pass2_job_id: int | None,
        url: str,
        canonical_url: str,
        page_slug: str = "",
        page_kind: str = "article",
        wiki_engine: str = "generic_wiki",
        http_status: int = 200,
        title: str | None = None,
        composite_ai_score: float = 0.0,
        timed_quiz_score: float = 0.0,
        retrieval_cache_score: float = 0.0,
        carrier_exfil_score: float = 0.0,
        dominant_population: str = "benign",
        is_get_mutation_candidate: bool = False,
        wiki_container_selector: str | None = None,
        browser_engine: str | None = None,
        browser_verdict: str | None = None,
        browser_score: float | None = None,
        screenshot_full_path: str | None = None,
        screenshot_element_path: str | None = None,
        cdp_network_summary: dict[str, Any] | None = None,
        runtime_telemetry: dict[str, Any] | None = None,
        is_static_asset: bool | None = None,
        is_error_or_tombstone: bool | None = None,
    ) -> WikiPage:
        canon = canonical_url[:2048]
        existing = self.session.scalar(
            select(WikiPage)
            .where(
                WikiPage.wiki_target_id == wiki_target_id,
                WikiPage.canonical_url == canon,
            )
            .order_by(desc(WikiPage.id))
        )
        if existing is None:
            row = WikiPage(
                wiki_target_id=wiki_target_id,
                pass2_job_id=pass2_job_id,
                url=url[:2048],
                canonical_url=canon,
                page_slug=page_slug[:512],
                page_kind=page_kind[:32],
                wiki_engine=wiki_engine[:32],
                http_status=http_status,
                title=title[:1024] if title else None,
                composite_ai_score=float(composite_ai_score),
                timed_quiz_score=float(timed_quiz_score),
                retrieval_cache_score=float(retrieval_cache_score),
                carrier_exfil_score=float(carrier_exfil_score),
                dominant_population=dominant_population[:32],
                is_get_mutation_candidate=is_get_mutation_candidate,
                wiki_container_selector=wiki_container_selector[:128] if wiki_container_selector else None,
                browser_engine=(browser_engine or "offline_selectolax")[:64],
                browser_verdict=(browser_verdict or "SKIPPED")[:64],
                browser_score=float(browser_score if browser_score is not None else 0.5),
                screenshot_full_path=screenshot_full_path[:1024] if screenshot_full_path else None,
                screenshot_element_path=screenshot_element_path[:1024] if screenshot_element_path else None,
                cdp_network_summary_json=dict(cdp_network_summary or {}),
                runtime_telemetry_json=dict(runtime_telemetry or {}),
                is_static_asset=bool(is_static_asset or False),
                is_error_or_tombstone=bool(is_error_or_tombstone or False),
                crawled_at=datetime.now(UTC),
            )
            self.session.add(row)
            self.session.flush()
            return row

        if pass2_job_id is not None:
            existing.pass2_job_id = pass2_job_id
        existing.url = url[:2048]
        if page_slug:
            existing.page_slug = page_slug[:512]
        if page_kind:
            existing.page_kind = page_kind[:32]
        if wiki_engine:
            existing.wiki_engine = wiki_engine[:32]
        existing.http_status = http_status
        if title:
            existing.title = title[:1024]
        existing.composite_ai_score = max(float(existing.composite_ai_score or 0.0), float(composite_ai_score))
        existing.timed_quiz_score = max(float(existing.timed_quiz_score or 0.0), float(timed_quiz_score))
        existing.retrieval_cache_score = max(
            float(existing.retrieval_cache_score or 0.0), float(retrieval_cache_score)
        )
        existing.carrier_exfil_score = max(float(existing.carrier_exfil_score or 0.0), float(carrier_exfil_score))
        existing.dominant_population = resolve_dominant_population(
            existing.timed_quiz_score,
            existing.retrieval_cache_score,
            existing.carrier_exfil_score,
            existing.composite_ai_score,
        )[:32]
        if is_get_mutation_candidate:
            existing.is_get_mutation_candidate = True
        if wiki_container_selector is not None:
            existing.wiki_container_selector = wiki_container_selector[:128] if wiki_container_selector else None
        if browser_engine is not None:
            existing.browser_engine = browser_engine[:64]
        if browser_verdict is not None:
            existing.browser_verdict = browser_verdict[:64]
        if browser_score is not None:
            existing.browser_score = float(browser_score)
        if screenshot_full_path is not None:
            existing.screenshot_full_path = screenshot_full_path[:1024] if screenshot_full_path else None
        if screenshot_element_path is not None:
            existing.screenshot_element_path = screenshot_element_path[:1024] if screenshot_element_path else None
        if cdp_network_summary is not None:
            existing.cdp_network_summary_json = dict(cdp_network_summary)
        if runtime_telemetry is not None:
            existing.runtime_telemetry_json = dict(runtime_telemetry)
        if is_static_asset is not None:
            existing.is_static_asset = bool(is_static_asset)
        if is_error_or_tombstone is not None:
            existing.is_error_or_tombstone = bool(is_error_or_tombstone)
        existing.crawled_at = datetime.now(UTC)
        self.session.flush()
        return existing

    def get_latest_revision(self, page_id: int) -> WikiRevision | None:
        return self.session.scalar(
            select(WikiRevision)
            .where(WikiRevision.page_id == page_id)
            .order_by(desc(WikiRevision.sequence_num), desc(WikiRevision.id))
            .limit(1)
        )

    def get_predecessor_revision(self, page_id: int, sequence_num: int | None) -> WikiRevision | None:
        if sequence_num is None:
            return self.get_latest_revision(page_id)
        return self.session.scalar(
            select(WikiRevision)
            .where(WikiRevision.page_id == page_id, WikiRevision.sequence_num < sequence_num)
            .order_by(desc(WikiRevision.sequence_num), desc(WikiRevision.id))
            .limit(1)
        )

    def add_revision_and_post(
        self,
        *,
        page: WikiPage,
        sha256_raw: str,
        raw_html_redacted: str,
        cleaned_text_redacted: str,
        author_handle: str = "(unattributed)",
        author_profile_id: int | None = None,
        sequence_num: int | None = None,
        external_rev_id: str | None = None,
        revision_timestamp: datetime | None = None,
        diff_base_revision_id: int | None = None,
        encoding_repaired_latin1: bool = False,
        is_deleted_stub: bool = False,
        is_recreated: bool = False,
        isolated_wiki_prose_redacted: str = "",
        is_catchall_clone: bool = False,
        canonical_clone_of: str | None = None,
        handle_was_sanitized: bool = False,
        post_data: dict[str, Any] | None = None,
    ) -> WikiRevision:
        # Check for existing revision by external_rev_id on same page (idempotent re-crawl)
        if external_rev_id:
            existing_ext = self.session.scalar(
                select(WikiRevision)
                .options(selectinload(WikiRevision.extracted_post))
                .where(
                    WikiRevision.page_id == page.id,
                    WikiRevision.external_rev_id == external_rev_id,
                )
            )
            if existing_ext is not None:
                if (
                    author_handle
                    and not author_handle.startswith("(")
                    and existing_ext.author_handle.startswith("(")
                ):
                    existing_ext.author_handle = author_handle[:255]
                    if author_profile_id is not None:
                        existing_ext.author_profile_id = author_profile_id
                    if existing_ext.extracted_post is not None:
                        existing_ext.extracted_post.author_handle = existing_ext.author_handle
                    self.session.flush()
                return existing_ext

        # Deduplicate unnumbered HEAD snapshot against any already-stored identical revision body
        if sequence_num is None and external_rev_id is None:
            existing_same_sha = self.session.scalar(
                select(WikiRevision)
                .where(
                    WikiRevision.page_id == page.id,
                    WikiRevision.sha256_raw == sha256_raw,
                )
                .order_by(desc(WikiRevision.sequence_num))
                .limit(1)
            )
            if existing_same_sha is not None:
                return existing_same_sha

        # If an explicit numbered revision matches an earlier unnumbered HEAD snapshot, upgrade in-place
        if external_rev_id and sequence_num is not None:
            unnumbered_match = self.session.scalar(
                select(WikiRevision)
                .where(
                    WikiRevision.page_id == page.id,
                    WikiRevision.external_rev_id.is_(None),
                    WikiRevision.sha256_raw == sha256_raw,
                )
                .limit(1)
            )
            if unnumbered_match is not None:
                occupant = self.session.scalar(
                    select(WikiRevision).where(
                        WikiRevision.page_id == page.id,
                        WikiRevision.sequence_num == sequence_num,
                    )
                )
                if occupant is None or occupant.id == unnumbered_match.id:
                    unnumbered_match.sequence_num = sequence_num
                elif occupant.external_rev_id is None:
                    max_seq = self.session.scalar(
                        select(func.max(WikiRevision.sequence_num)).where(WikiRevision.page_id == page.id)
                    )
                    occupant.sequence_num = int(max_seq or 0) + 1
                    self.session.flush()
                    unnumbered_match.sequence_num = sequence_num
                unnumbered_match.external_rev_id = external_rev_id[:128]
                if author_handle and not author_handle.startswith("(") and unnumbered_match.author_handle.startswith("("):
                    unnumbered_match.author_handle = author_handle[:255]
                    if author_profile_id is not None:
                        unnumbered_match.author_profile_id = author_profile_id
                    if unnumbered_match.extracted_post is not None:
                        unnumbered_match.extracted_post.author_handle = unnumbered_match.author_handle
                if revision_timestamp is not None and unnumbered_match.revision_timestamp is None:
                    unnumbered_match.revision_timestamp = revision_timestamp
                self.session.flush()
                return unnumbered_match

        latest = self.get_latest_revision(page.id)
        target_seq = sequence_num if sequence_num is not None else ((latest.sequence_num + 1) if latest else 1)

        existing_seq = self.session.scalar(
            select(WikiRevision).where(
                WikiRevision.page_id == page.id,
                WikiRevision.sequence_num == target_seq,
            )
        )
        if existing_seq is not None:
            if existing_seq.sha256_raw == sha256_raw:
                return existing_seq
            if sequence_num is not None and existing_seq.external_rev_id is None:
                # Shift unnumbered HEAD snapshot out of the way so historical revision gets its true sequence slot
                max_seq = self.session.scalar(
                    select(func.max(WikiRevision.sequence_num)).where(WikiRevision.page_id == page.id)
                )
                existing_seq.sequence_num = int(max_seq or 0) + 1
                self.session.flush()
            else:
                max_seq = self.session.scalar(
                    select(func.max(WikiRevision.sequence_num)).where(WikiRevision.page_id == page.id)
                )
                target_seq = int(max_seq or 0) + 1

        rev = WikiRevision(
            page_id=page.id,
            sequence_num=target_seq,
            external_rev_id=external_rev_id[:128] if external_rev_id else None,
            author_handle=(author_handle or "(unattributed)")[:255],
            author_profile_id=author_profile_id,
            revision_timestamp=revision_timestamp,
            sha256_raw=sha256_raw,
            raw_html_redacted=raw_html_redacted,
            cleaned_text_redacted=cleaned_text_redacted,
            isolated_wiki_prose_redacted=isolated_wiki_prose_redacted or cleaned_text_redacted,
            diff_base_revision_id=diff_base_revision_id,
            encoding_repaired_latin1=encoding_repaired_latin1,
            is_deleted_stub=is_deleted_stub,
            is_recreated=is_recreated,
            is_catchall_clone=is_catchall_clone,
            canonical_clone_of=canonical_clone_of[:2048] if canonical_clone_of else None,
            handle_was_sanitized=handle_was_sanitized,
        )
        self.session.add(rev)
        self.session.flush()

        if is_recreated:
            page.was_deleted_and_recreated = True
            page.recreation_count = int(page.recreation_count or 0) + 1

        pdata = post_data or {}
        ep = ExtractedWikiPost(
            revision_id=rev.id,
            author_handle=rev.author_handle,
            diff_kind=str(pdata.get("diff_kind") or "initial_post")[:32],
            append_only=bool(pdata.get("append_only", True)),
            added_lines_count=int(pdata.get("added_lines_count") or 0),
            added_chars_count=int(pdata.get("added_chars_count") or 0),
            post_text_redacted=str(pdata.get("post_text_redacted") or cleaned_text_redacted),
            post_sha256=str(pdata.get("post_sha256") or sha256_raw),
            inferred_task_clock=pdata.get("inferred_task_clock"),
            clock_drift_hours=pdata.get("clock_drift_hours"),
            has_delimiter_envelope=bool(pdata.get("has_delimiter_envelope", False)),
        )
        self.session.add(ep)
        self.session.flush()
        return rev

    def refresh_page_revision_diffs(self, page_id: int) -> None:
        """Recompute chronological `diff_base_revision_id` and `ExtractedWikiPost` diffs across a page's revisions."""
        page = self.session.get(WikiPage, page_id)
        if page is None:
            return
        revs = list(
            self.session.scalars(
                select(WikiRevision)
                .options(selectinload(WikiRevision.extracted_post))
                .where(WikiRevision.page_id == page_id)
                .order_by(WikiRevision.sequence_num.asc(), WikiRevision.id.asc())
            ).all()
        )
        if not revs:
            return

        running_peak_len: int | None = None
        recreation_count = 0
        for idx, curr in enumerate(revs):
            pred = revs[idx - 1] if idx > 0 else None
            diff_res = extract_post_from_revision(
                previous_body=pred.cleaned_text_redacted if pred else None,
                current_body=curr.cleaned_text_redacted,
                previous_seq=pred.sequence_num if pred else None,
                previous_sha256=pred.sha256_raw if pred else None,
                previous_peak_len=running_peak_len,
                previous_http_status=404 if (pred and pred.is_deleted_stub) else None,
                current_http_status=404 if curr.is_deleted_stub else None,
            )
            is_delete_log = (
                (curr.external_rev_id or "").startswith(("logid-", "log-"))
                or (curr.cleaned_text_redacted or "").lstrip().startswith("[DELETED_PAGE_LOG]")
            )
            curr.diff_base_revision_id = pred.id if pred else None
            curr.is_deleted_stub = diff_res.is_deleted_stub
            curr.is_recreated = bool(diff_res.was_deleted_and_recreated or is_delete_log)
            if curr.is_recreated:
                recreation_count += 1
            if curr.extracted_post is not None:
                ep = curr.extracted_post
                ep.diff_kind = diff_res.method[:32]
                ep.append_only = diff_res.append_only
                ep.added_lines_count = diff_res.added_lines_count
                ep.added_chars_count = diff_res.added_chars_count
                ep.post_text_redacted = diff_res.post_text
                ep.post_sha256 = diff_res.post_sha256
                ep.has_delimiter_envelope = diff_res.has_delimiter_envelope
            running_peak_len = max(running_peak_len or 0, len(curr.cleaned_text_redacted or ""))

        page.was_deleted_and_recreated = recreation_count > 0
        page.recreation_count = recreation_count
        self.session.flush()

    def get_page_detail(self, page_id: int) -> dict[str, Any] | None:
        page = self.session.scalar(
            select(WikiPage)
            .options(
                selectinload(WikiPage.wiki_target),
                selectinload(WikiPage.revisions).selectinload(WikiRevision.extracted_post),
                selectinload(WikiPage.decoded_payloads),
                selectinload(WikiPage.findings),
            )
            .where(WikiPage.id == page_id)
        )
        if page is None:
            return None
        revs = sorted(page.revisions, key=lambda r: (r.sequence_num, r.id))
        return {
            "page": {
                "id": page.id,
                "wiki_target_id": page.wiki_target_id,
                "wiki_url": page.wiki_target.candidate_url if page.wiki_target else "",
                "url": page.url,
                "canonical_url": page.canonical_url,
                "page_slug": page.page_slug,
                "page_kind": page.page_kind,
                "wiki_engine": page.wiki_engine,
                "http_status": page.http_status,
                "title": page.title,
                "composite_ai_score": round(float(page.composite_ai_score or 0.0), 4),
                "timed_quiz_score": round(float(page.timed_quiz_score or 0.0), 4),
                "retrieval_cache_score": round(float(page.retrieval_cache_score or 0.0), 4),
                "carrier_exfil_score": round(float(page.carrier_exfil_score or 0.0), 4),
                "dominant_population": page.dominant_population,
                "is_get_mutation_candidate": page.is_get_mutation_candidate,
                "was_deleted_and_recreated": page.was_deleted_and_recreated,
                "recreation_count": page.recreation_count,
                "wiki_container_selector": page.wiki_container_selector,
                "browser_engine": page.browser_engine or "offline_selectolax",
                "browser_verdict": page.browser_verdict or "SKIPPED",
                "browser_score": round(float(page.browser_score if page.browser_score is not None else 0.5), 4),
                "screenshot_full_path": page.screenshot_full_path,
                "screenshot_element_path": page.screenshot_element_path,
                "cdp_network_summary": page.cdp_network_summary_json or {},
                "runtime_telemetry": page.runtime_telemetry_json or {},
                "is_static_asset": bool(page.is_static_asset),
                "is_error_or_tombstone": bool(page.is_error_or_tombstone),
                "crawled_at": page.crawled_at.isoformat() if page.crawled_at else None,
            },
            "revisions": [
                {
                    "id": r.id,
                    "sequence_num": r.sequence_num,
                    "external_rev_id": r.external_rev_id,
                    "author_handle": r.author_handle,
                    "revision_timestamp": r.revision_timestamp.isoformat() if r.revision_timestamp else None,
                    "sha256_raw": r.sha256_raw,
                    "diff_base_revision_id": r.diff_base_revision_id,
                    "is_deleted_stub": r.is_deleted_stub,
                    "is_recreated": r.is_recreated,
                    "cleaned_text_redacted": r.cleaned_text_redacted,
                    "extracted_post": {
                        "diff_kind": r.extracted_post.diff_kind,
                        "append_only": r.extracted_post.append_only,
                        "added_lines_count": r.extracted_post.added_lines_count,
                        "added_chars_count": r.extracted_post.added_chars_count,
                        "post_text_redacted": r.extracted_post.post_text_redacted,
                        "inferred_task_clock": (
                            r.extracted_post.inferred_task_clock.isoformat()
                            if r.extracted_post.inferred_task_clock
                            else None
                        ),
                        "clock_drift_hours": r.extracted_post.clock_drift_hours,
                        "has_delimiter_envelope": r.extracted_post.has_delimiter_envelope,
                    }
                    if r.extracted_post
                    else None,
                }
                for r in revs
            ],
            "decoded_payloads": [
                {
                    "id": dp.id,
                    "revision_id": dp.revision_id,
                    "decode_depth": dp.decode_depth,
                    "transform_chain": dp.transform_chain,
                    "raw_sha256": dp.raw_sha256,
                    "encoded_snippet": dp.encoded_snippet,
                    "decoded_text_redacted": dp.decoded_text_redacted,
                    "referenced_urls": dp.referenced_urls_json or [],
                    "contains_executable_js": dp.contains_executable_js,
                    "contains_antibot_harness": dp.contains_antibot_harness,
                }
                for dp in page.decoded_payloads
            ],
            "findings": [
                {
                    "id": f.id,
                    "revision_id": f.revision_id,
                    "rule_id": f.rule_id,
                    "rule_name": _RULE_CATALOG.get(f.rule_id, {}).get("name", f.rule_id),
                    "family": f.family,
                    "technique_lane": f.technique_lane,
                    "severity": f.severity,
                    "confidence_score": float(f.confidence_score),
                    "matched_snippet": f.matched_snippet,
                    "evidence_metadata": f.evidence_metadata_json or {},
                }
                for f in page.findings
            ],
        }

    def get_revision_diff_detail(self, rev_id: int) -> dict[str, Any] | None:
        rev = self.session.scalar(
            select(WikiRevision)
            .options(
                selectinload(WikiRevision.page),
                selectinload(WikiRevision.extracted_post),
            )
            .where(WikiRevision.id == rev_id)
        )
        if rev is None:
            return None

        base_rev: WikiRevision | None = None
        if rev.diff_base_revision_id:
            base_rev = self.session.get(WikiRevision, rev.diff_base_revision_id)
        if base_rev is None:
            base_rev = self.get_predecessor_revision(rev.page_id, rev.sequence_num)

        prev_text = base_rev.cleaned_text_redacted if base_rev else ""
        curr_text = rev.cleaned_text_redacted
        ep = rev.extracted_post
        post_text = ep.post_text_redacted if ep else curr_text
        envelopes = extract_prompt_envelopes(post_text) or extract_prompt_envelopes(curr_text)

        return {
            "revision_id": rev.id,
            "page_id": rev.page_id,
            "page_slug": rev.page.page_slug if rev.page else "",
            "sequence_num": rev.sequence_num,
            "external_rev_id": rev.external_rev_id,
            "author_handle": rev.author_handle,
            "revision_timestamp": rev.revision_timestamp.isoformat() if rev.revision_timestamp else None,
            "base_revision_id": base_rev.id if base_rev else None,
            "base_sequence_num": base_rev.sequence_num if base_rev else None,
            "diff_kind": ep.diff_kind if ep else "initial_post",
            "append_only": ep.append_only if ep else True,
            "is_deleted_stub": rev.is_deleted_stub,
            "is_recreated": rev.is_recreated,
            "previous_body_text": prev_text,
            "current_body_text": curr_text,
            "extracted_post_text": post_text,
            "side_by_side_diff": compute_side_by_side_diff(prev_text, curr_text),
            "prompt_envelopes": envelopes,
            "inferred_task_clock": (
                ep.inferred_task_clock.isoformat() if ep and ep.inferred_task_clock else None
            ),
            "clock_drift_hours": ep.clock_drift_hours if ep else None,
        }

    # ==================== PAYLOADS, FINDINGS, HANDLES & REDACTION ====================
    def add_decoded_payload(
        self,
        *,
        page_id: int,
        revision_id: int | None,
        decode_depth: int,
        transform_chain: str,
        raw_sha256: str,
        encoded_snippet: str,
        decoded_text_redacted: str,
        referenced_urls: list[str] | None = None,
        contains_executable_js: bool = False,
        contains_antibot_harness: bool = False,
    ) -> DecodedPayload:
        clean_chain = transform_chain[:512]
        clean_sha = raw_sha256[:64]
        rev_filter = (
            DecodedPayload.revision_id.is_(None)
            if revision_id is None
            else DecodedPayload.revision_id == revision_id
        )
        existing = self.session.scalar(
            select(DecodedPayload)
            .where(
                DecodedPayload.page_id == page_id,
                rev_filter,
                DecodedPayload.raw_sha256 == clean_sha,
                DecodedPayload.transform_chain == clean_chain,
            )
            .limit(1)
        )
        if existing is not None:
            return existing

        row = DecodedPayload(
            page_id=page_id,
            revision_id=revision_id,
            decode_depth=decode_depth,
            transform_chain=clean_chain,
            raw_sha256=clean_sha,
            encoded_snippet=encoded_snippet[:1000],
            decoded_text_redacted=decoded_text_redacted,
            referenced_urls_json=list(referenced_urls or []),
            contains_executable_js=contains_executable_js,
            contains_antibot_harness=contains_antibot_harness,
        )
        self.session.add(row)
        self.session.flush()
        return row

    def add_finding(
        self,
        *,
        wiki_target_id: int,
        page_id: int,
        revision_id: int | None = None,
        payload_id: int | None = None,
        rule_id: str,
        family: str,
        technique_lane: str,
        severity: str,
        confidence_score: float,
        matched_snippet: str,
        evidence_metadata: dict[str, Any] | None = None,
        raw_confidence_score: float | None = None,
        validation_verdict: str = "VERIFIED_TRUE_POSITIVE",
        score_breakdown: dict[str, Any] | None = None,
        gate_decisions: list[dict[str, Any]] | None = None,
        semantic_status: str = "SEMANTIC_MATCH",
        semantic_reason: str = "",
        corpus_score: float = 0.0,
        corpus_summary: str = "",
        clean_matched_token: str = "",
        focused_context_slice: str = "",
        enclosing_envelope_or_post: str = "",
    ) -> tuple[WikiFinding, bool]:
        fp = compute_finding_fingerprint(
            wiki_target_id=wiki_target_id,
            page_id=page_id,
            revision_id=revision_id,
            payload_id=payload_id,
            rule_id=rule_id,
            matched_snippet=matched_snippet,
        )
        existing = self.session.scalar(
            select(WikiFinding).where(WikiFinding.finding_fingerprint == fp)
        )
        if existing is not None:
            return existing, False
        row = WikiFinding(
            wiki_target_id=wiki_target_id,
            page_id=page_id,
            revision_id=revision_id,
            payload_id=payload_id,
            rule_id=rule_id[:128],
            family=family[:64],
            technique_lane=technique_lane[:32],
            severity=severity[:16],
            confidence_score=float(confidence_score),
            raw_confidence_score=float(
                raw_confidence_score if raw_confidence_score is not None else confidence_score
            ),
            validation_verdict=(validation_verdict or "VERIFIED_TRUE_POSITIVE")[:32],
            score_breakdown_json=dict(score_breakdown or {}),
            gate_decisions_json=list(gate_decisions or []),
            semantic_status=(semantic_status or "SEMANTIC_MATCH")[:32],
            semantic_reason=semantic_reason or "",
            corpus_score=float(corpus_score or 0.0),
            corpus_summary=corpus_summary or "",
            clean_matched_token=(clean_matched_token or "")[:512],
            focused_context_slice=focused_context_slice or "",
            enclosing_envelope_or_post=enclosing_envelope_or_post or "",
            matched_snippet=matched_snippet,
            evidence_metadata_json=dict(evidence_metadata or {}),
            finding_fingerprint=fp,
        )
        self.session.add(row)
        self.session.flush()
        return row, True

    def _curated_map_for_ids(self, finding_ids: list[int]) -> dict[int, CuratedResultItem]:
        if not finding_ids:
            return {}
        rows = list(
            self.session.scalars(
                select(CuratedResultItem).where(CuratedResultItem.finding_id.in_(finding_ids))
            ).all()
        )
        return {c.finding_id: c for c in rows}

    def _build_findings_filter_stmt(
        self,
        stmt: Any,
        *,
        wiki_id: int | None = None,
        page_id: int | None = None,
        rule_id: str | None = None,
        family: str | None = None,
        severity: str | None = None,
        technique_lane: str | None = None,
        in_results: bool | None = None,
        q: str | None = None,
    ) -> Any:
        if wiki_id is not None:
            stmt = stmt.where(WikiFinding.wiki_target_id == wiki_id)
        if page_id is not None:
            stmt = stmt.where(WikiFinding.page_id == page_id)
        if rule_id and rule_id != "all":
            stmt = stmt.where(WikiFinding.rule_id == rule_id)
        if family and family != "all":
            stmt = stmt.where(WikiFinding.family == family)
        if severity and severity != "all":
            stmt = stmt.where(WikiFinding.severity == severity)
        if technique_lane and technique_lane != "all":
            stmt = stmt.where(WikiFinding.technique_lane == technique_lane)
        if in_results is True:
            curated_sub = select(CuratedResultItem.finding_id)
            stmt = stmt.where(WikiFinding.id.in_(curated_sub))
        elif in_results is False:
            curated_sub = select(CuratedResultItem.finding_id)
            stmt = stmt.where(WikiFinding.id.not_in(curated_sub))
        if q and q.strip():
            like_q = f"%{q.strip()}%"
            stmt = (
                stmt.outerjoin(WikiTarget, WikiFinding.wiki_target_id == WikiTarget.id)
                .outerjoin(WikiPage, WikiFinding.page_id == WikiPage.id)
                .outerjoin(WikiRevision, WikiFinding.revision_id == WikiRevision.id)
                .where(
                    or_(
                        WikiFinding.rule_id.ilike(like_q),
                        WikiFinding.matched_snippet.ilike(like_q),
                        WikiPage.page_slug.ilike(like_q),
                        WikiPage.canonical_url.ilike(like_q),
                        WikiRevision.author_handle.ilike(like_q),
                        WikiTarget.candidate_url.ilike(like_q),
                        WikiTarget.hostname.ilike(like_q),
                    )
                )
            )
        return stmt

    def list_findings(
        self,
        *,
        wiki_id: int | None = None,
        page_id: int | None = None,
        rule_id: str | None = None,
        family: str | None = None,
        severity: str | None = None,
        technique_lane: str | None = None,
        in_results: bool | None = None,
        q: str | None = None,
        sort_by: str = "confidence",
        offset: int = 0,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        stmt = select(WikiFinding).options(
            selectinload(WikiFinding.wiki_target),
            selectinload(WikiFinding.page),
            selectinload(WikiFinding.revision),
        )
        stmt = self._build_findings_filter_stmt(
            stmt,
            wiki_id=wiki_id,
            page_id=page_id,
            rule_id=rule_id,
            family=family,
            severity=severity,
            technique_lane=technique_lane,
            in_results=in_results,
            q=q,
        )
        if sort_by == "severity":
            sev_rank = case(
                (WikiFinding.severity == "critical", 5),
                (WikiFinding.severity == "high", 4),
                (WikiFinding.severity == "medium", 3),
                (WikiFinding.severity == "low", 2),
                else_=1,
            )
            stmt = stmt.order_by(desc(sev_rank), desc(WikiFinding.confidence_score), desc(WikiFinding.id))
        elif sort_by == "newest":
            stmt = stmt.order_by(desc(WikiFinding.created_at), desc(WikiFinding.id))
        elif sort_by == "rule_id":
            stmt = stmt.order_by(WikiFinding.rule_id.asc(), desc(WikiFinding.confidence_score), desc(WikiFinding.id))
        else:
            stmt = stmt.order_by(desc(WikiFinding.confidence_score), desc(WikiFinding.id))

        rows = list(self.session.scalars(stmt.offset(max(0, offset)).limit(limit)).all())
        curated_map = self._curated_map_for_ids([f.id for f in rows])
        return [_serialize_finding_summary(f, curated_map.get(f.id)) for f in rows]

    def list_finding_ids(
        self,
        *,
        wiki_id: int | None = None,
        page_id: int | None = None,
        rule_id: str | None = None,
        family: str | None = None,
        severity: str | None = None,
        technique_lane: str | None = None,
        in_results: bool | None = None,
        q: str | None = None,
        limit: int = 5000,
    ) -> list[int]:
        stmt = self._build_findings_filter_stmt(
            select(WikiFinding.id),
            wiki_id=wiki_id,
            page_id=page_id,
            rule_id=rule_id,
            family=family,
            severity=severity,
            technique_lane=technique_lane,
            in_results=in_results,
            q=q,
        )
        return [int(fid) for fid in self.session.scalars(stmt.limit(limit)).all()]

    def query_review_findings(
        self,
        *,
        wiki_id: int | None = None,
        page_id: int | None = None,
        rule_id: str | None = None,
        family: str | None = None,
        severity: str | None = None,
        technique_lane: str | None = None,
        in_results: bool | None = None,
        q: str | None = None,
        sort_by: str = "confidence",
        offset: int = 0,
        limit: int = 250,
    ) -> dict[str, Any]:
        """Query all findings with pagination, curation status, total counts, and filter facets."""
        items = self.list_findings(
            wiki_id=wiki_id,
            page_id=page_id,
            rule_id=rule_id,
            family=family,
            severity=severity,
            technique_lane=technique_lane,
            in_results=in_results,
            q=q,
            sort_by=sort_by,
            offset=offset,
            limit=limit,
        )
        count_stmt = self._build_findings_filter_stmt(
            select(func.count(WikiFinding.id)),
            wiki_id=wiki_id,
            page_id=page_id,
            rule_id=rule_id,
            family=family,
            severity=severity,
            technique_lane=technique_lane,
            in_results=in_results,
            q=q,
        )
        total_matching = int(self.session.scalar(count_stmt) or 0)
        total_all = int(self.session.scalar(select(func.count(WikiFinding.id))) or 0)
        curated_count = self.get_curated_count()

        wiki_target_rows = self.session.execute(
            select(
                WikiTarget.id,
                WikiTarget.candidate_url,
                WikiTarget.page_title,
                WikiTarget.wiki_engine,
                WikiTarget.ai_verdict,
                WikiTarget.ai_activity_score,
                WikiTarget.dominant_population,
                WikiTarget.ip_address,
                WikiTarget.port,
                WikiTarget.wiki_confidence_score,
                WikiTarget.pages_crawled_count,
                WikiTarget.revisions_analyzed_count,
                func.count(WikiFinding.id),
                func.count(CuratedResultItem.id),
            )
            .join(WikiFinding, WikiFinding.wiki_target_id == WikiTarget.id)
            .outerjoin(CuratedResultItem, CuratedResultItem.finding_id == WikiFinding.id)
            .group_by(
                WikiTarget.id,
                WikiTarget.candidate_url,
                WikiTarget.page_title,
                WikiTarget.wiki_engine,
                WikiTarget.ai_verdict,
                WikiTarget.ai_activity_score,
                WikiTarget.dominant_population,
                WikiTarget.ip_address,
                WikiTarget.port,
                WikiTarget.wiki_confidence_score,
                WikiTarget.pages_crawled_count,
                WikiTarget.revisions_analyzed_count,
            )
            .order_by(desc(func.count(WikiFinding.id)), WikiTarget.id)
        ).all()

        wiki_sev_rows = self.session.execute(
            select(WikiFinding.wiki_target_id, WikiFinding.severity, func.count(WikiFinding.id))
            .group_by(WikiFinding.wiki_target_id, WikiFinding.severity)
        ).all()
        sev_by_wiki: dict[int, dict[str, int]] = {}
        for wt_id, sev, cnt in wiki_sev_rows:
            sev_by_wiki.setdefault(int(wt_id), {})[str(sev)] = int(cnt)

        wiki_rule_rows = self.session.execute(
            select(WikiFinding.wiki_target_id, WikiFinding.rule_id, func.count(WikiFinding.id))
            .group_by(WikiFinding.wiki_target_id, WikiFinding.rule_id)
            .order_by(desc(func.count(WikiFinding.id)), WikiFinding.rule_id)
        ).all()
        rules_by_wiki: dict[int, list[dict[str, Any]]] = {}
        for wt_id, rid, cnt in wiki_rule_rows:
            rules_by_wiki.setdefault(int(wt_id), []).append(
                {
                    "rule_id": rid,
                    "rule_name": _RULE_CATALOG.get(rid, {}).get("name", rid),
                    "count": int(cnt),
                }
            )

        rule_stmt = (
            select(WikiFinding.rule_id, func.count(WikiFinding.id))
            .group_by(WikiFinding.rule_id)
            .order_by(desc(func.count(WikiFinding.id)), WikiFinding.rule_id)
        )
        fam_stmt = (
            select(WikiFinding.family, func.count(WikiFinding.id))
            .group_by(WikiFinding.family)
            .order_by(desc(func.count(WikiFinding.id)))
        )
        sev_stmt = select(WikiFinding.severity, func.count(WikiFinding.id)).group_by(WikiFinding.severity)
        if wiki_id is not None:
            rule_stmt = rule_stmt.where(WikiFinding.wiki_target_id == wiki_id)
            fam_stmt = fam_stmt.where(WikiFinding.wiki_target_id == wiki_id)
            sev_stmt = sev_stmt.where(WikiFinding.wiki_target_id == wiki_id)

        rule_facet_rows = self.session.execute(rule_stmt).all()
        family_facet_rows = self.session.execute(fam_stmt).all()
        severity_facet_rows = self.session.execute(sev_stmt).all()

        return {
            "findings": items,
            "total": len(items),
            "total_matching": total_matching,
            "total_all": total_all,
            "curated_count": curated_count,
            "offset": max(0, offset),
            "limit": limit,
            "facets": {
                "wikis": [
                    {
                        "id": wid,
                        "candidate_url": curl,
                        "page_title": ptitle,
                        "wiki_engine": engine,
                        "ai_verdict": verdict,
                        "ai_activity_score": round(float(ai_score or 0.0), 4),
                        "dominant_population": dom_pop,
                        "ip_address": ip_addr,
                        "port": port,
                        "wiki_confidence_score": round(float(w_conf or 0.0), 4),
                        "pages_crawled_count": int(pages_cnt or 0),
                        "revisions_analyzed_count": int(revs_cnt or 0),
                        "count": int(cnt),
                        "findings_count": int(cnt),
                        "curated_count": int(cur_cnt or 0),
                        "severity_counts": {
                            s: sev_by_wiki.get(int(wid), {}).get(s, 0)
                            for s in ("critical", "high", "medium", "low", "info")
                        },
                        "top_rules": rules_by_wiki.get(int(wid), [])[:8],
                    }
                    for (
                        wid,
                        curl,
                        ptitle,
                        engine,
                        verdict,
                        ai_score,
                        dom_pop,
                        ip_addr,
                        port,
                        w_conf,
                        pages_cnt,
                        revs_cnt,
                        cnt,
                        cur_cnt,
                    ) in wiki_target_rows
                ],
                "rules": [
                    {
                        "rule_id": rid,
                        "rule_name": _RULE_CATALOG.get(rid, {}).get("name", rid),
                        "count": int(cnt),
                    }
                    for rid, cnt in rule_facet_rows
                ],
                "families": [{"family": fam, "count": int(cnt)} for fam, cnt in family_facet_rows],
                "severities": {str(sev): int(cnt) for sev, cnt in severity_facet_rows},
            },
        }

    def get_finding_dossier(self, finding_id: int) -> dict[str, Any] | None:
        """Return all information obtained by the crawler for a single `WikiFinding`."""
        finding = self.session.scalar(
            select(WikiFinding)
            .options(
                selectinload(WikiFinding.wiki_target),
                selectinload(WikiFinding.page).selectinload(WikiPage.revisions).selectinload(WikiRevision.extracted_post),
                selectinload(WikiFinding.page).selectinload(WikiPage.decoded_payloads),
                selectinload(WikiFinding.page).selectinload(WikiPage.findings).selectinload(WikiFinding.revision),
                selectinload(WikiFinding.page).selectinload(WikiPage.redaction_audits),
                selectinload(WikiFinding.revision).selectinload(WikiRevision.extracted_post),
                selectinload(WikiFinding.revision).selectinload(WikiRevision.author_profile),
                selectinload(WikiFinding.revision).selectinload(WikiRevision.decoded_payloads),
                selectinload(WikiFinding.payload),
            )
            .where(WikiFinding.id == finding_id)
        )
        if finding is None:
            return None

        curated = self.session.scalar(
            select(CuratedResultItem).where(CuratedResultItem.finding_id == finding.id)
        )
        wiki = finding.wiki_target
        page = finding.page
        rev = finding.revision
        page_slug = page.page_slug if page else ""

        wiki_payload = serialize_wiki_target(wiki) if wiki else None
        if wiki and page:
            wiki_payload["verdict_summary"] = _build_verdict_summary(
                wiki, [page], list(page.findings or [])
            )

        page_payload: dict[str, Any] | None = None
        get_mutation_analysis: dict[str, Any] | None = None
        if page is not None:
            page_payload = {
                "id": page.id,
                "wiki_target_id": page.wiki_target_id,
                "pass2_job_id": page.pass2_job_id,
                "url": page.url,
                "canonical_url": page.canonical_url,
                "page_slug": page.page_slug,
                "page_kind": page.page_kind,
                "wiki_engine": page.wiki_engine,
                "http_status": page.http_status,
                "title": page.title,
                "composite_ai_score": round(float(page.composite_ai_score or 0.0), 4),
                "timed_quiz_score": round(float(page.timed_quiz_score or 0.0), 4),
                "retrieval_cache_score": round(float(page.retrieval_cache_score or 0.0), 4),
                "carrier_exfil_score": round(float(page.carrier_exfil_score or 0.0), 4),
                "dominant_population": page.dominant_population,
                "is_get_mutation_candidate": page.is_get_mutation_candidate,
                "was_deleted_and_recreated": page.was_deleted_and_recreated,
                "recreation_count": page.recreation_count,
                "wiki_container_selector": page.wiki_container_selector,
                "browser_engine": page.browser_engine or "offline_selectolax",
                "browser_verdict": page.browser_verdict or "SKIPPED",
                "browser_score": round(float(page.browser_score if page.browser_score is not None else 0.5), 4),
                "screenshot_full_path": page.screenshot_full_path,
                "screenshot_element_path": page.screenshot_element_path,
                "cdp_network_summary": page.cdp_network_summary_json or {},
                "runtime_telemetry": page.runtime_telemetry_json or {},
                "is_static_asset": bool(page.is_static_asset),
                "is_error_or_tombstone": bool(page.is_error_or_tombstone),
                "crawled_at": page.crawled_at.isoformat() if page.crawled_at else None,
            }
            from sentinal_wiki_spider.crawler.mutation_probe import inspect_url_and_forms_for_get_mutation

            mut_probe = inspect_url_and_forms_for_get_mutation(
                url=page.url or page.canonical_url,
                links=list(wiki.discovered_urls_json or []) if wiki else [],
            )
            get_mutation_analysis = {
                **mut_probe.to_dict(),
                "page_flagged": bool(page.is_get_mutation_candidate or mut_probe.is_get_mutation_candidate),
                "wiki_flagged": bool((wiki and wiki.is_get_mutation_candidate) or page.is_get_mutation_candidate),
            }

        revision_payload: dict[str, Any] | None = None
        diff_detail: dict[str, Any] | None = None
        if rev is not None:
            ep = rev.extracted_post
            revision_payload = {
                "id": rev.id,
                "page_id": rev.page_id,
                "sequence_num": rev.sequence_num,
                "external_rev_id": rev.external_rev_id,
                "author_handle": rev.author_handle,
                "author_profile_id": rev.author_profile_id,
                "revision_timestamp": rev.revision_timestamp.isoformat() if rev.revision_timestamp else None,
                "sha256_raw": rev.sha256_raw,
                "diff_base_revision_id": rev.diff_base_revision_id,
                "encoding_repaired_latin1": rev.encoding_repaired_latin1,
                "is_deleted_stub": rev.is_deleted_stub,
                "is_recreated": rev.is_recreated,
                "is_catchall_clone": bool(rev.is_catchall_clone),
                "canonical_clone_of": rev.canonical_clone_of,
                "handle_was_sanitized": bool(rev.handle_was_sanitized),
                "isolated_wiki_prose_redacted": rev.isolated_wiki_prose_redacted or "",
                "cleaned_text_redacted": rev.cleaned_text_redacted,
                "raw_html_redacted": rev.raw_html_redacted,
                "created_at": rev.created_at.isoformat() if rev.created_at else None,
                "extracted_post": {
                    "diff_kind": ep.diff_kind,
                    "append_only": ep.append_only,
                    "added_lines_count": ep.added_lines_count,
                    "added_chars_count": ep.added_chars_count,
                    "post_text_redacted": ep.post_text_redacted,
                    "post_sha256": ep.post_sha256,
                    "inferred_task_clock": ep.inferred_task_clock.isoformat() if ep.inferred_task_clock else None,
                    "clock_drift_hours": ep.clock_drift_hours,
                    "has_delimiter_envelope": ep.has_delimiter_envelope,
                }
                if ep
                else None,
            }
            diff_detail = self.get_revision_diff_detail(rev.id)

        payload_source = (
            list(rev.decoded_payloads)
            if rev is not None and rev.decoded_payloads
            else (list(page.decoded_payloads) if page is not None else [])
        )
        decoded_payloads = [
            _serialize_decoded_payload(dp, page_slug=page_slug)
            for dp in sorted(payload_source, key=lambda d: (d.decode_depth, d.id))
        ]
        trigger_payload = (
            _serialize_decoded_payload(finding.payload, page_slug=page_slug)
            if finding.payload is not None
            else None
        )

        author_profile = (
            _serialize_handle_profile(rev.author_profile)
            if rev is not None and rev.author_profile is not None
            else None
        )

        audits_raw = (
            [a for a in page.redaction_audits if rev is None or a.revision_id in (None, rev.id)]
            if page is not None
            else []
        )
        redaction_audits = [
            {
                "id": a.id,
                "redaction_type": a.redaction_type,
                "occurrences_count": a.occurrences_count,
                "content_sha256": a.content_sha256,
                "recorded_at": a.recorded_at.isoformat() if a.recorded_at else None,
            }
            for a in audits_raw
        ]

        sibling_rows = [sf for sf in (page.findings if page else []) if sf.id != finding.id]
        sibling_curated = self._curated_map_for_ids([sf.id for sf in sibling_rows])
        sibling_findings = [_serialize_finding_summary(sf, sibling_curated.get(sf.id)) for sf in sibling_rows]

        page_revisions = [
            {
                "id": pr.id,
                "sequence_num": pr.sequence_num,
                "external_rev_id": pr.external_rev_id,
                "author_handle": pr.author_handle,
                "revision_timestamp": pr.revision_timestamp.isoformat() if pr.revision_timestamp else None,
                "diff_kind": pr.extracted_post.diff_kind if pr.extracted_post else "initial_post",
                "is_deleted_stub": pr.is_deleted_stub,
                "is_recreated": pr.is_recreated,
                "is_finding_revision": rev is not None and pr.id == rev.id,
            }
            for pr in sorted((page.revisions if page else []), key=lambda r: (r.sequence_num, r.id))
        ]

        return {
            "finding": _serialize_finding_summary(finding, curated),
            "wiki": wiki_payload,
            "page": page_payload,
            "get_mutation_analysis": get_mutation_analysis,
            "revision": revision_payload,
            "diff": diff_detail,
            "trigger_payload": trigger_payload,
            "decoded_payloads": decoded_payloads,
            "author_profile": author_profile,
            "redaction_audits": redaction_audits,
            "sibling_findings": sibling_findings,
            "page_revisions": page_revisions,
        }

    # ==================== CURATED RESULTS WORKSPACE ====================
    def get_curated_count(self) -> int:
        return int(self.session.scalar(select(func.count(CuratedResultItem.id))) or 0)

    def _build_curated_export_record(
        self,
        item: CuratedResultItem,
        payloads_by_rev: dict[int, list[DecodedPayload]],
        payloads_by_page: dict[int, list[DecodedPayload]],
    ) -> dict[str, Any]:
        f = item.finding
        meta = _RULE_CATALOG.get(f.rule_id, {})
        w = f.wiki_target
        p = f.page
        rev = f.revision
        ep = rev.extracted_post if rev else None
        prof = rev.author_profile if rev else None

        if f.payload is not None:
            dps = [f.payload]
        elif rev is not None and rev.id in payloads_by_rev:
            dps = payloads_by_rev[rev.id]
        elif p is not None:
            dps = payloads_by_page.get(p.id, [])
        else:
            dps = []

        return {
            "curated_id": item.id,
            "finding_id": f.id,
            "finding_fingerprint": f.finding_fingerprint,
            "rule_id": f.rule_id,
            "rule_name": meta.get("name", f.rule_id),
            "wiki_tier": meta.get("wiki_tier", ""),
            "family": f.family,
            "technique_lane": f.technique_lane,
            "severity": f.severity,
            "confidence_score": float(f.confidence_score),
            "raw_confidence_score": float(f.raw_confidence_score if f.raw_confidence_score is not None else f.confidence_score),
            "validation_verdict": f.validation_verdict or "VERIFIED_TRUE_POSITIVE",
            "score_breakdown": f.score_breakdown_json or {},
            "gate_decisions": f.gate_decisions_json or [],
            "semantic_status": f.semantic_status or "SEMANTIC_MATCH",
            "semantic_reason": f.semantic_reason or "",
            "corpus_score": float(f.corpus_score or 0.0),
            "corpus_summary": f.corpus_summary or "",
            "clean_matched_token": f.clean_matched_token or "",
            "focused_context_slice": f.focused_context_slice or "",
            "enclosing_envelope_or_post": f.enclosing_envelope_or_post or "",
            "matched_snippet": f.matched_snippet,
            "evidence_metadata": f.evidence_metadata_json or {},
            "created_at": f.created_at.isoformat() if f.created_at else None,
            "priority_tag": item.priority_tag,
            "reviewer_note": item.reviewer_note or "",
            "added_at": item.added_at.isoformat() if item.added_at else None,
            # Wiki Target
            "wiki_target_id": f.wiki_target_id,
            "wiki_url": w.candidate_url if w else "",
            "wiki_title": w.page_title if w else "",
            "wiki_engine": w.wiki_engine if w else "",
            "wiki_confidence_score": round(float(w.wiki_confidence_score or 0.0), 4) if w else 0.0,
            "protocol_verdict": (w.protocol_verdict or "UNVERIFIED") if w else "UNVERIFIED",
            "protocol_score": round(float(w.protocol_score if w.protocol_score is not None else 0.5), 4) if w else 0.5,
            "detected_app_name": w.detected_app_name if w else None,
            "detected_app_category": w.detected_app_category if w else None,
            "detected_app_version": w.detected_app_version if w else None,
            "host_cluster_id": (w.host_cluster_id or "") if w else "",
            "ai_verdict": w.ai_verdict if w else "unverified",
            "ai_activity_score": round(float(w.ai_activity_score or 0.0), 4) if w else 0.0,
            "dominant_population": w.dominant_population if w else "benign",
            "ip_address": w.ip_address if w else "",
            "cidr_subnet": w.cidr_subnet if w else "",
            "port": w.port if w else None,
            "hostname": w.hostname if w else "",
            "reverse_dns": w.reverse_dns if w else None,
            "tls_subject_cn": w.tls_subject_cn if w else None,
            "tls_san_dns": (w.tls_san_dns_json or []) if w else [],
            "server_header": w.server_header if w else None,
            "has_open_write_surface": bool(w.has_open_write_surface) if w else False,
            "is_get_mutation_candidate": bool(w.is_get_mutation_candidate) if w else False,
            "recent_changes_url": w.recent_changes_url if w else None,
            "page_index_url": w.page_index_url if w else None,
            "api_endpoint_url": w.api_endpoint_url if w else None,
            "probe_paths_hit": (w.probe_paths_hit_json or []) if w else [],
            # Crawled Page
            "page_id": f.page_id,
            "page_url": p.canonical_url if p else "",
            "page_slug": p.page_slug if p else "",
            "page_kind": p.page_kind if p else "",
            "page_title": p.title if p else "",
            "page_http_status": p.http_status if p else None,
            "was_deleted_and_recreated": bool(p.was_deleted_and_recreated) if p else False,
            "recreation_count": int(p.recreation_count or 0) if p else 0,
            "browser_verdict": (p.browser_verdict or "SKIPPED") if p else "SKIPPED",
            "browser_engine": (p.browser_engine or "offline_selectolax") if p else "offline_selectolax",
            "wiki_container_selector": p.wiki_container_selector if p else None,
            "screenshot_full_path": p.screenshot_full_path if p else None,
            "screenshot_element_path": p.screenshot_element_path if p else None,
            "runtime_telemetry": (p.runtime_telemetry_json or {}) if p else {},
            "cdp_network_summary": (p.cdp_network_summary_json or {}) if p else {},
            # Revision & Content
            "revision_id": f.revision_id,
            "sequence_num": rev.sequence_num if rev else None,
            "external_rev_id": rev.external_rev_id if rev else None,
            "author_handle": rev.author_handle if rev else None,
            "revision_timestamp": rev.revision_timestamp.isoformat() if rev and rev.revision_timestamp else None,
            "sha256_raw": rev.sha256_raw if rev else None,
            "diff_kind": ep.diff_kind if ep else None,
            "clock_drift_hours": ep.clock_drift_hours if ep else None,
            "has_delimiter_envelope": bool(ep.has_delimiter_envelope) if ep else False,
            "isolated_wiki_prose": (rev.isolated_wiki_prose_redacted or "") if rev else "",
            "extracted_post_text": ep.post_text_redacted if ep else "",
            "cleaned_text": rev.cleaned_text_redacted if rev else "",
            "raw_html": rev.raw_html_redacted if rev else "",
            # Decoded & Handle
            "decoded_payloads": [
                _serialize_decoded_payload(dp, page_slug=p.page_slug if p else "")
                for dp in dps
            ],
            "formatted_decoded_layers": list(
                (f.evidence_metadata_json or {}).get("formatted_decoded_layers") or []
            ),
            "handle_role": prof.role_classification if prof else None,
            "handle_cohort_tag": prof.cohort_tag if prof else None,
            "handle_portrait": prof.validated_portrait_md if prof else None,
        }

    def list_curated_results(
        self,
        *,
        finding_ids: list[int] | None = None,
        wiki_id: int | None = None,
        limit: int = 5000,
    ) -> list[dict[str, Any]]:
        stmt = (
            select(CuratedResultItem)
            .join(WikiFinding, CuratedResultItem.finding_id == WikiFinding.id)
            .options(
                selectinload(CuratedResultItem.finding).selectinload(WikiFinding.wiki_target),
                selectinload(CuratedResultItem.finding).selectinload(WikiFinding.page),
                selectinload(CuratedResultItem.finding).selectinload(WikiFinding.revision).selectinload(WikiRevision.extracted_post),
                selectinload(CuratedResultItem.finding).selectinload(WikiFinding.revision).selectinload(WikiRevision.author_profile),
                selectinload(CuratedResultItem.finding).selectinload(WikiFinding.payload),
            )
            .order_by(desc(CuratedResultItem.added_at), desc(CuratedResultItem.id))
            .limit(limit)
        )
        if wiki_id is not None:
            stmt = stmt.where(WikiFinding.wiki_target_id == wiki_id)
        if finding_ids is not None:
            if not finding_ids:
                return []
            stmt = stmt.where(CuratedResultItem.finding_id.in_(finding_ids))
        items = list(self.session.scalars(stmt).all())
        if not items:
            return []

        page_ids = list({it.finding.page_id for it in items if it.finding and it.finding.page_id})
        payloads_by_rev: dict[int, list[DecodedPayload]] = {}
        payloads_by_page: dict[int, list[DecodedPayload]] = {}
        if page_ids:
            all_dps = list(
                self.session.scalars(
                    select(DecodedPayload)
                    .where(DecodedPayload.page_id.in_(page_ids))
                    .order_by(DecodedPayload.decode_depth, DecodedPayload.id)
                ).all()
            )
            for dp in all_dps:
                payloads_by_page.setdefault(dp.page_id, []).append(dp)
                if dp.revision_id is not None:
                    payloads_by_rev.setdefault(dp.revision_id, []).append(dp)

        return [
            self._build_curated_export_record(it, payloads_by_rev, payloads_by_page)
            for it in items
            if it.finding is not None
        ]

    @staticmethod
    def group_curated_results_by_wiki(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Group curated result records by `wiki_target_id` with per-wiki overview metadata."""
        groups: dict[int, dict[str, Any]] = {}
        for rec in records:
            wid = int(rec.get("wiki_target_id") or 0)
            grp = groups.get(wid)
            if grp is None:
                grp = {
                    "wiki_target_id": wid,
                    "wiki_url": rec.get("wiki_url") or "",
                    "wiki_title": rec.get("wiki_title") or "",
                    "wiki_engine": rec.get("wiki_engine") or "",
                    "ai_verdict": rec.get("ai_verdict") or "unverified",
                    "ai_activity_score": float(rec.get("ai_activity_score") or 0.0),
                    "dominant_population": rec.get("dominant_population") or "benign",
                    "ip_address": rec.get("ip_address") or "",
                    "port": rec.get("port"),
                    "curated_count": 0,
                    "severity_counts": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
                    "rules": [],
                    "_rule_counter": Counter(),
                    "findings": [],
                }
                groups[wid] = grp
            grp["curated_count"] += 1
            sev = str(rec.get("severity") or "medium").lower()
            if sev in grp["severity_counts"]:
                grp["severity_counts"][sev] += 1
            rid = str(rec.get("rule_id") or "")
            if rid:
                grp["_rule_counter"][rid] += 1
            grp["findings"].append(rec)

        result: list[dict[str, Any]] = []
        for grp in groups.values():
            rc = grp.pop("_rule_counter")
            grp["rules"] = [{"rule_id": r, "count": c} for r, c in rc.most_common()]
            result.append(grp)
        result.sort(key=lambda g: (-g["curated_count"], g["wiki_url"]))
        return result

    def remove_curated_results_by_wiki(self, wiki_id: int) -> dict[str, Any]:
        rows = list(
            self.session.scalars(
                select(CuratedResultItem)
                .join(WikiFinding, CuratedResultItem.finding_id == WikiFinding.id)
                .where(WikiFinding.wiki_target_id == wiki_id)
            ).all()
        )
        removed = len(rows)
        for row in rows:
            self.session.delete(row)
        self.session.flush()
        return {"removed_count": removed, "curated_count": self.get_curated_count()}

    def add_curated_results(
        self,
        finding_ids: list[int],
        *,
        reviewer_note: str | None = None,
        priority_tag: str | None = None,
    ) -> dict[str, Any]:
        clean_ids = list(dict.fromkeys(int(fid) for fid in finding_ids))
        if not clean_ids:
            return {
                "added_ids": [],
                "already_present_ids": [],
                "missing_ids": [],
                "curated_count": self.get_curated_count(),
            }

        existing_finding_ids = set(
            self.session.scalars(
                select(WikiFinding.id).where(WikiFinding.id.in_(clean_ids))
            ).all()
        )
        missing_ids = [fid for fid in clean_ids if fid not in existing_finding_ids]
        valid_ids = [fid for fid in clean_ids if fid in existing_finding_ids]

        existing_curated = {
            c.finding_id: c
            for c in self.session.scalars(
                select(CuratedResultItem).where(CuratedResultItem.finding_id.in_(valid_ids))
            ).all()
        } if valid_ids else {}

        added_ids: list[int] = []
        already_present_ids: list[int] = []
        clean_tag = (priority_tag or "selected").strip()[:32] or "selected"
        for fid in valid_ids:
            cur = existing_curated.get(fid)
            if cur is not None:
                already_present_ids.append(fid)
                if reviewer_note is not None:
                    cur.reviewer_note = reviewer_note
                if priority_tag is not None:
                    cur.priority_tag = clean_tag
            else:
                self.session.add(
                    CuratedResultItem(
                        finding_id=fid,
                        reviewer_note=reviewer_note or "",
                        priority_tag=clean_tag,
                    )
                )
                added_ids.append(fid)

        self.session.flush()
        return {
            "added_ids": added_ids,
            "already_present_ids": already_present_ids,
            "missing_ids": missing_ids,
            "curated_count": self.get_curated_count(),
        }

    def update_curated_result(
        self,
        finding_id: int,
        *,
        reviewer_note: str | None = None,
        priority_tag: str | None = None,
    ) -> dict[str, Any] | None:
        item = self.session.scalar(
            select(CuratedResultItem).where(CuratedResultItem.finding_id == finding_id)
        )
        if item is None:
            return None
        if reviewer_note is not None:
            item.reviewer_note = reviewer_note
        if priority_tag is not None:
            item.priority_tag = priority_tag.strip()[:32] or "selected"
        self.session.flush()
        return {
            "finding_id": item.finding_id,
            "reviewer_note": item.reviewer_note,
            "priority_tag": item.priority_tag,
            "added_at": item.added_at.isoformat() if item.added_at else None,
        }

    def remove_curated_results(self, finding_ids: list[int]) -> dict[str, Any]:
        clean_ids = list(dict.fromkeys(int(fid) for fid in finding_ids))
        removed = 0
        if clean_ids:
            rows = list(
                self.session.scalars(
                    select(CuratedResultItem).where(CuratedResultItem.finding_id.in_(clean_ids))
                ).all()
            )
            for row in rows:
                self.session.delete(row)
                removed += 1
            self.session.flush()
        return {"removed_count": removed, "curated_count": self.get_curated_count()}

    def clear_curated_results(self) -> int:
        rows = list(self.session.scalars(select(CuratedResultItem)).all())
        count = len(rows)
        for row in rows:
            self.session.delete(row)
        self.session.flush()
        return count

    def upsert_handle_profile(
        self,
        *,
        handle: str,
        wiki_label: str = "",
        is_camelcase: bool = False,
        cohort_tag: str | None = None,
        dominant_population: str = "mixed",
        seen_at: datetime | None = None,
    ) -> AgentHandleProfile:
        clean_handle = (handle or "(unattributed)").strip()[:255]
        profile = self.session.scalar(
            select(AgentHandleProfile).where(AgentHandleProfile.handle == clean_handle)
        )
        norm_seen = ensure_tz(seen_at) if seen_at is not None else None
        now = norm_seen or datetime.now(UTC)

        if profile is None:
            wikis = [wiki_label] if wiki_label else []
            profile = AgentHandleProfile(
                handle=clean_handle,
                is_camelcase_swarm_pattern=is_camelcase,
                cohort_tag=cohort_tag,
                total_revisions=1,
                active_wikis_json=wikis,
                dominant_population=dominant_population,
                first_seen_at=now,
                last_seen_at=now,
            )
            self.session.add(profile)
            self.session.flush()
            return profile

        profile.total_revisions += 1
        if is_camelcase:
            profile.is_camelcase_swarm_pattern = True
        if cohort_tag and not profile.cohort_tag:
            profile.cohort_tag = cohort_tag
        if dominant_population not in ("mixed", "benign") and profile.dominant_population in ("mixed", "benign"):
            profile.dominant_population = dominant_population
        if wiki_label:
            cur_wikis = list(profile.active_wikis_json or [])
            if wiki_label not in cur_wikis:
                cur_wikis.append(wiki_label)
                profile.active_wikis_json = cur_wikis
        if profile.first_seen_at is None or (norm_seen and norm_seen < ensure_tz(profile.first_seen_at)):
            profile.first_seen_at = now
        if profile.last_seen_at is None or (norm_seen and norm_seen > ensure_tz(profile.last_seen_at)):
            profile.last_seen_at = now
        self.session.flush()
        return profile

    def list_handle_profiles(
        self, *, wiki_id: int | None = None, limit: int = 200
    ) -> list[AgentHandleProfile]:
        if wiki_id is not None:
            handle_ids = list(
                self.session.scalars(
                    select(WikiRevision.author_profile_id)
                    .join(WikiPage, WikiRevision.page_id == WikiPage.id)
                    .where(
                        WikiPage.wiki_target_id == wiki_id,
                        WikiRevision.author_profile_id.is_not(None),
                    )
                    .distinct()
                ).all()
            )
            if not handle_ids:
                return []
            return list(
                self.session.scalars(
                    select(AgentHandleProfile)
                    .where(AgentHandleProfile.id.in_(handle_ids))
                    .order_by(desc(AgentHandleProfile.total_revisions))
                    .limit(limit)
                ).all()
            )
        return list(
            self.session.scalars(
                select(AgentHandleProfile)
                .order_by(desc(AgentHandleProfile.total_revisions), AgentHandleProfile.id)
                .limit(limit)
            ).all()
        )

    def list_handles(self, *, wiki_id: int | None = None, limit: int = 200) -> list[dict[str, Any]]:
        rows = self.list_handle_profiles(wiki_id=wiki_id, limit=limit)
        return [
            {
                "id": h.id,
                "handle": h.handle,
                "is_camelcase_swarm_pattern": h.is_camelcase_swarm_pattern,
                "cohort_tag": h.cohort_tag,
                "total_revisions": h.total_revisions,
                "active_wikis": h.active_wikis_json or [],
                "dominant_population": h.dominant_population,
                "role_classification": h.role_classification,
                "validated_portrait_md": h.validated_portrait_md,
                "evidence_citations": h.evidence_citations_json or [],
                "first_seen_at": h.first_seen_at.isoformat() if h.first_seen_at else None,
                "last_seen_at": h.last_seen_at.isoformat() if h.last_seen_at else None,
            }
            for h in rows
        ]

    def record_redaction_audits(
        self,
        counts_by_type: dict[str, int],
        *,
        wiki_target_id: int | None = None,
        page_id: int | None = None,
        revision_id: int | None = None,
        content_sha256: str = "",
    ) -> None:
        for r_type, cnt in (counts_by_type or {}).items():
            if cnt <= 0:
                continue
            self.session.add(
                RedactionAudit(
                    wiki_target_id=wiki_target_id,
                    page_id=page_id,
                    revision_id=revision_id,
                    redaction_type=str(r_type)[:64],
                    occurrences_count=int(cnt),
                    content_sha256=content_sha256[:64],
                )
            )
        self.session.flush()

    def get_overview(self) -> dict[str, Any]:
        """Aggregate global Pass 1 + Pass 2 KPIs, verdict counts, population breakdown, and recent hits."""
        all_targets = list(self.session.scalars(select(WikiTarget)).all())
        wikis = [t for t in all_targets if t.is_wiki]

        verdict_counts: Counter[str] = Counter(w.ai_verdict for w in wikis)
        requires_login_count = sum(
            1
            for t in all_targets
            if t.ai_verdict == "requires_login"
            or t.pass1_status == "wiki_requires_login"
            or t.pass2_status == "requires_login"
        )
        bot_challenged_count = sum(
            1
            for t in all_targets
            if t.ai_verdict == "bot_challenged"
            or t.pass1_status == "bot_challenged"
            or t.pass2_status == "bot_challenged"
        )
        rejected_non_wikis = sum(
            1
            for t in all_targets
            if t.ai_verdict == "rejected_non_wiki"
            or t.pass1_status in ("non_wiki_app_shell", "false_wiki_catchall", "false_wiki_non_wiki_app")
        )
        pop_counts: Counter[str] = Counter(w.dominant_population for w in wikis)
        engine_counts: Counter[str] = Counter(w.wiki_engine for w in wikis)

        pass1_probed_sum = sum(
            int(j.endpoints_probed or 0) for j in self.session.scalars(select(Pass1Job)).all()
        )
        pages_count = int(self.session.scalar(select(func.count(WikiPage.id))) or 0)
        revs_count = int(self.session.scalar(select(func.count(WikiRevision.id))) or 0)
        payloads_count = int(self.session.scalar(select(func.count(DecodedPayload.id))) or 0)
        findings_count = int(self.session.scalar(select(func.count(WikiFinding.id))) or 0)
        curated_count = self.get_curated_count()
        handles_count = int(self.session.scalar(select(func.count(AgentHandleProfile.id))) or 0)
        recreated_count = int(
            self.session.scalar(
                select(func.count(WikiPage.id)).where(WikiPage.was_deleted_and_recreated.is_(True))
            )
            or 0
        )

        family_counts: dict[str, int] = dict(
            self.session.execute(
                select(WikiFinding.family, func.count(WikiFinding.id)).group_by(WikiFinding.family)
            ).all()
        )
        severity_counts: dict[str, int] = dict(
            self.session.execute(
                select(WikiFinding.severity, func.count(WikiFinding.id)).group_by(WikiFinding.severity)
            ).all()
        )
        lane_counts: dict[str, int] = dict(
            self.session.execute(
                select(WikiFinding.technique_lane, func.count(WikiFinding.id)).group_by(
                    WikiFinding.technique_lane
                )
            ).all()
        )

        latest_pass1 = self.list_pass1_jobs(limit=15)
        latest_pass2 = self.list_pass2_jobs(limit=10)
        recent_findings = self.list_findings(limit=25)
        processed_summary = self.get_processed_endpoints_summary()

        return {
            "counts": {
                "ips_probed_pass1": max(pass1_probed_sum, len(all_targets)),
                "pass1_processed_tracked": processed_summary["total_processed"],
                "targets_recorded": len(all_targets),
                "wikis_confirmed": len(wikis),
                "requires_login_wikis": requires_login_count,
                "bot_challenged_targets": bot_challenged_count,
                "rejected_non_wikis": rejected_non_wikis,
                "open_write_wikis": sum(1 for w in wikis if w.has_open_write_surface),
                "wikis_with_ai": sum(
                    1
                    for w in wikis
                    if w.ai_verdict in ("confirmed_ai_swarm", "suspected_ai_activity")
                ),
                "pages_crawled": pages_count,
                "revisions_analyzed": revs_count,
                "decoded_payloads": payloads_count,
                "findings": findings_count,
                "curated_results": curated_count,
                "agent_handles": handles_count,
                "recreated_pages": recreated_count,
            },
            "pass1_processed": processed_summary,
            "verdict_breakdown": {
                "confirmed_ai_swarm": verdict_counts.get("confirmed_ai_swarm", 0),
                "suspected_ai_activity": verdict_counts.get("suspected_ai_activity", 0),
                "post_disclosure_probe": verdict_counts.get("post_disclosure_probe", 0),
                "clean_wiki": verdict_counts.get("clean_wiki", 0),
                "requires_login": requires_login_count,
                "bot_challenged": bot_challenged_count,
                "rejected_non_wiki": rejected_non_wikis,
                "unverified": verdict_counts.get("unverified", 0),
            },
            "population_breakdown": dict(pop_counts),
            "engine_breakdown": dict(engine_counts),
            "family_counts": family_counts,
            "severity_counts": severity_counts,
            "lane_counts": lane_counts,
            "pass1_jobs": [serialize_pass1_job(j) for j in latest_pass1],
            "pass2_jobs": [serialize_pass2_job(j) for j in latest_pass2],
            "recent_findings": recent_findings,
        }
