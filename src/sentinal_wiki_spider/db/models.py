"""Declarative SQLAlchemy 2.0 ORM Models for SentinalWikiSpider (Two-Pass Wiki Schema)."""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


def compute_finding_fingerprint(
    wiki_target_id: int,
    page_id: int,
    revision_id: int | None,
    payload_id: int | None,
    rule_id: str,
    matched_snippet: str = "",
) -> str:
    """Compute a deterministic SHA-256 fingerprint for deduplicating wiki findings."""
    raw = (
        f"{wiki_target_id}:{page_id}:{revision_id or 0}:{payload_id or 0}:"
        f"{rule_id}:{(matched_snippet or '')[:256]}"
    )
    return hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()


class Pass1Job(Base):
    __tablename__ = "pass1_jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), default="queued", index=True
    )  # queued | running | paused | completed | stopped | failed
    target_ranges_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    ports_json: Mapped[list[int]] = mapped_column(JSON, default=list)
    config_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    total_endpoints_planned: Mapped[int] = mapped_column(BigInteger, default=0)
    endpoints_probed: Mapped[int] = mapped_column(BigInteger, default=0)
    endpoints_skipped: Mapped[int] = mapped_column(BigInteger, default=0)
    resume_cursor: Mapped[int] = mapped_column(BigInteger, default=0)
    completed_ahead_json: Mapped[list[int]] = mapped_column(JSON, default=list)
    last_checkpoint_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    live_hosts_found: Mapped[int] = mapped_column(Integer, default=0)
    wikis_confirmed: Mapped[int] = mapped_column(Integer, default=0)
    auto_pass2: Mapped[bool] = mapped_column(Boolean, default=True)
    promoted_pass2_job_id: Mapped[int | None] = mapped_column(
        ForeignKey("pass2_crawl_jobs.id", ondelete="SET NULL", use_alter=True, name="fk_pass1_promoted_pass2"),
        nullable=True,
        index=True,
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    targets: Mapped[list[WikiTarget]] = relationship(
        back_populates="pass1_job",
        foreign_keys="WikiTarget.pass1_job_id",
        cascade="all, delete-orphan",
    )


class Pass2CrawlJob(Base):
    __tablename__ = "pass2_crawl_jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), default="queued", index=True
    )  # queued | running | paused | completed | stopped | failed
    source_pass1_job_id: Mapped[int | None] = mapped_column(
        ForeignKey("pass1_jobs.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    wiki_target_ids_json: Mapped[list[int]] = mapped_column(JSON, default=list)
    seed_urls_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    crawl_config_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    pages_crawled: Mapped[int] = mapped_column(Integer, default=0)
    revisions_extracted: Mapped[int] = mapped_column(Integer, default=0)
    findings_count: Mapped[int] = mapped_column(Integer, default=0)
    rejected_findings_count: Mapped[int] = mapped_column(Integer, default=0)
    gate_rejection_counts_json: Mapped[dict[str, int]] = mapped_column(JSON, default=dict)
    browser_engine: Mapped[str] = mapped_column(String(64), default="selenium")
    wikis_with_ai_count: Mapped[int] = mapped_column(Integer, default=0)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    pages: Mapped[list[WikiPage]] = relationship(
        back_populates="pass2_job",
        cascade="all, delete-orphan",
    )


class WikiTarget(Base):
    __tablename__ = "wiki_targets"
    __table_args__ = (
        Index("ix_wiki_targets_ip_port_host", "ip_address", "port", "hostname"),
    )

    # Identity & Network
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    pass1_job_id: Mapped[int | None] = mapped_column(
        ForeignKey("pass1_jobs.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    ip_address: Mapped[str] = mapped_column(String(64), index=True, nullable=False, default="")
    cidr_subnet: Mapped[str] = mapped_column(String(64), index=True, default="")
    port: Mapped[int] = mapped_column(Integer, default=80, index=True)
    scheme: Mapped[str] = mapped_column(String(16), default="http")
    hostname: Mapped[str] = mapped_column(String(255), index=True, default="")
    candidate_url: Mapped[str] = mapped_column(String(2048), index=True, nullable=False)
    discovered_urls_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    tls_subject_cn: Mapped[str | None] = mapped_column(String(255))
    tls_san_dns_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    reverse_dns: Mapped[str | None] = mapped_column(String(255))
    http_status: Mapped[int | None] = mapped_column(Integer)
    server_header: Mapped[str | None] = mapped_column(String(255))
    is_alive: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    error_reason: Mapped[str | None] = mapped_column(String(512))

    # Pass 1 Fingerprint & Early Rejection (Gate G5 + Stage 2 Protocol Canary)
    is_wiki: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    pass1_status: Mapped[str] = mapped_column(
        String(32), default="non_wiki_http", index=True
    )  # wiki_confirmed | non_wiki_http | non_wiki_app_shell | false_wiki_catchall | false_wiki_non_wiki_app | unreachable
    wiki_engine: Mapped[str] = mapped_column(
        String(32), default="none", index=True
    )  # usemod_prowiki | oddmuse | mediawiki | dokuwiki | pmwiki | moinmoin | generic_wiki | none
    wiki_confidence_score: Mapped[float] = mapped_column(Float, default=0.0, index=True)
    host_cluster_id: Mapped[str] = mapped_column(String(128), default="", index=True)
    detected_app_name: Mapped[str | None] = mapped_column(String(128))
    detected_app_category: Mapped[str | None] = mapped_column(String(64))
    detected_app_version: Mapped[str | None] = mapped_column(String(64))
    protocol_verdict: Mapped[str] = mapped_column(String(64), default="UNVERIFIED", index=True)
    protocol_score: Mapped[float] = mapped_column(Float, default=0.5)
    protocol_details_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    landing_screenshot_path: Mapped[str | None] = mapped_column(String(1024))
    rejection_summary: Mapped[str] = mapped_column(Text, default="")
    gate_rejection_counts_json: Mapped[dict[str, int]] = mapped_column(JSON, default=dict)
    page_title: Mapped[str | None] = mapped_column(String(1024))
    has_open_write_surface: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    is_get_mutation_candidate: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    recent_changes_url: Mapped[str | None] = mapped_column(String(2048))
    page_index_url: Mapped[str | None] = mapped_column(String(2048))
    api_endpoint_url: Mapped[str | None] = mapped_column(String(2048))
    probe_paths_hit_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    pass1_ai_hint_score: Mapped[float] = mapped_column(Float, default=0.0, index=True)
    pass1_matched_rules_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    response_snippet_redacted: Mapped[str] = mapped_column(Text, default="")
    last_probed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    # Pass 2 Crawl & AI Verdict Rollup
    pass2_job_id: Mapped[int | None] = mapped_column(
        ForeignKey("pass2_crawl_jobs.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    pass2_status: Mapped[str] = mapped_column(
        String(32), default="not_started", index=True
    )  # not_started | queued | running | completed | failed
    ai_verdict: Mapped[str] = mapped_column(
        String(32), default="unverified", index=True
    )  # unverified | confirmed_ai_swarm | suspected_ai_activity | clean_wiki
    ai_activity_score: Mapped[float] = mapped_column(Float, default=0.0, index=True)
    dominant_population: Mapped[str] = mapped_column(
        String(32), default="benign", index=True
    )  # timed_quiz | retrieval_cache | carrier_exfil | mixed | benign
    pages_crawled_count: Mapped[int] = mapped_column(Integer, default=0)
    revisions_analyzed_count: Mapped[int] = mapped_column(Integer, default=0)
    findings_count: Mapped[int] = mapped_column(Integer, default=0)
    agent_handles_count: Mapped[int] = mapped_column(Integer, default=0)
    pass2_matched_rules_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    last_crawled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    pass1_job: Mapped[Pass1Job | None] = relationship(
        back_populates="targets",
        foreign_keys=[pass1_job_id],
    )
    pages: Mapped[list[WikiPage]] = relationship(
        back_populates="wiki_target",
        cascade="all, delete-orphan",
    )
    findings: Mapped[list[WikiFinding]] = relationship(
        back_populates="wiki_target",
        cascade="all, delete-orphan",
    )


class WikiPage(Base):
    __tablename__ = "wiki_pages"
    __table_args__ = (
        Index("ix_wiki_pages_target_slug", "wiki_target_id", "page_slug"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    wiki_target_id: Mapped[int] = mapped_column(
        ForeignKey("wiki_targets.id", ondelete="CASCADE"), index=True
    )
    pass2_job_id: Mapped[int | None] = mapped_column(
        ForeignKey("pass2_crawl_jobs.id", ondelete="SET NULL"), nullable=True, index=True
    )
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    canonical_url: Mapped[str] = mapped_column(String(2048), index=True, nullable=False)
    page_slug: Mapped[str] = mapped_column(String(512), index=True, default="")
    page_kind: Mapped[str] = mapped_column(
        String(32), default="article", index=True
    )  # recent_changes | page_index | history | revision | template | article
    wiki_engine: Mapped[str] = mapped_column(String(32), default="generic_wiki")
    http_status: Mapped[int] = mapped_column(Integer, default=200)
    title: Mapped[str | None] = mapped_column(String(1024))
    composite_ai_score: Mapped[float] = mapped_column(Float, default=0.0, index=True)
    timed_quiz_score: Mapped[float] = mapped_column(Float, default=0.0)
    retrieval_cache_score: Mapped[float] = mapped_column(Float, default=0.0)
    carrier_exfil_score: Mapped[float] = mapped_column(Float, default=0.0)
    dominant_population: Mapped[str] = mapped_column(String(32), default="benign")
    is_get_mutation_candidate: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    was_deleted_and_recreated: Mapped[bool] = mapped_column(Boolean, default=False)
    recreation_count: Mapped[int] = mapped_column(Integer, default=0)
    wiki_container_selector: Mapped[str | None] = mapped_column(String(128))
    browser_engine: Mapped[str] = mapped_column(String(64), default="offline_selectolax")
    browser_verdict: Mapped[str] = mapped_column(String(64), default="SKIPPED")
    browser_score: Mapped[float] = mapped_column(Float, default=0.5)
    screenshot_full_path: Mapped[str | None] = mapped_column(String(1024))
    screenshot_element_path: Mapped[str | None] = mapped_column(String(1024))
    cdp_network_summary_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    runtime_telemetry_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    is_static_asset: Mapped[bool] = mapped_column(Boolean, default=False)
    is_error_or_tombstone: Mapped[bool] = mapped_column(Boolean, default=False)
    crawled_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )

    wiki_target: Mapped[WikiTarget] = relationship(back_populates="pages")
    pass2_job: Mapped[Pass2CrawlJob | None] = relationship(back_populates="pages")
    revisions: Mapped[list[WikiRevision]] = relationship(
        back_populates="page",
        cascade="all, delete-orphan",
        order_by="WikiRevision.sequence_num.asc()",
    )
    decoded_payloads: Mapped[list[DecodedPayload]] = relationship(
        back_populates="page", cascade="all, delete-orphan"
    )
    findings: Mapped[list[WikiFinding]] = relationship(
        back_populates="page", cascade="all, delete-orphan"
    )
    redaction_audits: Mapped[list[RedactionAudit]] = relationship(
        back_populates="page", cascade="all, delete-orphan"
    )


class WikiRevision(Base):
    __tablename__ = "wiki_revisions"
    __table_args__ = (
        UniqueConstraint("page_id", "sequence_num", name="uq_wiki_revision_page_seq"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    page_id: Mapped[int] = mapped_column(
        ForeignKey("wiki_pages.id", ondelete="CASCADE"), index=True
    )
    sequence_num: Mapped[int] = mapped_column(Integer, nullable=False)
    external_rev_id: Mapped[str | None] = mapped_column(String(128), index=True)
    author_handle: Mapped[str] = mapped_column(String(255), default="(unattributed)", index=True)
    author_profile_id: Mapped[int | None] = mapped_column(
        ForeignKey("agent_handle_profiles.id", ondelete="SET NULL"), nullable=True, index=True
    )
    revision_timestamp: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    sha256_raw: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    raw_html_redacted: Mapped[str] = mapped_column(Text, default="")
    cleaned_text_redacted: Mapped[str] = mapped_column(Text, nullable=False)
    isolated_wiki_prose_redacted: Mapped[str] = mapped_column(Text, default="")
    diff_base_revision_id: Mapped[int | None] = mapped_column(
        ForeignKey("wiki_revisions.id", ondelete="SET NULL"), nullable=True
    )
    encoding_repaired_latin1: Mapped[bool] = mapped_column(Boolean, default=False)
    is_deleted_stub: Mapped[bool] = mapped_column(Boolean, default=False)
    is_recreated: Mapped[bool] = mapped_column(Boolean, default=False)
    is_catchall_clone: Mapped[bool] = mapped_column(Boolean, default=False)
    canonical_clone_of: Mapped[str | None] = mapped_column(String(2048))
    handle_was_sanitized: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    page: Mapped[WikiPage] = relationship(back_populates="revisions")
    author_profile: Mapped[AgentHandleProfile | None] = relationship(back_populates="revisions")
    extracted_post: Mapped[ExtractedWikiPost | None] = relationship(
        back_populates="revision", uselist=False, cascade="all, delete-orphan"
    )
    decoded_payloads: Mapped[list[DecodedPayload]] = relationship(
        back_populates="revision", cascade="all, delete-orphan"
    )
    findings: Mapped[list[WikiFinding]] = relationship(
        back_populates="revision", cascade="all, delete-orphan"
    )


class ExtractedWikiPost(Base):
    __tablename__ = "extracted_wiki_posts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    revision_id: Mapped[int] = mapped_column(
        ForeignKey("wiki_revisions.id", ondelete="CASCADE"), unique=True, index=True
    )
    author_handle: Mapped[str] = mapped_column(String(255), default="(unattributed)", index=True)
    diff_kind: Mapped[str] = mapped_column(
        String(32), default="initial_post", index=True
    )  # initial_post | explicit_span | appended_text | recreated_post | line_diff_insert | replacement_diff
    append_only: Mapped[bool] = mapped_column(Boolean, default=True)
    added_lines_count: Mapped[int] = mapped_column(Integer, default=0)
    added_chars_count: Mapped[int] = mapped_column(Integer, default=0)
    post_text_redacted: Mapped[str] = mapped_column(Text, nullable=False)
    post_sha256: Mapped[str] = mapped_column(String(64), index=True)
    inferred_task_clock: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    clock_drift_hours: Mapped[float | None] = mapped_column(Float)
    has_delimiter_envelope: Mapped[bool] = mapped_column(Boolean, default=False, index=True)

    revision: Mapped[WikiRevision] = relationship(back_populates="extracted_post")


class DecodedPayload(Base):
    __tablename__ = "decoded_payloads"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    revision_id: Mapped[int | None] = mapped_column(
        ForeignKey("wiki_revisions.id", ondelete="CASCADE"), nullable=True, index=True
    )
    page_id: Mapped[int] = mapped_column(
        ForeignKey("wiki_pages.id", ondelete="CASCADE"), index=True
    )
    decode_depth: Mapped[int] = mapped_column(Integer, default=1)
    transform_chain: Mapped[str] = mapped_column(String(512), nullable=False)
    raw_sha256: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    encoded_snippet: Mapped[str] = mapped_column(Text, default="")
    decoded_text_redacted: Mapped[str] = mapped_column(Text, nullable=False)
    referenced_urls_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    contains_executable_js: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    contains_antibot_harness: Mapped[bool] = mapped_column(Boolean, default=False, index=True)

    page: Mapped[WikiPage] = relationship(back_populates="decoded_payloads")
    revision: Mapped[WikiRevision | None] = relationship(back_populates="decoded_payloads")
    findings: Mapped[list[WikiFinding]] = relationship(
        back_populates="payload", cascade="all, delete-orphan"
    )


class WikiFinding(Base):
    __tablename__ = "wiki_findings"
    __table_args__ = (
        Index("ix_wiki_findings_target_rule", "wiki_target_id", "rule_id"),
        Index("ix_wiki_findings_page_rule", "page_id", "rule_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    wiki_target_id: Mapped[int] = mapped_column(
        ForeignKey("wiki_targets.id", ondelete="CASCADE"), index=True
    )
    page_id: Mapped[int] = mapped_column(
        ForeignKey("wiki_pages.id", ondelete="CASCADE"), index=True
    )
    revision_id: Mapped[int | None] = mapped_column(
        ForeignKey("wiki_revisions.id", ondelete="CASCADE"), nullable=True, index=True
    )
    payload_id: Mapped[int | None] = mapped_column(
        ForeignKey("decoded_payloads.id", ondelete="CASCADE"), nullable=True, index=True
    )
    rule_id: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    family: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    technique_lane: Mapped[str] = mapped_column(String(32), index=True, default="post")
    severity: Mapped[str] = mapped_column(String(16), index=True, default="medium")
    confidence_score: Mapped[float] = mapped_column(Float, default=0.5, index=True)
    raw_confidence_score: Mapped[float] = mapped_column(Float, default=0.5)
    validation_verdict: Mapped[str] = mapped_column(
        String(32), default="VERIFIED_TRUE_POSITIVE", index=True
    )
    score_breakdown_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    gate_decisions_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    semantic_status: Mapped[str] = mapped_column(String(32), default="SEMANTIC_MATCH")
    semantic_reason: Mapped[str] = mapped_column(Text, default="")
    corpus_score: Mapped[float] = mapped_column(Float, default=0.0)
    corpus_summary: Mapped[str] = mapped_column(Text, default="")
    clean_matched_token: Mapped[str] = mapped_column(String(512), default="")
    focused_context_slice: Mapped[str] = mapped_column(Text, default="")
    enclosing_envelope_or_post: Mapped[str] = mapped_column(Text, default="")
    matched_snippet: Mapped[str] = mapped_column(Text, default="")
    evidence_metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    finding_fingerprint: Mapped[str] = mapped_column(String(64), default="", index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )

    wiki_target: Mapped[WikiTarget] = relationship(back_populates="findings")
    page: Mapped[WikiPage] = relationship(back_populates="findings")
    revision: Mapped[WikiRevision | None] = relationship(back_populates="findings")
    payload: Mapped[DecodedPayload | None] = relationship(back_populates="findings")


class AgentHandleProfile(Base):
    __tablename__ = "agent_handle_profiles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    handle: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    is_camelcase_swarm_pattern: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    cohort_tag: Mapped[str | None] = mapped_column(String(64), index=True)
    total_revisions: Mapped[int] = mapped_column(Integer, default=0, index=True)
    active_wikis_json: Mapped[list[str]] = mapped_column(JSON, default=list)
    dominant_population: Mapped[str] = mapped_column(String(32), default="mixed")
    role_classification: Mapped[str] = mapped_column(String(64), default="wiki_contributor")
    validated_portrait_md: Mapped[str | None] = mapped_column(Text)
    evidence_citations_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    first_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    revisions: Mapped[list[WikiRevision]] = relationship(back_populates="author_profile")


class RedactionAudit(Base):
    __tablename__ = "redaction_audits"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    wiki_target_id: Mapped[int | None] = mapped_column(
        ForeignKey("wiki_targets.id", ondelete="CASCADE"), nullable=True, index=True
    )
    page_id: Mapped[int | None] = mapped_column(
        ForeignKey("wiki_pages.id", ondelete="CASCADE"), nullable=True, index=True
    )
    revision_id: Mapped[int | None] = mapped_column(
        ForeignKey("wiki_revisions.id", ondelete="CASCADE"), nullable=True, index=True
    )
    redaction_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    occurrences_count: Mapped[int] = mapped_column(Integer, default=1)
    content_sha256: Mapped[str] = mapped_column(String(64), default="")
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    page: Mapped[WikiPage | None] = relationship(back_populates="redaction_audits")


class CuratedResultItem(Base):
    __tablename__ = "curated_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    finding_id: Mapped[int] = mapped_column(
        ForeignKey("wiki_findings.id", ondelete="CASCADE"), unique=True, index=True
    )
    reviewer_note: Mapped[str] = mapped_column(Text, default="")
    priority_tag: Mapped[str] = mapped_column(
        String(32), default="selected", index=True
    )  # selected | confirmed_tp | high_priority | follow_up
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )

    finding: Mapped[WikiFinding] = relationship()


class Pass1ProcessedIpv4Block(Base):
    """Compact `/16` per-port bitset/u16 block tracking processed IPv4 endpoints in Pass 1."""

    __tablename__ = "pass1_processed_ipv4_blocks"
    __table_args__ = (
        UniqueConstraint("port", "prefix16", name="uq_p1_proc_v4_port_prefix16"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    port: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    prefix16: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    endpoint_count: Mapped[int] = mapped_column(Integer, default=0)
    encoding: Mapped[str] = mapped_column(String(16), default="u16")  # u16 | bitset_zlib
    payload: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class Pass1ProcessedEndpoint(Base):
    """Tracks processed IPv6, hostname, and explicit URL endpoints in Pass 1."""

    __tablename__ = "pass1_processed_endpoints"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    endpoint_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    endpoint_key: Mapped[str] = mapped_column(String(2048), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), index=True, default="")
    port: Mapped[int] = mapped_column(Integer, index=True, default=80)
    hostname: Mapped[str] = mapped_column(String(255), index=True, default="")
    seed_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    last_pass1_job_id: Mapped[int | None] = mapped_column(
        ForeignKey("pass1_jobs.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    was_alive: Mapped[bool] = mapped_column(Boolean, default=False)
    is_wiki: Mapped[bool] = mapped_column(Boolean, default=False)
    processed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )
