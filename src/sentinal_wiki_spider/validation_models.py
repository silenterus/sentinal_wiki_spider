"""Pydantic v2 data models for inline multi-stage validation & Evidence Vault compilation."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class ValidationVerdict(StrEnum):
    """4-tier finding & target verdict taxonomy (Section 11)."""

    VERIFIED_TRUE_POSITIVE = "VERIFIED_TRUE_POSITIVE"
    CORROBORATED_SUSPICIOUS = "CORROBORATED_SUSPICIOUS"
    NEEDS_LLM_REVIEW = "NEEDS_LLM_REVIEW"
    REJECTED_FALSE_POSITIVE = "REJECTED_FALSE_POSITIVE"


class ProtocolVerdict(StrEnum):
    """Stage 2 active HTTP & differential canary wiki authenticity verdict."""

    CONFIRMED_LIVE_WIKI = "CONFIRMED_LIVE_WIKI"
    LIKELY_WIKI_PARTIAL = "LIKELY_WIKI_PARTIAL"
    FALSE_WIKI_CATCHALL = "FALSE_WIKI_CATCHALL"
    FALSE_WIKI_NON_WIKI_APP = "FALSE_WIKI_NON_WIKI_APP"
    UNREACHABLE_OFFLINE = "UNREACHABLE_OFFLINE"
    SKIPPED_OFFLINE_MODE = "SKIPPED_OFFLINE_MODE"


class BrowserDOMVerdict(StrEnum):
    """Stage 3 Selenium 4 / Playwright + CDP DOM & runtime verification verdict."""

    DOM_PROSE_CONFIRMED = "DOM_PROSE_CONFIRMED"
    CARRIER_SANDBOX_CONFIRMED = "CARRIER_SANDBOX_CONFIRMED"
    DOM_CHROME_OR_SCRIPT_BLEED = "DOM_CHROME_OR_SCRIPT_BLEED"
    BENIGN_APP_RUNTIME = "BENIGN_APP_RUNTIME"
    OFFLINE_DOM_PROSE_CONFIRMED = "OFFLINE_DOM_PROSE_CONFIRMED"
    OFFLINE_DOM_BLEED_DETECTED = "OFFLINE_DOM_BLEED_DETECTED"
    BROWSER_ERROR = "BROWSER_ERROR"
    SKIPPED = "SKIPPED"


class DecodedPayloadRecord(BaseModel):
    """Normalized decoded payload layer attached to a finding or revision."""

    payload_id: int | None = None
    decode_depth: int = 1
    transform_chain: str = ""
    raw_sha256: str = ""
    encoded_snippet: str = ""
    decoded_text_redacted: str = ""
    referenced_urls: list[str] = Field(default_factory=list)
    contains_executable_js: bool = False
    contains_antibot_harness: bool = False


class ExportedFindingRecord(BaseModel):
    """Flat normalized record ingested from JSON, JSONL, CSV, SARIF, MD, HTML, or SQLite."""

    source_file: str = ""
    source_format: str = "json"
    source_index: int = 0

    # Finding metadata
    finding_id: int | None = None
    finding_fingerprint: str = ""
    rule_id: str = ""
    rule_name: str = ""
    wiki_tier: str = ""
    family: str = ""
    technique_lane: str = "post"
    severity: str = "medium"
    confidence_score: float = 0.0
    matched_snippet: str = ""
    evidence_metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: str | None = None
    priority_tag: str | None = None
    reviewer_note: str | None = None

    # Wiki target metadata
    wiki_target_id: int | None = None
    wiki_url: str = ""
    wiki_title: str | None = None
    wiki_engine: str = "unknown"
    wiki_confidence_score: float = 0.0
    ai_verdict: str = "unverified"
    ai_activity_score: float = 0.0
    dominant_population: str = "benign"
    ip_address: str = ""
    cidr_subnet: str = ""
    port: int | None = None
    hostname: str = ""
    reverse_dns: str | None = None
    tls_subject_cn: str | None = None
    tls_san_dns: list[str] = Field(default_factory=list)
    server_header: str | None = None
    has_open_write_surface: bool = False
    is_get_mutation_candidate: bool = False
    recent_changes_url: str | None = None
    page_index_url: str | None = None
    api_endpoint_url: str | None = None
    probe_paths_hit: list[str] = Field(default_factory=list)

    # Crawled page metadata
    page_id: int | None = None
    page_url: str = ""
    page_slug: str = ""
    page_kind: str = "article"
    page_title: str | None = None
    page_http_status: int | None = None
    was_deleted_and_recreated: bool = False
    recreation_count: int = 0

    # Revision & content metadata
    revision_id: int | None = None
    sequence_num: int | None = None
    external_rev_id: str | None = None
    author_handle: str | None = None
    revision_timestamp: str | None = None
    sha256_raw: str = ""
    diff_kind: str = "initial_post"
    clock_drift_hours: float | None = None
    has_delimiter_envelope: bool = False
    extracted_post_text: str = ""
    cleaned_text: str = ""
    raw_html: str = ""

    # Decoded & handle metadata
    decoded_payloads: list[DecodedPayloadRecord] = Field(default_factory=list)
    handle_role: str | None = None
    handle_cohort_tag: str | None = None
    handle_portrait: str | None = None


class GateDecision(BaseModel):
    """Explainable audit record emitted by each Stage 1 deterministic gate (G1..G7)."""

    gate_id: str
    passed: bool
    rejection_code: str | None = None
    reason: str
    details: dict[str, Any] = Field(default_factory=dict)


class AppFingerprintMatch(BaseModel):
    """Detected non-wiki application shell from Gate G5."""

    app_name: str
    app_category: str  # control_panel | webmail | ecommerce | cms | tax_portal | issue_tracker | devtools | monitoring
    version: str | None = None
    confidence: float = 0.0
    matched_markers: list[str] = Field(default_factory=list)


class ProtocolVerificationResult(BaseModel):
    """Stage 2 active protocol handshake & differential canary result."""

    target_slug: str
    wiki_url: str
    reported_engine: str
    verdict: ProtocolVerdict = ProtocolVerdict.SKIPPED_OFFLINE_MODE
    protocol_score: float = 0.5
    entrypoint_status: int | None = None
    entrypoint_final_url: str = ""
    entrypoint_title: str = ""
    canary_status: int | None = None
    canary_final_url: str = ""
    canary_simhash_distance: int | None = None
    canary_jaccard_similarity: float | None = None
    same_login_redirect: bool = False
    engine_handshake_passed: bool = False
    engine_markers_found: list[str] = Field(default_factory=list)
    raw_wikitext_confirmed: bool = False
    api_siteinfo_generator: str | None = None
    app_fingerprint: AppFingerprintMatch | None = None
    error: str | None = None
    probed_urls: list[str] = Field(default_factory=list)


class RuntimeTelemetry(BaseModel):
    """Captured JS runtime behavior from VALIDATOR_PRELOAD_HOOK_JS (Stage 3)."""

    external_xhr_monkeypatch: bool = False
    external_fetch_monkeypatch: bool = False
    xhr_calls: list[dict[str, Any]] = Field(default_factory=list)
    fetch_calls: list[dict[str, Any]] = Field(default_factory=list)
    beacon_calls: list[dict[str, Any]] = Field(default_factory=list)
    cross_origin_exfil_beacons: list[dict[str, Any]] = Field(default_factory=list)
    same_origin_beacons: list[dict[str, Any]] = Field(default_factory=list)
    dynamic_scripts: list[dict[str, Any]] = Field(default_factory=list)
    hidden_iframes: list[dict[str, Any]] = Field(default_factory=list)
    popup_calls: list[dict[str, Any]] = Field(default_factory=list)
    baxia_hooks: list[dict[str, Any]] = Field(default_factory=list)
    antibot_script_loads: list[str] = Field(default_factory=list)
    console_errors: list[str] = Field(default_factory=list)


class CDPNetworkSummary(BaseModel):
    """Compact summary of CDP network activity captured during headless browser run."""

    total_requests: int = 0
    main_doc_status: int | None = None
    main_doc_headers: dict[str, str] = Field(default_factory=dict)
    blocked_external_exfil: list[str] = Field(default_factory=list)
    redirects: list[dict[str, Any]] = Field(default_factory=list)
    requests: list[dict[str, Any]] = Field(default_factory=list)


class BrowserVerificationResult(BaseModel):
    """Stage 3 Selenium 4 / Playwright + CDP DOM & runtime verification outcome."""

    page_url: str
    browser_engine: str = "offline_selectolax"
    verdict: BrowserDOMVerdict = BrowserDOMVerdict.SKIPPED
    browser_score: float = 0.5
    final_url: str = ""
    page_title: str = ""
    wiki_container_selector: str | None = None
    isolated_wiki_prose: str = ""
    chrome_bleed_detected: bool = False
    carrier_sandbox_executed: bool = False
    runtime_telemetry: RuntimeTelemetry = Field(default_factory=RuntimeTelemetry)
    cdp_network_summary: CDPNetworkSummary = Field(default_factory=CDPNetworkSummary)
    screenshot_full_bytes: bytes | None = Field(default=None, exclude=True)
    screenshot_element_bytes: bytes | None = Field(default=None, exclude=True)
    screenshot_full_path: str | None = None
    screenshot_element_path: str | None = None
    error: str | None = None


class SigVerificationResult(BaseModel):
    """Stage 4 per-signature semantic verification result."""

    rule_id: str
    passed: bool
    semantic_score: float = Field(ge=0.0, le=1.0)
    status: str  # SEMANTIC_MATCH | SEMANTIC_PARTIAL | SEMANTIC_REJECTED
    reason: str
    matched_token: str = ""
    extracted_artifacts: dict[str, Any] = Field(default_factory=dict)
    rule_doc_relpath: str = ""


class CorpusCorrelationMatch(BaseModel):
    """Stage 5 empirical incident corpus cross-correlation against sentinal_wiki_spider/sources/."""

    corpus_score: float = Field(default=0.0, ge=0.0, le=1.0)
    exact_handle_matches: list[dict[str, Any]] = Field(default_factory=list)
    exact_page_slug_matches: list[dict[str, Any]] = Field(default_factory=list)
    sequence_matches: list[dict[str, Any]] = Field(default_factory=list)
    artifact_matches: list[dict[str, Any]] = Field(default_factory=list)
    related_incident_articles: list[str] = Field(default_factory=list)
    related_sig_docs: list[str] = Field(default_factory=list)
    summary: str = ""


class CompositeScoreBreakdown(BaseModel):
    """Exact Section 11 composite confidence scoring breakdown."""

    g_hard: float = Field(ge=0.0, le=1.0)
    s_struct: float = Field(ge=0.0, le=1.0)
    s_proto: float = Field(ge=0.0, le=1.0)
    s_browser: float = Field(ge=0.0, le=1.0)
    s_sig: float = Field(ge=0.0, le=1.0)
    s_corpus: float = Field(ge=0.0, le=1.0)
    b_cooccur: float = Field(default=0.0, ge=0.0, le=0.15)
    final_score: float = Field(ge=0.0, le=1.0)
    verdict: ValidationVerdict


class NormalizedFinding(BaseModel):
    """Canonical finding node carrying raw fields plus Stage 1..5 verification telemetry."""

    uid: str
    raw: ExportedFindingRecord
    sanitized_author_handle: str = "(unattributed)"
    handle_was_sanitized: bool = False
    is_decoded_layer_finding: bool = False
    decoded_layer_depth: int = 0
    decoded_transform_chain: str = ""
    collapsed_duplicate_uids: list[str] = Field(default_factory=list)
    collapsed_into_uid: str | None = None

    # Stage 1..5 outputs
    gate_decisions: list[GateDecision] = Field(default_factory=list)
    hard_rejected: bool = False
    hard_rejection_codes: list[str] = Field(default_factory=list)
    struct_score: float = 1.0
    browser_result: BrowserVerificationResult | None = None
    sig_result: SigVerificationResult | None = None
    corpus_match: CorpusCorrelationMatch = Field(default_factory=CorpusCorrelationMatch)
    score_breakdown: CompositeScoreBreakdown | None = None
    verdict: ValidationVerdict = ValidationVerdict.REJECTED_FALSE_POSITIVE

    # Stage 6 clean extracted snippets
    clean_matched_token: str = ""
    focused_context_slice: str = ""
    enclosing_envelope_or_post: str = ""
    formatted_decoded_layers: list[dict[str, Any]] = Field(default_factory=list)


class NormalizedRevision(BaseModel):
    """Canonical revision node within a CrawledPage."""

    revision_key: str
    revision_id: int | None = None
    sequence_num: int = 1
    external_rev_id: str | None = None
    author_handle: str = "(unattributed)"
    sanitized_author_handle: str = "(unattributed)"
    revision_timestamp: str | None = None
    has_authoritative_timestamp: bool = False
    sha256_raw: str = ""
    diff_kind: str = "initial_post"
    clock_drift_hours: float | None = None
    has_delimiter_envelope: bool = False
    extracted_post_text: str = ""
    cleaned_text: str = ""
    raw_html: str = ""
    isolated_wiki_prose: str = ""
    decoded_payloads: list[DecodedPayloadRecord] = Field(default_factory=list)
    findings: list[NormalizedFinding] = Field(default_factory=list)
    is_catchall_clone: bool = False
    canonical_clone_of: str | None = None


class NormalizedPage(BaseModel):
    """Canonical page node within a WikiTarget."""

    page_key: str
    page_id: int | None = None
    page_url: str = ""
    page_slug: str = ""
    page_kind: str = "article"
    page_title: str | None = None
    page_http_status: int | None = None
    was_deleted_and_recreated: bool = False
    recreation_count: int = 0
    is_static_asset: bool = False
    is_error_or_tombstone: bool = False
    revisions: list[NormalizedRevision] = Field(default_factory=list)
    browser_result: BrowserVerificationResult | None = None


class NormalizedTarget(BaseModel):
    """Canonical wiki target node within a HostCluster."""

    target_slug: str
    wiki_target_id: int | None = None
    wiki_url: str = ""
    wiki_title: str | None = None
    wiki_engine: str = "unknown"
    wiki_confidence_score: float = 0.0
    reported_ai_verdict: str = "unverified"
    reported_ai_score: float = 0.0
    dominant_population: str = "benign"
    ip_address: str = ""
    cidr_subnet: str = ""
    port: int | None = None
    hostname: str = ""
    reverse_dns: str | None = None
    tls_subject_cn: str | None = None
    tls_san_dns: list[str] = Field(default_factory=list)
    server_header: str | None = None
    recent_changes_url: str | None = None
    page_index_url: str | None = None
    api_endpoint_url: str | None = None
    probe_paths_hit: list[str] = Field(default_factory=list)
    source_files: list[str] = Field(default_factory=list)
    host_cluster_id: str = ""
    linked_target_slugs: list[str] = Field(default_factory=list)

    pages: list[NormalizedPage] = Field(default_factory=list)
    app_fingerprints: list[AppFingerprintMatch] = Field(default_factory=list)
    protocol_result: ProtocolVerificationResult | None = None
    landing_browser_result: BrowserVerificationResult | None = None
    target_verdict: ValidationVerdict = ValidationVerdict.REJECTED_FALSE_POSITIVE
    target_score: float = 0.0
    rejection_summary: str = ""

    @property
    def all_findings(self) -> list[NormalizedFinding]:
        out: list[NormalizedFinding] = []
        for p in self.pages:
            for r in p.revisions:
                out.extend(r.findings)
        return out


class HostCluster(BaseModel):
    """Same-IP / port / vhost / sha256_raw consolidated host cluster."""

    cluster_id: str
    ip_addresses: list[str] = Field(default_factory=list)
    hostnames: list[str] = Field(default_factory=list)
    shared_sha256_hashes: list[str] = Field(default_factory=list)
    target_slugs: list[str] = Field(default_factory=list)
    primary_target_slug: str = ""


class ValidationRunSummary(BaseModel):
    """Top-level metrics and audit counts for a complete validation run."""

    run_id: str
    generated_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    mode: str = "live"
    browser_engine: str = "selenium"
    input_files_count: int = 0
    input_bytes_total: int = 0
    raw_findings_total: int = 0
    unique_findings_evaluated: int = 0
    targets_total: int = 0
    host_clusters_total: int = 0
    verified_true_positives: int = 0
    corroborated_suspicious: int = 0
    needs_llm_review: int = 0
    rejected_false_positives: int = 0
    verified_wiki_targets: int = 0
    rejected_targets: int = 0
    gate_rejection_counts: dict[str, int] = Field(default_factory=dict)
    rule_verdict_counts: dict[str, dict[str, int]] = Field(default_factory=dict)
    compiled_vault_bytes: int = 0
    size_reduction_pct: float = 0.0


class ValidationRunResult(BaseModel):
    """Complete result object returned by the Python API and consumed by Stage 6 compiler."""

    summary: ValidationRunSummary
    host_clusters: list[HostCluster] = Field(default_factory=list)
    targets: list[NormalizedTarget] = Field(default_factory=list)
    output_vault_dir: str | None = None
