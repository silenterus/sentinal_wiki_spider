"""Forensic Export Formatters for SentinalWikiSpider (JSONL, SARIF v2.1.0, CSV, and XSS-Safe HTML Report)."""

from __future__ import annotations

import csv
import html
import io
import json
import re
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import PureWindowsPath
from typing import Any

from sentinal_wiki_spider import __version__
from sentinal_wiki_spider.crawler.frontier import safe_urlsplit as urlsplit
from sentinal_wiki_spider.forensics.noise_gates import is_url_unquote_only_chain
from sentinal_wiki_spider.forensics.signatures import SIGNATURE_RULES

_RULE_NAME_MAP: dict[str, str] = {r.rule_id: r.name for r in SIGNATURE_RULES}
_RULE_TIER_MAP: dict[str, str] = {r.rule_id: r.wiki_tier for r in SIGNATURE_RULES}
_HARD_FIELD_CAP_BYTES = 16_384

EXPORT_FIELD_CATALOG: list[dict[str, Any]] = [
    # Finding
    {"key": "finding_id", "label": "Finding ID", "group": "Finding", "default": True, "description": "Database ID of the finding."},
    {"key": "finding_fingerprint", "label": "Finding Fingerprint", "group": "Finding", "default": False, "description": "SHA-256 deduplication fingerprint."},
    {"key": "rule_id", "label": "Rule ID", "group": "Finding", "default": True, "description": "Triggered SIG_* signature identifier."},
    {"key": "rule_name", "label": "Rule Name", "group": "Finding", "default": True, "description": "Human-readable signature title."},
    {"key": "wiki_tier", "label": "Wiki Tier", "group": "Finding", "default": False, "description": "Wiki detection tier (Tier A..D)."},
    {"key": "family", "label": "Family", "group": "Finding", "default": True, "description": "Signature family classification."},
    {"key": "technique_lane", "label": "Technique Lane", "group": "Finding", "default": True, "description": "Operational technique lane."},
    {"key": "severity", "label": "Severity", "group": "Finding", "default": True, "description": "Severity level (critical/high/medium/low/info)."},
    {"key": "confidence_score", "label": "Confidence Score", "group": "Finding", "default": True, "description": "Detection confidence (0.0-1.0)."},
    {"key": "matched_snippet", "label": "Matched Snippet", "group": "Finding", "default": True, "description": "Redacted matched text snippet."},
    {"key": "evidence_metadata", "label": "Evidence Metadata", "group": "Finding", "default": False, "description": "Structured rule-specific evidence JSON."},
    {"key": "created_at", "label": "Finding Created At", "group": "Finding", "default": True, "description": "Timestamp when finding was recorded."},
    {"key": "priority_tag", "label": "Curation Tag", "group": "Finding", "default": True, "description": "Analyst triage tag from Review."},
    {"key": "reviewer_note", "label": "Reviewer Note", "group": "Finding", "default": True, "description": "Analyst notes attached in Review/Results."},
    # Wiki Target
    {"key": "wiki_target_id", "label": "Wiki Target ID", "group": "Wiki Target", "default": False, "description": "Parent WikiTarget database ID."},
    {"key": "wiki_url", "label": "Wiki Endpoint URL", "group": "Wiki Target", "default": True, "description": "Discovered wiki candidate URL."},
    {"key": "wiki_title", "label": "Wiki Title", "group": "Wiki Target", "default": False, "description": "Front-page title from Pass 1."},
    {"key": "wiki_engine", "label": "Wiki Engine", "group": "Wiki Target", "default": True, "description": "Detected wiki platform (usemod_prowiki, mediawiki, etc.)."},
    {"key": "wiki_confidence_score", "label": "Pass 1 Wiki Confidence", "group": "Wiki Target", "default": False, "description": "Pass 1 wiki engine confidence score."},
    {"key": "ai_verdict", "label": "Pass 2 AI Verdict", "group": "Wiki Target", "default": True, "description": "Site-level Pass 2 AI activity verdict."},
    {"key": "ai_activity_score", "label": "Pass 2 AI Score", "group": "Wiki Target", "default": False, "description": "Site-level aggregated AI activity score."},
    {"key": "dominant_population", "label": "Dominant Population", "group": "Wiki Target", "default": True, "description": "Population axis (timed_quiz, retrieval_cache, carrier_exfil)."},
    {"key": "ip_address", "label": "IP Address", "group": "Wiki Target", "default": False, "description": "Resolved or scanned IP address."},
    {"key": "cidr_subnet", "label": "CIDR Subnet", "group": "Wiki Target", "default": False, "description": "Derived /24 CIDR subnet."},
    {"key": "port", "label": "TCP Port", "group": "Wiki Target", "default": False, "description": "Probed TCP port."},
    {"key": "hostname", "label": "Hostname", "group": "Wiki Target", "default": False, "description": "Target hostname or vhost."},
    {"key": "reverse_dns", "label": "Reverse DNS (PTR)", "group": "Wiki Target", "default": False, "description": "PTR hostname resolved in Pass 1."},
    {"key": "tls_subject_cn", "label": "TLS Subject CN", "group": "Wiki Target", "default": False, "description": "X.509 certificate Common Name."},
    {"key": "tls_san_dns", "label": "TLS SAN DNS Names", "group": "Wiki Target", "default": False, "description": "X.509 SubjectAltName DNS entries."},
    {"key": "server_header", "label": "HTTP Server Header", "group": "Wiki Target", "default": False, "description": "HTTP Server header observed."},
    {"key": "has_open_write_surface", "label": "Open Write Surface", "group": "Wiki Target", "default": False, "description": "Whether anonymous edit forms were detected."},
    {"key": "is_get_mutation_candidate", "label": "GET-Mutation Candidate", "group": "Wiki Target", "default": False, "description": "Whether GET-disguised mutation surface was observed."},
    {"key": "recent_changes_url", "label": "RecentChanges URL", "group": "Wiki Target", "default": False, "description": "Discovered RecentChanges entrypoint URL."},
    {"key": "page_index_url", "label": "PageIndex URL", "group": "Wiki Target", "default": False, "description": "Discovered PageIndex / AllPages URL."},
    {"key": "api_endpoint_url", "label": "API Endpoint URL", "group": "Wiki Target", "default": False, "description": "Discovered api.php endpoint URL."},
    {"key": "probe_paths_hit", "label": "Probed Discovery Paths", "group": "Wiki Target", "default": False, "description": "Pass 1 discovery paths that responded."},
    # Crawled Page
    {"key": "page_id", "label": "Page ID", "group": "Crawled Page", "default": False, "description": "Crawled WikiPage database ID."},
    {"key": "page_url", "label": "Canonical Page URL", "group": "Crawled Page", "default": True, "description": "Canonical crawled wiki page URL."},
    {"key": "page_slug", "label": "Page Slug", "group": "Crawled Page", "default": True, "description": "Wiki page slug/title identifier."},
    {"key": "page_kind", "label": "Page Kind", "group": "Crawled Page", "default": False, "description": "Page type (recent_changes, history, revision, article, template)."},
    {"key": "page_title", "label": "Crawled Page Title", "group": "Crawled Page", "default": False, "description": "HTML <title> of crawled page."},
    {"key": "page_http_status", "label": "Page HTTP Status", "group": "Crawled Page", "default": False, "description": "HTTP status code received for the page."},
    {"key": "was_deleted_and_recreated", "label": "Deleted & Recreated", "group": "Crawled Page", "default": False, "description": "Whether page wipe and recreation occurred."},
    {"key": "recreation_count", "label": "Recreation Count", "group": "Crawled Page", "default": False, "description": "Number of page wipe/recreation cycles."},
    # Revision & Content
    {"key": "revision_id", "label": "Revision ID", "group": "Revision & Content", "default": False, "description": "Database WikiRevision ID."},
    {"key": "sequence_num", "label": "Revision Sequence #", "group": "Revision & Content", "default": True, "description": "Chronological revision sequence number."},
    {"key": "external_rev_id", "label": "External Revision ID", "group": "Revision & Content", "default": True, "description": "Wiki-native revision identifier."},
    {"key": "author_handle", "label": "Author Handle", "group": "Revision & Content", "default": True, "description": "Wiki editor handle or (unattributed)."},
    {"key": "revision_timestamp", "label": "Revision Timestamp", "group": "Revision & Content", "default": True, "description": "Authoritative or crawled revision timestamp."},
    {"key": "sha256_raw", "label": "Raw Content SHA-256", "group": "Revision & Content", "default": False, "description": "SHA-256 digest of raw normalized revision body."},
    {"key": "diff_kind", "label": "Revision Diff Kind", "group": "Revision & Content", "default": True, "description": "Diff classification (initial_post, appended_text, recreated_post, etc.)."},
    {"key": "clock_drift_hours", "label": "Clock Drift (Hours)", "group": "Revision & Content", "default": False, "description": "Hours between embedded task clock and reference clock."},
    {"key": "has_delimiter_envelope", "label": "Has Delimiter Envelope", "group": "Revision & Content", "default": False, "description": "Whether <<<START_MESSAGE>>> / signoff envelope was found."},
    {"key": "extracted_post_text", "label": "Extracted Post Diff Text", "group": "Revision & Content", "default": True, "description": "Net-new redacted post text isolated by diff engine."},
    {"key": "cleaned_text", "label": "Full Cleaned Revision Text", "group": "Revision & Content", "default": False, "description": "Full redacted visible text captured on revision."},
    {"key": "raw_html", "label": "Raw Captured HTML / Wikitext", "group": "Revision & Content", "default": False, "description": "Full redacted raw HTTP response captured by crawler."},
    # Decoded & Handle
    {"key": "decoded_payloads", "label": "Decoded Payload Layers", "group": "Decoded & Handle", "default": True, "description": "Recursively unwrapped Base64 / URL payload layers (echoes stripped)."},
    {"key": "formatted_decoded_layers", "label": "Beautified Decoded Carriers", "group": "Decoded & Handle", "default": True, "description": "Stage 6 de-minified / jsbeautifier formatted Base64/JS carrier payload layers."},
    {"key": "handle_role", "label": "Handle Role Classification", "group": "Decoded & Handle", "default": True, "description": "Inferred forensic role for the author handle."},
    {"key": "handle_cohort_tag", "label": "Handle Cohort Tag", "group": "Decoded & Handle", "default": False, "description": "Detected swarm cohort tag (e.g. Jun18, shmq-*)."},
    {"key": "handle_portrait", "label": "Handle Portrait Markdown", "group": "Decoded & Handle", "default": False, "description": "Citation-validated handle activity portrait."},
    # Validation & Zero-Noise Evidence (v0.2.0)
    {"key": "validation_verdict", "label": "Validation Verdict", "group": "Validation", "default": True, "description": "4-tier composite verdict (VERIFIED_TRUE_POSITIVE, CORROBORATED_SUSPICIOUS, NEEDS_LLM_REVIEW, REJECTED_FALSE_POSITIVE)."},
    {"key": "score_breakdown", "label": "Composite Score Breakdown", "group": "Validation", "default": True, "description": "Section 11 multi-stage score breakdown (G_hard, S_struct, S_proto, S_browser, S_sig, S_corpus, B_cooccur)."},
    {"key": "semantic_status", "label": "Stage 4 Semantic Status", "group": "Validation", "default": True, "description": "Per-rule Stage 4 semantic verifier outcome (SEMANTIC_MATCH, SEMANTIC_PARTIAL, SEMANTIC_REJECTED)."},
    {"key": "semantic_reason", "label": "Stage 4 Semantic Reason", "group": "Validation", "default": True, "description": "Human-readable forensic explanation from the Stage 4 semantic verifier."},
    {"key": "corpus_score", "label": "Stage 5 Corpus Score", "group": "Validation", "default": True, "description": "Empirical incident corpus cross-correlation score against sources/."},
    {"key": "corpus_summary", "label": "Stage 5 Corpus Summary", "group": "Validation", "default": True, "description": "Matched handles, pages, sequences, or artifacts from sources/."},
    {"key": "clean_matched_token", "label": "Clean Matched Token", "group": "Validation", "default": True, "description": "Exact minimal matched forensic token (zero HTML chrome)."},
    {"key": "focused_context_slice", "label": "Focused Context Slice (±400c)", "group": "Validation", "default": True, "description": "Boilerplate-stripped ±400-character isolated wiki prose window around the match."},
    {"key": "enclosing_envelope_or_post", "label": "Enclosing Envelope / Post", "group": "Validation", "default": True, "description": "Complete clean <<<START_MESSAGE>>> envelope or signed post containing the match."},
    {"key": "isolated_wiki_prose", "label": "Isolated Wiki Prose", "group": "Validation", "default": False, "description": "DOM-isolated wiki prose stripped of HTML navigation chrome and script bundles."},
    {"key": "protocol_verdict", "label": "Stage 2 Protocol Verdict", "group": "Validation", "default": True, "description": "Pass 1 differential canary & engine handshake verdict."},
    {"key": "detected_app_name", "label": "Detected Non-Wiki App", "group": "Validation", "default": False, "description": "Identified non-wiki application shell (if any) from Gate G5."},
    {"key": "host_cluster_id", "label": "Host Cluster ID", "group": "Validation", "default": False, "description": "IP + root-HTML fingerprint cluster grouping multi-port/vhost aliases."},
    {"key": "browser_engine", "label": "Pass 2 Browser Engine", "group": "Validation", "default": False, "description": "Browser engine used for Pass 2 DOM verification (selenium_chrome_cdp, playwright, offline_selectolax)."},
    {"key": "browser_verdict", "label": "Stage 3 DOM/Browser Verdict", "group": "Validation", "default": True, "description": "Stage 3 DOM isolation / carrier sandbox verdict."},
    {"key": "wiki_container_selector", "label": "Wiki DOM Container Selector", "group": "Validation", "default": False, "description": "CSS selector of isolated wiki prose container (#mw-content-text, #content, etc.)."},
    {"key": "runtime_telemetry", "label": "CDP Runtime JS Telemetry", "group": "Validation", "default": False, "description": "Pre-load JS hook telemetry (XHR/fetch monkey-patches, sendBeacon, Baxia, hidden iframes)."},
    {"key": "cdp_network_summary", "label": "CDP Network Summary", "group": "Validation", "default": False, "description": "Filtered Chrome DevTools Protocol network request trace summary."},
    {"key": "screenshot_full_path", "label": "Selenium Screenshot Path", "group": "Validation", "default": False, "description": "Filesystem path to captured full-page PNG screenshot evidence."},
]

_FIELD_META_BY_KEY: dict[str, dict[str, Any]] = {f["key"]: f for f in EXPORT_FIELD_CATALOG}
EXPORT_PRESETS: dict[str, list[str]] = {
    "minimal": [
        "finding_id",
        "rule_id",
        "severity",
        "confidence_score",
        "validation_verdict",
        "wiki_url",
        "page_slug",
        "author_handle",
        "clean_matched_token",
        "matched_snippet",
        "priority_tag",
        "reviewer_note",
    ],
    "llm_zero_noise": [
        "finding_id",
        "rule_id",
        "rule_name",
        "family",
        "technique_lane",
        "severity",
        "confidence_score",
        "validation_verdict",
        "score_breakdown",
        "semantic_status",
        "semantic_reason",
        "corpus_score",
        "corpus_summary",
        "protocol_verdict",
        "browser_verdict",
        "wiki_container_selector",
        "wiki_url",
        "wiki_engine",
        "page_url",
        "page_slug",
        "sequence_num",
        "author_handle",
        "revision_timestamp",
        "clean_matched_token",
        "focused_context_slice",
        "enclosing_envelope_or_post",
        "decoded_payloads",
        "formatted_decoded_layers",
        "screenshot_full_path",
        "priority_tag",
        "reviewer_note",
    ],
    "standard": [f["key"] for f in EXPORT_FIELD_CATALOG if f["default"]],
    "full": [f["key"] for f in EXPORT_FIELD_CATALOG],
}
_TEXT_TRUNCATE_KEYS = {
    "matched_snippet",
    "extracted_post_text",
    "cleaned_text",
    "raw_html",
    "handle_portrait",
    "focused_context_slice",
    "enclosing_envelope_or_post",
}
_HARD_CAP_KEYS = {"extracted_post_text", "cleaned_text", "raw_html"}
_SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}


def _as_finding_view(item: Any) -> dict[str, Any]:
    if isinstance(item, dict):
        return item
    page = getattr(item, "page", None)
    wiki = getattr(item, "wiki_target", None) or (getattr(page, "wiki_target", None) if page else None)
    rev = getattr(item, "revision", None)
    created_at = getattr(item, "created_at", None)
    return {
        "id": getattr(item, "id", None),
        "finding_fingerprint": getattr(item, "finding_fingerprint", ""),
        "wiki_target_id": getattr(item, "wiki_target_id", None),
        "wiki_url": wiki.candidate_url if wiki else "",
        "wiki_engine": wiki.wiki_engine if wiki else "unknown",
        "ai_verdict": wiki.ai_verdict if wiki else "unverified",
        "page_id": getattr(item, "page_id", None),
        "url": page.canonical_url if page else "",
        "page_slug": page.page_slug if page else "",
        "page_title": page.title if page else "",
        "revision_id": getattr(item, "revision_id", None),
        "sequence_num": rev.sequence_num if rev else None,
        "external_rev_id": rev.external_rev_id if rev else None,
        "author_handle": rev.author_handle if rev else None,
        "rule_id": item.rule_id,
        "rule_name": _RULE_NAME_MAP.get(item.rule_id, item.rule_id),
        "wiki_tier": _RULE_TIER_MAP.get(item.rule_id, ""),
        "family": item.family,
        "technique_lane": item.technique_lane,
        "severity": item.severity,
        "confidence_score": float(getattr(item, "confidence_score", 0.0)),
        "validation_verdict": getattr(item, "validation_verdict", "VERIFIED_TRUE_POSITIVE"),
        "score_breakdown": getattr(item, "score_breakdown_json", {}) or {},
        "semantic_status": getattr(item, "semantic_status", ""),
        "semantic_reason": getattr(item, "semantic_reason", ""),
        "corpus_score": float(getattr(item, "corpus_score", 0.0) or 0.0),
        "corpus_summary": getattr(item, "corpus_summary", ""),
        "clean_matched_token": getattr(item, "clean_matched_token", ""),
        "focused_context_slice": getattr(item, "focused_context_slice", ""),
        "enclosing_envelope_or_post": getattr(item, "enclosing_envelope_or_post", ""),
        "matched_snippet": getattr(item, "matched_snippet", ""),
        "evidence_metadata": getattr(item, "evidence_metadata_json", {}) or {},
        "created_at": created_at.isoformat() if created_at else None,
    }


def _is_rejected_finding(f: dict[str, Any]) -> bool:
    return str(f.get("validation_verdict") or "").upper() == "REJECTED_FALSE_POSITIVE"


def export_findings_jsonl(
    findings: Sequence[Any],
    *,
    include_metadata: bool = True,
    include_rejected: bool = False,
) -> str:
    """Serialize `WikiFinding` rows into newline-delimited JSON (JSONL)."""
    lines: list[str] = []
    for raw in findings:
        f = _as_finding_view(raw)
        if not include_rejected and _is_rejected_finding(f):
            continue
        rec: dict[str, Any] = {
            "id": f.get("id"),
            "finding_fingerprint": f.get("finding_fingerprint"),
            "wiki_target_id": f.get("wiki_target_id"),
            "wiki_url": f.get("wiki_url"),
            "wiki_engine": f.get("wiki_engine"),
            "ai_verdict": f.get("ai_verdict"),
            "page_id": f.get("page_id"),
            "url": f.get("url"),
            "page_slug": f.get("page_slug"),
            "revision_id": f.get("revision_id"),
            "external_rev_id": f.get("external_rev_id"),
            "author_handle": f.get("author_handle"),
            "rule_id": f.get("rule_id"),
            "rule_name": f.get("rule_name"),
            "wiki_tier": f.get("wiki_tier"),
            "family": f.get("family"),
            "technique_lane": f.get("technique_lane"),
            "severity": f.get("severity"),
            "confidence_score": f.get("confidence_score"),
            "validation_verdict": f.get("validation_verdict", "VERIFIED_TRUE_POSITIVE"),
            "score_breakdown": f.get("score_breakdown") or {},
            "semantic_status": f.get("semantic_status", ""),
            "semantic_reason": f.get("semantic_reason", ""),
            "corpus_score": f.get("corpus_score", 0.0),
            "corpus_summary": f.get("corpus_summary", ""),
            "clean_matched_token": f.get("clean_matched_token", ""),
            "focused_context_slice": f.get("focused_context_slice", ""),
            "enclosing_envelope_or_post": f.get("enclosing_envelope_or_post", ""),
            "matched_snippet": f.get("matched_snippet"),
            "created_at": f.get("created_at"),
        }
        if include_metadata:
            rec["evidence_metadata"] = f.get("evidence_metadata") or {}
        lines.append(json.dumps(rec, ensure_ascii=False))
    return ("\n".join(lines) + "\n") if lines else "\n"


def export_findings_sarif(
    findings: Sequence[Any],
    *,
    include_rejected: bool = False,
) -> dict[str, Any]:
    """Serialize `WikiFinding` rows into a SARIF v2.1.0 report document."""
    results: list[dict[str, Any]] = []
    for raw in findings:
        f = _as_finding_view(raw)
        if not include_rejected and _is_rejected_finding(f):
            continue
        sev = str(f.get("severity") or "medium").lower()
        results.append(
            {
                "ruleId": f.get("rule_id"),
                "level": "error" if sev in ("critical", "high") else ("warning" if sev == "medium" else "note"),
                "message": {"text": f"[{f.get('family')}] {str(f.get('matched_snippet') or '')[:400]}"},
                "properties": {
                    "wiki_url": f.get("wiki_url"),
                    "wiki_engine": f.get("wiki_engine"),
                    "ai_verdict": f.get("ai_verdict"),
                    "page_slug": f.get("page_slug"),
                    "author_handle": f.get("author_handle"),
                    "family": f.get("family"),
                    "technique_lane": f.get("technique_lane"),
                    "severity": sev,
                    "confidence_score": f.get("confidence_score"),
                    "validation_verdict": f.get("validation_verdict", "VERIFIED_TRUE_POSITIVE"),
                    "semantic_status": f.get("semantic_status", ""),
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(f.get("url") or f.get("wiki_url") or "unknown")}
                        }
                    }
                ],
            }
        )

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SentinalWikiSpider",
                        "version": __version__,
                        "informationUri": "http://127.0.0.1:8766",
                        "rules": [
                            {
                                "id": r.rule_id,
                                "name": r.name,
                                "shortDescription": {"text": r.description},
                            }
                            for r in SIGNATURE_RULES
                        ],
                    }
                },
                "results": results,
            }
        ],
    }


def export_findings_csv(
    findings: Sequence[Any],
    *,
    include_rejected: bool = False,
) -> str:
    """Serialize wiki findings into RFC 4180 CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "id",
            "wiki_target_id",
            "wiki_url",
            "wiki_engine",
            "ai_verdict",
            "page_slug",
            "url",
            "revision_id",
            "author_handle",
            "rule_id",
            "family",
            "technique_lane",
            "severity",
            "confidence_score",
            "validation_verdict",
            "semantic_status",
            "matched_snippet",
            "created_at",
        ]
    )
    for raw in findings:
        f = _as_finding_view(raw)
        if not include_rejected and _is_rejected_finding(f):
            continue
        writer.writerow(
            [
                f.get("id") or "",
                f.get("wiki_target_id") or "",
                f.get("wiki_url") or "",
                f.get("wiki_engine") or "",
                f.get("ai_verdict") or "",
                f.get("page_slug") or "",
                f.get("url") or "",
                f.get("revision_id") or "",
                f.get("author_handle") or "",
                f.get("rule_id") or "",
                f.get("family") or "",
                f.get("technique_lane") or "",
                f.get("severity") or "",
                f.get("confidence_score") or 0.0,
                f.get("validation_verdict") or "VERIFIED_TRUE_POSITIVE",
                f.get("semantic_status") or "",
                str(f.get("matched_snippet") or "").replace("\r\n", " ").replace("\n", " "),
                f.get("created_at") or "",
            ]
        )
    return buf.getvalue()


def render_wiki_html_report(
    overview: dict[str, Any],
    wikis: Sequence[dict[str, Any]],
    findings: Sequence[Any],
    *,
    handles: Sequence[dict[str, Any]] | None = None,
    generated_at: datetime | None = None,
    include_rejected: bool = False,
) -> str:
    """Render a static, self-contained, XSS-escaped HTML Two-Pass Wiki Forensic Report."""
    ts = (generated_at or datetime.now(UTC)).strftime("%Y-%m-%d %H:%M:%S UTC")
    counts = overview.get("counts") or {}
    verdict_counts = overview.get("verdict_breakdown") or {}
    norm_findings = [
        fv
        for f in findings
        for fv in (_as_finding_view(f),)
        if include_rejected or not _is_rejected_finding(fv)
    ]

    kpi_cards = "".join(
        f'<div class="kpi"><div class="kpi-val">{int(v)}</div><div class="kpi-label">{html.escape(k)}</div></div>'
        for k, v in (
            ("Confirmed Wikis (Pass 1)", counts.get("wikis_confirmed", 0)),
            ("Open-Write Wikis", counts.get("open_write_wikis", 0)),
            ("Confirmed AI Swarm", verdict_counts.get("confirmed_ai_swarm", 0)),
            ("Suspected AI", verdict_counts.get("suspected_ai_activity", 0)),
            ("Post-Disclosure Probes", verdict_counts.get("post_disclosure_probe", 0)),
            ("Clean Wikis", verdict_counts.get("clean_wiki", 0)),
            ("Requires Login", verdict_counts.get("requires_login", 0)),
            ("Bot Challenged", verdict_counts.get("bot_challenged", 0)),
            ("Wiki Pages Crawled", counts.get("pages_crawled", 0)),
            ("Revisions Analyzed", counts.get("revisions_analyzed", 0)),
            ("SIG_* Findings", counts.get("findings", len(norm_findings))),
        )
    )

    wiki_rows = "".join(
        f"<tr>"
        f"<td><b>{html.escape(str(w.get('candidate_url') or ''))}</b><br>"
        f"<span class='muted'>{html.escape(str(w.get('page_title') or ''))}</span></td>"
        f"<td><code>{html.escape(str(w.get('wiki_engine') or 'none'))}</code></td>"
        f"<td>{float(w.get('wiki_confidence_score') or 0.0):.2f}</td>"
        f"<td><span class='badge verdict-{html.escape(str(w.get('ai_verdict') or 'unverified'))}'>"
        f"{html.escape(str(w.get('ai_verdict') or 'unverified').upper())}</span> "
        f"({float(w.get('ai_activity_score') or 0.0):.2f})</td>"
        f"<td>{html.escape(str(w.get('dominant_population') or 'benign'))}</td>"
        f"<td>{int(w.get('pages_crawled_count') or 0)} pages / {int(w.get('revisions_analyzed_count') or 0)} revs / {int(w.get('findings_count') or 0)} hits</td>"
        f"</tr>"
        for w in wikis
    ) or '<tr><td colspan="6" class="muted">No wikis discovered yet.</td></tr>'

    finding_rows = "".join(
        f"<tr>"
        f"<td>#{f.get('id') or '-'}</td>"
        f"<td><code>{html.escape(str(f.get('rule_id') or ''))}</code></td>"
        f"<td>{html.escape(str(f.get('family') or ''))}</td>"
        f"<td><b>{html.escape(str(f.get('severity') or '').upper())}</b> ({float(f.get('confidence_score') or 0.0):.2f})</td>"
        f"<td>{html.escape(str(f.get('wiki_url') or ''))}<br><span class='muted'>{html.escape(str(f.get('page_slug') or ''))} · {html.escape(str(f.get('author_handle') or '-'))}</span></td>"
        f"<td><pre>{html.escape(str(f.get('matched_snippet') or '')[:320])}</pre></td>"
        f"</tr>"
        for f in norm_findings
    ) or '<tr><td colspan="6" class="muted">No SIG_* findings recorded.</td></tr>'

    handle_section = ""
    if handles:
        h_rows = "".join(
            f"<tr>"
            f"<td><b>{html.escape(str(h.get('handle') or ''))}</b></td>"
            f"<td>{html.escape(str(h.get('role_classification') or ''))}</td>"
            f"<td>{html.escape(str(h.get('dominant_population') or ''))}</td>"
            f"<td>{int(h.get('total_revisions') or 0)}</td>"
            f"<td>{html.escape(str(h.get('validated_portrait_md') or '')[:220])}</td>"
            f"</tr>"
            for h in handles
        )
        handle_section = (
            f"<h2>Wiki Agent Handle Profiles ({len(handles)})</h2>"
            "<table><thead><tr><th>Handle</th><th>Role</th><th>Population</th><th>Revisions</th><th>Portrait</th></tr></thead>"
            f"<tbody>{h_rows}</tbody></table>"
        )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SentinalWikiSpider — Forensic Wiki Intelligence Report</title>
<style>
  body {{ background:#0b0e14; color:#e6edf3; font-family:system-ui,-apple-system,sans-serif; padding:24px; margin:0; line-height:1.45; }}
  h1 {{ margin:0 0 6px; font-size:22px; color:#38bdf8; }}
  h2 {{ margin:24px 0 10px; font-size:15px; color:#e6edf3; border-bottom:1px solid #232d42; padding-bottom:6px; }}
  .meta {{ color:#8b9bb4; font-size:12px; margin-bottom:16px; }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(140px,1fr)); gap:10px; margin-bottom:16px; }}
  .kpi {{ background:#111621; border:1px solid #232d42; border-radius:8px; padding:10px 12px; }}
  .kpi-val {{ font-size:20px; font-weight:700; color:#38bdf8; }}
  .kpi-label {{ font-size:11px; color:#8b9bb4; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:12px; background:#161d2b; border:1px solid #31405e; font-size:11px; }}
  .verdict-confirmed_ai_swarm {{ border-color:#ef4444; color:#fca5a5; background:rgba(239,68,68,0.14); }}
  .verdict-suspected_ai_activity {{ border-color:#f59e0b; color:#fcd34d; background:rgba(245,158,11,0.14); }}
  .verdict-post_disclosure_probe {{ border-color:#0ea5e9; color:#bae6fd; background:rgba(14,165,233,0.14); }}
  .verdict-requires_login {{ border-color:#38bdf8; color:#7dd3fc; background:rgba(56,189,248,0.14); }}
  .verdict-bot_challenged {{ border-color:#a855f7; color:#d8b4fe; background:rgba(168,85,247,0.14); }}
  .verdict-clean_wiki {{ border-color:#22c55e; color:#86efac; background:rgba(34,197,94,0.14); }}
  table {{ width:100%; border-collapse:collapse; margin-top:8px; font-size:12.5px; background:#111621; }}
  th, td {{ border:1px solid #232d42; padding:7px 9px; text-align:left; vertical-align:top; }}
  th {{ background:#161d2b; color:#38bdf8; font-size:11.5px; text-transform:uppercase; }}
  code {{ color:#f59e0b; font-family:Consolas,monospace; }}
  pre {{ margin:0; white-space:pre-wrap; font-size:11px; font-family:Consolas,monospace; }}
  .muted {{ color:#8b9bb4; font-size:11px; }}
</style>
</head>
<body>
  <h1>SentinalWikiSpider — Two-Pass AI Wiki Forensic Report</h1>
  <div class="meta">Generated {html.escape(ts)} · {len(wikis)} wiki(s) · {len(norm_findings)} finding(s)</div>
  <div class="kpis">{kpi_cards}</div>
  <h2>Discovered Wikis &amp; Pass 2 AI Verdicts</h2>
  <table>
    <thead><tr><th>Wiki Endpoint</th><th>Engine</th><th>Pass 1 Score</th><th>Pass 2 Verdict</th><th>Population</th><th>Crawl Metrics</th></tr></thead>
    <tbody>{wiki_rows}</tbody>
  </table>
  {handle_section}
  <h2>Detected AI Activity Findings ({len(norm_findings)})</h2>
  <table>
    <thead><tr><th>ID</th><th>Rule ID</th><th>Family</th><th>Severity</th><th>Wiki / Page / Handle</th><th>Matched Snippet (Redacted)</th></tr></thead>
    <tbody>{finding_rows}</tbody>
  </table>
</body>
</html>"""


def normalize_export_fields(fields: Sequence[str] | None) -> list[str]:
    """Validate and deduplicate requested export field keys while preserving order."""
    if fields:
        cleaned = [k for k in dict.fromkeys(str(f).strip() for f in fields) if k in _FIELD_META_BY_KEY]
        if cleaned:
            return cleaned
    return list(EXPORT_PRESETS["standard"])


def _truncate_text(val: str, max_chars: int) -> str:
    if max_chars > 0 and len(val) > max_chars:
        return val[:max_chars] + "... [truncated]"
    return val


def _sanitize_decoded_payloads_for_export(
    val: Any,
    snippet_max_chars: int = 0,
) -> Any:
    """Strip full-page `url_unquote_dN`-only echo entries and cap oversized decoded texts."""
    if not isinstance(val, list):
        return val
    cap = snippet_max_chars if snippet_max_chars > 0 else _HARD_FIELD_CAP_BYTES
    cleaned: list[Any] = []
    for dp in val:
        if not isinstance(dp, dict):
            cleaned.append(dp)
            continue
        chain = str(dp.get("transform_chain") or "")
        dec_txt = str(dp.get("decoded_text_redacted") or "")
        if is_url_unquote_only_chain(chain) and len(dec_txt) > 1024:
            continue
        cleaned.append(
            {
                **dp,
                "decoded_text_redacted": _truncate_text(dec_txt, cap),
            }
        )
    return cleaned


def _project_curated_record(
    rec: dict[str, Any],
    selected_fields: list[str],
    snippet_max_chars: int = 0,
) -> dict[str, Any]:
    """Project a rich curated-result dict to the user's selected ordered fields with zero-noise caps."""
    projected: dict[str, Any] = {}
    for key in selected_fields:
        val = rec.get(key)
        if key in _TEXT_TRUNCATE_KEYS and isinstance(val, str):
            effective_cap = snippet_max_chars
            if key in _HARD_CAP_KEYS:
                effective_cap = (
                    min(snippet_max_chars, _HARD_FIELD_CAP_BYTES)
                    if snippet_max_chars > 0
                    else _HARD_FIELD_CAP_BYTES
                )
            val = _truncate_text(val, effective_cap)
        elif key == "decoded_payloads":
            val = _sanitize_decoded_payloads_for_export(val, snippet_max_chars)
        projected[key] = val
    return projected


def _sort_curated_records(records: Sequence[dict[str, Any]], sort_by: str) -> list[dict[str, Any]]:
    items = list(records)
    mode = (sort_by or "added_desc").lower().strip()
    if mode == "added_asc":
        items.sort(key=lambda r: (str(r.get("added_at") or ""), int(r.get("finding_id") or 0)))
    elif mode == "severity":
        items.sort(
            key=lambda r: (
                -_SEVERITY_RANK.get(str(r.get("severity") or "").lower(), 0),
                -float(r.get("confidence_score") or 0.0),
                int(r.get("finding_id") or 0),
            )
        )
    elif mode == "confidence":
        items.sort(
            key=lambda r: (-float(r.get("confidence_score") or 0.0), int(r.get("finding_id") or 0))
        )
    elif mode == "rule_id":
        items.sort(key=lambda r: (str(r.get("rule_id") or ""), int(r.get("finding_id") or 0)))
    elif mode == "wiki_url":
        items.sort(key=lambda r: (str(r.get("wiki_url") or ""), str(r.get("page_slug") or ""), int(r.get("finding_id") or 0)))
    else:  # added_desc
        items.sort(
            key=lambda r: (str(r.get("added_at") or ""), int(r.get("finding_id") or 0)),
            reverse=True,
        )
    return items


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


def wiki_export_slug(wiki_url: str, wiki_id: int | None = None) -> str:
    """Create a filesystem-safe slug for a wiki target URL (e.g. `theglowupnutrition_com_pmwiki_php`)."""
    sp = urlsplit(str(wiki_url or "").strip())
    raw = f"{sp.netloc}{sp.path}" if sp.netloc else str(wiki_url or "wiki")
    slug = re.sub(r"[^A-Za-z0-9]+", "_", raw).strip("_").lower()
    if not slug:
        slug = f"wiki_{wiki_id or 'unknown'}"
    slug = slug[:80].rstrip("_.")
    stem = slug.split(".", 1)[0].rstrip(" ").upper()
    if not slug or stem in _WINDOWS_RESERVED_SLUGS or PureWindowsPath(slug).is_reserved():
        slug = f"wiki_{slug or (wiki_id or 'unknown')}"[:80].rstrip("_.")
    return slug or "wiki"


def _group_curated_pairs(
    raw_sorted: Sequence[dict[str, Any]],
    projected: Sequence[dict[str, Any]],
    group_by: str,
) -> list[tuple[str, list[tuple[dict[str, Any], dict[str, Any]]]]]:
    paired = list(zip(raw_sorted, projected, strict=True))
    mode = (group_by or "none").lower().strip()
    if mode == "none":
        return [("", paired)]
    grouped: dict[str, list[tuple[dict[str, Any], dict[str, Any]]]] = {}
    for raw, proj in paired:
        if mode == "wiki":
            gkey = str(raw.get("wiki_url") or raw.get("hostname") or "Unknown Wiki")
        elif mode == "rule":
            gkey = str(raw.get("rule_id") or "Unknown Rule")
        elif mode == "severity":
            gkey = str(raw.get("severity") or "medium").upper()
        else:
            gkey = "Curated Findings"
        grouped.setdefault(gkey, []).append((raw, proj))
    return list(grouped.items())


def _format_cell_text(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (dict, list)):
        return json.dumps(val, ensure_ascii=False)
    return str(val)


def _render_custom_csv(projected: Sequence[dict[str, Any]], selected_fields: list[str]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(selected_fields)
    for row in projected:
        writer.writerow([_format_cell_text(row.get(k)) for k in selected_fields])
    return buf.getvalue()


def _render_custom_markdown(
    raw_sorted: Sequence[dict[str, Any]],
    projected: Sequence[dict[str, Any]],
    selected_fields: list[str],
    *,
    report_title: str,
    analyst_name: str,
    report_notes: str,
    group_by: str,
    ts: str,
) -> str:
    lines: list[str] = [f"# {report_title}", ""]
    meta_parts = [f"Generated: {ts}", f"Results: {len(projected)}", f"Fields: {len(selected_fields)}"]
    if analyst_name:
        meta_parts.append(f"Analyst: {analyst_name}")
    lines.append(" | ".join(meta_parts))
    lines.append("")
    if report_notes:
        lines.extend(["## Notes", "", report_notes.strip(), ""])

    groups = _group_curated_pairs(raw_sorted, projected, group_by)
    long_keys = {
        "matched_snippet",
        "extracted_post_text",
        "cleaned_text",
        "raw_html",
        "evidence_metadata",
        "decoded_payloads",
        "formatted_decoded_layers",
        "handle_portrait",
        "focused_context_slice",
        "enclosing_envelope_or_post",
    }
    for g_label, entries in groups:
        if g_label:
            lines.extend([f"## {g_label} ({len(entries)})", ""])
            if (group_by or "none").lower().strip() == "wiki" and entries:
                first_raw = entries[0][0]
                wiki_meta = [
                    f"Engine: `{first_raw.get('wiki_engine') or 'unknown'}`",
                    f"AI Verdict: `{first_raw.get('ai_verdict') or 'unverified'}`",
                    f"IP: `{first_raw.get('ip_address') or '-'}`",
                ]
                if first_raw.get("wiki_title"):
                    wiki_meta.insert(0, f"Title: {first_raw.get('wiki_title')}")
                lines.extend([" | ".join(wiki_meta), ""])
        for idx, (raw, proj) in enumerate(entries, 1):
            heading = str(raw.get("rule_id") or f"Finding #{idx}")
            sub = str(raw.get("wiki_url") or "")
            lines.append(f"### {idx}. {heading}" + (f" — `{sub}`" if sub else ""))
            lines.append("")
            for key in selected_fields:
                lbl = _FIELD_META_BY_KEY.get(key, {}).get("label", key)
                val = proj.get(key)
                if val is None or val == "" or val == []:
                    continue
                if key in long_keys:
                    pretty = json.dumps(val, indent=2, ensure_ascii=False) if isinstance(val, (dict, list)) else str(val)
                    lang = "json" if isinstance(val, (dict, list)) else ("markdown" if key == "handle_portrait" else "text")
                    lines.extend([f"**{lbl} (`{key}`):**", "", f"```{lang}", pretty, "```", ""])
                else:
                    lines.append(f"- **{lbl}** (`{key}`): `{_format_cell_text(val)}`")
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _render_custom_html(
    raw_sorted: Sequence[dict[str, Any]],
    projected: Sequence[dict[str, Any]],
    selected_fields: list[str],
    *,
    report_title: str,
    analyst_name: str,
    report_notes: str,
    group_by: str,
    ts: str,
) -> str:
    notes_html = (
        f'<div class="notes"><strong>Notes:</strong> {html.escape(report_notes)}</div>'
        if report_notes
        else ""
    )
    analyst_html = f" · Analyst: <strong>{html.escape(analyst_name)}</strong>" if analyst_name else ""
    headers_html = "".join(
        f"<th>{html.escape(_FIELD_META_BY_KEY.get(k, {}).get('label', k))}</th>"
        for k in selected_fields
    )

    groups = _group_curated_pairs(raw_sorted, projected, group_by)
    sections: list[str] = []
    for g_label, entries in groups:
        rows = [proj for _raw, proj in entries]
        heading = f"<h2>{html.escape(g_label)} ({len(rows)})</h2>" if g_label else ""
        if g_label and (group_by or "none").lower().strip() == "wiki" and entries:
            first_raw = entries[0][0]
            sub_parts = [
                f"Engine: {first_raw.get('wiki_engine') or 'unknown'}",
                f"AI Verdict: {first_raw.get('ai_verdict') or 'unverified'}",
                f"IP: {first_raw.get('ip_address') or '-'}",
            ]
            if first_raw.get("wiki_title"):
                sub_parts.insert(0, str(first_raw.get("wiki_title")))
            heading += f'<div class="meta">{html.escape(" · ".join(sub_parts))}</div>'
        body_rows = "".join(
            "<tr>"
            + "".join(
                f"<td><pre>{html.escape(_format_cell_text(row.get(k)))}</pre></td>"
                if isinstance(row.get(k), (dict, list)) or "\n" in str(row.get(k) or "") or len(str(row.get(k) or "")) > 90
                else f"<td>{html.escape(_format_cell_text(row.get(k)))}</td>"
                for k in selected_fields
            )
            + "</tr>"
            for row in rows
        ) or f'<tr><td colspan="{max(1, len(selected_fields))}" class="muted">No curated findings exported.</td></tr>'
        sections.append(
            f"{heading}<table><thead><tr>{headers_html}</tr></thead><tbody>{body_rows}</tbody></table>"
        )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{html.escape(report_title)}</title>
<style>
  body {{ background:#0b0e14; color:#e6edf3; font-family:system-ui,-apple-system,sans-serif; padding:24px; margin:0; line-height:1.45; }}
  h1 {{ margin:0 0 6px; font-size:22px; color:#38bdf8; }}
  h2 {{ margin:22px 0 8px; font-size:15px; color:#e6edf3; border-bottom:1px solid #232d42; padding-bottom:5px; }}
  .meta {{ color:#8b9bb4; font-size:12px; margin-bottom:14px; }}
  .notes {{ background:#111621; border:1px solid #232d42; border-radius:8px; padding:10px 12px; margin-bottom:14px; font-size:13px; }}
  table {{ width:100%; border-collapse:collapse; margin-top:8px; font-size:12px; background:#111621; }}
  th, td {{ border:1px solid #232d42; padding:7px 9px; text-align:left; vertical-align:top; }}
  th {{ background:#161d2b; color:#38bdf8; font-size:11px; text-transform:uppercase; }}
  pre {{ margin:0; white-space:pre-wrap; word-break:break-word; font-size:11px; font-family:Consolas,monospace; max-width:520px; }}
  .muted {{ color:#8b9bb4; }}
</style>
</head>
<body>
  <h1>{html.escape(report_title)}</h1>
  <div class="meta">Generated {html.escape(ts)}{analyst_html} · {len(projected)} finding(s) · {len(selected_fields)} field(s)</div>
  {notes_html}
  {"".join(sections)}
</body>
</html>"""


def build_customized_export(
    records: Sequence[dict[str, Any]],
    *,
    fmt: str = "json",
    fields: Sequence[str] | None = None,
    report_title: str = "SentinalWikiSpider — Curated Forensic Results",
    analyst_name: str = "",
    report_notes: str = "",
    sort_by: str = "added_desc",
    group_by: str = "none",
    snippet_max_chars: int = 0,
    include_rejected: bool = False,
    generated_at: datetime | None = None,
) -> tuple[str, str, str]:
    """Build a customized zero-noise export payload returning `(content_text, media_type, extension)`."""
    norm_fmt = (fmt or "json").lower().strip()
    selected_fields = normalize_export_fields(fields)
    filtered_records = (
        list(records)
        if include_rejected
        else [
            r
            for r in records
            if str(r.get("validation_verdict") or "") != "REJECTED_FALSE_POSITIVE"
        ]
    )
    sorted_raw = _sort_curated_records(filtered_records, sort_by)
    projected = [_project_curated_record(r, selected_fields, snippet_max_chars) for r in sorted_raw]
    ts = (generated_at or datetime.now(UTC)).strftime("%Y-%m-%d %H:%M:%S UTC")

    if norm_fmt == "json":
        doc: dict[str, Any] = {
            "report_title": report_title,
            "analyst": analyst_name,
            "notes": report_notes,
            "generated_at": (generated_at or datetime.now(UTC)).isoformat(),
            "tool": "SentinalWikiSpider",
            "version": __version__,
            "total_results": len(projected),
            "selected_fields": selected_fields,
        }
        if (group_by or "none") != "none":
            grouped_pairs = _group_curated_pairs(sorted_raw, projected, group_by)
            doc["grouped_by"] = group_by
            if group_by == "wiki":
                doc["wiki_summaries"] = {
                    g_label: {
                        "wiki_target_id": entries[0][0].get("wiki_target_id"),
                        "wiki_title": entries[0][0].get("wiki_title"),
                        "wiki_engine": entries[0][0].get("wiki_engine"),
                        "ai_verdict": entries[0][0].get("ai_verdict"),
                        "ip_address": entries[0][0].get("ip_address"),
                        "count": len(entries),
                    }
                    for g_label, entries in grouped_pairs
                    if entries
                }
            doc["grouped_results"] = {
                g_label: [proj for _raw, proj in entries]
                for g_label, entries in grouped_pairs
            }
        else:
            doc["results"] = projected
        return json.dumps(doc, indent=2, ensure_ascii=False), "application/json", "json"

    if norm_fmt == "jsonl":
        lines = [json.dumps(row, ensure_ascii=False) for row in projected]
        body = ("\n".join(lines) + "\n") if lines else ""
        return body, "application/x-ndjson", "jsonl"

    if norm_fmt == "csv":
        return _render_custom_csv(projected, selected_fields), "text/csv", "csv"

    if norm_fmt in ("markdown", "md"):
        md = _render_custom_markdown(
            sorted_raw,
            projected,
            selected_fields,
            report_title=report_title,
            analyst_name=analyst_name,
            report_notes=report_notes,
            group_by=group_by,
            ts=ts,
        )
        return md, "text/markdown", "md"

    if norm_fmt == "html":
        doc_html = _render_custom_html(
            sorted_raw,
            projected,
            selected_fields,
            report_title=report_title,
            analyst_name=analyst_name,
            report_notes=report_notes,
            group_by=group_by,
            ts=ts,
        )
        return doc_html, "text/html", "html"

    if norm_fmt == "sarif":
        sarif_results: list[dict[str, Any]] = []
        for raw, proj in zip(sorted_raw, projected, strict=True):
            sev = str(raw.get("severity") or "medium").lower()
            sarif_results.append(
                {
                    "ruleId": str(raw.get("rule_id") or "SIG_UNKNOWN"),
                    "level": "error" if sev in ("critical", "high") else ("warning" if sev == "medium" else "note"),
                    "message": {
                        "text": f"[{raw.get('family') or ''}] {_truncate_text(str(raw.get('matched_snippet') or ''), snippet_max_chars or 400)}"
                    },
                    "properties": proj,
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {
                                    "uri": str(raw.get("page_url") or raw.get("wiki_url") or "unknown")
                                }
                            }
                        }
                    ],
                }
            )
        sarif_doc = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "SentinalWikiSpider",
                            "version": __version__,
                            "informationUri": "http://127.0.0.1:8766",
                            "rules": [
                                {
                                    "id": r.rule_id,
                                    "name": r.name,
                                    "shortDescription": {"text": r.description},
                                }
                                for r in SIGNATURE_RULES
                            ],
                        }
                    },
                    "properties": {
                        "report_title": report_title,
                        "analyst": analyst_name,
                        "notes": report_notes,
                        "selected_fields": selected_fields,
                    },
                    "results": sarif_results,
                }
            ],
        }
        return json.dumps(sarif_doc, indent=2, ensure_ascii=False), "application/sarif+json", "sarif"

    raise ValueError(f"Unsupported export format: {fmt}")
