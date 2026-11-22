"""Stage 6 Progressive-Disclosure Filesystem Evidence Vault Compiler & Batch Export Validator."""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path, PureWindowsPath
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from sentinal_wiki_spider.config import settings
from sentinal_wiki_spider.crawler.cdp_instrumentation import extract_forms_from_html
from sentinal_wiki_spider.crawler.selenium_browser import (
    BrowserBackend,
    create_browser_pool,
    verify_page_offline_dom,
)
from sentinal_wiki_spider.db.models import (
    CuratedResultItem,
    WikiFinding,
    WikiPage,
    WikiRevision,
    WikiTarget,
)
from sentinal_wiki_spider.forensics.corpus_correlator import get_cached_correlator
from sentinal_wiki_spider.forensics.export_ingestor import (
    IngestStats,
    load_exports_with_stats,
    make_target_slug,
    normalize_findings_hierarchy,
)
from sentinal_wiki_spider.forensics.llm_prompt_generator import (
    render_adjudicate_greyzone_prompt,
    render_incident_attribution_prompt,
    render_investigation_brief,
    render_system_prompt_investigator,
)
from sentinal_wiki_spider.forensics.noise_gates import run_stage1_noise_gates
from sentinal_wiki_spider.forensics.noise_stripper import (
    compute_net_new_diff,
    extract_clean_evidence_for_finding,
    strip_boilerplate,
)
from sentinal_wiki_spider.forensics.payload_formatter import format_carrier_chain
from sentinal_wiki_spider.forensics.scoring import (
    TIER_D_SANDBOX_RULES,
    classify_verdict,
    compute_composite_score,
    compute_cooccurrence_bonus,
)
from sentinal_wiki_spider.forensics.sig_verifiers import (
    ALL_RULE_SPECS,
    RULE_SPEC_BY_ID,
    VerificationContext,
    unwrap_carrier_layers,
    verify_finding_semantics,
)
from sentinal_wiki_spider.validation_models import (
    AppFingerprintMatch,
    BrowserDOMVerdict,
    BrowserVerificationResult,
    CDPNetworkSummary,
    CompositeScoreBreakdown,
    CorpusCorrelationMatch,
    DecodedPayloadRecord,
    ExportedFindingRecord,
    GateDecision,
    HostCluster,
    NormalizedFinding,
    NormalizedPage,
    NormalizedRevision,
    NormalizedTarget,
    ProtocolVerdict,
    ProtocolVerificationResult,
    RuntimeTelemetry,
    SigVerificationResult,
    ValidationRunResult,
    ValidationRunSummary,
    ValidationVerdict,
)

_POSITIVE_VERDICTS = {
    ValidationVerdict.VERIFIED_TRUE_POSITIVE,
    ValidationVerdict.CORROBORATED_SUSPICIOUS,
}
_ACTIVE_VERDICTS = _POSITIVE_VERDICTS | {ValidationVerdict.NEEDS_LLM_REVIEW}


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


def _safe_slug(raw: str, fallback: str = "item", max_len: int = 64) -> str:
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", (raw or "").strip()).strip("_.")
    s = s[:max_len].rstrip("_.") or fallback
    stem = s.split(".", 1)[0].rstrip(" ").upper()
    if stem in _WINDOWS_RESERVED_SLUGS or PureWindowsPath(s).is_reserved():
        s = f"{fallback}_{s}"[:max_len].rstrip("_.") or fallback
    return s


def _rel_posix(from_dir: Path, target_path: Path) -> str:
    try:
        rel = os.path.relpath(target_path.resolve(), from_dir.resolve())
        return Path(rel).as_posix()
    except ValueError:
        return target_path.resolve().as_uri()


def _write_text(path: Path, content: str) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = content.encode("utf-8")
    path.write_bytes(data)
    return len(data)


def _write_json(path: Path, obj: Any) -> int:
    return _write_text(path, json.dumps(obj, indent=2, ensure_ascii=False) + "\n")


def _write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _copy_if_file(src_path: str | None, dst_path: Path) -> Path | None:
    if not src_path:
        return None
    p = Path(src_path)
    if p.is_file():
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, dst_path)
        return dst_path
    return None


def _finding_dir_name(f: NormalizedFinding) -> str:
    fid = f.raw.finding_id if f.raw.finding_id is not None else _safe_slug(f.uid, "f")
    return f"{fid}_{_safe_slug(f.raw.rule_id, 'SIG', 48)}"


def _revision_filename(rev: NormalizedRevision) -> str:
    rid = rev.revision_id if rev.revision_id is not None else _safe_slug(rev.revision_key, "r", 20)
    return f"rev_{rev.sequence_num}_{rid}.md"


def _page_dir_name(page: NormalizedPage, idx: int) -> str:
    base = page.page_slug or (f"page_{page.page_id}" if page.page_id is not None else f"page_{idx}")
    return _safe_slug(base, f"page_{idx}", 56)


def _compact_finding_json(
    f: NormalizedFinding,
    target: NormalizedTarget,
    page: NormalizedPage,
    rev: NormalizedRevision,
    *,
    card_relpath: str,
    rev_relpath: str,
) -> dict[str, Any]:
    sb = f.score_breakdown
    spec = RULE_SPEC_BY_ID.get(f.raw.rule_id)
    return {
        "uid": f.uid,
        "finding_id": f.raw.finding_id,
        "rule_id": f.raw.rule_id,
        "rule_name": spec.name if spec else f.raw.rule_name,
        "wiki_tier": spec.wiki_tier if spec else f.raw.wiki_tier,
        "family": spec.family if spec else f.raw.family,
        "technique_lane": spec.technique_lane if spec else f.raw.technique_lane,
        "severity": spec.severity if spec else f.raw.severity,
        "verdict": f.verdict.value,
        "final_score": sb.final_score if sb else 0.0,
        "scores": {
            "g_hard": sb.g_hard,
            "s_struct": sb.s_struct,
            "s_proto": sb.s_proto,
            "s_browser": sb.s_browser,
            "s_sig": sb.s_sig,
            "s_corpus": sb.s_corpus,
            "b_cooccur": sb.b_cooccur,
        }
        if sb
        else {},
        "target_slug": target.target_slug,
        "wiki_url": target.wiki_url,
        "wiki_engine": target.wiki_engine,
        "page_url": page.page_url,
        "page_slug": page.page_slug,
        "revision_seq": rev.sequence_num,
        "revision_timestamp": rev.revision_timestamp,
        "author_handle": f.sanitized_author_handle,
        "matched_token": f.clean_matched_token,
        "focused_context_slice": f.focused_context_slice,
        "semantic_status": f.sig_result.status if f.sig_result else "",
        "semantic_reason": f.sig_result.reason if f.sig_result else "",
        "extracted_artifacts": f.sig_result.extracted_artifacts if f.sig_result else {},
        "corpus_summary": f.corpus_match.summary,
        "collapsed_duplicate_count": len(f.collapsed_duplicate_uids),
        "finding_card_path": card_relpath,
        "revision_doc_path": rev_relpath,
    }


def _render_finding_card(
    f: NormalizedFinding,
    target: NormalizedTarget,
    page: NormalizedPage,
    rev: NormalizedRevision,
    *,
    card_dir: Path,
    sigs_dir: Path,
    target_dossier_path: Path,
    page_timeline_path: Path,
    rev_doc_path: Path,
    page_screenshot_path: Path | None,
    handle_doc_path: Path | None,
    cooccurring_cards: list[tuple[NormalizedFinding, Path]],
    decoded_layer_files: list[tuple[dict[str, Any], Path]],
) -> str:
    spec = RULE_SPEC_BY_ID.get(f.raw.rule_id)
    sb = f.score_breakdown
    score_val = sb.final_score if sb else 0.0
    fid_label = f"#{f.raw.finding_id}" if f.raw.finding_id is not None else f.uid

    sig_doc_path = sigs_dir / f"{f.raw.rule_id}.md"
    if not sig_doc_path.is_file():
        sig_doc_path = sigs_dir / "README.md"
    sig_rel = _rel_posix(card_dir, sig_doc_path)
    dossier_rel = _rel_posix(card_dir, target_dossier_path)
    timeline_rel = _rel_posix(card_dir, page_timeline_path)
    rev_rel = _rel_posix(card_dir, rev_doc_path)

    proto_verdict = (
        target.protocol_result.verdict.value if target.protocol_result else "SKIPPED_OFFLINE_MODE"
    )
    handle_md = (
        f"[`{f.sanitized_author_handle}`]({_rel_posix(card_dir, handle_doc_path)})"
        if handle_doc_path is not None
        else f"`{f.sanitized_author_handle}`"
    )
    cohort_str = f" (Cohort: `{f.raw.handle_cohort_tag}`)" if f.raw.handle_cohort_tag else ""
    role_str = f" · Role: `{f.raw.handle_role}`" if f.raw.handle_role else ""
    drift_str = f"{rev.clock_drift_hours:.1f}h" if rev.clock_drift_hours is not None else "None"

    stage1_status = "REJECTED" if f.hard_rejected else "PASSED"
    stage1_summary = (
        f"Hard-rejected: {', '.join(f.hard_rejection_codes)}"
        if f.hard_rejected
        else f"Passed G1..G7 (`{page.page_kind}`, sanitized handle `{f.sanitized_author_handle}`)."
    )
    stage2_summary = (
        f"{proto_verdict}; markers={target.protocol_result.engine_markers_found[:3]}"
        if target.protocol_result
        else "Offline mode baseline."
    )
    browser_verdict = f.browser_result.verdict.value if f.browser_result else "SKIPPED"
    shot_link = (
        f" ([screenshot]({_rel_posix(card_dir, page_screenshot_path)}))"
        if page_screenshot_path and page_screenshot_path.is_file()
        else ""
    )
    stage3_summary = (
        f"Engine `{f.browser_result.browser_engine}`; container `{f.browser_result.wiki_container_selector or 'none'}`{shot_link}."
        if f.browser_result
        else "DOM verification skipped."
    )
    stage4_status = f.sig_result.status if f.sig_result else "SKIPPED"
    stage4_summary = f.sig_result.reason if f.sig_result else "Not evaluated."
    stage5_status = "CORPUS_CORROBORATED" if f.corpus_match.corpus_score >= 0.6 else "NOVEL_SURFACE"
    stage5_summary = f.corpus_match.summary or "No corpus overlap."

    evidence_text = f.enclosing_envelope_or_post or f.focused_context_slice or f.clean_matched_token or "(no isolated prose)"

    lines = [
        f"# Finding {fid_label} — `{f.raw.rule_id}` (`{f.verdict.value}` · Score: `{score_val:.2f}`)",
        "",
        f"- **Validation Verdict**: `{f.verdict.value}` (`{score_val:.2f}` / `1.00`)",
        f"- **Rule Specification**: [`{sig_doc_path.name}`]({sig_rel}) (`{spec.wiki_tier if spec else f.raw.wiki_tier}` · `{spec.family if spec else f.raw.family}` · Lane: `{spec.technique_lane if spec else f.raw.technique_lane}`)",
        f"- **Target Wiki**: [`{target.wiki_url}`]({dossier_rel}) (`{target.wiki_engine}` · Protocol Verified: `{proto_verdict}`)",
        f"- **Page & Revision**: [`{page.page_slug or page.page_url}`]({timeline_rel}) · [`rev_{rev.sequence_num}`]({rev_rel})",
        f"- **Author Handle**: {handle_md}{cohort_str}{role_str}",
        f"- **Revision Timestamp**: `{rev.revision_timestamp or 'unknown'}` (Task Clock Drift: `{drift_str}`)",
        "",
        "## 1. Multi-Technique Verification Breakdown",
        "",
        "| Verification Layer | Score | Status | Evidence Summary |",
        "| :--- | :---: | :---: | :--- |",
        f"| **Stage 1: Pre-Filter Gates** | `{sb.s_struct if sb else 0.0:.2f}` | `{stage1_status}` | {stage1_summary} |",
        f"| **Stage 2: Protocol Verifier** | `{sb.s_proto if sb else 0.0:.2f}` | `{proto_verdict}` | {stage2_summary} |",
        f"| **Stage 3: Selenium + CDP DOM** | `{sb.s_browser if sb else 0.0:.2f}` | `{browser_verdict}` | {stage3_summary} |",
        f"| **Stage 4: Signature Semantics** | `{sb.s_sig if sb else 0.0:.2f}` | `{stage4_status}` | {stage4_summary} |",
        f"| **Stage 5: Corpus Correlation** | `{sb.s_corpus if sb else 0.0:.2f}` | `{stage5_status}` | {stage5_summary} |",
        "",
        "## 2. Clean Isolated Evidence (Zero Boilerplate)",
        "",
        "```text",
        evidence_text.replace("```", "'''"),
        "```",
        "",
        "- **Exact Slice File**: [clean_evidence.txt](./clean_evidence.txt) · **Compact JSON**: [finding.json](./finding.json)",
    ]

    if f.sig_result and f.sig_result.extracted_artifacts:
        lines.extend(
            [
                "",
                "## 3. Extracted Structured Artifacts",
                "",
                "```json",
                json.dumps(f.sig_result.extracted_artifacts, indent=2, ensure_ascii=False),
                "```",
            ]
        )

    if decoded_layer_files:
        lines.extend(["", "## 4. Decoded Carrier Chain", ""])
        for layer_meta, layer_path in decoded_layer_files:
            rel_l = _rel_posix(card_dir, layer_path)
            urls = layer_meta.get("extracted_urls") or []
            url_note = f" — extracted URLs: `{', '.join(urls[:3])}`" if urls else ""
            lines.append(
                f"- Layer {layer_meta['layer_index']} (`{layer_meta['transform_chain']}`): [`{layer_path.name}`]({rel_l}){url_note}"
            )

    if cooccurring_cards:
        lines.extend(["", "## 5. Co-Occurring Findings on Same Revision", ""])
        for other_f, other_path in cooccurring_cards:
            rel_o = _rel_posix(card_dir, other_path)
            lines.append(
                f"- [`{other_f.raw.rule_id}`]({rel_o}) (`{other_f.verdict.value}`, token: `{other_f.clean_matched_token[:80]}`)"
            )

    lines.append("")
    return "\n".join(lines)


def _render_rejected_target_card(
    target: NormalizedTarget,
    *,
    card_path: Path,
    screenshot_path: Path | None,
) -> str:
    all_f = target.all_findings
    rule_counts: dict[str, int] = {}
    gate_counts: dict[str, int] = {}
    for f in all_f:
        rule_counts[f.raw.rule_id] = rule_counts.get(f.raw.rule_id, 0) + 1
        for gd in f.gate_decisions:
            if not gd.passed:
                gate_counts[gd.gate_id] = gate_counts.get(gd.gate_id, 0) + 1

    app_desc = (
        ", ".join(
            f"**{a.app_name}" + (f" {a.version}" if a.version else "") + f"** (`{a.app_category}`, conf `{a.confidence:.2f}`)"
            for a in target.app_fingerprints
        )
        if target.app_fingerprints
        else "No specific non-wiki app fingerprint matched; all findings failed semantic verification."
    )
    proto_line = (
        f"`{target.protocol_result.verdict.value}` (score `{target.protocol_result.protocol_score:.2f}`)"
        if target.protocol_result
        else "`SKIPPED_OFFLINE_MODE`"
    )

    lines = [
        f"# Target Rejection Proof — `{target.target_slug}`",
        "",
        f"- **Reported Wiki URL**: `{target.wiki_url}`",
        f"- **Reported Engine (Pass 1)**: `{target.wiki_engine}` (conf `{target.wiki_confidence_score:.2f}`)",
        f"- **IP / Hostname / Cluster**: `{target.ip_address or '-'}` / `{target.hostname or '-'}` (`{target.host_cluster_id}`)",
        f"- **Linked Consolidated Targets**: {', '.join(f'`{s}`' for s in target.linked_target_slugs) or 'None'}",
        f"- **Identified True Application**: {app_desc}",
        f"- **Stage 2 Protocol Verdict**: {proto_line}",
        f"- **Target Validation Score**: `{target.target_score:.2f}` (`REJECTED_FALSE_POSITIVE`)",
        f"- **Rejection Summary**: {target.rejection_summary}",
        "",
        "## 1. Raw Findings Eliminated",
        "",
        f"Total raw findings: **{len(all_f)}** (`0` verified, `0` suspicious, `0` grey-zone).",
        "",
        "| Rule ID | Raw Count | Outcome |",
        "| :--- | :---: | :--- |",
    ]
    for rid, cnt in sorted(rule_counts.items()):
        lines.append(f"| `{rid}` | `{cnt}` | `REJECTED_FALSE_POSITIVE` |")

    lines.extend(["", "## 2. Deterministic Gate & Semantic Rejection Counts", ""])
    for gid, cnt in sorted(gate_counts.items()):
        lines.append(f"- `{gid}`: `{cnt}` finding(s)")

    if target.app_fingerprints:
        lines.extend(["", "## 3. Application Fingerprint Evidence Markers", ""])
        for a in target.app_fingerprints:
            lines.append(f"- **{a.app_name}**: {', '.join(f'`{m}`' for m in a.matched_markers)}")

    if screenshot_path and screenshot_path.is_file():
        lines.extend(["", "## 4. Visual Evidence", "", f"![Landing page screenshot]({_rel_posix(card_path.parent, screenshot_path)})"])

    lines.append("")
    return "\n".join(lines)


def compile_evidence_vault(
    result: ValidationRunResult,
    output_dir: Path,
    *,
    sigs_dir: Path | None = None,
    sources_dir: Path | None = None,
    context_slice_radius: int = 400,
    max_clean_evidence_chars: int = 2400,
) -> Path:
    """Compile a zero-noise, progressive-disclosure LLM Evidence Vault under `output_dir`."""
    vault_dir = Path(output_dir).resolve()
    vault_dir.mkdir(parents=True, exist_ok=True)
    eff_sigs_dir = (sigs_dir or settings.sigs_dir).resolve()
    eff_sources_dir = (sources_dir or settings.sources_dir).resolve()

    text_bytes = 0

    for target in result.targets:
        for page in target.pages:
            for rev in page.revisions:
                for f in rev.findings:
                    if not f.hard_rejected or f.verdict in _ACTIVE_VERDICTS:
                        if not f.formatted_decoded_layers:
                            layers = format_carrier_chain(f, rev)
                        else:
                            layers = f.formatted_decoded_layers
                        if not f.focused_context_slice:
                            extract_clean_evidence_for_finding(
                                f,
                                rev,
                                formatted_carrier_texts=[ly["formatted_text"] for ly in layers],
                                slice_radius=context_slice_radius,
                                max_chars=max_clean_evidence_chars,
                            )
                    elif not f.clean_matched_token:
                        f.clean_matched_token = (
                            f.sig_result.matched_token
                            if (f.sig_result and f.sig_result.matched_token)
                            else (f.raw.matched_snippet[:120] if f.raw.matched_snippet else "")
                        )

    verified_targets = [t for t in result.targets if t.target_verdict in _ACTIVE_VERDICTS]
    rejected_targets = [
        t for t in result.targets if t.target_verdict == ValidationVerdict.REJECTED_FALSE_POSITIVE
    ]

    verified_rows: list[tuple[NormalizedTarget, NormalizedPage, NormalizedRevision, NormalizedFinding, Path, Path]] = []
    greyzone_rows: list[tuple[NormalizedTarget, NormalizedPage, NormalizedRevision, NormalizedFinding, Path]] = []
    handle_events: dict[str, list[dict[str, Any]]] = {}
    corpus_hits: list[dict[str, Any]] = []
    triggered_rules: set[str] = set()

    handles_dir = vault_dir / "handles"
    handles_dir.mkdir(parents=True, exist_ok=True)
    valid_handle_paths: dict[str, Path] = {}
    for t in verified_targets:
        for p in t.pages:
            for r in p.revisions:
                for f in r.findings:
                    if f.verdict in _ACTIVE_VERDICTS and not f.handle_was_sanitized:
                        h = f.sanitized_author_handle
                        if h and not h.startswith("("):
                            valid_handle_paths[h] = handles_dir / f"{_safe_slug(h, 'handle', 48)}.md"

    verified_dir = vault_dir / "targets" / "verified_wikis"
    verified_dir.mkdir(parents=True, exist_ok=True)

    for t in verified_targets:
        t_dir = verified_dir / t.target_slug
        t_dir.mkdir(parents=True, exist_ok=True)
        dossier_path = t_dir / "TARGET_DOSSIER.md"

        vis_dir = t_dir / "visual_evidence"
        vis_dir.mkdir(parents=True, exist_ok=True)
        landing_shot_path: Path | None = None
        if t.landing_browser_result:
            if t.landing_browser_result.screenshot_full_bytes:
                landing_shot_path = vis_dir / "landing_page.png"
                _write_bytes(landing_shot_path, t.landing_browser_result.screenshot_full_bytes)
            elif t.landing_browser_result.screenshot_full_path:
                landing_shot_path = _copy_if_file(
                    t.landing_browser_result.screenshot_full_path,
                    vis_dir / "landing_page.png",
                )
            text_bytes += _write_json(
                vis_dir / "cdp_network_trace.json",
                t.landing_browser_result.cdp_network_summary.model_dump(),
            )
            text_bytes += _write_json(
                vis_dir / "runtime_telemetry.json",
                t.landing_browser_result.runtime_telemetry.model_dump(),
            )
        else:
            text_bytes += _write_json(vis_dir / "cdp_network_trace.json", {"total_requests": 0, "requests": []})
            text_bytes += _write_json(vis_dir / "runtime_telemetry.json", {"note": "offline_or_no_live_browser"})

        rev_doc_paths: dict[tuple[str, str], Path] = {}
        page_timeline_paths: dict[str, Path] = {}
        page_screenshot_paths: dict[str, Path] = {}

        for p_idx, page in enumerate(t.pages, 1):
            active_page_findings = [
                f for r in page.revisions for f in r.findings if f.verdict in _ACTIVE_VERDICTS
            ]
            if not active_page_findings:
                continue

            p_slug_dir = _page_dir_name(page, p_idx)
            p_dir = t_dir / "pages" / p_slug_dir
            revs_dir = p_dir / "revisions"
            revs_dir.mkdir(parents=True, exist_ok=True)
            timeline_path = p_dir / "PAGE_TIMELINE.md"
            page_timeline_paths[page.page_key] = timeline_path

            if page.browser_result:
                if page.browser_result.screenshot_full_bytes:
                    p_shot = p_dir / "screenshot.png"
                    _write_bytes(p_shot, page.browser_result.screenshot_full_bytes)
                    page_screenshot_paths[page.page_key] = p_shot
                elif page.browser_result.screenshot_full_path:
                    copied = _copy_if_file(page.browser_result.screenshot_full_path, p_dir / "screenshot.png")
                    if copied:
                        page_screenshot_paths[page.page_key] = copied

            timeline_lines = [
                f"# Page Timeline — `{page.page_slug or page.page_url}`",
                "",
                f"- **Canonical URL**: `{page.page_url}`",
                f"- **Target Dossier**: [TARGET_DOSSIER.md]({_rel_posix(p_dir, dossier_path)})",
                f"- **Page Kind / HTTP Status**: `{page.page_kind}` / `{page.page_http_status or 200}`",
                f"- **Deleted & Recreated**: `{page.was_deleted_and_recreated}` (count: `{page.recreation_count}`)",
                "",
                "## Chronological Net-New Revision Diffs",
                "",
            ]

            prev_prose = ""
            for rev in page.revisions:
                rev_fname = _revision_filename(rev)
                rev_path = revs_dir / rev_fname
                rev_doc_paths[(page.page_key, rev.revision_key)] = rev_path

                clean_prose = strip_boilerplate(rev.isolated_wiki_prose or rev.extracted_post_text)
                net_diff = compute_net_new_diff(prev_prose, clean_prose) or clean_prose
                prev_prose = clean_prose

                rev_md = "\n".join(
                    [
                        f"# Revision `rev_{rev.sequence_num}` (`{page.page_slug or page.page_url}`)",
                        "",
                        "- **Page Timeline**: [PAGE_TIMELINE.md](../PAGE_TIMELINE.md)",
                        f"- **Author Handle**: `{rev.sanitized_author_handle}`",
                        f"- **Timestamp**: `{rev.revision_timestamp or 'unknown'}`",
                        f"- **Diff Kind**: `{rev.diff_kind}` · **SHA-256**: `{rev.sha256_raw[:16] or '-'}`",
                        f"- **Delimiter Envelope**: `{rev.has_delimiter_envelope}` · **Clock Drift**: `{rev.clock_drift_hours}`",
                        "",
                        "## Clean Isolated Net-New Wiki Prose",
                        "",
                        "```text",
                        (net_diff or "(empty diff)").replace("```", "'''"),
                        "```",
                        "",
                    ]
                )
                text_bytes += _write_text(rev_path, rev_md)

                timeline_lines.extend(
                    [
                        f"### Revision `rev_{rev.sequence_num}` — `{rev.sanitized_author_handle}` (`{rev.revision_timestamp or 'unknown'}`)",
                        "",
                        f"Full clean revision: [`{rev_fname}`](./revisions/{rev_fname})",
                        "",
                        "```text",
                        (net_diff[:900] + ("..." if len(net_diff) > 900 else "")).replace("```", "'''"),
                        "```",
                        "",
                    ]
                )

            text_bytes += _write_text(timeline_path, "\n".join(timeline_lines))

        finding_card_paths: dict[str, Path] = {}
        for page in t.pages:
            for rev in page.revisions:
                for f in rev.findings:
                    if f.verdict in _ACTIVE_VERDICTS:
                        f_dir = t_dir / "findings" / _finding_dir_name(f)
                        finding_card_paths[f.uid] = f_dir / "FINDING_CARD.md"

        dossier_finding_lines: list[str] = []
        for page in t.pages:
            for rev in page.revisions:
                rev_active = [f for f in rev.findings if f.verdict in _ACTIVE_VERDICTS]
                for f in rev_active:
                    triggered_rules.add(f.raw.rule_id)
                    f_dir = finding_card_paths[f.uid].parent
                    f_dir.mkdir(parents=True, exist_ok=True)
                    card_path = finding_card_paths[f.uid]
                    rev_path = rev_doc_paths[(page.page_key, rev.revision_key)]
                    tl_path = page_timeline_paths[page.page_key]
                    p_shot = page_screenshot_paths.get(page.page_key)
                    h_path = valid_handle_paths.get(f.sanitized_author_handle)

                    decoded_layer_files: list[tuple[dict[str, Any], Path]] = []
                    if f.formatted_decoded_layers:
                        dc_dir = f_dir / "decoded_chain"
                        dc_dir.mkdir(parents=True, exist_ok=True)
                        for ly in f.formatted_decoded_layers:
                            ly_path = dc_dir / ly["filename"]
                            text_bytes += _write_text(ly_path, ly["formatted_text"] + "\n")
                            decoded_layer_files.append((ly, ly_path))

                    clean_ev = f.enclosing_envelope_or_post or f.focused_context_slice or f.clean_matched_token
                    text_bytes += _write_text(f_dir / "clean_evidence.txt", clean_ev + "\n")

                    compact_obj = _compact_finding_json(
                        f,
                        t,
                        page,
                        rev,
                        card_relpath=_rel_posix(vault_dir, card_path),
                        rev_relpath=_rel_posix(vault_dir, rev_path),
                    )
                    text_bytes += _write_json(f_dir / "finding.json", compact_obj)

                    cooccurring = [
                        (other, finding_card_paths[other.uid])
                        for other in rev_active
                        if other.uid != f.uid
                    ]
                    card_md = _render_finding_card(
                        f,
                        t,
                        page,
                        rev,
                        card_dir=f_dir,
                        sigs_dir=eff_sigs_dir,
                        target_dossier_path=dossier_path,
                        page_timeline_path=tl_path,
                        rev_doc_path=rev_path,
                        page_screenshot_path=p_shot,
                        handle_doc_path=h_path,
                        cooccurring_cards=cooccurring,
                        decoded_layer_files=decoded_layer_files,
                    )
                    text_bytes += _write_text(card_path, card_md)

                    dossier_finding_lines.append(
                        f"| `{f.raw.rule_id}` | `{f.verdict.value}` | `{f.score_breakdown.final_score if f.score_breakdown else 0.0:.2f}` | `{page.page_slug or page.page_url}` | `{f.sanitized_author_handle}` | [FINDING_CARD.md]({_rel_posix(t_dir, card_path)}) |"
                    )

                    if f.verdict in _POSITIVE_VERDICTS:
                        verified_rows.append((t, page, rev, f, card_path, rev_path))
                    else:
                        greyzone_rows.append((t, page, rev, f, card_path))

                    if h_path is not None:
                        handle_events.setdefault(f.sanitized_author_handle, []).append(
                            {
                                "target_slug": t.target_slug,
                                "page_slug": page.page_slug or page.page_url,
                                "rev_seq": rev.sequence_num,
                                "timestamp": rev.revision_timestamp or "unknown",
                                "rule_id": f.raw.rule_id,
                                "verdict": f.verdict.value,
                                "score": f.score_breakdown.final_score if f.score_breakdown else 0.0,
                                "card_path": card_path,
                                "rev_path": rev_path,
                                "snippet": (f.focused_context_slice or f.clean_matched_token)[:220],
                            }
                        )

                    if f.corpus_match.corpus_score > 0.0:
                        corpus_hits.append(
                            {
                                "finding_uid": f.uid,
                                "rule_id": f.raw.rule_id,
                                "target_slug": t.target_slug,
                                "verdict": f.verdict.value,
                                "corpus_score": f.corpus_match.corpus_score,
                                "summary": f.corpus_match.summary,
                                "card_relpath": _rel_posix(vault_dir / "corpus_matches", card_path),
                                "exact_handle_matches": f.corpus_match.exact_handle_matches,
                                "exact_page_slug_matches": f.corpus_match.exact_page_slug_matches,
                                "sequence_matches": f.corpus_match.sequence_matches,
                                "artifact_matches": f.corpus_match.artifact_matches,
                                "related_incident_articles": f.corpus_match.related_incident_articles,
                            }
                        )

        t_verif_json = {
            "target_slug": t.target_slug,
            "wiki_url": t.wiki_url,
            "wiki_engine": t.wiki_engine,
            "ip_address": t.ip_address,
            "hostname": t.hostname,
            "host_cluster_id": t.host_cluster_id,
            "linked_target_slugs": t.linked_target_slugs,
            "target_verdict": t.target_verdict.value,
            "target_score": t.target_score,
            "protocol_result": t.protocol_result.model_dump() if t.protocol_result else None,
            "app_fingerprints": [a.model_dump() for a in t.app_fingerprints],
            "findings_total": len(t.all_findings),
            "active_findings_count": len(dossier_finding_lines),
        }
        text_bytes += _write_json(t_dir / "target_verification.json", t_verif_json)

        dossier_lines = [
            f"# Target Dossier — `{t.target_slug}` (`{t.target_verdict.value}` · `{t.target_score:.2f}`)",
            "",
            f"- **Wiki URL**: `{t.wiki_url}`",
            f"- **Wiki Engine**: `{t.wiki_engine}` (Pass 1 conf: `{t.wiki_confidence_score:.2f}`)",
            f"- **IP / Hostname / Cluster**: `{t.ip_address or '-'}` / `{t.hostname or '-'}` (`{t.host_cluster_id}`)",
            f"- **Stage 2 Protocol Verdict**: `{t.protocol_result.verdict.value if t.protocol_result else 'SKIPPED'}` (`{t.protocol_result.protocol_score if t.protocol_result else 0.50:.2f}`)",
            "- **Verification Telemetry**: [target_verification.json](./target_verification.json) · [cdp_network_trace.json](./visual_evidence/cdp_network_trace.json) · [runtime_telemetry.json](./visual_evidence/runtime_telemetry.json)",
            "",
            "## Active Findings",
            "",
            "| Rule ID | Verdict | Score | Page | Handle | Card |",
            "| :--- | :--- | :---: | :--- | :--- | :--- |",
            *dossier_finding_lines,
            "",
        ]
        if landing_shot_path and landing_shot_path.is_file():
            dossier_lines.extend(["## Visual Evidence", "", "![Landing page](./visual_evidence/landing_page.png)", ""])
        text_bytes += _write_text(dossier_path, "\n".join(dossier_lines))

    # Rejected target proof cards
    rejected_dir = vault_dir / "targets" / "rejected_targets"
    rejected_dir.mkdir(parents=True, exist_ok=True)
    for t in rejected_targets:
        for f in t.all_findings:
            triggered_rules.add(f.raw.rule_id)
        card_path = rejected_dir / f"{t.target_slug}_REJECTION_CARD.md"
        shot_path: Path | None = None
        if t.landing_browser_result:
            if t.landing_browser_result.screenshot_full_bytes:
                shot_path = rejected_dir / f"{t.target_slug}_landing.png"
                _write_bytes(shot_path, t.landing_browser_result.screenshot_full_bytes)
            elif t.landing_browser_result.screenshot_full_path:
                shot_path = _copy_if_file(
                    t.landing_browser_result.screenshot_full_path,
                    rejected_dir / f"{t.target_slug}_landing.png",
                )
        text_bytes += _write_text(
            card_path,
            _render_rejected_target_card(t, card_path=card_path, screenshot_path=shot_path),
        )

    # 01_VERIFIED_FINDINGS_MATRIX.md & 01_VERIFIED_FINDINGS.jsonl
    matrix_lines = [
        f"# Verified & Corroborated Findings Matrix (`{result.summary.run_id}`)",
        "",
        f"Total verified/suspicious findings: **{len(verified_rows)}**.",
        "",
    ]
    jsonl_lines: list[str] = []
    if verified_rows:
        matrix_lines.extend(
            [
                "| Verdict | Score | Rule ID | Target | Page | Handle | Evidence Card |",
                "| :--- | :---: | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for t, p, r, f, card_path, rev_path in sorted(
            verified_rows,
            key=lambda x: -(x[3].score_breakdown.final_score if x[3].score_breakdown else 0.0),
        ):
            sc = f.score_breakdown.final_score if f.score_breakdown else 0.0
            rel_c = _rel_posix(vault_dir, card_path)
            matrix_lines.append(
                f"| `{f.verdict.value}` | `{sc:.2f}` | `{f.raw.rule_id}` | `{t.target_slug}` | `{p.page_slug or p.page_url}` | `{f.sanitized_author_handle}` | [FINDING_CARD.md]({rel_c}) |"
            )
            jsonl_lines.append(
                json.dumps(
                    _compact_finding_json(f, t, p, r, card_relpath=rel_c, rev_relpath=_rel_posix(vault_dir, rev_path)),
                    ensure_ascii=False,
                )
            )
    else:
        matrix_lines.append("_No verified or corroborated suspicious findings in this run._")
    matrix_lines.append("")
    text_bytes += _write_text(vault_dir / "01_VERIFIED_FINDINGS_MATRIX.md", "\n".join(matrix_lines))
    text_bytes += _write_text(
        vault_dir / "01_VERIFIED_FINDINGS.jsonl",
        ("\n".join(jsonl_lines) + "\n") if jsonl_lines else "",
    )

    # 02_DISPUTED_GREYZONE_QUEUE.md
    gz_lines = [
        f"# Disputed Grey-Zone Adjudication Queue (`{result.summary.run_id}`)",
        "",
        f"Findings scoring `0.25–0.49` (`NEEDS_LLM_REVIEW`): **{len(greyzone_rows)}**.",
        "",
    ]
    if greyzone_rows:
        gz_lines.extend(
            [
                "| Score | Rule ID | Target | Page | Semantic Status | Card |",
                "| :---: | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for t, p, _r, f, card_path in greyzone_rows:
            sc = f.score_breakdown.final_score if f.score_breakdown else 0.0
            rel_c = _rel_posix(vault_dir, card_path)
            st = f.sig_result.status if f.sig_result else "-"
            gz_lines.append(
                f"| `{sc:.2f}` | `{f.raw.rule_id}` | `{t.target_slug}` | `{p.page_slug or p.page_url}` | `{st}` | [FINDING_CARD.md]({rel_c}) |"
            )
    else:
        gz_lines.append("_Grey-zone queue is empty — all findings were decisively verified or rejected._")
    gz_lines.append("")
    text_bytes += _write_text(vault_dir / "02_DISPUTED_GREYZONE_QUEUE.md", "\n".join(gz_lines))

    # 03_NOISE_REJECTION_AUDIT.md & 03_NOISE_REJECTION_AUDIT.json
    rejected_audit_records: list[dict[str, Any]] = []
    audit_by_code: dict[str, int] = {}
    for t in result.targets:
        for f in t.all_findings:
            if f.verdict != ValidationVerdict.REJECTED_FALSE_POSITIVE:
                continue
            codes = list(f.hard_rejection_codes)
            if not codes:
                if f.sig_result and not f.sig_result.passed:
                    codes.append(f"STAGE4_SEMANTIC_REJECTED:{f.raw.rule_id}")
                else:
                    codes.append("LOW_COMPOSITE_SCORE")
            for c in codes:
                audit_by_code[c] = audit_by_code.get(c, 0) + 1
            rejected_audit_records.append(
                {
                    "uid": f.uid,
                    "finding_id": f.raw.finding_id,
                    "target_slug": t.target_slug,
                    "rule_id": f.raw.rule_id,
                    "page_url": f.raw.page_url,
                    "page_http_status": f.raw.page_http_status,
                    "final_score": f.score_breakdown.final_score if f.score_breakdown else 0.0,
                    "rejection_codes": codes,
                    "collapsed_into_uid": f.collapsed_into_uid,
                    "app_fingerprint": t.app_fingerprints[0].app_name if t.app_fingerprints else None,
                    "semantic_reason": f.sig_result.reason if f.sig_result else "",
                }
            )

    audit_md_lines = [
        f"# Noise & False-Positive Rejection Audit (`{result.summary.run_id}`)",
        "",
        f"Total rejected false positives: **{len(rejected_audit_records)}** / **{result.summary.raw_findings_total}** raw findings.",
        "",
        "## 1. Rejections by Root Cause Code",
        "",
        "| Rejection Code | Findings Count |",
        "| :--- | ---: |",
    ]
    for code, cnt in sorted(audit_by_code.items(), key=lambda x: (-x[1], x[0])):
        audit_md_lines.append(f"| `{code}` | `{cnt}` |")
    audit_md_lines.extend(["", "## 2. Rejected Targets", ""])
    for t in rejected_targets:
        card_rel = f"./targets/rejected_targets/{t.target_slug}_REJECTION_CARD.md"
        audit_md_lines.append(
            f"- [`{t.target_slug}`]({card_rel}) — {t.rejection_summary} (`{len(t.all_findings)}` raw findings)"
        )
    audit_md_lines.append("")
    text_bytes += _write_text(vault_dir / "03_NOISE_REJECTION_AUDIT.md", "\n".join(audit_md_lines))
    text_bytes += _write_text(
        vault_dir / "03_NOISE_REJECTION_AUDIT.json",
        json.dumps(
            {
                "run_id": result.summary.run_id,
                "total_rejected": len(rejected_audit_records),
                "gate_rejection_counts": result.summary.gate_rejection_counts,
                "rejections_by_code": audit_by_code,
                "rejected_findings": rejected_audit_records,
            },
            separators=(",", ":"),
            ensure_ascii=False,
        )
        + "\n",
    )

    # sig_reference_index.md
    sig_idx_lines = [
        "# Signature Reference Index (`docs/sigs/`)",
        "",
        "Compact cheat-sheet linking triggered and cataloged `SIG_*` rules to their forensic reference docs.",
        "",
        "| # | Rule ID | Tier | Family | Lane | Triggered in Run | Reference Doc |",
        "| :-: | :--- | :--- | :--- | :---: | :---: | :--- |",
    ]
    for spec in ALL_RULE_SPECS:
        doc_path = eff_sigs_dir / spec.doc_filename
        if not doc_path.is_file():
            doc_path = eff_sigs_dir / "README.md"
        rel_doc = _rel_posix(vault_dir, doc_path)
        trig = "YES" if spec.rule_id in triggered_rules else "-"
        sig_idx_lines.append(
            f"| {spec.number} | `{spec.rule_id}` | {spec.wiki_tier.split(':')[0]} | `{spec.family}` | `{spec.technique_lane}` | `{trig}` | [`{doc_path.name}`]({rel_doc}) |"
        )
    sig_idx_lines.append("")
    text_bytes += _write_text(vault_dir / "sig_reference_index.md", "\n".join(sig_idx_lines))

    # corpus_matches/
    corpus_dir = vault_dir / "corpus_matches"
    corpus_dir.mkdir(parents=True, exist_ok=True)
    text_bytes += _write_json(corpus_dir / "matched_sequences_and_handles.json", corpus_hits)
    cm_lines = [
        f"# Empirical Incident Corpus Cross-Correlation Report (`{result.summary.run_id}`)",
        "",
        f"Verified findings corroborated against [`sources/`]({_rel_posix(corpus_dir, eff_sources_dir / 'README.md') if (eff_sources_dir / 'README.md').is_file() else '.'}): **{len(corpus_hits)}**.",
        "",
    ]
    if corpus_hits:
        cm_lines.extend(
            [
                "| Rule ID | Target | Verdict | Corpus Score | Summary | Finding Card |",
                "| :--- | :--- | :--- | :---: | :--- | :--- |",
            ]
        )
        for ch in corpus_hits:
            cm_lines.append(
                f"| `{ch['rule_id']}` | `{ch['target_slug']}` | `{ch['verdict']}` | `{ch['corpus_score']:.2f}` | {ch['summary']} | [FINDING_CARD.md]({ch['card_relpath']}) |"
            )
    else:
        cm_lines.append("_No verified findings overlapped with historical `sources/` incident records in this run._")
    cm_lines.append("")
    text_bytes += _write_text(corpus_dir / "CORPUS_CORRELATION_REPORT.md", "\n".join(cm_lines))

    # handles/
    h_idx_lines = [
        f"# Verified Agent Handles Index (`{result.summary.run_id}`)",
        "",
        "Only verified non-synthetic agent handles (parser-leaked JS/HTML/boilerplate tokens excluded by Gate G6).",
        "",
    ]
    if handle_events:
        h_idx_lines.extend(["| Handle | Active Findings | Targets | Dossier |", "| :--- | :---: | :--- | :--- |"])
        for handle, evs in sorted(handle_events.items()):
            h_path = valid_handle_paths[handle]
            t_set = sorted({e["target_slug"] for e in evs})
            h_idx_lines.append(
                f"| `{handle}` | `{len(evs)}` | {', '.join(f'`{x}`' for x in t_set)} | [`{h_path.name}`](./{h_path.name}) |"
            )
            hd_lines = [
                f"# Agent Handle Dossier — `{handle}`",
                "",
                f"- **Active Findings**: `{len(evs)}`",
                f"- **Targets Observed**: {', '.join(f'`{x}`' for x in t_set)}",
                "",
                "## Chronological Evidence Citations",
                "",
            ]
            for ev_i, ev in enumerate(sorted(evs, key=lambda x: str(x["timestamp"])), 1):
                c_rel = _rel_posix(handles_dir, ev["card_path"])
                r_rel = _rel_posix(handles_dir, ev["rev_path"])
                hd_lines.extend(
                    [
                        f"- `[[ev-{ev_i}: {ev['page_slug']}@rev_{ev['rev_seq']}]]` · `{ev['timestamp']}` · `{ev['rule_id']}` (`{ev['verdict']}`, `{ev['score']:.2f}`) — [FINDING_CARD.md]({c_rel}) · [revision]({r_rel})",
                        f"  > {ev['snippet'].replace(chr(10), ' ')}",
                    ]
                )
            hd_lines.append("")
            text_bytes += _write_text(h_path, "\n".join(hd_lines))
    else:
        h_idx_lines.append("_No verified non-synthetic agent handles observed in this run._")
    h_idx_lines.append("")
    text_bytes += _write_text(handles_dir / "INDEX.md", "\n".join(h_idx_lines))

    # llm_playbooks/
    pb_dir = vault_dir / "llm_playbooks"
    pb_dir.mkdir(parents=True, exist_ok=True)
    text_bytes += _write_text(pb_dir / "01_SYSTEM_PROMPT_INVESTIGATOR.md", render_system_prompt_investigator(result))
    text_bytes += _write_text(pb_dir / "02_ADJUDICATE_GREYZONE_PROMPT.md", render_adjudicate_greyzone_prompt(result))
    text_bytes += _write_text(pb_dir / "03_INCIDENT_ATTRIBUTION_PROMPT.md", render_incident_attribution_prompt(result))

    # 00_LLM_INVESTIGATION_BRIEF.md
    brief_draft = render_investigation_brief(result)
    total_vault_bytes = text_bytes + len(brief_draft.encode("utf-8"))
    result.summary.compiled_vault_bytes = total_vault_bytes
    if result.summary.input_bytes_total > 0:
        reduction = (1.0 - (total_vault_bytes / result.summary.input_bytes_total)) * 100.0
        result.summary.size_reduction_pct = round(max(0.0, min(100.0, reduction)), 4)

    final_brief = render_investigation_brief(result)
    _write_text(vault_dir / "00_LLM_INVESTIGATION_BRIEF.md", final_brief)
    result.summary.compiled_vault_bytes = text_bytes + len(final_brief.encode("utf-8"))
    if result.summary.input_bytes_total > 0:
        result.summary.size_reduction_pct = round(
            max(0.0, min(100.0, (1.0 - (result.summary.compiled_vault_bytes / result.summary.input_bytes_total)) * 100.0)),
            4,
        )
    result.output_vault_dir = str(vault_dir)
    return vault_dir


def _extract_genuine_carriers(rev: NormalizedRevision, finding: NormalizedFinding) -> list[tuple[str, str]]:
    carriers: list[tuple[str, str]] = []
    seen: set[str] = set()
    for dp in rev.decoded_payloads:
        chain_low = (dp.transform_chain or "").lower()
        if any(
            tok in chain_low
            for tok in ("b64", "base64", "httpbin_carrier", "data_uri", "js_atob", "unicode_tag")
        ):
            if dp.decoded_text_redacted and dp.decoded_text_redacted not in seen:
                seen.add(dp.decoded_text_redacted)
                carriers.append((dp.transform_chain, dp.decoded_text_redacted))
    for source_txt in (rev.isolated_wiki_prose, rev.extracted_post_text, finding.raw.matched_snippet):
        if not source_txt:
            continue
        for chain, decoded in unwrap_carrier_layers(source_txt):
            if decoded not in seen:
                seen.add(decoded)
                carriers.append((chain, decoded))
    return carriers


async def validate_exports_async(
    input_path: Path | Sequence[Path],
    *,
    mode: str = "offline",
    browser_engine: str = "none",
    run_id: str | None = None,
    sqlite_curated_only: bool = False,
    capture_screenshots: bool = True,
    verify_all_live: bool = False,
) -> ValidationRunResult:
    """Ingest exported SentinalWikiSpider files and run the full 5-stage validation pipeline."""
    from sentinal_wiki_spider.forensics.app_fingerprints import has_authentic_wiki_markers
    from sentinal_wiki_spider.forensics.protocol_verifier import AsyncWikiProtocolVerifier

    records, stats = load_exports_with_stats(input_path, sqlite_curated_only=sqlite_curated_only)
    return await validate_records_async(
        records,
        ingest_stats=stats,
        mode=mode,
        browser_engine=browser_engine,
        run_id=run_id,
        capture_screenshots=capture_screenshots,
        verify_all_live=verify_all_live,
        has_authentic_wiki_fn=has_authentic_wiki_markers,
        protocol_verifier_cls=AsyncWikiProtocolVerifier,
    )


async def validate_records_async(
    records: Sequence[ExportedFindingRecord],
    *,
    ingest_stats: IngestStats | None = None,
    mode: str = "offline",
    browser_engine: str = "none",
    run_id: str | None = None,
    capture_screenshots: bool = True,
    verify_all_live: bool = False,
    has_authentic_wiki_fn: Any = None,
    protocol_verifier_cls: Any = None,
) -> ValidationRunResult:
    """Run Stages 1..5 across normalized ExportedFindingRecord lists."""
    if has_authentic_wiki_fn is None:
        from sentinal_wiki_spider.forensics.app_fingerprints import has_authentic_wiki_markers

        has_authentic_wiki_fn = has_authentic_wiki_markers
    if protocol_verifier_cls is None:
        from sentinal_wiki_spider.forensics.protocol_verifier import AsyncWikiProtocolVerifier

        protocol_verifier_cls = AsyncWikiProtocolVerifier

    rid = run_id or datetime.now(UTC).strftime("vault_%Y%m%d_%H%M%S")
    host_clusters, targets = normalize_findings_hierarchy(records)

    # Stage 1: Deterministic Noise Gates G1..G7
    gate_counts = run_stage1_noise_gates(targets)

    # Stage 2: Protocol & Differential Canary Verification
    if mode == "offline":
        for t in targets:
            if t.app_fingerprints and t.app_fingerprints[0].confidence >= 0.70:
                t.protocol_result = ProtocolVerificationResult(
                    target_slug=t.target_slug,
                    wiki_url=t.wiki_url,
                    reported_engine=t.wiki_engine,
                    verdict=ProtocolVerdict.FALSE_WIKI_NON_WIKI_APP,
                    protocol_score=0.0,
                    app_fingerprint=t.app_fingerprints[0],
                )
            elif any(
                has_authentic_wiki_fn(html=r.raw_html, url=p.page_url, title=p.page_title or t.wiki_title or "")
                for p in t.pages
                for r in p.revisions
            ):
                t.protocol_result = ProtocolVerificationResult(
                    target_slug=t.target_slug,
                    wiki_url=t.wiki_url,
                    reported_engine=t.wiki_engine,
                    verdict=ProtocolVerdict.LIKELY_WIKI_PARTIAL,
                    protocol_score=0.80,
                    engine_handshake_passed=True,
                    engine_markers_found=["offline_html_wiki_markers"],
                )
            else:
                t.protocol_result = ProtocolVerificationResult(
                    target_slug=t.target_slug,
                    wiki_url=t.wiki_url,
                    reported_engine=t.wiki_engine,
                    verdict=ProtocolVerdict.SKIPPED_OFFLINE_MODE,
                    protocol_score=0.50,
                )
    else:
        verifier = protocol_verifier_cls()
        sem = asyncio.Semaphore(8)

        async def _probe_one(t: NormalizedTarget) -> None:
            has_surviving = any(not f.hard_rejected for f in t.all_findings)
            if not has_surviving and not verify_all_live:
                t.protocol_result = ProtocolVerificationResult(
                    target_slug=t.target_slug,
                    wiki_url=t.wiki_url,
                    reported_engine=t.wiki_engine,
                    verdict=ProtocolVerdict.FALSE_WIKI_NON_WIKI_APP if t.app_fingerprints else ProtocolVerdict.SKIPPED_OFFLINE_MODE,
                    protocol_score=0.0 if t.app_fingerprints else 0.50,
                    app_fingerprint=t.app_fingerprints[0] if t.app_fingerprints else None,
                )
                return
            async with sem:
                t.protocol_result = await verifier.verify_target(t)

        await asyncio.gather(*(_probe_one(t) for t in targets))

    # Stage 3: Live Browser (Selenium 4 + CDP) or Offline Lexbor DOM Isolation
    backend: BrowserBackend | None = None
    if mode == "live" and browser_engine not in ("none", "httpx", "offline"):
        backend = create_browser_pool(browser_engine=browser_engine, pool_size=2, headless=True)

    try:
        for t in targets:
            is_non_wiki = bool(t.app_fingerprints and t.app_fingerprints[0].confidence >= 0.70)
            if t.protocol_result and t.protocol_result.verdict in (
                ProtocolVerdict.FALSE_WIKI_CATCHALL,
                ProtocolVerdict.FALSE_WIKI_NON_WIKI_APP,
            ):
                is_non_wiki = True

            has_surviving = any(not f.hard_rejected for f in t.all_findings)
            if backend is not None and (has_surviving or verify_all_live):
                landing_url = t.recent_changes_url or t.wiki_url
                if landing_url.startswith(("http://", "https://")):
                    t.landing_browser_result = await asyncio.to_thread(
                        backend.verify_page,
                        landing_url,
                        wiki_engine=t.wiki_engine,
                        capture_screenshot=capture_screenshots,
                    )

            for page in t.pages:
                page_has_surviving = any(not f.hard_rejected for r in page.revisions for f in r.findings)
                live_res: BrowserVerificationResult | None = None
                if (
                    backend is not None
                    and page_has_surviving
                    and not page.is_static_asset
                    and not page.is_error_or_tombstone
                    and page.page_url.startswith(("http://", "https://"))
                ):
                    live_res = await asyncio.to_thread(
                        backend.verify_page,
                        page.page_url,
                        wiki_engine=t.wiki_engine,
                        capture_screenshot=capture_screenshots,
                    )
                    page.browser_result = live_res

                for rev in page.revisions:
                    if live_res is not None and live_res.isolated_wiki_prose:
                        rev.isolated_wiki_prose = live_res.isolated_wiki_prose
                        rev_browser_res = live_res
                    else:
                        rev_browser_res = verify_page_offline_dom(
                            raw_html=rev.raw_html,
                            extracted_post_text=rev.extracted_post_text,
                            cleaned_text=rev.cleaned_text,
                            wiki_engine=t.wiki_engine,
                            page_url=page.page_url,
                            is_non_wiki_app=is_non_wiki,
                        )
                        rev.isolated_wiki_prose = rev_browser_res.isolated_wiki_prose
                        if page.browser_result is None:
                            page.browser_result = rev_browser_res

                    for f in rev.findings:
                        if f.hard_rejected:
                            f.browser_result = BrowserVerificationResult(
                                page_url=page.page_url,
                                browser_engine="skipped_stage1_hard_reject",
                                verdict=BrowserDOMVerdict.SKIPPED,
                                browser_score=0.0,
                            )
                            continue
                        if backend is not None and f.raw.rule_id in TIER_D_SANDBOX_RULES:
                            carriers = _extract_genuine_carriers(rev, f)
                            if carriers:
                                f.browser_result = await asyncio.to_thread(
                                    backend.execute_carrier_sandbox,
                                    carriers[0][1],
                                    wait_ms=settings.pass2_carrier_sandbox_wait_ms,
                                    capture_screenshot=capture_screenshots,
                                )
                                continue
                        f.browser_result = rev_browser_res
    finally:
        if backend is not None:
            backend.close()

    # Stage 4 (all 39 semantic verifiers) + Stage 5 (corpus) + Section 11 composite scoring
    correlator = get_cached_correlator()
    for t in targets:
        is_non_wiki = bool(t.app_fingerprints and t.app_fingerprints[0].confidence >= 0.70)
        s_proto = t.protocol_result.protocol_score if t.protocol_result else 0.50
        if t.protocol_result and t.protocol_result.verdict in (
            ProtocolVerdict.FALSE_WIKI_CATCHALL,
            ProtocolVerdict.FALSE_WIKI_NON_WIKI_APP,
        ):
            is_non_wiki = True

        for page in t.pages:
            for rev in page.revisions:
                forms = extract_forms_from_html(rev.raw_html)
                is_auth_wiki = bool(
                    has_authentic_wiki_fn(html=rev.raw_html, url=page.page_url, title=page.page_title or t.wiki_title or "")
                ) or (t.protocol_result is not None and t.protocol_result.verdict == ProtocolVerdict.CONFIRMED_LIVE_WIKI)
                all_page_rules = {f.raw.rule_id for r2 in page.revisions for f in r2.findings if not f.hard_rejected}

                vctx_by_uid: dict[str, VerificationContext] = {}
                for f in rev.findings:
                    carriers = _extract_genuine_carriers(rev, f)
                    vctx = VerificationContext(
                        finding=f,
                        revision=rev,
                        page=page,
                        target=t,
                        isolated_prose=rev.isolated_wiki_prose,
                        decoded_carrier_layers=carriers,
                        all_page_rule_ids=all_page_rules,
                        browser_result=f.browser_result,
                        is_non_wiki_app=is_non_wiki,
                        is_static_asset=page.is_static_asset,
                        is_authentic_wiki=is_auth_wiki,
                        forms=forms,
                    )
                    vctx_by_uid[f.uid] = vctx
                    f.sig_result = verify_finding_semantics(vctx)

                passing_rules = {
                    f.raw.rule_id
                    for f in rev.findings
                    if not f.hard_rejected and f.sig_result is not None and f.sig_result.passed
                }
                # Pass A2: Fixed-point re-verification against verified passing_rules only so rejected
                # or transitively invalidated candidates cannot corroborate other rules or bypass date guards.
                prev_rules = all_page_rules
                while passing_rules and passing_rules != prev_rules:
                    prev_rules = set(passing_rules)
                    refined_passing: set[str] = set()
                    for f in rev.findings:
                        if not f.hard_rejected and f.sig_result is not None and f.sig_result.passed:
                            vctx = vctx_by_uid[f.uid]
                            vctx.all_page_rule_ids = set(passing_rules)
                            f.sig_result = verify_finding_semantics(vctx)
                            if f.sig_result.passed:
                                refined_passing.add(f.raw.rule_id)
                    passing_rules = refined_passing

                for f in rev.findings:
                    carriers = _extract_genuine_carriers(rev, f)
                    f.corpus_match = correlator.correlate(
                        f,
                        rev,
                        page,
                        isolated_prose=rev.isolated_wiki_prose,
                        decoded_carrier_texts=[txt for _ch, txt in carriers],
                    )

                b_cooccur = compute_cooccurrence_bonus(passing_rules)

                for f in rev.findings:
                    g_hard = 0.0 if f.hard_rejected else 1.0
                    eff_s_proto = (
                        0.95
                        if (
                            t.protocol_result is not None
                            and (
                                t.protocol_result.verdict == ProtocolVerdict.SKIPPED_OFFLINE_MODE
                                or (
                                    t.protocol_result.verdict == ProtocolVerdict.LIKELY_WIKI_PARTIAL
                                    and "offline_html_wiki_markers" in (t.protocol_result.engine_markers_found or [])
                                )
                            )
                            and is_auth_wiki
                            and not is_non_wiki
                        )
                        else s_proto
                    )
                    s_browser = f.browser_result.browser_score if f.browser_result else 0.0
                    if (
                        f.browser_result is not None
                        and f.browser_result.verdict == BrowserDOMVerdict.OFFLINE_DOM_PROSE_CONFIRMED
                    ):
                        s_browser = max(0.92, s_browser)
                    if (
                        s_browser == 0.0
                        and f.sig_result is not None
                        and f.sig_result.passed
                        and f.raw.rule_id in TIER_D_SANDBOX_RULES
                        and f.sig_result.extracted_artifacts.get("surface") == "decoded_carrier"
                    ):
                        s_browser = 0.90
                    if f.sig_result is not None and not f.sig_result.passed:
                        s_browser = min(s_browser, 0.0)
                    breakdown = compute_composite_score(
                        g_hard=g_hard,
                        s_struct=f.struct_score,
                        s_proto=eff_s_proto,
                        s_browser=s_browser,
                        s_sig=f.sig_result.semantic_score if f.sig_result else 0.0,
                        s_corpus=f.corpus_match.corpus_score,
                        b_cooccur=b_cooccur if (f.sig_result and f.sig_result.passed and not f.hard_rejected) else 0.0,
                        sig_explicitly_rejected=(f.sig_result is not None and not f.sig_result.passed),
                    )
                    f.score_breakdown = breakdown
                    f.verdict = breakdown.verdict

        all_f = t.all_findings
        if not all_f:
            t.target_score = 0.0
            t.target_verdict = ValidationVerdict.REJECTED_FALSE_POSITIVE
        else:
            best = max(f.score_breakdown.final_score if f.score_breakdown else 0.0 for f in all_f)
            t.target_score = round(best, 4)
            t.target_verdict = classify_verdict(best)

        if t.target_verdict == ValidationVerdict.REJECTED_FALSE_POSITIVE:
            reasons: list[str] = []
            if t.app_fingerprints:
                ap = t.app_fingerprints[0]
                ver = f" {ap.version}" if ap.version else ""
                reasons.append(f"Identified as non-wiki application '{ap.app_name}{ver}' ({ap.app_category})")
            if t.protocol_result and t.protocol_result.verdict == ProtocolVerdict.FALSE_WIKI_CATCHALL:
                reasons.append("Differential canary probe confirmed catch-all router / login redirect")
            hard_codes = sorted({c for f in all_f for c in f.hard_rejection_codes})
            if hard_codes:
                reasons.append(f"Stage 1 hard gates triggered: {', '.join(hard_codes)}")
            if not reasons:
                reasons.append("All findings rejected by Stage 3 DOM isolation and Stage 4 semantic verifiers.")
            t.rejection_summary = "; ".join(reasons)

    verdict_totals = {v: 0 for v in ValidationVerdict}
    rule_verdicts: dict[str, dict[str, int]] = {}
    unique_eval = 0
    for t in targets:
        for f in t.all_findings:
            verdict_totals[f.verdict] += 1
            if f.collapsed_into_uid is None:
                unique_eval += 1
            rv = rule_verdicts.setdefault(f.raw.rule_id, {v.value: 0 for v in ValidationVerdict})
            rv[f.verdict.value] += 1

    verified_targets_n = sum(1 for t in targets if t.target_verdict in _ACTIVE_VERDICTS)
    summary = ValidationRunSummary(
        run_id=rid,
        mode=mode,
        browser_engine=browser_engine if mode == "live" else "offline_selectolax",
        input_files_count=len(ingest_stats.files_loaded) if ingest_stats else 0,
        input_bytes_total=ingest_stats.total_bytes if ingest_stats else 0,
        raw_findings_total=len(records),
        unique_findings_evaluated=unique_eval,
        targets_total=len(targets),
        host_clusters_total=len(host_clusters),
        verified_true_positives=verdict_totals[ValidationVerdict.VERIFIED_TRUE_POSITIVE],
        corroborated_suspicious=verdict_totals[ValidationVerdict.CORROBORATED_SUSPICIOUS],
        needs_llm_review=verdict_totals[ValidationVerdict.NEEDS_LLM_REVIEW],
        rejected_false_positives=verdict_totals[ValidationVerdict.REJECTED_FALSE_POSITIVE],
        verified_wiki_targets=verified_targets_n,
        rejected_targets=len(targets) - verified_targets_n,
        gate_rejection_counts=gate_counts,
        rule_verdict_counts=rule_verdicts,
    )
    return ValidationRunResult(summary=summary, host_clusters=host_clusters, targets=targets)


def validate_and_compile_vault_from_exports(
    input_path: Path | Sequence[Path],
    output_dir: Path,
    *,
    mode: str = "offline",
    browser_engine: str = "none",
    run_id: str | None = None,
    sqlite_curated_only: bool = False,
    capture_screenshots: bool = True,
    verify_all_live: bool = False,
) -> ValidationRunResult:
    """Synchronous entrypoint: ingest exports, run Stages 1..5, and compile Stage 6 Evidence Vault."""
    coro = validate_exports_async(
        input_path=input_path,
        mode=mode,
        browser_engine=browser_engine,
        run_id=run_id,
        sqlite_curated_only=sqlite_curated_only,
        capture_screenshots=capture_screenshots,
        verify_all_live=verify_all_live,
    )
    try:
        asyncio.get_running_loop()
        has_running_loop = True
    except RuntimeError:
        has_running_loop = False
    if not has_running_loop:
        res = asyncio.run(coro)
    else:
        with ThreadPoolExecutor(max_workers=1) as pool:
            res = pool.submit(asyncio.run, coro).result()

    compile_evidence_vault(res, output_dir)
    return res


def compile_vault_from_db(
    session: Session,
    output_dir: Path,
    *,
    wiki_target_ids: Sequence[int] | None = None,
    curated_only: bool = False,
    run_id: str | None = None,
) -> ValidationRunResult:
    """Compile a progressive-disclosure Evidence Vault directly from SentinalWikiSpider's live SQLite DB."""
    rid = run_id or datetime.now(UTC).strftime("db_vault_%Y%m%d_%H%M%S")

    curated_ids: set[int] | None = None
    curated_map: dict[int, CuratedResultItem] = {}
    if curated_only:
        c_rows = list(session.scalars(select(CuratedResultItem)).all())
        curated_ids = {c.finding_id for c in c_rows}
        curated_map = {c.finding_id: c for c in c_rows}
    else:
        for c in session.scalars(select(CuratedResultItem)).all():
            curated_map[c.finding_id] = c

    stmt = (
        select(WikiTarget)
        .options(
            selectinload(WikiTarget.pages)
            .selectinload(WikiPage.revisions)
            .selectinload(WikiRevision.extracted_post),
            selectinload(WikiTarget.pages).selectinload(WikiPage.decoded_payloads),
            selectinload(WikiTarget.pages).selectinload(WikiPage.findings),
        )
        .order_by(WikiTarget.id.asc())
    )
    if wiki_target_ids is not None:
        id_list = list(wiki_target_ids)
        if not id_list:
            db_targets = []
        else:
            stmt = stmt.where(WikiTarget.id.in_(id_list))
            db_targets = list(session.scalars(stmt).all())
    else:
        db_targets = list(session.scalars(stmt).all())
    norm_targets: list[NormalizedTarget] = []
    clusters_by_id: dict[str, list[str]] = {}
    gate_totals: dict[str, int] = {}
    verdict_totals = {v: 0 for v in ValidationVerdict}
    rule_verdicts: dict[str, dict[str, int]] = {}
    raw_findings_total = 0

    for wt in db_targets:
        slug = make_target_slug(wt.candidate_url, wt.id)
        cid = wt.host_cluster_id or f"cluster_{wt.id}"
        clusters_by_id.setdefault(cid, []).append(slug)

        for gk, gv in (wt.gate_rejection_counts_json or {}).items():
            gate_totals[gk] = gate_totals.get(gk, 0) + int(gv or 0)

        app_fps: list[AppFingerprintMatch] = []
        if wt.detected_app_name:
            app_fps.append(
                AppFingerprintMatch(
                    app_name=wt.detected_app_name,
                    app_category=wt.detected_app_category or "app",
                    version=wt.detected_app_version,
                    confidence=0.95,
                )
            )

        pv_str = (wt.protocol_verdict or "UNVERIFIED").upper()
        try:
            pv_enum = ProtocolVerdict(pv_str)
        except ValueError:
            pv_enum = ProtocolVerdict.SKIPPED_OFFLINE_MODE

        proto_res = ProtocolVerificationResult(
            target_slug=slug,
            wiki_url=wt.candidate_url,
            reported_engine=wt.wiki_engine or "unknown",
            verdict=pv_enum,
            protocol_score=float(wt.protocol_score if wt.protocol_score is not None else 0.5),
            app_fingerprint=app_fps[0] if app_fps else None,
        )

        landing_bver: BrowserVerificationResult | None = None
        if wt.landing_screenshot_path and Path(wt.landing_screenshot_path).is_file():
            landing_bver = BrowserVerificationResult(
                page_url=wt.candidate_url,
                browser_engine="selenium_chrome_cdp",
                verdict=BrowserDOMVerdict.DOM_PROSE_CONFIRMED,
                browser_score=0.96,
                screenshot_full_path=wt.landing_screenshot_path,
            )

        norm_pages: list[NormalizedPage] = []
        for pg in wt.pages:
            try:
                bv_enum = BrowserDOMVerdict(pg.browser_verdict or "SKIPPED")
            except ValueError:
                bv_enum = BrowserDOMVerdict.SKIPPED

            pg_bver = BrowserVerificationResult(
                page_url=pg.canonical_url,
                browser_engine=pg.browser_engine or "offline_selectolax",
                verdict=bv_enum,
                browser_score=float(pg.browser_score if pg.browser_score is not None else 0.5),
                final_url=pg.url,
                page_title=pg.title or "",
                wiki_container_selector=pg.wiki_container_selector,
                screenshot_full_path=pg.screenshot_full_path,
                screenshot_element_path=pg.screenshot_element_path,
                cdp_network_summary=CDPNetworkSummary(**(pg.cdp_network_summary_json or {}))
                if isinstance(pg.cdp_network_summary_json, dict) and pg.cdp_network_summary_json
                else CDPNetworkSummary(),
                runtime_telemetry=RuntimeTelemetry(**(pg.runtime_telemetry_json or {}))
                if isinstance(pg.runtime_telemetry_json, dict) and pg.runtime_telemetry_json
                else RuntimeTelemetry(),
            )

            dp_by_rev: dict[int | None, list[DecodedPayloadRecord]] = {}
            for dp in pg.decoded_payloads:
                dp_by_rev.setdefault(dp.revision_id, []).append(
                    DecodedPayloadRecord(
                        payload_id=dp.id,
                        decode_depth=dp.decode_depth,
                        transform_chain=dp.transform_chain,
                        raw_sha256=dp.raw_sha256,
                        encoded_snippet=dp.encoded_snippet,
                        decoded_text_redacted=dp.decoded_text_redacted,
                        referenced_urls=list(dp.referenced_urls_json or []),
                        contains_executable_js=dp.contains_executable_js,
                        contains_antibot_harness=dp.contains_antibot_harness,
                    )
                )

            findings_by_rev: dict[int | None, list[WikiFinding]] = {}
            for wf in pg.findings:
                if curated_ids is not None and wf.id not in curated_ids:
                    continue
                findings_by_rev.setdefault(wf.revision_id, []).append(wf)

            norm_revs: list[NormalizedRevision] = []
            for rev in sorted(pg.revisions, key=lambda r: (r.sequence_num, r.id)):
                rev_findings_rows = findings_by_rev.get(rev.id, [])
                norm_findings: list[NormalizedFinding] = []
                for wf in rev_findings_rows:
                    raw_findings_total += 1
                    cur_item = curated_map.get(wf.id)
                    try:
                        v_enum = ValidationVerdict(wf.validation_verdict or "VERIFIED_TRUE_POSITIVE")
                    except ValueError:
                        v_enum = ValidationVerdict.VERIFIED_TRUE_POSITIVE
                    verdict_totals[v_enum] += 1
                    rv_c = rule_verdicts.setdefault(wf.rule_id, {v.value: 0 for v in ValidationVerdict})
                    rv_c[v_enum.value] += 1

                    sb_dict = wf.score_breakdown_json or {}
                    sb = (
                        CompositeScoreBreakdown(**sb_dict)
                        if {"g_hard", "s_struct", "s_proto", "s_browser", "s_sig", "s_corpus", "final_score", "verdict"} <= set(sb_dict.keys())
                        else CompositeScoreBreakdown(
                            g_hard=1.0,
                            s_struct=1.0,
                            s_proto=proto_res.protocol_score,
                            s_browser=pg_bver.browser_score,
                            s_sig=float(wf.confidence_score),
                            s_corpus=float(wf.corpus_score or 0.0),
                            final_score=float(wf.confidence_score),
                            verdict=v_enum,
                        )
                    )
                    ev_meta = wf.evidence_metadata_json or {}
                    sig_res = SigVerificationResult(
                        rule_id=wf.rule_id,
                        passed=(wf.semantic_status or "SEMANTIC_MATCH") != "SEMANTIC_REJECTED",
                        semantic_score=sb.s_sig,
                        status=wf.semantic_status or "SEMANTIC_MATCH",
                        reason=wf.semantic_reason or "Verified inline during Pass 2 crawl.",
                        matched_token=wf.clean_matched_token or "",
                        extracted_artifacts=ev_meta.get("semantic_artifacts") or {},
                        rule_doc_relpath=f"docs/sigs/{wf.rule_id}.md",
                    )
                    cm = CorpusCorrelationMatch(
                        corpus_score=float(wf.corpus_score or 0.0),
                        summary=wf.corpus_summary or "",
                    )
                    g_decs = [
                        GateDecision(**g)
                        for g in (wf.gate_decisions_json or [])
                        if isinstance(g, dict) and "gate_id" in g and "passed" in g and "reason" in g
                    ]
                    nf = NormalizedFinding(
                        uid=f"db_{wf.id}_{wf.rule_id}",
                        raw=ExportedFindingRecord(
                            finding_id=wf.id,
                            finding_fingerprint=wf.finding_fingerprint,
                            rule_id=wf.rule_id,
                            family=wf.family,
                            technique_lane=wf.technique_lane,
                            severity=wf.severity,
                            confidence_score=float(wf.confidence_score),
                            matched_snippet=wf.matched_snippet,
                            evidence_metadata=ev_meta,
                            priority_tag=cur_item.priority_tag if cur_item else None,
                            reviewer_note=cur_item.reviewer_note if cur_item else None,
                            wiki_target_id=wt.id,
                            wiki_url=wt.candidate_url,
                            wiki_engine=wt.wiki_engine,
                            ai_verdict=wt.ai_verdict,
                            page_id=pg.id,
                            page_url=pg.canonical_url,
                            page_slug=pg.page_slug,
                            page_http_status=pg.http_status,
                            revision_id=rev.id,
                            sequence_num=rev.sequence_num,
                            author_handle=rev.author_handle,
                        ),
                        sanitized_author_handle=rev.author_handle,
                        handle_was_sanitized=bool(rev.handle_was_sanitized),
                        gate_decisions=g_decs,
                        hard_rejected=(v_enum == ValidationVerdict.REJECTED_FALSE_POSITIVE and sb.g_hard == 0.0),
                        browser_result=pg_bver,
                        sig_result=sig_res,
                        corpus_match=cm,
                        score_breakdown=sb,
                        verdict=v_enum,
                        clean_matched_token=wf.clean_matched_token or "",
                        focused_context_slice=wf.focused_context_slice or "",
                        enclosing_envelope_or_post=wf.enclosing_envelope_or_post or "",
                        formatted_decoded_layers=list(ev_meta.get("formatted_decoded_layers") or []),
                    )
                    norm_findings.append(nf)

                ep = rev.extracted_post
                norm_revs.append(
                    NormalizedRevision(
                        revision_key=f"rid:{rev.id}",
                        revision_id=rev.id,
                        sequence_num=rev.sequence_num,
                        external_rev_id=rev.external_rev_id,
                        author_handle=rev.author_handle,
                        sanitized_author_handle=rev.author_handle,
                        revision_timestamp=rev.revision_timestamp.isoformat() if rev.revision_timestamp else None,
                        has_authoritative_timestamp=bool(
                            rev.revision_timestamp
                            and (
                                bool(rev.external_rev_id)
                                or "api.php" in (pg.canonical_url or "").lower()
                                or "<time" in (rev.raw_html_redacted or "").lower()
                                or (wt.wiki_engine or "").lower() == "mediawiki"
                            )
                        ),
                        sha256_raw=rev.sha256_raw,
                        diff_kind=ep.diff_kind if ep else "initial_post",
                        clock_drift_hours=ep.clock_drift_hours if ep else None,
                        has_delimiter_envelope=bool(ep.has_delimiter_envelope) if ep else False,
                        extracted_post_text=ep.post_text_redacted if ep else "",
                        cleaned_text=rev.cleaned_text_redacted,
                        raw_html=rev.raw_html_redacted,
                        isolated_wiki_prose=rev.isolated_wiki_prose_redacted or (ep.post_text_redacted if ep else ""),
                        decoded_payloads=dp_by_rev.get(rev.id, []),
                        findings=norm_findings,
                        is_catchall_clone=bool(rev.is_catchall_clone),
                        canonical_clone_of=rev.canonical_clone_of,
                    )
                )

            norm_pages.append(
                NormalizedPage(
                    page_key=f"pid:{pg.id}",
                    page_id=pg.id,
                    page_url=pg.canonical_url,
                    page_slug=pg.page_slug,
                    page_kind=pg.page_kind,
                    page_title=pg.title,
                    page_http_status=pg.http_status,
                    was_deleted_and_recreated=pg.was_deleted_and_recreated,
                    recreation_count=pg.recreation_count,
                    is_static_asset=bool(pg.is_static_asset),
                    is_error_or_tombstone=bool(pg.is_error_or_tombstone),
                    revisions=norm_revs,
                    browser_result=pg_bver,
                )
            )

        all_target_findings = [f for p in norm_pages for r in p.revisions for f in r.findings]
        if curated_only and not all_target_findings:
            continue
        if not all_target_findings and wt.ai_verdict not in ("rejected_non_wiki",) and not wt.detected_app_name:
            continue

        if all_target_findings:
            best_s = max(f.score_breakdown.final_score if f.score_breakdown else 0.0 for f in all_target_findings)
            t_verdict = classify_verdict(best_s)
        else:
            best_s = 0.0
            t_verdict = ValidationVerdict.REJECTED_FALSE_POSITIVE

        norm_targets.append(
            NormalizedTarget(
                target_slug=slug,
                wiki_target_id=wt.id,
                wiki_url=wt.candidate_url,
                wiki_title=wt.page_title,
                wiki_engine=wt.wiki_engine,
                wiki_confidence_score=float(wt.wiki_confidence_score or 0.0),
                reported_ai_verdict=wt.ai_verdict,
                reported_ai_score=float(wt.ai_activity_score or 0.0),
                dominant_population=wt.dominant_population,
                ip_address=wt.ip_address,
                cidr_subnet=wt.cidr_subnet,
                port=wt.port,
                hostname=wt.hostname,
                host_cluster_id=cid,
                pages=norm_pages,
                app_fingerprints=app_fps,
                protocol_result=proto_res,
                landing_browser_result=landing_bver,
                target_score=round(best_s, 4),
                target_verdict=t_verdict,
                rejection_summary=wt.rejection_summary or "",
            )
        )

    host_clusters = [
        HostCluster(cluster_id=cid, target_slugs=slugs, primary_target_slug=slugs[0])
        for cid, slugs in sorted(clusters_by_id.items())
    ]
    verified_targets_n = sum(1 for t in norm_targets if t.target_verdict in _ACTIVE_VERDICTS)
    summary = ValidationRunSummary(
        run_id=rid,
        mode="live_db",
        browser_engine=settings.pass2_browser_engine,
        input_files_count=1,
        input_bytes_total=0,
        raw_findings_total=raw_findings_total,
        unique_findings_evaluated=raw_findings_total,
        targets_total=len(norm_targets),
        host_clusters_total=len(host_clusters),
        verified_true_positives=verdict_totals[ValidationVerdict.VERIFIED_TRUE_POSITIVE],
        corroborated_suspicious=verdict_totals[ValidationVerdict.CORROBORATED_SUSPICIOUS],
        needs_llm_review=verdict_totals[ValidationVerdict.NEEDS_LLM_REVIEW],
        rejected_false_positives=verdict_totals[ValidationVerdict.REJECTED_FALSE_POSITIVE],
        verified_wiki_targets=verified_targets_n,
        rejected_targets=len(norm_targets) - verified_targets_n,
        gate_rejection_counts=gate_totals,
        rule_verdict_counts=rule_verdicts,
    )
    res = ValidationRunResult(summary=summary, host_clusters=host_clusters, targets=norm_targets)
    compile_evidence_vault(res, output_dir)
    return res
