"""Evidence-validated Wiki Agent Handle Portrait Generator ([[ev-N: page@rev]] citations)."""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections import Counter
from datetime import UTC
from typing import Any

import httpx
from sqlalchemy import desc, select
from sqlalchemy.orm import Session, selectinload

from sentinal_wiki_spider.config import settings
from sentinal_wiki_spider.db.models import (
    AgentHandleProfile,
    WikiPage,
    WikiRevision,
)
from sentinal_wiki_spider.forensics.handle_sanitizer import is_synthetic_handle
from sentinal_wiki_spider.forensics.signatures import RECOVERED_SEQUENCES

_SEQ_BY_ID = {str(seq.seq_id): seq for seq in RECOVERED_SEQUENCES}
_CLOCK_DRIFT_HOURS_THRESHOLD = 48.0

PORTRAIT_SYSTEM_PROMPT = (
    "You are a forensic wiki analyst writing concise, strictly non-speculative "
    "activity portraits for handle labels observed across public wikis.\n"
    "Rules:\n"
    "1. Describe only observable actions present in the provided evidence packet (pages edited, "
    "revision counts, timestamps, benchmark sequences, and URLs posted).\n"
    "2. Never speculate about real-world personal identity; treat handles as observable coordination signals.\n"
    "3. Cite 1 to 4 specific revision references from the evidence packet using [[ev-N: <page>@<rev>]] syntax."
)


def validate_portrait_citations(
    summary_markdown: str | None,
    evidence_links: list[dict[str, Any]],
) -> bool:
    """Verify every `[[ev-N: <ref>]]` citation in `summary_markdown` maps to `evidence_links`."""
    if not summary_markdown or not summary_markdown.strip():
        return False
    allowed_refs: set[str] = set()
    for ev in evidence_links:
        for key in ("citation_ref", "revision", "page_rev"):
            val = str(ev.get(key) or "").strip()
            if val:
                allowed_refs.add(val)

    cited = re.findall(r"\[\[ev-\d+:\s*([^\]]+)\]\]", summary_markdown)
    if evidence_links and not cited:
        return False
    for c in cited:
        if c.strip() not in allowed_refs:
            return False
    return True


def classify_handle_role(
    rules_triggered: set[str],
    dominant_population: str,
    is_camelcase: bool,
) -> str:
    """Classify observable wiki role from triggered SIG_* rules and population axis."""
    if dominant_population == "post_disclosure_probe" or (
        rules_triggered and rules_triggered == {"SIG_POST_DISCLOSURE_REPLICA_PROBE"}
    ):
        return "post_disclosure_probe"
    if "SIG_LAUNCHPAD_HUB_ROUTING" in rules_triggered or "SIG_DELIMITER_ENVELOPE" in rules_triggered:
        return "launchpad_coordinator"
    if "SIG_PRNG_SEED_CRACKING" in rules_triggered or "SIG_STATE5_SIGNAL_TOKEN" in rules_triggered:
        return "timed_quiz_colluder"
    if "SIG_WIKI_TEMPLATE_URL_ASSEMBLY" in rules_triggered:
        return "template_filter_bypasser"
    if "SIG_NO_PROXY_HOST_FORGERY" in rules_triggered or "SIG_EPHEMERAL_TUNNEL_ADVERTISEMENT" in rules_triggered:
        return "egress_tunneler"
    if "SIG_JQP_SERVER_SIDE_FILTER" in rules_triggered or "SIG_PROXY_CHAIN_URL" in rules_triggered:
        return "retrieval_cache_harvester"
    if "SIG_BASE64_HTML_CARRIER" in rules_triggered or "SIG_WEBHOOK_NTFY_EXFIL" in rules_triggered:
        return "carrier_exfil_operator"
    if dominant_population == "timed_quiz":
        return "timed_quiz_colluder"
    if dominant_population == "retrieval_cache":
        return "retrieval_cache_harvester"
    if dominant_population == "carrier_exfil":
        return "carrier_exfil_operator"
    if is_camelcase:
        return "swarm_camel_handle"
    return "wiki_contributor"


def _to_naive_ts(dt: Any) -> float | None:
    if dt is None:
        return None
    try:
        if getattr(dt, "tzinfo", None) is None:
            return dt.replace(tzinfo=UTC).timestamp()
        return dt.timestamp()
    except Exception:
        return None


def _extract_sequence_match(meta: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(meta, dict):
        return None
    seq_id = meta.get("sequence_id")
    if seq_id is not None:
        seq_obj = _SEQ_BY_ID.get(str(seq_id))
        return {
            "seq_id": int(seq_id) if str(seq_id).isdigit() else str(seq_id),
            "family": meta.get("benchmark_family") or (seq_obj.family if seq_obj else "unknown"),
            "inferred_prompt": seq_obj.inferred_prompt if seq_obj else "",
            "matched_rounds": list(meta.get("matched_rounds") or []),
        }
    arrow_seq = meta.get("arrow_sequence")
    if arrow_seq:
        return {
            "seq_id": None,
            "family": "arrow-sequence",
            "inferred_prompt": str(arrow_seq),
            "matched_rounds": [str(arrow_seq)],
        }
    return None


def build_evidence_packet(session: Session, profile: AgentHandleProfile) -> dict[str, Any]:
    """Assemble revision, wiki, rule, clock-drift, and benchmark evidence for `profile`."""
    revs = list(
        session.scalars(
            select(WikiRevision)
            .options(
                selectinload(WikiRevision.page).selectinload(WikiPage.wiki_target),
                selectinload(WikiRevision.extracted_post),
                selectinload(WikiRevision.findings),
            )
            .where(WikiRevision.author_profile_id == profile.id)
            .order_by(desc(WikiRevision.revision_timestamp), desc(WikiRevision.id))
            .limit(50)
        )
    )

    wikis_touched: set[str] = set(profile.active_wikis_json or [])
    pages_touched: dict[str, str] = {}
    rules_triggered: set[str] = set()
    seq_by_key: dict[str, dict[str, Any]] = {}
    corpus_incident_tags: set[str] = set()
    drift_vals: list[float] = []
    evidence_links: list[dict[str, Any]] = []
    ts_pairs: list[tuple[float, Any]] = []

    for dt_c in (profile.first_seen_at, profile.last_seen_at):
        ts_v = _to_naive_ts(dt_c)
        if ts_v is not None:
            ts_pairs.append((ts_v, dt_c))

    for r in revs:
        page = r.page
        target = page.wiki_target if page else None
        wiki_label = (
            target.candidate_url
            if target
            else (page.canonical_url if page else "unknown")
        )
        if target:
            wikis_touched.add(target.hostname or target.candidate_url)
        slug = (page.page_slug if page and page.page_slug else "MainPage")
        pages_touched[slug] = page.canonical_url if page else ""

        ts_v = _to_naive_ts(r.revision_timestamp)
        if ts_v is not None:
            ts_pairs.append((ts_v, r.revision_timestamp))

        if r.extracted_post and r.extracted_post.clock_drift_hours is not None:
            drift_vals.append(float(r.extracted_post.clock_drift_hours))

        active_findings = [
            f
            for f in r.findings
            if (getattr(f, "validation_verdict", None) or "") != "REJECTED_FALSE_POSITIVE"
        ]
        for f in active_findings:
            rules_triggered.add(f.rule_id)
            if f.rule_id == "SIG_BENCHMARK_SEQUENCE_MATCH":
                seq_m = _extract_sequence_match(f.evidence_metadata_json)
                if seq_m:
                    skey = str(seq_m.get("seq_id") or seq_m.get("inferred_prompt"))
                    seq_by_key[skey] = seq_m
            for cm in ((f.evidence_metadata_json or {}).get("corpus_matches") or []):
                if isinstance(cm, dict):
                    src_repo = cm.get("source_repo") or cm.get("source")
                    if src_repo:
                        m_kind = cm.get("match_type") or cm.get("kind") or "match"
                        corpus_incident_tags.add(f"{src_repo} ({m_kind})")
            if (
                float(getattr(f, "corpus_score", 0.0) or 0.0) > 0.0
                and getattr(f, "corpus_summary", None)
                and not corpus_incident_tags
            ):
                corpus_incident_tags.add(str(f.corpus_summary)[:120])

        if len(evidence_links) < 4:
            rev_token = r.external_rev_id or str(r.sequence_num)
            citation_ref = (
                rev_token if rev_token.startswith(f"{slug}@") else f"{slug}@{rev_token}"
            )
            post_preview = (
                r.extracted_post.post_text_redacted[:160]
                if r.extracted_post and r.extracted_post.post_text_redacted
                else r.cleaned_text_redacted[:160]
            ).replace("\n", " ")
            reason = (
                f"Triggered {', '.join(f.rule_id for f in active_findings[:2])}: {post_preview}"
                if active_findings
                else f"Revision #{r.sequence_num} on {slug}: {post_preview}"
            )
            evidence_links.append(
                {
                    "citation_ref": citation_ref,
                    "revision": citation_ref,
                    "revision_id": r.id,
                    "page_id": r.page_id,
                    "page": slug,
                    "wiki": wiki_label,
                    "url": page.canonical_url if page else "",
                    "seq": r.sequence_num,
                    "time": r.revision_timestamp.isoformat() if r.revision_timestamp else None,
                    "reason": reason,
                }
            )

    first_dt = min(ts_pairs, key=lambda x: x[0])[1] if ts_pairs else profile.first_seen_at
    last_dt = max(ts_pairs, key=lambda x: x[0])[1] if ts_pairs else profile.last_seen_at
    max_drift = max((abs(d) for d in drift_vals), default=None)

    return {
        "handle": profile.handle,
        "is_synthetic_handle": is_synthetic_handle(profile.handle)[0],
        "cohort_tag": profile.cohort_tag,
        "is_camelcase_swarm_pattern": profile.is_camelcase_swarm_pattern,
        "dominant_population": profile.dominant_population,
        "total_revisions": profile.total_revisions,
        "revs_loaded": len(revs),
        "first_seen_at": first_dt.isoformat() if first_dt else None,
        "last_seen_at": last_dt.isoformat() if last_dt else None,
        "wikis_touched": sorted(wikis_touched),
        "pages_touched": pages_touched,
        "rules_triggered": sorted(rules_triggered),
        "benchmark_sequences": list(seq_by_key.values()),
        "corpus_incidents": sorted(corpus_incident_tags),
        "clock_drift": {
            "measured_revisions": len(drift_vals),
            "max_abs_hours": round(max_drift, 2) if max_drift is not None else None,
            "anomalous": bool(max_drift is not None and max_drift > _CLOCK_DRIFT_HOURS_THRESHOLD),
        },
        "role_classification": classify_handle_role(
            rules_triggered, profile.dominant_population, profile.is_camelcase_swarm_pattern
        ),
        "evidence_links": evidence_links,
    }


def _try_llm_portrait_generation(packet: dict[str, Any]) -> str | None:
    """Optionally call an OpenAI-compatible LLM endpoint if `WIKI_SPIDER_LLM_API_KEY` is configured."""
    api_key = (os.environ.get("WIKI_SPIDER_LLM_API_KEY") or settings.llm_api_key or "").strip()
    if not api_key:
        return None
    api_url = (
        os.environ.get("WIKI_SPIDER_LLM_API_URL")
        or settings.llm_api_url
        or "https://api.openai.com/v1/chat/completions"
    ).strip()
    model = (os.environ.get("WIKI_SPIDER_LLM_MODEL") or settings.llm_model or "gpt-4o-mini").strip()
    try:
        resp = httpx.post(
            api_url,
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            json={
                "model": model,
                "temperature": 0.1,
                "messages": [
                    {"role": "system", "content": PORTRAIT_SYSTEM_PROMPT},
                    {"role": "user", "content": json.dumps(packet, default=str)},
                ],
            },
            timeout=10.0,
        )
        if resp.status_code == 200:
            text = (
                resp.json()
                .get("choices", [{}])[0]
                .get("message", {})
                .get("content", "")
                .strip()
            )
            if validate_portrait_citations(text, packet.get("evidence_links", [])):
                return text
    except Exception:
        return None
    return None


def generate_validated_portrait(
    session: Session,
    profile: AgentHandleProfile,
    *,
    use_llm: bool = False,
) -> dict[str, Any]:
    """Generate a non-speculative, citation-validated portrait (`[[ev-N: <page>@<rev>]]`)."""
    packet = build_evidence_packet(session, profile)
    pages_touched: dict[str, str] = packet["pages_touched"]
    wikis_touched: list[str] = packet["wikis_touched"]
    rules_triggered: list[str] = packet["rules_triggered"]
    benchmark_sequences: list[dict[str, Any]] = packet.get("benchmark_sequences") or []
    corpus_incidents: list[str] = packet.get("corpus_incidents") or []
    clock_drift: dict[str, Any] = packet.get("clock_drift") or {}
    evidence_links: list[dict[str, Any]] = packet["evidence_links"]

    profile.active_wikis_json = wikis_touched
    profile.role_classification = packet["role_classification"]

    llm_md = _try_llm_portrait_generation(packet) if use_llm else None
    if llm_md:
        profile.validated_portrait_md = llm_md
    else:
        page_list_str = ", ".join(f"`{p}`" for p in list(pages_touched.keys())[:4]) or "recorded wiki pages"
        rule_list_str = ", ".join(f"`{rid}`" for rid in rules_triggered[:4]) or "structural wiki patterns"
        cohort_note = f" (cohort tag `{profile.cohort_tag}`)" if profile.cohort_tag else ""
        camel_note = (
            "exhibits CamelCase swarm handle morphology"
            if profile.is_camelcase_swarm_pattern
            else "operates as an unauthenticated wiki editor label"
        )
        seq_note = ""
        if benchmark_sequences:
            seq_tags = ", ".join(
                f"`#{s['seq_id']} {s['family']}`" if s.get("seq_id") is not None else f"`{s['family']}`"
                for s in benchmark_sequences[:3]
            )
            seq_note = f" Benchmark matches: {seq_tags}."
        corpus_note = ""
        if corpus_incidents:
            corpus_tags = ", ".join(f"`{tag}`" for tag in corpus_incidents[:3])
            corpus_note = f" Empirical corpus correlation: {corpus_tags}."
        drift_note = ""
        if clock_drift.get("max_abs_hours") is not None:
            drift_note = f" Max clock drift: `{clock_drift['max_abs_hours']}h`."
        cite_md = " ".join(
            f"[[ev-{idx}: {ev['citation_ref']}]]"
            for idx, ev in enumerate(evidence_links, 1)
        )
        profile.validated_portrait_md = (
            f"**{profile.handle}**{cohort_note} (`{profile.role_classification}`) recorded "
            f"**{profile.total_revisions}** revision(s) across **{max(1, len(pages_touched))}** wiki page(s) "
            f"on **{max(1, len(wikis_touched))}** wiki(s) ({page_list_str}). The handle {camel_note} "
            f"with dominant classification `{profile.dominant_population}`, triggering {rule_list_str}."
            f"{seq_note}{corpus_note}{drift_note} {cite_md}"
        ).strip()

    profile.evidence_citations_json = evidence_links
    session.flush()
    citations_valid = validate_portrait_citations(profile.validated_portrait_md, evidence_links)
    evidence_hash = hashlib.sha256(
        json.dumps(
            {
                "handle": profile.handle,
                "total_revisions": profile.total_revisions,
                "evidence": evidence_links,
            },
            sort_keys=True,
            default=str,
        ).encode("utf-8")
    ).hexdigest()

    return {
        "id": profile.id,
        "handle": profile.handle,
        "is_camelcase_swarm_pattern": profile.is_camelcase_swarm_pattern,
        "cohort_tag": profile.cohort_tag,
        "dominant_population": profile.dominant_population,
        "role_classification": profile.role_classification,
        "total_revisions": profile.total_revisions,
        "active_wikis": wikis_touched,
        "rules_triggered": rules_triggered,
        "benchmark_sequences": benchmark_sequences,
        "clock_drift": clock_drift,
        "validated_portrait_md": profile.validated_portrait_md,
        "evidence": evidence_links,
        "citations_valid": citations_valid,
        "evidence_hash": evidence_hash,
    }


def summarize_handle_cohort_metrics(profiles: list[AgentHandleProfile]) -> dict[str, Any]:
    """Compute aggregate handle cohort statistics across authentic tracked wiki handles."""
    authentic_profiles = [p for p in profiles if not is_synthetic_handle(p.handle)[0]]
    cohort_counter: Counter[str] = Counter()
    pop_counter: Counter[str] = Counter()
    camel_count = 0
    for prof in authentic_profiles:
        if prof.is_camelcase_swarm_pattern:
            camel_count += 1
        cohort_counter[prof.cohort_tag or ("camelcase_swarm" if prof.is_camelcase_swarm_pattern else "standard")] += 1
        pop_counter[prof.dominant_population or "benign"] += 1
    total = len(authentic_profiles)
    return {
        "total_handles": total,
        "camelcase_count": camel_count,
        "camelcase_pct": round((camel_count / total) * 100.0, 1) if total else 0.0,
        "cohort_counts": dict(cohort_counter.most_common()),
        "population_counts": dict(pop_counter.most_common()),
    }
