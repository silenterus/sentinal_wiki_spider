"""Deep read-only audit of ALL 78 targets + login-wall/FP inspection on real DB."""
from __future__ import annotations

import json
import sqlite3
import sys
import time
from collections import Counter
from pathlib import Path

from sentinal_wiki_spider.crawler.frontier import (
    PriorityFrontierQueue,
    classify_access_restriction,
)
from sentinal_wiki_spider.crawler.selenium_browser import verify_page_offline_dom
from sentinal_wiki_spider.db.repositories import ANCHOR_SWARM_RULES, POST_DISCLOSURE_PROBE_RULES
from sentinal_wiki_spider.forensics.corpus_correlator import get_cached_correlator
from sentinal_wiki_spider.forensics.noise_gates import (
    check_g3_http_status_and_tombstone,
    is_static_asset_url,
)
from sentinal_wiki_spider.forensics.scoring import compute_composite_score, compute_cooccurrence_bonus
from sentinal_wiki_spider.forensics.sig_verifiers.common import unwrap_carrier_layers
from sentinal_wiki_spider.forensics.signatures import evaluate_signatures
from sentinal_wiki_spider.validation_models import (
    ExportedFindingRecord,
    NormalizedFinding,
    NormalizedPage,
    NormalizedRevision,
    SigVerificationResult,
)

DB_PATH = Path(r"i:\OwnProjects\wiki\sentinal_wiki_spider\data\sentinal_wiki_spider.db")


def main() -> None:
    con = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    cur = con.cursor()
    correlator = get_cached_correlator()

    print("=== 1. INSPECT USABLE PAGES ON LOGIN/BOT-WALL TARGETS ===")
    for tid in (4764, 4766, 4772, 4802, 4758):
        cur.execute("SELECT candidate_url, wiki_engine FROM wiki_targets WHERE id = ?", (tid,))
        t = cur.fetchone()
        fq = PriorityFrontierQueue(seed_urls=[t["candidate_url"]])
        cur.execute(
            """
            SELECT p.canonical_url, p.page_slug, p.page_kind, p.title, p.http_status,
                   r.raw_html_redacted, r.cleaned_text_redacted
            FROM wiki_pages p
            JOIN wiki_revisions r ON r.page_id = p.id
            WHERE p.wiki_target_id = ?
            """,
            (tid,),
        )
        rows = cur.fetchall()
        usable_samples = []
        restr_counts: Counter[str] = Counter()
        for r in rows:
            u = r["canonical_url"] or ""
            if not fq.is_in_scope(u):
                restr_counts["OUT_OF_SCOPE"] += 1
                continue
            res = classify_access_restriction(
                r["http_status"] or 200,
                r["raw_html_redacted"] or "",
                final_url=u,
                title=r["title"] or "",
            )
            if res:
                restr_counts[res] += 1
            else:
                restr_counts["USABLE"] += 1
                if len(usable_samples) < 5:
                    txt = (r["cleaned_text_redacted"] or "").replace("\n", " ")[:140]
                    usable_samples.append((r["http_status"], r["page_kind"], r["title"], u[-60:], txt))
        print(f"[{tid}] {t['candidate_url']} -> {dict(restr_counts)}")
        for s in usable_samples:
            print("   USABLE:", s)

    print("\n=== 2. INSPECT 4629 (fabien.benetou.fr) & 4673 (dorfwiki) & 4780 (gruender) & 4788 (thelop) ===")
    for tid in (4629, 4673, 4780, 4788):
        cur.execute("SELECT candidate_url, wiki_engine FROM wiki_targets WHERE id = ?", (tid,))
        t = cur.fetchone()
        fq = PriorityFrontierQueue(seed_urls=[t["candidate_url"]])
        cur.execute(
            """
            SELECT p.canonical_url, p.page_slug, p.page_kind, p.title, p.http_status,
                   r.raw_html_redacted, r.cleaned_text_redacted, r.author_handle, r.revision_timestamp, r.external_rev_id
            FROM wiki_pages p
            JOIN wiki_revisions r ON r.page_id = p.id
            WHERE p.wiki_target_id = ?
            """,
            (tid,),
        )
        rows = cur.fetchall()
        print(f"\n[{tid}] {t['candidate_url']} (rows={len(rows)})")
        for r in rows:
            u = r["canonical_url"] or ""
            if not fq.is_in_scope(u):
                continue
            raw_html = r["raw_html_redacted"] or ""
            dom_res = verify_page_offline_dom(
                raw_html=raw_html,
                extracted_post_text=r["cleaned_text_redacted"] or "",
                cleaned_text=r["cleaned_text_redacted"] or "",
                wiki_engine=t["wiki_engine"],
                page_url=u,
            )
            iso = dom_res.isolated_wiki_prose
            matches = evaluate_signatures(
                iso,
                url=u,
                context={
                    "page_slug": r["page_slug"] or "",
                    "page_kind": r["page_kind"] or "article",
                    "author": r["author_handle"] or "(unattributed)",
                    "wiki_engine": t["wiki_engine"],
                    "raw_html": raw_html,
                    "revision_timestamp": r["revision_timestamp"],
                    "has_authoritative_timestamp": bool(
                        r["revision_timestamp"]
                        and (bool(r["external_rev_id"]) or "api.php" in u.lower() or "<time" in raw_html.lower() or t["wiki_engine"] == "mediawiki")
                    ),
                },
                verify_semantics=True,
                isolated_prose=iso,
                is_authentic_wiki=True,
            )
            if matches:
                for m in matches:
                    nf = NormalizedFinding(
                        uid="x",
                        raw=ExportedFindingRecord(
                            rule_id=m.rule_id,
                            matched_snippet=m.matched_snippet,
                            evidence_metadata=dict(m.evidence_metadata),
                            page_url=u,
                            page_slug=r["page_slug"] or "",
                            author_handle=r["author_handle"] or "(unattributed)",
                        ),
                        sanitized_author_handle=r["author_handle"] or "(unattributed)",
                    )
                    nf.sig_result = SigVerificationResult(
                        rule_id=m.rule_id,
                        passed=True,
                        semantic_score=float(m.evidence_metadata.get("semantic_score", 0.85)),
                        status="SEMANTIC_MATCH",
                        reason="ok",
                        matched_token=m.matched_snippet,
                        extracted_artifacts=dict(m.evidence_metadata.get("semantic_artifacts") or {}),
                    )
                    cm = correlator.correlate(
                        nf,
                        NormalizedRevision(revision_key="r", isolated_wiki_prose=iso),
                        NormalizedPage(page_key="p", page_url=u, page_slug=r["page_slug"] or ""),
                        isolated_prose=iso,
                    )
                    print(
                        f"  HIT {m.rule_id} on {r['page_slug']} | snip={m.matched_snippet[:60]!r} | "
                        f"ids={m.evidence_metadata.get('matched_identifiers') or (m.evidence_metadata.get('semantic_artifacts') or {}).get('matched_identifiers')} | "
                        f"corpus={cm.corpus_score} ({cm.summary[:60]})"
                    )

    print("\n=== 3. FULL FRESH CONTENT SCAN ACROSS ALL 70 NON-INCIDENT FP TARGETS ===")
    true_pos_ids = {4673, 4762, 4717, 4721, 4763, 4734, 4780, 4788}
    probe_ids = {4619, 4759, 4787, 4791}
    cur.execute(
        """
        SELECT id, candidate_url, wiki_engine
        FROM wiki_targets
        WHERE ai_verdict = 'confirmed_ai_swarm' AND pass2_status = 'completed'
        ORDER BY id
        """
    )
    fp_targets = [row for row in cur.fetchall() if row["id"] not in true_pos_ids]
    any_fp_found = 0
    for t in fp_targets:
        t0 = time.monotonic()
        tid = t["id"]
        url = t["candidate_url"]
        eng = t["wiki_engine"]
        print(f"Scanning [{tid}] {url} ...", flush=True)
        fq = PriorityFrontierQueue(seed_urls=[url])
        cur.execute(
            """
            SELECT p.canonical_url, p.page_slug, p.page_kind, p.title, p.http_status,
                   r.raw_html_redacted, r.cleaned_text_redacted, r.author_handle, r.revision_timestamp, r.external_rev_id
            FROM wiki_pages p
            JOIN wiki_revisions r ON r.page_id = p.id
            WHERE p.wiki_target_id = ?
            """,
            (tid,),
        )
        rows = cur.fetchall()
        non_probe_hits = []
        probe_hits = 0
        for r in rows:
            u = r["canonical_url"] or ""
            if is_static_asset_url(u)[0] or not fq.is_in_scope(u):
                continue
            raw_html = r["raw_html_redacted"] or ""
            g3 = check_g3_http_status_and_tombstone(
                http_status=r["http_status"] or 200,
                raw_html=raw_html,
                page_url=u,
                title=r["title"] or "",
            )
            if not g3.passed:
                continue
            dom_res = verify_page_offline_dom(
                raw_html=raw_html,
                extracted_post_text=r["cleaned_text_redacted"] or "",
                cleaned_text=r["cleaned_text_redacted"] or "",
                wiki_engine=eng,
                page_url=u,
            )
            iso = dom_res.isolated_wiki_prose
            matches = evaluate_signatures(
                iso,
                url=u,
                context={
                    "page_slug": r["page_slug"] or "",
                    "page_kind": r["page_kind"] or "article",
                    "author": r["author_handle"] or "(unattributed)",
                    "wiki_engine": eng,
                    "raw_html": raw_html,
                    "revision_timestamp": r["revision_timestamp"],
                    "has_authoritative_timestamp": bool(
                        r["revision_timestamp"]
                        and (bool(r["external_rev_id"]) or "api.php" in u.lower() or "<time" in raw_html.lower() or eng == "mediawiki")
                    ),
                },
                verify_semantics=True,
                isolated_prose=iso,
                is_authentic_wiki=True,
            )
            for m in matches:
                if m.rule_id in POST_DISCLOSURE_PROBE_RULES:
                    probe_hits += 1
                else:
                    non_probe_hits.append((m.rule_id, r["page_slug"], (m.matched_snippet or "")[:55]))
        if non_probe_hits:
            any_fp_found += 1
            print(f"FP LEAK [{tid}] {url} ({eng}) -> {len(non_probe_hits)} non-probe hits (probes={probe_hits}):")
            for h in non_probe_hits[:5]:
                print("   ", h)
            if len(non_probe_hits) > 5:
                print(f"    ... +{len(non_probe_hits)-5} more")
        elif tid in probe_ids:
            print(f"OK PROBE [{tid}] {url} -> 0 non-probe, {probe_hits} post-disclosure probes")

    print(f"\nTotal FP targets with >=1 non-probe content hit: {any_fp_found}/{len(fp_targets)}")
    con.close()


if __name__ == "__main__":
    main()
