"""Read-only empirical replay audit against data/sentinal_wiki_spider.db."""
from __future__ import annotations

import json
import sqlite3
from collections import Counter
from pathlib import Path

from sentinal_wiki_spider.crawler.cdp_instrumentation import (
    extract_forms_from_html,
)
from sentinal_wiki_spider.crawler.selenium_browser import verify_page_offline_dom
from sentinal_wiki_spider.crawler.frontier import (
    PriorityFrontierQueue,
    classify_access_restriction,
)
from sentinal_wiki_spider.forensics.corpus_correlator import get_cached_correlator
from sentinal_wiki_spider.forensics.decoder import decode_recursive_payloads
from sentinal_wiki_spider.forensics.noise_gates import (
    check_g3_http_status_and_tombstone,
    is_static_asset_url,
)
from sentinal_wiki_spider.forensics.scoring import compute_composite_score
from sentinal_wiki_spider.forensics.sig_verifiers import (
    VerificationContext,
    verify_finding_semantics,
)
from sentinal_wiki_spider.forensics.sig_verifiers.common import unwrap_carrier_layers
from sentinal_wiki_spider.forensics.signatures import evaluate_signatures
from sentinal_wiki_spider.forensics.structural_signals import (
    analyze_wiki_structural_signals,
    parse_recent_changes_events,
)
from sentinal_wiki_spider.validation_models import (
    BrowserDOMVerdict,
    BrowserVerificationResult,
    CDPNetworkSummary,
    ExportedFindingRecord,
    NormalizedFinding,
    NormalizedPage,
    NormalizedRevision,
    NormalizedTarget,
    RuntimeTelemetry,
)

DB_PATH = Path(r"i:\OwnProjects\wiki\sentinal_wiki_spider\data\sentinal_wiki_spider.db")


def main() -> None:
    con = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    cur = con.cursor()

    cur.execute(
        """
        SELECT id, candidate_url, wiki_engine, ai_verdict, pass2_status,
               pages_crawled_count, findings_count, host_cluster_id
        FROM wiki_targets
        WHERE (ai_verdict = 'confirmed_ai_swarm' AND pass2_status = 'completed')
           OR id = 4788
        ORDER BY id
        """
    )
    targets = cur.fetchall()
    print(f"=== PART 1: REPLAYING STORED FINDINGS ACROSS {len(targets)} TARGETS ===")
    correlator = get_cached_correlator()

    for t in targets:
        tid = t["id"]
        url = t["candidate_url"]
        eng = t["wiki_engine"]
        fq = PriorityFrontierQueue(seed_urls=[url], max_depth=2, max_pages=100)

        cur.execute(
            """
            SELECT f.id as fid, f.rule_id, f.matched_snippet, f.evidence_metadata_json,
                   p.id as pid, p.url as purl, p.canonical_url, p.page_slug, p.page_kind, p.title,
                   p.http_status, p.browser_verdict, p.browser_score,
                   p.runtime_telemetry_json, p.cdp_network_summary_json,
                   r.id as rid, r.sequence_num, r.external_rev_id, r.author_handle,
                   r.revision_timestamp, r.raw_html_redacted, r.cleaned_text_redacted,
                   r.isolated_wiki_prose_redacted
            FROM wiki_findings f
            JOIN wiki_pages p ON p.id = f.page_id
            LEFT JOIN wiki_revisions r ON r.id = f.revision_id
            WHERE f.wiki_target_id = ?
            """,
            (tid,),
        )
        rows = cur.fetchall()
        kept = []
        rejected_reasons: Counter[str] = Counter()

        # Group by page_id so all_page_rule_ids is accurate
        page_rules_map: dict[int, set[str]] = {}
        for row in rows:
            page_rules_map.setdefault(row["pid"], set()).add(row["rule_id"])

        for row in rows:
            purl = row["canonical_url"] or row["purl"] or ""
            if is_static_asset_url(purl)[0] or not fq.is_in_scope(purl):
                rejected_reasons["OUT_OF_SCOPE_OR_BLOCKED_ACTION"] += 1
                continue
            raw_html = row["raw_html_redacted"] or ""
            http_status = row["http_status"] or 200
            g3 = check_g3_http_status_and_tombstone(
                http_status=http_status,
                raw_html=raw_html,
                page_url=purl,
                title=row["title"] or "",
            )
            if not g3.passed:
                rejected_reasons[g3.rejection_code or "G3"] += 1
                continue

            dom_res = verify_page_offline_dom(
                raw_html=raw_html,
                extracted_post_text=row["cleaned_text_redacted"] or "",
                cleaned_text=row["cleaned_text_redacted"] or "",
                wiki_engine=eng,
                page_url=purl,
            )
            iso_prose = dom_res.isolated_wiki_prose
            rt_dict = json.loads(row["runtime_telemetry_json"] or "{}") if row["runtime_telemetry_json"] else {}
            cdp_dict = json.loads(row["cdp_network_summary_json"] or "{}") if row["cdp_network_summary_json"] else {}
            bver = BrowserVerificationResult(
                page_url=purl,
                final_url=row["purl"] or purl,
                verdict=BrowserDOMVerdict.DOM_PROSE_CONFIRMED,
                browser_score=0.96,
                isolated_wiki_prose=iso_prose,
                runtime_telemetry=RuntimeTelemetry(**rt_dict) if isinstance(rt_dict, dict) and rt_dict else RuntimeTelemetry(),
                cdp_network_summary=CDPNetworkSummary(**cdp_dict) if isinstance(cdp_dict, dict) and cdp_dict else CDPNetworkSummary(),
            )
            em = json.loads(row["evidence_metadata_json"] or "{}") if row["evidence_metadata_json"] else {}
            fid = row["fid"]
            rid = row["rid"]
            pid = row["pid"]
            rule_id = row["rule_id"]

            nf = NormalizedFinding(
                uid=f"f_{fid}",
                raw=ExportedFindingRecord(
                    finding_id=fid,
                    rule_id=rule_id,
                    matched_snippet=row["matched_snippet"] or "",
                    evidence_metadata=em,
                    page_url=purl,
                    page_slug=row["page_slug"] or "",
                    wiki_url=url,
                    wiki_engine=eng,
                    author_handle=row["author_handle"] or "(unattributed)",
                ),
                sanitized_author_handle=row["author_handle"] or "(unattributed)",
                browser_result=bver,
            )
            has_auth_ts = bool(
                row["revision_timestamp"]
                and (
                    bool(row["external_rev_id"])
                    or "api.php" in purl.lower()
                    or "<time" in raw_html.lower()
                    or eng == "mediawiki"
                )
            )
            nrev = NormalizedRevision(
                revision_key=f"r_{rid}",
                sequence_num=row["sequence_num"] or 1,
                external_rev_id=row["external_rev_id"],
                author_handle=row["author_handle"] or "(unattributed)",
                sanitized_author_handle=row["author_handle"] or "(unattributed)",
                revision_timestamp=row["revision_timestamp"],
                has_authoritative_timestamp=has_auth_ts,
                raw_html=raw_html,
                cleaned_text=row["cleaned_text_redacted"] or "",
                extracted_post_text=row["cleaned_text_redacted"] or "",
                isolated_wiki_prose=iso_prose,
            )
            npage = NormalizedPage(
                page_key=f"p_{pid}",
                page_url=purl,
                page_slug=row["page_slug"] or "",
                page_kind=row["page_kind"] or "article",
                page_title=row["title"],
                page_http_status=http_status,
                browser_result=bver,
            )
            ntgt = NormalizedTarget(target_slug=f"t_{tid}", wiki_url=url, wiki_engine=eng)
            carriers = unwrap_carrier_layers(iso_prose)
            vctx = VerificationContext(
                finding=nf,
                revision=nrev,
                page=npage,
                target=ntgt,
                isolated_prose=iso_prose,
                decoded_carrier_layers=carriers,
                all_page_rule_ids=page_rules_map.get(pid, {rule_id}),
                browser_result=bver,
                is_authentic_wiki=True,
                forms=extract_forms_from_html(raw_html),
            )
            res = verify_finding_semantics(vctx)
            if res.passed:
                cm = correlator.correlate(
                    nf,
                    nrev,
                    npage,
                    isolated_prose=iso_prose,
                    decoded_carrier_texts=[c[1] for c in carriers],
                )
                bd = compute_composite_score(
                    g_hard=1.0,
                    s_struct=1.0,
                    s_proto=1.0,
                    s_browser=0.96,
                    s_sig=res.semantic_score,
                    s_corpus=cm.corpus_score,
                    b_cooccur=0.0,
                )
                kept.append(
                    (
                        rule_id,
                        row["page_slug"],
                        bd.final_score,
                        bd.verdict.value,
                        res.matched_token[:45],
                        res.reason[:70],
                    )
                )
            else:
                rejected_reasons[f"SEM:{rule_id}"] += 1

        if kept:
            print(f"[{tid}] {url} ({eng}) -> SURVIVED {len(kept)}/{len(rows)}")
            for k in kept[:6]:
                print("   ", k)
            if len(kept) > 6:
                print(f"    ... +{len(kept)-6} more")
        elif len(rows) > 0:
            print(f"[{tid}] {url} -> 0/{len(rows)} | {rejected_reasons.most_common(3)}")

    print("\n=== PART 2: FRESH SCAN ON KEY TRUE POSITIVES, PROBES, LOGIN WALLS & THELOP ===")
    key_ids = [
        4673, 4762, 4717, 4721, 4763, 4734, 4780, 4788,  # True Positives + Thelop
        4619, 4759, 4787, 4791,  # Post-disclosure probes
        4764, 4766, 4772, 4802, 4758,  # Login walls / Cloudflare
    ]
    for tid in key_ids:
        cur.execute("SELECT id, candidate_url, wiki_engine, ai_verdict FROM wiki_targets WHERE id = ?", (tid,))
        t = cur.fetchone()
        if not t:
            continue
        url, eng = t["candidate_url"], t["wiki_engine"]
        fq = PriorityFrontierQueue(seed_urls=[url], max_depth=2, max_pages=100)
        cur.execute(
            """
            SELECT p.id as pid, p.url as purl, p.canonical_url, p.page_slug, p.page_kind, p.title, p.http_status,
                   r.raw_html_redacted, r.cleaned_text_redacted, r.author_handle, r.revision_timestamp, r.external_rev_id
            FROM wiki_pages p
            JOIN wiki_revisions r ON r.page_id = p.id
            WHERE p.wiki_target_id = ?
            """,
            (tid,),
        )
        p_rows = cur.fetchall()
        login_cnt = 0
        bot_cnt = 0
        usable_cnt = 0
        rule_hits: Counter[str] = Counter()
        unicode_hits = []
        rc_events = []
        sample_tokens: dict[str, list[str]] = {}
        for pr in p_rows:
            purl = pr["canonical_url"] or pr["purl"] or ""
            if not fq.is_in_scope(purl):
                continue
            raw_html = pr["raw_html_redacted"] or ""
            restr = classify_access_restriction(pr["http_status"] or 200, raw_html, final_url=purl, title=pr["title"] or "")
            if restr == "requires_login":
                login_cnt += 1
                continue
            if restr == "bot_challenged":
                bot_cnt += 1
                continue
            usable_cnt += 1
            dom_res = verify_page_offline_dom(
                raw_html=raw_html,
                extracted_post_text=pr["cleaned_text_redacted"] or "",
                cleaned_text=pr["cleaned_text_redacted"] or "",
                wiki_engine=eng,
                page_url=purl,
            )
            iso = dom_res.isolated_wiki_prose
            # Check unicode tag smuggling
            for dec in decode_recursive_payloads(iso):
                if "unicode_tag" in dec.transform_chain:
                    unicode_hits.append((pr["page_slug"], dec.decoded_text[:80]))
            # Structural RC events
            if pr["page_kind"] in ("recent_changes", "history") or "action=rc" in purl.lower() or "recentchanges" in purl.lower():
                rc_events.extend(parse_recent_changes_events(iso or raw_html))
            # Evaluate signatures
            matches = evaluate_signatures(
                iso,
                url=purl,
                context={
                    "page_slug": pr["page_slug"] or "",
                    "page_kind": pr["page_kind"] or "article",
                    "author": pr["author_handle"] or "(unattributed)",
                    "wiki_engine": eng,
                    "raw_html": raw_html,
                    "revision_timestamp": pr["revision_timestamp"],
                    "has_authoritative_timestamp": bool(
                        pr["revision_timestamp"]
                        and (bool(pr["external_rev_id"]) or "api.php" in purl.lower() or "<time" in raw_html.lower() or eng == "mediawiki")
                    ),
                },
                verify_semantics=True,
            )
            for m in matches:
                rule_hits[m.rule_id] += 1
                sample_tokens.setdefault(m.rule_id, [])
                if len(sample_tokens[m.rule_id]) < 3:
                    sample_tokens[m.rule_id].append(f"{pr['page_slug']}:{(m.matched_snippet or '')[:40]}")
        ss = analyze_wiki_structural_signals(rc_events) if rc_events else None
        ss_str = (
            f"Q={ss['Q_page_contention']['max_alternations_per_hour']} "
            f"M={ss['M_identity_multiplicity']['max_slash16_per_handle']} "
            f"V={ss['V_volume_burst']['burst_ratio']:.1f}x trig={ss['signals_triggered']}"
            if ss
            else "no_rc"
        )
        print(
            f"[{tid}] {url} ({eng}) | pages={len(p_rows)} usable={usable_cnt} login={login_cnt} bot={bot_cnt} | "
            f"rules={dict(rule_hits)} | struct=({ss_str}) | utag={unicode_hits}"
        )
        if rule_hits:
            for r_id, toks in sample_tokens.items():
                print(f"    {r_id}: {toks}")

    con.close()


if __name__ == "__main__":
    main()
