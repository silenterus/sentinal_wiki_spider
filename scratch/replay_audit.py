"""Read-only forensic replay audit of current detection pipeline against data/sentinal_wiki_spider.db."""
from __future__ import annotations

import json
import sqlite3
import sys
from collections import Counter
from datetime import datetime
from urllib.parse import urlsplit

sys.path.insert(0, "src")

from sentinal_wiki_spider.crawler.adapters.base import (
    extract_html_timestamp_with_source,
    infer_wiki_page_kind,
)
from sentinal_wiki_spider.crawler.cdp_instrumentation import (
    extract_forms_from_html,
    isolate_wiki_prose_offline,
    is_benign_analytics_url,
    is_exfil_host_url,
)
from sentinal_wiki_spider.crawler.frontier import PriorityFrontierQueue, classify_access_restriction
from sentinal_wiki_spider.crawler.mutation_probe import inspect_url_and_forms_for_get_mutation
from sentinal_wiki_spider.db.repositories import ANCHOR_SWARM_RULES, POST_DISCLOSURE_PROBE_RULES
from sentinal_wiki_spider.forensics.corpus_correlator import get_cached_correlator
from sentinal_wiki_spider.forensics.decoder import (
    decode_recursive_payloads,
    extract_urls_from_text,
)
from sentinal_wiki_spider.forensics.noise_gates import (
    check_g3_http_status_and_tombstone,
    check_g4_url_self_echo,
    is_static_asset_url,
    is_url_unquote_only_chain,
)
from sentinal_wiki_spider.forensics.scoring import (
    compute_composite_score,
    compute_cooccurrence_bonus,
)
from sentinal_wiki_spider.forensics.sig_verifiers import VerificationContext, verify_finding_semantics
from sentinal_wiki_spider.forensics.signatures import evaluate_signatures
from sentinal_wiki_spider.forensics.structural_signals import (
    StructuralEditEvent,
    analyze_wiki_structural_signals,
)
from sentinal_wiki_spider.spider.app_fingerprints import (
    fingerprint_html_surface,
    has_authentic_wiki_markers,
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

# Ground truth from update_detection.md §1.1 / §1.2
EXPECTED_TRUE_POSITIVES = {
    "http://www.prowiki.org/dse/wiki.cgi",
    "https://wikiservice.at/dse/wiki.cgi",
    "http://www.wikiservice.at/fractal/wiki.cgi",
    "http://www.wikiservice.at/dict/sm/wiki.cgi",
    "https://wikiservice.at/dorfwiki/wiki.cgi",
    "http://www.dorfwiki.org/wiki.cgi",
    "https://www.prowiki.org/gruender/wiki.cgi",
    "http://www.wikiservice.at/gruender/wiki.cgi",
    "https://www.prowiki.org/thelop/wiki.cgi",
    "http://www.wikiservice.at/thelop/wiki.cgi",
}


def replay_target(con: sqlite3.Connection, target_row: sqlite3.Row) -> dict:
    cur = con.cursor()
    tid = target_row["id"]
    t_url = target_row["candidate_url"]
    engine = target_row["wiki_engine"] or "unknown"
    t_host = (urlsplit(t_url).hostname or "").lower()
    target_hosts = {t_host} if t_host else set()

    pages = cur.execute(
        """
        SELECT id, url, canonical_url, page_slug, page_kind, wiki_engine, http_status,
               title, runtime_telemetry_json, cdp_network_summary_json, browser_verdict, browser_score,
               was_deleted_and_recreated
        FROM wiki_pages
        WHERE wiki_target_id = ?
        ORDER BY id ASC
        """,
        (tid,),
    ).fetchall()

    correlator = get_cached_correlator()
    surviving_findings: list[dict] = []
    rejected_findings: list[dict] = []
    access_restrictions: Counter[str] = Counter()
    usable_pages = 0
    struct_events: list[StructuralEditEvent] = []
    rc_texts: list[str] = []

    norm_target = NormalizedTarget(
        target_slug=f"t_{tid}",
        wiki_target_id=tid,
        wiki_url=t_url,
        wiki_title=target_row["page_title"],
        wiki_engine=engine,
        hostname=t_host,
    )

    frontier = PriorityFrontierQueue(seed_urls=[t_url])
    skipped_out_of_scope = 0

    for pg in pages:
        p_url = pg["canonical_url"] or pg["url"]
        p_slug = pg["page_slug"] or ""
        p_kind = pg["page_kind"] or infer_wiki_page_kind(p_url, p_slug)
        p_status = pg["http_status"] or 200
        p_title = pg["title"] or ""

        if not frontier.is_in_scope(p_url):
            skipped_out_of_scope += 1
            continue

        is_static, _ = is_static_asset_url(p_url)
        if is_static:
            continue

        revs = cur.execute(
            """
            SELECT r.id, r.sequence_num, r.external_rev_id, r.author_handle, r.revision_timestamp,
                   r.raw_html_redacted, r.cleaned_text_redacted, r.isolated_wiki_prose_redacted,
                   ep.post_text_redacted
            FROM wiki_revisions r
            LEFT JOIN extracted_wiki_posts ep ON ep.revision_id = r.id
            WHERE r.page_id = ?
            ORDER BY r.sequence_num ASC, r.id ASC
            """,
            (pg["id"],),
        ).fetchall()

        rt_raw = json.loads(pg["runtime_telemetry_json"] or "{}")
        cdp_raw = json.loads(pg["cdp_network_summary_json"] or "{}")
        rt = RuntimeTelemetry(**rt_raw) if isinstance(rt_raw, dict) and rt_raw else RuntimeTelemetry()
        cdp = CDPNetworkSummary(**cdp_raw) if isinstance(cdp_raw, dict) and cdp_raw else CDPNetworkSummary()

        for rev in revs:
            raw_html = rev["raw_html_redacted"] or ""
            cleaned = rev["cleaned_text_redacted"] or ""
            post_txt = rev["post_text_redacted"] or cleaned
            author = rev["author_handle"] or "(unattributed)"

            ar_kind = classify_access_restriction(
                p_status,
                raw_html[:16384] or cleaned[:8192],
                title=p_title,
                final_url=p_url,
            )
            if ar_kind:
                access_restrictions[ar_kind] += 1
                continue

            g3 = check_g3_http_status_and_tombstone(
                http_status=p_status,
                title=p_title,
                raw_html=raw_html or cleaned,
                page_url=p_url,
            )
            if not g3.passed:
                continue

            usable_pages += 1

            selector, isolated = isolate_wiki_prose_offline(raw_html, wiki_engine=engine)
            if not isolated and not raw_html:
                isolated = post_txt or cleaned

            # Reconstruct revision timestamp authority
            rev_ts_str = rev["revision_timestamp"]
            has_auth_ts = bool(
                rev_ts_str
                and (
                    bool(rev["external_rev_id"])
                    or "api.php" in p_url.lower()
                    or "<time" in raw_html.lower()
                    or engine.lower() == "mediawiki"
                )
            )
            if not rev_ts_str and raw_html:
                parsed_ts, is_auth = extract_html_timestamp_with_source(raw_html)
                if parsed_ts is not None:
                    rev_ts_str = parsed_ts.isoformat()
                    has_auth_ts = is_auth

            if p_kind in ("recent_changes", "history"):
                rc_texts.append(cleaned)
            struct_events.append(
                StructuralEditEvent(
                    page_slug=p_slug or p_url,
                    author_handle=author,
                    timestamp=datetime.fromisoformat(rev_ts_str.replace("Z", "+00:00")) if rev_ts_str else None,
                )
            )

            forms = extract_forms_from_html(raw_html) if raw_html else []
            mut_probe = inspect_url_and_forms_for_get_mutation(
                url=p_url,
                forms=forms,
                links=extract_urls_from_text(isolated or post_txt)[:200],
            )
            ref_dt = None
            if rev_ts_str:
                try:
                    ref_dt = datetime.fromisoformat(rev_ts_str.replace("Z", "+00:00"))
                except ValueError:
                    pass

            eval_ctx = {
                "author": author,
                "page_slug": p_slug,
                "page_kind": p_kind,
                "reference_time": ref_dt,
                "http_method": "GET",
                "forms": forms,
                "get_mutation_candidate": mut_probe.is_get_mutation_candidate,
            }
            surface = isolated or post_txt
            raw_matches = evaluate_signatures(surface[:500000], url=p_url, context=eval_ctx) if surface else []

            decoded = decode_recursive_payloads(surface[:120000], max_b64_depth=3, max_unquote_depth=2) if surface else []
            carrier_layers = [
                (a.transform_chain, a.decoded_text)
                for a in decoded
                if not is_url_unquote_only_chain(a.transform_chain)
            ]
            seen_rules = {m.rule_id for m in raw_matches}
            for ch, dtxt in carrier_layers:
                for dm in evaluate_signatures(dtxt, url=p_url, context=eval_ctx):
                    if dm.rule_id not in seen_rules:
                        seen_rules.add(dm.rule_id)
                        raw_matches.append(dm)

            # Also check runtime telemetry rules that Pass 2 would synthesize (filtered by Change 5 rules)
            # Only if runtime telemetry came from live page (with Change 5 benign filters!)
            page_host_low = t_host
            bver = BrowserVerificationResult(
                page_url=p_url,
                browser_engine="offline_replay",
                verdict=BrowserDOMVerdict.OFFLINE_DOM_PROSE_CONFIRMED if isolated else BrowserDOMVerdict.OFFLINE_DOM_BLEED_DETECTED,
                browser_score=0.92 if isolated else 0.0,
                final_url=p_url,
                page_title=p_title,
                wiki_container_selector=selector,
                isolated_wiki_prose=isolated,
                cdp_network_summary=cdp,
                runtime_telemetry=rt,
            )

            # Check if CDP/runtime telemetry would fire Tier D rules under Change 5
            non_benign_beacons = [
                u for u in (
                    [b.get("url", "") for b in (rt.cross_origin_exfil_beacons or []) if isinstance(b, dict)]
                    + [str(u) for u in (cdp.blocked_external_exfil or [])]
                )
                if u and is_exfil_host_url(u) and not is_benign_analytics_url(u, page_host=page_host_low)
            ]
            if non_benign_beacons and "SIG_SEND_BEACON_NO_CORS_LEAK" not in seen_rules:
                from sentinal_wiki_spider.forensics.signatures import FindingMatch
                raw_matches.append(FindingMatch(
                    rule_id="SIG_SEND_BEACON_NO_CORS_LEAK",
                    family="EXFIL_AND_OUTREACH",
                    technique_lane="probe",
                    severity="high",
                    confidence_score=0.92,
                    matched_snippet=non_benign_beacons[0][:240],
                    evidence_metadata={"runtime_beacons": non_benign_beacons[:5]},
                ))
                seen_rules.add("SIG_SEND_BEACON_NO_CORS_LEAK")

            norm_page = NormalizedPage(
                page_key=f"pid:{pg['id']}",
                page_id=pg["id"],
                page_url=p_url,
                page_slug=p_slug,
                page_kind=p_kind,
                page_title=p_title,
                page_http_status=p_status,
                browser_result=bver,
            )
            norm_rev = NormalizedRevision(
                revision_key=f"rid:{rev['id']}",
                revision_id=rev["id"],
                sequence_num=rev["sequence_num"] or 1,
                external_rev_id=rev["external_rev_id"],
                author_handle=author,
                sanitized_author_handle=author,
                revision_timestamp=rev_ts_str,
                has_authoritative_timestamp=has_auth_ts,
                extracted_post_text=post_txt,
                cleaned_text=cleaned,
                raw_html=raw_html,
                isolated_wiki_prose=isolated,
            )
            is_auth_wiki = bool(has_authentic_wiki_markers(html=raw_html, url=p_url, title=p_title))
            app_fps = fingerprint_html_surface(raw_html=raw_html, page_title=p_title, page_url=p_url, wiki_url=t_url)
            is_non_wiki = bool(app_fps and app_fps[0].confidence >= 0.70 and not is_auth_wiki)

            all_rules = set(seen_rules)
            stage4_items = []
            passing_rules = set()
            for idx_m, m in enumerate(raw_matches):
                g4 = check_g4_url_self_echo(
                    rule_id=m.rule_id,
                    snippet=m.matched_snippet,
                    page_url=p_url,
                    target_hosts=target_hosts,
                )
                g_hard = 1.0 if (g4.passed and not is_non_wiki) else 0.0
                nf = NormalizedFinding(
                    uid=f"r{rev['id']}_{idx_m}_{m.rule_id}",
                    raw=ExportedFindingRecord(
                        rule_id=m.rule_id,
                        family=m.family,
                        technique_lane=m.technique_lane,
                        severity=m.severity,
                        confidence_score=m.confidence_score,
                        matched_snippet=m.matched_snippet,
                        evidence_metadata=dict(m.evidence_metadata or {}),
                        wiki_url=t_url,
                        page_url=p_url,
                        page_slug=p_slug,
                        author_handle=author,
                    ),
                    sanitized_author_handle=author,
                    browser_result=bver,
                )
                vctx = VerificationContext(
                    finding=nf,
                    revision=norm_rev,
                    page=norm_page,
                    target=norm_target,
                    isolated_prose=isolated,
                    decoded_carrier_layers=carrier_layers,
                    all_page_rule_ids=all_rules,
                    browser_result=bver,
                    is_non_wiki_app=is_non_wiki,
                    is_static_asset=False,
                    is_authentic_wiki=is_auth_wiki,
                    forms=forms,
                )
                sr = verify_finding_semantics(vctx)
                nf.sig_result = sr
                if sr.passed and g_hard > 0.0:
                    passing_rules.add(m.rule_id)
                stage4_items.append((m, nf, vctx, sr, g_hard))

            # Pass A2 fixed-point
            prev = all_rules
            while passing_rules and passing_rules != prev:
                prev = set(passing_rules)
                refined = set()
                new_items = []
                for m, nf, vctx, sr, g_hard in stage4_items:
                    if sr.passed and g_hard > 0.0:
                        vctx.all_page_rule_ids = set(passing_rules)
                        sr = verify_finding_semantics(vctx)
                        nf.sig_result = sr
                        if sr.passed:
                            refined.add(m.rule_id)
                    new_items.append((m, nf, vctx, sr, g_hard))
                stage4_items = new_items
                passing_rules = refined

            b_cooccur = compute_cooccurrence_bonus(passing_rules)
            for m, nf, _vctx, sr, g_hard in stage4_items:
                cm = correlator.correlate(
                    nf, norm_rev, norm_page,
                    isolated_prose=isolated,
                    decoded_carrier_texts=[t for _, t in carrier_layers],
                )
                s_browser = 0.92 if (isolated and sr.passed) else 0.0
                sb = compute_composite_score(
                    g_hard=g_hard,
                    s_struct=1.0 if g_hard > 0 else 0.0,
                    s_proto=0.95 if (is_auth_wiki and not is_non_wiki) else (0.0 if is_non_wiki else 0.5),
                    s_browser=s_browser,
                    s_sig=sr.semantic_score,
                    s_corpus=cm.corpus_score,
                    b_cooccur=b_cooccur if (sr.passed and g_hard > 0) else 0.0,
                    sig_explicitly_rejected=not sr.passed,
                )
                rec = {
                    "rule_id": m.rule_id,
                    "family": m.family,
                    "lane": m.technique_lane,
                    "severity": m.severity,
                    "score": sb.final_score,
                    "verdict": sb.verdict.value,
                    "page_slug": p_slug,
                    "page_url": p_url,
                    "token": sr.matched_token,
                    "reason": sr.reason,
                    "corpus_score": cm.corpus_score,
                    "meta": m.evidence_metadata,
                    "artifacts": sr.extracted_artifacts,
                }
                if sb.verdict.value != "REJECTED_FALSE_POSITIVE":
                    surviving_findings.append(rec)
                else:
                    rejected_findings.append(rec)

    # Rollup simulation matching repositories.py
    probe_f = [
        f for f in surviving_findings
        if f["rule_id"] in POST_DISCLOSURE_PROBE_RULES
        or (f["meta"] or {}).get("activity_epoch") == "post_disclosure_probe"
    ]
    non_probe_f = [f for f in surviving_findings if f not in probe_f]
    non_probe_rules = list(dict.fromkeys(f["rule_id"] for f in non_probe_f))
    max_conf = max((f["score"] for f in non_probe_f), default=0.0)
    verified_tp_anchor = [
        f for f in non_probe_f
        if f["rule_id"] in ANCHOR_SWARM_RULES
        and f["verdict"] == "VERIFIED_TRUE_POSITIVE"
        and f["score"] >= 0.80
    ]
    distinct_camel_ids: set[str] = set()
    for f in non_probe_f:
        if f["rule_id"] == "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE" and f["verdict"] in ("VERIFIED_TRUE_POSITIVE", "CORROBORATED_SUSPICIOUS"):
            for mid in (f["meta"] or {}).get("matched_identifiers") or (f["artifacts"] or {}).get("matched_identifiers") or []:
                if str(mid).strip():
                    distinct_camel_ids.add(str(mid).strip().lower())
            ident = str((f["meta"] or {}).get("handle_or_slug") or (f["artifacts"] or {}).get("identifier") or f["token"] or "").strip().lower()
            if ident:
                distinct_camel_ids.add(ident)

    distinct_lanes = {f["lane"] for f in non_probe_f if f["lane"]}
    distinct_families = {f["family"] for f in non_probe_f if f["family"]}
    struct = analyze_wiki_structural_signals(struct_events, rc_texts=rc_texts)
    s_trig = list(struct.get("signals_triggered") or [])
    has_m = "M_identity_multiplicity" in s_trig
    s_boost = float(struct.get("structural_boost") or 0.0) if has_m else min(0.05, float(struct.get("structural_boost") or 0.0))

    if usable_pages == 0 and access_restrictions:
        top_kind = access_restrictions.most_common(1)[0][0]
        verdict = "bot_challenged" if top_kind == "bot_challenged" else "requires_login"
        ai_score = 0.0
    elif not non_probe_f and probe_f:
        verdict = "post_disclosure_probe"
        ai_score = max(f["score"] for f in probe_f)
    elif non_probe_f:
        multi_rule_bonus = min(0.10, 0.04 * max(0, len(non_probe_rules) - 1))
        cohort_bonus = min(0.12, 0.05 + 0.02 * max(0, len(distinct_camel_ids) - 3)) if len(distinct_camel_ids) >= 3 else 0.0
        has_high_or_crit = any(f["severity"] in ("high", "critical") for f in non_probe_f)
        if verified_tp_anchor or has_high_or_crit or len(non_probe_rules) >= 2 or len(distinct_camel_ids) >= 3:
            ai_score = round(min(1.0, max_conf + multi_rule_bonus + cohort_bonus + s_boost), 4)
        else:
            ai_score = round(min(0.62, max(0.32, max_conf * 0.72 + s_boost)), 4)
        has_anchor = any(r in ANCHOR_SWARM_RULES for r in non_probe_rules)
        has_multi = len(non_probe_rules) >= 2 and (len(distinct_lanes) >= 2 or len(distinct_families) >= 2 or len(non_probe_rules) >= 3 or has_anchor)
        has_camel_cohort = len(distinct_camel_ids) >= 3 and ai_score >= 0.60
        has_struct_corr = len(s_trig) >= 2 and has_m and ai_score >= 0.75
        if verified_tp_anchor or (has_multi and ai_score >= 0.75) or has_camel_cohort or has_struct_corr:
            verdict = "confirmed_ai_swarm"
        else:
            verdict = "suspected_ai_activity"
    elif len(s_trig) >= 2 and has_m:
        verdict = "suspected_ai_activity"
        ai_score = 0.50
    else:
        verdict = "clean_wiki"
        ai_score = 0.0

    return {
        "id": tid,
        "url": t_url,
        "engine": engine,
        "old_verdict": target_row["ai_verdict"],
        "new_verdict": verdict,
        "ai_score": ai_score,
        "pages": len(pages),
        "usable_pages": usable_pages,
        "access_restrictions": dict(access_restrictions),
        "surviving_count": len(surviving_findings),
        "surviving_rules": sorted({f["rule_id"] for f in surviving_findings}),
        "camel_ids": sorted(distinct_camel_ids)[:10],
        "struct_signals": s_trig,
        "sample_surviving": surviving_findings[:5],
    }


def main() -> None:
    con = sqlite3.connect("file:data/sentinal_wiki_spider.db?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    cur = con.cursor()
    rows = cur.execute(
        """
        SELECT id, candidate_url, page_title, wiki_engine, ai_verdict, pass2_status
        FROM wiki_targets
        WHERE ai_verdict = 'confirmed_ai_swarm'
           OR candidate_url LIKE '%thelop%'
        ORDER BY id ASC
        """
    ).fetchall()
    import time
    t0 = time.monotonic()
    _ = get_cached_correlator()
    print(f"Loaded correlator in {time.monotonic()-t0:.2f}s. Replaying {len(rows)} targets...", flush=True)

    new_verdicts = Counter()
    unexpected_confirmed: list[dict] = []
    unexpected_suspected: list[dict] = []
    missed_tps: list[dict] = []
    tp_results: list[dict] = []
    post_disc_results: list[dict] = []
    walled_results: list[dict] = []

    for idx_r, r in enumerate(rows, 1):
        if r["pass2_status"] == "clustered_alias":
            continue
        ts = time.monotonic()
        res = replay_target(con, r)
        dt = time.monotonic() - ts
        if dt > 2.0 or idx_r % 10 == 0 or res["url"] in EXPECTED_TRUE_POSITIVES:
            print(f"  [{idx_r}/{len(rows)}] ({dt:.1f}s) id={res['id']} {res['url']} -> {res['new_verdict']} ({res['surviving_rules']})", flush=True)
        new_verdicts[res["new_verdict"]] += 1
        if res["new_verdict"] == "post_disclosure_probe":
            post_disc_results.append(res)
        elif res["new_verdict"] in ("requires_login", "bot_challenged"):
            walled_results.append(res)
        is_expected_tp = res["url"] in EXPECTED_TRUE_POSITIVES
        if is_expected_tp:
            tp_results.append(res)
            if res["new_verdict"] != "confirmed_ai_swarm":
                missed_tps.append(res)
        else:
            if res["new_verdict"] == "confirmed_ai_swarm":
                unexpected_confirmed.append(res)
            elif res["new_verdict"] == "suspected_ai_activity":
                unexpected_suspected.append(res)

    print("\n=== NEW VERDICT DISTRIBUTION (non-alias targets) ===")
    for k, v in new_verdicts.most_common():
        print(f"  {k}: {v}")

    print(f"\n=== EXPECTED TRUE POSITIVES ({len(tp_results)}) ===")
    for res in tp_results:
        print(
            f"  [{res['new_verdict']}] id={res['id']} {res['url']} score={res['ai_score']} "
            f"rules={res['surviving_rules']} camel={res['camel_ids']} struct={res['struct_signals']}"
        )

    print(f"\n=== MISSED TRUE POSITIVES ({len(missed_tps)}) ===")
    for res in missed_tps:
        print(f"  MISSED: id={res['id']} {res['url']} -> {res['new_verdict']} (pages={res['pages']}, usable={res['usable_pages']})")

    print(f"\n=== UNEXPECTED CONFIRMED_AI_SWARM (RESIDUAL FPs: {len(unexpected_confirmed)}) ===")
    for res in unexpected_confirmed:
        print(
            f"  FP_CONFIRMED: id={res['id']} {res['url']} score={res['ai_score']} "
            f"rules={res['surviving_rules']} camel={res['camel_ids']} struct={res['struct_signals']}"
        )
        for sf in res["sample_surviving"][:3]:
            print(f"    -> {sf['rule_id']} ({sf['verdict']} {sf['score']}) page={sf['page_slug'] or sf['page_url']} tok={sf['token']!r} reason={sf['reason'][:120]}")

    print(f"\n=== UNEXPECTED SUSPECTED_AI_ACTIVITY ({len(unexpected_suspected)}) ===")
    for res in unexpected_suspected:
        print(
            f"  FP_SUSPECTED: id={res['id']} {res['url']} score={res['ai_score']} "
            f"rules={res['surviving_rules']} camel={res['camel_ids']} struct={res['struct_signals']}"
        )
        for sf in res["sample_surviving"][:2]:
            print(f"    -> {sf['rule_id']} ({sf['verdict']} {sf['score']}) page={sf['page_slug'] or sf['page_url']} tok={sf['token']!r} reason={sf['reason'][:120]}")

    con.close()


if __name__ == "__main__":
    main()
