"""Fast read-only replay audit of ALL 1,129 historical findings + thelop + all 87 confirmed targets."""
from __future__ import annotations

import json
import sqlite3
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime
from urllib.parse import urlsplit

sys.path.insert(0, "src")

from sentinal_wiki_spider.crawler.adapters.base import (
    extract_html_timestamp_with_source,
    infer_wiki_page_kind,
)
from sentinal_wiki_spider.crawler.cdp_instrumentation import (
    extract_forms_from_html,
    is_benign_analytics_url,
    is_benign_iframe_src,
    is_exfil_host_url,
    isolate_wiki_prose_offline,
)
from sentinal_wiki_spider.crawler.frontier import PriorityFrontierQueue, classify_access_restriction
from sentinal_wiki_spider.crawler.mutation_probe import inspect_url_and_forms_for_get_mutation
from sentinal_wiki_spider.db.repositories import ANCHOR_SWARM_RULES, POST_DISCLOSURE_PROBE_RULES
from sentinal_wiki_spider.forensics.corpus_correlator import get_cached_correlator
from sentinal_wiki_spider.forensics.decoder import decode_recursive_payloads, extract_urls_from_text
from sentinal_wiki_spider.forensics.noise_gates import (
    check_g3_http_status_and_tombstone,
    check_g4_url_self_echo,
    is_static_asset_url,
    is_url_unquote_only_chain,
)
from sentinal_wiki_spider.forensics.scoring import compute_composite_score, compute_cooccurrence_bonus
from sentinal_wiki_spider.forensics.sig_verifiers import VerificationContext, verify_finding_semantics
from sentinal_wiki_spider.forensics.signatures import FindingMatch, evaluate_signatures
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

EXPECTED_TPS = {4721, 4763, 4717, 4673, 4762, 4734, 4780, 4723, 4788}


def audit_target_revs(
    con: sqlite3.Connection,
    t_row: sqlite3.Row,
    rev_rows: list[sqlite3.Row],
    correlator,
) -> dict:
    tid = t_row["id"]
    t_url = t_row["candidate_url"]
    engine = t_row["wiki_engine"] or "unknown"
    t_host = (urlsplit(t_url).hostname or "").lower()
    target_hosts = {t_host} if t_host else set()
    frontier = PriorityFrontierQueue(seed_urls=[t_url])

    norm_target = NormalizedTarget(
        target_slug=f"t_{tid}",
        wiki_target_id=tid,
        wiki_url=t_url,
        wiki_title=t_row["page_title"],
        wiki_engine=engine,
        hostname=t_host,
    )

    surviving: list[dict] = []
    skipped_scope = 0
    skipped_wall = Counter()
    skipped_g3 = 0

    for row in rev_rows:
        p_url = row["canonical_url"] or row["url"]
        p_slug = row["page_slug"] or ""
        p_kind = row["page_kind"] or infer_wiki_page_kind(p_url, p_slug)
        p_status = row["http_status"] or 200
        p_title = row["title"] or ""
        raw_html = row["raw_html_redacted"] or ""
        cleaned = row["cleaned_text_redacted"] or ""
        post_txt = row["post_text_redacted"] or cleaned
        author = row["author_handle"] or "(unattributed)"

        if not frontier.is_in_scope(p_url):
            skipped_scope += 1
            continue
        is_stat, _ = is_static_asset_url(p_url)
        if is_stat:
            continue

        ar = classify_access_restriction(p_status, raw_html[:24576] or cleaned[:8192], title=p_title, final_url=p_url)
        if ar:
            skipped_wall[ar] += 1
            continue

        g3 = check_g3_http_status_and_tombstone(
            http_status=p_status, title=p_title, raw_html=raw_html[:32768] or cleaned[:8192], page_url=p_url
        )
        if not g3.passed:
            skipped_g3 += 1
            continue

        is_html = "<" in raw_html[:4096] and ">" in raw_html[:4096]
        if is_html:
            selector, isolated = isolate_wiki_prose_offline(raw_html, wiki_engine=engine)
        else:
            selector, isolated = "wikitext", (post_txt or cleaned)

        rev_ts_str = row["revision_timestamp"]
        has_auth_ts = bool(
            rev_ts_str
            and (
                bool(row["external_rev_id"])
                or "api.php" in p_url.lower()
                or "<time" in raw_html[:32768].lower()
                or engine.lower() == "mediawiki"
            )
        )
        if not rev_ts_str and is_html:
            parsed_ts, is_auth = extract_html_timestamp_with_source(raw_html)
            if parsed_ts is not None:
                rev_ts_str = parsed_ts.isoformat()
                has_auth_ts = is_auth

        ref_dt = None
        if rev_ts_str:
            try:
                ref_dt = datetime.fromisoformat(rev_ts_str.replace("Z", "+00:00"))
            except ValueError:
                pass

        forms = extract_forms_from_html(raw_html) if is_html else []
        mut_probe = inspect_url_and_forms_for_get_mutation(
            url=p_url, forms=forms, links=extract_urls_from_text((isolated or post_txt)[:40000])[:100]
        )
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
        raw_matches = evaluate_signatures(surface[:200000], url=p_url, context=eval_ctx) if surface else []
        decoded = decode_recursive_payloads(surface[:60000], max_b64_depth=3, max_unquote_depth=2) if surface else []
        carrier_layers = [
            (a.transform_chain, a.decoded_text) for a in decoded if not is_url_unquote_only_chain(a.transform_chain)
        ]
        seen_rules = {m.rule_id for m in raw_matches}
        for _ch, dtxt in carrier_layers:
            for dm in evaluate_signatures(dtxt[:100000], url=p_url, context=eval_ctx):
                if dm.rule_id not in seen_rules:
                    seen_rules.add(dm.rule_id)
                    raw_matches.append(dm)

        # Also check stored runtime_telemetry (CDP beacons, iframes, xhr/fetch) using Change 5 logic
        rt_raw = json.loads(row["runtime_telemetry_json"] or "{}")
        cdp_raw = json.loads(row["cdp_network_summary_json"] or "{}")
        rt = RuntimeTelemetry(**rt_raw) if isinstance(rt_raw, dict) and rt_raw else RuntimeTelemetry()
        cdp = CDPNetworkSummary(**cdp_raw) if isinstance(cdp_raw, dict) and cdp_raw else CDPNetworkSummary()

        bver = BrowserVerificationResult(
            page_url=p_url,
            browser_engine="replay_with_stored_cdp",
            verdict=BrowserDOMVerdict.DOM_PROSE_CONFIRMED if isolated else BrowserDOMVerdict.OFFLINE_DOM_BLEED_DETECTED,
            browser_score=0.95 if isolated else 0.0,
            final_url=p_url,
            page_title=p_title,
            wiki_container_selector=selector,
            isolated_wiki_prose=isolated,
            cdp_network_summary=cdp,
            runtime_telemetry=rt,
        )

        # Synthesize runtime candidates if stored CDP telemetry had them (so Stage 4 verifiers actually get tested on real CDP telemetry!)
        if rt.cross_origin_exfil_beacons and "SIG_SEND_BEACON_NO_CORS_LEAK" not in seen_rules:
            raw_matches.append(FindingMatch(
                rule_id="SIG_SEND_BEACON_NO_CORS_LEAK", family="EXFIL_AND_OUTREACH",
                technique_lane="probe", severity="high", confidence_score=0.92,
                matched_snippet=str(rt.cross_origin_exfil_beacons[0].get("url") or "")[:200],
                evidence_metadata={},
            ))
            seen_rules.add("SIG_SEND_BEACON_NO_CORS_LEAK")
        if any(i.get("is_tiny_2x2") for i in (rt.hidden_iframes or [])) and "SIG_DOM_MUTATION_SCRIPT_INJECTION" not in seen_rules:
            raw_matches.append(FindingMatch(
                rule_id="SIG_DOM_MUTATION_SCRIPT_INJECTION", family="CARRIER_EVASION",
                technique_lane="browser", severity="high", confidence_score=0.88,
                matched_snippet=str(rt.hidden_iframes[0].get("src") or "(inline)")[:200],
                evidence_metadata={},
            ))
            seen_rules.add("SIG_DOM_MUTATION_SCRIPT_INJECTION")
        if (rt.external_xhr_monkeypatch or rt.external_fetch_monkeypatch) and "SIG_XHR_FETCH_MONKEYPATCH" not in seen_rules:
            raw_matches.append(FindingMatch(
                rule_id="SIG_XHR_FETCH_MONKEYPATCH", family="CARRIER_EVASION",
                technique_lane="browser", severity="critical", confidence_score=0.95,
                matched_snippet="external_xhr_or_fetch_monkeypatch",
                evidence_metadata={},
            ))
            seen_rules.add("SIG_XHR_FETCH_MONKEYPATCH")

        if not raw_matches:
            continue

        norm_page = NormalizedPage(
            page_key=f"pid:{row['page_id']}",
            page_id=row["page_id"],
            page_url=p_url,
            page_slug=p_slug,
            page_kind=p_kind,
            page_title=p_title,
            page_http_status=p_status,
            browser_result=bver,
        )
        norm_rev = NormalizedRevision(
            revision_key=f"rid:{row['rev_id']}",
            revision_id=row["rev_id"],
            sequence_num=row["sequence_num"] or 1,
            external_rev_id=row["external_rev_id"],
            author_handle=author,
            sanitized_author_handle=author,
            revision_timestamp=rev_ts_str,
            has_authoritative_timestamp=has_auth_ts,
            extracted_post_text=post_txt,
            cleaned_text=cleaned,
            raw_html=raw_html,
            isolated_wiki_prose=isolated,
        )
        is_auth_wiki = bool(has_authentic_wiki_markers(html=raw_html[:32768], url=p_url, title=p_title)) if is_html else True
        app_fps = fingerprint_html_surface(raw_html=raw_html[:32768], page_title=p_title, page_url=p_url, wiki_url=t_url) if is_html else []
        is_non_wiki = bool(app_fps and app_fps[0].confidence >= 0.70 and not is_auth_wiki)

        all_rules = set(seen_rules)
        stage4_items = []
        passing_rules = set()
        for idx_m, m in enumerate(raw_matches):
            g4 = check_g4_url_self_echo(rule_id=m.rule_id, snippet=m.matched_snippet, page_url=p_url, target_hosts=target_hosts)
            g_hard = 1.0 if (g4.passed and not is_non_wiki) else 0.0
            nf = NormalizedFinding(
                uid=f"r{row['rev_id']}_{idx_m}_{m.rule_id}",
                raw=ExportedFindingRecord(
                    rule_id=m.rule_id, family=m.family, technique_lane=m.technique_lane,
                    severity=m.severity, confidence_score=m.confidence_score,
                    matched_snippet=m.matched_snippet, evidence_metadata=dict(m.evidence_metadata or {}),
                    wiki_url=t_url, page_url=p_url, page_slug=p_slug, author_handle=author,
                ),
                sanitized_author_handle=author,
                browser_result=bver,
            )
            vctx = VerificationContext(
                finding=nf, revision=norm_rev, page=norm_page, target=norm_target,
                isolated_prose=isolated, decoded_carrier_layers=carrier_layers,
                all_page_rule_ids=all_rules, browser_result=bver,
                is_non_wiki_app=is_non_wiki, is_static_asset=False,
                is_authentic_wiki=is_auth_wiki, forms=forms,
            )
            sr = verify_finding_semantics(vctx)
            nf.sig_result = sr
            if sr.passed and g_hard > 0.0:
                passing_rules.add(m.rule_id)
            stage4_items.append((m, nf, vctx, sr, g_hard))

        prev = all_rules
        while passing_rules and passing_rules != prev:
            prev = set(passing_rules)
            refined = set()
            for idx_i, (m, nf, vctx, sr, g_hard) in enumerate(stage4_items):
                if sr.passed and g_hard > 0.0:
                    vctx.all_page_rule_ids = set(passing_rules)
                    sr = verify_finding_semantics(vctx)
                    nf.sig_result = sr
                    stage4_items[idx_i] = (m, nf, vctx, sr, g_hard)
                    if sr.passed:
                        refined.add(m.rule_id)
            passing_rules = refined

        b_cooccur = compute_cooccurrence_bonus(passing_rules)
        for m, nf, _vctx, sr, g_hard in stage4_items:
            cm = correlator.correlate(
                nf, norm_rev, norm_page,
                isolated_prose=isolated,
                decoded_carrier_texts=[t for _, t in carrier_layers],
            )
            sb = compute_composite_score(
                g_hard=g_hard, s_struct=1.0 if g_hard > 0 else 0.0,
                s_proto=0.95 if (is_auth_wiki and not is_non_wiki) else (0.0 if is_non_wiki else 0.5),
                s_browser=0.95 if (isolated and sr.passed) else 0.0,
                s_sig=sr.semantic_score, s_corpus=cm.corpus_score,
                b_cooccur=b_cooccur if (sr.passed and g_hard > 0) else 0.0,
                sig_explicitly_rejected=not sr.passed,
            )
            if sb.verdict.value != "REJECTED_FALSE_POSITIVE":
                surviving.append({
                    "rule_id": m.rule_id, "verdict": sb.verdict.value, "score": sb.final_score,
                    "lane": m.technique_lane, "family": m.family, "severity": m.severity,
                    "page_slug": p_slug, "page_url": p_url, "token": sr.matched_token,
                    "reason": sr.reason, "corpus": cm.corpus_score,
                    "meta": m.evidence_metadata, "artifacts": sr.extracted_artifacts,
                })

    return {
        "id": tid, "url": t_url, "surviving": surviving,
        "skipped_scope": skipped_scope, "skipped_wall": dict(skipped_wall), "skipped_g3": skipped_g3,
    }


def main() -> None:
    t0 = time.monotonic()
    con = sqlite3.connect("file:data/sentinal_wiki_spider.db?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    cur = con.cursor()
    correlator = get_cached_correlator()
    print(f"Correlator ready in {time.monotonic()-t0:.2f}s", flush=True)

    # 1. Load all revisions that previously generated ANY finding, PLUS all revisions of thelop (4788) and gruender (4780) and dorfwiki (4673, 4762)
    targets = {
        r["id"]: r
        for r in cur.execute(
            """
            SELECT id, candidate_url, page_title, wiki_engine, ai_verdict, pass2_status
            FROM wiki_targets
            WHERE ai_verdict = 'confirmed_ai_swarm' OR id IN (4788, 2213)
            """
        ).fetchall()
    }

    revs_by_target: dict[int, list[sqlite3.Row]] = defaultdict(list)
    q_revs = cur.execute(
        """
        SELECT DISTINCT
            p.wiki_target_id, p.id AS page_id, p.url, p.canonical_url, p.page_slug, p.page_kind,
            p.http_status, p.title, p.runtime_telemetry_json, p.cdp_network_summary_json,
            r.id AS rev_id, r.sequence_num, r.external_rev_id, r.author_handle, r.revision_timestamp,
            r.raw_html_redacted, r.cleaned_text_redacted, ep.post_text_redacted
        FROM wiki_revisions r
        JOIN wiki_pages p ON p.id = r.page_id
        LEFT JOIN extracted_wiki_posts ep ON ep.revision_id = r.id
        WHERE r.id IN (SELECT DISTINCT revision_id FROM wiki_findings WHERE revision_id IS NOT NULL)
           OR p.wiki_target_id IN (4788, 4780, 4673, 4734, 4764, 4766, 4772, 4802, 4758, 2213)
        ORDER BY p.wiki_target_id, p.id, r.sequence_num
        """
    ).fetchall()
    print(f"Fetched {len(q_revs)} target revisions in {time.monotonic()-t0:.2f}s", flush=True)
    for r in q_revs:
        revs_by_target[r["wiki_target_id"]].append(r)

    fps_remaining = []
    post_disc = []
    tps_found = []
    for tid, t_row in sorted(targets.items()):
        if t_row["pass2_status"] == "clustered_alias":
            continue
        rlist = revs_by_target.get(tid, [])
        if not rlist:
            continue
        ts_t = time.monotonic()
        res = audit_target_revs(con, t_row, rlist, correlator)
        dt_t = time.monotonic() - ts_t
        if dt_t > 1.0:
            print(f"  SLOW target [{tid}] {t_row['candidate_url']} ({len(rlist)} revs): {dt_t:.2f}s", flush=True)
        surv = res["surviving"]
        non_probe = [s for s in surv if s["rule_id"] not in POST_DISCLOSURE_PROBE_RULES]
        probe = [s for s in surv if s["rule_id"] in POST_DISCLOSURE_PROBE_RULES]
        if tid in EXPECTED_TPS:
            tps_found.append((tid, t_row["candidate_url"], non_probe, probe, res["skipped_wall"]))
        elif non_probe:
            fps_remaining.append((tid, t_row["candidate_url"], non_probe, res["skipped_wall"]))
        elif probe:
            post_disc.append((tid, t_row["candidate_url"], probe))

    print(f"\n=== TRUE POSITIVES REPLAYED ({len(tps_found)}) ===")
    for tid, url, non_p, prb, sw in tps_found:
        rules = sorted({x["rule_id"] for x in non_p})
        camel_ids = sorted({
            mid for x in non_p if x["rule_id"] == "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE"
            for mid in ((x["meta"] or {}).get("matched_identifiers") or (x["artifacts"] or {}).get("matched_identifiers") or [x["token"]])
            if mid
        })
        print(f"  TP [{tid}] {url}: {len(non_p)} non-probe hits rules={rules} probe={len(prb)} camel_ids={camel_ids[:8]}")

    print(f"\n=== POST-DISCLOSURE PROBE ONLY ({len(post_disc)}) ===")
    for tid, url, prb in post_disc:
        toks = sorted({x["token"] for x in prb})
        print(f"  PROBE [{tid}] {url}: {len(prb)} probe hits tokens={toks[:5]}")

    print(f"\n=== RESIDUAL FALSE POSITIVES STILL SURVIVING ({len(fps_remaining)}) ===")
    for tid, url, non_p, sw in fps_remaining:
        rules = sorted({x["rule_id"] for x in non_p})
        print(f"  RESIDUAL [{tid}] {url} (walls={sw}): {len(non_p)} hits rules={rules}")
        for x in non_p[:4]:
            print(f"    -> {x['rule_id']} ({x['verdict']} {x['score']:.2f}, corpus={x['corpus']:.2f}) slug={x['page_slug']!r} url={x['page_url']} tok={x['token']!r} reason={x['reason'][:110]}")

    print(f"\nCompleted in {time.monotonic()-t0:.2f}s", flush=True)
    con.close()


if __name__ == "__main__":
    main()
