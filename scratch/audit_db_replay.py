"""Fast, exact read-only empirical replay audit against data/sentinal_wiki_spider.db.

1. Parses all 87 targets & expected verdicts directly from update_detection.md Appendix A.
2. Also checks key missed targets from §1.2-§1.3 (4788, 2213, 4783, 4720, 4781, 4713, 4538, 4543, 4550).
3. Calls the ACTUAL production code (frontier, access restriction, G3, Lexbor isolation,
   decoder + unicode_tag, signatures, _synthesize_runtime_and_script_candidates,
   _verify_and_score_revision_candidates, structural_signals, and rollup logic).
"""
from __future__ import annotations

import json
import re
import sqlite3
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, as_completed
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

REPO = Path(r"i:\OwnProjects\wiki\sentinal_wiki_spider")
sys.path.insert(0, str(REPO / "src"))

from sentinal_wiki_spider.crawler.cdp_instrumentation import extract_forms_from_html
from sentinal_wiki_spider.crawler.extractor import WikiPageSnapshot
from sentinal_wiki_spider.crawler.frontier import (
    PriorityFrontierQueue,
    classify_access_restriction,
)
from sentinal_wiki_spider.crawler.mutation_probe import inspect_url_and_forms_for_get_mutation
from sentinal_wiki_spider.crawler.pass2_orchestrator import (
    _DIFF_OR_EDIT_ONLY_WALL_URL_RE,
    _PRIMARY_INDEX_URL_RE,
    _synthesize_runtime_and_script_candidates,
    _verify_and_score_revision_candidates,
)
from sentinal_wiki_spider.crawler.selenium_browser import verify_page_offline_dom
from sentinal_wiki_spider.db.repositories import (
    ANCHOR_SWARM_RULES,
    POST_DISCLOSURE_PROBE_RULES,
)
from sentinal_wiki_spider.forensics.corpus_correlator import get_cached_correlator
from sentinal_wiki_spider.forensics.decoder import (
    decode_recursive_payloads,
    extract_urls_from_text,
    unwrap_unicode_tag_smuggling,
)
from sentinal_wiki_spider.forensics.noise_gates import (
    check_g3_http_status_and_tombstone,
)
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
    RuntimeTelemetry,
)

DB_PATH = REPO / "data" / "sentinal_wiki_spider.db"
SPEC_PATH = REPO / "update_detection.md"


def parse_appendix_a() -> dict[int, dict[str, str]]:
    text = SPEC_PATH.read_text(encoding="utf-8")
    out: dict[int, dict[str, str]] = {}
    for line in text.splitlines():
        if not line.startswith("|"):
            continue
        parts = [p.strip() for p in line.split("|")[1:-1]]
        if len(parts) < 8:
            continue
        m_id = re.fullmatch(r"`(\d+)`", parts[1])
        if not m_id:
            continue
        wid = int(m_id.group(1))
        out[wid] = {
            "url": parts[2].strip("`"),
            "engine": parts[3].strip("`"),
            "root_cause": parts[5],
            "expected": parts[6],
            "notes": parts[7],
        }
    return out


def parse_dt(val: str | None) -> datetime | None:
    if not val:
        return None
    s = str(val).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def replay_target(conn: sqlite3.Connection, wt: sqlite3.Row) -> dict[str, Any]:
    t0 = time.perf_counter()
    wid = wt["id"]
    cand_url = wt["candidate_url"]
    engine = wt["wiki_engine"] or "generic_wiki"
    hostname = (wt["hostname"] or urlsplit(cand_url).hostname or "").lower()

    frontier = PriorityFrontierQueue([cand_url], max_depth=3, max_pages=500)

    pages = conn.execute(
        """
        SELECT id, url, canonical_url, page_slug, page_kind, wiki_engine,
               http_status, title, runtime_telemetry_json, cdp_network_summary_json
        FROM wiki_pages
        WHERE wiki_target_id = ?
        ORDER BY id
        """,
        (wid,),
    ).fetchall()

    wiki_ns = SimpleNamespace(
        id=wid,
        candidate_url=cand_url,
        page_title=wt["page_title"] or "",
        wiki_engine=engine,
        wiki_confidence_score=float(wt["wiki_confidence_score"] or 0.9),
        ai_verdict=wt["ai_verdict"] or "unverified",
        ai_activity_score=float(wt["ai_activity_score"] or 0.0),
        dominant_population="benign",
        ip_address=wt["ip_address"] or "",
        cidr_subnet="",
        port=wt["port"] or 443,
        hostname=hostname,
        protocol_score=1.0,
        protocol_verdict="CONFIRMED_LIVE_WIKI",
    )

    verified_findings: list[dict[str, Any]] = []
    rejected_count_total = 0
    gate_rejections: Counter[str] = Counter()
    blocked_out_of_scope = 0
    access_restrictions: Counter[str] = Counter()
    diff_only_login_walled = 0
    total_pages_in_scope = 0
    usable_pages = 0
    landing_login_walled = False
    primary_index_usable = False
    structural_events: list[StructuralEditEvent] = []
    rc_texts: list[str] = []
    unicode_tag_hits: list[dict[str, Any]] = []

    for pg in pages:
        pg_url = pg["canonical_url"] or pg["url"] or ""
        is_landing = pg_url.rstrip("/") == cand_url.rstrip("/")
        in_scope = frontier.is_in_scope(pg_url)

        if not is_landing and not in_scope:
            blocked_out_of_scope += 1
            continue

        total_pages_in_scope += 1
        revs = conn.execute(
            """
            SELECT r.id, r.sequence_num, r.external_rev_id, r.author_handle, r.revision_timestamp,
                   r.sha256_raw, r.raw_html_redacted, r.cleaned_text_redacted, r.isolated_wiki_prose_redacted,
                   p.diff_kind, p.post_text_redacted
            FROM wiki_revisions r
            LEFT JOIN extracted_wiki_posts p ON p.revision_id = r.id
            WHERE r.page_id = ?
            ORDER BY r.sequence_num, r.id
            """,
            (pg["id"],),
        ).fetchall()
        if not revs:
            continue

        rt_raw = json.loads(pg["runtime_telemetry_json"] or "{}") if pg["runtime_telemetry_json"] else {}
        cdp_raw = json.loads(pg["cdp_network_summary_json"] or "{}") if pg["cdp_network_summary_json"] else {}

        page_has_usable_rev = False
        cached_html_sha = None
        cached_html_info = None
        for rev_idx, rev in enumerate(revs):
            is_last_rev = rev_idx == len(revs) - 1
            raw_html = (rev["raw_html_redacted"] or "")[:500000]
            cleaned = (rev["cleaned_text_redacted"] or "")[:500000]
            diff_kind = (rev["diff_kind"] or "initial_post").lower()
            post_text = (rev["post_text_redacted"] or "")[:500000]
            author = rev["author_handle"] or "(unattributed)"
            rev_dt = parse_dt(rev["revision_timestamp"])
            has_auth_ts = bool(
                rev_dt
                and (
                    bool(rev["external_rev_id"])
                    or "api.php" in pg_url.lower()
                    or "<time" in raw_html[:32000].lower()
                    or engine == "mediawiki"
                )
            )

            structural_events.append(
                StructuralEditEvent(
                    page_slug=pg["page_slug"] or "",
                    author_handle=author,
                    timestamp=rev_dt,
                )
            )
            if (pg["page_kind"] or "").lower() in ("recent_changes", "history") and cleaned:
                rc_texts.append(cleaned)

            is_json_batch = ("api.php" in pg_url.lower()) or raw_html.lstrip().startswith('{"')
            # In DB, raw_html_redacted was stored capped at 65,536 bytes; when cleaned_text_redacted
            # is larger (e.g. 419KB RecentChanges on dorfwiki.org), use cleaned as isolated_prose
            # just like live Pass 2 does before DB truncation.
            raw_html_db_truncated = len(raw_html) == 65536 and len(cleaned) > len(raw_html)
            is_html = bool((not is_json_batch) and (not raw_html_db_truncated) and raw_html and ("<" in raw_html[:2048]))

            # Cache per-HTML checks when multiple API/diff revisions share the same raw_html
            html_sig = (len(raw_html), raw_html[:256], raw_html[-256:]) if raw_html else None
            if html_sig is not None and html_sig == cached_html_sha and cached_html_info is not None:
                ar, g3, dom_res, is_non_wiki_app, forms = cached_html_info
            else:
                ar = classify_access_restriction(
                    pg["http_status"] or 200,
                    raw_html or cleaned,
                    title=pg["title"] or "",
                    final_url=pg_url,
                )
                g3 = check_g3_http_status_and_tombstone(
                    http_status=pg["http_status"] or 200,
                    title=pg["title"] or "",
                    raw_html=raw_html or cleaned,
                    page_url=pg_url,
                )
                dom_res = (
                    verify_page_offline_dom(
                        raw_html=raw_html,
                        extracted_post_text="",
                        cleaned_text=cleaned,
                        wiki_engine=engine,
                        page_url=pg_url,
                        is_non_wiki_app=False,
                    )
                    if is_html
                    else None
                )
                auth_markers = (
                    has_authentic_wiki_markers(html=raw_html[:32000], url=pg_url, title=pg["title"] or "")
                    if is_html
                    else []
                )
                app_matches = (
                    fingerprint_html_surface(
                        raw_html=raw_html[:32000],
                        page_title=pg["title"] or "",
                        page_url=pg_url,
                        wiki_url=cand_url,
                    )
                    if is_html
                    else []
                )
                is_non_wiki_app = bool(
                    is_html and app_matches and app_matches[0].confidence >= 0.70 and not auth_markers
                )
                forms = extract_forms_from_html(raw_html) if (is_html and "<form" in raw_html.lower()) else []
                cached_html_sha = html_sig
                cached_html_info = (ar, g3, dom_res, is_non_wiki_app, forms)

            if ar is not None and is_last_rev:
                if ar == "requires_login" and _DIFF_OR_EDIT_ONLY_WALL_URL_RE.search(pg_url):
                    diff_only_login_walled += 1
                else:
                    access_restrictions[ar] += 1
                    if is_landing and ar == "requires_login":
                        landing_login_walled = True

            if not g3.passed:
                gate_rejections[g3.rejection_code or "G3"] += 1
                continue

            page_has_usable_rev = True
            is_incremental_diff = rev_idx > 0 and diff_kind != "initial_post" and bool(post_text)
            if is_incremental_diff:
                isolated_prose = post_text
            else:
                isolated_prose = (dom_res.isolated_wiki_prose if dom_res is not None else cleaned) or cleaned

            links = extract_urls_from_text(isolated_prose[:50000])
            mut_probe = inspect_url_and_forms_for_get_mutation(url=pg_url, forms=forms, links=links)

            decoded = decode_recursive_payloads(isolated_prose[:80000], max_b64_depth=4, max_unquote_depth=4)
            if is_last_rev:
                for _span, utxt in unwrap_unicode_tag_smuggling(raw_html or cleaned):
                    unicode_tag_hits.append({"page_slug": pg["page_slug"], "decoded": utxt[:120]})

            if is_last_rev and (rt_raw or cdp_raw):
                try:
                    tel_obj = RuntimeTelemetry(**rt_raw)
                except Exception:
                    tel_obj = RuntimeTelemetry()
                try:
                    cdp_obj = CDPNetworkSummary(**cdp_raw)
                except Exception:
                    cdp_obj = CDPNetworkSummary()
                bver_obj = BrowserVerificationResult(
                    page_url=pg_url,
                    browser_engine="selenium_replay",
                    verdict=dom_res.verdict if dom_res else BrowserDOMVerdict.DOM_PROSE_CONFIRMED,
                    browser_score=float(dom_res.browser_score if dom_res else 0.90),
                    final_url=pg_url,
                    isolated_wiki_prose=isolated_prose,
                    runtime_telemetry=tel_obj,
                    cdp_network_summary=cdp_obj,
                )
            else:
                bver_obj = dom_res

            snap = WikiPageSnapshot(
                url=pg["url"] or pg_url,
                final_url=pg_url,
                title=pg["title"] or "",
                http_status=pg["http_status"] or 200,
                content_type="text/html" if is_html else "text/plain",
                headers={},
                raw_html=raw_html,
                visible_text=cleaned,
                content_text=cleaned,
                combined_text=cleaned,
                dom_sha256=rev["sha256_raw"] or "",
                forms=forms,
                isolated_wiki_prose=isolated_prose,
                browser_verification=bver_obj,
            )

            ctx = {
                "author": author,
                "page_slug": pg["page_slug"] or "",
                "page_kind": pg["page_kind"] or "article",
                "http_method": "GET",
                "forms": forms,
                "get_mutation_candidate": mut_probe.is_get_mutation_candidate,
                "reference_time": rev_dt,
            }
            raw_l0 = evaluate_signatures(isolated_prose, url=pg_url, context=ctx) if isolated_prose else []
            dec_per_art = [evaluate_signatures(a.decoded_text, url=pg_url, context=ctx) for a in decoded]
            synth = _synthesize_runtime_and_script_candidates(
                snap,
                is_authentic_wiki=not is_non_wiki_app,
                is_non_wiki_app=is_non_wiki_app,
                existing_rule_ids={m.rule_id for m in raw_l0},
            )
            raw_l0.extend(synth)

            if not raw_l0 and not any(dec_per_art):
                continue

            rev_rec = SimpleNamespace(
                sequence_num=rev["sequence_num"] or 1,
                external_rev_id=rev["external_rev_id"],
                author_handle=author,
                revision_timestamp=rev_dt,
                has_authoritative_timestamp=has_auth_ts,
            )

            ver_l0, ver_dec, rej_n = _verify_and_score_revision_candidates(
                wiki=wiki_ns,
                snapshot=snap,
                page_slug=pg["page_slug"] or "",
                page_kind=pg["page_kind"] or "article",
                rev_rec=rev_rec,
                norm_body=cleaned,
                rev_eval_text=isolated_prose,
                isolated_prose=isolated_prose,
                is_json_batch="api.php" in pg_url.lower(),
                is_raw_wikitext=not is_html,
                is_authentic_wiki=not is_non_wiki_app,
                is_non_wiki_app=is_non_wiki_app,
                raw_l0=raw_l0,
                decoded_artifacts=decoded,
                dec_findings_per_art=dec_per_art,
                sandbox_cache={},
                gate_rejections=gate_rejections,
            )
            rejected_count_total += rej_n
            for rec in (*ver_l0, *ver_dec):
                if not rec["kept"]:
                    continue
                m = rec["match"]
                sb = rec["score_breakdown"]
                sr = rec["sig_res"]
                cm = rec["corpus_match"]
                em = dict(m.evidence_metadata or {})
                if sr.extracted_artifacts:
                    em["semantic_artifacts"] = sr.extracted_artifacts
                if cm.exact_handle_matches or cm.exact_page_slug_matches:
                    em["corpus_matches"] = list(cm.exact_handle_matches) + list(cm.exact_page_slug_matches)
                verified_findings.append(
                    {
                        "rule_id": m.rule_id,
                        "family": m.family,
                        "technique_lane": m.technique_lane,
                        "severity": m.severity,
                        "page_slug": pg["page_slug"],
                        "page_url": pg_url,
                        "score": sb.final_score,
                        "verdict": sb.verdict.value,
                        "s_sig": sr.semantic_score,
                        "s_corpus": cm.corpus_score,
                        "corpus_summary": cm.summary,
                        "reason": sr.reason,
                        "clean_token": rec["clean_matched_token"],
                        "snippet": m.matched_snippet[:100],
                        "evidence_metadata": em,
                    }
                )

        if page_has_usable_rev:
            usable_pages += 1
            if _PRIMARY_INDEX_URL_RE.search(pg_url) or (pg["page_kind"] or "") in ("recent_changes", "page_index"):
                primary_index_usable = True

    # Mirror EXACT pass2_orchestrator + rollup_wiki_target_verdict() logic
    struct_signals = analyze_wiki_structural_signals(structural_events, rc_texts=rc_texts)
    probe_findings = [
        f
        for f in verified_findings
        if f["rule_id"] in POST_DISCLOSURE_PROBE_RULES
        or (f["evidence_metadata"] or {}).get("activity_epoch") == "post_disclosure_probe"
    ]
    non_probe = [f for f in verified_findings if f not in probe_findings]

    bot_cnt = access_restrictions["bot_challenged"]
    login_cnt = access_restrictions["requires_login"]
    total_login_hits = login_cnt + diff_only_login_walled
    total_att = usable_pages + login_cnt + bot_cnt

    if not verified_findings and usable_pages == 0 and (bot_cnt > 0 or total_login_hits > 0):
        if bot_cnt > 0 and bot_cnt >= total_login_hits:
            replayed_verdict = "bot_challenged"
            ai_score = 0.0
        else:
            replayed_verdict = "requires_login"
            ai_score = 0.0
    elif not verified_findings and total_att > 0 and bot_cnt > 0 and bot_cnt * 2 >= total_att:
        replayed_verdict = "bot_challenged"
        ai_score = 0.0
    elif not verified_findings and total_att > 0 and (
        (login_cnt > 0 and login_cnt * 2 >= total_att)
        or (landing_login_walled and not primary_index_usable)
    ):
        replayed_verdict = "requires_login"
        ai_score = 0.0
    elif not non_probe and probe_findings:
        replayed_verdict = "post_disclosure_probe"
        ai_score = round(min(0.65, max(0.35, max(f["score"] for f in probe_findings))), 4)
    elif non_probe:
        non_probe_unique_rules = list(dict.fromkeys(f["rule_id"] for f in non_probe))
        max_conf = max(f["score"] for f in non_probe)
        verified_tp_anchor = [
            f
            for f in non_probe
            if f["rule_id"] in ANCHOR_SWARM_RULES
            and f["verdict"] == "VERIFIED_TRUE_POSITIVE"
            and f["score"] >= 0.80
        ]
        distinct_lanes = {f["technique_lane"] for f in non_probe if f["technique_lane"]}
        distinct_families = {f["family"] for f in non_probe if f["family"]}
        has_high_or_crit = any(f["severity"] in ("high", "critical") for f in non_probe)

        distinct_camel_ids: set[str] = set()
        corpus_handle_hits: set[str] = set()
        corpus_slug_hits: set[str] = set()
        for f in non_probe:
            em = f["evidence_metadata"] or {}
            if f["s_corpus"] >= 0.95:
                for cm_entry in em.get("corpus_matches") or ():
                    if isinstance(cm_entry, dict):
                        if cm_entry.get("handle"):
                            corpus_handle_hits.add(str(cm_entry["handle"]).strip().lower())
                        if cm_entry.get("page_slug"):
                            corpus_slug_hits.add(str(cm_entry["page_slug"]).strip().lower())
            if f["rule_id"] == "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE" and f["verdict"] in (
                "VERIFIED_TRUE_POSITIVE",
                "CORROBORATED_SUSPICIOUS",
            ):
                multi_ids = em.get("matched_identifiers") or (em.get("semantic_artifacts") or {}).get("matched_identifiers")
                if isinstance(multi_ids, list):
                    for mid in multi_ids:
                        if mid:
                            distinct_camel_ids.add(str(mid).strip().lower())
                ident = (
                    str(em.get("handle_or_slug") or "")
                    or str((em.get("semantic_artifacts") or {}).get("identifier") or "")
                    or str(f["clean_token"] or "")
                ).strip().lower()
                if ident:
                    distinct_camel_ids.add(ident)

        has_dual_corpus = bool(corpus_handle_hits and corpus_slug_hits)
        struct_triggered_list = list(struct_signals.get("signals_triggered") or [])
        has_struct_m = "M_identity_multiplicity" in struct_triggered_list
        struct_boost = float(struct_signals.get("structural_boost") or 0.0) if has_struct_m else min(0.05, float(struct_signals.get("structural_boost") or 0.0))

        multi_rule_bonus = min(0.10, 0.04 * max(0, len(non_probe_unique_rules) - 1))
        cohort_bonus = min(0.12, 0.05 + 0.02 * max(0, len(distinct_camel_ids) - 3)) if len(distinct_camel_ids) >= 3 else 0.0

        if (
            verified_tp_anchor
            or has_high_or_crit
            or len(non_probe_unique_rules) >= 2
            or len(distinct_camel_ids) >= 3
            or has_dual_corpus
        ):
            ai_score = round(min(1.0, max_conf + multi_rule_bonus + cohort_bonus + struct_boost), 4)
        else:
            ai_score = round(min(0.62, max(0.32, max_conf * 0.72 + struct_boost)), 4)

        has_anchor_rule = any(r in ANCHOR_SWARM_RULES for r in non_probe_unique_rules)
        has_multi_signal = len(non_probe_unique_rules) >= 2 and (
            len(distinct_lanes) >= 2
            or len(distinct_families) >= 2
            or len(non_probe_unique_rules) >= 3
            or has_anchor_rule
        )
        has_multi_camel_cohort = len(distinct_camel_ids) >= 3 and ai_score >= 0.60
        has_structural_corroboration = len(struct_triggered_list) >= 2 and has_struct_m and ai_score >= 0.75

        if (
            verified_tp_anchor
            or (has_multi_signal and ai_score >= 0.75)
            or has_multi_camel_cohort
            or has_structural_corroboration
            or (has_dual_corpus and ai_score >= 0.75)
        ):
            replayed_verdict = "confirmed_ai_swarm"
        elif ai_score >= 0.25 or non_probe:
            replayed_verdict = "suspected_ai_activity"
        else:
            replayed_verdict = "clean_wiki"
    else:
        struct_triggered_list = list(struct_signals.get("signals_triggered") or [])
        has_struct_m = "M_identity_multiplicity" in struct_triggered_list
        if len(struct_triggered_list) >= 2 and has_struct_m:
            replayed_verdict = "suspected_ai_activity"
            ai_score = 0.50
        else:
            replayed_verdict = "clean_wiki"
            ai_score = 0.0

    elapsed = time.perf_counter() - t0
    return {
        "id": wid,
        "url": cand_url,
        "engine": engine,
        "pass2_status": wt["pass2_status"],
        "old_verdict": wt["ai_verdict"],
        "replayed_verdict": replayed_verdict,
        "ai_score": ai_score,
        "elapsed": elapsed,
        "total_pages": len(pages),
        "in_scope_pages": total_pages_in_scope,
        "usable_pages": usable_pages,
        "blocked_pages": blocked_out_of_scope,
        "access_restrictions": dict(access_restrictions),
        "verified_rules": sorted({f["rule_id"] for f in verified_findings}),
        "verified_count": len(verified_findings),
        "rejected_count": rejected_count_total,
        "verified_sample": verified_findings[:6],
        "gate_rejections": gate_rejections.most_common(5),
        "structural_signals": struct_signals.get("signals_triggered", []),
        "unicode_tag_hits": unicode_tag_hits,
    }


def matches_expected(got: str, exp_spec: str, pass2_status: str) -> bool:
    if pass2_status == "clustered_alias":
        return True  # aliases have 0 pages in DB (inherit primary verdict)
    exp_low = exp_spec.lower()
    if "confirmed_ai_swarm" in exp_low:
        return got == "confirmed_ai_swarm"
    if "post_disclosure_probe" in exp_low:
        return got in ("post_disclosure_probe", "clean_wiki")
    if "requires_login" in exp_low:
        return got == "requires_login"
    if "bot_challenged" in exp_low:
        return got == "bot_challenged"
    if "clean_wiki" in exp_low or "rejected_non_wiki" in exp_low:
        return got in ("clean_wiki", "rejected_non_wiki")
    return True


_WORKER_CONN: sqlite3.Connection | None = None


def _worker_replay(wt_dict: dict[str, Any]) -> dict[str, Any]:
    global _WORKER_CONN
    if _WORKER_CONN is None:
        _WORKER_CONN = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
        _WORKER_CONN.row_factory = sqlite3.Row
    return replay_target(_WORKER_CONN, wt_dict)


def main() -> None:
    appendix = parse_appendix_a()
    print(f"Parsed {len(appendix)} targets from update_detection.md Appendix A.", flush=True)
    conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row

    extra_ids = {4788: "confirmed_ai_swarm", 2213: "requires_login"}
    all_ids = sorted(set(appendix.keys()) | set(extra_ids.keys()))
    rows = [
        dict(r)
        for r in conn.execute(
            f"""
            SELECT id, candidate_url, hostname, ip_address, port, wiki_engine, page_title,
                   wiki_confidence_score, ai_verdict, ai_activity_score, pass1_status, pass2_status
            FROM wiki_targets
            WHERE id IN ({','.join(str(i) for i in all_ids)})
            ORDER BY id
            """
        ).fetchall()
    ]
    conn.close()

    print(f"Loaded {len(rows)} target rows from DB. Launching 6 parallel workers...", flush=True)

    verdict_dist: Counter[str] = Counter()
    discrepancies: list[dict[str, Any]] = []
    non_clean: list[dict[str, Any]] = []
    results_by_id: dict[int, dict[str, Any]] = {}

    with ProcessPoolExecutor(max_workers=6) as pool:
        futs = {pool.submit(_worker_replay, wt): wt["id"] for wt in rows}
        done_cnt = 0
        for fut in as_completed(futs):
            res = fut.result()
            done_cnt += 1
            wid = res["id"]
            results_by_id[wid] = res
            exp_str = appendix[wid]["expected"] if wid in appendix else extra_ids[wid]
            if done_cnt % 15 == 0 or done_cnt == len(rows) or not matches_expected(res["replayed_verdict"], exp_str, res["pass2_status"] or ""):
                print(
                    f"  [{done_cnt:2d}/{len(rows)}] id={wid} ({res['elapsed']:.1f}s, {res['total_pages']}p) "
                    f"got={res['replayed_verdict']} exp={exp_str} rules={res['verified_rules']}",
                    flush=True,
                )

    for wid in sorted(results_by_id.keys()):
        res = results_by_id[wid]
        exp_str = appendix[wid]["expected"] if wid in appendix else extra_ids[wid]
        if res["pass2_status"] != "clustered_alias":
            verdict_dist[res["replayed_verdict"]] += 1
        if not matches_expected(res["replayed_verdict"], exp_str, res["pass2_status"] or ""):
            discrepancies.append({"expected": exp_str, **res})
        if res["replayed_verdict"] != "clean_wiki" or wid in (4673, 4717, 4721, 4734, 4762, 4763, 4780, 4788, 2213):
            if res["pass2_status"] != "clustered_alias":
                non_clean.append({"expected": exp_str, **res})

    print("\n=== REPLAYED VERDICT DISTRIBUTION (non-alias targets) ===")
    for k, v in verdict_dist.most_common():
        print(f"  {k:28s}: {v}")

    print(f"\n=== DISCREPANCIES ({len(discrepancies)}) ===")
    for d in discrepancies:
        print(
            f"  [{d['id']}] {d['url']} | exp={d['expected']} | got={d['replayed_verdict']} ({d['ai_score']}) "
            f"| p={d['usable_pages']}/{d['in_scope_pages']}/{d['total_pages']} (blk={d['blocked_pages']}) "
            f"| ar={d['access_restrictions']} | rules={d['verified_rules']} | sigs={d['structural_signals']} | gates={d['gate_rejections']}"
        )
        for s in d["verified_sample"][:4]:
            print(
                f"      VERIFIED: {s['rule_id']} ({s['verdict']}) score={s['score']:.3f} sig={s['s_sig']:.2f} "
                f"corp={s['s_corpus']:.2f} slug={s['page_slug']!r} tok={s['clean_token']!r} :: {s['reason'][:90]}"
            )

    print(f"\n=== NON-CLEAN & KEY TP/LOGIN/BOT TARGETS ({len(non_clean)}) ===")
    for r in non_clean:
        print(
            f"  [{r['id']}] got={r['replayed_verdict']:22s} ({r['ai_score']:.2f}) exp={r['expected']:28s} "
            f"rules={r['verified_rules']} sigs={r['structural_signals']} utag={len(r['unicode_tag_hits'])} | {r['url']}"
        )
        if r["unicode_tag_hits"]:
            print(f"      UNICODE_TAG: {r['unicode_tag_hits'][:3]}")


if __name__ == "__main__":
    main()
