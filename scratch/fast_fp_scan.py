"""Fast (<15s) read-only full FP content scan across all 70 non-incident targets in sentinal_wiki_spider.db."""
from __future__ import annotations

import sqlite3
import time
from collections import Counter
from pathlib import Path

from sentinal_wiki_spider.crawler.frontier import PriorityFrontierQueue
from sentinal_wiki_spider.crawler.selenium_browser import verify_page_offline_dom
from sentinal_wiki_spider.db.repositories import POST_DISCLOSURE_PROBE_RULES
from sentinal_wiki_spider.forensics.noise_gates import (
    check_g3_http_status_and_tombstone,
    is_static_asset_url,
)
from sentinal_wiki_spider.forensics.signatures import evaluate_signatures

DB_PATH = Path(r"i:\OwnProjects\wiki\sentinal_wiki_spider\data\sentinal_wiki_spider.db")


def main() -> None:
    t_start = time.monotonic()
    con = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    cur = con.cursor()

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
    total_revs_scanned = 0

    for t in fp_targets:
        tid = t["id"]
        url = t["candidate_url"]
        eng = t["wiki_engine"]
        fq = PriorityFrontierQueue(seed_urls=[url])
        # Scan latest revision per page (mirrors Pass 2 article view; avoids scanning 300 identical Wikipedia history revs)
        cur.execute(
            """
            SELECT p.id as pid, p.canonical_url, p.page_slug, p.page_kind, p.title, p.http_status,
                   r.raw_html_redacted, r.cleaned_text_redacted, r.author_handle,
                   r.revision_timestamp, r.external_rev_id
            FROM wiki_pages p
            JOIN wiki_revisions r ON r.id = (
                SELECT MAX(r2.id) FROM wiki_revisions r2 WHERE r2.page_id = p.id
            )
            WHERE p.wiki_target_id = ?
            """,
            (tid,),
        )
        rows = cur.fetchall()
        non_probe_hits: list[tuple[str, str, str]] = []
        probe_hits = 0
        rule_counts: Counter[str] = Counter()

        for r in rows:
            u = r["canonical_url"] or ""
            if is_static_asset_url(u)[0] or not fq.is_in_scope(u):
                continue
            raw_html = r["raw_html_redacted"] or ""
            cln = r["cleaned_text_redacted"] or ""
            is_json_or_rev = (
                "api.php" in u.lower()
                or (r["page_kind"] == "revision" and raw_html.lstrip().startswith("{"))
                or raw_html.lstrip().startswith('{"')
            )
            g3 = check_g3_http_status_and_tombstone(
                http_status=r["http_status"] or 200,
                raw_html=raw_html,
                page_url=u,
                title=r["title"] or "",
            )
            if not g3.passed:
                continue

            if is_json_or_rev:
                iso = cln
            else:
                dom_res = verify_page_offline_dom(
                    raw_html=raw_html,
                    extracted_post_text=cln,
                    cleaned_text=cln,
                    wiki_engine=eng,
                    page_url=u,
                )
                iso = dom_res.isolated_wiki_prose

            if not iso:
                continue
            total_revs_scanned += 1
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
                        and (
                            bool(r["external_rev_id"])
                            or "api.php" in u.lower()
                            or "<time" in raw_html.lower()
                            or eng == "mediawiki"
                        )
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
                    rule_counts[m.rule_id] += 1
                    if len(non_probe_hits) < 6:
                        non_probe_hits.append((m.rule_id, r["page_slug"] or "", (m.matched_snippet or "").replace("\n", " ")[:70]))

        if non_probe_hits:
            any_fp_found += 1
            print(f"FP LEAK [{tid}] {url} ({eng}) -> {dict(rule_counts)} (probes={probe_hits})", flush=True)
            for h in non_probe_hits:
                print("   ", h, flush=True)
        elif tid in probe_ids:
            print(f"OK PROBE [{tid}] {url} -> 0 non-probe, {probe_hits} post-disclosure probes", flush=True)

    print(
        f"\nDone in {time.monotonic() - t_start:.1f}s | scanned {total_revs_scanned} latest-page revs across {len(fp_targets)} FP targets | targets with >=1 non-probe hit: {any_fp_found}/{len(fp_targets)}",
        flush=True,
    )
    con.close()


if __name__ == "__main__":
    main()
