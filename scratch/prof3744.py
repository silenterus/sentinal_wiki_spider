import sqlite3, time, sys
sys.path.insert(0, r"i:\OwnProjects\wiki\sentinal_wiki_spider\src")
from sentinal_wiki_spider.crawler.selenium_browser import verify_page_offline_dom
from sentinal_wiki_spider.forensics.decoder import decode_recursive_payloads
from sentinal_wiki_spider.forensics.signatures import evaluate_signatures

conn = sqlite3.connect(r"file:i:\OwnProjects\wiki\sentinal_wiki_spider\data\sentinal_wiki_spider.db?mode=ro", uri=True)
conn.row_factory = sqlite3.Row
pages = conn.execute("SELECT id, canonical_url, page_slug FROM wiki_pages WHERE wiki_target_id = 3744").fetchall()
for pg in pages:
    revs = conn.execute("SELECT id, raw_html_redacted, cleaned_text_redacted FROM wiki_revisions WHERE page_id = ?", (pg["id"],)).fetchall()
    for r in revs:
        html = (r["raw_html_redacted"] or "")[:200000]
        txt = (r["cleaned_text_redacted"] or "")[:200000]
        t0 = time.perf_counter()
        dom = verify_page_offline_dom(raw_html=html, extracted_post_text="", cleaned_text=txt, wiki_engine="mediawiki", page_url=pg["canonical_url"], is_non_wiki_app=False) if html else None
        t1 = time.perf_counter()
        iso = (dom.isolated_wiki_prose if dom else txt) or txt
        dec = decode_recursive_payloads(iso[:80000], max_b64_depth=4, max_unquote_depth=4)
        t2 = time.perf_counter()
        sigs = evaluate_signatures(iso, url=pg["canonical_url"], context={"page_slug": pg["page_slug"]})
        t3 = time.perf_counter()
        if (t3 - t0) > 0.2:
            print(f"SLOW pg={pg['id']} slug={pg['page_slug']!r} len={len(iso)} dom={t1-t0:.2f}s dec={t2-t1:.2f}s sig={t3-t2:.2f}s", flush=True)
print("Done profiling 3744", flush=True)
