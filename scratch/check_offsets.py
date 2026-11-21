import sqlite3, sys
sys.path.insert(0, r"i:\OwnProjects\wiki\sentinal_wiki_spider\src")
from sentinal_wiki_spider.crawler.cdp_instrumentation import isolate_wiki_prose_offline

conn = sqlite3.connect(r"file:i:\OwnProjects\wiki\sentinal_wiki_spider\data\sentinal_wiki_spider.db?mode=ro", uri=True)
conn.row_factory = sqlite3.Row

print("=== 4673 pg=5342 offsets ===")
r = conn.execute("SELECT LENGTH(raw_html_redacted), LENGTH(cleaned_text_redacted), raw_html_redacted, cleaned_text_redacted FROM wiki_revisions WHERE page_id=5342 LIMIT 1").fetchone()
print("  raw_len=", r[0], "clean_len=", r[1])
for tok in ("AgentOpenResearchDataJune18", "AgentDataUSAProbeFebX2", "DataPdfBridgeThree", "ApiDataHelperBridge"):
    print(f"  {tok}: in clean @ {r[3].find(tok)}, in raw @ {r[2].find(tok)}")

print("=== 4801 slug='2/2' ===")
for row in conn.execute("SELECT wp.id, wp.canonical_url, wr.id AS rid, wr.raw_html_redacted, wr.cleaned_text_redacted FROM wiki_pages wp JOIN wiki_revisions wr ON wr.page_id=wp.id WHERE wp.wiki_target_id=4801 AND wp.page_slug='2/2'"):
    h = row["raw_html_redacted"] or ""
    c = row["cleaned_text_redacted"] or ""
    sel, iso = isolate_wiki_prose_offline(h, "mediawiki")
    if "2026-05-14" in iso or "2026-05-14" in h or "2026-05-14" in c:
        src = iso if "2026-05-14" in iso else (c if "2026-05-14" in c else h)
        idx = src.find("2026-05-14")
        print(f"  pg={row['id']} rid={row['rid']} sel={sel!r} url={row['canonical_url']} in_iso={'2026-05-14' in iso} in_clean={'2026-05-14' in c}")
        print("    SLICE:", repr(src[max(0, idx-150):idx+180]))
