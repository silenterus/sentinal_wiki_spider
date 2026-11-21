import sqlite3, sys
sys.path.insert(0, r"i:\OwnProjects\wiki\sentinal_wiki_spider\src")

conn = sqlite3.connect(r"file:i:\OwnProjects\wiki\sentinal_wiki_spider\data\sentinal_wiki_spider.db?mode=ro", uri=True)
conn.row_factory = sqlite3.Row

print("=== 4801 slug='2/2' ===")
for r in conn.execute("""
    SELECT wp.id, wp.canonical_url, wp.page_slug, wp.page_kind, wr.id AS rid, wr.sequence_num,
           wr.revision_timestamp, wr.external_rev_id, wr.cleaned_text_redacted, wr.raw_html_redacted,
           ep.diff_kind, ep.post_text_redacted
    FROM wiki_pages wp
    JOIN wiki_revisions wr ON wr.page_id = wp.id
    LEFT JOIN extracted_wiki_posts ep ON ep.revision_id = wr.id
    WHERE wp.wiki_target_id = 4801 AND wp.page_slug = '2/2'
"""):
    for field in ("cleaned_text_redacted", "post_text_redacted"):
        val = r[field] or ""
        if "2026-05-14" in val:
            idx = val.find("2026-05-14")
            print(f"  pg={r['id']} rid={r['rid']} seq={r['sequence_num']} rev_ts={r['revision_timestamp']} field={field} url={r['canonical_url']}")
            print("    SLICE:", repr(val[max(0, idx-150):idx+180]))

print("=== 4673 (dorfwiki.org) stored pages ===")
for r in conn.execute("""
    SELECT wp.id, wp.canonical_url, wp.page_slug, wp.page_kind, LENGTH(wr.cleaned_text_redacted) AS clen, wr.cleaned_text_redacted
    FROM wiki_pages wp JOIN wiki_revisions wr ON wr.page_id = wp.id
    WHERE wp.wiki_target_id = 4673
"""):
    print(f"  pg={r['id']} slug={r['page_slug']!r} kind={r['page_kind']} clen={r['clen']} url={r['canonical_url']}")
    txt = r["cleaned_text_redacted"] or ""
    for kw in ("Agent", "Swarm", "Bridge", "Helper", "Centaur", "PublicBoard", "DataUSA", "Willkommen", "SandBox", "Federal", "Loop", "Fresh"):
        hits = [ln.strip()[:80] for ln in txt.splitlines() if kw.lower() in ln.lower()][:4]
        if hits:
            print(f"    kw={kw}: {hits}")

print("=== 4758 (absolum.wiki.gg) page URL types ===")
for r in conn.execute("""
    SELECT CASE WHEN canonical_url LIKE '%api.php%' THEN 'api' ELSE 'html' END AS kind, COUNT(*)
    FROM wiki_pages WHERE wiki_target_id = 4758 GROUP BY 1
"""):
    print(" ", tuple(r))
