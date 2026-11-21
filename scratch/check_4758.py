import sqlite3, sys
sys.path.insert(0, r"i:\OwnProjects\wiki\sentinal_wiki_spider\src")
from sentinal_wiki_spider.crawler.frontier import classify_access_restriction
from sentinal_wiki_spider.forensics.swarm_patterns import POST_DISCLOSURE_PROBE_RE

conn = sqlite3.connect(r"file:i:\OwnProjects\wiki\sentinal_wiki_spider\data\sentinal_wiki_spider.db?mode=ro", uri=True)
conn.row_factory = sqlite3.Row

print("=== 4758 (absolum.wiki.gg) ===")
cnt = {}
for r in conn.execute("SELECT wp.id, wp.canonical_url, wp.http_status, wp.title, wr.raw_html_redacted, wr.cleaned_text_redacted FROM wiki_pages wp JOIN wiki_revisions wr ON wr.page_id=wp.id WHERE wp.wiki_target_id=4758"):
    ar = classify_access_restriction(r["http_status"] or 200, r["raw_html_redacted"] or r["cleaned_text_redacted"] or "", title=r["title"] or "", final_url=r["canonical_url"] or "")
    cnt[ar] = cnt.get(ar, 0) + 1
    if cnt[ar] <= 3:
        print(f"  pg={r['id']} status={r['http_status']} ar={ar} title={r['title']!r} url={r['canonical_url'][:70]}")
        print(f"    clean={(r['cleaned_text_redacted'] or '')[:160]!r}")
print("  counts:", cnt)

print("=== 4794 (lotr/wiki.cgi) ===")
for r in conn.execute("SELECT wp.id, wp.page_slug, wp.canonical_url, wr.cleaned_text_redacted FROM wiki_pages wp JOIN wiki_revisions wr ON wr.page_id=wp.id WHERE wp.wiki_target_id=4794"):
    m = POST_DISCLOSURE_PROBE_RE.search(r["cleaned_text_redacted"] or "")
    if m:
        print(f"  pg={r['id']} slug={r['page_slug']!r} match={m.group(0)!r}")
        st = max(0, m.start() - 60)
        print(f"    ctx={(r['cleaned_text_redacted'] or '')[st:m.end()+80]!r}")
