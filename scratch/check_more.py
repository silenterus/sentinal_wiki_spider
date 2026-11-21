import sqlite3, sys
sys.path.insert(0, r"i:\OwnProjects\wiki\sentinal_wiki_spider\src")
from sentinal_wiki_spider.forensics.swarm_patterns import POST_DISCLOSURE_PROBE_RE
from sentinal_wiki_spider.forensics.signatures import evaluate_signatures
from sentinal_wiki_spider.crawler.frontier import classify_access_restriction

conn = sqlite3.connect(r"file:i:\OwnProjects\wiki\sentinal_wiki_spider\data\sentinal_wiki_spider.db?mode=ro", uri=True)
conn.row_factory = sqlite3.Row

print("=== 4794 (lotr/wiki.cgi) post_disclosure_probe ===")
for r in conn.execute("SELECT wp.id, wp.page_slug, wp.canonical_url, wr.author_handle, wr.raw_html_redacted, wr.cleaned_text_redacted FROM wiki_pages wp JOIN wiki_revisions wr ON wr.page_id=wp.id WHERE wp.wiki_target_id=4794"):
    s = f"{r['author_handle']} {r['page_slug']} {r['canonical_url']} {r['raw_html_redacted'] or ''}"
    m = POST_DISCLOSURE_PROBE_RE.search(s)
    if m:
        print(f"  pg={r['id']} slug={r['page_slug']!r} author={r['author_handle']!r} match={m.group(0)!r}")
        st = max(0, m.start() - 60)
        print(f"    ctx={s[st:m.end()+80]!r}")

print("=== 4758 pg=916 why requires_login ===")
r = conn.execute("SELECT wp.id, wp.canonical_url, wp.http_status, wp.title, wr.raw_html_redacted, wr.cleaned_text_redacted FROM wiki_pages wp JOIN wiki_revisions wr ON wr.page_id=wp.id WHERE wp.id=916 LIMIT 1").fetchone()
if r:
    body = r["raw_html_redacted"] or r["cleaned_text_redacted"] or ""
    print("  url:", r["canonical_url"], "title:", r["title"], "len:", len(body))
    print("  body[:600]:", repr(body[:600]))
