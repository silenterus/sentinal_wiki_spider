import sqlite3, sys
sys.path.insert(0, r"i:\OwnProjects\wiki\sentinal_wiki_spider\src")
from sentinal_wiki_spider.forensics.swarm_patterns import CAMELCASE_SWARM_RE, is_stoplisted_camelcase_token
from sentinal_wiki_spider.crawler.cdp_instrumentation import isolate_wiki_prose_offline
from sentinal_wiki_spider.crawler.frontier import classify_access_restriction

conn = sqlite3.connect(r"file:i:\OwnProjects\wiki\sentinal_wiki_spider\data\sentinal_wiki_spider.db?mode=ro", uri=True)
conn.row_factory = sqlite3.Row

print("=== 4629 CamelCase ===")
for r in conn.execute("SELECT wp.id, wp.page_slug, wp.canonical_url, wr.author_handle, wr.raw_html_redacted, wr.cleaned_text_redacted FROM wiki_pages wp JOIN wiki_revisions wr ON wr.page_id=wp.id WHERE wp.wiki_target_id=4629"):
    _, iso = isolate_wiki_prose_offline(r["raw_html_redacted"] or "", "pmwiki")
    txt = f"{r['author_handle']} {r['page_slug']} {iso or r['cleaned_text_redacted'] or ''}"
    toks = [m.group(0) for m in CAMELCASE_SWARM_RE.finditer(txt) if not is_stoplisted_camelcase_token(m.group(0))]
    if toks:
        print(f"  pg={r['id']} slug={r['page_slug']!r} toks={list(dict.fromkeys(toks))[:15]}")

print("=== 4646 Access Restriction ===")
ar_counts = {}
for r in conn.execute("SELECT wp.id, wp.page_slug, wp.page_kind, wp.canonical_url, wp.http_status, wp.title, wr.raw_html_redacted, wr.cleaned_text_redacted FROM wiki_pages wp JOIN wiki_revisions wr ON wr.page_id=wp.id WHERE wp.wiki_target_id=4646"):
    ar = classify_access_restriction(r["http_status"] or 200, r["raw_html_redacted"] or r["cleaned_text_redacted"] or "", title=r["title"] or "", final_url=r["canonical_url"] or "")
    ar_counts[ar] = ar_counts.get(ar, 0) + 1
    if ar is not None and ar_counts[ar] <= 5:
        print(f"  pg={r['id']} kind={r['page_kind']} status={r['http_status']} ar={ar} url={r['canonical_url']} title={r['title']!r}")
        print(f"    snippet={(r['cleaned_text_redacted'] or '')[:200]!r}")
print("  ar_counts:", ar_counts)
