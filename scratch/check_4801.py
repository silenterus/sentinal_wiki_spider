import sqlite3, sys
sys.path.insert(0, r"i:\OwnProjects\wiki\sentinal_wiki_spider\src")
from sentinal_wiki_spider.crawler.frontier import (
    _BOT_CHALLENGE_INTERSTITIAL_RE,
    _LOGIN_OR_PERMISSION_BODY_RE,
    _LOGIN_OR_PERMISSION_TITLE_RE,
    _LOGIN_URL_RE,
    _PASSWORD_FORM_RE,
)
from sentinal_wiki_spider.forensics.sig_verifiers.tier_a_collusion import _TASK_DATE_RE, _TASK_CLOCK_MARKER_RE, _SIGNOFF_DATE_RE

conn = sqlite3.connect(r"file:i:\OwnProjects\wiki\sentinal_wiki_spider\data\sentinal_wiki_spider.db?mode=ro", uri=True)
conn.row_factory = sqlite3.Row

r = conn.execute("SELECT wp.canonical_url, wp.title, wr.raw_html_redacted, wr.cleaned_text_redacted FROM wiki_pages wp JOIN wiki_revisions wr ON wr.page_id=wp.id WHERE wp.id=916 LIMIT 1").fetchone()
body = r["raw_html_redacted"] or r["cleaned_text_redacted"] or ""
print("=== 4758 pg=916 match check ===")
print("  TITLE_RE in body[:1024]:", _LOGIN_OR_PERMISSION_TITLE_RE.search(body[:1024]))
print("  BODY_RE in body[:24576]:", _LOGIN_OR_PERMISSION_BODY_RE.search(body[:24576]))

print("=== 4801 (alphaver.miraheze.org) clock drift ===")
for row in conn.execute("SELECT wp.id, wp.page_slug, wp.canonical_url, wr.revision_timestamp, wr.external_rev_id, wr.cleaned_text_redacted FROM wiki_pages wp JOIN wiki_revisions wr ON wr.page_id=wp.id WHERE wp.wiki_target_id=4801"):
    txt = row["cleaned_text_redacted"] or ""
    if _SIGNOFF_DATE_RE.search(txt):
        print(f"  SIGNOFF pg={row['id']} slug={row['page_slug']!r} ts={row['revision_timestamp']} m={_SIGNOFF_DATE_RE.search(txt).group(0)!r}")
    for m in _TASK_DATE_RE.finditer(txt):
        win = txt[max(0, m.start()-120):min(len(txt), m.end()+120)]
        mk = _TASK_CLOCK_MARKER_RE.search(win)
        if mk:
            print(f"  DATE pg={row['id']} slug={row['page_slug']!r} ts={row['revision_timestamp']} ext={row['external_rev_id']} date={m.group(0)!r} mk={mk.group(0)!r}")
            print(f"    win={win!r}")
            break
