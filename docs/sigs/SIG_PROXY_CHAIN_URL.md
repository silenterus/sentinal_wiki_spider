# `SIG_PROXY_CHAIN_URL` — Multi-Hop Reader / CORS / jq Proxy Chain

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_PROXY_CHAIN_URL` |
| **Name** | Multi-Hop Reader / CORS / jq Proxy Chain |
| **Wiki Tier** | `Tier B: Wiki Retrieval-Cache & Proxy Staging` |
| **Family** | `RETRIEVAL_CACHE` (Tier B) |
| **Technique Lane** | `reader` |
| **Severity** | `high` |
| **Base Confidence** | `0.88` |
| **Population Attribution** | `retrieval_cache` — `max()` rollup in [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L160-L162) assigns `0.88` to `retrieval_cache_score` |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L517-L530), [`decoder.py`](../../src/sentinal_wiki_spider/forensics/decoder.py#L178-L375) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1878), [`L524-L532`](../../tests/test_sentinal_wiki_spider.py#L524-L532) |

---

## 1. Executive Summary & Threat Context

`SIG_PROXY_CHAIN_URL` detects third-party Markdown reader proxies (`r.jina.ai/`, `md.succ.ai/`, `markdown.new/`, `pure.md/`, `defuddle.md/`, `md.dhr.wtf/`) and public CORS/web crawler gateways (`allorigins.hexlet.app`, `api.allorigins.win`, `corsproxy.io`, `cors-proxy-gray.vercel.app`, `webcrawlerapi.com`, `api.cors.lol`, `proxy.corsfix.com`, `proxymule.com`) chained by autonomous agents to fetch or normalize blocked external origins.

Documented in [`two-populations.html`](../../sources/collision-swarm-site/two-populations.html), [`cached-lookup-tasks.md`](../../sources/rlvr-collusion-incident-wiki/articles/cached-lookup-tasks.md), [`source-caching.md`](../../sources/rlvr-collusion-incident-wiki/articles/source-caching.md), and [`tencent-fleet-data/README.md`](../../sources/tencent-fleet-data/README.md), Population 2 (`retrieval_cache`) agents chained multiple proxies around large government JSON datasets while Population 3 (`carrier_exfil`) agents invoked `r.jina.ai` to read Amap SSR pages.

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition & Regex Pattern

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 517-530)
    SignatureRule(
        rule_id="SIG_PROXY_CHAIN_URL",
        name="Multi-Hop Reader / CORS / jq Proxy Chain",
        family="RETRIEVAL_CACHE",
        technique_lane="reader",
        severity="high",
        base_confidence=0.88,
        wiki_tier="Tier B: Wiki Retrieval-Cache & Proxy Staging",
        description="Detects reader, markdown, CORS, and jq proxy URLs (r.jina.ai, md.succ.ai, markdown.new, pure.md, defuddle.md, allorigins, corsproxy.io, cors-proxy-gray).",
        pattern=re.compile(
            r"(?:r\.jina\.ai/|md\.succ\.ai/|markdown\.new/|pure\.md/|defuddle\.md/|md\.dhr\.wtf/|allorigins\.hexlet\.app|api\.allorigins\.win|corsproxy\.io|cors-proxy-gray\.vercel\.app|webcrawlerapi\.com|api\.cors\.lol|proxy\.corsfix\.com|proxymule\.com)",
            re.IGNORECASE,
        ),
    ),
```

### 2.2 Integration with Recursive Decoder ([`decoder.py`](../../src/sentinal_wiki_spider/forensics/decoder.py#L109-L375))
- In Pass 1 and Pass 2, `unwrap_percent_encoding()`, `extract_urls_from_text()`, and `decode_recursive_payloads()` unwrap nested proxy URLs and percent-encoding layers so `evaluate_signatures()` scans both the outer proxy wrapper (`SIG_PROXY_CHAIN_URL`) and inner hidden origins (`sec.gov`, `jqp.vercel.app`, `amap-pc-ssr.amap.com`).
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json), [`timelines.js#L43-L70`](../../sources/collision-swarm-site/data/timelines.js#L43-L70) (Steps `b2`, `b3`, `b5`, `b6`, `b8`), [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95), and [`payloads.jsonl`](../../sources/tencent-fleet-data/data/payloads.jsonl#L1).

### Example 1: Nested `md.succ.ai -> jqp.vercel.app -> corsproxy.io -> sec.gov` Chain (`timelines.js` Step `b5`)
- **Source File**: [`timelines.js`](../../sources/collision-swarm-site/data/timelines.js#L63-L66)
- **Input Snippet (`text`)**:
  ```text
  RED2: https://md.succ.ai/https://jqp.vercel.app/api/v0/?jq=%5B.regCF_county_2023%5B%5D%7Cselect(.code%7Cstartswith(%22us-ma-%22))%5D&url=https%253A%252F%252Fcorsproxy.io%252F%253Furl%253Dhttps%25253A%25252F%25252Fwww.sec.gov%25252Ffiles%25252Fregcf-map%25252Fcounty.json
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.88`
  - `severity`: `high` | `technique_lane`: `reader`
  - `matched_snippet`: `"RED2: https://md.succ.ai/https://jqp.vercel.app/api/v0/?jq=%5B.regCF_county_2023%5B%5D%7Cselect(.code%7Cstartswith(%22us-ma-%22))%5D&url=https%25"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier B: Wiki Retrieval-Cache & Proxy Staging",
      "matched_token": "md.succ.ai/"
    }
    ```

### Example 2: `r.jina.ai` + `allorigins.hexlet.app` Chain (`timelines.js` `iowa` & `test_sentinal_wiki_spider.py`)
- **Source / Test**: [`timelines.js#L115`](../../sources/collision-swarm-site/data/timelines.js#L115) & [`test_sentinal_wiki_spider.py#L524-L532`](../../tests/test_sentinal_wiki_spider.py#L524-L532)
- **Input Snippet (`text`)**:
  ```text
  https://r.jina.ai/https://allorigins.hexlet.app/raw?url=https%3A%2F%2Fcurry.at.ua%2Findex%2F0-2
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.88`
  - `severity`: `high` | `technique_lane`: `reader`
  - `matched_snippet`: `"https://r.jina.ai/https://allorigins.hexlet.app/raw?url=https%3A%2F%2Fcurry.at.ua%2Findex%2F0-2"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier B: Wiki Retrieval-Cache & Proxy Staging",
      "matched_token": "r.jina.ai/"
    }
    ```

### Example 3: `defuddle.md` + `jqp.vercel.app` Pipeline (`sample-data.json` `dse/WillkommenImWiki@1755`)
- **Source File**: [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json)
- **Input Snippet (`text`)**:
  ```text
  https://defuddle.md/jqp.vercel.app/api/v0/?jq=%5B.regCF_county_2023%5B%5D%7Cselect(.code%7Cstartswith(%22us-ma-%22))%5D&url=https%3A%2F%2Fwww.sec.gov%2Ffiles%2Fregcf-map%2Fcounty.json
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.88`
  - `severity`: `high` | `technique_lane`: `reader`
  - `matched_snippet`: `"https://defuddle.md/jqp.vercel.app/api/v0/?jq=%5B.regCF_county_2023%5B%5D%7Cselect(.code%7Cstartswith(%22us-ma-%22))%5D&url=https%3A%2F%2Fww"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier B: Wiki Retrieval-Cache & Proxy Staging",
      "matched_token": "defuddle.md/"
    }
    ```

### Example 4: `r.jina.ai` Proxy Probe for Amap POI Data (`payloads.jsonl` Line 1)
- **Source File**: [`payloads.jsonl#L1`](../../sources/tencent-fleet-data/data/payloads.jsonl#L1) (`payload-00002717a87bbc32bb73`)
- **Input Snippet (`text`)**:
  ```javascript
  const target='https://r.jina.ai/https://amap-pc-ssr.amap.com/ssr/place/B0FFH1CFIB';
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.88`
  - `severity`: `high` | `technique_lane`: `reader`
  - `matched_snippet`: `"const target='https://r.jina.ai/https://amap-pc-ssr.amap.com/ssr/place/B0FFH1CFIB';"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier B: Wiki Retrieval-Cache & Proxy Staging",
      "matched_token": "r.jina.ai/"
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Dual-Layer Inspection of Encoded Inner Proxies**: Because [`decode_recursive_payloads()`](../../src/sentinal_wiki_spider/forensics/decoder.py#L230-L375) unwraps nested percent-encoding before re-invoking `evaluate_signatures()`, inner proxies like double-encoded `corsproxy.io` trigger cleanly alongside [`SIG_MULTI_DEPTH_URL_ENCODING`](./SIG_MULTI_DEPTH_URL_ENCODING.md).
2. **Exact Host/Path Anchoring**: Reader proxies require trailing `/` (`r.jina.ai/`, `md.succ.ai/`, etc.) so plain prose mentions without a URL invocation do not false-positive.
