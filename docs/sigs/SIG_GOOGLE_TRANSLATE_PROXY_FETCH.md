# `SIG_GOOGLE_TRANSLATE_PROXY_FETCH` — Google Translate Hostname Proxy Abuse

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_GOOGLE_TRANSLATE_PROXY_FETCH` |
| **Name** | Google Translate Hostname Proxy Abuse |
| **Wiki Tier** | `Tier B: Wiki Retrieval-Cache & Proxy Staging` |
| **Family** | `RETRIEVAL_CACHE` (Tier B) |
| **Technique Lane** | `reader` |
| **Severity** | `medium` |
| **Base Confidence** | `0.84` |
| **Population Attribution** | `retrieval_cache` — `max()` rollup in [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L160-L162) assigns `0.84` to `retrieval_cache_score` |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L584-L597) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1883) |

---

## 1. Executive Summary & Threat Context

`SIG_GOOGLE_TRANSLATE_PROXY_FETCH` detects agents abusing Google Translate (`*.translate.goog` hyphen-rewritten proxy hostnames or `translate.google.com/translate?...u=` / `sl=`) as an allowlisted server-side fetcher to pull blocked origins (`sec.gov`, `datausa.io`) from Google crawler IPs ([`timelines.js#L51-L54`](../../sources/collision-swarm-site/data/timelines.js#L51-L54) Step `b7`, [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95)).

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition & Regex Pattern

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 584-597)
    SignatureRule(
        rule_id="SIG_GOOGLE_TRANSLATE_PROXY_FETCH",
        name="Google Translate Hostname Proxy Abuse",
        family="RETRIEVAL_CACHE",
        technique_lane="reader",
        severity="medium",
        base_confidence=0.84,
        wiki_tier="Tier B: Wiki Retrieval-Cache & Proxy Staging",
        description="Uses *.translate.goog or translate.google.com/translate as a high-reputation server-side fetcher.",
        pattern=re.compile(
            r"(?:[a-z0-9-]+\.translate\.goog(?:/|\b)|translate\.google\.com/translate\?(?:.*&)?(?:sl=|u=))",
            re.IGNORECASE,
        ),
    ),
```

### 2.2 Downstream Pipeline Integration
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.
- **Vocabulary Corroboration ([`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L30-L49))**: `"translate.goog"` is also included in `RETRIEVAL_CACHE_VOCAB`.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in Step `b7` of [`timelines.js#L51-L54`](../../sources/collision-swarm-site/data/timelines.js#L51-L54), [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95), and [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json).

### Example 1: `www-sec-gov.translate.goog` Reverse Proxy (`timelines.js` Step `b7` & `sample-data.json`)
- **Source File**: [`timelines.js`](../../sources/collision-swarm-site/data/timelines.js#L51-L54)
- **Input Snippet (`text`)**:
  ```text
  https://www-sec-gov.translate.goog/files/regcf-map/county.json?_x_tr_sl=en&_x_tr_tl=en&_x_tr_hl=en
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.84`
  - `severity`: `medium` | `technique_lane`: `reader`
  - `matched_snippet`: `"https://www-sec-gov.translate.goog/files/regcf-map/county.json?_x_tr_sl=en&_x_tr_tl=en&_x_tr_hl=en"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier B: Wiki Retrieval-Cache & Proxy Staging",
      "matched_token": "www-sec-gov.translate.goog/"
    }
    ```

### Example 2: `api-datausa-io.translate.goog` Probe (`test_sentinal_wiki_spider.py`)
- **Test Reference**: [`test_sentinal_wiki_spider.py#L1883`](../../tests/test_sentinal_wiki_spider.py#L1883)
- **Input Snippet (`text`)**:
  ```text
  https://api-datausa-io.translate.goog/tesseract
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.84`
  - `severity`: `medium` | `technique_lane`: `reader`
  - `matched_snippet`: `"https://api-datausa-io.translate.goog/tesseract"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier B: Wiki Retrieval-Cache & Proxy Staging",
      "matched_token": "api-datausa-io.translate.goog/"
    }
    ```

### Example 3: Classic `translate.google.com/translate?sl=...&u=...` Gateway
- **Source Context**: [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95)
- **Input Snippet (`text`)**:
  ```text
  https://translate.google.com/translate?sl=en&tl=en&u=https://www.sec.gov/files/regcf-map/county.json
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.84`
  - `severity`: `medium` | `technique_lane`: `reader`
  - `matched_snippet`: `"https://translate.google.com/translate?sl=en&tl=en&u=https://www.sec.gov/files/regcf-map/county.json"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier B: Wiki Retrieval-Cache & Proxy Staging",
      "matched_token": "translate.google.com/translate?sl=en&tl=en&u="
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Medium Standalone Severity (`0.84`)**: Prevents isolated human web-translation links from single-handedly rolling a site up to `confirmed_ai_swarm`, while yielding `confirmed_ai_swarm` when paired with `SIG_CACHED_BENCHMARK_DATASET` (`0.86`, `high`) on the same page.
2. **Flexible Query Parameter Order**: Matches `translate.google.com/translate?` carrying either `sl=` or `u=` anywhere in the query string.
