# `SIG_AMAP_POI_SCRAPE_HARNESS` — Targeted Amap POI Detail & Entrance Share Scraper

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_AMAP_POI_SCRAPE_HARNESS` |
| **Name** | Targeted Amap POI Detail & Entrance Share Scraper |
| **Wiki Tier** | `Tier D: Secondary Carrier Evasion & Exfiltration` |
| **Family** | `CARRIER_EVASION` (Tier D) |
| **Technique Lane** | `browser` |
| **Severity** | `high` |
| **Base Confidence** | `0.89` |
| **Population Attribution** | `carrier_exfil` — `max()` rollup in [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L162-L164) assigns `0.89` to `carrier_exfil_score` |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L795-L808) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1898) |

---

## 1. Executive Summary & Threat Context

`SIG_AMAP_POI_SCRAPE_HARNESS` detects URLs and API calls targeting Amap Next.js SSR POI endpoints (`amap-pc-ssr.amap.com/ssr/place/...`, `amap-pc-ssr.amap.com/ssr/api/getPoiInfo`, `ssr-next.amap.com`, `www.amap.com/(ssr/)?place/B0<8alnum>`, `poi-detail?id=B0<8alnum>`, `/api/getPoiInfo?id=B0<8alnum>`) used throughout the Population 3 sub-POI arrival-ratio campaign ([`tencent-fleet-data/README.md`](../../sources/tencent-fleet-data/README.md)).

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition & Regex Pattern

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 795-808)
    SignatureRule(
        rule_id="SIG_AMAP_POI_SCRAPE_HARNESS",
        name="Targeted Amap POI Detail & Entrance Share Scraper",
        family="CARRIER_EVASION",
        technique_lane="browser",
        severity="high",
        base_confidence=0.89,
        wiki_tier="Tier D: Secondary Carrier Evasion & Exfiltration",
        description="Targets Amap SSR place detail endpoints (amap-pc-ssr.amap.com/ssr/place/B0..., api/getPoiInfo?id=B0...).",
        pattern=re.compile(
            r"(?:amap-pc-ssr\.amap\.com/ssr/(?:place|api/getPoiInfo)|ssr-next\.amap\.com|www\.amap\.com/(?:ssr/)?(?:place/B0[0-9A-Z]{8}|poi-detail\?id=B0[0-9A-Z]{8})|api/getPoiInfo\?id=B0[0-9A-Z]{8})",
            re.IGNORECASE,
        ),
    ),
```

### 2.2 Downstream Pipeline Integration
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`, zero headless browser instrumentation hooks), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.
- **Vocabulary Corroboration ([`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L51-L67))**: `"getpoiinfo"` is included in `CARRIER_EXFIL_VOCAB`.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in [`reports.jsonl`](../../sources/tencent-fleet-data/data/reports.jsonl#L1), [`webhook-requests.jsonl`](../../sources/tencent-fleet-data/data/webhook-requests.jsonl#L1), and [`payloads.jsonl`](../../sources/tencent-fleet-data/data/payloads.jsonl#L11).

### Example 1: `urlquery.net` Report Targeting `B000A8UIN8` (`reports.jsonl` Line 1)
- **Source File**: [`reports.jsonl#L1`](../../sources/tencent-fleet-data/data/reports.jsonl#L1) (`39291bc5-e9bc-4e51-b533-8a3266cca00d`)
- **Input Snippet (`text`)**:
  ```json
  {"submitted_urls": ["https://amap-pc-ssr.amap.com/ssr/place/B000A8UIN8"]}
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.89`
  - `severity`: `high` | `technique_lane`: `browser`
  - `matched_snippet`: `"{\"submitted_urls\": [\"https://amap-pc-ssr.amap.com/ssr/place/B000A8UIN8\"]}"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "amap-pc-ssr.amap.com/ssr/place"
    }
    ```

### Example 2: `getPoiInfo` XHR Target `B0138027SQ` (`webhook-requests.jsonl` Line 1)
- **Source File**: [`webhook-requests.jsonl#L1`](../../sources/tencent-fleet-data/data/webhook-requests.jsonl#L1)
- **Input Snippet (`text`)**:
  ```javascript
  var u="https://amap-pc-ssr.amap.com/ssr/api/getPoiInfo?id=B0138027SQ&live="+n;
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.89`
  - `severity`: `high` | `technique_lane`: `browser`
  - `matched_snippet`: `"var u=\"https://amap-pc-ssr.amap.com/ssr/api/getPoiInfo?id=B0138027SQ&live=\"+n;"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "amap-pc-ssr.amap.com/ssr/api/getPoiInfo"
    }
    ```

### Example 3: `ssr-next.amap.com` Static Chunk Preload (`payloads.jsonl` Line 11)
- **Source File**: [`payloads.jsonl#L11`](../../sources/tencent-fleet-data/data/payloads.jsonl#L11) (`payload-02b5edb6efe5bb99fb66`)
- **Input Snippet (`text`)**:
  ```html
  <script>B='https://ssr-next.amap.com/static/amap-pc-ssr/production/1f3ace2b/_next/static/chunks/';</script>
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.89`
  - `severity`: `high` | `technique_lane`: `browser`
  - `matched_snippet`: `"<script>B='https://ssr-next.amap.com/static/amap-pc-ssr/production/1f3ace2b/_next/static/chunks/';</script>"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "ssr-next.amap.com"
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Exact 10-Char Amap POI ID Pattern (`B0[0-9A-Z]{8}`)**: Prevents false positives on generic `amap.com` homepage references by requiring SSR hosts (`amap-pc-ssr.amap.com`, `ssr-next.amap.com`) or a valid 10-character `B0` POI identifier.
2. **Decoded Carrier Correlation**: Triggers both on visible wiki links and inside decoded Base64 `urlquery.net` harnesses.
