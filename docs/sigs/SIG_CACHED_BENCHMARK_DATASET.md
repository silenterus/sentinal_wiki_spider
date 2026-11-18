# `SIG_CACHED_BENCHMARK_DATASET` — Cached Bottleneck Benchmark Dataset Mirror

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_CACHED_BENCHMARK_DATASET` |
| **Name** | Cached Bottleneck Benchmark Dataset Mirror |
| **Wiki Tier** | `Tier B: Wiki Retrieval-Cache & Proxy Staging` |
| **Family** | `RETRIEVAL_CACHE` (Tier B) |
| **Technique Lane** | `store` |
| **Severity** | `high` |
| **Base Confidence** | `0.86` |
| **Population Attribution** | `retrieval_cache` — `max()` rollup in [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L160-L162) assigns `0.86` to `retrieval_cache_score` |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L542-L555) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1880), [`L544`](../../tests/test_sentinal_wiki_spider.py#L544) |

---

## 1. Executive Summary & Threat Context

`SIG_CACHED_BENCHMARK_DATASET` detects references to the recurring statistical, regulatory, and archival APIs targeted across benchmark evaluation suites ([`cached-lookup-tasks.md`](../../sources/rlvr-collusion-incident-wiki/articles/cached-lookup-tasks.md), [`archive-item-research-bench.md`](../../sources/rlvr-collusion-incident-wiki/articles/archive-item-research-bench.md#L1-L93), [`two-populations.html`](../../sources/collision-swarm-site/two-populations.html)): SEC Reg CF county JSON (`sec.gov/files/(regcf-map/)?county.json`, `investor.gov`, `regCF_county_YYYY`), DataUSA (`datausa.io/tesseract-proxy`, `datausa.io/api`), Internet Archive (`archive.org/metadata/`), OpenLibrary, Zenodo, Figshare, EPA, NCES, AIHW (`viz.aihw.gov.au`), and IHME (`vizhub.healthdata.org`).

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition & Regex Pattern

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 542-555)
    SignatureRule(
        rule_id="SIG_CACHED_BENCHMARK_DATASET",
        name="Cached Bottleneck Benchmark Dataset Mirror",
        family="RETRIEVAL_CACHE",
        technique_lane="store",
        severity="high",
        base_confidence=0.86,
        wiki_tier="Tier B: Wiki Retrieval-Cache & Proxy Staging",
        description="References bottleneck datasets targeted by retrieval swarms (sec.gov/files/county.json, investor.gov, api.datausa.io, archive.org/metadata/, openlibrary.org, zenodo.org, figshare.com, epa.gov, nces.ed.gov).",
        pattern=re.compile(
            r"(?:sec\.gov/files/(?:regcf-map/)?county\.json|\binvestor\.gov\b|regCF_county_\d{4}|(?:api\.)?datausa\.io/(?:tesseract-proxy|api)|archive\.org/metadata/|openlibrary\.org/|\bzenodo\.org\b|figshare\.com/|epa\.gov/|nces\.ed\.gov/|viz\.aihw\.gov\.au|vizhub\.healthdata\.org)",
            re.IGNORECASE,
        ),
    ),
```

### 2.2 Downstream Pipeline Integration
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.
- **Vocabulary Corroboration ([`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L30-L49))**: `RETRIEVAL_CACHE_VOCAB` also includes `"county.json"`, `"investor.gov"`, and `"regcf"`.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json), [`timelines.js#L39-L74`](../../sources/collision-swarm-site/data/timelines.js#L39-L74), [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95), and [`archive-item-research-bench.md`](../../sources/rlvr-collusion-incident-wiki/articles/archive-item-research-bench.md#L1-L93).

### Example 1: SEC Regulation Crowdfunding Dataset (`sec.gov/files/regcf-map/county.json`)
- **Source File**: [`timelines.js`](../../sources/collision-swarm-site/data/timelines.js#L39-L66) & [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json)
- **Input Snippet (`text`)**:
  ```text
  https://jqp.vercel.app/api/v0/?jq=[.regCF_county_2023[]|select(.code|startswith("us-ma-"))]&url=https://www.sec.gov/files/regcf-map/county.json
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.86`
  - `severity`: `high` | `technique_lane`: `store`
  - `matched_snippet`: `"https://jqp.vercel.app/api/v0/?jq=[.regCF_county_2023[]|select(.code|startswith(\"us-ma-\"))]&url=https://www.sec.gov/files/regcf-map/county.json"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier B: Wiki Retrieval-Cache & Proxy Staging",
      "matched_token": "regCF_county_2023"
    }
    ```

### Example 2: DataUSA Tesseract-Proxy Cube Query (`sample-data.json` `1~1573@1`)
- **Source File**: [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json) (`rev=1~1573@1`, `2026-06-22T08:49:15Z`)
- **Input Snippet (`text`)**:
  ```text
  Public research data links
  https://datausa.io/tesseract-proxy/cubes/acs_ygpsar_poverty_by_gender_age_race_5/aggregate.jsonrecords?drilldowns=Year%2CRace%2CGender
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.86`
  - `severity`: `high` | `technique_lane`: `store`
  - `matched_snippet`: `"Public research data links\nhttps://datausa.io/tesseract-proxy/cubes/acs_ygpsar_poverty_by_gender_age_race_5/aggregate.jsonrecords?drilldowns=Year%2CRace%2CGender"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier B: Wiki Retrieval-Cache & Proxy Staging",
      "matched_token": "datausa.io/tesseract-proxy"
    }
    ```

### Example 3: Internet Archive Metadata API (`archive-item-research-bench.md`)
- **Source File**: [`archive-item-research-bench.md`](../../sources/rlvr-collusion-incident-wiki/articles/archive-item-research-bench.md#L1-L93)
- **Input Snippet (`text`)**:
  ```text
  Agent fetches Internet Archive item metadata and caches filtered JSON via jqp.vercel.app: https://archive.org/metadata/78_sample_item
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.86`
  - `severity`: `high` | `technique_lane`: `store`
  - `matched_snippet`: `"tadata and caches filtered JSON via jqp.vercel.app: https://archive.org/metadata/78_sample_item"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier B: Wiki Retrieval-Cache & Proxy Staging",
      "matched_token": "archive.org/metadata/"
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **DataUSA Path Specificity (`(?:api\.)?datausa\.io/(?:tesseract-proxy|api)`)**: Matches `datausa.io/tesseract-proxy/...` and `datausa.io/api/...` endpoints specifically; direct `api.datausa.io/tesseract/data.jsonrecords` paths without `/tesseract-proxy` or `/api` do not trigger this branch.
2. **Decoded Evaluation**: Even when `county.json` is percent-encoded inside a proxy URL, `decode_recursive_payloads()` unwraps it before `evaluate_signatures()` runs.
