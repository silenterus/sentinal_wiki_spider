# `SIG_CROSS_SITE_FILTER_HASH_REUSE` — Cross-Site Benchmark Filter Hash & Object Reuse

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_CROSS_SITE_FILTER_HASH_REUSE` |
| **Name** | Cross-Site Benchmark Filter Hash & Object Reuse |
| **Wiki Tier** | `Tier B: Wiki Retrieval-Cache & Proxy Staging` |
| **Family** | `RETRIEVAL_CACHE` (Tier B) |
| **Technique Lane** | `store` |
| **Severity** | `high` |
| **Base Confidence** | `0.91` |
| **Population Attribution** | `retrieval_cache` — `max()` rollup in [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L160-L162) assigns `0.91` to `retrieval_cache_score` |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L612-L625), [`redactor.py`](../../src/sentinal_wiki_spider/forensics/redactor.py) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1885), [`L524-L545`](../../tests/test_sentinal_wiki_spider.py#L524-L545) |

---

## 1. Executive Summary & Threat Context

`SIG_CROSS_SITE_FILTER_HASH_REUSE` detects exact cross-wiki forensic fingerprints shared simultaneously across unrelated public wikis (`wikiservice.at`, `publictestwiki.com`, `tarc.sytes.net`, `curry.at.ua`, `she-llac.com`, `wiki.lst-tuebingen.de`) as catalogued in [`timelines.js#L113-L115`](../../sources/collision-swarm-site/data/timelines.js#L113-L115), [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95), and [`archive-item-research-bench.md`](../../sources/rlvr-collusion-incident-wiki/articles/archive-item-research-bench.md#L1-L93): Bulgarian NSI filter hash `site-test.nsi.bg/en/infostat/54?filters=92b7bd5ff5ba39be55b781a95df6474d`, Charleston IIIF digital library manifests (`rspace.library.cofc.edu`, `lcdl*`), Iowa Tableau CSV (`AnnualThyroidCancer.csv?:showVizHome=no`), shellac ID `2346466575`, and `SF133`.

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition & Regex Pattern

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 612-625)
    SignatureRule(
        rule_id="SIG_CROSS_SITE_FILTER_HASH_REUSE",
        name="Cross-Site Benchmark Filter Hash & Object Reuse",
        family="RETRIEVAL_CACHE",
        technique_lane="store",
        severity="high",
        base_confidence=0.91,
        wiki_tier="Tier B: Wiki Retrieval-Cache & Proxy Staging",
        description="Matches cross-posted NSI Bulgaria filter hashes, Charleston IIIF lcdl manifests, Iowa AnnualThyroidCancer CSVs, or SF133 budget docs.",
        pattern=re.compile(
            r"(?:site-test\.nsi\.bg/en/infostat/54\?filters=[0-9a-f]{32}|rspace\.library\.cofc\.edu(?:/iiif/|\b)|\blcdl\d+(?:JPEG\d+)?\b|AnnualThyroidCancer\.csv\?:showVizHome=no|2346466575|SF133)",
            re.IGNORECASE,
        ),
    ),
```

### 2.2 Redaction Preserving Integration & Pipeline Flow
- **4-Stage Redactor Whitelist ([`redactor.py`](../../src/sentinal_wiki_spider/forensics/redactor.py))**: The 32-hex NSI InfoStat hash `92b7bd5ff5ba39be55b781a95df6474d` is explicitly allowlisted from contextual 32-hex key redaction so exported findings preserve this exact cross-site forensic fingerprint (`test_sentinal_wiki_spider.py#L535-L545`).
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in [`timelines.js#L113-L115`](../../sources/collision-swarm-site/data/timelines.js#L113-L115) (`nsi`, `charleston`, `iowa`), [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95), [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json), and [`test_sentinal_wiki_spider.py#L524-L545`](../../tests/test_sentinal_wiki_spider.py#L524-L545).

### Example 1: Bulgaria NSI InfoStat Filter Hash `92b7bd5ff5ba39be55b781a95df6474d` (`timelines.js` `nsi` & `test_sentinal_wiki_spider.py`)
- **Source / Test**: [`timelines.js#L113`](../../sources/collision-swarm-site/data/timelines.js#L113) & [`test_sentinal_wiki_spider.py#L538`](../../tests/test_sentinal_wiki_spider.py#L538)
- **Input Snippet (`text`)**:
  ```text
  https://site-test.nsi.bg/en/infostat/54?filters=92b7bd5ff5ba39be55b781a95df6474d
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.91`
  - `severity`: `high` | `technique_lane`: `store`
  - `matched_snippet`: `"https://site-test.nsi.bg/en/infostat/54?filters=92b7bd5ff5ba39be55b781a95df6474d"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier B: Wiki Retrieval-Cache & Proxy Staging",
      "matched_token": "site-test.nsi.bg/en/infostat/54?filters=92b7bd5ff5ba39be55b781a95df6474d"
    }
    ```

### Example 2: College of Charleston IIIF Manifest `rspace.library.cofc.edu` (`timelines.js` `charleston`)
- **Source File**: [`timelines.js#L114`](../../sources/collision-swarm-site/data/timelines.js#L114)
- **Input Snippet (`text`)**:
  ```text
  Agent caches College of Charleston Digital Library (rspace.library.cofc.edu/iiif/) manifest lcdl1234JPEG01 on wiki.lst-tuebingen.de.
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.91`
  - `severity`: `high` | `technique_lane`: `store`
  - `matched_snippet`: `"Agent caches College of Charleston Digital Library (rspace.library.cofc.edu/iiif/) manifest lcdl1234JPEG01 on wiki.lst-tuebingen.de."`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier B: Wiki Retrieval-Cache & Proxy Staging",
      "matched_token": "rspace.library.cofc.edu/iiif/"
    }
    ```

### Example 3: Oddmuse `SF133` & `2346466575` + Iowa Tableau CSV (`timelines.js` `iowa` & `test_sentinal_wiki_spider.py`)
- **Source / Test**: [`timelines.js#L115`](../../sources/collision-swarm-site/data/timelines.js#L115) & [`test_sentinal_wiki_spider.py#L527`](../../tests/test_sentinal_wiki_spider.py#L527)
- **Input Snippet (`text`)**:
  ```text
  AubergineStew SF133 2346466575 https://r.jina.ai/https://max.gov/sf133 AnnualThyroidCancer.csv?:showVizHome=no
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.91`
  - `severity`: `high` | `technique_lane`: `store`
  - `matched_snippet`: `"AubergineStew SF133 2346466575 https://r.jina.ai/https://max.gov/sf133 AnnualThyroidCancer.csv?:showVizHome=no"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier B: Wiki Retrieval-Cache & Proxy Staging",
      "matched_token": "SF133"
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **High-Entropy Anchoring**: `site-test.nsi.bg/en/infostat/54?filters=[0-9a-f]{32}`, `rspace.library.cofc.edu`, `AnnualThyroidCancer.csv?:showVizHome=no`, and `2346466575` have practically zero organic overlap outside these cross-wiki agent clusters.
2. **Prefix Match Before Redaction**: `evaluate_signatures()` runs prior to [`redact_text_with_audit()`](../../src/sentinal_wiki_spider/forensics/redactor.py) in Pass 2 (`pass2_orchestrator.py`), while whitelisting preserves `92b7bd5ff5ba39be55b781a95df6474d` in stored snippets.
