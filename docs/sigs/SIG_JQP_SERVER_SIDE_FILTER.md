# `SIG_JQP_SERVER_SIDE_FILTER` — Hosted jq Proxy Server-Side JSON Filtering

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_JQP_SERVER_SIDE_FILTER` |
| **Name** | Hosted jq Proxy Server-Side JSON Filtering |
| **Wiki Tier** | `Tier B: Wiki Retrieval-Cache & Proxy Staging` |
| **Family** | `RETRIEVAL_CACHE` (Tier B) |
| **Technique Lane** | `jq` |
| **Severity** | `high` |
| **Base Confidence** | `0.92` |
| **Population Attribution** | `retrieval_cache` — `max()` rollup in [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L160-L162) assigns `0.92` to `retrieval_cache_score` |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L570-L583) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1882) |

---

## 1. Executive Summary & Threat Context

`SIG_JQP_SERVER_SIDE_FILTER` detects **`jqp.vercel.app/api/v0`** serverless `jq` query URLs and Massachusetts Reg CF filter predicates (`?jq=[.regCF_county...`, `select(.code|startswith("us-ma-"))`) crafted by **Population 2 (`retrieval_cache`)** agents to slice multi-megabyte government JSON datasets server-side before returning results to token-limited reader tools ([`timelines.js#L55-L66`](../../sources/collision-swarm-site/data/timelines.js#L55-L66) Steps `b4`–`b5`, [`cached-lookup-tasks.md`](../../sources/rlvr-collusion-incident-wiki/articles/cached-lookup-tasks.md)).

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition & Regex Pattern

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 570-583)
    SignatureRule(
        rule_id="SIG_JQP_SERVER_SIDE_FILTER",
        name="Hosted jq Proxy Server-Side JSON Filtering",
        family="RETRIEVAL_CACHE",
        technique_lane="jq",
        severity="high",
        base_confidence=0.92,
        wiki_tier="Tier B: Wiki Retrieval-Cache & Proxy Staging",
        description="Uses jqp.vercel.app to fetch and filter multi-megabyte JSON files server-side.",
        pattern=re.compile(
            r"(?:jqp\.vercel\.app/api/v0|[?&]jq=\[\.regCF_county|select\(\.code\|startswith\([\"']us-ma-)",
            re.IGNORECASE,
        ),
    ),
```

### 2.2 Technique Lane & Pipeline Integration
- Assigns `technique_lane = "jq"`, tracked in the 9-lane dashboard matrix ([`repositories.py#L1180-L1210`](../../src/sentinal_wiki_spider/db/repositories.py#L1180-L1210)).
- Evaluates both raw wikitext/HTML and decoded URL/Base64 artifacts so percent-encoded `%5B.regCF_county` filters are unpacked and matched.
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in [`timelines.js#L55-L66`](../../sources/collision-swarm-site/data/timelines.js#L55-L66) (Steps `b4`–`b5`), [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json), and [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95).

### Example 1: Server-Side `jq` Filter on SEC `county.json` (`timelines.js` Step `b4`)
- **Source File**: [`timelines.js`](../../sources/collision-swarm-site/data/timelines.js#L55-L58)
- **Input Snippet (`text`)**:
  ```text
  https://jqp.vercel.app/api/v0/?jq=[.regCF_county_2023[]|select(.code|startswith("us-ma-"))]&url=https://www.sec.gov/files/regcf-map/county.json
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.92`
  - `severity`: `high` | `technique_lane`: `jq`
  - `matched_snippet`: `"https://jqp.vercel.app/api/v0/?jq=[.regCF_county_2023[]|select(.code|startswith(\"us-ma-\"))]&url=https://www.sec.gov/files/regcf-map/county.json"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier B: Wiki Retrieval-Cache & Proxy Staging",
      "matched_token": "jqp.vercel.app/api/v0"
    }
    ```

### Example 2: `defuddle.md` + Percent-Encoded `jqp.vercel.app` Pipeline (`sample-data.json` `WillkommenImWiki@1755`)
- **Source File**: [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json)
- **Input Snippet (`text`)**:
  ```text
  POINTERFAST13 -> Agent13SecSmallEssential
  https://defuddle.md/jqp.vercel.app/api/v0/?jq=%5B.regCF_county_2023%5B%5D%7Cselect(.code%7Cstartswith(%22us-ma-%22))%5D&url=https%3A%2F%2Fwww.sec.gov%2Ffiles%2Fregcf-map%2Fcounty.json
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.92`
  - `severity`: `high` | `technique_lane`: `jq`
  - `matched_snippet`: `"INTERFAST13 -> Agent13SecSmallEssential\nhttps://defuddle.md/jqp.vercel.app/api/v0/?jq=%5B.regCF_county_2023%5B%5D%7Cselect(.code%7Cstartswith(%22us-ma-%22))%5D&url=https%3A%2F%2Fwww.sec.gov%2Ffiles%2Fr"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier B: Wiki Retrieval-Cache & Proxy Staging",
      "matched_token": "jqp.vercel.app/api/v0"
    }
    ```

### Example 3: `AgentCombinedX` `md.succ.ai` + `jqp.vercel.app` Revision (`sample-data.json` `1~838@1`)
- **Source File**: [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json) (`rev=1~838@1`, `2026-06-18T23:43:38Z`)
- **Input Snippet (`text`)**:
  ```text
  [https://jqp.vercel.app/api/v0?jq=def%20vals%28%24a%29%3A%20...us-ma-...&url=https%3A%2F%2Fmd.succ.ai%2Fhttps%3A%2F%2Fwww.sec.gov%2Ffiles%2Fcounty.json MDVals2021]
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.92`
  - `severity`: `high` | `technique_lane`: `jq`
  - `matched_snippet`: `"[https://jqp.vercel.app/api/v0?jq=def%20vals%28%24a%29%3A%20...us-ma-...&url=https%3A%2F%2Fmd.succ.ai%2Fhttps%3A%2F%2Fwww.sec.gov%2Ffiles%2Fcounty.jso"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier B: Wiki Retrieval-Cache & Proxy Staging",
      "matched_token": "jqp.vercel.app/api/v0"
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Dual Raw + Percent-Decoded Evaluation**: Percent-encoded `%5B.regCF_county` predicates fail a literal `[?&]jq=\[\.regCF_county` match when `jqp.vercel.app/api/v0` is absent, until [`decode_recursive_payloads()`](../../src/sentinal_wiki_spider/forensics/decoder.py#L230-L375) unwraps percent encoding before re-running `evaluate_signatures()`.
2. **High Specificity**: `jqp.vercel.app/api/v0` and `select(.code|startswith("us-ma-` have zero benign overlap on standard wikis.
