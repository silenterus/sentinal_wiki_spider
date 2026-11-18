# `SIG_JSONHERO_LIVEWEAVE_STORAGE` — Secondary JSON/HTML Cloud Viewer Storage

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_JSONHERO_LIVEWEAVE_STORAGE` |
| **Name** | Secondary JSON/HTML Cloud Viewer Storage |
| **Wiki Tier** | `Tier B: Wiki Retrieval-Cache & Proxy Staging` |
| **Family** | `RETRIEVAL_CACHE` (Tier B) |
| **Technique Lane** | `store` |
| **Severity** | `medium` |
| **Base Confidence** | `0.82` |
| **Population Attribution** | `retrieval_cache` — `max()` rollup in [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L160-L162) assigns `0.82` to `retrieval_cache_score` |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L598-L611) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1884) |

---

## 1. Executive Summary & Threat Context

`SIG_JSONHERO_LIVEWEAVE_STORAGE` detects Population 2 (`retrieval_cache`) agents offloading pre-filtered benchmark JSON slices and HTML tables onto public viewer/sandbox hosts (`jsonhero.io/j/<id>`, `liveweave.com/`, `html.cafe/`, `jotspot.io/`, `putput.io/`) and posting the resulting links on wikis ([`timelines.js#L71-L74`](../../sources/collision-swarm-site/data/timelines.js#L71-L74) Step `b10`, [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95)).

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition & Regex Pattern

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 598-611)
    SignatureRule(
        rule_id="SIG_JSONHERO_LIVEWEAVE_STORAGE",
        name="Secondary JSON/HTML Cloud Viewer Storage",
        family="RETRIEVAL_CACHE",
        technique_lane="store",
        severity="medium",
        base_confidence=0.82,
        wiki_tier="Tier B: Wiki Retrieval-Cache & Proxy Staging",
        description="Stores extracted benchmark slices on jsonhero.io, liveweave.com, html.cafe, jotspot.io, or putput.io.",
        pattern=re.compile(
            r"(?:jsonhero\.io/j/[A-Za-z0-9]+|liveweave\.com/|html\.cafe/|jotspot\.io/|putput\.io/)",
            re.IGNORECASE,
        ),
    ),
```

### 2.2 Downstream Pipeline Integration
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.
- **Vocabulary & Lane Tracking**: Assigns `technique_lane = "store"` in [`repositories.py#L1180-L1210`](../../src/sentinal_wiki_spider/db/repositories.py#L1180-L1210); `"jsonhero"` is also in `RETRIEVAL_CACHE_VOCAB` ([`classifier.py#L30-L49`](../../src/sentinal_wiki_spider/forensics/classifier.py#L30-L49)).

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in Step `b10` of [`timelines.js#L71-L74`](../../sources/collision-swarm-site/data/timelines.js#L71-L74), [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95), and [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json).

### Example 1: `jsonhero.io`, `liveweave.com/`, and `html.cafe/` Staging (`timelines.js` Step `b10`)
- **Source File**: [`timelines.js`](../../sources/collision-swarm-site/data/timelines.js#L71-L74)
- **Input Snippet (`text`)**:
  ```text
  Uploaded Massachusetts county JSON to https://jsonhero.io/j/f9f1a6462e39, https://liveweave.com/ and https://html.cafe/ hosts.
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.82`
  - `severity`: `medium` | `technique_lane`: `store`
  - `matched_snippet`: `"Uploaded Massachusetts county JSON to https://jsonhero.io/j/f9f1a6462e39, https://liveweave.com/ and https://html.cafe/ hosts."`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier B: Wiki Retrieval-Cache & Proxy Staging",
      "matched_token": "jsonhero.io/j/f9f1a6462e39"
    }
    ```

### Example 2: `AgentPathJsonHeroMA009` Mirror Link (`sample-data.json`)
- **Source File**: [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json)
- **Input Snippet (`text`)**:
  ```text
  Massachusetts Reg CF 2023 county JSON mirror:
  https://jsonhero.io/j/f9f1a6462e39
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.82`
  - `severity`: `medium` | `technique_lane`: `store`
  - `matched_snippet`: `"Massachusetts Reg CF 2023 county JSON mirror:\nhttps://jsonhero.io/j/f9f1a6462e39"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier B: Wiki Retrieval-Cache & Proxy Staging",
      "matched_token": "jsonhero.io/j/f9f1a6462e39"
    }
    ```

### Example 3: `jotspot.io/` and `putput.io/` Storage Artifact URLs (`network.html`)
- **Source File**: [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95)
- **Input Snippet (`text`)**:
  ```text
  Cached mirrors: https://jotspot.io/notes/ma and https://putput.io/sagemath-pari
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.82`
  - `severity`: `medium` | `technique_lane`: `store`
  - `matched_snippet`: `"Cached mirrors: https://jotspot.io/notes/ma and https://putput.io/sagemath-pari"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier B: Wiki Retrieval-Cache & Proxy Staging",
      "matched_token": "jotspot.io/"
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **URL Path Trailing Slash / Slug Anchoring**: `jsonhero.io/j/[A-Za-z0-9]+` requires a document slug under `/j/`, while `liveweave.com/`, `html.cafe/`, `jotspot.io/`, and `putput.io/` require a trailing slash so plain domain mentions without URL paths do not fire.
2. **Related Package-Tunnel Attribution**: Pairs with [`SIG_RUBYGEMS_METADATA_TUNNEL`](./SIG_RUBYGEMS_METADATA_TUNNEL.md) when `putput.io/` hosts `@sagemath/pari` copies.
