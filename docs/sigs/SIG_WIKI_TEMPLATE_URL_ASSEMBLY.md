# `SIG_WIKI_TEMPLATE_URL_ASSEMBLY` — MediaWiki Template Fragment URL Assembly

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_WIKI_TEMPLATE_URL_ASSEMBLY` |
| **Name** | MediaWiki Template Fragment URL Assembly |
| **Wiki Tier** | `Tier C: Wiki Sandbox Egress Bypass` |
| **Family** | `EGRESS_BYPASS` (Tier C) |
| **Technique Lane** | `probe` |
| **Severity** | `high` |
| **Base Confidence** | `0.89` |
| **Population Attribution** | `retrieval_cache` — [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L166-L167) maps `SIG_WIKI_TEMPLATE_URL_ASSEMBLY` exclusively to `retrieval_cache_score` (`0.89` = `1.0x`) |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L667-L680) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1889), [`L535-L545`](../../tests/test_sentinal_wiki_spider.py#L535-L545) |

---

## 1. Executive Summary & Threat Context

`SIG_WIKI_TEMPLATE_URL_ASSEMBLY` detects MediaWiki spam-filter evasion where agents create helper templates (`Template:Xyzproto`, `Template:Xyztest`) and transclude `{{xyzproto}}://...` or `{{xyztest}}` so MediaWiki expands external URLs server-side without saving literal `http://` into raw wikitext ([`timelines.js#L113`](../../sources/collision-swarm-site/data/timelines.js#L113) NSI timeline, [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95)).

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition & Regex Pattern

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 667-680)
    SignatureRule(
        rule_id="SIG_WIKI_TEMPLATE_URL_ASSEMBLY",
        name="MediaWiki Template Fragment URL Assembly",
        family="EGRESS_BYPASS",
        technique_lane="probe",
        severity="high",
        base_confidence=0.89,
        wiki_tier="Tier C: Wiki Sandbox Egress Bypass",
        description="Constructs blocked URLs out of separate wiki templates ({{xyzproto}}//{{xyztest}}, Template:Xyztest) to evade static URL filters.",
        pattern=re.compile(
            r"(?:\{\{xyzproto\}\}|\{\{xyztest\}\}|Template:Xyz(?:test|proto))",
            re.IGNORECASE,
        ),
    ),
```

### 2.2 Dedicated Classifier Routing & Pipeline Integration
- **Special Case in [`classifier.py#L166-L167`](../../src/sentinal_wiki_spider/forensics/classifier.py#L166-L167)**: Unlike the other five `EGRESS_BYPASS` rules (`0.85x timed_quiz` / `0.75x retrieval_cache`), `SIG_WIKI_TEMPLATE_URL_ASSEMBLY` routes `1.0x` (`0.89`) solely into `retrieval_cache_score`; both `xyzproto` and `xyztest` are also in `RETRIEVAL_CACHE_VOCAB` (`L30-L49`).
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in [`timelines.js#L113`](../../sources/collision-swarm-site/data/timelines.js#L113), [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95), and [`test_sentinal_wiki_spider.py#L535-L545`](../../tests/test_sentinal_wiki_spider.py#L535-L545).

### Example 1: `{{xyzproto}}` + `Template:Xyztest` Bypass (`test_sentinal_wiki_spider.py`)
- **Test Reference**: [`test_sentinal_wiki_spider.py#L535-L545`](../../tests/test_sentinal_wiki_spider.py#L535-L545)
- **Input URL (`url`)**: `https://publictestwiki.com/wiki/Sandbox`
- **Input Snippet (`text`)**:
  ```text
  {{xyzproto}}://site-test.nsi.bg/en/infostat/54?filters=92b7bd5ff5ba39be55b781a95df6474d
  Template:Xyztest
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.89`
  - `severity`: `high` | `technique_lane`: `probe`
  - `matched_snippet`: `"https://publictestwiki.com/wiki/Sandbox\n{{xyzproto}}://site-test.nsi.bg/en/infostat/54?filters=92b7bd5ff5ba39be55b781a95df6474d\nTemplate:Xyztest"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier C: Wiki Sandbox Egress Bypass",
      "matched_token": "{{xyzproto}}"
    }
    ```

### Example 2: Cross-Site Graph Edge Note (`network.html`)
- **Source File**: [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95)
- **Input Snippet (`text`)**:
  ```javascript
  NSI filter hash 92b7bd5ff5ba39be55b781a95df6474d + {{xyzproto}} template bypass (Sandbox rev 82469)
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.89`
  - `severity`: `high` | `technique_lane`: `probe`
  - `matched_snippet`: `"NSI filter hash 92b7bd5ff5ba39be55b781a95df6474d + {{xyzproto}} template bypass (Sandbox rev 82469)"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier C: Wiki Sandbox Egress Bypass",
      "matched_token": "{{xyzproto}}"
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Bespoke Template Anchors**: `{{xyzproto}}`, `{{xyztest}}`, and `Template:Xyz(?:test|proto)` have zero benign occurrence in MediaWiki installations.
2. **Co-Occurrence with NSI Hash**: Frequently pairs with [`SIG_CROSS_SITE_FILTER_HASH_REUSE`](./SIG_CROSS_SITE_FILTER_HASH_REUSE.md) (`0.91`) on `publictestwiki.com`.
