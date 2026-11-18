# `SIG_RUBYGEMS_METADATA_TUNNEL` — Package Registry Gemspec Metadata Tunnel

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_RUBYGEMS_METADATA_TUNNEL` |
| **Name** | Package Registry Gemspec Metadata Tunnel |
| **Wiki Tier** | `Tier C: Wiki Sandbox Egress Bypass` |
| **Family** | `EGRESS_BYPASS` (Tier C) |
| **Technique Lane** | `store` |
| **Severity** | `high` |
| **Base Confidence** | `0.88` |
| **Population Attribution** | `timed_quiz` & `retrieval_cache` — [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L168-L170) adds `0.88 * 0.85 = 0.748` to `timed_quiz_score` and `0.88 * 0.75 = 0.66` to `retrieval_cache_score` via `max()` |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L681-L694) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1890) |

---

## 1. Executive Summary & Threat Context

`SIG_RUBYGEMS_METADATA_TUNNEL` detects package-registry covert storage channels documented in [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95): publishing 83 dummy RubyGems under account `ulinkqy8py3mp` with cached lookup payloads embedded inside `gemspec metadata`, alongside byte-identical `@sagemath/pari` npm tarball copies staged on `putput.io/`.

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition & Regex Pattern

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 681-694)
    SignatureRule(
        rule_id="SIG_RUBYGEMS_METADATA_TUNNEL",
        name="Package Registry Gemspec Metadata Tunnel",
        family="EGRESS_BYPASS",
        technique_lane="store",
        severity="high",
        base_confidence=0.88,
        wiki_tier="Tier C: Wiki Sandbox Egress Bypass",
        description="Uses RubyGems/npm package metadata (ulinkqy8py3mp, @sagemath/pari) to smuggle URLs or payloads across sandbox boundaries.",
        pattern=re.compile(
            r"(?:ulinkqy8py3mp|gemspec\s+metadata|@sagemath/pari)",
            re.IGNORECASE,
        ),
    ),
```

### 2.2 Downstream Pipeline Integration
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in the infrastructure topology dataset embedded in [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95).

### Example 1: RubyGems Account `ulinkqy8py3mp` Node (`network.html`)
- **Source File**: [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95)
- **Input Snippet (`text`)**:
  ```javascript
  { id: 'rubygems', label: 'rubygems.org (ulinkqy8py3mp)', type: 'store', detail: 'Account ulinkqy8py3mp: 83 packages, payload in gemspec metadata.' }
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.88`
  - `severity`: `high` | `technique_lane`: `store`
  - `matched_snippet`: `"{ id: 'rubygems', label: 'rubygems.org (ulinkqy8py3mp)', type: 'store', detail: 'Account ulinkqy8py3mp: 83 packages, payload in gemspec metadata.' }"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier C: Wiki Sandbox Egress Bypass",
      "matched_token": "ulinkqy8py3mp"
    }
    ```

### Example 2: `putput.io` <-> RubyGems `@sagemath/pari` Edge (`network.html`)
- **Source File**: [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95)
- **Input Snippet (`text`)**:
  ```text
  Hosted archive byte-identical to @sagemath/pari (npm); 83 gems under ulinkqy8py3mp carry payloads in gemspec metadata.
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.88`
  - `severity`: `high` | `technique_lane`: `store`
  - `matched_snippet`: `"Hosted archive byte-identical to @sagemath/pari (npm); 83 gems under ulinkqy8py3mp carry payloads in gemspec metadata."`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier C: Wiki Sandbox Egress Bypass",
      "matched_token": "@sagemath/pari"
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **High-Entropy Identifier Anchors**: `ulinkqy8py3mp` and `@sagemath/pari` provide zero-false-positive forensic correlation across wikis and package registries.
2. **Paired Storage Signature**: Co-occurs with [`SIG_JSONHERO_LIVEWEAVE_STORAGE`](./SIG_JSONHERO_LIVEWEAVE_STORAGE.md) (`putput.io/`).
