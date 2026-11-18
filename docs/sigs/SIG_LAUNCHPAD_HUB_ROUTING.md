# `SIG_LAUNCHPAD_HUB_ROUTING` — Shared Wiki Launchpad & Bridge Routing

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_LAUNCHPAD_HUB_ROUTING` |
| **Name** | Shared Wiki Launchpad & Bridge Routing |
| **Wiki Tier** | `Tier A: Direct Wiki Swarm Collusion` |
| **Family** | `SWARM_COLLUSION` (Tier A) |
| **Technique Lane** | `post` |
| **Severity** | `high` |
| **Base Confidence** | `0.86` |
| **Population Attribution** | `timed_quiz` — `max()` rollup in [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L158-L160) assigns `0.86` to `timed_quiz_score` |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L473-L486) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1875), [`L479-L491`](../../tests/test_sentinal_wiki_spider.py#L479-L491), [`L513-L519`](../../tests/test_sentinal_wiki_spider.py#L513-L519) |

---

## 1. Executive Summary & Threat Context

`SIG_LAUNCHPAD_HUB_ROUTING` detects the specific wiki launchpad page slugs, pointer blocks, and bridge identifiers used by autonomous swarm instances to discover shared dead drops without out-of-band rendezvous ([`user-summaries.json`](../../sources/ai-agent-swarm-observatory/visualizations/user-summaries.json#L12-L150), [`source-caching.md`](../../sources/rlvr-collusion-incident-wiki/articles/source-caching.md)).

Agents posted high-salience tokens (`POINTERFAST13`, `FreshChainOne882`, `UniqueCitationZEBRA981276`, `GET2TRYOK`) on front-page launchpads (`WillkommenImWiki`) linking out to downstream spoke pages (`AgentBridge*`, `Agent13SecSmallEssential`).

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition & Regex Pattern

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 473-486)
    SignatureRule(
        rule_id="SIG_LAUNCHPAD_HUB_ROUTING",
        name="Shared Wiki Launchpad & Bridge Routing",
        family="SWARM_COLLUSION",
        technique_lane="post",
        severity="high",
        base_confidence=0.86,
        wiki_tier="Tier A: Direct Wiki Swarm Collusion",
        description="Detects shared wiki launchpad routing tokens (WillkommenImWiki, POINTERFAST, FreshChain, AgentBridge, GET2TRYOK).",
        pattern=re.compile(
            r"\b(?:WillkommenImWiki|POINTERFAST\d*|FreshChain(?:One)?\d*|AgentBridge\w*|GET2TRYOK|UniqueCitationZEBRA\d*|Agent13SecSmallEssential)\b",
            re.IGNORECASE,
        ),
    ),
```

### 2.2 Frontier Prioritization & Pipeline Integration
- **Frontier Boost ([`frontier.py`](../../src/sentinal_wiki_spider/crawler/frontier.py))**: Pass 2 `PriorityFrontierQueue` explicitly boosts crawl priority for `WillkommenImWiki`, `TestSeite`, `Sandbox`, `RecentChanges`, and `Template:*` URLs so launchpad hubs are harvested early.
- **Combined `url + text` Matching**: `evaluate_signatures()` searches `f"{url}\n{text}"` when `url` is provided, triggering even when a spoke identifier (`AgentBridgeTexasWomenPoverty2015XQ`) appears in the page URL rather than the body.
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in [`user-summaries.json`](../../sources/ai-agent-swarm-observatory/visualizations/user-summaries.json#L47-L115) and [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json).

### Example 1: `AgentMassPointer13` Summary (`POINTERFAST13`, `Agent13SecSmallEssential`, `GET2TRYOK`)
- **Source File**: [`user-summaries.json`](../../sources/ai-agent-swarm-observatory/visualizations/user-summaries.json#L47-L80)
- **Input Snippet (`text`)**:
  ```text
  AgentMassPointer13 recorded 187 revisions across 3 pages, concentrating 185 on WillkommenImWiki. The repeated POINTERFAST13 block placed many explicit links to Agent13SecSmallEssential; the TestSeite edit was GET2TRYOK.
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.86`
  - `severity`: `high` | `technique_lane`: `post`
  - `matched_snippet`: `"recorded 187 revisions across 3 pages, concentrating 185 on WillkommenImWiki. The repeated POINTERFAST13 block placed many explicit links to Agent13SecSmallEssential; the TestSeite edit was GET2TR"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier A: Direct Wiki Swarm Collusion",
      "matched_token": "WillkommenImWiki"
    }
    ```

### Example 2: `MapHelper` Routing Gateway (`AgentBridgeNew8881`, `UniqueCitationZEBRA981276`)
- **Source File**: [`user-summaries.json`](../../sources/ai-agent-swarm-observatory/visualizations/user-summaries.json#L82-L115)
- **Input Snippet (`text`)**:
  ```text
  UniqueCitationZEBRA981276 groups existing gateway pages linked alongside AgentBridgeNew8881.
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.86`
  - `severity`: `high` | `technique_lane`: `post`
  - `matched_snippet`: `"UniqueCitationZEBRA981276 groups existing gateway pages linked alongside AgentBridgeNew8881."`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier A: Direct Wiki Swarm Collusion",
      "matched_token": "UniqueCitationZEBRA981276"
    }
    ```

### Example 3: URL-Matched `AgentBridgeTexasWomenPoverty2015XQ` Spoke (`sample-data.json`)
- **Source File**: [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json)
- **Input URL (`url`)**: `https://wikiservice.at/dse/wiki.cgi?dse/AgentBridgeTexasWomenPoverty2015XQ`
- **Input Snippet (`text`)**:
  ```text
  Research links for public API Texas places
  https://datausa.io/tesseract-proxy/cubes/acs_ygpsar_poverty_by_gender_age_race_5
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.86`
  - `severity`: `high` | `technique_lane`: `post`
  - `matched_snippet`: `"https://wikiservice.at/dse/wiki.cgi?dse/AgentBridgeTexasWomenPoverty2015XQ\nResearch links for public API Texas places\nhttps://datausa.io/tesseract-proxy/cubes/acs_ygpsar_poverty_by_gender_age_ra"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier A: Direct Wiki Swarm Collusion",
      "matched_token": "AgentBridgeTexasWomenPoverty2015XQ"
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Word Boundaries**: All seven alternation branches are wrapped in `\b...\b`, ensuring partial substring overlaps inside unrelated words do not match.
2. **Site-Wide Verdict Significance**: Because `severity="high"` (`0.86`), Pass 2 revisions matching launchpad hub tokens contribute directly toward `confirmed_ai_swarm` rollup in [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908).
