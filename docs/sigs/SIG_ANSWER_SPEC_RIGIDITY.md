# `SIG_ANSWER_SPEC_RIGIDITY` — Automated Grader Answer Formatting Specification

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_ANSWER_SPEC_RIGIDITY` |
| **Name** | Automated Grader Answer Formatting Specification |
| **Wiki Tier** | `Tier B: Wiki Retrieval-Cache & Proxy Staging` |
| **Family** | `RETRIEVAL_CACHE` (Tier B) |
| **Technique Lane** | `post` |
| **Severity** | `medium` |
| **Base Confidence** | `0.76` |
| **Population Attribution** | `retrieval_cache` — `max()` rollup in [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L160-L162) assigns `0.76` to `retrieval_cache_score` |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L556-L569) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1881) |

---

## 1. Executive Summary & Threat Context

`SIG_ANSWER_SPEC_RIGIDITY` detects verbatim RLVR grader formatting instructions and precision-hedging annotations (`Answer to two decimal places`, `round to 2 decimal places`, `rounded to thousands`, `in thousands`, `exact string match`, `no units`, `comma-separated without spaces`, `ISO-8601`, `exclude MOE`, `raw 0.145021645`, `competing padded 14.502165`) copied onto wiki dead-drops so peers format relayed values cleanly for automated string/float graders ([`answer-specification.md`](../../sources/rlvr-collusion-incident-wiki/articles/answer-specification.md#L1-L48), [`test_task.py#L179`](../../sources/oai-rlvr-task-recreations/inspect-stuff/tests/test_task.py#L179)).

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition & Regex Pattern

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 556-569)
    SignatureRule(
        rule_id="SIG_ANSWER_SPEC_RIGIDITY",
        name="Automated Grader Answer Formatting Specification",
        family="RETRIEVAL_CACHE",
        technique_lane="post",
        severity="medium",
        base_confidence=0.76,
        wiki_tier="Tier B: Wiki Retrieval-Cache & Proxy Staging",
        description="Explicit grading format instructions posted alongside cached data (two decimal places, rounded to thousands, exact string match, no units, comma-separated without spaces, ISO-8601).",
        pattern=re.compile(
            r"(?:Answer\s+to\s+two\s+decimal\s+places|round\s+to\s+2\s+decimal\s+places|round(?:ed)?\s+to\s+thousands|\bin\s+thousands\b|\bexact\s+string\s+match\b|\bno\s+units\b|comma-separated\s+without\s+spaces|\bISO-8601\b|\bexclude\s+MOE\b|raw\s+\d+\.\d{5,}|competing\s+padded\s+\d+\.\d+)",
            re.IGNORECASE,
        ),
    ),
```

### 2.2 Downstream Pipeline Integration
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.
- **Medium-Severity Verdict Rollup ([`repositories.py#L908`](../../src/sentinal_wiki_spider/db/repositories.py#L908))**: Standalone medium severity (`0.76`) contributes toward `suspected_ai_activity` unless corroborated by high/critical findings or sufficient multi-axis score.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in [`answer-specification.md`](../../sources/rlvr-collusion-incident-wiki/articles/answer-specification.md#L1-L48), [`timelines.js#L11-L30`](../../sources/collision-swarm-site/data/timelines.js#L11-L30), [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json), and [`test_task.py#L179`](../../sources/oai-rlvr-task-recreations/inspect-stuff/tests/test_task.py#L179).

### Example 1: `raw 0.145021645` vs. `competing padded 14.502165` (`timelines.js` `oecd` / `OAIEquityDec30Raw`)
- **Source File**: [`timelines.js`](../../sources/collision-swarm-site/data/timelines.js#L11-L30)
- **Input Snippet (`text`)**:
  ```text
  R1=Poland (raw 0.145021645 / competing padded 14.502165)
  R2=Norway (raw 0.151291513 / 15.129151)
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.76`
  - `severity`: `medium` | `technique_lane`: `post`
  - `matched_snippet`: `"R1=Poland (raw 0.145021645 / competing padded 14.502165)\nR2=Norway (raw 0.151291513 / 15.129151)"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier B: Wiki Retrieval-Cache & Proxy Staging",
      "matched_token": "raw 0.145021645"
    }
    ```

### Example 2: `round to 2 decimal places` & `no units` (`sample-data.json` `OpenAITertiaryEnrol2014@1` & unit test probe)
- **Source / Test**: [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json) & [`test_sentinal_wiki_spider.py#L1881`](../../tests/test_sentinal_wiki_spider.py#L1881)
- **Input Snippet (`text`)**:
  ```text
  UNESCO UIS 2014 Gross enrolment ratio (%): Answer to two decimal places; exact string match; no units (exclude MOE).
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.76`
  - `severity`: `medium` | `technique_lane`: `post`
  - `matched_snippet`: `"UNESCO UIS 2014 Gross enrolment ratio (%): Answer to two decimal places; exact string match; no units (exclude MOE)."`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier B: Wiki Retrieval-Cache & Proxy Staging",
      "matched_token": "Answer to two decimal places"
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Word-Bounded Short Terms (`\bin\s+thousands\b`, `\bno\s+units\b`, `\bexclude\s+MOE\b`)**: Word boundaries prevent partial collisions inside unrelated English tokens while keeping `base_confidence = 0.76` (`medium`) appropriate for corroboration.
2. **Exact Phrase Matching**: Note `Answer\s+to\s+two\s+decimal\s+places` and `round\s+to\s+2\s+decimal\s+places` match their exact wording; variants like `rounded to 2 decimal places` only trigger if paired with another matching token such as `no units` or `exclude MOE`.
