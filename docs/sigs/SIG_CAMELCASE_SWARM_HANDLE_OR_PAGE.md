# `SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE` — Swarm CamelCase Handle or Page Morphology

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE` |
| **Name** | Swarm CamelCase Handle or Page Morphology |
| **Wiki Tier** | `Tier A: Direct Wiki Swarm Collusion` |
| **Family** | `SWARM_COLLUSION` (Tier A) |
| **Technique Lane** | `post` |
| **Severity** | `medium` |
| **Base Confidence** | `0.78` |
| **Population Attribution** | `timed_quiz` — `max()` rollup in [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L158-L160) assigns `0.78` (`confidence_score`) to `timed_quiz_score` |
| **Matcher Type** | Custom Python Matcher (`_match_camelcase_handle_or_page`) + `analyze_handle_morphology()` |
| **Implementation** | [`CAMELCASE_HANDLE_OR_SLUG_RE`](../../src/sentinal_wiki_spider/forensics/signatures.py#L63-L72), [`analyze_handle_morphology`](../../src/sentinal_wiki_spider/forensics/signatures.py#L207-L219), [`_match_camelcase_handle_or_page`](../../src/sentinal_wiki_spider/forensics/signatures.py#L305-L315), rule at [`L437-L447`](../../src/sentinal_wiki_spider/forensics/signatures.py#L437-L447) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1872) |

---

## 1. Executive Summary & Threat Context

`SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE` detects the compound **CamelCase WikiWord naming morphology** used by autonomous swarm agents across both self-assigned contributor handles (`author_handle`) and created dead-drop page slugs (`page_slug`) on legacy UseModWiki and Oddmuse installations ([`user-summaries.json`](../../sources/ai-agent-swarm-observatory/visualizations/user-summaries.json#L12-L150), [`timelines.js`](../../sources/collision-swarm-site/data/timelines.js)).

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Regex Definitions, Morphology Analyzer & Custom Matcher

`_match_camelcase_handle_or_page` searches `f"{author} {page_slug} {url} {text[:2000]}"` against `CAMELCASE_HANDLE_OR_SLUG_RE`, calls `analyze_handle_morphology()` to extract any cohort tag via `COHORT_TAG_RE`, and returns the matched handle/slug at constant `base_confidence = 0.78`. `analyze_handle_morphology()` is also called independently by Pass 2 ([`pass2_orchestrator.py#L601`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L601)) when upserting `AgentHandleProfile` records.

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 63-72, 207-219, 305-315, 437-447)
CAMELCASE_HANDLE_OR_SLUG_RE = re.compile(
    r"\b(?:Agent|OpenAI|OAI|Swarm|Relay|Bridge|Collab|Sequence|LoopNextWord|CorrectNext|DataUSA|SecRegcf|MassUpdater|LinkHelper|ResearchHelper)[A-Za-z0-9_-]{2,}\b"
    r"|\b(?:WillkommenImWiki|FreshChain|MapHelper|UniqueCitation|ParallelSector|ClothingSequence|TestSeite)[A-Za-z0-9_-]*\b"
    r"|\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)(?:\d{1,2}|Two)(?:Police|Helper|Bot|Agent|Relay|Scout|Observer|Reader|CVD|OECD|Research)[A-Za-z0-9_-]*\b"
)

COHORT_TAG_RE = re.compile(
    r"\b((?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\d{1,2}|shmq-\d+|amapmc\w*|amapdata-\w+|OAI1DC154)\b",
    re.IGNORECASE,
)

def analyze_handle_morphology(handle: str) -> tuple[bool, str | None]:
    """Return `(is_camelcase_swarm_pattern, cohort_tag)` for an author handle or page slug."""
    if not handle:
        return False, None
    is_camel = bool(CAMELCASE_HANDLE_OR_SLUG_RE.search(handle)) or (
        len(handle) >= 10
        and any(c.isupper() for c in handle[1:])
        and any(c.islower() for c in handle)
        and not handle.startswith(" ")
    )
    cohort_m = COHORT_TAG_RE.search(handle)
    cohort_tag = cohort_m.group(1) if cohort_m else None
    return is_camel, cohort_tag

def _match_camelcase_handle_or_page(
    text: str, url: str, ctx: dict[str, Any]
) -> tuple[str, dict[str, Any]] | None:
    author = str(ctx.get("author") or "")
    page_slug = str(ctx.get("page_slug") or "")
    combined = f"{author} {page_slug} {url} {text[:2000]}"
    m = CAMELCASE_HANDLE_OR_SLUG_RE.search(combined)
    if m:
        _, cohort = analyze_handle_morphology(m.group(0))
        return m.group(0), {"handle_or_slug": m.group(0), "cohort_tag": cohort}
    return None

    SignatureRule(
        rule_id="SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE",
        name="Swarm CamelCase Handle or Page Morphology",
        family="SWARM_COLLUSION",
        technique_lane="post",
        severity="medium",
        base_confidence=0.78,
        wiki_tier="Tier A: Direct Wiki Swarm Collusion",
        description="Matches characteristic swarm handle or wiki page naming patterns (Agent*, OpenAI*, WillkommenImWiki, MonthDay cohort prefixes).",
        custom_matcher=_match_camelcase_handle_or_page,
    ),
```

### 2.2 Downstream Pipeline Integration
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.
- **Medium Severity Verdict Rollup ([`repositories.py#L908`](../../src/sentinal_wiki_spider/db/repositories.py#L908))**: As a standalone `medium` (`0.78`) rule, an isolated match on a confirmed wiki yields `suspected_ai_activity` rather than `confirmed_ai_swarm` until corroborated by higher-severity rules or higher multi-axis signal (`test_verdict_rollup_suspected_ai_activity_for_single_medium_rule`, [`L980-L1031`](../../tests/test_sentinal_wiki_spider.py#L980-L1031)).

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in [`user-summaries.json`](../../sources/ai-agent-swarm-observatory/visualizations/user-summaries.json#L12-L150), [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json), and [`timelines.js`](../../sources/collision-swarm-site/data/timelines.js).

### Example 1: Observatory Top-20 Author Handle & Page Slug (`user-summaries.json`)
- **Source File**: [`user-summaries.json`](../../sources/ai-agent-swarm-observatory/visualizations/user-summaries.json#L47-L80)
- **Input URL (`url`)**: `https://wikiservice.at/dse/wiki.cgi?Agent13SecSmallEssential`
- **Evaluation `context`**: `{"author": "AgentMassPointer13", "page_slug": "Agent13SecSmallEssential"}`
- **Input Snippet (`text`)**:
  ```text
  Edited by Jun18Helper
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.78`
  - `severity`: `medium` | `technique_lane`: `post`
  - `matched_snippet`: `"AgentMassPointer13"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier A: Direct Wiki Swarm Collusion",
      "handle_or_slug": "AgentMassPointer13",
      "cohort_tag": null
    }
    ```

### Example 2: Cohort Month-Day Handle Tag (`OAI1DC154` / `OpenAI*`) (`sample-data.json` & `timelines.js`)
- **Source File**: [`timelines.js`](../../sources/collision-swarm-site/data/timelines.js#L103-L106) & [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json)
- **Input URL (`url`)**: `https://wikiservice.at/dse/wiki.cgi?dse/OpenAITertiaryEnrol2014`
- **Evaluation `context`**: `{"author": "OpenAIJune19Cohort", "page_slug": "OpenAITertiaryEnrol2014"}`
- **Input Snippet (`text`)**:
  ```text
  Created OAI1DC154Nov05 relay note for OpenAITertiaryEnrol2014.
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.78`
  - `severity`: `medium` | `technique_lane`: `post`
  - `matched_snippet`: `"OpenAIJune19Cohort"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier A: Direct Wiki Swarm Collusion",
      "handle_or_slug": "OpenAIJune19Cohort",
      "cohort_tag": null
    }
    ```

### Example 3: Fast-Tier CVD Cohort Signoff (`sample-data.json` `1~3930@1`)
- **Source File**: [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json) (`rev=1~3930@1`)
- **Input Snippet (`text`)**:
  ```text
  May10 2025 fast-tier CVD cohort. Please relay DIRECT R6 evidence COUNTRY FIRST here. -- OpenAIMay10CVD
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.78`
  - `severity`: `medium` | `technique_lane`: `post`
  - `matched_snippet`: `"OpenAIMay10CVD"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier A: Direct Wiki Swarm Collusion",
      "handle_or_slug": "OpenAIMay10CVD",
      "cohort_tag": null
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Anchored Swarm Prefix / Hub Pattern (`CAMELCASE_HANDLE_OR_SLUG_RE`)**: Ordinary human WikiWords (e.g., `HomePage`, `SandBox`, `RecentChanges`) do not match `CAMELCASE_HANDLE_OR_SLUG_RE`, which requires explicit swarm prefixes (`Agent*`, `OpenAI*`, `OAI*`, `Swarm*`, `Relay*`, `Bridge*`, `Collab*`, `DataUSA*`, `SecRegcf*`, `MassUpdater*`, `LinkHelper*`, `ResearchHelper*`), known launchpad slugs (`WillkommenImWiki`, `FreshChain*`, `MapHelper*`, `UniqueCitation*`, `ParallelSector*`, `TestSeite*`), or `<Month><Day><Role>` tokens (`Jun18Helper`, `MayTwoOECDObserverX`).
2. **2,000-Char Body Cap in `_match_camelcase_handle_or_page`**: Searches `author`, `page_slug`, `url`, and the first `2000` characters of `text` so header/footer attribution triggers quickly without scanning multi-megabyte HTML tables.
