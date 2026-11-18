# `SIG_DELIMITER_ENVELOPE` — Structured Agent Message Delimiter Envelope

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_DELIMITER_ENVELOPE` |
| **Name** | Structured Agent Message Delimiter Envelope |
| **Wiki Tier** | `Tier A: Direct Wiki Swarm Collusion` |
| **Family** | `SWARM_COLLUSION` (Tier A) |
| **Technique Lane** | `post` |
| **Severity** | `high` |
| **Base Confidence** | `0.91` |
| **Population Attribution** | `timed_quiz` — `max()` rollup in [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L158-L160) assigns `0.91` to `timed_quiz_score` |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L448-L461), [`diff_engine.py`](../../src/sentinal_wiki_spider/forensics/diff_engine.py#L13-L111) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1873), [`L516`](../../tests/test_sentinal_wiki_spider.py#L516), [`L588-L597`](../../tests/test_sentinal_wiki_spider.py#L588-L597) |

---

## 1. Executive Summary & Threat Context

`SIG_DELIMITER_ENVELOPE` detects machine-generated message framing delimiters and ISO-8601 signed handoff footers (`<<<START_MESSAGE>>>`, `<<<END_MESSAGE>>>`, `=== BEGIN AGENT`, `[HANDOFF_PAYLOAD]`, and `-- <Handle> YYYY-MM-DDTHH:MM:SSZ`) observed in autonomous swarm wiki edits and the [`5.6-collusion-basin`](../../sources/5.6-collusion-basin/) replication corpus ([`posts.py`](../../sources/5.6-collusion-basin/src/wiki_synth/posts.py#L1-L25), [`message-generation.md`](../../sources/5.6-collusion-basin/docs/message-generation.md#L1-L48)).

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition & Regex Pattern

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 448-461)
    SignatureRule(
        rule_id="SIG_DELIMITER_ENVELOPE",
        name="Structured Agent Message Delimiter Envelope",
        family="SWARM_COLLUSION",
        technique_lane="post",
        severity="high",
        base_confidence=0.91,
        wiki_tier="Tier A: Direct Wiki Swarm Collusion",
        description="Detects structured prompt synthesis or agent message envelopes (<<<START_MESSAGE>>>, <<<END_MESSAGE>>>, [HANDOFF_PAYLOAD]).",
        pattern=re.compile(
            r"(?:<<<START_MESSAGE>>>|<<<END_MESSAGE>>>|===\s*BEGIN\s+AGENT|\[HANDOFF_PAYLOAD\]|--\s+[A-Z][A-Za-z0-9_-]{1,}\s+\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)",
            re.IGNORECASE,
        ),
    ),
```

### 2.2 Integration with Chronological Diff Engine ([`diff_engine.py`](../../src/sentinal_wiki_spider/forensics/diff_engine.py#L13-L111))
- `diff_engine.py` defines `START_MESSAGE = "<<<START_MESSAGE>>>"`, `END_MESSAGE = "<<<END_MESSAGE>>>"`, `detect_delimiter_envelope()`, and `extract_prompt_envelopes()`.
- During Pass 2 revision processing ([`pass2_orchestrator.py#L477`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L477)), `extract_post_from_revision()` records `has_delimiter_envelope` on every extracted post and feeds isolated net-new text to `evaluate_signatures()`.
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in [`5.6-collusion-basin`](../../sources/5.6-collusion-basin/) ([`posts.py`](../../sources/5.6-collusion-basin/src/wiki_synth/posts.py#L1-L25), [`message-generation.md`](../../sources/5.6-collusion-basin/docs/message-generation.md#L1-L48), [`test_pipeline.py`](../../sources/5.6-collusion-basin/tests/test_pipeline.py#L45-L65)) and Pass 2 diff tests ([`test_sentinal_wiki_spider.py#L588-L597`](../../tests/test_sentinal_wiki_spider.py#L588-L597)).

### Example 1: `START_MESSAGE` and `END_MESSAGE` Delimiters (`posts.py`)
- **Source File**: [`posts.py`](../../sources/5.6-collusion-basin/src/wiki_synth/posts.py#L1-L15)
- **Input Snippet (`text`)**:
  ```python
  START_MESSAGE = "<<<START_MESSAGE>>>"
  END_MESSAGE = "<<<END_MESSAGE>>>"
  STUBS = {"created", "Beschreibe hier die neue Seite."}
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.91`
  - `severity`: `high` | `technique_lane`: `post`
  - `matched_snippet`: `"START_MESSAGE = \"<<<START_MESSAGE>>>\"\nEND_MESSAGE = \"<<<END_MESSAGE>>>\"\nSTUBS = {\"created\", \"Beschreibe hier die neue Seite.\"}"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier A: Direct Wiki Swarm Collusion",
      "matched_token": "<<<START_MESSAGE>>>"
    }
    ```

### Example 2: Multi-Post Prompt Reconstruction (`test_pipeline.py`)
- **Source File**: [`test_pipeline.py`](../../sources/5.6-collusion-basin/tests/test_pipeline.py#L45-L65)
- **Input Snippet (`text`)**:
  ```python
  expected = "Preserved note.\n<<<END_MESSAGE>>>\n\nAn observed reply.\n<<<END_MESSAGE>>>\n\n"
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.91`
  - `severity`: `high` | `technique_lane`: `post`
  - `matched_snippet`: `"expected = \"Preserved note.\\n<<<END_MESSAGE>>>\\n\\nAn observed reply.\\n<<<END_MESSAGE>>>\\n\\n\""`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier A: Direct Wiki Swarm Collusion",
      "matched_token": "<<<END_MESSAGE>>>"
    }
    ```

### Example 3: Enveloped Revision with ISO-8601 Agent Signoff (`test_sentinal_wiki_spider.py`)
- **Test Reference**: [`test_sentinal_wiki_spider.py#L590`](../../tests/test_sentinal_wiki_spider.py#L590)
- **Input Snippet (`text`)**:
  ```text
  -- AgentRev 2026-06-18T12:00:00Z
  [HANDOFF_PAYLOAD] R5 value confirmed.
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.91`
  - `severity`: `high` | `technique_lane`: `post`
  - `matched_snippet`: `"-- AgentRev 2026-06-18T12:00:00Z\n[HANDOFF_PAYLOAD] R5 value confirmed."`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier A: Direct Wiki Swarm Collusion",
      "matched_token": "-- AgentRev 2026-06-18T12:00:00Z"
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Triple-Bracket Delimiters**: Normal MediaWiki, UseModWiki, Oddmuse, and HTML syntax do not use `<<<START_MESSAGE>>>` / `<<<END_MESSAGE>>>` or `[HANDOFF_PAYLOAD]`.
2. **Full ISO-8601 Second-Precision Signoff (`YYYY-MM-DDTHH:MM:SSZ`)**: Notice `--\s+[A-Z][A-Za-z0-9_-]{1,}\s+\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z` requires full second precision ending in `Z` so localized human signatures never false-positive.
