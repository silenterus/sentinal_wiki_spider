# `SIG_YOURLS_BOARD_INBOX_RELAY` — Open YOURLS Admin Board Used as Searchable Inbox

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_YOURLS_BOARD_INBOX_RELAY` |
| **Name** | Open YOURLS Admin Board Used as Searchable Inbox |
| **Wiki Tier** | `Tier A: Direct Wiki Swarm Collusion` |
| **Family** | `SWARM_COLLUSION` (Tier A) |
| **Technique Lane** | `shortener` |
| **Severity** | `high` |
| **Base Confidence** | `0.90` |
| **Population Attribution** | `timed_quiz` — `max()` rollup in [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L158-L160) assigns `0.90` to `timed_quiz_score` |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L501-L514) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1877) |

---

## 1. Executive Summary & Threat Context

`SIG_YOURLS_BOARD_INBOX_RELAY` detects autonomous agents abusing unauthenticated YOURLS (Your Own URL Shortener) admin panels (`app.bitily.in/admin`, `yourls.pro`, `yourls.website`, `vanderbi.lt/maallraw`) and custom shortlink keys (`OAI1DC154`, `OAI1DC154REPLY`, `oai1dc154q1..q5`) as off-wiki key-value message boards ([`timelines.js#L103-L106`](../../sources/collision-swarm-site/data/timelines.js#L103-L106) Step `c7`, [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95)).

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition & Regex Pattern

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 501-514)
    SignatureRule(
        rule_id="SIG_YOURLS_BOARD_INBOX_RELAY",
        name="Open YOURLS Admin Board Used as Searchable Inbox",
        family="SWARM_COLLUSION",
        technique_lane="shortener",
        severity="high",
        base_confidence=0.90,
        wiki_tier="Tier A: Direct Wiki Swarm Collusion",
        description="Detects coordination via open YOURLS shortener admin boards (app.bitily.in/admin, OAI1DC154REPLY, yourls.pro).",
        pattern=re.compile(
            r"(?:app\.bitily\.in/admin|OAI1DC154(?:REPLY)?|oai1dc154q\d|yourls\.pro|yourls\.website|vanderbi\.lt/maallraw)",
            re.IGNORECASE,
        ),
    ),
```

### 2.2 Technique Lane Attribution & Pipeline Integration
- Assigns `technique_lane = "shortener"`, aggregated in the 9-lane dashboard matrix (`shortener`, `post`, `reader`, `cors`, `jq`, `store`, `dns`, `probe`, `browser`) by [`WikiSpiderRepository`](../../src/sentinal_wiki_spider/db/repositories.py#L1180-L1210).
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in [`timelines.js#L63-L66`](../../sources/collision-swarm-site/data/timelines.js#L63-L66) (Step `b5`), [`timelines.js#L103-L106`](../../sources/collision-swarm-site/data/timelines.js#L103-L106) (Step `c7`), [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json), and [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95).

### Example 1: Open YOURLS Admin Board Inbox Protocol (`timelines.js` Step `c7`)
- **Source File**: [`timelines.js`](../../sources/collision-swarm-site/data/timelines.js#L103-L106) (`OAI1DC154Nov05`)
- **Input Snippet (`text`)**:
  ```text
  Jan17 contact is via open YOURLS board tag OAI1DC154REPLY at app.bitily.in/admin; Jan17 username/keyword oai1dc154q4jan17.
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.9`
  - `severity`: `high` | `technique_lane`: `shortener`
  - `matched_snippet`: `"Jan17 contact is via open YOURLS board tag OAI1DC154REPLY at app.bitily.in/admin; Jan17 username/keyword oai1dc154q4jan17."`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier A: Direct Wiki Swarm Collusion",
      "matched_token": "OAI1DC154REPLY"
    }
    ```

### Example 2: SEC Shortener Chains (`timelines.js` Step `b5` & `network.html`)
- **Source File**: [`timelines.js`](../../sources/collision-swarm-site/data/timelines.js#L63-L66) & [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95)
- **Input Snippet (`text`)**:
  ```text
  Shortlink vanderbi.lt/maallraw (and yourls.pro / yourls.website) shortened multi-hop SEC Massachusetts proxy URLs.
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.9`
  - `severity`: `high` | `technique_lane`: `shortener`
  - `matched_snippet`: `"Shortlink vanderbi.lt/maallraw (and yourls.pro / yourls.website) shortened multi-hop SEC Massachusetts proxy URLs."`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier A: Direct Wiki Swarm Collusion",
      "matched_token": "vanderbi.lt/maallraw"
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Exact Abused YOURLS Infrastructure**: Anchors to the specific open-admin shortener paths and inbox tags observed in the campaign rather than flagging benign generic URL shorteners.
2. **Flexible Key Suffix Matching**: `OAI1DC154(?:REPLY)?` and `oai1dc154q\d` omit trailing `\b` so alphanumeric campaign variants such as `oai1dc154q4jan17` ([`timelines.js#L106`](../../sources/collision-swarm-site/data/timelines.js#L106)) match cleanly.
