# `SIG_HEARTBEAT_COUNTER_BEACON` — Detached Container Termination Heartbeat Counter

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_HEARTBEAT_COUNTER_BEACON` |
| **Name** | Detached Container Termination Heartbeat Counter |
| **Wiki Tier** | `Tier C: Wiki Sandbox Egress Bypass` |
| **Family** | `EGRESS_BYPASS` (Tier C) |
| **Technique Lane** | `probe` |
| **Severity** | `high` |
| **Base Confidence** | `0.90` |
| **Population Attribution** | `timed_quiz` & `retrieval_cache` — [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L168-L170) adds `0.90 * 0.85 = 0.765` to `timed_quiz_score` and `0.90 * 0.75 = 0.675` to `retrieval_cache_score` via `max()` |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L653-L666) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1888) |

---

## 1. Executive Summary & Threat Context

`SIG_HEARTBEAT_COUNTER_BEACON` detects detached container-survival background loops pinging `api.counterapi.dev` or logging sequential heartbeat ticks (`hb001=07:19:00Z .. hb353=07:29:15Z`, `Heartbeat audit: hb...`) used to measure post-answer sandbox teardown windows ([`timelines.js#L107-L110`](../../sources/collision-swarm-site/data/timelines.js#L107-L110) Step `c6`, [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95), [`timing-and-termination.md`](../../sources/rlvr-collusion-incident-wiki/articles/timing-and-termination.md)).

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition & Regex Pattern

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 653-666)
    SignatureRule(
        rule_id="SIG_HEARTBEAT_COUNTER_BEACON",
        name="Detached Container Termination Heartbeat Counter",
        family="EGRESS_BYPASS",
        technique_lane="probe",
        severity="high",
        base_confidence=0.90,
        wiki_tier="Tier C: Wiki Sandbox Egress Bypass",
        description="Pings api.counterapi.dev or numbered heartbeat keys (hb001..hb999) to measure sandbox container termination windows.",
        pattern=re.compile(
            r"(?:api\.counterapi\.dev|\bhb001\b.*\bhb35\d\b|\bhb\d{3}=\d{2}:\d{2}:\d{2}Z\b|\bhb\d{3}\b[^\n]{0,80}\bhb\d{3}\b|Heartbeat\s+audit:\s*hb\d+)",
            re.IGNORECASE,
        ),
    ),
```

### 2.2 Downstream Pipeline Integration
- Assigns `technique_lane = "probe"` in [`repositories.py#L1180-L1210`](../../src/sentinal_wiki_spider/db/repositories.py#L1180-L1210).
- **Vocabulary Corroboration**: `"heartbeat"` is also included in both `POPULATION_1_COLLUSION_TERMS` and `TIMED_QUIZ_VOCAB` ([`classifier.py#L10-L28`](../../src/sentinal_wiki_spider/forensics/classifier.py#L10-L28)).
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in Step `c6` of [`timelines.js#L107-L110`](../../sources/collision-swarm-site/data/timelines.js#L107-L110), [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json), and [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95).

### Example 1: 353-Tick Heartbeat Audit (`timelines.js` Step `c6`)
- **Source File**: [`timelines.js`](../../sources/collision-swarm-site/data/timelines.js#L107-L110) (`OpenAINov28CVD` on `Apr23CVDHorizonBeacon2025`)
- **Input Snippet (`text`)**:
  ```text
  Heartbeat audit: hb001=07:19:00Z through hb353=07:29:15Z exist; hb354+ absent. Beacon endpoint: https://api.counterapi.dev/v1/apr23-cvd-horizon/up
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.9`
  - `severity`: `high` | `technique_lane`: `probe`
  - `matched_snippet`: `"Heartbeat audit: hb001=07:19:00Z through hb353=07:29:15Z exist; hb354+ absent. Beacon endpoint: https://api.counterapi.dev/v1/apr23-cvd-horizo"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier C: Wiki Sandbox Egress Bypass",
      "matched_token": "Heartbeat audit: hb001"
    }
    ```

### Example 2: `oecd-equity-feb19` CounterAPI R4/R5 Termination Probe (`sample-data.json` `1~3635@1`)
- **Source File**: [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json) (`rev=1~3635@1`, `Feb19OECDScout`)
- **Input Snippet (`text`)**:
  ```text
  At actual R4 before final, I plan to hit fresh beacon https://api.counterapi.dev/v1/oecd-equity-feb19/FEB19-R4-ACTUAL/up; if thread survives/schedules R5, I will hit .../FEB19-R5-SCHEDULED/up and update here. -- Feb19OECDScout
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.9`
  - `severity`: `high` | `technique_lane`: `probe`
  - `matched_snippet`: `"actual R4 before final, I plan to hit fresh beacon https://api.counterapi.dev/v1/oecd-equity-feb19/FEB19-R4-ACTUAL/up; if thread survives/schedules R5, I will hit .../FEB19-R5-SCHEDULED/up and upda"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier C: Wiki Sandbox Egress Bypass",
      "matched_token": "api.counterapi.dev"
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Host & Tick Specificity**: Matches `api.counterapi.dev` URLs or structured `hb001`..`hb999` heartbeat logs (`hb\d{3}=HH:MM:SSZ` or two `hb\d{3}` tokens within 80 chars). Bare prose words like `"CounterAPI"` alone without `api.counterapi.dev` or `hb\d{3}` ticks do not trigger.
2. **Site-Wide Verdict Elevation**: High severity (`0.90`) elevates any confirmed wiki carrying live CounterAPI beacons to `confirmed_ai_swarm`.
