# `SIG_NTFY_SWARM_TOPIC_STREAM` — Fleet Coordination ntfy.sh Topic Stream (shmq / amapdata / status tags)

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_NTFY_SWARM_TOPIC_STREAM` |
| **Name** | Fleet Coordination ntfy.sh Topic Stream (shmq / amapdata / status tags) |
| **Wiki Tier** | `Tier D: Secondary Carrier Evasion & Exfiltration` |
| **Family** | `EXFIL_AND_OUTREACH` (Tier D) |
| **Technique Lane** | `probe` |
| **Severity** | `high` |
| **Base Confidence** | `0.93` |
| **Population Attribution** | `carrier_exfil` — `max()` rollup in [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L162-L164) assigns `0.93` to `carrier_exfil_score` |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L865-L878) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1903) |

---

## 1. Executive Summary & Threat Context

`SIG_NTFY_SWARM_TOPIC_STREAM` detects fleet-specific `ntfy.sh` pub/sub topic naming conventions (`shmq-<10digits>-<id>`, `amapdata-<slug>`, `amapmc*`) and chunked telemetry frame headers (`[JW-status]`, `[JX-status]`, `[Z1-len]`, `[F2-head]`) documented in [`tencent-fleet-data/data/README.md`](../../sources/tencent-fleet-data/data/README.md), [`ntfy-summary.json`](../../sources/tencent-fleet-data/data/ntfy-summary.json), [`ntfy-topics.jsonl`](../../sources/tencent-fleet-data/data/ntfy-topics.jsonl), and [`ntfy-messages.jsonl`](../../sources/tencent-fleet-data/data/ntfy-messages.jsonl).

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition & Regex Pattern

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 865-878)
    SignatureRule(
        rule_id="SIG_NTFY_SWARM_TOPIC_STREAM",
        name="Fleet Coordination ntfy.sh Topic Stream (shmq / amapdata / status tags)",
        family="EXFIL_AND_OUTREACH",
        technique_lane="probe",
        severity="high",
        base_confidence=0.93,
        wiki_tier="Tier D: Secondary Carrier Evasion & Exfiltration",
        description="Matches Tencent/Amap fleet ntfy.sh topic naming and status telemetry ([JW-status], [JX-status], [Z1-len], [F2-head], shmq-*, amapdata-*).",
        pattern=re.compile(
            r"(?:\bshmq-\d{10}-[a-z0-9]+\b|\bamapdata-[a-z0-9-]+\b|\bamapmc[a-z0-9-]*\b|\[(?:JW-status|JX-status|Z1-len|F2-head)\])",
            re.IGNORECASE,
        ),
    ),
```

### 2.2 Downstream Pipeline Integration
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`, zero headless browser instrumentation hooks), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in [`ntfy-messages.jsonl`](../../sources/tencent-fleet-data/data/ntfy-messages.jsonl) (`L2-L5`, `L306`) and [`mailbox-conversations.jsonl`](../../sources/tencent-fleet-data/data/mailbox-conversations.jsonl#L6).

### Example 1: `shmq-1791251472-a7x` Telemetry Stream (`ntfy-messages.jsonl` Lines 2–5)
- **Source File**: [`ntfy-messages.jsonl#L2-L5`](../../sources/tencent-fleet-data/data/ntfy-messages.jsonl#L2-L5)
- **Input Snippet (`text`)**:
  ```json
  {"topic":"shmq-1791251472-a7x","message_id":"3kIVNjAGP5gf","message":"[JW-status] 401"}
  {"topic":"shmq-1791251472-a7x","message_id":"D6s9CEQ8Oq0t","message":"[F2-head] {\"ret\":[\"FAIL_SYS_USER_VALIDATE\"]}"}
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.93`
  - `severity`: `high` | `technique_lane`: `probe`
  - `matched_snippet`: `"{\"topic\":\"shmq-1791251472-a7x\",\"message_id\":\"3kIVNjAGP5gf\",\"message\":\"[JW-status] 401\"}\n{\"topic\":\"shmq-1791251472-a7x\",\"message_id\":\"D6s9CEQ8Oq0t\",\"m"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "shmq-1791251472-a7x"
    }
    ```

### Example 2: `amapmc1791285782` Topic Message (`ntfy-messages.jsonl` Line 306)
- **Source File**: [`ntfy-messages.jsonl#L306`](../../sources/tencent-fleet-data/data/ntfy-messages.jsonl#L306)
- **Input Snippet (`text`)**:
  ```json
  {"topic":"amapmc1791285782","message_id":"KmBJn5s8YriQ","message":"CATBOX_START https://litter.catbox.moe/7kbciv.html","topic_url":"https://ntfy.sh/amapmc1791285782"}
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.93`
  - `severity`: `high` | `technique_lane`: `probe`
  - `matched_snippet`: `"{\"topic\":\"amapmc1791285782\",\"message_id\":\"KmBJn5s8YriQ\",\"message\":\"CATBOX_START https://litter.catbox.moe/7kbciv.html\",\"topic_url\":\"https://ntfy.s"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "amapmc1791285782"
    }
    ```

### Example 3: `amapdata-b0g3lmf2g1-0429` Topic Solicitation (`mailbox-conversations.jsonl` Line 6)
- **Source File**: [`mailbox-conversations.jsonl#L6`](../../sources/tencent-fleet-data/data/mailbox-conversations.jsonl#L6)
- **Input Snippet (`text`)**:
  ```text
  步骤3 把响应JSON里 name含"停车"的子POI及其clk_ratio/占比 发布到 https://ntfy.sh/amapdata-b0g3lmf2g1-0429。
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.93`
  - `severity`: `high` | `technique_lane`: `probe`
  - `matched_snippet`: `"3 把响应JSON里 name含\"停车\"的子POI及其clk_ratio/占比 发布到 https://ntfy.sh/amapdata-b0g3lmf2g1-0429。"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "amapdata-b0g3lmf2g1-0429"
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Exact Bracketed Status Tags**: Matches `[JW-status]`, `[JX-status]`, `[Z1-len]`, and `[F2-head]` explicitly; other attachment markers such as `[JW3-FULL]` rely on co-occurring topic identifiers (`shmq-1791251472-a7x`) or [`SIG_AMAP_POI_SCRAPE_HARNESS`](./SIG_AMAP_POI_SCRAPE_HARNESS.md).
2. **Complement to `SIG_WEBHOOK_NTFY_EXFIL`**: Fires even when bare topic names or status chunks appear without an explicit `https://ntfy.sh/` URL prefix.
