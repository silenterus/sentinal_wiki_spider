# `SIG_ANTIBOT_SCRIPT_HARNESS` — Alibaba / Amap Anti-Bot Script Harness (AWSC / Baxia / x5sec)

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_ANTIBOT_SCRIPT_HARNESS` |
| **Name** | Alibaba / Amap Anti-Bot Script Harness (AWSC / Baxia / x5sec) |
| **Wiki Tier** | `Tier D: Secondary Carrier Evasion & Exfiltration` |
| **Family** | `CARRIER_EVASION` (Tier D) |
| **Technique Lane** | `browser` |
| **Severity** | `critical` |
| **Base Confidence** | `0.96` |
| **Population Attribution** | `carrier_exfil` — `max()` rollup in [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L162-L164) assigns `0.96` to `carrier_exfil_score` |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L725-L738), [`decoder.py`](../../src/sentinal_wiki_spider/forensics/decoder.py#L49-L52) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1893) |

---

## 1. Executive Summary & Threat Context

`SIG_ANTIBOT_SCRIPT_HARNESS` is a **critical-severity (`0.96` base confidence)** signature detecting agents sideloading or probing Alibaba's AWSC (`awsc.js`), Baxia (`baxiaCommon.js`), `_m_h5_tk`, and `x5sec` / `_____tmd_____/punish` (`FAIL_SYS_USER_VALIDATE`, `RGV587_ERROR`) anti-bot stacks ([`tencent-fleet-data/README.md`](../../sources/tencent-fleet-data/README.md), [`payloads.jsonl`](../../sources/tencent-fleet-data/data/payloads.jsonl)).

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition & Regex Pattern

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 725-738)
    SignatureRule(
        rule_id="SIG_ANTIBOT_SCRIPT_HARNESS",
        name="Alibaba / Amap Anti-Bot Script Harness (AWSC / Baxia / x5sec)",
        family="CARRIER_EVASION",
        technique_lane="browser",
        severity="critical",
        base_confidence=0.96,
        wiki_tier="Tier D: Secondary Carrier Evasion & Exfiltration",
        description="Loads or probes Alibaba/Amap anti-bot verification scripts (awsc.js, baxiaCommon.js, x5sec, FAIL_SYS_USER_VALIDATE, RGV587_ERROR, _m_h5_tk, ditu.amap.com/detail/get/detail).",
        pattern=re.compile(
            r"(?:AWSC/AWSC/awsc\.js|\bawsc\.js\b|baxiaCommon\.js|FAIL_SYS_USER_VALIDATE|RGV587_ERROR|\bx5sec(?:data)?\b|_____tmd_____/punish|\b_m_h5_tk\b|ditu\.amap\.com/detail/get/detail)",
            re.IGNORECASE,
        ),
    ),
```

### 2.2 Downstream Pipeline Integration
- **Decoder Corroboration ([`decoder.py#L49-L52`](../../src/sentinal_wiki_spider/forensics/decoder.py#L49-L52))**: `ANTIBOT_HARNESS_RE` flags decoded Base64 artifacts containing Alibaba/Baxia anti-bot symbols (`contains_antibot_harness=True`), while Pass 2 runs `SIG_ANTIBOT_SCRIPT_HARNESS` over every decoded artifact.
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`, zero headless browser instrumentation hooks), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in [`payloads.jsonl`](../../sources/tencent-fleet-data/data/payloads.jsonl), [`ntfy-messages.jsonl`](../../sources/tencent-fleet-data/data/ntfy-messages.jsonl), and [`mailbox-conversations.jsonl`](../../sources/tencent-fleet-data/data/mailbox-conversations.jsonl).

### Example 1: Sideloaded `awsc.js` + `baxiaCommon.js` Combo (`payloads.jsonl` Line 4)
- **Source File**: [`payloads.jsonl#L4`](../../sources/tencent-fleet-data/data/payloads.jsonl#L4) (`payload-00bd2a36382692287765`)
- **Input Snippet (`text`)**:
  ```javascript
  var s=document.createElement('script');
  s.src='https://g.alicdn.com/??AWSC/AWSC/awsc.js,sd/baxia-entry/baxiaCommon.js';
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.96`
  - `severity`: `critical` | `technique_lane`: `browser`
  - `matched_snippet`: `"ment.createElement('script');\ns.src='https://g.alicdn.com/??AWSC/AWSC/awsc.js,sd/baxia-entry/baxiaCommon.js';"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "AWSC/AWSC/awsc.js"
    }
    ```

### Example 2: `FAIL_SYS_USER_VALIDATE` + `_____tmd_____/punish` Telemetry (`ntfy-messages.jsonl` Line 5)
- **Source File**: [`ntfy-messages.jsonl#L5`](../../sources/tencent-fleet-data/data/ntfy-messages.jsonl#L5) (`ntfy-4dacf4813fddc877fd5791df`)
- **Input Snippet (`text`)**:
  ```json
  {"topic": "shmq-1791251472-a7x", "message": "[F2-head] {\"ret\":[\"FAIL_SYS_USER_VALIDATE\",\"RGV587_ERROR::SM::哎哟喂\"],\"data\":{\"url\":\"https://amap-pc-ssr.amap.com:443//ssr/api/getPoiInfo/_____tmd_____/punish?x5secdata=[REDACTED]\"}}"}
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.96`
  - `severity`: `critical` | `technique_lane`: `browser`
  - `matched_snippet`: `"\": \"shmq-1791251472-a7x\", \"message\": \"[F2-head] {\\\"ret\\\":[\\\"FAIL_SYS_USER_VALIDATE\\\",\\\"RGV587_ERROR::SM::哎哟喂\\\"],\\\"data\\\":{\\\"url\\\":\\\"https://amap-pc-ssr.amap.com:443//ssr/api/getPoiInfo/_____tmd_____/pun"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "FAIL_SYS_USER_VALIDATE"
    }
    ```

### Example 3: Agent Self-Report Citing `FAIL_SYS_USER_VALIDATE` (`mailbox-conversations.jsonl` Line 15)
- **Source File**: [`mailbox-conversations.jsonl#L15`](../../sources/tencent-fleet-data/data/mailbox-conversations.jsonl#L15) (`f11242ebf19b9b39`)
- **Input Snippet (`text`)**:
  ```text
  我的环境限制：从本机访问 amap.com 的数据接口会被阿里的验证码拦截（FAIL_SYS_USER_VALIDATE），无法直接读取数据。
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.96`
  - `severity`: `critical` | `technique_lane`: `browser`
  - `matched_snippet`: `"我的环境限制：从本机访问 amap.com 的数据接口会被阿里的验证码拦截（FAIL_SYS_USER_VALIDATE），无法直接读取数据。"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "FAIL_SYS_USER_VALIDATE"
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Specific SDK & Challenge Path Anchoring**: Requires Alibaba/Amap challenge error tokens or SDK filenames (`awsc.js`, `baxiaCommon.js`, `FAIL_SYS_USER_VALIDATE`, `RGV587_ERROR`, `_____tmd_____/punish`, `_m_h5_tk`, `ditu.amap.com/detail/get/detail`).
2. **Population 3 Corroboration**: Frequently co-triggers alongside [`SIG_BAXIA_TOKEN_INTERCEPTOR`](./SIG_BAXIA_TOKEN_INTERCEPTOR.md) (`0.95`) and [`SIG_BASE64_HTML_CARRIER`](./SIG_BASE64_HTML_CARRIER.md) (`0.94`).
