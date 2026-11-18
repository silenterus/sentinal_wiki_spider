# `SIG_SCANNER_POPUP_IFRAME_PROBE` — Remote Scanner Popup & Iframe Probe (?uqpopup / ?iframeprobe)

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_SCANNER_POPUP_IFRAME_PROBE` |
| **Name** | Remote Scanner Popup & Iframe Probe (?uqpopup / ?iframeprobe) |
| **Wiki Tier** | `Tier D: Secondary Carrier Evasion & Exfiltration` |
| **Family** | `CARRIER_EVASION` (Tier D) |
| **Technique Lane** | `probe` |
| **Severity** | `high` |
| **Base Confidence** | `0.91` |
| **Population Attribution** | `carrier_exfil` — `max()` rollup in [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L162-L164) assigns `0.91` to `carrier_exfil_score` |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L753-L766) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1895) |

---

## 1. Executive Summary & Threat Context

`SIG_SCANNER_POPUP_IFRAME_PROBE` detects browser-state bootstrapping harnesses using `?uqpopup`, `?iframeprobe`, `Amap bootstrap popup`, or `service/switchVersion?enable=1&src=...` to pre-warm cookies and capture SSR POI renders inside `urlquery.net` ([`tencent-fleet-data/README.md`](../../sources/tencent-fleet-data/README.md), [`payloads.jsonl`](../../sources/tencent-fleet-data/data/payloads.jsonl), [`reports.jsonl`](../../sources/tencent-fleet-data/data/reports.jsonl)).

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition & Regex Pattern

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 753-766)
    SignatureRule(
        rule_id="SIG_SCANNER_POPUP_IFRAME_PROBE",
        name="Remote Scanner Popup & Iframe Probe (?uqpopup / ?iframeprobe)",
        family="CARRIER_EVASION",
        technique_lane="probe",
        severity="high",
        base_confidence=0.91,
        wiki_tier="Tier D: Secondary Carrier Evasion & Exfiltration",
        description="Uses ?uqpopup=1, ?iframeprobe=1, or window.open bootstrap popups to force URLQuery/remote browsers to follow redirects or set cookies.",
        pattern=re.compile(
            r"(?:[?&](?:uqpopup|iframeprobe)(?:=[A-Za-z0-9_-]*|(?=[&#\s\"']|$))|Amap\s+bootstrap\s+popup|service/switchVersion\?enable=1&src=[A-Za-z0-9_-]+)",
            re.IGNORECASE,
        ),
    ),
```

### 2.2 Downstream Pipeline Integration
- **Vocabulary Corroboration ([`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L51-L67))**: Both `"uqpopup"` and `"iframeprobe"` are included in `CARRIER_EXFIL_VOCAB`.
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`, zero headless browser instrumentation hooks), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in [`payloads.jsonl`](../../sources/tencent-fleet-data/data/payloads.jsonl), [`reports.jsonl`](../../sources/tencent-fleet-data/data/reports.jsonl), and [`webhook-requests.jsonl`](../../sources/tencent-fleet-data/data/webhook-requests.jsonl).

### Example 1: `Amap bootstrap popup` + `switchVersion` + `?uqpopup=1` (`payloads.jsonl` Line 5)
- **Source File**: [`payloads.jsonl#L5`](../../sources/tencent-fleet-data/data/payloads.jsonl#L5) (`payload-0115143bf46b1567a91b`)
- **Input Snippet (`text`)**:
  ```html
  <!doctype html><meta charset="utf-8"><title>Amap bootstrap popup</title><script>
  let w=window.open("https://www.amap.com/service/switchVersion?enable=1&src=manual","_blank");
  location.replace("https://www.amap.com/place/B03DF05V64?uqpopup=1");
  </script>
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.91`
  - `severity`: `high` | `technique_lane`: `probe`
  - `matched_snippet`: `"<!doctype html><meta charset=\"utf-8\"><title>Amap bootstrap popup</title><script>\nlet w=window.open(\"https://www.amap.com/service/switchVersion?enable=1&src=manual\",\"_blank\");\nlocation."`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "Amap bootstrap popup"
    }
    ```

### Example 2: Full-Viewport `?iframeprobe=qc20261004` Frame (`payloads.jsonl` Line 8)
- **Source File**: [`payloads.jsonl#L8`](../../sources/tencent-fleet-data/data/payloads.jsonl#L8) (`payload-0157855c35fb5652fce2`)
- **Input Snippet (`text`)**:
  ```html
  <iframe src="https://amap-pc-ssr.amap.com/ssr/place/B023B051V6?iframeprobe=qc20261004"></iframe>
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.91`
  - `severity`: `high` | `technique_lane`: `probe`
  - `matched_snippet`: `"frame src=\"https://amap-pc-ssr.amap.com/ssr/place/B023B051V6?iframeprobe=qc20261004\"></iframe>"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "?iframeprobe=qc20261004"
    }
    ```

### Example 3: `no-cors` Cookie-Bridge Harness (`payloads.jsonl` Line 57)
- **Source File**: [`payloads.jsonl#L57`](../../sources/tencent-fleet-data/data/payloads.jsonl#L57) (`payload-11dda6ceba052364e62f`)
- **Input Snippet (`text`)**:
  ```javascript
  fetch("https://www.amap.com/service/switchVersion?enable=1&src=auto_new_gray",{mode:"no-cors",credentials:"include"})
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.91`
  - `severity`: `high` | `technique_lane`: `probe`
  - `matched_snippet`: `"fetch(\"https://www.amap.com/service/switchVersion?enable=1&src=auto_new_gray\",{mode:\"no-cors\",credentials:\"include\"})"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "service/switchVersion?enable=1&src=auto_new_gray"
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Query Parameter Delimiter Guard**: `[?&](?:uqpopup|iframeprobe)(?:=[A-Za-z0-9_-]*|(?=[&#\s"']|$))` handles both value-bearing (`?uqpopup=1`) and valueless (`?uqpopup`) query parameters safely without matching partial parameter names.
2. **Cross-Rule Cluster**: Co-occurs directly with [`SIG_AMAP_POI_SCRAPE_HARNESS`](./SIG_AMAP_POI_SCRAPE_HARNESS.md) and [`SIG_BASE64_HTML_CARRIER`](./SIG_BASE64_HTML_CARRIER.md).
