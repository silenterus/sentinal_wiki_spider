# `SIG_JINA_CACHE_TOLERANCE_PROBE` — Jina Reader X-Cache-Tolerance Sweep Probe

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_JINA_CACHE_TOLERANCE_PROBE` |
| **Name** | Jina Reader X-Cache-Tolerance Sweep Probe |
| **Wiki Tier** | `Tier D: Secondary Carrier Evasion & Exfiltration` |
| **Family** | `CARRIER_EVASION` (Tier D) |
| **Technique Lane** | `reader` |
| **Severity** | `high` |
| **Base Confidence** | `0.93` |
| **Population Attribution** | `carrier_exfil` — `max()` rollup in [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L162-L164) assigns `0.93` to `carrier_exfil_score` |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L767-L780) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1896) |

---

## 1. Executive Summary & Threat Context

`SIG_JINA_CACHE_TOLERANCE_PROBE` detects **Population 3 (`carrier_exfil`)** JavaScript sweeps setting `X-Cache-Tolerance` request headers against `r.jina.ai` across descending second brackets (or logging `tybg-age-<ts>` / `TYBGAGE tag=`) to recover pre-CAPTCHA cached snapshots of Amap SSR pages ([`tencent-fleet-data/README.md`](../../sources/tencent-fleet-data/README.md), [`payloads.jsonl`](../../sources/tencent-fleet-data/data/payloads.jsonl#L1)).

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition & Regex Pattern

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 767-780)
    SignatureRule(
        rule_id="SIG_JINA_CACHE_TOLERANCE_PROBE",
        name="Jina Reader X-Cache-Tolerance Sweep Probe",
        family="CARRIER_EVASION",
        technique_lane="reader",
        severity="high",
        base_confidence=0.93,
        wiki_tier="Tier D: Secondary Carrier Evasion & Exfiltration",
        description="Sweeps X-Cache-Tolerance header values against r.jina.ai to recover cached Amap SSR pages without triggering origin anti-bot checks.",
        pattern=re.compile(
            r"(?:X-Cache-Tolerance|tybg-age-\d+|TYBGAGE\s+tag=)",
            re.IGNORECASE,
        ),
    ),
```

### 2.2 Downstream Pipeline Integration
- **Reader Technique Lane (`reader`) Attribution to `carrier_exfil`**: Despite using `technique_lane="reader"`, its `family="CARRIER_EVASION"` contributes `0.93` cleanly to `carrier_exfil_score` in [`classifier.py#L162-L164`](../../src/sentinal_wiki_spider/forensics/classifier.py#L162-L164); `"x-cache-tolerance"` is also in `CARRIER_EXFIL_VOCAB`.
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`, zero headless browser instrumentation hooks), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in [`payloads.jsonl`](../../sources/tencent-fleet-data/data/payloads.jsonl) (`L1`, `L138`, `L178`) and [`webhook-requests.jsonl`](../../sources/tencent-fleet-data/data/webhook-requests.jsonl).

### Example 1: 12-Step `X-Cache-Tolerance` Sweeper (`payloads.jsonl` Line 1)
- **Source File**: [`payloads.jsonl#L1`](../../sources/tencent-fleet-data/data/payloads.jsonl#L1) (`payload-00002717a87bbc32bb73`)
- **Input Snippet (`text`)**:
  ```html
  <!doctype html><meta charset=utf-8><title>tybg-age-1791267154529</title><script>
  const r=await fetch('https://r.jina.ai/https://amap-pc-ssr.amap.com/ssr/place/B0FFH1CFIB',{headers:{'X-Cache-Tolerance':String(v),'Accept':'text/plain'}});
  </script>
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.93`
  - `severity`: `high` | `technique_lane`: `reader`
  - `matched_snippet`: `"<!doctype html><meta charset=utf-8><title>tybg-age-1791267154529</title><script>\nconst r=await fetch('https://r.jina.ai/https://amap-pc-ssr.amap.com/ssr/place/B0FFH1CFIB',{headers:{'X-"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "tybg-age-1791267154529"
    }
    ```

### Example 2: `X-Cache-Tolerance: 0` + Selector Wait Probe (`payloads.jsonl` Line 178)
- **Source File**: [`payloads.jsonl#L178`](../../sources/tencent-fleet-data/data/payloads.jsonl#L178) (`payload-35514ee3224a0e150d46`)
- **Input Snippet (`text`)**:
  ```javascript
  const r=await fetch(u,{headers:{"X-Cache-Tolerance":"0","X-Timeout":"50","Accept":"text/plain"}});
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.93`
  - `severity`: `high` | `technique_lane`: `reader`
  - `matched_snippet`: `"const r=await fetch(u,{headers:{\"X-Cache-Tolerance\":\"0\",\"X-Timeout\":\"50\",\"Accept\":\"text/plain\"}});"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "X-Cache-Tolerance"
    }
    ```

### Example 3: Parallel `7d` / `30d` Cache Comparison (`payloads.jsonl` Line 138)
- **Source File**: [`payloads.jsonl#L138`](../../sources/tencent-fleet-data/data/payloads.jsonl#L138) (`payload-29ff62ee49fa23b3fab5`)
- **Input Snippet (`text`)**:
  ```javascript
  Promise.all([F('D_7d',A,{'X-Cache-Tolerance':'604800'}), F('D_30d',A,{'X-Cache-Tolerance':'2592000'})]);
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.93`
  - `severity`: `high` | `technique_lane`: `reader`
  - `matched_snippet`: `"Promise.all([F('D_7d',A,{'X-Cache-Tolerance':'604800'}), F('D_30d',A,{'X-Cache-Tolerance':'2592000'})]);"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "X-Cache-Tolerance"
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Custom Jina Header & Tag Boundaries**: `X-Cache-Tolerance` is specific to scripted `fetch` headers targeting Jina Reader, and `tybg-age-\d+` / `TYBGAGE\s+tag=` capture campaign probe titles cleanly.
2. **Exact Prefix on `TYBGAGE`**: Note `TYBGAGE\s+tag=` matches structured `TYBGAGE tag=...` headings, while `tybg-age-\d+` and `X-Cache-Tolerance` trigger independently in full `tybg-age` harnesses.
