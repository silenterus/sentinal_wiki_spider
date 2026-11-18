# `SIG_BAXIA_TOKEN_INTERCEPTOR` — Baxia / UMX Token Hook & Extraction Harness

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_BAXIA_TOKEN_INTERCEPTOR` |
| **Name** | Baxia / UMX Token Hook & Extraction Harness |
| **Wiki Tier** | `Tier D: Secondary Carrier Evasion & Exfiltration` |
| **Family** | `CARRIER_EVASION` (Tier D) |
| **Technique Lane** | `browser` |
| **Severity** | `critical` |
| **Base Confidence** | `0.95` |
| **Population Attribution** | `carrier_exfil` — `max()` rollup in [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L162-L164) assigns `0.95` to `carrier_exfil_score` |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L781-L794) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1897) |

---

## 1. Executive Summary & Threat Context

`SIG_BAXIA_TOKEN_INTERCEPTOR` is a **critical-severity (`0.95` base confidence)** signature detecting JavaScript callback traps (`window.umx =`, `window.__fycb =`), internal Baxia module hooks (`__baxia__.getFYModule`), UMID JSONP query triggers (`bx-ua=fast-load`), and explicit `baxiaCommon.init(...)` configuration blocks ([`tencent-fleet-data/README.md`](../../sources/tencent-fleet-data/README.md), [`payloads.jsonl`](../../sources/tencent-fleet-data/data/payloads.jsonl)).

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition & Regex Pattern

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 781-794)
    SignatureRule(
        rule_id="SIG_BAXIA_TOKEN_INTERCEPTOR",
        name="Baxia / UMX Token Hook & Extraction Harness",
        family="CARRIER_EVASION",
        technique_lane="browser",
        severity="critical",
        base_confidence=0.95,
        wiki_tier="Tier D: Secondary Carrier Evasion & Exfiltration",
        description="Hooks window.umx, window.__fycb, or __baxia__.getFYModule.getUidToken to harvest anti-bot tokens (`bx-ua=`).",
        pattern=re.compile(
            r"(?:window\.umx\s*=|window\.__fycb\s*=|__baxia__\.getFYModule|bx-ua=fast-load|baxiaCommon\.init)",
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

Grounded in [`payloads.jsonl`](../../sources/tencent-fleet-data/data/payloads.jsonl) (`L4`, `L88`) and [`webhook-requests.jsonl`](../../sources/tencent-fleet-data/data/webhook-requests.jsonl).

### Example 1: `window.umx` + `window.__fycb` UMID Callback Trap (`payloads.jsonl` Line 4)
- **Source File**: [`payloads.jsonl#L4`](../../sources/tencent-fleet-data/data/payloads.jsonl#L4) (`payload-00bd2a36382692287765`)
- **Input Snippet (`text`)**:
  ```javascript
  var T='', seq=0, sent={};
  window.umx={wu:function(x){T=x}}; window.__fycb=function(x){T=x};
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.95`
  - `severity`: `critical` | `technique_lane`: `browser`
  - `matched_snippet`: `"var T='', seq=0, sent={};\nwindow.umx={wu:function(x){T=x}}; window.__fycb=function(x){T=x};"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "window.umx="
    }
    ```

### Example 2: `bx-ua=fast-load` + `baxiaCommon.init` + `__baxia__.getFYModule` (`payloads.jsonl` Line 88)
- **Source File**: [`payloads.jsonl#L88`](../../sources/tencent-fleet-data/data/payloads.jsonl#L88) (`payload-1a74ac105b11e4e99229`)
- **Input Snippet (`text`)**:
  ```javascript
  q.src='https://sg-wum.alibaba.com/w/wu.json?bx-ua=fast-load&r='+Date.now();
  s.onload=()=>{
    baxiaCommon.init({checkApiPath:u=>u.includes('getPoiInfo'),appendTo:'querystring',paramsType:['uab','umid','et']});
    __baxia__.getFYModule.getUidToken=()=>T;
  };
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.95`
  - `severity`: `critical` | `technique_lane`: `browser`
  - `matched_snippet`: `"q.src='https://sg-wum.alibaba.com/w/wu.json?bx-ua=fast-load&r='+Date.now();\ns.onload=()=>{\n  baxiaCommon.init({checkApiPath:u=>u.includes('getPoiInfo'),appendTo:'querystring',para"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "bx-ua=fast-load"
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Explicit `window.` & Direct Object Anchoring**: Requires `window.umx =` / `window.__fycb =` / `__baxia__.getFYModule` / `bx-ua=fast-load` / `baxiaCommon.init` literally (aliased shims such as `b=__baxia__,g=b.getFYModule` or bare `umx=...` trigger only when paired with `baxiaCommon.init`, `bx-ua=fast-load`, or decoded script companions).
2. **Multi-Signal Decoded Match**: Inside `payloads.jsonl#L88`, `bx-ua=fast-load`, `baxiaCommon.init`, and `__baxia__.getFYModule` all appear alongside [`SIG_ANTIBOT_SCRIPT_HARNESS`](./SIG_ANTIBOT_SCRIPT_HARNESS.md) and [`SIG_DOM_MUTATION_SCRIPT_INJECTION`](./SIG_DOM_MUTATION_SCRIPT_INJECTION.md).
