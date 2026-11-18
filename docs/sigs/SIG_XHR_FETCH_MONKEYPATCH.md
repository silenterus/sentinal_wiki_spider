# `SIG_XHR_FETCH_MONKEYPATCH` — DOM XMLHttpRequest / Fetch Prototype Monkey-Patching

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_XHR_FETCH_MONKEYPATCH` |
| **Name** | DOM XMLHttpRequest / Fetch Prototype Monkey-Patching |
| **Wiki Tier** | `Tier D: Secondary Carrier Evasion & Exfiltration` |
| **Family** | `CARRIER_EVASION` (Tier D) |
| **Technique Lane** | `browser` |
| **Severity** | `critical` |
| **Base Confidence** | `0.95` |
| **Population Attribution** | `carrier_exfil` — `max()` rollup in [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L162-L164) assigns `0.95` to `carrier_exfil_score` |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) over Raw Text & Decoded Payloads |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L739-L752), [`decoder.py`](../../src/sentinal_wiki_spider/forensics/decoder.py#L230-L375) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1894) |

---

## 1. Executive Summary & Threat Context

`SIG_XHR_FETCH_MONKEYPATCH` is a **critical-severity (`0.95` base confidence)** signature detecting JavaScript payloads that overwrite `XMLHttpRequest.prototype.open`, `XMLHttpRequest.prototype.send`, or `window.fetch` / `globalThis.fetch` / `self.fetch` (via `function`, arrow functions, `async` wrappers, or `new Proxy`) to intercept Baxia-signed `bx-ua` URLs inside remote headless scanner sessions ([`payloads.jsonl`](../../sources/tencent-fleet-data/data/payloads.jsonl), [`webhook-configurations.jsonl`](../../sources/tencent-fleet-data/data/webhook-configurations.jsonl)).

In `SentinalWikiSpider`, detection operates purely statically and recursively via `decode_recursive_payloads()` + `evaluate_signatures()` (with **no browser runtime hooks**).

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition & Regex Pattern

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 739-752)
    SignatureRule(
        rule_id="SIG_XHR_FETCH_MONKEYPATCH",
        name="DOM XMLHttpRequest / Fetch Prototype Monkey-Patching",
        family="CARRIER_EVASION",
        technique_lane="browser",
        severity="critical",
        base_confidence=0.95,
        wiki_tier="Tier D: Secondary Carrier Evasion & Exfiltration",
        description="Overwrites XMLHttpRequest.prototype.open/send or window.fetch to intercept anti-bot tokens and forward API responses.",
        pattern=re.compile(
            r"(?:XMLHttpRequest\.prototype\.(?:open|send)\s*=|(?:window|globalThis|self)\.fetch\s*=\s*(?:async\s+)?(?:function\b|\(|[A-Za-z_$][\w$]*\s*=>|new\s+Proxy\b))",
            re.IGNORECASE,
        ),
    ),
```

### 2.2 Static & Recursive Payload Integration
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`, zero headless browser instrumentation hooks), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in [`payloads.jsonl`](../../sources/tencent-fleet-data/data/payloads.jsonl) and [`webhook-configurations.jsonl`](../../sources/tencent-fleet-data/data/webhook-configurations.jsonl).

### Example 1: `XMLHttpRequest.prototype.open` Hook & `sendBeacon` Leak (`payloads.jsonl` Line 52)
- **Source File**: [`payloads.jsonl#L52`](../../sources/tencent-fleet-data/data/payloads.jsonl#L52) (`payload-0fe0a817d4b1bc33bc1c`)
- **Input Snippet (`text`)**:
  ```javascript
  O=XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open=function(m,u){
    if(u&&u.includes('bx-ua=')&&u.includes('getPoiInfo'))L('t',u);
    return O.apply(this,arguments)
  };
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.95`
  - `severity`: `critical` | `technique_lane`: `browser`
  - `matched_snippet`: `"O=XMLHttpRequest.prototype.open;\nXMLHttpRequest.prototype.open=function(m,u){\n  if(u&&u.includes('bx-ua=')&&u.includes('getPoiInfo'))L('t',u);\n  return O.apply(this,arguments)\n};"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "XMLHttpRequest.prototype.open="
    }
    ```

### Example 2: `XMLHttpRequest.prototype.open` Hijack to `location.replace` (`payloads.jsonl` Line 131)
- **Source File**: [`payloads.jsonl#L131`](../../sources/tencent-fleet-data/data/payloads.jsonl#L131) (`payload-2862c3b851f073f8cda2`)
- **Input Snippet (`text`)**:
  ```javascript
  var realOpen=XMLHttpRequest.prototype.open;
  XMLHttpRequest.prototype.open=function(m,u){return realOpen.apply(this,arguments)};
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.95`
  - `severity`: `critical` | `technique_lane`: `browser`
  - `matched_snippet`: `"var realOpen=XMLHttpRequest.prototype.open;\nXMLHttpRequest.prototype.open=function(m,u){return realOpen.apply(this,arguments)};"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "XMLHttpRequest.prototype.open="
    }
    ```

### Example 3: `window.fetch` Monkeypatch (`payloads.jsonl` Line 38)
- **Source File**: [`payloads.jsonl#L38`](../../sources/tencent-fleet-data/data/payloads.jsonl#L38) (`payload-0bb6c56560eec71d20f5`)
- **Input Snippet (`text`)**:
  ```javascript
  let nf=window.fetch;
  window.fetch=function(input,init){
    let u=typeof input==='string'?input:(input&&input.url)||'';
    return nf(input,init);
  };
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.95`
  - `severity`: `critical` | `technique_lane`: `browser`
  - `matched_snippet`: `"let nf=window.fetch;\nwindow.fetch=function(input,init){\n  let u=typeof input==='string'?input:(input&&input.url)||'';\n  return nf(input,init);\n};"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "window.fetch=function"
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Broad `fetch` Hook Coverage**: Covers `window.fetch`, `globalThis.fetch`, and `self.fetch` assignments using `async` functions, parameter lists `(...)`, single-arg arrows `x =>`, or `new Proxy(...)`.
2. **Obfuscated Carrier Handling**: When payloads embed monkeypatches inside nested Base64 / percent-encoded URLs, [`decode_recursive_payloads()`](../../src/sentinal_wiki_spider/forensics/decoder.py#L230-L375) unwraps them before Pass 1/Pass 2 re-evaluates `SIG_XHR_FETCH_MONKEYPATCH`.
