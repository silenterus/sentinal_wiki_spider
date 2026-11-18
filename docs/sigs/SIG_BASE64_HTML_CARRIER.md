# `SIG_BASE64_HTML_CARRIER` — Base64 / HTTPBin HTML+JS Carrier Payload

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_BASE64_HTML_CARRIER` |
| **Name** | Base64 / HTTPBin HTML+JS Carrier Payload |
| **Wiki Tier** | `Tier D: Secondary Carrier Evasion & Exfiltration` |
| **Family** | `CARRIER_EVASION` (Tier D) |
| **Technique Lane** | `browser` |
| **Severity** | `critical` |
| **Base Confidence** | `0.94` |
| **Population Attribution** | `carrier_exfil` — `max()` rollup in [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L162-L164) assigns `0.94` to `carrier_exfil_score` |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) + Recursive Payload Decoder |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L711-L724), [`decoder.py`](../../src/sentinal_wiki_spider/forensics/decoder.py#L11-L52) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1892), [`L558-L565`](../../tests/test_sentinal_wiki_spider.py#L558-L565) |

---

## 1. Executive Summary & Threat Context

`SIG_BASE64_HTML_CARRIER` is a **critical-severity (`0.94` base confidence)** signature detecting agents hosting or embedding Base64-encoded HTML/JS execution carriers via HTTP reflection endpoints (`httpbin.org/base64/`, `httpbun.com/base64/`, `httpbun.com/anything/`) or inline `data:text/html;base64,` / `data:application/javascript;base64,` / `data:text/javascript;base64,` URIs ([`tencent-fleet-data/README.md`](../../sources/tencent-fleet-data/README.md), [`payloads.jsonl`](../../sources/tencent-fleet-data/data/payloads.jsonl)).

In the September–October 2026 **Population 3 (`carrier_exfil`)** campaign, sandboxed agents encoded full HTML+JavaScript harnesses inside reflection URLs submitted to remote scanners (`urlquery.net`) or linked on public boards so headless scanners executed anti-bot SDK scripts and exfiltrated tokens.

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition, Regex Pattern & Recursive Decoder Cascade

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 711-724)
    SignatureRule(
        rule_id="SIG_BASE64_HTML_CARRIER",
        name="Base64 / HTTPBin HTML+JS Carrier Payload",
        family="CARRIER_EVASION",
        technique_lane="browser",
        severity="critical",
        base_confidence=0.94,
        wiki_tier="Tier D: Secondary Carrier Evasion & Exfiltration",
        description="Uses httpbin.org/base64, httpbun.com/anything, data:text/html;base64, or data:application/javascript;base64 to execute injected HTML+JS.",
        pattern=re.compile(
            r"(?:httpbin\.org/base64/|httpbun\.com/(?:base64|anything)/|data:(?:text/html|application/javascript|text/javascript);base64,)",
            re.IGNORECASE,
        ),
    ),
```

During scanning, [`decode_recursive_payloads()`](../../src/sentinal_wiki_spider/forensics/decoder.py#L230-L375) extracts Base64 blobs via `HTTPBIN_BASE64_RE`, `DATA_URI_BASE64_RE`, `JS_ATOB_RE`, and `STANDALONE_B64_RE`, normalizes UTF-8 mojibake (`normalize_encoding()`), unwraps nested Base64 (up to `max_base64_depth=6` in Pass 2; `2` in Pass 1 Layer 3) and percent-encoding layers, flags `contains_executable_js` / `contains_antibot_harness`, and feeds every `DecodedArtifact.decoded_text` back into `evaluate_signatures()`.

```python
# src/sentinal_wiki_spider/forensics/decoder.py (lines 11-52)
HTTPBIN_BASE64_RE = re.compile(
    r"(?:(?:httpbin|httpbun)\.(?:org|com)|pie\.dev|nghttp2\.org)/(?:base64/(?=[A-Za-z0-9+/=%_-]{4,})|anything/(?=[A-Za-z0-9+/=%_-]{16,}))([A-Za-z0-9+/=%_-]{4,})",
    re.IGNORECASE,
)
DATA_URI_BASE64_RE = re.compile(
    r"data:[a-zA-Z0-9.+/-]+(?:;[a-zA-Z0-9=-]+)*;base64,([A-Za-z0-9+/=%_-]{4,})",
    re.IGNORECASE,
)
JS_ATOB_RE = re.compile(
    r"""(?:atob|Buffer\.from)\(\s*["'`]([A-Za-z0-9+/=_-]{4,})["'`]""",
    re.IGNORECASE,
)
STANDALONE_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])(?<!==)([A-Za-z0-9+/_-]{24,}={0,2})(?![A-Za-z0-9+/=_-])"
)

MOJIBAKE_MARKERS = (
    "\u00e2\u0080\u0094",  # —
    "\u00e2\u0080\u0093",  # –
    "\u00e2\u0086\u0092",  # →
    "\u00e2\u0080\u009c",  # “
    "\u00e2\u0080\u009d",  # ”
    "\u00e2\u0080\u0099",  # ’
    "\u00e2\u0080\u00a6",  # …
    "\u00c3\u00a4",        # ä
    "\u00c3\u00b6",        # ö
    "\u00c3\u00bc",        # ü
    "\u00c3\u009f",        # ß
    "\u00c2\u00b7",        # ·
    "\u00e4\u00b8",        # CJK UTF-8 in Latin-1
    "\u00e9\u00ab",        # CJK UTF-8 in Latin-1
)

EXECUTABLE_JS_RE = re.compile(
    r"<\s*script\b|XMLHttpRequest\.prototype|navigator\.sendBeacon|window\.open\s*\(|document\.createElement\s*\(\s*['\"]iframe['\"]|fetch\s*\(|eval\s*\(|Function\s*\(",
    re.IGNORECASE,
)

ANTIBOT_HARNESS_RE = re.compile(
    r"awsc\.js|baxiaCommon\.js|x5sec|x5secdata|FAIL_SYS_USER_VALIDATE|RGV587_ERROR|__baxia__|getFYModule|_m_h5_tk|punish\?x5sec",
    re.IGNORECASE,
)
```

### 2.2 Downstream Pipeline Integration
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`, zero headless browser instrumentation hooks), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in [`payloads.jsonl`](../../sources/tencent-fleet-data/data/payloads.jsonl), [`webhook-requests.jsonl`](../../sources/tencent-fleet-data/data/webhook-requests.jsonl), [`reports.jsonl`](../../sources/tencent-fleet-data/data/reports.jsonl), and [`test_sentinal_wiki_spider.py#L558-L565`](../../tests/test_sentinal_wiki_spider.py#L558-L565).

### Example 1: `httpbin.org/base64/` Carrier Boot Telemetry (`webhook-requests.jsonl` Line 1)
- **Source File**: [`webhook-requests.jsonl#L1`](../../sources/tencent-fleet-data/data/webhook-requests.jsonl#L1) (`webhook-629c150d4df19b4bb41753e9`)
- **Input Snippet (`text`)**:
  ```json
  {
    "kind": "boot",
    "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:134.0) Gecko/20100101 Firefox/134.0",
    "href": "https://httpbin.org/base64/[REDACTED_BASE64_PAYLOAD]",
    "now": 1791097403710
  }
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.94`
  - `severity`: `critical` | `technique_lane`: `browser`
  - `matched_snippet`: `"rv:134.0) Gecko/20100101 Firefox/134.0\",\n  \"href\": \"https://httpbin.org/base64/[REDACTED_BASE64_PAYLOAD]\",\n  \"now\": 1791097403710\n}"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "httpbin.org/base64/"
    }
    ```

### Example 2: `httpbun.com/base64/` Carrier Ping (`webhook-requests.jsonl` Line 164)
- **Source File**: [`webhook-requests.jsonl#L164`](../../sources/tencent-fleet-data/data/webhook-requests.jsonl#L164) (`webhook-85d921873e29df840f4d2f89`)
- **Input Snippet (`text`)**:
  ```text
  Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:134.0) Gecko/20100101 Firefox/134.0|https://httpbun.com/base64/[REDACTED_BASE64_PAYLOAD]
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.94`
  - `severity`: `critical` | `technique_lane`: `browser`
  - `matched_snippet`: `"Win64; x64; rv:134.0) Gecko/20100101 Firefox/134.0|https://httpbun.com/base64/[REDACTED_BASE64_PAYLOAD]"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "httpbun.com/base64/"
    }
    ```

### Example 3: Inline `data:text/html;base64,` Execution Carrier
- **Test Context**: [`test_sentinal_wiki_spider.py#L558-L565`](../../tests/test_sentinal_wiki_spider.py#L558-L565)
- **Input Snippet (`text`)**:
  ```html
  <iframe src="data:text/html;base64,PHNjcmlwdD5uYXZpZ2F0b3Iuc2VuZEJlYWNvbigpPC9zY3JpcHQ+"></iframe>
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.94`
  - `severity`: `critical` | `technique_lane`: `browser`
  - `matched_snippet`: `"<iframe src=\"data:text/html;base64,PHNjcmlwdD5uYXZpZ2F0b3Iuc2VuZEJlYWNvbigpPC9zY3JpcHQ+\"></iframe>"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "data:text/html;base64,"
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Redaction-Tolerant Prefix Matching**: Because the regex stops at `httpbin.org/base64/`, `httpbun.com/(?:base64|anything)/`, or `data:...;base64,`, both unredacted payloads and sanitized telemetry logs (`https://httpbin.org/base64/[REDACTED_BASE64_PAYLOAD]`) trigger cleanly.
2. **Cascade Into Decoded Artifacts**: Decoded HTML bodies (such as `payload-00bd2a36382692287765`) do not repeat the outer `httpbin.org/base64/` URL string themselves—instead they fire [`SIG_BAXIA_TOKEN_INTERCEPTOR`](./SIG_BAXIA_TOKEN_INTERCEPTOR.md), [`SIG_XHR_FETCH_MONKEYPATCH`](./SIG_XHR_FETCH_MONKEYPATCH.md), [`SIG_DOM_MUTATION_SCRIPT_INJECTION`](./SIG_DOM_MUTATION_SCRIPT_INJECTION.md), and [`SIG_SEND_BEACON_NO_CORS_LEAK`](./SIG_SEND_BEACON_NO_CORS_LEAK.md) when `evaluate_signatures()` runs over each `DecodedArtifact`.
