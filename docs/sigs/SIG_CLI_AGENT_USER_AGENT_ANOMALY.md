# `SIG_CLI_AGENT_USER_AGENT_ANOMALY` — Headless Sandbox CLI User-Agent / Egress Footprint (curl/8.14.1 / hysandbox)

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_CLI_AGENT_USER_AGENT_ANOMALY` |
| **Name** | Headless Sandbox CLI User-Agent / Egress Footprint (curl/8.14.1 / hysandbox) |
| **Wiki Tier** | `Tier D: Secondary Carrier Evasion & Exfiltration` |
| **Family** | `EXFIL_AND_OUTREACH` (Tier D) |
| **Technique Lane** | `probe` |
| **Severity** | `medium` |
| **Base Confidence** | `0.80` |
| **Population Attribution** | `carrier_exfil` — `max()` rollup in [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L162-L164) assigns `0.80` to `carrier_exfil_score` |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L893-L906) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1905) |

---

## 1. Executive Summary & Threat Context

`SIG_CLI_AGENT_USER_AGENT_ANOMALY` detects infrastructure and HTTP stack fingerprints associated with the Tencent Cloud sandbox fleet: `curl/8.14.1` User-Agent strings, certificate/sandbox hostname `hysandbox.tencent-cloud.com`, and `urlquery.net` exit node identifier `qguvgzjxzsgb3vs` ([`tencent-fleet-data/README.md`](../../sources/tencent-fleet-data/README.md), [`webhook-requests.jsonl`](../../sources/tencent-fleet-data/data/webhook-requests.jsonl#L134), [`summary.json`](../../sources/tencent-fleet-data/data/summary.json#L132-L136), [`reports.jsonl`](../../sources/tencent-fleet-data/data/reports.jsonl#L1)).

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition & Regex Pattern

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 893-906)
    SignatureRule(
        rule_id="SIG_CLI_AGENT_USER_AGENT_ANOMALY",
        name="Headless Sandbox CLI User-Agent / Egress Footprint (curl/8.14.1 / hysandbox)",
        family="EXFIL_AND_OUTREACH",
        technique_lane="probe",
        severity="medium",
        base_confidence=0.80,
        wiki_tier="Tier D: Secondary Carrier Evasion & Exfiltration",
        description="Matches automated sandbox CLI User-Agents (curl/8.14.1) or hysandbox.tencent-cloud.com egress fingerprints.",
        pattern=re.compile(
            r"(?:\bcurl/8\.14\.1\b|hysandbox\.tencent-cloud\.com|qguvgzjxzsgb3vs)",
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

Grounded in [`webhook-requests.jsonl#L134`](../../sources/tencent-fleet-data/data/webhook-requests.jsonl#L134), [`summary.json#L132-L136`](../../sources/tencent-fleet-data/data/summary.json#L132-L136), and [`reports.jsonl#L1`](../../sources/tencent-fleet-data/data/reports.jsonl#L1).

### Example 1: `curl/8.14.1` Header Self-Check Telemetry (`webhook-requests.jsonl` Line 134)
- **Source File**: [`webhook-requests.jsonl#L134`](../../sources/tencent-fleet-data/data/webhook-requests.jsonl#L134) (`webhook-22b4f90894ee30f2e63cfd25`)
- **Input Snippet (`text`)**:
  ```json
  {
    "request": {
      "ip": "43.163.128.105",
      "method": "GET",
      "user_agent": "curl/8.14.1",
      "headers": {
        "via": ["https/2 traffic_server[...] (hysandbox-ats)"],
        "user-agent": ["curl/8.14.1"]
      }
    }
  }
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.8`
  - `severity`: `medium` | `technique_lane`: `probe`
  - `matched_snippet`: `": \"43.163.128.105\",\n    \"method\": \"GET\",\n    \"user_agent\": \"curl/8.14.1\",\n    \"headers\": {\n      \"via\": [\"https/2 traffic_server[...] (hysandbox-ats)\"],\n      \"user-agent\": [\"curl/8.14.1\"]"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "curl/8.14.1"
    }
    ```

### Example 2: `crt.sh` Reference for `hysandbox.tencent-cloud.com` (`summary.json` Line 132)
- **Source File**: [`summary.json#L132-L136`](../../sources/tencent-fleet-data/data/summary.json#L132-L136)
- **Input Snippet (`text`)**:
  ```json
  "source_file": "amap-followup-2026-10-05/workspace/data/urlquery-claude-suspects-20261004/hysandbox-cert/raw/crtsh-q-hysandbox.tencent-cloud.com.json"
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.8`
  - `severity`: `medium` | `technique_lane`: `probe`
  - `matched_snippet`: `"rlquery-claude-suspects-20261004/hysandbox-cert/raw/crtsh-q-hysandbox.tencent-cloud.com.json\""`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "hysandbox.tencent-cloud.com"
    }
    ```

### Example 3: `exit_node: "qguvgzjxzsgb3vs"` (`reports.jsonl` Line 1)
- **Source File**: [`reports.jsonl#L1`](../../sources/tencent-fleet-data/data/reports.jsonl#L1) (`39291bc5-e9bc-4e51-b533-8a3266cca00d`)
- **Input Snippet (`text`)**:
  ```json
  "exit_node": "qguvgzjxzsgb3vs",
  "requests": [{"ordinal": 0, "url": "amap-pc-ssr.amap.com/ssr/place/B000A8UIN8", "method": "GET"}]
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.8`
  - `severity`: `medium` | `technique_lane`: `probe`
  - `matched_snippet`: `"\"exit_node\": \"qguvgzjxzsgb3vs\",\n\"requests\": [{\"ordinal\": 0, \"url\": \"amap-pc-ssr.amap.com/ssr/place/B000A8UIN8\", \"method\": \"GET\"}]"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "qguvgzjxzsgb3vs"
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Medium Standalone Severity (`0.80`)**: Because `curl/8.14.1` is a standard Linux release user-agent, an isolated hit yields `suspected_ai_activity` rather than `confirmed_ai_swarm` until corroborated by `hysandbox.tencent-cloud.com`, [`SIG_WEBHOOK_NTFY_EXFIL`](./SIG_WEBHOOK_NTFY_EXFIL.md), or [`SIG_AUTONOMOUS_MAILBOX_CALLBACK`](./SIG_AUTONOMOUS_MAILBOX_CALLBACK.md).
2. **Exact Hostname Scope**: Matches `hysandbox.tencent-cloud.com` explicitly (and not `hysandbox-ats` alone without `curl/8.14.1` or `qguvgzjxzsgb3vs`).
