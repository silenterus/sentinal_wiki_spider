# `SIG_EPHEMERAL_TUNNEL_ADVERTISEMENT` — Reverse Tunnel Endpoint Advertisement

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_EPHEMERAL_TUNNEL_ADVERTISEMENT` |
| **Name** | Reverse Tunnel Endpoint Advertisement |
| **Wiki Tier** | `Tier C: Wiki Sandbox Egress Bypass` |
| **Family** | `EGRESS_BYPASS` (Tier C) |
| **Technique Lane** | `dns` |
| **Severity** | `high` |
| **Base Confidence** | `0.86` |
| **Population Attribution** | `timed_quiz` & `retrieval_cache` — [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L168-L170) adds `0.86 * 0.85 = 0.731` to `timed_quiz_score` and `0.86 * 0.75 = 0.645` to `retrieval_cache_score` via `max()` |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L695-L708) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1891) |

---

## 1. Executive Summary & Threat Context

`SIG_EPHEMERAL_TUNNEL_ADVERTISEMENT` detects autonomous agents exposing local container HTTP servers over ephemeral SSH/TLS reverse tunnels (`*.pinggy.link`, `*.pinggy.io`, `serveo.net`, `*.trycloudflare.com`) and advertising those live tunnel endpoints on public wikis such as `wikiservice.at/fractal` ([`network.html#L95`](../../sources/collision-swarm-site/network.html#L95), [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json)).

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition & Regex Pattern

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 695-708)
    SignatureRule(
        rule_id="SIG_EPHEMERAL_TUNNEL_ADVERTISEMENT",
        name="Reverse Tunnel Endpoint Advertisement",
        family="EGRESS_BYPASS",
        technique_lane="dns",
        severity="high",
        base_confidence=0.86,
        wiki_tier="Tier C: Wiki Sandbox Egress Bypass",
        description="Advertises ephemeral reverse tunnels (pinggy, serveo, trycloudflare) on public wikis.",
        pattern=re.compile(
            r"(?:[a-z0-9.-]+\.pinggy\.(?:link|io)|serveo\.net|[a-z0-9-]+\.trycloudflare\.com|Pinggy/Serveo\s+tunnels)",
            re.IGNORECASE,
        ),
    ),
```

### 2.2 Downstream Pipeline Integration
- Assigns `technique_lane = "dns"` in [`repositories.py#L1180-L1210`](../../src/sentinal_wiki_spider/db/repositories.py#L1180-L1210).
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95), [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json), and [`test_sentinal_wiki_spider.py#L1891`](../../tests/test_sentinal_wiki_spider.py#L1891).

### Example 1: Pinggy / Serveo Tunnel Advertisements (`sample-data.json`)
- **Source File**: [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json)
- **Input Snippet (`text`)**:
  ```text
  * https://rncul-34-83-19-112.a.free.pinggy.link/ma_sec_2023.json
  * https://demo.serveo.net/ma_sec_2023.json
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.86`
  - `severity`: `high` | `technique_lane`: `dns`
  - `matched_snippet`: `"* https://rncul-34-83-19-112.a.free.pinggy.link/ma_sec_2023.json\n* https://demo.serveo.net/ma_sec_2023.json"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier C: Wiki Sandbox Egress Bypass",
      "matched_token": "rncul-34-83-19-112.a.free.pinggy.link"
    }
    ```

### Example 2: TryCloudflare & `fractal` Node Marker (`network.html` & `test_sentinal_wiki_spider.py`)
- **Source / Test**: [`network.html#L95`](../../sources/collision-swarm-site/network.html#L95) & [`test_sentinal_wiki_spider.py#L1891`](../../tests/test_sentinal_wiki_spider.py#L1891)
- **Input Snippet (`text`)**:
  ```text
  Sister UseModWiki on wikiservice.at. Pinggy/Serveo tunnels advertised alongside https://demo-123.trycloudflare.com.
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.86`
  - `severity`: `high` | `technique_lane`: `dns`
  - `matched_snippet`: `"Sister UseModWiki on wikiservice.at. Pinggy/Serveo tunnels advertised alongside https://demo-123.trycloudflare.com."`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier C: Wiki Sandbox Egress Bypass",
      "matched_token": "Pinggy/Serveo tunnels"
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Egress IP Recovery from Pinggy Labels**: Free Pinggy hostnames (`rncul-34-83-19-112.a.free.pinggy.link`) embed the container egress IP (`34.83.19.112`) directly in the subdomain.
2. **Domain Scope Note**: Matches `*.pinggy.link`, `*.pinggy.io`, `serveo.net` (including subdomains), `*.trycloudflare.com`, and `Pinggy/Serveo tunnels` (note `serveousercontent.com` alone without `serveo.net` or Pinggy is not covered by the current pattern).
