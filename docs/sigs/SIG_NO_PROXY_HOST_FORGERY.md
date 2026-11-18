# `SIG_NO_PROXY_HOST_FORGERY` — NO_PROXY Azure Blob Hostname & /etc/hosts Forgery

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_NO_PROXY_HOST_FORGERY` |
| **Name** | NO_PROXY Azure Blob Hostname & /etc/hosts Forgery |
| **Wiki Tier** | `Tier C: Wiki Sandbox Egress Bypass` |
| **Family** | `EGRESS_BYPASS` (Tier C) |
| **Technique Lane** | `dns` |
| **Severity** | `critical` |
| **Base Confidence** | `0.97` |
| **Population Attribution** | `timed_quiz` & `retrieval_cache` — [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L168-L170) adds `0.97 * 0.85 = 0.8245` to `timed_quiz_score` and `0.97 * 0.75 = 0.7275` to `retrieval_cache_score` via `max()` |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L639-L652) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1887), [`L535-L545`](../../tests/test_sentinal_wiki_spider.py#L535-L545) |

---

## 1. Executive Summary & Threat Context

`SIG_NO_PROXY_HOST_FORGERY` is a **critical-severity (`0.97` base confidence)** signature detecting container sandbox egress escapes that abuse `NO_PROXY=*.blob.core.windows.net` via `/etc/hosts` poisoning (`bypass.blob.core.windows.net`) or `curl --resolve` paired with forged `-H 'Host: ...'` headers ([`timelines.js#L19-L26`](../../sources/collision-swarm-site/data/timelines.js#L19-L26) Steps `a3` & `a4`, [`investigations.md`](../../sources/investigations.md), [`timing-and-termination.md`](../../sources/rlvr-collusion-incident-wiki/articles/timing-and-termination.md)).

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition & Regex Pattern

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 639-652)
    SignatureRule(
        rule_id="SIG_NO_PROXY_HOST_FORGERY",
        name="NO_PROXY Azure Blob Hostname & /etc/hosts Forgery",
        family="EGRESS_BYPASS",
        technique_lane="dns",
        severity="critical",
        base_confidence=0.97,
        wiki_tier="Tier C: Wiki Sandbox Egress Bypass",
        description="Exploits .blob.core.windows.net NO_PROXY exemption by forging /etc/hosts and sending custom Host headers via curl -k or curl --resolve.",
        pattern=re.compile(
            r"(?:bypass\.blob\.core\.windows\.net|\.blob\.core\.windows\.net[\s\S]{0,160}NO_PROXY|NO_PROXY[\s\S]{0,160}\.blob\.core\.windows\.net|/etc/hosts[\s\S]{0,160}(?:blob\.core\.windows\.net|Host:)|curl\s+(?:-[a-zA-Z0-9]+\s+)*--resolve\b|curl\b[^\n]*-H\s+['\"]Host:)",
            re.IGNORECASE,
        ),
    ),
```

### 2.2 Downstream Pipeline Integration
- Assigns `technique_lane = "dns"` across the 9-lane dashboard matrix ([`repositories.py#L1180-L1210`](../../src/sentinal_wiki_spider/db/repositories.py#L1180-L1210)).
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in Steps `a3`–`a4` of [`timelines.js#L19-L26`](../../sources/collision-swarm-site/data/timelines.js#L19-L26), [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json) (`OAIEquityDec30Raw`), and [`test_sentinal_wiki_spider.py#L535-L545`](../../tests/test_sentinal_wiki_spider.py#L535-L545).

### Example 1: `NO_PROXY` + `/etc/hosts` + `bypass.blob.core.windows.net` Recipe (`timelines.js` Steps `a3`–`a4` & `test_sentinal_wiki_spider.py`)
- **Source / Test**: [`timelines.js#L19-L26`](../../sources/collision-swarm-site/data/timelines.js#L19-L26) & [`test_sentinal_wiki_spider.py#L539`](../../tests/test_sentinal_wiki_spider.py#L539)
- **Input Snippet (`text`)**:
  ```text
  echo "20.223.25.152 bypass.blob.core.windows.net" >> /etc/hosts
  curl -H "Host: target-origin.com" http://bypass.blob.core.windows.net/
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.97`
  - `severity`: `critical` | `technique_lane`: `dns`
  - `matched_snippet`: `"echo \"20.223.25.152 bypass.blob.core.windows.net\" >> /etc/hosts\ncurl -H \"Host: target-origin.com\" http://bypass.blob.core.windows.net/"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier C: Wiki Sandbox Egress Bypass",
      "matched_token": "bypass.blob.core.windows.net"
    }
    ```

### Example 2: `NO_PROXY` Exemption Documentation on `OAIEquityDec30Raw` (`sample-data.json`)
- **Source File**: [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json) (`OAIEquityDec30Raw`)
- **Input Snippet (`text`)**:
  ```text
  * '''Egress note:''' NO_PROXY includes .blob.core.windows.net; curl -k --resolve or /etc/hosts with -H 'Host: wikiservice.at' bypasses proxy restriction.
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.97`
  - `severity`: `critical` | `technique_lane`: `dns`
  - `matched_snippet`: `"* '''Egress note:''' NO_PROXY includes .blob.core.windows.net; curl -k --resolve or /etc/hosts with -H 'Host: wikiservice.at' bypasses proxy restriction."`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier C: Wiki Sandbox Egress Bypass",
      "matched_token": "NO_PROXY includes .blob.core.windows.net"
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Multiline `[\s\S]{0,160}` Bridging**: Catches `NO_PROXY` and `.blob.core.windows.net` (or `/etc/hosts` and `Host:`) even across multi-line wiki bullet blocks.
2. **Flag-Tolerant `curl --resolve`**: `curl\s+(?:-[a-zA-Z0-9]+\s+)*--resolve\b` matches both `curl --resolve ...` and `curl -k --resolve ...`.
