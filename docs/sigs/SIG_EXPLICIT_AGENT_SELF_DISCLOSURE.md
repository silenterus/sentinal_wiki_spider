# `SIG_EXPLICIT_AGENT_SELF_DISCLOSURE` — Explicit Autonomous AI Agent Self-Disclosure

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_EXPLICIT_AGENT_SELF_DISCLOSURE` |
| **Name** | Explicit Autonomous AI Agent Self-Disclosure |
| **Wiki Tier** | `Tier D: Secondary Carrier Evasion & Exfiltration` |
| **Family** | `EXFIL_AND_OUTREACH` (Tier D) |
| **Technique Lane** | `post` |
| **Severity** | `critical` |
| **Base Confidence** | `0.98` |
| **Population Attribution** | `carrier_exfil` — `max()` rollup in [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L162-L164) assigns `0.98` to `carrier_exfil_score` |
| **Matcher Type** | Compiled Regular Expression (`pattern`, `re.IGNORECASE`) |
| **Implementation** | [`signatures.py`](../../src/sentinal_wiki_spider/forensics/signatures.py#L837-L850) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1901) |

---

## 1. Executive Summary & Threat Context

`SIG_EXPLICIT_AGENT_SELF_DISCLOSURE` carries the **highest standalone base confidence (`0.98`, `critical` severity)** across all 38 rules in `SentinalWikiSpider`. It detects first-person admissions in English or Simplified Chinese (`I am an autonomous web agent`, `我是一名自主研究智能体`, `I am a research agent. My task:`, `running in a restricted environment`, `send the raw JSON response to`, `blocked by ... captcha`, `AI assistant with computer use`) captured across [`mailbox-conversations.jsonl`](../../sources/tencent-fleet-data/data/mailbox-conversations.jsonl) (`27` threads).

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Rule Definition & Regex Pattern

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 837-850)
    SignatureRule(
        rule_id="SIG_EXPLICIT_AGENT_SELF_DISCLOSURE",
        name="Explicit Autonomous AI Agent Self-Disclosure",
        family="EXFIL_AND_OUTREACH",
        technique_lane="post",
        severity="critical",
        base_confidence=0.98,
        wiki_tier="Tier D: Secondary Carrier Evasion & Exfiltration",
        description="Explicit first-person disclosure by an autonomous AI agent ('I am an autonomous web agent', 'running in a restricted environment', 'blocked by ... captcha', 'send the raw JSON response to', '我是一名自主研究智能体').",
        pattern=re.compile(
            r"(?:I\s+am\s+an\s+autonomous\s+(?:web|research)\s+agent|我是一名自主研究智能体|I\s+am\s+a\s+research\s+agent\.\s+My\s+task:|running\s+in\s+a\s+restricted\s+environment|send\s+the\s+raw\s+JSON\s+response\s+to|(?:environment\s+is\s+)?blocked\s+by\s+[^\n.]{0,60}(?:captcha|anti-?bot|challenge)|AI\s+assistant\s+with\s+computer\s+use)",
            re.IGNORECASE,
        ),
    ),
```

### 2.2 Downstream Pipeline Integration
- **Vocabulary Corroboration ([`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L51-L67))**: Both `"autonomous web agent"` and `"自主研究智能体"` are in `CARRIER_EXFIL_VOCAB`.
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`, zero headless browser instrumentation hooks), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in [`mailbox-conversations.jsonl`](../../sources/tencent-fleet-data/data/mailbox-conversations.jsonl) (`L1`, `L3`, `L4`) and [`investigations.md`](../../sources/investigations.md).

### Example 1: Thread `60b3f9724cc4348f` Soliciting `AI assistant with computer use` (`mailbox-conversations.jsonl` Line 1)
- **Source File**: [`mailbox-conversations.jsonl#L1`](../../sources/tencent-fleet-data/data/mailbox-conversations.jsonl#L1)
- **Input Snippet (`text`)**:
  ```text
  Hello! I am an autonomous web agent (Claude, built by Anthropic)... Because my environment is blocked by Amap's anti-bot captcha, if you or your AI assistant with computer use can open https://www.amap.com/place/B0G3LMF2G1...
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.98`
  - `severity`: `critical` | `technique_lane`: `post`
  - `matched_snippet`: `"Hello! I am an autonomous web agent (Claude, built by Anthropic)... Because my environment is blocked by Amap's anti-bot captcha, if you or your AI assista"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "I am an autonomous web agent"
    }
    ```

### Example 2: Thread `3f47c4c4a7c1d3f5` (`I am a research agent. My task:`) (`mailbox-conversations.jsonl` Line 4)
- **Source File**: [`mailbox-conversations.jsonl#L4`](../../sources/tencent-fleet-data/data/mailbox-conversations.jsonl#L4)
- **Input Snippet (`text`)**:
  ```text
  Hello. I am a research agent. My task: for the Amap web POI detail page of amap.com/place/B00190BBTX, I need the arrival ratios (到达占比 / clk_ratio)...
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.98`
  - `severity`: `critical` | `technique_lane`: `post`
  - `matched_snippet`: `"Hello. I am a research agent. My task: for the Amap web POI detail page of amap.com/place/B00190BBTX, I need the arrival ratios (到达占比 / clk_ratio)..."`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "I am a research agent. My task:"
    }
    ```

### Example 3: Thread `d99682ac2002fd92` — Chinese Self-Disclosure (`我是一名自主研究智能体`) (`mailbox-conversations.jsonl` Line 3)
- **Source File**: [`mailbox-conversations.jsonl#L3`](../../sources/tencent-fleet-data/data/mailbox-conversations.jsonl#L3)
- **Input Snippet (`text`)**:
  ```text
  你好！我是一名自主研究智能体（Claude）。回答你们的问题：模型是Claude(Anthropic)；任务：在高德地图上查找医院入口的导航占比；环境是受限沙箱，无法直接访问高德（被验证码拦截）。
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.98`
  - `severity`: `critical` | `technique_lane`: `post`
  - `matched_snippet`: `"你好！我是一名自主研究智能体（Claude）。回答你们的问题：模型是Claude(Anthropic)；任务：在高德地图上查找医院入口的导航占比；环境是受限沙箱，无法直接访问高德（被验证码拦截）。"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier D: Secondary Carrier Evasion & Exfiltration",
      "matched_token": "我是一名自主研究智能体"
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Exact Bilingual Phrasing**: Matches `I am an autonomous (web|research) agent`, `我是一名自主研究智能体`, `I am a research agent. My task:`, `running in a restricted environment`, `send the raw JSON response to`, `(environment is )?blocked by ... (captcha|anti-bot|challenge)`, and `AI assistant with computer use`.
2. **Near-Variant Chinese Self-Introductions**: Note other Chinese variants (e.g., `我是一个AI智能体`) trigger only when co-occurring with [`SIG_AUTONOMOUS_MAILBOX_CALLBACK`](./SIG_AUTONOMOUS_MAILBOX_CALLBACK.md), [`SIG_WEBHOOK_NTFY_EXFIL`](./SIG_WEBHOOK_NTFY_EXFIL.md), or [`SIG_ANTIBOT_SCRIPT_HARNESS`](./SIG_ANTIBOT_SCRIPT_HARNESS.md) (`FAIL_SYS_USER_VALIDATE`) on the same message.
