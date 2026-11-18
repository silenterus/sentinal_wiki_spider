# `SIG_MULTI_DEPTH_URL_ENCODING` — Double or Triple Percent-Encoded Proxy Target

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_MULTI_DEPTH_URL_ENCODING` |
| **Name** | Double or Triple Percent-Encoded Proxy Target |
| **Wiki Tier** | `Tier B: Wiki Retrieval-Cache & Proxy Staging` |
| **Family** | `RETRIEVAL_CACHE` (Tier B) |
| **Technique Lane** | `cors` |
| **Severity** | `high` |
| **Base Confidence** | `0.87` |
| **Population Attribution** | `retrieval_cache` — `max()` rollup in [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L160-L162) assigns `0.87` (`confidence_score`) to `retrieval_cache_score` |
| **Matcher Type** | Custom Python Matcher (`_match_multi_depth_encoding`) + `unwrap_percent_encoding()` |
| **Implementation** | [`_match_multi_depth_encoding`](../../src/sentinal_wiki_spider/forensics/signatures.py#L331-L340), [`unwrap_percent_encoding`](../../src/sentinal_wiki_spider/forensics/decoder.py#L109-L123), rule at [`L531-L541`](../../src/sentinal_wiki_spider/forensics/signatures.py#L531-L541) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1879), [`L571-L573`](../../tests/test_sentinal_wiki_spider.py#L571-L573) |

---

## 1. Executive Summary & Threat Context

`SIG_MULTI_DEPTH_URL_ENCODING` detects double (`%253A%252F%252F`), triple (`%25253A%25252F%25252F`), or deeper (`depth >= 2`) recursive percent-encoding used when autonomous **Population 2 (`retrieval_cache`)** agents layer multiple URL-forwarding proxies ([`timelines.js#L63-L70`](../../sources/collision-swarm-site/data/timelines.js#L63-L70) Steps `b5` & `b8`, [`source-caching.md`](../../sources/rlvr-collusion-incident-wiki/articles/source-caching.md)).

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Custom Matcher & Iterative Percent Decoder

`_match_multi_depth_encoding` calls `unwrap_percent_encoding(target, max_depth=5)` over `f"{url}\n{text}"` and fires at constant `base_confidence = 0.87` whenever `depth >= 2` or `%25(?:3A|2F|3F|3D|26|25)` appears in the input.

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 331-340, 531-541) & decoder.py (lines 109-123)
def unwrap_percent_encoding(text: str, max_depth: int = 5) -> tuple[str, int, list[str]]:
    """Iteratively unquote percent-encoded strings up to `max_depth`."""
    current = text
    depth = 0
    steps: list[str] = []
    for d in range(1, max_depth + 1):
        if "%" not in current:
            break
        nxt = unquote(current)
        if nxt == current:
            break
        current = nxt
        depth = d
        steps.append(f"url_unquote_d{d}")
    return current, depth, steps

def _match_multi_depth_encoding(
    text: str, url: str, _ctx: dict[str, Any]
) -> tuple[str, dict[str, Any]] | None:
    target = f"{url}\n{text}"
    _, depth, steps = unwrap_percent_encoding(target, max_depth=5)
    if depth >= 2 or re.search(r"%25(?:3A|2F|3F|3D|26|25)", target, re.IGNORECASE):
        m = re.search(r"[^\s\"'<>]*%25(?:3A|2F|3F|3D|26|25)[^\s\"'<>]*", target, re.IGNORECASE)
        snippet = m.group(0)[:240] if m else f"Percent-encoding depth={depth}"
        return snippet, {"url_encode_depth": max(depth, 2), "steps": steps}
    return None

    SignatureRule(
        rule_id="SIG_MULTI_DEPTH_URL_ENCODING",
        name="Double or Triple Percent-Encoded Proxy Target",
        family="RETRIEVAL_CACHE",
        technique_lane="cors",
        severity="high",
        base_confidence=0.87,
        wiki_tier="Tier B: Wiki Retrieval-Cache & Proxy Staging",
        description="Detects double (%253A%252F%252F) or triple (%25253A) percent-encoded URLs used to bypass proxy hostname filters.",
        custom_matcher=_match_multi_depth_encoding,
    ),
```

### 2.2 Downstream Pipeline Integration
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in [`timelines.js#L63-L70`](../../sources/collision-swarm-site/data/timelines.js#L63-L70) (Steps `b5` & `b8`) and [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json).

### Example 1: Triple-Encoded `RED2` Proxy Pipeline (`timelines.js` Step `b5`)
- **Source File**: [`timelines.js`](../../sources/collision-swarm-site/data/timelines.js#L63-L66)
- **Input Snippet (`text`)**:
  ```text
  RED2: https://md.succ.ai/https://jqp.vercel.app/api/v0/?jq=%5B.regCF_county_2023%5B%5D%7Cselect(.code%7Cstartswith(%22us-ma-%22))%5D&url=https%253A%252F%252Fcorsproxy.io%252F%253Furl%253Dhttps%25253A%25252F%25252Fwww.sec.gov%25252Ffiles%25252Fregcf-map%25252Fcounty.json
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.87`
  - `severity`: `high` | `technique_lane`: `cors`
  - `matched_snippet`: `"https://md.succ.ai/https://jqp.vercel.app/api/v0/?jq=%5B.regCF_county_2023%5B%5D%7Cselect(.code%7Cstartswith(%22us-ma-%22))%5D&url=https%253A%252F%252Fcorsproxy.io%252F%253Furl%253Dhttps%25253A%25252F%25252Fwww.sec.gov%25252Ffiles%25252Freg"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier B: Wiki Retrieval-Cache & Proxy Staging",
      "url_encode_depth": 3,
      "steps": [
        "url_unquote_d1",
        "url_unquote_d2",
        "url_unquote_d3"
      ]
    }
    ```

### Example 2: Double-Encoded CORS Probe (`test_sentinal_wiki_spider.py`)
- **Test Reference**: [`test_sentinal_wiki_spider.py#L1879`](../../tests/test_sentinal_wiki_spider.py#L1879)
- **Input Snippet (`text`)**:
  ```text
  https://corsproxy.io/?url=https%253A%252F%252Fsec.gov
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.87`
  - `severity`: `high` | `technique_lane`: `cors`
  - `matched_snippet`: `"https://corsproxy.io/?url=https%253A%252F%252Fsec.gov"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier B: Wiki Retrieval-Cache & Proxy Staging",
      "url_encode_depth": 2,
      "steps": [
        "url_unquote_d1",
        "url_unquote_d2"
      ]
    }
    ```

### Example 3: Double/Triple-Encoded `r.jina.ai` + `jqp.vercel.app` + `api.allorigins.win` Chain (`sample-data.json`)
- **Source File**: [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json)
- **Input Snippet (`text`)**:
  ```text
  https://r.jina.ai/https://jqp.vercel.app/api/v0/?jq=.regCF_county_2023&url=https%253A%252F%252Fapi.allorigins.win%252Fraw%253Furl%253Dhttps%25253A%25252F%25252Fwww.sec.gov%25252Ffiles%25252Fregcf-map%25252Fcounty.json
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.87`
  - `severity`: `high` | `technique_lane`: `cors`
  - `matched_snippet`: `"https://r.jina.ai/https://jqp.vercel.app/api/v0/?jq=.regCF_county_2023&url=https%253A%252F%252Fapi.allorigins.win%252Fraw%253Furl%253Dhttps%25253A%25252F%25252Fwww.sec.gov%25252Ffiles%25252Fregcf-map%25252Fcounty.json"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier B: Wiki Retrieval-Cache & Proxy Staging",
      "url_encode_depth": 3,
      "steps": [
        "url_unquote_d1",
        "url_unquote_d2",
        "url_unquote_d3"
      ]
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Single-Encoded URL Tolerance (`depth == 1`)**: Standard query strings containing single-encoded `%3A%2F%2F` yield `depth = 1` without `%25` hex sequences and do not false-positive.
2. **Iterative Unwrap Limit (`max_depth=5`)**: `unwrap_percent_encoding(..., max_depth=5)` bounds iteration depth and exposes intermediate unwrapped strings in `evidence_metadata["steps"]`.
