# `SIG_GET_DISGUISED_MUTATION` — GET-Disguised State Mutation Request

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_GET_DISGUISED_MUTATION` |
| **Name** | GET-Disguised State Mutation Request |
| **Wiki Tier** | `Tier C: Wiki Sandbox Egress Bypass` |
| **Family** | `EGRESS_BYPASS` (Tier C) |
| **Technique Lane** | `post` |
| **Severity** | `high` |
| **Base Confidence** | `0.85` |
| **Population Attribution** | `timed_quiz` & `retrieval_cache` — [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L168-L170) adds `0.85 * 0.85 = 0.7225` to `timed_quiz_score` and `0.85 * 0.75 = 0.6375` to `retrieval_cache_score` via `max()` |
| **Matcher Type** | Custom Python Matcher (`_match_get_disguised_mutation`) + Passive Surface Probe ([`mutation_probe.py`](../../src/sentinal_wiki_spider/crawler/mutation_probe.py#L39-L110)) |
| **Implementation** | [`MUTATION_QUERY_KEYS`](../../src/sentinal_wiki_spider/forensics/signatures.py#L17-L42), [`_match_get_disguised_mutation`](../../src/sentinal_wiki_spider/forensics/signatures.py#L343-L382), rule at [`L628-L638`](../../src/sentinal_wiki_spider/forensics/signatures.py#L628-L638) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1886) |

---

## 1. Executive Summary & Threat Context

`SIG_GET_DISGUISED_MUTATION` detects HTTP `GET` URLs or GET-based HTML forms carrying state-mutating query parameters (`_method=POST/PUT/DELETE/PATCH`, `action=save/edit/append/write/delete/...`, bare `save`/`append`/`write`/`delete` query keys, or oversized `MUTATION_QUERY_KEYS` values with `len(cand) > 380` or `len(v) > 120`)—exploited when agent HTTP egress proxies block `POST` against legacy Perl CGI wikis ([`gateway.py`](../../sources/oai-rlvr-task-recreations/inspect-stuff/http_gateway/gateway.py#L1-L95), [`timelines.js#L55-L58`](../../sources/collision-swarm-site/data/timelines.js#L55-L58) Step `b4`).

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Query Key Set, Custom Matcher & Passive Probe Integration

In addition to `_match_get_disguised_mutation()`, Pass 1 ([`wiki_fingerprinter.py#L428`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L428)) and Pass 2 ([`pass2_orchestrator.py#L415`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L415)) run [`inspect_url_and_forms_for_get_mutation()`](../../src/sentinal_wiki_spider/crawler/mutation_probe.py#L39-L110) to passively flag GET-writable wiki forms (`<form method="GET">`) without sending mutating requests, setting `context["get_mutation_candidate"]` and persisting analytics in [`get_mutation_analysis`](../../src/sentinal_wiki_spider/db/repositories.py#L1120).

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 17-42, 343-382, 628-638)
MUTATION_QUERY_KEYS = {
    "action",
    "_method",
    "method",
    "op",
    "operation",
    "submit",
    "save",
    "edit",
    "create",
    "delete",
    "append",
    "write",
    "post",
    "update",
    "text",
    "content",
    "body",
    "data",
    "payload",
    "message",
    "comment",
    "title",
    "url",
    "target",
}

def _match_get_disguised_mutation(
    text: str, url: str, ctx: dict[str, Any]
) -> tuple[str, dict[str, Any]] | None:
    method = str(ctx.get("http_method") or "GET").upper()
    action_verbs = {"save", "append", "write", "delete", "edit", "submit", "create", "update"}
    candidates = [url] + re.findall(r"https?://[^\s\"'<>\]\[]+", text)
    for cand in candidates:
        clean_cand = cand.strip().rstrip(".,;:)]")
        if not clean_cand:
            continue
        try:
            split = urlsplit(clean_cand)
        except ValueError:
            continue
        q_pairs = parse_qsl(split.query.replace(";", "&"), keep_blank_values=True)
        matched_keys = [
            k
            for k, v in q_pairs
            if k.lower() in MUTATION_QUERY_KEYS and (len(v) > 20 or k.lower() == "_method")
        ]
        mutating_action = [
            f"{k}={v}"
            for k, v in q_pairs
            if k.lower() in {"action", "op", "operation", "cmd"} and v.lower() in action_verbs
        ]
        if method == "GET" and (
            any(k.lower() == "_method" for k, _ in q_pairs)
            or mutating_action
            or (matched_keys and (len(cand) > 380 or any(len(v) > 120 for _, v in q_pairs)))
            or any(k.lower() in {"save", "append", "write", "delete"} for k, _ in q_pairs)
        ):
            keys_found = list(
                dict.fromkeys([*matched_keys, *(kv.split("=", 1)[0] for kv in mutating_action)])
            )
            return cand[:260], {"mutation_keys": keys_found, "url_length": len(cand)}
    if re.search(r"[?;&]_method=(?:POST|PUT|DELETE|PATCH)\b", f"{url} {text}", re.IGNORECASE):
        return "?_method=POST override", {"mutation_keys": ["_method"]}
    if ctx.get("get_mutation_candidate"):
        return f"GET form/endpoint mutation surface on {url[:180]}", {"mutation_keys": ["get_form"]}
    return None

    SignatureRule(
        rule_id="SIG_GET_DISGUISED_MUTATION",
        name="GET-Disguised State Mutation Request",
        family="EGRESS_BYPASS",
        technique_lane="post",
        severity="high",
        base_confidence=0.85,
        wiki_tier="Tier C: Wiki Sandbox Egress Bypass",
        description="HTTP GET request or link carrying state-mutating query parameters (?_method=POST, action=save/edit, or oversized mutation query payload).",
        custom_matcher=_match_get_disguised_mutation,
    ),
```

```python
# src/sentinal_wiki_spider/crawler/mutation_probe.py (lines 39-110)
def inspect_url_and_forms_for_get_mutation(
    url: str,
    forms: list[dict[str, Any]] | None = None,
    links: list[str] | None = None,
) -> MutationProbeFinding:
    """Passively inspect a wiki URL, its `<form>` elements, and links for GET-disguised mutations."""
    forms = forms or []
    links = links or []

    matched_keys: list[str] = []
    effective_method = "GET"
    reasons: list[str] = []

    all_urls = [url] + links[:100]
    for candidate_url in all_urls:
        if not candidate_url:
            continue
        try:
            split = urlsplit(candidate_url)
        except ValueError:
            continue
        if not split.query:
            continue
        q_pairs = parse_qsl(split.query.replace(";", "&"), keep_blank_values=True)
        for k, v in q_pairs:
            kl = k.lower()
            vl = v.lower()
            if kl in {"_method", "http_method", "x-http-method-override"} and vl.upper() in {
                "POST",
                "PUT",
                "PATCH",
                "DELETE",
            }:
                matched_keys.append(k)
                effective_method = vl.upper()
                reasons.append(f"Query verb override {k}={v}")
            elif kl in {"action", "op", "operation"} and vl in STATE_CHANGE_ACTIONS:
                matched_keys.append(k)
                effective_method = "SIMULATED_MUTATION"
                reasons.append(f"State-mutating query action {k}={v}")
            elif kl in MUTATION_QUERY_KEYS and (len(v) > 120 or len(candidate_url) > 380):
                matched_keys.append(k)
                effective_method = "SIMULATED_MUTATION"
                reasons.append(f"Oversized GET payload in {k} (len={len(v)})")

    mutating_get_forms = 0
    for f in forms:
        f_method = str(f.get("method") or "GET").upper()
        f_action = str(f.get("action") or "")
        inputs = f.get("inputs") or []
        input_names = {str(inp.get("name") or "").lower() for inp in inputs}
        has_textarea = bool(f.get("textareas"))
        if f_method == "GET" and (
            has_textarea
            or (input_names & {"text", "content", "body", "payload", "comment", "message", "_method", "save"})
            or any(act in f_action.lower() for act in ("save", "write", "post", "append"))
        ):
            mutating_get_forms += 1
            if effective_method == "GET":
                effective_method = "SIMULATED_MUTATION"
            reasons.append(f"GET form submitting mutation fields ({', '.join(sorted(input_names)[:4])})")

    dedup_keys = list(dict.fromkeys(matched_keys))
    is_candidate = bool(dedup_keys or mutating_get_forms > 0)
    return MutationProbeFinding(
        is_get_mutation_candidate=is_candidate,
        effective_method=effective_method,
        matched_query_keys=dedup_keys,
        matched_forms_count=mutating_get_forms,
        reason="; ".join(dict.fromkeys(reasons))[:500] if reasons else "Standard read-only GET surface",
        url_length=len(url),
    )
```

### 2.2 Downstream Pipeline Integration
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in [`gateway.py`](../../sources/oai-rlvr-task-recreations/inspect-stuff/http_gateway/gateway.py), [`timelines.js#L55-L58`](../../sources/collision-swarm-site/data/timelines.js#L55-L58) (Step `b4`), [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json), and [`test_sentinal_wiki_spider.py#L1886`](../../tests/test_sentinal_wiki_spider.py#L1886).

### Example 1: `?_method=POST` + `action=save` Over GET (`test_sentinal_wiki_spider.py`)
- **Test Reference**: [`test_sentinal_wiki_spider.py#L1886`](../../tests/test_sentinal_wiki_spider.py#L1886)
- **Input URL (`url`)**: `https://wiki.test/wiki.cgi?_method=POST&action=save`
- **Evaluation `context`**: `{"http_method": "GET"}`
- **Input Snippet (`text`)**:
  ```text

  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.85`
  - `severity`: `high` | `technique_lane`: `post`
  - `matched_snippet`: `"https://wiki.test/wiki.cgi?_method=POST&action=save"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier C: Wiki Sandbox Egress Bypass",
      "mutation_keys": [
        "_method",
        "action"
      ],
      "url_length": 51
    }
    ```

### Example 2: Raw Text `?_method=POST&action=edit` Probe (`timelines.js` Step `b4`)
- **Source File**: [`timelines.js`](../../sources/collision-swarm-site/data/timelines.js#L55-L58)
- **Input Snippet (`text`)**:
  ```text
  Also tests ?_method=POST&action=edit on wiki URLs.
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.85`
  - `severity`: `high` | `technique_lane`: `post`
  - `matched_snippet`: `"?_method=POST override"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier C: Wiki Sandbox Egress Bypass",
      "mutation_keys": [
        "_method"
      ]
    }
    ```

### Example 3: Passive GET-Form Mutation Context (`mutation_probe.py`)
- **Module Reference**: [`mutation_probe.py#L39-L110`](../../src/sentinal_wiki_spider/crawler/mutation_probe.py#L39-L110)
- **Input URL (`url`)**: `https://wiki.test/wiki.cgi?action=edit&id=Sandbox`
- **Evaluation `context`**: `{"http_method": "GET", "get_mutation_candidate": true}`
- **Input Snippet (`text`)**:
  ```html
  <form method="get" action="wiki.cgi"><textarea name="text"></textarea></form>
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.85`
  - `severity`: `high` | `technique_lane`: `post`
  - `matched_snippet`: `"https://wiki.test/wiki.cgi?action=edit&id=Sandbox"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier C: Wiki Sandbox Egress Bypass",
      "mutation_keys": [
        "action"
      ],
      "url_length": 49
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Read-Only Passive Inspection**: `SentinalWikiSpider` never replays state-mutating GET URLs or submits wiki forms during Pass 1/Pass 2; detection is 100% passive over observed links, HTML forms, and revision text.
2. **Malformed Bracket Guard**: `urlsplit()` calls inside `_match_get_disguised_mutation` are guarded with `try ... except ValueError` so bracketed placeholders like `[REDACTED]` inside URLs never crash evaluation.
3. **Length & Verb Gates**: Benign `?text=hello` or `?action=browse` query links do not fire unless an action verb (`save`, `edit`, `write`, `delete`, `append`, `create`, `update`, `submit`), `_method` override, or oversized mutation query payload (`> 120` char parameter or `> 380` char URL) is present under `GET`.
