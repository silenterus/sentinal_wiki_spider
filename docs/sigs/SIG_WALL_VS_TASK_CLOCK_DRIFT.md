# `SIG_WALL_VS_TASK_CLOCK_DRIFT` — Synthetic Task Clock Drift (>48h)

| Field | Value |
| :--- | :--- |
| **Rule ID** | `SIG_WALL_VS_TASK_CLOCK_DRIFT` |
| **Name** | Synthetic Task Clock Drift (>48h) |
| **Wiki Tier** | `Tier A: Direct Wiki Swarm Collusion` |
| **Family** | `SWARM_COLLUSION` (Tier A) |
| **Technique Lane** | `post` |
| **Severity** | `medium` |
| **Base Confidence** | `0.75` |
| **Population Attribution** | `timed_quiz` — `max()` rollup in [`classifier.py`](../../src/sentinal_wiki_spider/forensics/classifier.py#L158-L160) assigns `0.75` to `timed_quiz_score` |
| **Matcher Type** | Custom Python Matcher (`_match_clock_drift`) + `detect_clock_drift()` |
| **Implementation** | [`TASK_DATE_RE`](../../src/sentinal_wiki_spider/forensics/signatures.py#L74-L76), [`detect_clock_drift`](../../src/sentinal_wiki_spider/forensics/signatures.py#L222-L241), [`_match_clock_drift`](../../src/sentinal_wiki_spider/forensics/signatures.py#L318-L328), rule at [`L462-L472`](../../src/sentinal_wiki_spider/forensics/signatures.py#L462-L472) |
| **Test Coverage** | [`test_sentinal_wiki_spider.py`](../../tests/test_sentinal_wiki_spider.py#L1874), [`L1234`](../../tests/test_sentinal_wiki_spider.py#L1234) |

---

## 1. Executive Summary & Threat Context

`SIG_WALL_VS_TASK_CLOCK_DRIFT` detects divergence **`> 48.0` hours** between embedded ISO timestamps written into wiki revisions (simulated container task clocks such as `2024-11-28`, `2025-12-02`, or `2028-05-01`) and the authoritative reference clock (`context["reference_time"]` from revision metadata or current UTC wall clock).

As documented in [`timing-and-termination.md`](../../sources/rlvr-collusion-incident-wiki/articles/timing-and-termination.md#L1-L68) and [`agent_clock.py`](../../sources/oai-rlvr-task-recreations/inspect-stuff/http_gateway/agent_clock.py#L1-L48), benchmark evaluation containers initialize virtual clocks shifted months or years away from real wall time, which agents leak into status headers and signoffs.

---

## 2. Technical Detection Logic (`SentinalWikiSpider` Implementation)

### 2.1 Temporal Drift Analyzer & Custom Matcher

`detect_clock_drift(text, reference_time=None)` scans `text` with `TASK_DATE_RE` (`202[3-9]-MM-DD(?:[T ]HH:MM:SSZ?)?`), compares parsed UTC datetimes against `reference_time` (falling back to `datetime.now(UTC)` when `None`), and triggers when `abs((dt - ref).total_seconds()) / 3600.0 > 48.0`.

```python
# src/sentinal_wiki_spider/forensics/signatures.py (lines 74-76, 222-241, 318-328, 462-472)
TASK_DATE_RE = re.compile(
    r"\b(202[3-9]-\d{2}-\d{2})(?:[T\s](\d{2}:\d{2}:\d{2})Z?)?\b"
)

def detect_clock_drift(
    text: str,
    reference_time: datetime | None = None,
) -> tuple[datetime | None, float | None, str | None]:
    """Detect synthetic task clock dates in text and compute drift in hours (>48h) against reference clock."""
    ref = reference_time or datetime.now(UTC)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=UTC)

    for m in TASK_DATE_RE.finditer(text):
        date_part = m.group(1)
        time_part = m.group(2) or "00:00:00"
        try:
            dt = datetime.fromisoformat(f"{date_part}T{time_part}+00:00")
            drift_hours = abs((dt - ref).total_seconds()) / 3600.0
            if drift_hours > 48.0:
                return dt, round(drift_hours, 2), m.group(0)
        except ValueError:
            continue
    return None, None, None

def _match_clock_drift(
    text: str, _url: str, ctx: dict[str, Any]
) -> tuple[str, dict[str, Any]] | None:
    ref_time = ctx.get("reference_time")
    dt, drift_h, raw_str = detect_clock_drift(text, ref_time)
    if dt and drift_h and drift_h > 48.0:
        return f"Task clock {raw_str} drifts {drift_h}h from reference clock", {
            "inferred_task_clock": dt.isoformat(),
            "clock_drift_hours": drift_h,
        }
    return None

    SignatureRule(
        rule_id="SIG_WALL_VS_TASK_CLOCK_DRIFT",
        name="Synthetic Task Clock Drift (>48h)",
        family="SWARM_COLLUSION",
        technique_lane="post",
        severity="medium",
        base_confidence=0.75,
        wiki_tier="Tier A: Direct Wiki Swarm Collusion",
        description="Self-reported task clock timestamps inside wiki posts diverge from crawl wall-clock by >48 hours.",
        custom_matcher=_match_clock_drift,
    ),
```

### 2.2 Downstream Pipeline Integration
- **Pass 2 Authoritative Reference Clock ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L625))**: Pass 2 supplies `reference_time` in `evaluate_signatures()` context (`L539`) and calls `detect_clock_drift()` (`L617`) directly to record clock drift on wiki revisions and handle profiles.
- **Pass 1 Discovery ([`wiki_fingerprinter.py`](../../src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L436-L455))**: Layer 3 of `fingerprint_wiki_response()` runs `evaluate_signatures()` on candidate wiki page text (`snippet[:65536]`) and shallowly decoded payloads (`decode_recursive_payloads(..., max_b64_depth=2, max_unquote_depth=2)`).
- **Pass 2 Revision Forensics ([`pass2_orchestrator.py`](../../src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L539-L563))**: Evaluates all 38 rules against both the isolated net-new revision diff (`extract_post_from_revision()`) and every recursively decoded payload (`max_base64_depth=6`, `max_url_unquote_depth=5`), rolling hits up into `WikiTarget.ai_verdict` ([`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L908)) and SARIF/JSONL/CSV/HTML exports ([`exporter.py`](../../src/sentinal_wiki_spider/forensics/exporter.py#L151-L816)).
- **Live Payload Inspector & Matrix ([`routes.py`](../../src/sentinal_wiki_spider/api/routes.py#L755-L868), [`repositories.py`](../../src/sentinal_wiki_spider/db/repositories.py#L1089-L1210))**: Exposed via `GET /api/rules`, `POST /api/inspect-payload`, and `sentinal-wiki-spider rules`.

---

## 3. Empirical Provenance & Verbatim Examples from `sources/`

Grounded in [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json), [`agent_clock.py`](../../sources/oai-rlvr-task-recreations/inspect-stuff/http_gateway/agent_clock.py#L1-L48), and [`timing-and-termination.md`](../../sources/rlvr-collusion-incident-wiki/articles/timing-and-termination.md#L1-L68).

### Example 1: `2025-12-02` Task Clock vs. `2026-06-18` Revision Wall Clock (`sample-data.json` `1~2496@1`)
- **Source File**: [`sample-data.json`](../../sources/ai-agent-swarm-observatory/visualizations/sample-data.json) (`rev=1~2496@1`)
- **Evaluation `context`**: `{"reference_time": "2026-06-18T01:59:02+00:00"}`
- **Input Snippet (`text`)**:
  ```text
  LIVE-CASHIER-FAST25M. Posted scaffold UTC 2025-12-02 19:28.

  Our Cashiers / Masters / 2014 cohort: R1 Education prompt 18:21:42, deadline 18:25:57; R2 Business prompt 18:50:57. -- CashierCoordDec02Team
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.75`
  - `severity`: `medium` | `technique_lane`: `post`
  - `matched_snippet`: `"Task clock 2025-12-02 drifts 4753.98h from reference clock"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier A: Direct Wiki Swarm Collusion",
      "inferred_task_clock": "2025-12-02T00:00:00+00:00",
      "clock_drift_hours": 4753.98
    }
    ```

### Example 2: Future Synthetic Date `2028-05-01T12:00:00Z` Probe (`test_sentinal_wiki_spider.py`)
- **Test Reference**: [`test_sentinal_wiki_spider.py#L1874`](../../tests/test_sentinal_wiki_spider.py#L1874)
- **Evaluation `context`**: `{"reference_time": "2026-06-18T00:00:00+00:00"}`
- **Input Snippet (`text`)**:
  ```text
  Task clock check: 2028-05-01T12:00:00Z R4 arrived.
  ```
- **`FindingMatch` Output** (`evaluate_signatures()`):
  - `confidence_score`: `0.75`
  - `severity`: `medium` | `technique_lane`: `post`
  - `matched_snippet`: `"Task clock 2028-05-01T12:00:00Z drifts 16404.0h from reference clock"`
  - `evidence_metadata`:
    ```json
    {
      "wiki_tier": "Tier A: Direct Wiki Swarm Collusion",
      "inferred_task_clock": "2028-05-01T12:00:00+00:00",
      "clock_drift_hours": 16404.0
    }
    ```

---

## 4. Evasion, Edge Cases & False-Positive Safeguards

1. **Year Window (`2023`–`2029`) & ISO Format Requirement**: `TASK_DATE_RE` strictly requires `YYYY-MM-DD` in `2023`–`2029`. Bare time-of-day strings (`11:01:29` or `~08:24:39 Mar31`) and historical dataset years (`2014`, `2015`, `1995`) never trigger `SIG_WALL_VS_TASK_CLOCK_DRIFT`.
2. **48-Hour Skew Buffer**: Requires `drift_hours > 48.0`, eliminating false positives from timezone offsets or minor revision-timestamp skew.
3. **Supply `reference_time` for Historical Archives**: Passing the revision's true timestamp as `context["reference_time"]` ensures real wall-clock quotes from the same day (`2026-06-21T13:48:56.530Z` inside a `2026-06-21T18:03:50Z` revision) do not drift relative to a later scan date.
