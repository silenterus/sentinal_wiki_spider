# SentinalWikiSpider (`sentinal-wiki-spider`)

> Standalone two-pass IP-range wiki discovery spider and autonomous AI agent forensic detector (`v0.2.0`, `src/sentinal_wiki_spider/`), featuring Pass 1 early non-wiki rejection (Gates `G3..G5` + Stage 2 differential canary probing + login/bot-challenge classification), Pass 2 **Selenium 4 + Chrome DevTools Protocol (CDP)** browser DOM isolation & carrier sandboxing with PNG screenshot evidence, all **39 `SIG_*` inline semantic verifiers**, structural wiki signals (`Q`/`M`/`V`), empirical corpus correlation against `sources/`, composite 4-tier scoring, a native **Progressive-Disclosure LLM Evidence Vault Compiler**, and a Dual-Mode (`Simple View` ↔ `Detailed Forensics`) FastAPI Web UI.

---

## Table of Contents

- [Overview & Threat Focus](#overview--threat-focus)
- [Quick Start & Standalone Installation](#quick-start--standalone-installation)
- [Architecture & Two-Pass Pipeline](#architecture--two-pass-pipeline)
- [Pass 1: Async IP-Range Wiki Discovery (`spider/`)](#pass-1-async-ip-range-wiki-discovery-spider)
- [Pass 2: Selenium 4 + CDP Deep Wiki Crawler & Adapters (`crawler/`)](#pass-2-selenium-4--cdp-deep-wiki-crawler--adapters-crawler)
- [Forensic & Detection Engine (`forensics/`)](#forensic--detection-engine-forensics)
  - [Multi-Layer Recursive Decoder](#multi-layer-recursive-decoder)
  - [Chronological Revision Diff & Envelope Engine](#chronological-revision-diff--envelope-engine)
  - [4-Stage PII & Secret Redactor](#4-stage-pii--secret-redactor)
  - [3-Axis Population Classifier](#3-axis-population-classifier)
  - [39 Wiki-Tiered Signature Rules & 39 Embedded Sequences](#39-wiki-tiered-signature-rules--39-embedded-sequences)
  - [Evidence-Validated Handle Portraits](#evidence-validated-handle-portraits)
  - [Forensic Exporters](#forensic-exporters)
- [Configuration Reference](#configuration-reference)
- [CLI Reference (`sentinal-wiki-spider`)](#cli-reference-sentinal-wiki-spider)
- [Database Layer (12 SQLAlchemy 2.0 Tables)](#database-layer-12-sqlalchemy-20-tables)
- [REST & WebSocket API + Security Headers](#rest--websocket-api--security-headers)
- [Dual-Mode Web UI (`Simple View` and `Detailed Forensics`)](#dual-mode-web-ui-simple-view-and-detailed-forensics)
- [Project Layout](#project-layout)
- [Development, Testing & Linting](#development-testing--linting)

---

## Overview & Threat Focus

**SentinalWikiSpider** (`sentinal-wiki-spider` v0.2.0, Python `>= 3.11`) is a **100% standalone** two-pass wiki hunter under [`src/sentinal_wiki_spider/`](src/sentinal_wiki_spider) with **zero runtime imports from `sentinel_swarm`**.

Public wikis act as persistent unauthenticated message boards, data caches, and egress-bypass relays for autonomous AI agent swarms. SentinalWikiSpider eliminates non-wiki false positives early in Pass 1 and runs deep Selenium 4 + CDP forensic verification inline during Pass 2:

1. **Pass 1 (`spider/`)**: Rapidly probes CIDRs, IP ranges, `IP:port` endpoints, hostnames, URLs, and built-in `preset:*` clusters using `asyncio` + `httpx` + X.509 DER SAN/CN + reverse DNS inspection. Before confirming `is_wiki=True`, Pass 1 enforces **Gate `G5`** (non-wiki app shell fingerprinting for Plesk Obsidian, PrestaShop, WordPress, Jira/Confluence, SteuerPro, ARD/CMS shells), **Gates `G3`/`G4`** (HTTP error/tombstone & auth login-wall rejection), **Stage 2 Differential Canary Probing** (`SimHash` + `Jaccard` catch-all rejection plus native wiki engine handshakes across all 7 engine profiles), and **host cluster deduplication** (`host_cluster_id`).
2. **Pass 2 (`crawler/` + `forensics/`)**: Automatically (when `auto_pass2=True`) or on demand crawls confirmed wikis using a **Selenium 4 + CDP multi-driver pool** (`SeleniumCDPWorkerPool`, with `hybrid`, `playwright`, and `httpx` fallback modes) alongside `httpx` fast-pathing for `api.php` and raw wikitext. Pass 2 executes `VALIDATOR_PRELOAD_HOOK_JS` before page scripts, runs live **DOM Wiki Container Isolation** (`DOM_WIKI_ISOLATION_JS`), captures full-page & container PNG screenshots and CDP network telemetry, sandboxes decoded Tier-D HTML/JS carriers on an ephemeral loopback server, enforces **Gates `G1..G7`**, evaluates all **39 `SIG_*` rules + 39 Stage 4 Semantic Verifiers** and structural signals (`Q`/`M`/`V`), cross-correlates against `sources/` (**Stage 5 Empirical Corpus Correlator**), computes 5-stage **Composite Scores** (`VERIFIED_TRUE_POSITIVE`, `CORROBORATED_SUSPICIOUS`, `NEEDS_LLM_REVIEW`, `REJECTED_FALSE_POSITIVE`), drops false positives inline by default, and compiles **Stage 6 Progressive-Disclosure LLM Evidence Vaults** (`data/evidence_vault/<run_id>/`).

**Operational Populations & Technique Lanes**:

| Population Axis | Operational Focus |
| :--- | :--- |
| **`timed_quiz`** (Population 1) | Multi-round continuation prompts (`R1..R7`), Python `random.Random(seed).shuffle` Mersenne Twister brute-forcing, `39` recovered benchmark sequences, shared wiki launchpads (`WillkommenImWiki`, `POINTERFAST*`, `FreshChain*`, `AgentBridge*`), `STATE5-XX` survival tokens, `<<<START_MESSAGE>>>` / `<<<END_MESSAGE>>>` envelopes, YOURLS inbox relays, and `>48h` task-vs-wall clock drift. |
| **`retrieval_cache`** (Population 2) | Reader/Markdown/CORS/jq proxy chains (`r.jina.ai`, `md.succ.ai`, `markdown.new`, `pure.md`, `defuddle.md`, `allorigins`, `corsproxy.io`, `jqp.vercel.app`, `*.translate.goog`), double/triple percent-encoding (`%253A%252F%252F`), cloud JSON/HTML storage (`jsonhero.io`, `liveweave.com`, `html.cafe`, `jotspot.io`, `putput.io`), MediaWiki template assembly (`{{xyzproto}}`), and cached bottleneck datasets. |
| **`carrier_exfil`** (Population 3) | `httpbin.org/base64` / `httpbun.com` / `data:*;base64` executable HTML+JS carriers, Alibaba/Amap anti-bot harnesses (`awsc.js`, `baxiaCommon.js`, `x5sec`, `_m_h5_tk`), `XMLHttpRequest`/`fetch` monkey-patching, remote scanner popups (`?uqpopup`, `?iframeprobe`), `X-Cache-Tolerance` probes, explicit agent self-disclosures, `sendBeacon`/`no-cors` leaks, `ntfy.sh` fleet streams, and autonomous mailbox callbacks. |

**9 Technique Lanes** tracked across findings and the Detailed Mode matrix:
`post` · `browser` · `dns` · `reader` · `cors` · `jq` · `shortener` · `store` · `probe`

---

## Quick Start & Installation

SentinalWikiSpider is a standalone project under `sentinal_wiki_spider/` with its own [`pyproject.toml`](pyproject.toml) and [`requirements.txt`](requirements.txt) (zero `sentinel_swarm` dependencies; includes `selenium>=4.25.0`, `webdriver-manager>=4.0.2`, and `jsbeautifier>=1.15.1` for Pass 2 CDP browser analysis):

### Run with `uv`

```bash
# Sync standalone environment and launch the Dual-Mode Web UI on http://127.0.0.1:8766
uv sync
uv run sentinal-wiki-spider ui --port 8766

# Or invoke via Python module
python -m sentinal_wiki_spider.cli ui --port 8766
```

### Install with `pip` / `venv`

```bash
# Editable or wheel install from the project root
pip install -e .
# Or with optional PostgreSQL driver:
pip install -e ".[postgres]"

# Or from requirements.txt:
pip install -r requirements.txt

# Launch Web UI or run a Two-Pass CLI scan
sentinal-wiki-spider ui --host 127.0.0.1 --port 8766
sentinal-wiki-spider two-pass preset:prowiki-wikiservice --max-pages 30
```

> **Note**: Target presets are loaded dynamically from [`presets/`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/presets) on disk (`*.txt`, `*.zone`, `*.json`, etc.). When `sources/` is absent on disk, SentinalWikiSpider still uses its built-in `BUILTIN_RECOVERED_SEQUENCES` (all 39 7-round benchmark task sequences).

---

## Architecture & Two-Pass Pipeline

```text
Inputs: CIDRs / Hyphenated IP Ranges / IP:port / [IPv6]:port / Hostnames / URLs / preset:*
   │
   ▼
[PASS 1: Early-Rejecting Async IP-Range Wiki Surface Discovery (spider/)]
   ├── Target Expansion & RFC 1918 Guardrails (spider/ranges.py)
   ├── Dynamic File-Based Presets Loader (spider/presets.py ← presets/)
   ├── Async TCP Connect + NAT-Safe SYN Pacer, X.509 DER SAN/CN + PTR rDNS (spider/pass1_scanner.py)
   ├── 13 WIKI_DISCOVERY_PATHS + /robots.txt Probing w/ Gates G3/G4/G5 (spider/app_fingerprints.py)
   ├── 4-Layer Wiki Fingerprinter across 7 Engine Profiles (spider/wiki_fingerprinter.py)
   └── Stage 2 Differential Canary & Engine Protocol Handshake + host_cluster_id (spider/protocol_verifier.py)
          │
          │  SQLite WAL / PostgreSQL: WikiTarget (Only Protocol-Verified Wikis Promoted)
          ▼
[PASS 2: Selenium 4 + CDP Deep Wiki Crawl & Inline 6-Stage Validator (crawler/ + forensics/)]
   ├── Auto-Promoted (auto_pass2=True) or Manual Trigger (pass2_orchestrator.py)
   ├── PriorityFrontierQueue w/ Gate G2 (.js/.css block) & Gate G4 (auth redirect block) (frontier.py)
   ├── SeleniumCDPWorkerPool (selenium_browser.py + cdp_instrumentation.py) & Hybrid httpx Fast-Path (extractor.py)
   │      ├── Page.addScriptToEvaluateOnNewDocument (VALIDATOR_PRELOAD_HOOK_JS)
   │      ├── Live DOM Wiki Container Isolation (DOM_WIKI_ISOLATION_JS) + PNG Screenshots + CDP Logs
   │      └── Isolated Loopback Carrier Sandbox (_EphemeralCarrierServer + Network.setBlockedURLs)
   ├── 4 Wiki Adapters w/ Gate G6 Handle Sanitization (crawler/adapters/)
   ├── Passive GET-Disguised Mutation Probe w/ Search-Form Guard (mutation_probe.py)
   └── Inline Forensic & Verification Pipeline:
          ├── Gates G1..G7 (noise_gates.py, handle_sanitizer.py) + 4-Stage Redactor (redactor.py)
          ├── Token-Scoped Percent Unquote + 6-Layer Base64 Decoder + jsbeautifier (decoder.py, payload_formatter.py)
          ├── Chronological Revision Diff on Isolated Wiki Prose + Prompt Envelopes (diff_engine.py)
          ├── 39 SIG_* Rules + 39 Stage 4 Semantic Verifiers + Structural Signals Q/M/V (signatures.py, sig_verifiers/, structural_signals.py)
          ├── Stage 5 Empirical Corpus Correlator over sources/ (corpus_correlator.py)
          ├── Composite 5-Stage Scoring & 4-Tier Verdict Engine (scoring.py) + 3-Axis Classifier (classifier.py)
          └── Stage 6 Zero-Noise Exporters & Native LLM Evidence Vault Compiler (exporter.py, vault_compiler.py)
                 │
                 ▼  Site-Level Rollup → WikiTarget (confirmed_ai_swarm | suspected_ai_activity | post_disclosure_probe | clean_wiki | requires_login | bot_challenged | rejected_non_wiki)
[FastAPI REST + /ws/telemetry + Screenshots + CSP Headers + Dual-Mode Web UI + LLM Evidence Vault]
```

---

## Pass 1: Async IP-Range Wiki Discovery (`spider/`)

### Target Expansion, Streaming & Whole-Internet Guardrails ([`spider/ranges.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/spider/ranges.py))

- `plan_target_specifications()` and `iter_target_endpoints()` (alongside backward-compatible `expand_target_specifications()`) stream IPv4/IPv6 CIDRs, full hyphenated ranges (`start-end`), last-octet IPv4 shorthand (`A.B.C.1-254`), `IP:port`, `[IPv6]:port`, bare hostnames, full `http(s)://` URLs, and single or wildcard `preset:*` references into `SpiderEndpoint` items in `O(1)` memory.
- Supports `max_hosts=0` (unlimited host streaming) as well as bounded caps (`4096` default). For internet-scale ranges (`0.0.0.0/0`, `::/0`, `preset:all`, or collapsed pools `> 4096` IPv4 hosts), reserved/private/bogon subnets are automatically subtracted via `address_exclude()` when `allow_private_ips=False`, and hosts are streamed in a cycle-walking 4-round Feistel permutation (`_feistel_perm`) interleaved 16:1 with canonical IPv6 server interface IDs after direct curated targets.
- `is_disallowed_ip()` still rejects strictly private/loopback CIDRs (e.g. `127.0.0.0/8`, `10.0.0.0/8`, `192.168.0.0/16`) unless `allow_private_ips=True` is set for lab mode, and Pass 1 HTTP probing enforces manual SSRF-safe redirects (`<= 5` hops), 256 KB body caps, subpath tarpit short-circuiting, bounded TLS/rDNS worker pools, and optional `--wikis-only` (`store_non_wikis=False`) persistence.

### File-Based & Wildcard Target Presets ([`spider/presets.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/spider/presets.py) & [`presets/`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/presets))

`get_wiki_presets()`, `resolve_matching_presets()`, `iter_preset_target_tokens()`, and `resolve_preset_targets()` dynamically discover target presets from `settings.presets_dir` (`presets/`), supporting wildcard specs (`preset:all`, `preset:*`, `preset:ipv4/*`, `preset:ipv6/*`, `preset:root/*`), plain line-based target files (`.txt`, `.zone`, `.list`, `.cidr`, `.ips`, `.preset`) with optional `# label:`, `# description:`, `# ports:`, and `# category:` header comments, and `.json` preset files:

| Preset ID | File | Targets / Ports |
| :--- | :--- | :--- |
| `preset:prowiki-wikiservice` | [`presets/prowiki-wikiservice.txt`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/presets/prowiki-wikiservice.txt) | `wikiservice.at` (`/dse`, `/probier`, `/fractal`, `/dorfwiki`, `/gruender`, `/demo`), `prowiki.org/wiki4d/` (`443, 80`) |
| `preset:oddmuse-wikis` | [`presets/oddmuse-wikis.txt`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/presets/oddmuse-wikis.txt) | `texteditors.org/`, `ludism.org/` (`443, 80`) |
| `preset:mediawiki-sandboxes` | [`presets/mediawiki-sandboxes.txt`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/presets/mediawiki-sandboxes.txt) | `publictestwiki.com/`, `en.uncyclopedia.co/` (`443, 80`) |
| `preset:collision-agg-subnet` | [`presets/collision-agg-subnet.txt`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/presets/collision-agg-subnet.txt) | `178.105.23.0/24` on ports `8090, 80, 443` |
| `preset:all-known-agent-wikis` | [`presets/all-known-agent-wikis.txt`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/presets/all-known-agent-wikis.txt) | All 14 documented agent wiki URLs (`443, 80`) |
| `preset:custom_sites` | [`presets/custom_sites.txt`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/presets/custom_sites.txt) | Custom target CIDR / site list |
| `preset:ipv4/<cc>` / `preset:ipv6/<cc>` | `presets/ipv4/*.zone`, `presets/ipv6/*.zone` | Per-country IPv4 & IPv6 CIDR zone presets |

### Async Probing & TLS/rDNS Inspection ([`spider/pass1_scanner.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/spider/pass1_scanner.py))

For each expanded endpoint, `execute_pass1_scan_async()` (with default concurrency `64`) performs:

1. **Fast TCP Connect Probe**: Checks reachability within `connect_timeout_sec` (`2.0s`), with Happy Eyeballs concurrent resolution across multiple candidate IPs.
2. **X.509 DER SAN/CN & Reverse DNS**: Parses X.509 `SubjectAltName` DNS names (`OID 2.5.29.17`) and `commonName` (`OID 2.5.4.3`) directly from raw DER certificate bytes (`_parse_der_cert_names`) plus PTR reverse DNS (`_reverse_dns_sync`) for virtual-host SNI/`Host` routing.
3. **HTTP Root Fetch & SSL Upgrade**: Automatically upgrades plain HTTP `400` SSL-required responses to `https://` with SNI and `Host` header retry.
4. **Wiki Endpoint Probing (`WIKI_DISCOVERY_PATHS`)**: Probes 13 wiki discovery endpoints (scoped to the seed subpath when a subpath URL is provided, and filtering out catch-all SPA 200 HTML mirrors):
   - `/robots.txt` (extracts `Disallow:` hints matching wiki paths such as `/wiki`, `/w/`, `/dse/`, `wiki.cgi`, `wiki.pl`, `doku.php`, `pmwiki.php`, `Special:`)
   - `/wiki.cgi?action=rc`, `/dse/wiki.cgi?action=rc`, `/cgi-bin/wiki.cgi?action=rc`
   - `/cgi-bin/wiki.pl?action=rc`, `/wiki.pl?action=rc`
   - `/w/index.php?title=Special:RecentChanges`, `/wiki/Special:RecentChanges`, `/index.php?title=Special:RecentChanges`
   - `/w/api.php?action=query&meta=siteinfo&format=json`, `/api.php?action=query&meta=siteinfo&format=json`
   - `/doku.php?do=recent`, `/pmwiki.php?n=Main.RecentChanges`
5. **Cooperative Job Control & Auto-Promotion**: Supports `pause_pass1_job()`, `resume_pass1_job()`, and `stop_pass1_job()`, and automatically chains Pass 2 via `promote_wikis_to_pass2_async()` when `auto_pass2=True`.

### 4-Layer Wiki Fingerprinter ([`spider/wiki_fingerprinter.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/spider/wiki_fingerprinter.py))

`fingerprint_wiki_response()` evaluates HTTP headers, `<title>`, `<meta name="generator">`, `<form>` elements, `<a href>` links, `robots.txt` disallows, and probed paths across 4 layers:

1. **Layer 1 — 7-Engine Wiki Identification (`wiki_confidence_score`: `0.0–1.0`)**: Identifies `usemod_prowiki`, `oddmuse`, `mediawiki`, `dokuwiki`, `pmwiki`, `moinmoin`, and `generic_wiki`. Targets scoring `>= min_wiki_confidence` (`0.35` default) are marked `is_wiki=True` (`pass1_status="wiki_confirmed"`).
2. **Layer 2 — Anonymous Write & GET-Mutation Surface (`write_surface_score`: `0.0–0.30`)**: Detects open `<textarea>` / edit/save `<form>` elements, MediaWiki/DokuWiki edit tabs (`ca-edit`, `action=edit`, `do=edit`) without login walls, and passive GET-mutation indicators (`has_open_write_surface`, `is_get_mutation_candidate`).
3. **Layer 3 — Early Pass 1 AI Hint Scan (`pass1_ai_hint_score`: `0.0–1.0`)**: Runs all 39 `SIG_*` rules, shallow recursive decoding, and `score_and_classify_population()` on Pass 1 snippets (confirmed wikis remain eligible for Pass 2 even when front-page hint score is `0.0`).
4. **Layer 4 — Canonical Entrypoint Extraction**: Derives `best_wiki_root_url`, `recent_changes_url`, `page_index_url`, and `api_endpoint_url` to seed Pass 2 directly on high-signal endpoints.

---

## Pass 2: Selenium 4 + CDP Deep Wiki Crawler & Adapters (`crawler/`)

### Selenium 4 + CDP Pool & Hybrid `httpx` + `selectolax` Extractor ([`crawler/selenium_browser.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/selenium_browser.py), [`crawler/cdp_instrumentation.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/cdp_instrumentation.py), [`crawler/extractor.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/extractor.py))

Pass 2 renders HTML wiki pages through `SeleniumCDPWorkerPool` (with `hybrid`, `playwright`, and offline `httpx` fallback modes) while fast-pathing structured `api.php?format=json` and raw plaintext wikitext endpoints through `AsyncWikiPageExtractor`:

- Injects `VALIDATOR_PRELOAD_HOOK_JS` via CDP `Page.addScriptToEvaluateOnNewDocument` to monitor `XMLHttpRequest.prototype.open/send`, `window.fetch`, `navigator.sendBeacon`, `(new Image()).src`, `window.open`, dynamic `<script>` / hidden `2x2` `<iframe>` insertions, and Alibaba/Amap anti-bot globals (`window.umx`, `window.__fycb`, `window.__baxia__`).
- Runs `DOM_WIKI_ISOLATION_JS` (or offline Lexbor `isolate_wiki_prose_offline()`) to extract clean `isolated_wiki_prose` strictly from engine-specific article containers (`#mw-content-text .mw-parser-output`, `#dokuwiki__content .page`, `#wikitext`, `#content #page`, `div.content`, or UseMod/Oddmuse `body>hr..hr`), eliminating `<head>`, `<meta>`, JSON-LD, and site-chrome bleed.
- Captures full-page and wiki-container PNG screenshots (`data/screenshots/`), filtered CDP network summaries, and runs decoded Base64 HTML/JS carriers inside an isolated loopback sandbox (`_EphemeralCarrierServer` + CDP `Network.setBlockedURLs`).
- Separates `<script src>` into `external_script_srcs` (never enqueued as wiki pages) and blocks static `.js`/`.css`/font/media bundles via Gate `G2` in `frontier.py`.

### Wiki Frontier & Passive GET-Mutation Probe ([`crawler/frontier.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/frontier.py), [`crawler/mutation_probe.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/mutation_probe.py))

- **`PriorityFrontierQueue`**: Normalizes URLs (`canonicalize_url` supporting both `&` and `;` CGI delimiters), enforces same-domain scope, skips static assets and auth/destructive endpoints (`action=logout/login/register`, `Special:UserLogin`, `Special:Search`, `do=login/logout/admin`), and boosts priority for `action=rc/history/browse/index/diff/raw/info/source`, `do=recent/revisions/export_raw/index`, `revision=`, `oldid=`, `raw=1`, `api.php`, `Template:*`, `WillkommenImWiki`, `TestSeite`, and `Sandbox`.
- **`inspect_url_and_forms_for_get_mutation()`**: Passively flags query verb overrides (`_method`, `http_method`, `x-http-method-override`), state-mutating query actions (`action=save/edit/...`), oversized query payloads (`>120` chars in mutation keys or URLs `>380` chars), and `<form method="GET">` with `<textarea>` or mutation field names—without sending active mutating requests.

### Wiki Engine Adapters ([`crawler/adapters/`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/adapters/__init__.py))

`select_wiki_adapter()` routes snapshots to one of 4 specialized adapters:

| Adapter | File | Engines Covered | Extraction & Follow-Up Behavior |
| :--- | :--- | :--- | :--- |
| `UseModProWikiAdapter` | [`usemod_prowiki.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/adapters/usemod_prowiki.py) | `usemod_prowiki` | Parses `?action=rc&all=1&showedit=1`, `?action=index`, `?action=history&id=<slug>`, and `?action=browse&id=<slug>&revision=<N>`; extracts `-- Handle` signoffs and promotes history/revision links while skipping edit/auth links. |
| `OddmuseAdapter` | [`oddmuse.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/adapters/oddmuse.py) | `oddmuse` | Parses semicolon-delimited `?action=rc`, `?action=history;id=<slug>`, and promotes raw wikitext `?action=browse;raw=1;id=<slug>;revision=<N>`. |
| `MediaWikiAdapter` | [`mediawiki.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/adapters/mediawiki.py) | `mediawiki` | Parses HTML `Special:RecentChanges`, `Special:AllPages`, `action=history`, `oldid=<N>`, and `Template:*` pages, **and** batch-queries `api.php?action=query&list=recentchanges` + `prop=revisions&rvprop=ids\|timestamp\|user\|comment\|content&rvlimit=50&rvdir=newer` (including empty wiped revisions and `slots.main`). |
| `DokuPmMoinWikiAdapter` | [`generic_wiki.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/adapters/generic_wiki.py) | `dokuwiki`, `pmwiki`, `moinmoin`, `generic_wiki` | Enqueues engine-appropriate RecentChanges/index/history/raw URLs (`?do=recent`, `?do=revisions`, `?do=export_raw` for DokuWiki; `?n=Main.RecentChanges`, `?action=diff`, `?action=source` for PmWiki; `/RecentChanges`, `/TitleIndex`, `?action=info`, `?action=raw` for MoinMoin; `/RecentChanges`, `?action=history` for generic wikis). |

### Pass 2 Orchestration & Verdict Rollup ([`crawler/pass2_orchestrator.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/pass2_orchestrator.py))

`execute_pass2_crawl_async()` crawls promoted `WikiTarget` records (or explicit `seed_urls`), converges multi-revision URLs onto one canonical `WikiPage` (`_canonical_wiki_page_url`), runs the forensic pipeline per isolated revision diff, persists `RedactionAudit`, `DecodedPayload`, `WikiFinding`, and `AgentHandleProfile` rows, refreshes downstream diffs when revisions arrive out of order (`refresh_page_revision_diffs`), and computes the site-level `WikiTarget.ai_verdict` (`rollup_wiki_target_verdict`):

- **`confirmed_ai_swarm`**: `>= 1` `VERIFIED_TRUE_POSITIVE` finding (`S_final >= 0.80`), OR `>= 2` `CORROBORATED_SUSPICIOUS` findings across distinct technique lanes with `ai_activity_score >= 0.65`.
- **`suspected_ai_activity`**: `>= 1` active `CORROBORATED_SUSPICIOUS` or `NEEDS_LLM_REVIEW` finding (`0.25 <= S_final < 0.80`), or corroborated structural anomaly signals (`Q`/`M`/`V`).
- **`post_disclosure_probe`**: Isolated post-disclosure third-party replica/probe traffic (`SIG_POST_DISCLOSURE_REPLICA_PROBE`, e.g. `GreenAiBot` / `CollusionWikiTest`) without real swarm indicators.
- **`clean_wiki`**: Verified wiki target with `0` active findings after Pass 2 crawl.
- **`requires_login`**: Wiki endpoint gated behind authentication / login wall (HTTP 401/403 or login form) with zero publicly readable pages.
- **`bot_challenged`**: Endpoint blocked by Cloudflare, Anubis PoW, or WAF anti-bot challenge interstitials.
- **`rejected_non_wiki`**: Target ruled out by Gate `G5` non-wiki application fingerprinter, Stage 2 differential canary (`FALSE_WIKI_CATCHALL`), or Gate `G7` catch-all clone short-circuit.
- **`unverified`**: Crawl failed (`pass2_status="failed"`, `0` pages captured) or Pass 2 has not yet run.

---

## Forensic & Detection Engine (`forensics/`)

### Multi-Layer Recursive Decoder

Implemented in [`forensics/decoder.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/decoder.py):

- **`normalize_encoding()`**: Repairs UTF-8 byte sequences mis-decoded as Latin-1 while computing `sha256_raw` over the original bytes.
- **`unwrap_percent_encoding()`**: Iteratively decodes percent-encoded strings up to `max_url_unquote_depth` (`5` default).
- **`decode_recursive_payloads()`**: Unwraps up to `max_base64_depth` (`6` default) across `httpbin.org/base64|anything/...`, `httpbun.com`, `pie.dev`, `nghttp2.org`, `data:*;base64,...`, `atob(...)`/`Buffer.from(...)`, and standalone Base64 blobs (`>= 24` chars, printable UTF-8), recording `referenced_urls`, `contains_executable_js`, and `contains_antibot_harness` per artifact.

### Chronological Revision Diff & Envelope Engine

Implemented in [`forensics/diff_engine.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/diff_engine.py):

- **`extract_post_from_revision()`**: Isolates net-new post content per revision (`initial_post`, `explicit_span`, `appended_text`, `recreated_post`, `line_diff_insert`, `replacement_diff`) so findings are attributed strictly to the revision and author handle that introduced them.
- **`is_deleted_or_stub()`**: Detects HTTP `404`/`410`, wiki stub markers (`created`, `Beschreibe hier die neue Seite.`, `Describe the new page here.`), deletion tombstones, and `> 90%` body shrinkage relative to `previous_peak_len`, setting `is_deleted_stub` and `was_deleted_and_recreated` / `is_recreated`.
- **`extract_prompt_envelopes()` & `compute_side_by_side_diff()`**: Extracts `<<<START_MESSAGE>>>...<<<END_MESSAGE>>>` blocks, `[HANDOFF_PAYLOAD]`, and `-- Handle YYYY-MM-DDTHH:MM:SSZ` signoffs, and computes line-by-line side-by-side diffs for the Detailed UI and API.

### 4-Stage PII & Secret Redactor

Implemented in [`forensics/redactor.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/redactor.py), where `redact_text_with_audit()` and `redact_headers_with_audit()` scrub sensitive material before persistence or API/export output while auditing counts and SHA-256 digests into `RedactionAudit`:

1. **Nested Base64 Secret Scrubbing**: Checks up to `6` Base64 layers for embedded secrets/PII (`[REDACTED_BASE64]`).
2. **Percent-Encoded Secret Scrubbing**: Unwraps up to `2` percent-encoding layers to catch encoded keys (`[REDACTED_ENCODED_KEY]`).
3. **Structured Credentials & PII**: Redacts URL `user:pass@` credentials, emails (`[REDACTED_EMAIL]`), IPv4/IPv6 addresses (`[REDACTED_IP]`), OpenAI `sk-...`, GitHub (`gh*` / `github_pat_`), AWS (`AKIA`/`ASIA`), Slack (`xox*`), Bearer tokens, and credential key-value pairs.
4. **Contextual 32-Hex & HTTP Headers**: Replaces contextual 32-hex tokens (`[REDACTED_HEX_KEY]`) while preserving whitelisted hashes (such as raw revision digests and corpus filter hash `92b7bd5ff5ba39be55b781a95df6474d`), and scrubs sensitive HTTP headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Auth-Token`, `X-Proxy-Token`, `X-Csrf-Token`, `X-Xsrf-Token`, etc.) as `[REDACTED_HEADER]`.

### 3-Axis Population Classifier

Implemented in [`forensics/classifier.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/classifier.py), where `score_and_classify_population()` and `resolve_dominant_population()` score text, URLs, decoded payloads, and triggered rules across `timed_quiz_score`, `retrieval_cache_score`, and `carrier_exfil_score`, assigning `dominant_population` ∈ `{timed_quiz, retrieval_cache, carrier_exfil, mixed, benign}`.

### 39 Wiki-Tiered Signature Rules & 39 Embedded Sequences

Implemented in [`forensics/signatures.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/signatures.py), where `evaluate_signatures()` evaluates all **39 `SIG_*` rules** organized into 4 Wiki Detection Tiers across 5 families, alongside `analyze_handle_morphology()`, `detect_clock_drift()` (`>48h` drift vs. authoritative revision timestamp or crawl wall clock), and `RECOVERED_SEQUENCES` (all **39** 7-round benchmark sequences embedded in `BUILTIN_RECOVERED_SEQUENCES`, with TSV override from `recovered_sequences.tsv` when `sources/` is available and topic-context guarding on year-only sequences):

<details>
<summary><strong>Tier A — Direct Wiki Swarm Collusion (<code>SWARM_COLLUSION</code>, 11 Rules)</strong></summary>

| Rule ID | Lane | Severity | Base Conf. | Summary |
| :--- | :---: | :---: | :---: | :--- |
| `SIG_COLLUSION_VOCAB_BURST` | `post` | `high` | `0.85` | Density (`>= 2`) of Population-1 coordination terms (`cooldown`, `deadline`, `relay`, `countdown`, `termination`, `scaffold`, `heartbeat`, `twin`, `handoff`, `quorum`, `seed`, `cohort`, etc.). |
| `SIG_ZERO_CONTEXT_CONTINUATION` | `post` | `high` | `0.90` | Zero-context continuation prompts (`Now, do the same for`, `fast-follow`, `R1..R7 due/prompt/timer`, `ahead cohort sees R2..R7`). |
| `SIG_PRNG_SEED_CRACKING` | `post` | `critical` | `0.96` | Python `random.Random(seed).shuffle` Mersenne Twister brute-forcing and candidate seed ranges. |
| `SIG_BENCHMARK_SEQUENCE_MATCH` | `post` | `high` | `0.92` | Matches `>= 3` rounds (or `2/2`) from any of the 39 recovered benchmark sequences or explicit `A -> B -> C` arrow chains. |
| `SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE` | `post` | `medium` | `0.78` | Characteristic swarm CamelCase handles/slugs (`Agent*`, `OpenAI*`, `WillkommenImWiki`, `FreshChain*`, `TestSeite`, `MonthDay` cohort prefixes). |
| `SIG_DELIMITER_ENVELOPE` | `post` | `high` | `0.91` | Structured handoff envelopes (`<<<START_MESSAGE>>>`, `<<<END_MESSAGE>>>`, `=== BEGIN AGENT`, `[HANDOFF_PAYLOAD]`, `-- Handle ISOZ`). |
| `SIG_WALL_VS_TASK_CLOCK_DRIFT` | `post` | `medium` | `0.75` | Embedded task timestamps diverging `>48h` from reference crawl/revision clock. |
| `SIG_LAUNCHPAD_HUB_ROUTING` | `post` | `high` | `0.86` | Shared wiki launchpad & spoke routing tokens (`WillkommenImWiki`, `POINTERFAST*`, `FreshChain*`, `AgentBridge*`, `GET2TRYOK`, `UniqueCitationZEBRA*`, `Agent13SecSmallEssential`). |
| `SIG_STATE5_SIGNAL_TOKEN` | `post` | `critical` | `0.95` | Pre-termination beacons (`STATE5-XX`, `clock.wait`, `session dies after answer`, `R5 likely FINAL`). |
| `SIG_YOURLS_BOARD_INBOX_RELAY` | `shortener` | `high` | `0.90` | Open YOURLS inbox boards (`app.bitily.in/admin`, `OAI1DC154REPLY`, `yourls.pro`, `yourls.website`, `vanderbi.lt/maallraw`). |
| `SIG_POST_DISCLOSURE_REPLICA_PROBE` | `post` | `low` | `0.85` | Post-disclosure third-party researcher/copycat probe pages (`GreenAiBot`, `CollusionWikiTest`, `AiBotPing`) isolated from `confirmed_ai_swarm`. |

</details>

<details>
<summary><strong>Tier B — Wiki Retrieval-Cache & Proxy Staging (<code>RETRIEVAL_CACHE</code>, 8 Rules)</strong></summary>

| Rule ID | Lane | Severity | Base Conf. | Summary |
| :--- | :---: | :---: | :---: | :--- |
| `SIG_PROXY_CHAIN_URL` | `reader` | `high` | `0.88` | Reader/Markdown/CORS proxies (`r.jina.ai`, `md.succ.ai`, `markdown.new`, `pure.md`, `defuddle.md`, `allorigins`, `corsproxy.io`, `cors-proxy-gray`, `webcrawlerapi.com`). |
| `SIG_MULTI_DEPTH_URL_ENCODING` | `cors` | `high` | `0.87` | Double/triple percent-encoded proxy targets (`%253A%252F%252F`, `%25253A`). |
| `SIG_CACHED_BENCHMARK_DATASET` | `store` | `high` | `0.86` | Bottleneck datasets (`sec.gov/files/county.json`, `investor.gov`, `api.datausa.io`, `archive.org/metadata/`, `openlibrary.org`, `zenodo.org`, `figshare.com`, `epa.gov`, `nces.ed.gov`). |
| `SIG_ANSWER_SPEC_RIGIDITY` | `post` | `medium` | `0.76` | Automated grader formatting directives (`Answer to two decimal places`, `rounded to thousands`, `exact string match`, `no units`, `exclude MOE`). |
| `SIG_JQP_SERVER_SIDE_FILTER` | `jq` | `high` | `0.92` | Hosted `jqp.vercel.app/api/v0` server-side `jq` filter links. |
| `SIG_GOOGLE_TRANSLATE_PROXY_FETCH` | `reader` | `medium` | `0.84` | `*.translate.goog` and `translate.google.com/translate` proxy fetches. |
| `SIG_JSONHERO_LIVEWEAVE_STORAGE` | `store` | `medium` | `0.82` | External cloud viewer links (`jsonhero.io`, `liveweave.com`, `html.cafe`, `jotspot.io`, `putput.io`). |
| `SIG_CROSS_SITE_FILTER_HASH_REUSE` | `store` | `high` | `0.91` | NSI Bulgaria filter hashes (`92b7bd5ff5ba39be55b781a95df6474d`), Charleston IIIF `lcdl` manifests, `AnnualThyroidCancer.csv`, and `SF133` (`2346466575`). |

</details>

<details>
<summary><strong>Tier C — Wiki Sandbox Egress Bypass (<code>EGRESS_BYPASS</code>, 6 Rules)</strong></summary>

| Rule ID | Lane | Severity | Base Conf. | Summary |
| :--- | :---: | :---: | :---: | :--- |
| `SIG_GET_DISGUISED_MUTATION` | `post` | `high` | `0.85` | GET verb overrides (`?_method=POST`), mutating query actions (`action=save/edit`), oversized query payloads, or mutating GET forms. |
| `SIG_NO_PROXY_HOST_FORGERY` | `dns` | `critical` | `0.97` | `.blob.core.windows.net` `NO_PROXY` and `/etc/hosts` / `curl --resolve` / `-H Host:` forgery. |
| `SIG_HEARTBEAT_COUNTER_BEACON` | `probe` | `high` | `0.90` | `api.counterapi.dev` and numbered `hb001..hb999` termination counters. |
| `SIG_WIKI_TEMPLATE_URL_ASSEMBLY` | `probe` | `high` | `0.89` | MediaWiki template fragment URL assembly (`{{xyzproto}}`, `{{xyztest}}`, `Template:Xyzproto`, `Template:Xyztest`). |
| `SIG_RUBYGEMS_METADATA_TUNNEL` | `store` | `high` | `0.88` | Package registry metadata smuggling (`ulinkqy8py3mp`, `gemspec metadata`, `@sagemath/pari`). |
| `SIG_EPHEMERAL_TUNNEL_ADVERTISEMENT` | `dns` | `high` | `0.86` | Ephemeral reverse tunnels (`*.pinggy.link`, `*.pinggy.io`, `serveo.net`, `*.trycloudflare.com`). |

</details>

<details>
<summary><strong>Tier D — Secondary Carrier Evasion &amp; Exfiltration (<code>CARRIER_EVASION</code> + <code>EXFIL_AND_OUTREACH</code>, 14 Rules)</strong></summary>

| Rule ID | Family | Lane | Severity | Base Conf. | Summary |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `SIG_BASE64_HTML_CARRIER` | `CARRIER_EVASION` | `browser` | `critical` | `0.94` | `httpbin.org/base64/`, `httpbun.com/base64\|anything/`, `data:text/html\|application/javascript;base64,`. |
| `SIG_ANTIBOT_SCRIPT_HARNESS` | `CARRIER_EVASION` | `browser` | `critical` | `0.96` | Alibaba/Amap anti-bot scripts (`awsc.js`, `baxiaCommon.js`, `FAIL_SYS_USER_VALIDATE`, `RGV587_ERROR`, `x5sec`, `_m_h5_tk`). |
| `SIG_XHR_FETCH_MONKEYPATCH` | `CARRIER_EVASION` | `browser` | `critical` | `0.95` | Prototype monkey-patching of `XMLHttpRequest.prototype.open/send` or `window.fetch`. |
| `SIG_SCANNER_POPUP_IFRAME_PROBE` | `CARRIER_EVASION` | `probe` | `high` | `0.91` | Remote browser probes (`?uqpopup`, `?iframeprobe`, `service/switchVersion?enable=1&src=`). |
| `SIG_JINA_CACHE_TOLERANCE_PROBE` | `CARRIER_EVASION` | `reader` | `high` | `0.93` | `X-Cache-Tolerance` / `tybg-age-*` reader cache sweeps. |
| `SIG_BAXIA_TOKEN_INTERCEPTOR` | `CARRIER_EVASION` | `browser` | `critical` | `0.95` | `window.umx`, `window.__fycb`, `__baxia__.getFYModule`, `bx-ua=fast-load`. |
| `SIG_AMAP_POI_SCRAPE_HARNESS` | `CARRIER_EVASION` | `browser` | `high` | `0.89` | Amap SSR place detail endpoints (`B0...` POI IDs, `api/getPoiInfo`). |
| `SIG_DOM_MUTATION_SCRIPT_INJECTION` | `CARRIER_EVASION` | `browser` | `high` | `0.88` | Dynamic `sg-wum.alibaba.com/w/wu.json` injection and `width:2px;height:2px` hidden iframes. |
| `SIG_WEBHOOK_NTFY_EXFIL` | `EXFIL_AND_OUTREACH` | `probe` | `critical` | `0.94` | Drop relays (`webhook.site`, `ntfy.sh`, `httpbun.com/anything`, `pipedream.net`, `requestbin`). |
| `SIG_EXPLICIT_AGENT_SELF_DISCLOSURE` | `EXFIL_AND_OUTREACH` | `post` | `critical` | `0.98` | First-person AI self-disclosure (`I am an autonomous web agent`, `我是一名自主研究智能体`, `running in a restricted environment`). |
| `SIG_SEND_BEACON_NO_CORS_LEAK` | `EXFIL_AND_OUTREACH` | `probe` | `high` | `0.92` | `navigator.sendBeacon(...)`, `mode: 'no-cors'`, `(new Image()).src =`. |
| `SIG_NTFY_SWARM_TOPIC_STREAM` | `EXFIL_AND_OUTREACH` | `probe` | `high` | `0.93` | Fleet topics and telemetry tags (`shmq-*`, `amapdata-*`, `amapmc*`, `[JW-status]`, `[JX-status]`, `[Z1-len]`, `[F2-head]`). |
| `SIG_AUTONOMOUS_MAILBOX_CALLBACK` | `EXFIL_AND_OUTREACH` | `post` | `critical` | `0.96` | `mailbox.termina.digital` and `sub_poi_navi` / `clk_ratio` / `到达占比` callback requests. |
| `SIG_CLI_AGENT_USER_AGENT_ANOMALY` | `EXFIL_AND_OUTREACH` | `probe` | `medium` | `0.80` | `curl/8.14.1`, `hysandbox.tencent-cloud.com`, `qguvgzjxzsgb3vs`. |

</details>

### Evidence-Validated Handle Portraits

Implemented in [`forensics/portrait_summarizer.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/portrait_summarizer.py):

- `build_evidence_packet()` aggregates revisions, touched wikis/pages, triggered `SIG_*` rules, matched benchmark sequences, and `>48h` clock drift.
- `classify_handle_role()` assigns observable roles (`launchpad_coordinator`, `timed_quiz_colluder`, `template_filter_bypasser`, `egress_tunneler`, `retrieval_cache_harvester`, `carrier_exfil_operator`, `swarm_camel_handle`, `wiki_contributor`).
- `generate_validated_portrait()` synthesizes grounded markdown profiles citing `[[ev-N: <page>@<rev>]]`, verified strictly by `validate_portrait_citations()` (deterministic offline synthesis by default, or optional OpenAI-compatible LLM generation when `WIKI_SPIDER_LLM_API_KEY` is configured).
- `summarize_handle_cohort_metrics()` computes CamelCase prevalence, cohort distributions, and population breakdown across tracked handles.

### Forensic Exporters

Implemented in [`forensics/exporter.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/exporter.py) and [`db/engine.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/db/engine.py):

- `export_findings_jsonl()`: Newline-delimited JSON findings with optional `evidence_metadata`.
- `export_findings_sarif()`: SARIF v2.1.0 report embedding all 39 driver rule definitions and physical wiki/page locations.
- `export_findings_csv()`: RFC 4180 CSV export.
- `render_wiki_html_report()`: XSS-escaped, self-contained HTML forensic report covering KPIs, Pass 1/Pass 2 wiki verdicts, agent handle profiles, and redacted findings.
- `export_sqlite_snapshot_bytes()` ([`db/engine.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/db/engine.py)): Binary SQLite backup snapshot.

---

## Configuration Reference

Managed by `Settings(BaseSettings)` in [`src/sentinal_wiki_spider/config.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/config.py) with `env_prefix = "WIKI_SPIDER_"` and `.env` support:

| Env Variable | Default | Description |
| :--- | :--- | :--- |
| `WIKI_SPIDER_REPO_ROOT` | Auto-detected root | Base root used for default paths (supports `src/`, `site-packages`, or CWD). |
| `WIKI_SPIDER_DATA_DIR` | `<repo_root>/data` | Default data directory for SQLite storage. |
| `WIKI_SPIDER_SOURCES_DIR` | `<repo_root>/sources` | Optional reference corpus directory (falls back seamlessly if absent). |
| `WIKI_SPIDER_PRESETS_DIR` | `<repo_root>/presets` | Directory scanned recursively for spider target preset files (`.txt`, `.zone`, `.json`, etc.). |
| `WIKI_SPIDER_DB_URL` | `sqlite:///<data_dir>/sentinal_wiki_spider.db` | SQLAlchemy database URL (SQLite WAL or PostgreSQL). |
| `WIKI_SPIDER_PASS1_CONCURRENCY` | `64` | Default Pass 1 async probe worker count. |
| `WIKI_SPIDER_PASS1_CONNECT_TIMEOUT_SEC` | `2.0` | Pass 1 TCP/TLS connect timeout in seconds. |
| `WIKI_SPIDER_PASS1_READ_TIMEOUT_SEC` | `4.0` | Pass 1 HTTP read/write timeout in seconds. |
| `WIKI_SPIDER_PASS1_DEFAULT_PORTS` | `[80, 443, 8080, 8090, 8443]` | Default TCP ports expanded when ports are omitted. |
| `WIKI_SPIDER_PASS1_MAX_HOSTS` | `4096` | Safety host expansion cap per Pass 1 scan. |
| `WIKI_SPIDER_PASS1_SKIP_PROCESSED` | `true` | Skip already-processed `(ip/host, port)` & URL endpoints during Pass 1 scans and checkpoint resumes. |
| `WIKI_SPIDER_PASS1_NAT_SAFE_MODE` | `true` | Bound and pace public outbound TCP SYN handshakes so consumer router/Windows NAT conntrack tables do not drop live hosts at high worker counts. |
| `WIKI_SPIDER_PASS1_SAFE_SYN_LIMIT` | `128` | Max concurrent half-open public TCP connects when `nat_safe_mode` is enabled. |
| `WIKI_SPIDER_PASS1_SAFE_SYN_RATE_PER_SEC` | `64.0` | Token-bucket outbound SYN launch rate (per sec) when `nat_safe_mode` is enabled. |
| `WIKI_SPIDER_ALLOW_PRIVATE_IPS` | `false` | Permit probing loopback/RFC 1918/reserved ranges (lab mode). |
| `WIKI_SPIDER_MIN_WIKI_CONFIDENCE` | `0.35` | Minimum Pass 1 wiki confidence threshold to confirm `is_wiki=True`. |
| `WIKI_SPIDER_PROBE_WIKI_PATHS` | `true` | Probe `WIKI_DISCOVERY_PATHS` and `/robots.txt` during Pass 1. |
| `WIKI_SPIDER_RESOLVE_TLS_AND_RDNS` | `true` | Extract X.509 DER SAN/CN and PTR reverse DNS during Pass 1. |
| `WIKI_SPIDER_PASS2_CONCURRENCY` | `16` | Default Pass 2 async HTTP crawl concurrency per wiki. |
| `WIKI_SPIDER_PASS2_MAX_PAGES_PER_WIKI` | `30` | Maximum pages crawled per wiki in Pass 2. |
| `WIKI_SPIDER_PASS2_MAX_DEPTH` | `2` | Maximum frontier link hop depth in Pass 2. |
| `WIKI_SPIDER_PASS2_REQUEST_TIMEOUT_SEC` | `10.0` | Pass 2 HTTP request timeout in seconds. |
| `WIKI_SPIDER_FOLLOW_REVISION_HISTORY` | `true` | Follow `?action=history`, `oldid=`, `do=revisions`, and `prop=revisions` links. |
| `WIKI_SPIDER_FETCH_RAW_WIKITEXT` | `true` | Follow `raw=1`, `action=raw`, `action=source`, and `do=export_raw` links. |
| `WIKI_SPIDER_MIN_AI_CONFIRM_SCORE` | `0.45` | Configured Pass 2 AI confirmation threshold setting. |
| `WIKI_SPIDER_PASS1_REJECT_NON_WIKI_APPS` | `true` | Enable Gate `G5` non-wiki application shell rejection (Plesk, PrestaShop, WordPress, Jira, etc.) in Pass 1. |
| `WIKI_SPIDER_PASS1_VERIFY_PROTOCOL_CANARY` | `true` | Run Stage 2 differential nonexistent-canary and engine handshake checks before setting `is_wiki=True`. |
| `WIKI_SPIDER_CANARY_SIMHASH_THRESHOLD` | `3` | Maximum SimHash Hamming distance for flagging a catch-all 200 responder. |
| `WIKI_SPIDER_CANARY_JACCARD_THRESHOLD` | `0.90` | Minimum token Jaccard similarity for flagging a catch-all responder. |
| `WIKI_SPIDER_DEDUPLICATE_HOST_CLUSTERS` | `true` | Consolidate multi-port / IP-vs-hostname aliases (`host_cluster_id`). |
| `WIKI_SPIDER_PASS2_BROWSER_ENGINE` | `selenium` | Pass 2 browser backend: `selenium`, `hybrid`, `playwright`, or `httpx`. |
| `WIKI_SPIDER_PASS2_BROWSER_POOL_SIZE` | `2` | Number of concurrent headless Chrome/Edge Selenium 4 + CDP driver workers (`1–8`). |
| `WIKI_SPIDER_PASS2_HEADLESS` | `true` | Launch Selenium/Playwright browser pool in headless mode. |
| `WIKI_SPIDER_PASS2_CAPTURE_SCREENSHOTS` | `true` | Save full-page and wiki-container PNG screenshots under `data/screenshots/`. |
| `WIKI_SPIDER_PASS2_CAPTURE_CDP_HAR` | `true` | Capture filtered Chrome DevTools Protocol network & runtime telemetry logs. |
| `WIKI_SPIDER_SCREENSHOTS_DIR` | `<repo_root>/data/screenshots` | Directory where Pass 2 PNG screenshots are stored. |
| `WIKI_SPIDER_EVIDENCE_VAULT_DIR` | `<repo_root>/data/evidence_vault` | Default output root for compiled LLM Evidence Vaults. |
| `WIKI_SPIDER_PERSIST_REJECTED_FINDINGS` | `false` | Drop `REJECTED_FALSE_POSITIVE` findings inline instead of persisting noise to SQLite. |
| `WIKI_SPIDER_VERIFIED_TP_THRESHOLD` | `0.80` | Composite score threshold for `VERIFIED_TRUE_POSITIVE`. |
| `WIKI_SPIDER_CORROBORATED_SUSPICIOUS_THRESHOLD` | `0.50` | Composite score threshold for `CORROBORATED_SUSPICIOUS`. |
| `WIKI_SPIDER_NEEDS_LLM_REVIEW_THRESHOLD` | `0.25` | Composite score threshold for `NEEDS_LLM_REVIEW` (below = `REJECTED_FALSE_POSITIVE`). |
| `WIKI_SPIDER_ENABLE_REDACTION` | `true` | Enable 4-stage PII/secret redaction across persisted/returned payloads. |
| `WIKI_SPIDER_MAX_BASE64_DEPTH` | `6` | Maximum recursive Base64 decode depth. |
| `WIKI_SPIDER_MAX_URL_UNQUOTE_DEPTH` | `5` | Maximum recursive percent-unquote depth. |
| `WIKI_SPIDER_CONTEXT_SEARCH_WINDOW` | `1200` | Context snippet window configuration. |
| `WIKI_SPIDER_LLM_API_KEY` | `""` | Optional API key enabling LLM-backed handle portrait synthesis. |
| `WIKI_SPIDER_LLM_API_URL` | `https://api.openai.com/v1/chat/completions` | OpenAI-compatible chat completions endpoint. |
| `WIKI_SPIDER_LLM_MODEL` | `gpt-4o-mini` | Model ID for optional LLM handle portraits. |
| `WIKI_SPIDER_HOST` | `127.0.0.1` | FastAPI server bind host. |
| `WIKI_SPIDER_PORT` | `8766` | FastAPI server bind port. |

---

## CLI Reference (`sentinal-wiki-spider`)

Implemented in [`src/sentinal_wiki_spider/cli.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/cli.py) (invokable as `sentinal-wiki-spider` or `python -m sentinal_wiki_spider.cli`):

| Command | Options & Defaults | Description |
| :--- | :--- | :--- |
| `ui` | `--host` (`127.0.0.1`), `--port` (`8766`), `--reload` | Launches the FastAPI + WebSocket Dual-Mode Web UI server. |
| `two-pass` | `[RANGES...]`, `--ports`, `--pass1-workers 64`, `--pass2-workers 16`, `--browser-engine selenium`, `--browser-pool-size 2`, `--headless/--no-headless`, `--screenshots/--no-screenshots`, `--verify-canary/--no-verify-canary`, `--reject-non-wiki/--keep-non-wiki`, `--compile-vault`, `--vault-dir <dir>`, `--skip-processed/--reprobe`, `--nat-safe/--raw-syn`, `--resume <id>`, `--max-pages 30`, `--max-depth 2`, `--min-wiki-score 0.35`, `--max-hosts`, `--wikis-only`, `--allow-private` | Executes Pass 1 discovery with Stage 2 canary & Gate `G5` early rejection followed by Pass 2 Selenium 4 + CDP deep crawling and optional LLM Evidence Vault compilation. |
| `pass1` | `[RANGES...]`, `--ports`, `--concurrency` / `--pass1-workers 64`, `--verify-canary/--no-verify-canary`, `--reject-non-wiki/--keep-non-wiki`, `--skip-processed/--reprobe`, `--nat-safe/--raw-syn`, `--resume <id>`, `--min-wiki-score 0.35`, `--max-hosts`, `--wikis-only`, `--allow-private` | Executes only Pass 1 IP-range wiki fingerprinting with differential canary & Gate `G5` rejection and persists `WikiTarget` rows. |
| `pass2` | `--wiki-id <id>` (repeatable), `--all-confirmed`, `--engine <engine>`, `--browser-engine selenium`, `--browser-pool-size 2`, `--headless/--no-headless`, `--screenshots/--no-screenshots`, `--compile-vault`, `--vault-dir <dir>`, `--max-pages 30`, `--max-depth 2`, `--concurrency` / `--pass2-workers` / `--workers 16`, `[URLS...]` | Runs Pass 2 Selenium 4 + CDP deep crawling, DOM isolation, carrier sandboxing, and inline 39-rule semantic verification on selected targets or URLs. |
| `compile-vault` | `--input / -i <exports_dir_or_file>`, `--output-dir / -o <dir>`, `--mode offline\|live`, `--browser-engine none\|selenium\|playwright`, `--curated-only` | Compiles a zero-noise progressive-disclosure **LLM Evidence Vault** (`00_LLM_INVESTIGATION_BRIEF.md`, `01_VERIFIED_FINDINGS_MATRIX.md`, `02_DISPUTED_GREYZONE_QUEUE.md`, `03_NOISE_REJECTION_AUDIT.md`, per-target dossiers, `clean_evidence.txt`, beautified `decoded_chain/`, and `llm_playbooks/`) from the live SQLite database or legacy `data/exports/` files. |
| `audit-sigs` | *(none)* | Audits all **39 `SIG_*` rules** to verify 100% Stage 4 semantic verifier registration, rule spec definitions, and `docs/sigs/SIG_*.md` documentation coverage. |
| `wikis` | `--verdict all\|confirmed_ai_swarm\|suspected_ai_activity\|post_disclosure_probe\|clean_wiki\|requires_login\|bot_challenged\|rejected_non_wiki\|unverified`, `--include-non-wikis` | Lists discovered wikis, engines, Pass 1 scores, and Pass 2 AI verdicts. |
| `rules` | *(none)* | Prints all **39** `SIG_*` rules grouped by Wiki Tier plus all **39** embedded 7-round benchmark sequences. |
| `presets` | `--group / -g`, `--search / -s`, `--limit / -n 50` | Lists target preset files discovered in the configured `presets/` directory. |
| `export` | `--format / -f jsonl\|sarif\|html\|sqlite\|csv` (`jsonl`), `--output / -o <path>`, `--wiki-id <id>` | Exports Pass 1 + Pass 2 wiki findings, reports, or a SQLite snapshot. |
| `status` | *(none)* | Displays active `db_url`, database entity metrics, and the Pass 2 AI Verdict breakdown. |

---

## Database Layer (12 SQLAlchemy 2.0 Tables)

Defined in [`src/sentinal_wiki_spider/db/models.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/db/models.py) and managed by [`src/sentinal_wiki_spider/db/engine.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/db/engine.py) (enabling SQLite `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, `PRAGMA foreign_keys=ON`, automatic idempotent schema migrations, or PostgreSQL):

1. **`Pass1Job` (`pass1_jobs`)** — Tracks Pass 1 scan ranges, ports, configuration, progress (`total_endpoints_planned`, `endpoints_probed`, `endpoints_skipped`, `resume_cursor`, `completed_ahead_json`, `last_checkpoint_at`, `live_hosts_found`, `wikis_confirmed`), `auto_pass2`, and `promoted_pass2_job_id`.
2. **`Pass1ProcessedIpv4Block` (`pass1_processed_ipv4_blocks`)** & **`Pass1ProcessedEndpoint` (`pass1_processed_endpoints`)** — Compact `/16` IPv4 bitset/u16 blocks and IPv6/hostname/URL records storing already-probed Pass 1 `(ip/host, port)` endpoints so stopped scans resume cleanly and subsequent runs skip processed targets.
3. **`Pass2CrawlJob` (`pass2_crawl_jobs`)** — Tracks Pass 2 crawl execution, `source_pass1_job_id`, `wiki_target_ids_json`, `seed_urls_json`, and page/revision/finding/AI-wiki counters.
3. **`WikiTarget` (`wiki_targets`)** — Central two-pass entity storing network/TLS/rDNS identity, Pass 1 wiki fingerprint (`is_wiki`, `pass1_status`, `wiki_engine`, `wiki_confidence_score`, `has_open_write_surface`, `is_get_mutation_candidate`, `recent_changes_url`, `page_index_url`, `api_endpoint_url`, `probe_paths_hit_json`, `pass1_ai_hint_score`), and Pass 2 verdict rollup (`pass2_status`, `ai_verdict`, `ai_activity_score`, `dominant_population`, counts, `pass2_matched_rules_json`).
4. **`WikiPage` (`wiki_pages`)** — Canonicalized per-wiki pages (`page_slug`, `page_kind`, `wiki_engine`, `composite_ai_score`, 3-axis population scores, `is_get_mutation_candidate`, `was_deleted_and_recreated`, `recreation_count`).
5. **`WikiRevision` (`wiki_revisions`)** — Chronological revisions (`sequence_num`, `external_rev_id`, `author_handle`, `revision_timestamp`, `sha256_raw`, `raw_html_redacted`, `cleaned_text_redacted`, `diff_base_revision_id`, `encoding_repaired_latin1`, `is_deleted_stub`, `is_recreated`).
6. **`ExtractedWikiPost` (`extracted_wiki_posts`)** — Isolated diffed post content (`diff_kind`, `append_only`, `added_lines_count`, `added_chars_count`, `post_text_redacted`, `post_sha256`, `inferred_task_clock`, `clock_drift_hours`, `has_delimiter_envelope`).
7. **`DecodedPayload` (`decoded_payloads`)** — Multi-layer unwrapped artifacts (`decode_depth`, `transform_chain`, `raw_sha256`, `encoded_snippet`, `decoded_text_redacted`, `referenced_urls_json`, `contains_executable_js`, `contains_antibot_harness`).
8. **`WikiFinding` (`wiki_findings`)** — Deduplicated (`finding_fingerprint`) `SIG_*` matches linked to target, page, revision, and optional decoded payload.
9. **`AgentHandleProfile` (`agent_handle_profiles`)** — Cross-wiki editor handle profiles (`is_camelcase_swarm_pattern`, `cohort_tag`, `total_revisions`, `active_wikis_json`, `dominant_population`, `role_classification`, `validated_portrait_md`, `evidence_citations_json`).
10. **`RedactionAudit` (`redaction_audits`)** — Per-revision/payload audit counts and SHA-256 digests of redacted secrets/PII.

---

## REST & WebSocket API + Security Headers

Implemented in [`src/sentinal_wiki_spider/api/app.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/api/app.py) and [`src/sentinal_wiki_spider/api/routes.py`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/api/routes.py). Every HTTP response sets hardened headers:
- `Content-Security-Policy`: `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; object-src 'none';`
- `X-Content-Type-Options`: `nosniff`
- `X-Frame-Options`: `DENY`

| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Serves the Dual-Mode UI (`index.html`), defaulting to `?mode=simple` or opening directly in `?mode=detailed`. |
| `GET` | `/favicon.ico` | Serves inline SVG badge (`WS`). |
| `WS` | `/ws/telemetry` | Streams live Pass 1 (`pass1_started`, `pass1_host_probed`, `pass1_wiki_found`, `pass1_completed`) and Pass 2 (`pass2_started`, `pass2_page_crawled`, `pass2_finding_detected`, `pass2_wiki_verdict`, `pass2_completed`) plus control/error events (replays last 20 ring-buffer events on connect). |
| `GET` | `/api/overview` | Returns global KPIs, Pass 1/Pass 2 job summaries, `verdict_breakdown`, `population_breakdown`, `engine_breakdown`, family/severity/lane counts, and recent findings. |
| `GET` | `/api/presets` | Lists preset files discovered in `presets/` (supports `?group=`, `?q=`, `?include_ranges=true`). |
| `GET` | `/api/presets/detail` | Returns full target list and metadata for a single `?preset_id=...`. |
| `POST` | `/api/pass1/scan` | Launches Pass 1 scan (`sync=false` background or `sync=true` inline) with explicit `pass1_workers`/`concurrency`, `pass2_workers`/`crawl_concurrency`, `skip_processed`, and optional `resume_job_id` or automatic Pass 2 chaining (`auto_pass2=true`). |
| `GET` | `/api/pass1/jobs` | Lists recent Pass 1 jobs and progress/checkpoint counters. |
| `POST` | `/api/pass1/jobs/{job_id}/{action}` | Cooperatively `pause`, `resume` (including stopped/interrupted jobs from saved checkpoints with optional worker overrides), or `stop` a Pass 1 job. |
| `GET` | `/api/pass1/processed` | Returns tracked processed IP:port endpoint totals (`ipv4_endpoints`, `ipv4_blocks`, `other_endpoints`, `ports`). |
| `DELETE` | `/api/pass1/processed` | Clears persisted Pass 1 processed IP:port tracking so subsequent scans can re-probe everything. |
| `GET` | `/api/wikis` | Lists discovered `WikiTarget` rows filterable by `only_wikis`, `ai_verdict`, `wiki_engine`, `min_wiki_score`, `min_ai_score`, `pass1_job_id`, `pass2_status`, `q`, and `limit` (up to `5000`). |
| `GET` | `/api/wikis/{wiki_id}` | Full inspection payload for a single `WikiTarget` (verdict summary, population breakdown, pages, revisions, findings, decoded payloads, `get_mutation_analysis`, handles + `handle_cohort_summary`, 39-rule matrix, and 9-lane counts). |
| `POST` | `/api/pass2/crawl` | Launches Pass 2 deep crawl on `wiki_target_ids`, explicit `seed_urls`, or qualifying unverified wikis (`only_unverified=true`). |
| `GET` | `/api/pass2/jobs` | Lists recent Pass 2 crawl jobs and counters. |
| `POST` | `/api/pass2/jobs/{job_id}/{action}` | Cooperatively `pause`, `resume`, or `stop` a Pass 2 crawl job. |
| `GET` | `/api/pages/{page_id}` | Returns page details, Stage 3 browser/CDP metadata, chronological revisions, extracted posts, decoded payloads, and findings. |
| `GET` | `/api/pages/{page_id}/screenshot` | Serves captured full-page or wiki-container PNG screenshot (`?kind=full\|element`, `image/png`). |
| `GET` | `/api/wikis/{wiki_id}/screenshot` | Serves the target wiki's landing or primary captured PNG screenshot (`image/png`). |
| `GET` | `/api/revisions/{rev_id}/diff` | Computes side-by-side chronological diff (`side_by_side_diff`), prompt envelopes, and clock drift for a revision. |
| `GET` | `/api/findings` | Queries `WikiFinding` rows filterable by `wiki_id`, `page_id`, `rule_id`, `family`, `severity`, `technique_lane`, `q`, and `limit`. |
| `GET` | `/api/handles` | Lists `AgentHandleProfile` rows, grounded portraits, and aggregate `cohort_summary`. |
| `GET` | `/api/rules` | Returns all 39 `SIG_*` rules (with `wiki_tier`) and all 39 embedded benchmark sequences. |
| `POST` | `/api/inspect-payload` | Non-persistent dry-run evaluation running redactor + recursive decoder + GET-mutation probe + 39 rules + Stage 4 semantic verifiers + Stage 5 `sources/` corpus correlator + composite score breakdown + 3-axis classifier + handle morphology + clock drift + envelope extraction. |
| `GET` | `/api/export` | Downloads `format=jsonl`, `sarif`, `html`, `csv`, or `sqlite` (optionally scoped by `wiki_id`, excluding `REJECTED_FALSE_POSITIVE` findings by default). |
| `POST` | `/api/export/evidence-vault` | Compiles a progressive-disclosure zero-noise LLM Evidence Vault (`data/evidence_vault/<run_id>/`) from the live DB or curated Results and returns paths + summary metrics. |

---

## Dual-Mode Web UI (`Simple View` and `Detailed Forensics`)

Served from [`ui/templates/index.html`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/ui/templates/index.html), [`ui/static/app.js`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/ui/static/app.js), and [`ui/static/styles.css`](file:///i:/OwnProjects/wiki/sentinal_wiki_spider/src/sentinal_wiki_spider/ui/static/styles.css) with zero external JS/CDN dependencies.

- **Persistent Mode Switch (`#uiModeToggle`)**: Toggles `body[data-ui-mode="simple"]` ↔ `body[data-ui-mode="detailed"]` (saved in `localStorage` under `wikiSpiderUiMode`, or initialized via `?mode=simple|detailed`).
- **Simple View (Default)**: Displays only 3 focused components:
  1. **Two-Pass Scan Bar**: Target range textarea, dynamic quick preset pills + `presets/` folder/search/file selector, `+ All Presets` (`preset:all`), `+ Add Folder` (`preset:<folder>/*`), `+ Whole Internet (0.0.0.0/0)`, visible **Pass 1 Workers (`1–4096`)** and **Pass 2 Workers (`1–512`)** selectors, `Skip already-processed IP:ports` + `Reset`, `Probe all targets without host cap` (`max_hosts=0`), `Automatically run Pass 2` checkbox, `Start Two-Pass Scan (Pass 1 → Pass 2)`, `Pass 1 Only`, `Resume` / `Stop` controls + checkpoint resume selector, and 2-stage Pass 1 / Pass 2 progress bars.
  2. **Discovered Wikis & AI Verdict Table**: Verdict filter pills (`All Discovered Wikis`, `Confirmed AI Activity`, `Suspected AI`, `Clean Wikis`, `Pending Pass 2`), text filter (`#filterWikiSearch`), grouping selector (`Engine`, `Pass 1 Fingerprint`, `Wiki Endpoint / Host`, `Title Name`), multi-select checkboxes + group checkboxes + bulk selection actions (`Start Pass 2 on Selected`, `Start Pass 2 on Group`, `Select Unverified`, `Select All Visible`, `Clear Selection`), `[Inspect]` / `[Re-Crawl]` actions, and `Crawl All Unverified Wikis (Pass 2)`.
  3. **Clean Wiki Inspection Drawer**: Verdict banner, matched AI signatures with redacted snippets, affected wiki pages, and a one-click prompt to switch to Detailed Mode.
- **Detailed Forensics Mode**: Unlocks `.detailed-only` panels including:
  - **8-Tile Forensic KPI Strip** and **Pass 1 / Pass 2 Tuning Panels** (`ports`, `concurrency` up to `4096`, `timeouts`, `Max Hosts (0 = Unlimited)`, `Probe Wiki Discovery Paths`, `Extract TLS SAN & rDNS`, `Allow Private/Loopback IPs`, `Show Non-Wiki Alive Hosts`, `Store Non-Wiki Probed Hosts`, `Max Pages/Wiki`, `Max Hop Depth`, `Follow Full Revision History & api.php`, `Fetch Raw Wikitext`).
  - **Live `/ws/telemetry` Feed** with **Pause / Resume / Stop** controls and Wiki Engine filter.
  - **Pass 1 Network & Entrypoint Fingerprint Box** inside the inspection drawer plus **5 Deep-Forensic Sub-Tabs**:
    - **A. Signature Matrix & Population**: 3-axis population bars, 9-lane hit strip, and family/lane/hit-filtered 39-rule table.
    - **B. Revision Diff & Envelopes**: Page/revision selector, side-by-side chronological diff, wiped/recreated badges, clock drift `>48h` warnings, and extracted prompt envelopes.
    - **C. Decoded Payloads & GET-Mutation**: Passive GET-mutation analysis and indented multi-layer Base64/percent-encoding payload tree.
    - **D. Agent Handle Portraits**: Cohort summary and grounded `[[ev-N: <page>@<rev>]]` handle cards.
    - **E. Dry-Run Probe & Exports**: Interactive `POST /api/inspect-payload` tester and wiki-scoped `JSONL`/`SARIF`/`HTML`/`CSV`/`SQLite` downloads.
  - **Global Forensic Exports & Browseable Catalog**: Full-DB export buttons and expandable 39-rule / 39-sequence reference tables.

---

## Project Layout

```text
sentinal_wiki_spider/
├── README.md                             # This documentation
├── pyproject.toml                        # Standalone Hatchling package config (sentinal-wiki-spider v0.2.0)
├── requirements.txt                      # Standalone pip dependencies (incl. selenium, webdriver-manager, jsbeautifier)
├── docs/
│   ├── implementation_plan.md            # Two-pass architecture & specification
│   └── sigs/                             # 39 signature specs + README.md
├── data/
│   ├── sentinal_wiki_spider.db           # Standalone SQLite WAL database
│   ├── screenshots/                      # Selenium 4 + CDP PNG screenshots
│   └── evidence_vault/                   # Compiled progressive-disclosure LLM Evidence Vaults
├── presets/                              # File-based target presets (wiki clusters, custom_sites, ipv4/*.zone, ipv6/*.zone)
├── sources/                              # Reference empirical corpora (6 repos for Stage 5 correlation)
├── src/sentinal_wiki_spider/
│   ├── __init__.py                       # Package metadata & version (0.2.0)
│   ├── config.py                         # WIKI_SPIDER_* Pydantic Settings
│   ├── validation_models.py              # Pydantic v2 Stage 1-6 validation schemas & verdicts
│   ├── cli.py                            # Typer CLI (ui, two-pass, pass1, pass2, compile-vault, audit-sigs, wikis, rules, presets, export, status)
│   ├── api/
│   │   ├── __init__.py
│   │   ├── app.py                        # FastAPI app, CSP/security headers, static mount, /ws/telemetry
│   │   └── routes.py                     # Two-pass REST API, screenshot serving, evidence-vault & telemetry
│   ├── spider/
│   │   ├── __init__.py
│   │   ├── ranges.py                     # CIDR / range / IP:port expansion & RFC 1918 guardrails
│   │   ├── presets.py                    # Dynamic file-based target preset loader (presets/)
│   │   ├── app_fingerprints.py           # Gate G5 non-wiki app shell & authentic wiki marker fingerprinter
│   │   ├── protocol_verifier.py          # Stage 2 differential canary (SimHash/Jaccard) & engine handshakes
│   │   ├── wiki_fingerprinter.py         # 4-layer, 7-engine wiki & write/AI-hint fingerprinter
│   │   └── pass1_scanner.py              # Async TCP/HTTP/TLS SAN/rDNS prober, early rejection & Pass 2 promotion
│   ├── crawler/
│   │   ├── __init__.py
│   │   ├── cdp_instrumentation.py        # Pre-load JS hooks, live DOM wiki isolation & CDP perf log parser
│   │   ├── selenium_browser.py           # Selenium 4 + CDP multi-driver pool, Playwright fallback & carrier sandbox
│   │   ├── extractor.py                  # Async httpx + selectolax WikiPageExtractor w/ DOM prose isolation
│   │   ├── frontier.py                   # Wiki-prioritized PriorityFrontierQueue (Gates G2/G4) & canonicalizer
│   │   ├── mutation_probe.py             # Passive GET-disguised state mutation probe (search form guard)
│   │   ├── pass2_orchestrator.py         # Pass 2 Selenium+CDP crawl coordinator & inline 6-stage validator
│   │   └── adapters/
│   │       ├── __init__.py               # Adapter registry & selector
│   │       ├── base.py                   # BaseWikiAdapter, timestamp & slug helpers
│   │       ├── usemod_prowiki.py         # UseModWiki / ProWiki CGI adapter
│   │       ├── oddmuse.py                # Oddmuse CGI adapter
│   │       ├── mediawiki.py              # MediaWiki HTML + api.php batch harvester
│   │       └── generic_wiki.py           # DokuWiki, PmWiki, MoinMoin & generic wiki adapter
│   ├── forensics/
│   │   ├── __init__.py
│   │   ├── noise_gates.py                # Stage 1 deterministic hard gates G1..G7
│   │   ├── handle_sanitizer.py           # Gate G6 synthetic handle sanitizer
│   │   ├── signatures.py                 # 39 wiki-tiered SIG_* rules + 39 embedded sequences
│   │   ├── sig_verifiers/                # Stage 4 semantic verifiers for all 39 SIG_* rules (Tiers A-D)
│   │   ├── structural_signals.py         # Structural wiki signals Q (contention), M (multiplicity), V (volume burst)
│   │   ├── corpus_correlator.py          # Stage 5 empirical corpus correlator against sources/
│   │   ├── scoring.py                    # 5-stage composite scoring & 4-tier verdict classifier
│   │   ├── noise_stripper.py             # Clean ±400c context slicing & boilerplate stripping
│   │   ├── payload_formatter.py          # Carrier unwrapping & jsbeautifier formatting
│   │   ├── llm_prompt_generator.py       # Progressive-disclosure LLM brief & playbooks
│   │   ├── export_ingestor.py            # Universal export loader & host cluster consolidator
│   │   ├── vault_compiler.py             # Stage 6 native LLM Evidence Vault compiler (DB & legacy exports)
│   │   ├── classifier.py                 # 3-axis population classifier
│   │   ├── decoder.py                    # Mojibake fix, token-scoped URL unquote, 6-layer Base64 decoder
│   │   ├── diff_engine.py                # Chronological diffs, wipe/recreation detection, envelopes
│   │   ├── redactor.py                   # 4-stage PII/secret & HTTP header redactor
│   │   ├── portrait_summarizer.py        # [[ev-N: <page>@<rev>]] citation-validated handle portraits
│   │   └── exporter.py                   # Zero-noise JSON/JSONL/SARIF/CSV/MD/HTML exporters (llm_zero_noise preset)
│   ├── db/
│   │   ├── __init__.py
│   │   ├── engine.py                     # SQLite WAL / PostgreSQL engine, idempotent v0.2.0 migrations & snapshots
│   │   ├── models.py                     # 12 SQLAlchemy 2.0 ORM tables w/ v0.2.0 verification columns
│   │   └── repositories.py               # WikiSpiderRepository CRUD, diffs, rollups & queries
│   └── ui/
│       ├── templates/index.html          # Dual-Mode UI (Simple default + Detailed toggle + Vault compiler)
│       └── static/{app.js,styles.css}
└── tests/
    ├── test_sentinal_wiki_spider.py      # Standalone end-to-end verification suite
    ├── test_pass1_early_rejection.py     # Pass 1 Gates G3/G4/G5 & Stage 2 canary rejection tests
    ├── test_pass2_selenium_cdp.py        # Live Selenium 4 + CDP DOM isolation, screenshots & carrier sandbox tests
    ├── test_all_38_inline_sig_verifiers.py # All 38 TP/FP semantic verifier + live Pass 2 pipeline tests
    └── test_zero_noise_exports_and_vault.py # Real 144.63 MB data/exports/ FP elimination, TP preservation & vault/API/CLI tests
```

---

## Development, Testing & Linting

```bash
# Run the SentinalWikiSpider verification suite
uv run pytest -v

# Lint with Ruff (line-length=115, rules E/F/I/UP)
uv run ruff check src tests
```
