# SentinalWikiSpider (Pass 2)

Standalone **Pass 2 Deep Wiki Crawler, Selenium 4 + CDP DOM/Carrier Verifier & 39-Rule Autonomous AI Forensic Detector**.

`sentinal-wiki-spider` ingests confirmed wiki targets discovered by Pass 1 (`sentinal-wiki-crawler`) — via canonical `DiscoveredWikiTargetRecord` JSONL/JSON bundles, CSV, seed URL lists, read-only Pass 1 SQLite databases, or the Pass 1 REST API (`http://127.0.0.1:8765`) — and executes deep wiki crawling, 39-signature (`SIG_*`) 6-stage forensic verification, agent handle profiling, and progressive-disclosure LLM Evidence Vault compilation.

## Quickstart

```bash
uv sync
uv run sentinal-wiki-spider audit-sigs
uv run sentinal-wiki-spider ui --host 127.0.0.1 --port 8766
```

## Pass 1 → Pass 2 Target Ingestion & Crawling

```bash
# Import Pass 1 JSONL handoff targets and launch Pass 2 crawl
uv run sentinal-wiki-spider crawl --input-targets pass1_targets.jsonl --browser-engine selenium

# Or pull directly from a running Pass 1 Discovery API
uv run sentinal-wiki-spider import-targets http://127.0.0.1:8765 --crawl

# Or read directly from a Pass 1 SQLite database
uv run sentinal-wiki-spider crawl --from-pass1-db ../sentinal_wiki_crawler/data/sentinal_wiki_crawler.db
```

## Wiki Presets (`presets/`)

All files in `presets/` (plain URL lists `.txt`/`.urls`/`.list`/`.preset`, or structured Pass 1 `.jsonl`/`.json`/`.csv` bundles) are discovered dynamically as Pass 2 presets (configurable via `WIKI_SPIDER_PRESETS_DIR`):

```bash
# List all discovered preset files in presets/
uv run sentinal-wiki-spider presets

# Inspect a single preset's metadata and URLs
uv run sentinal-wiki-spider presets preset:prowiki-wikiservice

# Import a preset (or preset:all) into the Pass 2 database
uv run sentinal-wiki-spider import-targets preset:german_untested_wikis

# Crawl one or more presets directly (or pass preset:* as a positional argument)
uv run sentinal-wiki-spider crawl --preset prowiki-wikiservice --preset oddmuse-wikis --browser-engine selenium
uv run sentinal-wiki-spider crawl preset:all --browser-engine httpx
# Live progress logs stream automatically during crawls (use -v/--verbose for extra details or -q/--quiet for minimal output)
```

The REST API exposes `GET /api/presets`, `GET /api/presets/detail?preset_id=...`, and `preset_ids` / `preset:*` support on `POST /api/targets/import` and `POST /api/pass2/crawl`, and the Web UI provides one-click preset pills and a folder/search preset browser on the **Crawl & Targets** page.

## Empirical Incident Corpus

Run `create_sources.bat` (or copy an existing `sources/` checkout) to populate the Stage 5 empirical incident corpus under `sources/`. All 39 `SIG_*` forensic rule specifications live under `docs/sigs/`.

## Configuration

All settings are configurable via `WIKI_SPIDER_*` environment variables (default Web UI port: `8766`, default upstream Pass 1 API URL: `http://127.0.0.1:8765`).
