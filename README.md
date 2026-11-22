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

## Empirical Incident Corpus

Run `create_sources.bat` (or copy an existing `sources/` checkout) to populate the Stage 5 empirical incident corpus under `sources/`. All 39 `SIG_*` forensic rule specifications live under `docs/sigs/`.

## Configuration

All settings are configurable via `WIKI_SPIDER_*` environment variables (default Web UI port: `8766`, default upstream Pass 1 API URL: `http://127.0.0.1:8765`).
