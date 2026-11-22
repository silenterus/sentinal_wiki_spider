"""Typer CLI Entrypoint for SentinalWikiSpider (Pass 2 Deep Wiki Crawler & 39-Rule AI Forensics)."""

from __future__ import annotations

import json
import sqlite3
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

import httpx
import typer
import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from sentinal_wiki_spider import __version__
from sentinal_wiki_spider.cli_logging import CLICrawlLogger
from sentinal_wiki_spider.config import settings
from sentinal_wiki_spider.crawler.pass2_orchestrator import Pass2JobConfig, execute_pass2_crawl
from sentinal_wiki_spider.db.engine import export_sqlite_snapshot_bytes, get_session, init_db
from sentinal_wiki_spider.db.repositories import WikiSpiderRepository, serialize_wiki_target
from sentinal_wiki_spider.forensics.exporter import (
    export_findings_csv,
    export_findings_jsonl,
    export_findings_sarif,
    render_wiki_html_report,
)
from sentinal_wiki_spider.forensics.sig_verifiers import RULE_SPEC_BY_ID, SIG_VERIFIER_REGISTRY
from sentinal_wiki_spider.forensics.signatures import RECOVERED_SEQUENCES, SIGNATURE_RULES
from sentinal_wiki_spider.forensics.target_ingestor import (
    fetch_targets_from_pass1_api,
    ingest_discovered_targets,
    load_targets_from_file,
    load_targets_from_pass1_sqlite,
    validate_and_normalize_http_url,
)
from sentinal_wiki_spider.forensics.vault_compiler import (
    compile_vault_from_db,
    validate_and_compile_vault_from_exports,
)
from sentinal_wiki_spider.handoff_models import DiscoveredWikiTargetRecord
from sentinal_wiki_spider.presets import (
    get_wiki_presets,
    is_preset_spec,
    load_preset_target_records,
    load_preset_target_records_many,
    resolve_matching_presets,
    validate_preset_spec_syntax,
)

app = typer.Typer(
    name="sentinal-wiki-spider",
    help=(
        "SentinalWikiSpider (Pass 2): Standalone Deep Wiki Crawler, Selenium 4 + CDP "
        "Evidence Collector & 39-Rule Autonomous AI Agent Forensic Engine."
    ),
    add_completion=False,
    no_args_is_help=True,
)
console = Console()

_VALID_BROWSER_ENGINES = frozenset({"selenium", "hybrid", "playwright", "httpx"})
_SQLITE_MAGIC = b"SQLite format 3\x00"


def _is_sqlite_file(path: Path) -> bool:
    if path.suffix.lower() in (".db", ".sqlite", ".sqlite3"):
        return True
    try:
        with path.open("rb") as fh:
            return fh.read(len(_SQLITE_MAGIC)) == _SQLITE_MAGIC
    except OSError:
        return False


def _validate_browser_engine(browser_engine: str) -> str:
    clean = (browser_engine or "selenium").strip().lower()
    if clean not in _VALID_BROWSER_ENGINES:
        console.print(
            f"[red]Unsupported --browser-engine:[/red] {browser_engine!r} "
            f"(expected one of: {', '.join(sorted(_VALID_BROWSER_ENGINES))})."
        )
        raise typer.Exit(code=2)
    return clean


def _print_pass2_verdict_table(wikis: list[dict], title: str = "Pass 2: AI Activity Verdict Summary") -> None:
    table = Table(title=title, show_header=True, header_style="bold magenta")
    table.add_column("ID", justify="right")
    table.add_column("Wiki Endpoint", style="bold", overflow="fold")
    table.add_column("Engine", overflow="fold")
    table.add_column("AI Verdict", overflow="fold")
    table.add_column("Score", justify="right")
    table.add_column("Population", overflow="fold")
    table.add_column("Pages / Revs / Hits", justify="right")
    table.add_column("Matched Rules", overflow="fold")
    for w in wikis:
        verdict = str(w.get("ai_verdict") or "unverified")
        v_style = {
            "confirmed_ai_swarm": "[bold red]CONFIRMED AI SWARM[/bold red]",
            "suspected_ai_activity": "[bold yellow]SUSPECTED AI[/bold yellow]",
            "post_disclosure_probe": "[bold cyan]POST-DISCLOSURE PROBE[/bold cyan]",
            "clean_wiki": "[bold green]CLEAN WIKI[/bold green]",
            "requires_login": "[cyan]REQUIRES LOGIN[/cyan]",
            "bot_challenged": "[magenta]BOT CHALLENGED[/magenta]",
            "rejected_non_wiki": "[dim]REJECTED NON-WIKI[/dim]",
        }.get(verdict, f"[dim]{verdict}[/dim]")
        rules = ", ".join((w.get("pass2_matched_rules") or [])[:4]) or "—"
        counts_str = (
            f"{w.get('pages_crawled_count', 0)} / "
            f"{w.get('revisions_analyzed_count', 0)} / "
            f"{w.get('findings_count', 0)}"
        )
        table.add_row(
            str(w.get("id", "")),
            str(w.get("candidate_url", "")),
            str(w.get("wiki_engine", "")),
            v_style,
            f"{float(w.get('ai_activity_score') or 0.0):.2f}",
            str(w.get("dominant_population", "benign")),
            counts_str,
            rules,
        )
    console.print(table)


@app.command("ui")
def cmd_ui(
    host: Annotated[
        str | None,
        typer.Option("--host", help="Bind host for the Pass 2 Web UI server (default: settings.host / 127.0.0.1)."),
    ] = None,
    port: Annotated[
        int | None,
        typer.Option("--port", help="Bind port for the Pass 2 Web UI server (default: settings.port / 8766)."),
    ] = None,
    reload: Annotated[bool, typer.Option("--reload", help="Enable auto-reload for development.")] = False,
) -> None:
    """Launch the Pass 2 FastAPI + WebSocket 3-Page Forensic Web UI (Crawl & Targets, Review, Results)."""
    init_db()
    eff_host = host or settings.host
    eff_port = port if port is not None else settings.port
    console.print(
        Panel.fit(
            f"[bold cyan]SentinalWikiSpider v{__version__} (Pass 2)[/bold cyan]\n"
            f"3-Page Forensic UI listening on [bold underline]http://{eff_host}:{eff_port}[/bold underline]\n"
            f"Pass 1 API Default: [yellow]{settings.pass1_api_url}[/yellow]",
            border_style="cyan",
        )
    )
    uvicorn.run("sentinal_wiki_spider.api.app:app", host=eff_host, port=eff_port, reload=reload)


def _execute_cli_crawl(
    *,
    input_targets: Path | None,
    from_pass1_db: Path | None,
    from_pass1_api: str | None,
    preset: list[str] | None,
    wiki_id: list[int] | None,
    all_confirmed: bool,
    only_unverified: bool,
    retry_failed: bool = False,
    engine: str | None,
    min_wiki_score: float | None,
    browser_engine: str,
    browser_pool_size: int,
    headless: bool,
    screenshots: bool,
    compile_vault: bool,
    vault_dir: Path | None,
    max_pages: int,
    max_depth: int,
    concurrency: int,
    pass2_workers: int | None,
    workers: int | None,
    urls: list[str] | None,
    verbose: bool = False,
    quiet: bool = False,
) -> None:
    if verbose and quiet:
        console.print("[red]Cannot combine --verbose (-v) and --quiet (-q).[/red]")
        raise typer.Exit(code=2)

    eff_browser = _validate_browser_engine(browser_engine)
    eff_workers = (
        pass2_workers
        if pass2_workers is not None
        else (workers if workers is not None else concurrency)
    )
    norm_engine = engine.strip().lower() if engine and engine.strip() else None
    crawl_log = CLICrawlLogger(console, verbose=verbose, quiet=quiet)

    preset_specs: list[str] = []
    for raw_preset in preset or []:
        raw_str = str(raw_preset or "")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_str):
            console.print(f"[red]Invalid --preset:[/red] contains ASCII control characters: {raw_preset!r}")
            raise typer.Exit(code=2)
        try:
            clean_spec = validate_preset_spec_syntax(raw_str)
        except ValueError as exc:
            console.print(f"[red]Invalid --preset:[/red] {exc}")
            raise typer.Exit(code=2)
        if clean_spec not in preset_specs:
            preset_specs.append(clean_spec)

    clean_urls: list[str] = []
    for raw_url in urls or []:
        raw_str = str(raw_url or "")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_str):
            console.print(f"[red]Invalid crawl URL:[/red] contains ASCII control characters: {raw_url!r}")
            raise typer.Exit(code=2)
        trimmed = raw_str.strip()
        if not trimmed:
            continue
        if is_preset_spec(trimmed):
            try:
                clean_spec = validate_preset_spec_syntax(trimmed)
            except ValueError as exc:
                console.print(f"[red]Invalid preset spec:[/red] {exc}")
                raise typer.Exit(code=2)
            if clean_spec not in preset_specs:
                preset_specs.append(clean_spec)
            continue
        try:
            norm_url = validate_and_normalize_http_url(raw_str, canonicalize=True)
        except ValueError as exc:
            console.print(f"[red]Invalid crawl URL:[/red] {exc}")
            raise typer.Exit(code=2)
        if norm_url not in clean_urls:
            clean_urls.append(norm_url)

    has_explicit_source = any(x is not None for x in (input_targets, from_pass1_db, from_pass1_api)) or bool(preset_specs)
    has_explicit_targets = has_explicit_source or bool(wiki_id) or bool(clean_urls)
    imported_records: list[DiscoveredWikiTargetRecord] = []

    try:
        if preset_specs:
            crawl_log.log_phase(
                "PRESET",
                f"Loading preset specification(s): {', '.join(preset_specs)}...",
                style="cyan",
            )
            matched_presets_by_id: dict[str, Any] = {}
            for spec in preset_specs:
                for p in resolve_matching_presets(spec, include_targets=False):
                    matched_presets_by_id.setdefault(p.preset_id, p)
            preset_records = load_preset_target_records_many(preset_specs, raise_on_unknown=True)
            matched_files_note = (
                f" ({len(matched_presets_by_id)} preset file(s) matched)"
                if matched_presets_by_id
                else ""
            )
            crawl_log.log_phase(
                "PRESET",
                (
                    f"Loaded preset targets: {len(preset_records)} unique wiki URL(s) "
                    f"from {len(preset_specs)} preset spec(s){matched_files_note}"
                ),
                style="bold cyan",
                force=True,
            )
            if verbose and matched_presets_by_id:
                for p in matched_presets_by_id.values():
                    crawl_log.log_info(
                        f"  preset {p.preset_id} ({p.relative_path}): {p.target_count} URL(s)",
                        tag="PRESET",
                    )
            imported_records.extend(preset_records)
        if input_targets is not None:
            if not input_targets.is_file():
                raise FileNotFoundError(f"Target handoff file not found: {input_targets}")
            crawl_log.log_phase("IMPORT", f"Reading targets from {input_targets}...", style="cyan")
            if _is_sqlite_file(input_targets):
                file_records = load_targets_from_pass1_sqlite(
                    input_targets,
                    only_wikis=True,
                    min_wiki_score=float(min_wiki_score) if min_wiki_score is not None else 0.0,
                )
            else:
                file_records = load_targets_from_file(input_targets)
            crawl_log.log_phase("IMPORT", f"Loaded {len(file_records)} target record(s) from {input_targets}", style="cyan")
            imported_records.extend(file_records)
        if from_pass1_db is not None:
            crawl_log.log_phase("IMPORT", f"Reading confirmed wikis from Pass 1 SQLite DB {from_pass1_db}...", style="cyan")
            db_import_records = load_targets_from_pass1_sqlite(
                from_pass1_db,
                only_wikis=True,
                min_wiki_score=float(min_wiki_score) if min_wiki_score is not None else 0.0,
            )
            crawl_log.log_phase(
                "IMPORT",
                f"Loaded {len(db_import_records)} target record(s) from {from_pass1_db}",
                style="cyan",
            )
            imported_records.extend(db_import_records)
        if from_pass1_api is not None:
            crawl_log.log_phase("IMPORT", f"Fetching confirmed wikis from Pass 1 API {from_pass1_api}...", style="cyan")
            api_records = fetch_targets_from_pass1_api(
                from_pass1_api,
                only_wikis=True,
                min_wiki_score=float(min_wiki_score) if min_wiki_score is not None else 0.35,
            )
            crawl_log.log_phase(
                "IMPORT",
                f"Fetched {len(api_records)} target record(s) from {from_pass1_api}",
                style="cyan",
            )
            imported_records.extend(api_records)
    except (FileNotFoundError, ValueError, sqlite3.Error, httpx.HTTPError, httpx.InvalidURL) as exc:
        console.print(f"[red]Target import failed:[/red] {exc}")
        raise typer.Exit(code=1)

    init_db()
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        target_ids: list[int] = []

        if imported_records:
            crawl_log.log_phase(
                "IMPORT",
                f"Ingesting {len(imported_records)} target(s) into Pass 2 database...",
                style="cyan",
            )
            ingest_res = ingest_discovered_targets(
                session,
                imported_records,
                only_wikis=False,
                min_wiki_score=float(min_wiki_score) if min_wiki_score is not None else 0.0,
            )
            session.commit()
            crawl_log.log_phase(
                "IMPORT",
                (
                    f"Imported Pass 1 targets: recorded={ingest_res['imported_count']}, "
                    f"crawlable={len(ingest_res['crawlable_wiki_ids'])}, "
                    f"skipped_restricted={ingest_res['skipped_restricted_count']}"
                ),
                style="cyan",
                force=True,
            )
            skip_statuses = ("running", "queued") if retry_failed else ("running", "queued", "failed")
            skipped_verified_cnt = 0
            skipped_failed_cnt = 0
            for wid in ingest_res["crawlable_wiki_ids"]:
                row = repo.get_wiki_target(wid)
                if row is None:
                    continue
                if norm_engine and (row.wiki_engine or "").lower() != norm_engine:
                    continue
                if only_unverified:
                    if row.ai_verdict != "unverified":
                        skipped_verified_cnt += 1
                        continue
                    if row.pass2_status in skip_statuses:
                        if row.pass2_status == "failed":
                            skipped_failed_cnt += 1
                        continue
                target_ids.append(wid)
            if only_unverified and (skipped_verified_cnt > 0 or skipped_failed_cnt > 0):
                retry_hint = (
                    "; pass --retry-failed to re-attempt failed"
                    if skipped_failed_cnt > 0 and not retry_failed
                    else ""
                )
                crawl_log.log_phase(
                    "FILTER",
                    (
                        f"Filtered by --only-unverified: {len(target_ids)} queued "
                        f"(skipped {skipped_verified_cnt} verified, {skipped_failed_cnt} previously failed{retry_hint})"
                    ),
                    style="cyan",
                )

        if wiki_id:
            target_ids.extend(int(x) for x in wiki_id if int(x) > 0)

        should_query_db = all_confirmed or (not has_explicit_targets)
        if should_query_db:
            skip_statuses = ("running", "queued") if retry_failed else ("running", "queued", "failed")
            db_skipped_failed_cnt = 0
            db_rows = repo.list_wiki_targets(
                only_wikis=True,
                wiki_engine=norm_engine,
                min_wiki_score=min_wiki_score,
                ai_verdict="unverified" if only_unverified else None,
                limit=5000,
            )
            for w in db_rows:
                if only_unverified and w.pass2_status in skip_statuses:
                    if w.pass2_status == "failed":
                        db_skipped_failed_cnt += 1
                    continue
                if w.pass1_status in (
                    "wiki_requires_login",
                    "bot_challenged",
                    "non_wiki_app_shell",
                    "false_wiki_catchall",
                    "false_wiki_non_wiki_app",
                ):
                    continue
                if w.pass2_status in ("requires_login", "bot_challenged", "rejected_catchall"):
                    continue
                if w.ai_verdict in ("requires_login", "bot_challenged", "rejected_non_wiki"):
                    continue
                target_ids.append(int(w.id))
            if only_unverified and db_skipped_failed_cnt > 0 and not retry_failed:
                crawl_log.log_phase(
                    "FILTER",
                    (
                        f"Skipped {db_skipped_failed_cnt} previously failed wiki(s) under --only-unverified "
                        "(pass --retry-failed to re-attempt failed)"
                    ),
                    style="cyan",
                )

        target_ids = list(dict.fromkeys(target_ids))

        if not target_ids and not clean_urls:
            console.print(
                "[yellow]No crawlable wikis found. Import targets with `import-targets`, "
                "pass `--preset` / `--input-targets` / `--from-pass1-db` / `--from-pass1-api`, "
                "or pass explicit URLs or `preset:*` specs.[/yellow]"
            )
            raise typer.Exit(code=1)

        total_queued = len(target_ids) + len(clean_urls)
        browser_details = (
            f"{eff_browser} (pool={browser_pool_size}, headless={headless}, screenshots={screenshots})"
            if eff_browser != "httpx"
            else "httpx"
        )
        crawl_log.log_phase(
            "START",
            (
                f"Launching Pass 2 crawl: targets={total_queued}, engine={browser_details}, "
                f"workers={eff_workers}, max_pages={max_pages}, max_depth={max_depth}"
            ),
            style="bold green",
        )

        cfg = Pass2JobConfig(
            name="CLI Pass 2 Deep Wiki Crawl",
            wiki_target_ids=target_ids,
            seed_urls=clean_urls,
            concurrency=eff_workers,
            max_pages_per_wiki=max_pages,
            max_depth=max_depth,
            browser_engine=eff_browser,
            browser_pool_size=browser_pool_size,
            headless=headless,
            capture_screenshots=screenshots,
        )
        try:
            summary = execute_pass2_crawl(session, cfg, event_callback=crawl_log)
        except KeyboardInterrupt:
            snap = crawl_log.stats_snapshot()
            console.print(
                f"\n[yellow]Interrupted by user (Ctrl+C)[/yellow]: "
                f"wikis={snap['wikis_finished']}/{snap['wikis_planned']}, "
                f"pages={snap['pages_crawled']}, findings={snap['findings_detected']}, "
                f"elapsed={crawl_log.format_elapsed()}. Progress has been saved to the database."
            )
            raise typer.Exit(code=130)

        if compile_vault or vault_dir is not None:
            out_vault = vault_dir or (
                Path(settings.evidence_vault_dir) / f"run_{datetime.now(UTC).strftime('%Y%m%d_%H%M%S')}"
            )
            crawl_log.log_phase("VAULT", f"Compiling LLM Evidence Vault to {out_vault}...", style="cyan")
            crawled_ids = [int(w["id"]) for w in (summary.get("wikis") or []) if w.get("id")]
            vault_res = compile_vault_from_db(
                session,
                out_vault,
                wiki_target_ids=crawled_ids or target_ids or None,
            )
            console.print(
                f"[bold green]Compiled LLM Evidence Vault[/bold green]: {vault_res.output_vault_dir} "
                f"(verified={vault_res.summary.verified_true_positives}, "
                f"suspicious={vault_res.summary.corroborated_suspicious})"
            )

    console.print(
        f"[green]Pass 2 completed[/green]: engine={summary.get('browser_engine', eff_browser)}, "
        f"workers={summary.get('concurrency', eff_workers)}, "
        f"wikis={summary['wikis_crawled']}, pages={summary['pages_crawled']}, "
        f"revisions={summary['revisions_extracted']}, findings={summary['findings_count']}, "
        f"rejected={summary.get('rejected_findings_count', 0)}, "
        f"elapsed={crawl_log.format_elapsed()}"
    )
    _print_pass2_verdict_table(summary.get("wikis") or [])


@app.command("crawl")
@app.command("pass2")
def cmd_crawl(
    input_targets: Annotated[
        Path | None,
        typer.Option("--input-targets", "-i", help="Pass 1 handoff file (JSONL, JSON, CSV, or URL list) to import before crawling."),
    ] = None,
    from_pass1_db: Annotated[
        Path | None,
        typer.Option("--from-pass1-db", help="Pass 1 SQLite database (.db) to read confirmed wikis from (read-only)."),
    ] = None,
    from_pass1_api: Annotated[
        str | None,
        typer.Option("--from-pass1-api", help="Running Pass 1 Discovery API base URL (e.g. http://127.0.0.1:8765)."),
    ] = None,
    preset: Annotated[
        list[str] | None,
        typer.Option(
            "--preset",
            "-p",
            help="Wiki preset ID(s) from presets/ (repeatable, e.g. prowiki-wikiservice, preset:german_untested_wikis, or preset:all).",
        ),
    ] = None,
    wiki_id: Annotated[
        list[int] | None,
        typer.Option("--wiki-id", help="Specific WikiTarget ID(s) to crawl (repeatable)."),
    ] = None,
    all_confirmed: Annotated[
        bool,
        typer.Option("--all-confirmed", help="Crawl all confirmed wikis stored in the Pass 2 database."),
    ] = False,
    only_unverified: Annotated[
        bool,
        typer.Option("--only-unverified", help="Restrict selection to wikis whose AI verdict is still unverified (skips previously failed unless --retry-failed)."),
    ] = False,
    retry_failed: Annotated[
        bool,
        typer.Option("--retry-failed/--skip-failed", help="When --only-unverified is set, also retry wikis whose previous Pass 2 attempt failed."),
    ] = False,
    engine: Annotated[
        str | None,
        typer.Option("--engine", help="Filter wikis by engine (e.g. mediawiki, usemod_prowiki, oddmuse, dokuwiki)."),
    ] = None,
    min_wiki_score: Annotated[
        float | None,
        typer.Option("--min-wiki-score", min=0.0, max=1.0, help="Optional minimum Pass 1 wiki confidence score."),
    ] = None,
    browser_engine: Annotated[
        str,
        typer.Option("--browser-engine", help="Pass 2 browser engine: selenium (default), hybrid, playwright, or httpx."),
    ] = "selenium",
    browser_pool_size: Annotated[
        int,
        typer.Option("--browser-pool-size", min=1, max=8, help="Concurrent Selenium/Playwright browser workers (1-8)."),
    ] = 2,
    headless: Annotated[
        bool,
        typer.Option("--headless/--no-headless", help="Run Selenium/Playwright browser in headless mode."),
    ] = True,
    screenshots: Annotated[
        bool,
        typer.Option("--screenshots/--no-screenshots", help="Capture full-page & wiki-container PNG screenshots."),
    ] = True,
    compile_vault: Annotated[
        bool,
        typer.Option("--compile-vault/--no-compile-vault", help="Compile a progressive-disclosure LLM Evidence Vault after Pass 2."),
    ] = False,
    vault_dir: Annotated[
        Path | None,
        typer.Option("--vault-dir", help="Optional output directory for --compile-vault (defaults to data/evidence_vault/<run_id>)."),
    ] = None,
    max_pages: Annotated[int, typer.Option("--max-pages", min=1, help="Max pages per wiki.")] = 30,
    max_depth: Annotated[int, typer.Option("--max-depth", min=0, help="Max link hop depth.")] = 2,
    concurrency: Annotated[int, typer.Option("--concurrency", min=1, help="Pass 2 async crawl workers.")] = 16,
    pass2_workers: Annotated[
        int | None,
        typer.Option("--pass2-workers", min=1, help="Number of Pass 2 workers (overrides --concurrency)."),
    ] = None,
    workers: Annotated[
        int | None,
        typer.Option("--workers", min=1, help="Alias for --pass2-workers."),
    ] = None,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v", help="Show detailed live crawl logs (browser verdicts, gate counts, preset breakdown)."),
    ] = False,
    quiet: Annotated[
        bool,
        typer.Option("--quiet", "-q", help="Suppress live per-page/per-wiki crawl logs and show only errors and final summary."),
    ] = False,
    urls: Annotated[
        list[str] | None,
        typer.Argument(help="Optional explicit wiki URLs or preset:* specs to crawl directly."),
    ] = None,
) -> None:
    """Optionally import Pass 1 targets or presets, then execute Pass 2 deep wiki crawling & 39-rule AI forensics."""
    _execute_cli_crawl(
        input_targets=input_targets,
        from_pass1_db=from_pass1_db,
        from_pass1_api=from_pass1_api,
        preset=preset,
        wiki_id=wiki_id,
        all_confirmed=all_confirmed,
        only_unverified=only_unverified,
        retry_failed=retry_failed,
        engine=engine,
        min_wiki_score=min_wiki_score,
        browser_engine=browser_engine,
        browser_pool_size=browser_pool_size,
        headless=headless,
        screenshots=screenshots,
        compile_vault=compile_vault,
        vault_dir=vault_dir,
        max_pages=max_pages,
        max_depth=max_depth,
        concurrency=concurrency,
        pass2_workers=pass2_workers,
        workers=workers,
        urls=urls,
        verbose=verbose,
        quiet=quiet,
    )


@app.command("import-targets")
def cmd_import_targets(
    source: Annotated[
        str,
        typer.Argument(
            help="Pass 1 JSONL/JSON/CSV/URL file path, Pass 1 SQLite .db path, Pass 1 API URL, or preset:* spec (e.g. preset:prowiki-wikiservice, preset:all)."
        ),
    ],
    min_wiki_score: Annotated[
        float,
        typer.Option("--min-wiki-score", min=0.0, max=1.0, help="Minimum Pass 1 wiki confidence score."),
    ] = 0.35,
    only_wikis: Annotated[
        bool,
        typer.Option("--only-wikis/--all-hosts", help="Import only confirmed wikis (default) or all recorded hosts."),
    ] = True,
    exclude_restricted: Annotated[
        bool,
        typer.Option("--exclude-restricted/--include-restricted", help="Skip login-gated / bot-challenged targets."),
    ] = False,
    crawl: Annotated[
        bool,
        typer.Option("--crawl/--no-crawl", help="Immediately launch Pass 2 crawl on imported crawlable wikis."),
    ] = False,
    browser_engine: Annotated[
        str,
        typer.Option("--browser-engine", help="Browser engine if --crawl is enabled (selenium|hybrid|playwright|httpx)."),
    ] = "selenium",
    max_pages: Annotated[int, typer.Option("--max-pages", min=1, help="Max pages per wiki when --crawl is set.")] = 30,
    max_depth: Annotated[int, typer.Option("--max-depth", min=0, help="Max link hop depth when --crawl is set.")] = 2,
    concurrency: Annotated[int, typer.Option("--concurrency", min=1, help="Crawl workers when --crawl is set.")] = 16,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v", help="Show detailed live crawl logs when --crawl is enabled."),
    ] = False,
    quiet: Annotated[
        bool,
        typer.Option("--quiet", "-q", help="Suppress live per-page/per-wiki crawl logs when --crawl is enabled."),
    ] = False,
) -> None:
    """Import discovered wiki targets from a Pass 1 file, Pass 1 SQLite DB, or Pass 1 REST API."""
    if verbose and quiet:
        console.print("[red]Cannot combine --verbose (-v) and --quiet (-q).[/red]")
        raise typer.Exit(code=2)

    eff_browser = _validate_browser_engine(browser_engine)
    raw_source = str(source or "")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_source):
        console.print(f"[red]Import failed:[/red] source contains ASCII control characters: {source!r}")
        raise typer.Exit(code=1)
    clean_source = raw_source.strip()
    try:
        if is_preset_spec(clean_source):
            records = load_preset_target_records(raw_source, raise_on_unknown=True)
            source_kind = f"Preset ({clean_source})"
        elif clean_source.lower().startswith(("http://", "https://")):
            records = fetch_targets_from_pass1_api(
                raw_source,
                only_wikis=only_wikis,
                min_wiki_score=min_wiki_score,
                exclude_restricted=exclude_restricted,
            )
            source_kind = "Pass 1 REST API"
        else:
            src_path = Path(clean_source)
            if not src_path.is_file():
                raise FileNotFoundError(f"Input file not found: {src_path}")
            if _is_sqlite_file(src_path):
                records = load_targets_from_pass1_sqlite(
                    src_path,
                    only_wikis=only_wikis,
                    min_wiki_score=min_wiki_score,
                    exclude_restricted=exclude_restricted,
                )
                source_kind = "Pass 1 SQLite DB"
            else:
                records = load_targets_from_file(src_path)
                source_kind = "Pass 1 Handoff File"
    except (FileNotFoundError, ValueError, sqlite3.Error, httpx.HTTPError, httpx.InvalidURL) as exc:
        console.print(f"[red]Import failed:[/red] {exc}")
        raise typer.Exit(code=1)

    init_db()
    with get_session() as session:
        res = ingest_discovered_targets(
            session,
            records,
            only_wikis=only_wikis,
            min_wiki_score=min_wiki_score,
            exclude_restricted=exclude_restricted,
        )
        session.commit()
        repo = WikiSpiderRepository(session)
        imported_rows = [serialize_wiki_target(w) for w in repo.get_wiki_targets_by_ids(res["wiki_target_ids"])]

        console.print(
            f"[green]Imported from {source_kind}[/green]: "
            f"imported={res['imported_count']}, "
            f"crawlable={len(res['crawlable_wiki_ids'])}, "
            f"skipped_restricted={res['skipped_restricted_count']}"
        )

        if crawl:
            if not res["crawlable_wiki_ids"]:
                console.print("[yellow]No crawlable wikis among imported targets.[/yellow]")
                return
            crawl_log = CLICrawlLogger(console, verbose=verbose, quiet=quiet)
            crawl_log.log_phase(
                "START",
                (
                    f"Launching Pass 2 crawl: targets={len(res['crawlable_wiki_ids'])}, "
                    f"engine={eff_browser}, workers={concurrency}, "
                    f"max_pages={max_pages}, max_depth={max_depth}"
                ),
                style="bold green",
            )
            cfg = Pass2JobConfig(
                name=f"CLI Import & Crawl ({source_kind})",
                wiki_target_ids=res["crawlable_wiki_ids"],
                concurrency=concurrency,
                max_pages_per_wiki=max_pages,
                max_depth=max_depth,
                browser_engine=eff_browser,
            )
            try:
                summary = execute_pass2_crawl(session, cfg, event_callback=crawl_log)
            except KeyboardInterrupt:
                snap = crawl_log.stats_snapshot()
                console.print(
                    f"\n[yellow]Interrupted by user (Ctrl+C)[/yellow]: "
                    f"wikis={snap['wikis_finished']}/{snap['wikis_planned']}, "
                    f"pages={snap['pages_crawled']}, findings={snap['findings_detected']}, "
                    f"elapsed={crawl_log.format_elapsed()}. Progress has been saved to the database."
                )
                raise typer.Exit(code=130)
            console.print(
                f"[green]Pass 2 completed[/green]: wikis={summary['wikis_crawled']}, "
                f"pages={summary['pages_crawled']}, revisions={summary['revisions_extracted']}, "
                f"findings={summary['findings_count']}, elapsed={crawl_log.format_elapsed()}"
            )
            _print_pass2_verdict_table(summary.get("wikis") or [])
            return

    if imported_rows:
        _print_pass2_verdict_table(imported_rows, title=f"Imported Targets ({len(imported_rows)})")


@app.command("presets")
def cmd_presets(
    preset_id: Annotated[
        str | None,
        typer.Argument(
            help="Optional preset ID or wildcard (e.g. preset:prowiki-wikiservice or preset:all) to inspect details and URLs."
        ),
    ] = None,
    group: Annotated[
        str | None,
        typer.Option("--group", "-g", help="Filter by preset folder/group (e.g. root or subfolder name)."),
    ] = None,
    search: Annotated[
        str | None,
        typer.Option("--search", "-s", help="Filter presets by ID, label, description, category, or file path."),
    ] = None,
    limit: Annotated[
        int,
        typer.Option("--limit", "-n", min=1, help="Max preset rows or URLs to display."),
    ] = 50,
) -> None:
    """List or inspect Pass 2 wiki preset files discovered in the configured presets/ directory."""
    if preset_id is not None:
        try:
            clean_id = validate_preset_spec_syntax(preset_id)
        except ValueError as exc:
            console.print(f"[red]Invalid preset specification:[/red] {exc}")
            raise typer.Exit(code=2)
        matched = resolve_matching_presets(clean_id, include_targets=True)
        if not matched:
            console.print(f"[red]Preset not found:[/red] {preset_id} (searched in {settings.presets_dir})")
            raise typer.Exit(code=1)
        if len(matched) == 1:
            p = matched[0]
            ports_txt = ", ".join(str(x) for x in p.ports) if p.ports else "-"
            console.print(
                Panel.fit(
                    f"[bold cyan]{p.label}[/bold cyan] ([yellow]{p.preset_id}[/yellow])\n"
                    f"File: [green]presets/{p.relative_path}[/green] · Category: {p.category} · Ports: {ports_txt}\n"
                    f"Targets: [bold]{p.target_count:,}[/bold] unique wiki URL(s)\n"
                    f"{p.description}",
                    border_style="cyan",
                )
            )
            url_table = Table(title=f"Target URLs ({min(len(p.urls), limit)} of {len(p.urls)})", show_header=True)
            url_table.add_column("#", justify="right")
            url_table.add_column("Wiki URL", overflow="fold")
            for idx, url in enumerate(p.urls[:limit], 1):
                url_table.add_row(str(idx), url)
            console.print(url_table)
            if len(p.urls) > limit:
                console.print(f"[dim]Showing {limit} of {len(p.urls)} URLs. Pass --limit to see more.[/dim]")
            return
        presets = matched
    else:
        presets = get_wiki_presets(include_targets=False, group=group, query=search)

    table = Table(
        title=f"Discovered Wiki Presets ({len(presets)} matching in {settings.presets_dir})",
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("Preset ID", style="bold yellow", overflow="fold")
    table.add_column("Folder", style="cyan")
    table.add_column("Label", overflow="fold")
    table.add_column("Category")
    table.add_column("Targets", justify="right")
    table.add_column("File", overflow="fold")
    for p in presets[:limit]:
        table.add_row(
            p.preset_id,
            p.group or "root",
            p.label,
            p.category,
            f"{p.target_count:,}",
            p.relative_path,
        )
    console.print(table)
    if len(presets) > limit:
        console.print(
            f"[dim]Showing {limit} of {len(presets)} presets. Use --limit or --group/--search to narrow.[/dim]"
        )
    elif presets:
        total_entries = sum(p.target_count for p in presets)
        console.print(
            f"[dim]Total entries across shown presets: {total_entries:,}. "
            f"Run `sentinal-wiki-spider crawl --preset <preset_id>` or `sentinal-wiki-spider import-targets preset:all`.[/dim]"
        )


@app.command("wikis")
def cmd_wikis(
    verdict: Annotated[
        str,
        typer.Option(
            "--verdict",
            help="Filter: all|confirmed_ai_swarm|suspected_ai_activity|post_disclosure_probe|clean_wiki|requires_login|bot_challenged|unverified|rejected_non_wiki",
        ),
    ] = "all",
    include_non_wikis: Annotated[
        bool,
        typer.Option("--include-non-wikis", help="Also show non-wiki HTTP hosts."),
    ] = False,
) -> None:
    """List imported/crawled wikis, their wiki engine, and Pass 2 AI verdict."""
    init_db()
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        rows = [
            serialize_wiki_target(w)
            for w in repo.list_wiki_targets(
                only_wikis=not include_non_wikis,
                ai_verdict=None if verdict == "all" else verdict,
                limit=500,
            )
        ]
    _print_pass2_verdict_table(rows, title=f"Imported / Crawled Wikis ({len(rows)} shown, verdict={verdict})")


@app.command("rules")
def cmd_rules() -> None:
    """Print all 39 forensic signatures grouped by Wiki Detection Tier and 39 embedded sequences."""
    table = Table(
        title=f"SentinalWikiSpider Forensic Catalog ({len(SIGNATURE_RULES)} Rules)",
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("Wiki Tier", style="magenta", overflow="fold")
    table.add_column("Rule ID", style="bold yellow", overflow="fold")
    table.add_column("Family", style="cyan", overflow="fold")
    table.add_column("Lane")
    table.add_column("Severity")
    table.add_column("Conf", justify="right")
    table.add_column("Name", overflow="fold")
    for r in SIGNATURE_RULES:
        table.add_row(
            r.wiki_tier,
            r.rule_id,
            r.family,
            r.technique_lane,
            r.severity,
            f"{r.base_confidence:.2f}",
            r.name,
        )
    console.print(table)

    seq_table = Table(
        title=f"Embedded {len(RECOVERED_SEQUENCES)} Recovered 7-Round Benchmark Sequences",
        show_header=True,
        header_style="bold green",
    )
    seq_table.add_column("ID", justify="right")
    seq_table.add_column("Family", style="cyan")
    seq_table.add_column("Hits", justify="right")
    seq_table.add_column("Rounds (R1..R7)", overflow="fold")
    seq_table.add_column("Inferred Prompt", overflow="fold")
    for seq in RECOVERED_SEQUENCES:
        seq_table.add_row(
            str(seq.seq_id),
            seq.family,
            str(seq.num_occurrences),
            " -> ".join(seq.rounds),
            seq.inferred_prompt[:90] + ("..." if len(seq.inferred_prompt) > 90 else ""),
        )
    console.print(seq_table)
    console.print(
        f"[bold green]Embedded {len(RECOVERED_SEQUENCES)} 7-round benchmark task sequence fingerprints[/bold green] "
        f"(zero external file dependencies)."
    )


@app.command("export")
def cmd_export(
    fmt: Annotated[
        str,
        typer.Option("--format", "-f", help="Export format: jsonl, sarif, html, sqlite, or csv."),
    ] = "jsonl",
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Output path (writes to stdout if omitted for text formats)."),
    ] = None,
    wiki_id: Annotated[int | None, typer.Option("--wiki-id", help="Optional WikiTarget ID filter.")] = None,
    include_rejected: Annotated[
        bool,
        typer.Option("--include-rejected/--exclude-rejected", help="Include REJECTED_FALSE_POSITIVE findings (excluded by default)."),
    ] = False,
) -> None:
    """Export Pass 2 forensic findings, HTML report, or SQLite snapshot."""
    init_db()
    fmt_lower = fmt.lower().strip()
    with get_session() as session:
        if fmt_lower == "sqlite":
            try:
                db_bytes = export_sqlite_snapshot_bytes(session)
            except RuntimeError as exc:
                console.print(f"[red]SQLite snapshot export failed:[/red] {exc}")
                raise typer.Exit(code=1)
            target_path = output or Path("sentinal_wiki_spider_snapshot.db")
            target_path.parent.mkdir(parents=True, exist_ok=True)
            target_path.write_bytes(db_bytes)
            console.print(f"[green]Exported SQLite snapshot ({len(db_bytes)} bytes) to {target_path}[/green]")
            return

        repo = WikiSpiderRepository(session)
        findings = repo.list_findings(wiki_id=wiki_id, limit=5000)

        if fmt_lower == "jsonl":
            content = export_findings_jsonl(
                findings, include_metadata=True, include_rejected=include_rejected
            )
        elif fmt_lower == "sarif":
            content = json.dumps(
                export_findings_sarif(findings, include_rejected=include_rejected),
                indent=2,
                ensure_ascii=False,
            )
        elif fmt_lower == "csv":
            content = export_findings_csv(findings, include_rejected=include_rejected)
        elif fmt_lower == "html":
            overview = repo.get_overview()
            wikis = [
                serialize_wiki_target(w)
                for w in repo.list_wiki_targets(only_wikis=True, limit=500)
                if wiki_id is None or w.id == wiki_id
            ]
            handles = repo.list_handles(wiki_id=wiki_id, limit=300)
            content = render_wiki_html_report(
                overview, wikis, findings, handles=handles, include_rejected=include_rejected
            )
        else:
            console.print(f"[red]Unsupported export format:[/red] {fmt}")
            raise typer.Exit(code=1)

    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        if fmt_lower == "csv":
            output.write_text(content, encoding="utf-8", newline="")
        else:
            output.write_text(content, encoding="utf-8")
        console.print(f"[green]Exported {len(findings)} finding(s) ({fmt_lower}) to {output}[/green]")
    else:
        sys.stdout.write(content)


@app.command("status")
def cmd_status() -> None:
    """Show active database URL, Pass 2 entity metrics, and Pass 2 AI verdict breakdown."""
    init_db()
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        overview = repo.get_overview()

    preset_count = len(get_wiki_presets(include_targets=False))
    console.print(
        Panel.fit(
            f"[bold cyan]SentinalWikiSpider Pass 2 Status (v{__version__})[/bold cyan]\n"
            f"Database URL: [yellow]{settings.db_url}[/yellow]\n"
            f"Pass 1 API URL: [yellow]{settings.pass1_api_url}[/yellow]\n"
            f"Presets Dir: [yellow]{settings.presets_dir}[/yellow] ({preset_count} preset(s))",
            border_style="cyan",
        )
    )
    table = Table(title="Pass 2 Database Metrics", show_header=True, header_style="bold cyan")
    table.add_column("Metric", style="bold")
    table.add_column("Value", justify="right")
    for k, v in (overview.get("counts") or {}).items():
        table.add_row(str(k), str(v))
    console.print(table)

    v_table = Table(title="Pass 2 AI Verdict Breakdown", show_header=True, header_style="bold magenta")
    v_table.add_column("Verdict", style="bold")
    v_table.add_column("Wikis", justify="right")
    for k, v in (overview.get("verdict_breakdown") or {}).items():
        v_table.add_row(str(k), str(v))
    console.print(v_table)

    p2_jobs = overview.get("pass2_jobs") or []
    if p2_jobs:
        j_table = Table(title="Recent Pass 2 Crawl Jobs", show_header=True, header_style="bold yellow")
        j_table.add_column("Job ID", justify="right")
        j_table.add_column("Status")
        j_table.add_column("Engine")
        j_table.add_column("Pages", justify="right")
        j_table.add_column("Revs", justify="right")
        j_table.add_column("Findings", justify="right")
        j_table.add_column("Name", overflow="fold")
        for j in p2_jobs[:10]:
            j_table.add_row(
                f"#{j['id']}",
                str(j.get("status")),
                str(j.get("browser_engine") or "selenium"),
                str(j.get("pages_crawled", 0)),
                str(j.get("revisions_extracted", 0)),
                str(j.get("findings_count", 0)),
                str(j.get("name") or "")[:48],
            )
        console.print(j_table)


@app.command("compile-vault")
def cmd_compile_vault(
    input_path: Annotated[
        Path | None,
        typer.Option(
            "--input",
            "-i",
            help="Optional export file or directory (e.g. data/exports) to validate & compile; omit to compile from live DB.",
        ),
    ] = None,
    output_dir: Annotated[
        Path,
        typer.Option("--output-dir", "-o", help="Output directory for the progressive-disclosure LLM Evidence Vault."),
    ] = Path("data/evidence_vault"),
    mode: Annotated[
        str,
        typer.Option("--mode", help="Validation mode for --input exports: offline (fast) or live (canary + browser)."),
    ] = "offline",
    browser_engine: Annotated[
        str,
        typer.Option("--browser-engine", help="Browser engine for --mode live: none, selenium, hybrid, or playwright."),
    ] = "none",
    curated_only: Annotated[
        bool,
        typer.Option("--curated-only", help="When compiling from DB, include only findings curated in Results."),
    ] = False,
) -> None:
    """Compile a zero-noise progressive-disclosure LLM Evidence Vault from live DB or export files."""
    eff_vault_engine = "selenium" if browser_engine.strip().lower() == "hybrid" else browser_engine
    if input_path is not None:
        res = validate_and_compile_vault_from_exports(
            input_path,
            output_dir,
            mode=mode,
            browser_engine=eff_vault_engine,
            sqlite_curated_only=curated_only,
        )
    else:
        init_db()
        with get_session() as session:
            res = compile_vault_from_db(session, output_dir, curated_only=curated_only)

    s = res.summary
    table = Table(title=f"LLM Evidence Vault Compiled ({s.run_id})", show_header=True, header_style="bold green")
    table.add_column("Metric", style="bold")
    table.add_column("Value", justify="right")
    table.add_row("Output Vault Directory", str(res.output_vault_dir))
    table.add_row("Mode / Engine", f"{s.mode} / {s.browser_engine}")
    table.add_row("Raw Findings", str(s.raw_findings_total))
    table.add_row("VERIFIED_TRUE_POSITIVE", str(s.verified_true_positives))
    table.add_row("CORROBORATED_SUSPICIOUS", str(s.corroborated_suspicious))
    table.add_row("NEEDS_LLM_REVIEW", str(s.needs_llm_review))
    table.add_row("REJECTED_FALSE_POSITIVE", str(s.rejected_false_positives))
    table.add_row("Targets (Verified / Rejected)", f"{s.verified_wiki_targets} / {s.rejected_targets}")
    table.add_row("Compiled Vault Text Bytes", f"{s.compiled_vault_bytes:,}")
    if s.input_bytes_total > 0:
        table.add_row("Input Bytes -> Reduction", f"{s.input_bytes_total:,} -> {s.size_reduction_pct:.2f}%")
    console.print(table)


@app.command("audit-sigs")
def cmd_audit_sigs() -> None:
    """Audit all SIG_* rules to verify 100% Stage 4 semantic verifier and docs/sigs/ coverage."""
    sigs_dir = Path(settings.sigs_dir).resolve()
    table = Table(
        title=f"{len(SIGNATURE_RULES)}-Rule Semantic Verifier & Documentation Audit ({len(SIGNATURE_RULES)} Rules)",
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("#", justify="right")
    table.add_column("Rule ID", style="bold yellow", overflow="fold")
    table.add_column("Verifier")
    table.add_column("Spec")
    table.add_column("Doc File", overflow="fold")

    missing = 0
    for idx, rule in enumerate(SIGNATURE_RULES, 1):
        has_verifier = rule.rule_id in SIG_VERIFIER_REGISTRY
        has_spec = rule.rule_id in RULE_SPEC_BY_ID
        doc_path = sigs_dir / f"{rule.rule_id}.md"
        has_doc = doc_path.is_file()
        if not (has_verifier and has_spec):
            missing += 1
        table.add_row(
            str(idx),
            rule.rule_id,
            "[green]OK[/green]" if has_verifier else "[red]MISSING[/red]",
            "[green]OK[/green]" if has_spec else "[red]MISSING[/red]",
            f"[green]{doc_path.name}[/green]" if has_doc else "[yellow]no md[/yellow]",
        )
    console.print(table)
    console.print(
        f"[bold green]Coverage[/bold green]: {len(SIG_VERIFIER_REGISTRY)}/{len(SIGNATURE_RULES)} Stage 4 semantic verifiers registered."
    )
    if missing > 0:
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
