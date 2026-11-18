"""Typer CLI Entrypoint for SentinalWikiSpider (`sentinal-wiki-spider`)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Annotated

import typer
import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from sentinal_wiki_spider import __version__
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
from sentinal_wiki_spider.forensics.signatures import RECOVERED_SEQUENCES, SIGNATURE_RULES
from sentinal_wiki_spider.spider.pass1_scanner import (
    Pass1JobConfig,
    build_pass1_config_from_job,
    execute_pass1_scan,
)
from sentinal_wiki_spider.spider.presets import get_wiki_presets
from sentinal_wiki_spider.spider.ranges import normalize_ports

app = typer.Typer(
    name="sentinal-wiki-spider",
    help=(
        "SentinalWikiSpider: Standalone Two-Pass IP-Range Wiki Surface Spider & "
        "Autonomous AI Agent Forensic Detector."
    ),
    add_completion=False,
    no_args_is_help=True,
)
console = Console()


def _print_pass1_table(wikis: list[dict], title: str = "Pass 1: Wiki Fingerprint Results") -> None:
    table = Table(title=title, show_header=True, header_style="bold cyan")
    table.add_column("ID", justify="right")
    table.add_column("Endpoint URL", style="bold")
    table.add_column("Engine", style="cyan")
    table.add_column("Wiki Conf", justify="right")
    table.add_column("Write Surface")
    table.add_column("AI Hint", justify="right")
    for w in wikis:
        write_flags = []
        if w.get("has_open_write_surface"):
            write_flags.append("Open-Edit")
        if w.get("is_get_mutation_candidate"):
            write_flags.append("GET-Mutation")
        if w.get("api_endpoint_url"):
            write_flags.append("api.php")
        table.add_row(
            str(w.get("id", "")),
            str(w.get("candidate_url", "")),
            str(w.get("wiki_engine", "none")),
            f"{float(w.get('wiki_confidence_score') or 0.0):.2f}",
            ", ".join(write_flags) or "Read-Only",
            f"{float(w.get('pass1_ai_hint_score') or 0.0):.2f}",
        )
    console.print(table)


def _print_pass2_verdict_table(wikis: list[dict], title: str = "Pass 2: AI Activity Verdict Summary") -> None:
    table = Table(title=title, show_header=True, header_style="bold magenta")
    table.add_column("ID", justify="right")
    table.add_column("Wiki Endpoint", style="bold")
    table.add_column("Engine")
    table.add_column("AI Verdict")
    table.add_column("Score", justify="right")
    table.add_column("Population")
    table.add_column("Pages / Revs / Hits", justify="right")
    table.add_column("Matched Rules")
    for w in wikis:
        verdict = str(w.get("ai_verdict") or "unverified")
        v_style = {
            "confirmed_ai_swarm": "[bold red]CONFIRMED AI SWARM[/bold red]",
            "suspected_ai_activity": "[bold yellow]SUSPECTED AI[/bold yellow]",
            "clean_wiki": "[bold green]CLEAN WIKI[/bold green]",
        }.get(verdict, f"[dim]{verdict}[/dim]")
        rules = ", ".join((w.get("pass2_matched_rules") or [])[:4]) or "—"
        counts_str = f"{w.get('pages_crawled_count', 0)} / {w.get('revisions_analyzed_count', 0)} / {w.get('findings_count', 0)}"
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
    host: Annotated[str | None, typer.Option("--host", help="Bind host for the web UI server (default: settings.host / 127.0.0.1).")] = None,
    port: Annotated[int | None, typer.Option("--port", help="Bind port for the web UI server (default: settings.port / 8766).")] = None,
    reload: Annotated[bool, typer.Option("--reload", help="Enable auto-reload for development.")] = False,
) -> None:
    """Launch the FastAPI + WebSocket Dual-Mode (Simple / Detailed) Web UI."""
    init_db()
    eff_host = host or settings.host
    eff_port = port if port is not None else settings.port
    console.print(
        Panel.fit(
            f"[bold cyan]SentinalWikiSpider v{__version__}[/bold cyan]\n"
            f"Dual-Mode UI listening on [bold underline]http://{eff_host}:{eff_port}[/bold underline]",
            border_style="cyan",
        )
    )
    uvicorn.run("sentinal_wiki_spider.api.app:app", host=eff_host, port=eff_port, reload=reload)


def _run_cli_pass1_with_resume(
    *,
    command_name: str,
    ranges: list[str] | None,
    ports: str | None,
    concurrency: int | None,
    crawl_concurrency: int | None,
    max_pages: int,
    max_depth: int,
    min_wiki_score: float,
    max_hosts: int | None,
    allow_private: bool,
    wikis_only: bool,
    skip_processed: bool | None,
    nat_safe_mode: bool | None,
    resume_job_id: int | None,
    auto_pass2: bool,
) -> tuple[dict[str, object], list[dict], list[dict]]:
    """Shared CLI runner for `two-pass` and `pass1`, supporting checkpoint resume and Ctrl+C recovery."""
    init_db()
    target_list = [r for r in (ranges or []) if str(r).strip()]
    if resume_job_id is None and not target_list:
        console.print("[red]Provide at least one target range/preset, or pass --resume <job_id>.[/red]")
        raise typer.Exit(code=2)

    parsed_ports = normalize_ports(ports) if ports is not None else None
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        if resume_job_id is not None:
            existing = repo.get_pass1_job(resume_job_id)
            if not existing:
                console.print(f"[red]Pass 1 job #{resume_job_id} not found.[/red]")
                raise typer.Exit(code=1)
            cfg = build_pass1_config_from_job(
                existing,
                concurrency_override=concurrency,
                pass2_concurrency_override=crawl_concurrency,
                skip_processed_override=skip_processed,
                nat_safe_mode_override=nat_safe_mode,
            )
            cfg.auto_pass2 = auto_pass2
            cfg.presets_dir = settings.presets_dir
            eff_conc = cfg.concurrency
            eff_p2 = cfg.pass2_concurrency
            targets_display = f"Resume Job #{existing.id}: {', '.join(cfg.ranges[:3])}"
            ports_display = cfg.ports if cfg.ports is not None else "preset / default"
        else:
            eff_conc = concurrency if concurrency is not None else settings.pass1_concurrency
            eff_p2 = crawl_concurrency if crawl_concurrency is not None else settings.pass2_concurrency
            eff_skip = skip_processed if skip_processed is not None else settings.pass1_skip_processed
            eff_nat = nat_safe_mode if nat_safe_mode is not None else settings.pass1_nat_safe_mode
            cfg = Pass1JobConfig(
                name=f"CLI {'Two-Pass' if auto_pass2 else 'Pass 1'} ({', '.join(target_list[:3])})",
                ranges=target_list,
                ports=parsed_ports,
                concurrency=eff_conc,
                allow_private_ips=allow_private,
                max_hosts=max_hosts if max_hosts is not None else settings.pass1_max_hosts,
                store_non_wikis=not wikis_only,
                min_wiki_confidence=min_wiki_score,
                auto_pass2=auto_pass2,
                pass2_concurrency=eff_p2,
                pass2_max_pages_per_wiki=max_pages,
                pass2_max_depth=max_depth,
                skip_processed=eff_skip,
                nat_safe_mode=eff_nat,
                presets_dir=settings.presets_dir,
            )
            targets_display = ", ".join(target_list)
            ports_display = parsed_ports if parsed_ports is not None else "preset / default [80,443,8080,8090,8443]"

        if auto_pass2:
            console.print(
                Panel.fit(
                    f"[bold cyan]Two-Pass AI Wiki Hunter[/bold cyan]\n"
                    f"Targets: [yellow]{targets_display}[/yellow]\n"
                    f"Ports: {ports_display} | Pass 1 Workers: {eff_conc} | Pass 2 Workers: {eff_p2} | "
                    f"Max Pages/Wiki: {cfg.pass2_max_pages_per_wiki} | Skip Processed: {cfg.skip_processed}",
                    border_style="cyan",
                )
            )
        else:
            console.print(
                f"[cyan]Pass 1[/cyan] Targets: [yellow]{targets_display}[/yellow] | "
                f"Pass 1 Workers: {eff_conc} | Skip Processed: {cfg.skip_processed}"
            )

        try:
            summary = execute_pass1_scan(session, cfg, job_id=resume_job_id)
        except KeyboardInterrupt:
            recent = repo.list_pass1_jobs(limit=1)
            stopped_id = resume_job_id or (recent[0].id if recent else None)
            console.print(
                "\n[yellow]Interrupted — processed IP:ports and checkpoint saved.[/yellow]"
                + (
                    f" Resume with: [bold]sentinal-wiki-spider {command_name} --resume {stopped_id}[/bold]"
                    if stopped_id
                    else ""
                )
            )
            raise typer.Exit(code=130)

        confirmed_ids = summary.get("confirmed_wiki_ids") or []
        confirmed_rows = [
            serialize_wiki_target(w)
            for w in repo.get_wiki_targets_by_ids(confirmed_ids)
        ]
        findings: list[dict] = []
        if auto_pass2:
            for wid in confirmed_ids:
                findings.extend(repo.list_findings(wiki_id=wid, limit=50))
        return summary, confirmed_rows, findings


@app.command("two-pass")
def cmd_two_pass(
    ranges: Annotated[list[str] | None, typer.Argument(help="CIDRs, IP ranges, IP:port, hostnames, URLs, or preset:* targets.")] = None,
    ports: Annotated[
        str | None,
        typer.Option("--ports", help="Comma-separated TCP ports (default: preset ports or 80,443,8080,8090,8443)."),
    ] = None,
    concurrency: Annotated[
        int | None,
        typer.Option("--concurrency", min=1, help="Pass 1 async probe workers."),
    ] = None,
    pass1_workers: Annotated[
        int | None,
        typer.Option("--pass1-workers", min=1, help="Number of Pass 1 workers (overrides --concurrency)."),
    ] = None,
    crawl_concurrency: Annotated[
        int | None,
        typer.Option("--crawl-concurrency", min=1, help="Pass 2 async crawl workers."),
    ] = None,
    pass2_workers: Annotated[
        int | None,
        typer.Option("--pass2-workers", min=1, help="Number of Pass 2 workers (overrides --crawl-concurrency)."),
    ] = None,
    max_pages: Annotated[int, typer.Option("--max-pages", min=1, help="Max pages crawled per confirmed wiki in Pass 2.")] = 30,
    max_depth: Annotated[int, typer.Option("--max-depth", min=0, help="Max link hop depth in Pass 2.")] = 2,
    min_wiki_score: Annotated[float, typer.Option("--min-wiki-score", help="Minimum Pass 1 wiki confidence threshold.")] = 0.35,
    max_hosts: Annotated[int | None, typer.Option("--max-hosts", min=0, help="Max unique hosts expanded in Pass 1 (0 = unlimited).")] = None,
    allow_private: Annotated[bool, typer.Option("--allow-private", help="Allow private/loopback IPs (lab mode).")] = False,
    wikis_only: Annotated[bool, typer.Option("--wikis-only", help="Persist only confirmed wikis (skip non-wiki hosts).")] = False,
    skip_processed: Annotated[
        bool | None,
        typer.Option("--skip-processed/--reprobe", help="Skip already-processed IP:ports (default) or re-probe them."),
    ] = None,
    nat_safe_mode: Annotated[
        bool | None,
        typer.Option("--nat-safe/--raw-syn", help="Pace outbound public TCP SYNs so NAT/router tables stay healthy (default)."),
    ] = None,
    resume: Annotated[
        int | None,
        typer.Option("--resume", min=1, help="Resume an interrupted/stopped Pass 1 job ID from its checkpoint."),
    ] = None,
) -> None:
    """Run Pass 1 IP-range wiki discovery followed automatically by Pass 2 AI activity crawling."""
    summary, confirmed_rows, findings = _run_cli_pass1_with_resume(
        command_name="two-pass",
        ranges=ranges,
        ports=ports,
        concurrency=pass1_workers if pass1_workers is not None else concurrency,
        crawl_concurrency=pass2_workers if pass2_workers is not None else crawl_concurrency,
        max_pages=max_pages,
        max_depth=max_depth,
        min_wiki_score=min_wiki_score,
        max_hosts=max_hosts,
        allow_private=allow_private,
        wikis_only=wikis_only,
        skip_processed=skip_processed,
        nat_safe_mode=nat_safe_mode,
        resume_job_id=resume,
        auto_pass2=True,
    )

    _print_pass1_table(
        confirmed_rows,
        title=(
            f"Pass 1: {summary['wikis_confirmed']} Confirmed Wiki(s) "
            f"(probed={summary['endpoints_probed']}, skipped={summary.get('endpoints_skipped', 0)})"
        ),
    )
    if summary.get("rejected_targets"):
        for rej in list(summary["rejected_targets"])[:10]:
            console.print(f"[yellow]Rejected target[/yellow]: {rej.get('spec')} ({rej.get('reason')})")
    _print_pass2_verdict_table(confirmed_rows)
    if findings:
        f_table = Table(title=f"Top Matched SIG_* Findings ({len(findings)} shown)", show_header=True, header_style="bold yellow")
        f_table.add_column("Rule ID", style="bold")
        f_table.add_column("Severity")
        f_table.add_column("Page Slug")
        f_table.add_column("Author")
        f_table.add_column("Matched Snippet")
        for f in findings[:25]:
            f_table.add_row(
                str(f["rule_id"]),
                str(f["severity"]),
                str(f.get("page_slug") or ""),
                str(f.get("author_handle") or ""),
                str(f.get("matched_snippet") or "")[:100],
            )
        console.print(f_table)


@app.command("pass1")
def cmd_pass1(
    ranges: Annotated[list[str] | None, typer.Argument(help="CIDRs, IP ranges, IP:port, hostnames, URLs, or preset:* targets.")] = None,
    ports: Annotated[
        str | None,
        typer.Option("--ports", help="Comma-separated TCP ports (default: preset ports or 80,443,8080,8090,8443)."),
    ] = None,
    concurrency: Annotated[
        int | None,
        typer.Option("--concurrency", min=1, help="Pass 1 async probe workers."),
    ] = None,
    pass1_workers: Annotated[
        int | None,
        typer.Option("--pass1-workers", min=1, help="Number of Pass 1 workers (overrides --concurrency)."),
    ] = None,
    min_wiki_score: Annotated[float, typer.Option("--min-wiki-score", help="Minimum Pass 1 wiki confidence threshold.")] = 0.35,
    max_hosts: Annotated[int | None, typer.Option("--max-hosts", min=0, help="Max unique hosts expanded in Pass 1 (0 = unlimited).")] = None,
    allow_private: Annotated[bool, typer.Option("--allow-private", help="Allow private/loopback IPs (lab mode).")] = False,
    wikis_only: Annotated[bool, typer.Option("--wikis-only", help="Persist only confirmed wikis (skip non-wiki hosts).")] = False,
    skip_processed: Annotated[
        bool | None,
        typer.Option("--skip-processed/--reprobe", help="Skip already-processed IP:ports (default) or re-probe them."),
    ] = None,
    nat_safe_mode: Annotated[
        bool | None,
        typer.Option("--nat-safe/--raw-syn", help="Pace outbound public TCP SYNs so NAT/router tables stay healthy (default)."),
    ] = None,
    resume: Annotated[
        int | None,
        typer.Option("--resume", min=1, help="Resume an interrupted/stopped Pass 1 job ID from its checkpoint."),
    ] = None,
) -> None:
    """Execute Pass 1 IP-range wiki fingerprinting and persist WikiTarget rows."""
    summary, confirmed_rows, _ = _run_cli_pass1_with_resume(
        command_name="pass1",
        ranges=ranges,
        ports=ports,
        concurrency=pass1_workers if pass1_workers is not None else concurrency,
        crawl_concurrency=None,
        max_pages=settings.pass2_max_pages_per_wiki,
        max_depth=settings.pass2_max_depth,
        min_wiki_score=min_wiki_score,
        max_hosts=max_hosts,
        allow_private=allow_private,
        wikis_only=wikis_only,
        skip_processed=skip_processed,
        nat_safe_mode=nat_safe_mode,
        resume_job_id=resume,
        auto_pass2=False,
    )

    console.print(
        f"[green]Pass 1 completed[/green]: probed={summary['endpoints_probed']}, "
        f"skipped={summary.get('endpoints_skipped', 0)}, "
        f"live={summary['live_hosts_found']}, wikis_confirmed={summary['wikis_confirmed']}"
    )
    if summary.get("rejected_targets"):
        for rej in list(summary["rejected_targets"])[:10]:
            console.print(f"[yellow]Rejected target[/yellow]: {rej.get('spec')} ({rej.get('reason')})")
    _print_pass1_table(confirmed_rows)


@app.command("pass2")
def cmd_pass2(
    wiki_id: Annotated[list[int] | None, typer.Option("--wiki-id", help="Specific WikiTarget ID(s) to crawl (repeatable).")] = None,
    engine: Annotated[str | None, typer.Option("--engine", help="Filter confirmed wikis by engine (e.g. mediawiki, usemod_prowiki).")] = None,
    all_confirmed: Annotated[bool, typer.Option("--all-confirmed", help="Crawl all Pass 1 confirmed wikis.")] = False,
    max_pages: Annotated[int, typer.Option("--max-pages", min=1, help="Max pages per wiki.")] = 30,
    max_depth: Annotated[int, typer.Option("--max-depth", min=0, help="Max link hop depth.")] = 2,
    concurrency: Annotated[
        int,
        typer.Option("--concurrency", min=1, help="Pass 2 async crawl workers."),
    ] = 16,
    pass2_workers: Annotated[
        int | None,
        typer.Option("--pass2-workers", min=1, help="Number of Pass 2 workers (overrides --concurrency)."),
    ] = None,
    workers: Annotated[
        int | None,
        typer.Option("--workers", min=1, help="Alias for --pass2-workers."),
    ] = None,
    urls: Annotated[list[str] | None, typer.Argument(help="Optional explicit wiki URLs to crawl directly.")] = None,
) -> None:
    """Execute Pass 2 deep wiki crawl and 38-signature verification against confirmed wikis."""
    init_db()
    eff_workers = (
        pass2_workers
        if pass2_workers is not None
        else (workers if workers is not None else concurrency)
    )
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        target_ids: list[int] = []
        if wiki_id:
            target_ids.extend(dict.fromkeys(int(x) for x in wiki_id if int(x) > 0))
        elif all_confirmed or engine or not urls:
            target_ids = [
                w.id
                for w in repo.list_wiki_targets(
                    only_wikis=True,
                    wiki_engine=engine,
                    limit=5000,
                )
            ]

        if not target_ids and not urls:
            console.print("[yellow]No confirmed wikis found. Run `pass1` first or pass explicit wiki URLs.[/yellow]")
            raise typer.Exit(code=1)

        cfg = Pass2JobConfig(
            name="CLI Pass 2 Deep Wiki Crawl",
            wiki_target_ids=target_ids,
            seed_urls=list(urls or []),
            concurrency=eff_workers,
            max_pages_per_wiki=max_pages,
            max_depth=max_depth,
        )
        summary = execute_pass2_crawl(session, cfg)

    console.print(
        f"[green]Pass 2 completed[/green]: workers={summary.get('concurrency', eff_workers)}, "
        f"wikis={summary['wikis_crawled']}, pages={summary['pages_crawled']}, "
        f"revisions={summary['revisions_extracted']}, findings={summary['findings_count']}"
    )
    _print_pass2_verdict_table(summary.get("wikis") or [])


@app.command("wikis")
def cmd_wikis(
    verdict: Annotated[
        str,
        typer.Option("--verdict", help="Filter: all|confirmed_ai_swarm|suspected_ai_activity|clean_wiki|unverified"),
    ] = "all",
    include_non_wikis: Annotated[bool, typer.Option("--include-non-wikis", help="Also show non-wiki HTTP hosts.")] = False,
) -> None:
    """List all discovered wikis, their wiki engine, Pass 1 confidence, and Pass 2 AI verdict."""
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
    _print_pass2_verdict_table(rows, title=f"Discovered Wikis ({len(rows)} shown, verdict={verdict})")


@app.command("rules")
def cmd_rules() -> None:
    """Print all 38 forensic signatures grouped by Wiki Detection Tier and 39 embedded sequences."""
    table = Table(
        title=f"SentinalWikiSpider Forensic Catalog ({len(SIGNATURE_RULES)} Rules)",
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("Wiki Tier", style="magenta")
    table.add_column("Rule ID", style="bold yellow")
    table.add_column("Family", style="cyan")
    table.add_column("Lane")
    table.add_column("Severity")
    table.add_column("Conf", justify="right")
    table.add_column("Name")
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
    seq_table.add_column("Rounds (R1..R7)")
    seq_table.add_column("Inferred Prompt")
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


@app.command("presets")
def cmd_presets(
    group: Annotated[
        str | None,
        typer.Option("--group", "-g", help="Filter by preset folder/group (e.g. root, ipv4, ipv6)."),
    ] = None,
    search: Annotated[
        str | None,
        typer.Option("--search", "-s", help="Filter presets by ID, label, description, or path."),
    ] = None,
    limit: Annotated[int, typer.Option("--limit", "-n", min=1, help="Max preset rows to display.")] = 50,
) -> None:
    """List target preset files discovered in the configured presets directory."""
    presets = get_wiki_presets(include_ranges=False, group=group, query=search)
    table = Table(
        title=f"Discovered Presets ({len(presets)} matching in {settings.presets_dir})",
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("Preset ID", style="bold yellow")
    table.add_column("Folder", style="cyan")
    table.add_column("Label")
    table.add_column("Targets", justify="right")
    table.add_column("Ports")
    table.add_column("File")
    for p in presets[:limit]:
        table.add_row(
            p.preset_id,
            p.group or "root",
            p.label,
            f"{p.target_count:,}",
            ",".join(str(port) for port in p.ports) if p.ports else "default",
            p.relative_path,
        )
    console.print(table)
    if len(presets) > limit:
        console.print(f"[dim]Showing {limit} of {len(presets)} presets. Use --limit or --group/--search to narrow.[/dim]")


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
) -> None:
    """Export Pass 1 + Pass 2 wiki findings and evidence."""
    init_db()
    fmt_lower = fmt.lower().strip()
    with get_session() as session:
        if fmt_lower == "sqlite":
            db_bytes = export_sqlite_snapshot_bytes(session)
            target_path = output or Path("sentinal_wiki_spider_snapshot.db")
            target_path.parent.mkdir(parents=True, exist_ok=True)
            target_path.write_bytes(db_bytes)
            console.print(f"[green]Exported SQLite snapshot ({len(db_bytes)} bytes) to {target_path}[/green]")
            return

        repo = WikiSpiderRepository(session)
        findings = repo.list_findings(wiki_id=wiki_id, limit=5000)

        if fmt_lower == "jsonl":
            content = export_findings_jsonl(findings, include_metadata=True)
        elif fmt_lower == "sarif":
            content = json.dumps(export_findings_sarif(findings), indent=2, ensure_ascii=False)
        elif fmt_lower == "csv":
            content = export_findings_csv(findings)
        elif fmt_lower == "html":
            overview = repo.get_overview()
            wikis = [
                serialize_wiki_target(w)
                for w in repo.list_wiki_targets(only_wikis=True, limit=500)
                if wiki_id is None or w.id == wiki_id
            ]
            handles = repo.list_handles(wiki_id=wiki_id, limit=300)
            content = render_wiki_html_report(overview, wikis, findings, handles=handles)
        else:
            console.print(f"[red]Unsupported export format:[/red] {fmt}")
            raise typer.Exit(code=1)

    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(content, encoding="utf-8")
        console.print(f"[green]Exported {len(findings)} finding(s) ({fmt_lower}) to {output}[/green]")
    else:
        sys.stdout.write(content)


@app.command("status")
def cmd_status() -> None:
    """Show standalone database metrics, Pass 1 wiki counts, and Pass 2 AI verdict breakdown."""
    init_db()
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        overview = repo.get_overview()

    console.print(
        Panel.fit(
            f"[bold cyan]SentinalWikiSpider Status (v{__version__})[/bold cyan]\n"
            f"Database URL: [yellow]{settings.db_url}[/yellow]",
            border_style="cyan",
        )
    )
    table = Table(title="Two-Pass Database Metrics", show_header=True, header_style="bold cyan")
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

    p1_proc = overview.get("pass1_processed") or {}
    console.print(
        f"[cyan]Pass 1 Tracked Processed IP:Ports[/cyan]: total={p1_proc.get('total_processed', 0)} "
        f"(ipv4={p1_proc.get('ipv4_endpoints', 0)} across {p1_proc.get('ipv4_blocks', 0)} /16 blocks, "
        f"other={p1_proc.get('other_endpoints', 0)})"
    )
    resumable = [
        j for j in (overview.get("pass1_jobs") or [])
        if j.get("status") in ("stopped", "paused", "failed")
    ]
    if resumable:
        r_table = Table(title="Resumable Pass 1 Jobs (--resume <ID>)", show_header=True, header_style="bold yellow")
        r_table.add_column("Job ID", justify="right")
        r_table.add_column("Status")
        r_table.add_column("Probed", justify="right")
        r_table.add_column("Skipped", justify="right")
        r_table.add_column("Cursor / Planned", justify="right")
        r_table.add_column("Name")
        for j in resumable[:10]:
            r_table.add_row(
                f"#{j['id']}",
                str(j.get("status")),
                str(j.get("endpoints_probed", 0)),
                str(j.get("endpoints_skipped", 0)),
                f"{j.get('resume_cursor', 0)} / {j.get('total_endpoints_planned', 0)}",
                str(j.get("name") or "")[:48],
            )
        console.print(r_table)


if __name__ == "__main__":
    app()
