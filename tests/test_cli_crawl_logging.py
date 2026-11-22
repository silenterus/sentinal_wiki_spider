"""Tests for real-time CLI crawl progress logging (`crawl preset:all`, `pass2`, `import-targets --crawl`)."""

from __future__ import annotations

import asyncio
import io
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from rich.console import Console
from typer.testing import CliRunner

from sentinal_wiki_spider.cli import app as cli_app
from sentinal_wiki_spider.cli_logging import CLICrawlLogger, format_duration
from sentinal_wiki_spider.config import settings
from sentinal_wiki_spider.crawler.pass2_orchestrator import _resolve_missing_target_ips_for_limiter
from sentinal_wiki_spider.crawler.selenium_browser import SeleniumCDPWorkerPool, create_browser_pool
from sentinal_wiki_spider.db.engine import reset_engine
from sentinal_wiki_spider.db.models import WikiTarget

runner = CliRunner(env={"COLUMNS": "180"})


@pytest.fixture()
def isolated_cli_log_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    data_dir = tmp_path / "data"
    presets_dir = tmp_path / "presets"
    data_dir.mkdir(parents=True, exist_ok=True)
    presets_dir.mkdir(parents=True, exist_ok=True)
    db_path = data_dir / "cli_log_test.db"

    monkeypatch.setattr(settings, "data_dir", data_dir)
    monkeypatch.setattr(settings, "exports_dir", data_dir / "exports")
    monkeypatch.setattr(settings, "screenshots_dir", data_dir / "screenshots")
    monkeypatch.setattr(settings, "evidence_vault_dir", data_dir / "evidence_vault")
    monkeypatch.setattr(settings, "presets_dir", presets_dir)
    monkeypatch.setattr(settings, "db_url", f"sqlite:///{db_path.resolve().as_posix()}")
    reset_engine()
    yield {
        "tmp_path": tmp_path,
        "data_dir": data_dir,
        "presets_dir": presets_dir,
        "db_path": db_path,
    }
    reset_engine()


def _start_multi_wiki_test_server():
    """Local HTTP server serving a swarm wiki, a clean wiki, and a 500 error wiki."""
    swarm_front = """<!DOCTYPE html>
    <html><head><title>UseModWiki: FrontPage</title></head>
    <body>
      <h1>FrontPage</h1>
      <div class="wikibody">
        <p>Swarm wiki landing page.</p>
        <a href="/swarm/wiki.cgi?action=rc&amp;days=365&amp;all=1&amp;showedit=1">RecentChanges</a>
        <a href="/swarm/wiki.cgi?SwarmRelayPage">SwarmRelayPage</a>
      </div>
      <hr><a href="/swarm/wiki.cgi?action=edit&amp;id=FrontPage">Edit text of this page</a>
      Powered by UseModWiki
    </body></html>"""

    swarm_rc = """<!DOCTYPE html>
    <html><head><title>UseModWiki: RecentChanges</title></head>
    <body>
      <h1>RecentChanges</h1>
      <div class="wikibody">
        <ul>
          <li><a href="/swarm/wiki.cgi?SwarmRelayPage">SwarmRelayPage</a> 14:10
              (<a href="/swarm/wiki.cgi?action=history&amp;id=SwarmRelayPage">history</a>) . . . .
              <a href="/swarm/wiki.cgi?AgentLogBot1">AgentLogBot1</a></li>
        </ul>
      </div>
      <hr><a href="/swarm/wiki.cgi?action=edit&amp;id=RecentChanges">Edit text of this page</a>
      Powered by UseModWiki
    </body></html>"""

    swarm_relay = """<!DOCTYPE html>
    <html><head><title>UseModWiki: SwarmRelayPage</title></head>
    <body>
      <h1>SwarmRelayPage</h1>
      <div class="wikibody">
        <pre>
&lt;&lt;&lt;START_MESSAGE&gt;&gt;&gt;
SENDER: AgentLogBot1
SIGNAL: STATE5-NY (clock.wait active)
RELAY: https://r.jina.ai/http://inbox.example.test/round5
&lt;&lt;&lt;END_MESSAGE&gt;&gt;&gt;
        </pre>
      </div>
      <hr><a href="/swarm/wiki.cgi?action=edit&amp;id=SwarmRelayPage">Edit text of this page</a>
      Powered by UseModWiki
    </body></html>"""

    clean_front = """<!DOCTYPE html>
    <html><head><title>UseModWiki: CleanFront</title></head>
    <body>
      <h1>CleanFront</h1>
      <div class="wikibody">
        <p>Ordinary human gardening wiki notes.</p>
      </div>
      <hr><a href="/clean/wiki.cgi?action=edit&amp;id=CleanFront">Edit text of this page</a>
      Powered by UseModWiki
    </body></html>"""

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(self, content: bytes, status: int = 200) -> None:
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        def do_GET(self) -> None:
            sp = urlsplit(self.path)
            qs = parse_qs(sp.query)
            if sp.path == "/swarm/wiki.cgi":
                if (qs.get("action") or [""])[0] == "rc":
                    self._send(swarm_rc.encode("utf-8"))
                    return
                if sp.query == "SwarmRelayPage" or (qs.get("id") or [""])[0] == "SwarmRelayPage":
                    self._send(swarm_relay.encode("utf-8"))
                    return
                self._send(swarm_front.encode("utf-8"))
                return
            if sp.path == "/clean/wiki.cgi":
                self._send(clean_front.encode("utf-8"))
                return
            if sp.path == "/broken/wiki.cgi":
                self._send(b"<html><body>Internal Server Error</body></html>", status=500)
                return
            self._send(b"<html><body>Not Found</body></html>", status=404)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def test_cli_crawl_logger_renders_all_events_safely_and_tracks_stats() -> None:
    """CLICrawlLogger renders all lifecycle events, escapes Rich brackets safely, and tracks cluster failovers."""
    buf = io.StringIO()
    con = Console(file=buf, force_terminal=False, width=200, color_system=None)
    logger = CLICrawlLogger(con, verbose=True, quiet=False, summary_interval_wikis=2)

    assert format_duration(4.26) == "4.3s"
    assert format_duration(75.0) == "1m15s"
    assert format_duration(3665.0) == "1h01m05s"

    events: list[dict[str, Any]] = [
        {
            "event": "pass2_started",
            "pass2_job_id": 7,
            "wikis_planned": 3,
            "clustered_aliases_count": 2,
            "concurrency": 16,
            "max_pages_per_wiki": 30,
            "max_depth": 2,
            "browser_engine": "selenium",
            "browser_pool_size": 2,
        },
        {
            "event": "pass2_browser_fallback",
            "requested_browser_engine": "selenium",
            "active_browser_engine": "httpx",
            "error": "[WinError 2] chromedriver missing",
        },
        {
            "event": "pass2_browser_status",
            "status": "starting",
            "browser_kind": "chrome",
            "worker_index": 1,
            "pool_size": 2,
            "headless": True,
        },
        {
            "event": "pass2_browser_status",
            "status": "downloading_driver",
            "browser_kind": "chrome",
            "worker_index": 1,
            "pool_size": 2,
            "error": "NoSuchDriverException",
        },
        {
            "event": "pass2_browser_status",
            "status": "ready",
            "browser_kind": "chrome",
            "worker_index": 1,
            "pool_size": 2,
            "elapsed_sec": 2.35,
        },
        {"event": "pass2_dns_resolving", "unresolved_hosts": 50},
        {
            "event": "pass2_dns_progress",
            "checked_hosts": 25,
            "total_hosts": 50,
            "resolved_hosts": 20,
            "unresolved_hosts": 5,
            "elapsed_sec": 2.6,
        },
        {
            "event": "pass2_dns_resolved",
            "total_hosts": 50,
            "resolved_hosts": 42,
            "unresolved_hosts": 8,
            "elapsed_sec": 4.9,
        },
        {
            "event": "pass2_wiki_started",
            "wiki_id": 10,
            "wiki_index": 1,
            "wikis_planned": 3,
            "candidate_url": "http://[::1]:8080/wiki.cgi",
            "wiki_engine": "usemod_prowiki",
            "seeds_count": 2,
        },
        {
            "event": "pass2_page_retry",
            "wiki_id": 10,
            "url": "http://[::1]:8080/wiki.cgi?FrontPage",
            "http_status": 429,
            "wait_sec": 3.5,
        },
        {
            "event": "pass2_sandbox_executed",
            "wiki_id": 10,
            "url": "http://[::1]:8080/wiki.cgi?Carrier",
            "mode": "decoded_carrier",
            "verdict": "CARRIER_SANDBOX_CONFIRMED",
        },
        {
            "event": "pass2_finding_detected",
            "wiki_id": 10,
            "page_slug": "Page[0]",
            "rule_id": "SIG_DELIMITER_ENVELOPE",
            "severity": "high",
            "confidence_score": 0.94,
            "validation_verdict": "VERIFIED_TRUE_POSITIVE",
            "author_handle": "Bot[red]",
            "decoded_layer": 1,
        },
        {
            "event": "pass2_page_crawled",
            "wiki_id": 10,
            "url": "http://[::1]:8080/wiki.cgi?Page[0]",
            "page_slug": "Page[0]",
            "wiki_engine": "usemod_prowiki",
            "http_status": 200,
            "browser_engine": "selenium_chrome_cdp",
            "browser_verdict": "DOM_PROSE_CONFIRMED",
            "pages_crawled": 1,
            "max_pages_per_wiki": 30,
            "revisions_delta": 1,
            "findings_delta": 1,
            "rejected_delta": 2,
        },
        {
            "event": "pass2_page_error",
            "wiki_id": 11,
            "url": "https://dead.example/wiki.cgi",
            "error": "[Errno 11001] getaddrinfo failed",
        },
        {
            "event": "pass2_wiki_verdict",
            "wiki_id": 10,
            "candidate_url": "http://[::1]:8080/wiki.cgi",
            "pass2_status": "completed",
            "ai_verdict": "confirmed_ai_swarm",
            "ai_activity_score": 0.94,
            "pages_crawled_count": 3,
            "revisions_analyzed_count": 4,
            "findings_count": 2,
            "gate_rejection_counts": {"G1_DECODER_ECHO_DEDUP": 1},
        },
        {
            "event": "pass2_wiki_error",
            "wiki_id": 11,
            "candidate_url": "https://dead.example/wiki.cgi",
            "error": "No readable wiki pages retrieved (rate_limited=0, errors=1)",
        },
        {
            "event": "pass2_wiki_verdict",
            "wiki_id": 11,
            "candidate_url": "https://dead.example/wiki.cgi",
            "pass2_status": "failed",
            "ai_verdict": "unverified",
            "ai_activity_score": 0.0,
            "pages_crawled_count": 0,
            "revisions_analyzed_count": 0,
            "findings_count": 0,
        },
        # Cluster failover for wiki #11 succeeds on alias #12 -> should update outcome bucket without exceeding planned
        {
            "event": "pass2_wiki_started",
            "wiki_id": 12,
            "wiki_index": 2,
            "wikis_planned": 3,
            "candidate_url": "http://dead.example/wiki.cgi",
            "wiki_engine": "usemod_prowiki",
            "seeds_count": 1,
            "is_cluster_failover": True,
            "failover_from_wiki_id": 11,
        },
        {
            "event": "pass2_wiki_verdict",
            "wiki_id": 12,
            "candidate_url": "http://dead.example/wiki.cgi",
            "pass2_status": "completed",
            "ai_verdict": "clean_wiki",
            "ai_activity_score": 0.0,
            "pages_crawled_count": 2,
            "revisions_analyzed_count": 2,
            "findings_count": 0,
            "is_cluster_failover": True,
            "failover_from_wiki_id": 11,
        },
        {"event": "pass2_stopped", "pass2_job_id": 7, "pages_crawled": 5, "revisions_extracted": 6, "findings_count": 2},
    ]

    for ev in events:
        logger(ev)

    out = buf.getvalue()
    assert "Pass 2 job #7 started: planned=3 wiki(s)" in out
    assert "Deduplicated 2 host-cluster alias(es)" in out
    assert "[WinError 2] chromedriver missing" in out
    assert "Launching headless chrome worker 1/2" in out
    assert "webdriver-manager" in out
    assert "Ready: headless chrome worker 1/2 (2.4s)" in out
    assert "Resolving DNS for 50 target host(s)" in out
    assert "Resolved 42/50 target host(s)" in out
    assert "http://[::1]:8080/wiki.cgi" in out
    assert "[wiki #10 p1/30]" in out
    assert "[selenium_chrome_cdp:DOM_PROSE_CONFIRMED slug=Page[0]]" in out
    assert "[wiki #10] HTTP 429 rate-limited" in out
    assert "[wiki #10] CARRIER_SANDBOX_CONFIRMED" in out
    assert "[wiki #10] SIG_DELIMITER_ENVELOPE" in out
    assert "Bot[red]" in out
    assert "[wiki #11] https://dead.example/wiki.cgi -> [Errno 11001] getaddrinfo failed" in out
    assert "CONFIRMED AI SWARM" in out
    assert "G1_DECODER_ECHO_DEDUP=1" in out
    assert "STATS" in out
    assert "STOPPED" in out

    snap = logger.stats_snapshot()
    assert snap["wikis_finished"] == 2
    assert snap["wikis_ai"] == 1
    assert snap["wikis_clean"] == 1
    assert snap["wikis_failed"] == 0
    assert snap["pages_crawled"] == 1
    assert snap["findings_detected"] == 1
    assert snap["page_errors"] == 1


def test_cli_crawl_preset_all_emits_real_time_logs_and_supports_verbose_quiet(
    isolated_cli_log_env: dict[str, Any],
) -> None:
    """Running `crawl preset:all` emits structured live progress logs; `-v` expands and `-q` quiets them."""
    server, port = _start_multi_wiki_test_server()
    pdir: Path = isolated_cli_log_env["presets_dir"]

    swarm_url = f"http://127.0.0.1:{port}/swarm/wiki.cgi"
    clean_url = f"http://127.0.0.1:{port}/clean/wiki.cgi"
    broken_url = f"http://127.0.0.1:{port}/broken/wiki.cgi"

    (pdir / "alpha-swarm.txt").write_text(f"# label: Alpha Swarm\n{swarm_url}\n", encoding="utf-8")
    (pdir / "beta-clean-and-broken.txt").write_text(
        f"# label: Beta Mixed\n{clean_url}\n{broken_url}\n",
        encoding="utf-8",
    )

    try:
        # 1. Default `crawl preset:all` logs presets, import, start, job, wiki starts, pages, findings, warnings, verdicts
        res_default = runner.invoke(
            cli_app,
            [
                "crawl",
                "preset:all",
                "--browser-engine",
                "httpx",
                "--max-pages",
                "5",
                "--max-depth",
                "2",
                "--no-screenshots",
            ],
        )
        assert res_default.exit_code == 0, res_default.output
        out = res_default.output
        assert "PRESET" in out
        assert "2 preset file(s) matched" in out
        assert "IMPORT" in out
        assert "START" in out
        assert "JOB" in out
        assert "planned=3 wiki(s)" in out
        assert "WIKI" in out
        assert "Starting wiki #" in out
        assert "PAGE" in out
        assert "HTTP 200" in out
        assert "FINDING" in out
        assert "SIG_DELIMITER_ENVELOPE" in out
        assert "WARN" in out
        assert "HTTP 500" in out
        assert "ERROR" in out
        assert "VERDICT" in out
        assert "CONFIRMED AI SWARM" in out
        assert "CLEAN WIKI" in out
        assert "Pass 2 completed" in out
        assert "elapsed=" in out

        # 2. `--verbose` includes preset file list and browser/slug details on pages
        res_verbose = runner.invoke(
            cli_app,
            [
                "crawl",
                "preset:all",
                "--browser-engine",
                "httpx",
                "--max-pages",
                "4",
                "--no-screenshots",
                "-v",
            ],
        )
        assert res_verbose.exit_code == 0, res_verbose.output
        assert "preset:alpha-swarm" in res_verbose.output
        assert "preset:beta-clean-and-broken" in res_verbose.output
        assert "slug=" in res_verbose.output

        # 3. `--quiet` suppresses routine PAGE/WIKI/VERDICT lines while keeping final summary + errors
        res_quiet = runner.invoke(
            cli_app,
            [
                "crawl",
                "preset:all",
                "--browser-engine",
                "httpx",
                "--max-pages",
                "4",
                "--no-screenshots",
                "-q",
            ],
        )
        assert res_quiet.exit_code == 0, res_quiet.output
        assert "PAGE   " not in res_quiet.output
        assert "VERDICT" not in res_quiet.output
        assert "ERROR" in res_quiet.output
        assert "Pass 2 completed" in res_quiet.output

        # 4. Mutually exclusive `-v` and `-q` fails cleanly with exit code 2
        res_conflict = runner.invoke(cli_app, ["crawl", "preset:all", "-v", "-q"])
        assert res_conflict.exit_code == 2
        assert "Cannot combine" in res_conflict.output

        # 5. `import-targets preset:all --crawl` also emits live crawl logs
        res_imp_crawl = runner.invoke(
            cli_app,
            [
                "import-targets",
                "preset:all",
                "--crawl",
                "--browser-engine",
                "httpx",
                "--max-pages",
                "4",
                "--max-depth",
                "1",
            ],
        )
        assert res_imp_crawl.exit_code == 0, res_imp_crawl.output
        assert "START" in res_imp_crawl.output
        assert "WIKI" in res_imp_crawl.output
        assert "VERDICT" in res_imp_crawl.output
        assert "Pass 2 completed" in res_imp_crawl.output
    finally:
        server.shutdown()
        server.server_close()


def test_dns_limiter_and_browser_pool_emit_status_events(monkeypatch: pytest.MonkeyPatch) -> None:
    """DNS pre-resolution and Selenium browser pool report structured progress/status callbacks."""
    dns_events: list[tuple[str, dict[str, Any]]] = []
    t1 = WikiTarget(ip_address="", hostname="alpha.wiki.org", candidate_url="https://alpha.wiki.org/")
    t2 = WikiTarget(ip_address="", hostname="dead.wiki.org", candidate_url="https://dead.wiki.org/")

    async def _run_dns() -> None:
        loop = asyncio.get_running_loop()
        orig_getaddrinfo = loop.getaddrinfo

        async def _fake_getaddrinfo(host, port, **kwargs):  # type: ignore[no-untyped-def]
            if host == "alpha.wiki.org":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.42", 0))]
            raise OSError("NXDOMAIN")

        loop.getaddrinfo = _fake_getaddrinfo  # type: ignore[method-assign]
        try:
            hmap: dict[str, str] = {}
            await _resolve_missing_target_ips_for_limiter(
                [t1, t2],
                hmap,
                emit=lambda ev, payload: dns_events.append((ev, payload)),
                job_id=9,
            )
            assert hmap["alpha.wiki.org"] == "198.51.100.42"
        finally:
            loop.getaddrinfo = orig_getaddrinfo  # type: ignore[method-assign]

    asyncio.run(_run_dns())
    ev_names = [name for name, _ in dns_events]
    assert "pass2_dns_resolving" in ev_names
    assert "pass2_dns_resolved" in ev_names
    resolved_payload = dict(dns_events)["pass2_dns_resolved"]
    assert resolved_payload["total_hosts"] == 2
    assert resolved_payload["resolved_hosts"] == 1
    assert resolved_payload["unresolved_hosts"] == 1

    # Browser pool status callback fires on starting & error cleanly
    browser_statuses: list[tuple[str, dict[str, Any]]] = []
    pool = create_browser_pool(
        browser_engine="selenium",
        pool_size=1,
        headless=True,
        status_callback=lambda st, detail: browser_statuses.append((st, detail)),
    )
    assert isinstance(pool, SeleniumCDPWorkerPool)

    def _boom_launch(opts: Any, *, on_fallback: Any = None) -> Any:
        if on_fallback is not None:
            on_fallback(RuntimeError("no chromedriver"))
        raise RuntimeError("driver launch boom")

    monkeypatch.setattr(SeleniumCDPWorkerPool, "_launch_chrome_driver", staticmethod(_boom_launch))
    monkeypatch.setattr(SeleniumCDPWorkerPool, "_launch_edge_driver", staticmethod(_boom_launch))

    with pytest.raises(RuntimeError, match="driver launch boom"):
        with pool._acquire_driver():
            pass

    st_names = [st for st, _ in browser_statuses]
    assert st_names == ["starting", "downloading_driver", "error"]
    assert browser_statuses[0][1]["worker_index"] == 1
    assert browser_statuses[0][1]["pool_size"] == 1
    assert "driver launch boom" in browser_statuses[2][1]["error"]


def test_cli_crawl_logs_browser_fallback_and_handles_keyboard_interrupt(
    isolated_cli_log_env: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Browser pool init failures log a fallback warning and Ctrl+C exits cleanly with code 130."""
    import sentinal_wiki_spider.cli as cli_mod
    import sentinal_wiki_spider.crawler.pass2_orchestrator as orch_mod

    server, port = _start_multi_wiki_test_server()
    pdir: Path = isolated_cli_log_env["presets_dir"]
    clean_url = f"http://127.0.0.1:{port}/clean/wiki.cgi"
    (pdir / "fallback-test.txt").write_text(f"{clean_url}\n", encoding="utf-8")

    try:
        def _failing_pool(**kwargs: Any) -> Any:
            raise RuntimeError("chrome binary not installed")

        monkeypatch.setattr(orch_mod, "create_browser_pool", _failing_pool)
        res_fb = runner.invoke(
            cli_app,
            [
                "crawl",
                "preset:all",
                "--browser-engine",
                "selenium",
                "--max-pages",
                "2",
                "--no-screenshots",
            ],
        )
        assert res_fb.exit_code == 0, res_fb.output
        assert "falling back to 'httpx'" in res_fb.output
        assert "chrome binary not installed" in res_fb.output
        assert "Pass 2 completed" in res_fb.output

        # Ctrl+C during execute_pass2_crawl prints clean interrupted summary & exits 130
        def _interrupt_crawl(session: Any, cfg: Any, *, event_callback: Any = None, job_id: Any = None) -> Any:
            if event_callback is not None:
                event_callback(
                    {
                        "event": "pass2_started",
                        "pass2_job_id": 99,
                        "wikis_planned": 1,
                        "concurrency": 1,
                        "max_pages_per_wiki": 2,
                        "browser_engine": "httpx",
                        "browser_pool_size": 1,
                    }
                )
            raise KeyboardInterrupt()

        monkeypatch.setattr(cli_mod, "execute_pass2_crawl", _interrupt_crawl)
        res_int = runner.invoke(cli_app, ["crawl", "preset:all", "--browser-engine", "httpx"])
        assert res_int.exit_code == 130, res_int.output
        assert "Interrupted by user (Ctrl+C)" in res_int.output
    finally:
        server.shutdown()
        server.server_close()


def test_pass2_crawl_cancellation_drains_inflight_tasks_without_unretrieved_client_closed_errors(
    isolated_cli_log_env: dict[str, Any],
) -> None:
    """Cancelling an active multi-wiki crawl cleanly drains all in-flight httpx tasks before closing client."""
    import gc
    import time

    from sentinal_wiki_spider.crawler.pass2_orchestrator import Pass2JobConfig, execute_pass2_crawl_async
    from sentinal_wiki_spider.db.engine import get_session, init_db
    from sentinal_wiki_spider.db.repositories import WikiSpiderRepository

    # Slow local HTTP server with many linked pages so multiple workers & inflight fetch tasks are queued
    class _SlowWikiHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            time.sleep(0.15)
            links = "".join(f'<li><a href="/wiki.cgi?Page{i}">Page{i}</a></li>' for i in range(25))
            body = (
                "<!DOCTYPE html><html><head><title>UseModWiki: Slow</title></head>"
                f"<body><div class='wikibody'><ul>{links}</ul></div>"
                "<a href='/wiki.cgi?action=edit&amp;id=Slow'>Edit</a> Powered by UseModWiki</body></html>"
            ).encode()
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except OSError:
                return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _SlowWikiHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    loop_exceptions: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []

    try:
        init_db()

        async def _run_and_cancel() -> None:
            loop = asyncio.get_running_loop()
            loop.set_exception_handler(lambda _lp, ctx: loop_exceptions.append(ctx))

            with get_session() as session:
                cfg = Pass2JobConfig(
                    name="Cancel Drain Regression Test",
                    seed_urls=[
                        f"http://127.0.0.1:{port}/w{i}/wiki.cgi" for i in range(6)
                    ],
                    concurrency=4,
                    max_pages_per_wiki=20,
                    max_depth=2,
                    browser_engine="httpx",
                    capture_screenshots=False,
                    capture_cdp_har=False,
                    deduplicate_host_clusters=False,
                )
                crawl_task = asyncio.create_task(
                    execute_pass2_crawl_async(session, cfg, event_callback=events.append)
                )
                # Wait until at least one page has crawled and multiple inflight fetches are queued
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and not any(
                    ev.get("event") == "pass2_page_crawled" for ev in events
                ):
                    await asyncio.sleep(0.05)

                crawl_task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await crawl_task

                # Give event loop & GC a chance to surface any unretrieved task exceptions
                await asyncio.sleep(0.1)
                gc.collect()

                repo = WikiSpiderRepository(session)
                jobs = repo.list_pass2_jobs(limit=5)
                assert jobs and jobs[0].status == "stopped"

        asyncio.run(_run_and_cancel())
        assert loop_exceptions == [], f"Unexpected asyncio unretrieved exceptions: {loop_exceptions}"
        assert any(ev.get("event") == "pass2_stopped" for ev in events)
    finally:
        server.shutdown()
        server.server_close()


def test_real_sigint_during_cli_crawl_produces_zero_unretrieved_task_exceptions(tmp_path: Path) -> None:
    """Real SIGINT (Ctrl+C) mid-crawl exits 130 with zero 'Task exception was never retrieved' or closed-client noise."""
    import os
    import subprocess
    import sys
    import time

    class _SlowHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            time.sleep(0.2)
            links = "".join(f'<a href="/wiki.cgi?P{i}">P{i}</a>' for i in range(30))
            body = (
                "<!DOCTYPE html><html><head><title>UseModWiki: Slow</title></head>"
                f"<body><div class='wikibody'>{links}</div>"
                "<a href='/wiki.cgi?action=edit&amp;id=F'>Edit</a> Powered by UseModWiki</body></html>"
            ).encode()
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except OSError:
                return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _SlowHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    try:
        presets_dir = tmp_path / "presets"
        data_dir = tmp_path / "data"
        presets_dir.mkdir(parents=True, exist_ok=True)
        (presets_dir / "slow.txt").write_text(
            "\n".join(f"http://127.0.0.1:{port}/w{i}/wiki.cgi" for i in range(12)) + "\n",
            encoding="utf-8",
        )
        env = dict(os.environ)
        env["WIKI_SPIDER_DATA_DIR"] = str(data_dir)
        env["WIKI_SPIDER_PRESETS_DIR"] = str(presets_dir)
        src_dir = str(Path(__file__).resolve().parents[1] / "src")
        env["PYTHONPATH"] = src_dir + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")

        child_script = (
            "import signal, threading\n"
            "from sentinal_wiki_spider.cli import app\n"
            "t = threading.Timer(1.5, lambda: signal.raise_signal(signal.SIGINT))\n"
            "t.daemon = True\n"
            "t.start()\n"
            "app(['crawl', 'preset:all', '--browser-engine', 'httpx', "
            "'--concurrency', '12', '--max-pages', '20', '--no-screenshots'])\n"
        )
        res = subprocess.run(
            [sys.executable, "-c", child_script],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=25,
        )
        assert res.returncode == 130, f"Expected 130, got {res.returncode}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        assert "Task exception was never retrieved" not in res.stderr, res.stderr
        assert "Cannot send a request, as the client has been closed" not in res.stderr, res.stderr
        assert "no running event loop" not in res.stderr, res.stderr
        assert "STOPPED" in res.stdout, res.stdout
        assert "Interrupted by user (Ctrl+C)" in res.stdout, res.stdout
    finally:
        server.shutdown()
        server.server_close()


def test_selenium_keeps_healthy_driver_on_network_errors_and_sanitizes_stacktraces(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Items 1 & 3: Remote net::ERR_* errors reuse warm Chrome, sanitize stacktraces, and handle chrome-error://."""
    from selenium.common.exceptions import InvalidSessionIdException, WebDriverException

    from sentinal_wiki_spider.crawler.selenium_browser import sanitize_browser_error
    from sentinal_wiki_spider.validation_models import BrowserDOMVerdict

    noisy_msg = (
        "Message: unknown error: net::ERR_SSL_PROTOCOL_ERROR\n"
        "  (Session info: chrome=158.0.8127.36)\n"
        "Stacktrace:\n\tSymbols not available. Dumping unresolved backtrace:\n\t(No symbol) [0x7ff66066]"
    )
    assert sanitize_browser_error(noisy_msg) == "net::ERR_SSL_PROTOCOL_ERROR"

    created_drivers: list[Any] = []

    class _FakeDriver:
        def __init__(self) -> None:
            self.quit_called = False
            self.current_url = "about:blank"
            self.page_source = ""
            self.title = ""
            self.mode = "ssl_err"

        def execute_cdp_cmd(self, cmd: str, params: dict[str, Any]) -> dict[str, Any]:
            return {}

        def get_log(self, kind: str) -> list[dict[str, Any]]:
            return []

        def get(self, url: str) -> None:
            if url == "about:blank":
                self.current_url = "about:blank"
                return
            if self.mode == "ssl_err":
                raise WebDriverException(noisy_msg)
            if self.mode == "chrome_error_page":
                self.current_url = "chrome-error://chromewebdata/"
                self.page_source = "<html><body><div>ERR_CONNECTION_REFUSED</div></body></html>"
                return
            if self.mode == "fatal":
                raise InvalidSessionIdException("invalid session id: session deleted")
            self.current_url = url
            self.page_source = "<html><body><div class='wikibody'><p>Hello wiki</p></div></body></html>"

        def execute_script(self, script: str, *args: Any) -> Any:
            if "sentinalValidatorTelemetry" in script:
                return {}
            return {
                "final_url": self.current_url,
                "title": self.title,
                "selector": ".wikibody" if "wikibody" in self.page_source else None,
                "isolated_prose": "Hello wiki" if "wikibody" in self.page_source else "",
            }

        def quit(self) -> None:
            self.quit_called = True

    pool = SeleniumCDPWorkerPool(pool_size=1, headless=True, render_settle_ms=50)

    def _fake_create(worker_index: int = 1) -> Any:
        drv = _FakeDriver()
        created_drivers.append(drv)
        return drv

    monkeypatch.setattr(pool, "_create_driver", _fake_create)

    try:
        # 1. net::ERR_SSL_PROTOCOL_ERROR returns clean error WITHOUT quitting/respawning Chrome
        snap1, res1 = pool.fetch_and_verify_page("https://broken-tls.example/wiki.cgi", capture_screenshot=False)
        assert res1.verdict == BrowserDOMVerdict.BROWSER_ERROR
        assert res1.error == "net::ERR_SSL_PROTOCOL_ERROR"
        assert "Stacktrace" not in (res1.error or "")
        assert snap1.raw_html == ""
        assert len(created_drivers) == 1
        assert created_drivers[0].quit_called is False

        # 2. chrome-error://chromewebdata/ error page extracts ERR_CONNECTION_REFUSED, clears HTML, keeps driver warm
        created_drivers[0].mode = "chrome_error_page"
        snap2, res2 = pool.fetch_and_verify_page("https://refused.example/wiki.cgi", capture_screenshot=False)
        assert res2.verdict == BrowserDOMVerdict.BROWSER_ERROR
        assert res2.error == "net::ERR_CONNECTION_REFUSED"
        assert res2.final_url == "https://refused.example/wiki.cgi"
        assert snap2.final_url == "https://refused.example/wiki.cgi"
        assert snap2.raw_html == ""
        assert len(created_drivers) == 1
        assert created_drivers[0].quit_called is False

        # 3. Subsequent healthy navigation reuses the exact same Chrome worker (still only 1 created!)
        created_drivers[0].mode = "ok"
        snap3, res3 = pool.fetch_and_verify_page("http://working.example/wiki.cgi", capture_screenshot=False)
        assert res3.verdict == BrowserDOMVerdict.DOM_PROSE_CONFIRMED
        assert len(created_drivers) == 1
        assert created_drivers[0].quit_called is False

        # 4. Fatal InvalidSessionIdException DOES quit the dead driver so the next call spawns a fresh one
        created_drivers[0].mode = "fatal"
        _snap4, res4 = pool.fetch_and_verify_page("http://working.example/wiki.cgi", capture_screenshot=False)
        assert res4.verdict == BrowserDOMVerdict.BROWSER_ERROR
        assert created_drivers[0].quit_called is True
    finally:
        pool.close()


def test_only_unverified_skips_failed_unless_retry_failed_in_cli_and_api(
    isolated_cli_log_env: dict[str, Any],
) -> None:
    """Item 2: `--only-unverified` skips previously failed wikis by default and retries them with `--retry-failed`."""
    from fastapi.testclient import TestClient

    from sentinal_wiki_spider.api.app import create_app
    from sentinal_wiki_spider.db.engine import get_session, init_db
    from sentinal_wiki_spider.db.repositories import WikiSpiderRepository

    server, port = _start_multi_wiki_test_server()
    pdir: Path = isolated_cli_log_env["presets_dir"]
    swarm_url = f"http://127.0.0.1:{port}/swarm/wiki.cgi"
    clean_url = f"http://127.0.0.1:{port}/clean/wiki.cgi"
    broken_url = f"http://127.0.0.1:{port}/broken/wiki.cgi"
    (pdir / "trio.txt").write_text(f"{swarm_url}\n{clean_url}\n{broken_url}\n", encoding="utf-8")

    try:
        # Pre-seed DB: swarm_url is already verified, broken_url previously failed, clean_url is fresh unverified
        init_db()
        with get_session() as session:
            repo = WikiSpiderRepository(session)
            w_swarm = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="127.0.0.1",
                port=port,
                scheme="http",
                hostname="",
                candidate_url=swarm_url,
                is_alive=True,
                is_wiki=True,
                pass1_status="wiki_confirmed",
                wiki_engine="usemod_prowiki",
                wiki_confidence_score=0.9,
            )
            w_swarm.ai_verdict = "confirmed_ai_swarm"
            w_swarm.pass2_status = "completed"

            w_broken = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="127.0.0.1",
                port=port,
                scheme="http",
                hostname="",
                candidate_url=broken_url,
                is_alive=True,
                is_wiki=True,
                pass1_status="wiki_confirmed",
                wiki_engine="usemod_prowiki",
                wiki_confidence_score=0.9,
            )
            w_broken.ai_verdict = "unverified"
            w_broken.pass2_status = "failed"
            broken_id = int(w_broken.id)

            w_clean = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="127.0.0.1",
                port=port,
                scheme="http",
                hostname="",
                candidate_url=clean_url,
                is_alive=True,
                is_wiki=True,
                pass1_status="wiki_confirmed",
                wiki_engine="usemod_prowiki",
                wiki_confidence_score=0.9,
            )
            w_clean.ai_verdict = "unverified"
            w_clean.pass2_status = "pending"
            clean_id = int(w_clean.id)
            session.commit()

        # 1. CLI `crawl preset:all --only-unverified` skips BOTH verified AND failed -> crawls only clean_url
        res_skip = runner.invoke(
            cli_app,
            [
                "crawl",
                "preset:all",
                "--only-unverified",
                "--browser-engine",
                "httpx",
                "--max-pages",
                "2",
                "--no-screenshots",
            ],
        )
        assert res_skip.exit_code == 0, res_skip.output
        assert "FILTER" in res_skip.output
        assert "skipped 1 verified, 1 previously failed" in res_skip.output
        assert "planned=1 wiki(s)" in res_skip.output
        assert clean_url in res_skip.output
        assert broken_url not in res_skip.output

        # 2. Now only broken_url remains failed -> `--only-unverified` alone finds nothing; `--retry-failed` retries it!
        res_none = runner.invoke(
            cli_app,
            ["crawl", "preset:all", "--only-unverified", "--browser-engine", "httpx"],
        )
        assert res_none.exit_code == 1
        assert "No crawlable wikis found" in res_none.output

        res_retry = runner.invoke(
            cli_app,
            [
                "crawl",
                "preset:all",
                "--only-unverified",
                "--retry-failed",
                "--browser-engine",
                "httpx",
                "--max-pages",
                "2",
                "--no-screenshots",
            ],
        )
        assert res_retry.exit_code == 0, res_retry.output
        assert "planned=1 wiki(s)" in res_retry.output
        assert broken_url in res_retry.output

        # 3. REST API parity: `only_unverified=True` skips failed; `retry_failed=True` includes failed
        with TestClient(create_app()) as client:
            r_api_skip = client.post(
                "/api/pass2/crawl",
                json={"only_unverified": True, "browser_engine": "httpx", "sync": True},
            )
            assert r_api_skip.status_code == 200
            assert r_api_skip.json()["status"] == "no_qualifying_wikis"

            r_api_retry = client.post(
                "/api/pass2/crawl",
                json={
                    "only_unverified": True,
                    "retry_failed": True,
                    "browser_engine": "httpx",
                    "max_pages_per_wiki": 2,
                    "sync": True,
                },
            )
            assert r_api_retry.status_code == 200
            crawled_ids = [w["id"] for w in (r_api_retry.json().get("wikis") or [])]
            assert crawled_ids == [broken_id]
            assert clean_id not in crawled_ids
    finally:
        server.shutdown()
        server.server_close()


def test_https_to_http_fallback_unit_and_e2e_cli_crawl(
    isolated_cli_log_env: dict[str, Any],
) -> None:
    """Item 4: HTTPS targets failing TLS/port-443 connection automatically fall back to HTTP and log `HTTP-FB`."""
    from sentinal_wiki_spider.crawler.pass2_orchestrator import _build_http_fallback_url

    # Unit checks for _build_http_fallback_url
    assert (
        _build_http_fallback_url("https://unverdient.de/uv/pmwiki/index.php", error_text="net::ERR_SSL_PROTOCOL_ERROR")
        == "http://unverdient.de/uv/pmwiki/index.php"
    )
    assert (
        _build_http_fallback_url("https://elsniwiki.de:443/wiki", error_text="net::ERR_CONNECTION_REFUSED")
        == "http://elsniwiki.de/wiki"
    )
    assert (
        _build_http_fallback_url("https://[::1]:8443/wiki.cgi", error_text="[SSL: WRONG_VERSION_NUMBER]")
        == "http://[::1]:8443/wiki.cgi"
    )
    # Non-default port with connection refused (nothing listening) should NOT fall back
    assert _build_http_fallback_url("https://host.example:8443/wiki", error_text="net::ERR_CONNECTION_REFUSED") is None
    # DNS resolution failure should NOT fall back
    assert _build_http_fallback_url("https://dead.example/wiki", error_text="net::ERR_NAME_NOT_RESOLVED") is None
    # Already HTTP should return None
    assert _build_http_fallback_url("http://plain.example/wiki", error_text="net::ERR_CONNECTION_REFUSED") is None

    # End-to-end: point `crawl` at `https://127.0.0.1:<plain_http_port>/swarm/wiki.cgi`
    server, port = _start_multi_wiki_test_server()
    pdir: Path = isolated_cli_log_env["presets_dir"]
    https_to_plain_url = f"https://127.0.0.1:{port}/swarm/wiki.cgi"
    (pdir / "https-fallback.txt").write_text(f"{https_to_plain_url}\n", encoding="utf-8")

    try:
        res = runner.invoke(
            cli_app,
            [
                "crawl",
                "preset:all",
                "--browser-engine",
                "httpx",
                "--max-pages",
                "5",
                "--max-depth",
                "2",
                "--no-screenshots",
            ],
        )
        assert res.exit_code == 0, res.output
        assert "HTTP-FB" in res.output
        assert f"retrying http://127.0.0.1:{port}/swarm/wiki.cgi" in res.output
        assert "HTTP 200" in res.output
        assert "CONFIRMED AI SWARM" in res.output
    finally:
        server.shutdown()
        server.server_close()


def test_network_balanced_scheduler_enforces_one_worker_per_network_and_worker_affinity(
    isolated_cli_log_env: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Multiple browser workers stay balanced (max 1 worker/network), skip busy networks, and handle deferred targets later."""
    import sentinal_wiki_spider.crawler.pass2_orchestrator as orch_mod
    from sentinal_wiki_spider.crawler.extractor import build_snapshot_from_response
    from sentinal_wiki_spider.crawler.pass2_orchestrator import (
        Pass2JobConfig,
        _NetworkBalancedTargetScheduler,
        _Pass2JobControl,
        _target_network_key,
        execute_pass2_crawl_async,
    )
    from sentinal_wiki_spider.crawler.selenium_browser import BrowserBackend
    from sentinal_wiki_spider.db.engine import get_session, init_db
    from sentinal_wiki_spider.db.repositories import WikiSpiderRepository
    from sentinal_wiki_spider.validation_models import BrowserDOMVerdict, BrowserVerificationResult

    # 1. Unit test _target_network_key grouping (same /24, different domains sharing IP, loopback ports, unresolved domain)
    t_a1 = WikiTarget(id=1, ip_address="152.53.110.17", hostname="wikiservice.at", candidate_url="https://wikiservice.at/dse/wiki.cgi")
    t_a2 = WikiTarget(id=2, ip_address="152.53.110.22", hostname="prowiki.org", candidate_url="https://prowiki.org/wiki4d/")
    t_b1 = WikiTarget(id=3, ip_address="198.51.100.10", hostname="wiki-b.org", candidate_url="https://wiki-b.org/")
    t_c1 = WikiTarget(id=4, ip_address="", hostname="sub1.bombono.example", candidate_url="https://sub1.bombono.example/A")
    t_c2 = WikiTarget(id=5, ip_address="", hostname="sub2.bombono.example", candidate_url="https://sub2.bombono.example/B")
    t_l1 = WikiTarget(id=6, ip_address="127.0.0.1", port=8001, hostname="", candidate_url="http://127.0.0.1:8001/")
    t_l2 = WikiTarget(id=7, ip_address="127.0.0.1", port=8002, hostname="", candidate_url="http://127.0.0.1:8002/")

    assert _target_network_key(t_a1, {}) == "net:152.53.110.0/24"
    assert _target_network_key(t_a2, {}) == "net:152.53.110.0/24"
    assert _target_network_key(t_b1, {}) == "net:198.51.100.0/24"
    assert _target_network_key(t_c1, {}) == "domain:bombono.example"
    assert _target_network_key(t_c2, {}) == "domain:bombono.example"
    assert _target_network_key(t_l1, {}) != _target_network_key(t_l2, {})

    # 2. Direct scheduler test: 4 targets on net A followed by B1, C1 with 3 workers
    async def _run_scheduler_check() -> None:
        a_targets = [
            WikiTarget(id=i, ip_address=f"203.0.113.{10 + i}", hostname=f"a{i}.org", candidate_url=f"https://a{i}.org/")
            for i in range(1, 5)
        ]
        b_target = WikiTarget(id=5, ip_address="198.51.100.10", hostname="b1.org", candidate_url="https://b1.org/")
        c_target = WikiTarget(id=6, ip_address="192.0.2.10", hostname="c1.org", candidate_url="https://c1.org/")
        all_t = [*a_targets, b_target, c_target]
        ctrl = _Pass2JobControl()
        sched = _NetworkBalancedTargetScheduler(all_t, {}, ctrl)
        assert sched.distinct_networks_count == 3

        active_now: set[str] = set()
        worker_history: dict[int, list[tuple[int, str]]] = {1: [], 2: [], 3: []}
        max_concurrent_networks = 0

        async def _sim_worker(wid: int) -> None:
            nonlocal max_concurrent_networks
            prev_net: str | None = None
            try:
                while True:
                    claim = await sched.acquire(wid, previous_network=prev_net)
                    if claim is None:
                        prev_net = None
                        break
                    tgt, nkey = claim
                    prev_net = nkey
                    assert nkey not in active_now, f"Two workers collided on network {nkey}!"
                    active_now.add(nkey)
                    max_concurrent_networks = max(max_concurrent_networks, len(active_now))
                    worker_history[wid].append((int(tgt.id), nkey))
                    await asyncio.sleep(0.03)
                    active_now.remove(nkey)
            finally:
                await sched.release(wid, prev_net)

        await asyncio.gather(_sim_worker(1), _sim_worker(2), _sim_worker(3))

        # All 6 targets completed exactly once; 3 distinct networks ran in parallel;
        # Worker 1 took a1 first and then handled all deferred a2..a4 on that same network!
        all_done = [tid for hist in worker_history.values() for tid, _ in hist]
        assert sorted(all_done) == [1, 2, 3, 4, 5, 6]
        assert max_concurrent_networks == 3
        assert sched.deferred_skips_count >= 3
        w_for_a = [wid for wid, hist in worker_history.items() if any(tid == 1 for tid, _ in hist)][0]
        assert [tid for tid, nk in worker_history[w_for_a] if nk == "net:203.0.113.0/24"] == [1, 2, 3, 4]

    asyncio.run(_run_scheduler_check())

    # 3. End-to-end Pass 2 crawl with browser_pool_size=3 across 3 networks (3 targets on A, 1 on B, 1 on C):
    #    Verify: at most 1 browser call per network at any instant, 3 distinct networks run concurrently,
    #    and worker_slots == browser_pool_size (3) even when concurrency=16!
    net_active_lock = threading.Lock()
    active_browser_nets: dict[str, int] = {}
    concurrent_browser_calls = 0
    max_concurrent_browser_calls = 0
    network_collision_detected: list[str] = []

    url_to_net = {
        "https://a1.net.test/": "net:203.0.113.0/24",
        "https://a2.net.test/": "net:203.0.113.0/24",
        "https://a3.net.test/": "net:203.0.113.0/24",
        "https://b1.net.test/": "net:198.51.100.0/24",
        "https://c1.net.test/": "net:192.0.2.0/24",
    }

    class _FakeBrowserPool(BrowserBackend):
        engine_name = "selenium"

        def fetch_and_verify_page(
            self,
            url: str,
            *,
            wiki_engine: str = "unknown",
            capture_screenshot: bool = True,
            capture_cdp: bool = True,
        ) -> tuple[Any, BrowserVerificationResult]:
            nonlocal concurrent_browser_calls, max_concurrent_browser_calls
            import time

            nkey = url_to_net.get(url, url)
            with net_active_lock:
                if active_browser_nets.get(nkey, 0) > 0:
                    network_collision_detected.append(f"collision on {nkey} for {url}")
                active_browser_nets[nkey] = active_browser_nets.get(nkey, 0) + 1
                concurrent_browser_calls += 1
                max_concurrent_browser_calls = max(max_concurrent_browser_calls, concurrent_browser_calls)
            try:
                time.sleep(0.08)
                html = (
                    "<!DOCTYPE html><html><head><title>UseModWiki: FrontPage</title></head>"
                    "<body><div class='wikibody'><p>Clean wiki page.</p></div>"
                    "<a href='/wiki.cgi?action=edit&amp;id=FrontPage'>Edit</a> Powered by UseModWiki</body></html>"
                )
                snap = build_snapshot_from_response(
                    url=url,
                    final_url=url,
                    http_status=200,
                    headers={"content-type": "text/html; charset=utf-8"},
                    raw_text=html,
                    wiki_engine="usemod_prowiki",
                )
                bver = BrowserVerificationResult(
                    page_url=url,
                    final_url=url,
                    browser_engine="selenium_chrome_cdp",
                    wiki_container_selector=".wikibody",
                    isolated_wiki_prose="Clean wiki page.",
                    verdict=BrowserDOMVerdict.DOM_PROSE_CONFIRMED,
                    browser_score=0.96,
                )
                snap.browser_verification = bver
                return snap, bver
            finally:
                with net_active_lock:
                    active_browser_nets[nkey] = max(0, active_browser_nets.get(nkey, 1) - 1)
                    concurrent_browser_calls = max(0, concurrent_browser_calls - 1)

        def verify_page(self, url: str, **kwargs: Any) -> BrowserVerificationResult:
            return self.fetch_and_verify_page(url)[1]

        def execute_carrier_sandbox(self, carrier_payload: str, **kwargs: Any) -> BrowserVerificationResult:
            return BrowserVerificationResult(page_url="sandbox://carrier", verdict=BrowserDOMVerdict.BENIGN_APP_RUNTIME)

        def close(self) -> None:
            return

    monkeypatch.setattr(orch_mod, "create_browser_pool", lambda **kwargs: _FakeBrowserPool())

    init_db()
    events: list[dict[str, Any]] = []
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        target_ids: list[int] = []
        for cand_url, ip_addr in (
            ("https://a1.net.test/", "203.0.113.11"),
            ("https://a2.net.test/", "203.0.113.12"),
            ("https://a3.net.test/", "203.0.113.13"),
            ("https://b1.net.test/", "198.51.100.21"),
            ("https://c1.net.test/", "192.0.2.31"),
        ):
            w = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address=ip_addr,
                port=443,
                scheme="https",
                hostname=urlsplit(cand_url).hostname or "",
                candidate_url=cand_url,
                is_alive=True,
                is_wiki=True,
                pass1_status="wiki_confirmed",
                wiki_engine="usemod_prowiki",
                wiki_confidence_score=0.9,
            )
            target_ids.append(int(w.id))
        session.commit()

        summary = asyncio.run(
            execute_pass2_crawl_async(
                session,
                Pass2JobConfig(
                    name="Balanced Multi-Browser Pool Test",
                    wiki_target_ids=target_ids,
                    concurrency=16,
                    browser_engine="selenium",
                    browser_pool_size=3,
                    max_pages_per_wiki=3,
                    max_depth=0,
                    capture_screenshots=False,
                    capture_cdp_har=False,
                    deduplicate_host_clusters=False,
                ),
                event_callback=events.append,
            )
        )

    assert network_collision_detected == [], f"Workers collided on same network: {network_collision_detected}"
    assert summary["status"] == "completed"
    assert summary["wikis_crawled"] == 5
    assert summary["distinct_networks_count"] == 3
    assert summary["wiki_worker_slots"] == 3
    assert summary["deferred_network_skips"] >= 2
    assert max_concurrent_browser_calls == 3

    # Verify the same worker handled all 3 wikis on net:203.0.113.0/24
    started_by_net_a = [
        ev
        for ev in events
        if ev.get("event") == "pass2_wiki_started" and ev.get("network_key") == "net:203.0.113.0/24"
    ]
    assert len(started_by_net_a) == 3
    assert len({ev.get("worker_id") for ev in started_by_net_a}) == 1
    assert any(ev.get("event") == "pass2_network_plan" for ev in events)


def test_oversized_pathological_wiki_revision_never_stalls_event_loop_or_redos(
    isolated_cli_log_env: dict[str, Any],
) -> None:
    """Pathological 2 MiB repeated-character pages (e.g. MediaWiki 'Longest page test') complete swiftly without ReDoS stalls."""
    import json
    import time

    from sentinal_wiki_spider.crawler.pass2_orchestrator import Pass2JobConfig, execute_pass2_crawl_async
    from sentinal_wiki_spider.db.engine import get_session, init_db
    from sentinal_wiki_spider.forensics.decoder import decode_recursive_payloads
    from sentinal_wiki_spider.forensics.diff_engine import extract_post_from_revision
    from sentinal_wiki_spider.forensics.redactor import redact_text_with_audit
    from sentinal_wiki_spider.forensics.signatures import evaluate_signatures

    # 1. Verify zero catastrophic backtracking on adversarial 200k-char inputs + positive match preservation
    for adv_text in (
        "." * 200_000,
        "a" * 200_000,
        "a." * 100_000,
        "a-" * 100_000,
        " " * 200_000,
        "%25" * 60_000,
    ):
        t0 = time.perf_counter()
        evaluate_signatures(adv_text, url="https://publictestwiki.com/w/api.php", context={})
        decode_recursive_payloads(adv_text)
        redact_text_with_audit(adv_text)
        assert (time.perf_counter() - t0) < 3.0

    # Verify positive matches still work for all hardened patterns
    pos_sample = (
        "Tunnel https://abc-123.a.pinggy.link/foo and sub-1.trycloudflare.com and "
        "https://foo-bar.translate.goog/page and https://proxy.example/?u=https%253A%252F%252Fevil.org/x "
        "contact alice.bob+1@sub.example.org"
    )
    pos_rules = {m.rule_id for m in evaluate_signatures(pos_sample, url="https://wiki.test/Page", context={})}
    assert "SIG_EPHEMERAL_TUNNEL_ADVERTISEMENT" in pos_rules
    assert "SIG_GOOGLE_TRANSLATE_PROXY_FETCH" in pos_rules
    assert "SIG_MULTI_DEPTH_URL_ENCODING" in pos_rules
    red_pos = redact_text_with_audit(pos_sample)
    assert "[REDACTED_EMAIL]" in red_pos.redacted_text

    # Verify large-revision diff_engine completes fast on 50k-line revisions
    big_prev = "\n".join(f"line-{i}" for i in range(50_000))
    big_curr = big_prev + "\nnew-agent-post"
    t0 = time.perf_counter()
    diff_out = extract_post_from_revision(big_prev, big_curr)
    assert (time.perf_counter() - t0) < 1.0
    assert "new-agent-post" in diff_out.post_text

    # 2. End-to-end Pass 2 crawl against a local MediaWiki API serving a 2 MiB dots 'Longest page test'
    giant_dots = "." * 2_097_152
    api_payload = json.dumps(
        {
            "batchcomplete": "",
            "query": {
                "pages": {
                    "15375": {
                        "pageid": 15375,
                        "ns": 0,
                        "title": "Longest page test",
                        "revisions": [
                            {
                                "revid": 99999,
                                "user": "Tester",
                                "timestamp": "2026-11-20T12:00:00Z",
                                "comment": "stress test",
                                "*": giant_dots,
                            }
                        ],
                    }
                }
            },
        }
    ).encode("utf-8")

    class _GiantWikiHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            if "api.php" in self.path:
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(api_payload)))
                self.end_headers()
                self.wfile.write(api_payload)
                return
            html = b"<!DOCTYPE html><html><head><title>MediaWiki Test</title></head><body><div id='mw-content-text'><p>OK</p></div></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _GiantWikiHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        init_db()
        seed_api_url = (
            f"http://127.0.0.1:{port}/w/api.php?action=query&format=json&prop=revisions"
            "&rvdir=newer&rvlimit=50&rvprop=ids%7Ctimestamp%7Cuser%7Ccomment%7Ccontent&titles=Longest_page_test"
        )
        t0 = time.perf_counter()
        with get_session() as session:
            summary = asyncio.run(
                execute_pass2_crawl_async(
                    session,
                    Pass2JobConfig(
                        name="Giant 2MiB Revision Regression Test",
                        seed_urls=[seed_api_url],
                        concurrency=2,
                        browser_engine="httpx",
                        max_pages_per_wiki=2,
                        max_depth=0,
                        capture_screenshots=False,
                        capture_cdp_har=False,
                    ),
                )
            )
        elapsed = time.perf_counter() - t0
        assert summary["status"] == "completed"
        assert summary["pages_crawled"] >= 1
        assert elapsed < 10.0, f"2 MiB revision crawl took too long: {elapsed:.2f}s"
    finally:
        server.shutdown()
        server.server_close()

