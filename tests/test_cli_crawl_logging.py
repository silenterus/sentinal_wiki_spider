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

