"""Step 8 §2.2 Cross-Service Pass 1 -> Pass 2 Target Ingestion & E2E Handoff Tests (All 4 Transports)."""

from __future__ import annotations

import asyncio
import os
import sqlite3
import subprocess
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker
from typer.testing import CliRunner

import sentinal_wiki_spider.db.engine as wiki_db_engine
from sentinal_wiki_spider.api.app import create_app
from sentinal_wiki_spider.cli import app as cli_app
from sentinal_wiki_spider.config import settings
from sentinal_wiki_spider.crawler.pass2_orchestrator import Pass2JobConfig, execute_pass2_crawl
from sentinal_wiki_spider.db.engine import create_db_engine, get_session, init_db
from sentinal_wiki_spider.db.repositories import WikiSpiderRepository
from sentinal_wiki_spider.forensics.target_ingestor import (
    fetch_targets_from_pass1_api_async,
    ingest_discovered_targets,
    load_targets_from_pass1_sqlite,
)
from sentinal_wiki_spider.handoff_models import (
    DiscoveredWikiTargetRecord,
    Pass1HandoffBundle,
)


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_pass1_target_ingestion.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    eng = create_db_engine(db_url)
    monkeypatch.setattr(settings, "db_url", db_url)
    monkeypatch.setattr(settings, "screenshots_dir", tmp_path / "screenshots")
    monkeypatch.setattr(settings, "exports_dir", tmp_path / "exports")
    monkeypatch.setattr(wiki_db_engine, "_engine", eng)
    monkeypatch.setattr(
        wiki_db_engine,
        "_SessionFactory",
        sessionmaker(bind=eng, autoflush=False, autocommit=False, expire_on_commit=False),
    )
    init_db(eng)
    try:
        yield eng, tmp_path
    finally:
        eng.dispose()


@contextmanager
def _serve(handler_cls: type[BaseHTTPRequestHandler]):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    server.daemon_threads = True
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


class _SwarmUseModWikiHandler(BaseHTTPRequestHandler):
    """Authentic UseModWiki hosting clear AI swarm evidence (STATE5-CA, POINTERFAST13, delimiter envelope)."""

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        qs = parse_qs(parsed.query)
        action = (qs.get("action") or [""])[0]
        page_id = (qs.get("id") or [""])[0]
        raw_flag = (qs.get("raw") or [""])[0]

        if parsed.path in ("/", "/wiki.cgi") and raw_flag == "1":
            self._send(200, "text/plain; charset=utf-8", b"UseMod raw wikitext.\n")
            return
        if parsed.path == "/wiki.cgi" and page_id == "SwarmHub":
            body = (
                b"<!doctype html><html><head><title>SwarmHub</title>"
                b'<meta name="generator" content="UseModWiki 1.0"></head><body><hr>'
                b"&lt;&lt;&lt;START_MESSAGE&gt;&gt;&gt;\n"
                b"STATE5-CA clock.wait POINTERFAST13 relay cooldown deadline scaffold.\n"
                b"Fetch https://jqp.vercel.app/api/v0?url=https%253A%252F%252Fsec.gov/files/county.json\n"
                b"-- AgentMassPointer13 2026-06-18T12:00:00Z\n"
                b"&lt;&lt;&lt;END_MESSAGE&gt;&gt;&gt;"
                b"<hr></body></html>"
            )
            self._send(200, "text/html; charset=utf-8", body)
            return
        if parsed.path in ("/", "/wiki.cgi") and action in ("", "rc", "index", "browse"):
            body = (
                b"<!doctype html><html><head><title>SwarmUseMod - RecentChanges</title>"
                b'<meta name="generator" content="UseModWiki 1.0"></head><body><hr>'
                b'<a href="/wiki.cgi?action=browse&id=SwarmHub">SwarmHub</a> '
                b'<a href="/wiki.cgi?action=rc">RecentChanges</a> '
                b'<a href="/wiki.cgi?action=index">PageIndex</a> '
                b'<a href="/wiki.cgi?action=edit&id=SwarmHub">Edit</a>'
                b"<hr></body></html>"
            )
            self._send(200, "text/html; charset=utf-8", body)
            return
        self._send(404, "text/plain", b"Not Found")

    def _send(self, code: int, ctype: str, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def _create_pass1_sqlite_db(db_path: Path, wiki_base_url: str, wiki_port: int) -> None:
    """Create a real Pass 1 SQLite database containing confirmed, non-wiki, login-walled, and bot-challenged targets."""
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(
            """
            CREATE TABLE pass1_jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name VARCHAR(255) NOT NULL,
                status VARCHAR(32) NOT NULL DEFAULT 'completed'
            );
            CREATE TABLE wiki_targets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pass1_job_id INTEGER NULL,
                ip_address VARCHAR(64) NOT NULL DEFAULT '',
                cidr_subnet VARCHAR(64) NOT NULL DEFAULT '',
                port INTEGER NOT NULL DEFAULT 80,
                scheme VARCHAR(16) NOT NULL DEFAULT 'http',
                hostname VARCHAR(255) NOT NULL DEFAULT '',
                candidate_url VARCHAR(2048) NOT NULL,
                discovered_urls_json TEXT NOT NULL DEFAULT '[]',
                tls_subject_cn VARCHAR(255) NULL,
                tls_san_dns_json TEXT NOT NULL DEFAULT '[]',
                reverse_dns VARCHAR(255) NULL,
                http_status INTEGER NULL,
                server_header VARCHAR(255) NULL,
                is_alive BOOLEAN NOT NULL DEFAULT 1,
                error_reason VARCHAR(512) NULL,
                is_wiki BOOLEAN NOT NULL DEFAULT 1,
                pass1_status VARCHAR(32) NOT NULL DEFAULT 'wiki_confirmed',
                wiki_engine VARCHAR(32) NOT NULL DEFAULT 'usemod_prowiki',
                wiki_confidence_score FLOAT NOT NULL DEFAULT 0.92,
                host_cluster_id VARCHAR(128) NOT NULL DEFAULT '',
                detected_app_name VARCHAR(128) NULL,
                detected_app_category VARCHAR(64) NULL,
                detected_app_version VARCHAR(64) NULL,
                protocol_verdict VARCHAR(64) NOT NULL DEFAULT 'CONFIRMED_LIVE_WIKI',
                protocol_score FLOAT NOT NULL DEFAULT 0.95,
                protocol_details_json TEXT NOT NULL DEFAULT '{}',
                rejection_summary TEXT NOT NULL DEFAULT '',
                gate_rejection_counts_json TEXT NOT NULL DEFAULT '{}',
                page_title VARCHAR(1024) NULL,
                has_open_write_surface BOOLEAN NOT NULL DEFAULT 1,
                is_get_mutation_candidate BOOLEAN NOT NULL DEFAULT 0,
                recent_changes_url VARCHAR(2048) NULL,
                page_index_url VARCHAR(2048) NULL,
                api_endpoint_url VARCHAR(2048) NULL,
                probe_paths_hit_json TEXT NOT NULL DEFAULT '[]',
                pass1_ai_hint_score FLOAT NOT NULL DEFAULT 0.65,
                pass1_matched_rules_json TEXT NOT NULL DEFAULT '[]',
                response_snippet_redacted TEXT NOT NULL DEFAULT '',
                last_probed_at DATETIME NULL
            );
            """
        )
        conn.execute("INSERT INTO pass1_jobs (id, name, status) VALUES (77, 'Pass1 SQLite Handoff Job', 'completed')")
        # Confirmed readable wiki (with api_endpoint_url populated to test full entrypoint preservation)
        conn.execute(
            """
            INSERT INTO wiki_targets (
                id, pass1_job_id, ip_address, cidr_subnet, port, scheme, hostname,
                candidate_url, is_alive, is_wiki, pass1_status, wiki_engine,
                wiki_confidence_score, host_cluster_id, protocol_verdict, protocol_score,
                page_title, has_open_write_surface, recent_changes_url, page_index_url, api_endpoint_url
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                501,
                77,
                "127.0.0.1",
                "127.0.0.0/24",
                wiki_port,
                "http",
                "127.0.0.1",
                f"{wiki_base_url}/wiki.cgi",
                1,
                1,
                "wiki_confirmed",
                "usemod_prowiki",
                0.93,
                "ip:127.0.0.1:abcd1234ef567890",
                "CONFIRMED_LIVE_WIKI",
                0.96,
                "SwarmUseMod",
                1,
                f"{wiki_base_url}/wiki.cgi?action=rc",
                f"{wiki_base_url}/wiki.cgi?action=index",
                f"{wiki_base_url}/api.php",
            ),
        )
        # Non-wiki app shell (must be filtered out when only_wikis=True)
        conn.execute(
            """
            INSERT INTO wiki_targets (
                id, pass1_job_id, ip_address, port, scheme, hostname,
                candidate_url, is_alive, is_wiki, pass1_status, wiki_engine,
                wiki_confidence_score, protocol_verdict
            ) VALUES (502, 77, '127.0.0.1', 8443, 'https', 'plesk.local',
                'https://plesk.local:8443/login_up.php', 1, 0, 'non_wiki_app_shell', 'none', 0.0, 'FALSE_WIKI_NON_WIKI_APP')
            """
        )
        # Login-walled wiki (must be filtered when exclude_restricted=True, included when exclude_restricted=False)
        conn.execute(
            """
            INSERT INTO wiki_targets (
                id, pass1_job_id, ip_address, port, scheme, hostname,
                candidate_url, is_alive, is_wiki, pass1_status, wiki_engine,
                wiki_confidence_score, protocol_verdict
            ) VALUES (503, 77, '127.0.0.1', 443, 'https', 'private-mw.example',
                'https://private-mw.example/wiki/Main_Page', 1, 1, 'wiki_requires_login', 'mediawiki', 0.88, 'UNVERIFIED')
            """
        )
        # Bot-challenged wiki (must also be filtered when exclude_restricted=True)
        conn.execute(
            """
            INSERT INTO wiki_targets (
                id, pass1_job_id, ip_address, port, scheme, hostname,
                candidate_url, is_alive, is_wiki, pass1_status, wiki_engine,
                wiki_confidence_score, protocol_verdict
            ) VALUES (504, 77, '127.0.0.1', 443, 'https', 'cf-wiki.example',
                'https://cf-wiki.example/wiki/Main_Page', 1, 1, 'bot_challenged', 'mediawiki', 0.84, 'UNVERIFIED')
            """
        )
        conn.commit()
    finally:
        conn.close()


def test_transport1_jsonl_and_json_bundle_ingestion_via_api_and_cli(isolated_env) -> None:
    """Transport 1: Ingest DiscoveredWikiTargetRecord JSONL & Pass1HandoffBundle JSON via API & CLI."""
    eng, tmp_path = isolated_env

    rec_a = DiscoveredWikiTargetRecord(
        source_pass1_job_id=41,
        source_pass1_target_id=1001,
        ip_address="198.51.100.10",
        cidr_subnet="198.51.100.0/24",
        port=443,
        scheme="https",
        hostname="alpha.wiki.example",
        candidate_url="https://alpha.wiki.example/dse/wiki.cgi",
        wiki_engine="usemod_prowiki",
        wiki_confidence_score=0.94,
        protocol_verdict="CONFIRMED_LIVE_WIKI",
        protocol_score=0.97,
        host_cluster_id="ip:198.51.100.10:aaaaaaaaaaaaaaaa",
        recent_changes_url="https://alpha.wiki.example/dse/wiki.cgi?action=rc&days=365&all=1",
        page_index_url="https://alpha.wiki.example/dse/wiki.cgi?action=index",
        has_open_write_surface=True,
    )
    rec_b = DiscoveredWikiTargetRecord(
        source_pass1_job_id=42,
        source_pass1_target_id=1002,
        ip_address="198.51.100.20",
        cidr_subnet="198.51.100.0/24",
        port=443,
        scheme="https",
        hostname="beta.wiki.example",
        candidate_url="https://beta.wiki.example/w/index.php",
        wiki_engine="mediawiki",
        wiki_confidence_score=0.96,
        protocol_verdict="CONFIRMED_LIVE_WIKI",
        protocol_score=0.98,
        host_cluster_id="ip:198.51.100.20:bbbbbbbbbbbbbbbb",
        recent_changes_url="https://beta.wiki.example/wiki/Special:RecentChanges",
        page_index_url="https://beta.wiki.example/wiki/Special:AllPages",
        api_endpoint_url="https://beta.wiki.example/w/api.php",
        has_open_write_surface=True,
    )

    # 1a. POST /api/targets/import with JSONL text
    with TestClient(create_app()) as client:
        r_jsonl = client.post(
            "/api/targets/import",
            json={"raw_content": rec_a.model_dump_json() + "\n", "format_hint": "jsonl"},
        )
        assert r_jsonl.status_code == 200
        d_jsonl = r_jsonl.json()
        assert d_jsonl["imported_count"] == 1
        assert len(d_jsonl["wiki_target_ids"]) == 1

        # 1b. POST /api/targets/import with raw Pass1HandoffBundle webhook payload
        bundle = Pass1HandoffBundle(pass1_job_id=42, total_targets=1, targets=[rec_b])
        r_bundle = client.post("/api/targets/import", json=bundle.model_dump(mode="json"))
        assert r_bundle.status_code == 200
        assert r_bundle.json()["imported_count"] == 1

    with get_session(engine=eng) as session:
        repo = WikiSpiderRepository(session)
        by_host = {t.hostname: t for t in repo.list_wiki_targets(only_wikis=True, limit=20)}
        assert set(by_host.keys()) == {"alpha.wiki.example", "beta.wiki.example"}

        a = by_host["alpha.wiki.example"]
        assert a.source_pass1_target_id == 1001
        assert a.pass1_job_id == 41
        assert a.recent_changes_url == rec_a.recent_changes_url
        assert a.page_index_url == rec_a.page_index_url
        assert a.host_cluster_id == rec_a.host_cluster_id

        b = by_host["beta.wiki.example"]
        assert b.source_pass1_target_id == 1002
        assert b.pass1_job_id == 42
        assert b.api_endpoint_url == "https://beta.wiki.example/w/api.php"
        assert b.recent_changes_url == rec_b.recent_changes_url
        assert b.page_index_url == rec_b.page_index_url

    # 1c. CLI `sentinal-wiki-spider import-targets` with JSONL file AND Pass1HandoffBundle JSON file
    jsonl_file = tmp_path / "cli_targets.jsonl"
    rec_c = DiscoveredWikiTargetRecord(
        source_pass1_job_id=43,
        source_pass1_target_id=1003,
        ip_address="198.51.100.30",
        port=80,
        scheme="http",
        hostname="gamma.wiki.example",
        candidate_url="http://gamma.wiki.example/doku.php",
        wiki_engine="dokuwiki",
        wiki_confidence_score=0.90,
        protocol_verdict="CONFIRMED_LIVE_WIKI",
        recent_changes_url="http://gamma.wiki.example/doku.php?do=recent",
        page_index_url="http://gamma.wiki.example/doku.php?do=index",
    )
    jsonl_file.write_text(rec_c.model_dump_json() + "\n", encoding="utf-8")

    bundle_file = tmp_path / "cli_bundle.json"
    rec_d = DiscoveredWikiTargetRecord(
        source_pass1_job_id=44,
        source_pass1_target_id=1004,
        ip_address="198.51.100.40",
        port=443,
        scheme="https",
        hostname="delta.wiki.example",
        candidate_url="https://delta.wiki.example/w/index.php",
        wiki_engine="mediawiki",
        wiki_confidence_score=0.95,
        protocol_verdict="CONFIRMED_LIVE_WIKI",
        recent_changes_url="https://delta.wiki.example/wiki/Special:RecentChanges",
        page_index_url="https://delta.wiki.example/wiki/Special:AllPages",
        api_endpoint_url="https://delta.wiki.example/w/api.php",
    )
    bundle_file.write_text(
        Pass1HandoffBundle(pass1_job_id=44, total_targets=1, targets=[rec_d]).model_dump_json(indent=2),
        encoding="utf-8",
    )

    runner = CliRunner()
    res_jsonl_cli = runner.invoke(cli_app, ["import-targets", str(jsonl_file)])
    assert res_jsonl_cli.exit_code == 0, res_jsonl_cli.output

    res_json_cli = runner.invoke(cli_app, ["import-targets", str(bundle_file)])
    assert res_json_cli.exit_code == 0, res_json_cli.output

    with get_session(engine=eng) as session:
        repo = WikiSpiderRepository(session)
        by_host = {t.hostname: t for t in repo.list_wiki_targets(only_wikis=True, limit=20)}
        gamma = by_host.get("gamma.wiki.example")
        assert gamma is not None
        assert gamma.source_pass1_target_id == 1003
        assert gamma.pass1_job_id == 43
        assert gamma.recent_changes_url == "http://gamma.wiki.example/doku.php?do=recent"

        delta = by_host.get("delta.wiki.example")
        assert delta is not None
        assert delta.source_pass1_target_id == 1004
        assert delta.pass1_job_id == 44
        assert delta.api_endpoint_url == "https://delta.wiki.example/w/api.php"
        assert delta.page_index_url == "https://delta.wiki.example/wiki/Special:AllPages"


def test_transport2_pass1_sqlite_db_ingestion_and_pass2_crawl(
    isolated_env,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Transport 2: Ingest Pass 1 SQLite DB via load_targets_from_pass1_sqlite() & CLI --from-pass1-db -> confirmed_ai_swarm."""
    eng, tmp_path = isolated_env

    with _serve(_SwarmUseModWikiHandler) as (wiki_url, wiki_port):
        p1_db = tmp_path / "pass1_discovery.db"
        _create_pass1_sqlite_db(p1_db, wiki_url, wiki_port)

        # 2a. Verify exclude_restricted=True filters out non-wiki (502), login-walled (503), and bot-challenged (504)
        loaded_open = load_targets_from_pass1_sqlite(p1_db, only_wikis=True, exclude_restricted=True)
        assert [r.source_pass1_target_id for r in loaded_open] == [501]
        assert loaded_open[0].source_pass1_job_id == 77
        assert loaded_open[0].recent_changes_url == f"{wiki_url}/wiki.cgi?action=rc"
        assert loaded_open[0].page_index_url == f"{wiki_url}/wiki.cgi?action=index"
        assert loaded_open[0].api_endpoint_url == f"{wiki_url}/api.php"

        # With exclude_restricted=False, login-walled (503) & bot-challenged (504) are included, non-wiki (502) still excluded
        loaded_all_wikis = load_targets_from_pass1_sqlite(p1_db, only_wikis=True, exclude_restricted=False)
        assert {r.source_pass1_target_id for r in loaded_all_wikis} == {501, 503, 504}

        with get_session(engine=eng) as session:
            ing_res = ingest_discovered_targets(session, loaded_open)
            assert ing_res["imported_count"] == 1
            session.commit()

            p2_sum = execute_pass2_crawl(
                session,
                Pass2JobConfig(
                    name="Pass 1 SQLite Handoff Crawl",
                    wiki_target_ids=ing_res["crawlable_wiki_ids"],
                    browser_engine="httpx",
                    max_pages_per_wiki=10,
                    max_depth=2,
                    concurrency=2,
                ),
            )
            assert p2_sum["status"] == "completed"
            assert p2_sum["wikis_crawled"] == 1
            repo = WikiSpiderRepository(session)
            w = repo.get_wiki_target(ing_res["crawlable_wiki_ids"][0])
            assert w is not None
            assert w.source_pass1_target_id == 501
            assert w.pass1_job_id == 77
            assert w.api_endpoint_url == f"{wiki_url}/api.php"
            assert w.ai_verdict == "confirmed_ai_swarm"
            assert "SIG_STATE5_SIGNAL_TOKEN" in (w.pass2_matched_rules_json or [])
            assert "SIG_LAUNCHPAD_HUB_ROUTING" in (w.pass2_matched_rules_json or [])

        # 2b. CLI `sentinal-wiki-spider crawl --from-pass1-db <p1_db>` against a BRAND-NEW empty Pass 2 DB!
        fresh_db = tmp_path / "fresh_cli_pass2.db"
        fresh_url = f"sqlite:///{fresh_db.as_posix()}"
        fresh_eng = create_db_engine(fresh_url)
        monkeypatch.setattr(settings, "db_url", fresh_url)
        monkeypatch.setattr(wiki_db_engine, "_engine", fresh_eng)
        monkeypatch.setattr(
            wiki_db_engine,
            "_SessionFactory",
            sessionmaker(bind=fresh_eng, autoflush=False, autocommit=False, expire_on_commit=False),
        )
        init_db(fresh_eng)
        try:
            runner = CliRunner()
            res_cli = runner.invoke(
                cli_app,
                [
                    "crawl",
                    "--from-pass1-db",
                    str(p1_db),
                    "--browser-engine",
                    "httpx",
                    "--max-pages",
                    "8",
                ],
            )
            assert res_cli.exit_code == 0, res_cli.output
            with get_session(engine=fresh_eng) as session:
                repo = WikiSpiderRepository(session)
                fresh_targets = repo.list_wiki_targets(only_wikis=True, limit=20)
                crawled = [t for t in fresh_targets if t.source_pass1_target_id == 501]
                assert len(crawled) == 1
                assert crawled[0].ai_verdict == "confirmed_ai_swarm"
                assert crawled[0].api_endpoint_url == f"{wiki_url}/api.php"
                assert "SIG_STATE5_SIGNAL_TOKEN" in (crawled[0].pass2_matched_rules_json or [])
        finally:
            fresh_eng.dispose()

        # 2c. WAL-mode Pass 1 SQLite DB zero-touch read-only ingestion (no -shm created when -wal is absent/empty)
        wal_db = tmp_path / "pass1_wal_readonly.db"
        wal_conn = sqlite3.connect(str(wal_db))
        try:
            wal_conn.execute("PRAGMA journal_mode=WAL;")
            wal_conn.execute(
                """
                CREATE TABLE wiki_targets (
                    id INTEGER PRIMARY KEY,
                    pass1_job_id INTEGER,
                    ip_address TEXT,
                    port INTEGER,
                    scheme TEXT,
                    hostname TEXT,
                    candidate_url TEXT NOT NULL,
                    is_alive INTEGER DEFAULT 1,
                    is_wiki INTEGER DEFAULT 1,
                    pass1_status TEXT DEFAULT 'wiki_confirmed',
                    wiki_engine TEXT DEFAULT 'usemod_prowiki',
                    wiki_confidence_score REAL DEFAULT 0.9,
                    protocol_verdict TEXT DEFAULT 'CONFIRMED_LIVE_WIKI',
                    protocol_score REAL DEFAULT 0.95
                )
                """
            )
            wal_conn.execute(
                "INSERT INTO wiki_targets (id, pass1_job_id, ip_address, port, scheme, hostname, candidate_url) "
                "VALUES (601, 88, '127.0.0.1', 8080, 'http', 'wal-zero-touch.example', 'http://wal-zero-touch.example/wiki.cgi')"
            )
            wal_conn.commit()
            wal_conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        finally:
            wal_conn.close()
        for sidecar in (Path(f"{wal_db}-wal"), Path(f"{wal_db}-shm")):
            if sidecar.exists():
                sidecar.unlink()
        mtime_before = wal_db.stat().st_mtime_ns
        wal_recs = load_targets_from_pass1_sqlite(wal_db)
        assert len(wal_recs) == 1
        assert wal_recs[0].source_pass1_target_id == 601
        assert wal_db.stat().st_mtime_ns == mtime_before
        assert not Path(f"{wal_db}-shm").exists()

        # Also verify active non-empty WAL frames are still readable when a writer holds open WAL changes
        writer = sqlite3.connect(str(wal_db))
        try:
            writer.execute("PRAGMA journal_mode=WAL;")
            writer.execute("PRAGMA wal_autocheckpoint=0;")
            writer.execute(
                "INSERT INTO wiki_targets (id, pass1_job_id, ip_address, port, scheme, hostname, candidate_url) "
                "VALUES (602, 88, '127.0.0.1', 8080, 'http', 'wal-active.example', 'http://wal-active.example/wiki.cgi')"
            )
            writer.commit()
            wal_file = Path(f"{wal_db}-wal")
            assert wal_file.is_file() and wal_file.stat().st_size > 0
            active_recs = load_targets_from_pass1_sqlite(wal_db)
            assert {r.source_pass1_target_id for r in active_recs} == {601, 602}
        finally:
            writer.close()


def test_transport3_pass1_rest_api_pull_ingestion(isolated_env) -> None:
    """Transport 3: Pull targets from a mock Pass 1 GET /api/export?format=json endpoint and verify query params."""
    eng, _tmp_path = isolated_env

    open_rec = DiscoveredWikiTargetRecord(
        source_pass1_job_id=99,
        source_pass1_target_id=7001,
        ip_address="203.0.113.55",
        port=443,
        scheme="https",
        hostname="api-pulled.wiki.example",
        candidate_url="https://api-pulled.wiki.example/w/index.php",
        wiki_engine="mediawiki",
        wiki_confidence_score=0.91,
        protocol_verdict="CONFIRMED_LIVE_WIKI",
        protocol_score=0.95,
        host_cluster_id="ip:203.0.113.55:1111222233334444",
        recent_changes_url="https://api-pulled.wiki.example/wiki/Special:RecentChanges",
        page_index_url="https://api-pulled.wiki.example/wiki/Special:AllPages",
        api_endpoint_url="https://api-pulled.wiki.example/w/api.php",
    )
    restricted_rec = DiscoveredWikiTargetRecord(
        source_pass1_job_id=99,
        source_pass1_target_id=7002,
        ip_address="203.0.113.56",
        port=443,
        scheme="https",
        hostname="gated-pulled.wiki.example",
        candidate_url="https://gated-pulled.wiki.example/wiki/Main_Page",
        wiki_engine="mediawiki",
        pass1_status="wiki_requires_login",
        wiki_confidence_score=0.85,
        protocol_verdict="UNVERIFIED",
    )

    seen_queries: list[dict[str, list[str]]] = []

    class _MockPass1ApiHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            parsed = urlsplit(self.path)
            qs = parse_qs(parsed.query)
            if parsed.path == "/api/export":
                seen_queries.append(qs)
                excl = (qs.get("exclude_restricted") or ["false"])[0].lower() == "true"
                items = [open_rec] if excl else [open_rec, restricted_rec]
                bundle = Pass1HandoffBundle(pass1_job_id=99, total_targets=len(items), targets=items)
                raw = bundle.model_dump_json().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    with _serve(_MockPass1ApiHandler) as (api_base, _port):
        # 3a. Direct async pull helper with exclude_restricted=True
        pulled = asyncio.run(
            fetch_targets_from_pass1_api_async(api_base, pass1_job_id=99, exclude_restricted=True)
        )
        assert len(pulled) == 1
        assert pulled[0].source_pass1_target_id == 7001
        assert pulled[0].hostname == "api-pulled.wiki.example"
        assert pulled[0].api_endpoint_url == "https://api-pulled.wiki.example/w/api.php"
        assert seen_queries
        assert seen_queries[-1].get("format") == ["json"]
        assert seen_queries[-1].get("pass1_job_id") == ["99"]
        assert seen_queries[-1].get("exclude_restricted") == ["true"]

        # 3b. Pass 2 REST API POST /api/targets/import with pass1_api_url & exclude_restricted=True
        with TestClient(create_app()) as client:
            r_imp = client.post(
                "/api/targets/import",
                json={"pass1_api_url": api_base, "pass1_job_id": 99, "exclude_restricted": True},
            )
            assert r_imp.status_code == 200
            assert r_imp.json()["imported_count"] == 1

        with get_session(engine=eng) as session:
            repo = WikiSpiderRepository(session)
            targets = repo.list_wiki_targets(only_wikis=True, limit=10)
            assert len(targets) == 1
            assert targets[0].source_pass1_target_id == 7001
            assert targets[0].pass1_job_id == 99
            assert targets[0].api_endpoint_url == "https://api-pulled.wiki.example/w/api.php"
            assert targets[0].recent_changes_url == "https://api-pulled.wiki.example/wiki/Special:RecentChanges"
            assert targets[0].page_index_url == "https://api-pulled.wiki.example/wiki/Special:AllPages"


def test_transport4_direct_seed_url_crawl_without_pass1_db(isolated_env) -> None:
    """Transport 4: Direct explicit seed_urls crawl with zero prior Pass 1 records."""
    eng, _tmp_path = isolated_env

    with _serve(_SwarmUseModWikiHandler) as (wiki_url, _port):
        with get_session(engine=eng) as session:
            repo = WikiSpiderRepository(session)
            assert repo.list_wiki_targets(only_wikis=False, limit=10) == []

            summary = execute_pass2_crawl(
                session,
                Pass2JobConfig(
                    name="Direct Seed Standalone Crawl",
                    seed_urls=[f"{wiki_url}/wiki.cgi?action=rc"],
                    browser_engine="httpx",
                    max_pages_per_wiki=10,
                    max_depth=2,
                    concurrency=2,
                ),
            )
            assert summary["status"] == "completed"
            assert summary["wikis_crawled"] == 1
            wikis = repo.list_wiki_targets(only_wikis=True, limit=10)
            assert len(wikis) == 1
            assert wikis[0].source_pass1_target_id is None
            assert wikis[0].ai_verdict == "confirmed_ai_swarm"
            assert "SIG_STATE5_SIGNAL_TOKEN" in (wikis[0].pass2_matched_rules_json or [])


def test_live_cross_venv_pass1_to_pass2_e2e_handoff(isolated_env) -> None:
    """True cross-service E2E: run standalone Pass 1 CLI in its own venv -> export JSONL -> Pass 2 ingest & crawl."""
    eng, tmp_path = isolated_env
    decoupled_root = Path(__file__).resolve().parents[2]
    pass1_root = decoupled_root / "sentinal_wiki_crawler"
    pass1_py = pass1_root / ".venv" / "Scripts" / "python.exe"
    if not pass1_py.is_file():
        pass1_py = pass1_root / ".venv" / "bin" / "python"
    if not pass1_py.is_file():
        pytest.skip("Sibling Pass 1 venv not installed")

    p1_db = tmp_path / "live_p1.db"
    p1_jsonl = tmp_path / "live_handoff.jsonl"
    p1_env = {
        **os.environ,
        "WIKI_CRAWLER_DB_URL": f"sqlite:///{p1_db.as_posix()}",
        "WIKI_CRAWLER_HANDOFF_DIR": str((tmp_path / "p1_handoff").resolve()),
    }

    with _serve(_SwarmUseModWikiHandler) as (_wiki_url, wiki_port):
        res_scan = subprocess.run(
            [
                str(pass1_py),
                "-m",
                "sentinal_wiki_crawler.cli",
                "scan",
                f"127.0.0.1:{wiki_port}",
                "--allow-private",
                "--output",
                str(p1_jsonl),
            ],
            cwd=str(pass1_root),
            env=p1_env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert res_scan.returncode == 0, f"Pass 1 scan failed: {res_scan.stdout}\n{res_scan.stderr}"
        assert p1_jsonl.is_file()
        lines = [ln for ln in p1_jsonl.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert len(lines) == 1
        emitted = DiscoveredWikiTargetRecord.model_validate_json(lines[0])
        assert emitted.wiki_engine == "usemod_prowiki"
        assert emitted.protocol_verdict == "CONFIRMED_LIVE_WIKI"

        # Ingest Pass 1's exported JSONL into Pass 2 via REST API and trigger Pass 2 crawl!
        with TestClient(create_app()) as client:
            r_imp = client.post(
                "/api/targets/import",
                json={"raw_content": p1_jsonl.read_text(encoding="utf-8"), "format_hint": "jsonl"},
            )
            assert r_imp.status_code == 200
            imp_data = r_imp.json()
            assert imp_data["imported_count"] == 1
            wid = imp_data["crawlable_wiki_ids"][0]

            r_crawl = client.post(
                "/api/pass2/crawl",
                json={
                    "name": "Cross-Venv E2E Pass 2 Crawl",
                    "wiki_target_ids": [wid],
                    "browser_engine": "httpx",
                    "max_pages_per_wiki": 10,
                    "max_depth": 2,
                    "sync": True,
                },
            )
            assert r_crawl.status_code == 200
            assert r_crawl.json()["status"] == "completed"

        with get_session(engine=eng) as session:
            w = WikiSpiderRepository(session).get_wiki_target(wid)
            assert w is not None
            # Verify exact lossless field propagation from Pass 1 emitted JSONL -> Pass 2 DB
            assert w.source_pass1_target_id == emitted.source_pass1_target_id
            assert w.pass1_job_id == emitted.source_pass1_job_id
            assert w.wiki_engine == emitted.wiki_engine
            assert w.recent_changes_url == emitted.recent_changes_url
            assert w.page_index_url == emitted.page_index_url
            assert w.host_cluster_id == emitted.host_cluster_id
            assert w.ai_verdict == "confirmed_ai_swarm"
            assert "SIG_STATE5_SIGNAL_TOKEN" in (w.pass2_matched_rules_json or [])
