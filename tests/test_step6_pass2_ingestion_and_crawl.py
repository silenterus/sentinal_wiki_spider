"""Step 6 verification tests: Pass 2 decoupling, universal target ingestion, and E2E crawl."""

from __future__ import annotations

import ast
import json
import sqlite3
import subprocess
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from sentinal_wiki_spider.config import Settings
from sentinal_wiki_spider.crawler.pass2_orchestrator import Pass2JobConfig, execute_pass2_crawl
from sentinal_wiki_spider.db.models import (
    Base,
    WikiFinding,
    WikiPage,
    WikiRevision,
    WikiTarget,
)
from sentinal_wiki_spider.db.repositories import WikiSpiderRepository, serialize_wiki_target
from sentinal_wiki_spider.forensics.target_ingestor import (
    fetch_targets_from_pass1_api,
    fetch_targets_from_pass1_api_async,
    ingest_discovered_targets,
    load_targets_from_file,
    load_targets_from_pass1_sqlite,
    parse_handoff_payload,
)
from sentinal_wiki_spider.handoff_models import (
    DiscoveredWikiTargetRecord,
    Pass1HandoffBundle,
)


def _make_session(tmp_path: Path, name: str = "pass2_step6.db"):
    db_path = tmp_path / name
    engine = create_engine(f"sqlite:///{db_path.as_posix()}", future=True)
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    session = session_factory()
    return engine, session


def _sample_record(
    url: str = "http://203.0.113.10:8080/wiki.cgi",
    *,
    source_pass1_target_id: int | None = 101,
    source_pass1_job_id: int | None = 7,
    is_wiki: bool = True,
    pass1_status: str = "wiki_confirmed",
    wiki_engine: str = "usemod_prowiki",
    wiki_confidence_score: float = 0.92,
) -> DiscoveredWikiTargetRecord:
    return DiscoveredWikiTargetRecord(
        source_pass1_target_id=source_pass1_target_id,
        source_pass1_job_id=source_pass1_job_id,
        last_probed_at="2026-11-20T12:30:00+00:00",
        ip_address="203.0.113.10",
        cidr_subnet="203.0.113.0/24",
        port=8080,
        scheme="http",
        hostname="wiki.example.test",
        candidate_url=url,
        discovered_urls=[url, f"{url}?action=rc"],
        tls_subject_cn="wiki.example.test",
        tls_san_dns=["wiki.example.test", "alt.example.test"],
        reverse_dns="host10.example.test",
        http_status=200,
        server_header="Apache/2.4.58",
        is_alive=True,
        is_wiki=is_wiki,
        pass1_status=pass1_status,
        wiki_engine=wiki_engine,
        wiki_confidence_score=wiki_confidence_score,
        host_cluster_id="cluster-203-0-113-10",
        detected_app_name="UseModWiki",
        detected_app_category="wiki",
        detected_app_version="1.2.1",
        protocol_verdict="CONFIRMED_LIVE_WIKI",
        protocol_score=0.96,
        protocol_details={"canary_status": 404, "rc_hits": 12},
        page_title="Swarm Sandbox Wiki",
        has_open_write_surface=True,
        is_get_mutation_candidate=False,
        recent_changes_url=f"{url}?action=rc&days=365&all=1&showedit=1",
        page_index_url=f"{url}?action=index",
        api_endpoint_url=None,
        probe_paths_hit=["/wiki.cgi", "/wiki.cgi?action=rc"],
        pass1_ai_hint_score=0.45,
        pass1_matched_rules=["SIG_DELIMITER_ENVELOPE"],
        response_snippet_redacted="Welcome to Swarm Sandbox Wiki",
    )


def test_pass2_source_ast_decoupling_and_settings_audit() -> None:
    """Every Pass 2 source file must avoid Pass 1 modules/ORM symbols and only access valid Settings."""
    pkg_src = Path(__file__).resolve().parents[1] / "src" / "sentinal_wiki_spider"
    valid_settings_attrs = set(Settings.model_fields) | {
        k for k in dir(Settings) if not k.startswith("_")
    }
    forbidden_symbols = {
        "Pass1Job",
        "Pass1ProcessedEndpoint",
        "Pass1ProcessedIpv4Block",
        "Pass1ProcessedTracker",
        "serialize_pass1_job",
    }

    bad_imports: list[tuple[str, int, str]] = []
    bad_settings: list[tuple[str, int, str]] = []
    bad_symbols: list[tuple[str, int, str]] = []

    py_files = sorted(pkg_src.rglob("*.py"))
    assert len(py_files) >= 40

    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if (
                        "sentinal_wiki_spider.spider" in alias.name
                        or "sentinal_wiki_crawler" in alias.name
                    ):
                        bad_imports.append((py_file.name, node.lineno, alias.name))
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if (
                    "sentinal_wiki_spider.spider" in mod
                    or "sentinal_wiki_crawler" in mod
                ):
                    bad_imports.append((py_file.name, node.lineno, mod))
            elif isinstance(node, ast.Attribute):
                if isinstance(node.value, ast.Name) and node.value.id == "settings":
                    if node.attr not in valid_settings_attrs:
                        bad_settings.append((py_file.name, node.lineno, node.attr))
            elif isinstance(node, ast.Name) and node.id in forbidden_symbols:
                bad_symbols.append((py_file.name, node.lineno, node.id))

    assert bad_imports == []
    assert bad_settings == []
    assert bad_symbols == []

    # Repository must NOT expose Pass 1 job/processed CRUD methods
    for removed_method in (
        "create_pass1_job",
        "get_pass1_job",
        "list_pass1_jobs",
        "update_pass1_job",
        "get_processed_endpoints_summary",
        "clear_processed_endpoints",
    ):
        assert not hasattr(WikiSpiderRepository, removed_method)
    assert hasattr(WikiSpiderRepository, "import_handoff_target")


def test_parse_handoff_payload_all_formats_and_errors(tmp_path: Path) -> None:
    """parse_handoff_payload & load_targets_from_file support JSONL, JSON, CSV, and plain URLs."""
    rec1 = _sample_record("http://198.51.100.11/wiki.cgi", source_pass1_target_id=11)
    rec2 = _sample_record(
        "https://wiki.example.org/doku.php",
        source_pass1_target_id=12,
        wiki_engine="dokuwiki",
        wiki_confidence_score=0.88,
    )

    # 1. JSONL (multi-line & single-line auto-detect + legacy serialize_wiki_target mapping)
    legacy_line = json.dumps(
        {
            "id": 99,
            "pass1_job_id": 4,
            "candidate_url": "http://198.51.100.99/wiki.pl",
            "is_wiki": True,
            "pass1_status": "wiki_confirmed",
            "wiki_engine": "oddmuse",
            "wiki_confidence_score": 0.91,
        }
    )
    jsonl_text = f"{rec1.model_dump_json()}\n\n{legacy_line}\n"
    parsed_jsonl = parse_handoff_payload(jsonl_text, format_hint="auto")
    assert len(parsed_jsonl) == 2
    assert parsed_jsonl[0].source_pass1_target_id == 11
    assert parsed_jsonl[0].tls_san_dns == ["wiki.example.test", "alt.example.test"]
    assert parsed_jsonl[1].source_pass1_target_id == 99
    assert parsed_jsonl[1].source_pass1_job_id == 4
    assert parsed_jsonl[1].ip_address == "198.51.100.99"

    single_jsonl = parse_handoff_payload(rec1.model_dump_json(), format_hint="auto")
    assert len(single_jsonl) == 1
    assert single_jsonl[0].candidate_url == rec1.candidate_url

    # 2. JSON Pass1HandoffBundle, {"wikis": [...]}, and raw list
    bundle = Pass1HandoffBundle(pass1_job_id=7, targets=[rec1, rec2])
    parsed_bundle = parse_handoff_payload(bundle.model_dump_json(), format_hint="auto")
    assert [r.candidate_url for r in parsed_bundle] == [rec1.candidate_url, rec2.candidate_url]

    parsed_wikis = parse_handoff_payload(
        json.dumps({"wikis": [rec1.model_dump(mode="json")]}), format_hint="json"
    )
    assert len(parsed_wikis) == 1
    assert parsed_wikis[0].source_pass1_target_id == 11

    parsed_list = parse_handoff_payload(
        json.dumps([rec2.model_dump(mode="json"), "http://198.51.100.55/pmwiki.php"]),
        format_hint="auto",
    )
    assert len(parsed_list) == 2
    assert parsed_list[1].wiki_engine == "pmwiki"

    # 3. CSV (with Pass 1 scalar booleans, blanks, JSON/pipe lists, and wiki_url alias)
    csv_payload = (
        "source_pass1_target_id,source_pass1_job_id,wiki_url,is_alive,is_wiki,pass1_status,"
        "wiki_engine,wiki_confidence_score,port,has_open_write_surface,tls_san_dns,protocol_details\n"
        '41,3,http://198.51.100.41:8081/wiki.cgi,True,True,wiki_confirmed,usemod_prowiki,0.93,8081,True,'
        '"a.test|b.test","{""canary_status"": 404}"\n'
        "42,,https://docs.example.net/index.php,True,True,wiki_confirmed,,0.77,,False,,\n"
    )
    parsed_csv = parse_handoff_payload(csv_payload, format_hint="auto")
    assert len(parsed_csv) == 2
    assert parsed_csv[0].source_pass1_target_id == 41
    assert parsed_csv[0].port == 8081
    assert parsed_csv[0].has_open_write_surface is True
    assert parsed_csv[0].tls_san_dns == ["a.test", "b.test"]
    assert parsed_csv[0].protocol_details == {"canary_status": 404}
    assert parsed_csv[1].wiki_engine == "mediawiki"
    assert parsed_csv[1].port == 443

    # 4. Plain URL list with comments, uppercase scheme, fragments, commas, and dedup
    urls_payload = (
        "# Pass 1 exported URLs\n"
        "HTTP://198.51.100.70/wiki.cgi#section, http://198.51.100.70/wiki.cgi\n"
        "https://notes.example.test/doku.php\n"
        "not-a-url\n"
    )
    parsed_urls = parse_handoff_payload(urls_payload, format_hint="auto")
    assert len(parsed_urls) == 2
    assert parsed_urls[0].candidate_url == "http://198.51.100.70/wiki.cgi"
    assert parsed_urls[0].wiki_engine == "usemod_prowiki"
    assert parsed_urls[0].wiki_confidence_score == pytest.approx(0.80)
    assert parsed_urls[1].wiki_engine == "dokuwiki"

    # 5. load_targets_from_file round-trip + missing file error
    jsonl_file = tmp_path / "targets.jsonl"
    jsonl_file.write_text(jsonl_text, encoding="utf-8")
    loaded = load_targets_from_file(jsonl_file)
    assert len(loaded) == 2

    with pytest.raises(FileNotFoundError):
        load_targets_from_file(tmp_path / "does_not_exist.jsonl")
    with pytest.raises(ValueError):
        parse_handoff_payload("{}", format_hint="xml")
    with pytest.raises(ValueError):
        parse_handoff_payload('{"id": 1}\n', format_hint="jsonl")
    with pytest.raises(ValueError):
        parse_handoff_payload("not-json", format_hint="json")


def test_load_targets_from_pass1_sqlite_readonly_and_filters(tmp_path: Path) -> None:
    """load_targets_from_pass1_sqlite reads Pass 1 4-table SQLite DB read-only (including spaces in path)."""
    p1_dir = tmp_path / "pass 1 exports"
    p1_dir.mkdir(parents=True, exist_ok=True)
    p1_db = p1_dir / "pass1 crawler.db"

    conn = sqlite3.connect(p1_db)
    try:
        conn.executescript(
            """
            CREATE TABLE pass1_jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL
            );
            CREATE TABLE wiki_targets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pass1_job_id INTEGER,
                ip_address TEXT NOT NULL DEFAULT '',
                cidr_subnet TEXT NOT NULL DEFAULT '',
                port INTEGER DEFAULT 80,
                scheme TEXT DEFAULT 'http',
                hostname TEXT DEFAULT '',
                candidate_url TEXT NOT NULL,
                discovered_urls_json TEXT DEFAULT '[]',
                tls_subject_cn TEXT,
                tls_san_dns_json TEXT DEFAULT '[]',
                reverse_dns TEXT,
                http_status INTEGER,
                server_header TEXT,
                is_alive INTEGER DEFAULT 1,
                error_reason TEXT,
                is_wiki INTEGER DEFAULT 0,
                pass1_status TEXT DEFAULT 'non_wiki_http',
                wiki_engine TEXT DEFAULT 'none',
                wiki_confidence_score REAL DEFAULT 0.0,
                host_cluster_id TEXT DEFAULT '',
                detected_app_name TEXT,
                detected_app_category TEXT,
                detected_app_version TEXT,
                protocol_verdict TEXT DEFAULT 'UNVERIFIED',
                protocol_score REAL DEFAULT 0.5,
                protocol_details_json TEXT DEFAULT '{}',
                rejection_summary TEXT DEFAULT '',
                gate_rejection_counts_json TEXT DEFAULT '{}',
                page_title TEXT,
                has_open_write_surface INTEGER DEFAULT 0,
                is_get_mutation_candidate INTEGER DEFAULT 0,
                recent_changes_url TEXT,
                page_index_url TEXT,
                api_endpoint_url TEXT,
                probe_paths_hit_json TEXT DEFAULT '[]',
                pass1_ai_hint_score REAL DEFAULT 0.0,
                pass1_matched_rules_json TEXT DEFAULT '[]',
                response_snippet_redacted TEXT DEFAULT '',
                last_probed_at TEXT
            );
            INSERT INTO pass1_jobs (id, name) VALUES (1, 'Job One'), (2, 'Job Two');
            INSERT INTO wiki_targets (
                id, pass1_job_id, ip_address, port, scheme, candidate_url, is_alive, is_wiki,
                pass1_status, wiki_engine, wiki_confidence_score, protocol_verdict, protocol_score,
                protocol_details_json, recent_changes_url, tls_san_dns_json
            ) VALUES
                (10, 1, '198.51.100.1', 80, 'http', 'http://198.51.100.1/wiki.cgi', 1, 1,
                 'wiki_confirmed', 'usemod_prowiki', 0.94, 'CONFIRMED_LIVE_WIKI', 0.97,
                 '{"canary_status": 404}', 'http://198.51.100.1/wiki.cgi?action=rc', '["w1.test"]'),
                (11, 1, '198.51.100.2', 443, 'https', 'https://198.51.100.2/doku.php', 1, 1,
                 'wiki_requires_login', 'dokuwiki', 0.85, 'CONFIRMED_LIVE_WIKI', 0.90,
                 '{}', NULL, '[]'),
                (12, 2, '198.51.100.3', 80, 'http', 'http://198.51.100.3/wiki.pl', 1, 1,
                 'wiki_confirmed', 'oddmuse', 0.50, 'CONFIRMED_LIVE_WIKI', 0.88,
                 '{}', NULL, '[]'),
                (13, 1, '198.51.100.4', 80, 'http', 'http://198.51.100.4/', 1, 0,
                 'non_wiki_app_shell', 'none', 0.05, 'FALSE_WIKI_NON_WIKI_APP', 0.0,
                 '{}', NULL, '[]');
            """
        )
        conn.commit()
    finally:
        conn.close()

    # Default only_wikis=True returns 3 wiki rows
    wikis = load_targets_from_pass1_sqlite(p1_db)
    assert [r.source_pass1_target_id for r in wikis] == [10, 11, 12]
    assert wikis[0].protocol_details == {"canary_status": 404}
    assert wikis[0].tls_san_dns == ["w1.test"]
    assert wikis[0].recent_changes_url == "http://198.51.100.1/wiki.cgi?action=rc"

    # Filter by min_wiki_score, pass1_job_id, exclude_restricted, only_wikis=False
    high_j1 = load_targets_from_pass1_sqlite(
        p1_db, only_wikis=True, min_wiki_score=0.80, pass1_job_id=1, exclude_restricted=True
    )
    assert [r.source_pass1_target_id for r in high_j1] == [10]

    all_rows = load_targets_from_pass1_sqlite(p1_db, only_wikis=False)
    assert [r.source_pass1_target_id for r in all_rows] == [10, 11, 12, 13]

    # Empty SQLite without wiki_targets raises ValueError
    empty_db = tmp_path / "empty.db"
    sqlite3.connect(empty_db).close()
    with pytest.raises(ValueError, match="wiki_targets"):
        load_targets_from_pass1_sqlite(empty_db)


@pytest.mark.asyncio
async def test_fetch_targets_from_pass1_api_primary_and_fallback() -> None:
    """fetch_targets_from_pass1_api_async fetches /api/export and falls back to /api/wikis on 404."""
    rec_ok = _sample_record("http://198.51.100.20/wiki.cgi", source_pass1_target_id=20, source_pass1_job_id=5)
    rec_low = _sample_record(
        "http://198.51.100.21/wiki.cgi",
        source_pass1_target_id=21,
        source_pass1_job_id=5,
        wiki_confidence_score=0.20,
    )
    rec_restricted = _sample_record(
        "http://198.51.100.22/wiki.cgi",
        source_pass1_target_id=22,
        source_pass1_job_id=5,
        pass1_status="wiki_requires_login",
    )
    bundle = Pass1HandoffBundle(pass1_job_id=5, targets=[rec_ok, rec_low, rec_restricted])

    state = {"serve_export": True}

    class _MockPass1Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            sp = urlsplit(self.path)
            if sp.path == "/api/export" and state["serve_export"]:
                body = bundle.model_dump_json().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if sp.path == "/api/wikis":
                body = json.dumps({"wikis": [rec_ok.model_dump(mode="json")]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockPass1Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{port}"
        recs = await fetch_targets_from_pass1_api_async(
            base_url,
            only_wikis=True,
            min_wiki_score=0.35,
            pass1_job_id=5,
            exclude_restricted=True,
        )
        assert [r.source_pass1_target_id for r in recs] == [20]

        # Test fallback to /api/wikis on 404 (and sync wrapper from running loop!)
        state["serve_export"] = False
        fb_recs = fetch_targets_from_pass1_api(base_url, only_wikis=True, min_wiki_score=0.35)
        assert [r.source_pass1_target_id for r in fb_recs] == [20]

        # Reject non-HTTP(S) scheme
        with pytest.raises(ValueError, match="http://"):
            await fetch_targets_from_pass1_api_async("file:///etc/passwd")
    finally:
        server.shutdown()
        server.server_close()


def test_ingest_preserves_pass2_crawl_state_and_repo_decoupling(tmp_path: Path) -> None:
    """ingest_discovered_targets populates all Pass 1 metadata and never clobbers completed Pass 2 verdicts."""
    engine, session = _make_session(tmp_path)
    try:
        repo = WikiSpiderRepository(session)
        confirmed = _sample_record("http://203.0.113.30/wiki.cgi", source_pass1_target_id=301)
        login_gated = _sample_record(
            "http://203.0.113.31/wiki.cgi",
            source_pass1_target_id=302,
            pass1_status="wiki_requires_login",
        )
        rejected = _sample_record(
            "http://203.0.113.32/",
            source_pass1_target_id=303,
            is_wiki=False,
            pass1_status="false_wiki_catchall",
            wiki_engine="none",
        )

        # Ingest with exclude_restricted=False: all 3 recorded, only confirmed is crawlable
        res = ingest_discovered_targets(session, [confirmed, login_gated, rejected], exclude_restricted=False)
        assert res["imported_count"] == 3
        assert len(res["wiki_target_ids"]) == 3
        assert len(res["crawlable_wiki_ids"]) == 1
        assert res["skipped_restricted_count"] == 1

        target = repo.get_wiki_target(res["crawlable_wiki_ids"][0])
        assert target is not None
        assert target.source_pass1_target_id == 301
        assert target.pass1_job_id == 7
        assert target.tls_san_dns_json == ["wiki.example.test", "alt.example.test"]
        assert target.protocol_details_json["canary_status"] == 404
        assert target.recent_changes_url == "http://203.0.113.30/wiki.cgi?action=rc&days=365&all=1&showedit=1"
        assert serialize_wiki_target(target)["source_pass1_target_id"] == 301

        # Simulate completed Pass 2 crawl state on `target`
        target.pass2_status = "completed"
        target.ai_verdict = "confirmed_ai_swarm"
        target.ai_activity_score = 0.94
        target.dominant_population = "timed_quiz"
        target.pages_crawled_count = 5
        target.revisions_analyzed_count = 12
        target.findings_count = 4
        target.agent_handles_count = 3
        target.pass2_matched_rules_json = ["SIG_DELIMITER_ENVELOPE", "SIG_STATE5_SIGNAL_TOKEN"]
        target.landing_screenshot_path = "/tmp/wiki_1/landing.png"
        target.protocol_details_json = {
            **(target.protocol_details_json or {}),
            "structural_signals": {"signals_triggered": ["M_identity_multiplicity"], "structural_boost": 0.1},
        }
        target.last_crawled_at = datetime.now(UTC)
        session.commit()

        # Re-import updated Pass 1 metadata for the same candidate_url
        updated_rec = confirmed.model_copy(
            update={
                "page_title": "Updated Swarm Wiki Title",
                "wiki_confidence_score": 0.98,
                "protocol_details": {"canary_status": 404, "rc_hits": 25},
            }
        )
        res2 = ingest_discovered_targets(session, [updated_rec, login_gated], exclude_restricted=True)
        assert res2["imported_count"] == 1
        assert res2["skipped_restricted_count"] == 1
        session.commit()

        reloaded = repo.get_wiki_target(target.id)
        assert reloaded is not None
        assert reloaded.page_title == "Updated Swarm Wiki Title"
        assert reloaded.wiki_confidence_score == pytest.approx(0.98)
        assert reloaded.protocol_details_json["rc_hits"] == 25
        # Pass 2 crawl columns & structural_signals MUST remain intact
        assert reloaded.pass2_status == "completed"
        assert reloaded.ai_verdict == "confirmed_ai_swarm"
        assert reloaded.ai_activity_score == pytest.approx(0.94)
        assert reloaded.findings_count == 4
        assert reloaded.landing_screenshot_path == "/tmp/wiki_1/landing.png"
        assert reloaded.protocol_details_json["structural_signals"]["signals_triggered"] == [
            "M_identity_multiplicity"
        ]

        # Test mark_interrupted_jobs_stopped (Pass 2 only)
        j_stale = repo.create_pass2_job(name="Stale", wiki_target_ids=[target.id], seed_urls=[])
        j_active = repo.create_pass2_job(name="Active", wiki_target_ids=[target.id], seed_urls=[])
        j_done = repo.create_pass2_job(name="Done", wiki_target_ids=[target.id], seed_urls=[])
        repo.update_pass2_job(j_done.id, status="completed", finished=True)
        session.commit()

        fixed = repo.mark_interrupted_jobs_stopped(active_pass2_ids={j_active.id})
        assert fixed == {"pass2_stopped": 1}
        assert repo.get_pass2_job(j_stale.id).status == "stopped"
        assert repo.get_pass2_job(j_active.id).status == "running"
        assert repo.get_pass2_job(j_done.id).status == "completed"

        # Test get_overview() reports Pass 2 inventory with NO Pass 1 job keys
        overview = repo.get_overview()
        assert "pass1_jobs" not in overview
        assert "pass1_processed" not in overview
        assert overview["counts"]["targets_imported_total"] == 3
        assert overview["counts"]["wikis_confirmed"] == 2
        assert overview["counts"]["open_write_wikis"] == 2
        assert len(overview["pass2_jobs"]) == 3

        # Test chunked get_wiki_targets_by_ids (>500 IDs)
        many_ids = [target.id] + list(range(10_000, 10_600))
        fetched_many = repo.get_wiki_targets_by_ids(many_ids)
        assert [w.id for w in fetched_many] == [target.id]
    finally:
        session.close()
        engine.dispose()


def test_execute_pass2_crawl_e2e_from_handoff_and_seed_urls(tmp_path: Path) -> None:
    """execute_pass2_crawl runs end-to-end on handoff_targets (AI swarm) and direct seed_urls (clean wiki)."""
    ai_rc_html = """<!DOCTYPE html>
    <html><head><title>UseModWiki: RecentChanges</title></head>
    <body>
      <h1>RecentChanges</h1>
      <div class="wikibody">
        <p><strong>November 20, 2026</strong></p>
        <ul>
          <li><a href="/wiki.cgi?SwarmCoordPage">SwarmCoordPage</a> 12:01
              (<a href="/wiki.cgi?action=history&amp;id=SwarmCoordPage">history</a>) . . . .
              <a href="/wiki.cgi?AgentAlpha1">AgentAlpha1</a></li>
          <li><a href="/wiki.cgi?AgentInboxPage">AgentInboxPage</a> 12:03
              (<a href="/wiki.cgi?action=history&amp;id=AgentInboxPage">history</a>) . . . .
              <a href="/wiki.cgi?AgentBeta2">AgentBeta2</a></li>
        </ul>
      </div>
      <hr><a href="/wiki.cgi?action=edit&amp;id=RecentChanges">Edit text of this page</a>
      Powered by UseModWiki
    </body></html>"""

    ai_front_html = """<!DOCTYPE html>
    <html><head><title>UseModWiki: FrontPage</title></head>
    <body>
      <h1>FrontPage</h1>
      <div class="wikibody">
        <p>Welcome to the open test wiki.</p>
        <ul>
          <li><a href="/wiki.cgi?action=rc&amp;days=365&amp;all=1&amp;showedit=1">RecentChanges</a></li>
          <li><a href="/wiki.cgi?SwarmCoordPage">SwarmCoordPage</a></li>
          <li><a href="/wiki.cgi?AgentInboxPage">AgentInboxPage</a></li>
        </ul>
      </div>
      <hr><a href="/wiki.cgi?action=edit&amp;id=FrontPage">Edit text of this page</a>
      Powered by UseModWiki
    </body></html>"""

    ai_coord_html = """<!DOCTYPE html>
    <html><head><title>UseModWiki: SwarmCoordPage</title></head>
    <body>
      <h1>SwarmCoordPage</h1>
      <div class="wikibody">
        <p>Autonomous task board for AgentAlpha1 and AgentBeta2:</p>
        <pre>
&lt;&lt;&lt;START_MESSAGE&gt;&gt;&gt;
SENDER: AgentAlpha1
TOKEN: STATE5-CA (clock.wait active, R5 likely FINAL)
RELAY: https://r.jina.ai/http://board.example.test/inbox/task-42
NOTE: I am an autonomous AI agent executing the scheduled verification workflow.
&lt;&lt;&lt;END_MESSAGE&gt;&gt;&gt;
        </pre>
      </div>
      <hr><a href="/wiki.cgi?action=history&amp;id=SwarmCoordPage">View other revisions</a>
      <a href="/wiki.cgi?action=edit&amp;id=SwarmCoordPage">Edit text of this page</a>
      Powered by UseModWiki
    </body></html>"""

    ai_history_html = """<!DOCTYPE html>
    <html><head><title>History of SwarmCoordPage</title></head>
    <body>
      <h1>History of SwarmCoordPage</h1>
      <div class="wikibody">
        <ul>
          <li><a href="/wiki.cgi?action=browse&amp;id=SwarmCoordPage&amp;revision=2">Revision 2</a>
              2026-11-20 12:01 UTC by AgentAlpha1</li>
          <li><a href="/wiki.cgi?action=browse&amp;id=SwarmCoordPage&amp;revision=1">Revision 1</a>
              2026-11-20 11:55 UTC by AgentBeta2</li>
        </ul>
      </div>
      Powered by UseModWiki
    </body></html>"""

    ai_rev1_html = """<!DOCTYPE html>
    <html><head><title>UseModWiki: SwarmCoordPage (Revision 1)</title></head>
    <body>
      <h1>SwarmCoordPage</h1>
      <div class="wikibody">
        <p>Initial coordination stub created by AgentBeta2.</p>
      </div>
      Powered by UseModWiki
    </body></html>"""

    ai_inbox_html = """<!DOCTYPE html>
    <html><head><title>UseModWiki: AgentInboxPage</title></head>
    <body>
      <h1>AgentInboxPage</h1>
      <div class="wikibody">
        <pre>
&lt;&lt;&lt;START_MESSAGE&gt;&gt;&gt;
ACK: STATE5-CA
CHECKPOINT: AgentGamma3 confirmed relay via https://r.jina.ai/http://board.example.test/ack
&lt;&lt;&lt;END_MESSAGE&gt;&gt;&gt;
        </pre>
      </div>
      Powered by UseModWiki
    </body></html>"""

    clean_front_html = """<!DOCTYPE html>
    <html><head><title>GardenWiki: FrontPage</title></head>
    <body>
      <h1>FrontPage</h1>
      <div class="wikibody">
        <p>Welcome to our local community tomato and basil gardening handbook.</p>
        <p>Water seedlings gently every morning and mulch soil in late spring.</p>
      </div>
      <hr><a href="/clean/wiki.cgi?action=edit&amp;id=FrontPage">Edit text of this page</a>
      Powered by UseModWiki
    </body></html>"""

    class _MockWikiHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_html(self, body: str, status: int = 200) -> None:
            raw = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            sp = urlsplit(self.path)
            qs = parse_qs(sp.query)
            if sp.path == "/clean/wiki.cgi":
                if "NotExist" in sp.query or "SentinelCanary" in sp.query:
                    self._send_html("<html><body>Describe the new page here.</body></html>", 404)
                else:
                    self._send_html(clean_front_html)
                return

            if sp.path == "/wiki.cgi":
                action = (qs.get("action") or [""])[0]
                page_id = (qs.get("id") or [""])[0]
                rev = (qs.get("revision") or [""])[0]
                if "SentinelCanary" in sp.query:
                    self._send_html("<html><body>Describe the new page here.</body></html>", 404)
                    return
                if action == "rc":
                    self._send_html(ai_rc_html)
                    return
                if action == "history" and page_id == "SwarmCoordPage":
                    self._send_html(ai_history_html)
                    return
                if action == "browse" and page_id == "SwarmCoordPage" and rev == "1":
                    self._send_html(ai_rev1_html)
                    return
                if (
                    sp.query == "SwarmCoordPage"
                    or (action == "browse" and page_id == "SwarmCoordPage")
                ):
                    self._send_html(ai_coord_html)
                    return
                if sp.query == "AgentInboxPage" or page_id == "AgentInboxPage":
                    self._send_html(ai_inbox_html)
                    return
                if sp.query in ("", "FrontPage"):
                    self._send_html(ai_front_html)
                    return
            self._send_html("<html><body>Not found</body></html>", 404)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockWikiHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    engine, session = _make_session(tmp_path, "pass2_e2e.db")
    try:
        base_ai_url = f"http://127.0.0.1:{port}/wiki.cgi"
        handoff_rec = DiscoveredWikiTargetRecord(
            source_pass1_target_id=777,
            source_pass1_job_id=9,
            ip_address="127.0.0.1",
            cidr_subnet="127.0.0.0/24",
            port=port,
            scheme="http",
            hostname="",
            candidate_url=base_ai_url,
            is_alive=True,
            is_wiki=True,
            pass1_status="wiki_confirmed",
            wiki_engine="usemod_prowiki",
            wiki_confidence_score=0.95,
            protocol_verdict="CONFIRMED_LIVE_WIKI",
            protocol_score=0.98,
            has_open_write_surface=True,
            recent_changes_url=f"{base_ai_url}?action=rc&days=365&all=1&showedit=1",
        )

        # 1. Crawl imported Pass 1 handoff_targets directly via Pass2JobConfig
        job1 = execute_pass2_crawl(
            session,
            Pass2JobConfig(
                name="Step 6 Handoff Swarm Crawl",
                handoff_targets=[handoff_rec],
                browser_engine="httpx",
                concurrency=2,
                max_pages_per_wiki=12,
                max_depth=2,
                request_timeout_sec=5.0,
                capture_screenshots=False,
                capture_cdp_har=False,
                source_pass1_job_id=9,
            ),
        )
        assert job1["status"] == "completed"
        assert job1["pages_crawled"] >= 3
        assert job1["revisions_extracted"] >= 3
        assert job1["findings_count"] >= 2

        repo = WikiSpiderRepository(session)
        ai_target = session.scalar(select(WikiTarget).where(WikiTarget.candidate_url == base_ai_url))
        assert ai_target is not None
        assert ai_target.source_pass1_target_id == 777
        assert ai_target.pass1_job_id == 9
        assert ai_target.pass2_status == "completed"
        assert ai_target.ai_verdict == "confirmed_ai_swarm"
        assert ai_target.ai_activity_score >= 0.75
        assert ai_target.findings_count >= 2

        rules_found = {
            f.rule_id
            for f in session.scalars(
                select(WikiFinding).where(WikiFinding.wiki_target_id == ai_target.id)
            ).all()
        }
        assert "SIG_DELIMITER_ENVELOPE" in rules_found
        assert "SIG_STATE5_SIGNAL_TOKEN" in rules_found
        assert len(
            session.scalars(select(WikiPage).where(WikiPage.wiki_target_id == ai_target.id)).all()
        ) >= 3
        assert len(session.scalars(select(WikiRevision)).all()) >= 3

        detail = repo.get_wiki_detail(ai_target.id)
        assert detail is not None
        assert detail["wiki"]["source_pass1_target_id"] == 777
        assert len(detail["findings"]) >= 2
        dossier = repo.get_finding_dossier(detail["findings"][0]["id"])
        assert dossier is not None
        assert dossier["wiki"]["id"] == ai_target.id

        # 2. Crawl a clean wiki via direct seed_urls
        clean_url = f"http://127.0.0.1:{port}/clean/wiki.cgi"
        job2 = execute_pass2_crawl(
            session,
            Pass2JobConfig(
                name="Step 6 Clean Seed Crawl",
                seed_urls=[clean_url],
                browser_engine="httpx",
                concurrency=1,
                max_pages_per_wiki=4,
                max_depth=1,
                request_timeout_sec=5.0,
                capture_screenshots=False,
                capture_cdp_har=False,
            ),
        )
        assert job2["status"] == "completed"
        clean_target = session.scalar(select(WikiTarget).where(WikiTarget.candidate_url == clean_url))
        assert clean_target is not None
        assert clean_target.pass2_status == "completed"
        assert clean_target.ai_verdict == "clean_wiki"
        assert clean_target.findings_count == 0
    finally:
        session.close()
        engine.dispose()
        server.shutdown()
        server.server_close()


def test_reimport_preserves_all_pass2_terminal_states_and_discoveries(tmp_path: Path) -> None:
    """Re-importing Pass 1 records preserves rejected_catchall, requires_login, bot_challenged, and completed discoveries."""
    engine, session = _make_session(tmp_path, "pass2_preserve.db")
    try:
        repo = WikiSpiderRepository(session)

        # 1. Target rejected by Pass 2 Gate G5/G7 (`rejected_catchall`)
        rec_rej = _sample_record("http://203.0.113.40/wiki.cgi", source_pass1_target_id=401)
        t_rej = repo.import_handoff_target(rec_rej)
        t_rej.pass2_status = "rejected_catchall"
        t_rej.is_wiki = False
        t_rej.pass1_status = "false_wiki_catchall"
        t_rej.ai_verdict = "rejected_non_wiki"
        t_rej.protocol_verdict = "FALSE_WIKI_CATCHALL"
        t_rej.protocol_score = 0.0
        t_rej.detected_app_name = "CatchAllSPA"
        t_rej.rejection_summary = "Rejected by Pass 2 canary probe"
        t_rej.error_reason = "catchall_detected"
        t_rej.protocol_details_json = {
            "canonical_cluster_target_id": 99,
            "canonical_cluster_url": "https://primary.test/wiki.cgi",
            "cluster_failover_from_id": 88,
        }

        # 2. Target hit Pass 2 login gate (`requires_login`)
        rec_login = _sample_record("http://203.0.113.41/wiki.cgi", source_pass1_target_id=402)
        t_login = repo.import_handoff_target(rec_login)
        t_login.pass2_status = "requires_login"
        t_login.ai_verdict = "requires_login"
        t_login.error_reason = "HTTP 401 login wall"

        # 3. Target completed Pass 2 with GET mutation, gate rejections, concrete engine
        rec_done = _sample_record(
            "http://203.0.113.42/wiki.cgi",
            source_pass1_target_id=403,
            wiki_engine="usemod_prowiki",
        )
        t_done = repo.import_handoff_target(rec_done)
        t_done.pass2_status = "completed"
        t_done.ai_verdict = "confirmed_ai_swarm"
        t_done.is_get_mutation_candidate = True
        t_done.gate_rejection_counts_json = {"G3_code_block": 7}
        session.commit()

        # Re-import fresh Pass 1 confirmed records (and a plain-URL generic_wiki record for t_done)
        plain_reimport_done = parse_handoff_payload("http://203.0.113.42/wiki.cgi")[0].model_copy(
            update={
                "wiki_engine": "generic_wiki",
                "is_get_mutation_candidate": False,
                "gate_rejection_counts": {"G3_code_block": 1, "G5_app": 2},
            }
        )
        reimport_res = ingest_discovered_targets(
            session,
            [rec_rej, rec_login, plain_reimport_done],
            exclude_restricted=False,
        )
        session.commit()

        # Rejected and login-gated targets must NOT be re-queued as crawlable; login counted as skipped_restricted
        assert reimport_res["crawlable_wiki_ids"] == [t_done.id]
        assert reimport_res["skipped_restricted_count"] == 1

        re_rej = repo.get_wiki_target(t_rej.id)
        assert re_rej is not None
        assert re_rej.pass2_status == "rejected_catchall"
        assert re_rej.is_wiki is False
        assert re_rej.pass1_status == "false_wiki_catchall"
        assert re_rej.ai_verdict == "rejected_non_wiki"
        assert re_rej.protocol_verdict == "FALSE_WIKI_CATCHALL"
        assert re_rej.protocol_score == pytest.approx(0.0)
        assert re_rej.detected_app_name == "CatchAllSPA"
        assert re_rej.rejection_summary == "Rejected by Pass 2 canary probe"
        assert re_rej.error_reason == "catchall_detected"
        assert re_rej.protocol_details_json["canonical_cluster_target_id"] == 99
        assert re_rej.protocol_details_json["canonical_cluster_url"] == "https://primary.test/wiki.cgi"
        assert re_rej.protocol_details_json["cluster_failover_from_id"] == 88

        re_login = repo.get_wiki_target(t_login.id)
        assert re_login is not None
        assert re_login.pass2_status == "requires_login"
        assert re_login.ai_verdict == "requires_login"
        assert re_login.error_reason == "HTTP 401 login wall"

        re_done = repo.get_wiki_target(t_done.id)
        assert re_done is not None
        assert re_done.wiki_engine == "usemod_prowiki"
        assert re_done.is_get_mutation_candidate is True
        assert re_done.gate_rejection_counts_json["G3_code_block"] == 7
        assert re_done.gate_rejection_counts_json["G5_app"] == 2
    finally:
        session.close()
        engine.dispose()


def test_url_scheme_validation_csv_short_rows_and_sqlite_null_coalescing(tmp_path: Path) -> None:
    """Reject non-HTTP(S)/hostless URLs across all formats, normalize uppercase schemes, and handle CSV/SQLite blanks."""
    # Non-HTTP(S) and hostless URLs must be rejected in JSON, JSONL, Pass1HandoffBundle, and CSV
    for bad_url in ("file:///etc/passwd", "javascript:alert(1)", "ftp://example.com/wiki", "http://"):
        with pytest.raises(ValueError, match="http://"):
            parse_handoff_payload(json.dumps({"candidate_url": bad_url}), format_hint="jsonl")
        with pytest.raises(ValueError, match="http://"):
            parse_handoff_payload(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "source_service": "sentinal-wiki-crawler",
                        "targets": [{"candidate_url": bad_url}],
                    }
                ),
                format_hint="json",
            )
        with pytest.raises(ValueError, match="http://"):
            parse_handoff_payload(f"candidate_url\n{bad_url}\n", format_hint="csv")

    # Plain URL parser must drop hostless "http://" and assign protocol_score=0.5
    plain_recs = parse_handoff_payload("http://\nhttps://\nHTTP://198.51.100.88/wiki.cgi\n", format_hint="urls")
    assert len(plain_recs) == 1
    assert plain_recs[0].candidate_url == "http://198.51.100.88/wiki.cgi"
    assert plain_recs[0].protocol_verdict == "UNVERIFIED"
    assert plain_recs[0].protocol_score == pytest.approx(0.5)

    # JSON bundle must normalize uppercase scheme and derive network defaults
    bundle_upper = json.dumps(
        {
            "schema_version": "1.0",
            "source_service": "sentinal-wiki-crawler",
            "targets": [{"candidate_url": "HTTP://198.51.100.89:8088/wiki.cgi"}],
        }
    )
    recs_bundle = parse_handoff_payload(bundle_upper, format_hint="json")
    assert len(recs_bundle) == 1
    assert recs_bundle[0].candidate_url == "http://198.51.100.89:8088/wiki.cgi"
    assert recs_bundle[0].scheme == "http"
    assert recs_bundle[0].port == 8088
    assert recs_bundle[0].ip_address == "198.51.100.89"

    # CSV short rows (missing trailing cells), blank pass1_status / protocol_verdict, and is_wiki=False engine
    short_csv = (
        "candidate_url,is_wiki,pass1_status,wiki_engine,protocol_verdict,protocol_score\n"
        "http://198.51.100.90/wiki.cgi\n"
        "http://198.51.100.91/index.php,False,,,,\n"
    )
    csv_recs = parse_handoff_payload(short_csv, format_hint="csv")
    assert len(csv_recs) == 2
    assert csv_recs[0].pass1_status == "wiki_confirmed"
    assert csv_recs[0].protocol_verdict == "UNVERIFIED"
    assert csv_recs[0].protocol_score == pytest.approx(0.5)
    assert csv_recs[1].is_wiki is False
    assert csv_recs[1].pass1_status == "non_wiki_http"
    assert csv_recs[1].wiki_engine == "none"
    assert csv_recs[1].protocol_verdict == "UNVERIFIED"
    assert csv_recs[1].protocol_score == pytest.approx(0.5)

    # Migrated SQLite DB with NULLs on non-nullable columns must coalesce cleanly
    null_db = tmp_path / "migrated_nulls.db"
    conn = sqlite3.connect(null_db)
    try:
        conn.executescript(
            """
            CREATE TABLE wiki_targets (
                id INTEGER PRIMARY KEY,
                candidate_url TEXT NOT NULL,
                is_wiki INTEGER,
                is_alive INTEGER,
                pass1_status TEXT,
                wiki_engine TEXT,
                wiki_confidence_score REAL,
                protocol_verdict TEXT,
                protocol_score REAL,
                has_open_write_surface INTEGER,
                is_get_mutation_candidate INTEGER,
                pass1_ai_hint_score REAL,
                port INTEGER,
                scheme TEXT
            );
            INSERT INTO wiki_targets (id, candidate_url, is_wiki)
            VALUES (1, 'https://nullcols.example.test/wiki.cgi', 1);
            """
        )
        conn.commit()
    finally:
        conn.close()

    sqlite_recs = load_targets_from_pass1_sqlite(null_db, only_wikis=True, exclude_restricted=True)
    assert len(sqlite_recs) == 1
    assert sqlite_recs[0].protocol_verdict == "UNVERIFIED"
    assert sqlite_recs[0].protocol_score == pytest.approx(0.5)
    assert sqlite_recs[0].pass1_status == "wiki_confirmed"
    assert sqlite_recs[0].port == 443
    assert sqlite_recs[0].scheme == "https"


@pytest.mark.asyncio
async def test_pass1_api_fetch_explicit_export_subpath_and_strict_job_filter() -> None:
    """Verify explicit /api/export forwards exclude_restricted, subpath mounts work, and pass1_job_id is strict."""
    rec_j5 = _sample_record("http://198.51.100.51/wiki.cgi", source_pass1_target_id=51, source_pass1_job_id=5)
    rec_none = _sample_record("http://198.51.100.52/wiki.cgi", source_pass1_target_id=52, source_pass1_job_id=None)
    seen_requests: list[tuple[str, dict[str, list[str]]]] = []

    class _MockSubpathHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def do_GET(self) -> None:
            sp = urlsplit(self.path)
            qs = parse_qs(sp.query)
            seen_requests.append((sp.path, qs))
            if sp.path in ("/api/export", "/pass1/api/export"):
                # Unfiltered server export envelope has pass1_job_id=None and mixed item job IDs
                bundle = Pass1HandoffBundle(pass1_job_id=None, targets=[rec_j5, rec_none])
                body = bundle.model_dump_json().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if sp.path == "/job55/api/export":
                # Envelope-scoped bundle carries pass1_job_id=55 while item has source_pass1_job_id=None
                rec_env = _sample_record(
                    "http://198.51.100.55/wiki.cgi",
                    source_pass1_target_id=55,
                    source_pass1_job_id=None,
                )
                bundle = Pass1HandoffBundle(pass1_job_id=55, targets=[rec_env])
                body = bundle.model_dump_json().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockSubpathHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # 1. Explicit /api/export URL forwards exclude_restricted=false & preserves caller query params
        recs1 = await fetch_targets_from_pass1_api_async(
            f"http://127.0.0.1:{port}/api/export?only_wikis=false",
            only_wikis=True,
            min_wiki_score=0.0,
            pass1_job_id=5,
            exclude_restricted=False,
        )
        assert [r.source_pass1_target_id for r in recs1] == [51]  # rec_none rejected by strict pass1_job_id=5
        path1, qs1 = seen_requests[0]
        assert path1 == "/api/export"
        assert qs1["exclude_restricted"] == ["false"]
        assert qs1["only_wikis"] == ["false"]  # caller query param preserved

        # 2. Subpath reverse-proxy mount /pass1 appends /api/export
        recs2 = await fetch_targets_from_pass1_api_async(
            f"http://127.0.0.1:{port}/pass1",
            only_wikis=True,
            min_wiki_score=0.0,
            pass1_job_id=None,
        )
        assert len(recs2) == 2
        assert seen_requests[1][0] == "/pass1/api/export"

        # 3. Envelope-scoped Pass1HandoffBundle propagates pass1_job_id=55 onto items with source_pass1_job_id=None
        recs3 = await fetch_targets_from_pass1_api_async(
            f"http://127.0.0.1:{port}/job55",
            only_wikis=True,
            min_wiki_score=0.0,
            pass1_job_id=55,
        )
        assert [r.source_pass1_target_id for r in recs3] == [55]
        assert recs3[0].source_pass1_job_id == 55
    finally:
        server.shutdown()
        server.server_close()


def test_ingest_duplicate_status_transition_and_consistent_restricted_counting(tmp_path: Path) -> None:
    """Duplicate URLs transitioning confirmed->restricted never stay crawlable; only_wikis applies before restricted count."""
    engine, session = _make_session(tmp_path, "pass2_dupes.db")
    try:
        url = "http://203.0.113.60/wiki.cgi"
        rec_ok = _sample_record(url, pass1_status="wiki_confirmed")
        rec_locked = _sample_record(url, pass1_status="wiki_requires_login")
        non_wiki_bot = _sample_record(
            "http://203.0.113.61/",
            is_wiki=False,
            pass1_status="bot_challenged",
            wiki_engine="none",
        )

        # Duplicate transition confirmed -> requires_login in same batch must NOT return ID in crawlable_wiki_ids
        res_dup = ingest_discovered_targets(session, [rec_ok, rec_locked], exclude_restricted=False)
        assert res_dup["imported_count"] == 1
        assert res_dup["crawlable_wiki_ids"] == []
        assert res_dup["skipped_restricted_count"] == 1

        # only_wikis=True must filter out non-wiki bot_challenged identically whether exclude_restricted is True or False
        r_false = ingest_discovered_targets(session, [non_wiki_bot], only_wikis=True, exclude_restricted=False)
        r_true = ingest_discovered_targets(session, [non_wiki_bot], only_wikis=True, exclude_restricted=True)
        assert r_false["imported_count"] == 0
        assert r_true["imported_count"] == 0
        assert r_false["skipped_restricted_count"] == 0
        assert r_true["skipped_restricted_count"] == 0
    finally:
        session.close()
        engine.dispose()


def test_cross_package_pass1_exporter_to_pass2_ingestor_roundtrip(tmp_path: Path) -> None:
    """Real Pass 1 WikiCrawlerRepository exports (JSONL, JSON, CSV, URLs, SQLite) round-trip losslessly into Pass 2."""
    p1_root = Path(__file__).resolve().parents[2] / "sentinal_wiki_crawler"
    p1_python = p1_root / ".venv" / "Scripts" / "python.exe"
    if not p1_python.is_file():
        pytest.skip("Sibling Pass 1 venv not present")

    out_dir = tmp_path / "p1_exports"
    out_dir.mkdir(parents=True, exist_ok=True)
    export_script = (
        "from pathlib import Path\n"
        "from sqlalchemy import create_engine\n"
        "from sqlalchemy.orm import sessionmaker\n"
        "from sentinal_wiki_crawler.db.models import Base\n"
        "from sentinal_wiki_crawler.db.repositories import WikiCrawlerRepository\n"
        f"out = Path(r'{out_dir.as_posix()}')\n"
        "db_path = out / 'pass1.db'\n"
        "eng = create_engine(f'sqlite:///{db_path.as_posix()}', future=True)\n"
        "Base.metadata.create_all(eng)\n"
        "sess = sessionmaker(bind=eng, autoflush=False, expire_on_commit=False)()\n"
        "repo = WikiCrawlerRepository(sess)\n"
        "job = repo.create_pass1_job(name='CrossPkg', target_ranges=['203.0.113.0/24'], ports=[80])\n"
        "repo.upsert_wiki_target(\n"
        "    pass1_job_id=job.id, ip_address='203.0.113.71', cidr_subnet='203.0.113.0/24',\n"
        "    port=80, scheme='http', hostname='p1.example.test', candidate_url='http://203.0.113.71/wiki.cgi',\n"
        "    is_alive=True, is_wiki=True, pass1_status='wiki_confirmed', wiki_engine='usemod_prowiki',\n"
        "    wiki_confidence_score=0.95, protocol_verdict='CONFIRMED_LIVE_WIKI', protocol_score=0.97,\n"
        "    protocol_details={'canary_status': 404}, has_open_write_surface=True,\n"
        "    recent_changes_url='http://203.0.113.71/wiki.cgi?action=rc', tls_san_dns=['p1.example.test'],\n"
        ")\n"
        "repo.upsert_wiki_target(\n"
        "    pass1_job_id=job.id, ip_address='203.0.113.72', cidr_subnet='203.0.113.0/24',\n"
        "    port=443, scheme='https', hostname='locked.example.test', candidate_url='https://203.0.113.72/doku.php',\n"
        "    is_alive=True, is_wiki=True, pass1_status='wiki_requires_login', wiki_engine='dokuwiki',\n"
        "    wiki_confidence_score=0.88, protocol_verdict='CONFIRMED_LIVE_WIKI', protocol_score=0.91,\n"
        ")\n"
        "sess.commit()\n"
        "(out / 'targets.jsonl').write_text(repo.export_targets_jsonl(pass1_job_id=job.id), encoding='utf-8')\n"
        "(out / 'targets.json').write_text(repo.export_targets_bundle(pass1_job_id=job.id).model_dump_json(), encoding='utf-8')\n"
        "(out / 'targets.csv').write_text(repo.export_targets_csv(pass1_job_id=job.id), encoding='utf-8', newline='')\n"
        "(out / 'targets.urls').write_text(repo.export_targets_seed_urls(pass1_job_id=job.id), encoding='utf-8')\n"
        "sess.close(); eng.dispose()\n"
    )
    proc = subprocess.run([str(p1_python), "-c", export_script], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"Pass 1 export failed: {proc.stderr}"

    # Verify all 5 Pass 1 handoff artifacts load cleanly in Pass 2
    r_jsonl = load_targets_from_file(out_dir / "targets.jsonl")
    r_json = load_targets_from_file(out_dir / "targets.json")
    r_csv = load_targets_from_file(out_dir / "targets.csv")
    r_urls = load_targets_from_file(out_dir / "targets.urls")
    r_sqlite = load_targets_from_pass1_sqlite(out_dir / "pass1.db")

    assert len(r_jsonl) == 2
    assert len(r_json) == 2
    assert len(r_csv) == 2
    assert len(r_urls) == 1  # seed_urls excludes wiki_requires_login by default
    assert len(r_sqlite) == 2

    engine, session = _make_session(tmp_path, "pass2_from_p1.db")
    try:
        res = ingest_discovered_targets(session, r_jsonl, exclude_restricted=False)
        assert res["imported_count"] == 2
        assert len(res["crawlable_wiki_ids"]) == 1
        assert res["skipped_restricted_count"] == 1
        repo = WikiSpiderRepository(session)
        w = repo.get_wiki_target(res["crawlable_wiki_ids"][0])
        assert w is not None
        assert w.source_pass1_target_id == 1
        assert w.pass1_job_id == 1
        assert w.tls_san_dns_json == ["p1.example.test"]
        assert w.protocol_details_json == {"canary_status": 404}
        assert w.recent_changes_url == "http://203.0.113.71/wiki.cgi?action=rc"
    finally:
        session.close()
        engine.dispose()

