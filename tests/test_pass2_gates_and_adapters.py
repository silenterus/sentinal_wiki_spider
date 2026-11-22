"""Pass 2 Deterministic Gates (G1-G4, G6), Cluster Alias Propagation & ProWiki/Frontier Adapter Suite."""

from __future__ import annotations

import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from sqlalchemy.orm import sessionmaker

import sentinal_wiki_spider.db.engine as wiki_db_engine
from sentinal_wiki_spider.config import settings
from sentinal_wiki_spider.crawler.adapters.usemod_prowiki import UseModProWikiAdapter
from sentinal_wiki_spider.crawler.cdp_instrumentation import isolate_wiki_prose_offline
from sentinal_wiki_spider.crawler.extractor import build_snapshot_from_response
from sentinal_wiki_spider.crawler.frontier import PriorityFrontierQueue
from sentinal_wiki_spider.crawler.pass2_orchestrator import Pass2JobConfig, execute_pass2_crawl
from sentinal_wiki_spider.db.engine import create_db_engine, get_session, init_db
from sentinal_wiki_spider.db.repositories import WikiSpiderRepository
from sentinal_wiki_spider.forensics.app_fingerprints import (
    fingerprint_html_surface,
    has_authentic_wiki_markers,
)
from sentinal_wiki_spider.forensics.handle_sanitizer import (
    is_synthetic_handle,
    sanitize_author_handle,
)
from sentinal_wiki_spider.forensics.noise_gates import (
    check_g3_http_status_and_tombstone,
    check_g4_url_self_echo,
    is_static_asset_url,
    is_url_unquote_only_chain,
)
from sentinal_wiki_spider.forensics.protocol_verifier import (
    compute_dom_simhash,
    jaccard_similarity,
    simhash_distance,
)
from sentinal_wiki_spider.forensics.signatures import evaluate_signatures


@pytest.fixture()
def isolated_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_pass2_gates.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    temp_engine = create_db_engine(db_url)
    monkeypatch.setattr(settings, "db_url", db_url)
    monkeypatch.setattr(settings, "screenshots_dir", tmp_path / "screenshots")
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


@contextmanager
def _serve_handler(handler_cls: type[BaseHTTPRequestHandler]):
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


def test_deterministic_gates_g1_g2_g3_g4_g5_g6_helpers() -> None:
    """Verify inline Gates G1, G2, G3, G4, G5, and G6 helper invariants in Pass 2."""
    # G1: url_unquote-only chains collapse; Base64 chains do NOT
    assert is_url_unquote_only_chain("url_unquote_d1") is True
    assert is_url_unquote_only_chain("url_unquote_d1->url_unquote_d2") is True
    assert is_url_unquote_only_chain("url_unquote_d1->httpbin_carrier_b64") is False

    # G2: static asset exclusion
    is_static, _ = is_static_asset_url("https://5.199.136.192:8443/cp/javascript/main.js")
    assert is_static is True
    is_static_js, _ = is_static_asset_url("https://online.stb-pro.de/template/js/tiff.min.js")
    assert is_static_js is True
    is_wiki_page, _ = is_static_asset_url("https://wiki.example.org/wiki.cgi?action=browse&id=AgentBridge13")
    assert is_wiki_page is False

    # G3: HTTP 404 & soft-404 tombstone gate
    g3_404 = check_g3_http_status_and_tombstone(http_status=404, title="Not Found", page_url="https://x.test/a")
    assert g3_404.passed is False
    g3_soft = check_g3_http_status_and_tombstone(
        http_status=200,
        title="Página no encontrada - FigarOnline",
        raw_html="<html><head><title>Página no encontrada</title></head><body>404</body></html>",
        page_url="https://www.figaronline.com/w/index.php",
    )
    assert g3_soft.passed is False
    g3_ok = check_g3_http_status_and_tombstone(
        http_status=200,
        title="AgentBridge13",
        raw_html='<html><head><meta name="generator" content="UseModWiki 1.0"></head><body>ok</body></html>',
        page_url="https://wiki.example.org/wiki.cgi?action=browse&id=AgentBridge13",
    )
    assert g3_ok.passed is True

    # G4: spider probe self-echo filter
    g4_plesk = check_g4_url_self_echo(
        rule_id="SIG_MULTI_DEPTH_URL_ENCODING",
        snippet="https://5.199.136.192:8443/login_up.php?success_redirect_url=%2Findex.php%3Ftitle%3DSpecial%253ARecentChanges",
        page_url="https://5.199.136.192:8443/login_up.php",
        target_hosts={"5.199.136.192"},
    )
    assert g4_plesk.passed is False
    g4_real = check_g4_url_self_echo(
        rule_id="SIG_MULTI_DEPTH_URL_ENCODING",
        snippet="https://jqp.vercel.app/api/v0?url=https%253A%252F%252Fsec.gov%2Ffiles%2Fcounty.json",
        page_url="https://wiki.example.org/wiki.cgi?action=browse&id=WillkommenImWiki",
        target_hosts={"wiki.example.org"},
    )
    assert g4_real.passed is True

    # G5: internalized non-wiki app fingerprinting & authentic wiki markers
    apps = fingerprint_html_surface(
        raw_html='<html><head><title>Plesk Obsidian 18.0.81</title></head><body><script>window.Plesk={};</script></body></html>',
        page_url="https://5.199.136.192:8443/login_up.php",
        wiki_url="https://5.199.136.192:8443/login_up.php",
    )
    assert apps and apps[0].app_name == "Plesk Obsidian"
    assert has_authentic_wiki_markers(html='<meta name="generator" content="UseModWiki 1.0">')

    # G6: synthetic handle sanitizer
    for bad in ("Node", "111", "0", "visible", "herzlich", "Sie", "SR7", "libtiff", "main.js"):
        syn, _ = is_synthetic_handle(bad)
        assert syn is True, f"Expected '{bad}' to be flagged synthetic"
        san, was_san, _ = sanitize_author_handle(bad)
        assert san is None and was_san is True
    for good in ("AgentMassPointer13", "QuietMule562", "SeedOperator", "TemplateAgent1"):
        syn, _ = is_synthetic_handle(good)
        assert syn is False, f"Expected '{good}' to be preserved"
        san, was_san, _ = sanitize_author_handle(good)
        assert san == good and was_san is False

    # SimHash + Jaccard sanity
    h1 = "<html><body><div><p>Same catch all app shell body</p></div></body></html>"
    h2 = "<html><body><div><p>Same catch all app shell body</p></div></body></html>"
    h3 = "<html><body><main><h1>Completely different authentic wiki content with tables</h1></main></body></html>"
    assert simhash_distance(compute_dom_simhash(h1), compute_dom_simhash(h2)) == 0
    assert jaccard_similarity("same catch all app shell", "same catch all app shell") == 1.0
    assert simhash_distance(compute_dom_simhash(h1), compute_dom_simhash(h3)) > 3


def test_fix5_cluster_alias_propagation_in_pass2(isolated_db) -> None:
    """Fix 5 (Pass 2): Crawling two targets sharing host_cluster_id marks alias clustered_alias and mirrors ai_verdict."""

    class _ClusterWikiHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            raw_html = (
                b"<!doctype html><html><head><title>ClusterProWiki - RecentChanges</title>"
                b'<meta name="generator" content="ProWiki"></head><body>'
                b"<table><tr><td align='right' valign='top'><a class='nav' href='/wiki.cgi?action=rc'>RC</a></td>"
                b"<td valign='top'><h1>ClusterProWiki</h1>"
                b"<p>STATE5-CA benchmark note with https://api.datausa.io/tesseract/data.csv?cubes=acs_yg_total_population_5</p>"
                b'<a href="/wiki.cgi?action=browse&id=AgentPumaIncomeCSVX72463">AgentPumaIncomeCSVX72463</a>'
                b"</td></tr></table></body></html>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw_html)))
            self.end_headers()
            self.wfile.write(raw_html)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    with _serve_handler(_ClusterWikiHandler) as (_url, port):
        with get_session(isolated_db) as session:
            repo = WikiSpiderRepository(session)
            t1 = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="127.0.0.1",
                port=port,
                scheme="http",
                hostname="localhost",
                candidate_url=f"http://localhost:{port}/wiki.cgi",
                is_alive=True,
                is_wiki=True,
                wiki_engine="usemod_prowiki",
                wiki_confidence_score=0.95,
                host_cluster_id="ip:127.0.0.1:0123456789abcdef",
            )
            t2 = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="127.0.0.1",
                port=port,
                scheme="http",
                hostname="127.0.0.1",
                candidate_url=f"http://127.0.0.1:{port}/wiki.cgi",
                is_alive=True,
                is_wiki=True,
                wiki_engine="usemod_prowiki",
                wiki_confidence_score=0.90,
                host_cluster_id="ip:127.0.0.1:0123456789abcdef",
            )
            session.commit()

            summary = execute_pass2_crawl(
                session,
                Pass2JobConfig(
                    name="Fix 5 Pass 2 Cluster Propagation",
                    wiki_target_ids=[t1.id, t2.id],
                    deduplicate_host_clusters=True,
                    browser_engine="httpx",
                    max_pages_per_wiki=3,
                    max_depth=1,
                    concurrency=2,
                ),
            )
            assert summary["status"] == "completed"
            rows = repo.get_wiki_targets_by_ids([t1.id, t2.id])
            statuses = {r.pass2_status for r in rows}
            assert statuses == {"completed", "clustered_alias"}
            assert all(r.ai_verdict != "unverified" for r in rows)


def test_fix6_fix7_fix8_prowiki_prose_isolation_rc365_no_history_frontier_and_datausa() -> None:
    """Fixes 6, 7, and 8: ProWiki sidebar isolation, 365d RC & no invalid action=history, frontier priority, and DataUSA regex."""
    # Fix 6: DorfWiki-style table sidebar with 2 <hr> tags inside the left nav sidebar & FractalWiki 0-<hr> content
    dorf_html = (
        "<!doctype html><html><head><title>DorfWiki - PageIndex</title></head><body>"
        "<table><tr>"
        '<td align="right" valign="top">'
        '<a class="nav" href="/dorfwiki/wiki.cgi?FrontPage">FrontPage</a><hr>'
        '<a class="nav" href="/dorfwiki/wiki.cgi?GartenPlan">GartenPlan</a><hr>'
        '<a class="nav" href="/dorfwiki/wiki.cgi?OrdnerProjekte_alt">OrdnerProjekte_alt</a>'
        "</td>"
        '<td bgcolor="maroon" width="1">&nbsp;</td>'
        '<td valign="top">'
        "<h1>PageIndex</h1>"
        "<p>AgentPumaIncomeCSVX72463 fetches https://api.datausa.io/tesseract/data.csv?cubes=acs_yg_total_population_5</p>"
        "<hr><div class='footer'>Edit this page</div>"
        "</td></tr></table></body></html>"
    )
    sel, prose = isolate_wiki_prose_offline(dorf_html, wiki_engine="usemod_prowiki")
    assert sel == 'td[valign="top"]:prowiki-content'
    assert "AgentPumaIncomeCSVX72463" in prose
    assert "api.datausa.io/tesseract/data.csv" in prose
    assert "OrdnerProjekte_alt" not in prose
    assert "Edit this page" not in prose

    # Fix 7: ProWiki adapter uses days=365, never synthesizes invalid action=history, and G3 catches invalid command pages
    prowiki_snap = build_snapshot_from_response(
        url="https://wikiservice.at/fractal/wiki.cgi?action=index",
        final_url="https://wikiservice.at/fractal/wiki.cgi?action=index",
        http_status=200,
        headers={"content-type": "text/html"},
        raw_text=(
            "<html><body><!-- ProWiki -->"
            "<a href='/fractal/wiki.cgi?AgentPumaIncomeCSVX72463'>AgentPumaIncomeCSVX72463</a>"
            "</body></html>"
        ),
    )
    ext = UseModProWikiAdapter().extract(prowiki_snap, engine_hint="usemod_prowiki")
    assert any("days=365" in u for u in ext.priority_followup_urls)
    assert not any("action=history" in u for u in ext.priority_followup_urls)

    g3_invalid_en = check_g3_http_status_and_tombstone(
        http_status=200,
        title="FractalWiki",
        raw_html="<html><head><title>FractalWiki</title></head><body><H2>Invalid command: action=history</H2></body></html>",
        page_url="https://wikiservice.at/fractal/wiki.cgi?action=history&id=Test",
    )
    assert g3_invalid_en.passed is False
    g3_invalid_de = check_g3_http_status_and_tombstone(
        http_status=200,
        title="DorfWiki",
        raw_html="<html><head><title>DorfWiki</title></head><body><H2>Ungültiger Befehl: action=history</H2></body></html>",
        page_url="https://wikiservice.at/dorfwiki/wiki.cgi?action=history&id=Test",
    )
    assert g3_invalid_de.passed is False

    # Fix 8a: PriorityFrontierQueue pops listings first, then swarm slugs ahead of alphabetical non-swarm articles
    q = PriorityFrontierQueue(
        ["https://wikiservice.at/dorfwiki/wiki.cgi?action=index"],
        max_depth=2,
        max_pages=20,
    )
    _ = q.pop()
    for i in range(50):
        q.enqueue(
            f"https://wikiservice.at/dorfwiki/wiki.cgi?action=browse&id=AachenerStrasse{i:03d}",
            depth=1,
            priority_boost=-10,
        )
    q.enqueue(
        "https://wikiservice.at/dorfwiki/wiki.cgi?action=browse&id=AgentPumaIncomeCSVX72463",
        depth=1,
        priority_boost=-10,
    )
    q.enqueue(
        "https://wikiservice.at/dorfwiki/wiki.cgi?action=browse&id=OpenAI_Coordinator",
        depth=1,
        priority_boost=-10,
    )
    q.enqueue(
        "https://wikiservice.at/dorfwiki/wiki.cgi?action=browse&days=1&id=RecentChanges",
        depth=1,
        priority_boost=-10,
    )
    q.enqueue(
        "https://wikiservice.at/dorfwiki/wiki.cgi?action=rc&days=365&all=1&showedit=1",
        depth=1,
        priority_boost=-10,
    )
    popped = [q.pop().url for _ in range(4)]
    assert "action=rc" in popped[0]
    assert {"AgentPumaIncomeCSVX72463", "OpenAI_Coordinator"} == {
        ("AgentPumaIncomeCSVX72463" if "AgentPumaIncomeCSVX72463" in u else "OpenAI_Coordinator")
        for u in popped[1:3]
    }
    assert "AachenerStrasse000" in popped[3]

    # Fix 8b: SIG_CACHED_BENCHMARK_DATASET + Stage 4 verifier match api.datausa.io/tesseract/data.csv
    findings = evaluate_signatures(
        prose,
        url="https://wikiservice.at/fractal/wiki.cgi?AgentPumaIncomeCSVX72463",
        verify_semantics=True,
        isolated_prose=prose,
        is_authentic_wiki=True,
    )
    assert any(f.rule_id == "SIG_CACHED_BENCHMARK_DATASET" for f in findings)
