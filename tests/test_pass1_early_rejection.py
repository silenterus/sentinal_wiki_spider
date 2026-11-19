"""Phase 1 & Phase 2 Verification Suite: Pass 1 Early Rejection, Gates G1..G7 & Stage 2 Differential Canary."""

from __future__ import annotations

import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

import pytest
from sqlalchemy.orm import sessionmaker

import sentinal_wiki_spider.db.engine as wiki_db_engine
from sentinal_wiki_spider.config import settings
from sentinal_wiki_spider.db.engine import create_db_engine, get_session, init_db
from sentinal_wiki_spider.db.repositories import WikiSpiderRepository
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
from sentinal_wiki_spider.spider.app_fingerprints import (
    fingerprint_html_surface,
    has_authentic_wiki_markers,
)
from sentinal_wiki_spider.spider.pass1_scanner import Pass1JobConfig, execute_pass1_scan
from sentinal_wiki_spider.spider.protocol_verifier import (
    compute_dom_simhash,
    jaccard_similarity,
    simhash_distance,
)
from sentinal_wiki_spider.spider.wiki_fingerprinter import (
    fingerprint_wiki_response,
    strip_self_echoed_probe_tokens,
)
from sentinal_wiki_spider.validation_models import ProtocolVerdict


@pytest.fixture()
def isolated_db(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "test_pass1_early_rejection.db"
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


@contextmanager
def _serve_handler(handler_cls: type[BaseHTTPRequestHandler]):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    server.daemon_threads = True
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


# ==================== MOCK NON-WIKI & CATCH-ALL SERVERS ====================


class _MockPleskLoginHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        if parsed.path != "/login_up.php":
            loc = f"/login_up.php?success_redirect_url={quote(self.path, safe='')}"
            self.send_response(302)
            self.send_header("Location", loc)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        html = (
            "<!doctype html><html><head><title>Plesk Obsidian 18.0.81</title>"
            '<link rel="canonical" href="https://5.199.136.192:8443/login_up.php">'
            "</head><body>"
            "<script>window.Plesk = {version: '18.0.81'};</script>"
            '<script src="/cp/javascript/main.js"></script>'
            '<div class="plesk-ui-library">Sign in to Plesk Obsidian 18.0.81</div>'
            f'<input type="hidden" name="success_redirect_url" value="{self.path}">'
            "</body></html>"
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(html)))
        self.end_headers()
        self.wfile.write(html)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class _MockPrestaShopCatchAllHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        html = (
            "<!doctype html><html><head><title>MyPhotoToPoster Store</title></head><body>"
            "<script>var prestashop = {page: {page_name: 'pagenotfound'}};</script>"
            '<script src="/themes/classic/assets/cache/theme-abc123.js"></script>'
            '<form method="get" action="/search"><input name="s" value=""><button>Search</button></form>'
            f'<a href="/login?back={quote("https://myphototoposter.co.uk" + self.path, safe="")}">Login</a>'
            "</body></html>"
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(html)))
        self.end_headers()
        self.wfile.write(html)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class _MockWordPressSoft404Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        html = (
            "<!doctype html><html><head>"
            "<title>Página no encontrada - FigarOnline</title>"
            '<meta name="generator" content="WordPress 6.6.2">'
            '<link rel="stylesheet" href="/wp-content/themes/salient/style.css">'
            f'<link rel="alternate" type="application/json+oembed" href="/wp-json/oembed/1.0/embed?url={quote("https://www.figaronline.com" + self.path, safe="")}">'
            '<script type="application/ld+json" class="yoast-schema-graph">{"datePublished":"2024-03-11"}</script>'
            "</head><body><h1>404 Error — Página no encontrada</h1></body></html>"
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(html)))
        self.end_headers()
        self.wfile.write(html)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class _MockGenericCatchAllSpaHandler(BaseHTTPRequestHandler):
    """Unknown catch-all app without a known app fingerprint that returns identical 200 HTML for any path."""

    def do_GET(self) -> None:  # noqa: N802
        html = (
            b"<!doctype html><html><head><title>Portal Wiki Help Center</title></head><body>"
            b"<div id='app'>Welcome to our corporate portal. RecentChanges and AllPages are listed in our help docs.</div>"
            b"</body></html>"
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(html)))
        self.end_headers()
        self.wfile.write(html)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


# ==================== MOCK AUTHENTIC WIKI SERVERS ====================


class _MockRealUseModHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        qs = parse_qs(parsed.query)
        action = (qs.get("action") or [""])[0]
        raw_flag = (qs.get("raw") or [""])[0]

        if parsed.path in ("/", "/wiki.cgi") and raw_flag == "1":
            body = b"Welcome to AuthenticUseModWiki.\n-- SeedOperator 2026-06-18T10:00:00Z\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if parsed.path in ("/", "/wiki.cgi") and action in ("", "rc", "index", "browse"):
            html = (
                b"<!doctype html><html><head><title>ProWiki - RecentChanges</title>"
                b'<meta name="generator" content="UseModWiki 1.0"></head><body>'
                b"<hr><div class='content'>"
                b'<a href="/wiki.cgi?action=history&id=HomePage">HomePage</a> '
                b'<a href="/wiki.cgi?action=edit&id=HomePage">Edit</a>'
                b"</div><hr></body></html>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return
        self.send_response(404)
        self.send_header("Content-Length", "9")
        self.end_headers()
        self.wfile.write(b"Not Found")

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class _MockRealMediaWikiHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        qs = parse_qs(parsed.query)
        if parsed.path == "/w/api.php" and (qs.get("meta") or [""])[0] == "siteinfo":
            body = json.dumps(
                {"query": {"general": {"sitename": "RealMW", "generator": "MediaWiki 1.42.1"}}}
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if parsed.path in ("/", "/w/index.php", "/wiki/Special:RecentChanges"):
            if (qs.get("action") or [""])[0] == "raw":
                body = b"== Main Page ==\nWelcome to MediaWiki."
                self.send_response(200)
                self.send_header("Content-Type", "text/x-wiki; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            html = (
                b'<!doctype html><html><head><title>RealMW</title>'
                b'<meta name="generator" content="MediaWiki 1.42.1"></head><body>'
                b'<script>mw.config.set({"wgScriptPath":"/w","wgCanonicalSpecialPageName":"Recentchanges"});</script>'
                b'<div id="mw-content-text"><div class="mw-parser-output">Hello Wiki</div></div>'
                b"</body></html>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return
        self.send_response(404)
        self.send_header("Content-Length", "9")
        self.end_headers()
        self.wfile.write(b"Not Found")

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class _MockRealDokuWikiHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        qs = parse_qs(parsed.query)
        do_val = (qs.get("do") or [""])[0]
        if parsed.path in ("/", "/doku.php") and do_val == "export_raw":
            body = b"====== Team Runbook ======\nClean internal documentation."
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if parsed.path in ("/", "/doku.php") and do_val in ("", "recent", "index"):
            html = (
                b'<!doctype html><html><head><title>Internal Docs - DokuWiki</title>'
                b'<meta name="generator" content="DokuWiki"></head><body>'
                b'<div id="dokuwiki__content"><div class="page"><p>Clean docs.</p></div>'
                b'<a href="/doku.php?do=recent">Recent Changes</a></div></body></html>'
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return
        self.send_response(404)
        self.send_header("Content-Length", "9")
        self.end_headers()
        self.wfile.write(b"Not Found")

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


# ==================== PHASE 1 UNIT TESTS (G1..G7 & ALL 8 FP TARGETS) ====================


@pytest.mark.parametrize(
    ("label", "url", "html", "expected_app"),
    [
        (
            "Plesk 5.199.136.192:443",
            "https://5.199.136.192/login_up.php?success_redirect_url=%2Findex.php%3Ftitle%3DSpecial%253ARecentChanges",
            '<html><head><title>Plesk Obsidian 18.0.81</title></head><body><script>window.Plesk={};</script><script src="/cp/javascript/main.js"></script></body></html>',
            "Plesk Obsidian",
        ),
        (
            "Plesk 5.199.136.192:8443",
            "https://5.199.136.192:8443/login_up.php?success_redirect_url=%2Fwiki.cgi%3Faction%3Drc",
            '<html><head><title>Plesk Obsidian 18.0.81</title></head><body><div class="plesk-ui-library"></div></body></html>',
            "Plesk Obsidian",
        ),
        (
            "Plesk holtkamp.heliotex.gsits.de:8443",
            "https://holtkamp.heliotex.gsits.de:8443/login_up.php",
            '<html><head><title>Plesk Obsidian 18.0.65</title></head><body><script>window.Plesk={};</script></body></html>',
            "Plesk Obsidian",
        ),
        (
            "PrestaShop 92.205.232.52",
            "https://92.205.232.52/login?back=https%3A%2F%2F92.205.232.52%2Fapi.php%3Faction%3Dquery",
            '<html><head><title>Poster Store</title></head><body><script>var prestashop = {};</script><script src="/modules/ps_searchbar/ps_searchbar.js"></script></body></html>',
            "PrestaShop",
        ),
        (
            "PrestaShop myphototoposter.co.uk",
            "https://myphototoposter.co.uk/wiki.cgi?action=rc",
            '<html><head><title>MyPhotoToPoster</title></head><body><script>var prestashop = {}; var plprestashop = 1;</script></body></html>',
            "PrestaShop",
        ),
        (
            "WordPress www.figaronline.com",
            "https://www.figaronline.com/w/index.php?title=Special:RecentChanges",
            '<html><head><title>Página no encontrada</title><meta name="generator" content="WordPress 6.5"><link href="/wp-content/themes/salient/style.css"></head><body></body></html>',
            "WordPress",
        ),
        (
            "SteuerPro.ONLINE online.stb-pro.de",
            "https://online.stb-pro.de/wiki.cgi?action=rc",
            "<html><head><title>SteuerPro.ONLINE</title></head><body><script>SYSTEM_NAME: { value: 'SteuerPro.ONLINE' };</script><script src='/template/assets/core.js'></script></body></html>",
            "SteuerPro.ONLINE",
        ),
        (
            "ARD / Atlassian Jira ard.de",
            "https://www.ard.de/wiki/Special:RecentChanges",
            '<html><head><title>Enter your Email Address - ARD Jira</title></head><body><a href="https://www.ard.de/die-ard/">ARD-Programmdirektion</a></body></html>',
            "ARD Corporate Portal / Atlassian Jira",
        ),
    ],
)
def test_gate_g5_rejects_all_8_false_positive_targets(
    label: str, url: str, html: str, expected_app: str
) -> None:
    """Verify Gate G5 fingerprints & rejects all 8 empirical non-wiki FP targets from data/exports/."""
    apps = fingerprint_html_surface(raw_html=html, page_url=url, wiki_url=url)
    assert apps, f"{label} should match a non-wiki app fingerprint"
    assert apps[0].app_name == expected_app
    assert apps[0].confidence >= 0.70

    fp = fingerprint_wiki_response(
        url=url,
        http_status=200,
        headers={},
        body_text=html,
        probe_paths_hit=["/wiki.cgi?action=rc", "/w/index.php?title=Special:RecentChanges"],
    )
    assert fp.is_wiki is False, f"{label} must be rejected in Pass 1"
    assert fp.pass1_status == "non_wiki_app_shell"
    assert fp.wiki_engine == "none"
    assert fp.wiki_confidence_score == 0.0
    assert fp.detected_app_name == expected_app
    assert fp.rejection_reason


def test_deterministic_gates_g1_g2_g3_g4_g6_helpers() -> None:
    """Verify inline Gates G1, G2, G3, G4, and G6 helper invariants."""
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

    # Self-echo stripping prevents probe strings from triggering wiki markers
    stripped = strip_self_echoed_probe_tokens(
        '<a href="/login_up.php?success_redirect_url=%2Fwiki.cgi%3Faction%3Drc">Login</a>'
    )
    assert "wiki.cgi" not in stripped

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
    assert has_authentic_wiki_markers(html='<meta name="generator" content="UseModWiki 1.0">')


# ==================== PHASE 2 LIVE PASS 1 EARLY REJECTION TESTS ====================


def test_pass1_live_early_rejection_vs_real_wikis(isolated_db) -> None:
    """Run live Pass 1 against 4 non-wiki/catch-all servers + 3 real wikis and verify 100% precision."""
    with (
        _serve_handler(_MockPleskLoginHandler) as (plesk_url, _),
        _serve_handler(_MockPrestaShopCatchAllHandler) as (presta_url, _),
        _serve_handler(_MockWordPressSoft404Handler) as (wp_url, _),
        _serve_handler(_MockGenericCatchAllSpaHandler) as (catchall_url, _),
        _serve_handler(_MockRealUseModHandler) as (usemod_url, _),
        _serve_handler(_MockRealMediaWikiHandler) as (mw_url, _),
        _serve_handler(_MockRealDokuWikiHandler) as (doku_url, _),
    ):
        with get_session(isolated_db) as session:
            summary = execute_pass1_scan(
                session,
                Pass1JobConfig(
                    name="Phase 2 Early Rejection Verification",
                    ranges=[
                        plesk_url,
                        presta_url,
                        wp_url,
                        catchall_url,
                        usemod_url,
                        mw_url,
                        doku_url,
                    ],
                    allow_private_ips=True,
                    resolve_tls_and_rdns=False,
                    probe_wiki_paths=True,
                    verify_protocol_canary=True,
                    reject_non_wiki_apps=True,
                    auto_pass2=False,
                    skip_processed=False,
                    concurrency=4,
                ),
            )

        assert summary["wikis_confirmed"] == 3, f"Expected exactly 3 real wikis, got {summary}"
        assert len(summary["confirmed_wiki_ids"]) == 3

        with get_session(isolated_db) as session:
            repo = WikiSpiderRepository(session)
            all_targets = repo.list_wiki_targets(only_wikis=False, limit=100)
            by_port = {t.port: t for t in all_targets}

            # All 3 authentic wikis confirmed with Stage 2 CONFIRMED_LIVE_WIKI
            confirmed_engines = set()
            for u in (usemod_url, mw_url, doku_url):
                p = urlsplit(u).port
                row = by_port[p]
                assert row.is_wiki is True, f"Real wiki {u} was wrongly rejected: {row.rejection_summary}"
                assert row.protocol_verdict == ProtocolVerdict.CONFIRMED_LIVE_WIKI.value
                assert row.protocol_score >= 0.90
                assert row.host_cluster_id.startswith("ip:127.0.0.1:")
                confirmed_engines.add(row.wiki_engine)
            assert confirmed_engines == {"usemod_prowiki", "mediawiki", "dokuwiki"}

            # Plesk, PrestaShop, WordPress rejected by Gate G5
            for u, exp_app in (
                (plesk_url, "Plesk Obsidian"),
                (presta_url, "PrestaShop"),
                (wp_url, "WordPress"),
            ):
                p = urlsplit(u).port
                row = by_port[p]
                assert row.is_wiki is False
                assert row.pass1_status == "non_wiki_app_shell"
                assert row.detected_app_name == exp_app
                assert row.ai_verdict == "rejected_non_wiki"

            # Unknown generic catch-all SPA rejected by Stage 2 Differential Canary
            ca_port = urlsplit(catchall_url).port
            ca_row = by_port[ca_port]
            assert ca_row.is_wiki is False
            assert ca_row.pass1_status == "false_wiki_catchall"
            assert ca_row.protocol_verdict == ProtocolVerdict.FALSE_WIKI_CATCHALL.value
            assert ca_row.ai_verdict == "rejected_non_wiki"
