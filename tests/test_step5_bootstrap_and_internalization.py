"""Step 5 verification tests: Pass 2 package bootstrap, slimmed config, assets & internalized modules."""

from __future__ import annotations

import ast
import importlib.metadata
import json
import re
from pathlib import Path

import httpx
import pytest

from sentinal_wiki_spider.config import Settings, settings
from sentinal_wiki_spider.crawler.frontier import (
    canonicalize_url,
    classify_access_restriction,
    ip_to_cidr_subnet,
)
from sentinal_wiki_spider.forensics.app_fingerprints import (
    fingerprint_html_surface,
    fingerprint_target,
    has_authentic_wiki_markers,
)
from sentinal_wiki_spider.forensics.protocol_verifier import (
    AsyncWikiProtocolVerifier,
    compute_dom_simhash,
    jaccard_similarity,
    simhash_distance,
)
from sentinal_wiki_spider.validation_models import (
    NormalizedPage,
    NormalizedRevision,
    NormalizedTarget,
    ProtocolVerdict,
)

PASS2_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PASS2_ROOT / "src" / "sentinal_wiki_spider"


def test_pass2_directory_hygiene_assets_and_zero_spider_subpackage() -> None:
    """Pass 2 must have no spider/ subpackage, active presets/, 39 SIG_*.md docs, sources/, and create_sources.bat."""
    assert not (SRC_ROOT / "spider").exists(), "Pass 2 must not contain src/sentinal_wiki_spider/spider/"
    assert (PASS2_ROOT / "presets").is_dir(), "Pass 2 must contain presets/"

    sigs_dir = PASS2_ROOT / "docs" / "sigs"
    assert sigs_dir.is_dir()
    sig_files = sorted(sigs_dir.glob("SIG_*.md"))
    assert len(sig_files) == 39, f"Expected 39 SIG_*.md files, found {len(sig_files)}"
    assert (sigs_dir / "README.md").is_file()
    assert (PASS2_ROOT / "create_sources.bat").is_file()
    assert (PASS2_ROOT / "sources").is_dir()
    assert len(list((PASS2_ROOT / "sources").rglob("*"))) > 100


def test_zero_references_to_sentinal_wiki_spider_spider_or_pass1_package() -> None:
    """No Python file in Pass 2 src/ may import or reference `sentinal_wiki_spider.spider` or `sentinal_wiki_crawler`."""
    py_files = sorted(SRC_ROOT.rglob("*.py"))
    assert len(py_files) >= 10

    ref_re = re.compile(r"sentinal_wiki_spider\.spider\b")
    violations: list[str] = []

    for py_file in py_files:
        text = py_file.read_text(encoding="utf-8")
        if ref_re.search(text):
            violations.append(f"{py_file.name}: string match for sentinal_wiki_spider.spider")
        tree = ast.parse(text, filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith(("sentinal_wiki_spider.spider", "sentinal_wiki_crawler")):
                        violations.append(f"{py_file.name}:{node.lineno} imports {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module.startswith(("sentinal_wiki_spider.spider", "sentinal_wiki_crawler")):
                    violations.append(f"{py_file.name}:{node.lineno} imports from {node.module}")

    assert not violations, f"Forbidden spider/Pass 1 references found: {violations}"


def test_pass2_dependencies_installed() -> None:
    """Pass 2 environment must include Selenium, webdriver-manager, jsbeautifier, FastAPI, SQLAlchemy, selectolax."""
    for pkg in ("selenium", "webdriver-manager", "jsbeautifier", "fastapi", "sqlalchemy", "selectolax"):
        dist = importlib.metadata.version(pkg)
        assert dist, f"Missing expected Pass 2 dependency: {pkg}"


def test_pass2_config_defaults_removed_pass1_fields_and_path_derivation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify Pass 2 Settings defaults, env overrides, removed Pass 1 fields, derived paths, and sqlite_path."""
    assert settings.port == 8766
    assert settings.host == "127.0.0.1"
    assert settings.pass1_api_url == "http://127.0.0.1:8765"
    assert settings.pass2_browser_engine == "selenium"

    removed_pass1_fields = (
        "pass1_concurrency",
        "pass1_connect_timeout_sec",
        "pass1_read_timeout_sec",
        "pass1_default_ports",
        "pass1_max_hosts",
        "pass1_skip_processed",
        "pass1_nat_safe_mode",
        "pass1_safe_syn_limit",
        "pass1_safe_syn_rate_per_sec",
        "allow_private_ips",
        "probe_wiki_paths",
        "resolve_tls_and_rdns",
        "pass1_reject_non_wiki_apps",
        "pass1_verify_protocol_canary",
    )
    for field_name in removed_pass1_fields:
        assert not hasattr(settings, field_name), f"Pass 1-only setting leaked into Pass 2 Settings: {field_name}"

    # Overriding repo_root derives all child paths and db_url
    custom_root = tmp_path / "custom_spider_root"
    s_root = Settings(repo_root=custom_root)
    assert s_root.data_dir == custom_root / "data"
    assert s_root.exports_dir == custom_root / "data" / "exports"
    assert s_root.screenshots_dir == custom_root / "data" / "screenshots"
    assert s_root.evidence_vault_dir == custom_root / "data" / "evidence_vault"
    assert s_root.presets_dir == custom_root / "presets"
    assert s_root.sources_dir == custom_root / "sources"
    assert s_root.sigs_dir == custom_root / "docs" / "sigs"
    assert s_root.sqlite_path == (custom_root / "data" / "sentinal_wiki_spider.db")

    # Overriding data_dir derives data child paths & db_url without clobbering explicit overrides
    custom_data = tmp_path / "custom_data"
    custom_vault = tmp_path / "explicit_vault"
    s_data = Settings(data_dir=custom_data, evidence_vault_dir=custom_vault)
    assert s_data.exports_dir == custom_data / "exports"
    assert s_data.screenshots_dir == custom_data / "screenshots"
    assert s_data.evidence_vault_dir == custom_vault
    assert s_data.sqlite_path == custom_data / "sentinal_wiki_spider.db"

    # sqlite_path URI-memory & non-sqlite handling
    for mem_url in (
        "sqlite:///:memory:",
        "sqlite:///file::memory:?cache=shared",
        "sqlite:///file:memdb1?mode=memory&cache=shared",
        "postgresql+psycopg://user:pass@localhost/db",
    ):
        assert Settings(db_url=mem_url).sqlite_path is None

    # WIKI_SPIDER_ env override & unprefixed PORT/HOST isolation
    monkeypatch.setenv("PORT", "1234")
    monkeypatch.setenv("HOST", "0.0.0.0")
    monkeypatch.setenv("WIKI_SPIDER_PORT", "9876")
    monkeypatch.setenv("WIKI_SPIDER_PASS1_API_URL", "http://10.0.0.5:8765")
    env_data_dir = tmp_path / "env_data_dir"
    monkeypatch.setenv("WIKI_SPIDER_DATA_DIR", str(env_data_dir))
    s_env = Settings()
    assert s_env.port == 9876
    assert s_env.host == "127.0.0.1"
    assert s_env.pass1_api_url == "http://10.0.0.5:8765"
    assert s_env.data_dir == env_data_dir
    assert s_env.exports_dir == env_data_dir / "exports"
    assert s_env.screenshots_dir == env_data_dir / "screenshots"
    assert s_env.evidence_vault_dir == env_data_dir / "evidence_vault"
    assert s_env.sqlite_path == env_data_dir / "sentinal_wiki_spider.db"

    # Relative repo_root and relative db_url must resolve cleanly without path doubling
    monkeypatch.delenv("WIKI_SPIDER_DATA_DIR", raising=False)
    monkeypatch.chdir(tmp_path)
    s_rel_root = Settings(repo_root=Path("rel_ws"))
    assert s_rel_root.sqlite_path == (tmp_path / "rel_ws" / "data" / "sentinal_wiki_spider.db")
    s_rel_db = Settings(repo_root=tmp_path, db_url="sqlite:///data/custom.db")
    assert s_rel_db.sqlite_path == (tmp_path / "data" / "custom.db")


@pytest.mark.asyncio
async def test_internalized_app_fingerprints_protocol_verifier_and_frontier_helpers() -> None:
    """Verify internalized Gate G5, Stage 2 verifier instantiation/flow, ip_to_cidr_subnet, and canonicalize_url."""
    assert ip_to_cidr_subnet("178.105.23.42") == "178.105.23.0/24"
    assert ip_to_cidr_subnet("[2001:db8:abcd:0012::42]") == "2001:db8:abcd:12::/64"
    assert ip_to_cidr_subnet("not-an-ip") == ""

    assert canonicalize_url("HTTPS://Example.COM:443/wiki.cgi?b=2&a=1#frag") == "https://example.com/wiki.cgi?a=1&b=2"
    assert classify_access_restriction(403, "<html><title>Just a moment...</title></html>") == "bot_challenged"

    plesk_matches = fingerprint_html_surface(
        raw_html="<html><head><title>Plesk Obsidian</title></head><body>/login_up.php Plesk International GmbH</body></html>",
        page_title="Plesk Obsidian",
        page_url="https://panel.example.test/login_up.php",
        server_header="sw-cp-server",
    )
    assert plesk_matches and plesk_matches[0].confidence >= 0.70

    # Exercise fingerprint_target() on NormalizedTarget (non-wiki detection vs authentic wiki suppression)
    non_wiki_target = NormalizedTarget(
        target_slug="plesk_panel",
        wiki_url="https://panel.example.test/login_up.php",
        server_header="sw-cp-server",
        pages=[
            NormalizedPage(
                page_key="login_up",
                page_url="https://panel.example.test/login_up.php",
                page_title="Plesk Obsidian",
                revisions=[
                    NormalizedRevision(
                        revision_key="r1",
                        raw_html="<html><head><title>Plesk Obsidian</title></head><body>/login_up.php Plesk International GmbH</body></html>",
                    )
                ],
            )
        ],
    )
    nt_matches = fingerprint_target(non_wiki_target)
    assert nt_matches and nt_matches[0].confidence >= 0.70
    assert "plesk" in nt_matches[0].app_name.lower()

    auth_wiki_target = NormalizedTarget(
        target_slug="real_mw",
        wiki_url="https://wiki.example.test/wiki/Main_Page",
        pages=[
            NormalizedPage(
                page_key="main_page",
                page_url="https://wiki.example.test/wiki/Main_Page",
                page_title="Plesk Documentation Wiki",
                revisions=[
                    NormalizedRevision(
                        revision_key="r1",
                        raw_html='<meta name="generator" content="MediaWiki 1.42"><div id="mw-content-text">Plesk Obsidian guide</div>',
                    )
                ],
            )
        ],
    )
    aw_matches = fingerprint_target(auth_wiki_target)
    assert aw_matches == []  # Authentic wiki markers suppress non-wiki app shell false positives

    mw_markers = has_authentic_wiki_markers(
        html='<meta name="generator" content="MediaWiki 1.42"><div id="mw-content-text"></div>',
        url="https://wiki.example.test/wiki/Main_Page",
        title="Example Wiki",
    )
    assert "mediawiki_generator" in mw_markers

    h1 = compute_dom_simhash("<html><body><h1>Wiki</h1><p>hello world</p></body></html>")
    h2 = compute_dom_simhash("<html><body><h1>Wiki</h1><p>hello world</p></body></html>")
    assert simhash_distance(h1, h2) == 0
    assert jaccard_similarity("hello world wiki", "hello world wiki") == 1.0

    # Default instantiation of AsyncWikiProtocolVerifier() must succeed using Pass 2 settings only
    default_verifier = AsyncWikiProtocolVerifier()
    assert 0.0 < default_verifier.http_timeout_seconds <= float(settings.pass2_request_timeout_sec)

    # Active Stage 2 verification flow: CONFIRMED_LIVE_WIKI (MediaWiki + 404 canary)
    async def _mock_mw_get(url: str) -> httpx.Response:
        req = httpx.Request("GET", url)
        if "api.php" in url:
            body = json.dumps({"query": {"general": {"generator": "MediaWiki 1.42.1"}}})
            return httpx.Response(200, headers={"Content-Type": "application/json"}, text=body, request=req)
        if "Special:RecentChanges" in url or url.endswith("/wiki/Main_Page"):
            html = (
                '<html><head><title>Test Wiki</title><meta name="generator" content="MediaWiki 1.42.1"></head>'
                '<body><div id="mw-content-text">RecentChanges</div></body></html>'
            )
            return httpx.Response(200, headers={"Content-Type": "text/html"}, text=html, request=req)
        return httpx.Response(404, headers={"Content-Type": "text/html"}, text="<html><title>404 Not Found</title></html>", request=req)

    mw_verifier = AsyncWikiProtocolVerifier(get_fn=_mock_mw_get)
    mw_res = await mw_verifier.verify_endpoint(
        target_slug="mock_mw",
        wiki_url="https://wiki.example.test/wiki/Main_Page",
        reported_engine="mediawiki",
        recent_changes_url="https://wiki.example.test/w/index.php?title=Special:RecentChanges",
        api_endpoint_url="https://wiki.example.test/w/api.php",
    )
    assert mw_res.verdict == ProtocolVerdict.CONFIRMED_LIVE_WIKI
    assert mw_res.engine_handshake_passed is True

    # Active Stage 2 verification flow: FALSE_WIKI_CATCHALL (identical 200 HTML for entry & canary)
    async def _mock_catchall_get(url: str) -> httpx.Response:
        req = httpx.Request("GET", url)
        html = "<html><head><title>Portal</title></head><body><h1>Same Catchall SPA Page</h1><p>Always 200</p></body></html>"
        return httpx.Response(200, headers={"Content-Type": "text/html"}, text=html, request=req)

    ca_verifier = AsyncWikiProtocolVerifier(get_fn=_mock_catchall_get)
    ca_res = await ca_verifier.verify_endpoint(
        target_slug="mock_catchall",
        wiki_url="https://spa.example.test/",
        reported_engine="generic_wiki",
    )
    assert ca_res.verdict == ProtocolVerdict.FALSE_WIKI_CATCHALL
