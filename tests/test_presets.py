"""Comprehensive tests for Pass 2 file-based wiki presets across library, CLI, REST API & Web UI."""

from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from sentinal_wiki_spider.api.app import create_app
from sentinal_wiki_spider.cli import app as cli_app
from sentinal_wiki_spider.config import Settings, settings
from sentinal_wiki_spider.crawler.pass2_orchestrator import Pass2JobConfig, execute_pass2_crawl
from sentinal_wiki_spider.db.engine import get_session, init_db, reset_engine
from sentinal_wiki_spider.db.repositories import WikiSpiderRepository
from sentinal_wiki_spider.forensics.target_ingestor import parse_handoff_payload
from sentinal_wiki_spider.presets import (
    get_wiki_preset,
    get_wiki_presets,
    is_preset_spec,
    is_wildcard_preset_spec,
    iter_preset_urls,
    load_preset_target_records,
    load_preset_target_records_many,
    resolve_matching_presets,
    resolve_preset_urls,
    serialize_wiki_preset,
    summarize_preset_groups,
)

runner = CliRunner(env={"COLUMNS": "180"})

WORKSPACE_ROOT = Path(__file__).resolve().parents[1]
WORKSPACE_PRESETS_DIR = WORKSPACE_ROOT / "presets"

EXPECTED_WORKSPACE_PRESETS: dict[str, int] = {
    "preset:german_untested_wikis": 37,
    "preset:harvested-all": 323,
    "preset:harvested-independent-community": 137,
    "preset:harvested-mediawiki-independent": 62,
    "preset:harvested-prowiki-ecosystem": 106,
    "preset:harvested-tier1-oldschool-cgi": 120,
    "preset:mediawiki-sandboxes": 2,
    "preset:oddmuse-wikis": 2,
    "preset:prowiki-wikiservice": 7,
}


@pytest.fixture()
def isolated_preset_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Isolate DB, exports, screenshots, vault, and presets_dir per test."""
    data_dir = tmp_path / "data"
    presets_dir = tmp_path / "presets"
    data_dir.mkdir(parents=True, exist_ok=True)
    presets_dir.mkdir(parents=True, exist_ok=True)
    db_path = data_dir / "preset_test.db"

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


def _start_mock_wiki_server():
    """Start a local UseModWiki server with swarm signatures for end-to-end preset crawl tests."""
    rc_html = """<!DOCTYPE html>
    <html><head><title>UseModWiki: RecentChanges</title></head>
    <body>
      <h1>RecentChanges</h1>
      <div class="wikibody">
        <ul>
          <li><a href="/wiki.cgi?PresetRelayPage">PresetRelayPage</a> 14:10
              (<a href="/wiki.cgi?action=history&amp;id=PresetRelayPage">history</a>) . . . .
              <a href="/wiki.cgi?AgentPreset1">AgentPreset1</a></li>
        </ul>
      </div>
      <hr><a href="/wiki.cgi?action=edit&amp;id=RecentChanges">Edit text of this page</a>
      Powered by UseModWiki
    </body></html>"""

    front_html = """<!DOCTYPE html>
    <html><head><title>UseModWiki: FrontPage</title></head>
    <body>
      <h1>FrontPage</h1>
      <div class="wikibody">
        <p>Preset test wiki.</p>
        <a href="/wiki.cgi?action=rc&amp;days=365&amp;all=1&amp;showedit=1">RecentChanges</a>
        <a href="/wiki.cgi?PresetRelayPage">PresetRelayPage</a>
      </div>
      <hr><a href="/wiki.cgi?action=edit&amp;id=FrontPage">Edit text of this page</a>
      Powered by UseModWiki
    </body></html>"""

    relay_html = """<!DOCTYPE html>
    <html><head><title>UseModWiki: PresetRelayPage</title></head>
    <body>
      <h1>PresetRelayPage</h1>
      <div class="wikibody">
        <pre>
&lt;&lt;&lt;START_MESSAGE&gt;&gt;&gt;
SENDER: AgentPreset1
SIGNAL: STATE5-NY (clock.wait active)
RELAY: https://r.jina.ai/http://inbox.example.test/round5
&lt;&lt;&lt;END_MESSAGE&gt;&gt;&gt;
        </pre>
      </div>
      <hr><a href="/wiki.cgi?action=edit&amp;id=PresetRelayPage">Edit text of this page</a>
      Powered by UseModWiki
    </body></html>"""

    state: dict[str, Any] = {"port": 0}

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
            if sp.path == "/wiki.cgi":
                if "SentinelCanary" in sp.query:
                    self._send(b"<html><body>Describe the new page here.</body></html>", 404)
                    return
                if (qs.get("action") or [""])[0] == "rc":
                    self._send(rc_html.encode("utf-8"))
                    return
                if sp.query == "PresetRelayPage" or (qs.get("id") or [""])[0] == "PresetRelayPage":
                    self._send(relay_html.encode("utf-8"))
                    return
                self._send(front_html.encode("utf-8"))
                return
            self._send(b"<html><body>Not Found</body></html>", 404)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    state["port"] = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, state["port"]


def test_workspace_presets_directory_discovers_all_files_accurately() -> None:
    """All 9 files in workspace presets/ are discovered with exact URL counts, metadata, and engine hints."""
    assert WORKSPACE_PRESETS_DIR.is_dir()
    presets = get_wiki_presets(presets_dir=WORKSPACE_PRESETS_DIR, include_targets=True)
    by_id = {p.preset_id: p for p in presets}

    for expected_id, expected_count in EXPECTED_WORKSPACE_PRESETS.items():
        assert expected_id in by_id, f"Missing workspace preset {expected_id}; got {sorted(by_id)}"
        p = by_id[expected_id]
        assert p.target_count == expected_count, f"{expected_id}: expected {expected_count}, got {p.target_count}"
        assert len(p.urls) == expected_count
        assert all(u.startswith(("http://", "https://")) for u in p.urls)
        assert len(p.sample_urls) == min(5, expected_count)

    # Headerless files get clean humanized labels & trimmed URLs (e.g. german_untested_wikis had trailing spaces)
    german = by_id["preset:german_untested_wikis"]
    assert german.label == "German Untested Wikis"
    assert german.relative_path == "german_untested_wikis.txt"
    assert all(u == u.strip() for u in german.urls)
    assert "https://control101.speed-server.de:8443/" in german.urls
    assert "http://188.40.186.161:8080/" in german.urls

    # Headered files preserve label, description, ports, category, generated_by
    t2 = by_id["preset:harvested-independent-community"]
    assert t2.label == "Harvested Tier 2 Independent Community Wikis"
    assert t2.ports == [443, 80]
    assert t2.category == "community_wiki"
    assert "wiki-harvester" in t2.generated_by

    # MediaWiki category hint upgrades generic URLs in harvested-mediawiki-independent.txt
    mw_recs = load_preset_target_records("preset:harvested-mediawiki-independent", presets_dir=WORKSPACE_PRESETS_DIR)
    assert len(mw_recs) == 62
    assert all(r.wiki_engine in ("mediawiki", "oddmuse", "usemod_prowiki") for r in mw_recs)
    bg3 = next(r for r in mw_recs if "bg3.wiki" in r.candidate_url)
    assert bg3.wiki_engine == "mediawiki"

    # ProWiki & Oddmuse engine inference
    pw_recs = load_preset_target_records("preset:prowiki-wikiservice", presets_dir=WORKSPACE_PRESETS_DIR)
    assert len(pw_recs) == 7
    assert all(r.wiki_engine == "usemod_prowiki" for r in pw_recs)

    odd_recs = load_preset_target_records("preset:oddmuse-wikis", presets_dir=WORKSPACE_PRESETS_DIR)
    assert len(odd_recs) == 2
    assert all(r.wiki_engine == "oddmuse" for r in odd_recs)

    # preset:all & load_preset_target_records_many merge and deduplicate cleanly across files
    all_recs = load_preset_target_records("preset:all", presets_dir=WORKSPACE_PRESETS_DIR)
    all_urls = [r.candidate_url for r in all_recs]
    assert len(all_urls) == len(set(all_urls))
    assert len(all_urls) >= 350
    assert "https://texteditors.org/" in all_urls
    assert "https://rivrotter.rahnkom.de/" in all_urls

    combo_recs = load_preset_target_records_many(
        ["preset:oddmuse-wikis", "preset:mediawiki-sandboxes", "preset:oddmuse-wikis"],
        presets_dir=WORKSPACE_PRESETS_DIR,
    )
    assert len(combo_recs) == 4


def test_presets_dynamic_formats_subfolders_aliases_and_security(
    isolated_preset_env: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify dynamic discovery of txt/json/jsonl/csv/subfolders, collisions, env override, and path traversal safety."""
    pdir: Path = isolated_preset_env["presets_dir"]
    tmp_path: Path = isolated_preset_env["tmp_path"]

    # 1. Plain text preset with inline comment, duplicate URL, and headers
    (pdir / "alpha.txt").write_text(
        "# label: Alpha Cluster\n"
        "# description: Alpha test wikis\n"
        "# ports: 80, 443\n"
        "# category: mediawiki\n"
        "https://alpha1.example/  # inline comment\n"
        "HTTPS://ALPHA1.EXAMPLE/#frag\n"
        "https://alpha2.example/wiki/Main_Page\n",
        encoding="utf-8",
    )

    # 2. Subfolder JSONL Pass 1 handoff preset
    sub = pdir / "custom_eu"
    sub.mkdir(parents=True, exist_ok=True)
    (sub / "eu_targets.jsonl").write_text(
        json.dumps(
            {
                "candidate_url": "https://eu1.example/wiki.cgi",
                "wiki_engine": "usemod_prowiki",
                "wiki_confidence_score": 0.97,
                "has_open_write_surface": True,
                "recent_changes_url": "https://eu1.example/wiki.cgi?action=rc",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    # 3. Subfolder CSV preset
    (sub / "eu_csv.csv").write_text(
        "candidate_url,wiki_engine,wiki_confidence_score\n"
        "https://eu2.example/doku.php,dokuwiki,0.91\n",
        encoding="utf-8",
    )

    # 4. JSON preset object with metadata & URL list
    (pdir / "beta.json").write_text(
        json.dumps(
            {
                "label": "Beta JSON Set",
                "description": "Custom JSON preset",
                "category": "pmwiki",
                "urls": ["https://beta1.example/pmwiki.php", "https://beta2.example/"],
            }
        ),
        encoding="utf-8",
    )

    # 5. Filename stem collision (dup.txt vs dup.urls)
    (pdir / "dup.txt").write_text("https://dup-txt.example/\n", encoding="utf-8")
    (pdir / "dup.urls").write_text("https://dup-urls.example/\n", encoding="utf-8")

    # 6. Empty preset & ignored dotfile/markdown
    (pdir / "empty.txt").write_text("# label: Empty Set\n# only comments\n", encoding="utf-8")
    (pdir / ".hidden.txt").write_text("https://hidden.example/\n", encoding="utf-8")
    (pdir / "README.md").write_text("https://readme.example/\n", encoding="utf-8")

    # 7. Outside file for traversal / symlink attack tests
    secret_file = tmp_path / "secret.txt"
    secret_file.write_text("https://secret.example/\n", encoding="utf-8")
    symlink_path = pdir / "escape.txt"
    try:
        os.symlink(secret_file, symlink_path)
    except (OSError, NotImplementedError):
        pass

    discovered = get_wiki_presets(include_targets=True)
    ids = {p.preset_id for p in discovered}
    assert "preset:alpha" in ids
    assert "preset:custom_eu/eu_targets" in ids
    assert "preset:custom_eu/eu_csv" in ids
    assert "preset:beta" in ids
    assert "preset:dup.txt" in ids
    assert "preset:dup.urls" in ids
    assert "preset:empty" in ids
    assert not any("hidden" in pid or "readme" in pid.lower() or "escape" in pid for pid in ids)

    # Groups summary
    groups = summarize_preset_groups(discovered)
    group_vals = [g["value"] for g in groups]
    assert "__root__" in group_vals
    assert "custom_eu" in group_vals

    # Aliases & case-insensitive resolution
    for alias in (
        "preset:alpha",
        "ALPHA",
        "alpha.txt",
        "presets/alpha.txt",
        "./presets/alpha.txt",
        "@alpha.txt",
        str(pdir / "alpha.txt"),
    ):
        p = get_wiki_preset(alias, include_targets=True)
        assert p is not None and p.preset_id == "preset:alpha", f"Alias failed: {alias!r}"
        assert p.target_count == 2

    # Structured JSONL & CSV preserve Pass 1 metadata
    eu_recs = load_preset_target_records("preset:custom_eu/*")
    assert len(eu_recs) == 2
    by_url = {r.candidate_url: r for r in eu_recs}
    assert by_url["https://eu1.example/wiki.cgi"].has_open_write_surface is True
    assert by_url["https://eu1.example/wiki.cgi"].wiki_confidence_score == pytest.approx(0.97)
    assert by_url["https://eu2.example/doku.php"].wiki_engine == "dokuwiki"

    # Empty preset exists and loads 0 records without raising
    assert get_wiki_preset("preset:empty") is not None
    assert load_preset_target_records("preset:empty", raise_on_unknown=True) == []

    # Helpers
    assert is_preset_spec("preset:alpha") is True
    assert is_preset_spec("https://alpha1.example/") is False
    assert is_wildcard_preset_spec("preset:all") is True
    assert is_wildcard_preset_spec("preset:custom_eu/*") is True
    assert is_wildcard_preset_spec("preset:alpha") is False
    assert len(list(iter_preset_urls("preset:beta"))) == 2
    assert len(resolve_preset_urls("preset:root/*")) >= 6
    assert len(resolve_matching_presets("preset:custom_eu/*")) == 2
    ser = serialize_wiki_preset(get_wiki_preset("preset:beta", include_targets=True), include_targets=True)
    assert ser["preset_id"] == "preset:beta" and len(ser["urls"]) == 2

    # Security: path traversal, outside files, control chars, unknown presets rejected
    for bad_spec in (
        "preset:../secret",
        "../secret.txt",
        "preset:alpha\r\n",
        "preset:alpha\x00",
        "preset:nonexistent",
        "preset:unknown_dir/*",
        str(secret_file),
    ):
        with pytest.raises(ValueError):
            load_preset_target_records(bad_spec, raise_on_unknown=True)

    # target_ingestor expands preset:* mixed with direct URLs & ignores inline comments
    parsed = parse_handoff_payload(
        "# mixed input\n"
        "preset:alpha  # comment\n"
        "preset:custom_eu/eu_csv\n"
        "https://direct.example/wiki.cgi\n"
    )
    parsed_urls = [r.candidate_url for r in parsed]
    assert "https://alpha1.example/" in parsed_urls
    assert "https://eu2.example/doku.php" in parsed_urls
    assert "https://direct.example/wiki.cgi" in parsed_urls

    # WIKI_SPIDER_PRESETS_DIR environment override
    env_pdir = tmp_path / "env_presets"
    monkeypatch.setenv("WIKI_SPIDER_PRESETS_DIR", str(env_pdir))
    assert Settings().presets_dir == env_pdir


def test_presets_end_to_end_python_cli_and_rest_api(isolated_preset_env: dict[str, Any]) -> None:
    """Verify presets end-to-end across Pass2JobConfig, CLI (presets/import-targets/crawl), REST API & Web UI."""
    server, port = _start_mock_wiki_server()
    pdir: Path = isolated_preset_env["presets_dir"]
    wiki_url = f"http://127.0.0.1:{port}/wiki.cgi"

    (pdir / "local-swarm.txt").write_text(
        "# label: Local Swarm Wiki\n"
        "# description: Local test wiki preset\n"
        "# category: wiki_cluster\n"
        f"{wiki_url}\n",
        encoding="utf-8",
    )
    (pdir / "empty-set.txt").write_text("# label: Empty Set\n", encoding="utf-8")

    try:
        # 1. Direct Python Pass2JobConfig(preset_ids=[...])
        init_db()
        with get_session() as session:
            summary = execute_pass2_crawl(
                session,
                Pass2JobConfig(
                    name="Direct Preset Crawl",
                    preset_ids=["preset:local-swarm"],
                    browser_engine="httpx",
                    max_pages_per_wiki=6,
                    max_depth=2,
                    capture_screenshots=False,
                    capture_cdp_har=False,
                ),
            )
            assert summary["status"] == "completed"
            assert summary["wikis_crawled"] == 1
            assert summary["findings_count"] >= 2

        # 2. CLI `presets`, `presets <id>`, `import-targets preset:...`, `crawl --preset ...`, `crawl preset:...`
        res_list = runner.invoke(cli_app, ["presets"])
        assert res_list.exit_code == 0, res_list.output
        assert "preset:local-swarm" in res_list.output
        assert "Local Swarm Wiki" in res_list.output

        res_detail = runner.invoke(cli_app, ["presets", "preset:local-swarm"])
        assert res_detail.exit_code == 0, res_detail.output
        assert wiki_url in res_detail.output

        assert runner.invoke(cli_app, ["presets", "preset:does-not-exist"]).exit_code == 1
        assert runner.invoke(cli_app, ["presets", "preset:../escape"]).exit_code == 2

        res_imp = runner.invoke(cli_app, ["import-targets", "preset:local-swarm"])
        assert res_imp.exit_code == 0, res_imp.output
        assert "Preset (preset:local-swarm)" in res_imp.output
        assert "imported=1" in res_imp.output

        res_crawl_opt = runner.invoke(
            cli_app,
            [
                "crawl",
                "--preset",
                "local-swarm",
                "--browser-engine",
                "httpx",
                "--max-pages",
                "6",
                "--no-screenshots",
            ],
        )
        assert res_crawl_opt.exit_code == 0, res_crawl_opt.output
        assert "Pass 2 completed" in res_crawl_opt.output
        assert "CONFIRMED AI SWARM" in res_crawl_opt.output

        res_crawl_arg = runner.invoke(
            cli_app,
            [
                "pass2",
                "preset:local-swarm",
                "--browser-engine",
                "httpx",
                "--max-pages",
                "4",
                "--no-screenshots",
            ],
        )
        assert res_crawl_arg.exit_code == 0, res_crawl_arg.output
        assert "Pass 2 completed" in res_crawl_arg.output

        # Empty preset & unknown preset MUST NOT escalate to crawling existing DB rows
        res_empty = runner.invoke(cli_app, ["crawl", "--preset", "empty-set", "--browser-engine", "httpx"])
        assert res_empty.exit_code == 1
        assert "No crawlable wikis found" in res_empty.output

        res_unknown = runner.invoke(cli_app, ["crawl", "--preset", "does-not-exist", "--browser-engine", "httpx"])
        assert res_unknown.exit_code == 1
        assert "Preset not found" in res_unknown.output

        assert runner.invoke(cli_app, ["crawl", "--preset", "local-swarm\r\n", "--browser-engine", "httpx"]).exit_code == 2

        # 3. REST API & Web UI
        app = create_app()
        with TestClient(app) as client:
            r_ui = client.get("/")
            assert r_ui.status_code == 200
            for ui_id in (
                'id="wikiPresetPills"',
                'id="presetBrowserBar"',
                'id="presetGroupSelect"',
                'id="presetSearchInput"',
                'id="presetFileSelect"',
                'id="btnAddSelectedPreset"',
                'id="btnAddAllPresets"',
                'id="btnReloadPresets"',
                'id="presetSelectedMeta"',
            ):
                assert ui_id in r_ui.text, f"Missing UI element {ui_id}"

            r_list = client.get("/api/presets")
            assert r_list.status_code == 200
            pdata = r_list.json()
            assert pdata["total"] == 2
            assert pdata["total_targets"] == 1

            r_q = client.get("/api/presets", params={"q": "swarm", "include_targets": True})
            assert r_q.status_code == 200
            assert r_q.json()["total"] == 1
            assert r_q.json()["presets"][0]["urls"] == [wiki_url]

            r_det = client.get("/api/presets/detail", params={"preset_id": "preset:local-swarm"})
            assert r_det.status_code == 200
            assert r_det.json()["urls"] == [wiki_url]
            assert client.get("/api/presets/detail", params={"preset_id": "preset:missing"}).status_code == 404
            assert client.get("/api/presets/detail", params={"preset_id": "preset:../escape"}).status_code == 400

            # POST /api/targets/import via preset_ids + auto_crawl
            r_imp_api = client.post(
                "/api/targets/import",
                json={
                    "preset_ids": ["preset:local-swarm"],
                    "auto_crawl": True,
                    "crawl_config": {
                        "browser_engine": "httpx",
                        "max_pages_per_wiki": 6,
                        "max_depth": 2,
                        "capture_screenshots": False,
                        "capture_cdp_har": False,
                        "sync": True,
                    },
                },
            )
            assert r_imp_api.status_code == 200, r_imp_api.text
            assert r_imp_api.json()["imported_count"] == 1
            assert r_imp_api.json()["crawl"]["status"] == "completed"
            crawled_wikis = r_imp_api.json()["crawl"]["wikis"]
            assert len(crawled_wikis) == 1
            assert crawled_wikis[0]["ai_verdict"] == "confirmed_ai_swarm"
            assert crawled_wikis[0]["findings_count"] >= 2

            # POST /api/targets/import via raw_content containing preset:* (UI flow)
            r_raw_api = client.post(
                "/api/targets/import",
                json={"raw_content": "preset:local-swarm\n", "only_wikis": False, "min_wiki_score": 0.0},
            )
            assert r_raw_api.status_code == 200, r_raw_api.text
            assert r_raw_api.json()["imported_count"] == 1

            # POST /api/pass2/crawl via preset_ids AND via seed_urls preset:*
            r_crawl_p = client.post(
                "/api/pass2/crawl",
                json={
                    "preset_ids": ["preset:local-swarm"],
                    "browser_engine": "httpx",
                    "max_pages_per_wiki": 4,
                    "capture_screenshots": False,
                    "capture_cdp_har": False,
                    "sync": True,
                },
            )
            assert r_crawl_p.status_code == 200, r_crawl_p.text
            assert r_crawl_p.json()["status"] == "completed"

            r_crawl_seed = client.post(
                "/api/crawl",
                json={
                    "seed_urls": ["preset:local-swarm"],
                    "browser_engine": "httpx",
                    "max_pages_per_wiki": 4,
                    "capture_screenshots": False,
                    "capture_cdp_har": False,
                    "sync": True,
                },
            )
            assert r_crawl_seed.status_code == 200, r_crawl_seed.text
            assert r_crawl_seed.json()["status"] == "completed"

            # Empty preset in /api/pass2/crawl must return no_qualifying_wikis (never crawl unrelated DB rows!)
            r_empty_crawl = client.post(
                "/api/pass2/crawl",
                json={"preset_ids": ["preset:empty-set"], "browser_engine": "httpx", "sync": True},
            )
            assert r_empty_crawl.status_code == 200
            assert r_empty_crawl.json()["status"] == "no_qualifying_wikis"
            assert r_empty_crawl.json()["pass2_job_id"] is None

            # Invalid / unknown / control-char presets return HTTP 400 and never persist extra targets
            for bad_body in (
                {"preset_ids": ["preset:missing"]},
                {"preset_ids": ["preset:../secret"]},
                {"preset_ids": ["preset:local-swarm\r\n"]},
                {"raw_content": "preset:missing\n"},
            ):
                assert client.post("/api/targets/import", json=bad_body).status_code == 400
            assert client.post("/api/pass2/crawl", json={"preset_ids": ["preset:missing"]}).status_code == 400
            assert client.post("/api/pass2/crawl", json={"seed_urls": ["preset:missing"]}).status_code == 400

        # Ensure DB only contains our single expected wiki target
        with get_session() as s_chk:
            repo = WikiSpiderRepository(s_chk)
            assert len(repo.list_wiki_targets(only_wikis=False)) == 1
    finally:
        server.shutdown()
        server.server_close()
