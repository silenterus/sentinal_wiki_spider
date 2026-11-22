"""Step 1 Verification Tests — Pass 2 10-Table Schema Decoupling & Shared-DB Co-Location."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import ValidationError
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.pool import StaticPool

from sentinal_wiki_spider.db import (
    Base,
    Pass2CrawlJob,
    WikiFinding,
    WikiPage,
    WikiTarget,
    compute_finding_fingerprint,
    create_db_engine,
    export_sqlite_snapshot_bytes,
    get_session,
    init_db,
    reset_engine,
)
from sentinal_wiki_spider.handoff_models import (
    DiscoveredWikiTargetRecord,
    Pass1HandoffBundle,
)

EXPECTED_PASS2_WIKI_TARGET_INDEXES = {
    "ix_wiki_targets_source_pass1_target_id",
    "ix_wiki_targets_pass2_job_id",
    "ix_wiki_targets_pass2_status",
    "ix_wiki_targets_ai_verdict",
    "ix_wiki_targets_ai_activity_score",
    "ix_wiki_targets_dominant_population",
}


def test_pass2_creates_exactly_ten_tables_with_no_pass1_foreign_keys() -> None:
    engine = create_db_engine("sqlite:///:memory:")
    try:
        Base.metadata.create_all(bind=engine)
        inspector = sa_inspect(engine)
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
        forbidden_tables = {
            "pass1_jobs",
            "pass1_processed_ipv4_blocks",
            "pass1_processed_endpoints",
        }
        assert tables.isdisjoint(forbidden_tables)

        for tbl_name in tables:
            for fk in inspector.get_foreign_keys(tbl_name):
                assert fk["referred_table"] not in forbidden_tables

        wt_cols = {c["name"] for c in inspector.get_columns("wiki_targets")}
        assert "pass1_job_id" in wt_cols
        assert "source_pass1_target_id" in wt_cols
        assert not hasattr(WikiTarget, "pass1_job")

        p2_cols = {c["name"] for c in inspector.get_columns("pass2_crawl_jobs")}
        assert "source_pass1_job_id" in p2_cols
    finally:
        engine.dispose()


def test_pass2_accepts_arbitrary_pass1_provenance_ids_and_finding_fingerprint() -> None:
    fp1 = compute_finding_fingerprint(1, 2, 3, None, "SIG_STATE5_SIGNAL_TOKEN", "STATE5-ALPHA")
    fp2 = compute_finding_fingerprint(1, 2, 3, None, "SIG_STATE5_SIGNAL_TOKEN", "STATE5-ALPHA")
    fp3 = compute_finding_fingerprint(1, 2, 3, 4, "SIG_STATE5_SIGNAL_TOKEN", "STATE5-ALPHA")
    assert fp1 == fp2
    assert len(fp1) == 64
    assert fp1 != fp3

    # Verify explicit None on verdict fields is rejected in Pass 2's handoff model as well
    with pytest.raises(ValidationError):
        DiscoveredWikiTargetRecord.model_validate(
            {"candidate_url": "https://wiki.example.test/", "is_wiki": None}
        )

    engine = create_db_engine("sqlite:///:memory:")
    try:
        init_db(engine)
        with get_session(engine) as session:
            job = Pass2CrawlJob(
                name="standalone-pass2",
                source_pass1_job_id=9999,
                seed_urls_json=["https://wiki.example.test/wiki.cgi"],
            )
            session.add(job)
            session.flush()

            wt = WikiTarget(
                pass1_job_id=9999,
                source_pass1_target_id=4242,
                pass2_job_id=job.id,
                candidate_url="https://wiki.example.test/wiki.cgi",
                is_alive=True,
                is_wiki=True,
                pass1_status="wiki_confirmed",
                wiki_engine="usemod_prowiki",
            )
            session.add(wt)
            session.flush()
            assert wt.source_pass1_target_id == 4242
            assert wt.pass1_job_id == 9999
    finally:
        engine.dispose()


def test_pass2_url_variants_and_snapshot_export_without_deadlock(tmp_path: Path) -> None:
    reset_engine()

    for mem_url in ("sqlite://", "sqlite:///:memory:", "sqlite+pysqlite:///:memory:"):
        eng_mem = create_db_engine(mem_url)
        try:
            assert isinstance(eng_mem.pool, StaticPool)
            init_db(eng_mem)
            with get_session(eng_mem) as session:
                session.add(
                    WikiTarget(
                        candidate_url="https://mem-p2.example.test/",
                        is_alive=True,
                        is_wiki=True,
                    )
                )
                session.flush()
                snap = export_sqlite_snapshot_bytes(session)
                assert snap.startswith(b"SQLite format 3\x00")
        finally:
            eng_mem.dispose()

    db_file = tmp_path / "nested" / "pass2_snap.db"
    eng_file = create_db_engine(f"sqlite+pysqlite:///{db_file.as_posix()}")
    try:
        init_db(eng_file)
        with get_session(eng_file) as session:
            session.add(
                WikiTarget(
                    candidate_url="https://file-p2.example.test/wiki",
                    is_alive=True,
                    is_wiki=True,
                )
            )
            session.flush()
            snap_bytes = export_sqlite_snapshot_bytes(session)

        restored = tmp_path / "restored_pass2.db"
        restored.write_bytes(snap_bytes)
        con = sqlite3.connect(str(restored))
        try:
            assert con.execute("SELECT COUNT(*) FROM wiki_targets").fetchone()[0] == 1
        finally:
            con.close()
    finally:
        eng_file.dispose()

    fake_session = SimpleNamespace(
        get_bind=lambda: SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))
    )
    with pytest.raises(RuntimeError, match="postgresql"):
        export_sqlite_snapshot_bytes(fake_session)  # type: ignore[arg-type]


def test_handoff_schema_parity_and_shared_db_colocation(tmp_path: Path) -> None:
    """Verify both schemas initialize cleanly on the same SQLite DB in BOTH orders with full symmetry."""
    pytest.importorskip("sentinal_wiki_crawler")
    import sentinal_wiki_crawler.db.engine as p1_engine
    import sentinal_wiki_crawler.db.models as p1_models
    import sentinal_wiki_crawler.handoff_models as p1_handoff

    # Identical handoff schema definitions across both packages
    assert (
        DiscoveredWikiTargetRecord.model_json_schema()
        == p1_handoff.DiscoveredWikiTargetRecord.model_json_schema()
    )
    assert (
        Pass1HandoffBundle.model_json_schema()
        == p1_handoff.Pass1HandoffBundle.model_json_schema()
    )

    # Order A: Pass 1 initializes DB & inserts rows FIRST, then Pass 2 initializes the same DB
    db_a = tmp_path / "shared_p1_then_p2.db"
    url_a = f"sqlite:///{db_a.as_posix()}"
    eng_p1_a = p1_engine.create_db_engine(url_a)
    eng_p2_a = create_db_engine(url_a)
    try:
        p1_engine.init_db(eng_p1_a)
        with p1_engine.get_session(eng_p1_a) as s1:
            j1 = p1_models.Pass1Job(name="p1-before-p2")
            s1.add(j1)
            s1.flush()
            s1.add(
                p1_models.WikiTarget(
                    pass1_job_id=j1.id,
                    candidate_url="https://shared-a.example.test/wiki",
                    is_alive=True,
                    is_wiki=True,
                    pass1_status="wiki_confirmed",
                    wiki_engine="mediawiki",
                )
            )

        init_db(eng_p2_a)

        inspector_a = sa_inspect(eng_p2_a)
        assert len(set(inspector_a.get_table_names())) == 13
        wt_indexes_a = {idx["name"] for idx in inspector_a.get_indexes("wiki_targets")}
        assert EXPECTED_PASS2_WIKI_TARGET_INDEXES.issubset(wt_indexes_a)

        with get_session(eng_p2_a) as s2:
            existing = s2.query(WikiTarget).one()
            assert existing.candidate_url == "https://shared-a.example.test/wiki"
            assert existing.pass2_status == "not_started"
            assert existing.ai_verdict == "unverified"
            assert existing.ai_activity_score == 0.0
            assert existing.dominant_population == "benign"
            assert existing.pages_crawled_count == 0
            assert existing.pass2_matched_rules_json == []

            # Pass 2 inserts external pass1_job_id + Pass2CrawlJob + WikiPage + WikiFinding
            p2_job = Pass2CrawlJob(name="p2-order-a", source_pass1_job_id=9999)
            s2.add(p2_job)
            s2.flush()
            ext_wt = WikiTarget(
                pass1_job_id=9999,
                source_pass1_target_id=888,
                pass2_job_id=p2_job.id,
                candidate_url="https://external-p1.example.test/wiki.cgi",
                is_alive=True,
                is_wiki=True,
                pass1_status="wiki_confirmed",
                wiki_engine="usemod_prowiki",
            )
            s2.add(ext_wt)
            s2.flush()
            page = WikiPage(
                wiki_target_id=ext_wt.id,
                pass2_job_id=p2_job.id,
                url=ext_wt.candidate_url,
                canonical_url=ext_wt.candidate_url,
                page_slug="HomePage",
            )
            s2.add(page)
            s2.flush()
            s2.add(
                WikiFinding(
                    wiki_target_id=ext_wt.id,
                    page_id=page.id,
                    rule_id="SIG_STATE5_SIGNAL_TOKEN",
                    family="timed_quiz",
                    matched_snippet="STATE5-ALPHA",
                    finding_fingerprint=compute_finding_fingerprint(
                        ext_wt.id, page.id, None, None, "SIG_STATE5_SIGNAL_TOKEN", "STATE5-ALPHA"
                    ),
                )
            )
            s2.flush()
            p2_job_id = p2_job.id
            ext_wt_id = ext_wt.id

        # Deleting Pass2CrawlJob must trigger ON DELETE SET NULL on wiki_targets.pass2_job_id
        with get_session(eng_p2_a) as s2:
            job_del = s2.get(Pass2CrawlJob, p2_job_id)
            assert job_del is not None
            s2.delete(job_del)
        with get_session(eng_p2_a) as s2:
            wt_after = s2.get(WikiTarget, ext_wt_id)
            assert wt_after is not None
            assert wt_after.pass2_job_id is None
    finally:
        eng_p1_a.dispose()
        eng_p2_a.dispose()

    # Order B: Pass 2 initializes DB first, then Pass 1 initializes & inserts rows
    db_b = tmp_path / "shared_p2_then_p1.db"
    url_b = f"sqlite:///{db_b.as_posix()}"
    eng_p2_b = create_db_engine(url_b)
    eng_p1_b = p1_engine.create_db_engine(url_b)
    try:
        init_db(eng_p2_b)
        p1_engine.init_db(eng_p1_b)

        inspector_b = sa_inspect(eng_p1_b)
        assert len(set(inspector_b.get_table_names())) == 13
        wt_indexes_b = {idx["name"] for idx in inspector_b.get_indexes("wiki_targets")}
        assert EXPECTED_PASS2_WIKI_TARGET_INDEXES.issubset(wt_indexes_b)

        with p1_engine.get_session(eng_p1_b) as s1:
            j1 = p1_models.Pass1Job(name="p1-after-p2")
            s1.add(j1)
            s1.flush()
            s1.add(
                p1_models.WikiTarget(
                    pass1_job_id=j1.id,
                    candidate_url="https://shared-b.example.test/wiki",
                    is_alive=True,
                    is_wiki=True,
                    pass1_status="wiki_confirmed",
                    wiki_engine="oddmuse",
                )
            )

        with get_session(eng_p2_b) as s2:
            rows = s2.query(WikiTarget).all()
            assert len(rows) == 1
            assert rows[0].candidate_url == "https://shared-b.example.test/wiki"
            assert rows[0].pass2_status == "not_started"
            assert rows[0].ai_verdict == "unverified"
            assert rows[0].pass2_matched_rules_json == []

            p2_job = Pass2CrawlJob(name="p2-order-b", source_pass1_job_id=7777)
            s2.add(p2_job)
            s2.flush()
            rows[0].pass2_job_id = p2_job.id
            s2.flush()
            p2_job_b_id = p2_job.id
            row0_id = rows[0].id

        with get_session(eng_p2_b) as s2:
            job_del = s2.get(Pass2CrawlJob, p2_job_b_id)
            assert job_del is not None
            s2.delete(job_del)
        with get_session(eng_p2_b) as s2:
            row_after = s2.get(WikiTarget, row0_id)
            assert row_after is not None
            assert row_after.pass2_job_id is None
    finally:
        eng_p1_b.dispose()
        eng_p2_b.dispose()
