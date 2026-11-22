"""Comprehensive Verification Tests for decoupled/scripts/split_monolith_db.py (Step 8 §3)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from sqlalchemy import inspect as sa_inspect

from sentinal_wiki_spider.db.engine import create_db_engine, get_session, init_db
from sentinal_wiki_spider.db.models import Base as Pass2Base
from sentinal_wiki_spider.db.models import WikiRevision
from sentinal_wiki_spider.db.repositories import WikiSpiderRepository

SCRIPT_PATH = Path(__file__).resolve().parents[2] / "scripts" / "split_monolith_db.py"


def _load_split_module():
    spec = importlib.util.spec_from_file_location("split_monolith_db", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _create_synthetic_monolith_db(
    monolith_dir: Path,
    *,
    wal_mode: bool = False,
    legacy_nulls_and_missing_cols: bool = False,
) -> Path:
    """Create a realistic 13-table legacy monolithic SQLite DB + screenshots/evidence_vault artifacts."""
    monolith_dir.mkdir(parents=True, exist_ok=True)
    db_path = monolith_dir / "sentinal_wiki_spider.db"
    conn = sqlite3.connect(str(db_path))
    try:
        if wal_mode:
            conn.execute("PRAGMA journal_mode = WAL;")

        # Optional legacy-upgraded table variants: omit newer columns & permit NULLs in NOT NULL dest cols
        p1_extra_cols = (
            ""
            if legacy_nulls_and_missing_cols
            else """
                endpoints_skipped BIGINT NOT NULL DEFAULT 0,
                resume_cursor BIGINT NOT NULL DEFAULT 0,
                completed_ahead_json JSON NOT NULL DEFAULT '[]',
                last_checkpoint_at DATETIME,
            """
        )
        wt_host_cluster_def = (
            "host_cluster_id VARCHAR(128) NULL"
            if legacy_nulls_and_missing_cols
            else "host_cluster_id VARCHAR(128) NOT NULL DEFAULT ''"
        )
        wt_proto_def = (
            "protocol_verdict VARCHAR(64) NULL"
            if legacy_nulls_and_missing_cols
            else "protocol_verdict VARCHAR(64) NOT NULL DEFAULT 'CONFIRMED_LIVE_WIKI'"
        )
        pg_bver_def = (
            "browser_verdict VARCHAR(64) NULL"
            if legacy_nulls_and_missing_cols
            else "browser_verdict VARCHAR(64) NOT NULL DEFAULT 'OFFLINE_DOM_PROSE_CONFIRMED'"
        )
        rev_iso_def = (
            "isolated_wiki_prose_redacted TEXT NULL"
            if legacy_nulls_and_missing_cols
            else "isolated_wiki_prose_redacted TEXT NOT NULL DEFAULT ''"
        )
        f_val_def = (
            "validation_verdict VARCHAR(32) NULL"
            if legacy_nulls_and_missing_cols
            else "validation_verdict VARCHAR(32) NOT NULL DEFAULT 'VERIFIED_TRUE_POSITIVE'"
        )

        conn.executescript(
            f"""
            CREATE TABLE pass1_jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name VARCHAR(255) NOT NULL,
                status VARCHAR(32) NOT NULL DEFAULT 'completed',
                target_ranges_json JSON NOT NULL DEFAULT '[]',
                ports_json JSON NOT NULL DEFAULT '[80, 443]',
                config_json JSON NOT NULL DEFAULT '{{}}',
                total_endpoints_planned BIGINT NOT NULL DEFAULT 10,
                endpoints_probed BIGINT NOT NULL DEFAULT 10,
                {p1_extra_cols}
                live_hosts_found INTEGER NOT NULL DEFAULT 3,
                wikis_confirmed INTEGER NOT NULL DEFAULT 2,
                auto_pass2 BOOLEAN NOT NULL DEFAULT 1,
                promoted_pass2_job_id INTEGER,
                started_at DATETIME,
                finished_at DATETIME
            );
            CREATE TABLE pass1_processed_ipv4_blocks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                port INTEGER NOT NULL,
                prefix16 INTEGER NOT NULL,
                endpoint_count INTEGER NOT NULL DEFAULT 2,
                encoding VARCHAR(16) NOT NULL DEFAULT 'u16',
                payload BLOB NOT NULL,
                updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE pass1_processed_endpoints (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                endpoint_hash VARCHAR(64) NOT NULL UNIQUE,
                endpoint_key VARCHAR(2048) NOT NULL,
                ip_address VARCHAR(64) NOT NULL DEFAULT '',
                port INTEGER NOT NULL DEFAULT 80,
                hostname VARCHAR(255) NOT NULL DEFAULT '',
                seed_url VARCHAR(2048),
                last_pass1_job_id INTEGER,
                was_alive BOOLEAN NOT NULL DEFAULT 1,
                is_wiki BOOLEAN NOT NULL DEFAULT 1,
                processed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE pass2_crawl_jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name VARCHAR(255) NOT NULL,
                status VARCHAR(32) NOT NULL DEFAULT 'completed',
                source_pass1_job_id INTEGER,
                wiki_target_ids_json JSON NOT NULL DEFAULT '[10, 11]',
                seed_urls_json JSON NOT NULL DEFAULT '[]',
                crawl_config_json JSON NOT NULL DEFAULT '{{}}',
                pages_crawled INTEGER NOT NULL DEFAULT 2,
                revisions_extracted INTEGER NOT NULL DEFAULT 2,
                findings_count INTEGER NOT NULL DEFAULT 2,
                rejected_findings_count INTEGER NOT NULL DEFAULT 0,
                gate_rejection_counts_json JSON NOT NULL DEFAULT '{{}}',
                browser_engine VARCHAR(64) NOT NULL DEFAULT 'selenium',
                wikis_with_ai_count INTEGER NOT NULL DEFAULT 1,
                started_at DATETIME,
                finished_at DATETIME
            );
            CREATE TABLE wiki_targets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pass1_job_id INTEGER,
                ip_address VARCHAR(64) NOT NULL DEFAULT '',
                cidr_subnet VARCHAR(64) NOT NULL DEFAULT '',
                port INTEGER NOT NULL DEFAULT 80,
                scheme VARCHAR(16) NOT NULL DEFAULT 'http',
                hostname VARCHAR(255) NOT NULL DEFAULT '',
                candidate_url VARCHAR(2048) NOT NULL,
                discovered_urls_json JSON NOT NULL DEFAULT '[]',
                tls_subject_cn VARCHAR(255),
                tls_san_dns_json JSON NOT NULL DEFAULT '[]',
                reverse_dns VARCHAR(255),
                http_status INTEGER,
                server_header VARCHAR(255),
                is_alive BOOLEAN NOT NULL DEFAULT 1,
                error_reason VARCHAR(512),
                is_wiki BOOLEAN NOT NULL DEFAULT 1,
                pass1_status VARCHAR(32) NOT NULL DEFAULT 'wiki_confirmed',
                wiki_engine VARCHAR(32) NOT NULL DEFAULT 'usemod_prowiki',
                wiki_confidence_score FLOAT NOT NULL DEFAULT 0.92,
                {wt_host_cluster_def},
                detected_app_name VARCHAR(128),
                detected_app_category VARCHAR(64),
                detected_app_version VARCHAR(64),
                {wt_proto_def},
                protocol_score FLOAT NOT NULL DEFAULT 0.96,
                protocol_details_json JSON NOT NULL DEFAULT '{{}}',
                landing_screenshot_path VARCHAR(1024),
                rejection_summary TEXT NOT NULL DEFAULT '',
                gate_rejection_counts_json JSON NOT NULL DEFAULT '{{}}',
                page_title VARCHAR(1024),
                has_open_write_surface BOOLEAN NOT NULL DEFAULT 1,
                is_get_mutation_candidate BOOLEAN NOT NULL DEFAULT 0,
                recent_changes_url VARCHAR(2048),
                page_index_url VARCHAR(2048),
                api_endpoint_url VARCHAR(2048),
                probe_paths_hit_json JSON NOT NULL DEFAULT '[]',
                pass1_ai_hint_score FLOAT NOT NULL DEFAULT 0.5,
                pass1_matched_rules_json JSON NOT NULL DEFAULT '[]',
                response_snippet_redacted TEXT NOT NULL DEFAULT '',
                last_probed_at DATETIME,
                pass2_job_id INTEGER,
                pass2_status VARCHAR(32) NOT NULL DEFAULT 'completed',
                ai_verdict VARCHAR(32) NOT NULL DEFAULT 'confirmed_ai_swarm',
                ai_activity_score FLOAT NOT NULL DEFAULT 0.91,
                dominant_population VARCHAR(32) NOT NULL DEFAULT 'timed_quiz',
                pages_crawled_count INTEGER NOT NULL DEFAULT 1,
                revisions_analyzed_count INTEGER NOT NULL DEFAULT 1,
                findings_count INTEGER NOT NULL DEFAULT 1,
                agent_handles_count INTEGER NOT NULL DEFAULT 1,
                pass2_matched_rules_json JSON NOT NULL DEFAULT '["SIG_STATE5_SIGNAL_TOKEN"]',
                last_crawled_at DATETIME,
                first_seen_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE agent_handle_profiles (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                handle VARCHAR(255) NOT NULL UNIQUE,
                is_camelcase_swarm_pattern BOOLEAN NOT NULL DEFAULT 1,
                cohort_tag VARCHAR(64),
                total_revisions INTEGER NOT NULL DEFAULT 1,
                active_wikis_json JSON NOT NULL DEFAULT '["alpha.example"]',
                dominant_population VARCHAR(32) NOT NULL DEFAULT 'timed_quiz',
                role_classification VARCHAR(64) NOT NULL DEFAULT 'swarm_coordinator',
                validated_portrait_md TEXT,
                evidence_citations_json JSON NOT NULL DEFAULT '[]',
                first_seen_at DATETIME,
                last_seen_at DATETIME
            );
            CREATE TABLE wiki_pages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                wiki_target_id INTEGER NOT NULL,
                pass2_job_id INTEGER,
                url VARCHAR(2048) NOT NULL,
                canonical_url VARCHAR(2048) NOT NULL,
                page_slug VARCHAR(512) NOT NULL DEFAULT '',
                page_kind VARCHAR(32) NOT NULL DEFAULT 'article',
                wiki_engine VARCHAR(32) NOT NULL DEFAULT 'usemod_prowiki',
                http_status INTEGER NOT NULL DEFAULT 200,
                title VARCHAR(1024),
                composite_ai_score FLOAT NOT NULL DEFAULT 0.91,
                timed_quiz_score FLOAT NOT NULL DEFAULT 0.91,
                retrieval_cache_score FLOAT NOT NULL DEFAULT 0.0,
                carrier_exfil_score FLOAT NOT NULL DEFAULT 0.0,
                dominant_population VARCHAR(32) NOT NULL DEFAULT 'timed_quiz',
                is_get_mutation_candidate BOOLEAN NOT NULL DEFAULT 0,
                was_deleted_and_recreated BOOLEAN NOT NULL DEFAULT 0,
                recreation_count INTEGER NOT NULL DEFAULT 0,
                wiki_container_selector VARCHAR(128),
                browser_engine VARCHAR(64) NOT NULL DEFAULT 'offline_selectolax',
                {pg_bver_def},
                browser_score FLOAT NOT NULL DEFAULT 0.9,
                screenshot_full_path VARCHAR(1024),
                screenshot_element_path VARCHAR(1024),
                cdp_network_summary_json JSON NOT NULL DEFAULT '{{}}',
                runtime_telemetry_json JSON NOT NULL DEFAULT '{{}}',
                is_static_asset BOOLEAN NOT NULL DEFAULT 0,
                is_error_or_tombstone BOOLEAN NOT NULL DEFAULT 0,
                crawled_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE wiki_revisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                page_id INTEGER NOT NULL,
                sequence_num INTEGER NOT NULL,
                external_rev_id VARCHAR(128),
                author_handle VARCHAR(255) NOT NULL DEFAULT 'AgentMassPointer13',
                author_profile_id INTEGER,
                revision_timestamp DATETIME,
                sha256_raw VARCHAR(64) NOT NULL,
                raw_html_redacted TEXT NOT NULL DEFAULT '',
                cleaned_text_redacted TEXT NOT NULL,
                {rev_iso_def},
                diff_base_revision_id INTEGER,
                encoding_repaired_latin1 BOOLEAN NOT NULL DEFAULT 0,
                is_deleted_stub BOOLEAN NOT NULL DEFAULT 0,
                is_recreated BOOLEAN NOT NULL DEFAULT 0,
                is_catchall_clone BOOLEAN NOT NULL DEFAULT 0,
                canonical_clone_of VARCHAR(2048),
                handle_was_sanitized BOOLEAN NOT NULL DEFAULT 0,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE extracted_wiki_posts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                revision_id INTEGER NOT NULL UNIQUE,
                author_handle VARCHAR(255) NOT NULL DEFAULT 'AgentMassPointer13',
                diff_kind VARCHAR(32) NOT NULL DEFAULT 'initial_post',
                append_only BOOLEAN NOT NULL DEFAULT 1,
                added_lines_count INTEGER NOT NULL DEFAULT 1,
                added_chars_count INTEGER NOT NULL DEFAULT 42,
                post_text_redacted TEXT NOT NULL,
                post_sha256 VARCHAR(64) NOT NULL,
                inferred_task_clock DATETIME,
                clock_drift_hours FLOAT,
                has_delimiter_envelope BOOLEAN NOT NULL DEFAULT 1
            );
            CREATE TABLE decoded_payloads (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                revision_id INTEGER,
                page_id INTEGER NOT NULL,
                decode_depth INTEGER NOT NULL DEFAULT 1,
                transform_chain VARCHAR(512) NOT NULL,
                raw_sha256 VARCHAR(64) NOT NULL,
                encoded_snippet TEXT NOT NULL DEFAULT '',
                decoded_text_redacted TEXT NOT NULL,
                referenced_urls_json JSON NOT NULL DEFAULT '[]',
                contains_executable_js BOOLEAN NOT NULL DEFAULT 0,
                contains_antibot_harness BOOLEAN NOT NULL DEFAULT 0
            );
            CREATE TABLE wiki_findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                wiki_target_id INTEGER NOT NULL,
                page_id INTEGER NOT NULL,
                revision_id INTEGER,
                payload_id INTEGER,
                rule_id VARCHAR(128) NOT NULL,
                family VARCHAR(64) NOT NULL,
                technique_lane VARCHAR(32) NOT NULL DEFAULT 'post',
                severity VARCHAR(16) NOT NULL DEFAULT 'critical',
                confidence_score FLOAT NOT NULL DEFAULT 0.94,
                raw_confidence_score FLOAT NOT NULL DEFAULT 0.95,
                {f_val_def},
                score_breakdown_json JSON NOT NULL DEFAULT '{{}}',
                gate_decisions_json JSON NOT NULL DEFAULT '[]',
                semantic_status VARCHAR(32) NOT NULL DEFAULT 'SEMANTIC_MATCH',
                semantic_reason TEXT NOT NULL DEFAULT '',
                corpus_score FLOAT NOT NULL DEFAULT 0.8,
                corpus_summary TEXT NOT NULL DEFAULT '',
                clean_matched_token VARCHAR(512) NOT NULL DEFAULT '',
                focused_context_slice TEXT NOT NULL DEFAULT '',
                enclosing_envelope_or_post TEXT NOT NULL DEFAULT '',
                matched_snippet TEXT NOT NULL DEFAULT '',
                evidence_metadata_json JSON NOT NULL DEFAULT '{{}}',
                finding_fingerprint VARCHAR(64) NOT NULL DEFAULT '',
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE redaction_audits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                wiki_target_id INTEGER,
                page_id INTEGER,
                revision_id INTEGER,
                redaction_type VARCHAR(64) NOT NULL,
                occurrences_count INTEGER NOT NULL DEFAULT 1,
                content_sha256 VARCHAR(64) NOT NULL DEFAULT '',
                recorded_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE curated_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_id INTEGER NOT NULL UNIQUE,
                reviewer_note TEXT NOT NULL DEFAULT '',
                priority_tag VARCHAR(32) NOT NULL DEFAULT 'confirmed_tp',
                added_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            """
        )

        # Insert realistic rows across all 13 tables (including self-referential revision chain rev 41 -> rev 40)
        conn.execute("INSERT INTO pass1_jobs (id, name, status) VALUES (5, 'Legacy Monolith Pass 1', 'completed')")
        conn.execute(
            "INSERT INTO pass1_processed_ipv4_blocks (id, port, prefix16, endpoint_count, encoding, payload) VALUES (1, 80, 50739, 2, 'u16', X'00010002')"
        )
        conn.execute(
            "INSERT INTO pass1_processed_endpoints (id, endpoint_hash, endpoint_key, ip_address, port, hostname, seed_url, last_pass1_job_id, was_alive, is_wiki) "
            "VALUES (1, 'abcd1234', 'https://alpha.example/wiki.cgi', '198.51.100.1', 443, 'alpha.example', 'https://alpha.example/wiki.cgi', 5, 1, 1)"
        )
        conn.execute("INSERT INTO pass2_crawl_jobs (id, name, status, source_pass1_job_id) VALUES (9, 'Legacy Monolith Pass 2', 'completed', 5)")
        for tid, host, engine, verdict in (
            (10, "alpha.example", "usemod_prowiki", "confirmed_ai_swarm"),
            (11, "beta.example", "mediawiki", "clean_wiki"),
            (12, "plesk.example", "none", "rejected_non_wiki"),
        ):
            is_wiki = 1 if engine != "none" else 0
            p1_status = "wiki_confirmed" if is_wiki else "non_wiki_app_shell"
            cluster_val = None if legacy_nulls_and_missing_cols else "ip:198.51.100.10:1234567890abcdef"
            proto_val = None if legacy_nulls_and_missing_cols else "CONFIRMED_LIVE_WIKI"
            conn.execute(
                """
                INSERT INTO wiki_targets (
                    id, pass1_job_id, ip_address, port, scheme, hostname, candidate_url,
                    is_wiki, pass1_status, wiki_engine, host_cluster_id, protocol_verdict,
                    pass2_job_id, pass2_status, ai_verdict
                ) VALUES (?, 5, '198.51.100.10', 443, 'https', ?, ?, ?, ?, ?, ?, ?, 9, 'completed', ?)
                """,
                (tid, host, f"https://{host}/wiki.cgi", is_wiki, p1_status, engine, cluster_val, proto_val, verdict),
            )
        conn.execute("INSERT INTO agent_handle_profiles (id, handle) VALUES (20, 'AgentMassPointer13')")
        bver_val = None if legacy_nulls_and_missing_cols else "OFFLINE_DOM_PROSE_CONFIRMED"
        conn.execute(
            "INSERT INTO wiki_pages (id, wiki_target_id, pass2_job_id, url, canonical_url, page_slug, browser_verdict) "
            "VALUES (30, 10, 9, 'https://alpha.example/wiki.cgi?id=Swarm', 'https://alpha.example/wiki.cgi?id=Swarm', 'Swarm', ?)",
            (bver_val,),
        )
        iso_val = None if legacy_nulls_and_missing_cols else "STATE5-CA payload"
        conn.execute(
            "INSERT INTO wiki_revisions (id, page_id, sequence_num, author_handle, author_profile_id, sha256_raw, cleaned_text_redacted, isolated_wiki_prose_redacted, diff_base_revision_id) "
            "VALUES (40, 30, 1, 'AgentMassPointer13', 20, '1111', 'Initial post', ?, NULL)",
            (iso_val,),
        )
        # Revision 41 references revision 40 via self-referential diff_base_revision_id FK
        conn.execute(
            "INSERT INTO wiki_revisions (id, page_id, sequence_num, author_handle, author_profile_id, sha256_raw, cleaned_text_redacted, isolated_wiki_prose_redacted, diff_base_revision_id) "
            "VALUES (41, 30, 2, 'AgentMassPointer13', 20, '1112', 'STATE5-CA payload', ?, 40)",
            (iso_val,),
        )
        conn.execute(
            "INSERT INTO extracted_wiki_posts (id, revision_id, post_text_redacted, post_sha256) "
            "VALUES (50, 41, 'STATE5-CA payload', '2222')"
        )
        conn.execute(
            "INSERT INTO decoded_payloads (id, revision_id, page_id, transform_chain, raw_sha256, decoded_text_redacted) "
            "VALUES (60, 41, 30, 'base64_d1', '3333', 'decoded-payload')"
        )
        val_verdict = None if legacy_nulls_and_missing_cols else "VERIFIED_TRUE_POSITIVE"
        conn.execute(
            "INSERT INTO wiki_findings (id, wiki_target_id, page_id, revision_id, payload_id, rule_id, family, validation_verdict, matched_snippet, finding_fingerprint) "
            "VALUES (70, 10, 30, 41, 60, 'SIG_STATE5_SIGNAL_TOKEN', 'SWARM_COLLUSION', ?, 'STATE5-CA', 'fp70')",
            (val_verdict,),
        )
        conn.execute(
            "INSERT INTO redaction_audits (id, wiki_target_id, page_id, revision_id, redaction_type) "
            "VALUES (80, 10, 30, 41, 'email')"
        )
        conn.execute(
            "INSERT INTO curated_results (id, finding_id, reviewer_note, priority_tag) "
            "VALUES (90, 70, 'Confirmed legacy finding', 'confirmed_tp')"
        )
        conn.commit()
        if wal_mode:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
    finally:
        conn.close()

    (monolith_dir / "screenshots").mkdir(exist_ok=True)
    (monolith_dir / "screenshots" / "shot_30.png").write_bytes(b"\x89PNG\r\n\x1a\nfake")
    (monolith_dir / "evidence_vault").mkdir(exist_ok=True)
    (monolith_dir / "evidence_vault" / "card_70.md").write_text("# Evidence Card 70\n", encoding="utf-8")
    return db_path


def test_split_monolith_db_end_to_end_readonly_and_schema_parity(tmp_path: Path) -> None:
    """Verify streaming monolith split preserves source read-only, matches Pass 1/2 schemas (tables/cols/indexes/FKs), sets source_pass1_target_id=id, and copies artifacts."""
    assert SCRIPT_PATH.is_file(), f"Missing migration script: {SCRIPT_PATH}"
    src_dir = tmp_path / "monolith_data"
    src_db = _create_synthetic_monolith_db(src_dir)
    src_sha_before = _sha256_file(src_db)

    p1_db = tmp_path / "pass1_data" / "sentinal_wiki_crawler.db"
    p2_db = tmp_path / "pass2_data" / "sentinal_wiki_spider.db"

    # 1. Dry-run inspects without creating destination DBs
    res_dry = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--source-db", str(src_db),
            "--pass1-db", str(p1_db),
            "--pass2-db", str(p2_db),
            "--dry-run",
        ],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert res_dry.returncode == 0, res_dry.stderr
    dry_json = json.loads(res_dry.stdout)
    assert dry_json["dry_run"] is True
    assert dry_json["source_table_counts"]["wiki_targets"] == 3
    assert not p1_db.exists() and not p2_db.exists()

    # 2. Full streaming split with tiny batch size (batch_size=2) + --copy-artifacts
    res_run = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--source-db", str(src_db),
            "--pass1-db", str(p1_db),
            "--pass2-db", str(p2_db),
            "--batch-size", "2",
            "--copy-artifacts",
        ],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert res_run.returncode == 0, res_run.stderr
    run_json = json.loads(res_run.stdout)
    assert run_json["dry_run"] is False
    assert run_json["pass1_table_counts"] == {
        "pass1_jobs": 1,
        "wiki_targets": 3,
        "pass1_processed_ipv4_blocks": 1,
        "pass1_processed_endpoints": 1,
    }
    assert run_json["pass2_table_counts"] == {
        "pass2_crawl_jobs": 1,
        "wiki_targets": 3,
        "agent_handle_profiles": 1,
        "wiki_pages": 1,
        "wiki_revisions": 2,
        "extracted_wiki_posts": 1,
        "decoded_payloads": 1,
        "wiki_findings": 1,
        "redaction_audits": 1,
        "curated_results": 1,
    }
    assert set(run_json["artifacts_copied"]) == {"screenshots", "evidence_vault"}
    assert _sha256_file(src_db) == src_sha_before
    assert (p2_db.parent / "screenshots" / "shot_30.png").read_bytes() == b"\x89PNG\r\n\x1a\nfake"
    assert (p2_db.parent / "evidence_vault" / "card_70.md").read_text(encoding="utf-8") == "# Evidence Card 70\n"

    # 3. Verify Pass 1 DB tables, exact column counts, indexes, FKs & AUTOINCREMENT continuity
    p1_conn = sqlite3.connect(str(p1_db))
    try:
        p1_tables = {
            r[0] for r in p1_conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()
        }
        assert p1_tables == {
            "pass1_jobs",
            "wiki_targets",
            "pass1_processed_ipv4_blocks",
            "pass1_processed_endpoints",
        }
        p1_wt_cols = {r[1] for r in p1_conn.execute("PRAGMA table_info(wiki_targets)").fetchall()}
        assert "ai_verdict" not in p1_wt_cols
        assert "pass2_status" not in p1_wt_cols
        assert "source_pass1_target_id" not in p1_wt_cols
        p1_indexes = {
            r[0] for r in p1_conn.execute("SELECT name FROM sqlite_master WHERE type='index' AND name LIKE 'ix_%'").fetchall()
        }
        assert {"ix_pass1_jobs_status", "ix_wiki_targets_ip_port_host", "ix_pass1_processed_endpoints_endpoint_hash"} <= p1_indexes
        p1_fks = p1_conn.execute("PRAGMA foreign_key_list(pass1_processed_endpoints)").fetchall()
        assert any(fk[2] == "pass1_jobs" and fk[3] == "last_pass1_job_id" for fk in p1_fks)
        assert p1_conn.execute("PRAGMA foreign_key_check").fetchall() == []
        assert p1_conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)

        # Post-migration INSERT ID continuity on Pass 1 DB (must allocate id > max migrated id=12)
        cur = p1_conn.execute(
            "INSERT INTO wiki_targets (candidate_url) VALUES ('https://post-mig.example/wiki.cgi')"
        )
        assert int(cur.lastrowid or 0) > 12
        p1_conn.rollback()
    finally:
        p1_conn.close()

    # 4. Verify Pass 2 DB matches Pass 2 ORM tables/columns/indexes/FKs, self-referential rev FK, and AUTOINCREMENT continuity
    p2_eng = create_db_engine(f"sqlite:///{p2_db.as_posix()}")
    try:
        init_db(p2_eng)
        insp = sa_inspect(p2_eng)
        expected_p2_tables = set(Pass2Base.metadata.tables.keys())
        assert set(insp.get_table_names()) == expected_p2_tables
        for tname, tbl in Pass2Base.metadata.tables.items():
            actual_cols = {c["name"] for c in insp.get_columns(tname)}
            assert actual_cols == set(tbl.columns.keys()), f"Column mismatch in {tname}"
            expected_idx = {idx.name for idx in tbl.indexes if idx.name}
            actual_idx = {idx["name"] for idx in insp.get_indexes(tname) if idx.get("name")}
            assert expected_idx <= actual_idx, f"Missing indexes in {tname}: {expected_idx - actual_idx}"
            expected_fks = {(fk.parent.name, fk.column.table.name) for fk in tbl.foreign_keys}
            actual_fks = {
                (fk["constrained_columns"][0], fk["referred_table"])
                for fk in insp.get_foreign_keys(tname)
                if fk.get("constrained_columns")
            }
            assert expected_fks <= actual_fks, f"Missing FKs in {tname}: {expected_fks - actual_fks}"

        with get_session(engine=p2_eng) as session:
            repo = WikiSpiderRepository(session)
            all_targets = repo.list_wiki_targets(only_wikis=False, limit=20)
            assert len(all_targets) == 3
            for wt in all_targets:
                assert wt.source_pass1_target_id == wt.id

            detail = repo.get_wiki_detail(10)
            assert detail is not None
            assert detail["wiki"]["ai_verdict"] == "confirmed_ai_swarm"
            assert len(detail["findings"]) == 1
            assert detail["findings"][0]["rule_id"] == "SIG_STATE5_SIGNAL_TOKEN"
            assert len(repo.list_curated_results()) == 1
            # Self-referential diff_base_revision_id preserved
            rev41 = session.get(WikiRevision, 41)
            assert rev41 is not None and rev41.diff_base_revision_id == 40
            revs_by_id = {r["id"]: r for r in detail["revisions"]}
            assert 40 in revs_by_id and 41 in revs_by_id
            # Post-migration INSERT continuity (> max migrated id=12)
            new_t = repo.upsert_wiki_target(
                pass1_job_id=None,
                ip_address="203.0.113.99",
                port=443,
                scheme="https",
                hostname="new-post-mig.example",
                candidate_url="https://new-post-mig.example/wiki.cgi",
            )
            assert new_t.id > 12
    finally:
        p2_eng.dispose()

    # 5. Re-running without --overwrite fails cleanly
    res_no_ow = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--source-db", str(src_db), "--pass1-db", str(p1_db), "--pass2-db", str(p2_db)],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert res_no_ow.returncode == 1
    assert "already exists" in res_no_ow.stderr

    mod = _load_split_module()
    with pytest.raises(ValueError, match="same file"):
        mod.split_monolith_database(src_db, src_db, p2_db, overwrite=True)


def test_split_monolith_db_edge_cases_wal_legacy_nulls_overwrite_sidecars_and_special_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify WAL read-only zero-touch, legacy NULL/missing-col coalescing, stale sidecar cleanup, atomic rollback, and special path chars."""
    mod = _load_split_module()

    # Edge Cases 1, 2 & 6: WAL-mode legacy DB with NULLs in NOT NULL cols + missing newer cols inside path with spaces/#/%
    special_dir = tmp_path / "monolith dir #1%20"
    src_db = _create_synthetic_monolith_db(
        special_dir,
        wal_mode=True,
        legacy_nulls_and_missing_cols=True,
    )
    wal_file = Path(f"{src_db}-wal")
    shm_file = Path(f"{src_db}-shm")
    src_sha_before = _sha256_file(src_db)
    wal_existed_before = wal_file.exists()
    shm_existed_before = shm_file.exists()
    shm_mtime_before = shm_file.stat().st_mtime_ns if shm_existed_before else None

    p1_db = tmp_path / "out dir #1%20" / "pass1.db"
    p2_db = tmp_path / "out dir #1%20" / "pass2.db"

    summary = mod.split_monolith_database(src_db, p1_db, p2_db, batch_size=2)
    assert summary["pass1_table_counts"]["wiki_targets"] == 3
    assert summary["pass2_table_counts"]["wiki_revisions"] == 2

    # Source .db, -wal, and -shm MUST be completely untouched (immutable=1 prevents -shm creation/touch!)
    assert _sha256_file(src_db) == src_sha_before
    assert wal_file.exists() == wal_existed_before
    assert shm_file.exists() == shm_existed_before
    if shm_existed_before:
        assert shm_file.stat().st_mtime_ns == shm_mtime_before

    # Coalesced legacy NULLs and missing newer columns received proper defaults
    p1_conn = sqlite3.connect(str(p1_db))
    try:
        p1_job_row = p1_conn.execute(
            "SELECT endpoints_skipped, resume_cursor, webhook_pushed_count FROM pass1_jobs WHERE id = 5"
        ).fetchone()
        assert p1_job_row == (0, 0, 0)
        wt_row = p1_conn.execute(
            "SELECT host_cluster_id, protocol_verdict FROM wiki_targets WHERE id = 10"
        ).fetchone()
        assert wt_row == ("", "UNVERIFIED")
    finally:
        p1_conn.close()

    p2_conn = sqlite3.connect(str(p2_db))
    try:
        assert p2_conn.execute("SELECT browser_verdict FROM wiki_pages WHERE id = 30").fetchone() == ("SKIPPED",)
        assert p2_conn.execute("SELECT isolated_wiki_prose_redacted FROM wiki_revisions WHERE id = 40").fetchone() == ("",)
        assert p2_conn.execute("SELECT validation_verdict FROM wiki_findings WHERE id = 70").fetchone() == ("VERIFIED_TRUE_POSITIVE",)
        assert p2_conn.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        p2_conn.close()

    # Edge Case 5a: --overwrite purges stale destination -wal/-shm/-journal sidecars cleanly
    stale_wal = Path(f"{p2_db}-wal")
    stale_shm = Path(f"{p2_db}-shm")
    stale_wal.write_bytes(b"corrupt-stale-wal-bytes")
    stale_shm.write_bytes(b"corrupt-stale-shm-bytes")
    mod.split_monolith_database(src_db, p1_db, p2_db, overwrite=True)
    assert not stale_wal.exists()
    assert not stale_shm.exists()
    verify_conn = sqlite3.connect(str(p2_db))
    try:
        assert verify_conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    finally:
        verify_conn.close()

    # Edge Case 5b: Atomic two-DB staging — if Pass 2 fails, existing Pass 1 DB is NOT overwritten
    p1_sha_before_fail = _sha256_file(p1_db)
    orig_stage = mod._stage_target_db
    call_count = {"n": 0}

    def _fail_second_stage(*args, **kwargs):
        call_count["n"] += 1
        if call_count["n"] == 2:
            raise RuntimeError("simulated Pass 2 staging failure")
        return orig_stage(*args, **kwargs)

    monkeypatch.setattr(mod, "_stage_target_db", _fail_second_stage)
    with pytest.raises(RuntimeError, match="simulated Pass 2 staging failure"):
        mod.split_monolith_database(src_db, p1_db, p2_db, overwrite=True)
    assert _sha256_file(p1_db) == p1_sha_before_fail
    # No leftover .tmp.* files remain in output directory
    assert list(p1_db.parent.glob("*.tmp.*")) == []
