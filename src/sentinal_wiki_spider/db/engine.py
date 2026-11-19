"""SQLAlchemy 2.0 Engine and Session management with SQLite WAL pragma and PostgreSQL support."""

from __future__ import annotations

import sqlite3
import tempfile
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from sentinal_wiki_spider.config import settings
from sentinal_wiki_spider.db.models import Base


def create_db_engine(db_url: str | None = None, echo: bool = False) -> Engine:
    """Create a SQLAlchemy 2.0 Engine configured for SQLite WAL, in-memory SQLite, or PostgreSQL."""
    url = db_url or settings.db_url

    if url.startswith("sqlite:///") and url != "sqlite:///:memory:":
        file_path_str = url.replace("sqlite:///", "", 1).split("?", 1)[0]
        db_file = Path(file_path_str)
        db_file.parent.mkdir(parents=True, exist_ok=True)

    connect_args: dict[str, object] = {}
    engine_kwargs: dict[str, object] = {
        "echo": echo,
        "future": True,
        "pool_pre_ping": True,
    }
    if url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
        connect_args["timeout"] = 30
        if url == "sqlite:///:memory:":
            engine_kwargs["poolclass"] = StaticPool

    engine = create_engine(url, connect_args=connect_args, **engine_kwargs)

    if url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            if url != "sqlite:///:memory:":
                cursor.execute("PRAGMA journal_mode=WAL;")
                cursor.execute("PRAGMA synchronous=NORMAL;")
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.close()

    return engine


_engine: Engine | None = None
_SessionFactory: sessionmaker[Session] | None = None


def get_engine(db_url: str | None = None) -> Engine:
    global _engine, _SessionFactory
    if db_url is not None:
        return create_db_engine(db_url)
    if _engine is None:
        _engine = create_db_engine()
        _SessionFactory = sessionmaker(
            bind=_engine, autoflush=False, autocommit=False, expire_on_commit=False
        )
    return _engine


def _apply_schema_migrations(eng: Engine) -> None:
    """Apply idempotent additive column migrations across all tables for existing databases."""
    inspector = sa_inspect(eng)
    existing_tables = set(inspector.get_table_names())
    is_sqlite = eng.dialect.name == "sqlite"
    int64_type = "INTEGER" if is_sqlite else "BIGINT"
    dt_type = "DATETIME" if is_sqlite else "TIMESTAMP WITH TIME ZONE"
    bool_false = "0" if is_sqlite else "FALSE"

    table_migrations: dict[str, list[tuple[str, str]]] = {
        "pass1_jobs": [
            ("endpoints_skipped", f"ALTER TABLE pass1_jobs ADD COLUMN endpoints_skipped {int64_type} DEFAULT 0"),
            ("resume_cursor", f"ALTER TABLE pass1_jobs ADD COLUMN resume_cursor {int64_type} DEFAULT 0"),
            ("completed_ahead_json", "ALTER TABLE pass1_jobs ADD COLUMN completed_ahead_json JSON DEFAULT '[]'"),
            ("last_checkpoint_at", f"ALTER TABLE pass1_jobs ADD COLUMN last_checkpoint_at {dt_type}"),
        ],
        "pass2_crawl_jobs": [
            ("rejected_findings_count", "ALTER TABLE pass2_crawl_jobs ADD COLUMN rejected_findings_count INTEGER DEFAULT 0"),
            ("gate_rejection_counts_json", "ALTER TABLE pass2_crawl_jobs ADD COLUMN gate_rejection_counts_json JSON DEFAULT '{}'"),
            ("browser_engine", "ALTER TABLE pass2_crawl_jobs ADD COLUMN browser_engine VARCHAR(64) DEFAULT 'selenium'"),
        ],
        "wiki_targets": [
            ("host_cluster_id", "ALTER TABLE wiki_targets ADD COLUMN host_cluster_id VARCHAR(128) DEFAULT ''"),
            ("detected_app_name", "ALTER TABLE wiki_targets ADD COLUMN detected_app_name VARCHAR(128)"),
            ("detected_app_category", "ALTER TABLE wiki_targets ADD COLUMN detected_app_category VARCHAR(64)"),
            ("detected_app_version", "ALTER TABLE wiki_targets ADD COLUMN detected_app_version VARCHAR(64)"),
            ("protocol_verdict", "ALTER TABLE wiki_targets ADD COLUMN protocol_verdict VARCHAR(64) DEFAULT 'UNVERIFIED'"),
            ("protocol_score", "ALTER TABLE wiki_targets ADD COLUMN protocol_score FLOAT DEFAULT 0.5"),
            ("protocol_details_json", "ALTER TABLE wiki_targets ADD COLUMN protocol_details_json JSON DEFAULT '{}'"),
            ("landing_screenshot_path", "ALTER TABLE wiki_targets ADD COLUMN landing_screenshot_path VARCHAR(1024)"),
            ("rejection_summary", "ALTER TABLE wiki_targets ADD COLUMN rejection_summary TEXT DEFAULT ''"),
            ("gate_rejection_counts_json", "ALTER TABLE wiki_targets ADD COLUMN gate_rejection_counts_json JSON DEFAULT '{}'"),
        ],
        "wiki_pages": [
            ("wiki_container_selector", "ALTER TABLE wiki_pages ADD COLUMN wiki_container_selector VARCHAR(128)"),
            ("browser_engine", "ALTER TABLE wiki_pages ADD COLUMN browser_engine VARCHAR(64) DEFAULT 'offline_selectolax'"),
            ("browser_verdict", "ALTER TABLE wiki_pages ADD COLUMN browser_verdict VARCHAR(64) DEFAULT 'SKIPPED'"),
            ("browser_score", "ALTER TABLE wiki_pages ADD COLUMN browser_score FLOAT DEFAULT 0.5"),
            ("screenshot_full_path", "ALTER TABLE wiki_pages ADD COLUMN screenshot_full_path VARCHAR(1024)"),
            ("screenshot_element_path", "ALTER TABLE wiki_pages ADD COLUMN screenshot_element_path VARCHAR(1024)"),
            ("cdp_network_summary_json", "ALTER TABLE wiki_pages ADD COLUMN cdp_network_summary_json JSON DEFAULT '{}'"),
            ("runtime_telemetry_json", "ALTER TABLE wiki_pages ADD COLUMN runtime_telemetry_json JSON DEFAULT '{}'"),
            ("is_static_asset", f"ALTER TABLE wiki_pages ADD COLUMN is_static_asset BOOLEAN DEFAULT {bool_false}"),
            ("is_error_or_tombstone", f"ALTER TABLE wiki_pages ADD COLUMN is_error_or_tombstone BOOLEAN DEFAULT {bool_false}"),
        ],
        "wiki_revisions": [
            ("isolated_wiki_prose_redacted", "ALTER TABLE wiki_revisions ADD COLUMN isolated_wiki_prose_redacted TEXT DEFAULT ''"),
            ("is_catchall_clone", f"ALTER TABLE wiki_revisions ADD COLUMN is_catchall_clone BOOLEAN DEFAULT {bool_false}"),
            ("canonical_clone_of", "ALTER TABLE wiki_revisions ADD COLUMN canonical_clone_of VARCHAR(2048)"),
            ("handle_was_sanitized", f"ALTER TABLE wiki_revisions ADD COLUMN handle_was_sanitized BOOLEAN DEFAULT {bool_false}"),
        ],
        "wiki_findings": [
            ("validation_verdict", "ALTER TABLE wiki_findings ADD COLUMN validation_verdict VARCHAR(32) DEFAULT 'VERIFIED_TRUE_POSITIVE'"),
            ("raw_confidence_score", "ALTER TABLE wiki_findings ADD COLUMN raw_confidence_score FLOAT DEFAULT 0.5"),
            ("score_breakdown_json", "ALTER TABLE wiki_findings ADD COLUMN score_breakdown_json JSON DEFAULT '{}'"),
            ("gate_decisions_json", "ALTER TABLE wiki_findings ADD COLUMN gate_decisions_json JSON DEFAULT '[]'"),
            ("semantic_status", "ALTER TABLE wiki_findings ADD COLUMN semantic_status VARCHAR(32) DEFAULT 'SEMANTIC_MATCH'"),
            ("semantic_reason", "ALTER TABLE wiki_findings ADD COLUMN semantic_reason TEXT DEFAULT ''"),
            ("corpus_score", "ALTER TABLE wiki_findings ADD COLUMN corpus_score FLOAT DEFAULT 0.0"),
            ("corpus_summary", "ALTER TABLE wiki_findings ADD COLUMN corpus_summary TEXT DEFAULT ''"),
            ("clean_matched_token", "ALTER TABLE wiki_findings ADD COLUMN clean_matched_token VARCHAR(512) DEFAULT ''"),
            ("focused_context_slice", "ALTER TABLE wiki_findings ADD COLUMN focused_context_slice TEXT DEFAULT ''"),
            ("enclosing_envelope_or_post", "ALTER TABLE wiki_findings ADD COLUMN enclosing_envelope_or_post TEXT DEFAULT ''"),
        ],
    }

    missing_stmts: list[str] = []
    for table_name, migrations in table_migrations.items():
        if table_name not in existing_tables:
            continue
        existing_cols = {c["name"] for c in inspector.get_columns(table_name)}
        for col, ddl in migrations:
            if col not in existing_cols:
                missing_stmts.append(ddl)

    if not missing_stmts:
        return
    with eng.begin() as conn:
        for ddl in missing_stmts:
            conn.execute(text(ddl))


def init_db(engine: Engine | None = None) -> Engine:
    """Create all ORM tables idempotently and migrate additive columns."""
    eng = engine or get_engine()
    Base.metadata.create_all(bind=eng)
    _apply_schema_migrations(eng)
    return eng


def SessionLocal(engine: Engine | None = None) -> Session:
    """Instantiate a new SQLAlchemy 2.0 Session."""
    global _SessionFactory
    if engine is not None:
        factory = sessionmaker(
            bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
        )
        return factory()
    if _SessionFactory is None:
        get_engine()
    assert _SessionFactory is not None
    return _SessionFactory()


@contextmanager
def get_session(engine: Engine | None = None) -> Generator[Session, None, None]:
    """Context manager yielding a managed SQLAlchemy 2.0 Session."""
    session = SessionLocal(engine=engine)
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def export_sqlite_snapshot_bytes(session: Session) -> bytes:
    """Create a binary SQLite database snapshot from the active SQLAlchemy session."""
    session.flush()
    conn = session.connection().connection
    driver_conn = getattr(conn, "driver_connection", None) or getattr(conn, "connection", None) or conn
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        dst = sqlite3.connect(str(tmp_path))
        try:
            sqlite_path = settings.sqlite_path
            if hasattr(driver_conn, "backup"):
                driver_conn.backup(dst)
            elif sqlite_path is not None and sqlite_path.is_file():
                src = sqlite3.connect(str(sqlite_path))
                try:
                    src.backup(dst)
                finally:
                    src.close()
        finally:
            dst.close()
        return tmp_path.read_bytes()
    finally:
        tmp_path.unlink(missing_ok=True)
