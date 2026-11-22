"""SQLAlchemy 2.0 Engine and Session management for SentinalWikiSpider (Pass 2)."""

from __future__ import annotations

import sqlite3
import tempfile
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.engine.url import make_url
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from sentinal_wiki_spider.db.models import Base


def _resolve_default_db_url() -> str:
    try:
        from sentinal_wiki_spider.config import settings

        return settings.db_url
    except ImportError:
        pkg_root = Path(__file__).resolve().parents[3]
        return f"sqlite:///{(pkg_root / 'data' / 'sentinal_wiki_spider.db').as_posix()}"


def create_db_engine(db_url: str | None = None, echo: bool = False) -> Engine:
    """Create a SQLAlchemy 2.0 Engine configured for SQLite WAL, in-memory SQLite, or PostgreSQL."""
    url = db_url or _resolve_default_db_url()
    sa_url = make_url(url)
    is_sqlite = sa_url.get_backend_name() == "sqlite"
    is_memory = is_sqlite and sa_url.database in (None, "", ":memory:")

    if is_sqlite and not is_memory and sa_url.database:
        db_file = Path(sa_url.database)
        db_file.parent.mkdir(parents=True, exist_ok=True)

    connect_args: dict[str, object] = {}
    engine_kwargs: dict[str, object] = {
        "echo": echo,
        "future": True,
        "pool_pre_ping": True,
    }
    if is_sqlite:
        connect_args["check_same_thread"] = False
        connect_args["timeout"] = 30
        if is_memory:
            engine_kwargs["poolclass"] = StaticPool

    engine = create_engine(url, connect_args=connect_args, **engine_kwargs)

    if is_sqlite:
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            try:
                if not is_memory:
                    cursor.execute("PRAGMA journal_mode=WAL;")
                    cursor.execute("PRAGMA synchronous=NORMAL;")
                cursor.execute("PRAGMA foreign_keys=ON;")
            finally:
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


def reset_engine() -> None:
    """Dispose and clear cached module-level engine/session factory (useful for tests)."""
    global _engine, _SessionFactory
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _SessionFactory = None


def _apply_schema_migrations(eng: Engine) -> None:
    """Apply idempotent additive column and index migrations across Pass 2 tables for existing/shared DBs."""
    inspector = sa_inspect(eng)
    existing_tables = set(inspector.get_table_names())
    is_sqlite = eng.dialect.name == "sqlite"
    dt_type = "DATETIME" if is_sqlite else "TIMESTAMP WITH TIME ZONE"
    bool_false = "0" if is_sqlite else "FALSE"

    table_migrations: dict[str, list[tuple[str, str]]] = {
        "pass2_crawl_jobs": [
            ("rejected_findings_count", "ALTER TABLE pass2_crawl_jobs ADD COLUMN rejected_findings_count INTEGER DEFAULT 0"),
            ("gate_rejection_counts_json", "ALTER TABLE pass2_crawl_jobs ADD COLUMN gate_rejection_counts_json JSON DEFAULT '{}'"),
            ("browser_engine", "ALTER TABLE pass2_crawl_jobs ADD COLUMN browser_engine VARCHAR(64) DEFAULT 'selenium'"),
        ],
        "wiki_targets": [
            ("source_pass1_target_id", "ALTER TABLE wiki_targets ADD COLUMN source_pass1_target_id INTEGER"),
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
            (
                "pass2_job_id",
                "ALTER TABLE wiki_targets ADD COLUMN pass2_job_id INTEGER REFERENCES pass2_crawl_jobs(id) ON DELETE SET NULL",
            ),
            ("pass2_status", "ALTER TABLE wiki_targets ADD COLUMN pass2_status VARCHAR(32) DEFAULT 'not_started'"),
            ("ai_verdict", "ALTER TABLE wiki_targets ADD COLUMN ai_verdict VARCHAR(32) DEFAULT 'unverified'"),
            ("ai_activity_score", "ALTER TABLE wiki_targets ADD COLUMN ai_activity_score FLOAT DEFAULT 0.0"),
            ("dominant_population", "ALTER TABLE wiki_targets ADD COLUMN dominant_population VARCHAR(32) DEFAULT 'benign'"),
            ("pages_crawled_count", "ALTER TABLE wiki_targets ADD COLUMN pages_crawled_count INTEGER DEFAULT 0"),
            ("revisions_analyzed_count", "ALTER TABLE wiki_targets ADD COLUMN revisions_analyzed_count INTEGER DEFAULT 0"),
            ("findings_count", "ALTER TABLE wiki_targets ADD COLUMN findings_count INTEGER DEFAULT 0"),
            ("agent_handles_count", "ALTER TABLE wiki_targets ADD COLUMN agent_handles_count INTEGER DEFAULT 0"),
            ("pass2_matched_rules_json", "ALTER TABLE wiki_targets ADD COLUMN pass2_matched_rules_json JSON DEFAULT '[]'"),
            ("last_crawled_at", f"ALTER TABLE wiki_targets ADD COLUMN last_crawled_at {dt_type}"),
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

    wiki_targets_pass2_indexes: list[tuple[str, str]] = [
        (
            "ix_wiki_targets_source_pass1_target_id",
            "CREATE INDEX IF NOT EXISTS ix_wiki_targets_source_pass1_target_id ON wiki_targets (source_pass1_target_id)",
        ),
        (
            "ix_wiki_targets_pass2_job_id",
            "CREATE INDEX IF NOT EXISTS ix_wiki_targets_pass2_job_id ON wiki_targets (pass2_job_id)",
        ),
        (
            "ix_wiki_targets_pass2_status",
            "CREATE INDEX IF NOT EXISTS ix_wiki_targets_pass2_status ON wiki_targets (pass2_status)",
        ),
        (
            "ix_wiki_targets_ai_verdict",
            "CREATE INDEX IF NOT EXISTS ix_wiki_targets_ai_verdict ON wiki_targets (ai_verdict)",
        ),
        (
            "ix_wiki_targets_ai_activity_score",
            "CREATE INDEX IF NOT EXISTS ix_wiki_targets_ai_activity_score ON wiki_targets (ai_activity_score)",
        ),
        (
            "ix_wiki_targets_dominant_population",
            "CREATE INDEX IF NOT EXISTS ix_wiki_targets_dominant_population ON wiki_targets (dominant_population)",
        ),
    ]

    missing_stmts: list[str] = []
    for table_name, migrations in table_migrations.items():
        if table_name not in existing_tables:
            continue
        existing_cols = {c["name"] for c in inspector.get_columns(table_name)}
        for col, ddl in migrations:
            if col not in existing_cols:
                missing_stmts.append(ddl)

    if "wiki_targets" in existing_tables:
        existing_indexes = {idx["name"] for idx in inspector.get_indexes("wiki_targets") if idx.get("name")}
        for idx_name, idx_ddl in wiki_targets_pass2_indexes:
            if idx_name not in existing_indexes:
                missing_stmts.append(idx_ddl)

    if not missing_stmts:
        return
    with eng.begin() as conn:
        for ddl in missing_stmts:
            conn.execute(text(ddl))


def init_db(engine: Engine | None = None) -> Engine:
    """Create all Pass 2 ORM tables idempotently and migrate additive columns."""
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
    """Create a binary SQLite database snapshot from the active SQLAlchemy session.

    Note: commits any pending SQLAlchemy transaction before running `sqlite3.Connection.backup()`
    so SQLite cannot self-deadlock on an uncommitted write lock held by the same connection.
    """
    bind = session.get_bind()
    if bind.dialect.name != "sqlite":
        raise RuntimeError(
            f"SQLite snapshot export requires a SQLite session, got dialect '{bind.dialect.name}'."
        )
    if session.new or session.dirty or session.deleted:
        session.flush()
    if session.in_transaction():
        session.commit()

    raw_conn = session.connection().connection
    driver_conn = (
        getattr(raw_conn, "driver_connection", None)
        or getattr(raw_conn, "connection", None)
        or raw_conn
    )
    if getattr(driver_conn, "in_transaction", False):
        driver_conn.commit()
    if getattr(driver_conn, "in_transaction", False):
        raise RuntimeError(
            "Refusing to run SQLite backup while an uncommitted transaction is still active."
        )
    if not hasattr(driver_conn, "backup"):
        raise RuntimeError("Active SQLite DBAPI connection does not support backup().")

    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        dst = sqlite3.connect(str(tmp_path))
        try:
            driver_conn.backup(dst)
        finally:
            dst.close()
        return tmp_path.read_bytes()
    finally:
        tmp_path.unlink(missing_ok=True)
