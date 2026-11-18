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
    """Apply idempotent additive column migrations for existing databases."""
    inspector = sa_inspect(eng)
    if "pass1_jobs" not in inspector.get_table_names():
        return
    existing_cols = {c["name"] for c in inspector.get_columns("pass1_jobs")}
    is_sqlite = eng.dialect.name == "sqlite"
    int64_type = "INTEGER" if is_sqlite else "BIGINT"
    dt_type = "DATETIME" if is_sqlite else "TIMESTAMP WITH TIME ZONE"
    migrations = [
        ("endpoints_skipped", f"ALTER TABLE pass1_jobs ADD COLUMN endpoints_skipped {int64_type} DEFAULT 0"),
        ("resume_cursor", f"ALTER TABLE pass1_jobs ADD COLUMN resume_cursor {int64_type} DEFAULT 0"),
        ("completed_ahead_json", "ALTER TABLE pass1_jobs ADD COLUMN completed_ahead_json JSON DEFAULT '[]'"),
        ("last_checkpoint_at", f"ALTER TABLE pass1_jobs ADD COLUMN last_checkpoint_at {dt_type}"),
    ]
    missing_stmts = [ddl for col, ddl in migrations if col not in existing_cols]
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
