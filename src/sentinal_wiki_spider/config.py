"""Standalone configuration management for SentinalWikiSpider (Pass 2) using Pydantic Settings."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine.url import make_url


def _default_repo_root() -> Path:
    """Resolve workspace root when inside `src/sentinal_wiki_spider`, CWD when installed, or package parent."""
    pkg_dir = Path(__file__).resolve().parent
    if pkg_dir.parent.name == "src":
        return pkg_dir.parent.parent
    if pkg_dir.parent.name in {"site-packages", "dist-packages"}:
        return Path.cwd()
    return pkg_dir


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="WIKI_SPIDER_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Paths & Database
    repo_root: Path = Field(default_factory=_default_repo_root)
    data_dir: Path = Field(default_factory=lambda: _default_repo_root() / "data")
    exports_dir: Path = Field(default_factory=lambda: _default_repo_root() / "data" / "exports")
    presets_dir: Path = Field(default_factory=lambda: _default_repo_root() / "presets")
    sources_dir: Path = Field(default_factory=lambda: _default_repo_root() / "sources")
    sigs_dir: Path = Field(default_factory=lambda: _default_repo_root() / "docs" / "sigs")
    db_url: str = Field(
        default_factory=lambda: f"sqlite:///{(_default_repo_root() / 'data' / 'sentinal_wiki_spider.db').as_posix()}"
    )

    # Upstream Pass 1 Integration & Target Filtering
    pass1_api_url: str = "http://127.0.0.1:8765"
    min_wiki_confidence: float = 0.35
    canary_simhash_threshold: int = 3
    canary_jaccard_threshold: float = 0.90
    deduplicate_host_clusters: bool = True

    # Pass 2: Deep Wiki Crawl & Selenium 4 + CDP Verification defaults
    pass2_concurrency: int = 16
    pass2_max_pages_per_wiki: int = 30
    pass2_max_depth: int = 2
    pass2_request_timeout_sec: float = 30.0
    follow_revision_history: bool = True
    fetch_raw_wikitext: bool = True
    min_ai_confirm_score: float = 0.45

    # Pass 2 Selenium 4 + CDP Deep Browser Analysis defaults
    pass2_browser_engine: Literal["selenium", "hybrid", "playwright", "httpx"] = "selenium"
    pass2_browser_pool_size: int = 2
    pass2_headless: bool = True
    pass2_browser_page_timeout_sec: float = 30.0
    pass2_render_settle_ms: int = 350
    pass2_carrier_sandbox_wait_ms: int = 1500
    pass2_capture_screenshots: bool = True
    pass2_capture_cdp_har: bool = True
    pass2_window_width: int = 1440
    pass2_window_height: int = 900
    screenshots_dir: Path = Field(
        default_factory=lambda: _default_repo_root() / "data" / "screenshots"
    )
    evidence_vault_dir: Path = Field(
        default_factory=lambda: _default_repo_root() / "data" / "evidence_vault"
    )

    # Inline Stage 4/5/6 Verification & Scoring thresholds
    verified_tp_threshold: float = 0.80
    corroborated_suspicious_threshold: float = 0.50
    needs_llm_review_threshold: float = 0.25
    persist_rejected_findings: bool = False
    context_slice_radius: int = 400
    max_clean_evidence_chars: int = 2400

    # Forensics & Redaction defaults
    enable_redaction: bool = True
    max_base64_depth: int = 6
    max_url_unquote_depth: int = 5
    context_search_window: int = 1200

    # Optional LLM Portrait Generation (disabled unless API key is configured)
    llm_api_key: str = ""
    llm_api_url: str = "https://api.openai.com/v1/chat/completions"
    llm_model: str = "gpt-4o-mini"

    # Web UI / API Server settings
    host: str = "127.0.0.1"
    port: int = 8766

    @model_validator(mode="after")
    def _derive_paths_from_root_and_data_dir(self) -> Settings:
        """Propagate overridden `repo_root` / `data_dir` into unset derived path and DB defaults."""
        if "data_dir" not in self.model_fields_set:
            self.data_dir = self.repo_root / "data"
        if "exports_dir" not in self.model_fields_set:
            self.exports_dir = self.data_dir / "exports"
        if "screenshots_dir" not in self.model_fields_set:
            self.screenshots_dir = self.data_dir / "screenshots"
        if "evidence_vault_dir" not in self.model_fields_set:
            self.evidence_vault_dir = self.data_dir / "evidence_vault"
        if "presets_dir" not in self.model_fields_set:
            self.presets_dir = self.repo_root / "presets"
        if "sources_dir" not in self.model_fields_set:
            self.sources_dir = self.repo_root / "sources"
        if "sigs_dir" not in self.model_fields_set:
            self.sigs_dir = self.repo_root / "docs" / "sigs"
        if "db_url" not in self.model_fields_set:
            self.db_url = (
                f"sqlite:///{(self.data_dir.resolve() / 'sentinal_wiki_spider.db').as_posix()}"
            )
        return self

    @property
    def sqlite_path(self) -> Path | None:
        """Return the local SQLite database file path when `db_url` targets a file."""
        try:
            sa_url = make_url(self.db_url)
        except Exception:
            return None
        if sa_url.get_backend_name() != "sqlite":
            return None
        db = sa_url.database
        if not db or db in (":memory:", "file::memory:"):
            return None
        if db.startswith("file:"):
            mode_val = sa_url.query.get("mode", "")
            if isinstance(mode_val, (list, tuple)):
                mode_str = str(mode_val[0]).lower() if mode_val else ""
            else:
                mode_str = str(mode_val).lower()
            if mode_str == "memory":
                return None
            db = db[len("file:") :]
            if not db or db == ":memory:":
                return None
        path = Path(db)
        if not path.is_absolute():
            path = (self.repo_root / path).resolve()
        return path


settings = Settings()
