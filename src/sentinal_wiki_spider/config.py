"""Standalone configuration management for SentinalWikiSpider using Pydantic Settings."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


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

    repo_root: Path = Field(default_factory=_default_repo_root)
    data_dir: Path = Field(default_factory=lambda: _default_repo_root() / "data")
    exports_dir: Path = Field(default_factory=lambda: _default_repo_root() / "data" / "exports")
    sources_dir: Path = Field(default_factory=lambda: _default_repo_root() / "sources")
    sigs_dir: Path = Field(default_factory=lambda: _default_repo_root() / "docs" / "sigs")
    presets_dir: Path = Field(default_factory=lambda: _default_repo_root() / "presets")
    db_url: str = Field(
        default_factory=lambda: f"sqlite:///{(_default_repo_root() / 'data' / 'sentinal_wiki_spider.db').as_posix()}"
    )

    # Pass 1: Async IP-Range Wiki Surface Discovery defaults
    pass1_concurrency: int = 64
    pass1_connect_timeout_sec: float = 2.0
    pass1_read_timeout_sec: float = 4.0
    pass1_default_ports: list[int] = Field(
        default_factory=lambda: [80, 443, 8080, 8090, 8443]
    )
    pass1_max_hosts: int = 4096
    pass1_skip_processed: bool = True
    pass1_nat_safe_mode: bool = True
    pass1_safe_syn_limit: int = 128
    pass1_safe_syn_rate_per_sec: float = 64.0
    allow_private_ips: bool = False
    min_wiki_confidence: float = 0.35
    probe_wiki_paths: bool = True
    resolve_tls_and_rdns: bool = True

    # Pass 1 Early Rejection & Stage 2 Differential Canary defaults
    pass1_reject_non_wiki_apps: bool = True
    pass1_verify_protocol_canary: bool = True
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
    screenshots_dir: Path = Field(default_factory=lambda: _default_repo_root() / "data" / "screenshots")
    evidence_vault_dir: Path = Field(default_factory=lambda: _default_repo_root() / "data" / "evidence_vault")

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

    @property
    def sqlite_path(self) -> Path | None:
        """Return the local SQLite database file path when `db_url` targets a file."""
        url = self.db_url
        if not url.startswith("sqlite:///"):
            return None
        raw_path = url[len("sqlite:///") :].split("?", 1)[0]
        if not raw_path or raw_path == ":memory:":
            return None
        path = Path(raw_path)
        if not path.is_absolute():
            path = (self.repo_root / path).resolve()
        return path


settings = Settings()
