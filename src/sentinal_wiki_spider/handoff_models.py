"""Canonical Pass 1 -> Pass 2 Handoff Schema (v1.0)."""

from __future__ import annotations

import copy
import math
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

# Only neutral blank-string / empty-container fields normalize explicit None -> default.
# Verdict, boolean, and score fields (is_alive, is_wiki, pass1_status, wiki_engine,
# protocol_verdict, protocol_score) must NEVER silently turn None into confirmed-wiki values.
_NONE_TO_NEUTRAL_DEFAULT_FIELDS = frozenset(
    {
        "schema_version",
        "ip_address",
        "cidr_subnet",
        "hostname",
        "discovered_urls",
        "tls_san_dns",
        "host_cluster_id",
        "protocol_details",
        "rejection_summary",
        "gate_rejection_counts",
        "probe_paths_hit",
        "pass1_matched_rules",
        "response_snippet_redacted",
    }
)


def _format_utc_iso(value: datetime) -> str:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC).isoformat()
    return value.astimezone(UTC).isoformat()


def _validate_json_finite(value: Any, *, field_path: str) -> None:
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError(f"Non-finite float value is not allowed in {field_path}: {value!r}")
    if isinstance(value, dict):
        for k, v in value.items():
            _validate_json_finite(v, field_path=f"{field_path}.{k}")
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _validate_json_finite(item, field_path=f"{field_path}[{idx}]")


class DiscoveredWikiTargetRecord(BaseModel):
    """Self-contained Pass 1 discovery record consumed by Pass 2 deep crawling."""

    model_config = ConfigDict(extra="ignore")

    schema_version: str = "1.0"

    # Pass 1 provenance
    source_pass1_target_id: int | None = None
    source_pass1_job_id: int | None = None
    last_probed_at: str | None = None

    # Network & TLS/rDNS identity
    ip_address: str = ""
    cidr_subnet: str = ""
    port: int = Field(default=80, ge=0, le=65535)
    scheme: str = "http"
    hostname: str = ""
    candidate_url: str
    discovered_urls: list[str] = Field(default_factory=list)
    tls_subject_cn: str | None = None
    tls_san_dns: list[str] = Field(default_factory=list)
    reverse_dns: str | None = None
    http_status: int | None = None
    server_header: str | None = None
    is_alive: bool = True
    error_reason: str | None = None

    # Pass 1 4-Layer Wiki Fingerprint & Gate G5 / Stage 2 Protocol Canary Verdict
    is_wiki: bool = True
    pass1_status: str = "wiki_confirmed"  # wiki_confirmed | wiki_requires_login | bot_challenged | non_wiki_http | non_wiki_app_shell | false_wiki_catchall | false_wiki_non_wiki_app | unreachable
    wiki_engine: str = "generic_wiki"  # usemod_prowiki | oddmuse | mediawiki | dokuwiki | pmwiki | moinmoin | generic_wiki | none
    wiki_confidence_score: float = Field(default=0.0, ge=0.0, le=1.0, allow_inf_nan=False)
    host_cluster_id: str = ""
    detected_app_name: str | None = None
    detected_app_category: str | None = None
    detected_app_version: str | None = None
    protocol_verdict: str = "CONFIRMED_LIVE_WIKI"
    protocol_score: float = Field(default=0.95, ge=0.0, le=1.0, allow_inf_nan=False)
    protocol_details: dict[str, Any] = Field(default_factory=dict)
    rejection_summary: str = ""
    gate_rejection_counts: dict[str, int] = Field(default_factory=dict)

    # Canonical Entrypoints & Write Surface Flags for Pass 2 Frontier Seeding
    page_title: str | None = None
    has_open_write_surface: bool = False
    is_get_mutation_candidate: bool = False
    recent_changes_url: str | None = None
    page_index_url: str | None = None
    api_endpoint_url: str | None = None
    probe_paths_hit: list[str] = Field(default_factory=list)
    pass1_ai_hint_score: float = Field(default=0.0, ge=0.0, le=1.0, allow_inf_nan=False)
    pass1_matched_rules: list[str] = Field(default_factory=list)
    response_snippet_redacted: str = ""

    @model_validator(mode="before")
    @classmethod
    def _normalize_legacy_or_serialized_dict(cls, value: Any) -> Any:
        if not isinstance(value, dict):
            return value
        data = dict(value)
        if data.get("source_pass1_target_id") is None and data.get("id") is not None:
            data["source_pass1_target_id"] = data["id"]
        if data.get("source_pass1_job_id") is None and data.get("pass1_job_id") is not None:
            data["source_pass1_job_id"] = data["pass1_job_id"]
        if isinstance(data.get("last_probed_at"), datetime):
            data["last_probed_at"] = _format_utc_iso(data["last_probed_at"])
        for key in _NONE_TO_NEUTRAL_DEFAULT_FIELDS:
            if key in data and data[key] is None:
                data.pop(key)
        if isinstance(data.get("protocol_details"), dict):
            data["protocol_details"] = copy.deepcopy(data["protocol_details"])
        if isinstance(data.get("gate_rejection_counts"), dict):
            data["gate_rejection_counts"] = dict(data["gate_rejection_counts"])
        return data

    @field_validator("protocol_details")
    @classmethod
    def _reject_non_finite_protocol_details(cls, value: dict[str, Any]) -> dict[str, Any]:
        _validate_json_finite(value, field_path="protocol_details")
        return value


class Pass1HandoffBundle(BaseModel):
    """Envelope format when exporting a JSON bundle of Pass 1 targets."""

    model_config = ConfigDict(extra="ignore")

    schema_version: str = "1.0"
    exported_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    source_service: str = "sentinal-wiki-crawler"
    pass1_job_id: int | None = None
    total_targets: int = 0
    targets: list[DiscoveredWikiTargetRecord] = Field(default_factory=list)

    @model_validator(mode="after")
    def _sync_total_targets(self) -> Pass1HandoffBundle:
        if "total_targets" not in self.model_fields_set and self.targets:
            self.total_targets = len(self.targets)
        return self
