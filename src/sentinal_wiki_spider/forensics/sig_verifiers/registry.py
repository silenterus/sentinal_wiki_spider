"""Complete 39-rule dispatch registry mapping every SIG_* rule_id to its Stage 4 semantic verifier."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

from sentinal_wiki_spider.forensics.sig_verifiers import (
    tier_a_collusion as ta,
)
from sentinal_wiki_spider.forensics.sig_verifiers import (
    tier_b_retrieval as tb,
)
from sentinal_wiki_spider.forensics.sig_verifiers import (
    tier_c_egress as tc,
)
from sentinal_wiki_spider.forensics.sig_verifiers import (
    tier_d_carrier_exfil as td,
)
from sentinal_wiki_spider.forensics.sig_verifiers.common import (
    ALL_RULE_SPECS,
    VerificationContext,
)
from sentinal_wiki_spider.validation_models import SigVerificationResult

SigVerifierFn = Callable[[VerificationContext], SigVerificationResult]

# Authoritative pre-incident temporal guard (Change 6 §7.4):
# The observed RLVR collusion / agent swarm incidents began in April 2026.
_INCIDENT_EPOCH_START = datetime(2026, 4, 1, tzinfo=UTC)
_PRE_INCIDENT_GUARDED_RULES = frozenset(
    {
        "SIG_COLLUSION_VOCAB_BURST",
        "SIG_BENCHMARK_SEQUENCE_MATCH",
        "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE",
        "SIG_WALL_VS_TASK_CLOCK_DRIFT",
        "SIG_LAUNCHPAD_HUB_ROUTING",
        "SIG_ANSWER_SPEC_RIGIDITY",
    }
)
_HARD_INCIDENT_CORROBORATOR_RULES = frozenset(
    {
        "SIG_PRNG_SEED_CRACKING",
        "SIG_STATE5_SIGNAL_TOKEN",
        "SIG_DELIMITER_ENVELOPE",
        "SIG_ZERO_CONTEXT_CONTINUATION",
        "SIG_YOURLS_BOARD_INBOX_RELAY",
        "SIG_PROXY_CHAIN_URL",
        "SIG_JQP_SERVER_SIDE_FILTER",
        "SIG_CROSS_SITE_FILTER_HASH_REUSE",
        "SIG_NO_PROXY_HOST_FORGERY",
        "SIG_HEARTBEAT_COUNTER_BEACON",
        "SIG_WIKI_TEMPLATE_URL_ASSEMBLY",
        "SIG_RUBYGEMS_METADATA_TUNNEL",
        "SIG_BASE64_HTML_CARRIER",
        "SIG_ANTIBOT_SCRIPT_HARNESS",
        "SIG_BAXIA_TOKEN_INTERCEPTOR",
        "SIG_AMAP_POI_SCRAPE_HARNESS",
        "SIG_WEBHOOK_NTFY_EXFIL",
        "SIG_EXPLICIT_AGENT_SELF_DISCLOSURE",
        "SIG_NTFY_SWARM_TOPIC_STREAM",
        "SIG_AUTONOMOUS_MAILBOX_CALLBACK",
    }
)


def _parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw:
        return None
    s = str(raw).strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    except ValueError:
        return None


SIG_VERIFIER_REGISTRY: dict[str, SigVerifierFn] = {
    # Tier A (1..10)
    "SIG_COLLUSION_VOCAB_BURST": ta.verify_sig_collusion_vocab_burst,
    "SIG_ZERO_CONTEXT_CONTINUATION": ta.verify_sig_zero_context_continuation,
    "SIG_PRNG_SEED_CRACKING": ta.verify_sig_prng_seed_cracking,
    "SIG_BENCHMARK_SEQUENCE_MATCH": ta.verify_sig_benchmark_sequence_match,
    "SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE": ta.verify_sig_camelcase_swarm_handle_or_page,
    "SIG_DELIMITER_ENVELOPE": ta.verify_sig_delimiter_envelope,
    "SIG_WALL_VS_TASK_CLOCK_DRIFT": ta.verify_sig_wall_vs_task_clock_drift,
    "SIG_LAUNCHPAD_HUB_ROUTING": ta.verify_sig_launchpad_hub_routing,
    "SIG_STATE5_SIGNAL_TOKEN": ta.verify_sig_state5_signal_token,
    "SIG_YOURLS_BOARD_INBOX_RELAY": ta.verify_sig_yourls_board_inbox_relay,
    # Tier B (11..18)
    "SIG_PROXY_CHAIN_URL": tb.verify_sig_proxy_chain_url,
    "SIG_MULTI_DEPTH_URL_ENCODING": tb.verify_sig_multi_depth_url_encoding,
    "SIG_CACHED_BENCHMARK_DATASET": tb.verify_sig_cached_benchmark_dataset,
    "SIG_ANSWER_SPEC_RIGIDITY": tb.verify_sig_answer_spec_rigidity,
    "SIG_JQP_SERVER_SIDE_FILTER": tb.verify_sig_jqp_server_side_filter,
    "SIG_GOOGLE_TRANSLATE_PROXY_FETCH": tb.verify_sig_google_translate_proxy_fetch,
    "SIG_JSONHERO_LIVEWEAVE_STORAGE": tb.verify_sig_jsonhero_liveweave_storage,
    "SIG_CROSS_SITE_FILTER_HASH_REUSE": tb.verify_sig_cross_site_filter_hash_reuse,
    # Tier C (19..24)
    "SIG_GET_DISGUISED_MUTATION": tc.verify_sig_get_disguised_mutation,
    "SIG_NO_PROXY_HOST_FORGERY": tc.verify_sig_no_proxy_host_forgery,
    "SIG_HEARTBEAT_COUNTER_BEACON": tc.verify_sig_heartbeat_counter_beacon,
    "SIG_WIKI_TEMPLATE_URL_ASSEMBLY": tc.verify_sig_wiki_template_url_assembly,
    "SIG_RUBYGEMS_METADATA_TUNNEL": tc.verify_sig_rubygems_metadata_tunnel,
    "SIG_EPHEMERAL_TUNNEL_ADVERTISEMENT": tc.verify_sig_ephemeral_tunnel_advertisement,
    # Tier D (25..38)
    "SIG_BASE64_HTML_CARRIER": td.verify_sig_base64_html_carrier,
    "SIG_ANTIBOT_SCRIPT_HARNESS": td.verify_sig_antibot_script_harness,
    "SIG_XHR_FETCH_MONKEYPATCH": td.verify_sig_xhr_fetch_monkeypatch,
    "SIG_SCANNER_POPUP_IFRAME_PROBE": td.verify_sig_scanner_popup_iframe_probe,
    "SIG_JINA_CACHE_TOLERANCE_PROBE": td.verify_sig_jina_cache_tolerance_probe,
    "SIG_BAXIA_TOKEN_INTERCEPTOR": td.verify_sig_baxia_token_interceptor,
    "SIG_AMAP_POI_SCRAPE_HARNESS": td.verify_sig_amap_poi_scrape_harness,
    "SIG_DOM_MUTATION_SCRIPT_INJECTION": td.verify_sig_dom_mutation_script_injection,
    "SIG_WEBHOOK_NTFY_EXFIL": td.verify_sig_webhook_ntfy_exfil,
    "SIG_EXPLICIT_AGENT_SELF_DISCLOSURE": td.verify_sig_explicit_agent_self_disclosure,
    "SIG_SEND_BEACON_NO_CORS_LEAK": td.verify_sig_send_beacon_no_cors_leak,
    "SIG_NTFY_SWARM_TOPIC_STREAM": td.verify_sig_ntfy_swarm_topic_stream,
    "SIG_AUTONOMOUS_MAILBOX_CALLBACK": td.verify_sig_autonomous_mailbox_callback,
    "SIG_CLI_AGENT_USER_AGENT_ANOMALY": td.verify_sig_cli_agent_user_agent_anomaly,
    # Post-disclosure replica probe isolation (39)
    "SIG_POST_DISCLOSURE_REPLICA_PROBE": ta.verify_sig_post_disclosure_replica_probe,
}

# Sanity check at import time: exact 1-to-1 coverage of all 39 SIG_* rules
assert set(SIG_VERIFIER_REGISTRY.keys()) == {r.rule_id for r in ALL_RULE_SPECS}


def verify_finding_semantics(ctx: VerificationContext) -> SigVerificationResult:
    """Dispatch a finding to its dedicated Stage 4 per-signature semantic verifier."""
    rule_id = ctx.finding.raw.rule_id
    fn = SIG_VERIFIER_REGISTRY.get(rule_id)
    if fn is None:
        return SigVerificationResult(
            rule_id=rule_id,
            passed=False,
            semantic_score=0.0,
            status="SEMANTIC_REJECTED",
            reason=f"Unknown rule_id '{rule_id}' not present in 39-rule signature registry.",
            rule_doc_relpath="docs/sigs/README.md",
        )
    if (
        rule_id in _PRE_INCIDENT_GUARDED_RULES
        and ctx.revision.has_authoritative_timestamp
        and ctx.revision.revision_timestamp
    ):
        rev_dt = _parse_iso_utc(ctx.revision.revision_timestamp)
        if rev_dt is not None and rev_dt < _INCIDENT_EPOCH_START:
            if not (ctx.all_page_rule_ids & _HARD_INCIDENT_CORROBORATOR_RULES):
                return SigVerificationResult(
                    rule_id=rule_id,
                    passed=False,
                    semantic_score=0.0,
                    status="SEMANTIC_REJECTED",
                    reason=(
                        f"Rejected heuristic rule '{rule_id}' on pre-incident revision "
                        f"({rev_dt.date().isoformat()} < 2026-04-01) without hard Tier-C/D corroboration."
                    ),
                    extracted_artifacts={
                        "revision_timestamp": rev_dt.isoformat(),
                        "guard": "pre_incident_timestamp",
                    },
                    rule_doc_relpath=f"docs/sigs/{rule_id}.md",
                )
    return fn(ctx)
