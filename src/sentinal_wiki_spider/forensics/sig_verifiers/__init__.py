"""Stage 4 Per-Signature Semantic Verification Registry covering all 39 SIG_* rules."""

from __future__ import annotations

from sentinal_wiki_spider.forensics.sig_verifiers.common import (
    ALL_38_RULE_SPECS,
    ALL_RULE_SPECS,
    BUILTIN_RECOVERED_SEQUENCES,
    RULE_SPEC_BY_ID,
    BenchmarkSequence,
    RuleSpec,
    VerificationContext,
    load_recovered_sequences_from_tsv,
    try_decode_b64,
    unwrap_carrier_layers,
    unwrap_percent_all,
)
from sentinal_wiki_spider.forensics.sig_verifiers.registry import (
    SIG_VERIFIER_REGISTRY,
    SigVerifierFn,
    verify_finding_semantics,
)

SIG_VERIFIERS = SIG_VERIFIER_REGISTRY

__all__ = [
    "ALL_38_RULE_SPECS",
    "ALL_RULE_SPECS",
    "BUILTIN_RECOVERED_SEQUENCES",
    "RULE_SPEC_BY_ID",
    "SIG_VERIFIERS",
    "SIG_VERIFIER_REGISTRY",
    "BenchmarkSequence",
    "RuleSpec",
    "SigVerifierFn",
    "VerificationContext",
    "load_recovered_sequences_from_tsv",
    "try_decode_b64",
    "unwrap_carrier_layers",
    "unwrap_percent_all",
    "verify_finding_semantics",
]
