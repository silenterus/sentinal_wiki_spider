"""Passive GET-Disguised State Mutation & Form Surface Detector."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from sentinal_wiki_spider.forensics.signatures import MUTATION_QUERY_KEYS

STATE_CHANGE_ACTIONS = {
    "edit",
    "save",
    "submit",
    "post",
    "write",
    "append",
    "create",
    "delete",
    "update",
    "revert",
    "comment",
}


@dataclass
class MutationProbeFinding:
    is_get_mutation_candidate: bool
    effective_method: str  # GET | POST | PUT | DELETE | SIMULATED_MUTATION
    matched_query_keys: list[str]
    matched_forms_count: int
    reason: str
    url_length: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def inspect_url_and_forms_for_get_mutation(
    url: str,
    forms: list[dict[str, Any]] | None = None,
    links: list[str] | None = None,
) -> MutationProbeFinding:
    """Passively inspect a wiki URL, its `<form>` elements, and links for GET-disguised mutations."""
    forms = forms or []
    links = links or []

    matched_keys: list[str] = []
    effective_method = "GET"
    reasons: list[str] = []

    all_urls = [url] + links[:100]
    for candidate_url in all_urls:
        if not candidate_url:
            continue
        try:
            split = urlsplit(candidate_url)
        except ValueError:
            continue
        if not split.query:
            continue
        q_pairs = parse_qsl(split.query.replace(";", "&"), keep_blank_values=True)
        for k, v in q_pairs:
            kl = k.lower()
            vl = v.lower()
            if kl in {"_method", "http_method", "x-http-method-override"} and vl.upper() in {
                "POST",
                "PUT",
                "PATCH",
                "DELETE",
            }:
                matched_keys.append(k)
                effective_method = vl.upper()
                reasons.append(f"Query verb override {k}={v}")
            elif kl in {"action", "op", "operation"} and vl in STATE_CHANGE_ACTIONS:
                matched_keys.append(k)
                effective_method = "SIMULATED_MUTATION"
                reasons.append(f"State-mutating query action {k}={v}")
            elif kl in MUTATION_QUERY_KEYS and (len(v) > 120 or len(candidate_url) > 380):
                matched_keys.append(k)
                effective_method = "SIMULATED_MUTATION"
                reasons.append(f"Oversized GET payload in {k} (len={len(v)})")

    mutating_get_forms = 0
    for f in forms:
        f_method = str(f.get("method") or "GET").upper()
        f_action = str(f.get("action") or "")
        inputs = f.get("inputs") or []
        input_names = {str(inp.get("name") or "").lower() for inp in inputs}
        has_textarea = bool(f.get("textareas"))
        if f_method == "GET" and (
            has_textarea
            or (input_names & {"text", "content", "body", "payload", "comment", "message", "_method", "save"})
            or any(act in f_action.lower() for act in ("save", "write", "post", "append"))
        ):
            mutating_get_forms += 1
            if effective_method == "GET":
                effective_method = "SIMULATED_MUTATION"
            reasons.append(f"GET form submitting mutation fields ({', '.join(sorted(input_names)[:4])})")

    dedup_keys = list(dict.fromkeys(matched_keys))
    is_candidate = bool(dedup_keys or mutating_get_forms > 0)
    return MutationProbeFinding(
        is_get_mutation_candidate=is_candidate,
        effective_method=effective_method,
        matched_query_keys=dedup_keys,
        matched_forms_count=mutating_get_forms,
        reason="; ".join(dict.fromkeys(reasons))[:500] if reasons else "Standard read-only GET surface",
        url_length=len(url),
    )
