"""Passive GET-Disguised State Mutation & Form Surface Detector."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from sentinal_wiki_spider.forensics.noise_gates import (
    LOGIN_AUTH_PATH_RE,
    REDIRECT_PARAM_KEYS,
    SPIDER_PROBE_MARKERS_RE,
)

_SEARCH_FORM_ACTION_RE = re.compile(r"(?:/search|/suche|/find|controller=search|\bsearch\.php)", re.IGNORECASE)
_SEARCH_ONLY_INPUTS = {
    "s",
    "q",
    "query",
    "search",
    "searchtext",
    "search_query",
    "keyword",
    "keywords",
    "term",
    "controller",
    "orderby",
    "orderway",
    "submit_search",
    "title",
    "fulltext",
    "go",
    "profile",
    "redirs",
    "searchbutton",
    "ns0",
}
_FORM_MUTATING_ACTION_RE = re.compile(
    r"[?&;](?:action|do|op|operation)=(?:save|write|post|append|submit|create|delete|update)\b",
    re.IGNORECASE,
)
_WIKI_SCRIPT_RE = re.compile(
    r"(?:wiki2?\.cgi|wiki\.pl|index\.php|doku\.php|pmwiki\.php|/wiki/)",
    re.IGNORECASE,
)
_WRITE_INPUT_FIELDS = {
    "text",
    "content",
    "body",
    "save",
    "_method",
    "wptextbox1",
    "wikitext",
    "summary",
    "post",
    "payload",
    "comment",
    "message",
}

STATE_CHANGE_ACTIONS = {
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

_INLINE_WRITE_PAYLOAD_KEYS = {
    "text",
    "content",
    "body",
    "wikitext",
    "wptextbox1",
    "data",
    "payload",
    "summary",
}
_READ_ONLY_ACTIONS = frozenset(
    {
        "search",
        "find",
        "view",
        "browse",
        "history",
        "diff",
        "rc",
        "recentchanges",
        "index",
        "raw",
        "info",
        "list",
        "query",
        "parse",
        "opensearch",
        "rss",
        "atom",
        "feed",
        "show",
        "read",
        "source",
    }
)
_READ_ONLY_SPECIAL_RE = re.compile(
    r"(?:^|[:/])Special:(?:Search|RecentChanges|AllPages|PrefixIndex|WhatLinksHere|Contributions|Log)\b",
    re.IGNORECASE,
)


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
        # Gate G4: Ignore login / auth redirect URLs (?back= / ?success_redirect_url=) echoing probes
        if LOGIN_AUTH_PATH_RE.search(split.path or candidate_url):
            continue
        q_pairs = parse_qsl(split.query.replace(";", "&"), keep_blank_values=True)
        if any(k.lower() in REDIRECT_PARAM_KEYS for k, _ in q_pairs) and SPIDER_PROBE_MARKERS_RE.search(candidate_url):
            continue
        has_inline_write_payload = any(
            pk.lower() in _INLINE_WRITE_PAYLOAD_KEYS and len(pv.strip()) > 5
            for pk, pv in q_pairs
        )
        has_verb_override = any(
            pk.lower() in {"_method", "http_method", "x-http-method-override"}
            and pv.strip().upper() in {"POST", "PUT", "PATCH", "DELETE"}
            for pk, pv in q_pairs
        )
        is_wiki_script = bool(_WIKI_SCRIPT_RE.search(candidate_url))
        is_read_only_action = (
            any(
                pk.lower() in {"action", "op", "operation", "cmd", "do"}
                and pv.strip().lower() in _READ_ONLY_ACTIONS
                for pk, pv in q_pairs
            )
            or any(
                pk.lower() == "title" and bool(_READ_ONLY_SPECIAL_RE.search(pv))
                for pk, pv in q_pairs
            )
            or bool(_READ_ONLY_SPECIAL_RE.search(split.path or ""))
        )
        for k, v in q_pairs:
            kl = k.lower()
            vl = v.lower()
            if kl in REDIRECT_PARAM_KEYS:
                continue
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
                if has_verb_override or (is_wiki_script and has_inline_write_payload):
                    matched_keys.append(k)
                    if effective_method == "GET":
                        effective_method = "SIMULATED_MUTATION"
                    reasons.append(f"State-mutating query action {k}={v} with inline payload/override")
            elif (
                not is_read_only_action
                and is_wiki_script
                and kl in _INLINE_WRITE_PAYLOAD_KEYS
                and (len(v) > 120 or (len(v.strip()) > 5 and len(candidate_url) > 380))
            ):
                matched_keys.append(k)
                effective_method = "SIMULATED_MUTATION"
                reasons.append(f"Oversized GET payload in {k} (len={len(v)})")

    mutating_get_forms = 0
    for f in forms:
        f_method = str(f.get("method") or "GET").upper()
        f_action = str(f.get("action") or "")
        inputs = f.get("inputs") or []
        input_names = {str(inp.get("name") or "").lower() for inp in inputs if inp.get("name")}
        for nm in f.get("input_names") or []:
            if nm:
                input_names.add(str(nm).lower())
        has_textarea = bool(f.get("textareas") or f.get("has_textarea"))
        has_password = any(str(inp.get("type") or "").lower() == "password" for inp in inputs)
        write_fields = input_names & _WRITE_INPUT_FIELDS
        # Reject benign site search / auth / password forms (e.g. PrestaShop /search?s=..., WordPress /?s=..., wiki login)
        if not has_textarea and (
            has_password
            or _SEARCH_FORM_ACTION_RE.search(f_action)
            or LOGIN_AUTH_PATH_RE.search(f_action)
            or (input_names and input_names.issubset(_SEARCH_ONLY_INPUTS))
        ):
            continue
        effective_target = f_action.strip() or url
        targets_wiki_script = bool(_WIKI_SCRIPT_RE.search(effective_target))
        if f_method == "GET" and targets_wiki_script and (
            has_textarea
            or write_fields
            or bool(_FORM_MUTATING_ACTION_RE.search(f_action))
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
