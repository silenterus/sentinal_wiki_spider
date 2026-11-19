"""Gate G6: Synthetic Non-Wiki Handle Sanitizer.

Filters out JS reserved words, DOM/CSS keywords, numeric literals, filenames,
and non-wiki boilerplate words accidentally captured by regex fallback author
extractors so they never pollute `handle_profiles` or LLM portraits.
"""

from __future__ import annotations

import re

SYNTHETIC_HANDLE_EXACT: set[str] = {
    # JS reserved words & builtins
    "node", "object", "null", "undefined", "true", "false", "window", "document",
    "function", "return", "var", "let", "const", "class", "this", "super",
    "prototype", "array", "string", "number", "boolean", "math", "json",
    "promise", "error", "regexp", "date", "symbol", "map", "set", "event",
    "element", "console", "module", "exports", "require", "default", "async",
    "await", "typeof", "void", "delete", "new", "try", "catch", "finally",
    "throw", "switch", "case", "break", "continue", "while", "for", "else", "if",
    # CSS / DOM / JS libraries / CMS tokens
    "visible", "hidden", "none", "auto", "inherit", "block", "inline", "flex",
    "grid", "sr7", "libtiff", "tinymce", "jquery", "plesk", "prestashop",
    "yoast", "wordpress", "revslider", "bootstrap", "webpack",
    # Non-wiki German/English greeting & boilerplate words observed in exports
    "herzlich", "sie", "rundfunk", "ard", "willkommen", "datenschutz",
    "impressum", "kontakt", "login", "search", "suche", "menu", "header",
    "footer", "home", "page", "error", "admin", "guest", "anonymous",
}

PURE_NUMERIC_RE = re.compile(r"^\d+(?:\.\d+)?$")

GENERIC_PLACEHOLDER_HANDLES: set[str] = {
    "(unattributed)",
    "(unattributed_non_wiki)",
    "(mediawiki-editor)",
    "(unknown)",
    "",
}

_FILENAME_TOKEN_RE = re.compile(r"\.(?:js|mjs|cjs|css|php|html?|png|jpe?g|gif|svg|ico|xml|json)$", re.I)


def is_synthetic_handle(handle: str | None, *, is_non_wiki_target: bool = False) -> tuple[bool, str]:
    """Return `(is_synthetic, reason)` for parser-leaked JS/HTML/boilerplate author handles."""
    raw = (handle or "").strip()
    if not raw or raw in GENERIC_PLACEHOLDER_HANDLES:
        if is_non_wiki_target and raw == "(mediawiki-editor)":
            return True, "Synthetic MediaWiki placeholder handle on non-wiki target"
        return False, ""
    lower = raw.lower()
    if PURE_NUMERIC_RE.match(raw):
        return True, f"Pure numeric literal '{raw}' leaked as author_handle"
    if len(raw) <= 2:
        return True, f"Too-short token '{raw}' leaked as author_handle"
    if lower in SYNTHETIC_HANDLE_EXACT:
        return True, f"JS/HTML/boilerplate token '{raw}' leaked as author_handle"
    if _FILENAME_TOKEN_RE.search(lower):
        return True, f"Filename token '{raw}' leaked as author_handle"
    return False, ""


def sanitize_author_handle(
    handle: str | None,
    *,
    is_non_wiki_target: bool = False,
) -> tuple[str | None, bool, str]:
    """Sanitize an extracted author handle for Pass 2 persistence & profiling.

    Returns `(sanitized_handle, was_sanitized, reason)`.
    When synthetic, `sanitized_handle` is `None` (so callers skip `upsert_handle_profile`)
    and `was_sanitized` is `True`.
    """
    raw = (handle or "").strip()
    if not raw:
        return None, False, ""
    is_syn, reason = is_synthetic_handle(raw, is_non_wiki_target=is_non_wiki_target)
    if is_syn:
        return None, True, reason
    if raw in GENERIC_PLACEHOLDER_HANDLES:
        return raw, False, ""
    return raw, False, ""
