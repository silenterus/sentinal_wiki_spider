"""Known Non-Wiki Web Application Shell Fingerprinter (Gate G5)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from sentinal_wiki_spider.validation_models import AppFingerprintMatch, NormalizedTarget

_AUTHENTIC_WIKI_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("mediawiki_generator", re.compile(r'<meta\s+name=["\']generator["\']\s+content=["\']MediaWiki', re.I)),
    ("mediawiki_content_dom", re.compile(r'id=["\']mw-content-text["\']|class=["\'][^"\']*mw-parser-output', re.I)),
    ("mediawiki_rlconf", re.compile(r"\bwgCanonicalSpecialPageName\b|\bwgMediaWiki\b|\bmediawiki\.page\.startup\b", re.I)),
    ("dokuwiki_dom", re.compile(r'id=["\']dokuwiki__content["\']|<meta\s+name=["\']generator["\']\s+content=["\']DokuWiki', re.I)),
    ("pmwiki_dom", re.compile(r'id=["\']wikitext["\']|<!--PageLeftFmt-->|<meta\s+name=["\']generator["\']\s+content=["\']PmWiki', re.I)),
    (
        "moinmoin_dom",
        re.compile(
            r'<meta\s+name=["\']generator["\']\s+content=["\']MoinMoin'
            r"|MoinMoin\s+Powered"
            r'|id=["\']page["\'][\s\S]{0,8000}action=infolink'
            r'|action=infolink[\s\S]{0,8000}id=["\']page["\']',
            re.I,
        ),
    ),
    (
        "usemod_prowiki_cgi",
        re.compile(
            r"(?:<meta\s+name=[\"']generator[\"']\s+content=[\"'](?:UseModWiki|Oddmuse|ProWiki)"
            r"|<link\s+rel=[\"']alternate[\"']\s+type=[\"']application/wiki[\"']"
            r"|(?:wiki2?\.cgi|wiki\.pl)\?action=(?:history|edit|browse|rc|index)[;&](?:amp;)?id="
            r"|href=[\"'][^\"']*\?action=(?:history|edit|browse)[;&](?:amp;)?id="
            r"|\?action=(?:rc|index|edit|browse|history)[;&](?:amp;)?id="
            r"|class=[\"'](?:recentchanges|rc|pageindex|index)[\"'][^>]*href=[\"'][^\"']*\?action=(?:rc|index)"
            r"|action=browse;id="
            r"|oddmuse\.org|usemod\.com|ProWiki)",
            re.I,
        ),
    ),
]


def has_authentic_wiki_markers(
    html: str = "",
    url: str = "",
    title: str = "",
) -> list[str]:
    """Return list of authentic wiki platform markers observed in HTML/title."""
    haystack = f"{title}\n{html}"
    hits: list[str] = []
    for label, pat in _AUTHENTIC_WIKI_PATTERNS:
        if pat.search(haystack):
            hits.append(label)
    return hits


@dataclass(frozen=True)
class _AppRule:
    app_name: str
    app_category: str
    strong_markers: tuple[tuple[str, re.Pattern[str]], ...]
    weak_markers: tuple[tuple[str, re.Pattern[str]], ...] = ()
    version_regex: re.Pattern[str] | None = None
    skip_if_authentic_wiki: bool = True


_NON_WIKI_APP_RULES: tuple[_AppRule, ...] = (
    _AppRule(
        app_name="Plesk Obsidian",
        app_category="control_panel",
        strong_markers=(
            ("window.Plesk", re.compile(r"\bwindow\.Plesk\b")),
            ("Plesk Obsidian", re.compile(r"Plesk\s+Obsidian", re.I)),
            ("plesk-ui-library", re.compile(r"plesk-ui-library", re.I)),
            ("/cp/javascript/main.js", re.compile(r"/cp/javascript/(?:main|vendors)\.js", re.I)),
        ),
        weak_markers=(
            ("login_up.php", re.compile(r"/login_up\.php\b", re.I)),
        ),
        version_regex=re.compile(r"Plesk\s+Obsidian\s+([0-9]+(?:\.[0-9]+)+)", re.I),
    ),
    _AppRule(
        app_name="Microsoft Exchange OWA",
        app_category="webmail",
        strong_markers=(
            ("/owa/auth/logon.aspx", re.compile(r"/owa/auth/logon\.aspx", re.I)),
            ("Outlook Web App", re.compile(r"Outlook\s+Web\s+App", re.I)),
            ("owa_auth_path", re.compile(r"/owa/auth/[a-z0-9._-]+", re.I)),
        ),
        weak_markers=(("Microsoft Exchange", re.compile(r"Microsoft\s+Exchange", re.I)),),
    ),
    _AppRule(
        app_name="PrestaShop",
        app_category="ecommerce",
        strong_markers=(
            ("var prestashop =", re.compile(r"\bvar\s+prestashop\s*=", re.I)),
            ("plprestashop", re.compile(r"\bplprestashop\b", re.I)),
            ("prestashop_js_module", re.compile(r"/modules/ps_|/themes/[^/]+/assets/cache/theme-", re.I)),
            ("prestashop_meta", re.compile(r"prestashop", re.I)),
        ),
        weak_markers=(
            ("controller=search", re.compile(r"controller=search|name=[\"']s[\"']", re.I)),
        ),
    ),
    _AppRule(
        app_name="WordPress",
        app_category="cms",
        strong_markers=(
            ("wp-content/themes/", re.compile(r"wp-content/themes/", re.I)),
            ("wp-content/plugins/", re.compile(r"wp-content/plugins/", re.I)),
            ("yoast-schema-graph", re.compile(r"yoast-schema-graph", re.I)),
            ("wp_generator", re.compile(r'<meta\s+name=["\']generator["\']\s+content=["\']WordPress', re.I)),
        ),
        weak_markers=(
            ("wp-includes/js/", re.compile(r"wp-includes/js/", re.I)),
            ("wp-json/oembed", re.compile(r"wp-json/oembed", re.I)),
        ),
        version_regex=re.compile(r"WordPress\s+([0-9]+(?:\.[0-9]+)+)", re.I),
    ),
    _AppRule(
        app_name="SteuerPro.ONLINE",
        app_category="tax_portal",
        strong_markers=(
            ("SYSTEM_NAME:SteuerPro.ONLINE", re.compile(r"SYSTEM_NAME\s*:\s*\{\s*value\s*:\s*['\"]SteuerPro\.ONLINE['\"]", re.I)),
            ("SteuerPro.ONLINE", re.compile(r"SteuerPro\.ONLINE", re.I)),
        ),
        weak_markers=(
            ("/template/assets/core.js", re.compile(r"/template/assets/core\.js", re.I)),
            ("online.stb-pro.de", re.compile(r"online\.stb-pro\.de", re.I)),
        ),
    ),
    _AppRule(
        app_name="ARD Corporate Portal / Atlassian Jira",
        app_category="corporate_portal",
        strong_markers=(
            ("ARD Jira Login", re.compile(r"Enter\s+your\s+Email\s+Address\s*-\s*ARD\s+Jira", re.I)),
            ("www.ard.de/die-ard/", re.compile(r"www\.ard\.de/die-ard/", re.I)),
            ("ARD Online Portal", re.compile(r"ARD-Programmdirektion|Presseservice\s+ARD\s+Mediathek|ARD\s+Online", re.I)),
        ),
        weak_markers=(
            ("Atlassian Jira", re.compile(r"\batlassian-token\b|\bjira-frontend\b", re.I)),
        ),
    ),
    _AppRule(
        app_name="Atlassian Jira",
        app_category="issue_tracker",
        strong_markers=(
            ("atlassian-token", re.compile(r'name=["\']atlassian-token["\']|ajs-version-number', re.I)),
            ("jira_login_title", re.compile(r"Log\s+in\s*-\s*.*Jira|Enter\s+your\s+Email\s+Address\s*-\s*.*Jira", re.I)),
        ),
        weak_markers=(("jira_webresource", re.compile(r"com\.atlassian\.jira", re.I)),),
    ),
    _AppRule(
        app_name="Adminer",
        app_category="devtools",
        strong_markers=(
            ("adminer_title", re.compile(r"<title>[^<]*Adminer[^<]*</title>", re.I)),
            ("adminer_php", re.compile(r"/adminer(?:-[0-9.]+)?\.php\b", re.I)),
        ),
        version_regex=re.compile(r"Adminer\s+([0-9]+(?:\.[0-9]+)+)", re.I),
    ),
    _AppRule(
        app_name="phpinfo()",
        app_category="devtools",
        strong_markers=(
            ("phpinfo_title", re.compile(r"<title>phpinfo\(\)</title>", re.I)),
            ("zend_engine_php", re.compile(r"PHP\s+Version\s+[0-9.]+[\s\S]{0,600}Zend\s+Engine", re.I)),
        ),
        version_regex=re.compile(r"PHP\s+Version\s+([0-9]+(?:\.[0-9]+)+)", re.I),
    ),
    _AppRule(
        app_name="Gitea",
        app_category="devtools",
        strong_markers=(
            ("gitea_meta", re.compile(r'<meta\s+name=["\']author["\']\s+content=["\']Gitea', re.I)),
            ("gitea_powered", re.compile(r"Powered\s+by\s+Gitea|Gitea\s*-\s*Git\s+with\s+a\s+cup\s+of\s+tea", re.I)),
        ),
        version_regex=re.compile(r"Gitea\s+Version:\s*([0-9]+(?:\.[0-9]+)+)", re.I),
    ),
    _AppRule(
        app_name="GitLab",
        app_category="devtools",
        strong_markers=(
            ("gitlab_gon", re.compile(r"\bgon\.gitlab_url\b|<meta\s+content=[\"']GitLab[\"']\s+property=[\"']og:site_name", re.I)),
            ("gitlab_sign_in", re.compile(r"<title>[^<]*GitLab[^<]*</title>[\s\S]{0,4000}users/sign_in", re.I)),
        ),
    ),
    _AppRule(
        app_name="Calibre-Web",
        app_category="cms",
        strong_markers=(
            ("calibre_web", re.compile(r"Calibre-Web", re.I)),
        ),
    ),
    _AppRule(
        app_name="Nextcloud",
        app_category="cms",
        strong_markers=(
            ("nextcloud_oc", re.compile(r"\bOC\.webroot\b|content=[\"']Nextcloud[\"']|nextcloud-logo", re.I)),
        ),
    ),
    _AppRule(
        app_name="cPanel / WHM",
        app_category="control_panel",
        strong_markers=(
            ("cpanel_login", re.compile(r"cPanel\s+Login|cpanel_jsonapi|/cPanel_magic_revision_", re.I)),
        ),
    ),
    _AppRule(
        app_name="Grafana",
        app_category="monitoring",
        strong_markers=(
            ("grafana_bootdata", re.compile(r"\bwindow\.grafanaBootData\b|<title>Grafana</title>", re.I)),
        ),
    ),
    _AppRule(
        app_name="Roundcube Webmail",
        app_category="webmail",
        strong_markers=(
            ("roundcube_rcmail", re.compile(r"\brcube_webmail\b|Roundcube\s+Webmail", re.I)),
        ),
    ),
)


def fingerprint_html_surface(
    *,
    raw_html: str = "",
    cleaned_text: str = "",
    wiki_title: str = "",
    page_title: str = "",
    wiki_url: str = "",
    page_url: str = "",
    server_header: str = "",
) -> list[AppFingerprintMatch]:
    """Detect known non-wiki web application shells on a single page or response."""
    authentic_wiki_hits = has_authentic_wiki_markers(
        html=raw_html,
        url=page_url or wiki_url,
        title=f"{wiki_title} {page_title}",
    )

    combined = "\n".join(
        part
        for part in (
            wiki_title,
            page_title,
            wiki_url,
            page_url,
            server_header,
            raw_html[:65536],
            cleaned_text[:16384],
        )
        if part
    )
    if not combined:
        return []

    matches: list[AppFingerprintMatch] = []
    for rule in _NON_WIKI_APP_RULES:
        if rule.skip_if_authentic_wiki and authentic_wiki_hits:
            continue

        strong_hits = [name for name, pat in rule.strong_markers if pat.search(combined)]
        weak_hits = [name for name, pat in rule.weak_markers if pat.search(combined)]
        if not strong_hits and len(weak_hits) < 2:
            continue

        conf = min(0.99, 0.72 + 0.10 * len(strong_hits) + 0.05 * len(weak_hits))
        if not strong_hits:
            conf = min(0.75, 0.55 + 0.10 * len(weak_hits))

        version: str | None = None
        if rule.version_regex is not None:
            m_ver = rule.version_regex.search(combined)
            if m_ver:
                version = m_ver.group(1)

        matches.append(
            AppFingerprintMatch(
                app_name=rule.app_name,
                app_category=rule.app_category,
                version=version,
                confidence=round(conf, 3),
                matched_markers=[*strong_hits, *weak_hits],
            )
        )

    # Deduplicate overlapping generic Jira if ARD Corporate Portal / Atlassian Jira already matched
    names = {m.app_name for m in matches}
    if "ARD Corporate Portal / Atlassian Jira" in names and "Atlassian Jira" in names:
        matches = [m for m in matches if m.app_name != "Atlassian Jira"]

    matches.sort(key=lambda m: (-m.confidence, m.app_name))
    return matches


def fingerprint_target(target: NormalizedTarget) -> list[AppFingerprintMatch]:
    """Aggregate non-wiki application shell fingerprints across all pages of a NormalizedTarget."""
    # Check if ANY page on the target carries authentic wiki markers
    for page in target.pages:
        for rev in page.revisions:
            if has_authentic_wiki_markers(
                html=rev.raw_html,
                url=page.page_url,
                title=page.page_title or target.wiki_title or "",
            ):
                return []

    by_app: dict[str, AppFingerprintMatch] = {}
    seed_matches = fingerprint_html_surface(
        wiki_title=target.wiki_title or "",
        wiki_url=target.wiki_url,
        server_header=target.server_header or "",
    )
    for m in seed_matches:
        by_app[m.app_name] = m

    for page in target.pages:
        for rev in page.revisions:
            page_matches = fingerprint_html_surface(
                raw_html=rev.raw_html,
                cleaned_text=rev.cleaned_text,
                wiki_title=target.wiki_title or "",
                page_title=page.page_title or "",
                wiki_url=target.wiki_url,
                page_url=page.page_url,
                server_header=target.server_header or "",
            )
            for m in page_matches:
                prev = by_app.get(m.app_name)
                if prev is None:
                    by_app[m.app_name] = m
                else:
                    merged_markers = list(dict.fromkeys([*prev.matched_markers, *m.matched_markers]))
                    by_app[m.app_name] = AppFingerprintMatch(
                        app_name=m.app_name,
                        app_category=m.app_category,
                        version=prev.version or m.version,
                        confidence=round(max(prev.confidence, m.confidence), 3),
                        matched_markers=merged_markers,
                    )

    result = sorted(by_app.values(), key=lambda m: (-m.confidence, m.app_name))
    target.app_fingerprints = result
    return result
