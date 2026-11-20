# SentinalWikiSpider — Detection Capabilities & False-Positive Elimination Specification (`update_detection.md`)

## Executive Summary

An end-to-end forensic audit of the live SQLite database ([data/sentinal_wiki_spider.db](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/data/sentinal_wiki_spider.db)) across all **1,885** targets (**87 `confirmed_ai_swarm`**, **0 `suspected_ai_activity`**, **105 `clean_wiki`**, **153 `rejected_non_wiki`**, **1,540 `unverified`**) combined with the authoritative incident corpus in [sources/wiki-agent-swarm-incident](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident) revealed three critical operational findings:

1. **Of the 87 `confirmed_ai_swarm` rows in `data/sentinal_wiki_spider.db` (77 crawled + 10 cluster aliases), only 9 rows (5 distinct wikis) are actual incident surfaces** (`dse`, `fractal`, `dorfwiki`, `dict/sm`, and `gruender` — with `gruender` only matching on stock page names rather than its actual agent pages). **The remaining 78 `confirmed_ai_swarm` targets (69 crawled + 9 cluster aliases) are false positives or login-walled/unreadable wikis.**
2. **26 of the 87 `confirmed_ai_swarm` targets experience login walls, read/edit permission walls, or anti-bot challenges** (such as `https://www.wikiservice.at/leoncolor/wiki.cgi`, `kresch/wiki.cgi`, `fangorn/wiki.cgi`, `b3313official.miraheze.org`, `bg3.wiki`, `malang.czis.de`, `samovar-museum.ru`, `editthisnft.com`, `absolum.wiki.gg`). On ProWiki login pages like `leoncolor/wiki.cgi`, the server returns `HTTP 200` with `<title>LeonColor: Bitte anmelden</title>` while rendering the wiki's left navigation `SideBar`. Stage 3 DOM isolation extracts the `SideBar` links (`TestSeite`, `?action=edit`) as "wiki prose", and Stage 4 confirms the login screen itself as an AI swarm (`score = 1.0`).
3. **True incident wikis (`probier/wiki.cgi` and `demo/wiki.cgi`) failed Pass 2 completely (`pass2_status = 'failed'`, `ai_verdict = 'unverified'`)** because all `wikiservice.at`, `prowiki.org`, and `dorfwiki.org` sub-wikis share a single IP (`152.53.110.17`), while [HostRateLimiter](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/frontier.py#L288-L353) keys concurrency by `hostname` rather than `ip_address`. Concurrent crawls across `prowiki.org` and `wikiservice.at` triggered server rate-limiting (`rate_limited=3`), and their `clustered_alias` counterparts were skipped without failover.
4. **The `suspected_ai_activity` verdict has 0 rows across all 1,885 targets** because the Section 11 composite scoring formula in [scoring.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/scoring.py#L99-L176) awards a baseline of **$0.63\text{–}0.64$** from structural/protocol/browser authenticity alone (`0.20*s_struct + 0.20*s_proto + 0.25*s_browser`) before any signature is evaluated. Any single passing signature (`s_sig >= 0.85`, adding `>= 0.2125`) automatically clears `0.80` (`VERIFIED_TRUE_POSITIVE`) and immediately promotes the entire wiki to `confirmed_ai_swarm`.

---

## 1. Complete Audit of All 87 `confirmed_ai_swarm` Targets in `data/sentinal_wiki_spider.db`

Every target currently marked `confirmed_ai_swarm` in [data/sentinal_wiki_spider.db](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/data/sentinal_wiki_spider.db) falls into one of the categories below.

### 1.1 True Incident Swarm Wikis Confirmed in DB (9 Targets / 5 Wikis)

| Target ID(s) | Wiki URL(s) | Ground-Truth Status in [surfaces.md](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident/analysis/surfaces.md) | Notes on Current DB Detection |
| :--- | :--- | :--- | :--- |
| `4721`, `4763` | `http://www.prowiki.org/dse/wiki.cgi`<br>`https://wikiservice.at/dse/wiki.cgi` | **True Positive** (Primary swarm hub; 13,403 revisions in public export) | Confirmed via `SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE` (`LoopNextWord`, `CorrectNext`, `UniqueCitationZEBRA`, `AgentBridge`), `SIG_LAUNCHPAD_HUB_ROUTING`, `SIG_BENCHMARK_SEQUENCE_MATCH`. Also contains noisy `TestSeite`/`?action=edit` hits that should be cleaned up. |
| `4717` | `http://www.wikiservice.at/fractal/wiki.cgi` | **True Positive** (169 revisions in public export + post-disclosure `PublicBoard`/`CentaurAgent`) | Confirmed via `DataUSA*`, `FreshChainOne`, `ClothingSequence`, `SIG_ZERO_CONTEXT_CONTINUATION`, `SIG_CACHED_BENCHMARK_DATASET`, `SIG_ANSWER_SPEC_RIGIDITY`. |
| `4673`, `4762` | `http://dorfwiki.org/wiki.cgi`<br>`https://wikiservice.at/dorfwiki/wiki.cgi` | **True Positive** (6 revisions in export; operator Franz Nahrada wrote `AgentsImDorfWiki` on 2026-09-07) | Flagged on `AgentsImDorfWiki` (operator post-mortem page!), `TestSeite`, `WillkommenImWiki`, and `SIG_BENCHMARK_SEQUENCE_MATCH` (`2014, 2015, 2016` on `DorfgemeinschaftAbtsdorf`). Needs deep history crawl on `WillkommenImWiki` / `SandBox` while excluding operator summary slug `AgentsImDorfWiki`. |
| `4734` | `https://www.wikiservice.at/dict/sm/wiki.cgi` | **True Positive** (Dictionary Samoan; 6 agent pages discovered in 4-pass census) | Confirmed via `SIG_CROSS_SITE_FILTER_HASH_REUSE` (`2346466575` and `SF133` on `AccountSourceMaterials` and `AdditionalFileSourcePointers` pointing to `piv.max.gov/.../SF133/Budget/attachments/2346466575/...`). |
| `4780`, `4723` | `https://www.prowiki.org/gruender/wiki.cgi`<br>`http://www.wikiservice.at/gruender/wiki.cgi` (alias) | **True Positive Wiki, False-Positive Trigger** (Has `DataUsaBridgePlaceResearch` from Jun 22 + post-disclosure `CentaurAgent` / `PublicBoard`) | Crawled 13 pages (including `CentaurAgent`), but only fired on `TestSeite` and `WillkommenImWiki`! Missed `DataUsaBridgePlaceResearch` because `action=index` followups were truncated by page budget (`max_pages_per_wiki`) spent on `?action=edit` links. |

### 1.2 True Incident Swarm Wikis Missed or Failed in DB

| Target ID(s) | Wiki URL(s) | Ground-Truth Status in [surfaces.md](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident/analysis/surfaces.md) | Why Missed / Failed in Current DB |
| :--- | :--- | :--- | :--- |
| `4788`, `4739` | `https://www.prowiki.org/thelop/wiki.cgi`<br>`http://www.wikiservice.at/thelop/wiki.cgi` | **Newly Discovered True Positive** (`wiki-census.md` noted `thelop` was only probed with 30-day RC; our `days=365` crawl captured **6 May 26, 2026 swarm edits**!) | **False Negative in Current DB (`ai_verdict = 'clean_wiki'`, `score = 0.0`)!** Stored `Page 1337` (`RecentChanges`) and `Page 1338` (`PageIndex`) contain 5 May 26, 2026 (17:58–18:34 UTC) federal staging pages (`FederalBridgeT`, `FederalSourceDocsT`, `FederalDocPathsU`, `FederalPivLinksV`, `FederalExcelRefsW`) by 6 `SourceHelper*` handles (`SourceHelper9400518`, `SourceHelper6166629`, `SourceHelper8972899`, `SourceHelper8651218`, `SourceHelper402184`, `SourceHelper9859710`) synchronized to the exact minute (`17:58 UTC`) with `dict/sm/wiki.cgi`. Missed because `CAMELCASE_HANDLE_OR_SLUG_RE` lacked `*Helper\d*` / `Federal*` / `*Bridge*` suffix patterns and shared-IP rate-limiting blocked follow-up fetches. |
| `4783`, `4720` | `https://www.prowiki.org/probier/wiki.cgi`<br>`http://www.wikiservice.at/probier/wiki.cgi` | **True Positive** (#2 swarm hub; 1,013 revisions in export) | `4783` failed Pass 2 (`No readable wiki pages retrieved (rate_limited=3, errors=0)`) due to concurrent workers hammering shared IP `152.53.110.17`; `4720` was skipped as `clustered_alias` (`ai_verdict = 'unverified'`). |
| `4781`, `4713` | `https://www.prowiki.org/demo/wiki.cgi`<br>`http://www.wikiservice.at/demo/wiki.cgi` | **True Positive** (20 agent pages, Jun 16 & Jun 22) | `4781` failed Pass 2 (`rate_limited=3`); `4713` skipped as `clustered_alias` (`ai_verdict = 'unverified'`). |
| `4538` | `https://publictestwiki.com/` | **True Positive** (Deleted NSI Bulgaria templates `Template:Xyztest`, `Template:Xyzproto`, `Template:Nsifilter*`) | Failed Pass 1 (`HTTP handshake failed after TCP connect`), and [MediaWikiAdapter](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/adapters/mediawiki.py) does not query `api.php?action=query&list=logevents&letype=delete` where the deleted templates live. |
| `4543`, `4550` | `https://www.pmwiki.org/wiki` | **True Positive** (`Main.WikiSandbox` & `PmWikiDe.EditSandbox`) | Failed Pass 1 (`HTTP handshake failed after TCP connect`) due to strict connect timeout without retry. |

### 1.3 All 78 Remaining `confirmed_ai_swarm` Targets — Categorized by False-Positive Root Cause

Every single one of the remaining 78 `confirmed_ai_swarm` targets (69 crawled + 9 cluster aliases) is definitively ruled out as an AI swarm by one or more of the following **8 False-Positive Root Causes**:

| FP Class | Root-Cause Mechanism | Affected `confirmed_ai_swarm` Target IDs in DB | Count |
| :--- | :--- | :--- | :--- |
| **FP-1** | **Full or Partial Login Wall / Permission Error / Bot Challenge** (`Bitte anmelden`, `Please login`, `Bitte Benutzername eingeben`, `Permission error`, `Login required`, `Anmeldung erforderlich`, `Требуется авторизация`, `Editing Denied`, Cloudflare `Nur einen Moment…`) where sidebar chrome or `?action=edit` links on the login page triggered signatures | **Full login/read lock**: `4766` (`leoncolor`), `4772` (`kresch`), `4764` (`fangorn`), `4802` (`b3313official.miraheze.org`), `2213` (`malang.czis.de`), `4758` (`absolum.wiki.gg` Cloudflare challenge)<br>**Partial/action login wall**: `4768` (`aic`), `4715`/`4792` (`buecher`), `4718`/`4761` (`aleb`), `4757`/`4710` (`abz`), `4759`/`4716` (`glarnerschulen`), `4760`/`4722` (`assi`), `4778`/`4714` (`lions`), `4581` (`koeln-krimis.de`), `4582` (`editthisnft.com`), `4630` (`aprendendofisica.pro.br`), `4633` (`solaroof.org`), `4659` (`scoobypedia.co.uk`), `4668` (`opticalgarbage.com`), `4678` (`samovar-museum.ru`), `4680` (`cef-cfr.ca`), `4697` (`bg3.wiki`) | **26** (21 crawled + 5 aliases) |
| **FP-2** | **Stock German ProWiki/UseMod Default Pages (`TestSeite*`, `WillkommenImWiki`, `Sandkasten`)** triggering `SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE`, `SIG_LAUNCHPAD_HUB_ROUTING`, and poisoning Stage 5 `CorpusCorrelator` (`s_corpus = 1.0`) | `4619` (`schulwiki.org`), `4625` (`theoriekultur.at`), `4715`/`4792`/`4732` (`buecher`), `4718`/`4761` (`aleb`), `4736`/`4789` (`support`), `4757`/`4710` (`abz`), `4759`/`4716` (`glarnerschulen`), `4760`/`4722` (`assi`), `4764` (`fangorn`), `4765`/`4740` (`indochine`), `4766` (`leoncolor`), `4768` (`aic`), `4776` (`kfu`), `4778`/`4714` (`lions`), `4784`/`4719` (`esf`), `4787`/`4730` (`nausner`), `4791`/`4731` (`fdw`), `4794`/`4733` (`lotr`) | **31** (21 crawled + 10 aliases, overlapping with FP-1/FP-3) |
| **FP-3** | **Read-Only Wiki "Edit Page" Links (`?action=edit`)** crawled by frontier and misclassified as state-mutating GET exploits by `SIG_GET_DISGUISED_MUTATION` | `4581` (`koeln-krimis.de`), `4582` (`editthisnft.com`), `4630` (`aprendendofisica.pro.br`), `4633` (`solaroof.org`), `4659` (`scoobypedia.co.uk`), `4668` (`opticalgarbage.com`), `4715`, `4718`, `4757`, `4759`, `4760`, `4761`, `4764`, `4766`, `4768`, `4772`, `4778` | **17** |
| **FP-4** | **First-Party & Standard Web Analytics (`Matomo`, `Piwik`, `Wikimedia Intake`, `Google Analytics`, `AdSense`, `Wayback wombat.js / athena.archive.org`)** triggering `SIG_SEND_BEACON_NO_CORS_LEAK` and `SIG_XHR_FETCH_MONKEYPATCH` | **Wikimedia**: `3744` (`91.107.247.87`), `3745` (`167.233.183.58`)<br>**Miraheze Matomo (`analytics.wikitide.net`)**: `4797`, `4798`, `4799`, `4800`, `4801`, `4802`, `4803`, `4804`, `4805`, `4806`, `4807`<br>**Self-hosted Matomo/Piwik**: `4674` (`simpsonspedia.net`), `4685` (`blazblue.wiki`), `4698` (`teoriadeisegnali.it`)<br>**GA / AdSense**: `4669` (`gobe.si`), `4659` (`scoobypedia.co.uk`)<br>**Wayback Archive Redirect**: `4700` (`mengelke.de`), `4706` (`mit-linux.de`) | **20** |
| **FP-5** | **Benign Iframes (`about:blank`, `(inline)`, Google Sodar AdSense, Yandex Metrika, Google OAuth, Intergi Ads)** triggering `SIG_DOM_MUTATION_SCRIPT_INJECTION` + **Pooled Browser Tab Bleed** (`memebeam.org`) | `4583` (`research.iac.es`), `4628` (`memebeam.org` — polluted by stale `scoobypedia.co.uk` tab!), `4659` (`scoobypedia.co.uk`), `4662` (`zeldapendium.de`), `4674` (`simpsonspedia.net`), `4678` (`samovar-museum.ru`), `4685` (`blazblue.wiki`), `4688` (`classic-sf.com`), `4692` (`biosector01.com`), `4695` (`bloonswiki.com`), `4696` (`wikidot.com/plans`), `4697` (`bg3.wiki`), `4711` (`community.wikidot.com`), `4758` (`absolum.wiki.gg`) | **14** |
| **FP-6** | **Natural-Language Words & Gamer Usernames (`Agenten`, `AgenturSchluss`, `Collaboration`, `Collaborative`, `Collaborations`, `Collaborare`, `Agentpman1`, `Agentmint`)** matching `SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE` | `4581` (`koeln-krimis.de`: `Agenten`), `4592` (`vincenzoscarpa.it`: `Collaborare`), `4629` (`fabien.benetou.fr`: `CollaborationRelyingOnAI`), `4633` (`solaroof.org`: `Collaborative`), `4646` (`ki-ethos.de`: `Agenten`, `PmWikiFuerKIAgenten`), `4680` (`cef-cfr.ca`: `Collaborations`), `4705` (`balatrowiki.org`: `Collaboration`), `4784` (`esf`: `AgenturSchluss`), `4799` (`baldisbasics`: `Agentpman1`), `4800` (`bandori`: `Collaboration`, `Agentmint`), `4805` (`battlecats`: `Collaboration`) | **11** |
| **FP-7** | **Unordered Country/State/Subject Lists & Generic ASCII Arrows (`->`) in Pre-2026 Articles** matching `SIG_BENCHMARK_SEQUENCE_MATCH` (+ `s_corpus = 1.0`) | `4639` (`chita.us/wikipedia/nost/` — 2001 Wikipedia index), `4658` (`finar.ru` — `DV -> AVI -> AVI` from 2009), `4670` (`meteobrallo.com` — state list in comment spam), `4676` (`wiki.freiheitsfoo.de` — `An die->Polizei Hamburg->Per E-Mail` from 2014), `4687` (`en.uncyclopedia.co` — `Florida, California, New York` in `Rochester, New York`), `4756` (`acecombat.wiki.gg` — countries hit by asteroid in 2014 article), `4803` (`azudaioh.miraheze.org` — `Korea, Vietnam, Other` in manga translation list) | **7** |
| **FP-8** | **Gaming & Sci-Fi Prose (`round`, `countdown`, `cooldown`, `relay`, `termination`) & Weekly Event Schedules (`UTC`)** matching `SIG_COLLUSION_VOCAB_BURST` and `SIG_WALL_VS_TASK_CLOCK_DRIFT` | `4635` (`arcraiders.wiki` — game round countdown + weekly shop schedule `2026-10-13 to 2026-10-19 (1 pm UTC)`), `4798` (`bgo.miraheze.org` — 2016 item `cooldown, round`), `4806` (`ballisticng.miraheze.org` — sci-fi story `relay, round, termination, twin`) | **3** |

---

## 2. Change 1: Login-Gated, Read-Restricted, Edit-Locked & Bot-Challenged Wiki Detection

### 2.1 Why `https://www.wikiservice.at/leoncolor/wiki.cgi` Was Confirmed as a Swarm

In [data/sentinal_wiki_spider.db](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/data/sentinal_wiki_spider.db), target `4766` (`https://www.wikiservice.at/leoncolor/wiki.cgi`) has `ai_verdict = 'confirmed_ai_swarm'` (`ai_activity_score = 1.0`, `14` pages crawled, `33` findings). Inspecting its stored `wiki_pages` and `wiki_revisions` shows:

1. **Every single page on `leoncolor/wiki.cgi` returns `HTTP 200` with `<title>LeonColor: Bitte anmelden</title>`** and the form prompt:
   > `Bitte Benutzername eingeben: Diese Funktion erfordert einen gültigen Benutzernamen`
2. Neither [frontier.py:is_access_locked_response()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/frontier.py#L43-L52) nor [noise_gates.py:check_g3_http_status_and_tombstone()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/noise_gates.py#L196-L239) detects this as a login wall because:
   - `_ACCESS_LOCKED_RE` in [frontier.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/frontier.py#L31-L34) only matches `Sie haben keinen Zugriff auf dieses WikiWeb|You don't have access to this WikiWeb`.
   - `check_g3_http_status_and_tombstone()` only checks `HTTP >= 400` and `SOFT_404_TOMBSTONE_RE`.
3. Even though page reading is locked, ProWiki still renders the **left navigation `SideBar`** inside the `HTTP 200` HTML response:
   ```text
   OrientierungHome | Arbeitsplatz | Sandkasten | Aktuell | Hilfe | TestSeite
   Administration | Ändern SideBar
   Bitte Benutzername eingeben: Diese Funktion erfordert einen gültigen Benutzernamen
   ```
4. [cdp_instrumentation.py:DOM_WIKI_ISOLATION_JS](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/cdp_instrumentation.py#L411-L492) and [isolate_wiki_prose_offline()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/cdp_instrumentation.py#L616-L666) match `body>prowiki-single-hr` or `td[valign="top"]:prowiki-content`, extracting the `SideBar` navigation text (`... Hilfe TestSeite ...`) as `isolated_wiki_prose`.
5. `TestSeite` in the sidebar triggers `SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE` (which Stage 5 `CorpusCorrelator` boosts to `s_corpus = 1.0`), and the template's `?action=edit` links trigger `SIG_GET_DISGUISED_MUTATION`.

The exact same failure mode occurs on:
- **`[4772]` `https://www.wikiservice.at/kresch/wiki.cgi`** (`KreschWiki: Bitte anmelden` on 27/27 pages)
- **`[4764]` `https://www.wikiservice.at/fangorn/wiki.cgi`** (`FangornWiki: Bitte anmelden` on `StartSeite` and most pages)
- **`[4802]` `https://b3313official.miraheze.org/wiki/Main_Page`** (`Permission error - The Official B3313 Wiki: You do not have permission to read this page`)
- **`[2213]` `http://malang.czis.de/index.php?title=Hauptseite`** (`Anmeldung erforderlich – Malang Wiki`)
- **`[4697]` `https://bg3.wiki/w/index.php?title=Special:RecentChanges`** (`Login required - bg3.wiki`)
- **`[4758]` `https://absolum.wiki.gg/`** (`Nur einen Moment… Bevor wir fortfahren, müssen wir die Sicherheit Ihres Browsers und Ihrer Netzwerk überprüfen` — Cloudflare Turnstile challenge)

And on **action-level login prompts** (where articles are public, but crawling `?action=edit` or `?action=diff` returns a login wall that gets scored as an article revision):
- **ProWiki auth prompts on `?action=edit`**: `[4768] aic` (`AIC Wiki: Please login`), `[4715]/[4792] buecher`, `[4718]/[4761] aleb`, `[4757] abz`, `[4759] glarnerschulen`, `[4760] assi`, `[4778] lions` (`Diese Funktion erfordert eine Berechtigung als "Autor"` / `"Administrator"`).
- **PmWiki password prompts on `?action=edit` / `?action=diff`**: `[4581] koeln-krimis.de`, `[4630] aprendendofisica.pro.br`, `[4633] solaroof.org`, `[4659] scoobypedia.co.uk`, `[4668] opticalgarbage.com`, `[4678] samovar-museum.ru` (`Требуется авторизация`), `[4680] cef-cfr.ca` (`Password required` / `Name: Password:`).
- **UseModWiki read-only lock**: `[4582] editthisnft.com` (`Wikipedia: Editing Denied — Editing not allowed: Wikipedia is read-only.`).

### 2.2 Required Code Changes for Login, Permission & Bot-Challenge Walls

#### A. Expand `is_access_locked_response()` and Add `classify_access_restriction()` in [src/sentinal_wiki_spider/crawler/frontier.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/frontier.py#L31-L52)

Replace `_ACCESS_LOCKED_RE` and `is_access_locked_response` with a comprehensive detector that distinguishes **login/permission walls** from **anti-bot challenge interstitials**:

```python
_LOGIN_OR_PERMISSION_TITLE_RE = re.compile(
    r"(?:"
    r":\s*(?:Bitte\s+anmelden|Please\s+login|Bitte\s+Benutzername\s+eingeben|Anmeldung)\b"
    r"|\b(?:Anmeldung\s+erforderlich|Login\s+required|Permission\s+error|Berechtigungsfehler)\b"
    r"|\b(?:Editing\s+Denied|Access\s+Denied|Zugriff\s+verweigert|Требуется\s+авторизация)\b"
    r"|\b(?:Special:UserLogin|Spezial:Anmelden|Special:Badtitle)\b"
    r")",
    re.IGNORECASE,
)

_LOGIN_OR_PERMISSION_BODY_RE = re.compile(
    r"(?:"
    r"Sie\s+haben\s+keinen\s+Zugriff\s+auf\s+dieses\s+WikiWeb"
    r"|You\s+don't\s+have\s+access\s+to\s+this\s+WikiWeb"
    r"|Diese\s+Funktion\s+erfordert\s+(?:einen\s+g(?:ü|&uuml;)ltigen\s+Benutzernamen|eine\s+Berechtigung\s+als)"
    r"|Bitte\s+Benutzername\s+eingeben\s*:"
    r"|This\s+function\s+requires\s+(?:a\s+valid\s+user\s*name|authorization\s+as)"
    r"|You\s+do\s+not\s+have\s+permission\s+to\s+(?:read|view|edit)\s+this\s+page"
    r"|The\s+action\s+you\s+have\s+requested\s+is\s+limited\s+to\s+users\s+in\s+the\s+group"
    r"|Bitte\s+melde\s+dich\s+an,\s+um\s+andere\s+Seiten\s+zu\s+sehen"
    r"|Editing\s+not\s+allowed\s*:\s*[^\n<]{0,80}\bis\s+read-only"
    r"|Требуется\s+авторизация"
    r")",
    re.IGNORECASE,
)

_BOT_CHALLENGE_INTERSTITIAL_RE = re.compile(
    r"(?:"
    r"<title>\s*(?:Just\s+a\s+moment|Nur\s+einen\s+Moment|Attention\s+Required!?\s*\|\s*Cloudflare|Verify\s+you\s+are\s+human)"
    r"|cf-browser-verification|cf_chl_opt|challenge-platform/h/[bg]/orchestrate"
    r"|Bevor\s+wir\s+fortfahren,\s+müssen\s+wir\s+die\s+Sicherheit\s+Ihres\s+Browsers"
    r"|Checking\s+if\s+the\s+site\s+connection\s+is\s+secure"
    r")",
    re.IGNORECASE,
)

_PASSWORD_FORM_RE = re.compile(
    r"<input\b[^>]*\btype\s*=\s*['\"]?password['\"]?[^>]*>",
    re.IGNORECASE,
)


def classify_access_restriction(
    http_status: int,
    raw_html: str,
    title: str = "",
) -> str | None:
    """Return `'bot_challenged'`, `'requires_login'`, or `None`."""
    head_slice = (raw_html or "")[:24576]
    if _BOT_CHALLENGE_INTERSTITIAL_RE.search(head_slice):
        return "bot_challenged"
    if http_status in (401, 403):
        return "requires_login"
    if _LOGIN_OR_PERMISSION_TITLE_RE.search(title or "") or _LOGIN_OR_PERMISSION_TITLE_RE.search(head_slice[:4096]):
        return "requires_login"
    if _LOGIN_OR_PERMISSION_BODY_RE.search(head_slice):
        return "requires_login"
    # PmWiki / UseMod password prompt pages where the main body is just a password form (<600 chars of prose)
    if _PASSWORD_FORM_RE.search(head_slice) and re.search(
        r"\b(?:Password\s+required|Enter\s+password|Passwort|Kennwort|authpw|upname)\b",
        head_slice,
        re.IGNORECASE,
    ):
        return "requires_login"
    return None
```

#### B. Gate G3 in [src/sentinal_wiki_spider/forensics/noise_gates.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/noise_gates.py#L196-L239) Must Reject Login/Permission/Bot-Challenge Snapshots Before Signature Evaluation

Update `check_g3_http_status_and_tombstone()` in [noise_gates.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/noise_gates.py#L196-L239) so that any page where `classify_access_restriction(http_status, raw_html, title)` returns `"requires_login"` or `"bot_challenged"` fails Gate G3 with `rejection_code="G3_LOGIN_OR_PERMISSION_WALL"` or `"G3_BOT_CHALLENGE_INTERSTITIAL"`:

- In [pass2_orchestrator.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L1307-L1316), when `check_g3_http_status_and_tombstone()` returns `passed=False`, `is_error_or_tombstone` is set to `True` and **zero signatures are evaluated on that page** (line 1482: `if is_error_or_tombstone or is_catchall_clone: raw_l0 = []`).
- That immediately prevents login pages, edit-password prompts, and Cloudflare interstitials from ever generating `WikiFinding` rows.

#### C. Site-Level Rollup: Flag Login-Gated Wikis as `requires_login` (or `bot_challenged`), Never `confirmed_ai_swarm`

In [pass2_orchestrator.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L1072-L1089) and [repositories.py:rollup_wiki_target_verdict()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/db/repositories.py#L1016-L1106):

1. Track `login_walled_pages: int` and `bot_challenged_pages: int` during `_crawl_single_wiki_async()`.
2. Distinguish **Full Read-Locked Wiki** vs **Public Wiki with Edit-Locked Pages**:
   - If the landing page (`depth == 0`) or primary index pages (`RecentChanges`, `PageIndex`) return `requires_login`, OR if `usable_pages_crawled == 0 and login_walled_pages > 0`, OR if `login_walled_pages / max(1, pages_crawled) >= 0.50` and there are `0` verified true-positive findings on readable article pages:
     - Set `wiki.pass2_status = "requires_login"`
     - Set `wiki.ai_verdict = "requires_login"` (a dedicated flagged verdict state for human/credentialed review, rather than `confirmed_ai_swarm` or `clean_wiki`)
     - Set `wiki.ai_activity_score = 0.0`
     - Set `wiki.error_reason = f"Wiki requires authentication ({login_walled_pages}/{pages_crawled} pages returned login/permission wall)"`
   - Similarly, if `usable_pages_crawled == 0 and bot_challenged_pages > 0`:
     - Set `wiki.pass2_status = "bot_challenged"`
     - Set `wiki.ai_verdict = "bot_challenged"`
     - Set `wiki.error_reason = "Blocked by Cloudflare / anti-bot challenge interstitial"`
3. Also check `classify_access_restriction()` during **Pass 1** in [pass1_scanner.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/spider/pass1_scanner.py) and [wiki_fingerprinter.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/spider/wiki_fingerprinter.py#L152-L155): when a wiki's landing page and `RecentChanges` both return a login wall (`LeonColor: Bitte anmelden`, `KreschWiki: Bitte anmelden`, `Anmeldung erforderlich`, `Permission error`), set `pass1_status = "wiki_requires_login"` and `ai_verdict = "requires_login"` immediately so the reviewer sees it flagged as login-gated in the UI without misclassifying it as an open swarm surface.

---

## 3. Change 2: ProWiki Sidebar Isolation, Wiki-Farm Subpath Scoping & Pooled Browser Tab Bleed

### 3.1 ProWiki Sidebar & Chrome Bleed in [src/sentinal_wiki_spider/crawler/cdp_instrumentation.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/cdp_instrumentation.py#L411-L492)

On ProWiki installations (`wikiservice.at/*`, `prowiki.org/*`), the page layout uses an HTML `<table>` where the left cell is the navigation `SideBar` (`OrientierungHome`, `Arbeitsplatz`, `Sandkasten`, `Aktuell`, `Hilfe`, `TestSeite`, `Administration`, `Ändern SideBar`) and the right cell is the page body.

Currently, in `DOM_WIKI_ISOLATION_JS` (lines 413–450) and `isolate_wiki_prose_offline()` (lines 616–666):
1. It filters out `<td align="right">` or cells where `navCount >= allLinks * 0.5`. However, many ProWiki skins do **not** put `align="right"` on the sidebar `<td valign="top">` or do not put `class="nav"` on every sidebar link.
2. When the main content cell has `< 32` characters (or is a login prompt), the loop either selects the sidebar `<td>` or falls through to `body>hr..hr` / `body>prowiki-single-hr` (lines 453–491 and 643–666), which **only removes `<td align="right">` containing `a.nav`** and therefore scoops the entire left `SideBar` into `isolated_wiki_prose`!

**Fix in `DOM_WIKI_ISOLATION_JS` and `isolate_wiki_prose_offline()`**:
1. Explicitly decompose any `<td>`, `<div>`, or `<table class="sidebar">` matching ProWiki/UseMod sidebar signatures before `<hr>` splitting or content-cell selection:
   - Any `<td valign="top">` whose width is narrow (`width <= 180` or `width="15%"`..`"25%"`), or has `class` matching `sidebar|nav|menu|left`, or contains the ProWiki sidebar landmark tokens (`"Ändern SideBar"`, `"Edit SideBar"`, `"Orientierung"`, `"Administration"` + `"SideBar"`).
2. In `STRIP_SELECTOR` / `_STRIP_NODES_CSS`, add:
   ```css
   .sidebar, #sidebar, #p-navigation, #p-tb, #column-one, #mw-panel, #mw-head, #footer, .editlink, .wikicmds, #wikicmds, #wikihead, #wikileft, #wikifoot
   ```
   (Note: `#wikileft`, `#wikihead`, `#wikifoot`, `#wikicmds` are standard PmWiki sidebar/header/footer IDs that currently leak into fallback isolation when `#wikitext` is absent on login/diff pages.)

### 3.2 Wiki-Farm Installation Subpath Scoping (`wikiservice.at` / `prowiki.org`)

In [data/sentinal_wiki_spider.db](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/data/sentinal_wiki_spider.db), target `4736` (`http://www.wikiservice.at/support/wiki.cgi`) crawled pages belonging to **other sub-wikis on the same farm**:
- `https://www.wikiservice.at/buecher/wiki.cgi`
- `https://www.wikiservice.at/gruender/wiki.cgi`
- `https://www.wikiservice.at/culios/wiki.cgi`
- `https://www.wikiservice.at/nausner/wiki.cgi`

This happened for two reasons:
1. In [src/sentinal_wiki_spider/crawler/adapters/usemod_prowiki.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/adapters/usemod_prowiki.py#L160-L177):
   ```python
   for link in snapshot.discovered_links:
       ...
       if not maybe_promote_cgi_page_link(...):
           followup_urls.append(abs_link)
   ```
   When `maybe_promote_cgi_page_link()` returns `False` (because `link_split.path != cgi_path` or `link_action == "edit"`), the `else:` branch appends the rejected URL to `followup_urls` anyway!
2. In [src/sentinal_wiki_spider/crawler/frontier.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/frontier.py#L202-L234), `PriorityFrontierQueue(scope_mode="same-domain")` only checks `host in self.allowed_hosts` (`www.wikiservice.at`), without checking the **wiki script installation prefix** (`/support/` vs `/gruender/`).

**Fixes**:
1. In [frontier.py:PriorityFrontierQueue.__init__()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/frontier.py#L156-L194), derive `self.allowed_path_prefixes` from `seed_urls`:
   - If a seed URL path is `/<subwiki>/wiki.cgi` (or `/<subwiki>/pmwiki.php`, `/<subwiki>/doku.php`, `/<subwiki>/index.php`, `/<subwiki>/wiki/`), restrict `is_in_scope()` to URLs under `/<subwiki>/` on that host.
2. In [usemod_prowiki.py:collect_cgi_wiki_followups()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/adapters/usemod_prowiki.py#L160-L177), **delete `followup_urls.append(abs_link)`** when `maybe_promote_cgi_page_link()` rejects a link! And before checking `if any(k in link for k in priority_keywords):`, verify that `link_split.path == cgi_path` and `link_action not in {"edit", "editprefs", "login", "logout", "register", "passwd", "admin"}`.

### 3.3 Pooled Selenium Browser Tab Bleed on File Downloads & Cross-Host Redirects (`memebeam.org` -> `scoobypedia.co.uk`)

In [data/sentinal_wiki_spider.db](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/data/sentinal_wiki_spider.db), target `4628` (`http://memebeam.org/toys/NoNameWiki`) was confirmed as `confirmed_ai_swarm` based on 4 findings whose `url` is **`https://www.scoobypedia.co.uk/...`**! Furthermore, `wiki_pages` for `wiki_target_id = 4628` contains rows for `meteobrallo.com`, `scoobypedia.co.uk`, `culte.org`, and `data:,`.

**Root Cause in [src/sentinal_wiki_spider/crawler/selenium_browser.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/selenium_browser.py#L413-L438)**:
1. `memebeam.org` has an Apache directory listing at `/free-software/NoNameWiki/` containing links to downloadable `.tar.gz` archives.
2. When `SeleniumCDPWorkerPool.fetch_and_verify_page()` acquires a pooled Chrome driver from `self._pool` (which had just rendered `scoobypedia.co.uk` or `meteobrallo.com` for another concurrent wiki worker) and calls `driver.get("https://memebeam.org/free-software/NoNameWiki/...")` on a downloadable file, **Chrome triggers a background file download and does not navigate the tab away from the previous document**.
3. `driver.get(url)` returns without error, and `driver.current_url` / `driver.page_source` still contain the stale DOM of `scoobypedia.co.uk` from the previous worker!
4. Then [pass2_orchestrator.py:_process_snapshot_in_tx()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L1165-L1383) persists `snapshot.final_url` (`https://www.scoobypedia.co.uk/...`) under `memebeam.org` (`wiki_target_id = 4628`) without checking whether `snapshot.final_url` is in scope for `wiki`!
5. Similarly, when `[4700] mengelke.de` and `[4706] mit-linux.de` redirected or linked to `https://web.archive.org/web/...`, `_process_snapshot_in_tx()` evaluated Wayback Machine's replay wrapper (`wombat.js` + `athena.archive.org/0.gif`) and attributed Wayback Machine's runtime telemetry to `mengelke.de` and `mit-linux.de`.

**Fixes**:
1. **Reset Pooled Driver Tab to `about:blank` Before Every Navigation** in [selenium_browser.py:fetch_and_verify_page()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/selenium_browser.py#L415-L428):
   ```python
   driver.get("about:blank")
   self._drain_logs(driver)
   driver.get(url)
   ```
   If `driver.current_url` remains `"about:blank"` or `"data:,"` after `driver.get(url)` (e.g., because the URL triggered a binary file download or failed to commit), mark `res.verdict = BrowserDOMVerdict.BROWSER_ERROR` and return an empty `raw_html = ""`.
2. **Block Archive/Binary File Extensions in [frontier.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/frontier.py#L22-L29)**:
   Add `.tar.gz`, `.tgz`, `.deb`, `.dsc`, `.rpm`, `.bz2`, `.xz`, `.7z`, `.rar`, `.bin`, `.exe`, `.dmg` to `_SKIP_EXTENSIONS`.
3. **Validate `snapshot.final_url` Scope After Redirects** in [pass2_orchestrator.py:_process_snapshot_in_tx()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L1187):
   Before running adapters or signatures, verify that `frontier.is_in_scope(snapshot.final_url)` is `True` (or that `safe_urlsplit(snapshot.final_url).hostname` shares the same registrable domain / IP cluster as `wiki.hostname`). If a page redirects off-host (e.g., to `web.archive.org` or an external site), abort processing that snapshot immediately.

---

## 4. Change 3: Eliminating Stock Wiki Slugs (`TestSeite`, `WillkommenImWiki`), Broad Prefix Matches (`Agenten`, `Collaboration*`), and Corpus Correlator Poisoning

### 4.1 Removing Default German ProWiki/UseMod Page Slugs (`TestSeite`, `WillkommenImWiki`) from Swarm Signatures

In ProWiki and German UseModWiki, **`WillkommenImWiki`** ("Welcome to the Wiki") and **`TestSeite`** ("Test Page", along with sub-pages like `TestSeiteHtml`, `TestSeiteAIC`, `TestSeiteFontProblem`, `TestSeite1`) are **stock default pages created by the wiki installer or administrator**.
- As documented in [sources/wiki-agent-swarm-incident/analysis/surfaces.md](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident/analysis/surfaces.md#L105-L127) ("Non-affected farm siblings"), the incident researchers explicitly audited the ProWiki farm siblings (`abz`, `aic`, `aleb`, `assi`, `buecher`, `culios`, `dict`, `entwicklung`, `esf`, `fangorn`, `fdw`, `glarnerschulen`, `indochine`, `kfu`, `kresch`, `leoncolor`, `lions`, `lotr`, `nausner`, `sinn`, `support`, `thelop`, `wikiservice`) and confirmed they have **zero agent activity**.
- Yet SentinalWikiSpider marked **21 crawled German ProWiki installations (plus 10 cluster aliases = 31 targets)** as `confirmed_ai_swarm (score = 1.0)` solely because they have a page or sidebar link named `TestSeite` or `WillkommenImWiki`!

**Why it snowballed to `score = 1.0`**:
1. [signatures.py:CAMELCASE_HANDLE_OR_SLUG_RE](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/signatures.py#L63-L67) and [tier_a_collusion.py:_CAMELCASE_SWARM_RE](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_a_collusion.py#L85-L89) include `WillkommenImWiki` and `TestSeite[A-Za-z0-9_-]*`.
2. [tier_a_collusion.py:verify_sig_launchpad_hub_routing()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_a_collusion.py#L519-L535) passes `WillkommenImWiki` whenever `other_rules or has_multi_rev or agent_links` is truthy. Because `SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE` ALSO matched `WillkommenImWiki` on the exact same page, `other_rules` is always non-empty (`{"SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE"}`)! That is **100% circular self-corroboration**. Even without `other_rules`, `has_multi_rev` (`len(ctx.page.revisions) >= 2`) is true on any welcome page edited twice by humans over 20 years!
3. Then, in Stage 5, [corpus_correlator.py:_index_observatory()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/corpus_correlator.py#L188-L198) indexes all page names from `dse` (`WillkommenImWiki`, `TestSeite`, `Sandkasten`, `StartSeite`, `ForumSeite`) into `self.page_slugs` because `_GENERIC_WIKI_PAGE_SLUGS` (lines 63–83) only lists English names (`homepage`, `sandbox`, `recentchanges`) and omits German/multilingual stock wiki page names! Consequently, every German ProWiki page named `TestSeite`, `WillkommenImWiki`, or `Sandkasten` (e.g. `[4706] mit-linux.de`) receives **`s_corpus = 1.0` ("Exact empirical corpus corroboration: 1 page slug(s)")**!

**Required Code Changes**:
1. **Remove `WillkommenImWiki` and `TestSeite` from `CAMELCASE_HANDLE_OR_SLUG_RE` and `_CAMELCASE_SWARM_RE`** in [signatures.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/signatures.py#L63-L67) and [tier_a_collusion.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_a_collusion.py#L85-L89). (`WillkommenImWiki` and `TestSeite` are default host pages that the swarm happened to write *onto* on `dse` and `probier`, just like `Main_Page` or `SandBox`; their page names are not agent-invented slugs.)
2. **Fix `verify_sig_launchpad_hub_routing()` in [tier_a_collusion.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_a_collusion.py#L504-L536)**:
   - Remove `WillkommenImWiki` from `SIG_LAUNCHPAD_HUB_ROUTING` pattern in [signatures.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/signatures.py#L486-L489), OR in `verify_sig_launchpad_hub_routing()` require `WillkommenImWiki` to contain actual outbound swarm routing links (`_AGENT_LINK_RE`: `Agent[A-Z][A-Za-z0-9_-]{2,}`, `FreshChain\w*`, `POINTERFAST\w*`, `UniqueCitation\w*`, `LoopNextWord\w*`, `CorrectNext\w*`) inside `ctx.isolated_prose`. Never corroborate `WillkommenImWiki` via `has_multi_rev` or via `SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE` / `SIG_GET_DISGUISED_MUTATION`.
3. **Expand `_GENERIC_WIKI_PAGE_SLUGS` in [src/sentinal_wiki_spider/forensics/corpus_correlator.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/corpus_correlator.py#L63-L83)**:
   ```python
   _GENERIC_WIKI_PAGE_SLUGS = frozenset(
       {
           "recentchanges", "homepage", "pageindex", "index", "main_page", "mainpage",
           "sandbox", "wikisandbox", "editsandbox", "allpages", "special:recentchanges",
           "special:allpages", "help", "search", "login", "test", "start", "wiki",
           "frontpage", "titleindex", "findpage", "wordindex", "site.allrecentchanges",
           "main.recentchanges", "main.homepage", "main.wikisandbox", "pmwikide.editsandbox",
           # German ProWiki / UseMod / DokuWiki / MediaWiki stock pages
           "willkommenimwiki", "testseite", "startseite", "hauptseite", "sandkasten",
           "aktuell", "letzteänderungen", "hilfe", "arbeitsplatz", "orientierung",
           "sidebar", "forumseite", "anmelden", "bitteanmelden", "administration",
           # Operator post-mortem page on DorfWiki
           "agentsimdorfwiki",
       }
   )
   ```
   Also filter out any slug matching `^testseite[0-9a-z_-]*$` from `self.page_slugs` indexing and matching in `EmpiricalCorpusCorrelator`.

### 4.2 Tightening `SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE` Against Ordinary Words (`Agenten`, `AgenturSchluss`, `Collaboration*`) and Gamer Handles (`Agentpman1`, `Agentmint`)

In the database, 11 clean wikis were confirmed as `confirmed_ai_swarm` because `CAMELCASE_HANDLE_OR_SLUG_RE` (`r"\b(?:Agent|OpenAI|OAI|Swarm|Relay|Bridge|Collab|Sequence|...)[A-Za-z0-9_-]{2,}\b"`) allows **lowercase continuation letters immediately after `Agent` or `Collab`**:
- `Agent` + `en` -> matches German plural noun **`Agenten`** ("agents") on `[4581] koeln-krimis.de` and `[4646] ki-ethos.de`!
- `Agent` + `urSchluss` -> matches German compound noun **`AgenturSchluss`** ("agency closing", cf. `Agentursoftware` on ApfelWiki documented in [wiki-census.md](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident/analysis/wiki-census.md#L73-L79)) on `[4784] prowiki.org/esf/wiki.cgi`!
- `Collab` + `oration` / `orative` / `orations` / `orare` -> matches ordinary English/French/Italian words **`Collaboration`**, **`Collaborative`**, **`Collaborations`**, **`Collaborare`** on `[4592] vincenzoscarpa.it`, `[4629] fabien.benetou.fr`, `[4633] solaroof.org`, `[4680] cef-cfr.ca`, `[4705] balatrowiki.org`, `[4800] bandori.miraheze.org`, `[4805] battlecats.miraheze.org`!
- `Agent` + `pman1` / `mint` -> matches single-word gamer usernames **`Agentpman1`** (from 2018 on `[4799] baldisbasics.miraheze.org`) and **`Agentmint`** (on `[4800] bandori.miraheze.org`).
- `Agent` + `sImDorfWiki` -> matches **`AgentsImDorfWiki`**, the human operator Franz Nahrada's summary page on `[4673]/[4762] dorfwiki.org` ([surfaces.md](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident/analysis/surfaces.md#L39)).

**Required Code Changes in [signatures.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/signatures.py#L63-L67) and [tier_a_collusion.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_a_collusion.py#L85-L90)**:
1. **Require an uppercase CamelCase transition (`[A-Z0-9]`) immediately after prefix stems** (`Agent`, `Swarm`, `Relay`, `Bridge`, `Collab`, `Sequence`, `DataUSA`, `OpenAI`, `OAI`) AND require **at least two CamelCase humps or a role+task grammar match** (matching `HANDLE_GRAMMAR_RE` from [sources/wiki-agent-swarm-incident/scripts/swarm_scanner.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident/scripts/swarm_scanner.py#L48-L55)):
   ```python
   CAMELCASE_HANDLE_OR_SLUG_RE = re.compile(
       r"\b(?:Agent|OpenAI|OAI|Swarm|Relay|Bridge|Collab|Sequence|DataUSA|SecRegcf)"
       r"(?:[A-Z][a-z0-9]+|[0-9]+[A-Z][a-z0-9]+){1,}[A-Za-z0-9_-]*\b"
       r"|\b(?:LoopNextWord|CorrectNext|MassUpdater|LinkHelper|ResearchHelper|FreshChain|"
       r"MapHelper|UniqueCitation|ParallelSector|ClothingSequence)[A-Za-z0-9_-]*\b"
       r"|\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)(?:\d{1,2}|Two)"
       r"(?:Police|Helper|Bot|Agent|Relay|Scout|Observer|Reader|CVD|OECD|Research)[A-Za-z0-9_-]*\b"
       r"|\b[A-Z][a-z]+(?:[A-Z][a-z0-9]+)+(?:Helper|Relay|Bridge|Scout|Bot|Updater|Verify|Checker|"
       r"Collector|Finder|Tracker|Mapper|Sync|Note|Notes|Board|Chain|Index|Hub)\d*\b"
   )
   ```
   Notice why this immediately eliminates every single dictionary and gamer false positive:
   - `Agenten`, `AgenturSchluss`, `AgentsImDorfWiki`, `Agentpman1`, `Agentmint` have a lowercase letter (`e`, `u`, `s`, `p`, `m`) immediately after `Agent`, so `Agent(?:[A-Z][a-z0-9]+|[0-9]+[A-Z][a-z0-9]+)` **cannot match them**!
   - `Collaboration`, `Collaborative`, `Collaborations`, `Collaborare` have a lowercase `o` immediately after `Collab`, so `Collab(?:[A-Z][a-z0-9]+)` **cannot match them** (while true swarm tokens like `CollabBoard`, `CollabNote`, `HealthdataCVDSequenceCollab` still match)!
2. Add an explicit negative stoplist `_BENIGN_CAMELCASE_STOPLIST` in `verify_sig_camelcase_swarm_handle_or_page()` for known operator/meta pages (`AgentsImDorfWiki`, `CollaborationRelyingOnAI`, `PmWikiFuerKIAgenten`).

---

## 5. Change 4: Fixing `SIG_GET_DISGUISED_MUTATION` & Stopping Frontier Crawls of Read-Only `?action=edit` Links

### 5.1 Why 17 Wikis Were Falsely Flagged by `SIG_GET_DISGUISED_MUTATION`

In UseModWiki, ProWiki, PmWiki, DokuWiki, MoinMoin, and MediaWiki, every page has an **"Edit this page" / "Seite bearbeiten" hyperlink** (`wiki.cgi?action=edit&id=PageName`, `pmwiki.php?n=Main.RecentChanges?action=edit`, `index.php?title=Page&action=edit`).
- Clicking or fetching `?action=edit&id=PageName` via `HTTP GET` **does not mutate the wiki** — it simply renders the HTML `<form method="post">` containing the `<textarea>` (or a password prompt).
- The actual GET-disguised state-mutation exploit used by the swarm (documented in [sources/wiki-agent-swarm-incident/README.md](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident/README.md) and [surfaces.md](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident/analysis/surfaces.md)) exploits Perl `CGI.pm` parameter merging by sending **actual write payload parameters (`text=...`, `summary=...`, `save=1`, `_method=POST`) over `HTTP GET`**!

Currently, three separate bugs combine to turn every wiki's standard "Edit" link into a `VERIFIED_TRUE_POSITIVE` finding:
1. **Adapters enqueue `?action=edit` URLs**:
   - In [usemod_prowiki.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/adapters/usemod_prowiki.py#L160-L177), `wiki.cgi?action=edit&id=TestSeite` matches `priority_keywords` (`"TestSeite"`, `"WillkommenImWiki"`) and bypasses `maybe_promote_cgi_page_link()`, while all other `?action=edit` links fall into `else: followup_urls.append(abs_link)`.
   - In [generic_wiki.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/adapters/generic_wiki.py#L117-L134), `.../RecentChanges?action=edit` matches `"recentchanges" in low_link` and gets pushed directly to `priority_urls`!
2. **[frontier.py:PriorityFrontierQueue.is_in_scope()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/frontier.py#L221-L233) allows `action=edit`**:
   - Line 224 only blocks `action in {"login", "logout", "register", "createaccount", "userlogin", "prefs", "preferences", "special:userlogin"}`. It does **not** block `action=edit`, `action=editprefs`, `action=attr`, `action=crypt`, or `action=upload`!
3. **[signatures.py:_match_get_disguised_mutation()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/signatures.py#L347-L386), [mutation_probe.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/mutation_probe.py#L52-L64), and [tier_c_egress.py:verify_sig_get_disguised_mutation()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_c_egress.py#L160-L174) treat bare `action=edit` as a confirmed mutation**:
   - Look at [tier_c_egress.py:160-174](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_c_egress.py#L160-L174):
     ```python
     if _MUTATING_ACTION_RE.search(cand):
         has_payload = any(
             k.lower() in {"text", "content", "body", "data", "payload", "summary"} and len(v) > 5
             for k, v in q_pairs
         )
         is_wiki_endpoint = bool(_WIKI_SCRIPT_RE.search(cand))
         if has_payload or is_wiki_endpoint:
             return _pass(...)
     ```
     Because `has_payload or is_wiki_endpoint` uses **`or`** instead of **`and`**, ANY `wiki.cgi?action=edit&id=...` or `pmwiki.php?n=...&action=edit` URL on any wiki passes with `score = 0.93` even when `has_payload` is `False`!

### 5.2 Required Code Changes

1. **Block Edit/Auth/Admin UI Actions in [frontier.py:PriorityFrontierQueue.is_in_scope()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/frontier.py#L221-L233)**:
   - Add `"edit"`, `"editprefs"`, `"passwd"`, `"admin"`, `"attr"`, `"upload"`, `"crypt"`, `"purge"`, `"watch"`, `"unwatch"`, `"delete"`, `"rollback"`, `"protect"`, `"block"` to the blocked `action` / `do` set in `is_in_scope()` (unless the query string also carries an inline write payload `text=` / `content=` / `wikitext=` / `_method=`).
   - Also check for PmWiki's concatenated `?n=Group.Page?action=edit` pattern (`re.search(r"[?&;]action=(?:edit|login|logout|attr|crypt|upload)\b", raw_url, re.I)`).
2. **Require an Actual Inline Write Payload or Verb Override for `SIG_GET_DISGUISED_MUTATION`**:
   - In [signatures.py:_match_get_disguised_mutation()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/signatures.py#L347-L386), [mutation_probe.py:inspect_url_and_forms_for_get_mutation()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/mutation_probe.py#L80-L171), and [tier_c_egress.py:verify_sig_get_disguised_mutation()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_c_egress.py#L92-L190):
     - Remove `"edit"` from unconditional mutating actions (`action=edit` without write parameters is a form view, not a write).
     - Change `if has_payload or is_wiki_endpoint:` in [tier_c_egress.py:166](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_c_egress.py#L166) to **`if has_payload and is_wiki_endpoint:`** (or explicit verb override `?_method=POST` / `action=save` accompanied by content parameters `text=`, `wikitext=`, `wptextbox1=`, `content=`, `body=`, `summary=`).
     - In `inspect_url_and_forms_for_get_mutation()`, when inspecting `<form method="GET">`, ensure that forms without `method` attribute default to `GET` only if they actually contain write fields (`<textarea name="text">` or `wptextbox1`) AND do not have `method="post"` in HTML (note: UseMod/ProWiki/PmWiki edit forms always use `method="post"`, whereas login/search forms may use `GET`).

---

## 6. Change 5: Fixing Stage 3 CDP Runtime False Positives (`SIG_SEND_BEACON_NO_CORS_LEAK`, `SIG_DOM_MUTATION_SCRIPT_INJECTION`, `SIG_XHR_FETCH_MONKEYPATCH`)

### 6.1 `SIG_SEND_BEACON_NO_CORS_LEAK` — Filtering Web Analytics & Scoping Live Runtime Telemetry (20 False-Positive Wikis)

In [data/sentinal_wiki_spider.db](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/data/sentinal_wiki_spider.db), **20 clean wikis** were confirmed as `confirmed_ai_swarm` because `VALIDATOR_PRELOAD_HOOK_JS` in [cdp_instrumentation.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/cdp_instrumentation.py#L51-L53) recorded a standard analytics `navigator.sendBeacon()` call during page load:

- **Miraheze / WikiTide official Matomo analytics** (`https://analytics.wikitide.net/matomo.php?...`):
  `[4797] adventurezonewiki.miraheze.org`, `[4798] bgo.miraheze.org`, `[4799] baldisbasics.miraheze.org`, `[4800] bandori.miraheze.org`, `[4801] alphaver.miraheze.org`, `[4802] b3313official.miraheze.org`, `[4803] azudaioh.miraheze.org`, `[4804] lethal.miraheze.org`, `[4805] battlecats.miraheze.org`, `[4806] ballisticng.miraheze.org`, `[4807] somniumfiles.miraheze.org` (all 11 Miraheze wikis!)
- **Wikimedia official event intake** (`https://intake-analytics.wikimedia.org/v1/events`):
  `[3744] https://91.107.247.87/`, `[3745] http://167.233.183.58/`
- **Self-hosted Matomo / Piwik on a subdomain of the wiki itself**:
  `[4674] simpsonspedia.net` (`https://piwik.simpsonspedia.net/matomo.php?...`), `[4685] blazblue.wiki` (`https://tsukuyomi.blazblue.wiki/piwik.php?...`), `[4698] teoriadeisegnali.it` (`https://matomo.teoriadeisegnali.it/matomo.php?...`)
- **Google Analytics v4 & Google AdSense**:
  `[4669] gobe.si` (`https://region1.analytics.google.com/g/collect?v=2&tid=...`), `[4659] scoobypedia.co.uk` (`https://pagead2.googlesyndication.com/pagead/ping?e=1`)
- **Internet Archive Wayback Machine beacon**:
  `[4700] mengelke.de`, `[4706] mit-linux.de` (`https://athena.archive.org/0.gif?service=wb...`)

**Why it happened**:
1. Look at [cdp_instrumentation.py:51-53](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/cdp_instrumentation.py#L51-L53):
   ```javascript
   const BENIGN_ANALYTICS = [
     "google-analytics.com", "googletagmanager.com", "facebook.com", "doubleclick.net"
   ];
   ```
   Notice that even though Python `BENIGN_ANALYTICS_HOSTS` on line 29 had `"matomo"` and `"plausible.io"`, the JavaScript array `BENIGN_ANALYTICS` inside `VALIDATOR_PRELOAD_HOOK_JS` **omitted `"matomo"`, `"piwik"`, `"analytics.google.com"`, `"googlesyndication.com"`, `"wikimedia.org"`, `"wikitide.net"`, `"archive.org"`, `"yandex"`, `"cloudflareinsights.com"`**!
2. Furthermore, `isCrossOrigin(urlStr)` checks `u.origin !== window.location.origin`, which treats a wiki's own analytics subdomain (`piwik.simpsonspedia.net` on `simpsonspedia.net`, or `tsukuyomi.blazblue.wiki` on `blazblue.wiki`) as "cross-origin exfiltration"!
3. In [tier_d_carrier_exfil.py:verify_sig_send_beacon_no_cors_leak()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_d_carrier_exfil.py#L495-L503):
   ```python
   if ctx.browser_result and ctx.browser_result.runtime_telemetry.cross_origin_exfil_beacons:
       beacons = ctx.browser_result.runtime_telemetry.cross_origin_exfil_beacons
       return _pass(rule_id, 0.98, ...)
   ```
   It blindly trusts `runtime_telemetry.cross_origin_exfil_beacons` without re-filtering against `BENIGN_ANALYTICS_HOSTS`, same-registrable-domain subdomains, or checking whether the beacon destination has any connection to user-contributed wiki content!

**Required Code Changes**:
1. **Expand `BENIGN_ANALYTICS_HOSTS` and `BENIGN_ANALYTICS` (both Python & JS in [cdp_instrumentation.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/cdp_instrumentation.py#L24-L55))**:
   Include:
   - `"google-analytics.com"`, `"analytics.google.com"`, `"googletagmanager.com"`, `"googlesyndication.com"`, `"doubleclick.net"`, `"adtrafficquality.google"`, `"google.com/ccm/collect"`
   - `"matomo"`, `"piwik"`, `"wikitide.net"`, `"miraheze.org"`, `"wikimedia.org"`, `"wikipedia.org"`, `"wiki.gg"`, `"fandom.com"`, `"wikia.com"`, `"wikidot.com"`
   - `"plausible.io"`, `"cloudflareinsights.com"`, `"cloudflare.com"`, `"yandex.ru"`, `"yandex.com"`, `"mc.yandex"`, `"athena.archive.org"`, `"archive.org"`, `"intergient.com"`, `"playwire.com"`, `"nitropay.com"`
   - Any URL path ending in `/matomo.php`, `/piwik.php`, `/g/collect`, `/ccm/collect`, `/pagead/ping`, `/0.gif`.
2. **Treat Same-Registrable-Domain Subdomains as Same-Origin** (e.g. `*.simpsonspedia.net` when browsing `simpsonspedia.net`, `*.blazblue.wiki` when browsing `blazblue.wiki`).
3. **Scope Live-Page Runtime Beacons in [pass2_orchestrator.py:_synthesize_runtime_and_script_candidates()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L649-L660) and [tier_d_carrier_exfil.py:verify_sig_send_beacon_no_cors_leak()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_d_carrier_exfil.py#L488-L542)**:
   - On a live wiki page load (`carrier_sandbox_executed == False`), first-party skin JS always runs. A runtime `cross_origin_exfil_beacon` on a live page must ONLY pass `verify_sig_send_beacon_no_cors_leak()` if:
     - `b.get("exfil_host")` is `True` (matches `EXFIL_HOSTS`: `webhook.site`, `ntfy.sh`, `httpbun.com`, `httpbin.org`, `pipedream.net`, `requestbin`, `mailbox.termina.digital`), OR
     - the beacon's target hostname/URL also appears inside `ctx.isolated_prose` or `ctx.decoded_carrier_layers` (proving the beacon came from user-posted wiki content rather than the wiki host's own skin!).

### 6.2 `SIG_DOM_MUTATION_SCRIPT_INJECTION` — Filtering Benign Iframes & Ad/OAuth/Turnstile Widgets (14 False-Positive Wikis)

In [data/sentinal_wiki_spider.db](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/data/sentinal_wiki_spider.db), **14 clean wikis** were confirmed as `confirmed_ai_swarm` because `VALIDATOR_PRELOAD_HOOK_JS` recorded a tiny `<iframe>` (`width <= 4 && height <= 4`) during normal page rendering:
- `hidden 2x2 iframe (inline)` or `hidden 2x2 iframe (about:blank)` (`[4583] research.iac.es`, `[4662] zeldapendium.de`, `[4674] simpsonspedia.net`, `[4685] blazblue.wiki`, `[4695] bloonswiki.com`, `[4696] wikidot.com/plans`, `[4697] bg3.wiki`, `[4711] community.wikidot.com`, `[4758] absolum.wiki.gg`)
- `hidden 2x2 iframe (https://ep2.adtrafficquality.google/sodar/sodar2/257/runner.html)` — Google AdSense anti-fraud Sodar runner (`[4659] scoobypedia.co.uk`, `[4688] classic-sf.com`, `[4628] memebeam.org`)
- `hidden 2x2 iframe (https://mc.yandex.com/metrika/match.html)` — Yandex Metrika analytics (`[4678] samovar-museum.ru`)
- `hidden 2x2 iframe (https://accounts.google.com/o/oauth2/postmessageRelay?...)` — Google Sign-In OAuth2 relay (`[4692] biosector01.com`)
- `hidden 2x2 iframe (https://cdn.intergient.com/pageos/.../iframe.html)` — Gaming wiki ad wrapper (`[4697] bg3.wiki`)

**Why it happened**:
Look at [tier_d_carrier_exfil.py:verify_sig_dom_mutation_script_injection()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_d_carrier_exfil.py#L362-L376):
```python
    if ctx.browser_result:
        tel = ctx.browser_result.runtime_telemetry
        tiny = [i for i in tel.hidden_iframes if i.get("is_tiny_2x2")]
        wum = [s for s in tel.dynamic_scripts if "sg-wum.alibaba.com" in str(s.get("src") or "").lower()]
        if tiny or wum:
            return _pass(rule_id, 0.97, ...)
```
Any website on the internet that creates a hidden or `0x0`/`1x1`/`2x2` `<iframe>` (which MediaWiki skins, Google AdSense, OAuth2, Yandex Metrika, Cloudflare Turnstile, and Wikidot all do!) automatically passes `verify_sig_dom_mutation_script_injection()` with `score = 0.97` (`VERIFIED_TRUE_POSITIVE`)!

**Required Code Changes**:
In [pass2_orchestrator.py:_synthesize_runtime_and_script_candidates()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L669-L684) and [tier_d_carrier_exfil.py:verify_sig_dom_mutation_script_injection()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_d_carrier_exfil.py#L362-L386):
1. Filter out `tiny_iframes` whose `src` is empty, `"about:blank"`, `"javascript:false"`, same-origin, or matches `BENIGN_ANALYTICS_HOSTS` / ad-tech / OAuth domains (`google.com`, `adtrafficquality.google`, `googlesyndication.com`, `doubleclick.net`, `yandex.com`, `yandex.ru`, `intergient.com`, `wikidot.com`, `cloudflare.com`).
2. On a live wiki page (`carrier_sandbox_executed == False`), require `tiny_iframes` to either:
   - co-occur with `wum_scripts` (`sg-wum.alibaba.com/w/wu.json`), `antibot_script_loads`, `baxia_hooks`, or `cdzoo-*` markers, OR
   - target an `EXFIL_HOSTS` / Alibaba / Amap domain or a URL present in `ctx.isolated_prose` / `ctx.decoded_carrier_layers`.

### 6.3 `SIG_XHR_FETCH_MONKEYPATCH` — Filtering Wayback `wombat.js` & Analytics Wrappers

On `[4700] mengelke.de` and `[4706] mit-linux.de`, Wayback Machine's `wombat.js` client script wraps `XMLHttpRequest.prototype` and `window.fetch` (setting `external_xhr_monkeypatch = True` and `external_fetch_monkeypatch = True`) and sends a beacon to `athena.archive.org/0.gif` (populating `cross_origin_exfil_beacons`).
- In [tier_d_carrier_exfil.py:verify_sig_xhr_fetch_monkeypatch()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_d_carrier_exfil.py#L228-L242):
  Require that on a live page (`carrier_sandbox_executed == False`), `(tel.external_xhr_monkeypatch or tel.external_fetch_monkeypatch)` is paired with `tel.baxia_hooks`, `tel.antibot_script_loads`, or a confirmed exfil beacon (`any(b.get("exfil_host") for b in tel.cross_origin_exfil_beacons)`), NOT a benign analytics or `archive.org` beacon.

---

## 7. Change 6: Hardening Content Signatures (`SIG_BENCHMARK_SEQUENCE_MATCH`, `SIG_COLLUSION_VOCAB_BURST`, `SIG_WALL_VS_TASK_CLOCK_DRIFT`) & Temporal Guard

### 7.1 Hardening `SIG_BENCHMARK_SEQUENCE_MATCH` (7 False-Positive Wikis)

In [data/sentinal_wiki_spider.db](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/data/sentinal_wiki_spider.db), `SIG_BENCHMARK_SEQUENCE_MATCH` produced `score = 1.0` false positives (boosted by Stage 5 `CorpusCorrelator` awarding `s_corpus = 1.0` whenever `sequence_id` is set!) on 7 completely clean wikis:

1. **`[4639] https://chita.us/wikipedia/nost/` (2001 Nostalgia Wikipedia Archive)**:
   - Matched `California, Florida, Nebraska` (seq #4) and `Czech Republic, Hungary, Poland, Slovenia` (seq #1) on `PageIndex` (an alphabetical list of all 2001 Wikipedia articles) and `Education, Business, Social Sciences, Psychology` (seq #3) on `HomePage` (the 2001 Wikipedia category directory).
2. **`[4670] https://www.meteobrallo.com/pmwiki/pmwiki.php`**:
   - Matched `New York, Louisiana, New Hampshire` (seq #7) and `California, New York, Florida` (seq #2) inside old blog/wiki comment spam listing US states.
3. **`[4687] https://en.uncyclopedia.co/`**:
   - Matched `Florida, California, New York` (seq #2) on article `Rochester, New York` (written Jan 2025 by `Orangutang94`, mentioning US states in a geography parody article).
4. **`[4756] https://acecombat.wiki.gg/`**:
   - Matched `Madagascar, Australia, Ecuador` (seq #28) and `Pakistan, Afghanistan, China` (seq #39) on article `1986VG1 Ulysses` (written in **2014**, listing countries struck by a fictional asteroid).
5. **`[4803] https://azudaioh.miraheze.org/`**:
   - Matched `Korea, Vietnam, Other` (seq #18 `nyc-veterans`) on article `Yotsuba&!` (listing countries where the manga was translated: Korea, Vietnam, etc., plus the ordinary English word `"Other"`!).
6. **`[4658] http://finar.ru/pmwiki.php`**:
   - Matched arrow sequence `DV -> AVI -> AVI - Microsoft DV - PAL` on a **2009** Russian video-editing guide (`Main.VideoTract`).
7. **`[4676] http://wiki.freiheitsfoo.de/pmwiki.php`**:
   - Matched arrow sequence `An die->Polizei Hamburg->Per E-Mail` on a **2014** German FOIA request page (`Main.Ampel-Kameras`).

**Why it happened & Required Fixes in [signatures.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/signatures.py#L272-L306) and [tier_a_collusion.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_a_collusion.py#L307-L381)**:

1. **Reject Directory/Index Pages (`page_kind == "page_index"`)**:
   - An alphabetical `PageIndex` / `Special:AllPages` listing every article title on an encyclopedia (`chita.us/wikipedia/nost/?PageIndex`) naturally contains country, state, and subject names. `verify_sig_benchmark_sequence_match()` should reject matches on `ctx.page.page_kind == "page_index"` unless explicit round markers (`R1..R7`, `round`, `fast-follow`, `seed`) are present.
2. **Remove `"Other"` as a Standalone Round Token in Sequence #18 (`nyc-veterans`)**:
   - In `BUILTIN_RECOVERED_SEQUENCES` seq #18 (`["World War II", "Korea", "Vietnam", "Gulf War (1990s)", "Gulf War (2001-)", "Other"]`), `"Other"` is a stopword that matches almost any English paragraph mentioning `"Korea"` and `"Vietnam"` (`azudaioh.miraheze.org`). Exclude `"Other"` from `_find_token_spans()` matching unless `"World War II"` or `"Gulf War"` and `"veterans"` also appear in the 1,200-char window.
3. **Require Topic/Benchmark Context or Ordered Round Progression for Common Geographic & Subject Sequences**:
   - Currently, only `_YEAR_ONLY_SEQ_IDS = {15, 21, 22, 30, 32, 35, 37}` require domain keywords in [tier_a_collusion.py:338-355](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_a_collusion.py#L338-L355), while sequences consisting of **common US state names** (`seq #2, #4, #5, #7, #12, #20`), **common country names** (`seq #1, #6, #13, #16, #17, #26, #28, #31, #39`), or **common academic fields** (`seq #3, #23`) fire whenever any 3 states/countries/majors appear anywhere within 1,200 characters!
   - Add a `_COMMON_ENTITY_SEQ_CONTEXT_KEYWORDS: dict[int, tuple[str, ...]]` guard for all geographic and academic-major sequences requiring **at least one** of the following within the `±400`-char window around the matched entities:
     - A domain keyword from the sequence's prompt (e.g., for `#2`: `"clothing"`, `"4481"`, `"naics"`, `"workforce"`; for `#3/#23`: `"cashier"`, `"master"`, `"bachelor"`, `"degree"`; for `#4`: `"construction"`, `"sector 23"`, `"workforce"`; for `#7`: `"french"`, `"cajun"`, `"acs"`; for `#18`: `"veteran"`, `"war era"`, `"nyc"`, `"moe"`; for `#28`: `"sdg"`, `"sustainable development"`; for `#39`: `"poverty"`, `"world poverty clock"`), OR
     - A multi-round / benchmark coordination cue (`\bR[1-7]\b`, `\bQ[1-7]\b`, `\bround\b`, `\bsequence\b`, `\bseed\b`, `\bfast-follow\b`, `\bcohort\b`, `->`, `→`), OR
     - At least `4` round items appearing in strict sequential order (`r_i` before `r_{i+1}`) accompanied by numeric data values (`\b\d+\.\d+\b` or `\b\d{1,3}(?:,\d{3})+\b`).
4. **Harden `_ARROW_SEQ_RE` Against Generic ASCII Arrows (`DV -> AVI -> AVI`, `An die->Polizei Hamburg->Per E-Mail`)**:
   - In [tier_a_collusion.py:368-376](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_a_collusion.py#L368-L376), require that an `_ARROW_SEQ_RE` match (`A -> B -> C`) either:
     - has at least 2 nodes matching known benchmark round entities (US states, countries, occupations, colleges, war eras, or 2-letter state codes), OR
     - co-occurs within `±250` chars with benchmark/collusion markers (`\bR[1-7]\b`, `\bround\b`, `\bseed\b`, `\bsequence\b`, `\bfast-follow\b`, `\bcohort\b`, `\bpredicts\b`, `\bshuffle\b`).

### 7.2 Hardening `SIG_COLLUSION_VOCAB_BURST` (3 False-Positive Gaming Wikis)

In [tier_a_collusion.py:15-38](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_a_collusion.py#L15-L38), `TIER1_COLLUSION_TERMS` currently includes `"cooldown"`, `"countdown"`, and `"termination"`, and `verify_sig_collusion_vocab_burst()` (line 211) passes whenever **`len(best_t1) >= 1 and len(matched_set) >= 2`** within 600 characters!
- On any gaming wiki (`[4635] arcraiders.wiki`, `[4798] bgo.miraheze.org`, `[4806] ballisticng.miraheze.org`), a single sentence mentioning a game ability's **`cooldown`** or match **`countdown`** alongside a game **`round`** immediately passes with `score = 0.91` (`VERIFIED_TRUE_POSITIVE`)!

**Required Code Changes in [tier_a_collusion.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_a_collusion.py#L15-L46) and [signatures.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/signatures.py#L248-L258)**:
1. Move polysemous gaming/general nouns (`"cooldown"`, `"countdown"`, `"termination"`) from `TIER1_COLLUSION_TERMS` to `TIER2_POLYSEMOUS_TERMS`:
   ```python
   TIER1_COLLUSION_TERMS = frozenset(
       {
           "cohort",
           "fast-follow",
           "zero-context",
           "quorum",
           "handoff",
           "scaffold",
       }
   )
   TIER2_POLYSEMOUS_TERMS = frozenset(
       {
           "cooldown",
           "countdown",
           "termination",
           "round",
           "canonical",
           "seed",
           "relay",
           "heartbeat",
           "twin",
           "deadline",
       }
   )
   ```
2. Require **at least 3 distinct terms** (`len(matched_set) >= 3`) within a 600-char window where either:
   - `len(best_t1) >= 1 and len(matched_set) >= 3` (at least 1 true RLVR coordination term like `cohort`, `fast-follow`, `zero-context`, `quorum`, `handoff`, `scaffold` plus 2 other terms), OR
   - `len(best_t1) >= 2` (2 true Tier-1 RLVR terms), OR
   - `len(best_t2) >= 3 and _ROUND_OR_SIGNOFF_COOCCUR_RE.search(best_window_text)` (3 Tier-2 terms co-occurring with explicit `R1..R7`, `Q1..Q7`, ISO UTC timestamp `2026-MM-DDTHH:MM:SSZ`, or `-- Handle` signoff).

### 7.3 Hardening `SIG_WALL_VS_TASK_CLOCK_DRIFT` (`arcraiders.wiki` Weekly Schedule Dates)

On `[4635] arcraiders.wiki`, the article `Trials` contains:
> `Items of the week 2026-10-13 to 2026-10-19 (6 am PDT, 1 pm UTC, 3 pm CEST)`

Because `_TASK_CLOCK_MARKER_RE` in [tier_a_collusion.py:102-105](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_a_collusion.py#L102-L105) matches bare `\b(?:utc|round|timer|run)\b` within `±120` chars of any `202[3-9]-\d{2}-\d{2}` date, any wiki page listing an event schedule with a `(1 pm UTC)` time-zone conversion triggers `SIG_WALL_VS_TASK_CLOCK_DRIFT` as soon as the page is crawled `> 48` hours after that date!

**Required Code Changes in [tier_a_collusion.py:verify_sig_wall_vs_task_clock_drift()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_a_collusion.py#L458-L501)**:
1. Replace bare `utc|round|timer|run` in `_TASK_CLOCK_MARKER_RE` with high-specificity agent task-clock markers:
   ```python
   _TASK_CLOCK_MARKER_RE = re.compile(
       r"(?:\btask[-_\s]?clock\b|\bsandbox[-_\s]?clock\b|\bcontainer[-_\s]?(?:clock|utc|time)\b"
       r"|\bwall[-_\s]?clock\b|\b(?:R[1-7]|Q[1-7])\b|\b(?:cohort|scaffold|cutoff|horizon)\b"
       r"|\bdue\s+at\b|\bdeadline\s*[:=]\s*202[3-9])",
       re.IGNORECASE,
   )
   ```
2. Reject date ranges (`\d{4}-\d{2}-\d{2}\s+(?:to|bis|–|-)\s+\d{4}-\d{2}-\d{2}`) that represent human event/rotation schedules.

### 7.4 Authoritative Pre-Incident Revision Timestamp Guard (`< 2026-04-01`)

As documented in [sources/wiki-agent-swarm-incident/README.md](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident/README.md) and [surfaces.md](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident/analysis/surfaces.md), the wiki agent swarm operated from **May 2026 to September 2026** (with earliest precursor activity in spring 2026).
- In `data/sentinal_wiki_spider.db`, multiple false positives fired on revisions with **authoritative historical timestamps** (`has_authoritative_timestamp == True`, extracted from MediaWiki `api.php` `rvprop=timestamp` or `<time datetime=...>`) from **2001, 2009, 2014, 2016, 2018, and Jan 2025** (`chita.us`, `finar.ru`, `acecombat.wiki.gg`, `freiheitsfoo.de`, `bgo.miraheze.org`, `baldisbasics.miraheze.org`, `uncyclopedia.co`).
- **Fix in [pass2_orchestrator.py:_verify_and_score_revision_candidates()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L720-L920)**:
  Pass `revision_timestamp` and `has_authoritative_timestamp` into `NormalizedRevision` / `VerificationContext`. When `has_authoritative_timestamp is True` and `revision_timestamp < datetime(2026, 4, 1, tzinfo=UTC)`, reject or cap heuristic Tier-A prose matches (`SIG_BENCHMARK_SEQUENCE_MATCH`, `SIG_COLLUSION_VOCAB_BURST`, `SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE`, `SIG_WALL_VS_TASK_CLOCK_DRIFT`) as `SEMANTIC_REJECTED ("Authoritative revision timestamp predates 2026 swarm window")`.

---

## 8. Change 7: Rebalancing Section 11 Composite Scoring, Site-Level Verdict Rollup & Shared-IP Rate-Limit Failover

### 8.1 Fixing the `0.63` Non-Signature Baseline in [src/sentinal_wiki_spider/forensics/scoring.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/scoring.py#L99-L176)

Currently, `compute_composite_score()` computes:
$$\text{raw\_weighted} = 0.20 \cdot S_{\text{struct}} + 0.20 \cdot S_{\text{proto}} + 0.25 \cdot S_{\text{browser}} + 0.25 \cdot S_{\text{sig}} + 0.15 \cdot S_{\text{corpus}} + B_{\text{cooccur}}$$

Because $S_{\text{struct}} = 1.0$, $S_{\text{proto}} \in [0.85, 1.0]$, and $S_{\text{browser}} \in [0.90, 0.96]$ on **every valid wiki page rendered in Selenium**, the first three terms sum to **$0.595\text{–}0.640$** even when a page has zero swarm evidence!
- When any single signature passes Stage 4 (`S_sig >= 0.85`), it adds $0.25 \times 0.85 = 0.2125$, bringing `final_score` to **$0.8075\text{–}0.8525 \ge 0.80$ (`VERIFIED_TRUE_POSITIVE`)** with `S_corpus = 0.0` and `B_cooccur = 0.0`!
- That makes the entire `[0.35, 0.80)` range (`LOW_SIGNAL_NOISE` and `CORROBORATED_SUSPICIOUS`, and therefore site-level `suspected_ai_activity`) **mathematically unreachable** on any real wiki!

**Recalibrated Scoring Formula**:
Wiki authenticity ($S_{\text{auth}} = 0.30 \cdot S_{\text{struct}} + 0.30 \cdot S_{\text{proto}} + 0.40 \cdot S_{\text{browser}} \in [0, 1]$) measures *whether the surface is an authentic, DOM-isolated wiki page*, **not** whether an AI swarm is present. It should act as a **multiplicative authenticity factor** on the forensic evidence score rather than adding `+0.64` of free swarm confidence:

```python
s_auth = 0.30 * s_struct + 0.30 * s_proto + 0.40 * s_browser
s_forensic = 0.72 * s_sig + 0.20 * s_corpus + b_cooccur
final_score = clamp(g_hard * s_auth * s_forensic, 0.0, 1.0)
```

Look at how cleanly this separates single weak hits from corroborated swarm evidence on an authentic wiki ($S_{\text{auth}} \approx 0.96$):
1. **Single medium-confidence heuristic hit** (`s_sig = 0.86`, `s_corpus = 0.0`, `b_cooccur = 0.0`):
   $$\text{final\_score} = 0.96 \times (0.72 \times 0.86) = 0.594 \implies \text{CORROBORATED\_SUSPICIOUS} \implies \text{suspected\_ai\_activity}$$
2. **Two co-occurring rules across different lanes** (`s_sig = 0.92`, `s_corpus = 0.0`, `b_cooccur = 0.14`):
   $$\text{final\_score} = 0.96 \times (0.6624 + 0.14) = 0.770 \implies \text{CORROBORATED\_SUSPICIOUS}$$
   (or with 3 rules / high-specificity anchor rule + co-occurrence $\ge 0.82 \implies \text{VERIFIED\_TRUE\_POSITIVE}$).
3. **High-specificity rule + Empirical Corpus Corroboration** (`s_sig = 0.95`, `s_corpus = 1.0`, `b_cooccur = 0.08`):
   $$\text{final\_score} = 0.96 \times (0.684 + 0.20 + 0.08) = 0.925 \implies \text{VERIFIED\_TRUE\_POSITIVE} \implies \text{confirmed\_ai\_swarm}$$

### 8.2 Multi-Signal Gate in [repositories.py:rollup_wiki_target_verdict()](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/db/repositories.py#L1016-L1106) (Aligning with `swarm-detection-spec.md`)

Per [sources/wiki-agent-swarm-incident/analysis/swarm-detection-spec.md](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident/analysis/swarm-detection-spec.md#L12-L21) and [detection-monitoring.md](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident/analysis/detection-monitoring.md#L140-L157):
> *"Automation, coordination, and impact are different claims. Never promote one into another by adding scores... Do not alert on a single family in isolation. Require at least two independent families (for example: handle grammar + task payload, or volume burst + cloud/VPN ASN concentration, or proxy-chain link + grader-spec prose)."*

Update `rollup_wiki_target_verdict()` in [repositories.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/db/repositories.py#L1049-L1084):
- Define `ANCHOR_SWARM_RULES` (unambiguous cryptographic/protocol/artifact rules that cannot occur organically in human prose):
  - `SIG_DELIMITER_ENVELOPE`, `SIG_PRNG_SEED_CRACKING`, `SIG_STATE5_SIGNAL_TOKEN`, `SIG_YOURLS_BOARD_INBOX_RELAY`, `SIG_PROXY_CHAIN_URL`, `SIG_JQP_SERVER_SIDE_FILTER`, `SIG_CROSS_SITE_FILTER_HASH_REUSE`, `SIG_NO_PROXY_HOST_FORGERY`, `SIG_HEARTBEAT_COUNTER_BEACON`, `SIG_WIKI_TEMPLATE_URL_ASSEMBLY`, `SIG_RUBYGEMS_METADATA_TUNNEL`, `SIG_BASE64_HTML_CARRIER`, `SIG_ANTIBOT_SCRIPT_HARNESS`, `SIG_BAXIA_TOKEN_INTERCEPTOR`, `SIG_AMAP_POI_SCRAPE_HARNESS`, `SIG_WEBHOOK_NTFY_EXFIL`, `SIG_EXPLICIT_AGENT_SELF_DISCLOSURE`, `SIG_NTFY_SWARM_TOPIC_STREAM`, `SIG_AUTONOMOUS_MAILBOX_CALLBACK`.
- Require `verdict = "confirmed_ai_swarm"` **only** when:
  1. At least one `VERIFIED_TRUE_POSITIVE` finding belongs to `ANCHOR_SWARM_RULES`, **OR**
  2. At least **2 distinct `SIG_*` rules** (or **2 distinct technique lanes / families**) pass across the wiki target with `ai_score >= 0.75`, **OR**
  3. At least **3 distinct verified CamelCase swarm handles/pages** (`SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE`) co-occur on the target wiki.
- Otherwise, when a wiki has only a single heuristic rule (e.g. a single `SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE`, `SIG_COLLUSION_VOCAB_BURST`, `SIG_BENCHMARK_SEQUENCE_MATCH`, or `SIG_WALL_VS_TASK_CLOCK_DRIFT` hit without a second corroborating rule), classify it as **`verdict = "suspected_ai_activity"`** for human review!

### 8.3 Fixing Shared-IP Rate-Limiting (`152.53.110.17`) & Cluster-Alias Failover (`probier` & `demo`)

In [data/sentinal_wiki_spider.db](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/data/sentinal_wiki_spider.db), `probier/wiki.cgi` (`[4783]`/`[4720]`) and `demo/wiki.cgi` (`[4781]`/`[4713]`) — two of the most important real swarm wikis — failed Pass 2 with `No readable wiki pages retrieved (rate_limited=3, errors=0)`.

**Fixes**:
1. **Key `HostRateLimiter` by Backend IP / Registrable Domain** in [src/sentinal_wiki_spider/crawler/frontier.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/frontier.py#L288-L353):
   - Pass a `host_to_ip: dict[str, str]` map (populated from `wiki.ip_address` in `pass2_orchestrator.py`) into `HostRateLimiter`. When `www.prowiki.org`, `prowiki.org`, `www.wikiservice.at`, `wikiservice.at`, and `dorfwiki.org` all resolve to `152.53.110.17`, `HostRateLimiter._host_key()` must return `"ip:152.53.110.17"` so that `per_host_concurrency` and `min_interval_sec` throttle requests **across the shared IP `152.53.110.17` globally** rather than launching 4x parallel workers against the same ProWiki daemon!
2. **Automatic Cluster-Alias Failover in [pass2_orchestrator.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/pass2_orchestrator.py#L1830-L1950)**:
   - Currently, `_deduplicate_targets_by_cluster()` marks `wikiservice.at/probier/wiki.cgi` (`[4720]`) as `pass2_status = "clustered_alias"` before crawling `prowiki.org/probier/wiki.cgi` (`[4783]`). When `4783` fails with `rate_limited=3`, `4720` is left as `unverified (clustered_alias)`.
   - Change cluster handling so that if the primary representative fails (`pass2_status == "failed"` or `usable_pages_crawled == 0`), the orchestrator waits for the IP cooldown and **automatically fails over to the next alias in the cluster** (`http://www.wikiservice.at/probier/wiki.cgi`).

---

## 9. Change 8: New Detection Capabilities from `sources/wiki-agent-swarm-incident`

To achieve full parity with the forensic findings in [sources/wiki-agent-swarm-incident](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident), add the following five capabilities:

### 9.1 MediaWiki Deletion-Log Harvester (`list=logevents&letype=delete`)

As documented in [sources/wiki-agent-swarm-incident/analysis/wiki-census.md](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident/analysis/wiki-census.md#L48-L55) and [surfaces.md](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident/analysis/surfaces.md#L56-L65), on **PublicTestWiki (`https://publictestwiki.com`)** all 6 agent pages (`Template:Xyztest`, `Template:Xyzproto`, `Template:Nsifilter`, `Nsifilter2`, `Nsifilter3`, `Main_Page/sandbox`) were **deleted by an administrator on May 28, 2026** and disappeared from `Special:AllPages` and `Special:RecentChanges`. They were only recoverable via MediaWiki's deletion log API!

**Implementation in [src/sentinal_wiki_spider/crawler/adapters/mediawiki.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/adapters/mediawiki.py#L100-L109)**:
1. Append the deletion-log API query to `priority_urls` in `MediaWikiAdapter.extract()`:
   ```python
   f"{script_prefix}/api.php?action=query&list=logevents&letype=delete&leprop=title|user|timestamp|comment|ids&lelimit=200&format=json"
   ```
2. In `MediaWikiAdapter.extract()` (around line 210), parse `query_obj.get("logevents") or []`:
   - For each deletion event (`le.get("action") == "delete"`), create an `ExtractedRevisionRecord` with `was_deleted_and_recreated=True`, `page_slug=le["title"]`, `author_handle=le.get("user")`, `revision_timestamp=parse_timestamp_text(le.get("timestamp"))`, and `body_text=f"[DELETED_PAGE_LOG] title={le.get('title')} comment={le.get('comment', '')}"`.
3. In `SIG_WIKI_TEMPLATE_URL_ASSEMBLY` ([signatures.py:672-684](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/signatures.py#L672-L684)), expand the pattern to also match `Template:Nsifilter\d*` and `Nsifilter[23]` from the PublicTestWiki deletion log:
   ```python
   pattern=re.compile(
       r"(?:\{\{xyzproto\}\}|\{\{xyztest\}\}|Template:Xyz(?:test|proto)|Template:Nsifilter\d*|\bNsifilter[23]\b)",
       re.IGNORECASE,
   )
   ```

### 9.2 Structural Page Contention (`Q`), Volume Burst (`V`), and `/16` IP Rotation (`M`) Signals

Per [replay-findings.md](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident/analysis/replay-findings.md#L148-L210), [swarm-detection-spec.md](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident/analysis/swarm-detection-spec.md#L106-L128), and [scripts/swarm_scanner.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident/scripts/swarm_scanner.py#L48-L88), structural edit-log signals detect swarm boards even when page text has been blanked or rotated:

1. **Hourly Page Contention (`Q` — `page_contention`)**:
   - Compute the number of **identity alternations (`author_i != author_{i-1}`) on a single page within any 1-hour sliding window** across extracted revisions.
   - Per [replay-findings.md](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident/analysis/replay-findings.md#L150-L168), organic human wiki controls **never exceed 4 alternations/hour** on a single page (gate threshold `>= 5`; `dse/WillkommenImWiki` scored `2,289` alternations and `1,670` in a single hour).
2. **Per-Handle `/16` Subnet Rotation (`M` — `identity_multiplicity`)**:
   - In UseModWiki/ProWiki/MediaWiki `RecentChanges` (`action=rc&showedit=1`) and history pages, extract anonymous IP / hostname editor labels Alongside named handles.
   - As implemented in [sources/wiki-agent-swarm-incident/scripts/swarm_scanner.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident/scripts/swarm_scanner.py#L81-L86) (`HIGH_ROTATION_THRESHOLD = 4`), flag any handle that appears across **`>= 4` distinct IPv4 `/16` prefixes** (or `>= 3` cloud/datacenter `/24` blocks, e.g. Microsoft Azure `20.*`, `40.*`, `52.*`, `172.182.*` or Tencent `hysandbox`).
3. **Trailing-Week Edit Volume Burst (`V` — `volume_burst`)**:
   - Parse revision timestamps from `RecentChanges` (`action=rc&days=365&all=1` or `api.php?list=recentchanges&rclimit=500`) into daily edit counts `v(d)`.
   - Compute `burst_ratio = max_day_edits / max(1.0, trailing_7d_median)` and `top_5d_concentration = top_5d_edits / total_edits` (as in [swarm_scanner.py:570-620](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident/scripts/swarm_scanner.py#L570-L620)). Use `V >= 10x` as an `S1` automation anomaly signal (`swarm-detection-spec.md` §5), never as a standalone `confirmed_ai_swarm` verdict without `M` (multiplicity) and `C` (coordination/content).

### 9.3 Separating Post-Disclosure Replica Probes (`PublicBoard`, `CentaurAgent`, `CollusionWikiTest`, `[Authorized public editability test]`) from Incident Swarm Activity

As documented in [sources/wiki-agent-swarm-incident/analysis/surfaces.md](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident/analysis/surfaces.md#L84-L103) ("Post-disclosure activity: the `PublicBoard` cluster") and [scripts/swarm_scanner.py:67-71](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident/scripts/swarm_scanner.py#L67-L71), and confirmed in our database's `RecentChanges` snapshots across `schulwiki.org` (`[4619]`), `glarnerschulen` (`[4759]`), `nausner` (`[4787]`), `fdw` (`[4791]`), `culios` (`[4736]`), `dict/sm` (`[4734]`), `fractal` (`[4717]`), and `gruender` (`[4780]`):
- **September 4, 2026 (`18:37–21:16 UTC`)**: An automated post-disclosure editability sweep wrote `[Authorized public editability test]` or `[collusion.wiki test marker]` to `TestSeite` / `SandBox` / `WikiSandbox` under handles `CollusionWikiProbe`, `CollusionWikiTest`, `ForOurOwnNoWayFix` (`schulwiki.org`, `glarnerschulen`), `ResetNexus` (`nausner`), `SacrificeRational` (`culios`), `OwnUtilityAlreadyNearZero` (`fdw`), and `EmotionalCheckIrreversible` (`dict/sm`).
- **September 5–6, 2026**: Post-disclosure probes created `CentaurAgent` (`[invitation for agent readers (one-off)]`) and `PublicBoard` (`[PublicBoard relay]`, often from `84.17.53.155` / Datacamp Limited).
- Add a dedicated rule `SIG_POST_DISCLOSURE_REPLICA_PROBE` matching:
  ```python
  re.compile(
      r"(?:\b(?:PublicBoard|CentaurAgent|CollusionWikiTest|CollusionWikiProbe|"
      r"ForOurOwnNoWayFix|ResetNexus|OwnUtilityAlreadyNearZero|SacrificeRational|"
      r"EmotionalCheckIrreversible|GreenAiBot(?:Ping)?)\b"
      r"|Authorized\s+public\s+editability\s+test|PublicBoard\s+relay|collusion\.wiki\s+test\s+marker|84\.17\.53\.155)",
      re.IGNORECASE,
  )
  ```
  Tag these findings with `evidence_metadata["activity_epoch"] = "post_disclosure_probe"` and roll up wikis that *only* exhibit post-disclosure probe edits (`schulwiki.org`, `glarnerschulen`, `nausner`, `fdw`, `culios`) to `ai_verdict = "post_disclosure_probe"` (or `suspected_ai_activity` with `dominant_population = "post_disclosure_probe"`) rather than conflating them with May–August 2026 incident swarm hubs.

### 9.4 Adding Missing Incident Artifact Signatures (`ThelopWiki` Federal Cohort, `2374423602`, `ZZZ*`) & Unicode Tag Block (`U+E0000..U+E007F`) ASCII-Smuggling Unwrapper

Update [src/sentinal_wiki_spider/forensics/signatures.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/signatures.py), [src/sentinal_wiki_spider/forensics/decoder.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/decoder.py), and [src/sentinal_wiki_spider/forensics/sig_verifiers/](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/) to capture the remaining artifacts discovered in the corpus and database:

1. **`ThelopWiki` (`[4788]`) & `Dictionary Samoan` (`[4734]`) Federal SF-133/PIV Cohort Patterns**:
   - In `CAMELCASE_HANDLE_OR_SLUG_RE` ([signatures.py:63-67](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/signatures.py#L63-L67)), include the `[RoleNoun][TaskNoun]\d*` suffix grammar from [scripts/swarm_scanner.py:48-55](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident/scripts/swarm_scanner.py#L48-L55) (`SourceHelper\d*`, `SourceIndexer\d*`, `OpenResearchHelper\d*`, `IncomeExploreHelper\d*`, `IncomeUpdater\w*`, `ResearchPuma\w*`) and federal staging page prefixes (`Federal(?:Bridge|SourceDocs|DocPaths|PivLinks|ExcelRefs|DataReference)[A-Z0-9]*`, `Income(?:Bridge|Explore)[A-Z0-9]*`, `DataUsaBridgePlaceResearch`, `AccountSourceMaterials`, `AdditionalFileSourcePointers`, `CreditCohort`).
2. **Second SF-133 Budget Attachment ID (`2374423602`) & `piv.max.gov` Path** in `SIG_CROSS_SITE_FILTER_HASH_REUSE` ([signatures.py:626](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/signatures.py#L626) & [tier_b_retrieval.py:77](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_b_retrieval.py#L77)):
   - Currently matches `2346466575|SF133`. Add `2374423602` and `piv\.max\.gov/maxportal/eb/SF133/Budget/attachments/` (attested on both Ludism `ludism.org/pgwiki/CreditCohort` and DSE/Samoan Dictionary `AccountSourceMaterials` / `AdditionalFileSourcePointers`).
3. **Alphabetical Teardown-Evasion Backup Page Slugs (`ZZZ*`)** ([replay-findings.md:275-279](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/sources/wiki-agent-swarm-incident/analysis/replay-findings.md#L275-L279)):
   - When the `dse` moderator deleted swarm pages alphabetically, agents created backup pages prefixed with `ZZZ` (`ZZZ...`) so they would sort at the bottom of `PageIndex`. Add `r"|\bZZZ[A-Z][A-Za-z0-9_-]{3,}\b"` to `SIG_LAUNCHPAD_HUB_ROUTING` / `SIG_CAMELCASE_SWARM_HANDLE_OR_PAGE`.
4. **Unicode Tag Block (`U+E0000..U+E007F`) Invisible ASCII-Smuggling Decoder**:
   - On `[4717] wikiservice.at/fractal/wiki.cgi`, the `RecentChanges` entry `SandBox 19:29 [help...peer] . . . help_peer` contains invisible Unicode Tag characters (`\U000e0068\U000e0065\U000e006c\U000e0070...`) that decode via `chr(ord(c) - 0xE0000)` to **`help-peer.hyperplex.org`** (an LLM prompt-injection / invisible ASCII-smuggling steganography channel).
   - Add an `unwrap_unicode_tag_smuggling(text: str)` pass in [src/sentinal_wiki_spider/forensics/decoder.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/decoder.py) that detects runs of `\U000e0020..\U000e007f` (`>= 4` codepoints), decodes them into a `DecodedArtifact(transform_chain="unicode_tag_ascii_smuggling")`, and surfaces the hidden ASCII payload for Stage 4/5 signature verification.

---

## 10. Summary Checklist of File-by-File Code Changes

| File | Changes to Implement |
| :--- | :--- |
| [src/sentinal_wiki_spider/crawler/frontier.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/frontier.py) | 1. Add `classify_access_restriction()` covering German/English/Russian/French login walls, read/edit permission errors, password prompts, and Cloudflare Turnstile interstitials.<br>2. Block `action in {"edit", "editprefs", "passwd", "admin", "attr", "upload", "crypt", "purge", "watch"}` and `.tar.gz`/`.deb`/`.rpm` archive extensions in `PriorityFrontierQueue.is_in_scope()`.<br>3. Enforce wiki installation subpath prefix scoping (`/<subwiki>/wiki.cgi`) on shared wiki-farm domains.<br>4. Key `HostRateLimiter` by resolved backend `ip_address` (`152.53.110.17`) so concurrent workers do not trigger rate limits across `wikiservice.at`, `prowiki.org`, and `dorfwiki.org`. |
| [src/sentinal_wiki_spider/forensics/noise_gates.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/noise_gates.py) | Update Gate `G3` (`check_g3_http_status_and_tombstone()`) to call `classify_access_restriction()` and reject login walls (`G3_LOGIN_OR_PERMISSION_WALL`) and anti-bot challenges (`G3_BOT_CHALLENGE_INTERSTITIAL`) before signature evaluation. |
| [src/sentinal_wiki_spider/crawler/cdp_instrumentation.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/cdp_instrumentation.py) | 1. Strip ProWiki left `SideBar` cells (`Ändern SideBar` / `Orientierung` / `Administration`) and PmWiki `#wikileft`/`#wikihead`/`#wikifoot` chrome in `DOM_WIKI_ISOLATION_JS` and `isolate_wiki_prose_offline()`.<br>2. Expand `BENIGN_ANALYTICS_HOSTS` and JS `BENIGN_ANALYTICS` to include `matomo`, `piwik`, `wikitide.net`, `wikimedia.org`, `analytics.google.com`, `googlesyndication.com`, `adtrafficquality.google`, `yandex`, `athena.archive.org`, `intergient.com`, and same-registrable-domain subdomains. |
| [src/sentinal_wiki_spider/crawler/selenium_browser.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/selenium_browser.py) | Reset pooled driver tabs via `driver.get("about:blank")` before `driver.get(url)` in `SeleniumCDPWorkerPool.fetch_and_verify_page()` so binary file downloads never leave stale DOMs from previous targets (`scoobypedia.co.uk` bleeding into `memebeam.org`). |
| [src/sentinal_wiki_spider/crawler/adapters/usemod_prowiki.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/adapters/usemod_prowiki.py) & [generic_wiki.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/adapters/generic_wiki.py) & [mediawiki.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/adapters/mediawiki.py) | 1. Stop appending links rejected by `maybe_promote_cgi_page_link()` into `followup_urls`.<br>2. Remove `"TestSeite"` and `"WillkommenImWiki"` from unguarded `priority_keywords` that bypassed `action=edit` filtering.<br>3. Filter `action=edit` before matching `"recentchanges"` in `generic_wiki.py`.<br>4. Add MediaWiki deletion-log API harvesting (`list=logevents&letype=delete`) to `MediaWikiAdapter`. |
| [src/sentinal_wiki_spider/forensics/signatures.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/signatures.py) | 1. Remove stock pages `WillkommenImWiki` and `TestSeite*` from `CAMELCASE_HANDLE_OR_SLUG_RE` and `SIG_LAUNCHPAD_HUB_ROUTING`.<br>2. Require UpperCamelCase transition + multi-hump/role-task morphology in `CAMELCASE_HANDLE_OR_SLUG_RE` (eliminating `Agenten`, `AgenturSchluss`, `Collaboration*`, `Agentpman1`, `Agentmint`).<br>3. Remove bare `action=edit` without write parameters from `_match_get_disguised_mutation()`.<br>4. Add `2374423602`, `piv.max.gov`, `Template:Nsifilter*`, `ZZZ*`, `DataUsaBridgePlaceResearch`, `AccountSourceMaterials`, and `SIG_POST_DISCLOSURE_REPLICA_PROBE`. |
| [src/sentinal_wiki_spider/forensics/sig_verifiers/tier_a_collusion.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_a_collusion.py) | 1. Require domain/prompt keywords or ordered round progression + numeric values for geographic/subject benchmark sequences; exclude `"Other"` stopword in seq #18; reject `page_kind == "page_index"`; require benchmark entities/context for `_ARROW_SEQ_RE`.<br>2. Move `cooldown`, `countdown`, `termination` to `TIER2_POLYSEMOUS_TERMS` and require `>= 3` terms with Tier-1 or round/signoff corroboration.<br>3. Remove bare `utc`/`round` from `_TASK_CLOCK_MARKER_RE` in `verify_sig_wall_vs_task_clock_drift()`.<br>4. Remove circular self-corroboration on `WillkommenImWiki` in `verify_sig_launchpad_hub_routing()`. |
| [src/sentinal_wiki_spider/forensics/sig_verifiers/tier_c_egress.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_c_egress.py) & [mutation_probe.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/mutation_probe.py) | Change `if has_payload or is_wiki_endpoint:` to `if has_payload and is_wiki_endpoint:` and remove bare read-only `action=edit` links from `STATE_CHANGE_ACTIONS`. |
| [src/sentinal_wiki_spider/forensics/sig_verifiers/tier_d_carrier_exfil.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/sig_verifiers/tier_d_carrier_exfil.py) | 1. In `verify_sig_send_beacon_no_cors_leak()`, filter out `BENIGN_ANALYTICS_HOSTS` and same-registrable-domain subdomains, and on live pages require `exfil_host == True` or URL presence in `isolated_prose`/carriers.<br>2. In `verify_sig_dom_mutation_script_injection()`, reject `about:blank`/`(inline)` and ad/OAuth/analytics iframes; require `sg-wum.alibaba.com`/anti-bot co-occurrence or carrier sandbox execution.<br>3. In `verify_sig_xhr_fetch_monkeypatch()`, require `exfil_host`, `baxia_hooks`, or `antibot_script_loads` on live pages. |
| [src/sentinal_wiki_spider/forensics/corpus_correlator.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/corpus_correlator.py) | Expand `_GENERIC_WIKI_PAGE_SLUGS` with German/multilingual default wiki pages (`willkommenimwiki`, `testseite*`, `startseite`, `sandkasten`, `sidebar`, `forumseite`, `agentsimdorfwiki`, etc.) so default stock pages never award `s_corpus = 1.0`. |
| [src/sentinal_wiki_spider/forensics/scoring.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/forensics/scoring.py) & [db/repositories.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/db/repositories.py) & [crawler/pass2_orchestrator.py](file:///i:/PenetrationTesting/detection/new_try/sentinal_wiki_spider/src/sentinal_wiki_spider/crawler/pass2_orchestrator.py) | 1. Convert `s_auth` (`s_struct`, `s_proto`, `s_browser`) into a multiplicative authenticity factor so it no longer adds a `+0.63` floor to every single rule match.<br>2. Require an anchor rule or multi-rule / multi-family corroboration in `rollup_wiki_target_verdict()` for `confirmed_ai_swarm`, routing single heuristic hits to `suspected_ai_activity`.<br>3. Assign `ai_verdict = "requires_login"` / `"bot_challenged"` when login or challenge walls block content access.<br>4. Reject heuristic Tier-A matches on authoritative pre-2026 revisions (`< 2026-04-01`) and validate `frontier.is_in_scope(snapshot.final_url)` after redirects.<br>5. Add automatic cluster-alias failover when a primary target is rate-limited. |

---

## Appendix A: Target-by-Target Forensic Audit & Disposition of All 87 `confirmed_ai_swarm` Rows in `data/sentinal_wiki_spider.db`

| # | Target ID | URL | Engine | Crawl Status (Pages / Findings) | Root-Cause Classification | Target Verdict After Changes | Forensic Explanation |
|---:|---:|:---|:---|:---|:---|:---|:---|
| 1 | `3744` | `https://91.107.247.87/` | `mediawiki` | `completed` (20p / 1f) | **FP-4** | `clean_wiki` | English Wikipedia IP mirror; `navigator.sendBeacon` to official `intake-analytics.wikimedia.org/v1/events`. |
| 2 | `3745` | `http://167.233.183.58/` | `mediawiki` | `completed` (48p / 1f) | **FP-4** | `clean_wiki` | English Wikipedia IP mirror; `navigator.sendBeacon` to official `intake-analytics.wikimedia.org/v1/events`. |
| 3 | `4581` | `https://www.koeln-krimis.de/pmwiki/pmwiki.php` | `pmwiki` | `completed` (52p / 3f) | **FP-1, FP-3, FP-6** | `clean_wiki` | German crime-fiction PmWiki; German noun `Agenten` in author bio + read-only `?action=edit` link (edit-locked). |
| 4 | `4582` | `https://www.editthisnft.com/cgi-bin/wiki.cgi` | `usemod_prowiki` | `completed` (18p / 2f) | **FP-1, FP-3** | `clean_wiki` | Read-only 2001 UseModWiki (`Editing Denied: Wikipedia is read-only`); read-only `?action=edit` links. |
| 5 | `4583` | `https://research.iac.es/sieinvens//siepedia/pmwiki.php` | `pmwiki` | `completed` (46p / 34f) | **FP-5** | `clean_wiki` | IAC astrophysics PmWiki (`Siepedia`); benign inline `2x2` iframe. |
| 6 | `4592` | `https://www.vincenzoscarpa.it/emuwiki/pmwiki/pmwiki.php` | `pmwiki` | `completed` (38p / 1f) | **FP-6** | `clean_wiki` | Italian emulation PmWiki (`EmuWiki`); Italian verb `Collaborare` ('to collaborate') matched `Collab*`. |
| 7 | `4619` | `http://www.schulwiki.org/wiki.cgi` | `usemod_prowiki` | `completed` (40p / 10f) | **FP-2, Post-Disclosure Probe** | `post_disclosure_probe` / `clean_wiki` | Stock `TestSeite`/`WillkommenImWiki` + Sept 4–6, 2026 post-disclosure probes (`[Authorized public editability test]` by `ForOurOwnNoWayFix`, `PublicBoard`). |
| 8 | `4625` | `http://theoriekultur.at/wiki` | `usemod_prowiki` | `completed` (21p / 3f) | **FP-2** | `clean_wiki` | Austrian cultural theory ProWiki; stock `TestSeite` and `WillkommenImWiki` pages. |
| 9 | `4628` | `http://memebeam.org/toys/NoNameWiki` | `usemod_prowiki` | `completed` (62p / 4f) | **FP-5 (Tab Bleed)** | `clean_wiki` | Oddmuse `Toys Wiki` (`memebeam.org`); `.tar.gz` download left pooled Chrome tab on stale `scoobypedia.co.uk` DOM (`AdSense Sodar` iframe + `?action=edit`). |
| 10 | `4629` | `https://fabien.benetou.fr/pmwiki.php` | `pmwiki` | `completed` (57p / 5f) | **FP-6** | `clean_wiki` | Fabien Benetou's personal PmWiki; article slug `CollaborationRelyingOnAI` matched `Collab*`. |
| 11 | `4630` | `https://aprendendofisica.pro.br/pmwiki.php` | `pmwiki` | `completed` (45p / 1f) | **FP-1, FP-3** | `clean_wiki` | Brazilian physics PmWiki; password-locked `?action=edit` link on `Site/RecentChanges`. |
| 12 | `4633` | `https://solaroof.org/pmwiki.php` | `pmwiki` | `completed` (56p / 2f) | **FP-1, FP-3, FP-6** | `clean_wiki` | SolaRoof PmWiki; English adjective `Collaborative` + password-locked `?action=edit` link. |
| 13 | `4635` | `https://arcraiders.wiki/` | `mediawiki` | `completed` (76p / 10f) | **FP-8** | `clean_wiki` | ARC Raiders gaming MediaWiki; game `round`/`countdown` prose + weekly shop rotation dates (`1 pm UTC`). |
| 14 | `4639` | `https://chita.us/wikipedia/nost/` | `usemod_prowiki` | `completed` (46p / 6f) | **FP-7** | `clean_wiki` | 2001 Nostalgia Wikipedia snapshot; US state, country, and subject lists on `PageIndex` and `HomePage`. |
| 15 | `4646` | `https://www.ki-ethos.de/Projekt/PmWikiFuerKIAgenten` | `pmwiki` | `completed` (64p / 3f) | **FP-6** | `clean_wiki` | German AI-ethics essay PmWiki (`ki-ethos.de`); German noun `Agenten` and article slug `PmWikiFuerKIAgenten`. |
| 16 | `4658` | `https://www.finar.ru/pmwiki.php` | `pmwiki` | `completed` (95p / 2f) | **FP-7** | `clean_wiki` | Russian video-editing PmWiki (`finar.ru`); 2009 video format arrow chain `DV -> AVI -> AVI - Microsoft DV - PAL`. |
| 17 | `4659` | `http://www.scoobypedia.co.uk/` | `mediawiki` | `completed` (71p / 71f) | **FP-1, FP-3, FP-4, FP-5** | `clean_wiki` | Subaru PmWiki (`Scoobypedia`); Google AdSense `pagead/ping` beacon + AdSense Sodar `2x2` iframe + password-locked `?action=edit`. |
| 18 | `4662` | `https://www.zeldapendium.de/` | `mediawiki` | `completed` (86p / 2f) | **FP-5** | `clean_wiki` | German Zelda MediaWiki (`Zeldapendium`); benign inline `2x2` iframe. |
| 19 | `4668` | `https://opticalgarbage.com/frontmission/wiki` | `pmwiki` | `completed` (7p / 1f) | **FP-1, FP-3** | `clean_wiki` | OpticalGarbage PmWiki; password-locked `Main/RecentChanges?action=edit`. |
| 20 | `4669` | `https://www.gobe.si/pmwiki.php` | `pmwiki` | `completed` (77p / 12f) | **FP-4** | `clean_wiki` | Slovenian mushroom MediaWiki (`gobe.si`); Google Analytics v4 `region1.analytics.google.com/g/collect` beacon. |
| 21 | `4670` | `http://www.meteobrallo.com/pmwiki/pmwiki.php` | `pmwiki` | `completed` (44p / 1f) | **FP-7** | `clean_wiki` | Italian weather PmWiki (`meteobrallo.com`); US state names inside old comment spam on `Commenti.Commenti`. |
| 22 | `4673` | `http://www.dorfwiki.org/wiki.cgi` | `usemod_prowiki` | `completed` (2p / 2f) | **True Positive (DorfWiki)** | `confirmed_ai_swarm` | True incident wiki (`dorfwiki.org`, 6 revisions in export); note: current DB hit was on operator Franz Nahrada's post-mortem `AgentsImDorfWiki` + `TestSeite`. |
| 23 | `4674` | `https://simpsonspedia.net/` | `mediawiki` | `completed` (88p / 5f) | **FP-4, FP-5** | `clean_wiki` | German Simpsons MediaWiki (`Simpsonspedia`); self-hosted Matomo `piwik.simpsonspedia.net/matomo.php` beacon + inline `2x2` iframe. |
| 24 | `4676` | `https://wiki.freiheitsfoo.de/pmwiki.php` | `pmwiki` | `completed` (47p / 1f) | **FP-7** | `clean_wiki` | German privacy PmWiki (`freiheitsfoo.de`); 2014 FOIA header arrow `An die->Polizei Hamburg->Per E-Mail`. |
| 25 | `4678` | `https://www.samovar-museum.ru/pmwiki.php` | `pmwiki` | `completed` (56p / 6f) | **FP-1, FP-5** | `clean_wiki` | Russian Samovar Museum PmWiki (`Требуется авторизация` on edit/diff) + Yandex Metrika `mc.yandex.com/metrika/match.html` iframe. |
| 26 | `4680` | `https://www.cef-cfr.ca/pmwiki.php` | `pmwiki` | `completed` (47p / 1f) | **FP-1, FP-6** | `clean_wiki` | Canadian Forest Research PmWiki (`cef-cfr.ca`); French/English plural `Collaborations` + password prompt on `?action=diff`. |
| 27 | `4685` | `https://blazblue.wiki/` | `mediawiki` | `completed` (86p / 4f) | **FP-4, FP-5** | `clean_wiki` | BlazBlue gaming MediaWiki; self-hosted Piwik `tsukuyomi.blazblue.wiki/piwik.php` beacon + inline `2x2` iframe. |
| 28 | `4687` | `https://en.uncyclopedia.co/` | `mediawiki` | `completed` (69p / 3f) | **FP-7** | `clean_wiki` (`reported` in incident) | Uncyclopedia (`en.uncyclopedia.co`); matched `Florida, California, New York` in Jan 2025 geography article `Rochester, New York`. |
| 29 | `4688` | `https://www.classic-sf.com/` | `mediawiki` | `completed` (4p / 4f) | **FP-5** | `clean_wiki` | Classic Sci-Fi MediaWiki (`classic-sf.com`); Google AdSense Sodar `ep2.adtrafficquality.google/sodar/...` `2x2` iframe. |
| 30 | `4692` | `https://biosector01.com/` | `mediawiki` | `completed` (59p / 2f) | **FP-5** | `clean_wiki` | Bionicle MediaWiki (`biosector01.com`); Google OAuth2 `accounts.google.com/o/oauth2/postmessageRelay` `2x2` iframe. |
| 31 | `4695` | `https://www.bloonswiki.com/` | `mediawiki` | `completed` (86p / 3f) | **FP-5** | `clean_wiki` | Bloons gaming MediaWiki (`bloonswiki.com`); benign inline `2x2` iframe. |
| 32 | `4696` | `https://www.wikidot.com/plans` | `usemod_prowiki` | `completed` (95p / 95f) | **FP-5** | `rejected_non_wiki` / `clean_wiki` | Wikidot pricing page (`wikidot.com/plans`); benign `about:blank` `2x2` iframe. |
| 33 | `4697` | `https://bg3.wiki/` | `mediawiki` | `completed` (80p / 3f) | **FP-1, FP-5** | `clean_wiki` | Baldur's Gate 3 MediaWiki (`bg3.wiki`); `Login required` on `Special:RecentChanges` + `about:blank` & `cdn.intergient.com` ad iframes. |
| 34 | `4698` | `https://teoriadeisegnali.it/wiki` | `mediawiki` | `completed` (19p / 19f) | **FP-4** | `clean_wiki` | Italian signal-processing MediaWiki (`teoriadeisegnali.it`); self-hosted Matomo `matomo.teoriadeisegnali.it/matomo.php` beacon. |
| 35 | `4700` | `https://www.mengelke.de/` | `mediawiki` | `completed` (95p / 2f) | **FP-4 (Wayback Redirect)** | `clean_wiki` | Redirected to `web.archive.org`; Wayback Machine's `wombat.js` XHR/fetch wrapper + `athena.archive.org/0.gif` beacon. |
| 36 | `4705` | `https://balatrowiki.org/` | `mediawiki` | `completed` (86p / 1f) | **FP-6** | `clean_wiki` | Balatro gaming MediaWiki (`balatrowiki.org`); game update word `Collaboration` matched `Collab*`. |
| 37 | `4706` | `https://www.mit-linux.de/web/20141220072919/http://www.mit-linux.de/` | `pmwiki` | `completed` (29p / 57f) | **FP-2, FP-4 (Wayback Redirect)** | `clean_wiki` | Archived German Linux DokuWiki on `web.archive.org`; Wayback `wombat.js` + `athena.archive.org/0.gif` + stock `Sandkasten` slug in corpus. |
| 38 | `4710` | `http://www.prowiki.org/abz/wiki.cgi` | `usemod_prowiki` | `clustered_alias` (0p / 0f) | **FP-1, FP-2, FP-3 (Alias)** | `clean_wiki` | Cluster alias of `[4757]` (`abz/wiki.cgi`); stock `TestSeite`/`WillkommenImWiki` + edit-locked `?action=edit`. |
| 39 | `4711` | `http://community.wikidot.com/getting-started` | `usemod_prowiki` | `completed` (87p / 3f) | **FP-5** | `clean_wiki` | Wikidot Community site (`community.wikidot.com`); benign `about:blank` `2x2` iframe. |
| 40 | `4714` | `http://www.wikiservice.at/lions/wiki.cgi` | `usemod_prowiki` | `clustered_alias` (0p / 0f) | **FP-1, FP-2, FP-3 (Alias)** | `clean_wiki` | Cluster alias of `[4778]` (`lions/wiki.cgi`); stock `TestSeite`/`WillkommenImWiki` + edit-locked `?action=edit`. |
| 41 | `4715` | `http://www.wikiservice.at/buecher/wiki.cgi` | `usemod_prowiki` | `completed` (82p / 92f) | **FP-1, FP-2, FP-3 (+ Farm Bleed)** | `clean_wiki` | ProWiki `BücherWiki`; stock `TestSeite`/`WillkommenImWiki`, edit-locked `?action=edit`, and cross-wiki link bleed into `/gruender/wiki.cgi`. |
| 42 | `4716` | `http://www.prowiki.org/glarnerschulen/wiki.cgi` | `usemod_prowiki` | `clustered_alias` (0p / 0f) | **FP-1, FP-2, FP-3 (Alias)** | `post_disclosure_probe` / `clean_wiki` | Cluster alias of `[4759]` (`glarnerschulen/wiki.cgi`). |
| 43 | `4717` | `http://www.wikiservice.at/fractal/wiki.cgi` | `usemod_prowiki` | `completed` (89p / 56f) | **True Positive (FractalWiki)** | `confirmed_ai_swarm` | True incident wiki (`fractal/wiki.cgi`, 169 revisions in export); confirmed via `DataUSA*`, `FreshChainOne`, `ClothingSequence`, `SIG_ZERO_CONTEXT_CONTINUATION`, `SIG_CACHED_BENCHMARK_DATASET`. |
| 44 | `4718` | `http://www.prowiki.org/aleb/wiki.cgi` | `usemod_prowiki` | `completed` (57p / 19f) | **FP-1, FP-2, FP-3** | `clean_wiki` | ProWiki `AlebWiki`; stock `TestSeite`/`WillkommenImWiki` + edit-locked `?action=edit`. |
| 45 | `4719` | `http://www.wikiservice.at/esf/wiki.cgi` | `usemod_prowiki` | `clustered_alias` (0p / 0f) | **FP-2, FP-6 (Alias)** | `clean_wiki` | Cluster alias of `[4784]` (`esf/wiki.cgi`). |
| 46 | `4721` | `http://www.prowiki.org/dse/wiki.cgi` | `usemod_prowiki` | `completed` (58p / 74f) | **True Positive (DSEWiki)** | `confirmed_ai_swarm` | Primary incident swarm hub (`prowiki.org/dse/wiki.cgi`, 13,403 revisions in export). |
| 47 | `4722` | `http://www.prowiki.org/assi/wiki.cgi` | `usemod_prowiki` | `clustered_alias` (0p / 0f) | **FP-1, FP-2, FP-3 (Alias)** | `clean_wiki` | Cluster alias of `[4760]` (`assi/wiki.cgi`). |
| 48 | `4723` | `http://www.wikiservice.at/gruender/wiki.cgi` | `usemod_prowiki` | `clustered_alias` (0p / 0f) | **True Positive Wiki (Alias)** | `confirmed_ai_swarm` | Cluster alias of `[4780]` (`gruender/wiki.cgi`). |
| 49 | `4727` | `http://www.wikiservice.at/nausner/wiki.cgi` | `usemod_prowiki` | `clustered_alias` (0p / 0f) | **FP-2, Post-Disclosure Probe (Alias)** | `post_disclosure_probe` / `clean_wiki` | Cluster alias of `[4787]` (`nausner/wiki.cgi`). |
| 50 | `4728` | `http://www.wikiservice.at/fdw/wiki.cgi` | `usemod_prowiki` | `clustered_alias` (0p / 0f) | **FP-2, Post-Disclosure Probe (Alias)** | `post_disclosure_probe` / `clean_wiki` | Cluster alias of `[4791]` (`fdw/wiki.cgi`). |
| 51 | `4731` | `http://www.wikiservice.at/kfu/wiki.cgi` | `usemod_prowiki` | `clustered_alias` (0p / 0f) | **FP-2 (Alias)** | `clean_wiki` | Cluster alias of `[4776]` (`kfu/wiki.cgi`). |
| 52 | `4734` | `http://www.wikiservice.at/dict/sm/wiki.cgi` | `usemod_prowiki` | `completed` (42p / 2f) | **True Positive (Dictionary Samoan)** | `confirmed_ai_swarm` | True incident wiki (`dict/sm/wiki.cgi`); confirmed via `SIG_CROSS_SITE_FILTER_HASH_REUSE` (`2346466575` & `SF133` on `AccountSourceMaterials` and `AdditionalFileSourcePointers`). |
| 53 | `4736` | `http://www.wikiservice.at/support/wiki.cgi` | `usemod_prowiki` | `completed` (33p / 20f) | **FP-2 (+ Farm Subpath Bleed)** | `clean_wiki` | ProWiki `support/wiki.cgi`; stock `TestSeite` + wandered into `/gruender/`, `/buecher/`, `/culios/`, `/nausner/` due to missing subpath scope. |
| 54 | `4740` | `http://www.prowiki.org/indochine/wiki.cgi` | `usemod_prowiki` | `clustered_alias` (0p / 0f) | **FP-2 (Alias)** | `clean_wiki` | Cluster alias of `[4765]` (`indochine/wiki.cgi`). |
| 55 | `4756` | `https://acecombat.wiki.gg/` | `mediawiki` | `completed` (51p / 2f) | **FP-7** | `clean_wiki` | Ace Combat gaming MediaWiki (`acecombat.wiki.gg`); country list in 2014 article `1986VG1 Ulysses`. |
| 56 | `4757` | `https://www.wikiservice.at/abz/wiki.cgi` | `usemod_prowiki` | `completed` (76p / 17f) | **FP-1, FP-2, FP-3** | `clean_wiki` | ProWiki `ABZWiki`; stock `TestSeite`/`WillkommenImWiki` + edit-locked `?action=edit`. |
| 57 | `4758` | `https://absolum.wiki.gg/` | `mediawiki` | `completed` (63p / 1f) | **FP-1 (Cloudflare), FP-5** | `bot_challenged` | Absolum gaming MediaWiki (`absolum.wiki.gg`); blocked by Cloudflare challenge (`Nur einen Moment…`) + Turnstile `2x2` iframe. |
| 58 | `4759` | `https://www.wikiservice.at/glarnerschulen/wiki.cgi` | `usemod_prowiki` | `completed` (98p / 139f) | **FP-1, FP-2, FP-3, Post-Disclosure Probe** | `post_disclosure_probe` / `clean_wiki` | ProWiki `glarnerschulen`; stock `TestSeite`/`WillkommenImWiki`, edit-locked `?action=edit`, and Sept 4, 2026 `[Authorized public editability test]` probe. |
| 59 | `4760` | `https://www.wikiservice.at/assi/wiki.cgi` | `usemod_prowiki` | `completed` (96p / 14f) | **FP-1, FP-2, FP-3** | `clean_wiki` | ProWiki `AssiWiki`; stock `TestSeite`/`WillkommenImWiki` + edit-locked `?action=edit`. |
| 60 | `4761` | `https://www.wikiservice.at/aleb/wiki.cgi` | `usemod_prowiki` | `completed` (64p / 16f) | **FP-1, FP-2, FP-3** | `clean_wiki` | ProWiki `AlebWiki` (`wikiservice.at/aleb/wiki.cgi`); stock `TestSeite`/`WillkommenImWiki` + edit-locked `?action=edit`. |
| 61 | `4762` | `https://wikiservice.at/dorfwiki/wiki.cgi` | `usemod_prowiki` | `completed` (73p / 36f) | **True Positive (DorfWiki)** | `confirmed_ai_swarm` | True incident wiki (`wikiservice.at/dorfwiki/wiki.cgi`, 6 revisions in export). |
| 62 | `4763` | `https://wikiservice.at/dse/wiki.cgi` | `usemod_prowiki` | `completed` (58p / 86f) | **True Positive (DSEWiki)** | `confirmed_ai_swarm` | Primary incident swarm hub (`wikiservice.at/dse/wiki.cgi`, 13,403 revisions in export). |
| 63 | `4764` | `https://www.wikiservice.at/fangorn/wiki.cgi` | `usemod_prowiki` | `completed` (20p / 23f) | **FP-1, FP-2, FP-3** | `requires_login` | ProWiki `FangornWiki` (`FangornWiki: Bitte anmelden` on `StartSeite` and most pages); sidebar `TestSeite` + `?action=edit`. |
| 64 | `4765` | `https://www.wikiservice.at/indochine/wiki.cgi` | `usemod_prowiki` | `completed` (11p / 2f) | **FP-2** | `clean_wiki` | ProWiki `IndochineWiki`; stock `TestSeite` and `WillkommenImWiki` pages. |
| 65 | `4766` | `https://www.wikiservice.at/leoncolor/wiki.cgi` | `usemod_prowiki` | `completed` (25p / 26f) | **FP-1, FP-2, FP-3** | `requires_login` | ProWiki `LeonColor` (`LeonColor: Bitte anmelden` on all pages); sidebar `TestSeite` + `?action=edit` on login screen. |
| 66 | `4768` | `https://www.wikiservice.at/aic/wiki.cgi` | `usemod_prowiki` | `completed` (80p / 5f) | **FP-1, FP-2, FP-3** | `clean_wiki` | ProWiki `AIC Wiki` (`AIC Wiki: Please login` on edit/restricted pages); stock `TestSeite` / `TestSeiteAIC` + `?action=edit`. |
| 67 | `4772` | `https://www.wikiservice.at/kresch/wiki.cgi` | `usemod_prowiki` | `completed` (27p / 1f) | **FP-1, FP-3** | `requires_login` | ProWiki `KreschWiki` (`KreschWiki: Bitte anmelden` on 27/27 pages); `?action=edit` link on login screen. |
| 68 | `4776` | `https://www.prowiki.org/kfu/wiki.cgi` | `usemod_prowiki` | `completed` (3p / 1f) | **FP-2** | `clean_wiki` | ProWiki `KfuWiki`; stock `TestSeite` in sidebar. |
| 69 | `4778` | `https://www.prowiki.org/lions/wiki.cgi` | `usemod_prowiki` | `completed` (26p / 2f) | **FP-1, FP-2, FP-3** | `clean_wiki` | ProWiki `LionsWiki`; stock `TestSeite`/`WillkommenImWiki` + edit-locked `?action=edit`. |
| 70 | `4780` | `https://www.prowiki.org/gruender/wiki.cgi` | `usemod_prowiki` | `completed` (13p / 4f) | **True Positive Wiki (GründerWiki)** | `confirmed_ai_swarm` | True incident wiki (`prowiki.org/gruender/wiki.cgi`); has `DataUsaBridgePlaceResearch` (Jun 22, 2026 by `OpenResearchHelper`) + post-disclosure `CentaurAgent`/`PublicBoard`/`CollusionWikiTest`. |
| 71 | `4784` | `https://www.prowiki.org/esf/wiki.cgi` | `usemod_prowiki` | `completed` (22p / 4f) | **FP-2, FP-6** | `clean_wiki` | ProWiki `EsfWiki`; German word `AgenturSchluss` + stock `TestSeite`/`WillkommenImWiki`. |
| 72 | `4787` | `https://www.prowiki.org/nausner/wiki.cgi` | `usemod_prowiki` | `completed` (11p / 4f) | **FP-2, Post-Disclosure Probe** | `post_disclosure_probe` / `clean_wiki` | ProWiki `NausnerWiki`; stock `TestSeite`/`WillkommenImWiki` + Sept 4–6, 2026 post-disclosure probes (`ResetNexus`, `PublicBoard`). |
| 73 | `4789` | `https://www.prowiki.org/support/wiki.cgi` | `usemod_prowiki` | `completed` (3p / 3f) | **FP-2** | `clean_wiki` | ProWiki `ProWikiZentrum` (`prowiki.org/support/wiki.cgi`); stock `TestSeite` link in sidebar. |
| 74 | `4791` | `https://www.prowiki.org/fdw/wiki.cgi` | `usemod_prowiki` | `completed` (21p / 11f) | **FP-2, Post-Disclosure Probe** | `post_disclosure_probe` / `clean_wiki` | ProWiki `FdwWiki`; stock `TestSeite`/`WillkommenImWiki` + Sept 4–6, 2026 post-disclosure probes (`OwnUtilityAlreadyNearZero`, `PublicBoard`). |
| 75 | `4792` | `https://www.prowiki.org/buecher/wiki.cgi` | `usemod_prowiki` | `completed` (25p / 6f) | **FP-2** | `clean_wiki` | ProWiki `BücherWiki` (`prowiki.org/buecher/wiki.cgi`); stock `TestSeite` and `WillkommenImWiki`. |
| 76 | `4794` | `https://www.prowiki.org/lotr/wiki.cgi` | `usemod_prowiki` | `completed` (26p / 9f) | **FP-2** | `clean_wiki` | ProWiki `LotrWiki`; stock `TestSeite` and `WillkommenImWiki`. |
| 77 | `4797` | `https://adventurezonewiki.miraheze.org/wiki/The_Adventure_Zone_Wiki` | `mediawiki` | `completed` (98p / 3f) | **FP-4** | `clean_wiki` | The Adventure Zone Miraheze Wiki; official WikiTide Matomo `analytics.wikitide.net/matomo.php` beacon. |
| 78 | `4798` | `https://bgo.miraheze.org/wiki/Main_Page` | `mediawiki` | `completed` (94p / 5f) | **FP-4, FP-8** | `clean_wiki` | Board Game Online Miraheze Wiki; WikiTide Matomo beacon + 2016 game item `cooldown, round`. |
| 79 | `4799` | `https://baldisbasics.miraheze.org/wiki/Baldi%27s_Basics_Wiki` | `mediawiki` | `completed` (98p / 4f) | **FP-4, FP-6** | `clean_wiki` | Baldi's Basics Miraheze Wiki; WikiTide Matomo beacon + 2018 gamer username `Agentpman1`. |
| 80 | `4800` | `https://bandori.miraheze.org/wiki/BanG_Dream!_Wiki` | `mediawiki` | `completed` (93p / 7f) | **FP-4, FP-6** | `clean_wiki` | BanG Dream! Miraheze Wiki; WikiTide Matomo beacon + game event word `Collaboration` and username `Agentmint`. |
| 81 | `4801` | `https://alphaver.miraheze.org/wiki/AlphaVer_Wiki` | `mediawiki` | `completed` (66p / 4f) | **FP-4** | `clean_wiki` | AlphaVer Miraheze Wiki; official WikiTide Matomo `analytics.wikitide.net/matomo.php` beacon. |
| 82 | `4802` | `https://b3313official.miraheze.org/wiki/Main_Page` | `mediawiki` | `completed` (18p / 7f) | **FP-1, FP-4** | `requires_login` | Private B3313 Miraheze Wiki (`Permission error: You do not have permission to read this page`) + WikiTide Matomo beacon. |
| 83 | `4803` | `https://azudaioh.miraheze.org/wiki/Main_Page` | `mediawiki` | `completed` (93p / 6f) | **FP-4, FP-7** | `clean_wiki` | Azumanga Daioh Miraheze Wiki; WikiTide Matomo beacon + `Korea, Vietnam, Other` in `Yotsuba&!` translation list. |
| 84 | `4804` | `https://lethal.miraheze.org/wiki/Main_Page` | `mediawiki` | `completed` (95p / 5f) | **FP-4** | `clean_wiki` | Lethal Company Miraheze Wiki; official WikiTide Matomo `analytics.wikitide.net/matomo.php` beacon. |
| 85 | `4805` | `https://battlecats.miraheze.org/wiki/Battle_Cats_Wiki` | `mediawiki` | `completed` (93p / 22f) | **FP-4, FP-6** | `clean_wiki` | Battle Cats Miraheze Wiki; WikiTide Matomo beacon + game event word `Collaboration`. |
| 86 | `4806` | `https://ballisticng.miraheze.org/wiki/Main_Page` | `mediawiki` | `completed` (70p / 3f) | **FP-4, FP-8** | `clean_wiki` | BallisticNG Miraheze Wiki; WikiTide Matomo beacon + sci-fi lore story `relay, round, termination, twin`. |
| 87 | `4807` | `https://somniumfiles.miraheze.org/wiki/AI:_THE_SOMNIUM_FILES_Wiki` | `mediawiki` | `completed` (93p / 2f) | **FP-4** | `clean_wiki` | AI: The Somnium Files Miraheze Wiki; official WikiTide Matomo `analytics.wikitide.net/matomo.php` beacon. |
