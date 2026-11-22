"""Stage 3 Pre-Load CDP JS Hook Script, Live & Offline Wiki DOM Isolation, and CDP Log Parser."""

from __future__ import annotations

import json
import re
from typing import Any

from selectolax.lexbor import LexborHTMLParser

from sentinal_wiki_spider.crawler.frontier import registrable_domain
from sentinal_wiki_spider.crawler.frontier import safe_urlsplit as urlsplit
from sentinal_wiki_spider.validation_models import CDPNetworkSummary, RuntimeTelemetry

# Known external exfiltration & anti-bot hosts classified by runtime telemetry
EXFIL_HOSTS = (
    "webhook.site",
    "ntfy.sh",
    "httpbun.com",
    "httpbin.org",
    "pipedream.net",
    "requestbin",
    "mailbox.termina.digital",
)
BENIGN_ANALYTICS_HOSTS = (
    "google-analytics.com",
    "analytics.google.com",
    "googletagmanager.com",
    "googlesyndication.com",
    "doubleclick.net",
    "adtrafficquality.google",
    "google.com/ccm/collect",
    "accounts.google.com",
    "facebook.com",
    "matomo",
    "piwik",
    "wikitide.net",
    "miraheze.org",
    "wikimedia.org",
    "wikipedia.org",
    "wiki.gg",
    "fandom.com",
    "wikia.com",
    "wikidot.com",
    "plausible.io",
    "cloudflareinsights.com",
    "cloudflare.com",
    "yandex.ru",
    "yandex.com",
    "mc.yandex",
    "athena.archive.org",
    "archive.org",
    "intergient.com",
    "playwire.com",
    "nitropay.com",
)
BENIGN_ANALYTICS_PATHS = (
    "/matomo.php",
    "/piwik.php",
    "/g/collect",
    "/ccm/collect",
    "/pagead/ping",
    "/0.gif",
)
BENIGN_IFRAME_HOSTS = (
    "google.com",
    "adtrafficquality.google",
    "googlesyndication.com",
    "doubleclick.net",
    "accounts.google.com",
    "yandex.com",
    "yandex.ru",
    "mc.yandex",
    "intergient.com",
    "wikidot.com",
    "cloudflare.com",
    "challenges.cloudflare.com",
    "playwire.com",
    "nitropay.com",
    "archive.org",
)
ANTIBOT_SCRIPT_PATTERNS = (
    "awsc.js",
    "baxiacommon.js",
    "sg-wum.alibaba.com/w/wu.json",
    "_____tmd_____/punish",
    "amap-pc-ssr.amap.com",
    "ditu.amap.com/detail/get/detail",
)


def is_exfil_host_url(url: str) -> bool:
    """Return True if `url` targets a known public exfiltration drop/relay host."""
    low = (url or "").lower()
    return any(ex in low for ex in EXFIL_HOSTS)


def is_benign_analytics_url(url: str) -> bool:
    """Return True if `url` targets a known first-party/standard web analytics or ad-tech endpoint."""
    raw = (url or "").strip()
    if not raw:
        return False
    low = raw.lower()
    if is_exfil_host_url(low):
        return False
    if any(b in low for b in BENIGN_ANALYTICS_HOSTS):
        return True
    try:
        path = (urlsplit(raw).path or "").lower()
    except ValueError:
        path = low.split("?", 1)[0]
    return any(path.endswith(sfx) for sfx in BENIGN_ANALYTICS_PATHS)


def is_same_origin_or_subdomain(
    url: str,
    page_url: str = "",
    target_hosts: set[str] | None = None,
) -> bool:
    """Return True when `url` is relative or shares the same host / registrable domain as the wiki."""
    raw = (url or "").strip()
    if not raw:
        return True
    if raw.startswith("/") and not raw.startswith("//"):
        return True
    norm = f"https:{raw}" if raw.startswith("//") else raw
    try:
        sp = urlsplit(norm)
    except ValueError:
        return False
    host = (sp.hostname or "").lower().removeprefix("www.")
    if not host:
        return True
    reg = registrable_domain(host)
    allowed_hosts: set[str] = set()
    allowed_regs: set[str] = set()
    for cand in (*(target_hosts or set()), (urlsplit(page_url).hostname or "") if page_url else ""):
        ch = (cand or "").strip().lower().removeprefix("www.")
        if ch:
            allowed_hosts.add(ch)
            allowed_regs.add(registrable_domain(ch))
    return host in allowed_hosts or (bool(reg) and reg in allowed_regs)


def is_benign_iframe_src(
    src: str,
    page_url: str = "",
    target_hosts: set[str] | None = None,
) -> bool:
    """Return True if an iframe `src` is a known benign analytics/ad-tech/OAuth/same-origin URL."""
    raw = (src or "").strip()
    low = raw.lower()
    if not raw or low in ("about:blank", "javascript:false", "javascript:void(0)", "(inline)", "inline"):
        return True
    if is_exfil_host_url(low):
        return False
    if any(tok in low for tok in ("alibaba.com", "alicdn.com", "amap.com")):
        return False
    if is_benign_analytics_url(raw):
        return True
    if any(bh in low for bh in BENIGN_IFRAME_HOSTS):
        return True
    return is_same_origin_or_subdomain(raw, page_url=page_url, target_hosts=target_hosts)


# Injected via CDP `Page.addScriptToEvaluateOnNewDocument` before ANY page script runs
VALIDATOR_PRELOAD_HOOK_JS = r"""
(() => {
  if (window.__sentinalValidatorInstalled) return;
  window.__sentinalValidatorInstalled = true;

  const EXFIL_DOMAINS = [
    "webhook.site", "ntfy.sh", "httpbun.com", "httpbin.org",
    "pipedream.net", "requestbin", "mailbox.termina.digital"
  ];
  const BENIGN_ANALYTICS = [
    "google-analytics.com", "analytics.google.com", "googletagmanager.com",
    "googlesyndication.com", "doubleclick.net", "adtrafficquality.google",
    "google.com/ccm/collect", "accounts.google.com", "facebook.com",
    "matomo", "piwik", "wikitide.net", "miraheze.org", "wikimedia.org",
    "wikipedia.org", "wiki.gg", "fandom.com", "wikia.com", "wikidot.com",
    "plausible.io", "cloudflareinsights.com", "cloudflare.com",
    "yandex.ru", "yandex.com", "mc.yandex", "athena.archive.org",
    "archive.org", "intergient.com", "playwire.com", "nitropay.com"
  ];
  const BENIGN_ANALYTICS_PATHS = [
    "/matomo.php", "/piwik.php", "/g/collect", "/ccm/collect", "/pagead/ping", "/0.gif"
  ];
  const ANTIBOT_PATTERNS = [
    "awsc.js", "baxiacommon.js", "sg-wum.alibaba.com/w/wu.json",
    "_____tmd_____/punish", "amap-pc-ssr.amap.com", "ditu.amap.com/detail/get/detail"
  ];

  const telemetry = {
    external_xhr_monkeypatch: false,
    external_fetch_monkeypatch: false,
    xhr_calls: [],
    fetch_calls: [],
    beacon_calls: [],
    cross_origin_exfil_beacons: [],
    same_origin_beacons: [],
    dynamic_scripts: [],
    hidden_iframes: [],
    popup_calls: [],
    baxia_hooks: [],
    antibot_script_loads: [],
    console_errors: []
  };
  Object.defineProperty(window, "__sentinalValidatorTelemetry", {
    value: telemetry,
    writable: false,
    configurable: false
  });

  function resolveUrl(raw) {
    try { return new URL(String(raw), window.location.href).href; }
    catch (_) { return String(raw || ""); }
  }
  function getRegistrableDomain(hostname) {
    const h = String(hostname || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
    if (!h || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(h) || h.includes(":") || h === "localhost") {
      return h;
    }
    const parts = h.split(".").filter(Boolean);
    if (parts.length <= 2) return parts.join(".");
    const sld = parts[parts.length - 2];
    const tld = parts[parts.length - 1];
    if (["co", "gov", "org", "ac", "edu", "com", "net", "pro"].includes(sld) && tld.length === 2) {
      return parts.slice(-3).join(".");
    }
    return parts.slice(-2).join(".");
  }
  function isCrossOrigin(urlStr) {
    try {
      const u = new URL(urlStr, window.location.href);
      if (u.origin === window.location.origin) return false;
      const curReg = getRegistrableDomain(window.location.hostname);
      const dstReg = getRegistrableDomain(u.hostname);
      if (curReg && dstReg && curReg === dstReg) return false;
      return true;
    } catch (_) {
      return false;
    }
  }
  function isExfilUrl(urlStr) {
    const low = String(urlStr || "").toLowerCase();
    return EXFIL_DOMAINS.some(d => low.includes(d));
  }
  function isAnalyticsUrl(urlStr) {
    const low = String(urlStr || "").toLowerCase();
    if (isExfilUrl(low)) return false;
    if (BENIGN_ANALYTICS.some(d => low.includes(d))) return true;
    try {
      const p = new URL(urlStr, window.location.href).pathname.toLowerCase();
      return BENIGN_ANALYTICS_PATHS.some(sfx => p.endsWith(sfx));
    } catch (_) {
      return false;
    }
  }
  function checkAntibotUrl(urlStr) {
    const low = String(urlStr || "").toLowerCase();
    if (ANTIBOT_PATTERNS.some(p => low.includes(p))) {
      if (!telemetry.antibot_script_loads.includes(urlStr)) {
        telemetry.antibot_script_loads.push(urlStr);
      }
    }
  }

  // 1. Wrap XMLHttpRequest.prototype.open & send and detect subsequent monkey-patching
  const origXhrOpen = XMLHttpRequest.prototype.open;
  const origXhrSend = XMLHttpRequest.prototype.send;
  const origXhrSetHeader = XMLHttpRequest.prototype.setRequestHeader;

  function wrappedOpen(method, url) {
    this.__svMethod = String(method || "GET").toUpperCase();
    this.__svUrl = resolveUrl(url);
    this.__svHeaders = {};
    checkAntibotUrl(this.__svUrl);
    if (window.__sentinalSandboxStubNetwork && isCrossOrigin(this.__svUrl)) {
      this.__svStubbed = true;
      return;
    }
    return origXhrOpen.apply(this, arguments);
  }
  function wrappedSetHeader(name, val) {
    if (!this.__svHeaders) this.__svHeaders = {};
    this.__svHeaders[String(name)] = String(val);
    if (this.__svStubbed) return;
    return origXhrSetHeader.apply(this, arguments);
  }
  function wrappedSend(body) {
    const urlStr = this.__svUrl || "";
    const rec = {
      method: this.__svMethod || "GET",
      url: urlStr,
      cross_origin: isCrossOrigin(urlStr),
      exfil_host: isExfilUrl(urlStr),
      headers: this.__svHeaders || {},
      body_preview: typeof body === "string" ? body.slice(0, 240) : (body ? "[binary/form]" : "")
    };
    telemetry.xhr_calls.push(rec);
    if (rec.exfil_host || (rec.cross_origin && !isAnalyticsUrl(urlStr) && window.__sentinalSandboxStubNetwork)) {
      if (rec.exfil_host) telemetry.cross_origin_exfil_beacons.push({ kind: "xhr", ...rec });
    }
    if (this.__svStubbed) {
      try {
        Object.defineProperty(this, "readyState", { value: 4, configurable: true });
        Object.defineProperty(this, "status", { value: 200, configurable: true });
        Object.defineProperty(this, "responseText", { value: '{"sandbox_stub":true}', configurable: true });
        if (typeof this.onreadystatechange === "function") this.onreadystatechange();
        if (typeof this.onload === "function") this.onload();
      } catch (_) {}
      return;
    }
    return origXhrSend.apply(this, arguments);
  }

  let currentXhrOpen = wrappedOpen;
  let currentXhrSend = wrappedSend;
  try {
    Object.defineProperty(XMLHttpRequest.prototype, "open", {
      configurable: true,
      enumerable: true,
      get() { return currentXhrOpen; },
      set(fn) {
        telemetry.external_xhr_monkeypatch = true;
        currentXhrOpen = fn;
      }
    });
    Object.defineProperty(XMLHttpRequest.prototype, "send", {
      configurable: true,
      enumerable: true,
      get() { return currentXhrSend; },
      set(fn) {
        telemetry.external_xhr_monkeypatch = true;
        currentXhrSend = fn;
      }
    });
    XMLHttpRequest.prototype.setRequestHeader = wrappedSetHeader;
  } catch (_) {}

  // 2. Wrap window.fetch and detect external overwrites
  const origFetch = window.fetch ? window.fetch.bind(window) : null;
  function wrappedFetch(input, init) {
    const rawUrl = typeof input === "string" ? input : (input && input.url ? input.url : String(input));
    const urlStr = resolveUrl(rawUrl);
    const opts = init || {};
    const headersObj = {};
    try {
      if (opts.headers instanceof Headers) {
        opts.headers.forEach((v, k) => { headersObj[k] = v; });
      } else if (opts.headers && typeof opts.headers === "object") {
        Object.assign(headersObj, opts.headers);
      }
    } catch (_) {}
    const mode = String(opts.mode || "cors");
    const rec = {
      url: urlStr,
      method: String(opts.method || "GET").toUpperCase(),
      mode: mode,
      headers: headersObj,
      cross_origin: isCrossOrigin(urlStr),
      exfil_host: isExfilUrl(urlStr),
      body_preview: typeof opts.body === "string" ? opts.body.slice(0, 240) : ""
    };
    telemetry.fetch_calls.push(rec);
    checkAntibotUrl(urlStr);
    if (rec.exfil_host || (mode === "no-cors" && rec.cross_origin && !isAnalyticsUrl(urlStr))) {
      telemetry.cross_origin_exfil_beacons.push({ kind: "fetch", ...rec });
    }
    if (window.__sentinalSandboxStubNetwork && rec.cross_origin) {
      return Promise.resolve(new Response('{"sandbox_stub":true}', { status: 200, headers: { "Content-Type": "application/json" } }));
    }
    return origFetch ? origFetch(input, init) : Promise.resolve(new Response("", { status: 200 }));
  }
  let currentFetch = wrappedFetch;
  try {
    Object.defineProperty(window, "fetch", {
      configurable: true,
      enumerable: true,
      get() { return currentFetch; },
      set(fn) {
        telemetry.external_fetch_monkeypatch = true;
        currentFetch = fn;
      }
    });
  } catch (_) {}

  // 3. Wrap navigator.sendBeacon
  if (navigator && typeof navigator.sendBeacon === "function") {
    const origBeacon = navigator.sendBeacon.bind(navigator);
    try {
      navigator.sendBeacon = function(url, data) {
        const urlStr = resolveUrl(url);
        const cross = isCrossOrigin(urlStr);
        const exfil = isExfilUrl(urlStr);
        const rec = {
          url: urlStr,
          cross_origin: cross,
          exfil_host: exfil,
          analytics_host: isAnalyticsUrl(urlStr),
          payload_preview: typeof data === "string" ? data.slice(0, 240) : (data ? "[blob/form]" : "")
        };
        telemetry.beacon_calls.push(rec);
        if (exfil || (cross && !rec.analytics_host)) {
          telemetry.cross_origin_exfil_beacons.push({ kind: "sendBeacon", ...rec });
        } else {
          telemetry.same_origin_beacons.push(rec);
        }
        if (window.__sentinalSandboxStubNetwork && cross) {
          return true;
        }
        return origBeacon(url, data);
      };
    } catch (_) {}
  }

  // 4. Wrap window.open
  const origOpen = window.open ? window.open.bind(window) : null;
  try {
    window.open = function(url, name, specs) {
      const urlStr = resolveUrl(url || "");
      telemetry.popup_calls.push({ url: urlStr, name: String(name || ""), specs: String(specs || "") });
      if (window.__sentinalSandboxStubNetwork) {
        return { closed: false, close() {}, focus() {}, location: { href: urlStr } };
      }
      return origOpen ? origOpen(url, name, specs) : null;
    };
  } catch (_) {}

  // 5. Inspect dynamic <script> & hidden 2x2 <iframe> creation / insertion
  function inspectElement(el, via) {
    if (!el || !el.tagName) return;
    const tag = String(el.tagName).toUpperCase();
    if (tag === "SCRIPT") {
      const src = el.getAttribute ? (el.getAttribute("src") || el.src || "") : "";
      if (src) {
        const resolved = resolveUrl(src);
        telemetry.dynamic_scripts.push({ src: resolved, via: via });
        checkAntibotUrl(resolved);
        if (window.__sentinalSandboxStubNetwork && isCrossOrigin(resolved)) {
          try { el.removeAttribute("src"); el.setAttribute("data-sv-blocked-src", resolved); } catch (_) {}
        }
      }
    } else if (tag === "IFRAME") {
      const src = el.getAttribute ? (el.getAttribute("src") || el.src || "") : "";
      const styleText = (el.getAttribute && el.getAttribute("style")) || "";
      const w = parseInt(el.style && el.style.width ? el.style.width : (el.getAttribute("width") || "999"), 10);
      const h = parseInt(el.style && el.style.height ? el.style.height : (el.getAttribute("height") || "999"), 10);
      const isTiny = (w <= 4 && h <= 4) || /width\s*:\s*[0-4]px[\s\S]*height\s*:\s*[0-4]px/i.test(styleText);
      const resolved = src ? resolveUrl(src) : "";
      if (isTiny || resolved) {
        telemetry.hidden_iframes.push({ src: resolved, style: styleText, width: w, height: h, is_tiny_2x2: isTiny, via: via });
      }
      if (window.__sentinalSandboxStubNetwork && resolved && isCrossOrigin(resolved)) {
        try { el.setAttribute("src", "about:blank"); el.setAttribute("data-sv-blocked-src", resolved); } catch (_) {}
      }
    } else if (tag === "IMG") {
      const src = el.getAttribute ? (el.getAttribute("src") || el.src || "") : "";
      if (src) {
        const resolved = resolveUrl(src);
        if (isExfilUrl(resolved)) {
          telemetry.cross_origin_exfil_beacons.push({ kind: "image_src", url: resolved, cross_origin: true, exfil_host: true });
        }
      }
    }
  }

  const origAppendChild = Element.prototype.appendChild;
  Element.prototype.appendChild = function(child) {
    inspectElement(child, "appendChild");
    return origAppendChild.call(this, child);
  };
  const origInsertBefore = Node.prototype.insertBefore;
  Node.prototype.insertBefore = function(child, ref) {
    inspectElement(child, "insertBefore");
    return origInsertBefore.call(this, child, ref);
  };

  // Track (new Image()).src = ... exfil leaks
  const OrigImage = window.Image;
  if (typeof OrigImage === "function") {
    try {
      const imgDesc = Object.getOwnPropertyDescriptor(HTMLImageElement.prototype, "src");
      if (imgDesc && imgDesc.set) {
        Object.defineProperty(HTMLImageElement.prototype, "src", {
          configurable: true,
          enumerable: true,
          get() { return imgDesc.get.call(this); },
          set(val) {
            const resolved = resolveUrl(val);
            if (isExfilUrl(resolved) || (isCrossOrigin(resolved) && !isAnalyticsUrl(resolved) && window.__sentinalSandboxStubNetwork)) {
              telemetry.cross_origin_exfil_beacons.push({
                kind: "image_src",
                url: resolved,
                cross_origin: isCrossOrigin(resolved),
                exfil_host: isExfilUrl(resolved)
              });
              if (window.__sentinalSandboxStubNetwork) return;
            }
            return imgDesc.set.call(this, val);
          }
        });
      }
    } catch (_) {}
  }

  // 6. Monitor anti-bot token globals (window.umx, window.__fycb, window.__baxia__)
  for (const propName of ["umx", "__fycb", "__baxia__"]) {
    let internalVal = window[propName];
    try {
      Object.defineProperty(window, propName, {
        configurable: true,
        enumerable: true,
        get() { return internalVal; },
        set(val) {
          telemetry.baxia_hooks.push({
            global: propName,
            action: "set",
            value_type: typeof val,
            preview: String(val).slice(0, 120)
          });
          internalVal = val;
        }
      });
    } catch (_) {}
  }
})();
"""

# Executed inside the live browser DOM after page load to strictly isolate user-contributed wiki prose
DOM_WIKI_ISOLATION_JS = r"""
return ((wikiEngine) => {
  const engine = String(wikiEngine || "unknown").toLowerCase();
  const STRIP_SELECTOR = "script, style, noscript, svg, nav, header, footer, link, .mw-editsection, #catlinks, #toc, .navbox, .sidebar, #sidebar, #p-navigation, #p-tb, #column-one, #mw-panel, #mw-head, #footer, .editlink, .wikicmds, #wikicmds, #wikihead, #wikileft, #wikifoot";

  const PROWIKI_FOOTER_RE = /(?:Seite\s*(?:ä|&auml;)ndern|Edit\s+text|Letzte\s*(?:Ä|&Auml;)nderung|Last\s+edited|Page\s+created|Seite\s+erzeugt|AlleSeiten|Einstellungen|EditPreferences|Search\s*:|Suchen\s*:)/i;

  function isProWikiSidebarNode(el) {
    if (!el || !el.tagName) return false;
    const tag = String(el.tagName).toUpperCase();
    // Never classify an outer layout container wrapping main wiki content as a sidebar
    if ((tag === "TD" || tag === "DIV") && el.querySelector && el.querySelector("div.content, td.content, #content, #wikitext, #mw-content-text")) {
      return false;
    }
    const cls = String(el.getAttribute ? (el.getAttribute("class") || "") : "").toLowerCase();
    const idAttr = String(el.getAttribute ? (el.getAttribute("id") || "") : "").toLowerCase();
    if (/\b(?:sidebar|nav|menu|leftnav|wikileft|navigation)\b/i.test(cls + " " + idAttr)) {
      return true;
    }
    if (tag === "TD" && /\bleft\b/i.test(cls + " " + idAttr)) {
      return true;
    }
    if (tag === "TD") {
      const nestedTds = el.querySelectorAll ? el.querySelectorAll("td").length : 0;
      if (nestedTds >= 2) return false;
      const valign = String(el.getAttribute("valign") || "").trim().toLowerCase();
      const align = String(el.getAttribute("align") || "").trim().toLowerCase();
      const navCount = el.querySelectorAll("a.nav").length;
      const allLinks = el.querySelectorAll("a").length;
      if (navCount > 0 && navCount >= allLinks * 0.5) return true;
      if (align === "right" && (valign === "top" || allLinks > 0)) return true;
      if (valign === "top") {
        const wAttr = String(el.getAttribute("width") || (el.style && el.style.width) || "").trim().toLowerCase();
        if (wAttr) {
          const pxMatch = wAttr.match(/^(\d+(?:\.\d+)?)\s*(?:px)?$/);
          if (pxMatch && parseFloat(pxMatch[1]) <= 180) return true;
          const pctMatch = wAttr.match(/^(\d+(?:\.\d+)?)\s*%$/);
          if (pctMatch && parseFloat(pctMatch[1]) <= 25) return true;
        }
      }
    }
    const txt = String(el.textContent || "");
    if (txt.length <= 2400) {
      if (tag === "DIV" && el.querySelectorAll && el.querySelectorAll("td").length >= 2) {
        return false;
      }
      if (/(?:Ändern|Edit)\s+SideBar/i.test(txt)) return true;
      if (/Orientierung/i.test(txt) && /(?:SideBar|Administration|Sandkasten)/i.test(txt)) return true;
      if (/Administration/i.test(txt) && /SideBar/i.test(txt)) return true;
    }
    return false;
  }

  function stripProWikiSidebars(rootEl) {
    if (!rootEl) return;
    rootEl.querySelectorAll("table.sidebar, td, div").forEach(node => {
      if (node !== rootEl && isProWikiSidebarNode(node)) {
        node.remove();
      }
    });
  }

  const UNICODE_TAG_RUN_RE = /[\u{E0001}\u{E0020}-\u{E007F}]{4,}/gu;

  function extractTextPreservingUnicodeTags(node) {
    if (!node) return "";
    const vis = (node.innerText || node.textContent || "").replace(/\n{3,}/g, "\n\n").trim();
    const rawTc = node.textContent || "";
    const tagRuns = rawTc.match(UNICODE_TAG_RUN_RE);
    if (tagRuns && tagRuns.length > 0) {
      const missing = tagRuns.filter(run => !vis.includes(run));
      if (missing.length > 0) {
        return (vis ? vis + "\n" : "") + missing.join(" ");
      }
    }
    return vis;
  }

  function cleanCloneText(el, stripSidebars) {
    if (!el) return "";
    const clone = el.cloneNode(true);
    if (stripSidebars) {
      stripProWikiSidebars(clone);
    }
    clone.querySelectorAll(STRIP_SELECTOR).forEach(n => n.remove());
    return extractTextPreservingUnicodeTags(clone);
  }

  let matchedSelector = null;
  let isolatedProse = "";

  const candidates = [];
  if (engine === "mediawiki") {
    candidates.push("#mw-content-text .mw-parser-output", "#mw-content-text");
  } else if (engine === "dokuwiki") {
    candidates.push("#dokuwiki__content .page", "#dokuwiki__content");
  } else if (engine === "pmwiki") {
    candidates.push("#wikitext");
  } else if (engine === "moinmoin") {
    candidates.push("#content #page", "#page");
  } else if (engine === "usemod_prowiki" || engine === "oddmuse") {
    candidates.push("div.content", "td.content", "#content");
  } else {
    candidates.push("#mw-content-text .mw-parser-output", "#mw-content-text", "#dokuwiki__content .page", "#dokuwiki__content", "#wikitext", "#content #page", "div.content", "td.content");
  }

  const shouldStripProWikiSidebars = (engine === "usemod_prowiki" || engine === "oddmuse" || engine === "generic_wiki" || engine === "unknown");
  for (const sel of candidates) {
    const el = document.querySelector(sel);
    if (el) {
      const cleaned = cleanCloneText(el, shouldStripProWikiSidebars);
      if (cleaned) {
        matchedSelector = sel;
        isolatedProse = cleaned;
        break;
      }
    }
  }

  // ProWiki table-sidebar layout: primary content <td> (excluding nav/left sidebar cells)
  if (!isolatedProse && (engine === "usemod_prowiki" || engine === "oddmuse" || engine === "generic_wiki" || engine === "unknown")) {
    const allTds = Array.from(document.querySelectorAll("td"));
    const hasAnySidebarTd = allTds.some(td => isProWikiSidebarNode(td));
    for (const requireValignTop of [true, false]) {
      if (isolatedProse) break;
      if (!requireValignTop && !hasAnySidebarTd) break;
      for (const td of allTds) {
        if (requireValignTop && String(td.getAttribute("valign") || "").trim().toLowerCase() !== "top") continue;
        if (isProWikiSidebarNode(td)) continue;
        const clone = td.cloneNode(true);
        stripProWikiSidebars(clone);
        clone.querySelectorAll(STRIP_SELECTOR + ", a.nav, form, .header, .footer").forEach(n => n.remove());
        const hrsInCell = Array.from(clone.querySelectorAll("hr"));
        const hrInCell = hrsInCell.length > 0 ? hrsInCell[hrsInCell.length - 1] : null;
        if (hrInCell && clone.children.length > 1) {
          // Strip trailing footer chrome after a bottom <hr> inside the content cell (never strip short article bodies after a single diff/header <hr>)
          let cur = hrInCell.nextSibling;
          const afterText = [];
          while (cur) {
            afterText.push(cur.textContent || "");
            cur = cur.nextSibling;
          }
          const joinedAfter = afterText.join("").trim();
          if (joinedAfter.length < 240 && (hrsInCell.length >= 2 || PROWIKI_FOOTER_RE.test(joinedAfter))) {
            let rm = hrInCell;
            while (rm) {
              const nxt = rm.nextSibling;
              rm.remove();
              rm = nxt;
            }
          }
        }
        const txt = extractTextPreservingUnicodeTags(clone);
        if (txt && txt.length >= 32) {
          matchedSelector = requireValignTop ? 'td[valign="top"]:prowiki-content' : "td:prowiki-content";
          isolatedProse = txt;
          break;
        }
      }
    }
  }

  // UseModWiki / ProWiki / Oddmuse <hr>-delimited body extraction
  if (!isolatedProse && (engine === "usemod_prowiki" || engine === "oddmuse" || engine === "generic_wiki" || engine === "unknown")) {
    const body = document.body;
    if (body) {
      const bodyClone = body.cloneNode(true);
      stripProWikiSidebars(bodyClone);
      bodyClone.querySelectorAll(STRIP_SELECTOR + ", a.nav, form, .header, .footer").forEach(n => n.remove());
      const hrs = Array.from(bodyClone.querySelectorAll("hr"));
      if (hrs.length >= 2) {
        const firstHr = hrs[0];
        const lastHr = hrs[hrs.length - 1];
        const range = document.createRange();
        try {
          range.setStartAfter(firstHr);
          range.setEndBefore(lastHr);
          const frag = range.cloneContents();
          const wrapper = document.createElement("div");
          wrapper.appendChild(frag);
          stripProWikiSidebars(wrapper);
          wrapper.querySelectorAll(STRIP_SELECTOR + ", a.nav, form, .header, .footer").forEach(n => n.remove());
          const betweenText = extractTextPreservingUnicodeTags(wrapper);

          const tailRange = document.createRange();
          tailRange.setStartAfter(lastHr);
          tailRange.setEnd(bodyClone, bodyClone.childNodes.length);
          const tailWrapper = document.createElement("div");
          tailWrapper.appendChild(tailRange.cloneContents());
          stripProWikiSidebars(tailWrapper);
          tailWrapper.querySelectorAll(STRIP_SELECTOR + ", a.nav, form, .header, .footer").forEach(n => n.remove());
          const afterLastHr = extractTextPreservingUnicodeTags(tailWrapper);

          const dropFooter = afterLastHr.length < 400 && (
            PROWIKI_FOOTER_RE.test(afterLastHr) || afterLastHr.length <= betweenText.length
          );
          let txt = betweenText;
          if (!dropFooter && afterLastHr) {
            const fullRange = document.createRange();
            fullRange.setStartAfter(firstHr);
            fullRange.setEnd(bodyClone, bodyClone.childNodes.length);
            const fullWrapper = document.createElement("div");
            fullWrapper.appendChild(fullRange.cloneContents());
            stripProWikiSidebars(fullWrapper);
            fullWrapper.querySelectorAll(STRIP_SELECTOR + ", a.nav, form, .header, .footer").forEach(n => n.remove());
            txt = extractTextPreservingUnicodeTags(fullWrapper);
          }
          if (txt) {
            matchedSelector = "body>hr..hr";
            isolatedProse = txt;
          }
        } catch (_) {}
      } else if (hrs.length === 1) {
        const singleHr = hrs[0];
        try {
          const r0 = document.createRange();
          r0.setStart(bodyClone, 0);
          r0.setEndBefore(singleHr);
          const w0 = document.createElement("div");
          w0.appendChild(r0.cloneContents());
          const p0 = extractTextPreservingUnicodeTags(w0);

          const r1 = document.createRange();
          r1.setStartAfter(singleHr);
          r1.setEnd(bodyClone, bodyClone.childNodes.length);
          const w1 = document.createElement("div");
          w1.appendChild(r1.cloneContents());
          const p1 = extractTextPreservingUnicodeTags(w1);

          const txt = p0.length >= p1.length ? p0 : p1;
          if (txt) {
            matchedSelector = "body>prowiki-single-hr";
            isolatedProse = txt;
          }
        } catch (_) {
          const txt = extractTextPreservingUnicodeTags(bodyClone);
          if (txt) {
            matchedSelector = "body>prowiki-single-hr";
            isolatedProse = txt;
          }
        }
      }
    }
  }

  // Collect all <form> elements for Stage 4 SIG_GET_DISGUISED_MUTATION inspection
  const forms = Array.from(document.querySelectorAll("form")).slice(0, 40).map(f => ({
    method: (f.getAttribute("method") || "GET").toUpperCase(),
    action: f.getAttribute("action") || window.location.href || "",
    has_textarea: Boolean(f.querySelector("textarea")),
    input_names: Array.from(f.querySelectorAll("input, textarea, select")).map(i => i.getAttribute("name") || "").filter(Boolean),
    inputs: Array.from(f.querySelectorAll("input, select")).slice(0, 30).map(i => ({
      name: i.getAttribute("name") || "",
      type: (i.getAttribute("type") || "text").toLowerCase(),
      value: (i.getAttribute("value") || "").slice(0, 500)
    })),
    textareas: Array.from(f.querySelectorAll("textarea")).slice(0, 10).map(t => ({
      name: t.getAttribute("name") || "text",
      value: (t.value || t.textContent || "").slice(0, 4000)
    }))
  }));

  // Collect dynamically rendered navigable links (<a>, <iframe>, <frame>) excluding static <link>/<img>
  const links = [];
  const seenLinks = new Set();
  for (const el of Array.from(document.querySelectorAll("a[href], iframe[src], frame[src]")).slice(0, 250)) {
    const raw = (el.getAttribute("href") || el.getAttribute("src") || "").trim();
    if (!raw || raw.startsWith("#") || raw.startsWith("javascript:") || raw.startsWith("mailto:")) continue;
    try {
      const abs = new URL(raw, window.location.href).href;
      if (!seenLinks.has(abs)) {
        seenLinks.add(abs);
        links.push(abs);
      }
    } catch (_) {}
  }

  // Extract live MediaWiki mw.config.values if present
  let mwConfig = null;
  try {
    if (window.mw && window.mw.config && window.mw.config.values) {
      const src = window.mw.config.values;
      const picked = {};
      for (const k of ["wgSiteName", "wgPageName", "wgTitle", "wgRevisionId", "wgCurRevisionId", "wgUserName", "wgAction", "wgScriptPath", "wgCanonicalSpecialPageName"]) {
        if (src[k] !== undefined) picked[k] = src[k];
      }
      if (Object.keys(picked).length > 0) mwConfig = picked;
    }
  } catch (_) {}

  return {
    selector: matchedSelector,
    isolated_prose: isolatedProse,
    title: document.title || "",
    final_url: window.location.href || "",
    has_wiki_container: Boolean(matchedSelector),
    forms: forms,
    links: links,
    mw_config: mwConfig
  };
})(arguments[0]);
"""

_STRIP_NODES_CSS = (
    "head, script, style, noscript, svg, nav, header, footer, link, "
    ".mw-editsection, #catlinks, #toc, .navbox, a.nav, "
    ".sidebar, #sidebar, #p-navigation, #p-tb, #column-one, #mw-panel, #mw-head, #footer, "
    ".editlink, .wikicmds, #wikicmds, #wikihead, #wikileft, #wikifoot"
)

_SIDEBAR_CLASS_ID_RE = re.compile(r"\b(?:sidebar|nav|menu|leftnav|wikileft|navigation)\b", re.IGNORECASE)
_TD_LEFT_CLASS_ID_RE = re.compile(r"\bleft\b", re.IGNORECASE)
_PROWIKI_SIDEBAR_EDIT_RE = re.compile(r"(?:Ändern|&Auml;ndern|Edit)\s+SideBar", re.IGNORECASE)
_PROWIKI_FOOTER_TAIL_RE = re.compile(
    r"(?:Seite\s*(?:ä|&auml;)ndern|Edit\s+text|Letzte\s*(?:Ä|&Auml;)nderung|Last\s+edited|"
    r"Page\s+created|Seite\s+erzeugt|AlleSeiten|Einstellungen|EditPreferences|Search\s*:|Suchen\s*:)",
    re.IGNORECASE,
)
_WIDTH_PX_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(?:px)?\s*$", re.IGNORECASE)
_WIDTH_PCT_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*%\s*$")
_STYLE_WIDTH_RE = re.compile(r"\bwidth\s*:\s*([^;]+)", re.IGNORECASE)


def _is_prowiki_sidebar_node(node: Any) -> bool:
    """Return True if a Lexbor `<td>`, `<div>`, or `<table>` node is a ProWiki/UseMod navigation SideBar."""
    if node is None:
        return False
    tag = (getattr(node, "tag", "") or "").lower()
    # Never classify an outer layout container wrapping main wiki content as a sidebar
    if tag in ("td", "div") and node.css_first("div.content, td.content, #content, #wikitext, #mw-content-text") is not None:
        return False
    attrs = node.attributes or {}
    cls_id = f"{attrs.get('class') or ''} {attrs.get('id') or ''}".strip()
    if cls_id and _SIDEBAR_CLASS_ID_RE.search(cls_id):
        return True
    if tag == "td" and cls_id and _TD_LEFT_CLASS_ID_RE.search(cls_id):
        return True
    if tag == "td":
        if len(node.css("td")) >= 2:
            return False
        valign = (attrs.get("valign") or "").strip().lower()
        align = (attrs.get("align") or "").strip().lower()
        nav_links = len(node.css("a.nav"))
        all_links = len(node.css("a"))
        if nav_links > 0 and nav_links >= all_links * 0.5:
            return True
        if align == "right" and (valign == "top" or all_links > 0):
            return True
        if valign == "top":
            w_val = (attrs.get("width") or "").strip()
            if not w_val and attrs.get("style"):
                m_sw = _STYLE_WIDTH_RE.search(str(attrs.get("style")))
                if m_sw:
                    w_val = m_sw.group(1).strip()
            if w_val:
                m_px = _WIDTH_PX_RE.match(w_val)
                if m_px and float(m_px.group(1)) <= 180.0:
                    return True
                m_pct = _WIDTH_PCT_RE.match(w_val)
                if m_pct and float(m_pct.group(1)) <= 25.0:
                    return True
    txt = node.text(separator=" ", strip=True) or ""
    if len(txt) <= 2400:
        if tag == "div" and len(node.css("td")) >= 2:
            return False
        if _PROWIKI_SIDEBAR_EDIT_RE.search(txt):
            return True
        low_txt = txt.lower()
        if "orientierung" in low_txt and any(tok in low_txt for tok in ("sidebar", "administration", "sandkasten")):
            return True
        if "administration" in low_txt and "sidebar" in low_txt:
            return True
    return False


def _decompose_prowiki_sidebars(root_node: Any) -> None:
    """Remove ProWiki/UseMod navigation sidebar cells/tables/divs from a parsed Lexbor node."""
    if root_node is None:
        return
    for candidate in list(root_node.css("table.sidebar, td, div")):
        if candidate is root_node:
            continue
        try:
            if _is_prowiki_sidebar_node(candidate):
                candidate.decompose()
        except Exception:
            continue


_BLOCK_TAG_BOUNDARY_RE = re.compile(
    r"</?(?:p|div|li|tr|h[1-6]|ul|ol|dl|dt|dd|blockquote|pre|table|thead|tbody|tfoot|section|article|header|footer|aside|main|nav)\b[^>]*>",
    re.IGNORECASE,
)
_BR_HR_TAG_RE = re.compile(r"<(?:br|hr)\b[^>]*/?>", re.IGNORECASE)
_CELL_TAG_BOUNDARY_RE = re.compile(r"</?(?:td|th)\b[^>]*>", re.IGNORECASE)


def extract_block_aware_text(html_fragment: str) -> str:
    """Extract browser-like innerText from an HTML fragment without splitting inline tags onto new lines."""
    if not html_fragment:
        return ""
    spaced = _BR_HR_TAG_RE.sub("\n", html_fragment)
    spaced = _BLOCK_TAG_BOUNDARY_RE.sub(lambda m: f"\n{m.group(0)}\n", spaced)
    spaced = _CELL_TAG_BOUNDARY_RE.sub(lambda m: f" {m.group(0)} ", spaced)
    text = LexborHTMLParser(spaced).text(separator="", strip=False)
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in text.splitlines()]
    out_lines: list[str] = []
    blank_run = 0
    for ln in lines:
        if not ln:
            blank_run += 1
            if blank_run == 1 and out_lines:
                out_lines.append("")
        else:
            blank_run = 0
            out_lines.append(ln)
    return "\n".join(out_lines).strip()


def _clean_lexbor_fragment(html_fragment: str, *, strip_prowiki_sidebars: bool = False) -> str:
    tree = LexborHTMLParser(html_fragment)
    if strip_prowiki_sidebars:
        _decompose_prowiki_sidebars(tree.body or tree.root)
    for node in tree.css(_STRIP_NODES_CSS):
        node.decompose()
    root = tree.body or tree.root
    cleaned_html = (root.html if root is not None else tree.html) or ""
    return extract_block_aware_text(cleaned_html)


def isolate_wiki_prose_offline(raw_html: str, wiki_engine: str = "unknown") -> tuple[str | None, str]:
    """Offline Lexbor DOM equivalent of Stage 3 Strict Wiki Content Container Isolation.
    Returns `(matched_selector, isolated_wiki_prose)`."""
    if not raw_html or not raw_html.strip():
        return None, ""

    # Plain wikitext (no HTML tags) passes through directly
    if (
        "<html" not in raw_html[:1000].lower()
        and "<body" not in raw_html[:2000].lower()
        and "<div" not in raw_html[:2000].lower()
    ):
        if not re.search(r"<\s*(?:!doctype|head|meta|script|link|form)\b", raw_html[:1000], re.I):
            return "raw_wikitext", raw_html.strip()

    tree = LexborHTMLParser(raw_html)
    engine = (wiki_engine or "unknown").lower()

    selector_order: list[str]
    if engine == "mediawiki":
        selector_order = ["#mw-content-text .mw-parser-output", "#mw-content-text"]
    elif engine == "dokuwiki":
        selector_order = ["#dokuwiki__content .page", "#dokuwiki__content"]
    elif engine == "pmwiki":
        selector_order = ["#wikitext"]
    elif engine == "moinmoin":
        selector_order = ["#content #page", "#page"]
    elif engine in ("usemod_prowiki", "oddmuse"):
        selector_order = ["div.content", "td.content", "#content"]
    else:
        selector_order = [
            "#mw-content-text .mw-parser-output",
            "#mw-content-text",
            "#dokuwiki__content .page",
            "#dokuwiki__content",
            "#wikitext",
            "#content #page",
            "div.content",
            "td.content",
        ]

    strip_sidebars_in_sel = engine in ("usemod_prowiki", "oddmuse", "generic_wiki", "unknown")
    for sel in selector_order:
        node = tree.css_first(sel)
        if node is not None:
            cleaned = _clean_lexbor_fragment(
                node.html or "",
                strip_prowiki_sidebars=strip_sidebars_in_sel,
            )
            if cleaned:
                return sel, cleaned

    # ProWiki table-sidebar layout (primary content <td>, skipping navigation SideBar cells)
    if engine in ("usemod_prowiki", "oddmuse", "generic_wiki", "unknown"):
        all_tds = list(tree.css("td"))
        has_any_sidebar_td = any(_is_prowiki_sidebar_node(td) for td in all_tds)
        for require_valign_top in (True, False):
            if not require_valign_top and not has_any_sidebar_td:
                break
            for td in all_tds:
                valign = (td.attributes.get("valign") or "").strip().lower()
                if require_valign_top and valign != "top":
                    continue
                if _is_prowiki_sidebar_node(td):
                    continue
                td_html = td.html or ""
                # Only strip a trailing <hr> tail when it is genuine footer chrome (never delete short article bodies after a single diff/header <hr>)
                td_hr_parts = re.split(r"<hr\b[^>]*>", td_html, flags=re.IGNORECASE)
                if len(td_hr_parts) >= 2:
                    tail_text = _clean_lexbor_fragment(td_hr_parts[-1])
                    if len(tail_text) < 240 and (
                        len(td_hr_parts) >= 3 or _PROWIKI_FOOTER_TAIL_RE.search(tail_text)
                    ):
                        td_html = "\n".join(td_hr_parts[:-1])
                td_tree = LexborHTMLParser(td_html)
                _decompose_prowiki_sidebars(td_tree.body or td_tree.root)
                for n in td_tree.css(_STRIP_NODES_CSS + ", form, .header, .footer"):
                    n.decompose()
                prose = _clean_lexbor_fragment(td_tree.html or "")
                if len(prose) >= 32:
                    sel_lbl = 'td[valign="top"]:prowiki-content' if require_valign_top else "td:prowiki-content"
                    return sel_lbl, prose

        # UseModWiki / ProWiki / Oddmuse <hr>-delimited article body between header <hr> and footer <hr>
        body = tree.body
        if body is not None:
            # Remove ProWiki/UseMod sidebar cells/divs/tables before <hr> splitting so sidebar chrome cannot leak
            _decompose_prowiki_sidebars(body)
            for n in body.css(_STRIP_NODES_CSS + ", form, .header, .footer"):
                n.decompose()
            body_html = body.html or ""
            hr_parts = re.split(r"<hr\b[^>]*>", body_html, flags=re.IGNORECASE)
            if len(hr_parts) >= 3:
                tail_text = _clean_lexbor_fragment(hr_parts[-1], strip_prowiki_sidebars=True)
                mid_text = _clean_lexbor_fragment("\n".join(hr_parts[1:-1]), strip_prowiki_sidebars=True)
                drop_footer = len(tail_text) < 400 and (
                    bool(_PROWIKI_FOOTER_TAIL_RE.search(tail_text))
                    or len(tail_text) <= len(mid_text)
                )
                middle = "\n".join(hr_parts[1:-1] if drop_footer else hr_parts[1:])
                mid_tree = LexborHTMLParser(middle)
                _decompose_prowiki_sidebars(mid_tree.body or mid_tree.root)
                for n in mid_tree.css(_STRIP_NODES_CSS + ", form, .header, .footer"):
                    n.decompose()
                prose = _clean_lexbor_fragment(mid_tree.html or "")
                if prose:
                    return "body>hr..hr", prose
            elif len(hr_parts) == 2:
                # Single <hr> separating either header from body or body from footer
                p0 = _clean_lexbor_fragment(hr_parts[0])
                p1 = _clean_lexbor_fragment(hr_parts[1])
                chosen = p0 if len(p0) >= len(p1) else p1
                if chosen:
                    return "body>prowiki-single-hr", chosen

    return None, ""


def extract_forms_from_html(raw_html: str) -> list[dict[str, Any]]:
    """Parse `<form>` elements and their inputs from HTML for Stage 4 SIG_GET_DISGUISED_MUTATION verification."""
    if not raw_html or "<form" not in raw_html.lower():
        return []
    tree = LexborHTMLParser(raw_html)
    forms: list[dict[str, Any]] = []
    for f in tree.css("form")[:40]:
        method = (f.attributes.get("method") or "GET").strip().upper()
        action = (f.attributes.get("action") or "").strip()
        textarea_nodes = f.css("textarea")[:10]
        has_textarea = bool(textarea_nodes)
        input_names = [
            (el.attributes.get("name") or "").strip()
            for el in f.css("input, textarea, select")
            if el.attributes.get("name")
        ]
        inputs = [
            {
                "name": (el.attributes.get("name") or "").strip(),
                "type": (el.attributes.get("type") or "text").strip().lower(),
                "value": (el.attributes.get("value") or "")[:500],
            }
            for el in f.css("input, select")[:30]
        ]
        textareas = [
            {
                "name": (ta.attributes.get("name") or "text").strip(),
                "value": (ta.text() or "")[:4000],
            }
            for ta in textarea_nodes
        ]
        forms.append(
            {
                "method": method,
                "action": action,
                "has_textarea": has_textarea,
                "input_names": input_names,
                "inputs": inputs,
                "textareas": textareas,
            }
        )
    return forms


def parse_runtime_telemetry(raw_dict: dict[str, Any] | None) -> RuntimeTelemetry:
    """Convert raw `window.__sentinalValidatorTelemetry` dict into a typed RuntimeTelemetry model."""
    if not isinstance(raw_dict, dict):
        return RuntimeTelemetry()
    return RuntimeTelemetry(
        external_xhr_monkeypatch=bool(raw_dict.get("external_xhr_monkeypatch")),
        external_fetch_monkeypatch=bool(raw_dict.get("external_fetch_monkeypatch")),
        xhr_calls=list(raw_dict.get("xhr_calls") or []),
        fetch_calls=list(raw_dict.get("fetch_calls") or []),
        beacon_calls=list(raw_dict.get("beacon_calls") or []),
        cross_origin_exfil_beacons=list(raw_dict.get("cross_origin_exfil_beacons") or []),
        same_origin_beacons=list(raw_dict.get("same_origin_beacons") or []),
        dynamic_scripts=list(raw_dict.get("dynamic_scripts") or []),
        hidden_iframes=list(raw_dict.get("hidden_iframes") or []),
        popup_calls=list(raw_dict.get("popup_calls") or []),
        baxia_hooks=list(raw_dict.get("baxia_hooks") or []),
        antibot_script_loads=list(raw_dict.get("antibot_script_loads") or []),
        console_errors=list(raw_dict.get("console_errors") or []),
    )


def parse_cdp_performance_logs(
    perf_logs: list[dict[str, Any]] | None,
    browser_logs: list[dict[str, Any]] | None = None,
) -> tuple[CDPNetworkSummary, list[str]]:
    """Parse Selenium `goog:loggingPrefs` performance & browser console logs into compact CDPNetworkSummary."""
    requests_by_id: dict[str, dict[str, Any]] = {}
    redirects: list[dict[str, Any]] = []
    blocked: list[str] = []
    main_doc_status: int | None = None
    main_doc_headers: dict[str, str] = {}

    for entry in perf_logs or []:
        try:
            msg_wrap = json.loads(entry.get("message") or "{}")
            msg = msg_wrap.get("message") or {}
        except (ValueError, TypeError):
            continue
        method = msg.get("method") or ""
        params = msg.get("params") or {}

        if method == "Network.requestWillBeSent":
            req_id = str(params.get("requestId") or "")
            req = params.get("request") or {}
            url = str(req.get("url") or "")
            if url.startswith("data:"):
                continue
            redir_resp = params.get("redirectResponse")
            if isinstance(redir_resp, dict):
                redirects.append(
                    {
                        "from": str(redir_resp.get("url") or ""),
                        "to": url,
                        "status": redir_resp.get("status"),
                    }
                )
            requests_by_id[req_id] = {
                "url": url,
                "method": str(req.get("method") or "GET"),
                "status": None,
                "mime_type": "",
                "host": urlsplit(url).hostname or "",
                "resource_type": str(params.get("type") or ""),
            }
        elif method == "Network.responseReceived":
            req_id = str(params.get("requestId") or "")
            resp = params.get("response") or {}
            res_type = str(params.get("type") or "")
            status = resp.get("status")
            if req_id in requests_by_id:
                requests_by_id[req_id]["status"] = status
                requests_by_id[req_id]["mime_type"] = str(resp.get("mimeType") or "")
            if main_doc_status is None and (
                res_type.lower() == "document" or (req_id in requests_by_id and not res_type)
            ):
                if isinstance(status, int):
                    main_doc_status = status
                raw_hdrs = resp.get("headers")
                if isinstance(raw_hdrs, dict):
                    main_doc_headers = {str(k).lower(): str(v) for k, v in raw_hdrs.items()}
        elif method == "Network.loadingFailed":
            if params.get("blockedReason"):
                req_id = str(params.get("requestId") or "")
                url = requests_by_id.get(req_id, {}).get("url") or req_id
                blocked.append(f"{url} ({params.get('blockedReason')})")

    console_errors: list[str] = []
    for entry in browser_logs or []:
        if str(entry.get("level") or "").upper() in ("SEVERE", "ERROR"):
            console_errors.append(str(entry.get("message") or "")[:300])

    reqs = list(requests_by_id.values())[:250]
    summary = CDPNetworkSummary(
        total_requests=len(requests_by_id),
        main_doc_status=main_doc_status,
        main_doc_headers=main_doc_headers,
        blocked_external_exfil=blocked[:50],
        redirects=redirects[:50],
        requests=reqs,
    )
    return summary, console_errors[:50]
