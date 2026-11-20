"use strict";

(() => {
  const UI_MODE_STORAGE_KEY = "wikiSpiderUiMode";
  const EXPORT_CFG_STORAGE_KEY = "wikiSpiderExportConfig";
  const WORKERS_STORAGE_KEY = "wikiSpiderWorkerCounts";
  const DEFAULT_PASS1_PORTS = "80,443,8080,8090,8443";
  let currentVerdictFilter = "all";
  let selectedWikiId = null;
  let currentWikiDetail = null;
  let currentPageDetail = null;
  let activePass1JobId = null;
  let activePass2JobId = null;
  let pollTimer = null;
  let portsCustomizedByUser = false;
  let maxHostsCustomizedByUser = false;
  let availablePresets = [];
  let availablePresetGroups = [];
  let presetById = {};
  const selectedWikiIdsForPass2 = new Set();
  const collapsedWikiGroups = new Set();
  let lastLoadedWikis = [];
  let wikiSearchDebounce = null;

  // 3-Page Dashboard State
  let activePage = "search";
  let reviewWikis = [];
  let reviewWikiAutoPicked = false;
  let reviewFindings = [];
  let reviewTotalMatching = 0;
  let reviewTotalAll = 0;
  let reviewOffset = 0;
  let reviewLimit = 250;
  let selectedFindingId = null;
  let selectedFindingDossier = null;
  const checkedFindingIds = new Set();
  let reviewSearchDebounce = null;
  let reviewFacetsLoaded = false;

  let resultsItems = [];
  let resultsWikis = [];
  let selectedResultsWikiId = "all";
  let exportFieldCatalog = [];
  let exportPresets = {};
  let selectedExportFields = [];
  let exportPreviewDebounce = null;
  let lastPreviewContent = "";

  function escapeHtml(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  async function apiGet(path) {
    const res = await fetch(path);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.json();
  }

  async function apiRequest(path, method, body) {
    const opts = { method };
    if (body !== undefined) {
      opts.headers = { "Content-Type": "application/json" };
      opts.body = JSON.stringify(body || {});
    }
    const res = await fetch(path, opts);
    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const parsed = await res.json();
        if (parsed && parsed.detail) {
          detail = typeof parsed.detail === "string" ? parsed.detail : JSON.stringify(parsed.detail);
        }
      } catch (_ignored) {}
      throw new Error(detail);
    }
    return await res.json();
  }

  function apiPost(path, body) {
    return apiRequest(path, "POST", body || {});
  }

  function apiPatch(path, body) {
    return apiRequest(path, "PATCH", body || {});
  }

  function apiDelete(path) {
    return apiRequest(path, "DELETE");
  }

  function setStatus(msg, isError = false) {
    const el = document.getElementById("scanActionStatus");
    if (!el) return;
    el.textContent = msg;
    el.style.color = isError ? "#f87171" : "var(--teal)";
  }

  function setScopedStatus(elementId, msg, isError = false) {
    const el = document.getElementById(elementId);
    if (!el) return;
    el.textContent = msg;
    el.style.color = isError ? "#f87171" : "var(--teal)";
  }

  // ==================== 3-PAGE NAVIGATION ====================
  function updateNavBadges(findingsTotal, curatedTotal) {
    if (findingsTotal != null) {
      const revBadge = document.getElementById("navReviewCount");
      if (revBadge) revBadge.textContent = String(findingsTotal);
    }
    if (curatedTotal != null) {
      const resBadge = document.getElementById("navResultsCount");
      if (resBadge) resBadge.textContent = String(curatedTotal);
      const goResCount = document.getElementById("reviewGoResultsCount");
      if (goResCount) goResCount.textContent = String(curatedTotal);
    }
  }

  function setActivePage(page, { updateUrl = true, refresh = true } = {}) {
    const normalized = page === "review" || page === "results" ? page : "search";
    activePage = normalized;
    document.body.dataset.activePage = normalized;
    document.querySelectorAll("#dashboardPageNav .page-nav-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.page === normalized);
    });
    if (updateUrl && window.history && typeof window.history.replaceState === "function") {
      try {
        const url = new URL(window.location.href);
        url.searchParams.set("page", normalized);
        window.history.replaceState(null, "", url.toString());
      } catch (_ignored) {}
    }
    if (refresh) {
      if (normalized === "review") {
        loadReviewFindings({ preserveSelection: true });
      } else if (normalized === "results") {
        loadResultsPage();
      }
    }
  }

  function initPageNav() {
    const params = new URLSearchParams(window.location.search);
    const urlPage = (params.get("page") || "").toLowerCase();
    const hashPage = (window.location.hash || "").replace(/^#/, "").toLowerCase();
    let initial = document.body.dataset.activePage || "search";
    if (urlPage === "review" || urlPage === "results" || urlPage === "search") {
      initial = urlPage;
    } else if (hashPage === "review" || hashPage === "results" || hashPage === "search") {
      initial = hashPage;
    }

    document.querySelectorAll("#dashboardPageNav .page-nav-btn").forEach((btn) => {
      btn.addEventListener("click", () => setActivePage(btn.dataset.page || "search"));
    });
    document.getElementById("btnReviewGoResults")?.addEventListener("click", () => setActivePage("results"));
    document.getElementById("btnResultsBackToReview")?.addEventListener("click", () => setActivePage("review"));
    document.getElementById("btnDrawerGoReview")?.addEventListener("click", () => {
      if (selectedWikiId) {
        const wf = document.getElementById("reviewWikiFilter");
        if (wf) {
          ensureSelectOption(wf, String(selectedWikiId), `Wiki #${selectedWikiId}`);
          wf.value = String(selectedWikiId);
        }
        reviewWikiAutoPicked = true;
        reviewOffset = 0;
      }
      setActivePage("review");
    });

    setActivePage(initial, { updateUrl: false, refresh: false });
  }

  // ==================== UI MODE TOGGLE (Simple <-> Detailed) ====================
  function setUiMode(mode, persist = true) {
    const normalized = mode === "detailed" ? "detailed" : "simple";
    document.body.dataset.uiMode = normalized;
    document.getElementById("btnModeSimple")?.classList.toggle("active", normalized === "simple");
    document.getElementById("btnModeDetailed")?.classList.toggle("active", normalized === "detailed");
    if (persist) {
      try {
        localStorage.setItem(UI_MODE_STORAGE_KEY, normalized);
      } catch (_ignored) {}
    }
  }

  function initUiMode() {
    const params = new URLSearchParams(window.location.search);
    const urlMode = params.get("mode");
    let chosen = document.body.dataset.initialMode || "simple";
    if (urlMode === "detailed" || urlMode === "simple") {
      chosen = urlMode;
    } else {
      try {
        const saved = localStorage.getItem(UI_MODE_STORAGE_KEY);
        if (saved === "detailed" || saved === "simple") chosen = saved;
      } catch (_ignored) {}
    }
    setUiMode(chosen, false);

    document.getElementById("btnModeSimple")?.addEventListener("click", () => {
      setUiMode("simple", true);
      loadWikisTable();
    });
    document.getElementById("btnModeDetailed")?.addEventListener("click", () => {
      setUiMode("detailed", true);
      loadWikisTable();
    });
    document.getElementById("btnSwitchToDetailedPrompt")?.addEventListener("click", () => {
      setUiMode("detailed", true);
      loadWikisTable();
    });
  }

  // ==================== WEBSOCKET TELEMETRY ====================
  function appendTelemetry(ev) {
    if (!ev || ev.event === "heartbeat") return;
    const feed = document.getElementById("telemetryFeed");
    if (!feed) return;
    const div = document.createElement("div");
    div.className = "telemetry-line";
    const ts = (ev.ts || new Date().toISOString()).slice(11, 19);
    let summary = JSON.stringify(ev);
    if (ev.event === "pass1_started") {
      summary = `Pass 1 #${ev.pass1_job_id} started (${ev.total_endpoints_planned} endpoint(s), workers=${ev.concurrency}${ev.nat_safe_active ? `, nat_safe=on(${ev.effective_workers})` : ""})`;
      if (!ev.replay) refreshDashboard();
    } else if (ev.event === "pass1_congestion_warning") {
      summary = `[NAT WARNING] ${ev.message || "Possible TCP/NAT SYN saturation detected."}`;
      if (!ev.replay) setStatus(ev.message || summary, true);
    } else if (ev.event === "pass1_host_probed") {
      summary = `[Pass 1] ${ev.candidate_url || ev.ip_address} -> http=${ev.http_status || 0} wiki=${ev.is_wiki} (${ev.wiki_engine}) [${ev.endpoints_probed} probed${ev.endpoints_skipped ? `, ${ev.endpoints_skipped} skipped` : ""}/${ev.total_endpoints_planned}]`;
    } else if (ev.event === "pass1_checkpoint") {
      summary = `[Pass 1 Checkpoint #${ev.pass1_job_id}] status=${ev.status} · probed=${ev.endpoints_probed} · skipped=${ev.endpoints_skipped || 0} · cursor=${ev.resume_cursor}/${ev.total_endpoints_planned} · wikis=${ev.wikis_confirmed}`;
    } else if (ev.event === "pass1_wiki_found") {
      summary = `[WIKI FOUND] ${ev.candidate_url} (${ev.wiki_engine}, score=${Number(ev.wiki_confidence_score || 0).toFixed(2)})`;
    } else if (ev.event === "pass1_completed") {
      summary = `Pass 1 #${ev.pass1_job_id} ${ev.status}: ${ev.wikis_confirmed} wiki(s) confirmed out of ${ev.endpoints_probed} probed${ev.endpoints_skipped ? ` (${ev.endpoints_skipped} skipped)` : ""}.`;
      if (!ev.replay) refreshDashboard();
    } else if (ev.event === "pass1_processed_cleared") {
      summary = `Pass 1 processed IP:port tracking cleared (${ev.cleared_count || 0} entries removed).`;
      if (!ev.replay) refreshDashboard();
    } else if (ev.event === "pass2_started") {
      summary = `Pass 2 #${ev.pass2_job_id} started (${ev.wikis_planned} wiki(s), max_pages=${ev.max_pages_per_wiki})`;
      if (!ev.replay) refreshDashboard();
    } else if (ev.event === "pass2_page_crawled") {
      summary = `[Pass 2] [${ev.wiki_engine}] ${ev.url} (slug=${ev.page_slug}, http=${ev.http_status})`;
    } else if (ev.event === "pass2_finding_detected") {
      summary = `[FINDING] ${ev.rule_id} (${ev.severity}) on ${ev.page_slug} by ${ev.author_handle || "unknown"}`;
    } else if (ev.event === "pass2_wiki_verdict") {
      summary = `[VERDICT] ${ev.candidate_url} => ${String(ev.ai_verdict || "").toUpperCase()} (score=${Number(ev.ai_activity_score || 0).toFixed(2)}, hits=${ev.findings_count})`;
      if (!ev.replay) refreshDashboard();
    } else if (ev.event === "pass2_completed") {
      summary = `Pass 2 #${ev.pass2_job_id} ${ev.status}: ${ev.pages_crawled} pages, ${ev.revisions_extracted} revs, ${ev.findings_count} findings.`;
      if (!ev.replay) refreshDashboard();
    } else if (ev.event === "pass1_pause" || ev.event === "pass1_resume" || ev.event === "pass1_stop") {
      summary = `Pass 1 #${ev.job_id} -> status=${ev.status}`;
      if (!ev.replay) refreshDashboard();
    } else if (ev.event === "pass2_pause" || ev.event === "pass2_resume" || ev.event === "pass2_stop" || ev.event === "pass2_paused") {
      summary = `Pass 2 #${ev.job_id || ev.pass2_job_id} -> ${ev.status || "paused"}`;
      if (!ev.replay) refreshDashboard();
    } else if (ev.event === "pass1_failed" || ev.event === "pass2_failed") {
      summary = `[ERROR] ${ev.event} #${ev.pass1_job_id || ev.pass2_job_id}: ${ev.error || "failed"}`;
      if (!ev.replay) refreshDashboard();
    } else if (ev.event === "pass2_page_error") {
      summary = `[Page Error] ${ev.url}: ${ev.error || "request failed"}`;
    } else if (ev.event === "pass2_wiki_error") {
      summary = `[Wiki Error] ${ev.candidate_url || `wiki #${ev.wiki_id}`}: ${ev.error || "crawl failed"}`;
      if (!ev.replay) refreshDashboard();
    }
    div.textContent = `[${ts}] ${summary}`;
    feed.prepend(div);
    while (feed.children.length > 200) feed.removeChild(feed.lastChild);
  }

  function connectTelemetryWs() {
    const badge = document.getElementById("wsStatusBadge");
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${location.host}/ws/telemetry`);
    ws.onopen = () => {
      if (badge) {
        badge.textContent = "Telemetry: Connected";
        badge.classList.add("connected");
      }
    };
    ws.onmessage = (msg) => {
      try {
        appendTelemetry(JSON.parse(msg.data));
      } catch (_ignored) {}
    };
    ws.onclose = () => {
      if (badge) {
        badge.textContent = "Telemetry: Reconnecting…";
        badge.classList.remove("connected");
      }
      setTimeout(connectTelemetryWs, 2500);
    };
  }

  // ==================== DATA LOADING & RENDERING ====================
  function updateJobProgressUi(overview) {
    const p1Jobs = overview.pass1_jobs || [];
    const p2Jobs = overview.pass2_jobs || [];
    const latestP1 = p1Jobs[0];
    const latestP2 = p2Jobs[0];

    const p1Running = p1Jobs.find((j) => j.status === "running" || j.status === "queued" || j.status === "paused");
    const p2Running = p2Jobs.find((j) => j.status === "running" || j.status === "queued" || j.status === "paused");
    activePass1JobId = p1Running ? p1Running.id : null;
    activePass2JobId = p2Running ? p2Running.id : null;

    const resumableP1 = p1Jobs.filter(
      (j) => j.status === "stopped" || j.status === "failed" || (!activePass1JobId && j.status === "paused")
    );
    const hasActive = Boolean(activePass1JobId || activePass2JobId);
    const activeJob = p2Running || p1Running;
    document.getElementById("btnStopJob").disabled = !hasActive;
    document.getElementById("btnPauseJob").disabled = !hasActive || activeJob?.status === "paused";
    document.getElementById("btnResumeJob").disabled = !(
      activeJob?.status === "paused" || (!hasActive && resumableP1.length > 0)
    );

    const resumeBar = document.getElementById("pass1ResumeBar");
    const resumeSel = document.getElementById("resumablePass1Select");
    const resumeBtn = document.getElementById("btnResumeSelectedPass1");
    if (resumeBar && resumeSel && resumeBtn) {
      if (resumableP1.length > 0 && !activePass1JobId) {
        const prevVal = resumeSel.value;
        resumeSel.innerHTML = resumableP1
          .map((j) => {
            const p = Number(j.endpoints_probed || 0).toLocaleString();
            const s = Number(j.endpoints_skipped || 0).toLocaleString();
            const pl = Number(j.total_endpoints_planned || 0).toLocaleString();
            const cur = Number(j.resume_cursor || 0).toLocaleString();
            return `<option value="${Number(j.id)}">#${Number(j.id)} [${escapeHtml(j.status)}] ${escapeHtml(j.name || "Pass 1")} — ${p} probed${j.endpoints_skipped ? `, ${s} skipped` : ""} (cursor ${cur} / ${pl})</option>`;
          })
          .join("");
        if (prevVal && resumableP1.some((j) => String(j.id) === String(prevVal))) {
          resumeSel.value = prevVal;
        }
        resumeBar.hidden = false;
        resumeBtn.disabled = false;
      } else {
        resumeBar.hidden = true;
        resumeBtn.disabled = true;
      }
    }

    const proc = overview.pass1_processed || {};
    const procBadge = document.getElementById("processedEndpointsBadge");
    if (procBadge) {
      const totalProc = Number(proc.total_processed || 0);
      procBadge.textContent = `${totalProc.toLocaleString()} tracked`;
      procBadge.title = `IPv4: ${Number(proc.ipv4_endpoints || 0).toLocaleString()} across ${Number(proc.ipv4_blocks || 0).toLocaleString()} /16 block(s); Hosts/URLs: ${Number(proc.other_endpoints || 0).toLocaleString()}`;
    }

    const p1El = document.getElementById("pass1ProgressText");
    const p1Bar = document.getElementById("pass1ProgressBar");
    if (latestP1) {
      const planned = Number(latestP1.total_endpoints_planned || 0);
      const probed = Number(latestP1.endpoints_probed || 0);
      const skipped = Number(latestP1.endpoints_skipped || 0);
      const live = Number(latestP1.live_hosts_found || 0);
      const touched = Math.max(probed + skipped, Number(latestP1.resume_cursor || 0));
      const confirmed = Number(latestP1.wikis_confirmed || 0);
      const livePct = probed > 0 ? ((live / probed) * 100).toFixed(2) : "0.00";
      const skippedLabel = skipped > 0 ? ` · ${skipped.toLocaleString()} skipped` : "";
      if (planned <= 0 && (latestP1.status === "running" || latestP1.status === "queued" || latestP1.status === "paused")) {
        p1El.textContent = `Pass 1 (IP Fingerprinting) [${latestP1.status}]: ${probed.toLocaleString()} probed${skippedLabel} (planning/streaming…) — ${live.toLocaleString()} Live (${livePct}%) · ${confirmed.toLocaleString()} Wikis Found`;
        p1Bar.style.width = touched > 0 ? "5%" : "0%";
      } else {
        const pct = planned > 0
          ? Math.min(100, Math.round((Math.min(planned, touched) / planned) * 100))
          : (latestP1.status === "completed" ? 100 : 0);
        p1El.textContent = `Pass 1 (IP Fingerprinting) [${latestP1.status}]: ${probed.toLocaleString()} probed${skippedLabel} / ${planned.toLocaleString()} IPs — ${live.toLocaleString()} Live (${livePct}%) · ${confirmed.toLocaleString()} Wikis Found`;
        p1Bar.style.width = `${pct}%`;
      }
    }

    const p2El = document.getElementById("pass2ProgressText");
    const p2Bar = document.getElementById("pass2ProgressBar");
    if (latestP2) {
      const totalTargets = Math.max(1, (latestP2.wiki_target_ids || []).length);
      const isTerminal = latestP2.status === "completed" || latestP2.status === "failed" || latestP2.status === "stopped";
      const pct = isTerminal ? 100 : Math.min(95, Math.round((latestP2.pages_crawled / Math.max(1, totalTargets * 5)) * 100));
      const rejCnt = Number(latestP2.rejected_findings_count || 0);
      const rejLabel = rejCnt > 0 ? ` · ${rejCnt} FPs Filtered` : "";
      p2El.textContent = `Pass 2 (Wiki AI Crawl) [${latestP2.status}]: ${totalTargets} Wiki(s) · ${latestP2.pages_crawled} Pages · ${latestP2.revisions_extracted} Revs${rejLabel} — ${latestP2.wikis_with_ai_count} w/ AI Activity`;
      p2Bar.style.width = `${pct}%`;
    }

    if (hasActive && !pollTimer) {
      pollTimer = setInterval(refreshDashboard, 1200);
    } else if (!hasActive && pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  function renderKpis(overview) {
    const c = overview.counts || {};
    document.getElementById("kpiIpsProbed").textContent = c.ips_probed_pass1 ?? 0;
    document.getElementById("kpiWikisConfirmed").textContent = c.wikis_confirmed ?? 0;
    document.getElementById("kpiOpenWriteWikis").textContent = c.open_write_wikis ?? 0;
    document.getElementById("kpiWikisWithAi").textContent = c.wikis_with_ai ?? 0;
    document.getElementById("kpiPagesCrawled").textContent = c.pages_crawled ?? 0;
    document.getElementById("kpiRevsAnalyzed").textContent = c.revisions_analyzed ?? 0;
    document.getElementById("kpiDecodedPayloads").textContent = c.decoded_payloads ?? 0;
    document.getElementById("kpiTotalFindings").textContent = c.findings ?? 0;
    updateNavBadges(c.findings ?? 0, c.curated_results ?? 0);
  }

  function formatEngineLabel(engine) {
    const map = {
      usemod_prowiki: "UseMod / ProWiki",
      oddmuse: "Oddmuse",
      mediawiki: "MediaWiki",
      dokuwiki: "DokuWiki",
      pmwiki: "PmWiki",
      moinmoin: "MoinMoin",
      generic_wiki: "Generic Wiki",
      none: "Non-Wiki HTTP",
    };
    return map[engine] || engine || "unknown";
  }

  function formatVerdictBadge(verdict, score, isWiki = true, pass2Status = "not_started") {
    if (verdict === "rejected_non_wiki") {
      return '<span class="badge verdict-rejected_non_wiki">REJECTED NON-WIKI</span>';
    }
    if (verdict === "requires_login" || pass2Status === "requires_login") {
      return '<span class="badge verdict-requires_login">REQUIRES LOGIN</span>';
    }
    if (verdict === "bot_challenged" || pass2Status === "bot_challenged") {
      return '<span class="badge verdict-bot_challenged">BOT CHALLENGED</span>';
    }
    if (!isWiki && verdict === "unverified") {
      return '<span class="badge verdict-unverified">NON-WIKI HOST</span>';
    }
    if (verdict === "unverified") {
      if (pass2Status === "failed") {
        return '<span class="badge verdict-failed">PASS 2 FAILED</span>';
      }
      if (pass2Status === "running" || pass2Status === "queued") {
        return '<span class="badge verdict-running">PASS 2 RUNNING</span>';
      }
    }
    const labels = {
      confirmed_ai_swarm: "CONFIRMED AI SWARM",
      suspected_ai_activity: "SUSPECTED AI",
      post_disclosure_probe: "POST-DISCLOSURE PROBE",
      clean_wiki: "CLEAN WIKI",
      requires_login: "REQUIRES LOGIN",
      bot_challenged: "BOT CHALLENGED",
      unverified: "PENDING PASS 2",
      rejected_non_wiki: "REJECTED NON-WIKI",
    };
    const lbl = labels[verdict] || verdict || "UNVERIFIED";
    const cls = `verdict-${verdict || "unverified"}`;
    const scoreTxt = verdict === "unverified" ? "" : ` (${Number(score || 0).toFixed(2)})`;
    return `<span class="badge ${cls}">${escapeHtml(lbl)}${escapeHtml(scoreTxt)}</span>`;
  }

  function formatGateRejectionPills(gateCounts) {
    const entries = Object.entries(gateCounts || {}).filter(([, v]) => Number(v) > 0);
    if (!entries.length) return "";
    const total = entries.reduce((acc, [, v]) => acc + Number(v), 0);
    const shortList = entries
      .slice(0, 3)
      .map(([k, v]) => `<span class="badge badge-gate-reject" title="${escapeHtml(k)}: ${v}">${escapeHtml(k.split(":")[0])}: ${v}</span>`)
      .join(" ");
    const more = entries.length > 3 ? ` <span class="badge badge-gate-reject">+${entries.length - 3}</span>` : "";
    return `<div class="gate-pills-row" title="Total gate/semantic rejections: ${total}">${shortList}${more}</div>`;
  }

  function formatFormattedCarriersHtml(layers) {
    const valid = (layers || []).filter((ly) => ly && ly.formatted_text);
    if (!valid.length) return "";
    return (
      `<div style="margin-top:8px"><div class="muted-small"><strong>Beautified Decoded JS / HTML Carriers (${valid.length}):</strong></div>` +
      valid
        .map((ly, idx) => {
          const layerNum = ly.layer_index ?? ly.layer_num ?? (idx + 1);
          const lang = ly.extension || ly.language || "txt";
          const isBeautified = Boolean(ly.beautified || lang === "js" || lang === "html");
          const urls = Array.isArray(ly.extracted_urls) ? ly.extracted_urls : [];
          return `
          <div class="stack-item payload-tree-item" style="margin-top:6px">
            <div>
              <span class="badge">Layer ${escapeHtml(layerNum)}</span>
              <code>${escapeHtml(ly.transform_chain || "base64")}</code>
              <span class="badge">${escapeHtml(lang)}</span>
              ${ly.filename ? `<span class="muted-small"><code>${escapeHtml(ly.filename)}</code></span>` : ""}
              ${isBeautified ? '<span class="badge badge-proto-confirmed">BEAUTIFIED</span>' : ""}
            </div>
            ${urls.length ? `<div class="muted-small" style="margin-top:3px">Extracted URLs: ${escapeHtml(urls.slice(0, 6).join(", "))}</div>` : ""}
            <pre class="code-scroll-box">${escapeHtml(ly.formatted_text || "")}</pre>
          </div>`;
        })
        .join("") +
      `</div>`
    );
  }

  function formatProtocolBadge(w) {
    const pv = String(w.protocol_verdict || "").toUpperCase();
    const appName = String(w.detected_app_name || "").trim();
    if (pv === "CONFIRMED_LIVE_WIKI") {
      return '<span class="badge badge-proto-confirmed">CONFIRMED_LIVE_WIKI</span>';
    }
    if (pv === "LIKELY_WIKI_PARTIAL") {
      return '<span class="badge badge-val-suspicious">LIKELY_WIKI_PARTIAL</span>';
    }
    if (pv === "NON_WIKI_APP_SHELL" || pv === "FALSE_WIKI_NON_WIKI_APP" || appName) {
      const lbl = appName ? `NON_WIKI_APP_SHELL: ${appName}` : pv || "NON_WIKI_APP_SHELL";
      return `<span class="badge badge-proto-rejected">${escapeHtml(lbl)}</span>`;
    }
    if (pv === "FALSE_WIKI_CATCHALL" || pv === "AUTH_REDIRECT_WALL" || pv === "HTTP_ERROR_OR_DEAD") {
      return `<span class="badge badge-proto-rejected">${escapeHtml(pv)}</span>`;
    }
    if (pv && pv !== "UNVERIFIED") {
      return `<span class="badge">${escapeHtml(pv)}</span>`;
    }
    return "";
  }

  function formatValidationVerdictBadge(verdict, score) {
    const v = String(verdict || "VERIFIED_TRUE_POSITIVE").toUpperCase();
    const clsMap = {
      VERIFIED_TRUE_POSITIVE: "badge-val-verified",
      CORROBORATED_SUSPICIOUS: "badge-val-suspicious",
      NEEDS_LLM_REVIEW: "badge-val-review",
      REJECTED_FALSE_POSITIVE: "badge-val-rejected",
    };
    const cls = clsMap[v] || "";
    const sc = score != null ? ` (${Number(score).toFixed(2)})` : "";
    return `<span class="badge ${cls}">${escapeHtml(v)}${escapeHtml(sc)}</span>`;
  }

  function renderScoreBreakdownHtml(f) {
    const sb = f.score_breakdown || {};
    const hasScores = Object.keys(sb).length > 0;
    const verdict = f.validation_verdict || sb.verdict || "VERIFIED_TRUE_POSITIVE";
    const finalScore = sb.final_score ?? f.confidence_score ?? 0;
    const gHard = sb.g_hard ?? 1.0;
    const sStruct = sb.s_struct ?? 1.0;
    const sProto = sb.s_proto ?? 0.5;
    const sBrowser = sb.s_browser ?? 0.5;
    const sSig = sb.s_sig ?? 0.5;
    const sCorpus = sb.s_corpus ?? f.corpus_score ?? 0.0;
    const bCooccur = sb.b_cooccur ?? 0.0;
    const gateNote = (f.gate_decisions || [])
      .filter((g) => g && g.passed === false)
      .map((g) => `${g.gate_id || "G"}: ${g.reason || "rejected"}`)
      .join("; ");
    return `
      <div style="margin-top:8px">
        <div class="muted-small" style="margin-bottom:4px">
          <strong>5-Stage Verification Score Breakdown:</strong> ${formatValidationVerdictBadge(verdict, finalScore)}
        </div>
        <table class="score-breakdown-table">
          <thead>
            <tr>
              <th>Stage 1 Gates (G_hard / S_struct)</th>
              <th>Stage 2 Protocol</th>
              <th>Stage 3 Selenium+CDP</th>
              <th>Stage 4 Semantics</th>
              <th>Stage 5 Corpus</th>
              <th>Co-Occur Bonus</th>
              <th>Final</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td><code>${Number(gHard).toFixed(2)}</code> / <code>${Number(sStruct).toFixed(2)}</code></td>
              <td><code>${Number(sProto).toFixed(2)}</code></td>
              <td><code>${Number(sBrowser).toFixed(2)}</code></td>
              <td><code>${Number(sSig).toFixed(2)}</code></td>
              <td><code>${Number(sCorpus).toFixed(2)}</code></td>
              <td><code>+${Number(bCooccur).toFixed(2)}</code></td>
              <td><strong><code>${Number(finalScore).toFixed(3)}</code></strong></td>
            </tr>
          </tbody>
        </table>
        ${!hasScores ? '<div class="muted-small">Legacy record (default stage weights shown).</div>' : ""}
        ${gateNote ? `<div class="muted-small" style="color:#fca5a5">Gate Rejections: ${escapeHtml(gateNote)}</div>` : ""}
      </div>
    `;
  }

  function getPass2BrowserOptions() {
    const engine = document.getElementById("cfgPass2BrowserEngine")?.value || "selenium";
    const poolRaw = Number(document.getElementById("cfgPass2BrowserPoolSize")?.value || 2);
    const poolSize = Number.isFinite(poolRaw) ? Math.max(1, Math.min(8, Math.round(poolRaw))) : 2;
    return {
      browser_engine: engine,
      browser_pool_size: poolSize,
      headless: true,
      capture_screenshots: Boolean(document.getElementById("chkPass2CaptureScreenshots")?.checked ?? true),
      capture_cdp_har: Boolean(document.getElementById("chkPass2CaptureCdp")?.checked ?? true),
      deduplicate_host_clusters: Boolean(document.getElementById("chkDedupHostClusters")?.checked ?? true),
    };
  }

  function formatPass1FingerprintText(w) {
    if (w.pass1_status === "bot_challenged" || w.ai_verdict === "bot_challenged") {
      return `Bot Challenged (HTTP ${w.http_status || 0})`;
    }
    if (!w.is_wiki) {
      if (w.detected_app_name) {
        return `Rejected: ${w.detected_app_name} (HTTP ${w.http_status || 0})`;
      }
      if (w.rejection_summary) {
        return `Rejected (${w.rejection_summary.slice(0, 60)})`;
      }
      return w.is_alive ? `Non-Wiki (${w.http_status || 0})` : `Unreachable (${w.error_reason || "offline"})`;
    }
    if (w.pass1_status === "wiki_requires_login") {
      return `Wiki Confirmed (${Number(w.wiki_confidence_score || 0).toFixed(2)}) · Login Required`;
    }
    const writeTag = w.has_open_write_surface ? "Open Edit" : "Read-Only";
    const extra = [];
    if (w.api_endpoint_url) extra.push("api.php");
    if (w.is_get_mutation_candidate) extra.push("GET-Mutation");
    return `Wiki Confirmed (${Number(w.wiki_confidence_score || 0).toFixed(2)}) · ${writeTag}${extra.length ? ` · ${extra.join(" · ")}` : ""}`;
  }

  function extractEndpointHost(w) {
    if (w.hostname) return String(w.hostname).trim();
    if (w.candidate_url) {
      try {
        const u = new URL(w.candidate_url);
        if (u.host) return u.host;
      } catch (_err) {
        // fallback below
      }
    }
    return String(w.ip_address || w.candidate_url || "(unknown endpoint)").trim();
  }

  function getWikiGroupMeta(w, groupBy) {
    if (groupBy === "engine") {
      const key = String(w.wiki_engine || "unknown").toLowerCase();
      return { key: `engine:${key}`, label: `Engine: ${formatEngineLabel(w.wiki_engine)}` };
    }
    if (groupBy === "fingerprint") {
      if (!w.is_wiki) {
        const stateKey = w.is_alive ? `alive_${w.http_status || 0}` : "offline";
        const stateLabel = w.is_alive ? `Non-Wiki Alive (HTTP ${w.http_status || 0})` : "Unreachable";
        return { key: `fp:non_wiki:${stateKey}`, label: `Pass 1 Fingerprint: ${stateLabel}` };
      }
      const traits = [w.has_open_write_surface ? "Open Edit Surface" : "Read-Only"];
      if (w.api_endpoint_url) traits.push("api.php");
      if (w.is_get_mutation_candidate) traits.push("GET-Mutation");
      if (Number(w.pass1_ai_hint_score || 0) > 0) traits.push("Pass 1 AI Hint");
      const label = traits.join(" · ");
      return { key: `fp:${label}`, label: `Pass 1 Fingerprint: ${label}` };
    }
    if (groupBy === "endpoint") {
      const host = extractEndpointHost(w);
      return { key: `endpoint:${host.toLowerCase()}`, label: `Endpoint Host: ${host}` };
    }
    if (groupBy === "title") {
      const title = String(w.page_title || "").trim();
      return title
        ? { key: `title:${title.toLowerCase()}`, label: `Title: ${title}` }
        : { key: "title:__empty__", label: "Title: (No Page Title)" };
    }
    return { key: "__all__", label: "All" };
  }

  function updateWikiSelectionUi(visibleWikis = lastLoadedWikis) {
    const visibleIds = (visibleWikis || []).map((w) => Number(w.id));
    const totalSelected = selectedWikiIdsForPass2.size;
    const visibleSelected = visibleIds.filter((id) => selectedWikiIdsForPass2.has(id)).length;

    const btnCrawlSel = document.getElementById("btnCrawlSelected");
    if (btnCrawlSel) {
      btnCrawlSel.disabled = totalSelected === 0;
      btnCrawlSel.textContent = `Start Pass 2 on Selected (${totalSelected})`;
    }

    const summaryEl = document.getElementById("wikiSelectionSummary");
    if (summaryEl) {
      const extraHidden = totalSelected > visibleSelected
        ? ` (${visibleSelected} in current filter)`
        : "";
      summaryEl.textContent = `${totalSelected} wiki(s) selected for Pass 2${extraHidden}`;
    }

    const hdrChk = document.getElementById("chkSelectAllWikisHeader");
    if (hdrChk) {
      if (!visibleIds.length) {
        hdrChk.checked = false;
        hdrChk.indeterminate = false;
      } else {
        hdrChk.checked = visibleSelected === visibleIds.length;
        hdrChk.indeterminate = visibleSelected > 0 && visibleSelected < visibleIds.length;
      }
    }
  }

  function renderWikiTableRowHtml(w) {
    const pass1Text = formatPass1FingerprintText(w);
    const matchedRules = (w.pass2_matched_rules && w.pass2_matched_rules.length)
      ? w.pass2_matched_rules
      : (w.pass1_matched_rules || []);
    const rulesPreview = matchedRules.slice(0, 2).join(", ");
    let signalsText;
    if (w.pass2_status === "completed") {
      signalsText = `${w.findings_count} Signatures${rulesPreview ? ` (${rulesPreview})` : ""} · ${w.dominant_population} · ${w.revisions_analyzed_count} Revisions`;
    } else if (w.pass2_status === "requires_login" || w.ai_verdict === "requires_login" || w.pass1_status === "wiki_requires_login") {
      signalsText = "Login Wall — Authentication Required";
    } else if (w.pass2_status === "bot_challenged" || w.ai_verdict === "bot_challenged" || w.pass1_status === "bot_challenged") {
      signalsText = "Bot Challenge — Cloudflare / Anubis / WAF";
    } else if (w.pass2_status === "failed") {
      signalsText = w.error_reason
        ? `Pass 2 Failed (${w.error_reason})`
        : (w.is_alive ? "Pass 2 Failed (Crawl / Rate-Limit Error)" : "Pass 2 Failed (Unreachable)");
    } else if (w.pass2_status === "running" || w.pass2_status === "queued") {
      signalsText = "Pass 2 Running…";
    } else if (!w.is_wiki) {
      signalsText = w.pass1_ai_hint_score > 0
        ? `Pass 1 Hint (${Number(w.pass1_ai_hint_score).toFixed(2)})`
        : "Non-Wiki Host";
    } else if (w.pass1_ai_hint_score > 0) {
      signalsText = `Pass 1 Hint (${Number(w.pass1_ai_hint_score).toFixed(2)})`;
    } else {
      signalsText = "Awaiting Pass 2";
    }

    const isSelected = selectedWikiIdsForPass2.has(Number(w.id));
    const protoBadge = formatProtocolBadge(w);
    const gatePills = formatGateRejectionPills(w.gate_rejection_counts);
    return `
      <tr class="${isSelected ? "row-selected" : ""}">
        <td class="col-chk">
          <input type="checkbox" class="chk-select-wiki" data-wiki-id="${w.id}" aria-label="Select wiki #${w.id} for Pass 2" ${isSelected ? "checked" : ""}>
        </td>
        <td>
          <div><code>${escapeHtml(w.candidate_url)}</code></div>
          <div class="muted-small">${escapeHtml(w.page_title || w.hostname || w.ip_address || "")}</div>
        </td>
        <td><span class="badge">${escapeHtml(formatEngineLabel(w.wiki_engine))}</span></td>
        <td class="muted-small">
          <div>${escapeHtml(pass1Text)}</div>
          ${protoBadge ? `<div style="margin-top:4px">${protoBadge}</div>` : ""}
        </td>
        <td>${formatVerdictBadge(w.ai_verdict, w.ai_activity_score, w.is_wiki, w.pass2_status)}</td>
        <td class="muted-small">
          <div>${escapeHtml(signalsText)}</div>
          ${gatePills}
        </td>
        <td>
          <div class="btn-row">
            <button type="button" class="btn btn-sm btn-inspect-wiki" data-wiki-id="${w.id}">Inspect</button>
            <button type="button" class="btn btn-sm btn-recrawl-wiki" data-wiki-id="${w.id}">Re-Crawl</button>
          </div>
        </td>
      </tr>
    `;
  }

  function renderWikisTableRows(wikis = lastLoadedWikis) {
    const tbody = document.getElementById("wikisTableBody");
    if (!tbody) return;
    if (!wikis.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">No matching wikis discovered yet.</td></tr>';
      updateWikiSelectionUi(wikis);
      return;
    }

    const groupBy = document.getElementById("groupWikisBy")?.value || "none";
    const groupStateByKey = new Map();

    if (groupBy === "none") {
      tbody.innerHTML = wikis.map((w) => renderWikiTableRowHtml(w)).join("");
    } else {
      const groupsMap = new Map();
      for (const w of wikis) {
        const meta = getWikiGroupMeta(w, groupBy);
        if (!groupsMap.has(meta.key)) {
          groupsMap.set(meta.key, { key: meta.key, label: meta.label, items: [] });
        }
        groupsMap.get(meta.key).items.push(w);
      }
      const sortedGroups = Array.from(groupsMap.values()).sort((a, b) => {
        if (b.items.length !== a.items.length) return b.items.length - a.items.length;
        return a.label.localeCompare(b.label);
      });

      const htmlParts = [];
      for (const grp of sortedGroups) {
        const isCollapsed = collapsedWikiGroups.has(grp.key);
        const ids = grp.items.map((x) => Number(x.id));
        const selectedCount = ids.filter((id) => selectedWikiIdsForPass2.has(id)).length;
        const unverifiedCount = grp.items.filter((x) => !x.ai_verdict || x.ai_verdict === "unverified").length;
        const aiCount = grp.items.filter(
          (x) => x.ai_verdict === "confirmed_ai_swarm" || x.ai_verdict === "suspected_ai_activity"
        ).length;
        const allChecked = selectedCount === ids.length && ids.length > 0;
        const indeterminate = selectedCount > 0 && selectedCount < ids.length;
        groupStateByKey.set(grp.key, { ids, allChecked, indeterminate });

        htmlParts.push(`
          <tr class="wiki-group-row" data-group-key="${escapeHtml(grp.key)}">
            <td colspan="7">
              <div class="wiki-group-header-inner">
                <div class="wiki-group-left">
                  <input type="checkbox" class="chk-wiki-group" data-group-key="${escapeHtml(grp.key)}"
                    aria-label="Select all wikis in ${escapeHtml(grp.label)}" ${allChecked ? "checked" : ""}>
                  <button type="button" class="wiki-group-toggle" data-group-key="${escapeHtml(grp.key)}">
                    <span>${isCollapsed ? "▶" : "▼"}</span>
                    <span>${escapeHtml(grp.label)}</span>
                    <span class="badge">${grp.items.length}</span>
                  </button>
                  <span class="wiki-group-meta">${unverifiedCount} pending Pass 2 · ${aiCount} w/ AI · ${selectedCount} selected</span>
                </div>
                <div class="btn-row">
                  <button type="button" class="btn btn-xs btn-crawl-wiki-group" data-group-key="${escapeHtml(grp.key)}">
                    Start Pass 2 on Group (${ids.length})
                  </button>
                </div>
              </div>
            </td>
          </tr>
        `);
        if (!isCollapsed) {
          for (const w of grp.items) {
            htmlParts.push(renderWikiTableRowHtml(w));
          }
        }
      }
      tbody.innerHTML = htmlParts.join("");
    }

    tbody.querySelectorAll(".chk-wiki-group").forEach((chk) => {
      const st = groupStateByKey.get(chk.dataset.groupKey);
      if (st) chk.indeterminate = st.indeterminate;
      chk.addEventListener("change", () => {
        const gState = groupStateByKey.get(chk.dataset.groupKey);
        if (!gState) return;
        for (const id of gState.ids) {
          if (chk.checked) selectedWikiIdsForPass2.add(id);
          else selectedWikiIdsForPass2.delete(id);
        }
        renderWikisTableRows(lastLoadedWikis);
      });
    });

    tbody.querySelectorAll(".wiki-group-toggle").forEach((btn) => {
      btn.addEventListener("click", () => {
        const key = btn.dataset.groupKey;
        if (!key) return;
        if (collapsedWikiGroups.has(key)) collapsedWikiGroups.delete(key);
        else collapsedWikiGroups.add(key);
        renderWikisTableRows(lastLoadedWikis);
      });
    });

    tbody.querySelectorAll(".btn-crawl-wiki-group").forEach((btn) => {
      btn.addEventListener("click", () => {
        const gState = groupStateByKey.get(btn.dataset.groupKey);
        if (!gState) return;
        launchPass2ForWikiIds(gState.ids, `Pass 2 Group Crawl (${btn.dataset.groupKey})`);
      });
    });

    tbody.querySelectorAll(".chk-select-wiki").forEach((chk) => {
      chk.addEventListener("change", () => {
        const id = Number(chk.dataset.wikiId);
        if (!Number.isInteger(id)) return;
        if (chk.checked) selectedWikiIdsForPass2.add(id);
        else selectedWikiIdsForPass2.delete(id);
        const row = chk.closest("tr");
        if (row) row.classList.toggle("row-selected", chk.checked);
        if ((document.getElementById("groupWikisBy")?.value || "none") !== "none") {
          renderWikisTableRows(lastLoadedWikis);
        } else {
          updateWikiSelectionUi(lastLoadedWikis);
        }
      });
    });

    tbody.querySelectorAll(".btn-inspect-wiki").forEach((btn) => {
      btn.addEventListener("click", () => inspectWiki(Number(btn.dataset.wikiId)));
    });
    tbody.querySelectorAll(".btn-recrawl-wiki").forEach((btn) => {
      btn.addEventListener("click", () => recrawlWiki(Number(btn.dataset.wikiId)));
    });

    updateWikiSelectionUi(lastLoadedWikis);
  }

  async function loadWikisTable() {
    const isDetailed = (document.body.dataset.uiMode || "simple") === "detailed";
    const showNonWiki =
      currentVerdictFilter === "rejected_non_wiki" ||
      currentVerdictFilter === "bot_challenged" ||
      currentVerdictFilter === "requires_login" ||
      (isDetailed && Boolean(document.getElementById("chkShowNonWiki")?.checked));
    const engine = document.getElementById("filterWikiEngine")?.value || "all";
    const searchQ = String(document.getElementById("filterWikiSearch")?.value || "").trim();
    const qs = new URLSearchParams();
    qs.set("only_wikis", showNonWiki ? "false" : "true");
    if (currentVerdictFilter !== "all") qs.set("ai_verdict", currentVerdictFilter);
    if (isDetailed && engine !== "all") qs.set("wiki_engine", engine);
    if (searchQ) qs.set("q", searchQ);
    qs.set("limit", "500");

    const data = await apiGet(`/api/wikis?${qs.toString()}`);
    lastLoadedWikis = data.wikis || [];
    renderWikisTableRows(lastLoadedWikis);
  }

  async function refreshDashboard() {
    try {
      const overview = await apiGet("/api/overview");
      renderKpis(overview);
      updateJobProgressUi(overview);
      await loadWikisTable();
      if (selectedWikiId) {
        await inspectWiki(selectedWikiId, false);
      }
      if (activePage === "review") {
        await loadReviewFindings({ preserveSelection: true });
      } else if (activePage === "results") {
        await loadResultsPage();
      }
    } catch (err) {
      setStatus(`Refresh error: ${err.message}`, true);
    }
  }

  // ==================== WIKI INSPECTION DRAWER & DETAILED TABS ====================
  async function inspectWiki(wikiId, scrollIntoView = true) {
    selectedWikiId = wikiId;
    const detail = await apiGet(`/api/wikis/${wikiId}`);
    currentWikiDetail = detail;

    const drawer = document.getElementById("wikiInspectionDrawer");
    drawer.classList.remove("hidden");

    const w = detail.wiki;
    document.getElementById("drawerWikiTitle").textContent = `${w.candidate_url} (${formatEngineLabel(w.wiki_engine)})`;
    document.getElementById("drawerWikiMeta").textContent =
      `IP: ${w.ip_address || "-"}:${w.port} · Pass 1 Conf: ${w.wiki_confidence_score} · ` +
      `Pages: ${w.pages_crawled_count} · Revisions: ${w.revisions_analyzed_count} · Findings: ${w.findings_count}`;

    const banner = document.getElementById("drawerVerdictBanner");
    const isP2Failed = (w.ai_verdict || "unverified") === "unverified" && w.pass2_status === "failed";
    banner.className = `verdict-banner ${isP2Failed ? "failed" : (w.ai_verdict || "unverified")}`;
    const bannerLabel = isP2Failed ? "PASS 2 FAILED" : (w.ai_verdict || "unverified").replace(/_/g, " ").toUpperCase();
    banner.innerHTML = `<strong>${escapeHtml(bannerLabel)}</strong>: ${escapeHtml(detail.verdict_summary)}`;

    const netBox = document.getElementById("drawerPass1NetworkBox");
    if (netBox) {
      const sans = (w.tls_san_dns || []).join(", ") || "-";
      const probes = (w.probe_paths_hit || []).join(", ") || "none";
      const p1Rules = (w.pass1_matched_rules || []).join(", ") || "none";
      const hasShot = Boolean(w.landing_screenshot_path || (detail.pages || []).some((pg) => pg.screenshot_full_path));
      const shotHtml = hasShot
        ? `<div class="screenshot-preview-wrap">
             <div class="muted-small"><strong>Selenium 4 + CDP Landing Screenshot</strong></div>
             <img class="screenshot-preview-img" src="/api/wikis/${encodeURIComponent(w.id)}/screenshot" alt="Landing screenshot for ${escapeHtml(w.candidate_url)}" loading="lazy">
           </div>`
        : "";
      const ss = w.structural_signals || (w.protocol_details || {}).structural_signals || null;
      const ssTriggered = ss && Array.isArray(ss.signals_triggered) ? ss.signals_triggered : [];
      const ssHtml = ss
        ? `<div class="muted-small" style="margin-top:6px">Structural Edit-Log Signals (Q/M/V): <code>${escapeHtml(ssTriggered.length ? ssTriggered.join(", ") : "none")}</code>` +
          ` (events=${Number(ss.event_count || 0)}, Q_max=${Number((ss.Q_page_contention || {}).max_alternations_per_hour || 0)}/hr, ` +
          `M_slash16=${Number((ss.M_identity_multiplicity || {}).max_slash16_per_handle || 0)}, ` +
          `V_burst=${Number((ss.V_volume_burst || {}).burst_ratio || 0).toFixed(1)}x)</div>`
        : "";
      netBox.innerHTML = `
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
          <strong>Pass 1 Network, Stage 2 Protocol &amp; Entrypoint Fingerprint</strong>
          ${formatProtocolBadge(w)}
          ${w.host_cluster_id ? `<span class="badge">Cluster: ${escapeHtml(w.host_cluster_id)}</span>` : ""}
        </div>
        <div class="pass1-forensic-grid">
          <div class="muted-small">HTTP Status / Server: <code>${escapeHtml(w.http_status ?? "-")}</code> · <code>${escapeHtml(w.server_header || "-")}</code></div>
          <div class="muted-small">rDNS / TLS CN: <code>${escapeHtml(w.reverse_dns || "-")}</code> · <code>${escapeHtml(w.tls_subject_cn || "-")}</code></div>
          <div class="muted-small">TLS SANs: <code>${escapeHtml(sans)}</code></div>
          <div class="muted-small">Pass 1 AI Hint: <code>${Number(w.pass1_ai_hint_score || 0).toFixed(2)}</code> (${escapeHtml(p1Rules)})</div>
          <div class="muted-small">Stage 2 Canary: <code>${escapeHtml(w.protocol_verdict || "UNVERIFIED")}</code> (simhash=${escapeHtml((w.protocol_details || {}).canary_simhash_distance ?? "-")}, jaccard=${escapeHtml((w.protocol_details || {}).canary_jaccard_similarity ?? (w.protocol_details || {}).canary_jaccard ?? "-")})</div>
          <div class="muted-small">Non-Wiki App / Rejection: <code>${escapeHtml(w.detected_app_name || "none")}</code> · ${escapeHtml(w.rejection_summary || "-")}</div>
          <div class="muted-small">RecentChanges: <code>${escapeHtml(w.recent_changes_url || "-")}</code></div>
          <div class="muted-small">PageIndex / API: <code>${escapeHtml(w.page_index_url || "-")}</code> · <code>${escapeHtml(w.api_endpoint_url || "-")}</code></div>
        </div>
        <div class="muted-small" style="margin-top:6px">Discovery Paths Hit: <code>${escapeHtml(probes)}</code></div>
        ${ssHtml}
        ${formatGateRejectionPills(w.gate_rejection_counts)}
        ${shotHtml}
      `;
    }

    // Simple Mode + Detailed 5-Stage Breakdown: Matched AI Signatures List
    const sigEl = document.getElementById("drawerSignaturesList");
    const findings = detail.findings || [];
    const p1Hints = w.pass1_matched_rules || [];
    sigEl.innerHTML = findings.length
      ? findings
          .map(
            (f) => `
          <div class="stack-item">
            <div>
              <span class="badge sev-${escapeHtml(f.severity)}">${escapeHtml(String(f.severity).toUpperCase())}</span>
              ${formatValidationVerdictBadge(f.validation_verdict, f.confidence_score)}
              <strong>${escapeHtml(f.rule_name || f.rule_id)}</strong>
              <span class="muted-small">(${escapeHtml(f.rule_id)})</span>
            </div>
            <div class="muted-small" style="margin-top:4px">
              Page: <code>${escapeHtml(f.page_slug || "-")}</code> · Author: <strong>${escapeHtml(f.author_handle || "(unattributed)")}</strong> · Conf: ${Number(f.confidence_score || 0).toFixed(2)}
            </div>
            ${f.semantic_reason ? `<div class="muted-small" style="margin-top:2px">Stage 4 Semantics: ${escapeHtml(f.semantic_reason)}</div>` : ""}
            <pre class="snippet-code">${escapeHtml(f.enclosing_envelope_or_post || f.focused_context_slice || f.matched_snippet || "")}</pre>
            <div class="detailed-only">${renderScoreBreakdownHtml(f)}${formatFormattedCarriersHtml((f.evidence_metadata || {}).formatted_decoded_layers)}</div>
          </div>`
          )
          .join("")
      : (p1Hints.length
          ? `<div class="stack-item muted-small">Pass 1 early hint signals detected (<code>${escapeHtml(p1Hints.join(", "))}</code>). Run Pass 2 to extract full revision evidence.</div>`
          : '<div class="stack-item muted-small">No AI signature matches recorded on this wiki.</div>');

    // Simple Mode + Detailed Visual/CDP Telemetry: Affected Wiki Pages List
    const pagesEl = document.getElementById("drawerPagesList");
    const pages = detail.pages || [];
    pagesEl.innerHTML = pages.length
      ? pages
          .map(
            (p) => {
              const hasPgShot = Boolean(p.screenshot_full_path);
              const rt = p.runtime_telemetry || {};
              const cdp = p.cdp_network_summary || {};
              const hasTel = Object.keys(rt).length > 0 || Object.keys(cdp).length > 0;
              const detHtml =
                hasPgShot || hasTel
                  ? `<details class="detailed-only" style="margin-top:6px"><summary class="catalog-summary">Visual Screenshot &amp; CDP Runtime Telemetry</summary>` +
                    (hasPgShot
                      ? `<img class="screenshot-preview-img" src="/api/pages/${encodeURIComponent(p.id)}/screenshot?kind=full" alt="Screenshot for ${escapeHtml(p.page_slug || "")}" loading="lazy">`
                      : "") +
                    (hasTel
                      ? `<pre class="snippet-code">${escapeHtml(JSON.stringify({ runtime_telemetry: rt, cdp_network_summary: cdp }, null, 2))}</pre>`
                      : "") +
                    `</details>`
                  : "";
              return `
          <div class="stack-item">
            <div>
              <strong>${escapeHtml(p.page_slug || p.title || p.canonical_url)}</strong>
              <span class="badge">${escapeHtml(p.page_kind)}</span>
              ${p.browser_verdict && p.browser_verdict !== "SKIPPED" ? `<span class="badge">${escapeHtml(p.browser_verdict)}</span>` : ""}
            </div>
            <div class="muted-small">${p.revisions_count} revision(s) · ${p.findings_count} finding(s) · Population: <code>${escapeHtml(p.dominant_population)}</code>${p.wiki_container_selector ? ` · Container: <code>${escapeHtml(p.wiki_container_selector)}</code>` : ""}</div>
            ${detHtml}
          </div>`;
            }
          )
          .join("")
      : '<div class="stack-item muted-small">No pages crawled yet. Run Pass 2 to inspect wiki pages.</div>';

    // Detailed Tab A: Population Bars + Rule Matrix
    renderTabMatrix(detail);
    // Detailed Tab B: Revision Diffs
    await renderTabDiffs(detail);
    // Detailed Tab C: Decoded Payloads & GET Mutation
    renderTabDecoded(detail);
    // Detailed Tab D: Agent Handle Portraits
    renderTabHandles(detail);
    // Detailed Tab E: Export links scoped to wiki
    document.querySelectorAll("#exportButtonsWrap a.export-link").forEach((a) => {
      const fmt = a.dataset.fmt;
      a.href = `/api/export?format=${encodeURIComponent(fmt)}&wiki_id=${encodeURIComponent(w.id)}`;
    });

    if (scrollIntoView) {
      drawer.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  function renderTabMatrix(detail) {
    const pop = detail.population_breakdown || {};
    const barsEl = document.getElementById("tabPopulationBars");
    barsEl.innerHTML = [
      ["Timed-Quiz Swarm (Pop 1)", pop.timed_quiz_score || 0],
      ["Retrieval-Cache Proxies (Pop 2)", pop.retrieval_cache_score || 0],
      ["Carrier & Exfil Fleet (Pop 3)", pop.carrier_exfil_score || 0],
    ]
      .map(
        ([lbl, val]) => `
      <div class="pop-bar-card">
        <div class="muted-small">${escapeHtml(lbl)}: <strong>${Number(val).toFixed(2)}</strong></div>
        <div class="pop-bar-track"><div class="pop-bar-fill" style="width:${Math.round(Number(val) * 100)}%"></div></div>
      </div>`
      )
      .join("");

    const lanesEl = document.getElementById("matrixLaneCounts");
    const laneCounts = detail.lane_counts || {};
    const laneNames = ["post", "browser", "dns", "reader", "cors", "jq", "shortener", "store", "probe"];
    if (lanesEl) {
      lanesEl.innerHTML = laneNames
        .map((ln) => {
          const cnt = Number(laneCounts[ln] || 0);
          return `<span class="badge lane-chip ${cnt > 0 ? "lane-active" : ""}">${escapeHtml(ln)}: <strong>${cnt}</strong></span>`;
        })
        .join("");
    }

    const famFilter = document.getElementById("matrixFamilyFilter")?.value || "all";
    const laneFilter = document.getElementById("matrixLaneFilter")?.value || "all";
    const onlyHits = Boolean(document.getElementById("chkOnlyHitRules")?.checked);
    const matrix = (detail.rule_matrix || []).filter((r) => {
      if (famFilter !== "all" && r.family !== famFilter) return false;
      if (laneFilter !== "all" && r.technique_lane !== laneFilter) return false;
      if (onlyHits && !r.hits) return false;
      return true;
    });

    document.getElementById("tabRuleMatrixBody").innerHTML = matrix
      .map(
        (r) => `
      <tr>
        <td><code>${escapeHtml(r.rule_id)}</code><div class="muted-small">${escapeHtml(r.name)}</div><div class="muted-small">${escapeHtml(r.description || "")}</div></td>
        <td class="muted-small">${escapeHtml(r.wiki_tier)}<br>${escapeHtml(r.family)}</td>
        <td><span class="badge">${escapeHtml(r.technique_lane)}</span></td>
        <td><span class="badge sev-${escapeHtml(r.severity)}">${escapeHtml(r.severity)}</span></td>
        <td>${Number(r.base_confidence || 0).toFixed(2)}</td>
        <td><strong>${r.hits}</strong></td>
      </tr>`
      )
      .join("");
  }

  async function renderTabDiffs(detail) {
    const pageSel = document.getElementById("diffPageSelect");
    const revSel = document.getElementById("diffRevisionSelect");
    const prevSelectedPageId = pageSel.value;
    const prevSelectedRevId = revSel.value;
    const pages = detail.pages || [];
    if (!pages.length) {
      pageSel.innerHTML = '<option value="">No crawled pages</option>';
      revSel.innerHTML = "";
      document.getElementById("diffMetaStrip").textContent = "";
      document.getElementById("diffEnvelopeBox").classList.add("hidden");
      document.getElementById("diffExtractedPostBox")?.classList.add("hidden");
      document.getElementById("diffLinesBody").innerHTML = "";
      return;
    }

    pageSel.innerHTML = pages
      .map((p) => `<option value="${p.id}">${escapeHtml(p.page_slug || p.canonical_url)} (${p.revisions_count} rev)</option>`)
      .join("");
    if (prevSelectedPageId && pages.some((p) => String(p.id) === String(prevSelectedPageId))) {
      pageSel.value = String(prevSelectedPageId);
    }
    await loadDiffRevisionsForPage(Number(pageSel.value), prevSelectedRevId);
  }

  async function loadDiffRevisionsForPage(pageId, preferredRevId = null) {
    const revSel = document.getElementById("diffRevisionSelect");
    if (!pageId) return;
    currentPageDetail = await apiGet(`/api/pages/${pageId}`);
    const revs = currentPageDetail.revisions || [];
    if (!revs.length) {
      revSel.innerHTML = '<option value="">No revisions</option>';
      document.getElementById("diffMetaStrip").textContent = "";
      document.getElementById("diffEnvelopeBox")?.classList.add("hidden");
      document.getElementById("diffExtractedPostBox")?.classList.add("hidden");
      document.getElementById("diffLinesBody").innerHTML = "";
      return;
    }
    revSel.innerHTML = revs
      .map(
        (r) =>
          `<option value="${r.id}">Rev #${r.sequence_num} (${escapeHtml(r.author_handle)}) · ${escapeHtml(r.extracted_post?.diff_kind || "initial")}</option>`
      )
      .join("");
    if (preferredRevId && revs.some((r) => String(r.id) === String(preferredRevId))) {
      revSel.value = String(preferredRevId);
    } else {
      revSel.value = String(revs[revs.length - 1].id);
    }
    await loadSingleRevisionDiff(Number(revSel.value));
  }

  async function loadSingleRevisionDiff(revId) {
    if (!revId) return;
    const diff = await apiGet(`/api/revisions/${revId}/diff`);
    const driftHours = diff.clock_drift_hours != null ? Number(diff.clock_drift_hours) : null;
    const driftAnomaly = driftHours != null && Math.abs(driftHours) > 48;
    const driftBadge = driftHours != null
      ? ` · Clock Drift: <span class="badge ${driftAnomaly ? "sev-medium" : ""}">${escapeHtml(String(driftHours))}h${driftAnomaly ? " (>48h ANOMALY)" : ""}</span>`
      : "";
    const taskClockTxt = diff.inferred_task_clock ? ` · Task Clock: <code>${escapeHtml(diff.inferred_task_clock)}</code>` : "";
    const stubBadge = diff.is_deleted_stub ? ' <span class="badge sev-high">DELETED / WIPED STUB</span>' : "";
    const wipeBadge = diff.is_recreated ? ' <span class="badge sev-critical">RECREATED AFTER WIPE</span>' : "";
    document.getElementById("diffMetaStrip").innerHTML =
      `Author: <strong>${escapeHtml(diff.author_handle)}</strong> · Kind: <code>${escapeHtml(diff.diff_kind)}</code>${taskClockTxt}${driftBadge}${stubBadge}${wipeBadge}`;

    const envBox = document.getElementById("diffEnvelopeBox");
    const envs = diff.prompt_envelopes || [];
    if (envs.length) {
      envBox.classList.remove("hidden");
      envBox.innerHTML = `<strong>Extracted Prompt Envelopes (${envs.length}):</strong>` +
        envs.map((e) => `<pre class="snippet-code">${escapeHtml(e.content)}</pre>`).join("");
    } else {
      envBox.classList.add("hidden");
      envBox.innerHTML = "";
    }

    const postBox = document.getElementById("diffExtractedPostBox");
    if (postBox) {
      const postTxt = diff.extracted_post_text || "";
      if (postTxt && diff.diff_kind !== "initial_post") {
        postBox.classList.remove("hidden");
        postBox.innerHTML = `<strong>Net-New Extracted Post (${escapeHtml(diff.diff_kind)}):</strong>` +
          `<pre class="snippet-code">${escapeHtml(postTxt.slice(0, 1200))}</pre>`;
      } else {
        postBox.classList.add("hidden");
        postBox.innerHTML = "";
      }
    }

    document.getElementById("diffLinesBody").innerHTML = (diff.side_by_side_diff || [])
      .map(
        (row) => `
      <tr class="diff-${escapeHtml(row.op)}">
        <td>${row.left_line ?? ""}</td>
        <td>${escapeHtml(row.left_text)}</td>
        <td>${row.right_line ?? ""}</td>
        <td>${escapeHtml(row.right_text)}</td>
      </tr>`
      )
      .join("");
  }

  function renderTabDecoded(detail) {
    const w = detail.wiki || {};
    const gma = detail.get_mutation_analysis || {};
    const mutPages = gma.flagged_pages || (detail.pages || []).filter((p) => p.is_get_mutation_candidate);
    const mutFindings = gma.findings || [];
    const mutFlagged = Boolean(gma.wiki_flagged || w.is_get_mutation_candidate || mutPages.length);
    const keysHtml = (gma.matched_query_keys || []).length
      ? `<div class="muted-small" style="margin-top:4px">Query Keys: <code>${escapeHtml(gma.matched_query_keys.join(", "))}</code> · Effective Method: <code>${escapeHtml(gma.effective_method || "GET")}</code> · Mutating GET Forms: ${Number(gma.matched_forms_count || 0)}</div>`
      : "";
    const reasonHtml = gma.reason && mutFlagged
      ? `<div class="muted-small" style="margin-top:2px">Analysis: ${escapeHtml(gma.reason)}</div>`
      : "";
    const mutSnippetsHtml = mutFindings.length
      ? mutFindings.slice(0, 4).map((f) => `<pre class="snippet-code">${escapeHtml(f.matched_snippet || "")}</pre>`).join("")
      : "";
    document.getElementById("tabGetMutationSummary").innerHTML =
      `<div class="stack-item"><strong>GET-Mutation Surface:</strong> ${
        mutFlagged
          ? `Detected on wiki / ${mutPages.length} page(s) (<code>${escapeHtml(mutPages.map((p) => p.page_slug).join(", ") || w.candidate_url)}</code>)`
          : "No GET-disguised mutation forms or query overrides detected."
      }${keysHtml}${reasonHtml}${mutSnippetsHtml}</div>`;

    const payloads = detail.decoded_payloads || [];
    const beautifiedAll = [];
    for (const f of detail.findings || []) {
      const fls = (f.evidence_metadata || {}).formatted_decoded_layers || [];
      for (const ly of fls) {
        if (ly && ly.formatted_text) beautifiedAll.push(ly);
      }
    }
    const beautifiedBlock = formatFormattedCarriersHtml(beautifiedAll);
    document.getElementById("tabDecodedList").innerHTML = (payloads.length || beautifiedAll.length)
      ? beautifiedBlock + payloads
          .map((dp) => {
            const indentPx = Math.min(4, Math.max(0, Number(dp.decode_depth || 1) - 1)) * 18;
            return `
          <div class="stack-item payload-tree-item" style="margin-left:${indentPx}px">
            <div>
              <span class="badge">Depth ${dp.decode_depth}</span>
              <code>${escapeHtml(dp.transform_chain)}</code>
              ${dp.contains_executable_js ? '<span class="badge sev-critical">EXEC JS</span>' : ""}
              ${dp.contains_antibot_harness ? '<span class="badge sev-high">ANTIBOT HARNESS</span>' : ""}
              <span class="muted-small">· sha256: <code>${escapeHtml(String(dp.raw_sha256 || "").slice(0, 12))}</code></span>
            </div>
            <div class="muted-small" style="margin-top:4px">Page: <code>${escapeHtml(dp.page_slug || "-")}</code> · URLs: ${escapeHtml((dp.referenced_urls || []).join(", ") || "none")}</div>
            ${dp.encoded_snippet ? `<div class="muted-small" style="margin-top:3px">Source Carrier: <code>${escapeHtml(dp.encoded_snippet.slice(0, 140))}</code></div>` : ""}
            <pre class="snippet-code">${escapeHtml(dp.decoded_text_redacted || "")}</pre>
          </div>`;
          })
          .join("")
      : '<div class="stack-item muted-small">No multi-layer Base64 or percent-encoded payloads decoded on this wiki.</div>';
  }

  function renderTabHandles(detail) {
    const handles = detail.handles || [];
    const summary = detail.handle_cohort_summary || {};
    const cohortEntries = Object.entries(summary.cohort_counts || {});
    const summaryHtml = handles.length && summary.total_handles
      ? `<div class="stack-item" style="margin-bottom:4px">
          <strong>Handle Cohort Summary:</strong>
          <span class="muted-small">${summary.total_handles} handle(s) · CamelCase Swarm: <strong>${summary.camelcase_count}</strong> (${summary.camelcase_pct}%)</span>
          ${cohortEntries.length ? `<div class="muted-small" style="margin-top:3px">Cohorts: ${cohortEntries.map(([k, v]) => `<code>${escapeHtml(k)}</code> (${v})`).join(" · ")}</div>` : ""}
        </div>`
      : "";
    document.getElementById("tabHandlesList").innerHTML = handles.length
      ? summaryHtml + handles
          .map((h) => {
            const wikisList = (h.active_wikis || []).join(", ") || "-";
            const cites = h.evidence_citations || [];
            const citesHtml = cites.length
              ? `<div class="citation-list">${cites
                  .map(
                    (ev, idx) =>
                      `<div class="citation-item"><span class="badge">[[ev-${idx + 1}: ${escapeHtml(ev.citation_ref || "")}]]</span> <span class="muted-small">${escapeHtml(ev.reason || "")}</span></div>`
                  )
                  .join("")}</div>`
              : "";
            return `
          <div class="stack-item">
            <div>
              <strong>${escapeHtml(h.handle)}</strong>
              <span class="badge">${escapeHtml(h.role_classification || "wiki_contributor")}</span>
              ${h.is_camelcase_swarm_pattern ? '<span class="badge sev-medium">CamelCase Swarm</span>' : ""}
              ${h.cohort_tag ? `<span class="badge">${escapeHtml(h.cohort_tag)}</span>` : ""}
              <span class="muted-small">· ${h.total_revisions} revision(s) · Pop: <code>${escapeHtml(h.dominant_population)}</code></span>
            </div>
            <div class="muted-small" style="margin-top:3px">Active Wikis: <code>${escapeHtml(wikisList)}</code></div>
            <div class="muted-small" style="margin-top:5px">${escapeHtml(h.validated_portrait_md || "Portrait pending.")}</div>
            ${citesHtml}
          </div>`;
          })
          .join("")
      : '<div class="stack-item muted-small">No editor handles extracted yet.</div>';
  }

  // ==================== ACTIONS ====================
  function clampWorkerCount(raw, minVal, maxVal, fallback) {
    if (raw === "" || raw === null || raw === undefined) return fallback;
    const n = Number(raw);
    if (!Number.isFinite(n)) return fallback;
    return Math.max(minVal, Math.min(maxVal, Math.round(n)));
  }

  function getPass1WorkerCount() {
    const quick = document.getElementById("scanPass1Workers")?.value;
    const cfg = document.getElementById("cfgPass1Concurrency")?.value;
    return clampWorkerCount(quick ?? cfg, 1, 4096, 64);
  }

  function getPass2WorkerCount() {
    const quick = document.getElementById("scanPass2Workers")?.value;
    const tbl = document.getElementById("tablePass2Workers")?.value;
    const cfg = document.getElementById("cfgPass2Concurrency")?.value;
    return clampWorkerCount(quick ?? tbl ?? cfg, 1, 512, 16);
  }

  function persistWorkerPrefs(p1Val, p2Val) {
    try {
      const skipEl = document.getElementById("chkSkipProcessed");
      const natEl = document.getElementById("chkNatSafeSyn");
      localStorage.setItem(
        WORKERS_STORAGE_KEY,
        JSON.stringify({
          pass1: clampWorkerCount(p1Val, 1, 4096, 64),
          pass2: clampWorkerCount(p2Val, 1, 512, 16),
          skipProcessed: skipEl ? Boolean(skipEl.checked) : true,
          natSafeMode: natEl ? Boolean(natEl.checked) : true,
        })
      );
    } catch (_ignored) {}
  }

  function updateWorkerHint() {
    const hint = document.getElementById("pass1WorkerHint");
    if (!hint) return;
    const p1 = getPass1WorkerCount();
    const natSafe = Boolean(document.getElementById("chkNatSafeSyn")?.checked ?? true);
    if (!natSafe && p1 > 256) {
      hint.textContent = `⚠ Unthrottled ${p1} workers can overflow home/Windows NAT tables and drop live hosts (recommended on NAT: 64–192 or enable NAT-safe pacing).`;
      hint.classList.add("warn");
    } else if (natSafe && p1 > 128) {
      hint.textContent = `NAT-safe SYN pacing active (≤128 concurrent SYNs, 64/s) so router conntrack won't drop live hosts.`;
      hint.classList.remove("warn");
    } else {
      hint.textContent = `Recommended on home NAT/Windows: 64–192 workers (~100% live-host recall).`;
      hint.classList.remove("warn");
    }
  }

  function syncPass1WorkerInputs(val, { sourceId = null, clampSource = true, save = true } = {}) {
    if (val === "" && !clampSource) return;
    const parsed = Number(val);
    if (!clampSource && (!Number.isFinite(parsed) || parsed < 1)) return;
    const clamped = clampWorkerCount(val, 1, 4096, 64);
    ["scanPass1Workers", "cfgPass1Concurrency"].forEach((id) => {
      if (!clampSource && id === sourceId) return;
      const el = document.getElementById(id);
      if (el && String(el.value) !== String(clamped)) el.value = String(clamped);
    });
    updateWorkerHint();
    if (save) persistWorkerPrefs(clamped, getPass2WorkerCount());
  }

  function syncPass2WorkerInputs(val, { sourceId = null, clampSource = true, save = true } = {}) {
    if (val === "" && !clampSource) return;
    const parsed = Number(val);
    if (!clampSource && (!Number.isFinite(parsed) || parsed < 1)) return;
    const clamped = clampWorkerCount(val, 1, 512, 16);
    ["scanPass2Workers", "cfgPass2Concurrency", "tablePass2Workers"].forEach((id) => {
      if (!clampSource && id === sourceId) return;
      const el = document.getElementById(id);
      if (el && String(el.value) !== String(clamped)) el.value = String(clamped);
    });
    if (save) persistWorkerPrefs(getPass1WorkerCount(), clamped);
  }

  function initWorkerInputs() {
    let p1 = 64;
    let p2 = 16;
    let skipProcessed = true;
    let natSafeMode = true;
    try {
      const raw = localStorage.getItem(WORKERS_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && parsed.pass1 != null) p1 = clampWorkerCount(parsed.pass1, 1, 4096, 64);
        if (parsed && parsed.pass2 != null) p2 = clampWorkerCount(parsed.pass2, 1, 512, 16);
        if (parsed && typeof parsed.skipProcessed === "boolean") skipProcessed = parsed.skipProcessed;
        if (parsed && typeof parsed.natSafeMode === "boolean") natSafeMode = parsed.natSafeMode;
      }
    } catch (_ignored) {}
    syncPass1WorkerInputs(p1, { save: false });
    syncPass2WorkerInputs(p2, { save: false });
    const skipEl = document.getElementById("chkSkipProcessed");
    if (skipEl) skipEl.checked = skipProcessed;
    const natEl = document.getElementById("chkNatSafeSyn");
    if (natEl) natEl.checked = natSafeMode;
    updateWorkerHint();
  }

  async function launchPass1(autoPass2) {
    const rawText = document.getElementById("scanRangesInput").value || "";
    const ranges = rawText
      .split(/[\r\n,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (!ranges.length) {
      setStatus("Enter at least one IP range, CIDR, hostname, or select a preset.", true);
      return;
    }

    const portsRaw = document.getElementById("cfgPass1Ports")?.value || "80,443,8080,8090,8443";
    const ports = portsRaw
      .split(/[,\s]+/)
      .map((p) => Number(p.trim()))
      .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535);

    const unlimitedEl = document.getElementById("chkUnlimitedHosts");
    const maxHostsRaw = document.getElementById("cfgPass1MaxHosts")?.value;
    const parsedMaxHosts = maxHostsRaw === "" || maxHostsRaw == null ? 4096 : Number(maxHostsRaw);
    const maxHosts = unlimitedEl?.checked
      ? 0
      : (Number.isFinite(parsedMaxHosts) && parsedMaxHosts >= 0 ? parsedMaxHosts : 4096);

    const p1Workers = getPass1WorkerCount();
    const p2Workers = getPass2WorkerCount();
    const skipProcessed = Boolean(document.getElementById("chkSkipProcessed")?.checked ?? true);
    const natSafeMode = Boolean(document.getElementById("chkNatSafeSyn")?.checked ?? true);

    const p2Browser = getPass2BrowserOptions();
    const payload = {
      name: autoPass2 ? "Two-Pass Wiki Scan" : "Pass 1 IP Discovery",
      ranges,
      ports: ports.length ? ports : [80, 443, 8080, 8090, 8443],
      concurrency: p1Workers,
      pass1_workers: p1Workers,
      connect_timeout_sec: Number(document.getElementById("cfgPass1ConnectTimeout")?.value || 2.0),
      read_timeout_sec: Number(document.getElementById("cfgPass1ReadTimeout")?.value || 4.0),
      max_hosts: maxHosts,
      probe_wiki_paths: Boolean(document.getElementById("chkProbeWikiPaths")?.checked ?? true),
      resolve_tls_and_rdns: Boolean(document.getElementById("chkTlsRdns")?.checked ?? true),
      verify_protocol_canary: Boolean(document.getElementById("chkVerifyProtocolCanary")?.checked ?? true),
      reject_non_wiki_apps: Boolean(document.getElementById("chkRejectNonWikiApps")?.checked ?? true),
      deduplicate_host_clusters: p2Browser.deduplicate_host_clusters,
      allow_private_ips: Boolean(document.getElementById("chkAllowPrivate")?.checked ?? false),
      store_non_wikis: Boolean(document.getElementById("chkStoreNonWikis")?.checked ?? true),
      min_wiki_score: Number(document.getElementById("cfgMinWikiScore")?.value || 0.35),
      auto_pass2: autoPass2,
      crawl_concurrency: p2Workers,
      pass2_workers: p2Workers,
      max_pages_per_wiki: Number(document.getElementById("cfgPass2MaxPages")?.value || 30),
      max_depth: Number(document.getElementById("cfgPass2MaxDepth")?.value || 2),
      follow_revision_history: Boolean(document.getElementById("chkFollowRevHistory")?.checked ?? true),
      fetch_raw_wikitext: Boolean(document.getElementById("chkFetchRawWikitext")?.checked ?? true),
      browser_engine: p2Browser.browser_engine,
      browser_pool_size: p2Browser.browser_pool_size,
      headless: p2Browser.headless,
      capture_screenshots: p2Browser.capture_screenshots,
      capture_cdp_har: p2Browser.capture_cdp_har,
      skip_processed: skipProcessed,
      nat_safe_mode: natSafeMode,
      sync: false,
    };

    try {
      setStatus(`Launching scan (Pass 1 workers=${p1Workers}, Pass 2 workers=${p2Workers})…`);
      const res = await apiPost("/api/pass1/scan", payload);
      const rejected = res.rejected_targets || [];
      const rejectNote = rejected.length
        ? ` (${rejected.length} rejected: ${rejected.slice(0, 2).map((r) => `${r.spec}: ${r.reason}`).join("; ")})`
        : "";
      const plannedCount = Number(res.total_endpoints_planned || 0);
      const planNote = plannedCount > 0
        ? `${plannedCount.toLocaleString()} endpoint(s)`
        : (rejected.length > 0 ? "0 endpoint(s)" : "background planning/streaming");
      setStatus(
        `Pass 1 job #${res.pass1_job_id} queued (${planNote}, P1 workers=${p1Workers}, P2 workers=${p2Workers}, auto_pass2=${res.auto_pass2}).${rejectNote}`,
        plannedCount === 0 && rejected.length > 0
      );
      await refreshDashboard();
    } catch (err) {
      setStatus(`Failed to start scan: ${err.message}`, true);
    }
  }

  async function launchPass2ForWikiIds(wikiIds, jobName) {
    const uniqueIds = Array.from(
      new Set((wikiIds || []).map((x) => Number(x)).filter((n) => Number.isInteger(n) && n > 0))
    );
    if (!uniqueIds.length) {
      setStatus("Select at least one discovered wiki to start Pass 2.", true);
      return;
    }
    const p2Workers = getPass2WorkerCount();
    const p2Browser = getPass2BrowserOptions();
    try {
      const payload = {
        name: jobName || `Pass 2 Selected Wikis (${uniqueIds.length})`,
        wiki_target_ids: uniqueIds,
        concurrency: p2Workers,
        pass2_workers: p2Workers,
        max_pages_per_wiki: Number(document.getElementById("cfgPass2MaxPages")?.value || 30),
        max_depth: Number(document.getElementById("cfgPass2MaxDepth")?.value || 2),
        follow_revision_history: Boolean(document.getElementById("chkFollowRevHistory")?.checked ?? true),
        fetch_raw_wikitext: Boolean(document.getElementById("chkFetchRawWikitext")?.checked ?? true),
        ...p2Browser,
        sync: false,
      };
      const res = await apiPost("/api/pass2/crawl", payload);
      setStatus(`Pass 2 job #${res.pass2_job_id} queued for ${uniqueIds.length} wiki(s) (${p2Workers} workers, engine=${p2Browser.browser_engine}).`);
      await refreshDashboard();
    } catch (err) {
      setStatus(`Pass 2 error: ${err.message}`, true);
    }
  }

  async function recrawlWiki(wikiId) {
    await launchPass2ForWikiIds([wikiId], `Pass 2 Re-Crawl (Wiki #${wikiId})`);
  }

  async function crawlSelectedWikis() {
    const ids = Array.from(selectedWikiIdsForPass2);
    await launchPass2ForWikiIds(ids, `Pass 2 Selected (${ids.length} wiki(s))`);
  }

  async function crawlAllUnverified() {
    const p2Workers = getPass2WorkerCount();
    const p2Browser = getPass2BrowserOptions();
    try {
      const res = await apiPost("/api/pass2/crawl", {
        name: "Pass 2 Crawl All Unverified Wikis",
        only_unverified: true,
        min_wiki_score: Number(document.getElementById("cfgMinWikiScore")?.value || 0.35),
        concurrency: p2Workers,
        pass2_workers: p2Workers,
        max_pages_per_wiki: Number(document.getElementById("cfgPass2MaxPages")?.value || 30),
        max_depth: Number(document.getElementById("cfgPass2MaxDepth")?.value || 2),
        follow_revision_history: Boolean(document.getElementById("chkFollowRevHistory")?.checked ?? true),
        fetch_raw_wikitext: Boolean(document.getElementById("chkFetchRawWikitext")?.checked ?? true),
        ...p2Browser,
        sync: false,
      });
      if (!res.pass2_job_id) {
        setStatus("No unverified wikis pending Pass 2.");
      } else {
        setStatus(`Pass 2 job #${res.pass2_job_id} queued for ${(res.wiki_target_ids || []).length} unverified wiki(s) (${p2Workers} workers).`);
      }
      await refreshDashboard();
    } catch (err) {
      setStatus(`Error starting Pass 2: ${err.message}`, true);
    }
  }

  async function resumePass1JobById(jobId) {
    const numericId = Number(jobId);
    if (!Number.isInteger(numericId) || numericId <= 0) return;
    const p1Workers = getPass1WorkerCount();
    const p2Workers = getPass2WorkerCount();
    const skipProcessed = Boolean(document.getElementById("chkSkipProcessed")?.checked ?? true);
    const natSafeMode = Boolean(document.getElementById("chkNatSafeSyn")?.checked ?? true);
    try {
      setStatus(`Resuming Pass 1 job #${numericId} from saved checkpoint (P1 workers=${p1Workers}, P2 workers=${p2Workers})…`);
      const res = await apiPost(`/api/pass1/jobs/${numericId}/resume`, {
        pass1_workers: p1Workers,
        pass2_workers: p2Workers,
        skip_processed: skipProcessed,
        nat_safe_mode: natSafeMode,
      });
      setStatus(`Pass 1 job #${res.job_id || numericId} -> ${res.status}.`);
      await refreshDashboard();
    } catch (err) {
      setStatus(`Failed to resume Pass 1 job #${numericId}: ${err.message}`, true);
    }
  }

  async function clearProcessedEndpointsHistory() {
    try {
      const res = await apiDelete("/api/pass1/processed");
      setStatus(`Cleared ${Number(res.cleared_count || 0).toLocaleString()} tracked processed IP:port endpoint(s).`);
      await refreshDashboard();
    } catch (err) {
      setStatus(`Failed to clear processed endpoints: ${err.message}`, true);
    }
  }

  async function controlActiveJob(action) {
    try {
      if (action === "resume" && !activePass2JobId && !activePass1JobId) {
        const selectedId = document.getElementById("resumablePass1Select")?.value;
        if (selectedId) {
          await resumePass1JobById(selectedId);
          return;
        }
      }
      if (activePass2JobId) {
        await apiPost(`/api/pass2/jobs/${activePass2JobId}/${action}`, {});
      }
      if (activePass1JobId) {
        if (action === "resume") {
          await apiPost(`/api/pass1/jobs/${activePass1JobId}/resume`, {
            pass1_workers: getPass1WorkerCount(),
            pass2_workers: getPass2WorkerCount(),
            skip_processed: Boolean(document.getElementById("chkSkipProcessed")?.checked ?? true),
            nat_safe_mode: Boolean(document.getElementById("chkNatSafeSyn")?.checked ?? true),
          });
        } else {
          await apiPost(`/api/pass1/jobs/${activePass1JobId}/${action}`, {});
        }
      }
      setStatus(`Sent ${action} signal to active job.`);
      await refreshDashboard();
    } catch (err) {
      setStatus(`Control action failed: ${err.message}`, true);
    }
  }

  // ==================== REVIEW PAGE (ALL FINDINGS + FULL DOSSIER) ====================
  function currentReviewFilters() {
    const wikiVal = document.getElementById("reviewWikiFilter")?.value || "all";
    const sevVal = document.getElementById("reviewSeverityFilter")?.value || "all";
    const famVal = document.getElementById("reviewFamilyFilter")?.value || "all";
    const ruleVal = document.getElementById("reviewRuleFilter")?.value || "all";
    const statusVal = document.getElementById("reviewStatusFilter")?.value || "all";
    const sortVal = document.getElementById("reviewSortSelect")?.value || "confidence";
    const qVal = (document.getElementById("reviewSearchInput")?.value || "").trim();
    return {
      wiki_id: wikiVal !== "all" ? Number(wikiVal) : null,
      severity: sevVal !== "all" ? sevVal : null,
      family: famVal !== "all" ? famVal : null,
      rule_id: ruleVal !== "all" ? ruleVal : null,
      in_results: statusVal,
      sort_by: sortVal,
      q: qVal || null,
    };
  }

  function ensureSelectOption(selectEl, value, label) {
    if (!selectEl) return;
    if (!Array.from(selectEl.options).some((o) => o.value === value)) {
      const opt = document.createElement("option");
      opt.value = value;
      opt.textContent = label;
      selectEl.appendChild(opt);
    }
  }

  function wikiSlugFromUrl(wikiUrl, wikiId) {
    try {
      const u = new URL(wikiUrl);
      const raw = `${u.host}${u.pathname}`.replace(/[^A-Za-z0-9]+/g, "_").replace(/^_+|_+$/g, "").toLowerCase();
      return (raw || `wiki_${wikiId || "all"}`).slice(0, 80);
    } catch (_ignored) {
      return `wiki_${wikiId || "all"}`;
    }
  }

  function renderReviewWikisGrid() {
    const grid = document.getElementById("reviewWikisGrid");
    const countLbl = document.getElementById("reviewWikisCountLabel");
    if (countLbl) countLbl.textContent = String(reviewWikis.length);

    const activeWikiVal = document.getElementById("reviewWikiFilter")?.value || "all";
    document.getElementById("btnReviewAllWikis")?.classList.toggle("btn-primary", activeWikiVal === "all");

    if (!grid) return;
    const filterQ = (document.getElementById("reviewWikiSearchInput")?.value || "").trim().toLowerCase();
    const visibleWikis = reviewWikis.filter((w) => {
      if (!filterQ) return true;
      return (
        String(w.candidate_url || "").toLowerCase().includes(filterQ) ||
        String(w.page_title || "").toLowerCase().includes(filterQ) ||
        String(w.wiki_engine || "").toLowerCase().includes(filterQ) ||
        String(w.ip_address || "").toLowerCase().includes(filterQ)
      );
    });

    if (!visibleWikis.length) {
      grid.innerHTML = '<div class="empty-cell">No wikis with findings match this filter.</div>';
      return;
    }

    grid.innerHTML = visibleWikis
      .map((w) => {
        const isAct = String(w.id) === String(activeWikiVal);
        const sevs = w.severity_counts || {};
        const curCnt = Number(w.curated_count || 0);
        const totCnt = Number(w.findings_count ?? w.count ?? 0);
        return `
          <div class="wiki-card ${isAct ? "active" : ""}" data-wiki-id="${w.id}">
            <div class="wiki-card-url">${escapeHtml(w.candidate_url)}</div>
            <div class="wiki-card-title">${escapeHtml(w.page_title || w.ip_address || "-")}</div>
            <div class="wiki-card-badges">
              <span class="badge">${escapeHtml(formatEngineLabel(w.wiki_engine))}</span>
              ${formatVerdictBadge(w.ai_verdict, w.ai_activity_score, true, "completed")}
            </div>
            <div class="wiki-card-counts">
              <span class="badge"><strong>${totCnt}</strong> finding(s)</span>
              ${sevs.critical ? `<span class="badge sev-critical">${sevs.critical} crit</span>` : ""}
              ${sevs.high ? `<span class="badge sev-high">${sevs.high} high</span>` : ""}
              ${sevs.medium ? `<span class="badge sev-medium">${sevs.medium} med</span>` : ""}
              <span class="badge ${curCnt > 0 ? "badge-in-results" : ""}">${curCnt}/${totCnt} in Results</span>
            </div>
          </div>`;
      })
      .join("");

    grid.querySelectorAll(".wiki-card").forEach((card) => {
      card.addEventListener("click", () => {
        const wid = String(card.dataset.wikiId);
        const wf = document.getElementById("reviewWikiFilter");
        if (wf) wf.value = wid;
        const ruleSel = document.getElementById("reviewRuleFilter");
        if (ruleSel) ruleSel.value = "all";
        reviewWikiAutoPicked = true;
        reviewOffset = 0;
        checkedFindingIds.clear();
        loadReviewFindings({ preserveSelection: false });
      });
    });
  }

  function renderSelectedWikiBanner(facets) {
    const banner = document.getElementById("reviewSelectedWikiBanner");
    const listHeading = document.getElementById("reviewListHeading");
    const activeWikiVal = document.getElementById("reviewWikiFilter")?.value || "all";
    if (!banner) return;

    if (activeWikiVal === "all") {
      banner.classList.add("hidden");
      banner.innerHTML = "";
      if (listHeading) listHeading.textContent = "All Findings (Grouped by Wiki)";
      return;
    }

    const w = reviewWikis.find((x) => String(x.id) === String(activeWikiVal));
    if (!w) {
      banner.classList.add("hidden");
      if (listHeading) listHeading.textContent = "Findings";
      return;
    }

    if (listHeading) listHeading.textContent = `Findings for ${w.candidate_url}`;
    const activeRule = document.getElementById("reviewRuleFilter")?.value || "all";
    const curCnt = Number(w.curated_count || 0);
    const totCnt = Number(w.findings_count ?? w.count ?? 0);
    const rules = (facets && facets.rules) || w.top_rules || [];

    const ruleChips = [
      `<button type="button" class="rule-chip-btn ${activeRule === "all" ? "active" : ""}" data-rule="all">All Rules (${totCnt})</button>`,
      ...rules.map(
        (r) =>
          `<button type="button" class="rule-chip-btn ${activeRule === r.rule_id ? "active" : ""}" data-rule="${escapeHtml(r.rule_id)}">${escapeHtml(r.rule_id)} (${r.count})</button>`
      ),
    ].join("");

    banner.classList.remove("hidden");
    banner.innerHTML = `
      <div class="selected-wiki-head">
        <div>
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
            <strong style="font-family:var(--mono);color:var(--amber)">${escapeHtml(w.candidate_url)}</strong>
            <span class="badge">${escapeHtml(formatEngineLabel(w.wiki_engine))}</span>
            ${formatVerdictBadge(w.ai_verdict, w.ai_activity_score, true, "completed")}
            <span class="badge ${curCnt > 0 ? "badge-in-results" : ""}">${curCnt} / ${totCnt} in Results</span>
          </div>
          <div class="muted-small" style="margin-top:4px">
            ${escapeHtml(w.page_title || "-")} · IP: <code>${escapeHtml(w.ip_address || "-")}:${escapeHtml(w.port ?? "-")}</code> ·
            Pages: ${w.pages_crawled_count ?? 0} · Revisions: ${w.revisions_analyzed_count ?? 0} · Pop: <code>${escapeHtml(w.dominant_population || "benign")}</code>
          </div>
        </div>
        <div class="btn-row">
          <button type="button" class="btn btn-primary btn-sm" id="btnBannerAddAllForWiki">Add All ${totCnt} Findings for This Wiki</button>
          <button type="button" class="btn btn-sm" id="btnBannerViewWikiResults">View Wiki in Results →</button>
        </div>
      </div>
      <div class="selected-wiki-rules">${ruleChips}</div>
    `;

    banner.querySelectorAll(".rule-chip-btn").forEach((chip) => {
      chip.addEventListener("click", () => {
        const ruleSel = document.getElementById("reviewRuleFilter");
        if (ruleSel) ruleSel.value = chip.dataset.rule || "all";
        reviewOffset = 0;
        loadReviewFindings({ preserveSelection: false });
      });
    });

    document.getElementById("btnBannerAddAllForWiki")?.addEventListener("click", async () => {
      try {
        const res = await apiPost("/api/results/items", {
          add_all_matching: true,
          filters: { wiki_id: Number(w.id), in_results: "all" },
        });
        updateNavBadges(null, res.curated_count);
        const addedN = (res.added_ids || []).length;
        setScopedStatus(
          "reviewActionStatus",
          `Added ${addedN} finding(s) from ${w.candidate_url} to Results (Total in Results: ${res.curated_count}).`
        );
        await loadReviewFindings({ preserveSelection: true });
      } catch (err) {
        setScopedStatus("reviewActionStatus", `Failed to add wiki findings: ${err.message}`, true);
      }
    });

    document.getElementById("btnBannerViewWikiResults")?.addEventListener("click", () => {
      selectedResultsWikiId = String(w.id);
      setActivePage("results");
    });
  }

  function populateReviewFacets(facets) {
    if (!facets) return;
    reviewWikis = facets.wikis || [];
    const wikiSel = document.getElementById("reviewWikiFilter");
    if (wikiSel) {
      const prev = wikiSel.value;
      const opts = ['<option value="all">All Wikis</option>'];
      for (const w of reviewWikis) {
        const label = w.page_title ? `${w.candidate_url} (${w.page_title})` : w.candidate_url;
        opts.push(`<option value="${w.id}">${escapeHtml(label)} [${w.count}]</option>`);
      }
      wikiSel.innerHTML = opts.join("");
      if (prev && Array.from(wikiSel.options).some((o) => o.value === prev)) {
        wikiSel.value = prev;
      }
    }

    const ruleSel = document.getElementById("reviewRuleFilter");
    if (ruleSel) {
      const prev = ruleSel.value;
      const opts = ['<option value="all">All Rules</option>'];
      for (const r of facets.rules || []) {
        opts.push(`<option value="${escapeHtml(r.rule_id)}">${escapeHtml(r.rule_id)} (${r.count})</option>`);
      }
      ruleSel.innerHTML = opts.join("");
      if (prev && Array.from(ruleSel.options).some((o) => o.value === prev)) {
        ruleSel.value = prev;
      }
    }
    reviewFacetsLoaded = true;
  }

  function updateReviewBulkButtons() {
    const count = checkedFindingIds.size;
    const cntEl = document.getElementById("reviewCheckedCount");
    if (cntEl) cntEl.textContent = String(count);
    const addBtn = document.getElementById("btnReviewAddSelected");
    const remBtn = document.getElementById("btnReviewRemoveSelected");
    if (addBtn) addBtn.disabled = count === 0;
    if (remBtn) remBtn.disabled = count === 0;

    const allVisibleChecked =
      reviewFindings.length > 0 && reviewFindings.every((f) => checkedFindingIds.has(f.id));
    const chkAll = document.getElementById("chkReviewSelectAll");
    if (chkAll) chkAll.checked = allVisibleChecked;
  }

  function renderReviewFindingsList() {
    const listEl = document.getElementById("reviewFindingsList");
    const sumEl = document.getElementById("reviewPaginationSummary");
    const prevPageBtn = document.getElementById("btnReviewPrevPage");
    const nextPageBtn = document.getElementById("btnReviewNextPage");
    const activeWikiVal = document.getElementById("reviewWikiFilter")?.value || "all";

    if (sumEl) {
      if (reviewTotalMatching === 0) {
        sumEl.textContent = `0 matching (Total in DB: ${reviewTotalAll})`;
      } else {
        const start = reviewOffset + 1;
        const end = Math.min(reviewOffset + reviewFindings.length, reviewTotalMatching);
        sumEl.textContent = `Showing ${start}–${end} of ${reviewTotalMatching} matching (Total DB: ${reviewTotalAll})`;
      }
    }
    if (prevPageBtn) prevPageBtn.disabled = reviewOffset <= 0;
    if (nextPageBtn) nextPageBtn.disabled = reviewOffset + reviewFindings.length >= reviewTotalMatching;

    if (!reviewFindings.length) {
      listEl.innerHTML = '<div class="empty-cell">No findings match the current filters.</div>';
      updateReviewBulkButtons();
      return;
    }

    const renderFindingCard = (f) => {
      const isSel = Number(f.id) === Number(selectedFindingId);
      const isChk = checkedFindingIds.has(f.id);
      const inRes = Boolean(f.in_results);
      const seqTxt = f.sequence_num != null ? `rev #${f.sequence_num}` : (f.external_rev_id || "");
      return `
        <div class="review-finding-item ${isSel ? "selected" : ""} ${inRes ? "in-results" : ""}" data-finding-id="${f.id}">
          <div class="review-item-top">
            <div class="review-item-left">
              <input type="checkbox" class="chk-review-item" data-finding-id="${f.id}" ${isChk ? "checked" : ""}>
              <span class="badge sev-${escapeHtml(f.severity)}">${escapeHtml(String(f.severity).toUpperCase())}</span>
              <strong><code>${escapeHtml(f.rule_id)}</code></strong>
              <span class="muted-small">${Number(f.confidence_score || 0).toFixed(2)}</span>
              ${inRes ? '<span class="badge badge-in-results">IN RESULTS</span>' : ""}
            </div>
            <button type="button" class="btn btn-sm ${inRes ? "btn-success-soft" : ""} btn-quick-toggle-result" data-finding-id="${f.id}" data-in-results="${inRes ? "1" : "0"}">
              ${inRes ? "✓ Added" : "+ Add"}
            </button>
          </div>
          <div class="review-item-meta">
            ${activeWikiVal === "all" ? `<code>${escapeHtml(f.wiki_url || "")}</code> · ` : ""}Page: <strong>${escapeHtml(f.page_slug || "-")}</strong> · Author: <strong>${escapeHtml(f.author_handle || "(unattributed)")}</strong>${seqTxt ? ` · ${escapeHtml(seqTxt)}` : ""}
          </div>
          <div class="review-item-snippet">${escapeHtml((f.matched_snippet || "").slice(0, 180) || "(no snippet)")}</div>
        </div>
      `;
    };

    if (activeWikiVal === "all") {
      const grouped = new Map();
      for (const f of reviewFindings) {
        const wid = f.wiki_target_id;
        if (!grouped.has(wid)) {
          grouped.set(wid, { wiki_url: f.wiki_url || `Wiki #${wid}`, items: [] });
        }
        grouped.get(wid).items.push(f);
      }
      listEl.innerHTML = Array.from(grouped.entries())
        .map(
          ([wid, grp]) => `
            <div class="review-wiki-group-header">
              <span>${escapeHtml(grp.wiki_url)} (${grp.items.length})</span>
              <button type="button" class="btn btn-sm btn-focus-wiki" data-wiki-id="${wid}">Focus Wiki →</button>
            </div>
            ${grp.items.map(renderFindingCard).join("")}
          `
        )
        .join("");

      listEl.querySelectorAll(".btn-focus-wiki").forEach((btn) => {
        btn.addEventListener("click", () => {
          const wf = document.getElementById("reviewWikiFilter");
          if (wf) wf.value = String(btn.dataset.wikiId);
          reviewWikiAutoPicked = true;
          reviewOffset = 0;
          loadReviewFindings({ preserveSelection: false });
        });
      });
    } else {
      listEl.innerHTML = reviewFindings.map(renderFindingCard).join("");
    }

    listEl.querySelectorAll(".review-finding-item").forEach((card) => {
      card.addEventListener("click", (e) => {
        if (e.target.closest(".chk-review-item") || e.target.closest(".btn-quick-toggle-result")) {
          return;
        }
        selectReviewFinding(Number(card.dataset.findingId));
      });
    });

    listEl.querySelectorAll(".chk-review-item").forEach((chk) => {
      chk.addEventListener("change", () => {
        const fid = Number(chk.dataset.findingId);
        if (chk.checked) checkedFindingIds.add(fid);
        else checkedFindingIds.delete(fid);
        updateReviewBulkButtons();
      });
    });

    listEl.querySelectorAll(".btn-quick-toggle-result").forEach((btn) => {
      btn.addEventListener("click", async (e) => {
        e.stopPropagation();
        const fid = Number(btn.dataset.findingId);
        const curIn = btn.dataset.inResults === "1";
        await toggleSingleFindingInResults(fid, !curIn);
      });
    });

    updateReviewBulkButtons();
  }

  async function loadReviewFindings({ preserveSelection = true } = {}) {
    try {
      const flt = currentReviewFilters();
      const qs = new URLSearchParams();
      if (flt.wiki_id != null) qs.set("wiki_id", String(flt.wiki_id));
      if (flt.severity) qs.set("severity", flt.severity);
      if (flt.family) qs.set("family", flt.family);
      if (flt.rule_id) qs.set("rule_id", flt.rule_id);
      if (flt.in_results) qs.set("in_results", flt.in_results);
      if (flt.sort_by) qs.set("sort_by", flt.sort_by);
      if (flt.q) qs.set("q", flt.q);
      qs.set("offset", String(reviewOffset));
      qs.set("limit", String(reviewLimit));

      const data = await apiGet(`/api/review/findings?${qs.toString()}`);
      populateReviewFacets(data.facets);

      // Default to the first wiki with findings so Review is cleanly separated by wiki on entry
      const wikiSel = document.getElementById("reviewWikiFilter");
      if (!reviewWikiAutoPicked && wikiSel && wikiSel.value === "all" && reviewWikis.length > 0 && !flt.q) {
        reviewWikiAutoPicked = true;
        wikiSel.value = String(reviewWikis[0].id);
        reviewOffset = 0;
        return await loadReviewFindings({ preserveSelection: false });
      }

      reviewFindings = data.findings || [];
      reviewTotalMatching = Number(data.total_matching ?? reviewFindings.length);
      reviewTotalAll = Number(data.total_all ?? reviewTotalMatching);
      if (reviewOffset > 0 && reviewFindings.length === 0 && reviewTotalMatching > 0) {
        reviewOffset = 0;
        return await loadReviewFindings({ preserveSelection });
      }
      updateNavBadges(reviewTotalAll, data.curated_count ?? 0);
      renderReviewWikisGrid();
      renderSelectedWikiBanner(data.facets);
      renderReviewFindingsList();

      if (reviewFindings.length) {
        const stillExists =
          preserveSelection &&
          selectedFindingId != null &&
          reviewFindings.some((f) => Number(f.id) === Number(selectedFindingId));
        const targetId = stillExists ? selectedFindingId : reviewFindings[0].id;
        await selectReviewFinding(targetId);
      } else {
        selectedFindingId = null;
        selectedFindingDossier = null;
        document.getElementById("reviewDetailEmpty")?.classList.remove("hidden");
        document.getElementById("reviewDetailContent")?.classList.add("hidden");
      }
    } catch (err) {
      setScopedStatus("reviewActionStatus", `Failed to load findings: ${err.message}`, true);
    }
  }

  function renderKvGrid(pairs) {
    return `<div class="dossier-kv-grid">${pairs
      .map(
        ([lbl, val, isCode]) => `
        <div class="dossier-kv">
          <span class="dossier-kv-label">${escapeHtml(lbl)}</span>
          ${isCode ? `<code>${escapeHtml(val ?? "-")}</code>` : `<span>${escapeHtml(val ?? "-")}</span>`}
        </div>`
      )
      .join("")}</div>`;
  }

  function renderFindingDossier(dossier) {
    selectedFindingDossier = dossier;
    const f = dossier.finding || {};
    const w = dossier.wiki || {};
    const p = dossier.page || {};
    const rev = dossier.revision;
    const ep = rev?.extracted_post;
    const diff = dossier.diff;
    const mut = dossier.get_mutation_analysis || {};
    const payloads = dossier.decoded_payloads || [];
    const trigPayload = dossier.trigger_payload;
    const prof = dossier.author_profile;
    const audits = dossier.redaction_audits || [];
    const siblings = dossier.sibling_findings || [];
    const pageRevs = dossier.page_revisions || [];

    document.getElementById("reviewDetailEmpty")?.classList.add("hidden");
    document.getElementById("reviewDetailContent")?.classList.remove("hidden");

    const inRes = Boolean(f.in_results);
    document.getElementById("reviewDetailBadges").innerHTML = [
      `<span class="badge sev-${escapeHtml(f.severity)}">${escapeHtml(String(f.severity || "").toUpperCase())}</span>`,
      formatValidationVerdictBadge(f.validation_verdict, f.confidence_score),
      `<span class="badge">${escapeHtml(f.family || "")}</span>`,
      `<span class="badge">${escapeHtml(f.technique_lane || "")}</span>`,
      f.wiki_tier ? `<span class="badge">${escapeHtml(f.wiki_tier)}</span>` : "",
      inRes ? '<span class="badge badge-in-results">IN RESULTS</span>' : '<span class="badge">NOT IN RESULTS</span>',
    ].join("");

    document.getElementById("reviewDetailTitle").textContent = `${f.rule_id} — ${f.rule_name || ""}`;
    document.getElementById("reviewDetailSubtitle").textContent =
      `Finding #${f.id} · Confidence: ${Number(f.confidence_score || 0).toFixed(2)} · ` +
      `Wiki: ${w.candidate_url || "-"} · Page: ${p.page_slug || "-"}`;

    const toggleBtn = document.getElementById("btnReviewToggleSingle");
    if (toggleBtn) {
      toggleBtn.textContent = inRes ? "✓ Added to Results (Remove)" : "Add to Results";
      toggleBtn.classList.toggle("btn-primary", !inRes);
      toggleBtn.classList.toggle("btn-success-soft", inRes);
    }

    const noteInput = document.getElementById("reviewNoteInput");
    const tagSel = document.getElementById("reviewTagSelect");
    if (noteInput) noteInput.value = f.reviewer_note || "";
    if (tagSel) tagSel.value = f.priority_tag || "selected";

    const idx = reviewFindings.findIndex((item) => Number(item.id) === Number(f.id));
    const prevBtn = document.getElementById("btnReviewPrevFinding");
    const nextBtn = document.getElementById("btnReviewNextFinding");
    if (prevBtn) prevBtn.disabled = idx <= 0;
    if (nextBtn) nextBtn.disabled = idx < 0 || idx >= reviewFindings.length - 1;

    // 1. Signature Finding & Forensic Evidence
    const cleanEvidenceBlock = (f.focused_context_slice || f.enclosing_envelope_or_post)
      ? `<div class="muted-small" style="margin-top:8px"><strong>Clean Isolated Evidence Slice (±400c, Zero Boilerplate):</strong></div>` +
        `<pre class="code-scroll-box">${escapeHtml(f.enclosing_envelope_or_post || f.focused_context_slice || "")}</pre>`
      : "";
    document.getElementById("dossierFindingSummary").innerHTML =
      renderScoreBreakdownHtml(f) +
      renderKvGrid([
        ["Rule ID", f.rule_id, true],
        ["Rule Name", f.rule_name || "-", false],
        ["Composite / Raw Conf", `${Number(f.confidence_score || 0).toFixed(4)} / ${Number(f.raw_confidence_score ?? f.confidence_score ?? 0).toFixed(4)}`, true],
        ["Stage 4 Semantics", `${f.semantic_status || "-"} — ${f.semantic_reason || "-"}`, false],
        ["Stage 5 Corpus", `${Number(f.corpus_score || 0).toFixed(2)} — ${f.corpus_summary || "No empirical corpus match"}`, false],
        ["Clean Matched Token", f.clean_matched_token || "-", true],
        ["Created At", f.created_at || "-", true],
        ["Finding Fingerprint", f.finding_fingerprint || "-", true],
        ["Rule Description", f.rule_description || "-", false],
      ]) +
      cleanEvidenceBlock +
      `<div class="muted-small" style="margin-top:6px"><strong>Matched Snippet (Redacted):</strong></div>` +
      `<pre class="code-scroll-box">${escapeHtml(f.matched_snippet || "(empty)")}</pre>` +
      `<div class="muted-small" style="margin-top:8px"><strong>Evidence Metadata:</strong></div>` +
      `<pre class="code-scroll-box">${escapeHtml(JSON.stringify(f.evidence_metadata || {}, null, 2))}</pre>`;

    // 2. Wiki Target Discovery, Network & TLS Fingerprint
    const sans = (w.tls_san_dns || []).join(", ") || "-";
    const probesHit = (w.probe_paths_hit || []).join(", ") || "none";
    const discUrls = (w.discovered_urls || []).join("\n") || "none";
    const p1Rules = (w.pass1_matched_rules || []).join(", ") || "none";
    const p2Rules = (w.pass2_matched_rules || []).join(", ") || "none";
    document.getElementById("dossierWikiSummary").innerHTML =
      `<div class="verdict-banner ${escapeHtml(w.ai_verdict || "unverified")}" style="margin-bottom:10px">` +
      `<strong>${escapeHtml(String(w.ai_verdict || "unverified").replace(/_/g, " ").toUpperCase())}</strong> ${formatProtocolBadge(w)}: ` +
      `${escapeHtml(w.verdict_summary || "")}</div>` +
      renderKvGrid([
        ["Candidate URL", w.candidate_url, true],
        ["Wiki Title", w.page_title || "-", false],
        ["Wiki Engine", formatEngineLabel(w.wiki_engine), false],
        ["Stage 2 Protocol Verdict", `${w.protocol_verdict || "UNVERIFIED"} (app=${w.detected_app_name || "none"})`, true],
        ["Pass 1 Wiki Confidence", Number(w.wiki_confidence_score || 0).toFixed(4), true],
        ["Pass 2 AI Score / Pop", `${Number(w.ai_activity_score || 0).toFixed(4)} (${w.dominant_population || "benign"})`, true],
        ["IP / CIDR / Port", `${w.ip_address || "-"} (${w.cidr_subnet || "-"}) : ${w.port ?? "-"}`, true],
        ["Hostname / rDNS", `${w.hostname || "-"} / ${w.reverse_dns || "-"}`, true],
        ["HTTP Status / Server", `${w.http_status ?? "-"} / ${w.server_header || "-"}`, true],
        ["TLS CN / SANs", `${w.tls_subject_cn || "-"} | ${sans}`, true],
        ["Open Write / GET Mutation", `${Boolean(w.has_open_write_surface)} / ${Boolean(w.is_get_mutation_candidate)}`, true],
        ["RecentChanges URL", w.recent_changes_url || "-", true],
        ["PageIndex / API URL", `${w.page_index_url || "-"} | ${w.api_endpoint_url || "-"}`, true],
        ["Wiki Counts (Pages/Revs/Hits/Handles)", `${w.pages_crawled_count} / ${w.revisions_analyzed_count} / ${w.findings_count} / ${w.agent_handles_count}`, true],
        ["Pass 1 Hints / Pass 2 Rules", `${p1Rules} | ${p2Rules}`, true],
      ]) +
      `<div class="muted-small" style="margin-top:6px"><strong>Discovery Paths Hit:</strong> <code>${escapeHtml(probesHit)}</code></div>` +
      `<details style="margin-top:8px"><summary class="catalog-summary">Pass 1 Discovered URLs &amp; HTTP Response Snippet</summary>` +
      `<div class="muted-small"><strong>Discovered URLs:</strong></div><pre class="code-scroll-box">${escapeHtml(discUrls)}</pre>` +
      `<div class="muted-small" style="margin-top:6px"><strong>Pass 1 Response Snippet (Redacted):</strong></div>` +
      `<pre class="code-scroll-box">${escapeHtml(w.response_snippet_redacted || "(none)")}</pre></details>`;

    // 3. Crawled Page Metadata, Population Scores & Sibling Findings
    const sibHtml = siblings.length
      ? `<div class="muted-small" style="margin-top:8px"><strong>Co-Occurring Findings on This Page (${siblings.length}):</strong></div>` +
        `<div class="sibling-chips">${siblings
          .map(
            (sf) =>
              `<button type="button" class="sibling-chip-btn" data-finding-id="${sf.id}">` +
              `#${sf.id} ${escapeHtml(sf.rule_id)} (${escapeHtml(sf.severity)})</button>`
          )
          .join("")}</div>`
      : '<div class="muted-small" style="margin-top:6px">No other findings recorded on this page.</div>';

    const pageShotHtml = p.screenshot_full_path
      ? `<div class="screenshot-preview-wrap">
           <div class="muted-small"><strong>Selenium 4 + CDP Captured Page Screenshot</strong> (<code>${escapeHtml(p.browser_engine || "selenium")}</code> · <code>${escapeHtml(p.wiki_container_selector || "body")}</code>)</div>
           <img class="screenshot-preview-img" src="/api/pages/${encodeURIComponent(p.id)}/screenshot?kind=full" alt="Screenshot for ${escapeHtml(p.page_slug || p.canonical_url || "")}" loading="lazy">
         </div>`
      : "";

    const rtObj = p.runtime_telemetry || {};
    const cdpObj = p.cdp_network_summary || {};
    const hasTelemetry = Object.keys(rtObj).length > 0 || Object.keys(cdpObj).length > 0;
    const telemetryHtml = hasTelemetry
      ? `<details style="margin-top:8px"><summary class="catalog-summary">Stage 3 Selenium + CDP Runtime &amp; Network Telemetry</summary>` +
        `<div class="muted-small"><strong>Runtime JS Hook Telemetry (<code>window.__sentinalValidatorTelemetry</code>):</strong></div>` +
        `<pre class="code-scroll-box">${escapeHtml(JSON.stringify(rtObj, null, 2))}</pre>` +
        `<div class="muted-small" style="margin-top:6px"><strong>CDP Network Summary:</strong></div>` +
        `<pre class="code-scroll-box">${escapeHtml(JSON.stringify(cdpObj, null, 2))}</pre></details>`
      : "";

    document.getElementById("dossierPageSummary").innerHTML =
      renderKvGrid([
        ["Canonical Page URL", p.canonical_url || "-", true],
        ["Fetched URL", p.url || "-", true],
        ["Page Slug / Kind", `${p.page_slug || "-"} (${p.page_kind || "-"})`, true],
        ["Page Title / HTTP Status", `${p.title || "-"} (HTTP ${p.http_status ?? "-"})`, false],
        ["Stage 3 Browser Engine / Verdict", `${p.browser_engine || "offline_selectolax"} / ${p.browser_verdict || "SKIPPED"} (${Number(p.browser_score ?? 0.5).toFixed(2)})`, true],
        ["DOM Wiki Container Selector", p.wiki_container_selector || "-", true],
        ["Composite AI Score / Pop", `${Number(p.composite_ai_score || 0).toFixed(4)} (${p.dominant_population || "benign"})`, true],
        ["Axis Scores (TQ / RC / CE)", `${p.timed_quiz_score ?? 0} / ${p.retrieval_cache_score ?? 0} / ${p.carrier_exfil_score ?? 0}`, true],
        ["Deleted & Recreated", `${Boolean(p.was_deleted_and_recreated)} (count=${p.recreation_count ?? 0})`, true],
        ["GET-Mutation Analysis", `${mut.effective_method || "GET"} — ${mut.reason || "Standard GET"}`, false],
      ]) + pageShotHtml + telemetryHtml + sibHtml;

    document.querySelectorAll("#dossierPageSummary .sibling-chip-btn").forEach((btn) => {
      btn.addEventListener("click", () => selectReviewFinding(Number(btn.dataset.findingId)));
    });

    // 4. Captured Revision Content, Diff & Raw Crawler Output
    if (rev) {
      document.getElementById("dossierRevisionMeta").innerHTML = renderKvGrid([
        ["Revision ID / Seq", `#${rev.id} (seq ${rev.sequence_num})`, true],
        ["External Rev ID", rev.external_rev_id || "-", true],
        ["Author Handle", rev.author_handle || "(unattributed)", false],
        ["Revision Timestamp", rev.revision_timestamp || "-", true],
        ["Raw SHA-256", rev.sha256_raw || "-", true],
        ["Latin-1 Repaired / Stub / Recreated", `${rev.encoding_repaired_latin1} / ${rev.is_deleted_stub} / ${rev.is_recreated}`, true],
        ["Diff Kind / Append-Only", `${ep?.diff_kind || "initial_post"} / ${ep?.append_only ?? true}`, true],
        ["Added Lines / Chars", `${ep?.added_lines_count ?? 0} lines / ${ep?.added_chars_count ?? 0} chars`, true],
        ["Task Clock / Drift Hours", `${ep?.inferred_task_clock || "-"} / ${ep?.clock_drift_hours ?? "-"}h`, true],
        ["Has Delimiter Envelope", String(Boolean(ep?.has_delimiter_envelope)), true],
      ]);

      const envs = diff?.prompt_envelopes || [];
      const envHtml = envs.length
        ? `<div class="envelope-box" style="margin-bottom:8px"><strong>Prompt Envelopes (${envs.length}):</strong>` +
          envs.map((e) => `<pre class="snippet-code">${escapeHtml(e.content)}</pre>`).join("") +
          `</div>`
        : "";
      document.getElementById("revPanePost").innerHTML =
        envHtml +
        `<pre class="code-scroll-box">${escapeHtml(ep?.post_text_redacted || rev.cleaned_text_redacted || "(empty)")}</pre>`;
      document.getElementById("revPaneClean").innerHTML =
        `<pre class="code-scroll-box">${escapeHtml(rev.cleaned_text_redacted || "(empty)")}</pre>`;
      document.getElementById("revPaneRaw").innerHTML =
        `<pre class="code-scroll-box">${escapeHtml(rev.raw_html_redacted || "(raw HTML not captured)")}</pre>`;

      const diffRows = diff?.side_by_side_diff || [];
      document.getElementById("revPaneDiff").innerHTML = diffRows.length
        ? `<div class="table-wrap max-h-380"><table class="diff-table"><thead><tr><th>#</th><th>Previous Revision</th><th>#</th><th>Current Revision</th></tr></thead><tbody>${diffRows
            .map(
              (row) => `<tr class="diff-${escapeHtml(row.op)}"><td>${row.left_line ?? ""}</td><td>${escapeHtml(row.left_text)}</td><td>${row.right_line ?? ""}</td><td>${escapeHtml(row.right_text)}</td></tr>`
            )
            .join("")}</tbody></table></div>`
        : '<div class="muted-small">No predecessor diff lines available.</div>';

      document.getElementById("revPaneTimeline").innerHTML = pageRevs.length
        ? `<div class="table-wrap max-h-260"><table><thead><tr><th>Seq</th><th>Ext ID</th><th>Author</th><th>Kind</th><th>Timestamp</th><th>Flags</th></tr></thead><tbody>${pageRevs
            .map(
              (pr) => `<tr>
                <td><strong>#${pr.sequence_num}</strong>${pr.is_finding_revision ? ' <span class="badge badge-in-results">THIS REV</span>' : ""}</td>
                <td><code>${escapeHtml(pr.external_rev_id || "-")}</code></td>
                <td>${escapeHtml(pr.author_handle || "-")}</td>
                <td><code>${escapeHtml(pr.diff_kind)}</code></td>
                <td class="muted-small">${escapeHtml(pr.revision_timestamp || "-")}</td>
                <td class="muted-small">${pr.is_deleted_stub ? "STUB " : ""}${pr.is_recreated ? "RECREATED" : ""}</td>
              </tr>`
            )
            .join("")}</tbody></table></div>`
        : '<div class="muted-small">No revision timeline recorded.</div>';
    } else {
      document.getElementById("dossierRevisionMeta").innerHTML =
        '<div class="muted-small">This finding is not tied to a specific WikiRevision record.</div>';
      ["revPanePost", "revPaneClean", "revPaneDiff", "revPaneRaw", "revPaneTimeline"].forEach((pid) => {
        const el = document.getElementById(pid);
        if (el) el.innerHTML = '<div class="muted-small">No revision payload attached.</div>';
      });
    }

    // 5. Decoded Payloads
    const combinedPayloads = [];
    const seenDpIds = new Set();
    if (trigPayload) {
      combinedPayloads.push({ ...trigPayload, _is_trigger: true });
      seenDpIds.add(trigPayload.id);
    }
    for (const dp of payloads) {
      if (!seenDpIds.has(dp.id)) {
        combinedPayloads.push(dp);
        seenDpIds.add(dp.id);
      }
    }
    const formattedCarriersHtml = formatFormattedCarriersHtml((f.evidence_metadata || {}).formatted_decoded_layers);
    document.getElementById("dossierDecodedPayloads").innerHTML = (combinedPayloads.length || formattedCarriersHtml)
      ? formattedCarriersHtml + combinedPayloads
          .map(
            (dp) => `
          <div class="stack-item payload-tree-item" style="margin-bottom:8px">
            <div>
              ${dp._is_trigger ? '<span class="badge badge-in-results">TRIGGERING LAYER</span> ' : ""}
              <span class="badge">Depth ${dp.decode_depth}</span>
              <code>${escapeHtml(dp.transform_chain)}</code>
              ${dp.contains_executable_js ? '<span class="badge sev-critical">EXEC JS</span>' : ""}
              ${dp.contains_antibot_harness ? '<span class="badge sev-high">ANTIBOT HARNESS</span>' : ""}
              <span class="muted-small">· sha256: <code>${escapeHtml(String(dp.raw_sha256 || "").slice(0, 14))}</code></span>
            </div>
            <div class="muted-small" style="margin-top:4px">Referenced URLs: ${escapeHtml((dp.referenced_urls || []).join(", ") || "none")}</div>
            ${dp.encoded_snippet ? `<div class="muted-small" style="margin-top:3px">Source Carrier: <code>${escapeHtml(dp.encoded_snippet)}</code></div>` : ""}
            <pre class="code-scroll-box">${escapeHtml(dp.decoded_text_redacted || "")}</pre>
          </div>`
          )
          .join("")
      : '<div class="muted-small">No multi-layer Base64 or percent-encoded payloads recorded for this revision/page.</div>';

    // 6. Editor Handle Profile & Redaction Audits
    let handleHtml = '<div class="muted-small">No linked AgentHandleProfile for this revision.</div>';
    if (prof) {
      const citesHtml = (prof.evidence_citations || []).length
        ? `<div class="citation-list">${prof.evidence_citations
            .map(
              (ev, cIdx) =>
                `<div class="citation-item"><span class="badge">[[ev-${cIdx + 1}: ${escapeHtml(ev.citation_ref || "")}]]</span> <span class="muted-small">${escapeHtml(ev.reason || "")}</span></div>`
            )
            .join("")}</div>`
        : "";
      handleHtml =
        renderKvGrid([
          ["Handle", prof.handle, false],
          ["Role Classification", prof.role_classification, true],
          ["Cohort Tag / CamelCase", `${prof.cohort_tag || "-"} / ${Boolean(prof.is_camelcase_swarm_pattern)}`, true],
          ["Total Revisions / Pop", `${prof.total_revisions} / ${prof.dominant_population}`, true],
          ["Active Wikis", (prof.active_wikis || []).join(", ") || "-", true],
          ["First / Last Seen", `${prof.first_seen_at || "-"} .. ${prof.last_seen_at || "-"}`, true],
        ]) +
        `<div class="muted-small"><strong>Validated Portrait:</strong> ${escapeHtml(prof.validated_portrait_md || "-")}</div>` +
        citesHtml;
    }

    const auditsHtml = audits.length
      ? `<div class="muted-small" style="margin-top:10px"><strong>Redaction Audits (${audits.length}):</strong> ${audits
          .map((a) => `<code>${escapeHtml(a.redaction_type)}</code>×${a.occurrences_count}`)
          .join(" · ")}</div>`
      : '<div class="muted-small" style="margin-top:10px">Redaction Audits: none triggered on this revision/page.</div>';
    document.getElementById("dossierHandleAndRedaction").innerHTML = handleHtml + auditsHtml;
  }

  async function selectReviewFinding(findingId) {
    if (!findingId) return;
    selectedFindingId = findingId;
    document.querySelectorAll("#reviewFindingsList .review-finding-item").forEach((el) => {
      el.classList.toggle("selected", Number(el.dataset.findingId) === Number(findingId));
    });
    try {
      const dossier = await apiGet(`/api/findings/${findingId}`);
      renderFindingDossier(dossier);
    } catch (err) {
      setScopedStatus("reviewActionStatus", `Failed to load finding #${findingId}: ${err.message}`, true);
    }
  }

  async function toggleSingleFindingInResults(findingId, addFlag) {
    try {
      if (addFlag) {
        const note = Number(findingId) === Number(selectedFindingId) ? document.getElementById("reviewNoteInput")?.value : undefined;
        const tag = Number(findingId) === Number(selectedFindingId) ? document.getElementById("reviewTagSelect")?.value : undefined;
        const res = await apiPost("/api/results/items", {
          finding_ids: [findingId],
          reviewer_note: note,
          priority_tag: tag,
        });
        updateNavBadges(null, res.curated_count);
        setScopedStatus("reviewActionStatus", `Added Finding #${findingId} to Results.`);
      } else {
        const res = await apiDelete(`/api/results/items/${findingId}`);
        updateNavBadges(null, res.curated_count);
        setScopedStatus("reviewActionStatus", `Removed Finding #${findingId} from Results.`);
      }
      await loadReviewFindings({ preserveSelection: true });
    } catch (err) {
      setScopedStatus("reviewActionStatus", `Results update failed: ${err.message}`, true);
    }
  }

  async function saveSelectedFindingNote() {
    if (!selectedFindingId) return;
    const note = document.getElementById("reviewNoteInput")?.value ?? "";
    const tag = document.getElementById("reviewTagSelect")?.value ?? "selected";
    try {
      const res = await apiPost("/api/results/items", {
        finding_ids: [selectedFindingId],
        reviewer_note: note,
        priority_tag: tag,
      });
      updateNavBadges(null, res.curated_count);
      setScopedStatus("reviewActionStatus", `Saved note & kept Finding #${selectedFindingId} in Results.`);
      await loadReviewFindings({ preserveSelection: true });
    } catch (err) {
      setScopedStatus("reviewActionStatus", `Failed to save note: ${err.message}`, true);
    }
  }

  async function bulkAddToResults(addAllMatching = false) {
    try {
      const payload = addAllMatching
        ? { add_all_matching: true, filters: currentReviewFilters() }
        : { finding_ids: Array.from(checkedFindingIds) };
      const res = await apiPost("/api/results/items", payload);
      updateNavBadges(null, res.curated_count);
      const addedN = (res.added_ids || []).length;
      const alreadyN = (res.already_present_ids || []).length;
      setScopedStatus(
        "reviewActionStatus",
        `Added ${addedN} finding(s) to Results (${alreadyN} already present). Total in Results: ${res.curated_count}.`
      );
      if (!addAllMatching) checkedFindingIds.clear();
      await loadReviewFindings({ preserveSelection: true });
    } catch (err) {
      setScopedStatus("reviewActionStatus", `Bulk add failed: ${err.message}`, true);
    }
  }

  async function bulkRemoveFromResults() {
    if (!checkedFindingIds.size) return;
    try {
      const res = await apiPost("/api/results/remove", {
        finding_ids: Array.from(checkedFindingIds),
      });
      updateNavBadges(null, res.curated_count);
      setScopedStatus("reviewActionStatus", `Removed ${res.removed_count} finding(s) from Results.`);
      checkedFindingIds.clear();
      await loadReviewFindings({ preserveSelection: true });
    } catch (err) {
      setScopedStatus("reviewActionStatus", `Bulk remove failed: ${err.message}`, true);
    }
  }

  // ==================== RESULTS PAGE (CUSTOMIZE EXPORT & SAVE TO DISK) ====================
  function loadSavedExportConfig() {
    try {
      const raw = localStorage.getItem(EXPORT_CFG_STORAGE_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch (_ignored) {
      return null;
    }
  }

  function persistExportConfig() {
    try {
      const cfg = {
        format: document.getElementById("exportFormatSelect")?.value || "json",
        fields: selectedExportFields,
        report_title: document.getElementById("exportReportTitle")?.value || "",
        analyst_name: document.getElementById("exportAnalystName")?.value || "",
        report_notes: document.getElementById("exportReportNotes")?.value || "",
        sort_by: document.getElementById("exportSortBy")?.value || "added_desc",
        group_by: document.getElementById("exportGroupBy")?.value || "none",
        snippet_max_chars: Number(document.getElementById("exportSnippetMaxChars")?.value || 0),
      };
      localStorage.setItem(EXPORT_CFG_STORAGE_KEY, JSON.stringify(cfg));
    } catch (_ignored) {}
  }

  function formatExtensionFor(fmt) {
    const map = {
      json: "json",
      jsonl: "jsonl",
      csv: "csv",
      markdown: "md",
      md: "md",
      html: "html",
      sarif: "sarif",
    };
    return map[fmt] || "json";
  }

  function syncExportFilenameExtension() {
    const input = document.getElementById("exportFilenameInput");
    const fmt = document.getElementById("exportFormatSelect")?.value || "json";
    if (!input) return;
    const ext = formatExtensionFor(fmt);
    const val = (input.value || "").trim();
    if (!val) {
      input.value = `sentinal_wiki_results.${ext}`;
      return;
    }
    const lastSlash = Math.max(val.lastIndexOf("/"), val.lastIndexOf("\\"));
    const lastDot = val.lastIndexOf(".");
    if (lastDot > lastSlash) {
      input.value = val.slice(0, lastDot + 1) + ext;
    } else {
      input.value = `${val}.${ext}`;
    }
  }

  function renderExportFieldSelector() {
    const container = document.getElementById("exportFieldGroups");
    if (!container) return;

    const groups = new Map();
    for (const f of exportFieldCatalog) {
      if (!groups.has(f.group)) groups.set(f.group, []);
      groups.get(f.group).push(f);
    }

    const selectedSet = new Set(selectedExportFields);
    container.innerHTML = Array.from(groups.entries())
      .map(
        ([grp, fields]) => `
        <div class="export-field-group">
          <div class="export-group-head">
            <span class="export-group-title">${escapeHtml(grp)}</span>
            <div class="btn-row">
              <button type="button" class="btn btn-sm btn-field-group-toggle" data-group="${escapeHtml(grp)}" data-action="all">All</button>
              <button type="button" class="btn btn-sm btn-field-group-toggle" data-group="${escapeHtml(grp)}" data-action="none">None</button>
            </div>
          </div>
          <div class="export-group-checks">
            ${fields
              .map(
                (f) => `
              <label title="${escapeHtml(f.description || "")}">
                <input type="checkbox" class="chk-export-field" value="${escapeHtml(f.key)}" ${selectedSet.has(f.key) ? "checked" : ""}>
                <span>${escapeHtml(f.label)}</span>
              </label>`
              )
              .join("")}
          </div>
        </div>`
      )
      .join("");

    container.querySelectorAll(".chk-export-field").forEach((chk) => {
      chk.addEventListener("change", () => {
        const key = chk.value;
        if (chk.checked) {
          if (!selectedExportFields.includes(key)) selectedExportFields.push(key);
        } else {
          selectedExportFields = selectedExportFields.filter((k) => k !== key);
        }
        renderSelectedFieldOrder();
        scheduleExportPreview();
      });
    });

    container.querySelectorAll(".btn-field-group-toggle").forEach((btn) => {
      btn.addEventListener("click", () => {
        const grp = btn.dataset.group;
        const action = btn.dataset.action;
        const grpKeys = exportFieldCatalog.filter((f) => f.group === grp).map((f) => f.key);
        if (action === "all") {
          for (const k of grpKeys) {
            if (!selectedExportFields.includes(k)) selectedExportFields.push(k);
          }
        } else {
          const rmSet = new Set(grpKeys);
          selectedExportFields = selectedExportFields.filter((k) => !rmSet.has(k));
        }
        renderExportFieldSelector();
        renderSelectedFieldOrder();
        scheduleExportPreview();
      });
    });

    renderSelectedFieldOrder();
  }

  function renderSelectedFieldOrder() {
    const cntEl = document.getElementById("exportFieldCount");
    if (cntEl) cntEl.textContent = String(selectedExportFields.length);
    const listEl = document.getElementById("exportSelectedOrderList");
    if (!listEl) return;
    if (!selectedExportFields.length) {
      listEl.innerHTML = '<span class="muted-small">No fields selected (Standard Evidence preset will be used if left empty).</span>';
      return;
    }
    const labelMap = new Map(exportFieldCatalog.map((f) => [f.key, f.label]));
    listEl.innerHTML = selectedExportFields
      .map(
        (key, idx) => `
        <span class="export-order-chip" title="${escapeHtml(labelMap.get(key) || key)}">
          <span>${idx + 1}. ${escapeHtml(key)}</span>
          <button type="button" class="export-order-btn btn-field-move" data-idx="${idx}" data-dir="-1" title="Move Left" ${idx === 0 ? "disabled" : ""}>←</button>
          <button type="button" class="export-order-btn btn-field-move" data-idx="${idx}" data-dir="1" title="Move Right" ${idx === selectedExportFields.length - 1 ? "disabled" : ""}>→</button>
          <button type="button" class="export-order-btn btn-field-remove" data-key="${escapeHtml(key)}" title="Remove">×</button>
        </span>`
      )
      .join("");

    listEl.querySelectorAll(".btn-field-move").forEach((btn) => {
      btn.addEventListener("click", () => {
        const i = Number(btn.dataset.idx);
        const dir = Number(btn.dataset.dir);
        const j = i + dir;
        if (j < 0 || j >= selectedExportFields.length) return;
        const copy = [...selectedExportFields];
        [copy[i], copy[j]] = [copy[j], copy[i]];
        selectedExportFields = copy;
        renderSelectedFieldOrder();
        scheduleExportPreview();
      });
    });

    listEl.querySelectorAll(".btn-field-remove").forEach((btn) => {
      btn.addEventListener("click", () => {
        const key = btn.dataset.key;
        selectedExportFields = selectedExportFields.filter((k) => k !== key);
        renderExportFieldSelector();
        scheduleExportPreview();
      });
    });
  }

  function currentExportPayload() {
    const scopeVal = document.getElementById("exportWikiScopeSelect")?.value || "all";
    return {
      format: document.getElementById("exportFormatSelect")?.value || "json",
      fields: selectedExportFields.length ? selectedExportFields : undefined,
      report_title: document.getElementById("exportReportTitle")?.value || "SentinalWikiSpider — Curated Forensic Results",
      analyst_name: document.getElementById("exportAnalystName")?.value || "",
      report_notes: document.getElementById("exportReportNotes")?.value || "",
      sort_by: document.getElementById("exportSortBy")?.value || "added_desc",
      group_by: document.getElementById("exportGroupBy")?.value || "wiki",
      snippet_max_chars: Number(document.getElementById("exportSnippetMaxChars")?.value || 0),
      wiki_id: scopeVal !== "all" ? Number(scopeVal) : undefined,
      filename: (document.getElementById("exportFilenameInput")?.value || "").trim() || undefined,
    };
  }

  function syncExportScopeFilename() {
    const scopeSel = document.getElementById("exportWikiScopeSelect");
    const input = document.getElementById("exportFilenameInput");
    const fmt = document.getElementById("exportFormatSelect")?.value || "json";
    if (!scopeSel || !input) return;
    const ext = formatExtensionFor(fmt);
    if (scopeSel.value === "all") {
      input.value = `sentinal_wiki_results.${ext}`;
    } else {
      const w = resultsWikis.find((x) => String(x.wiki_target_id) === String(scopeSel.value));
      const slug = wikiSlugFromUrl(w?.wiki_url || "", scopeSel.value);
      input.value = `${slug}_results.${ext}`;
    }
  }

  function populateExportWikiScope() {
    const sel = document.getElementById("exportWikiScopeSelect");
    if (!sel) return;
    const prev = sel.value;
    const opts = ['<option value="all">All Curated Wikis (Separated by Wiki)</option>'];
    for (const w of resultsWikis) {
      opts.push(
        `<option value="${w.wiki_target_id}">Only: ${escapeHtml(w.wiki_url)} (${w.curated_count} finding(s))</option>`
      );
    }
    sel.innerHTML = opts.join("");
    if (selectedResultsWikiId !== "all" && Array.from(sel.options).some((o) => o.value === selectedResultsWikiId)) {
      sel.value = selectedResultsWikiId;
    } else if (prev && Array.from(sel.options).some((o) => o.value === prev)) {
      sel.value = prev;
    } else {
      sel.value = "all";
    }
  }

  function renderResultsWikisStrip() {
    const strip = document.getElementById("resultsWikisStrip");
    if (!strip) return;
    if (!resultsWikis.length) {
      strip.innerHTML = "";
      return;
    }
    if (
      selectedResultsWikiId !== "all" &&
      !resultsWikis.some((w) => String(w.wiki_target_id) === String(selectedResultsWikiId))
    ) {
      selectedResultsWikiId = "all";
    }

    const allCard = `
      <div class="wiki-card ${selectedResultsWikiId === "all" ? "active" : ""}" data-wiki-id="all">
        <div class="wiki-card-url">All Curated Wikis</div>
        <div class="wiki-card-title">View &amp; export every wiki separated into its own section</div>
        <div class="wiki-card-counts">
          <span class="badge"><strong>${resultsItems.length}</strong> finding(s)</span>
          <span class="badge"><strong>${resultsWikis.length}</strong> wiki(s)</span>
        </div>
      </div>`;

    const perWikiCards = resultsWikis
      .map((w) => {
        const isAct = String(w.wiki_target_id) === String(selectedResultsWikiId);
        const sevs = w.severity_counts || {};
        return `
          <div class="wiki-card ${isAct ? "active" : ""}" data-wiki-id="${w.wiki_target_id}">
            <div class="wiki-card-url">${escapeHtml(w.wiki_url)}</div>
            <div class="wiki-card-title">${escapeHtml(w.wiki_title || w.ip_address || "-")}</div>
            <div class="wiki-card-badges">
              <span class="badge">${escapeHtml(formatEngineLabel(w.wiki_engine))}</span>
              ${formatVerdictBadge(w.ai_verdict, w.ai_activity_score, true, "completed")}
            </div>
            <div class="wiki-card-counts">
              <span class="badge badge-in-results"><strong>${w.curated_count}</strong> in Results</span>
              ${sevs.critical ? `<span class="badge sev-critical">${sevs.critical} crit</span>` : ""}
              ${sevs.high ? `<span class="badge sev-high">${sevs.high} high</span>` : ""}
              ${sevs.medium ? `<span class="badge sev-medium">${sevs.medium} med</span>` : ""}
            </div>
          </div>`;
      })
      .join("");

    strip.innerHTML = allCard + perWikiCards;
    strip.querySelectorAll(".wiki-card").forEach((card) => {
      card.addEventListener("click", () => {
        selectedResultsWikiId = String(card.dataset.wikiId || "all");
        const scopeSel = document.getElementById("exportWikiScopeSelect");
        if (scopeSel) scopeSel.value = selectedResultsWikiId;
        syncExportScopeFilename();
        renderResultsWikisStrip();
        renderResultsByWiki();
        refreshExportPreview();
      });
    });
  }

  function scheduleExportPreview() {
    persistExportConfig();
    if (exportPreviewDebounce) clearTimeout(exportPreviewDebounce);
    exportPreviewDebounce = setTimeout(refreshExportPreview, 180);
  }

  async function refreshExportPreview() {
    const previewEl = document.getElementById("resultsExportPreview");
    const metaEl = document.getElementById("resultsPreviewMeta");
    if (!previewEl) return;
    try {
      const payload = currentExportPayload();
      const res = await apiPost("/api/results/preview", payload);
      lastPreviewContent = res.content || "";
      previewEl.textContent = res.count === 0 && !res.content ? "No curated findings in Results yet." : (res.content || "(empty)");
      if (metaEl) {
        const truncTxt = res.truncated_preview ? " (preview truncated at 64 KB)" : "";
        const scopeTxt = payload.wiki_id ? `Wiki #${payload.wiki_id}` : "All Wikis";
        metaEl.textContent =
          `Scope: ${scopeTxt} · Format: ${payload.format.toUpperCase()} · ${res.count} finding(s) · ` +
          `${(res.fields || []).length} field(s) · ${res.total_bytes} bytes${truncTxt}`;
      }
    } catch (err) {
      previewEl.textContent = `Preview error: ${err.message}`;
    }
  }

  function renderResultsByWiki() {
    const container = document.getElementById("resultsByWikiContainer");
    const critCnt = resultsItems.filter((r) => r.severity === "critical").length;
    const highCnt = resultsItems.filter((r) => r.severity === "high").length;

    document.getElementById("resultsTotalCount").textContent = String(resultsItems.length);
    document.getElementById("resultsWikiCount").textContent = String(resultsWikis.length);
    document.getElementById("resultsCritCount").textContent = String(critCnt);
    document.getElementById("resultsHighCount").textContent = String(highCnt);
    updateNavBadges(null, resultsItems.length);

    if (!container) return;
    if (!resultsWikis.length) {
      container.innerHTML =
        '<div class="empty-cell">No findings added to Results yet. Go to the Review page to select findings.</div>';
      return;
    }

    const visibleGroups =
      selectedResultsWikiId === "all"
        ? resultsWikis
        : resultsWikis.filter((w) => String(w.wiki_target_id) === String(selectedResultsWikiId));

    container.innerHTML = visibleGroups
      .map((grp) => {
        const rowsHtml = (grp.findings || [])
          .map(
            (r) => `
            <tr>
              <td>
                <span class="badge sev-${escapeHtml(r.severity)}">${escapeHtml(String(r.severity || "").toUpperCase())}</span>
                <div><code>${escapeHtml(r.rule_id)}</code></div>
                <div class="muted-small">Conf: ${Number(r.confidence_score || 0).toFixed(2)}</div>
              </td>
              <td>
                <div><strong>${escapeHtml(r.page_slug || "-")}</strong></div>
                <div class="muted-small">Author: ${escapeHtml(r.author_handle || "(unattributed)")}${r.sequence_num != null ? ` · rev #${r.sequence_num}` : ""}</div>
              </td>
              <td>
                <select class="results-tag-select" data-finding-id="${r.finding_id}">
                  <option value="selected" ${r.priority_tag === "selected" ? "selected" : ""}>Selected</option>
                  <option value="confirmed_tp" ${r.priority_tag === "confirmed_tp" ? "selected" : ""}>Confirmed TP</option>
                  <option value="high_priority" ${r.priority_tag === "high_priority" ? "selected" : ""}>High Priority</option>
                  <option value="follow_up" ${r.priority_tag === "follow_up" ? "selected" : ""}>Follow-Up</option>
                </select>
              </td>
              <td>
                <input type="text" class="results-note-input" data-finding-id="${r.finding_id}" value="${escapeHtml(r.reviewer_note || "")}" placeholder="Add analyst note…">
              </td>
              <td class="muted-small">${escapeHtml((r.matched_snippet || "").slice(0, 120))}</td>
              <td>
                <div class="btn-row">
                  <button type="button" class="btn btn-sm btn-result-inspect" data-finding-id="${r.finding_id}" data-wiki-id="${grp.wiki_target_id}">Inspect</button>
                  <button type="button" class="btn btn-sm btn-danger btn-result-remove" data-finding-id="${r.finding_id}">Remove</button>
                </div>
              </td>
            </tr>`
          )
          .join("");

        return `
          <div class="results-wiki-group" data-wiki-id="${grp.wiki_target_id}">
            <div class="results-wiki-group-head">
              <div>
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                  <strong style="font-family:var(--mono);color:var(--amber)">${escapeHtml(grp.wiki_url)}</strong>
                  <span class="badge">${escapeHtml(formatEngineLabel(grp.wiki_engine))}</span>
                  ${formatVerdictBadge(grp.ai_verdict, grp.ai_activity_score, true, "completed")}
                  <span class="badge badge-in-results">${grp.curated_count} finding(s)</span>
                </div>
                <div class="muted-small" style="margin-top:4px">
                  ${escapeHtml(grp.wiki_title || "-")} · IP: <code>${escapeHtml(grp.ip_address || "-")}:${escapeHtml(grp.port ?? "-")}</code>
                </div>
              </div>
              <div class="btn-row">
                <button type="button" class="btn btn-sm btn-wiki-review-more" data-wiki-id="${grp.wiki_target_id}">+ Review More</button>
                <button type="button" class="btn btn-sm btn-primary btn-wiki-export-only" data-wiki-id="${grp.wiki_target_id}">Export This Wiki</button>
                <button type="button" class="btn btn-sm btn-danger btn-wiki-remove-all" data-wiki-id="${grp.wiki_target_id}">Remove Wiki</button>
              </div>
            </div>
            <div class="table-wrap max-h-340">
              <table>
                <thead>
                  <tr>
                    <th>Severity &amp; Rule</th>
                    <th>Page &amp; Author</th>
                    <th>Tag</th>
                    <th>Reviewer Note</th>
                    <th>Snippet</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>${rowsHtml}</tbody>
              </table>
            </div>
          </div>`;
      })
      .join("");

    container.querySelectorAll(".results-tag-select").forEach((sel) => {
      sel.addEventListener("change", async () => {
        try {
          const fid = Number(sel.dataset.findingId);
          await apiPatch(`/api/results/items/${fid}`, { priority_tag: sel.value });
          const item = resultsItems.find((x) => x.finding_id === fid);
          if (item) item.priority_tag = sel.value;
          scheduleExportPreview();
        } catch (err) {
          setScopedStatus("resultsExportStatus", `Update tag failed: ${err.message}`, true);
        }
      });
    });

    container.querySelectorAll(".results-note-input").forEach((inp) => {
      inp.addEventListener("change", async () => {
        try {
          const fid = Number(inp.dataset.findingId);
          await apiPatch(`/api/results/items/${fid}`, { reviewer_note: inp.value });
          const item = resultsItems.find((x) => x.finding_id === fid);
          if (item) item.reviewer_note = inp.value;
          scheduleExportPreview();
        } catch (err) {
          setScopedStatus("resultsExportStatus", `Update note failed: ${err.message}`, true);
        }
      });
    });

    container.querySelectorAll(".btn-result-inspect").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const fid = Number(btn.dataset.findingId);
        const wid = String(btn.dataset.wikiId || "all");
        const wf = document.getElementById("reviewWikiFilter");
        if (wf && wid !== "all") {
          ensureSelectOption(wf, wid, `Wiki #${wid}`);
          wf.value = wid;
        }
        reviewWikiAutoPicked = true;
        reviewOffset = 0;
        setActivePage("review", { refresh: false });
        await loadReviewFindings({ preserveSelection: false });
        await selectReviewFinding(fid);
      });
    });

    container.querySelectorAll(".btn-result-remove").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          const fid = Number(btn.dataset.findingId);
          await apiDelete(`/api/results/items/${fid}`);
          await loadResultsPage();
        } catch (err) {
          setScopedStatus("resultsExportStatus", `Remove failed: ${err.message}`, true);
        }
      });
    });

    container.querySelectorAll(".btn-wiki-review-more").forEach((btn) => {
      btn.addEventListener("click", () => {
        const wid = String(btn.dataset.wikiId);
        const wf = document.getElementById("reviewWikiFilter");
        if (wf) {
          ensureSelectOption(wf, wid, `Wiki #${wid}`);
          wf.value = wid;
        }
        reviewWikiAutoPicked = true;
        reviewOffset = 0;
        setActivePage("review");
      });
    });

    container.querySelectorAll(".btn-wiki-export-only").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const wid = String(btn.dataset.wikiId);
        selectedResultsWikiId = wid;
        const scopeSel = document.getElementById("exportWikiScopeSelect");
        if (scopeSel) scopeSel.value = wid;
        syncExportScopeFilename();
        renderResultsWikisStrip();
        renderResultsByWiki();
        await refreshExportPreview();
        document.getElementById("resultsExportCard")?.scrollIntoView({ behavior: "smooth", block: "start" });
      });
    });

    container.querySelectorAll(".btn-wiki-remove-all").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          const wid = Number(btn.dataset.wikiId);
          const res = await apiPost("/api/results/remove", { wiki_id: wid });
          setScopedStatus("resultsExportStatus", `Removed ${res.removed_count} finding(s) for Wiki #${wid}.`);
          if (String(selectedResultsWikiId) === String(wid)) {
            selectedResultsWikiId = "all";
          }
          await loadResultsPage();
        } catch (err) {
          setScopedStatus("resultsExportStatus", `Remove wiki failed: ${err.message}`, true);
        }
      });
    });
  }

  async function loadSavedExportFiles() {
    const tbody = document.getElementById("savedExportsTableBody");
    if (!tbody) return;
    try {
      const data = await apiGet("/api/results/saved-files");
      const files = data.files || [];
      const dirEl = document.getElementById("exportServerDirLabel");
      if (dirEl && data.exports_dir) dirEl.textContent = data.exports_dir;
      if (!files.length) {
        tbody.innerHTML = '<tr><td colspan="4" class="empty-cell">No files saved to the exports directory yet.</td></tr>';
        return;
      }
      tbody.innerHTML = files
        .map(
          (f) => `
          <tr>
            <td>
              <div><code>${escapeHtml(f.relative_path)}</code></div>
              <div class="muted-small">${escapeHtml(f.full_path)}</div>
            </td>
            <td class="muted-small">${Number(f.size_bytes || 0).toLocaleString()} B</td>
            <td class="muted-small">${escapeHtml(String(f.modified_at || "").slice(0, 19).replace("T", " "))}</td>
            <td>
              <div class="btn-row">
                <a class="btn btn-sm" href="/api/results/saved-files/download?path=${encodeURIComponent(f.relative_path)}">Download</a>
                <button type="button" class="btn btn-sm btn-danger btn-delete-saved-file" data-path="${escapeHtml(f.relative_path)}">Delete</button>
              </div>
            </td>
          </tr>`
        )
        .join("");

      tbody.querySelectorAll(".btn-delete-saved-file").forEach((btn) => {
        btn.addEventListener("click", async () => {
          try {
            const p = btn.dataset.path;
            await apiDelete(`/api/results/saved-files?path=${encodeURIComponent(p)}`);
            await loadSavedExportFiles();
          } catch (err) {
            setScopedStatus("resultsExportStatus", `Delete file failed: ${err.message}`, true);
          }
        });
      });
    } catch (_ignored) {}
  }

  async function loadResultsPage() {
    try {
      const data = await apiGet("/api/results");
      resultsItems = data.results || [];
      resultsWikis = data.wikis || [];
      const catalogChanged = !exportFieldCatalog.length;
      exportFieldCatalog = data.field_catalog || [];
      exportPresets = data.presets || {};
      const dirEl = document.getElementById("exportServerDirLabel");
      if (dirEl && data.exports_dir) dirEl.textContent = data.exports_dir;

      if (catalogChanged) {
        const savedCfg = loadSavedExportConfig();
        const validKeys = new Set(exportFieldCatalog.map((f) => f.key));
        if (savedCfg) {
          if (savedCfg.format && document.getElementById("exportFormatSelect")) {
            document.getElementById("exportFormatSelect").value = savedCfg.format;
          }
          if (savedCfg.report_title != null && document.getElementById("exportReportTitle")) {
            document.getElementById("exportReportTitle").value = savedCfg.report_title;
          }
          if (savedCfg.analyst_name != null && document.getElementById("exportAnalystName")) {
            document.getElementById("exportAnalystName").value = savedCfg.analyst_name;
          }
          if (savedCfg.report_notes != null && document.getElementById("exportReportNotes")) {
            document.getElementById("exportReportNotes").value = savedCfg.report_notes;
          }
          if (savedCfg.sort_by && document.getElementById("exportSortBy")) {
            document.getElementById("exportSortBy").value = savedCfg.sort_by;
          }
          if (savedCfg.group_by && document.getElementById("exportGroupBy")) {
            document.getElementById("exportGroupBy").value = savedCfg.group_by;
          }
          if (savedCfg.snippet_max_chars != null && document.getElementById("exportSnippetMaxChars")) {
            document.getElementById("exportSnippetMaxChars").value = String(savedCfg.snippet_max_chars);
          }
          if (Array.isArray(savedCfg.fields) && savedCfg.fields.some((k) => validKeys.has(k))) {
            selectedExportFields = savedCfg.fields.filter((k) => validKeys.has(k));
          } else {
            selectedExportFields = [...(exportPresets.llm_zero_noise || exportPresets.standard || [])];
          }
          syncExportFilenameExtension();
        } else {
          selectedExportFields = [...(exportPresets.llm_zero_noise || exportPresets.standard || [])];
        }
        renderExportFieldSelector();
      }

      populateExportWikiScope();
      if (selectedResultsWikiId !== "all") {
        syncExportScopeFilename();
      }
      renderResultsWikisStrip();
      renderResultsByWiki();
      await refreshExportPreview();
      await loadSavedExportFiles();
    } catch (err) {
      setScopedStatus("resultsExportStatus", `Failed to load Results: ${err.message}`, true);
    }
  }

  async function saveResultsPerWikiToDisk() {
    try {
      const payload = currentExportPayload();
      const reqBody = {
        format: payload.format,
        fields: payload.fields,
        report_title: payload.report_title,
        analyst_name: payload.analyst_name,
        report_notes: payload.report_notes,
        sort_by: payload.sort_by,
        snippet_max_chars: payload.snippet_max_chars,
        wiki_ids: payload.wiki_id ? [payload.wiki_id] : undefined,
      };
      const res = await apiPost("/api/results/save-per-wiki", reqBody);
      const fileList = (res.files || []).map((f) => f.relative_path).join(", ");
      setScopedStatus(
        "resultsExportStatus",
        `Saved ${res.total_files} separate file(s) (${res.total_findings} findings) to disk: ${fileList}`
      );
      await loadSavedExportFiles();
    } catch (err) {
      setScopedStatus("resultsExportStatus", `Save per wiki failed: ${err.message}`, true);
    }
  }

  async function saveResultsToDisk() {
    try {
      const payload = currentExportPayload();
      const res = await apiPost("/api/results/save", payload);
      setScopedStatus(
        "resultsExportStatus",
        `Saved ${res.count} finding(s) (${res.bytes_written} bytes) to disk: ${res.full_path}`
      );
      await loadSavedExportFiles();
    } catch (err) {
      setScopedStatus("resultsExportStatus", `Save failed: ${err.message}`, true);
    }
  }

  async function fetchFullExportResponse(payload) {
    const res = await fetch("/api/results/export", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const errJson = await res.json();
        if (errJson && errJson.detail) detail = String(errJson.detail);
      } catch (_ignored) {}
      throw new Error(detail);
    }
    const text = await res.text();
    const disp = res.headers.get("content-disposition") || "";
    const match = disp.match(/filename="([^"]+)"/i);
    const filename = match ? match[1] : (payload.filename || `sentinal_wiki_results.${formatExtensionFor(payload.format)}`);
    const contentType = res.headers.get("content-type") || "application/octet-stream";
    return { text, filename, contentType };
  }

  async function downloadResultsExport() {
    try {
      const payload = currentExportPayload();
      const { text, filename, contentType } = await fetchFullExportResponse(payload);
      const blob = new Blob([text], { type: contentType });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      setScopedStatus("resultsExportStatus", `Downloaded ${filename} (${text.length} chars).`);
    } catch (err) {
      setScopedStatus("resultsExportStatus", `Download failed: ${err.message}`, true);
    }
  }

  async function saveResultsWithPicker() {
    try {
      const payload = currentExportPayload();
      const { text, filename, contentType } = await fetchFullExportResponse(payload);
      if (typeof window.showSaveFilePicker === "function") {
        const ext = formatExtensionFor(payload.format);
        const handle = await window.showSaveFilePicker({
          suggestedName: filename,
          types: [
            {
              description: `${payload.format.toUpperCase()} Export`,
              accept: { [contentType.split(";")[0]]: [`.${ext}`] },
            },
          ],
        });
        const writable = await handle.createWritable();
        await writable.write(text);
        await writable.close();
        setScopedStatus("resultsExportStatus", `Saved ${handle.name || filename} to chosen folder on disk.`);
      } else {
        await downloadResultsExport();
      }
    } catch (err) {
      if (err && err.name === "AbortError") {
        setScopedStatus("resultsExportStatus", "Save dialog cancelled.");
        return;
      }
      setScopedStatus("resultsExportStatus", `Save As failed: ${err.message}`, true);
    }
  }

  async function compileEvidenceVault() {
    try {
      setScopedStatus("resultsExportStatus", "Compiling progressive-disclosure LLM Evidence Vault…");
      const reqBody = { curated_only: resultsItems.length > 0 };
      if (selectedResultsWikiId && selectedResultsWikiId !== "all") {
        const wid = Number(selectedResultsWikiId);
        if (Number.isInteger(wid) && wid > 0) reqBody.wiki_ids = [wid];
      }
      const res = await apiPost("/api/export/evidence-vault", reqBody);
      const s = res.summary || {};
      setScopedStatus(
        "resultsExportStatus",
        `Compiled LLM Evidence Vault -> ${res.vault_dir} (verified=${s.verified_true_positives ?? 0}, suspicious=${s.corroborated_suspicious ?? 0}, greyzone=${s.needs_llm_review ?? 0}, rejected=${s.rejected_false_positives ?? 0}).`
      );
    } catch (err) {
      setScopedStatus("resultsExportStatus", `Evidence Vault compilation failed: ${err.message}`, true);
    }
  }

  // ==================== PRESET BROWSER & SELECTION ====================
  function getScanInputTokens() {
    const box = document.getElementById("scanRangesInput");
    if (!box) return [];
    return String(box.value || "")
      .split(/[\r\n,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  function syncActivePresetPills() {
    const tokens = new Set(getScanInputTokens().map((t) => t.toLowerCase()));
    document.querySelectorAll("#wikiPresetPills .preset-pill").forEach((pill) => {
      const pid = String(pill.dataset.presetId || "").toLowerCase();
      pill.classList.toggle("active", Boolean(pid && tokens.has(pid)));
    });
  }

  function appendWildcardOrInternetToken(token, description) {
    const box = document.getElementById("scanRangesInput");
    if (!box || !token) return;
    const lines = getScanInputTokens();
    const exists = lines.some((ln) => ln.toLowerCase() === token.toLowerCase());
    if (!exists) {
      lines.push(token);
      box.value = lines.join("\n");
    }
    if (!maxHostsCustomizedByUser) {
      const unlimitedEl = document.getElementById("chkUnlimitedHosts");
      if (unlimitedEl) unlimitedEl.checked = true;
      const maxHostsInput = document.getElementById("cfgPass1MaxHosts");
      if (maxHostsInput) maxHostsInput.value = "0";
    }
    syncActivePresetPills();
    renderSelectedPresetMeta();
    setStatus(description || `Added ${token}.`);
  }

  function addPresetToScanInput(preset) {
    if (!preset || !preset.preset_id) return;
    if (Number(preset.target_count || 0) === 0) {
      setStatus(`Preset ${preset.preset_id} (${preset.relative_path}) is empty.`, true);
      return;
    }
    const box = document.getElementById("scanRangesInput");
    if (!box) return;
    const lines = getScanInputTokens();
    const hadTargets = lines.length > 0;
    const exists = lines.some((ln) => ln.toLowerCase() === preset.preset_id.toLowerCase());
    if (!exists) {
      lines.push(preset.preset_id);
      box.value = lines.join("\n");
    }

    const portsInput = document.getElementById("cfgPass1Ports");
    const pPorts = (preset.ports || []).map((p) => String(p)).filter(Boolean);
    if (portsInput && !portsCustomizedByUser) {
      if (pPorts.length > 0) {
        if (!hadTargets) {
          portsInput.value = pPorts.join(",");
        } else {
          const merged = portsInput.value
            .split(/[,\s]+/)
            .map((p) => p.trim())
            .filter(Boolean);
          for (const p of pPorts) {
            if (!merged.includes(p)) merged.push(p);
          }
          portsInput.value = merged.join(",");
        }
      } else if (!hadTargets) {
        portsInput.value = DEFAULT_PASS1_PORTS;
      }
    }

    syncActivePresetPills();
    setStatus(
      `Added ${preset.preset_id} (${Number(preset.target_count || 0).toLocaleString()} target(s)).`
    );
  }

  function renderSelectedPresetMeta() {
    const sel = document.getElementById("presetFileSelect");
    const metaEl = document.getElementById("presetSelectedMeta");
    if (!sel || !metaEl) return;
    const p = presetById[sel.value];
    if (!p) {
      metaEl.textContent = availablePresets.length
        ? "No presets match the current folder/filter."
        : "No preset files found in presets/.";
      return;
    }
    const portsTxt = (p.ports || []).length ? p.ports.join(", ") : `default (${DEFAULT_PASS1_PORTS})`;
    const samples = (p.sample_ranges || []).slice(0, 3);
    const sampleHtml = samples.length
      ? ` · sample: <code>${escapeHtml(samples.join(", "))}${p.target_count > samples.length ? ", …" : ""}</code>`
      : "";
    const unlimited = Boolean(document.getElementById("chkUnlimitedHosts")?.checked);
    const maxHostsVal = Number(document.getElementById("cfgPass1MaxHosts")?.value ?? 4096);
    let capNote = "";
    if (unlimited || maxHostsVal === 0) {
      capNote = " · unlimited host streaming enabled";
    } else if (p.target_count > maxHostsVal) {
      capNote = ` · <span title="Adjust Max Hosts or enable unlimited streaming">expands up to Max Hosts (${maxHostsVal.toLocaleString()})</span>`;
    }
    const descHtml = p.description ? ` — ${escapeHtml(p.description)}` : "";
    metaEl.innerHTML =
      `<code>${escapeHtml(p.preset_id)}</code> · <code>presets/${escapeHtml(p.relative_path)}</code>` +
      ` · <strong>${Number(p.target_count || 0).toLocaleString()}</strong> target(s) · ports: <code>${escapeHtml(portsTxt)}</code>` +
      `${sampleHtml}${capNote}${descHtml}`;
  }

  function renderPresetFileSelect() {
    const groupSel = document.getElementById("presetGroupSelect");
    const searchEl = document.getElementById("presetSearchInput");
    const fileSel = document.getElementById("presetFileSelect");
    const addFolderBtn = document.getElementById("btnAddGroupPresets");
    if (!fileSel) return;

    const prevSelected = fileSel.value;
    const groupVal = groupSel ? groupSel.value : "all";
    if (addFolderBtn) {
      if (groupVal === "all") {
        addFolderBtn.textContent = `+ Add All (${availablePresets.length})`;
      } else if (groupVal === "__root__") {
        addFolderBtn.textContent = "+ Add root/*";
      } else {
        addFolderBtn.textContent = `+ Add ${groupVal}/*`;
      }
    }
    const q = (searchEl ? searchEl.value : "").trim().toLowerCase();

    const matches = availablePresets.filter((p) => {
      if (groupVal === "__root__" && p.group !== "") return false;
      if (groupVal !== "all" && groupVal !== "__root__" && p.group !== groupVal) return false;
      if (q) {
        const hay = [
          p.preset_id,
          p.label,
          p.relative_path,
          p.description,
          p.group,
          ...(p.sample_ranges || []),
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (!matches.length) {
      fileSel.innerHTML = '<option value="">No matching presets</option>';
      renderSelectedPresetMeta();
      return;
    }

    const MAX_OPTIONS = 500;
    const shown = matches.slice(0, MAX_OPTIONS);
    fileSel.innerHTML =
      shown
        .map((p) => {
          const grpTag = p.group || "root";
          const countTxt = Number(p.target_count || 0).toLocaleString();
          const text = `[${grpTag}] ${p.label} (${countTxt}) — ${p.relative_path}`;
          return `<option value="${escapeHtml(p.preset_id)}">${escapeHtml(text)}</option>`;
        })
        .join("") +
      (matches.length > MAX_OPTIONS
        ? `<option value="" disabled>Showing ${MAX_OPTIONS} of ${matches.length} — type filter to narrow</option>`
        : "");

    if (prevSelected && shown.some((p) => p.preset_id === prevSelected)) {
      fileSel.value = prevSelected;
    } else {
      fileSel.value = shown[0].preset_id;
    }
    renderSelectedPresetMeta();
  }

  function renderPresetsUi(data) {
    availablePresets = data.presets || [];
    availablePresetGroups = data.groups || [];
    presetById = {};
    for (const p of availablePresets) {
      presetById[p.preset_id] = p;
    }

    const summaryEl = document.getElementById("presetDirSummary");
    if (summaryEl) {
      summaryEl.textContent = `${availablePresets.length.toLocaleString()} file(s) in presets/`;
    }

    const groupSel = document.getElementById("presetGroupSelect");
    if (groupSel) {
      const prevGroup = groupSel.value || "all";
      groupSel.innerHTML =
        `<option value="all">All Folders (${availablePresets.length})</option>` +
        availablePresetGroups
          .map(
            (g) =>
              `<option value="${escapeHtml(g.value)}">${escapeHtml(g.label)} (${Number(g.count || 0)})</option>`
          )
          .join("");
      const hasPrev = Array.from(groupSel.options).some((opt) => opt.value === prevGroup);
      groupSel.value = hasPrev ? prevGroup : "all";
    }

    const pillsEl = document.getElementById("wikiPresetPills");
    if (pillsEl) {
      const rootPresets = availablePresets.filter((p) => p.group === "");
      const quickList = (rootPresets.length ? rootPresets : availablePresets).slice(0, 12);
      pillsEl.innerHTML = quickList.length
        ? quickList
            .map((p) => {
              const title = `${p.preset_id} (${Number(p.target_count || 0).toLocaleString()} target(s)) — presets/${p.relative_path}`;
              return `<button type="button" class="preset-pill" data-preset-id="${escapeHtml(p.preset_id)}" title="${escapeHtml(title)}">${escapeHtml(p.label)}</button>`;
            })
            .join("")
        : '<span class="muted-small">No preset files in presets/.</span>';

      pillsEl.querySelectorAll(".preset-pill").forEach((pill) => {
        pill.addEventListener("click", () => {
          const p = presetById[pill.dataset.presetId];
          if (p) addPresetToScanInput(p);
        });
      });
    }

    renderPresetFileSelect();
    syncActivePresetPills();
  }

  async function loadPresets(showFeedback = false) {
    try {
      const data = await apiGet("/api/presets");
      renderPresetsUi(data);
      if (showFeedback) {
        setStatus(`Reloaded ${(data.presets || []).length.toLocaleString()} preset(s) from presets/.`);
      }
    } catch (err) {
      const summaryEl = document.getElementById("presetDirSummary");
      if (summaryEl) summaryEl.textContent = "failed to load";
      const metaEl = document.getElementById("presetSelectedMeta");
      if (metaEl) metaEl.textContent = `Could not load presets: ${err.message}`;
    }
  }

  // ==================== EVENT BINDINGS ====================
  function bindEvents() {
    document.getElementById("cfgPass1Ports")?.addEventListener("input", () => {
      portsCustomizedByUser = true;
    });

    document.getElementById("cfgPass1MaxHosts")?.addEventListener("input", (e) => {
      maxHostsCustomizedByUser = true;
      const val = Number(e.target.value);
      const unlimitedEl = document.getElementById("chkUnlimitedHosts");
      if (unlimitedEl && e.target.value !== "" && Number.isFinite(val)) {
        unlimitedEl.checked = val === 0;
      }
      renderSelectedPresetMeta();
    });

    document.getElementById("chkUnlimitedHosts")?.addEventListener("change", (e) => {
      maxHostsCustomizedByUser = true;
      const maxHostsEl = document.getElementById("cfgPass1MaxHosts");
      if (maxHostsEl) {
        if (e.target.checked) {
          maxHostsEl.value = "0";
        } else if (Number(maxHostsEl.value) === 0) {
          maxHostsEl.value = "4096";
        }
      }
      renderSelectedPresetMeta();
    });

    document.getElementById("scanRangesInput")?.addEventListener("input", (e) => {
      const portsInput = document.getElementById("cfgPass1Ports");
      if (!String(e.target.value || "").trim() && portsInput && !portsCustomizedByUser) {
        portsInput.value = DEFAULT_PASS1_PORTS;
      }
      syncActivePresetPills();
    });

    document.getElementById("btnClearScanRanges")?.addEventListener("click", () => {
      const box = document.getElementById("scanRangesInput");
      if (box) box.value = "";
      const portsInput = document.getElementById("cfgPass1Ports");
      if (portsInput && !portsCustomizedByUser) {
        portsInput.value = DEFAULT_PASS1_PORTS;
      }
      syncActivePresetPills();
      setStatus("Cleared target ranges.");
    });

    document.getElementById("presetGroupSelect")?.addEventListener("change", renderPresetFileSelect);
    document.getElementById("presetSearchInput")?.addEventListener("input", renderPresetFileSelect);
    document.getElementById("presetSearchInput")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        const sel = document.getElementById("presetFileSelect");
        const p = sel ? presetById[sel.value] : null;
        if (p) addPresetToScanInput(p);
      }
    });
    document.getElementById("presetFileSelect")?.addEventListener("change", renderSelectedPresetMeta);
    document.getElementById("presetFileSelect")?.addEventListener("dblclick", () => {
      const sel = document.getElementById("presetFileSelect");
      const p = sel ? presetById[sel.value] : null;
      if (p) addPresetToScanInput(p);
    });
    document.getElementById("btnAddSelectedPreset")?.addEventListener("click", () => {
      const sel = document.getElementById("presetFileSelect");
      const p = sel ? presetById[sel.value] : null;
      if (p) addPresetToScanInput(p);
    });
    document.getElementById("btnAddGroupPresets")?.addEventListener("click", () => {
      const groupVal = document.getElementById("presetGroupSelect")?.value || "all";
      if (groupVal === "all") {
        appendWildcardOrInternetToken(
          "preset:all",
          `Added preset:all to scan across all ${availablePresets.length.toLocaleString()} preset file(s).`
        );
      } else if (groupVal === "__root__") {
        appendWildcardOrInternetToken("preset:root/*", "Added preset:root/* to scan root preset files.");
      } else {
        appendWildcardOrInternetToken(
          `preset:${groupVal}/*`,
          `Added preset:${groupVal}/* to scan all presets in ${groupVal}/.`
        );
      }
    });
    document.getElementById("btnAddAllPresets")?.addEventListener("click", () => {
      appendWildcardOrInternetToken(
        "preset:all",
        `Added preset:all to scan across all ${availablePresets.length.toLocaleString()} preset file(s).`
      );
    });
    document.getElementById("btnAddWholeInternet")?.addEventListener("click", () => {
      appendWildcardOrInternetToken(
        "0.0.0.0/0",
        "Added 0.0.0.0/0 (whole public IPv4 space; reserved/private bogons automatically excluded)."
      );
    });
    document.getElementById("btnReloadPresets")?.addEventListener("click", () => loadPresets(true));

    document.getElementById("btnStartTwoPass")?.addEventListener("click", () => {
      const autoP2 = Boolean(document.getElementById("chkAutoPass2")?.checked ?? true);
      launchPass1(autoP2);
    });
    document.getElementById("btnStartPass1Only")?.addEventListener("click", () => launchPass1(false));
    document.getElementById("btnCrawlSelected")?.addEventListener("click", crawlSelectedWikis);
    document.getElementById("btnCrawlUnverified")?.addEventListener("click", crawlAllUnverified);
    document.getElementById("btnRefreshWikis")?.addEventListener("click", refreshDashboard);

    document.getElementById("btnSelectUnverifiedWikis")?.addEventListener("click", () => {
      for (const w of lastLoadedWikis) {
        if (!w.ai_verdict || w.ai_verdict === "unverified") {
          selectedWikiIdsForPass2.add(Number(w.id));
        }
      }
      renderWikisTableRows(lastLoadedWikis);
    });
    document.getElementById("btnSelectAllVisibleWikis")?.addEventListener("click", () => {
      for (const w of lastLoadedWikis) {
        selectedWikiIdsForPass2.add(Number(w.id));
      }
      renderWikisTableRows(lastLoadedWikis);
    });
    document.getElementById("btnClearSelectedWikis")?.addEventListener("click", () => {
      selectedWikiIdsForPass2.clear();
      renderWikisTableRows(lastLoadedWikis);
    });
    document.getElementById("chkSelectAllWikisHeader")?.addEventListener("change", (e) => {
      for (const w of lastLoadedWikis) {
        if (e.target.checked) selectedWikiIdsForPass2.add(Number(w.id));
        else selectedWikiIdsForPass2.delete(Number(w.id));
      }
      renderWikisTableRows(lastLoadedWikis);
    });

    document.getElementById("groupWikisBy")?.addEventListener("change", () => {
      renderWikisTableRows(lastLoadedWikis);
    });
    document.getElementById("filterWikiSearch")?.addEventListener("input", () => {
      if (wikiSearchDebounce) clearTimeout(wikiSearchDebounce);
      wikiSearchDebounce = setTimeout(() => {
        loadWikisTable();
      }, 220);
    });

    document.getElementById("btnPauseJob")?.addEventListener("click", () => controlActiveJob("pause"));
    document.getElementById("btnResumeJob")?.addEventListener("click", () => controlActiveJob("resume"));
    document.getElementById("btnStopJob")?.addEventListener("click", () => controlActiveJob("stop"));
    document.getElementById("btnResumeSelectedPass1")?.addEventListener("click", () => {
      const selId = document.getElementById("resumablePass1Select")?.value;
      if (selId) resumePass1JobById(selId);
    });
    document.getElementById("btnClearProcessedEndpoints")?.addEventListener("click", clearProcessedEndpointsHistory);
    document.getElementById("chkSkipProcessed")?.addEventListener("change", () => {
      persistWorkerPrefs(getPass1WorkerCount(), getPass2WorkerCount());
    });
    document.getElementById("chkNatSafeSyn")?.addEventListener("change", () => {
      updateWorkerHint();
      persistWorkerPrefs(getPass1WorkerCount(), getPass2WorkerCount());
    });

    ["scanPass1Workers", "cfgPass1Concurrency"].forEach((id) => {
      const el = document.getElementById(id);
      if (!el) return;
      el.addEventListener("input", () => syncPass1WorkerInputs(el.value, { sourceId: id, clampSource: false }));
      el.addEventListener("change", () => syncPass1WorkerInputs(el.value, { sourceId: id, clampSource: true }));
    });
    ["scanPass2Workers", "cfgPass2Concurrency", "tablePass2Workers"].forEach((id) => {
      const el = document.getElementById(id);
      if (!el) return;
      el.addEventListener("input", () => syncPass2WorkerInputs(el.value, { sourceId: id, clampSource: false }));
      el.addEventListener("change", () => syncPass2WorkerInputs(el.value, { sourceId: id, clampSource: true }));
    });

    document.getElementById("btnClearTelemetry")?.addEventListener("click", () => {
      const feed = document.getElementById("telemetryFeed");
      if (feed) feed.innerHTML = "";
    });

    document.querySelectorAll("#verdictFilterPills .filter-pill").forEach((pill) => {
      pill.addEventListener("click", () => {
        document.querySelectorAll("#verdictFilterPills .filter-pill").forEach((el) => el.classList.remove("active"));
        pill.classList.add("active");
        currentVerdictFilter = pill.dataset.verdict || "all";
        loadWikisTable();
      });
    });

    document.getElementById("chkShowNonWiki")?.addEventListener("change", loadWikisTable);
    document.getElementById("filterWikiEngine")?.addEventListener("change", loadWikisTable);

    document.getElementById("btnCloseDrawer")?.addEventListener("click", () => {
      selectedWikiId = null;
      document.getElementById("wikiInspectionDrawer").classList.add("hidden");
    });
    document.getElementById("btnDrawerRecrawl")?.addEventListener("click", () => {
      if (selectedWikiId) recrawlWiki(selectedWikiId);
    });

    document.querySelectorAll("#detailedWorkbenchTabs .subtab").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.tab;
        document.querySelectorAll("#detailedWorkbenchTabs .subtab").forEach((b) => b.classList.remove("active"));
        document.querySelectorAll("#detailedWorkbenchTabs .subtab-panel").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        document.getElementById(target)?.classList.add("active");
      });
    });

    document.getElementById("matrixFamilyFilter")?.addEventListener("change", () => {
      if (currentWikiDetail) renderTabMatrix(currentWikiDetail);
    });
    document.getElementById("matrixLaneFilter")?.addEventListener("change", () => {
      if (currentWikiDetail) renderTabMatrix(currentWikiDetail);
    });
    document.getElementById("chkOnlyHitRules")?.addEventListener("change", () => {
      if (currentWikiDetail) renderTabMatrix(currentWikiDetail);
    });
    document.getElementById("diffPageSelect")?.addEventListener("change", (e) => {
      loadDiffRevisionsForPage(Number(e.target.value));
    });
    document.getElementById("diffRevisionSelect")?.addEventListener("change", (e) => {
      loadSingleRevisionDiff(Number(e.target.value));
    });

    document.getElementById("btnRunDryProbe")?.addEventListener("click", async () => {
      const out = document.getElementById("probeResultOutput");
      try {
        const res = await apiPost("/api/inspect-payload", {
          url: document.getElementById("probeUrlInput").value,
          author_handle: document.getElementById("probeAuthorInput").value,
          text: document.getElementById("probeTextInput").value,
        });
        out.textContent = JSON.stringify(res, null, 2);
      } catch (err) {
        out.textContent = `Probe error: ${err.message}`;
      }
    });

    document.querySelectorAll("#globalCatalogDetails .catalog-tabs .subtab").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.catalogTab;
        document.querySelectorAll("#globalCatalogDetails .catalog-tabs .subtab").forEach((b) => b.classList.remove("active"));
        document.querySelectorAll("#globalCatalogDetails .subtab-panel").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        document.getElementById(target)?.classList.add("active");
      });
    });

    // Review Page Events
    document.getElementById("reviewWikiSearchInput")?.addEventListener("input", renderReviewWikisGrid);
    document.getElementById("btnReviewAllWikis")?.addEventListener("click", () => {
      const wf = document.getElementById("reviewWikiFilter");
      if (wf) wf.value = "all";
      const ruleSel = document.getElementById("reviewRuleFilter");
      if (ruleSel) ruleSel.value = "all";
      reviewWikiAutoPicked = true;
      reviewOffset = 0;
      checkedFindingIds.clear();
      loadReviewFindings({ preserveSelection: false });
    });
    document.getElementById("reviewSearchInput")?.addEventListener("input", () => {
      if (reviewSearchDebounce) clearTimeout(reviewSearchDebounce);
      reviewSearchDebounce = setTimeout(() => {
        reviewOffset = 0;
        loadReviewFindings({ preserveSelection: true });
      }, 220);
    });
    document.getElementById("reviewWikiFilter")?.addEventListener("change", () => {
      reviewWikiAutoPicked = true;
      const ruleSel = document.getElementById("reviewRuleFilter");
      if (ruleSel) ruleSel.value = "all";
      reviewOffset = 0;
      checkedFindingIds.clear();
      loadReviewFindings({ preserveSelection: false });
    });
    [
      "reviewSeverityFilter",
      "reviewFamilyFilter",
      "reviewRuleFilter",
      "reviewStatusFilter",
      "reviewSortSelect",
    ].forEach((id) => {
      document.getElementById(id)?.addEventListener("change", () => {
        reviewOffset = 0;
        loadReviewFindings({ preserveSelection: true });
      });
    });
    document.getElementById("reviewPageSize")?.addEventListener("change", (e) => {
      reviewLimit = Number(e.target.value || 250);
      reviewOffset = 0;
      loadReviewFindings({ preserveSelection: true });
    });
    document.getElementById("btnReviewPrevPage")?.addEventListener("click", () => {
      reviewOffset = Math.max(0, reviewOffset - reviewLimit);
      loadReviewFindings({ preserveSelection: false });
    });
    document.getElementById("btnReviewNextPage")?.addEventListener("click", () => {
      reviewOffset += reviewLimit;
      loadReviewFindings({ preserveSelection: false });
    });
    document.getElementById("btnReviewRefresh")?.addEventListener("click", () => {
      loadReviewFindings({ preserveSelection: true });
    });
    document.getElementById("btnReviewResetFilters")?.addEventListener("click", () => {
      const searchEl = document.getElementById("reviewSearchInput");
      if (searchEl) searchEl.value = "";
      ["reviewWikiFilter", "reviewSeverityFilter", "reviewFamilyFilter", "reviewRuleFilter", "reviewStatusFilter"].forEach(
        (id) => {
          const el = document.getElementById(id);
          if (el) el.value = "all";
        }
      );
      const sortEl = document.getElementById("reviewSortSelect");
      if (sortEl) sortEl.value = "confidence";
      reviewWikiAutoPicked = true;
      reviewOffset = 0;
      checkedFindingIds.clear();
      loadReviewFindings({ preserveSelection: false });
    });
    document.getElementById("chkReviewSelectAll")?.addEventListener("change", (e) => {
      const check = Boolean(e.target.checked);
      for (const f of reviewFindings) {
        if (check) checkedFindingIds.add(f.id);
        else checkedFindingIds.delete(f.id);
      }
      renderReviewFindingsList();
    });
    document.getElementById("btnReviewAddSelected")?.addEventListener("click", () => bulkAddToResults(false));
    document.getElementById("btnReviewAddFiltered")?.addEventListener("click", () => bulkAddToResults(true));
    document.getElementById("btnReviewRemoveSelected")?.addEventListener("click", bulkRemoveFromResults);
    document.getElementById("btnReviewToggleSingle")?.addEventListener("click", () => {
      if (!selectedFindingId || !selectedFindingDossier) return;
      const curIn = Boolean(selectedFindingDossier.finding?.in_results);
      toggleSingleFindingInResults(selectedFindingId, !curIn);
    });
    document.getElementById("btnReviewSaveNote")?.addEventListener("click", saveSelectedFindingNote);
    document.getElementById("btnReviewPrevFinding")?.addEventListener("click", () => {
      const idx = reviewFindings.findIndex((f) => Number(f.id) === Number(selectedFindingId));
      if (idx > 0) selectReviewFinding(reviewFindings[idx - 1].id);
    });
    document.getElementById("btnReviewNextFinding")?.addEventListener("click", () => {
      const idx = reviewFindings.findIndex((f) => Number(f.id) === Number(selectedFindingId));
      if (idx >= 0 && idx < reviewFindings.length - 1) selectReviewFinding(reviewFindings[idx + 1].id);
    });
    document.querySelectorAll("#reviewRevTabs .subtab").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.revTab;
        document.querySelectorAll("#reviewRevTabs .subtab").forEach((b) => b.classList.remove("active"));
        ["revPanePost", "revPaneClean", "revPaneDiff", "revPaneRaw", "revPaneTimeline"].forEach((pid) => {
          document.getElementById(pid)?.classList.remove("active");
        });
        btn.classList.add("active");
        document.getElementById(target)?.classList.add("active");
      });
    });

    // Results Page Events
    document.getElementById("btnResultsClearAll")?.addEventListener("click", async () => {
      try {
        const res = await apiPost("/api/results/remove", { clear_all: true });
        updateNavBadges(null, res.curated_count);
        setScopedStatus("resultsExportStatus", "Cleared all findings from Results.");
        await loadResultsPage();
      } catch (err) {
        setScopedStatus("resultsExportStatus", `Clear failed: ${err.message}`, true);
      }
    });
    document.getElementById("exportFormatSelect")?.addEventListener("change", () => {
      syncExportFilenameExtension();
      scheduleExportPreview();
    });
    ["exportSortBy", "exportGroupBy", "exportSnippetMaxChars"].forEach((id) => {
      document.getElementById(id)?.addEventListener("change", scheduleExportPreview);
    });
    ["exportReportTitle", "exportAnalystName", "exportReportNotes"].forEach((id) => {
      document.getElementById(id)?.addEventListener("input", scheduleExportPreview);
    });
    document.querySelectorAll(".export-preset-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const preset = btn.dataset.preset;
        if (exportPresets[preset]) {
          selectedExportFields = [...exportPresets[preset]];
          renderExportFieldSelector();
          scheduleExportPreview();
        }
      });
    });
    document.getElementById("btnRefreshExportPreview")?.addEventListener("click", refreshExportPreview);
    document.getElementById("btnCopyExportPreview")?.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(lastPreviewContent || "");
        setScopedStatus("resultsExportStatus", "Copied export preview to clipboard.");
      } catch (_ignored) {
        setScopedStatus("resultsExportStatus", "Clipboard write not available.", true);
      }
    });
    document.getElementById("btnSaveResultsToDisk")?.addEventListener("click", saveResultsToDisk);
    document.getElementById("btnCompileEvidenceVault")?.addEventListener("click", compileEvidenceVault);
    document.getElementById("btnSaveResultsPerWiki")?.addEventListener("click", saveResultsPerWikiToDisk);
    document.getElementById("btnSaveResultsPicker")?.addEventListener("click", saveResultsWithPicker);
    document.getElementById("btnDownloadResultsExport")?.addEventListener("click", downloadResultsExport);
    document.getElementById("btnRefreshSavedFiles")?.addEventListener("click", loadSavedExportFiles);
    document.getElementById("exportWikiScopeSelect")?.addEventListener("change", (e) => {
      selectedResultsWikiId = String(e.target.value || "all");
      syncExportScopeFilename();
      renderResultsWikisStrip();
      renderResultsByWiki();
      refreshExportPreview();
    });
  }

  async function loadRuleCatalog() {
    try {
      const data = await apiGet("/api/rules");
      const rules = data.rules || [];
      const seqs = data.sequences || [];
      const countsEl = document.getElementById("globalCatalogCounts");
      if (countsEl) {
        countsEl.textContent = `${rules.length} SIG_* Rules across 5 Families · ${seqs.length} Embedded 7-Round Benchmark Sequences`;
      }
      const rBody = document.getElementById("globalRulesTableBody");
      if (rBody) {
        rBody.innerHTML = rules
          .map(
            (r) => `
          <tr>
            <td><code>${escapeHtml(r.rule_id)}</code><div class="muted-small">${escapeHtml(r.name)}</div><div class="muted-small">${escapeHtml(r.description || "")}</div></td>
            <td class="muted-small">${escapeHtml(r.wiki_tier)}</td>
            <td class="muted-small">${escapeHtml(r.family)}</td>
            <td><span class="badge">${escapeHtml(r.technique_lane)}</span></td>
            <td><span class="badge sev-${escapeHtml(r.severity)}">${escapeHtml(r.severity)}</span></td>
            <td>${Number(r.base_confidence || 0).toFixed(2)}</td>
          </tr>`
          )
          .join("");
      }
      const sBody = document.getElementById("globalSeqsTableBody");
      if (sBody) {
        sBody.innerHTML = seqs
          .map(
            (s) => `
          <tr>
            <td>${escapeHtml(s.seq_id)}</td>
            <td><code>${escapeHtml(s.family)}</code></td>
            <td>${escapeHtml(s.num_occurrences)}</td>
            <td class="muted-small">${escapeHtml((s.rounds || []).join(" -> "))}</td>
            <td class="muted-small">${escapeHtml(s.inferred_prompt)}</td>
          </tr>`
          )
          .join("");
      }
    } catch (_ignored) {}
  }

  // ==================== BOOTSTRAP ====================
  initUiMode();
  initWorkerInputs();
  initPageNav();
  bindEvents();
  connectTelemetryWs();
  loadPresets();
  refreshDashboard();
  loadRuleCatalog();
  if (activePage === "review") {
    loadReviewFindings({ preserveSelection: false });
  } else if (activePage === "results") {
    loadResultsPage();
  }
})();
