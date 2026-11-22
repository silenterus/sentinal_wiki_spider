"""Real-time Rich CLI progress & event logger for Pass 2 deep wiki crawls."""

from __future__ import annotations

import re
import threading
import time
from datetime import datetime
from typing import Any

from rich.console import Console
from rich.markup import escape

_STACKTRACE_STRIP_RE = re.compile(r"(?<!\s)\s*Stacktrace:.*", re.IGNORECASE | re.DOTALL)
_SESSION_INFO_STRIP_RE = re.compile(r"(?<!\s)\s*\(Session info:[^)]*\)", re.IGNORECASE)
_MSG_PREFIX_STRIP_RE = re.compile(r"^(?:Message:\s*|unknown error:\s*)+", re.IGNORECASE)


def _clean_error_text(text: str | None, max_len: int = 180) -> str:
    raw = str(text or "")
    cleaned = _STACKTRACE_STRIP_RE.sub("", raw)
    cleaned = _SESSION_INFO_STRIP_RE.sub("", cleaned)
    cleaned = " ".join(cleaned.split()).strip()
    cleaned = _MSG_PREFIX_STRIP_RE.sub("", cleaned).strip()
    return _shorten(cleaned or "request failed", max_len)


def format_duration(seconds: float) -> str:
    """Format an elapsed duration in seconds into a compact human-readable string."""
    sec = max(0.0, float(seconds))
    if sec < 60.0:
        return f"{sec:.1f}s"
    total_int = int(sec)
    hours, rem = divmod(total_int, 3600)
    minutes, secs = divmod(rem, 60)
    if hours > 0:
        return f"{hours}h{minutes:02d}m{secs:02d}s"
    return f"{minutes}m{secs:02d}s"


def _shorten(text: str | None, max_len: int = 160) -> str:
    clean = " ".join(str(text or "").split())
    if len(clean) <= max_len:
        return clean
    return clean[: max(1, max_len - 3)].rstrip() + "..."


class CLICrawlLogger:
    """Thread-safe Rich CLI callback rendering Pass 2 orchestrator events in real time."""

    def __init__(
        self,
        console: Console,
        *,
        verbose: bool = False,
        quiet: bool = False,
        summary_interval_wikis: int = 10,
        summary_interval_sec: float = 30.0,
    ) -> None:
        self.console = console
        self.verbose = bool(verbose)
        self.quiet = bool(quiet)
        self.summary_interval_wikis = max(1, int(summary_interval_wikis))
        self.summary_interval_sec = max(1.0, float(summary_interval_sec))

        self._lock = threading.Lock()
        self._started_at = time.monotonic()
        self._last_stats_at = self._started_at
        self._last_stats_wikis = 0

        self.job_id: int | None = None
        self.wikis_planned: int = 0
        self.wikis_finished: int = 0
        self.wikis_ai: int = 0
        self.wikis_probe: int = 0
        self.wikis_clean: int = 0
        self.wikis_restricted: int = 0
        self.wikis_rejected: int = 0
        self.wikis_failed: int = 0
        self.pages_crawled: int = 0
        self.revisions_extracted: int = 0
        self.findings_detected: int = 0
        self.page_errors: int = 0

        self._primary_outcome_by_id: dict[int, str] = {}
        self._errored_wiki_ids: set[int] = set()

    def _now_ts(self) -> str:
        return datetime.now().strftime("%H:%M:%S")

    def format_elapsed(self) -> str:
        return format_duration(time.monotonic() - self._started_at)

    def stats_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "job_id": self.job_id,
                "wikis_planned": self.wikis_planned,
                "wikis_finished": self.wikis_finished,
                "wikis_ai": self.wikis_ai,
                "wikis_probe": self.wikis_probe,
                "wikis_clean": self.wikis_clean,
                "wikis_restricted": self.wikis_restricted,
                "wikis_rejected": self.wikis_rejected,
                "wikis_failed": self.wikis_failed,
                "pages_crawled": self.pages_crawled,
                "revisions_extracted": self.revisions_extracted,
                "findings_detected": self.findings_detected,
                "page_errors": self.page_errors,
                "elapsed_sec": round(time.monotonic() - self._started_at, 2),
            }

    def _write_line_locked(self, tag: str, style: str, body: str) -> None:
        ts = self._now_ts()
        self.console.print(
            f"[dim]{ts}[/dim] [{style}]{tag:<7}[/{style}] {body}",
            highlight=False,
            soft_wrap=True,
        )
        try:
            self.console.file.flush()
        except Exception:
            pass

    def log_phase(self, tag: str, message: str, *, style: str = "bold cyan", force: bool = False) -> None:
        """Emit a timestamped CLI lifecycle log line (escaped safely for Rich markup)."""
        if self.quiet and not force:
            return
        with self._lock:
            self._write_line_locked(tag, style, escape(message))

    def log_info(self, message: str, *, tag: str = "INFO", force: bool = False) -> None:
        self.log_phase(tag, message, style="cyan", force=force)

    def log_warn(self, message: str, *, tag: str = "WARN", force: bool = True) -> None:
        self.log_phase(tag, message, style="yellow", force=force)

    def log_error(self, message: str, *, tag: str = "ERROR", force: bool = True) -> None:
        self.log_phase(tag, message, style="bold red", force=force)

    def _classify_outcome_bucket(self, verdict: str, pass2_status: str) -> str:
        if verdict in ("confirmed_ai_swarm", "suspected_ai_activity"):
            return "ai"
        if verdict == "post_disclosure_probe":
            return "probe"
        if verdict in ("requires_login", "bot_challenged") or pass2_status in (
            "requires_login",
            "bot_challenged",
        ):
            return "restricted"
        if verdict == "rejected_non_wiki" or pass2_status == "rejected_catchall":
            return "rejected"
        if pass2_status == "failed":
            return "failed"
        return "clean"

    def _adjust_bucket_locked(self, bucket: str, delta: int) -> None:
        if bucket == "ai":
            self.wikis_ai = max(0, self.wikis_ai + delta)
        elif bucket == "probe":
            self.wikis_probe = max(0, self.wikis_probe + delta)
        elif bucket == "restricted":
            self.wikis_restricted = max(0, self.wikis_restricted + delta)
        elif bucket == "rejected":
            self.wikis_rejected = max(0, self.wikis_rejected + delta)
        elif bucket == "failed":
            self.wikis_failed = max(0, self.wikis_failed + delta)
        else:
            self.wikis_clean = max(0, self.wikis_clean + delta)

    def _maybe_emit_stats_locked(self, *, force: bool = False) -> None:
        if self.quiet or self.wikis_planned <= 1:
            return
        now = time.monotonic()
        if not force:
            if self.wikis_finished <= 0 or self.wikis_finished >= self.wikis_planned:
                return
            due_count = (self.wikis_finished - self._last_stats_wikis) >= self.summary_interval_wikis
            due_time = (now - self._last_stats_at) >= self.summary_interval_sec
            if not (due_count or due_time):
                return
        self._last_stats_at = now
        self._last_stats_wikis = self.wikis_finished
        elapsed = max(0.001, now - self._started_at)
        pct = (100.0 * self.wikis_finished / self.wikis_planned) if self.wikis_planned > 0 else 0.0
        rate_per_min = self.wikis_finished / (elapsed / 60.0)
        self._write_line_locked(
            "STATS",
            "bold blue",
            (
                f"Progress: [bold]{self.wikis_finished}/{self.wikis_planned}[/bold] wikis ({pct:.1f}%) | "
                f"ai={self.wikis_ai} clean={self.wikis_clean} probe={self.wikis_probe} "
                f"restricted={self.wikis_restricted} rejected={self.wikis_rejected} failed={self.wikis_failed} | "
                f"pages={self.pages_crawled} errors={self.page_errors} findings={self.findings_detected} | "
                f"elapsed={format_duration(elapsed)} ({rate_per_min:.1f} wikis/min)"
            ),
        )

    def __call__(self, event: dict[str, Any]) -> None:
        """Handle an orchestrator event dict emitted by `execute_pass2_crawl_async`."""
        if not isinstance(event, dict):
            return
        ev_type = str(event.get("event") or "").strip()
        if not ev_type:
            return

        with self._lock:
            if ev_type == "pass2_started":
                self._started_at = time.monotonic()
                self._last_stats_at = self._started_at
                self._last_stats_wikis = 0
                self.job_id = event.get("pass2_job_id")
                self.wikis_planned = int(event.get("wikis_planned") or 0)
                if self.quiet:
                    return
                eng = escape(str(event.get("browser_engine") or "selenium"))
                pool = int(event.get("browser_pool_size") or 1)
                conc = int(event.get("concurrency") or 1)
                max_p = int(event.get("max_pages_per_wiki") or 0)
                max_d = event.get("max_depth")
                pool_txt = f" (pool={pool})" if eng != "httpx" else ""
                depth_txt = f", max_depth={max_d}" if max_d is not None else ""
                self._write_line_locked(
                    "JOB",
                    "bold cyan",
                    (
                        f"Pass 2 job #{self.job_id} started: planned={self.wikis_planned} wiki(s), "
                        f"engine={eng}{pool_txt}, workers={conc}, max_pages={max_p}{depth_txt}"
                    ),
                )
                aliases = int(event.get("clustered_aliases_count") or 0)
                if aliases > 0:
                    self._write_line_locked(
                        "INFO",
                        "cyan",
                        f"Deduplicated {aliases} host-cluster alias(es) -> {self.wikis_planned} primary wiki target(s)",
                    )
                return

            if ev_type == "pass2_browser_fallback":
                req = escape(str(event.get("requested_browser_engine") or "selenium"))
                act = escape(str(event.get("active_browser_engine") or "httpx"))
                err = escape(_clean_error_text(event.get("error"), 180))
                self._write_line_locked(
                    "WARN",
                    "bold yellow",
                    f"Browser engine '{req}' unavailable ({err}); falling back to '{act}'",
                )
                return

            if ev_type == "pass2_browser_status":
                status = str(event.get("status") or "").lower()
                kind = escape(str(event.get("browser_kind") or event.get("browser_engine") or "browser"))
                w_idx = event.get("worker_index")
                p_size = event.get("pool_size")
                worker_tag = f" worker {w_idx}/{p_size}" if (w_idx and p_size) else ""
                mode = "headless " if event.get("headless", True) else ""
                if status == "error":
                    err = escape(_clean_error_text(event.get("error"), 200))
                    self._write_line_locked(
                        "ERROR",
                        "bold red",
                        f"Browser {kind}{worker_tag} failed to launch: {err}",
                    )
                elif status == "downloading_driver":
                    if not self.quiet:
                        err = escape(_clean_error_text(event.get("error"), 140))
                        self._write_line_locked(
                            "BROWSER",
                            "yellow",
                            f"Primary {kind}{worker_tag} driver launch failed ({err}); installing via webdriver-manager...",
                        )
                elif status == "starting":
                    if not self.quiet:
                        self._write_line_locked(
                            "BROWSER",
                            "cyan",
                            f"Launching {mode}{kind}{worker_tag}...",
                        )
                elif status == "ready":
                    if not self.quiet:
                        elapsed = event.get("elapsed_sec")
                        el_txt = f" ({float(elapsed):.1f}s)" if elapsed is not None else ""
                        self._write_line_locked(
                            "BROWSER",
                            "green",
                            f"Ready: {mode}{kind}{worker_tag}{el_txt}",
                        )
                return

            if ev_type == "pass2_dns_resolving":
                if self.quiet:
                    return
                cnt = int(event.get("unresolved_hosts") or 0)
                self._write_line_locked(
                    "DNS",
                    "cyan",
                    f"Resolving DNS for {cnt} target host(s) for shared-IP rate limiting...",
                )
                return

            if ev_type == "pass2_dns_progress":
                if self.quiet:
                    return
                chk = int(event.get("checked_hosts") or 0)
                tot = int(event.get("total_hosts") or 0)
                res = int(event.get("resolved_hosts") or 0)
                unres = int(event.get("unresolved_hosts") or 0)
                el = float(event.get("elapsed_sec") or 0.0)
                self._write_line_locked(
                    "DNS",
                    "dim cyan",
                    f"Resolving DNS: {chk}/{tot} host(s) ({res} resolved, {unres} unresolved, {el:.1f}s)...",
                )
                return

            if ev_type == "pass2_dns_resolved":
                if self.quiet:
                    return
                tot = int(event.get("total_hosts") or 0)
                res = int(event.get("resolved_hosts") or 0)
                unres = int(event.get("unresolved_hosts") or 0)
                el = float(event.get("elapsed_sec") or 0.0)
                self._write_line_locked(
                    "DNS",
                    "cyan",
                    f"Resolved {res}/{tot} target host(s) ({unres} unresolved) in {el:.1f}s",
                )
                return

            if ev_type == "pass2_network_plan":
                if self.quiet:
                    return
                planned = int(event.get("wikis_planned") or 0)
                nets = int(event.get("distinct_networks") or 0)
                slots = int(event.get("active_workers") or 1)
                self._write_line_locked(
                    "PLAN",
                    "cyan",
                    (
                        f"Balanced {planned} wiki(s) across {nets} distinct network(s) "
                        f"with {slots} worker(s) (max 1 worker per network)"
                    ),
                )
                return

            if ev_type == "pass2_wiki_started":
                if self.quiet:
                    return
                wid = event.get("wiki_id")
                url = escape(str(event.get("candidate_url") or ""))
                eng = escape(str(event.get("wiki_engine") or "generic_wiki"))
                seeds = int(event.get("seeds_count") or 0)
                worker_id = event.get("worker_id")
                net_key = str(event.get("network_key") or "").strip()
                if event.get("is_cluster_failover"):
                    from_id = event.get("failover_from_wiki_id")
                    parts = [f"failover <- #{from_id}"]
                else:
                    w_idx = int(event.get("wiki_index") or 0)
                    w_tot = int(event.get("wikis_planned") or self.wikis_planned or 0)
                    parts = [f"{w_idx}/{w_tot}" if (w_idx and w_tot) else f"wiki #{wid}"]
                if worker_id:
                    parts.append(f"w{worker_id}")
                if net_key:
                    parts.append(net_key)
                prefix = f"[{' | '.join(parts)}]"
                self._write_line_locked(
                    "WIKI",
                    "bold blue",
                    f"{escape(prefix)} Starting wiki #{wid} ({eng}, {seeds} seed(s)): {url}",
                )
                return

            if ev_type == "pass2_page_crawled":
                self.pages_crawled += 1
                revs_d = int(event.get("revisions_delta") or 0)
                finds_d = int(event.get("findings_delta") or 0)
                rej_d = int(event.get("rejected_delta") or 0)
                self.revisions_extracted += revs_d
                if self.quiet:
                    return
                wid = event.get("wiki_id")
                p_num = int(event.get("pages_crawled") or 0)
                max_p = int(event.get("max_pages_per_wiki") or 0)
                p_slot = f"p{p_num}/{max_p}" if max_p > 0 else f"p{p_num}"
                http_st = int(event.get("http_status") or 0)
                if 200 <= http_st < 300:
                    st_style = "green"
                elif 300 <= http_st < 400:
                    st_style = "cyan"
                elif 400 <= http_st < 500:
                    st_style = "yellow"
                else:
                    st_style = "red"
                eng = escape(str(event.get("wiki_engine") or "generic_wiki"))
                url = escape(str(event.get("url") or ""))
                deltas: list[str] = []
                if revs_d > 0:
                    deltas.append(f"+{revs_d} rev")
                if finds_d > 0:
                    deltas.append(f"[bold red]+{finds_d} finding(s)[/bold red]")
                if self.verbose and rej_d > 0:
                    deltas.append(f"rejected={rej_d}")
                delta_txt = f" ({', '.join(deltas)})" if deltas else ""
                extra_txt = ""
                if self.verbose:
                    b_eng = escape(str(event.get("browser_engine") or ""))
                    b_verd = escape(str(event.get("browser_verdict") or ""))
                    slug = escape(str(event.get("page_slug") or ""))
                    extra_txt = f" [dim]\\[{b_eng}:{b_verd} slug={slug}][/dim]"
                self._write_line_locked(
                    "PAGE",
                    "dim",
                    f"\\[wiki #{wid} {p_slot}] [{st_style}]HTTP {http_st}[/{st_style}] {eng} {url}{delta_txt}{extra_txt}",
                )
                return

            if ev_type == "pass2_page_retry":
                if self.quiet:
                    return
                wid = event.get("wiki_id")
                url = escape(str(event.get("url") or ""))
                http_st = event.get("http_status") or 429
                wait_s = float(event.get("wait_sec") or 0.0)
                self._write_line_locked(
                    "RETRY",
                    "yellow",
                    f"\\[wiki #{wid}] HTTP {http_st} rate-limited on {url} -> retrying in {wait_s:.1f}s",
                )
                return

            if ev_type == "pass2_scheme_fallback":
                if self.quiet:
                    return
                wid = event.get("wiki_id")
                url = escape(str(event.get("url") or ""))
                fb_url = escape(str(event.get("fallback_url") or ""))
                err = escape(_clean_error_text(event.get("error") or "TLS/connection error", 140))
                self._write_line_locked(
                    "HTTP-FB",
                    "cyan",
                    f"\\[wiki #{wid}] HTTPS failed ({err}) on {url} -> retrying {fb_url}",
                )
                return

            if ev_type == "pass2_sandbox_executed":
                verdict = str(event.get("verdict") or "")
                if self.quiet or (not self.verbose and verdict != "CARRIER_SANDBOX_CONFIRMED"):
                    return
                wid = event.get("wiki_id")
                mode = escape(str(event.get("mode") or "carrier"))
                url = escape(str(event.get("url") or ""))
                v_style = "bold red" if verdict == "CARRIER_SANDBOX_CONFIRMED" else "magenta"
                self._write_line_locked(
                    "SANDBOX",
                    v_style,
                    f"\\[wiki #{wid}] {escape(verdict)} ({mode}) on {url}",
                )
                return

            if ev_type == "pass2_finding_detected":
                self.findings_detected += 1
                if self.quiet:
                    return
                wid = event.get("wiki_id")
                rule_id = escape(str(event.get("rule_id") or ""))
                sev = str(event.get("severity") or "info").lower()
                score = float(event.get("confidence_score") or 0.0)
                verdict = str(event.get("validation_verdict") or "")
                slug = escape(str(event.get("page_slug") or ""))
                author = escape(str(event.get("author_handle") or "(unattributed)"))
                dec_layer = event.get("decoded_layer")
                layer_txt = f" [layer={dec_layer}]" if dec_layer else ""
                if verdict == "VERIFIED_TRUE_POSITIVE" or sev in ("critical", "high"):
                    tag_style = "bold red"
                elif sev == "medium":
                    tag_style = "bold yellow"
                else:
                    tag_style = "cyan"
                self._write_line_locked(
                    "FINDING",
                    tag_style,
                    (
                        f"\\[wiki #{wid}] [bold]{rule_id}[/bold] "
                        f"({escape(sev)}, score={score:.2f}, {escape(verdict)}) "
                        f"on {slug} by {author}{escape(layer_txt)}"
                    ),
                )
                return

            if ev_type == "pass2_page_error":
                self.page_errors += 1
                if self.quiet:
                    return
                wid = event.get("wiki_id")
                url = escape(str(event.get("url") or ""))
                err = escape(_clean_error_text(event.get("error") or "request failed", 180))
                self._write_line_locked(
                    "WARN",
                    "yellow",
                    f"\\[wiki #{wid}] {url} -> {err}",
                )
                return

            if ev_type == "pass2_wiki_error":
                wid = event.get("wiki_id")
                if wid is not None:
                    self._errored_wiki_ids.add(int(wid))
                url = escape(str(event.get("candidate_url") or f"wiki #{wid}"))
                err = escape(_clean_error_text(event.get("error") or "crawl failed", 200))
                self._write_line_locked(
                    "ERROR",
                    "bold red",
                    f"\\[wiki #{wid}] {url} -> {err}",
                )
                return

            if ev_type == "pass2_wiki_verdict":
                wid = event.get("wiki_id")
                verdict = str(event.get("ai_verdict") or "unverified")
                p2_status = str(event.get("pass2_status") or "")
                is_failover = bool(event.get("is_cluster_failover"))
                bucket = self._classify_outcome_bucket(verdict, p2_status)

                if is_failover:
                    from_id = event.get("failover_from_wiki_id")
                    if from_id is not None and int(from_id) in self._primary_outcome_by_id:
                        old_bucket = self._primary_outcome_by_id[int(from_id)]
                        if old_bucket != bucket:
                            self._adjust_bucket_locked(old_bucket, -1)
                            self._adjust_bucket_locked(bucket, 1)
                            self._primary_outcome_by_id[int(from_id)] = bucket
                else:
                    if wid is not None:
                        wid_int = int(wid)
                        if wid_int not in self._primary_outcome_by_id:
                            self._primary_outcome_by_id[wid_int] = bucket
                            self.wikis_finished += 1
                            self._adjust_bucket_locked(bucket, 1)
                        else:
                            old_bucket = self._primary_outcome_by_id[wid_int]
                            if old_bucket != bucket:
                                self._adjust_bucket_locked(old_bucket, -1)
                                self._adjust_bucket_locked(bucket, 1)
                                self._primary_outcome_by_id[wid_int] = bucket
                    else:
                        self.wikis_finished += 1
                        self._adjust_bucket_locked(bucket, 1)

                if self.quiet:
                    return

                score = float(event.get("ai_activity_score") or 0.0)
                hits = int(event.get("findings_count") or 0)
                revs = int(event.get("revisions_analyzed_count") or 0)
                pgs = int(event.get("pages_crawled_count") or 0)
                url = escape(str(event.get("candidate_url") or f"wiki #{wid}"))

                if p2_status == "failed" and verdict == "unverified":
                    v_styled = "[bold red]FAILED[/bold red]"
                else:
                    v_styled = {
                        "confirmed_ai_swarm": "[bold red]CONFIRMED AI SWARM[/bold red]",
                        "suspected_ai_activity": "[bold yellow]SUSPECTED AI[/bold yellow]",
                        "post_disclosure_probe": "[bold cyan]POST-DISCLOSURE PROBE[/bold cyan]",
                        "clean_wiki": "[bold green]CLEAN WIKI[/bold green]",
                        "requires_login": "[cyan]REQUIRES LOGIN[/cyan]",
                        "bot_challenged": "[magenta]BOT CHALLENGED[/magenta]",
                        "rejected_non_wiki": "[dim]REJECTED NON-WIKI[/dim]",
                    }.get(verdict, f"[dim]{escape(verdict.upper())}[/dim]")

                if is_failover:
                    prog_txt = f"[failover wiki #{wid}]"
                elif self.wikis_planned > 0:
                    pct = 100.0 * self.wikis_finished / self.wikis_planned
                    prog_txt = f"[{self.wikis_finished}/{self.wikis_planned} | {pct:.1f}%]"
                else:
                    prog_txt = f"[{self.wikis_finished}]"

                reason = ""
                if event.get("rejection_summary"):
                    reason = f" | {escape(_shorten(event['rejection_summary'], 120))}"
                elif event.get("error_reason") and (wid is None or int(wid) not in self._errored_wiki_ids):
                    reason = f" | {escape(_shorten(event['error_reason'], 120))}"

                gates_txt = ""
                if self.verbose and isinstance(event.get("gate_rejection_counts"), dict) and event["gate_rejection_counts"]:
                    top_gates = sorted(
                        event["gate_rejection_counts"].items(),
                        key=lambda kv: (-int(kv[1]), str(kv[0])),
                    )[:4]
                    gates_str = ", ".join(f"{k}={v}" for k, v in top_gates)
                    gates_txt = f" [dim](gates: {escape(gates_str)})[/dim]"

                self._write_line_locked(
                    "VERDICT",
                    "bold magenta",
                    (
                        f"{escape(prog_txt)} {v_styled} "
                        f"(score={score:.2f}, pages={pgs}, revs={revs}, hits={hits}) "
                        f"{url}{reason}{gates_txt}"
                    ),
                )
                self._maybe_emit_stats_locked()
                return

            if ev_type == "pass2_paused":
                if not self.quiet:
                    self._write_line_locked(
                        "PAUSED",
                        "yellow",
                        f"Pass 2 job #{event.get('pass2_job_id')} paused",
                    )
                return

            if ev_type == "pass2_stopped":
                elapsed = self.format_elapsed()
                self._write_line_locked(
                    "STOPPED",
                    "bold yellow",
                    (
                        f"Pass 2 job #{event.get('pass2_job_id')} stopped: "
                        f"wikis={self.wikis_finished}/{self.wikis_planned}, "
                        f"pages={event.get('pages_crawled', self.pages_crawled)}, "
                        f"revs={event.get('revisions_extracted', self.revisions_extracted)}, "
                        f"findings={event.get('findings_count', self.findings_detected)}, "
                        f"elapsed={elapsed}"
                    ),
                )
                return

            if ev_type == "pass2_completed":
                # Final summary banner + table are printed by CLI after execute_pass2_crawl returns.
                return
