"""Stage 3 Pass 2 Deep Browser Engine: Multi-Driver Selenium 4 + CDP Pool, Carrier Sandbox & Playwright Backend."""

from __future__ import annotations

import base64
import http.server
import os
import queue
import re
import socketserver
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sentinal_wiki_spider.config import settings
from sentinal_wiki_spider.crawler.cdp_instrumentation import (
    DOM_WIKI_ISOLATION_JS,
    VALIDATOR_PRELOAD_HOOK_JS,
    isolate_wiki_prose_offline,
    parse_cdp_performance_logs,
    parse_runtime_telemetry,
)
from sentinal_wiki_spider.validation_models import (
    BrowserDOMVerdict,
    BrowserVerificationResult,
    CDPNetworkSummary,
    RuntimeTelemetry,
)

if TYPE_CHECKING:
    from sentinal_wiki_spider.crawler.extractor import WikiPageSnapshot

_SANDBOX_BLOCKED_URL_PATTERNS = [
    "*webhook.site*",
    "*ntfy.sh*",
    "*httpbun.com*",
    "*httpbin.org*",
    "*pipedream.net*",
    "*requestbin*",
    "*mailbox.termina.digital*",
    "*alicdn.com*",
    "*alibaba.com*",
    "*amap.com*",
    "*counterapi.dev*",
    "*r.jina.ai*",
    "*allorigins*",
]

_CHROME_CANDIDATE_PATHS = (
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
)

_EDGE_CANDIDATE_PATHS = (
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    "/usr/bin/microsoft-edge",
)


_CHROME_ERROR_CODE_RE = re.compile(r"\b(ERR_[A-Z0-9_]+)\b")
_SELENIUM_STACKTRACE_RE = re.compile(r"(?<!\s)\s*Stacktrace:.*", re.IGNORECASE | re.DOTALL)
_SELENIUM_SESSION_INFO_RE = re.compile(r"(?<!\s)\s*\(Session info:[^)]*\)", re.IGNORECASE)
_SELENIUM_MSG_PREFIX_RE = re.compile(r"^(?:Message:\s*|unknown error:\s*)+", re.IGNORECASE)

_FATAL_DRIVER_ERROR_MARKERS = (
    "invalid session id",
    "session not created",
    "session deleted",
    "chrome not reachable",
    "not reachable",
    "disconnected",
    "tab crashed",
    "target window already closed",
    "no such window",
    "not connected to devtools",
    "unable to connect to renderer",
    "unable to receive message from renderer",
    "devtoolsactiveport file doesn't exist",
    "max retries exceeded with url",
    "failed to establish a new connection",
    "remotedisconnected",
    "read timed out",
    "readtimeout",
    "browser has been closed",
    "seleniumcdpworkerpool has been closed",
)


def sanitize_browser_error(exc_or_msg: Exception | str | None, *, max_len: int = 220) -> str:
    """Strip verbose Selenium C++ stacktraces and session metadata into a concise error string."""
    raw = str(exc_or_msg or "")
    cleaned = _SELENIUM_STACKTRACE_RE.sub("", raw)
    cleaned = _SELENIUM_SESSION_INFO_RE.sub("", cleaned)
    cleaned = " ".join(cleaned.split()).strip()
    cleaned = _SELENIUM_MSG_PREFIX_RE.sub("", cleaned).strip()
    if not cleaned:
        if isinstance(exc_or_msg, Exception):
            cls_name = type(exc_or_msg).__name__
            if "timeout" in cls_name.lower():
                cleaned = "Page load timed out"
            else:
                cleaned = cls_name
        else:
            cleaned = "Browser navigation error"
    elif isinstance(exc_or_msg, Exception) and "timeout" in type(exc_or_msg).__name__.lower():
        if cleaned.lower() in ("timeout", "timed out", "message:"):
            cleaned = "Page load timed out"
    if len(cleaned) > max_len:
        return cleaned[: max(1, max_len - 3)].rstrip() + "..."
    return cleaned


def _is_driver_fatal_error(exc: Exception) -> bool:
    """Return True only when the WebDriver process/session itself is dead and must be respawned."""
    cls_name = type(exc).__name__.lower()
    if any(tok in cls_name for tok in ("invalidsessionid", "nosuchwindow", "sessionnotcreated")):
        return True
    if "timeout" in cls_name:
        return False
    msg_low = str(exc or "").lower()
    if "net::err_" in msg_low:
        return False
    if any(marker in msg_low for marker in _FATAL_DRIVER_ERROR_MARKERS):
        return True
    if isinstance(exc, (ConnectionRefusedError, ConnectionResetError, BrokenPipeError)):
        return True
    # Remote navigation errors from Selenium usually raise WebDriverException without fatal markers
    if "webdriverexception" in cls_name:
        return False
    return True


def _find_browser_binary() -> tuple[str, str | None]:
    """Return `('chrome'|'edge', binary_path)` for installed Chromium-family browser."""
    for p in _CHROME_CANDIDATE_PATHS:
        if p and Path(p).is_file():
            return "chrome", p
    for p in _EDGE_CANDIDATE_PATHS:
        if p and Path(p).is_file():
            return "edge", p
    return "chrome", None


def _wrap_carrier_html(payload: str) -> str:
    """Wrap raw JS or HTML carrier payload into an executable HTML document for the sandbox."""
    stripped = (payload or "").strip()
    if re.search(r"<\s*(?:!doctype|html|head|body|script|iframe)\b", stripped, re.I):
        return stripped
    return (
        "<!doctype html><html><head><meta charset='utf-8'></head>"
        f"<body><script>\n{stripped}\n</script></body></html>"
    )


def _has_confirmed_carrier_behavior(telemetry: RuntimeTelemetry) -> tuple[bool, list[str]]:
    """Determine if captured runtime telemetry proves autonomous carrier/exfil/anti-bot behavior."""
    signals: list[str] = []
    if telemetry.cross_origin_exfil_beacons:
        signals.append(f"cross_origin_exfil_beacons({len(telemetry.cross_origin_exfil_beacons)})")
    if telemetry.baxia_hooks:
        signals.append(f"baxia_hooks({len(telemetry.baxia_hooks)})")
    if telemetry.antibot_script_loads:
        signals.append(f"antibot_script_loads({len(telemetry.antibot_script_loads)})")
    if any(ifr.get("is_tiny_2x2") for ifr in telemetry.hidden_iframes):
        signals.append("hidden_2x2_iframe")
    if telemetry.external_xhr_monkeypatch and (
        telemetry.cross_origin_exfil_beacons
        or telemetry.antibot_script_loads
        or telemetry.baxia_hooks
        or any(c.get("cross_origin") for c in telemetry.xhr_calls)
    ):
        signals.append("external_xhr_monkeypatch_with_egress")
    if telemetry.external_fetch_monkeypatch and (
        telemetry.cross_origin_exfil_beacons
        or telemetry.antibot_script_loads
        or any(c.get("cross_origin") for c in telemetry.fetch_calls)
    ):
        signals.append("external_fetch_monkeypatch_with_egress")
    if any(
        re.search(r"uqpopup|iframeprobe|amap\.com|switchVersion", str(p.get("url") or ""), re.I)
        for p in telemetry.popup_calls
    ):
        signals.append("scanner_popup_probe")
    return bool(signals), signals


class _ThreadingCarrierServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class _EphemeralCarrierServer:
    """Multi-threaded loopback HTTP server serving a carrier payload for isolated browser execution.

    Uses `ThreadingTCPServer` + `Connection: close` so Chrome 158+ concurrent preconnect/favicon
    requests never deadlock single-threaded socket listeners.
    """

    def __init__(self, html_body: str) -> None:
        self._body = html_body.encode("utf-8", errors="replace")
        self._server: _ThreadingCarrierServer | None = None
        self._thread: threading.Thread | None = None
        self.url: str = ""

    def __enter__(self) -> _EphemeralCarrierServer:
        body = self._body

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/favicon.ico"):
                    self.send_response(204)
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = _ThreadingCarrierServer(("127.0.0.1", 0), _Handler)
        port = self._server.server_address[1]
        self.url = f"http://127.0.0.1:{port}/carrier_sandbox.html"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)


class BrowserBackend(ABC):
    """Unified headless browser backend protocol (Selenium 4 + CDP or Playwright)."""

    engine_name: str = "unknown"

    @abstractmethod
    def fetch_and_verify_page(
        self,
        url: str,
        *,
        wiki_engine: str = "unknown",
        capture_screenshot: bool = True,
        capture_cdp: bool = True,
    ) -> tuple[WikiPageSnapshot, BrowserVerificationResult]:
        """Load a live HTML page, extract rendered DOM snapshot, isolate wiki prose & capture CDP telemetry."""

    @abstractmethod
    def verify_page(
        self,
        url: str,
        *,
        wiki_engine: str = "unknown",
        capture_screenshot: bool = True,
        capture_cdp: bool = True,
    ) -> BrowserVerificationResult:
        """Load a live page, isolate its wiki content DOM container, capture runtime telemetry & screenshots."""

    @abstractmethod
    def execute_carrier_sandbox(
        self,
        carrier_payload: str,
        *,
        wait_ms: int = 1500,
        capture_screenshot: bool = False,
    ) -> BrowserVerificationResult:
        """Execute a decoded HTML/JS carrier in a network-intercepted sandbox tab."""

    @abstractmethod
    def close(self) -> None:
        """Cleanly dispose all browser instances."""

    def __enter__(self) -> BrowserBackend:
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()


class SeleniumCDPWorkerPool(BrowserBackend):
    """Multi-driver thread-safe Selenium 4 + Chrome DevTools Protocol (CDP) Pass 2 worker pool."""

    engine_name = "selenium"

    def __init__(
        self,
        *,
        pool_size: int | None = None,
        headless: bool | None = None,
        page_timeout_sec: float | None = None,
        render_settle_ms: int | None = None,
        window_width: int | None = None,
        window_height: int | None = None,
        status_callback: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        self.pool_size = max(1, min(8, int(pool_size if pool_size is not None else settings.pass2_browser_pool_size)))
        self.headless = bool(settings.pass2_headless if headless is None else headless)
        self.page_timeout_sec = float(
            settings.pass2_browser_page_timeout_sec if page_timeout_sec is None else page_timeout_sec
        )
        self.render_settle_ms = max(
            50, int(settings.pass2_render_settle_ms if render_settle_ms is None else render_settle_ms)
        )
        self.window_width = int(settings.pass2_window_width if window_width is None else window_width)
        self.window_height = int(settings.pass2_window_height if window_height is None else window_height)
        self._status_callback = status_callback

        self._pool: queue.Queue[Any] = queue.Queue(maxsize=self.pool_size)
        self._init_lock = threading.Lock()
        self._created_count = 0
        self._all_drivers: list[Any] = []
        self._closed = False
        self._browser_kind: str = "chrome"

    def _emit_status(self, status: str, **payload: Any) -> None:
        if self._status_callback is not None:
            try:
                self._status_callback(status, payload)
            except Exception:
                pass

    @staticmethod
    def _launch_chrome_driver(
        opts: Any,
        *,
        on_fallback: Callable[[Exception], None] | None = None,
    ) -> Any:
        from selenium import webdriver
        from selenium.webdriver.chrome.service import Service as ChromeService

        try:
            return webdriver.Chrome(options=opts)
        except Exception as primary_exc:
            if on_fallback is not None:
                try:
                    on_fallback(primary_exc)
                except Exception:
                    pass
            try:
                from webdriver_manager.chrome import ChromeDriverManager

                driver_path = ChromeDriverManager().install()
                return webdriver.Chrome(service=ChromeService(executable_path=driver_path), options=opts)
            except Exception:
                raise primary_exc from None

    @staticmethod
    def _launch_edge_driver(
        opts: Any,
        *,
        on_fallback: Callable[[Exception], None] | None = None,
    ) -> Any:
        from selenium import webdriver
        from selenium.webdriver.edge.service import Service as EdgeService

        try:
            return webdriver.Edge(options=opts)
        except Exception as primary_exc:
            if on_fallback is not None:
                try:
                    on_fallback(primary_exc)
                except Exception:
                    pass
            try:
                from webdriver_manager.microsoft import EdgeChromiumDriverManager

                driver_path = EdgeChromiumDriverManager().install()
                return webdriver.Edge(service=EdgeService(executable_path=driver_path), options=opts)
            except Exception:
                raise primary_exc from None

    def _create_driver(self, worker_index: int = 1) -> Any:
        from selenium.webdriver.chrome.options import Options as ChromeOptions
        from selenium.webdriver.edge.options import Options as EdgeOptions

        kind, binary = _find_browser_binary()
        self._browser_kind = kind
        t0 = time.monotonic()
        self._emit_status(
            "starting",
            browser_engine=self.engine_name,
            browser_kind=kind,
            worker_index=worker_index,
            pool_size=self.pool_size,
            headless=self.headless,
            binary=binary or "",
        )

        common_args = [
            "--disable-gpu",
            "--no-sandbox",
            "--disable-dev-shm-usage",
            f"--window-size={self.window_width},{self.window_height}",
            "--ignore-certificate-errors",
            "--disable-background-networking",
            "--mute-audio",
        ]
        if self.headless:
            common_args.insert(0, "--headless=new")

        def _on_driver_fallback(exc: Exception) -> None:
            self._emit_status(
                "downloading_driver",
                browser_engine=self.engine_name,
                browser_kind=kind,
                worker_index=worker_index,
                pool_size=self.pool_size,
                headless=self.headless,
                error=f"{type(exc).__name__}: {exc}"[:200],
            )

        if kind == "chrome":
            opts = ChromeOptions()
            for a in common_args:
                opts.add_argument(a)
            if binary:
                opts.binary_location = binary
            opts.set_capability("goog:loggingPrefs", {"performance": "ALL", "browser": "ALL"})
            driver = self._launch_chrome_driver(opts, on_fallback=_on_driver_fallback)
        else:
            opts = EdgeOptions()
            for a in common_args:
                opts.add_argument(a)
            if binary:
                opts.binary_location = binary
            opts.set_capability("ms:loggingPrefs", {"performance": "ALL", "browser": "ALL"})
            driver = self._launch_edge_driver(opts, on_fallback=_on_driver_fallback)

        driver.set_page_load_timeout(self.page_timeout_sec)
        driver.set_script_timeout(self.page_timeout_sec)
        try:
            cmd_timeout = max(25.0, float(self.page_timeout_sec) + 15.0)
            executor = getattr(driver, "command_executor", None)
            client_cfg = getattr(executor, "client_config", None)
            if client_cfg is not None and hasattr(client_cfg, "timeout"):
                client_cfg.timeout = cmd_timeout
            elif executor is not None and hasattr(executor, "set_timeout"):
                executor.set_timeout(cmd_timeout)
        except Exception:
            pass
        try:
            driver.execute_cdp_cmd("Network.enable", {})
        except Exception:
            pass
        driver.execute_cdp_cmd(
            "Page.addScriptToEvaluateOnNewDocument",
            {"source": VALIDATOR_PRELOAD_HOOK_JS},
        )
        self._emit_status(
            "ready",
            browser_engine=self.engine_name,
            browser_kind=kind,
            worker_index=worker_index,
            pool_size=self.pool_size,
            headless=self.headless,
            elapsed_sec=round(time.monotonic() - t0, 2),
        )
        return driver

    @contextmanager
    def _acquire_driver(self):
        if self._closed:
            raise RuntimeError("SeleniumCDPWorkerPool has been closed")
        driver = None
        try:
            driver = self._pool.get_nowait()
        except queue.Empty:
            need_create = False
            worker_index = 1
            with self._init_lock:
                if self._created_count < self.pool_size:
                    self._created_count += 1
                    worker_index = self._created_count
                    need_create = True
            if need_create:
                try:
                    driver = self._create_driver(worker_index=worker_index)
                    with self._init_lock:
                        self._all_drivers.append(driver)
                except Exception as exc:
                    with self._init_lock:
                        self._created_count = max(0, self._created_count - 1)
                    self._emit_status(
                        "error",
                        browser_engine=self.engine_name,
                        browser_kind=self._browser_kind,
                        worker_index=worker_index,
                        pool_size=self.pool_size,
                        headless=self.headless,
                        error=f"{type(exc).__name__}: {exc}"[:240],
                    )
                    raise
            else:
                driver = self._pool.get(timeout=max(30.0, self.page_timeout_sec * 2.0))

        healthy = True
        try:
            yield driver
        except Exception:
            healthy = False
            raise
        finally:
            if driver is not None:
                if self._closed or not healthy:
                    try:
                        driver.quit()
                    except Exception:
                        pass
                    with self._init_lock:
                        if driver in self._all_drivers:
                            self._all_drivers.remove(driver)
                        self._created_count = max(0, self._created_count - 1)
                else:
                    self._pool.put(driver)

    def _drain_logs(self, driver: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        perf: list[dict[str, Any]] = []
        browser: list[dict[str, Any]] = []
        try:
            perf = driver.get_log("performance")
        except Exception:
            pass
        try:
            browser = driver.get_log("browser")
        except Exception:
            pass
        return perf, browser

    def fetch_and_verify_page(
        self,
        url: str,
        *,
        wiki_engine: str = "unknown",
        capture_screenshot: bool = True,
        capture_cdp: bool = True,
    ) -> tuple[WikiPageSnapshot, BrowserVerificationResult]:
        """Navigate to `url` in headless Chrome/Edge, returning `(WikiPageSnapshot, BrowserVerificationResult)`."""
        from sentinal_wiki_spider.crawler.extractor import build_snapshot_from_response

        res = BrowserVerificationResult(
            page_url=url,
            browser_engine=f"selenium_{self._browser_kind}_cdp",
        )
        raw_html = ""
        dom_info: dict[str, Any] = {}
        try:
            with self._acquire_driver() as driver:
                res.browser_engine = f"selenium_{self._browser_kind}_cdp"
                try:
                    driver.execute_cdp_cmd("Network.setBlockedURLs", {"urls": []})
                except Exception:
                    pass
                # Reset pooled tab to about:blank before navigating so failed/download
                # responses cannot bleed the previous target's DOM into this snapshot.
                try:
                    driver.get("about:blank")
                except Exception as blank_exc:
                    if _is_driver_fatal_error(blank_exc):
                        raise
                self._drain_logs(driver)

                nav_failed_cleanly = False
                try:
                    driver.get(url)
                except Exception as nav_exc:
                    if _is_driver_fatal_error(nav_exc):
                        raise
                    # Remote navigation failure (e.g. net::ERR_SSL_PROTOCOL_ERROR,
                    # net::ERR_CONNECTION_REFUSED, TimeoutException): Chrome worker is
                    # still healthy — keep it in the pool instead of respawning.
                    if "timeout" in type(nav_exc).__name__.lower():
                        try:
                            driver.execute_script("window.stop();")
                        except Exception as stop_exc:
                            if _is_driver_fatal_error(stop_exc):
                                raise
                    self._drain_logs(driver)
                    res.final_url = url
                    res.verdict = BrowserDOMVerdict.BROWSER_ERROR
                    res.browser_score = 0.0
                    res.error = sanitize_browser_error(nav_exc)
                    raw_html = ""
                    dom_info = {}
                    nav_failed_cleanly = True

                if not nav_failed_cleanly:
                    is_local_url = any(
                        h in url.lower() for h in ("://127.0.0.1", "://localhost", "://[::1]")
                    )
                    settle_s = min(0.06, self.render_settle_ms / 1000.0) if is_local_url else (self.render_settle_ms / 1000.0)
                    time.sleep(settle_s)

                    cur_url = str(driver.current_url or "")
                    is_http_target = url.lower().startswith(("http://", "https://"))
                    nav_blank_or_download = is_http_target and (
                        cur_url in ("", "about:blank", "data:,") or cur_url.startswith("data:")
                    )
                    if nav_blank_or_download:
                        # Drain any partial logs without letting stale/blank DOM pass as valid content
                        perf_logs, browser_logs = self._drain_logs(driver)
                        cdp_summary, console_errs = parse_cdp_performance_logs(perf_logs, browser_logs)
                        if not capture_cdp:
                            cdp_summary.requests = []
                        res.cdp_network_summary = cdp_summary
                        res.runtime_telemetry.console_errors.extend(console_errs)
                        res.final_url = url
                        res.verdict = BrowserDOMVerdict.BROWSER_ERROR
                        res.browser_score = 0.0
                        res.error = f"Navigation did not commit (blank/download response) for {url}"
                        raw_html = ""
                        dom_info = {}
                    else:
                        raw_html = driver.page_source or ""
                        dom_info = driver.execute_script(DOM_WIKI_ISOLATION_JS, wiki_engine) or {}
                        raw_telemetry = driver.execute_script("return window.__sentinalValidatorTelemetry || {};")
                        # Always drain performance logs so main_doc_status / main_doc_headers are captured accurately
                        perf_logs, browser_logs = self._drain_logs(driver)

                        res.final_url = str(dom_info.get("final_url") or cur_url or url)
                        res.page_title = str(dom_info.get("title") or driver.title or "")
                        res.wiki_container_selector = dom_info.get("selector")
                        res.isolated_wiki_prose = str(dom_info.get("isolated_prose") or "")
                        res.runtime_telemetry = parse_runtime_telemetry(raw_telemetry)

                        cdp_summary, console_errs = parse_cdp_performance_logs(perf_logs, browser_logs)
                        if not capture_cdp:
                            cdp_summary.requests = []
                        res.cdp_network_summary = cdp_summary
                        res.runtime_telemetry.console_errors.extend(console_errs)

                        is_chrome_error_page = res.final_url.startswith("chrome-error://") or cur_url.startswith(
                            "chrome-error://"
                        )
                        err_code_match = _CHROME_ERROR_CODE_RE.search(raw_html) if raw_html else None
                        if is_chrome_error_page or (
                            cdp_summary.main_doc_status is None
                            and err_code_match is not None
                            and any(
                                tok in raw_html
                                for tok in (
                                    "ERR_CONNECTION_REFUSED",
                                    "ERR_NAME_NOT_RESOLVED",
                                    "ERR_TIMED_OUT",
                                    "ERR_CONNECTION_TIMED_OUT",
                                    "ERR_EMPTY_RESPONSE",
                                    "ERR_CONNECTION_RESET",
                                    "ERR_SSL_",
                                    "ERR_CERT_",
                                    "ERR_CONNECTION_CLOSED",
                                )
                            )
                        ):
                            res.verdict = BrowserDOMVerdict.BROWSER_ERROR
                            res.browser_score = 0.0
                            res.error = (
                                f"net::{err_code_match.group(1)}"
                                if err_code_match is not None
                                else f"Browser network navigation error for {url}"
                            )
                            res.final_url = url
                            res.isolated_wiki_prose = ""
                            res.wiki_container_selector = None
                            raw_html = ""
                            dom_info = {}
                        else:
                            if capture_screenshot and (cdp_summary.main_doc_status or 200) < 400:
                                try:
                                    shot = driver.execute_cdp_cmd(
                                        "Page.captureScreenshot", {"format": "png", "fromSurface": True}
                                    )
                                    if shot and shot.get("data"):
                                        res.screenshot_full_bytes = base64.b64decode(shot["data"])
                                except Exception:
                                    try:
                                        res.screenshot_full_bytes = driver.get_screenshot_as_png()
                                    except Exception:
                                        pass

                                if (
                                    res.wiki_container_selector
                                    and not res.wiki_container_selector.startswith("body>")
                                    and ":prowiki-" not in res.wiki_container_selector
                                ):
                                    try:
                                        from selenium.webdriver.common.by import By

                                        el = driver.find_element(By.CSS_SELECTOR, res.wiki_container_selector)
                                        res.screenshot_element_bytes = el.screenshot_as_png
                                    except Exception:
                                        pass

                            if res.wiki_container_selector and res.isolated_wiki_prose:
                                res.verdict = BrowserDOMVerdict.DOM_PROSE_CONFIRMED
                                res.browser_score = 0.96
                            else:
                                res.chrome_bleed_detected = True
                                res.verdict = BrowserDOMVerdict.DOM_CHROME_OR_SCRIPT_BLEED
                                res.browser_score = 0.0
        except Exception as exc:
            res.verdict = BrowserDOMVerdict.BROWSER_ERROR
            res.browser_score = 0.50
            res.error = sanitize_browser_error(exc)

        http_status = res.cdp_network_summary.main_doc_status or (502 if res.error else 200)
        headers = dict(res.cdp_network_summary.main_doc_headers or {"content-type": "text/html; charset=utf-8"})
        snapshot = build_snapshot_from_response(
            url=url,
            final_url=res.final_url or url,
            http_status=http_status,
            headers=headers,
            raw_text=raw_html,
            wiki_engine=wiki_engine,
        )
        # Overlay live Selenium DOM isolation, live links, live forms, live mw.config, and browser verification
        if res.isolated_wiki_prose:
            snapshot.isolated_wiki_prose = res.isolated_wiki_prose
            snapshot.content_text = res.isolated_wiki_prose
        if res.wiki_container_selector:
            snapshot.wiki_container_selector = res.wiki_container_selector
        if res.page_title:
            snapshot.title = res.page_title[:1024]
        if isinstance(dom_info.get("links"), list) and dom_info["links"]:
            seen = set(snapshot.discovered_links)
            for lk in dom_info["links"]:
                if isinstance(lk, str) and lk not in seen:
                    seen.add(lk)
                    snapshot.discovered_links.append(lk)
        if isinstance(dom_info.get("forms"), list) and dom_info["forms"]:
            snapshot.forms = dom_info["forms"]
        if isinstance(dom_info.get("mw_config"), dict) and dom_info["mw_config"]:
            snapshot.js_globals["mw"] = dom_info["mw_config"]
        snapshot.browser_verification = res
        return snapshot, res

    def verify_page(
        self,
        url: str,
        *,
        wiki_engine: str = "unknown",
        capture_screenshot: bool = True,
        capture_cdp: bool = True,
    ) -> BrowserVerificationResult:
        _, res = self.fetch_and_verify_page(
            url,
            wiki_engine=wiki_engine,
            capture_screenshot=capture_screenshot,
            capture_cdp=capture_cdp,
        )
        return res

    def execute_carrier_sandbox(
        self,
        carrier_payload: str,
        *,
        wait_ms: int = 1500,
        capture_screenshot: bool = False,
    ) -> BrowserVerificationResult:
        res = BrowserVerificationResult(
            page_url="sandbox://carrier",
            browser_engine=f"selenium_{self._browser_kind}_cdp",
            carrier_sandbox_executed=True,
        )
        html_doc = _wrap_carrier_html(carrier_payload)
        stub_script = "<script>window.__sentinalSandboxStubNetwork = true;</script>"
        if "<head>" in html_doc.lower():
            html_doc = re.sub(r"(<head[^>]*>)", r"\1" + stub_script, html_doc, count=1, flags=re.I)
        else:
            html_doc = stub_script + html_doc

        try:
            with self._acquire_driver() as driver:
                res.browser_engine = f"selenium_{self._browser_kind}_cdp"
                try:
                    driver.execute_cdp_cmd(
                        "Network.setBlockedURLs",
                        {"urls": _SANDBOX_BLOCKED_URL_PATTERNS},
                    )
                except Exception:
                    pass
                try:
                    driver.get("about:blank")
                except Exception:
                    pass
                self._drain_logs(driver)

                with _EphemeralCarrierServer(html_doc) as srv:
                    res.page_url = srv.url
                    driver.get(srv.url)
                    time.sleep(max(0.2, wait_ms / 1000.0))

                    raw_telemetry = driver.execute_script(
                        "return window.__sentinalValidatorTelemetry || {};"
                    )
                    perf_logs, browser_logs = self._drain_logs(driver)
                    res.final_url = driver.current_url or srv.url
                    res.page_title = driver.title or ""
                    res.runtime_telemetry = parse_runtime_telemetry(raw_telemetry)
                    cdp_summary, console_errs = parse_cdp_performance_logs(perf_logs, browser_logs)
                    res.cdp_network_summary = cdp_summary
                    res.runtime_telemetry.console_errors.extend(console_errs)

                    if capture_screenshot:
                        try:
                            res.screenshot_full_bytes = driver.get_screenshot_as_png()
                        except Exception:
                            pass

                try:
                    driver.execute_cdp_cmd("Network.setBlockedURLs", {"urls": []})
                except Exception:
                    pass

            confirmed, _signals = _has_confirmed_carrier_behavior(res.runtime_telemetry)
            if confirmed:
                res.verdict = BrowserDOMVerdict.CARRIER_SANDBOX_CONFIRMED
                res.browser_score = 1.0
            else:
                res.verdict = BrowserDOMVerdict.BENIGN_APP_RUNTIME
                res.browser_score = 0.0
            return res
        except Exception as exc:
            res.verdict = BrowserDOMVerdict.BROWSER_ERROR
            res.browser_score = 0.50
            res.error = sanitize_browser_error(exc)
            return res

    def close(self) -> None:
        self._closed = True
        with self._init_lock:
            drivers = list(self._all_drivers)
            self._all_drivers.clear()
            self._created_count = 0
        while not self._pool.empty():
            try:
                self._pool.get_nowait()
            except queue.Empty:
                break
        for drv in drivers:
            try:
                drv.quit()
            except Exception:
                pass


# Compatibility alias matching validator class naming
SeleniumCDPVerifierPool = SeleniumCDPWorkerPool


class PlaywrightVerifierPool(BrowserBackend):
    """Optional Playwright headless Chromium backend implementing the same BrowserBackend protocol."""

    engine_name = "playwright"

    def __init__(
        self,
        *,
        headless: bool | None = None,
        page_timeout_sec: float | None = None,
        render_settle_ms: int | None = None,
        window_width: int | None = None,
        window_height: int | None = None,
        status_callback: Callable[[str, dict[str, Any]], None] | None = None,
    ) -> None:
        self.headless = bool(settings.pass2_headless if headless is None else headless)
        self.page_timeout_sec = float(
            settings.pass2_browser_page_timeout_sec if page_timeout_sec is None else page_timeout_sec
        )
        self.render_settle_ms = max(
            50, int(settings.pass2_render_settle_ms if render_settle_ms is None else render_settle_ms)
        )
        self.window_width = int(settings.pass2_window_width if window_width is None else window_width)
        self.window_height = int(settings.pass2_window_height if window_height is None else window_height)
        self._status_callback = status_callback
        self._lock = threading.Lock()
        self._pw: Any = None
        self._browser: Any = None

    def _emit_status(self, status: str, **payload: Any) -> None:
        if self._status_callback is not None:
            try:
                self._status_callback(status, payload)
            except Exception:
                pass

    def _ensure_browser(self) -> Any:
        if self._browser is None:
            from playwright.sync_api import sync_playwright

            t0 = time.monotonic()
            self._emit_status(
                "starting",
                browser_engine=self.engine_name,
                browser_kind="chromium",
                worker_index=1,
                pool_size=1,
                headless=self.headless,
            )
            try:
                self._pw = sync_playwright().start()
                self._browser = self._pw.chromium.launch(headless=self.headless)
            except Exception as exc:
                self._emit_status(
                    "error",
                    browser_engine=self.engine_name,
                    browser_kind="chromium",
                    worker_index=1,
                    pool_size=1,
                    headless=self.headless,
                    error=f"{type(exc).__name__}: {exc}"[:240],
                )
                raise
            self._emit_status(
                "ready",
                browser_engine=self.engine_name,
                browser_kind="chromium",
                worker_index=1,
                pool_size=1,
                headless=self.headless,
                elapsed_sec=round(time.monotonic() - t0, 2),
            )
        return self._browser

    def fetch_and_verify_page(
        self,
        url: str,
        *,
        wiki_engine: str = "unknown",
        capture_screenshot: bool = True,
        capture_cdp: bool = True,
    ) -> tuple[WikiPageSnapshot, BrowserVerificationResult]:
        from sentinal_wiki_spider.crawler.extractor import build_snapshot_from_response

        with self._lock:
            res = BrowserVerificationResult(page_url=url, browser_engine="playwright_chromium")
            raw_html = ""
            dom_info: dict[str, Any] = {}
            main_status = 200
            main_headers: dict[str, str] = {}
            context = None
            try:
                browser = self._ensure_browser()
                context = browser.new_context(
                    ignore_https_errors=True,
                    accept_downloads=False,
                    viewport={"width": self.window_width, "height": self.window_height},
                )
                context.add_init_script(VALIDATOR_PRELOAD_HOOK_JS)
                page = context.new_page()
                requests_seen: list[dict[str, Any]] = []
                if capture_cdp:
                    page.on(
                        "response",
                        lambda resp: requests_seen.append(
                            {
                                "url": resp.url,
                                "method": resp.request.method,
                                "status": resp.status,
                                "mime_type": resp.headers.get("content-type", ""),
                            }
                        ),
                    )
                nav_resp = page.goto(url, timeout=int(self.page_timeout_sec * 1000))
                if nav_resp is not None:
                    main_status = int(nav_resp.status)
                    main_headers = {
                        str(k).lower(): str(v)
                        for k, v in (nav_resp.headers or {}).items()
                    }
                page.wait_for_timeout(self.render_settle_ms)
                cur_page_url = str(page.url or "")
                raw_html = page.content() or ""
                if (
                    not cur_page_url
                    or cur_page_url.startswith(("about:blank", "chrome-error://", "data:"))
                ):
                    res.final_url = url
                    res.verdict = BrowserDOMVerdict.BROWSER_ERROR
                    res.browser_score = 0.0
                    res.error = f"Navigation did not commit to target document (current_url={cur_page_url!r})."
                    raw_html = ""
                else:
                    pw_iso_js = DOM_WIKI_ISOLATION_JS.replace(
                        "return ((wikiEngine) => {", "((wikiEngine) => {"
                    ).replace("(arguments[0]);", "(wikiEngine);")
                    dom_info = page.evaluate(f"(wikiEngine) => {pw_iso_js}", wiki_engine) or {}
                    raw_telemetry = page.evaluate("() => window.__sentinalValidatorTelemetry || {}")
                    res.final_url = str(dom_info.get("final_url") or cur_page_url)
                    res.page_title = str(dom_info.get("title") or page.title())
                    res.wiki_container_selector = dom_info.get("selector")
                    res.isolated_wiki_prose = str(dom_info.get("isolated_prose") or "")
                    res.runtime_telemetry = parse_runtime_telemetry(raw_telemetry)
                    res.cdp_network_summary = CDPNetworkSummary(
                        total_requests=len(requests_seen),
                        main_doc_status=main_status,
                        main_doc_headers=main_headers,
                        requests=requests_seen[:250],
                    )
                    if capture_screenshot:
                        res.screenshot_full_bytes = page.screenshot(full_page=True)
                    if res.wiki_container_selector and res.isolated_wiki_prose:
                        res.verdict = BrowserDOMVerdict.DOM_PROSE_CONFIRMED
                        res.browser_score = 0.96
                    else:
                        res.chrome_bleed_detected = True
                        res.verdict = BrowserDOMVerdict.DOM_CHROME_OR_SCRIPT_BLEED
                        res.browser_score = 0.0
            except Exception as exc:
                res.verdict = BrowserDOMVerdict.BROWSER_ERROR
                res.browser_score = 0.50
                res.error = sanitize_browser_error(exc)
            finally:
                if context is not None:
                    try:
                        context.close()
                    except Exception:
                        pass

        snapshot = build_snapshot_from_response(
            url=url,
            final_url=res.final_url or url,
            http_status=main_status,
            headers=main_headers or {"content-type": "text/html; charset=utf-8"},
            raw_text=raw_html,
            wiki_engine=wiki_engine,
        )
        if res.isolated_wiki_prose:
            snapshot.isolated_wiki_prose = res.isolated_wiki_prose
            snapshot.content_text = res.isolated_wiki_prose
        if res.wiki_container_selector:
            snapshot.wiki_container_selector = res.wiki_container_selector
        if res.page_title:
            snapshot.title = res.page_title[:1024]
        if isinstance(dom_info.get("links"), list) and dom_info["links"]:
            seen = set(snapshot.discovered_links)
            for lk in dom_info["links"]:
                if isinstance(lk, str) and lk not in seen:
                    seen.add(lk)
                    snapshot.discovered_links.append(lk)
        if isinstance(dom_info.get("forms"), list) and dom_info["forms"]:
            snapshot.forms = dom_info["forms"]
        if isinstance(dom_info.get("mw_config"), dict) and dom_info["mw_config"]:
            snapshot.js_globals["mw"] = dom_info["mw_config"]
        snapshot.browser_verification = res
        return snapshot, res

    def verify_page(
        self,
        url: str,
        *,
        wiki_engine: str = "unknown",
        capture_screenshot: bool = True,
        capture_cdp: bool = True,
    ) -> BrowserVerificationResult:
        _, res = self.fetch_and_verify_page(
            url,
            wiki_engine=wiki_engine,
            capture_screenshot=capture_screenshot,
            capture_cdp=capture_cdp,
        )
        return res

    def execute_carrier_sandbox(
        self,
        carrier_payload: str,
        *,
        wait_ms: int = 1500,
        capture_screenshot: bool = False,
    ) -> BrowserVerificationResult:
        with self._lock:
            res = BrowserVerificationResult(
                page_url="sandbox://carrier",
                browser_engine="playwright_chromium",
                carrier_sandbox_executed=True,
            )
            context = None
            html_doc = "<script>window.__sentinalSandboxStubNetwork = true;</script>" + _wrap_carrier_html(
                carrier_payload
            )
            try:
                browser = self._ensure_browser()
                context = browser.new_context(ignore_https_errors=True)
                context.add_init_script(VALIDATOR_PRELOAD_HOOK_JS)
                page = context.new_page()
                blocked: list[str] = []

                def _route_handler(route: Any) -> None:
                    req_url = route.request.url
                    if req_url.startswith("http://127.0.0.1") or req_url.startswith("http://localhost"):
                        route.continue_()
                    else:
                        blocked.append(req_url)
                        route.fulfill(
                            status=200,
                            content_type="application/json",
                            body='{"sandbox_stub":true}',
                        )

                page.route("**/*", _route_handler)
                with _EphemeralCarrierServer(html_doc) as srv:
                    res.page_url = srv.url
                    page.goto(srv.url, timeout=int(self.page_timeout_sec * 1000))
                    page.wait_for_timeout(wait_ms)
                    raw_telemetry = page.evaluate("() => window.__sentinalValidatorTelemetry || {}")
                    res.final_url = page.url
                    res.page_title = page.title()
                    res.runtime_telemetry = parse_runtime_telemetry(raw_telemetry)
                    res.cdp_network_summary = CDPNetworkSummary(
                        total_requests=len(blocked) + 1,
                        blocked_external_exfil=blocked[:50],
                    )
                    if capture_screenshot:
                        res.screenshot_full_bytes = page.screenshot()

                confirmed, _ = _has_confirmed_carrier_behavior(res.runtime_telemetry)
                if confirmed:
                    res.verdict = BrowserDOMVerdict.CARRIER_SANDBOX_CONFIRMED
                    res.browser_score = 1.0
                else:
                    res.verdict = BrowserDOMVerdict.BENIGN_APP_RUNTIME
                    res.browser_score = 0.0
                return res
            except Exception as exc:
                res.verdict = BrowserDOMVerdict.BROWSER_ERROR
                res.browser_score = 0.50
                res.error = sanitize_browser_error(exc)
                return res
            finally:
                if context is not None:
                    try:
                        context.close()
                    except Exception:
                        pass

    def close(self) -> None:
        with self._lock:
            if self._browser is not None:
                try:
                    self._browser.close()
                except Exception:
                    pass
                self._browser = None
            if self._pw is not None:
                try:
                    self._pw.stop()
                except Exception:
                    pass
                self._pw = None


def create_browser_pool(
    *,
    browser_engine: str | None = None,
    pool_size: int | None = None,
    headless: bool | None = None,
    page_timeout_sec: float | None = None,
    render_settle_ms: int | None = None,
    status_callback: Callable[[str, dict[str, Any]], None] | None = None,
) -> BrowserBackend | None:
    """Factory returning a configured Selenium 4 + CDP or Playwright backend, or None for httpx-only mode."""
    eng = (browser_engine or settings.pass2_browser_engine or "selenium").strip().lower()
    if eng in ("httpx", "none", "offline"):
        return None
    if eng == "playwright":
        return PlaywrightVerifierPool(
            headless=headless,
            page_timeout_sec=page_timeout_sec,
            render_settle_ms=render_settle_ms,
            status_callback=status_callback,
        )
    return SeleniumCDPWorkerPool(
        pool_size=pool_size,
        headless=headless,
        page_timeout_sec=page_timeout_sec,
        render_settle_ms=render_settle_ms,
        status_callback=status_callback,
    )


def verify_page_offline_dom(
    *,
    raw_html: str,
    extracted_post_text: str,
    cleaned_text: str,
    wiki_engine: str,
    page_url: str,
    is_non_wiki_app: bool = False,
) -> BrowserVerificationResult:
    """Offline Lexbor DOM wiki container isolation used when Stage 3 runs without a live browser."""
    selector, isolated = isolate_wiki_prose_offline(raw_html, wiki_engine=wiki_engine)
    if not isolated and not raw_html and (extracted_post_text or cleaned_text):
        if not is_non_wiki_app:
            selector = "extracted_post_text"
            isolated = (extracted_post_text or cleaned_text).strip()

    res = BrowserVerificationResult(
        page_url=page_url,
        browser_engine="offline_selectolax",
        final_url=page_url,
        wiki_container_selector=selector,
        isolated_wiki_prose=isolated,
    )
    if is_non_wiki_app and selector not in (
        "#mw-content-text .mw-parser-output",
        "#mw-content-text",
        "#dokuwiki__content .page",
        "#dokuwiki__content",
        "#wikitext",
        "#content #page",
    ):
        res.chrome_bleed_detected = True
        res.verdict = BrowserDOMVerdict.OFFLINE_DOM_BLEED_DETECTED
        res.browser_score = 0.0
        res.isolated_wiki_prose = ""
    elif selector and isolated:
        res.verdict = BrowserDOMVerdict.OFFLINE_DOM_PROSE_CONFIRMED
        res.browser_score = 0.90
    else:
        res.chrome_bleed_detected = True
        res.verdict = BrowserDOMVerdict.OFFLINE_DOM_BLEED_DETECTED
        res.browser_score = 0.0
    return res
