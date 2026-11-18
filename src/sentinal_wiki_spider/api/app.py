"""FastAPI Application Server for SentinalWikiSpider with CSP Headers, Dual-Mode UI & /ws/telemetry."""

from __future__ import annotations

import asyncio
import mimetypes
import queue
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from sentinal_wiki_spider import __version__
from sentinal_wiki_spider.api.routes import (
    _TELEMETRY_LOCK,
    TELEMETRY_EVENTS,
    TELEMETRY_SUBSCRIBERS,
)
from sentinal_wiki_spider.api.routes import (
    router as api_router,
)
from sentinal_wiki_spider.crawler.pass2_orchestrator import list_active_pass2_job_ids
from sentinal_wiki_spider.db.engine import get_session, init_db
from sentinal_wiki_spider.db.repositories import WikiSpiderRepository
from sentinal_wiki_spider.spider.pass1_scanner import list_active_pass1_job_ids

UI_DIR = Path(__file__).resolve().parent.parent / "ui"
TEMPLATES_DIR = UI_DIR / "templates"
STATIC_DIR = UI_DIR / "static"


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    init_db()
    with get_session() as session:
        repo = WikiSpiderRepository(session)
        cleaned = repo.mark_interrupted_jobs_stopped(
            active_pass1_ids=list_active_pass1_job_ids(),
            active_pass2_ids=list_active_pass2_job_ids(),
        )
        if cleaned["pass1_stopped"] or cleaned["pass2_stopped"]:
            session.commit()
    yield


def _register_static_mimetypes() -> None:
    mimetypes.add_type("application/javascript", ".js")
    mimetypes.add_type("application/javascript", ".mjs")
    mimetypes.add_type("text/css", ".css")
    mimetypes.add_type("image/svg+xml", ".svg")
    mimetypes.add_type("application/json", ".json")


_register_static_mimetypes()

_FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
    '<rect width="32" height="32" rx="6" fill="#0b1120"/>'
    '<text x="16" y="21" text-anchor="middle" font-family="monospace" '
    'font-size="13" font-weight="bold" fill="#38bdf8">WS</text></svg>'
)


def create_app() -> FastAPI:
    _register_static_mimetypes()
    application = FastAPI(
        title="SentinalWikiSpider — Two-Pass AI Wiki Hunter",
        version=__version__,
        lifespan=lifespan,
    )

    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)

    application.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

    @application.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "font-src 'self' data:; "
            "connect-src 'self' ws: wss:; "
            "frame-ancestors 'none'; "
            "object-src 'none';"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    application.include_router(api_router)

    @application.get("/favicon.ico", include_in_schema=False)
    async def favicon() -> Response:
        return Response(content=_FAVICON_SVG, media_type="image/svg+xml")

    @application.get("/", response_class=HTMLResponse)
    async def index_page(
        request: Request,
        mode: str = Query(default="simple"),
        page: str = Query(default="search"),
    ):
        ui_mode = "detailed" if mode.lower() == "detailed" else "simple"
        page_norm = page.lower().strip()
        active_page = page_norm if page_norm in ("search", "review", "results") else "search"
        asset_version = "1"
        try:
            mtimes = [
                p.stat().st_mtime_ns
                for p in (STATIC_DIR / "app.js", STATIC_DIR / "styles.css")
                if p.is_file()
            ]
            if mtimes:
                asset_version = str(max(mtimes))
        except OSError:
            pass
        return templates.TemplateResponse(
            request=request,
            name="index.html",
            context={
                "version": __version__,
                "ui_mode": ui_mode,
                "active_page": active_page,
                "asset_version": asset_version,
            },
        )

    @application.websocket("/ws/telemetry")
    async def websocket_telemetry(ws: WebSocket) -> None:
        await ws.accept()
        client_q: queue.Queue = queue.Queue(maxsize=250)
        with _TELEMETRY_LOCK:
            TELEMETRY_SUBSCRIBERS.append(client_q)
            recent = list(TELEMETRY_EVENTS[-20:])
        try:
            for ev in recent:
                await ws.send_json({**ev, "replay": True} if isinstance(ev, dict) else ev)
            while True:
                try:
                    ev = await asyncio.to_thread(client_q.get, True, 2.0)
                    await ws.send_json(ev)
                except queue.Empty:
                    await ws.send_json({"event": "heartbeat"})
        except WebSocketDisconnect:
            pass
        except Exception:
            pass
        finally:
            with _TELEMETRY_LOCK:
                if client_q in TELEMETRY_SUBSCRIBERS:
                    TELEMETRY_SUBSCRIBERS.remove(client_q)

    return application


app = create_app()
