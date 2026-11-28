"""RIX MTProxy Manager — application wiring only.

No business logic lives here. Importing this module has no side effects; the
database and workers are initialized only inside startup().
"""
from __future__ import annotations

import asyncio
import logging
import os
import sqlite3
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from errors import ApiError, api_error_handler, error_payload
from rate_limit import RateLimiter
from security import hash_password, require_env
from migrations import ensure_schema
from repository import Repository
from daemon import DaemonConfig, PolicyDaemon
from store import SQLiteStore
import tasks

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("rix.main")

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; "
       "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
       "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")


class AppState:
    def __init__(self) -> None:
        self.repo: Repository | None = None
        self.policy: PolicyDaemon | None = None
        self.session_secret = ""
        self.admin_username = "admin"
        self.session_ttl_hours = 12
        self.db_path = os.environ.get("DB_PATH", "/app/data/rix.db")
        self.login_limiter = RateLimiter()
        self.api_limiter = RateLimiter(api_max=100, api_window=60)
        self.started_at = time.monotonic()
        self.heartbeat_last_at: str | None = None
        self._tasks: list[asyncio.Task] = []

    def engine_status(self) -> str:
        return "ready" if self.policy is not None else "unavailable"

    def worker_status(self) -> dict[str, bool]:
        return {t.get_coro().__name__: not t.done() for t in self._tasks}


@asynccontextmanager
async def lifespan(app: FastAPI):
    state: AppState = app.state
    state.session_secret = require_env("SESSION_SECRET")
    if len(state.session_secret) < 32:
        raise RuntimeError("SESSION_SECRET must be at least 32 bytes")
    db_file = Path(state.db_path)
    db_file.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_file), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    ensure_schema(conn)
    state.repo = Repository(conn)
    # Single policy source: RIX NETMASTER's daemon (reviewed implementation).
    # It is started only when the proxy engine is present; tests use a mock.
    state.policy = None

    # Bootstrap admin from ADMIN_PASSWORD; rotation invalidates sessions.
    password = require_env("ADMIN_PASSWORD")
    state.repo.ensure_admin(state.admin_username, hash_password(password))

    state._tasks = [
        asyncio.create_task(tasks.heartbeat(state), name="heartbeat"),
        asyncio.create_task(tasks.expiry_worker(state.repo, state.policy), name="expiry"),
        asyncio.create_task(tasks.traffic_rollup(state.repo), name="rollup"),
        asyncio.create_task(tasks.connection_cleanup(state.repo, state.policy), name="cleanup"),
        asyncio.create_task(tasks.budget_monitor(state), name="budget"),
    ]
    log.info("RIX MTProxy Manager started — %d workers", len(state._tasks))
    try:
        yield
    finally:
        for task in state._tasks:
            task.cancel()
        await asyncio.gather(*state._tasks, return_exceptions=True)
        conn.close()


def create_app() -> FastAPI:
    app = FastAPI(title="RIX MTProxy Manager", lifespan=lifespan)
    app.state = AppState()  # type: ignore[assignment]

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        ip = request.client.host if request.client else "unknown"
        if not app.state.api_limiter.check_api(ip):
            return JSONResponse(error_payload("RATE_LIMITED", "درخواستهای زیاد",
                                              request_id=request.headers.get("x-request-id")),
                                status_code=429, headers={"Retry-After": "60"})
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cache-Control"] = "no-store"
        return response

    app.add_exception_handler(ApiError, api_error_handler)

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        log.exception("unhandled error")
        return JSONResponse(error_payload("INTERNAL", "خطای داخلی"), status_code=500)

    import auth, proxies, sponsored, sponsors, stats, users
    for module in (auth, users, proxies, sponsors, sponsored, stats):
        app.include_router(module.router)

    @app.get("/api/v1/health", include_in_schema=False)
    async def alias_health(request: Request):
        return await stats.health(request)

    static_dir = Path(__file__).resolve().parent / "static"
    if static_dir.is_dir():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

        @app.get("/", include_in_schema=False)
        async def index() -> FileResponse:
            return FileResponse(str(static_dir / "index.html"))

    return app


app = create_app()
