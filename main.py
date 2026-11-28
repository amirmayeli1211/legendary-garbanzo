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

import bootstrap as runtime_bootstrap
import xray
from errors import ApiError, api_error_handler, error_payload
from rate_limit import RateLimiter
from security import hash_password, require_env
from migrations import ensure_schema
from repository import Repository
from daemon import DaemonConfig, PolicyDaemon
from engine import (EngineConfig, EngineConfigError, EngineSupervisor,
                    engine_secrets, missing_engine_assets)
from store import SQLiteStore, StoreSchemaError
from secret import is_padded, validate_secret
import tasks

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("rix.main")

CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
       "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")


def _env_secrets() -> list[str]:
    """Comma/semicolon separated 32-hex secrets from MTPROXY_SECRETS."""
    raw = os.environ.get("MTPROXY_SECRETS", "")
    return [part.strip().lower() for part in raw.replace(";", ",").split(",") if part.strip()]


class AppState:
    def __init__(self) -> None:
        self.repo: Repository | None = None
        self.policy: PolicyDaemon | None = None
        self.engine: EngineSupervisor | None = None
        self.store: SQLiteStore | None = None
        self.env_secrets: list[str] = []
        self.xray_procs: list[asyncio.subprocess.Process] = []
        self.xray_configured = False
        self.tcp_port = int(os.environ.get("RAILWAY_TCP_APPLICATION_PORT", "8443"))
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
        return "ready" if self.engine is not None and self.engine.running else "unavailable"

    def daemon_status(self) -> str:
        return "ready" if self.policy is not None and self.policy.running else "unavailable"

    def xray_status(self) -> str:
        return ("ready" if len(self.xray_procs) >= 1
                and self.xray_procs[0].returncode is None else "unavailable")

    def caddy_status(self) -> str:
        return ("ready" if len(self.xray_procs) >= 2
                and self.xray_procs[1].returncode is None else "unavailable")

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
    # Provision the first real proxy/user from the deployed Railway TCP
    # endpoint and MTPROXY_SECRETS. Idempotent: an existing DB is never replaced.
    proxy = None
    if not os.environ.get("PYTEST_CURRENT_TEST"):
        try:
            proxy = runtime_bootstrap.ensure_runtime(state.repo)
            log.info("runtime proxy ready: %s:%s", proxy["host"], proxy["port"])
        except Exception:
            log.exception("runtime provisioning failed; panel still boots")
    # The policy daemon is the only public TCP entry point. Railway forwards
    # RAILWAY_TCP_APPLICATION_PORT (443) into this container, so the daemon must
    # bind exactly that port; binding 8443 leaves the TCP proxy with no backend.
    state.env_secrets = _env_secrets()
    # connection_state.proxy_id is NOT NULL. Give the daemon a real proxy from
    # the panel; without it every accepted handshake crashes before upstream.
    proxies = state.repo.list_proxies()
    default_proxy_id = (
        int(proxy["id"]) if proxy and proxy.get("id")
        else (proxies[0]["id"] if proxies else None)
    )
    if default_proxy_id is None:
        log.warning("no proxy configured: TCP clients will be denied until one is added")
    store = SQLiteStore(state.db_path, proxy_id=default_proxy_id)
    state.store = store
    mapping = await store.secrets()
    db_secrets = sorted(
        s.lower() for s in mapping if validate_secret(s) and not is_padded(s)
    )
    bootstrap = sorted(set(state.env_secrets) | set(db_secrets))

    engine_cfg = EngineConfig(secrets=bootstrap)
    missing = missing_engine_assets(engine_cfg)
    if missing:
        log.warning("MTProxy engine unavailable; run 'sh install_mtproxy.sh'. Missing: %s",
                    ", ".join(missing))
    elif not bootstrap:
        log.warning("MTProxy engine unavailable: set MTPROXY_SECRETS or add a user")
    else:
        try:
            engine_secrets(bootstrap)  # validate before spawning
            supervisor = EngineSupervisor(engine_cfg)
            await supervisor.start()
            state.engine = supervisor
            log.info("MTProxy engine started: %s", engine_cfg.binary)
        except (EngineConfigError, OSError) as exc:
            log.error("MTProxy engine failed to start: %s", exc)

    daemon_cfg = DaemonConfig(
        listen_port=state.tcp_port,
        upstream_port=engine_cfg.upstream_port,
        proxy_id=default_proxy_id,
    )
    try:
        state.policy = PolicyDaemon(store, daemon_cfg)
        await state.policy.start()
        log.info("policy daemon listening on 0.0.0.0:%s", state.tcp_port)
    except (OSError, StoreSchemaError) as exc:
        log.error("policy daemon failed to start: %s", exc)
        state.policy = None

    # New main-domain version: Caddy on $PORT routes WS traffic to Xray's
    # VLESS+WS listener and everything else to this panel on PANEL_PORT.
    # The MTProxy TCP proxy path above stays fully intact.
    if not os.environ.get("PYTEST_CURRENT_TEST"):
        try:
            state.xray_procs, _cfg = await xray.start_processes()
            state.xray_configured = True
            log.info("xray/caddy ready: VLESS WS on %s", _cfg.ws_path)
        except Exception as exc:
            log.error("xray/caddy unavailable: %s", exc)
            await xray.stop_processes(state.xray_procs)
            state.xray_procs = []

    # Bootstrap admin from ADMIN_PASSWORD; rotation invalidates sessions.
    password = require_env("ADMIN_PASSWORD")
    state.repo.ensure_admin(state.admin_username, hash_password(password))

    state._tasks = [
        asyncio.create_task(tasks.heartbeat(state), name="heartbeat"),
        asyncio.create_task(tasks.expiry_worker(state.repo, state.policy), name="expiry"),
        asyncio.create_task(tasks.traffic_rollup(state.repo), name="rollup"),
        asyncio.create_task(tasks.connection_cleanup(state.repo, state.policy), name="cleanup"),
        asyncio.create_task(tasks.budget_monitor(state), name="budget"),
        asyncio.create_task(tasks.secret_sync(state, bootstrap), name="secret_sync"),
        asyncio.create_task(tasks.proxy_health_worker(state.repo), name="proxy_health"),
    ]
    log.info("RIX MTProxy Manager started — %d workers", len(state._tasks))
    try:
        yield
    finally:
        if state.xray_procs:
            await xray.stop_processes(state.xray_procs)
            state.xray_procs = []
        if state.engine is not None:
            await state.engine.stop()
        if state.policy is not None:
            await state.policy.stop()  # also closes the shared store
        elif state.store is not None:
            await state.store.close()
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

    import auth, proxies, sponsored, sponsors, stats, users, xray_api
    for module in (auth, users, proxies, sponsors, sponsored, stats, xray_api):
        app.include_router(module.router)

    @app.get("/api/v1/health", include_in_schema=False)
    async def alias_health(request: Request):
        return await stats.health(request)

    # The flat deliverable keeps its UI at ui_index.html / ui_app.js /
    # ui_styles.css rather than inside a static/ folder. Serve those files
    # explicitly so "/" is a real login page instead of a 404.
    ui_dir = Path(__file__).resolve().parent
    ui_assets = {
        "/static/styles.css": ("ui_styles.css", "text/css"),
        "/static/app.js": ("ui_app.js", "application/javascript"),
    }

    for route, (filename, media_type) in ui_assets.items():
        @app.get(route, include_in_schema=False)
        async def ui_asset(filename=filename, media_type=media_type) -> FileResponse:
            return FileResponse(str(ui_dir / filename), media_type=media_type)

    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(str(ui_dir / "ui_index.html"))

    static_dir = ui_dir / "static"
    if static_dir.is_dir():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    return app


app = create_app()
