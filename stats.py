"""Sections 2.6 — stats, health, logs, settings, budget."""
from __future__ import annotations

import os
import time

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from validation import parse_iso, positive_int, utcnow, safe_int
from deps import require_auth

router = APIRouter(prefix="/api/v1", tags=["stats"])


@router.get("/stats/overview")
async def overview(request: Request) -> JSONResponse:
    require_auth(request)
    return JSONResponse(request.app.state.repo.stats_overview())


@router.get("/stats/traffic")
async def traffic(request: Request) -> JSONResponse:
    require_auth(request)
    qp = request.query_params
    start = parse_iso(qp["from"], "from") if "from" in qp else "1970-01-01T00:00:00Z"
    end = parse_iso(qp["to"], "to") if "to" in qp else utcnow()
    return JSONResponse({"series": request.app.state.repo.traffic_series(start, end, qp.get("group", "day"))})


@router.get("/health")
async def health(request: Request) -> JSONResponse:
    # No auth — heartbeat endpoint. Does not count as user traffic.
    repo = request.app.state.repo
    db_ok = repo.conn.execute("SELECT 1").fetchone()[0] == 1
    budget = repo.budget()
    volume_path = os.environ.get("RAILWAY_VOLUME_MOUNT_PATH", "/app/data")
    volume_ok = os.path.ismount(volume_path)
    return JSONResponse({
        "status": "ok" if db_ok else "degraded",
        "db": db_ok,
        "volume": volume_ok,
        "volume_path": volume_path,
        "engine": request.app.state.engine_status(),
        "daemon": request.app.state.daemon_status(),
        "xray": request.app.state.xray_status(),
        "caddy": request.app.state.caddy_status(),
        "tcp_port": request.app.state.tcp_port,
        "policy": (request.app.state.policy.snapshot()
                   if request.app.state.policy is not None
                   else {"enabled": False, "listening": None}),
        "workers": request.app.state.worker_status(),
        "uptime_s": int(time.monotonic() - request.app.state.started_at),
        "heartbeat_last_at": request.app.state.heartbeat_last_at,
        "heartbeat_enabled": bool(budget["heartbeat_enabled"]),
    })


@router.get("/health/budget")
async def health_budget(request: Request) -> JSONResponse:
    # No auth — budget monitoring per updated architecture.
    b = request.app.state.repo.budget()
    return JSONResponse({
        "spent_usd": b["spent_usd"],
        "remaining_usd": max(0.0, 1.0 - b["spent_usd"]),
        "heartbeat_enabled": bool(b["heartbeat_enabled"]),
        "egress_gb": b["egress_gb"],
    })


@router.get("/health/servers")
async def health_servers(request: Request) -> JSONResponse:
    require_auth(request)
    return JSONResponse({"items": request.app.state.repo.health_servers()})


@router.get("/logs")
async def logs(request: Request) -> JSONResponse:
    require_auth(request)
    qp = request.query_params
    start = parse_iso(qp["from"], "from") if "from" in qp else "1970-01-01T00:00:00Z"
    end = parse_iso(qp["to"], "to") if "to" in qp else utcnow()
    page = positive_int(safe_int(qp.get("page", "1"), "value"), "page", 100000)
    return JSONResponse(request.app.state.repo.logs(qp.get("level"), start, end, page, 50))


@router.get("/settings")
async def get_settings(request: Request) -> JSONResponse:
    require_auth(request)
    repo = request.app.state.repo
    return JSONResponse({
        "min_env_keys": ["ADMIN_PASSWORD", "SESSION_SECRET"],
        "session_ttl": request.app.state.session_ttl_hours,
        "rate_limits": {"login_failures": 5, "login_window_seconds": 900,
                        "api_per_minute": 100},
        "db_path": request.app.state.db_path,
        "railway_limits": {"free_egress_gb": 20, "budget_usd": 1.0,
                           "sleep_after_inactive_minutes": 5},
    })


@router.patch("/settings")
async def patch_settings(request: Request) -> JSONResponse:
    ctx = require_auth(request)
    body = await request.json()
    if "session_ttl" in body:
        ttl = positive_int(safe_int(body["session_ttl"], "value"), "session_ttl", 168)
        ctx.repo.set_setting("session_ttl", ttl)
        request.app.state.session_ttl_hours = ttl
    if "rate_limits" in body:
        ctx.repo.set_setting("rate_limits", body["rate_limits"])
    ctx.repo.log(ctx.admin_id, "SETTINGS_UPDATE", "settings", None, ctx.ip, {"fields": list(body)})
    return JSONResponse({"ok": True})
