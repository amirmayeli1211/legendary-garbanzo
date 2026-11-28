"""Authenticated endpoints for the Xray VLESS/WS version (main Railway domain)."""
from __future__ import annotations

import asyncio

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from deps import require_auth
from errors import ApiError
from qr import qr_data_url
import xray

router = APIRouter(prefix="/api/v1/xray", tags=["xray"])


@router.get("/link")
async def link(request: Request) -> JSONResponse:
    require_auth(request)
    try:
        cfg = xray.settings()
    except ValueError as exc:
        raise ApiError("CONFIG_INCOMPLETE", str(exc), "xray")
    return JSONResponse({
        "url": cfg.link,
        "qr_data": qr_data_url(cfg.link),
        "public": cfg.public(),
    })


@router.get("/status")
async def status(request: Request) -> JSONResponse:
    require_auth(request)
    state = request.app.state
    try:
        cfg = xray.settings()
        public = cfg.public()
        configured = True
    except ValueError:
        public = {"domain": None, "ws_path": None}
        configured = False
    procs = getattr(state, "xray_procs", []) or []
    return JSONResponse({
        "configured": configured,
        "xray": "ready" if len(procs) >= 1 and procs[0].returncode is None else "unavailable",
        "caddy": "ready" if len(procs) >= 2 and procs[1].returncode is None else "unavailable",
        "public": public,
    })
