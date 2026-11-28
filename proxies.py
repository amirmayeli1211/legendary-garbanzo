"""Section 2.3 — proxy management."""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from errors import ApiError
from validation import parse_iso, port, secret, text, utcnow, safe_int
from deps import require_auth

router = APIRouter(prefix="/api/v1/proxies", tags=["proxies"])


@router.get("")
async def list_proxies(request: Request) -> JSONResponse:
    ctx = require_auth(request)
    return JSONResponse({"items": ctx.repo.list_proxies()})


@router.post("", status_code=201)
async def create_proxy(request: Request) -> JSONResponse:
    ctx = require_auth(request)
    body = await request.json()
    name = text(body.get("name"), "name")
    host = text(body.get("host"), "host", 253)
    p = port(body.get("port"))
    s = secret(body.get("secret"))
    mode = text(body.get("mode", "classic"), "mode", 32)
    proxy = ctx.repo.create_proxy(name, host, p, s, mode)
    ctx.repo.log(ctx.admin_id, "PROXY_CREATE", "proxy", proxy["id"], ctx.ip, {})
    return JSONResponse({"proxy": proxy}, status_code=201)


@router.get("/{proxy_id}")
async def get_proxy(proxy_id: int, request: Request) -> JSONResponse:
    require_auth(request)
    return JSONResponse({"proxy": request.app.state.repo.get_proxy(proxy_id)})


@router.patch("/{proxy_id}")
async def patch_proxy(proxy_id: int, request: Request) -> JSONResponse:
    ctx = require_auth(request)
    body = await request.json()
    fields = {}
    if "name" in body:
        fields["name"] = text(body["name"], "name")
    if "host" in body:
        fields["host"] = text(body["host"], "host", 253)
    if "port" in body:
        fields["port"] = port(body["port"])
    if "enabled" in body:
        fields["enabled"] = 1 if body["enabled"] else 0
    if "secret" in body:
        s = secret(body["secret"])
        fields.update(secret=s, secret_masked="********" + s[-4:])
    proxy = ctx.repo.update_proxy(proxy_id, **fields)
    ctx.repo.log(ctx.admin_id, "PROXY_UPDATE", "proxy", proxy_id, ctx.ip, {"fields": list(fields)})
    return JSONResponse({"proxy": proxy})


@router.delete("/{proxy_id}")
async def delete_proxy(proxy_id: int, request: Request) -> JSONResponse:
    ctx = require_auth(request)
    ctx.repo.delete_proxy(proxy_id)
    ctx.repo.log(ctx.admin_id, "PROXY_DELETE", "proxy", proxy_id, ctx.ip, {})
    return JSONResponse({"ok": True})


@router.post("/{proxy_id}/health-check")
async def health_check(proxy_id: int, request: Request) -> JSONResponse:
    ctx = require_auth(request)
    proxy = ctx.repo.get_proxy(proxy_id)
    # Real TCP reachability check against the configured proxy; no fabricated data.
    import socket
    import time
    start = time.monotonic()
    reachable, error = False, None
    try:
        with socket.create_connection((proxy["host"], proxy["port"]), timeout=3):
            reachable = True
    except OSError as exc:
        error = type(exc).__name__
    latency = int((time.monotonic() - start) * 1000)
    checked = utcnow()
    ctx.repo.record_health(proxy["id"], reachable, latency, checked, error)
    if not reachable:
        raise ApiError("UPSTREAM_UNAVAILABLE",
                       "پراکسی در دسترس نیست", request_id=ctx.request_id)
    return JSONResponse({"reachable": True, "latency_ms": latency,
                         "checked_at": checked, "evidence": {"tcp_connect": True}})


@router.get("/{proxy_id}/traffic")
async def proxy_traffic(proxy_id: int, request: Request) -> JSONResponse:
    ctx = require_auth(request)
    qp = request.query_params
    start = parse_iso(qp["from"], "from") if "from" in qp else "1970-01-01T00:00:00Z"
    end = parse_iso(qp["to"], "to") if "to" in qp else utcnow()
    return JSONResponse(ctx.repo.proxy_traffic(proxy_id, start, end))


@router.get("/{proxy_id}/link")
async def proxy_link(proxy_id: int, request: Request) -> JSONResponse:
    ctx = require_auth(request)
    uid = safe_int(request.query_params["user_id"], "value")
    proxy = ctx.repo.get_proxy(proxy_id)
    user = ctx.repo.get_user(uid, include_secret=True)
    return JSONResponse({"url": f"tg://proxy?server={proxy['host']}&port={proxy['port']}"
                                f"&secret={user['secret']}"})
