"""Section 2.2 — user management. Secrets are masked in every list/detail response."""
from __future__ import annotations

import secrets as pysecrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from errors import ApiError
from validation import (
    days, mask_secret, parse_iso, positive_int, safe_int, secret, text, utcnow,
)
from repository import GB, Repository
from deps import require_auth
from qr import qr_data_url
from secret import build_link

router = APIRouter(prefix="/api/v1/users", tags=["users"])


def _dto(user, repo: Repository) -> dict:
    d = dict(user)
    d.pop("secret", None)
    d["active_connections"] = repo.active_connections(user["id"])
    d["links"] = repo.user_proxies(user["id"])
    d["traffic_remaining_bytes"] = max(0, d["traffic_limit_bytes"] - d["traffic_used_bytes"])
    return d


def _expiry_from_days(value) -> str:
    n = days(value)
    return (datetime.now(timezone.utc) + timedelta(days=n)).isoformat().replace("+00:00", "Z")


@router.get("")
async def list_users(request: Request) -> JSONResponse:
    ctx = require_auth(request)
    qp = request.query_params
    page = positive_int(safe_int(qp.get("page", "1"), "value"), "page", 100000)
    limit = positive_int(safe_int(qp.get("limit", "20"), "value"), "limit", 200)
    items = ctx.repo.list_users(page, limit, qp.get("status"), qp.get("q"),
                                qp.get("sort"), qp.get("order"))
    items["items"] = [_dto(u, ctx.repo) for u in items["items"]]
    return JSONResponse(items)


@router.post("", status_code=201)
async def create_user(request: Request) -> JSONResponse:
    ctx = require_auth(request)
    body = await request.json()
    name = text(body.get("name"), "name")
    gb = float(positive_int(safe_int(body.get("traffic_limit_gb", 1), "traffic_limit_gb"), "traffic_limit_gb", 100000))
    user_secret = secret(body["secret"]) if body.get("secret") else pysecrets.token_hex(16)
    user = ctx.repo.create_user(name, user_secret, gb,
                                _expiry_from_days(body.get("days", 30)),
                                positive_int(safe_int(body.get("max_connections", 1), "value"), "max_connections", 1000))
    if not ctx.repo.list_proxies():
        raise ApiError("CONFLICT", "هیچ پراکسیای برای اتصال وجود ندارد", "proxy_id")
    proxy = ctx.repo.list_proxies()[0]
    ctx.repo.attach_user_proxy(user["id"], proxy["id"], pysecrets.token_hex(16))
    ctx.repo.log(ctx.admin_id, "USER_CREATE", "user", user["id"], ctx.ip, {})
    dto = _dto(ctx.repo.get_user(user["id"]), ctx.repo)
    dto["secret_once"] = user_secret  # shown exactly once
    return JSONResponse({"user": dto}, status_code=201)


@router.get("/{user_id}")
async def get_user(user_id: int, request: Request) -> JSONResponse:
    ctx = require_auth(request)
    user = ctx.repo.get_user(user_id)
    return JSONResponse({"user": _dto(user, ctx.repo),
                         "links": ctx.repo.user_proxies(user_id),
                         "usage": ctx.repo.user_history(user_id, "1970-01-01T00:00:00Z",
                                                        utcnow(), 1, 50)["items"]})


@router.patch("/{user_id}")
async def patch_user(user_id: int, request: Request) -> JSONResponse:
    ctx = require_auth(request)
    body = await request.json()
    fields = {}
    if "name" in body:
        fields["name"] = text(body["name"], "name")
    if "traffic_limit_gb" in body:
        fields["traffic_limit_bytes"] = int(
            float(positive_int(safe_int(body["traffic_limit_gb"], "value"), "traffic_limit_gb", 100000)) * GB)
    if "days" in body:
        fields["expires_at"] = _expiry_from_days(body["days"])
    if "max_connections" in body:
        fields["max_connections"] = positive_int(safe_int(body["max_connections"], "value"), "max_connections", 1000)
    user = ctx.repo.update_user(user_id, **fields)
    ctx.repo.log(ctx.admin_id, "USER_UPDATE", "user", user_id, ctx.ip, {"fields": list(fields)})
    return JSONResponse({"user": _dto(user, ctx.repo)})


@router.delete("/{user_id}")
async def delete_user(user_id: int, request: Request) -> JSONResponse:
    ctx = require_auth(request)
    ctx.repo.soft_delete_user(user_id)
    ctx.repo.log(ctx.admin_id, "USER_DELETE", "user", user_id, ctx.ip, {})
    return JSONResponse({"ok": True})


@router.post("/{user_id}/block")
async def block_user(user_id: int, request: Request) -> JSONResponse:
    ctx = require_auth(request)
    user = ctx.repo.update_user(user_id, status="blocked")
    ctx.repo.log(ctx.admin_id, "USER_BLOCK", "user", user_id, ctx.ip, {})
    return JSONResponse({"user": _dto(user, ctx.repo)})


@router.post("/{user_id}/activate")
async def activate_user(user_id: int, request: Request) -> JSONResponse:
    ctx = require_auth(request)
    user = ctx.repo.update_user(user_id, status="active")
    ctx.repo.log(ctx.admin_id, "USER_ACTIVATE", "user", user_id, ctx.ip, {})
    return JSONResponse({"user": _dto(user, ctx.repo)})


@router.post("/{user_id}/renew")
async def renew_user(user_id: int, request: Request) -> JSONResponse:
    ctx = require_auth(request)
    body = await request.json()
    user = ctx.repo.update_user(user_id, expires_at=_expiry_from_days(body.get("days", 30)),
                                status="active")
    ctx.repo.log(ctx.admin_id, "USER_RENEW", "user", user_id, ctx.ip, {})
    return JSONResponse({"user": _dto(user, ctx.repo)})


@router.patch("/{user_id}/quota")
async def quota_user(user_id: int, request: Request) -> JSONResponse:
    ctx = require_auth(request)
    body = await request.json()
    gb = float(positive_int(safe_int(body.get("traffic_limit_gb", 1), "traffic_limit_gb"), "traffic_limit_gb", 100000))
    user = ctx.repo.update_user(user_id, traffic_limit_bytes=int(gb * GB))
    ctx.repo.log(ctx.admin_id, "USER_QUOTA", "user", user_id, ctx.ip, {"traffic_limit_gb": gb})
    return JSONResponse({"user": _dto(user, ctx.repo)})


@router.patch("/{user_id}/expiry")
async def expiry_user(user_id: int, request: Request) -> JSONResponse:
    ctx = require_auth(request)
    body = await request.json()
    user = ctx.repo.update_user(user_id, expires_at=_expiry_from_days(body.get("days", 30)))
    ctx.repo.log(ctx.admin_id, "USER_EXPIRY", "user", user_id, ctx.ip, {})
    return JSONResponse({"user": _dto(user, ctx.repo)})


@router.patch("/{user_id}/connections")
async def connections_user(user_id: int, request: Request) -> JSONResponse:
    ctx = require_auth(request)
    body = await request.json()
    value = positive_int(safe_int(body.get("max_connections", 1), "value"), "max_connections", 1000)
    user = ctx.repo.update_user(user_id, max_connections=value)
    ctx.repo.log(ctx.admin_id, "USER_CONNECTIONS", "user", user_id, ctx.ip, {"max_connections": value})
    return JSONResponse({"user": _dto(user, ctx.repo)})


@router.post("/{user_id}/secret")
async def rotate_secret(user_id: int, request: Request) -> JSONResponse:
    ctx = require_auth(request)
    body = await request.json()
    new_secret = secret(body["secret"]) if body.get("secret") else pysecrets.token_hex(16)
    ctx.repo.set_secret(user_id, new_secret)
    ctx.repo.log(ctx.admin_id, "USER_SECRET_ROTATE", "user", user_id, ctx.ip, {})
    url = _link(ctx.repo, user_id, None)
    return JSONResponse({"secret": new_secret, "link": url})


@router.get("/{user_id}/history")
async def history(user_id: int, request: Request) -> JSONResponse:
    ctx = require_auth(request)
    qp = request.query_params
    start = parse_iso(qp["from"], "from") if "from" in qp else "1970-01-01T00:00:00Z"
    end = parse_iso(qp["to"], "to") if "to" in qp else utcnow()
    page = positive_int(safe_int(qp.get("page", "1"), "value"), "page", 100000)
    return JSONResponse(ctx.repo.user_history(user_id, start, end, page, 50))


def _link(repo: Repository, user_id: int, proxy_id: int | None) -> str:
    proxies = repo.list_proxies()
    if proxy_id:
        target = next((p for p in proxies if p["id"] == proxy_id), None)
    else:
        target = proxies[0] if proxies else None
    if target is None:
        raise ApiError("NOT_FOUND", "پراکسی یافت نشد")
    user = repo.get_user(user_id, include_secret=True)
    # https://t.me/proxy is the canonical one-click form: it works when the
    # link is opened in a browser or pasted into any chat, not only where a
    # Telegram OS handler for tg:// is registered.
    return build_link(target["host"], target["port"], user["secret"], scheme="https")


@router.get("/{user_id}/link")
async def user_link(user_id: int, request: Request) -> JSONResponse:
    ctx = require_auth(request)
    pid = safe_int(request.query_params["proxy_id"], "value") if "proxy_id" in request.query_params else None
    url = _link(ctx.repo, user_id, pid)
    return JSONResponse({"url": url, "qr_data": qr_data_url(url)})
