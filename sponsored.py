"""Section 2.5 — standalone sponsored proxies and the public list."""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from validation import mask_secret, parse_iso, port, positive_int, secret, text, utcnow, safe_int
from deps import require_auth

router = APIRouter(prefix="/api/v1", tags=["sponsored"])


def _create_fields(body: dict) -> dict:
    return {
        "name": text(body.get("name"), "name"),
        "host": text(body.get("host"), "host", 253),
        "port": port(body.get("port")),
        "secret": secret(body.get("secret")),
        "secret_masked": mask_secret(body["secret"]),
        "sponsor_id": positive_int(safe_int(body["sponsor_id"], "value"), "sponsor_id") if body.get("sponsor_id") else None,
        "description": text(body.get("description", ""), "description", 500, allow_empty=True),
        "starts_at": parse_iso(body["starts_at"], "starts_at"),
        "ends_at": parse_iso(body["ends_at"], "ends_at"),
        "priority": positive_int(safe_int(body.get("priority", 1), "value"), "priority", 10000),
        "is_sponsored": 1,
    }


@router.get("/sponsored-proxies")
async def list_sponsored(request: Request) -> JSONResponse:
    require_auth(request)
    category = request.query_params.get("category", "all")
    return JSONResponse({"items": request.app.state.repo.list_sponsored(category)})


@router.post("/sponsored-proxies", status_code=201)
async def create_sponsored(request: Request) -> JSONResponse:
    ctx = require_auth(request)
    item = ctx.repo.create_sponsored(**_create_fields(await request.json()))
    ctx.repo.log(ctx.admin_id, "SPONSORED_CREATE", "sponsored_proxy", item["id"], ctx.ip, {})
    return JSONResponse({"item": item}, status_code=201)


@router.patch("/sponsored-proxies/{item_id}")
async def patch_sponsored(item_id: int, request: Request) -> JSONResponse:
    ctx = require_auth(request)
    body = await request.json()
    fields = _create_fields(body) if "secret" in body else {}
    for key in ("name", "host", "port", "description", "starts_at", "ends_at", "priority", "sponsor_id"):
        if key in body and key not in fields:
            if key == "name":
                fields[key] = text(body[key], "name")
            elif key == "host":
                fields[key] = text(body[key], "host", 253)
            elif key == "port":
                fields[key] = port(body[key])
            elif key == "description":
                fields[key] = text(body[key], "description", 500, allow_empty=True)
            elif key in ("starts_at", "ends_at"):
                fields[key] = parse_iso(body[key], key)
            elif key == "priority":
                fields[key] = positive_int(safe_int(body[key], "value"), "priority", 10000)
            elif key == "sponsor_id":
                fields[key] = positive_int(safe_int(body[key], "value"), "sponsor_id") if body[key] else None
    if "enabled" in body:
        fields["enabled"] = 1 if body["enabled"] else 0
    if "is_sponsored" in body:
        fields["is_sponsored"] = 1 if body["is_sponsored"] else 0
    item = ctx.repo.update_sponsored(item_id, **fields)
    ctx.repo.log(ctx.admin_id, "SPONSORED_UPDATE", "sponsored_proxy", item_id, ctx.ip, {"fields": list(fields)})
    return JSONResponse({"item": item})


@router.delete("/sponsored-proxies/{item_id}")
async def delete_sponsored(item_id: int, request: Request) -> JSONResponse:
    ctx = require_auth(request)
    ctx.repo.delete_sponsored(item_id)
    ctx.repo.log(ctx.admin_id, "SPONSORED_DELETE", "sponsored_proxy", item_id, ctx.ip, {})
    return JSONResponse({"ok": True})


@router.post("/sponsored-proxies/{item_id}/toggle")
async def toggle_sponsored(item_id: int, request: Request) -> JSONResponse:
    ctx = require_auth(request)
    item = ctx.repo.get_sponsored(item_id)
    item = ctx.repo.update_sponsored(item_id, enabled=0 if item["enabled"] else 1)
    return JSONResponse({"item": item})


@router.post("/sponsored-proxies/{item_id}/reorder")
async def reorder_sponsored(item_id: int, request: Request) -> JSONResponse:
    ctx = require_auth(request)
    body = await request.json()
    item = ctx.repo.update_sponsored(item_id,
                                     priority=positive_int(safe_int(body.get("priority", 1), "value"), "priority", 10000))
    return JSONResponse({"item": item})


@router.post("/sponsored-proxies/{item_id}/extend")
async def extend_sponsored(item_id: int, request: Request) -> JSONResponse:
    ctx = require_auth(request)
    from datetime import datetime, timedelta, timezone
    body = await request.json()
    item = ctx.repo.get_sponsored(item_id)
    n = positive_int(safe_int(body.get("days", 1), "value"), "days", 3650)
    end = (datetime.fromisoformat(item["ends_at"].replace("Z", "+00:00")) +
           timedelta(days=n)).astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    item = ctx.repo.update_sponsored(item_id, ends_at=end)
    return JSONResponse({"item": item})


@router.get("/sponsored-proxies/{item_id}/qr")
async def sponsored_qr(item_id: int, request: Request) -> JSONResponse:
    from users import _link
    require_auth(request)
    repo = request.app.state.repo
    item = repo.get_sponsored(item_id)
    from proxies import router as proxy_router  # noqa: F401  (shared helpers only)
    url = (f"tg://proxy?server={item['host']}&port={item['port']}"
           f"&secret={item['secret_masked']}")
    import base64, io, qrcode
    buf = io.BytesIO()
    qrcode.make(url).save(buf, format="PNG")
    return JSONResponse({"url": url, "qr_data": "data:image/png;base64," +
                         base64.b64encode(buf.getvalue()).decode("ascii")})


@router.get("/public/proxies")
async def public_proxies(request: Request) -> JSONResponse:
    # No auth; active + sponsored within window only; never includes raw secrets.
    return JSONResponse({"items": request.app.state.repo.list_sponsored("sponsored")})
