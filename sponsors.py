"""Section 2.4 — sponsors."""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from validation import parse_iso, positive_int, safe_url, text, safe_int
from deps import require_auth

router = APIRouter(prefix="/api/v1/sponsors", tags=["sponsors"])


@router.get("")
async def list_sponsors(request: Request) -> JSONResponse:
    require_auth(request)
    return JSONResponse({"items": request.app.state.repo.list_sponsors()})


@router.post("", status_code=201)
async def create_sponsor(request: Request) -> JSONResponse:
    ctx = require_auth(request)
    body = await request.json()
    channel = body.get("channel_username")
    sponsor = ctx.repo.create_sponsor(
        text(body.get("name"), "name"),
        text(channel, "channel_username", 64) if channel else None,
        safe_url(body.get("channel_url"), "channel_url"),
        parse_iso(body["starts_at"], "starts_at"),
        parse_iso(body["ends_at"], "ends_at"),
        positive_int(safe_int(body.get("priority", 0), "value"), "priority", 10000) if body.get("priority") else 0,
    )
    ctx.repo.log(ctx.admin_id, "SPONSOR_CREATE", "sponsor", sponsor["id"], ctx.ip, {})
    return JSONResponse({"sponsor": sponsor}, status_code=201)


@router.patch("/{sponsor_id}")
async def patch_sponsor(sponsor_id: int, request: Request) -> JSONResponse:
    ctx = require_auth(request)
    body = await request.json()
    fields = {}
    if "name" in body:
        fields["name"] = text(body["name"], "name")
    if "channel_username" in body:
        fields["channel_username"] = text(body["channel_username"], "channel_username", 64)
    if "channel_url" in body:
        fields["channel_url"] = safe_url(body["channel_url"], "channel_url")
    if "starts_at" in body:
        fields["starts_at"] = parse_iso(body["starts_at"], "starts_at")
    if "ends_at" in body:
        fields["ends_at"] = parse_iso(body["ends_at"], "ends_at")
    if "priority" in body:
        fields["priority"] = positive_int(safe_int(body["priority"], "value"), "priority", 10000)
    if "enabled" in body:
        fields["enabled"] = 1 if body["enabled"] else 0
    sponsor = ctx.repo.update_sponsor(sponsor_id, **fields)
    ctx.repo.log(ctx.admin_id, "SPONSOR_UPDATE", "sponsor", sponsor_id, ctx.ip, {"fields": list(fields)})
    return JSONResponse({"sponsor": sponsor})


@router.delete("/{sponsor_id}")
async def delete_sponsor(sponsor_id: int, request: Request) -> JSONResponse:
    ctx = require_auth(request)
    ctx.repo.delete_sponsor(sponsor_id)
    ctx.repo.log(ctx.admin_id, "SPONSOR_DELETE", "sponsor", sponsor_id, ctx.ip, {})
    return JSONResponse({"ok": True})
