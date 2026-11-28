"""Section 2.1 — authentication endpoints."""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from errors import ApiError
from rate_limit import RateLimiter
from security import (
    expiry, hash_password, hash_token, new_csrf_token, new_session_id,
    verify_password,
)
from validation import text, utcnow
from repository import Repository

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

MAX_USERNAME = 128


def _limiter(request: Request) -> RateLimiter:
    return request.app.state.login_limiter


@router.post("/login")
async def login(request: Request) -> JSONResponse:
    repo: Repository = request.app.state.repo
    ip = request.client.host if request.client else "unknown"
    limiter = _limiter(request)
    if not limiter.check_login(ip):
        raise ApiError("RATE_LIMITED", "تلاشهای زیاد؛ لطفاً بعداً تلاش کنید",
                       request_id=str(uuid.uuid4()), headers={"Retry-After": "900"})
    try:
        body = await request.json()
    except Exception:
        raise ApiError("VALIDATION_ERROR", "بدنه JSON نامعتبر است")
    password = text(body.get("password"), "password", 256)
    username = request.app.state.admin_username
    admin = repo.admin_by_username(username)
    if admin is None:
        # Bootstrap from ADMIN_PASSWORD only when no hash exists yet.
        import os
        bootstrap = os.environ.get("ADMIN_PASSWORD")
        if not bootstrap:
            raise RuntimeError("ADMIN_PASSWORD is required for first bootstrap")
        repo.ensure_admin(username, hash_password(bootstrap))
        admin = repo.admin_by_username(username)
    ok = verify_password(admin["password_hash"], password)
    repo.record_login_attempt(admin["id"], ok, ip)
    if not ok:
        limiter.record_failure(ip)
        raise ApiError("UNAUTHORIZED", "احراز هویت ناموفق بود")
    limiter.reset_failures(ip)

    token, csrf = new_session_id(), new_csrf_token()
    secret = request.app.state.session_secret
    repo.create_session(
        admin["id"], hash_token(token, secret), hash_token(csrf, secret),
        expiry(request.app.state.session_ttl_hours), ip,
    )
    repo.log(admin["id"], "LOGIN_SUCCESS", "admin", admin["id"], ip, {})
    response = JSONResponse({"token": token, "expires_at": expiry(request.app.state.session_ttl_hours),
                             "csrf_token": csrf})
    response.set_cookie("rix_session", token, httponly=True, secure=True,
                        samesite="strict", path="/", max_age=request.app.state.session_ttl_hours * 3600)
    response.set_cookie("rix_csrf", csrf, httponly=False, secure=True,
                        samesite="strict", path="/", max_age=request.app.state.session_ttl_hours * 3600)
    return response


@router.post("/logout")
async def logout(request: Request) -> JSONResponse:
    from deps import require_auth

    ctx = require_auth(request)
    ctx.repo.delete_session(ctx.session_id)
    ctx.repo.log(ctx.admin_id, "LOGOUT", "session", ctx.session_id, ctx.ip, {})
    response = JSONResponse({"ok": True})
    response.delete_cookie("rix_session", path="/")
    response.delete_cookie("rix_csrf", path="/")
    return response


@router.get("/me")
async def me(request: Request) -> JSONResponse:
    from deps import require_auth

    ctx = require_auth(request)
    return JSONResponse({"authenticated": True, "role": "admin"})
