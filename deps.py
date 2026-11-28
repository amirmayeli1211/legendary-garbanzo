"""Shared request context: auth, CSRF and rate-limit dependencies."""
from __future__ import annotations

import hmac
import secrets
import uuid
from dataclasses import dataclass

from fastapi import Request

from errors import ApiError
from security import hash_token, is_expired
from repository import Repository


@dataclass
class Context:
    request: Request
    repo: Repository
    request_id: str
    admin_id: int | None = None
    session_id: str | None = None
    ip: str = "unknown"


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def request_id(request: Request) -> str:
    value = request.headers.get("x-request-id")
    return value if value and len(value) <= 64 else str(uuid.uuid4())


def repo_of(request: Request) -> Repository:
    return request.app.state.repo


def require_auth(request: Request) -> Context:
    ctx = Context(request, repo_of(request), request_id(request), ip=client_ip(request))
    token = request.cookies.get("rix_session")
    if not token:
        raise ApiError("UNAUTHORIZED", "احراز هویت لازم است", request_id=ctx.request_id)
    session = ctx.repo.session_by_token_hash(
        hash_token(token, request.app.state.session_secret)
    )
    if session is None or is_expired(session["expires_at"]):
        raise ApiError("UNAUTHORIZED", "نشست نامعتبر است", request_id=ctx.request_id)
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        supplied = request.headers.get("x-csrf-token", "")
        if not supplied or not verify_csrf_hash(
            supplied, session["csrf_hash"], request.app.state.session_secret
        ):
            raise ApiError("FORBIDDEN", "توکن CSRF نامعتبر است", request_id=ctx.request_id)
        origin = request.headers.get("origin")
        if origin and origin != str(request.base_url).rstrip("/"):
            raise ApiError("FORBIDDEN", "منبع درخواست نامعتبر است", request_id=ctx.request_id)
    ctx.admin_id = session["admin_id"]
    ctx.session_id = session["id"]
    return ctx


def verify_csrf_hash(supplied: str, stored_hash: str, secret: str) -> bool:
    return hmac.compare_digest(hash_token(supplied, secret), stored_hash)


def new_tokens() -> tuple[str, str]:
    return secrets.token_urlsafe(32), secrets.token_urlsafe(32)
