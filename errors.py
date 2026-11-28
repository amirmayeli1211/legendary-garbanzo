"""Unified error codes from API contract section 2.7."""
from __future__ import annotations

from typing import Any

from fastapi import Request
from fastapi.responses import JSONResponse

ERROR_HTTP = {
    "VALIDATION_ERROR": 400,
    "UNAUTHORIZED": 401,
    "FORBIDDEN": 403,
    "NOT_FOUND": 404,
    "CONFLICT": 409,
    "RATE_LIMITED": 429,
    "QUOTA_EXCEEDED": 402,
    "EXPIRED": 402,
    "CONNECTION_LIMIT": 402,
    "UPSTREAM_UNAVAILABLE": 503,
    "CONFIG_INCOMPLETE": 503,
    "RAILWAY_LIMIT": 503,
    "INTERNAL": 500,
}


class ApiError(Exception):
    def __init__(self, code: str, message: str, field: str | None = None,
                 request_id: str | None = None, headers: dict[str, str] | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.field = field
        self.request_id = request_id
        self.headers = headers or {}


def error_payload(code: str, message: str, field: str | None = None,
                  request_id: str | None = None) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if field is not None:
        error["field"] = field
    if request_id is not None:
        error["request_id"] = request_id
    return {"error": error}


async def api_error_handler(request: Request, exc: ApiError) -> JSONResponse:
    return JSONResponse(
        status_code=ERROR_HTTP.get(exc.code, 500),
        content=error_payload(exc.code, exc.message, exc.field, exc.request_id),
        headers=exc.headers,
    )
