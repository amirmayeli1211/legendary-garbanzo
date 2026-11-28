"""Strict input validation. All limits come from the security checklist."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from urllib.parse import urlparse

from errors import ApiError

SECRET_RE = re.compile(r"^[0-9a-f]{32}$")
NAME_MAX = 64
DESC_MAX = 500


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_iso(value: str, field: str) -> str:
    if not isinstance(value, str):
        raise ApiError("VALIDATION_ERROR", "زمان نامعتبر است", field)
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ApiError("VALIDATION_ERROR", "زمان نامعتبر است", field)
    if dt.tzinfo is None:
        raise ApiError("VALIDATION_ERROR", "زمان باید UTC باشد", field)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def text(value: object, field: str, max_len: int = NAME_MAX, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ApiError("VALIDATION_ERROR", "متن نامعتبر است", field)
    value = value.strip()
    if not allow_empty and not value:
        raise ApiError("VALIDATION_ERROR", "این فیلد نمیتواند خالی باشد", field)
    if len(value) > max_len:
        raise ApiError("VALIDATION_ERROR", "طول متن بیش از حد مجاز است", field)
    return value


def safe_int(value: object, field: str) -> int:
    """Parse an integer from query/body input, returning 400 (never 500) on bad data."""
    if isinstance(value, bool):
        raise ApiError("VALIDATION_ERROR", "عدد نامعتبر است", field)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value.strip())
        except ValueError:
            raise ApiError("VALIDATION_ERROR", "عدد نامعتبر است", field)
    raise ApiError("VALIDATION_ERROR", "عدد نامعتبر است", field)


def positive_int(value: object, field: str, maximum: int = 1_000_000) -> int:
    value = safe_int(value, field)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ApiError("VALIDATION_ERROR", "عدد باید صحیح و مثبت باشد", field)
    if value <= 0 or value > maximum:
        raise ApiError("VALIDATION_ERROR", "عدد خارج از محدوده مجاز است", field)
    return value


def days(value: object, field: str = "days", maximum: int = 3650) -> int:
    return positive_int(value, field, maximum)


def port(value: object, field: str = "port") -> int:
    return positive_int(value, field, 65535)


def secret(value: object, field: str = "secret") -> str:
    if not isinstance(value, str) or not SECRET_RE.fullmatch(value):
        raise ApiError("VALIDATION_ERROR", "secret باید ۳۲ کاراکتر هگزادسیمال باشد", field)
    return value


def mask_secret(value: str) -> str:
    return "********" + value[-4:] if len(value) >= 4 else "********"


def safe_url(value: object, field: str) -> str:
    """Only https: and tg: schemes, parsed properly — no javascript:/data:."""
    if not isinstance(value, str):
        raise ApiError("VALIDATION_ERROR", "لینک نامعتبر است", field)
    parsed = urlparse(value)
    if parsed.scheme not in ("https", "tg") or not parsed.netloc:
        raise ApiError("VALIDATION_ERROR", "فقط لینک https یا tg مجاز است", field)
    return text(value, field, 2048)


SORT_WHITELIST = {"created_at", "name", "expires_at", "traffic_used_bytes", "id"}
ORDER_WHITELIST = {"asc", "desc"}


def sort_order(sort: str | None, order: str | None) -> tuple[str, str]:
    column = sort or "created_at"
    direction = (order or "desc").lower()
    if column not in SORT_WHITELIST or direction not in ORDER_WHITELIST:
        raise ApiError("VALIDATION_ERROR", "مرتبسازی نامعتبر است", "sort")
    return column, direction.upper()
