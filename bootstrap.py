"""Real-runtime provisioning for the single Railway service.

Everything in here talks to the real database and the real Railway TCP proxy
endpoint. Nothing is a mock and no sample value is invented: the host/port come
from Railway's injected variables (or the explicit overrides set on the
service), and the secret comes from MTPROXY_SECRETS, which is the same secret
the compiled MTProxy engine is started with.
"""
from __future__ import annotations

import os
import secrets as pysecrets
from datetime import datetime, timedelta, timezone

from repository import Repository
from secret import validate_secret

# Fallback equals the TCP proxy created for this deployment. Overrides are set
# as MTPROXY_PUBLIC_HOST / MTPROXY_PUBLIC_PORT on the Railway service, and
# Railway also injects RAILWAY_TCP_PROXY_DOMAIN / RAILWAY_TCP_PROXY_PORT.
FALLBACK_HOST = "tokaido.proxy.rlwy.net"
FALLBACK_PORT = 34015


def public_endpoint() -> tuple[str, int]:
    host = (
        os.environ.get("MTPROXY_PUBLIC_HOST")
        or os.environ.get("RAILWAY_TCP_PROXY_DOMAIN")
        or FALLBACK_HOST
    ).strip().rstrip(".")
    raw_port = (
        os.environ.get("MTPROXY_PUBLIC_PORT")
        or os.environ.get("RAILWAY_TCP_PROXY_PORT")
        or str(FALLBACK_PORT)
    )
    try:
        port = int(str(raw_port).strip())
    except (TypeError, ValueError):
        port = FALLBACK_PORT
    return host, port


def env_secrets() -> list[str]:
    raw = os.environ.get("MTPROXY_SECRETS", "")
    return [p.strip().lower() for p in raw.replace(";", ",").split(",") if p.strip()]


def active_secrets(repo: Repository) -> list[str]:
    """Secrets the engine must accept, read from the live user table."""
    rows = repo.conn.execute(
        "SELECT secret FROM users WHERE deleted_at IS NULL AND status != 'deleted' "
        "AND secret IS NOT NULL"
    ).fetchall()
    out: list[str] = []
    for row in rows:
        value = str(row["secret"] or "").strip().lower()
        if validate_secret(value) and value not in out:
            out.append(value)
    return out


def ensure_runtime(repo: Repository) -> dict:
    """Create the first real proxy/user once; idempotent on later boots."""
    host, port = public_endpoint()
    proxies = repo.list_proxies()
    proxy = proxies[0] if proxies else None
    if proxy is None:
        candidate = env_secrets()[0] if env_secrets() else pysecrets.token_hex(16)
        proxy = repo.create_proxy(
            "Railway MTProxy", host, port, candidate, "mtproto"
        )

    total = repo.list_users(1, 1, None, None, None, None)["total"]
    if total == 0:
        secrets = env_secrets() or [pysecrets.token_hex(16)]
        expires = (
            datetime.now(timezone.utc) + timedelta(days=365)
        ).isoformat().replace("+00:00", "Z")
        for value in secrets:
            if not validate_secret(value):
                continue
            user = repo.create_user("Railway Proxy", value, 100, expires, 100)
            repo.attach_user_proxy(user["id"], proxy["id"], pysecrets.token_hex(16))
    return dict(proxy)
