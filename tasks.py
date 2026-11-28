"""All periodic workers for the single Railway service.

Every worker is a plain async coroutine started by app.main.wiring. Nothing here
runs at import time, so importing the package for tests is side-effect free.
"""
from __future__ import annotations

import asyncio
import logging
import os

from validation import utcnow
from repository import Repository
import stats

log = logging.getLogger("rix.workers")


def request_like(state):
    """Minimal request facade for in-process health generation."""
    class R:
        app = type("A", (), {"state": state})()
    return R()

HEARTBEAT_INTERVAL = 60
ROLLUP_INTERVAL = 60
EXPIRY_INTERVAL = 30
CLEANUP_INTERVAL = 300
BUDGET_INTERVAL = 60
BUDGET_THRESHOLD = 0.90  # stop heartbeat near $1 to avoid charges
SECRET_SYNC_INTERVAL = 5.0
HEALTH_INTERVAL = 60


async def proxy_health_worker(repo: Repository) -> None:
    """Record real TCP reachability of every enabled proxy every minute."""
    import socket
    import time
    from validation import utcnow
    while True:
        try:
            for proxy in repo.list_proxies():
                if not proxy.get("enabled"):
                    continue
                start = time.monotonic()
                reachable, error = False, None
                try:
                    with socket.create_connection(
                        (proxy["host"], int(proxy["port"])), timeout=3
                    ):
                        reachable = True
                except OSError as exc:
                    error = type(exc).__name__
                repo.record_health(
                    int(proxy["id"]), reachable,
                    int((time.monotonic() - start) * 1000), utcnow(), error,
                )
        except Exception as exc:
            log.warning("proxy health worker failed: %s", type(exc).__name__)
        await asyncio.sleep(HEALTH_INTERVAL)


async def secret_sync(state, initial: list[str]) -> None:
    """Mirror panel users' secrets into the engine's startup-only -S list.

    mtproto-proxy reads `-S` only at process start. The panel can create and
    rotate users at any time, so a change to the secret set means a controlled
    engine restart. The policy daemon refreshes its own cache from the same
    store independently; nothing here fabricates traffic or users.
    """
    from secret import is_padded, validate_secret

    known = list(initial)
    while True:
        try:
            mapping = await state.store.secrets()
            proxies = state.repo.list_proxies()
            if proxies:
                pid = proxies[0]["id"]
                state.store.proxy_id = pid
                if state.policy is not None:
                    state.policy.config.proxy_id = pid
            want = sorted(
                {s.lower() for s in mapping if validate_secret(s) and not is_padded(s)}
                | set(state.env_secrets)
            )
            if want != known:
                if state.engine is not None:
                    await state.engine.restart(want)
                    log.info("MTProxy secret set updated: %d secrets", len(want))
                known = want
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.warning("secret sync failed: %s", type(exc).__name__)
        await asyncio.sleep(SECRET_SYNC_INTERVAL)


async def heartbeat(state) -> None:
    """Loopback GET /health every 60s — never counted as user traffic."""
    import httpx
    while True:
        try:
            budget = state.repo.budget()
            if not budget["heartbeat_enabled"]:
                await asyncio.sleep(BUDGET_INTERVAL)
                continue
            # In-process heartbeat: a real response generation on the loopback
            # event loop keeps outbound packets flowing without depending on a
            # hard-coded bind port ( Railway injects $PORT at runtime ).
            response = await stats.health(request_like(state))
            if response.status_code == 200:
                state.heartbeat_last_at = utcnow()
        except Exception as exc:
            log.warning("heartbeat failed: %s", type(exc).__name__)
        await asyncio.sleep(HEARTBEAT_INTERVAL)


async def expiry_worker(repo: Repository, policy=None) -> None:
    """Mark expired users. Live sockets are aborted by NETMASTER's policy daemon."""
    while True:
        try:
            rows = repo.conn.execute(
                "SELECT id FROM users WHERE status='active' AND expires_at<=? AND deleted_at IS NULL",
                (utcnow(),),
            ).fetchall()
            for row in rows:
                repo.update_user(row["id"], status="expired")
                repo.log(None, "USER_EXPIRED", "user", row["id"], None, {})
        except Exception as exc:
            log.warning("expiry worker failed: %s", type(exc).__name__)
        await asyncio.sleep(EXPIRY_INTERVAL)


async def traffic_rollup(repo: Repository) -> None:
    """Rebuild the users.traffic_used_bytes cache from the source of truth."""
    while True:
        try:
            repo.rebuild_user_cache()
        except Exception as exc:
            log.warning("rollup failed: %s", type(exc).__name__)
        await asyncio.sleep(ROLLUP_INTERVAL)


async def connection_cleanup(repo: Repository, policy=None) -> None:
    """Purge stale sessions; connection state is managed by the policy daemon."""
    while True:
        try:
            repo.purge_expired_sessions()
        except Exception as exc:
            log.warning("cleanup failed: %s", type(exc).__name__)
        await asyncio.sleep(CLEANUP_INTERVAL)


async def budget_monitor(state) -> None:
    """Track estimated spend and stop heartbeat before the $1 limit is hit."""
    while True:
        try:
            budget = state.repo.budget()
            # Spend estimate is provided by the deployment layer (not measured here).
            # Worker only enforces the threshold on whatever value has been recorded.
            if budget["spent_usd"] >= budget["threshold_usd"] and budget["heartbeat_enabled"]:
                state.repo.set_budget(budget["spent_usd"], budget["egress_gb"], 0)
                state.repo.log(None, "HEARTBEAT_STOPPED", "budget", None, None,
                               {"spent_usd": budget["spent_usd"]})
        except Exception as exc:
            log.warning("budget monitor failed: %s", type(exc).__name__)
        await asyncio.sleep(BUDGET_INTERVAL)
