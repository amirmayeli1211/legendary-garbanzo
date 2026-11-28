"""Health probes for the engine, used by `/health` and by the supervisor.

Everything here is loopback-only and read-only. Results are shaped so the API can
store them verbatim as the `evidence` of a health check:

    {"reachable": bool, "latency_ms": float | None, "checked_at": iso,
     "error": str | None, "stats": {...}}
"""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone
from typing import Any


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


async def tcp_probe(host: str, port: int, timeout: float = 3.0) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
    except (OSError, asyncio.TimeoutError) as exc:
        return {
            "reachable": False,
            "latency_ms": None,
            "checked_at": _now_iso(),
            "error": type(exc).__name__,
        }
    latency = (time.perf_counter() - started) * 1000.0
    writer.close()
    try:
        await writer.wait_closed()
    except Exception:
        pass
    return {"reachable": True, "latency_ms": round(latency, 2), "checked_at": _now_iso(), "error": None}


def parse_stats(text: str) -> dict[str, str]:
    """The engine's stats endpoint emits `key<TAB>value` lines."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        if "\t" not in line:
            continue
        key, _, value = line.partition("\t")
        key = key.strip()
        if key:
            out[key] = value.strip()
    return out


async def fetch_stats(host: str, port: int, timeout: float = 2.0) -> dict[str, str]:
    """Minimal HTTP GET /stats over loopback, no third-party client needed."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
    except (OSError, asyncio.TimeoutError):
        return {}
    try:
        writer.write(
            b"GET /stats HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
        )
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(1 << 20), timeout=timeout)
    except (OSError, asyncio.TimeoutError):
        return {}
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    text = raw.decode("utf-8", "replace")
    body = text.split("\r\n\r\n", 1)[-1]
    return parse_stats(body)


async def engine_health(host: str, port: int, *, stats_port: int | None = None) -> dict[str, Any]:
    probe = await tcp_probe(host, port)
    result: dict[str, Any] = dict(probe)
    result["stats"] = {}
    if probe["reachable"] and stats_port:
        stats = await fetch_stats(host, stats_port)
        keep = (
            "total_connections",
            "current_connections",
            "http_connections",
            "in_bytes",
            "out_bytes",
            "uptime",
        )
        result["stats"] = {k: stats[k] for k in keep if k in stats}
    return result
