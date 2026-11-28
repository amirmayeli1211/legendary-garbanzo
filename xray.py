"""Xray-core (VLESS + WebSocket) running behind the main Railway HTTPS domain.

Railway terminates TLS on the public domain and forwards plain HTTP on $PORT.
A Caddy listener on $PORT sends only the WebSocket path to Xray's internal VLESS
WS inbound (127.0.0.1:10000) and everything else to the panel (127.0.0.1:8081).
This gives a proxy reachable on the *main* domain, so networks that filter the
``*.proxy.rlwy.net`` pattern are not blocked. The existing MTProxy TCP proxy and
policy daemon are untouched.

No value here is simulated: the UUID and WS path come from Railway variables,
the domain from Railway's injected RAILWAY_PUBLIC_DOMAIN, and readiness is a
real TCP connect to Xray's listener.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import uuid
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

BIN_DIR = os.environ.get("RIX_BIN_DIR", "/opt/rix/bin")
XRAY_BIN = os.path.join(BIN_DIR, "xray")
CADDY_BIN = os.path.join(BIN_DIR, "caddy")
def data_dir() -> Path:
    return Path(os.environ.get("XRAY_DATA_DIR", "/app/data/xray"))


def config_path() -> Path:
    return data_dir() / "config.json"


def caddy_path() -> Path:
    return data_dir() / "Caddyfile"

WS_PORT = 10000
def panel_port() -> int:
    try:
        return int(os.environ.get("PANEL_PORT", "8081"))
    except ValueError:
        return 8081
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                     r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


@dataclass(frozen=True)
class XraySettings:
    client_id: str
    ws_path: str
    domain: str

    @property
    def link(self) -> str:
        return (
            f"vless://{self.client_id}@{self.domain}:443"
            f"?encryption=none&security=tls&type=ws"
            f"&host={self.domain}&path={quote(self.ws_path, safe='')}"
            f"&sni={self.domain}#RIX-Xray"
        )

    def public(self) -> dict:
        # Never expose the client id through an unauthenticated surface.
        return {"domain": self.domain, "ws_path": self.ws_path,
                "transport": "websocket", "security": "tls", "port": 443}


def settings() -> XraySettings:
    raw_uuid = os.environ.get("XRAY_UUID", "").strip()
    if not UUID_RE.match(raw_uuid):
        raise ValueError("XRAY_UUID must be a UUID")
    path = os.environ.get("XRAY_WS_PATH", "").strip() or "/ws-rix"
    if not path.startswith("/") or len(path) > 128 or any(c in path for c in " \t\r\n"):
        raise ValueError("invalid XRAY_WS_PATH")
    domain = (os.environ.get("PUBLIC_DOMAIN")
              or os.environ.get("RAILWAY_PUBLIC_DOMAIN") or "").strip().rstrip(".")
    if not domain:
        raise ValueError("RAILWAY_PUBLIC_DOMAIN is missing")
    return XraySettings(raw_uuid.lower(), path, domain)


def write_config(cfg: XraySettings) -> Path:
    data_dir().mkdir(parents=True, exist_ok=True)
    config = {
        "log": {"loglevel": "warning"},
        "stats": {},
        "api": {"tag": "api", "listen": "127.0.0.1:10085",
                "services": ["StatsService"]},
        "inbounds": [{
            "tag": "vless-ws",
            "listen": "127.0.0.1",
            "port": WS_PORT,
            "protocol": "vless",
            "settings": {"decryption": "none",
                         "clients": [{"id": cfg.client_id, "level": 0}]},
            "streamSettings": {"network": "ws",
                               "wsSettings": {"path": cfg.ws_path}},
            "sniffing": {"enabled": True,
                         "destOverride": ["http", "tls"]},
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct"},
                      {"protocol": "blackhole", "tag": "block", "settings": {}}],
        "routing": {"domainStrategy": "IPIfNonMatch", "rules": [
            {"type": "field", "ip": ["geoip:private"], "outboundTag": "block"}]},
    }
    config_path().write_text(json.dumps(config, indent=2), encoding="utf-8")
    caddy_path().write_text(
        "{\n\tadmin off\n\tauto_https off\n\tgrace_period 1s\n}\n\n"
        f":{{$PORT}} {{\n"
        f"\thandle {cfg.ws_path}* {{\n\t\treverse_proxy 127.0.0.1:{WS_PORT}\n\t}}\n"
        "\thandle {\n"
        f"\t\treverse_proxy 127.0.0.1:{panel_port()}\n\t}}\n}}\n",
        encoding="utf-8",
    )
    return config_path()


async def _wait_port(port: int, timeout: float = 15.0) -> bool:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        try:
            _r, w = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", port), timeout=1.0)
            w.close()
            return True
        except (OSError, asyncio.TimeoutError):
            await asyncio.sleep(0.3)
    return False


async def start_processes() -> tuple[list[asyncio.subprocess.Process], XraySettings]:
    """Start Xray + Caddy; caller owns the returned processes."""
    cfg = settings()
    write_config(cfg)
    procs: list[asyncio.subprocess.Process] = []
    if os.path.isfile(XRAY_BIN):
        procs.append(await asyncio.create_subprocess_exec(
            XRAY_BIN, "run", "-c", str(config_path()),
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL))
        if not await _wait_port(WS_PORT):
            raise RuntimeError("xray did not open its websocket port")
    else:
        raise RuntimeError(f"xray binary missing: {XRAY_BIN}")
    if os.path.isfile(CADDY_BIN):
        caddy_port = int(os.environ.get("PORT", "8080"))
        procs.append(await asyncio.create_subprocess_exec(
            CADDY_BIN, "run", "--config", str(caddy_path()),
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL))
        if not await _wait_port(caddy_port):
            raise RuntimeError("caddy did not open the public HTTP port")
    else:
        raise RuntimeError(f"caddy binary missing: {CADDY_BIN}")
    return procs, cfg


async def stop_processes(procs: list[asyncio.subprocess.Process]) -> None:
    import contextlib
    import signal
    for proc in reversed(procs):
        if proc.returncode is not None:
            continue
        with contextlib.suppress(ProcessLookupError):
            proc.send_signal(signal.SIGTERM)
        try:
            await asyncio.wait_for(proc.wait(), timeout=8.0)
        except asyncio.TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
