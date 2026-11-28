#!/usr/bin/env python3
"""Read-only server inventory: public/system facts only — no secrets, no user data.

Prints a readable report and JSON. Never reads environment variables except the
public PORT number, never opens credential files, and runs no shell commands.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

PUBLIC_IP_ENDPOINTS = ("https://api.ipify.org", "https://ifconfig.me/ip")
LISTEN_STATE = "0A"  # TCP_LISTEN in /proc/net/tcp

LABELS = {
    "hostname": "Host",
    "public_ip": "Public IP",
    "local_ip": "Local IP",
    "os_name": "OS",
    "os_version": "OS Version",
    "kernel": "Kernel",
    "architecture": "Arch",
    "cpu_model": "CPU",
    "cpu_cores": "CPU Cores",
    "cpu_load_1m": "Load 1m",
    "cpu_load_5m": "Load 5m",
    "cpu_load_15m": "Load 15m",
    "ram_total_mib": "Memory Total",
    "ram_available_mib": "Memory Available",
    "ram_free_mib": "Memory Free",
    "disk_total_gib": "Disk Total",
    "disk_used_gib": "Disk Used",
    "disk_free_gib": "Disk Free",
    "filesystem": "Filesystem",
    "uptime_seconds": "Uptime (s)",
    "uptime_human": "Uptime",
    "timezone": "Timezone",
    "python_version": "Python",
    "docker_status": "Docker",
    "listening_ports": "Listening Ports",
    "dns_servers": "DNS",
    "default_gateway": "Gateway",
    "mtproxy_process": "MTProxy Process",
    "mtproxy_health": "MTProxy Health",
    "collected_at": "Collected At",
}

LOGO = [
    "      .----------------.",
    "     /    R I X C O R E   \\",
    "    |  S E R V E R  I N F O  |",
    "     \\                    /",
    "      '----------------'",
    "         \\   |   |   /",
    "          '---------'",
]


def _read(path: str, limit: int = 65536) -> str:
    """Read a whitelisted, non-secret system file."""
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")[:limit]
    except (OSError, ValueError):
        return ""


def _public_ip() -> str:
    """Public address from a public echo service; never sends local data."""
    for url in PUBLIC_IP_ENDPOINTS:
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                candidate = response.read(64).decode("ascii", "replace").strip()
            ipaddress.ip_address(candidate)
            return candidate
        except Exception:
            continue
    return "unavailable"


def _local_ip() -> str:
    """Local outgoing address. connect() here only selects a route, no data sent."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        return "unavailable"
    finally:
        sock.close()


def _os_release() -> tuple[str, str]:
    text = _read("/etc/os-release")
    values: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("#"):
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip().strip('"')
    return values.get("NAME", platform.system() or "unknown"), values.get("VERSION", "unknown")


def _meminfo() -> dict[str, int]:
    out: dict[str, int] = {}
    for line in _read("/proc/meminfo").splitlines():
        name, _, rest = line.partition(":")
        if name in ("MemTotal", "MemAvailable", "MemFree"):
            try:
                out[name] = int(rest.strip().split()[0]) // 1024
            except (ValueError, IndexError):
                pass
    return out


def _cpu_model() -> str:
    for line in _read("/proc/cpuinfo").splitlines():
        if line.lower().startswith("model name"):
            return line.partition(":")[2].strip()
    return platform.processor() or "unknown"


def _root_filesystem() -> str:
    for line in _read("/proc/mounts").splitlines():
        fields = line.split()
        if len(fields) >= 3 and fields[1] == "/":
            return fields[2]
    return "unknown"


def _uptime() -> tuple[float, str]:
    try:
        seconds = float(_read("/proc/uptime").split()[0])
    except (ValueError, IndexError):
        return 0.0, "unknown"
    days, rem = divmod(int(seconds), 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    return seconds, f"{days}d {hours}h {minutes}m {secs}s"


def _listening_ports() -> list[int]:
    ports: set[int] = set()
    for name in ("/proc/net/tcp", "/proc/net/tcp6"):
        for line in _read(name).splitlines()[1:]:
            fields = line.split()
            if len(fields) > 3 and fields[3] == LISTEN_STATE:
                try:
                    ports.add(int(fields[1].rsplit(":", 1)[1], 16))
                except (ValueError, IndexError):
                    continue
    return sorted(ports)


def _dns_servers() -> list[str]:
    servers: list[str] = []
    for line in _read("/etc/resolv.conf").splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0] == "nameserver":
            servers.append(fields[1])
    return servers


def _default_gateway() -> str:
    for line in _read("/proc/net/route").splitlines()[1:]:
        fields = line.split()
        if len(fields) >= 3 and fields[1] == "00000000" and fields[2] != "00000000":
            try:
                return str(ipaddress.IPv4Address(bytes.fromhex(fields[2])[::-1]))
            except ValueError:
                return "unavailable"
    return "unavailable"


def _docker_status() -> str:
    if not shutil.which("docker"):
        return "binary not installed"
    if not Path("/var/run/docker.sock").exists():
        return "installed, daemon socket absent"
    try:
        result = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True, text=True, timeout=2, check=False,
        )
        if result.returncode == 0 and result.stdout.strip():
            return "running (server " + result.stdout.strip() + ")"
    except (OSError, subprocess.SubprocessError):
        pass
    return "installed, daemon unreachable"


def _mtproxy_process() -> dict[str, object]:
    count = 0
    try:
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            comm = _read(str(entry / "comm"), 128).strip()
            if comm.startswith("mtproto-proxy"):
                count += 1
    except OSError:
        pass
    return {"running": count > 0, "count": count}


def _panel_health(port: int) -> dict[str, object]:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/health", timeout=2) as response:
            if response.status != 200:
                return {"reachable": False, "http_status": response.status}
            body = json.loads(response.read(8192).decode("utf-8", "replace"))
        return {
            "reachable": True,
            "http_status": 200,
            "status": body.get("status", "unknown"),
            "engine": body.get("engine", "unknown"),
            "db": body.get("db", "unknown"),
        }
    except Exception:
        return {"reachable": False, "http_status": None}


def collect() -> dict[str, object]:
    """Collect public/system facts only. Safe to run on any Linux host."""
    os_name, os_version = _os_release()
    mem = _meminfo()
    disk = shutil.disk_usage("/")
    seconds, uptime_human = _uptime()
    try:
        load = tuple(round(x, 2) for x in os.getloadavg())
    except OSError:
        load = (0.0, 0.0, 0.0)
    try:
        port = int(os.environ.get("PORT", "8080"))
    except ValueError:
        port = 8080
    return {
        "hostname": socket.gethostname(),
        "public_ip": _public_ip(),
        "local_ip": _local_ip(),
        "os_name": os_name,
        "os_version": os_version,
        "kernel": platform.release(),
        "architecture": platform.machine(),
        "cpu_model": _cpu_model(),
        "cpu_cores": os.cpu_count() or 0,
        "cpu_load_1m": load[0],
        "cpu_load_5m": load[1],
        "cpu_load_15m": load[2],
        "ram_total_mib": mem.get("MemTotal", 0),
        "ram_available_mib": mem.get("MemAvailable", 0),
        "ram_free_mib": mem.get("MemFree", 0),
        "disk_total_gib": round(disk.total / 1024 ** 3, 2),
        "disk_used_gib": round(disk.used / 1024 ** 3, 2),
        "disk_free_gib": round(disk.free / 1024 ** 3, 2),
        "filesystem": _root_filesystem(),
        "uptime_seconds": round(seconds, 1),
        "uptime_human": uptime_human,
        "timezone": datetime.now().astimezone().tzname() or "unknown",
        "python_version": platform.python_version(),
        "docker_status": _docker_status(),
        "listening_ports": _listening_ports(),
        "dns_servers": _dns_servers(),
        "default_gateway": _default_gateway(),
        "mtproxy_process": _mtproxy_process(),
        "mtproxy_health": _panel_health(port),
        "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def _short(value: object, width: int = 48) -> str:
    text = str(value).replace("\n", " ")
    return text if len(text) <= width else text[: width - 3] + "..."


def render_text(data: dict[str, object], color: bool = False) -> str:
    """Neofetch-style English report: logo on the left, facts on the right."""
    cyan = "\033[36m" if color else ""
    bold = "\033[1m" if color else ""
    reset = "\033[0m" if color else ""
    host = str(data.get("hostname", "host"))
    info = [f"{bold}rix@{host}{reset}", "-" * (len(host) + 4)]
    for key, label in LABELS.items():
        if key in data:
            info.append(f"{cyan}{label}:{reset} {_short(data[key])}")
    rows = max(len(LOGO), len(info))
    lines = []
    for i in range(rows):
        left = LOGO[i] if i < len(LOGO) else ""
        right = info[i] if i < len(info) else ""
        lines.append(f"{left:<32}{right}".rstrip())
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Print read-only public/system server information")
    parser.add_argument("--json", action="store_true", help="JSON output only")
    parser.add_argument("--text", action="store_true", help="readable text output only")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colors in text mode")
    args = parser.parse_args(argv)
    data = collect()
    if not args.json:
        print(render_text(data, color=sys.stdout.isatty() and not args.no_color))
    if not args.text:
        print(json.dumps(data, ensure_ascii=False, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
