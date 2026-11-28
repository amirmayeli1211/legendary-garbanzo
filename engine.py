"""Process control for the official MTProxy engine (C, vendored).

The engine is a separate process; the policy daemon is its only client. The
Dockerfile installs build-essential/libssl-dev/zlib1g-dev and runs
`install_mtproxy.sh`, which clones the official Telegram MTProxy source and
builds it into $MTPROXY_BIN (default /opt/mtproxy/bin/mtproto-proxy).
Runtime files live in $MTPROXY_DATA_DIR (default /app/data/mtproxy).

Facts that drive this design (verified in upstream source):
  * secrets are given as repeated `-S <32 hex>` at startup only; there is no
    runtime "add secret" API. Adding a user's secret therefore means restarting
    the engine, or pre-provisioning a secret pool.
  * `-H` is the port clients connect to (our internal port, behind the daemon),
    `-p` is the loopback-only stats port, `-M` is the worker count.
  * `--aes-pwd proxy-secret proxy-multi.conf` are files fetched from
    core.telegram.org; they are runtime data, not source.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import shlex
import signal
from dataclasses import dataclass, field

from health import tcp_probe
from secret import is_padded, validate_secret

log = logging.getLogger("rix.proxy.engine")

# One source of truth, shared with install_mtproxy.sh and the Dockerfile.
DEFAULT_BINARY = os.environ.get("MTPROXY_BIN", "/opt/mtproxy/bin/mtproto-proxy")
DEFAULT_CONFIG_DIR = os.environ.get("MTPROXY_DATA_DIR", "/app/data/mtproxy")
DEFAULT_UPSTREAM_PORT = 8444  # engine -H; must equal daemon.DaemonConfig.upstream_port


class EngineConfigError(ValueError):
    pass


@dataclass
class EngineConfig:
    binary: str = DEFAULT_BINARY
    upstream_port: int = DEFAULT_UPSTREAM_PORT  # -H: matches DaemonConfig.upstream_port
    stats_port: int = 8888  # -p: 127.0.0.1 only
    config_dir: str = DEFAULT_CONFIG_DIR
    secrets: list[str] = field(default_factory=list)
    workers: int = 1  # -M
    run_as: str = "nobody"  # -u
    proxy_tag: str | None = None  # -P, from @MTProxybot
    extra_args: list[str] = field(default_factory=list)

    @property
    def proxy_secret_path(self) -> str:
        return os.path.join(self.config_dir, "proxy-secret")

    @property
    def config_path(self) -> str:
        return os.path.join(self.config_dir, "proxy-multi.conf")


def engine_secrets(secrets: list[str]) -> list[str]:
    """Secrets the engine can take: simple 32-hex only.

    Padded (`dd...` fake-TLS) secrets are rejected here on purpose: the policy
    daemon cannot identify their users, so handing them to the engine would
    bypass every quota. Serving them requires the Telegram fake-TLS parser.
    """
    out: list[str] = []
    for secret in secrets:
        if not validate_secret(secret):
            raise EngineConfigError("invalid secret format")
        if is_padded(secret):
            raise EngineConfigError(
                "padded (dd-prefixed) secrets are not supported: the policy layer cannot "
                "attribute their traffic to a user"
            )
        out.append(secret.strip().lower())
    return out


def missing_engine_assets(cfg: EngineConfig) -> list[str]:
    """Paths that must exist before the engine process can be started."""
    return [
        path
        for path in (cfg.binary, cfg.proxy_secret_path, cfg.config_path)
        if not os.path.isfile(path)
    ]


def build_command(cfg: EngineConfig) -> list[str]:
    secrets = engine_secrets(cfg.secrets)
    if not secrets:
        raise EngineConfigError("at least one secret is required")
    if not os.path.isfile(cfg.binary):
        raise EngineConfigError(
            f"engine binary not found: {cfg.binary} "
            "(run 'sh install_mtproxy.sh' or set MTPROXY_BIN)"
        )
    for path in (cfg.proxy_secret_path, cfg.config_path):
        if not os.path.isfile(path):
            raise EngineConfigError(
                f"missing runtime file: {path} "
                "(run 'sh install_mtproxy.sh' to fetch core.telegram.org/getProxySecret "
                "and /getProxyConfig)"
            )
    if cfg.workers < 1:
        raise EngineConfigError("workers must be >= 1")

    cmd = [
        cfg.binary,
        "-u",
        cfg.run_as,
        "-p",
        str(cfg.stats_port),
        "-H",
        str(cfg.upstream_port),
        "-M",
        str(cfg.workers),
    ]
    for secret in secrets:
        cmd += ["-S", secret]
    cmd += ["--aes-pwd", cfg.proxy_secret_path, cfg.config_path]
    if cfg.proxy_tag:
        cmd += ["-P", cfg.proxy_tag]
    cmd += cfg.extra_args
    return cmd


def describe_command(cmd: list[str]) -> str:
    """Loggable form with every secret redacted."""
    out: list[str] = []
    hide_next = False
    for part in cmd:
        if hide_next:
            out.append("****")
            hide_next = False
            continue
        out.append(part)
        if part == "-S":
            hide_next = True
    return " ".join(shlex.quote(p) for p in out)


class EngineSupervisor:
    """Keep one engine process alive; restart with backoff.

    Not started by any test and not deployed anywhere: this class only runs when
    the single Railway service boots, which is out of scope for this task.
    """

    def __init__(self, cfg: EngineConfig, *, max_backoff: float = 30.0):
        self.cfg = cfg
        self.max_backoff = max_backoff
        self._proc: asyncio.subprocess.Process | None = None
        self._watch: asyncio.Task | None = None
        self._stopping = False
        self._backoff = 1.0
        self.restarts = 0

    async def start(self) -> None:
        self._stopping = False
        await self._spawn()
        self._watch = asyncio.create_task(self._watch_loop(), name="engine-watch")

    async def _spawn(self) -> None:
        cmd = build_command(self.cfg)
        log.info("starting engine: %s", describe_command(cmd))
        self._proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        ready = await self._wait_ready(timeout=15.0)
        if not ready:
            log.error("engine did not open port %s in time", self.cfg.upstream_port)
        else:
            self._backoff = 1.0

    async def _wait_ready(self, timeout: float) -> bool:
        deadline = asyncio.get_running_loop().time() + timeout
        while asyncio.get_running_loop().time() < deadline:
            probe = await tcp_probe("127.0.0.1", self.cfg.upstream_port, timeout=1.0)
            if probe["reachable"]:
                return True
            if self._proc is not None and self._proc.returncode is not None:
                return False
            await asyncio.sleep(0.3)
        return False

    async def _watch_loop(self) -> None:
        while not self._stopping:
            proc = self._proc
            if proc is None:
                return
            code = await proc.wait()
            if self._stopping:
                return
            self.restarts += 1
            log.warning("engine exited with %s; restart in %.1fs", code, self._backoff)
            await asyncio.sleep(self._backoff)
            self._backoff = min(self._backoff * 2, self.max_backoff)
            with contextlib.suppress(Exception):
                await self._spawn()

    async def restart(self, secrets: list[str]) -> None:
        """Apply a new secret set. MTProxy reads `-S` only at startup."""
        self.cfg.secrets = secrets
        await self.stop()
        await self.start()

    async def stop(self) -> None:
        self._stopping = True
        if self._watch is not None:
            self._watch.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._watch
            self._watch = None
        proc = self._proc
        self._proc = None
        if proc is None or proc.returncode is not None:
            return
        with contextlib.suppress(ProcessLookupError):
            proc.send_signal(signal.SIGTERM)
        try:
            await asyncio.wait_for(proc.wait(), timeout=10.0)
        except asyncio.TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            with contextlib.suppress(Exception):
                await proc.wait()

    @property
    def running(self) -> bool:
        return self._proc is not None and self._proc.returncode is None
