"""Policy daemon: the only place where quotas are actually enforced.

    client --TCP--> [policy daemon] --TCP--> mtproto-proxy --> Telegram DC

Why in front and not inside the engine: `vendor/mtproxy` authenticates a secret
and forwards bytes. It has no hook for "user 7 is 3 bytes over quota", no byte
counter per secret, and its secrets are fixed at process start (`-S`). A thin
TCP layer in front is the smallest honest way to get real per-user policy and
real byte numbers. The cost is one extra in-process hop on loopback.

Guarantees:
  * a denied user never sees an MTProto handshake: the 64-byte obfuscated2
    header is read and decrypted here, then the socket is closed;
  * bytes counted are the bytes actually moved by these pumps, per direction;
  * the enforcement worker aborts live sockets (transport.abort -> RST) for
    users that are blocked, expired or over quota, every `enforce_interval`;
  * secrets never appear in logs or metrics, only user ids.

Not covered: padded/fake-TLS secrets (`dd...`) — the header is inside a TLS
ClientHello. See README.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

import policy
from policy import Decision, Handshake, PolicyInput, evaluate
from store import Store
from traffic import TrafficAccumulator

log = logging.getLogger("rix.proxy.daemon")

HEADER_SIZE = 64
CHUNK = 32 * 1024


@dataclass
class DaemonConfig:
    listen_host: str = "0.0.0.0"
    listen_port: int = 8443
    upstream_host: str = "127.0.0.1"
    upstream_port: int = 8444  # engine -H; keep in sync with EngineConfig.upstream_port
    proxy_id: int | None = None
    handshake_timeout: float = 10.0
    idle_timeout: float = 0.0  # 0 = never idle out (MTProto connections are long)
    enforce_interval: float = 10.0
    flush_interval: float = 60.0
    secrets_refresh: float = 30.0
    allow_padded: bool = False


@dataclass
class Connection:
    id: int
    user_id: int
    secret_hex: str
    peer_hash: str
    opened_at: float
    bytes_in: int = 0
    bytes_out: int = 0
    client: asyncio.StreamWriter | None = None
    upstream: asyncio.StreamWriter | None = None


class PolicyDaemon:
    def __init__(
        self,
        store: Store,
        config: DaemonConfig | None = None,
        *,
        clock: Callable[[], float] = time.time,
    ):
        self.store = store
        self.config = config or DaemonConfig()
        self._clock = clock
        self.traffic = TrafficAccumulator(clock=clock)
        self._secret_cache: dict[bytes, str] = {}
        self._sem = asyncio.Semaphore(4096)
        self._conns: dict[int, Connection] = {}
        self._next_id = 1
        self._server: asyncio.AbstractServer | None = None
        self._tasks: list[asyncio.Task] = []
        self._stopping = asyncio.Event()
        self.metrics: dict[str, int] = {
            "accepted": 0,
            "denied_unknown_secret": 0,
            "denied_blocked": 0,
            "denied_expired": 0,
            "denied_quota": 0,
            "denied_connection_limit": 0,
            "engine_unavailable": 0,
            "closed_by_worker": 0,
            "handshake_timeouts": 0,
            "bad_handshake": 0,
            "bytes_in": 0,
            "bytes_out": 0,
        }

    # -- lifecycle -------------------------------------------------------
    async def start(self) -> None:
        await self._refresh_secrets()
        self._server = await asyncio.start_server(
            self._handle_client,
            self.config.listen_host,
            self.config.listen_port,
            backlog=512,
            limit=CHUNK,
        )
        self._tasks = [
            asyncio.create_task(self._enforce_loop(), name="policy-enforce"),
            asyncio.create_task(self._flush_loop(), name="traffic-flush"),
            asyncio.create_task(self._secret_loop(), name="secret-refresh"),
        ]
        log.info(
            "policy daemon listening on %s:%s -> %s:%s",
            self.config.listen_host,
            self.config.listen_port,
            self.config.upstream_host,
            self.config.upstream_port,
        )

    async def stop(self) -> None:
        if self._stopping.is_set():
            return
        self._stopping.set()
        if self._server is not None:
            self._server.close()
        for conn in list(self._conns.values()):
            self._abort(conn)
        if self._server is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(self._server.wait_closed(), timeout=5.0)
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        await self._flush(force=True)
        await self.store.close()

    @property
    def running(self) -> bool:
        return self._server is not None and not self._stopping.is_set()

    @property
    def port(self) -> int:
        if self._server is None or not self._server.sockets:
            return self.config.listen_port
        return int(self._server.sockets[0].getsockname()[1])

    # -- secret cache ----------------------------------------------------
    async def _refresh_secrets(self) -> None:
        mapping = await self.store.secrets()
        cache: dict[bytes, str] = {}
        for secret_hex in mapping:
            try:
                raw = bytes.fromhex(secret_hex)
            except ValueError:
                log.warning("skipping malformed secret for user %s", mapping[secret_hex])
                continue
            if len(raw) != 16:
                continue
            cache[raw] = secret_hex
        self._secret_cache = cache

    async def _secret_loop(self) -> None:
        while not self._stopping.is_set():
            await asyncio.sleep(self.config.secrets_refresh)
            try:
                await self._refresh_secrets()
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("secret refresh failed; keeping previous cache")

    # -- connection handling --------------------------------------------
    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        async with self._sem:
            peer_hash = self._peer_hash(writer)
            upstream: asyncio.StreamWriter | None = None
            conn: Connection | None = None
            try:
                try:
                    header = await asyncio.wait_for(
                        reader.readexactly(HEADER_SIZE), self.config.handshake_timeout
                    )
                except asyncio.TimeoutError:
                    self.metrics["handshake_timeouts"] += 1
                    return
                except asyncio.IncompleteReadError:
                    self.metrics["bad_handshake"] += 1
                    return

                handshake = policy.identify(
                    header, self._secret_cache.keys(), allow_padded=self.config.allow_padded
                )
                if handshake is None:
                    self.metrics["denied_unknown_secret"] += 1
                    log.info("rejected unknown secret peer=%s", peer_hash)
                    return

                user = await self.store.user_by_secret(handshake.secret_hex)
                if user is None:
                    self.metrics["denied_unknown_secret"] += 1
                    return

                decision = self._decide(user)
                if not decision.allowed:
                    self._count_denial(decision)
                    log.info(
                        "denied user=%s code=%s peer=%s", user.user_id, decision.code, peer_hash
                    )
                    return

                if not await self.store.try_open_connection(
                    user.user_id, self.config.proxy_id, peer_hash, self._clock()
                ):
                    self.metrics["denied_connection_limit"] += 1
                    log.info("denied user=%s code=CONNECTION_LIMIT (atomic)", user.user_id)
                    return

                try:
                    upstream_reader, upstream = await asyncio.open_connection(
                        self.config.upstream_host,
                        self.config.upstream_port,
                        limit=CHUNK,
                    )
                except OSError:
                    self.metrics["engine_unavailable"] += 1
                    await self.store.close_connection(
                        user.user_id, self.config.proxy_id, peer_hash
                    )
                    log.warning("engine unavailable for user=%s", user.user_id)
                    return

                conn = Connection(
                    id=self._next_id,
                    user_id=user.user_id,
                    secret_hex=handshake.secret_hex,
                    peer_hash=peer_hash,
                    opened_at=self._clock(),
                    client=writer,
                    upstream=upstream,
                )
                self._next_id += 1
                self._conns[conn.id] = conn
                self.metrics["accepted"] += 1
                # The 64-byte header is real wire traffic; count it as uplink.
                conn.bytes_in = HEADER_SIZE
                self.metrics["bytes_in"] += HEADER_SIZE

                upstream.write(header)
                await upstream.drain()

                up = asyncio.create_task(
                    self._pump(reader, upstream, conn, direction="in"),
                    name=f"up-{conn.id}",
                )
                down = asyncio.create_task(
                    self._pump(upstream_reader, writer, conn, direction="out"),
                    name=f"down-{conn.id}",
                )
                done, pending = await asyncio.wait(
                    {up, down}, return_when=asyncio.FIRST_COMPLETED
                )
                for task in pending:
                    task.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                for task in done:
                    with contextlib.suppress(asyncio.CancelledError):
                        task.result()
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("connection handler failed peer=%s", peer_hash)
            finally:
                if conn is not None:
                    await self._finish(conn)
                else:
                    self._close_writer(writer)
                    if upstream is not None:
                        self._close_writer(upstream)

    def _decide(self, user: PolicyInput) -> Decision:
        return evaluate(
            user,
            self._clock(),
            live_bytes=self._live_for(user.user_id),
            pending_connection=True,
        )

    def _count_denial(self, decision: Decision) -> None:
        key = {
            policy.QUOTA_EXCEEDED: "denied_quota",
            policy.EXPIRED: "denied_expired",
            policy.CONNECTION_LIMIT: "denied_connection_limit",
        }.get(decision.code, "denied_blocked")
        self.metrics[key] += 1

    async def _pump(
        self,
        src: asyncio.StreamReader,
        dst: asyncio.StreamWriter,
        conn: Connection,
        *,
        direction: str,
    ) -> None:
        while True:
            try:
                if self.config.idle_timeout:
                    data = await asyncio.wait_for(src.read(CHUNK), self.config.idle_timeout)
                else:
                    data = await src.read(CHUNK)
            except asyncio.TimeoutError:
                return
            if not data:
                return
            dst.write(data)
            await dst.drain()
            if direction == "in":
                conn.bytes_in += len(data)
                self.metrics["bytes_in"] += len(data)
            else:
                conn.bytes_out += len(data)
                self.metrics["bytes_out"] += len(data)

    def _live_for(self, user_id: int) -> int:
        live = self.traffic.live_bytes().get(user_id, 0)
        for conn in self._conns.values():
            if conn.user_id == user_id:
                live += conn.bytes_in + conn.bytes_out
        return live

    async def _finish(self, conn: Connection) -> None:
        self._conns.pop(conn.id, None)
        self._close_writer(conn.client)
        self._close_writer(conn.upstream)
        if conn.bytes_in or conn.bytes_out:
            self.traffic.add(
                conn.user_id,
                self.config.proxy_id,
                conn.bytes_in,
                conn.bytes_out,
                now=self._clock(),
            )
        try:
            await self.store.close_connection(
                conn.user_id, self.config.proxy_id, conn.peer_hash
            )
        except Exception:
            log.exception("failed to release connection_state for conn=%s", conn.id)

    # -- workers ---------------------------------------------------------
    async def _enforce_loop(self) -> None:
        while not self._stopping.is_set():
            await asyncio.sleep(self.config.enforce_interval)
            try:
                live = self.traffic.live_bytes()
                for conn in self._conns.values():
                    live[conn.user_id] = live.get(conn.user_id, 0) + conn.bytes_in + conn.bytes_out
                bad = set(await self.store.violating_user_ids(self._clock(), live))
                if not bad:
                    continue
                for conn in list(self._conns.values()):
                    if conn.user_id in bad:
                        self.metrics["closed_by_worker"] += 1
                        log.info("worker closing user=%s conn=%s", conn.user_id, conn.id)
                        self._abort(conn)
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("enforcement pass failed")

    async def _flush_loop(self) -> None:
        while not self._stopping.is_set():
            await asyncio.sleep(self.config.flush_interval)
            await self._flush(force=True)

    async def _flush(self, *, force: bool) -> None:
        records = self.traffic.collect(force=force)
        if not records:
            return
        try:
            await self.store.add_traffic(records)
        except Exception:
            # Put them back so the next pass retries instead of losing quota data.
            for record in records:
                self.traffic.add(
                    record.user_id,
                    record.proxy_id,
                    record.bytes_in,
                    record.bytes_out,
                    now=record.window_start,
                )
            log.exception("traffic flush failed; retained %d records", len(records))

    # -- helpers ---------------------------------------------------------
    @staticmethod
    def _peer_hash(writer: asyncio.StreamWriter) -> str:
        peer = writer.get_extra_info("peername") or ("?", 0)
        raw = f"{peer[0]}|{peer[1]}".encode()
        return hashlib.sha256(raw).hexdigest()[:16]

    @staticmethod
    def _close_writer(writer: asyncio.StreamWriter | None) -> None:
        if writer is None:
            return
        try:
            writer.close()
        except Exception:
            pass

    def _abort(self, conn: Connection) -> None:
        for writer in (conn.client, conn.upstream):
            if writer is None:
                continue
            transport = writer.transport
            try:
                transport.abort()
            except Exception:
                pass

    def snapshot(self) -> dict[str, Any]:
        return {
            "listening": self.port,
            "active_connections": len(self._conns),
            "secrets_cached": len(self._secret_cache),
            "pending_traffic_bytes": self.traffic.total_pending(),
            "metrics": dict(self.metrics),
        }
