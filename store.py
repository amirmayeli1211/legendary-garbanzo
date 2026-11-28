"""Storage adapters for the policy daemon.

The daemon talks to a small interface so that RIX DEVELOPER's data layer and the
tests can swap implementations without touching the network code:

    users            -> user_by_secret / secrets
    connection_state -> try_open_connection / close_connection / active_connections
    traffic_usage    -> add_traffic
    policy worker    -> violating_user_ids

`SQLiteStore` queries the tables defined in the shared architecture (section 3.1)
and does not create them: migrations belong to `app/db/**`. If a table or column
is missing it raises `StoreSchemaError` with the exact name, instead of silently
counting nothing.
"""

from __future__ import annotations

import asyncio
import sqlite3
import time
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Protocol

from policy import PolicyInput, evaluate
from traffic import TrafficRecord


class StoreSchemaError(RuntimeError):
    """The database does not match the agreed schema."""


def _iso(ts: float) -> str:
    """Match the DB/API convention: ISO-8601 UTC with a trailing Z."""
    return datetime.fromtimestamp(ts, timezone.utc).isoformat().replace("+00:00", "Z")


def _epoch(value: Any) -> float:
    """Accept ISO-8601 text (the API/DB convention) or a number."""
    if value is None:
        return 0.0
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if not text:
        return 0.0
    if text.replace(".", "", 1).isdigit():
        return float(text)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


class Store(Protocol):
    async def secrets(self) -> dict[str, int]: ...
    async def user_by_secret(self, secret_hex: str) -> PolicyInput | None: ...
    async def try_open_connection(
        self, user_id: int, proxy_id: int | None, peer_hash: str, opened_at: float
    ) -> bool: ...
    async def close_connection(self, user_id: int, proxy_id: int | None, peer_hash: str) -> None: ...
    async def active_connections(self, user_id: int) -> int: ...
    async def add_traffic(self, records: Iterable[TrafficRecord]) -> None: ...
    async def violating_user_ids(
        self, now: float, live_bytes: Mapping[int, int]
    ) -> list[int]: ...
    async def close(self) -> None: ...


class MemoryStore:
    """In-memory store for tests and for running the daemon without a DB.

    Seeds use the same shape as a `users` row, so the same PolicyInput is built.
    """

    def __init__(self, users: Iterable[dict[str, Any]] = ()):
        self.users: dict[int, dict[str, Any]] = {}
        self.conns: dict[tuple[int, int | None, str], float] = {}
        self.traffic: list[TrafficRecord] = []
        for row in users:
            data = dict(row)
            data.setdefault("status", "active")
            data.setdefault("expires_at", 0.0)
            data.setdefault("traffic_limit_bytes", 0)
            data.setdefault("traffic_used_bytes", 0)
            data.setdefault("max_connections", 0)
            data.setdefault("proxy_id", None)
            self.users[int(data["id"])] = data

    def _snapshot(self, uid: int) -> PolicyInput | None:
        row = self.users.get(uid)
        if row is None:
            return None
        return PolicyInput(
            user_id=uid,
            status=row.get("status", "active"),
            expires_at=float(row.get("expires_at") or 0.0),
            traffic_limit_bytes=int(row.get("traffic_limit_bytes") or 0),
            traffic_used_bytes=int(row.get("traffic_used_bytes") or 0),
            max_connections=int(row.get("max_connections") or 0),
            active_connections=sum(1 for (u, *_rest) in self.conns if u == uid),
        )

    async def secrets(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for uid, row in self.users.items():
            secret = row.get("secret")
            if secret and row.get("status") != "deleted":
                out[str(secret).lower()] = uid
        return out

    async def user_by_secret(self, secret_hex: str) -> PolicyInput | None:
        for uid, row in self.users.items():
            if str(row.get("secret", "")).lower() == secret_hex.lower():
                return self._snapshot(uid)
        return None

    async def try_open_connection(
        self, user_id: int, proxy_id: int | None, peer_hash: str, opened_at: float
    ) -> bool:
        snap = self._snapshot(user_id)
        if snap is None:
            return False
        if snap.max_connections > 0 and snap.active_connections >= snap.max_connections:
            return False
        self.conns[(user_id, proxy_id, peer_hash)] = opened_at
        return True

    async def close_connection(
        self, user_id: int, proxy_id: int | None, peer_hash: str
    ) -> None:
        self.conns.pop((user_id, proxy_id, peer_hash), None)

    async def active_connections(self, user_id: int) -> int:
        return sum(1 for (u, *_rest) in self.conns if u == user_id)

    async def add_traffic(self, records: Iterable[TrafficRecord]) -> None:
        for record in records:
            self.traffic.append(record)
            row = self.users.get(record.user_id)
            if row is not None:
                row["traffic_used_bytes"] = int(row.get("traffic_used_bytes") or 0) + (
                    record.bytes_in + record.bytes_out
                )

    async def violating_user_ids(
        self, now: float, live_bytes: Mapping[int, int]
    ) -> list[int]:
        out: list[int] = []
        for uid in self.users:
            snap = self._snapshot(uid)
            if snap is None:
                continue
            decision = evaluate(
                snap, now, live_bytes=live_bytes.get(uid, 0), pending_connection=False
            )
            if not decision.allowed:
                out.append(uid)
        return out

    async def close(self) -> None:
        return None


class SQLiteStore:
    """Read/write adapter over the shared schema (users, connection_state, traffic_usage).

    All calls run in a worker thread and are serialized by one lock, because a
    single sqlite3 connection is used (WAL, busy_timeout). One process, one DB.
    """

    def __init__(self, path: str = "/app/data/rix.db", proxy_id: int | None = None):
        self.path = path
        self.proxy_id = proxy_id
        self._lock = asyncio.Lock()
        self._db: sqlite3.Connection | None = None

    # -- lifecycle -------------------------------------------------------
    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA synchronous=NORMAL")
        db.execute("PRAGMA busy_timeout=5000")
        self._require(db, "users", "id", "status", "expires_at", "traffic_limit_bytes",
                      "traffic_used_bytes", "max_connections", "secret")
        self._require(db, "connection_state", "user_id", "proxy_id", "peer_hash", "opened_at")
        self._require(db, "traffic_usage", "user_id", "proxy_id", "bytes_in", "bytes_out",
                      "window_start", "window_end", "recorded_at")
        self._require(db, "connection_events", "user_id", "proxy_id", "peer_hash", "event", "ts")
        return db

    def _pid(self, proxy_id: int | None) -> int:
        pid = self.proxy_id if proxy_id is None else proxy_id
        if pid is None:
            raise ValueError("proxy_id is required: connection_state.proxy_id is NOT NULL")
        return pid

    @staticmethod
    def _require(db: sqlite3.Connection, table: str, *columns: str) -> None:
        try:
            info = db.execute(f"PRAGMA table_info({table})").fetchall()
        except sqlite3.DatabaseError as exc:
            raise StoreSchemaError(f"cannot inspect table {table}: {exc}") from exc
        if not info:
            raise StoreSchemaError(f"missing table {table}")
        present = {row[1] for row in info}
        missing = [c for c in columns if c not in present]
        if missing:
            raise StoreSchemaError(f"table {table} is missing: {', '.join(missing)}")

    async def _run(self, fn, /, *args):
        async with self._lock:
            if self._db is None:
                self._db = self._connect()
            return await asyncio.to_thread(fn, self._db, *args)

    async def close(self) -> None:
        async with self._lock:
            if self._db is not None:
                db, self._db = self._db, None
                await asyncio.to_thread(db.close)

    # -- reads -----------------------------------------------------------
    async def secrets(self) -> dict[str, int]:
        def work(db):
            rows = db.execute(
                "SELECT id, secret FROM users WHERE status != 'deleted' AND secret IS NOT NULL"
            ).fetchall()
            return {str(r["secret"]).lower(): int(r["id"]) for r in rows if r["secret"]}

        return await self._run(work)

    async def user_by_secret(self, secret_hex: str) -> PolicyInput | None:
        def work(db):
            row = db.execute(
                """SELECT id, status, expires_at, traffic_limit_bytes, traffic_used_bytes,
                          max_connections
                     FROM users WHERE lower(secret) = ? AND status != 'deleted'""",
                (secret_hex.lower(),),
            ).fetchone()
            if row is None:
                return None
            active = db.execute(
                "SELECT COUNT(*) FROM connection_state WHERE user_id = ?", (row["id"],)
            ).fetchone()[0]
            return PolicyInput(
                user_id=int(row["id"]),
                status=row["status"] or "active",
                expires_at=_epoch(row["expires_at"]),
                traffic_limit_bytes=int(row["traffic_limit_bytes"] or 0),
                traffic_used_bytes=int(row["traffic_used_bytes"] or 0),
                max_connections=int(row["max_connections"] or 0),
                active_connections=int(active),
            )

        return await self._run(work)

    async def active_connections(self, user_id: int) -> int:
        def work(db):
            return int(
                db.execute(
                    "SELECT COUNT(*) FROM connection_state WHERE user_id = ?", (user_id,)
                ).fetchone()[0]
            )

        return await self._run(work)

    # -- writes ----------------------------------------------------------
    async def try_open_connection(
        self, user_id: int, proxy_id: int | None, peer_hash: str, opened_at: float
    ) -> bool:
        pid = self._pid(proxy_id)

        def work(db):
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    "SELECT max_connections FROM users WHERE id = ?", (user_id,)
                ).fetchone()
                if row is None:
                    db.execute("ROLLBACK")
                    return False
                limit = int(row["max_connections"] or 0)
                if limit > 0:
                    current = db.execute(
                        "SELECT COUNT(*) FROM connection_state WHERE user_id = ?", (user_id,)
                    ).fetchone()[0]
                    if current >= limit:
                        db.execute("ROLLBACK")
                        return False
                db.execute(
                    """INSERT OR REPLACE INTO connection_state
                       (user_id, proxy_id, peer_hash, opened_at) VALUES (?, ?, ?, ?)""",
                    (user_id, pid, peer_hash, _iso(opened_at)),
                )
                db.execute(
                    """INSERT INTO connection_events (user_id, proxy_id, peer_hash, event, ts)
                       VALUES (?, ?, ?, 'OPEN', ?)""",
                    (user_id, pid, peer_hash, _iso(opened_at)),
                )
                db.execute("COMMIT")
                return True
            except Exception:
                db.execute("ROLLBACK")
                raise

        return await self._run(work)

    async def close_connection(
        self, user_id: int, proxy_id: int | None, peer_hash: str
    ) -> None:
        pid = self._pid(proxy_id)

        def work(db):
            db.execute(
                "DELETE FROM connection_state WHERE user_id = ? AND proxy_id IS ? AND peer_hash = ?",
                (user_id, pid, peer_hash),
            )
            db.execute(
                """INSERT INTO connection_events (user_id, proxy_id, peer_hash, event, ts)
                   VALUES (?, ?, ?, 'CLOSE', ?)""",
                (user_id, pid, peer_hash, _iso(time.time())),
            )

        await self._run(work)

    async def add_traffic(self, records: Iterable[TrafficRecord]) -> None:
        rows = [asdict(r) for r in records]
        if not rows:
            return

        def work(db):
            db.execute("BEGIN IMMEDIATE")
            try:
                for r in rows:
                    db.execute(
                        """INSERT INTO traffic_usage
                           (user_id, proxy_id, bytes_in, bytes_out, window_start, window_end,
                            recorded_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?)""",
                        (
                            r["user_id"],
                            self._pid(r["proxy_id"]),
                            r["bytes_in"],
                            r["bytes_out"],
                            _iso(r["window_start"]),
                            _iso(r["window_end"]),
                            _iso(time.time()),
                        ),
                    )
                    db.execute(
                        "UPDATE users SET traffic_used_bytes = traffic_used_bytes + ? WHERE id = ?",
                        (r["bytes_in"] + r["bytes_out"], r["user_id"]),
                    )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise

        await self._run(work)

    async def violating_user_ids(
        self, now: float, live_bytes: Mapping[int, int]
    ) -> list[int]:
        def work(db):
            rows = db.execute(
                """SELECT id, status, expires_at, traffic_limit_bytes, traffic_used_bytes,
                          max_connections
                     FROM users WHERE status != 'deleted'"""
            ).fetchall()
            out: list[int] = []
            for row in rows:
                snap = PolicyInput(
                    user_id=int(row["id"]),
                    status=row["status"] or "active",
                    expires_at=_epoch(row["expires_at"]),
                    traffic_limit_bytes=int(row["traffic_limit_bytes"] or 0),
                    traffic_used_bytes=int(row["traffic_used_bytes"] or 0),
                    max_connections=int(row["max_connections"] or 0),
                )
                decision = evaluate(
                    snap,
                    now,
                    live_bytes=live_bytes.get(snap.user_id, 0),
                    pending_connection=False,
                )
                if not decision.allowed:
                    out.append(snap.user_id)
            return out

        return await self._run(work)
