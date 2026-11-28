#!/usr/bin/env python3
"""Local self-check for app/proxy. No Telegram traffic, no deploy, no network.

Run:  python3 app/proxy/selftest.py

This is a developer self-check (NETMASTER), not the QA suite that RIX QA owns.
Every assertion below really runs in-process: sockets on 127.0.0.1, a temp SQLite
file, and a mock engine that echoes bytes.
"""

from __future__ import annotations

import asyncio
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from auth import policy  # noqa: E402
from daemon import DaemonConfig, PolicyDaemon  # noqa: E402
from engine import (  # noqa: E402
    EngineConfig,
    EngineConfigError,
    build_command,
    describe_command,
)
from mock_engine import MockEngine  # noqa: E402
from policy import PolicyInput, evaluate  # noqa: E402
from secret import (  # noqa: E402
    build_link,
    generate_secret,
    mask_secret,
    qr_payload,
    secret_bytes,
    validate_secret,
)
from store import MemoryStore, SQLiteStore, StoreSchemaError  # noqa: E402
from traffic import TrafficAccumulator  # noqa: E402

SCHEMA = """
CREATE TABLE users (
  id INTEGER PRIMARY KEY, name TEXT, secret TEXT UNIQUE,
  traffic_limit_bytes INTEGER DEFAULT 0, traffic_used_bytes INTEGER DEFAULT 0,
  created_at TEXT, expires_at TEXT, max_connections INTEGER DEFAULT 0,
  status TEXT DEFAULT 'active', deleted_at TEXT
);
CREATE TABLE connection_state (
  user_id INTEGER NOT NULL, proxy_id INTEGER NOT NULL, peer_hash TEXT NOT NULL,
  opened_at TEXT NOT NULL,
  PRIMARY KEY (user_id, proxy_id, peer_hash)
);
CREATE TABLE traffic_usage (
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, proxy_id INTEGER NOT NULL,
  bytes_in INTEGER NOT NULL DEFAULT 0, bytes_out INTEGER NOT NULL DEFAULT 0,
  window_start TEXT NOT NULL, window_end TEXT NOT NULL, recorded_at TEXT NOT NULL
);
CREATE TABLE connection_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, proxy_id INTEGER NOT NULL,
  peer_hash TEXT NOT NULL, event TEXT NOT NULL, ts TEXT NOT NULL
);
"""


def iso(offset: float) -> str:
    from datetime import datetime, timezone, timedelta

    return (datetime.now(timezone.utc) + timedelta(seconds=offset)).isoformat(timespec="seconds")


class TestSecrets(unittest.TestCase):
    def test_generate_validate_link(self):
        s = generate_secret()
        self.assertEqual(len(s), 32)
        self.assertTrue(validate_secret(s))
        self.assertFalse(validate_secret("xyz"))
        link = build_link("proxy.example.com", 443, s)
        self.assertEqual(link, f"tg://proxy?server=proxy.example.com&port=443&secret={s}")
        self.assertTrue(qr_payload("h", 1, s).startswith("tg://proxy?"))
        self.assertEqual(len(secret_bytes(s)), 16)
        self.assertIn("…", mask_secret(s))
        self.assertNotIn(s, mask_secret(s))

    def test_padded_secret_shape(self):
        s = "dd" + generate_secret() + ".example.com"
        self.assertTrue(validate_secret(s))
        self.assertTrue(policy.identify(b"\x00" * 64, [secret_bytes(s)]) is None)


class TestPolicy(unittest.TestCase):
    def test_matrix(self):
        now = 1000.0
        ok = PolicyInput(1)
        self.assertTrue(evaluate(ok, now).allowed)

        self.assertEqual(evaluate(PolicyInput(1, status="blocked"), now).code, policy.USER_BLOCKED)
        self.assertEqual(evaluate(PolicyInput(1, status="deleted"), now).code, policy.USER_DELETED)
        self.assertEqual(evaluate(PolicyInput(1, expires_at=999.0), now).code, policy.EXPIRED)
        self.assertEqual(
            evaluate(PolicyInput(1, traffic_limit_bytes=100, traffic_used_bytes=100), now).code,
            policy.QUOTA_EXCEEDED,
        )
        self.assertEqual(
            evaluate(
                PolicyInput(1, traffic_limit_bytes=100, traffic_used_bytes=50),
                now,
                live_bytes=60,
            ).code,
            policy.QUOTA_EXCEEDED,
        )
        self.assertEqual(
            evaluate(PolicyInput(1, max_connections=1, active_connections=1), now).code,
            policy.CONNECTION_LIMIT,
        )
        self.assertTrue(
            evaluate(
                PolicyInput(1, max_connections=1, active_connections=1), now, pending_connection=False
            ).allowed
        )


class TestIdentification(unittest.TestCase):
    def test_identifies_right_user_among_many(self):
        secrets = [generate_secret() for _ in range(40)]
        target = secrets[17]
        header = policy.build_client_header(bytes.fromhex(target), dc=4)
        result = policy.identify(header, [bytes.fromhex(s) for s in secrets])
        self.assertIsNotNone(result)
        self.assertEqual(result.secret_hex, target)
        self.assertEqual(result.dc, 4)
        self.assertEqual(result.mode, "compact")
        self.assertNotIn(target, repr(result))

    def test_unknown_and_tampered_rejected(self):
        secret = bytes.fromhex(generate_secret())
        header = bytearray(policy.build_client_header(secret))
        self.assertIsNone(policy.identify(bytes(header), [os.urandom(16)]))

        tampered = bytearray(header)
        tampered[10] ^= 0xFF
        self.assertIsNone(policy.identify(bytes(tampered), [secret]))

    def test_medium_tag(self):
        secret = bytes.fromhex(generate_secret())
        header = policy.build_client_header(secret, tag=b"\xee\xee\xee\xee")
        result = policy.identify(header, [secret])
        self.assertEqual(result.mode, "medium")


class TestTraffic(unittest.TestCase):
    def test_windows_and_live(self):
        acc = TrafficAccumulator(window_seconds=300, clock=lambda: 1000.0)
        acc.add(1, None, 10, 20, now=1000.0)
        acc.add(1, None, 1, 2, now=1000.0)
        self.assertEqual(acc.live_bytes(), {1: 33})
        closed = acc.collect(now=1100.0)
        self.assertEqual(closed, [])  # same window, not forced
        rows = acc.collect(now=1100.0, force=True)
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0].bytes_in, rows[0].bytes_out), (11, 22))
        self.assertEqual(acc.total_pending(), 0)

    def test_window_rollover(self):
        acc = TrafficAccumulator(window_seconds=300, clock=lambda: 1000.0)
        acc.add(2, None, 5, 5, now=1000.0)
        rows = acc.collect(now=1301.0)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].window_start, 900.0)


class TestSqliteStore(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "t.db")
        db = sqlite3.connect(self.path)
        db.executescript(SCHEMA)
        db.execute(
            "INSERT INTO users (id, name, secret, traffic_limit_bytes, expires_at, max_connections, status)"
            " VALUES (1,'a',?,0,?,0,'active')",
            (generate_secret(), iso(3600)),
        )
        db.execute(
            "INSERT INTO users (id, name, secret, traffic_limit_bytes, expires_at, max_connections, status)"
            " VALUES (2,'b',?,500,?,0,'active')",
            (generate_secret(), iso(3600)),
        )
        db.execute(
            "INSERT INTO users (id, name, secret, traffic_limit_bytes, expires_at, max_connections, status)"
            " VALUES (3,'c',?,0,?,0,'active')",
            (generate_secret(), iso(-60)),
        )
        db.commit()
        db.close()
        self.secrets = {
            row[0]: row[1]
            for row in sqlite3.connect(self.path).execute("SELECT id, secret FROM users")
        }
        self.store = SQLiteStore(self.path, proxy_id=1)

    async def asyncTearDown(self):
        await self.store.close()
        self.dir.cleanup()

    async def test_reads_and_connection_limit(self):
        user = await self.store.user_by_secret(self.secrets[1])
        self.assertEqual(user.user_id, 1)
        self.assertIsNone(await self.store.user_by_secret("00" * 16))
        self.assertTrue(await self.store.try_open_connection(1, 1, "p1", 1.0))
        self.assertEqual(await self.store.active_connections(1), 1)
        await self.store.close_connection(1, 1, "p1")
        self.assertEqual(await self.store.active_connections(1), 0)
        db = sqlite3.connect(self.path)
        events = db.execute("SELECT event FROM connection_events ORDER BY id").fetchall()
        opened = db.execute("SELECT opened_at FROM connection_state").fetchall()
        db.close()
        self.assertEqual([e[0] for e in events], ["OPEN", "CLOSE"])
        self.assertEqual(opened, [])

    async def test_traffic_write_and_cache(self):
        from traffic import TrafficRecord

        await self.store.add_traffic(
            [TrafficRecord(1, 1, 100, 200, 900.0, 1200.0)]
        )
        db = sqlite3.connect(self.path)
        used = db.execute("SELECT traffic_used_bytes FROM users WHERE id=1").fetchone()[0]
        row = db.execute(
            "SELECT bytes_in, bytes_out, window_start, recorded_at FROM traffic_usage"
        ).fetchone()
        events = db.execute(
            "SELECT event FROM connection_events ORDER BY id"
        ).fetchall()
        db.close()
        self.assertEqual(used, 300)
        self.assertEqual(row[:2], (100, 200))
        self.assertTrue(row[2].endswith("Z") and row[3].endswith("Z"))
        self.assertEqual(events, [])

    async def test_violating_users(self):
        bad = await self.store.violating_user_ids(time.time(), {})
        self.assertEqual(bad, [3])
        await self.store.add_traffic([])
        db = sqlite3.connect(self.path)
        db.execute("UPDATE users SET traffic_used_bytes=500 WHERE id=2")
        db.commit()
        db.close()
        bad = await self.store.violating_user_ids(time.time(), {})
        self.assertEqual(sorted(bad), [2, 3])

    async def test_live_bytes_count_toward_quota(self):
        bad = await self.store.violating_user_ids(time.time(), {2: 600})
        self.assertIn(2, bad)


class TestSchemaGuard(unittest.IsolatedAsyncioTestCase):
    async def test_missing_table_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "empty.db")
            sqlite3.connect(path).close()
            store = SQLiteStore(path)
            with self.assertRaises(StoreSchemaError):
                await store.secrets()
            await store.close()


class TestEngineCommand(unittest.TestCase):
    def test_command_and_redaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = os.path.join(tmp, "mtproto-proxy")
            Path(binary).write_text("#!/bin/sh\n")
            os.chmod(binary, 0o755)
            Path(tmp, "proxy-secret").write_bytes(b"x")
            Path(tmp, "proxy-multi.conf").write_text("")
            s1, s2 = generate_secret(), generate_secret()
            cfg = EngineConfig(
                binary=binary, config_dir=tmp, secrets=[s1, s2], upstream_port=8444, stats_port=8888
            )
            cmd = build_command(cfg)
            self.assertEqual(cmd.count("-S"), 2)
            self.assertIn("8444", cmd)
            self.assertIn("-M", cmd)
            text = describe_command(cmd)
            self.assertNotIn(s1, text)
            self.assertNotIn(s2, text)

    def test_padded_rejected_and_missing_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = os.path.join(tmp, "mtproto-proxy")
            Path(binary).write_text("")
            cfg = EngineConfig(binary=binary, config_dir=tmp, secrets=["dd" + generate_secret()])
            with self.assertRaises(EngineConfigError):
                build_command(cfg)
            cfg2 = EngineConfig(binary=binary, config_dir=tmp, secrets=[generate_secret()])
            with self.assertRaises(EngineConfigError):
                build_command(cfg2)


async def _connect(port: int, header: bytes):
    return await asyncio.open_connection("127.0.0.1", port)


async def _read_n(reader: asyncio.StreamReader, n: int, timeout: float = 5.0) -> bytes:
    buf = b""
    deadline = asyncio.get_running_loop().time() + timeout
    while len(buf) < n:
        remaining = deadline - asyncio.get_running_loop().time()
        if remaining <= 0:
            break
        chunk = await asyncio.wait_for(reader.read(n - len(buf)), remaining)
        if not chunk:
            break
        buf += chunk
    return buf


async def _expect_closed(reader: asyncio.StreamReader, timeout: float = 3.0) -> bool:
    try:
        data = await asyncio.wait_for(reader.read(1), timeout)
    except (ConnectionResetError, asyncio.IncompleteReadError):
        return True
    except asyncio.TimeoutError:
        return False
    return data == b""


class TestDaemonEndToEnd(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.engine = await MockEngine().start()
        now = time.time()
        self.users = {
            1: {"id": 1, "secret": generate_secret(), "status": "active", "expires_at": now + 3600},
            2: {
                "id": 2,
                "secret": generate_secret(),
                "status": "active",
                "expires_at": now + 3600,
                "traffic_limit_bytes": 100,
                "traffic_used_bytes": 100,
            },
            3: {"id": 3, "secret": generate_secret(), "status": "active", "expires_at": now - 60},
            4: {
                "id": 4,
                "secret": generate_secret(),
                "status": "active",
                "expires_at": now + 3600,
                "max_connections": 1,
            },
            5: {"id": 5, "secret": generate_secret(), "status": "blocked", "expires_at": now + 3600},
            6: {
                "id": 6,
                "secret": generate_secret(),
                "status": "active",
                "expires_at": now + 3600,
                "traffic_limit_bytes": 1,
            },
        }
        self.store = MemoryStore(self.users.values())
        self.daemon = PolicyDaemon(
            self.store,
            DaemonConfig(
                listen_host="127.0.0.1",
                listen_port=0,
                upstream_host="127.0.0.1",
                upstream_port=self.engine.port,
                proxy_id=1,
                enforce_interval=0.2,
                flush_interval=3600,
                secrets_refresh=3600,
                handshake_timeout=2.0,
            ),
        )
        await self.daemon.start()

    async def asyncTearDown(self):
        await self.daemon.stop()
        await self.engine.stop()

    def header_for(self, uid: int) -> bytes:
        return policy.build_client_header(bytes.fromhex(self.users[uid]["secret"]))

    async def test_allowed_user_traffic_counted_exactly(self):
        reader, writer = await _connect(self.daemon.port, b"")
        writer.write(self.header_for(1))
        await writer.drain()
        payload = os.urandom(1000)
        writer.write(payload)
        await writer.drain()
        echoed = await _read_n(reader, len(payload))
        self.assertEqual(echoed, payload)
        writer.close()
        await writer.wait_closed()
        for _ in range(50):
            if not self.daemon._conns:
                break
            await asyncio.sleep(0.02)
        await self.daemon._flush(force=True)
        self.assertEqual(len(self.store.traffic), 1)
        rec = self.store.traffic[0]
        self.assertEqual(rec.bytes_in, 64 + 1000)
        self.assertEqual(rec.bytes_out, 1000)
        self.assertEqual(self.store.users[1]["traffic_used_bytes"], 64 + 1000 + 1000)
        self.assertEqual(self.daemon.metrics["accepted"], 1)

    async def test_denials_close_before_upstream(self):
        before = len(self.engine.headers)
        for uid, key in ((2, "denied_quota"), (3, "denied_expired"), (5, "denied_blocked")):
            reader, writer = await _connect(self.daemon.port, b"")
            writer.write(self.header_for(uid))
            await writer.drain()
            self.assertTrue(await _expect_closed(reader), f"user {uid} was not closed")
            writer.close()
        reader, writer = await _connect(self.daemon.port, b"")
        writer.write(os.urandom(64))  # unknown secret
        await writer.drain()
        self.assertTrue(await _expect_closed(reader))
        writer.close()
        self.assertEqual(len(self.engine.headers), before)

    async def test_max_connections(self):
        r1, w1 = await _connect(self.daemon.port, b"")
        w1.write(self.header_for(4))
        await w1.drain()
        w1.write(b"hi")
        await w1.drain()
        self.assertEqual(await _read_n(r1, 2), b"hi")

        r2, w2 = await _connect(self.daemon.port, b"")
        w2.write(self.header_for(4))
        await w2.drain()
        self.assertTrue(await _expect_closed(r2))
        self.assertEqual(self.daemon.metrics["denied_connection_limit"], 1)

        w1.close()
        await w1.wait_closed()
        for _ in range(100):
            if await self.store.active_connections(4) == 0:
                break
            await asyncio.sleep(0.02)
        r3, w3 = await _connect(self.daemon.port, b"")
        w3.write(self.header_for(4))
        await w3.drain()
        w3.write(b"ok")
        await w3.drain()
        self.assertEqual(await _read_n(r3, 2), b"ok")
        w3.close()

    async def test_worker_aborts_over_quota_live(self):
        reader, writer = await _connect(self.daemon.port, b"")
        writer.write(self.header_for(6))
        await writer.drain()
        writer.write(b"x" * 200)
        await writer.drain()
        # Drain the echoed bytes first; the abort must then surface as EOF/reset.
        self.assertEqual(await _read_n(reader, 200), b"x" * 200)
        closed = await _expect_closed(reader, timeout=3.0)
        self.assertTrue(closed, "worker did not abort the over-quota connection")
        self.assertGreaterEqual(self.daemon.metrics["closed_by_worker"], 1)
        writer.close()

    async def test_partial_header_times_out(self):
        reader, writer = await _connect(self.daemon.port, b"")
        writer.write(b"short")
        await writer.drain()
        self.assertTrue(await _expect_closed(reader, timeout=4.0))
        writer.close()


def main() -> int:
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
