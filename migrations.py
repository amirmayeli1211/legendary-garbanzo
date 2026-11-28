"""Idempotent, checksummed migration runner for the SQLite database."""
from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

MIGRATIONS_DIR = Path(__file__).parent


def ensure_schema(conn: sqlite3.Connection) -> list[str]:
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations ("
        "version TEXT PRIMARY KEY, applied_at TEXT NOT NULL, checksum TEXT NOT NULL)"
    )
    conn.commit()

    applied: list[str] = []
    for path in sorted(MIGRATIONS_DIR.glob("*.sql")):
        version = path.stem
        sql = path.read_text(encoding="utf-8")
        digest = hashlib.sha256(sql.encode("utf-8")).hexdigest()
        row = conn.execute(
            "SELECT checksum FROM schema_migrations WHERE version=?", (version,)
        ).fetchone()
        if row is not None:
            if row[0] != digest:
                raise RuntimeError(f"Migration checksum mismatch: {version}")
            continue
        conn.executescript(sql)
        conn.execute(
            "INSERT INTO schema_migrations(version, applied_at, checksum) VALUES(?,?,?)",
            (version, _now(), digest),
        )
        conn.commit()
        applied.append(version)
    return applied


def _now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
