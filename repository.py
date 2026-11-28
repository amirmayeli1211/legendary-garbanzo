"""All SQL lives here. Every query is parameterized; sort/order come from a whitelist."""
from __future__ import annotations

import sqlite3
from typing import Any

from errors import ApiError
from validation import mask_secret, sort_order, utcnow

GB = 1024 ** 3


class Repository:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self.conn = conn

    # ---------- admins / sessions ----------
    def admin_by_username(self, username: str) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT * FROM admins WHERE username=?", (username,)
        ).fetchone()

    def ensure_admin(self, username: str, password_hash: str) -> None:
        row = self.admin_by_username(username)
        if row is None:
            self.conn.execute(
                "INSERT INTO admins(username, password_hash, created_at) VALUES(?,?,?)",
                (username, password_hash, utcnow()),
            )
            self.conn.commit()
        elif row["password_hash"] != password_hash:
            # Password rotation invalidates all active sessions.
            self.conn.execute("DELETE FROM sessions WHERE admin_id=?", (row["id"],))
            self.conn.execute(
                "UPDATE admins SET password_hash=? WHERE id=?", (password_hash, row["id"])
            )
            self.conn.commit()

    def record_login_attempt(self, admin_id: int, success: bool, ip: str) -> None:
        if success:
            self.conn.execute(
                "UPDATE admins SET last_login_at=?, failed_attempts=0, locked_until=NULL WHERE id=?",
                (utcnow(), admin_id),
            )
        else:
            self.conn.execute(
                "UPDATE admins SET failed_attempts=failed_attempts+1 WHERE id=?", (admin_id,)
            )
        self.conn.commit()

    def create_session(self, admin_id: int, token_hash: str, csrf_hash: str,
                       expires_at: str, ip: str) -> str:
        sid = __import__("secrets").token_urlsafe(32)
        self.conn.execute(
            "INSERT INTO sessions(id, admin_id, token_hash, csrf_hash, expires_at, ip, created_at) "
            "VALUES(?,?,?,?,?,?,?)",
            (sid, admin_id, token_hash, csrf_hash, expires_at, ip, utcnow()),
        )
        self.conn.commit()
        return sid

    def session_by_token_hash(self, token_hash: str) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT * FROM sessions WHERE token_hash=?", (token_hash,)
        ).fetchone()

    def delete_session(self, session_id: str) -> None:
        self.conn.execute("DELETE FROM sessions WHERE id=?", (session_id,))
        self.conn.commit()

    def purge_expired_sessions(self) -> int:
        cur = self.conn.execute("DELETE FROM sessions WHERE expires_at<=?", (utcnow(),))
        self.conn.commit()
        return cur.rowcount

    # ---------- users ----------
    def create_user(self, name: str, secret: str, traffic_limit_gb: float,
                    expires_at: str, max_connections: int) -> sqlite3.Row:
        cur = self.conn.execute(
            "INSERT INTO users(name, secret, secret_masked, traffic_limit_bytes, "
            "traffic_used_bytes, created_at, expires_at, max_connections, status) "
            "VALUES(?,?,?,?,0,?,?,?,'active')",
            (name, secret, mask_secret(secret), int(traffic_limit_gb * GB),
             utcnow(), expires_at, max_connections),
        )
        self.conn.commit()
        return self.get_user(cur.lastrowid, include_secret=True)

    def get_user(self, user_id: int, include_secret: bool = False) -> sqlite3.Row:
        row = self.conn.execute(
            "SELECT * FROM users WHERE id=? AND deleted_at IS NULL", (user_id,)
        ).fetchone()
        if row is None:
            raise ApiError("NOT_FOUND", "کاربر یافت نشد")
        if not include_secret:
            row = dict(row)
            row.pop("secret", None)
        return row

    def find_user_by_secret(self, secret: str) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT * FROM users WHERE secret=? AND deleted_at IS NULL", (secret,)
        ).fetchone()

    def list_users(self, page: int, limit: int, status: str | None, q: str | None,
                   sort: str | None, order: str | None) -> dict[str, Any]:
        column, direction = sort_order(sort, order)
        where = ["deleted_at IS NULL"]
        args: list[Any] = []
        if status:
            where.append("status=?")
            args.append(status)
        if q:
            where.append("name LIKE ?")
            args.append(f"%{q}%")
        clause = " AND ".join(where)
        total = self.conn.execute(
            f"SELECT COUNT(*) FROM users WHERE {clause}", args
        ).fetchone()[0]
        rows = self.conn.execute(
            f"SELECT * FROM users WHERE {clause} ORDER BY {column} {direction} LIMIT ? OFFSET ?",
            [*args, limit, (page - 1) * limit],
        ).fetchall()
        items = []
        for row in rows:
            d = dict(row)
            d.pop("secret", None)
            items.append(d)
        return {"items": items, "total": total}

    def update_user(self, user_id: int, **fields: Any) -> sqlite3.Row:
        allowed = {"name", "traffic_limit_bytes", "expires_at", "max_connections",
                   "status", "secret", "secret_masked"}
        sets, args = [], []
        for k, v in fields.items():
            if k not in allowed:
                raise ApiError("VALIDATION_ERROR", "فیلد نامعتبر است", k)
            sets.append(f"{k}=?")
            args.append(v)
        self.get_user(user_id)
        if sets:
            self.conn.execute(
                f"UPDATE users SET {','.join(sets)} WHERE id=?", [*args, user_id]
            )
            self.conn.commit()
        return self.get_user(user_id, include_secret="secret" in fields)

    def soft_delete_user(self, user_id: int) -> None:
        self.get_user(user_id)
        self.conn.execute(
            "UPDATE users SET status='deleted', deleted_at=? WHERE id=?", (utcnow(), user_id)
        )
        self.conn.commit()

    def set_secret(self, user_id: int, secret: str) -> sqlite3.Row:
        return self.update_user(user_id, secret=secret, secret_masked=mask_secret(secret))

    def active_connections(self, user_id: int) -> int:
        return self.conn.execute(
            "SELECT COUNT(*) FROM connection_state WHERE user_id=?", (user_id,)
        ).fetchone()[0]

    def user_history(self, user_id: int, start: str, end: str, page: int, limit: int) -> dict[str, Any]:
        self.get_user(user_id)
        total = self.conn.execute(
            "SELECT COUNT(*) FROM traffic_usage WHERE user_id=? AND recorded_at>=? AND recorded_at<=?",
            (user_id, start, end),
        ).fetchone()[0]
        rows = self.conn.execute(
            "SELECT ts, bytes, proxy_id FROM (SELECT recorded_at AS ts, (bytes_in+bytes_out) AS bytes, "
            "proxy_id FROM traffic_usage WHERE user_id=? AND recorded_at>=? AND recorded_at<=?) "
            "ORDER BY ts DESC LIMIT ? OFFSET ?",
            (user_id, start, end, limit, (page - 1) * limit),
        ).fetchall()
        return {"items": [dict(r) for r in rows], "total": total}

    # ---------- proxies ----------
    def create_proxy(self, name: str, host: str, port: int, secret: str,
                     mode: str) -> sqlite3.Row:
        cur = self.conn.execute(
            "INSERT INTO proxies(name, host, port, secret, secret_masked, enabled, mode, created_at) "
            "VALUES(?,?,?,?,?,1,?,?)",
            (name, host, port, secret, mask_secret(secret), mode, utcnow()),
        )
        self.conn.commit()
        return self.get_proxy(cur.lastrowid)

    def get_proxy(self, proxy_id: int) -> sqlite3.Row:
        row = self.conn.execute("SELECT * FROM proxies WHERE id=?", (proxy_id,)).fetchone()
        if row is None:
            raise ApiError("NOT_FOUND", "پراکسی یافت نشد")
        d = dict(row)
        d.pop("secret", None)
        return d

    def list_proxies(self) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM proxies ORDER BY id").fetchall()
        out = []
        for row in rows:
            d = dict(row)
            d.pop("secret", None)
            out.append(d)
        return out

    def update_proxy(self, proxy_id: int, **fields: Any) -> dict[str, Any]:
        self.get_proxy(proxy_id)
        allowed = {"name", "host", "port", "secret", "secret_masked", "enabled"}
        sets, args = [], []
        for k, v in fields.items():
            if k not in allowed:
                raise ApiError("VALIDATION_ERROR", "فیلد نامعتبر است", k)
            sets.append(f"{k}=?")
            args.append(v)
        if sets:
            self.conn.execute(f"UPDATE proxies SET {','.join(sets)} WHERE id=?", [*args, proxy_id])
            self.conn.commit()
        return self.get_proxy(proxy_id)

    def delete_proxy(self, proxy_id: int) -> None:
        self.get_proxy(proxy_id)
        self.conn.execute("DELETE FROM proxies WHERE id=?", (proxy_id,))
        self.conn.commit()

    def proxy_traffic(self, proxy_id: int, start: str, end: str) -> dict[str, Any]:
        self.get_proxy(proxy_id)
        row = self.conn.execute(
            "SELECT COALESCE(SUM(bytes_in),0) AS bi, COALESCE(SUM(bytes_out),0) AS bo "
            "FROM traffic_usage WHERE proxy_id=? AND recorded_at>=? AND recorded_at<=?",
            (proxy_id, start, end),
        ).fetchone()
        samples = self.conn.execute(
            "SELECT recorded_at AS ts, bytes_in+bytes_out AS bytes FROM traffic_usage "
            "WHERE proxy_id=? AND recorded_at>=? AND recorded_at<=? ORDER BY recorded_at",
            (proxy_id, start, end),
        ).fetchall()
        return {"bytes_in": row["bi"], "bytes_out": row["bo"],
                "samples": [dict(s) for s in samples]}

    def user_proxies(self, user_id: int) -> list[dict[str, Any]]:
        return [dict(r) for r in self.conn.execute(
            "SELECT proxy_id, link_token, created_at FROM user_proxies WHERE user_id=?",
            (user_id,),
        ).fetchall()]

    def attach_user_proxy(self, user_id: int, proxy_id: int, link_token: str) -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO user_proxies(user_id, proxy_id, link_token, created_at) "
            "VALUES(?,?,?,?)", (user_id, proxy_id, link_token, utcnow()),
        )
        self.conn.commit()

    # ---------- sponsors / sponsored proxies ----------
    def list_sponsors(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM sponsors ORDER BY priority DESC, id"
        ).fetchall()]

    def create_sponsor(self, name: str, channel_username: str | None, channel_url: str,
                       starts_at: str, ends_at: str, priority: int) -> dict[str, Any]:
        cur = self.conn.execute(
            "INSERT INTO sponsors(name, channel_username, channel_url, starts_at, ends_at, "
            "priority, enabled, created_at) VALUES(?,?,?,?,?,?,1,?)",
            (name, channel_username, channel_url, starts_at, ends_at, priority, utcnow()),
        )
        self.conn.commit()
        return dict(self.conn.execute("SELECT * FROM sponsors WHERE id=?", (cur.lastrowid,)).fetchone())

    def get_sponsor(self, sponsor_id: int) -> dict[str, Any]:
        row = self.conn.execute("SELECT * FROM sponsors WHERE id=?", (sponsor_id,)).fetchone()
        if row is None:
            raise ApiError("NOT_FOUND", "اسپانسر یافت نشد")
        return dict(row)

    def update_sponsor(self, sponsor_id: int, **fields: Any) -> dict[str, Any]:
        self.get_sponsor(sponsor_id)
        allowed = {"name", "channel_username", "channel_url", "starts_at", "ends_at",
                   "priority", "enabled"}
        sets, args = [], []
        for k, v in fields.items():
            if k not in allowed:
                raise ApiError("VALIDATION_ERROR", "فیلد نامعتبر است", k)
            sets.append(f"{k}=?")
            args.append(v)
        if sets:
            self.conn.execute(f"UPDATE sponsors SET {','.join(sets)} WHERE id=?", [*args, sponsor_id])
            self.conn.commit()
        return self.get_sponsor(sponsor_id)

    def delete_sponsor(self, sponsor_id: int) -> None:
        self.get_sponsor(sponsor_id)
        self.conn.execute("DELETE FROM sponsors WHERE id=?", (sponsor_id,))
        self.conn.commit()

    def list_sponsored(self, category: str = "all") -> list[dict[str, Any]]:
        now = utcnow()
        if category == "regular":
            rows = self.conn.execute(
                "SELECT * FROM sponsored_proxies WHERE enabled=1 AND is_sponsored=0 ORDER BY priority DESC"
            ).fetchall()
        elif category == "sponsored":
            rows = self.conn.execute(
                "SELECT * FROM sponsored_proxies WHERE enabled=1 AND is_sponsored=1 "
                "AND starts_at<=? AND ends_at>=? ORDER BY priority DESC", (now, now)
            ).fetchall()
        elif category == "all":
            rows = self.conn.execute(
                "SELECT * FROM sponsored_proxies WHERE enabled=1 ORDER BY priority DESC"
            ).fetchall()
        else:
            raise ApiError("VALIDATION_ERROR", "دسته نامعتبر است", "category")
        return [self._public_sponsored(dict(r)) for r in rows]

    def _public_sponsored(self, d: dict[str, Any]) -> dict[str, Any]:
        d.pop("secret", None)
        d["badge"] = "Sponsored" if d.get("is_sponsored") else None
        return d

    def create_sponsored(self, **fields: Any) -> dict[str, Any]:
        cols = ("name", "host", "port", "secret", "secret_masked", "sponsor_id",
                "description", "starts_at", "ends_at", "priority", "is_sponsored")
        values = [fields[c] for c in cols]
        cur = self.conn.execute(
            f"INSERT INTO sponsored_proxies({','.join(cols)}, enabled, created_at) "
            f"VALUES({','.join('?' * len(cols))},1,?)",
            [*values, utcnow()],
        )
        self.conn.commit()
        return self.get_sponsored(cur.lastrowid)

    def get_sponsored(self, item_id: int) -> dict[str, Any]:
        row = self.conn.execute(
            "SELECT * FROM sponsored_proxies WHERE id=?", (item_id,)
        ).fetchone()
        if row is None:
            raise ApiError("NOT_FOUND", "پروکسی اسپانسر یافت نشد")
        return self._public_sponsored(dict(row))

    def get_sponsored_secret(self, item_id: int) -> str:
        """Raw secret for the admin-only shareable link/QR endpoint.

        Never returned by list/get endpoints: those go through
        ``_public_sponsored`` which strips ``secret``. Only the QR route may
        read it, and it is not logged or echoed to the public proxy list.
        """
        row = self.conn.execute(
            "SELECT secret FROM sponsored_proxies WHERE id=?", (item_id,)
        ).fetchone()
        if row is None:
            raise ApiError("NOT_FOUND", "پروکسی اسپانسر یافت نشد")
        return str(row["secret"])

    def update_sponsored(self, item_id: int, **fields: Any) -> dict[str, Any]:
        self.get_sponsored(item_id)
        allowed = {"name", "host", "port", "secret", "secret_masked", "sponsor_id",
                   "description", "starts_at", "ends_at", "priority", "enabled", "is_sponsored"}
        sets, args = [], []
        for k, v in fields.items():
            if k not in allowed:
                raise ApiError("VALIDATION_ERROR", "فیلد نامعتبر است", k)
            sets.append(f"{k}=?")
            args.append(v)
        if sets:
            self.conn.execute(
                f"UPDATE sponsored_proxies SET {','.join(sets)} WHERE id=?", [*args, item_id]
            )
            self.conn.commit()
        return self.get_sponsored(item_id)

    def delete_sponsored(self, item_id: int) -> None:
        self.get_sponsored(item_id)
        self.conn.execute("DELETE FROM sponsored_proxies WHERE id=?", (item_id,))
        self.conn.commit()

    # ---------- stats / logs / settings / budget ----------
    def stats_overview(self) -> dict[str, Any]:
        counts = {}
        for status in ("active", "expired", "blocked"):
            counts[status] = self.conn.execute(
                "SELECT COUNT(*) FROM users WHERE status=? AND deleted_at IS NULL", (status,)
            ).fetchone()[0]
        counts["total"] = self.conn.execute(
            "SELECT COUNT(*) FROM users WHERE deleted_at IS NULL"
        ).fetchone()[0]
        today = utcnow()[:10]
        traffic_today = self.conn.execute(
            "SELECT COALESCE(SUM(bytes_in+bytes_out),0) FROM traffic_usage WHERE recorded_at LIKE ?",
            (today + "%",),
        ).fetchone()[0]
        traffic_month = self.conn.execute(
            "SELECT COALESCE(SUM(bytes_in+bytes_out),0) FROM traffic_usage WHERE recorded_at LIKE ?",
            (utcnow()[:7] + "%",),
        ).fetchone()[0]
        conns = self.conn.execute("SELECT COUNT(*) FROM connection_state").fetchone()[0]
        proxies_up = self.conn.execute(
            "SELECT COUNT(*) FROM proxies WHERE enabled=1"
        ).fetchone()[0]
        return {"users": counts, "traffic_today": traffic_today,
                "traffic_month": traffic_month, "connections_now": conns,
                "proxies_up": proxies_up}

    def traffic_series(self, start: str, end: str, group: str) -> list[dict[str, Any]]:
        if group == "day":
            key, fmt = "substr(recorded_at,1,10)", None
        elif group == "user":
            key, fmt = "user_id", None
        elif group == "proxy":
            key, fmt = "proxy_id", None
        else:
            raise ApiError("VALIDATION_ERROR", "گروه نامعتبر است", "group")
        rows = self.conn.execute(
            f"SELECT {key} AS ts, SUM(bytes_in+bytes_out) AS bytes FROM traffic_usage "
            "WHERE recorded_at>=? AND recorded_at<=? GROUP BY ts ORDER BY ts",
            (start, end),
        ).fetchall()
        return [dict(r) for r in rows]

    def health_servers(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM health_state ORDER BY proxy_id"
        ).fetchall()] if self._table_exists("health_state") else []

    def record_health(self, proxy_id: int, reachable: bool,
                      latency_ms: int | None, checked: str,
                      error: str | None) -> None:
        self.conn.execute(
            "INSERT INTO health_state(proxy_id, reachable, latency_ms, last_check, error) "
            "VALUES(?,?,?,?,?) ON CONFLICT(proxy_id) DO UPDATE SET "
            "reachable=excluded.reachable, latency_ms=excluded.latency_ms, "
            "last_check=excluded.last_check, error=excluded.error",
            (proxy_id, 1 if reachable else 0, latency_ms, checked, error),
        )
        self.conn.commit()

    def _table_exists(self, name: str) -> bool:
        return self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
        ).fetchone() is not None

    def log(self, admin_id: int | None, action: str, target_type: str | None,
            target_id: str | None, ip: str | None, detail: dict[str, Any] | None,
            level: str = "info") -> None:
        import json
        self.conn.execute(
            "INSERT INTO activity_logs(ts, admin_id, action, target_type, target_id, ip, "
            "detail_json, level) VALUES(?,?,?,?,?,?,?,?)",
            (utcnow(), admin_id, action, target_type, str(target_id) if target_id else None,
             ip, json.dumps(detail or {}, ensure_ascii=False), level),
        )
        self.conn.commit()

    def logs(self, level: str | None, start: str, end: str, page: int,
             limit: int) -> dict[str, Any]:
        where, args = ["ts>=?", "ts<=?"], [start, end]
        if level:
            where.append("level=?")
            args.append(level)
        clause = " AND ".join(where)
        total = self.conn.execute(
            f"SELECT COUNT(*) FROM activity_logs WHERE {clause}", args
        ).fetchone()[0]
        rows = self.conn.execute(
            f"SELECT ts, admin_id, action, target_type, target_id, ip, detail_json, level "
            f"FROM activity_logs WHERE {clause} ORDER BY ts DESC LIMIT ? OFFSET ?",
            [*args, limit, (page - 1) * limit],
        ).fetchall()
        return {"items": [dict(r) for r in rows], "total": total}

    def get_setting(self, key: str, default: Any) -> Any:
        import json
        row = self.conn.execute("SELECT value_json FROM settings WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def set_setting(self, key: str, value: Any) -> None:
        import json
        self.conn.execute(
            "INSERT INTO settings(key, value_json, updated_at) VALUES(?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at",
            (key, json.dumps(value, ensure_ascii=False), utcnow()),
        )
        self.conn.commit()

    def budget(self) -> dict[str, Any]:
        row = self.conn.execute("SELECT * FROM budget_state WHERE id=1").fetchone()
        return dict(row) if row else {"spent_usd": 0, "egress_gb": 0,
                                      "heartbeat_enabled": 1, "threshold_usd": 0.90}

    def set_budget(self, spent_usd: float, egress_gb: float, heartbeat_enabled: int) -> None:
        self.conn.execute(
            "UPDATE budget_state SET spent_usd=?, egress_gb=?, heartbeat_enabled=?, updated_at=? WHERE id=1",
            (spent_usd, egress_gb, heartbeat_enabled, utcnow()),
        )
        self.conn.commit()

    def rebuild_user_cache(self) -> int:
        rows = self.conn.execute(
            "SELECT user_id, SUM(bytes_in+bytes_out) AS total FROM traffic_usage GROUP BY user_id"
        ).fetchall()
        for row in rows:
            self.conn.execute(
                "UPDATE users SET traffic_used_bytes=? WHERE id=?", (row["total"], row["user_id"])
            )
        self.conn.commit()
        return len(rows)
