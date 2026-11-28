-- 002_traffic_windows.sql — 5-minute windows are already represented by window_start/window_end from 001.
-- This migration adds a partial index for fast window rollups and a budget table for railway cost monitoring.
CREATE INDEX IF NOT EXISTS idx_traffic_window ON traffic_usage(window_start, window_end);

CREATE TABLE IF NOT EXISTS budget_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    spent_usd REAL NOT NULL DEFAULT 0,
    egress_gb REAL NOT NULL DEFAULT 0,
    heartbeat_enabled INTEGER NOT NULL DEFAULT 1,
    threshold_usd REAL NOT NULL DEFAULT 0.90,
    updated_at TEXT NOT NULL
);
INSERT OR IGNORE INTO budget_state (id, spent_usd, egress_gb, heartbeat_enabled, threshold_usd, updated_at)
VALUES (1, 0, 0, 1, 0.90, '1970-01-01T00:00:00Z');
