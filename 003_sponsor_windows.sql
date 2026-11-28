-- 003_sponsor_windows.sql — sponsors and standalone sponsored proxies (separate from subscribed users).
CREATE TABLE IF NOT EXISTS sponsors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    channel_username TEXT,
    channel_url TEXT,
    starts_at TEXT NOT NULL,
    ends_at TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sponsors_enabled_starts ON sponsors(enabled, starts_at);

CREATE TABLE IF NOT EXISTS sponsored_proxies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    secret TEXT NOT NULL,
    secret_masked TEXT NOT NULL,
    sponsor_id INTEGER REFERENCES sponsors(id) ON DELETE SET NULL,
    description TEXT NOT NULL DEFAULT '',
    starts_at TEXT NOT NULL,
    ends_at TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    is_sponsored INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sponsored_enabled_priority ON sponsored_proxies(enabled, priority);
CREATE INDEX IF NOT EXISTS idx_sponsored_sponsor ON sponsored_proxies(sponsor_id);
