-- Real reachability results recorded by proxy health checks and the worker.
CREATE TABLE IF NOT EXISTS health_state (
    proxy_id INTEGER PRIMARY KEY,
    reachable INTEGER NOT NULL DEFAULT 0,
    latency_ms INTEGER,
    last_check TEXT,
    error TEXT
);
