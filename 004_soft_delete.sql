-- 004_soft_delete.sql — soft-delete users while keeping historical records.
-- users.deleted_at already exists in 001; this migration adds an index and a restore-safe view.
CREATE INDEX IF NOT EXISTS idx_users_deleted ON users(deleted_at);
CREATE VIEW IF NOT EXISTS v_active_users AS
    SELECT id, name, secret_masked, traffic_limit_bytes, traffic_used_bytes,
           created_at, expires_at, max_connections, status
    FROM users
    WHERE deleted_at IS NULL;
