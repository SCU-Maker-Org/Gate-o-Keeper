INSERT OR IGNORE INTO system_config (key, value_json, updated_at) VALUES
    ('refresh_token_ttl_days', '7', 0);

-- A reused device starts a fresh login without changing its original creation time.
ALTER TABLE user_devices ADD COLUMN refresh_session_started_at INTEGER;
