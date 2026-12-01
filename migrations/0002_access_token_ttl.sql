-- Add configurable user access token lifetime (minutes, default 15).
INSERT OR IGNORE INTO system_config (key, value_json, updated_at) VALUES
    ('access_token_ttl_min', '15', 0);
