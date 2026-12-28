ALTER TABLE users ADD COLUMN last_login_at TEXT;
ALTER TABLE sessions ADD COLUMN csrf TEXT NOT NULL DEFAULT '';
ALTER TABLE subscriptions ADD COLUMN name TEXT NOT NULL DEFAULT '';
ALTER TABLE subscriptions ADD COLUMN target TEXT NOT NULL DEFAULT '';
ALTER TABLE subscriptions ADD COLUMN updated_at TEXT;
ALTER TABLE deliveries ADD COLUMN sent_at TEXT;
CREATE INDEX idx_deliveries_due ON deliveries(status, next_attempt_at);
CREATE UNIQUE INDEX idx_subscriptions_feed_token ON subscriptions(feed_token_hash) WHERE feed_token_hash IS NOT NULL;
CREATE TABLE api_keys (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    last_used_at TEXT,
    revoked_at TEXT
);
CREATE INDEX idx_api_keys_user_id ON api_keys(user_id);
CREATE TABLE kv_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
