CREATE TABLE cves (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    published TEXT,
    last_modified TEXT,
    cvss_score REAL,
    cvss_vector TEXT,
    cvss_version TEXT,
    severity TEXT,
    cwe TEXT NOT NULL DEFAULT '[]',
    vendors TEXT NOT NULL DEFAULT '[]',
    products TEXT NOT NULL DEFAULT '[]',
    "references" TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE kev (
    cve_id TEXT PRIMARY KEY REFERENCES cves(id),
    name TEXT,
    date_added TEXT,
    due_date TEXT,
    vendor_project TEXT,
    product TEXT,
    known_ransomware TEXT,
    notes TEXT
);

CREATE TABLE epss (
    cve_id TEXT NOT NULL REFERENCES cves(id),
    score REAL NOT NULL,
    percentile REAL,
    date TEXT NOT NULL,
    PRIMARY KEY(cve_id, date)
);

CREATE TABLE exploits (
    cve_id TEXT NOT NULL REFERENCES cves(id),
    kind TEXT NOT NULL,
    source TEXT NOT NULL,
    url TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    PRIMARY KEY(cve_id, kind, source, url)
);

CREATE TABLE risk (
    cve_id TEXT PRIMARY KEY REFERENCES cves(id),
    is_high_risk INTEGER NOT NULL,
    reasons TEXT NOT NULL DEFAULT '[]',
    since TEXT NOT NULL
);

CREATE TABLE events (
    id INTEGER PRIMARY KEY,
    cve_id TEXT NOT NULL,
    type TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE source_runs (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL,
    error TEXT,
    records INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL DEFAULT 'user',
    created_at TEXT NOT NULL
);

CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE login_tokens (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE subscriptions (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    filters TEXT NOT NULL DEFAULT '{}',
    channel TEXT NOT NULL,
    frequency TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    feed_token_hash TEXT,
    webhook_secret TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE deliveries (
    id INTEGER PRIMARY KEY,
    subscription_id INTEGER NOT NULL REFERENCES subscriptions(id),
    event_id INTEGER NOT NULL REFERENCES events(id),
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(subscription_id, event_id)
);

CREATE INDEX idx_risk_high_since ON risk(is_high_risk, since);
CREATE INDEX idx_events_created_at ON events(created_at);
CREATE INDEX idx_epss_cve_date ON epss(cve_id, date);
CREATE INDEX idx_sessions_user_id ON sessions(user_id);
CREATE INDEX idx_login_tokens_user_id ON login_tokens(user_id);
CREATE INDEX idx_subscriptions_user_id ON subscriptions(user_id);
CREATE INDEX idx_deliveries_subscription_id ON deliveries(subscription_id);
