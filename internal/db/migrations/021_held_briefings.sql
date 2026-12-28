-- Matches held until a CVE gets a CVSS score: the alert has a minimum CVSS,
-- everything else matched, and the CVE had no score yet when the event came.
CREATE TABLE held_matches (
    subscription_id INTEGER NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
    event_id INTEGER NOT NULL REFERENCES events(id),
    cve_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(subscription_id, event_id)
);
CREATE INDEX idx_held_matches_cve ON held_matches(cve_id);

-- Daily briefings (frequency 'briefing'): one row per alert and Istanbul day.
CREATE TABLE briefings (
    id INTEGER PRIMARY KEY,
    subscription_id INTEGER NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
    day TEXT NOT NULL,
    status TEXT NOT NULL,            -- pending | sent | failed
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT,
    last_error TEXT,
    cve_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    sent_at TEXT,
    UNIQUE(subscription_id, day)
);
