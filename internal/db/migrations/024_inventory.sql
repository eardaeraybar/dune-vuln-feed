-- Software inventory per user: products (vendor + name) and language packages
-- (ecosystem + name), imported from SBOMs, lockfiles or CSV. Alerts with the
-- "inventory" filter match CVEs that affect any of them.
CREATE TABLE inventory (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    kind TEXT NOT NULL CHECK (kind IN ('product','package')),
    ecosystem TEXT NOT NULL DEFAULT '',
    vendor TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE (user_id, kind, ecosystem, vendor, name)
);
CREATE INDEX idx_inventory_user ON inventory(user_id, source);
