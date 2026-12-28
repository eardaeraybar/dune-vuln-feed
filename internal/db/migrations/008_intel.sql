-- Phase 3: signals (exploited-in-the-wild, SSVC, Nuclei, EUVD id …),
-- advisories (vendor / CERT / CSAF documents) and affected packages (OSV).
CREATE TABLE signals (
    cve_id TEXT NOT NULL REFERENCES cves(id),
    source TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL DEFAULT '',
    first_seen TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY(cve_id, source, kind)
);
CREATE INDEX idx_signals_kind ON signals(kind, cve_id);
CREATE TABLE advisories (
    source TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    cve_id TEXT NOT NULL REFERENCES cves(id),
    url TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    published TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT '',
    first_seen TEXT NOT NULL,
    PRIMARY KEY(source, advisory_id, cve_id)
);
CREATE INDEX idx_advisories_cve ON advisories(cve_id);
CREATE TABLE affected (
    cve_id TEXT NOT NULL REFERENCES cves(id),
    source TEXT NOT NULL,
    ecosystem TEXT NOT NULL,
    package TEXT NOT NULL,
    introduced TEXT NOT NULL DEFAULT '',
    fixed TEXT NOT NULL DEFAULT '',
    record_id TEXT NOT NULL DEFAULT '',
    PRIMARY KEY(cve_id, source, ecosystem, package, introduced, fixed)
);
CREATE INDEX idx_affected_pkg ON affected(ecosystem, package);
CREATE INDEX idx_exploits_cve ON exploits(cve_id);
-- Feed items that mention no CVE yet (Full Disclosure etc.): early warnings.
CREATE TABLE news_items (
    source TEXT NOT NULL,
    item_id TEXT NOT NULL,
    url TEXT NOT NULL,
    title TEXT NOT NULL,
    published TEXT NOT NULL DEFAULT '',
    cve_ids TEXT NOT NULL DEFAULT '[]',
    first_seen TEXT NOT NULL,
    PRIMARY KEY(source, item_id)
);
CREATE INDEX idx_news_items_seen ON news_items(first_seen);
-- NVD change history (cvehistory API 2.0).
CREATE TABLE cve_history (
    change_id TEXT PRIMARY KEY,
    cve_id TEXT NOT NULL REFERENCES cves(id),
    event_name TEXT NOT NULL,
    source_identifier TEXT NOT NULL DEFAULT '',
    created TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX idx_cve_history_cve ON cve_history(cve_id, created);
