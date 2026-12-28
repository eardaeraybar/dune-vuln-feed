-- Phase 4: composite score (SPEC §14) and discovery indexes.
-- scores is derived data, refreshed by collect for touched CVEs and by
-- `dune rescore` for all of them.
CREATE TABLE scores (
    cve_id TEXT PRIMARY KEY REFERENCES cves(id),
    score INTEGER NOT NULL,
    components TEXT NOT NULL DEFAULT '[]',
    epss REAL,
    activity TEXT NOT NULL DEFAULT '',     -- newest of published, KEV date added, event time
    kev_added TEXT NOT NULL DEFAULT '',
    itw_seen TEXT NOT NULL DEFAULT '',     -- newest exploited_in_wild event
    exploit_seen TEXT NOT NULL DEFAULT '', -- newest poc_published / exp_published event
    epss_crossed TEXT NOT NULL DEFAULT '', -- date EPSS last rose to >= 0.10 (and stayed)
    updated_at TEXT NOT NULL
);
CREATE INDEX idx_scores_score ON scores(score);
CREATE INDEX idx_scores_activity ON scores(activity);
CREATE INDEX idx_scores_kev_added ON scores(kev_added);
CREATE INDEX idx_scores_itw_seen ON scores(itw_seen);
CREATE INDEX idx_scores_exploit_seen ON scores(exploit_seen);
CREATE INDEX idx_scores_epss_crossed ON scores(epss_crossed);

-- Normalised vendor / product / CWE lookup (kind = vendor | product | cwe).
CREATE TABLE cve_index (
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    cve_id TEXT NOT NULL REFERENCES cves(id),
    PRIMARY KEY(kind, value, cve_id)
) WITHOUT ROWID;
CREATE INDEX idx_cve_index_cve ON cve_index(cve_id, kind, value);
INSERT OR IGNORE INTO cve_index(kind, value, cve_id)
    SELECT 'vendor', lower(replace(trim(j.value), ' ', '_')), c.id FROM cves c, json_each(c.vendors) j WHERE trim(j.value) <> '';
INSERT OR IGNORE INTO cve_index(kind, value, cve_id)
    SELECT 'product', lower(replace(trim(j.value), ' ', '_')), c.id FROM cves c, json_each(c.products) j WHERE trim(j.value) <> '';
INSERT OR IGNORE INTO cve_index(kind, value, cve_id)
    SELECT 'cwe', upper(trim(j.value)), c.id FROM cves c, json_each(c.cwe) j WHERE trim(j.value) LIKE 'CWE-%';
INSERT OR IGNORE INTO cve_index(kind, value, cve_id)
    SELECT 'vendor', lower(replace(trim(vendor_project), ' ', '_')), cve_id FROM kev WHERE trim(COALESCE(vendor_project, '')) <> '';
INSERT OR IGNORE INTO cve_index(kind, value, cve_id)
    SELECT 'product', lower(replace(trim(product), ' ', '_')), cve_id FROM kev WHERE trim(COALESCE(product, '')) <> '';

CREATE INDEX idx_cves_published ON cves(published);
CREATE INDEX idx_events_cve ON events(cve_id, created_at);
CREATE INDEX idx_affected_package ON affected(package);
