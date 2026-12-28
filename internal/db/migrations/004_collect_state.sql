CREATE TABLE manual_risk (
    cve_id TEXT PRIMARY KEY REFERENCES cves(id),
    reason TEXT NOT NULL,
    created_by INTEGER,
    created_at TEXT NOT NULL
);
CREATE TABLE cve_state (
    cve_id TEXT PRIMARY KEY REFERENCES cves(id),
    kev INTEGER NOT NULL DEFAULT 0,
    poc INTEGER NOT NULL DEFAULT 0,
    exp INTEGER NOT NULL DEFAULT 0,
    cvss REAL,
    patch INTEGER NOT NULL DEFAULT 0,
    epss_jump INTEGER NOT NULL DEFAULT 0,
    epss REAL NOT NULL DEFAULT 0,
    epss_date TEXT NOT NULL DEFAULT '',
    is_high_risk INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE touched_cves (
    run_id INTEGER NOT NULL REFERENCES source_runs(id) ON DELETE CASCADE,
    cve_id TEXT NOT NULL REFERENCES cves(id),
    PRIMARY KEY(run_id,cve_id)
);
