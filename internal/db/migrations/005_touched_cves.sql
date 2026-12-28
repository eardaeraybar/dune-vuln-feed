CREATE TABLE IF NOT EXISTS cve_state (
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
CREATE TABLE IF NOT EXISTS touched_cves (
    run_id INTEGER NOT NULL REFERENCES source_runs(id) ON DELETE CASCADE,
    cve_id TEXT NOT NULL REFERENCES cves(id),
    PRIMARY KEY(run_id,cve_id)
);
CREATE TRIGGER touch_cve_update AFTER UPDATE ON cves BEGIN
 INSERT OR IGNORE INTO touched_cves SELECT id,NEW.id FROM source_runs WHERE status='running' AND source='nvd' ORDER BY id DESC LIMIT 1;
END;
CREATE TRIGGER touch_kev_insert AFTER INSERT ON kev BEGIN
 INSERT OR IGNORE INTO touched_cves SELECT id,NEW.cve_id FROM source_runs WHERE status='running' AND source='kev' ORDER BY id DESC LIMIT 1;
END;
CREATE TRIGGER touch_kev_update AFTER UPDATE ON kev BEGIN
 INSERT OR IGNORE INTO touched_cves SELECT id,NEW.cve_id FROM source_runs WHERE status='running' AND source='kev' ORDER BY id DESC LIMIT 1;
END;
CREATE TRIGGER touch_epss_insert AFTER INSERT ON epss BEGIN
 INSERT OR IGNORE INTO touched_cves SELECT id,NEW.cve_id FROM source_runs WHERE status='running' AND source='epss' ORDER BY id DESC LIMIT 1;
END;
CREATE TRIGGER touch_exploit_insert AFTER INSERT ON exploits BEGIN
 INSERT OR IGNORE INTO touched_cves SELECT id,NEW.cve_id FROM source_runs WHERE status='running' AND source IN ('poc','exp') ORDER BY id DESC LIMIT 1;
END;
CREATE TRIGGER touch_manual_insert AFTER INSERT ON manual_risk BEGIN
 INSERT OR IGNORE INTO touched_cves SELECT id,NEW.cve_id FROM source_runs WHERE status='running' ORDER BY id DESC LIMIT 1;
END;
CREATE TRIGGER touch_cve_any_update AFTER UPDATE ON cves BEGIN
 INSERT OR IGNORE INTO touched_cves SELECT id,NEW.id FROM source_runs WHERE status='running' ORDER BY id DESC LIMIT 1;
END;
CREATE TRIGGER touch_exploit_any_insert AFTER INSERT ON exploits BEGIN
 INSERT OR IGNORE INTO touched_cves SELECT id,NEW.cve_id FROM source_runs WHERE status='running' ORDER BY id DESC LIMIT 1;
END;
