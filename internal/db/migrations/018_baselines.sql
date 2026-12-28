-- A source's first look at a CVE is a baseline, not news: a CVE.org backfill
-- that finds CISA's years-old "exploitation: active" decision, or an exploit
-- archive matching a CVE that only just entered the database, must not raise
-- "exploited in the wild" / "PoC published" notifications.
CREATE TABLE baselines (
    run_id INTEGER NOT NULL REFERENCES source_runs(id),
    cve_id TEXT NOT NULL REFERENCES cves(id),
    source TEXT NOT NULL,
    PRIMARY KEY(run_id, cve_id, source)
);

-- The source run that created the CVE row (0: before this migration). Exploit
-- sources compare it with their last full scan to tell an old exploit they
-- could not match before from a newly published one.
ALTER TABLE cves ADD COLUMN first_run INTEGER NOT NULL DEFAULT 0;
CREATE TRIGGER cves_first_run AFTER INSERT ON cves BEGIN
    UPDATE cves SET first_run=(SELECT COALESCE(MAX(id),0) FROM source_runs) WHERE id=NEW.id;
END;
