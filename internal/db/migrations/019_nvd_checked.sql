-- When the NVD pending lookup last found nothing for a CVE (NVD has not
-- published it yet). Such CVEs are re-asked only after a pause instead of on
-- every hourly run; the lastModified window picks them up once NVD adds them.
ALTER TABLE cves ADD COLUMN nvd_checked_at TEXT;
CREATE INDEX cves_needs_nvd ON cves(nvd_checked_at) WHERE needs_nvd=1;
