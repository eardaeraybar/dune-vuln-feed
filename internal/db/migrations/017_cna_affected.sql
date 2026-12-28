-- Vendors and products as the CNA wrote them in the CVE.org record. They are
-- kept apart from NVD's CPE-derived lists, which NVD often fills days later
-- (or never), so a fresh CVE can still be found and alerted on by vendor.
ALTER TABLE cves ADD COLUMN cna_vendors TEXT NOT NULL DEFAULT '[]';
ALTER TABLE cves ADD COLUMN cna_products TEXT NOT NULL DEFAULT '[]';
-- When the CVE.org record was last read for these (NULL: never).
ALTER TABLE cves ADD COLUMN cna_checked TEXT;
CREATE INDEX idx_cves_cna_unchecked ON cves(published) WHERE cna_checked IS NULL;

-- Separator-free match keys ("palo_alto_networks" and "paloaltonetworks"
-- both become "paloaltonetworks"); later index refreshes keep them current.
INSERT OR IGNORE INTO cve_index(kind,value,cve_id)
SELECT kind||'_key', replace(replace(replace(replace(value,'_',''),'-',''),' ',''),'.',''), cve_id
FROM cve_index WHERE kind IN ('vendor','product');
