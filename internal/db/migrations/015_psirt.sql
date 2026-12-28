-- Vendor PSIRT feeds (psirt source): the vendor's own exploitation statement
-- and the per-item detail document (PAN CVE JSON, Fortinet CSAF) that the
-- source reads to find CVE ids and exploitation status.
ALTER TABLE news_items ADD COLUMN exploited TEXT NOT NULL DEFAULT '';
ALTER TABLE news_items ADD COLUMN detail_url TEXT NOT NULL DEFAULT '';
