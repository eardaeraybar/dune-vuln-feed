-- Microsoft advisories now come from Microsoft's CSAF feed (csaf source,
-- provider "msrc"), one document per CVE with tracking id "msrc_<CVE>".
-- Rows written by the old CVRF reader used the monthly release id
-- ("2026-Dec"); give them the CSAF id so both readers address the same row.
UPDATE OR IGNORE advisories SET advisory_id = 'msrc_' || cve_id
WHERE source = 'msrc' AND advisory_id NOT LIKE 'msrc\_%' ESCAPE '\';
-- A CVE listed in two monthly releases leaves one duplicate behind.
DELETE FROM advisories WHERE source = 'msrc' AND advisory_id NOT LIKE 'msrc\_%' ESCAPE '\';
