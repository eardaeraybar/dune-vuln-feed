-- NVD's CPE names escape punctuation with a backslash; it was stored as part of
-- the name ("vite\+"). In the JSON lists one backslash is written as two.
UPDATE cves SET vendors=(SELECT json_group_array(value) FROM (SELECT DISTINCT value FROM json_each(replace(cves.vendors,'\\','')) ORDER BY value)) WHERE instr(vendors,'\\')>0;
UPDATE cves SET products=(SELECT json_group_array(value) FROM (SELECT DISTINCT value FROM json_each(replace(cves.products,'\\','')) ORDER BY value)) WHERE instr(products,'\\')>0;
UPDATE OR IGNORE cve_index SET value=replace(value,'\','') WHERE instr(value,'\')>0;
DELETE FROM cve_index WHERE instr(value,'\')>0;
