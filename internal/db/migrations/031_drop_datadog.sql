-- OSV is the only source of malicious packages again.
DELETE FROM malware WHERE substr(id,1,8)='DATADOG-';
DELETE FROM kv_state WHERE substr(key,1,13)='datadog_size_';
DELETE FROM http_cache WHERE url LIKE 'https://raw.githubusercontent.com/DataDog/malicious-software-packages-dataset/%';
