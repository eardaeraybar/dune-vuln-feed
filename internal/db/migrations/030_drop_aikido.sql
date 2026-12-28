-- Aikido Intel is no longer a source (its terms allow personal use only, and
-- its lists carry no dates).
DELETE FROM malware WHERE substr(id,1,7)='AIKIDO-';
DELETE FROM kv_state WHERE substr(key,1,12)='aikido_size_';
DELETE FROM http_cache WHERE url LIKE 'https://malware-list.aikido.dev/%';
