-- Metasploit modules seen by earlier scans. Metasploit often adds a CVE
-- reference to an old module (a CVE assigned years later, a missing
-- reference filled in); that is not a new exploit. Only a module whose name
-- was never seen before is "exploit published" news.
CREATE TABLE metasploit_modules (
    fullname TEXT PRIMARY KEY,
    first_seen TEXT NOT NULL
);
