-- Phase 5: AI-generated summaries of high-risk CVEs (public data only).
CREATE TABLE ai_summaries (
    cve_id TEXT PRIMARY KEY REFERENCES cves(id),
    model TEXT NOT NULL,
    summary TEXT NOT NULL,
    what_to_do TEXT NOT NULL DEFAULT '[]',
    who_is_affected TEXT NOT NULL DEFAULT '',
    input_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    checked_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_ai_summaries_checked ON ai_summaries(checked_at);
