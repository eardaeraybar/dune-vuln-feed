-- Never read: cve_state was replaced by the collector's in-memory snapshots,
-- feed_token_hash belonged to the private Atom feeds removed in 016.
DROP TABLE cve_state;
DROP INDEX idx_subscriptions_feed_token;
ALTER TABLE subscriptions DROP COLUMN feed_token_hash;
