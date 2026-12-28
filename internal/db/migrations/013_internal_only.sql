-- Internal (single-organisation) deployment: drop public-site features.
DROP TABLE IF EXISTS ai_summaries;
DROP TABLE IF EXISTS subscription_shares;
DROP TABLE IF EXISTS team_members;
DROP TABLE IF EXISTS teams;
DROP TABLE IF EXISTS api_keys;
ALTER TABLE users DROP COLUMN plan;
