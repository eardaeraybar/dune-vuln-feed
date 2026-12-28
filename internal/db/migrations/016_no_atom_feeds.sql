-- Private Atom feeds are removed. Atom subscriptions are paused, not deleted:
-- the owner can switch one to Slack, Teams or a webhook and resume it.
UPDATE subscriptions SET active=0, feed_token_hash=NULL WHERE channel='atom';
UPDATE subscriptions SET feed_token_hash=NULL WHERE feed_token_hash IS NOT NULL;
DELETE FROM deliveries WHERE status='feed';
