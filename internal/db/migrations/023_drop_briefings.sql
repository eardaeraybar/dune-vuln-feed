-- The daily briefing frequency was removed (2026-12-21). Any alert still set
-- to it becomes a daily digest; its briefing history goes away.
UPDATE subscriptions SET frequency='daily' WHERE frequency='briefing';
DROP TABLE briefings;
