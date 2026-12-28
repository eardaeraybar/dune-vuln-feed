-- No email in this deployment: users sign in with a username and password.
ALTER TABLE users RENAME COLUMN email TO username;
ALTER TABLE users ADD COLUMN password_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN must_change INTEGER NOT NULL DEFAULT 1;
ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN failed_logins INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN locked_until TEXT NOT NULL DEFAULT '';
DROP TABLE IF EXISTS login_tokens;
-- Email alerts are gone; keep those subscriptions as private Atom feeds.
UPDATE subscriptions SET channel='atom', target='' WHERE channel='email';
-- Accounts from the email sign-in era have no password: keep their
-- subscriptions but disable them until an admin resets the password.
UPDATE users SET disabled=1 WHERE password_hash='';
