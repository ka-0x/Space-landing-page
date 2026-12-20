-- Self-service checkout credential for first-time visitors.
--
-- A short-lived, high-entropy checkout token is generated after a successful
-- self-service check-in. Only its SHA-256 hash is stored here. The raw token
-- is returned once to the visitor's browser and is never persisted server-side.
--
-- The token is bound to one visit, expires automatically, is single-use
-- (consumed_at) and may be revoked (revoked_at). Checkout succeeds only when
-- the conditional UPDATE below matches, which keeps the database authoritative.

ALTER TABLE visits ADD COLUMN checkout_token_hash TEXT;
ALTER TABLE visits ADD COLUMN checkout_token_expires_at TEXT;
ALTER TABLE visits ADD COLUMN checkout_token_revoked_at TEXT;
ALTER TABLE visits ADD COLUMN checkout_token_consumed_at TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_visits_checkout_token_hash
  ON visits (checkout_token_hash)
  WHERE checkout_token_hash IS NOT NULL;

-- Pre-migration checks:
-- 1. Existing visits receive NULL checkout columns; they remain check-outable
--    by staff or by verified visitors through their existing session.
-- 2. No duplicate non-NULL hashes can exist because the columns are new.
--
-- Rollback considerations:
-- SQLite cannot drop columns in older versions. To roll back, recreate the
-- visits table without these columns and copy data, or leave the nullable
-- columns in place (they are ignored by older code). Do not delete visit rows.
