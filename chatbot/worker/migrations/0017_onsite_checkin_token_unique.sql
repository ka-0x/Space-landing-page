-- Migration 0017: at most one active (non-revoked) on-site check-in token per session.
-- A partial unique index on qr_tokens enforces that only one non-revoked
-- token_kind='onsite' row may exist for a given session_id.
-- QR tokens (token_kind='qr') are excluded by the partial-index predicate.
-- Existing rows are preserved; the index is created only when the data already
-- satisfies the constraint.
-- NOTE: SQLite partial indexes cannot use a dynamic current-time expression, so
-- expired-but-not-revoked on-site tokens are NOT excluded here. The application
-- (staffCheckinLink) revokes expired on-site tokens before inserting a
-- replacement so they cannot block new links.

CREATE UNIQUE INDEX IF NOT EXISTS idx_qr_tokens_one_active_onsite_per_session
  ON qr_tokens (session_id)
  WHERE token_kind = 'onsite' AND revoked_at IS NULL;
