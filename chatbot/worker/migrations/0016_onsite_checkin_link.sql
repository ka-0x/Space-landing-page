-- Migration 0016: on-site device check-in links
-- Adds a token kind to QR/check-in tokens so the system can distinguish
-- QR self-service tokens from on-site device links.
-- Existing tokens default to 'qr'. No existing data is rewritten or deleted.

ALTER TABLE qr_tokens ADD COLUMN token_kind TEXT NOT NULL DEFAULT 'qr'
  CHECK (token_kind IN ('qr', 'onsite'));

CREATE INDEX IF NOT EXISTS idx_qr_tokens_session_kind
  ON qr_tokens (session_id, token_kind);