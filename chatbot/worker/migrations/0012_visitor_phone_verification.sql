ALTER TABLE visitors ADD COLUMN phone_verified_at TEXT;
ALTER TABLE visitors ADD COLUMN phone_verified_by TEXT;
ALTER TABLE visitors ADD COLUMN auth_setup_required INTEGER NOT NULL DEFAULT 1
  CHECK (auth_setup_required IN (0, 1));

DROP INDEX IF EXISTS idx_visitors_phone;

CREATE UNIQUE INDEX IF NOT EXISTS idx_visitors_verified_phone
  ON visitors(phone)
  WHERE phone_verified_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_visitors_phone_verification
  ON visitors(phone_verified_at, created_at);

CREATE TABLE IF NOT EXISTS visitor_pin_setup_tokens (
  token_hash TEXT PRIMARY KEY,
  visitor_id TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  FOREIGN KEY(visitor_id) REFERENCES visitors(id) ON DELETE CASCADE,
  FOREIGN KEY(created_by) REFERENCES staff(id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_visitor_pin_setup_tokens_visitor
  ON visitor_pin_setup_tokens(visitor_id, consumed_at, expires_at);
