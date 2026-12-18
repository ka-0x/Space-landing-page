CREATE TABLE passkey_auth_throttles (
  scope TEXT NOT NULL CHECK(scope IN ('ip','phone')),
  key_hash TEXT NOT NULL,
  attempts INTEGER NOT NULL CHECK(attempts >= 0),
  window_started_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY(scope, key_hash)
);

CREATE INDEX idx_passkey_auth_throttles_updated
  ON passkey_auth_throttles(updated_at);

CREATE TRIGGER limit_passkey_auth_throttle_rows
BEFORE INSERT ON passkey_auth_throttles
WHEN (SELECT COUNT(*) FROM passkey_auth_throttles) >= 50000
  AND NOT EXISTS (
    SELECT 1 FROM passkey_auth_throttles
    WHERE scope=NEW.scope AND key_hash=NEW.key_hash
  )
BEGIN
  SELECT RAISE(ABORT, 'passkey_auth_throttles_capacity');
END;

CREATE INDEX idx_webauthn_challenges_expiry
  ON webauthn_challenges(purpose, expires_at);
