CREATE TABLE visitor_registration_throttles (
  scope TEXT NOT NULL CHECK(scope IN ('ip','phone')),
  key_hash TEXT NOT NULL,
  attempts INTEGER NOT NULL CHECK(attempts >= 0),
  window_started_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY(scope, key_hash)
);

CREATE INDEX idx_visitor_registration_throttles_updated
  ON visitor_registration_throttles(updated_at);

CREATE TRIGGER limit_visitor_registration_throttle_rows
BEFORE INSERT ON visitor_registration_throttles
WHEN (SELECT COUNT(*) FROM visitor_registration_throttles) >= 50000
  AND NOT EXISTS (
    SELECT 1 FROM visitor_registration_throttles
    WHERE scope=NEW.scope AND key_hash=NEW.key_hash
  )
BEGIN
  SELECT RAISE(ABORT, 'visitor_registration_throttles_capacity');
END;
