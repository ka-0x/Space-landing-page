ALTER TABLE staff ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE staff ADD COLUMN locked_until TEXT;
ALTER TABLE staff ADD COLUMN last_activity_at TEXT;

ALTER TABLE staff_sessions ADD COLUMN last_activity_at TEXT;
ALTER TABLE visitor_sessions ADD COLUMN last_activity_at TEXT;
ALTER TABLE visitor_sessions ADD COLUMN kiosk_id TEXT;

CREATE TABLE IF NOT EXISTS kiosk_devices (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  secret_hash TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  created_by TEXT
);

CREATE TABLE IF NOT EXISTS kiosk_sessions (
  token_hash TEXT PRIMARY KEY,
  kiosk_id TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  last_activity_at TEXT NOT NULL,
  revoked_at TEXT,
  FOREIGN KEY(kiosk_id) REFERENCES kiosk_devices(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_staff_locked_until ON staff(locked_until);
CREATE INDEX IF NOT EXISTS idx_visitor_sessions_activity ON visitor_sessions(last_activity_at);
CREATE INDEX IF NOT EXISTS idx_staff_sessions_activity ON staff_sessions(last_activity_at);
