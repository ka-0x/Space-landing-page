CREATE TABLE IF NOT EXISTS visitors (
  id TEXT PRIMARY KEY,
  full_name TEXT NOT NULL,
  phone TEXT NOT NULL,
  email TEXT,
  age_group TEXT,
  visit_purpose TEXT,
  media_release INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_visitors_phone ON visitors(phone);
CREATE INDEX IF NOT EXISTS idx_visitors_name ON visitors(full_name);

CREATE TABLE IF NOT EXISTS visitor_pins (
  visitor_id TEXT PRIMARY KEY,
  salt TEXT NOT NULL,
  pin_hash TEXT NOT NULL,
  iterations INTEGER NOT NULL,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,
  updated_at TEXT NOT NULL,
  FOREIGN KEY(visitor_id) REFERENCES visitors(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS visitor_credentials (
  id TEXT PRIMARY KEY,
  visitor_id TEXT NOT NULL,
  public_key TEXT NOT NULL,
  counter INTEGER NOT NULL DEFAULT 0,
  transports TEXT,
  device_type TEXT,
  backed_up INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  revoked_at TEXT,
  FOREIGN KEY(visitor_id) REFERENCES visitors(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS visits (
  id TEXT PRIMARY KEY,
  visitor_id TEXT NOT NULL,
  check_in_at TEXT NOT NULL,
  check_out_at TEXT,
  status TEXT NOT NULL CHECK(status IN ('INSIDE','CHECKED_OUT')),
  source TEXT NOT NULL,
  session_id TEXT,
  idempotency_key TEXT,
  created_by TEXT,
  FOREIGN KEY(visitor_id) REFERENCES visitors(id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_visits_active_visitor
  ON visits(visitor_id) WHERE status='INSIDE';
CREATE UNIQUE INDEX IF NOT EXISTS idx_visits_idempotency
  ON visits(idempotency_key) WHERE idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_visits_check_in ON visits(check_in_at);

CREATE TRIGGER IF NOT EXISTS trg_visits_capacity
BEFORE INSERT ON visits
WHEN NEW.status='INSIDE'
BEGIN
  SELECT CASE
    WHEN (SELECT state FROM checkin_sessions WHERE id=NEW.session_id) != 'OPEN'
      THEN RAISE(ABORT, 'checkin_unavailable')
    WHEN (SELECT COUNT(*) FROM visits WHERE status='INSIDE') >=
         (SELECT capacity FROM checkin_sessions WHERE id=NEW.session_id)
    THEN RAISE(ABORT, 'capacity_full')
  END;
END;

CREATE TABLE IF NOT EXISTS checkin_sessions (
  id TEXT PRIMARY KEY,
  state TEXT NOT NULL CHECK(state IN ('OPEN','PAUSED','CLOSED')),
  capacity INTEGER NOT NULL DEFAULT 100,
  full_message TEXT NOT NULL DEFAULT 'American Corner Mtaani is currently full.',
  paused_message TEXT NOT NULL DEFAULT 'Check-in is temporarily paused.',
  reopen_at TEXT,
  opened_at TEXT NOT NULL,
  closed_at TEXT,
  opened_by TEXT
);

CREATE TABLE IF NOT EXISTS qr_tokens (
  token_hash TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  FOREIGN KEY(session_id) REFERENCES checkin_sessions(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS staff (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  username TEXT NOT NULL UNIQUE,
  password_salt TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  password_iterations INTEGER NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('SECRETARY','COORDINATOR')),
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS staff_sessions (
  token_hash TEXT PRIMARY KEY,
  staff_id TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  FOREIGN KEY(staff_id) REFERENCES staff(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS visitor_sessions (
  token_hash TEXT PRIMARY KEY,
  visitor_id TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  FOREIGN KEY(visitor_id) REFERENCES visitors(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS webauthn_challenges (
  id TEXT PRIMARY KEY,
  challenge TEXT NOT NULL,
  visitor_id TEXT,
  purpose TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  actor_type TEXT NOT NULL,
  actor_id TEXT,
  action TEXT NOT NULL,
  entity_type TEXT,
  entity_id TEXT,
  reason TEXT,
  metadata TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS system_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
