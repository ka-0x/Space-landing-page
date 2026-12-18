ALTER TABLE kiosk_devices ADD COLUMN paired_at TEXT;
ALTER TABLE kiosk_devices ADD COLUMN revoked_at TEXT;

CREATE TABLE kiosk_pairing_codes (
  code_hash TEXT PRIMARY KEY,
  kiosk_id TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  revoked_at TEXT,
  FOREIGN KEY(kiosk_id) REFERENCES kiosk_devices(id) ON DELETE CASCADE,
  FOREIGN KEY(created_by) REFERENCES staff(id) ON DELETE RESTRICT
);

CREATE INDEX idx_kiosk_pairing_device
  ON kiosk_pairing_codes(kiosk_id, expires_at);

DROP TRIGGER IF EXISTS trg_visits_capacity;

CREATE TABLE visits_new (
  id TEXT PRIMARY KEY,
  visitor_id TEXT NOT NULL,
  check_in_at TEXT NOT NULL,
  check_out_at TEXT,
  status TEXT NOT NULL CHECK(status IN ('INSIDE','CHECKED_OUT')),
  source TEXT NOT NULL,
  session_id TEXT NOT NULL,
  idempotency_key TEXT,
  created_by TEXT,
  FOREIGN KEY(visitor_id) REFERENCES visitors(id) ON DELETE CASCADE,
  FOREIGN KEY(session_id) REFERENCES checkin_sessions(id) ON DELETE RESTRICT
);

INSERT INTO visits_new
  (id, visitor_id, check_in_at, check_out_at, status, source, session_id, idempotency_key, created_by)
SELECT
  id, visitor_id, check_in_at, check_out_at, status, source, session_id, idempotency_key, created_by
FROM visits;

DROP TABLE visits;
ALTER TABLE visits_new RENAME TO visits;

CREATE UNIQUE INDEX idx_visits_active_visitor
  ON visits(visitor_id) WHERE status='INSIDE';
CREATE UNIQUE INDEX idx_visits_idempotency
  ON visits(idempotency_key) WHERE idempotency_key IS NOT NULL;
CREATE INDEX idx_visits_check_in ON visits(check_in_at);

CREATE UNIQUE INDEX idx_one_open_checkin_session
  ON checkin_sessions(state) WHERE state='OPEN';

CREATE TRIGGER trg_visits_capacity
BEFORE INSERT ON visits
WHEN NEW.status='INSIDE'
BEGIN
  SELECT CASE
    WHEN NOT EXISTS (
      SELECT 1 FROM checkin_sessions
      WHERE id=NEW.session_id AND state='OPEN' AND closed_at IS NULL
    )
    THEN RAISE(ABORT, 'checkin_unavailable')
  END;
  SELECT CASE
    WHEN (SELECT COUNT(*) FROM visits WHERE status='INSIDE') >=
         (SELECT capacity FROM checkin_sessions WHERE id=NEW.session_id)
    THEN RAISE(ABORT, 'capacity_full')
  END;
END;
