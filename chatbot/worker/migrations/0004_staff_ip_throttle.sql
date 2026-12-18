CREATE TABLE staff_login_throttles (
  ip_hash TEXT PRIMARY KEY,
  attempts INTEGER NOT NULL CHECK(attempts >= 0),
  window_started_at TEXT NOT NULL,
  locked_until TEXT,
  updated_at TEXT NOT NULL
);

CREATE INDEX idx_staff_login_throttles_updated
  ON staff_login_throttles(updated_at);
