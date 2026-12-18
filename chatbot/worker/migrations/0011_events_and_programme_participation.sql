CREATE TABLE programme_events (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL CHECK (length(trim(title)) BETWEEN 1 AND 120),
  description TEXT NOT NULL CHECK (length(trim(description)) BETWEEN 1 AND 1000),
  starts_at TEXT NOT NULL,
  ends_at TEXT NOT NULL,
  location TEXT NOT NULL CHECK (length(trim(location)) BETWEEN 1 AND 160),
  status TEXT NOT NULL DEFAULT 'DRAFT'
    CHECK (status IN ('DRAFT','PUBLISHED','CANCELLED')),
  is_synthetic INTEGER NOT NULL DEFAULT 0 CHECK (is_synthetic IN (0,1)),
  created_by TEXT NOT NULL REFERENCES staff(id) ON DELETE RESTRICT,
  updated_by TEXT NOT NULL REFERENCES staff(id) ON DELETE RESTRICT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX idx_programme_events_public
  ON programme_events(status, starts_at);

CREATE TABLE programme_participation (
  id TEXT PRIMARY KEY,
  event_id TEXT NOT NULL REFERENCES programme_events(id) ON DELETE CASCADE,
  visitor_id TEXT NOT NULL REFERENCES visitors(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'REGISTERED'
    CHECK (status IN ('REGISTERED','ATTENDED','CANCELLED')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (event_id, visitor_id)
);

CREATE INDEX idx_programme_participation_event
  ON programme_participation(event_id, status, created_at);
