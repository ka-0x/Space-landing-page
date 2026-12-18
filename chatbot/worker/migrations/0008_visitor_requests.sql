CREATE TABLE visitor_requests (
  id TEXT PRIMARY KEY,
  visitor_id TEXT NOT NULL
    REFERENCES visitors(id) ON DELETE CASCADE,
  request_type TEXT NOT NULL
    CHECK (request_type IN ('GENERAL','PROGRAM','ACCESS','ACCOUNT','OTHER')),
  subject TEXT NOT NULL
    CHECK (length(trim(subject)) BETWEEN 1 AND 120),
  details TEXT NOT NULL
    CHECK (length(trim(details)) BETWEEN 1 AND 1000),
  status TEXT NOT NULL DEFAULT 'OPEN'
    CHECK (status IN ('OPEN','ASSIGNED','IN_PROGRESS','RESOLVED','CLOSED')),
  priority TEXT NOT NULL DEFAULT 'NORMAL'
    CHECK (priority IN ('NORMAL','HIGH')),
  assigned_to TEXT
    REFERENCES staff(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  resolved_at TEXT,
  resolution_note TEXT
);

CREATE INDEX idx_visitor_requests_status_updated
  ON visitor_requests(status, updated_at DESC);
CREATE INDEX idx_visitor_requests_visitor
  ON visitor_requests(visitor_id, created_at DESC);
CREATE INDEX idx_visitor_requests_assigned
  ON visitor_requests(assigned_to, status);

CREATE TABLE visitor_request_events (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL
    REFERENCES visitor_requests(id) ON DELETE CASCADE,
  actor_type TEXT NOT NULL
    CHECK (actor_type IN ('visitor','staff')),
  actor_id TEXT NOT NULL,
  action TEXT NOT NULL
    CHECK (action IN ('submitted','assigned','status_changed','note_added')),
  note TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX idx_visitor_request_events_request
  ON visitor_request_events(request_id, created_at DESC);
