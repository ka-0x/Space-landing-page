DROP INDEX IF EXISTS idx_visitor_request_events_request;

ALTER TABLE visitor_request_events RENAME TO visitor_request_events_old;

CREATE TABLE visitor_request_events (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL
    REFERENCES visitor_requests(id) ON DELETE CASCADE,
  actor_type TEXT NOT NULL
    CHECK (actor_type IN ('visitor','staff')),
  actor_id TEXT NOT NULL,
  action TEXT NOT NULL
    CHECK (action IN (
      'submitted',
      'assigned',
      'status_changed',
      'note_added',
      'response_recorded',
      'escalated'
    )),
  note TEXT,
  created_at TEXT NOT NULL
);

INSERT INTO visitor_request_events
  (id, request_id, actor_type, actor_id, action, note, created_at)
SELECT id, request_id, actor_type, actor_id, action, note, created_at
FROM visitor_request_events_old;

DROP TABLE visitor_request_events_old;

CREATE INDEX idx_visitor_request_events_request
  ON visitor_request_events(request_id, created_at DESC);
