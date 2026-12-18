ALTER TABLE visitor_requests ADD COLUMN idempotency_key TEXT;

CREATE UNIQUE INDEX idx_visitor_requests_idempotency
  ON visitor_requests(visitor_id, idempotency_key);

ALTER TABLE visitor_request_events ADD COLUMN actor_role TEXT
  CHECK (actor_role IS NULL OR actor_role IN ('VISITOR','SECRETARY','COORDINATOR'));

UPDATE visitor_request_events
SET actor_role = CASE
  WHEN actor_type = 'visitor' THEN 'VISITOR'
  ELSE (SELECT role FROM staff WHERE staff.id = visitor_request_events.actor_id)
END;
