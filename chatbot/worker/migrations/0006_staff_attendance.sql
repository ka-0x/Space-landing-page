CREATE TABLE staff_attendance (
  id TEXT PRIMARY KEY,
  staff_id TEXT NOT NULL
    REFERENCES staff(id) ON DELETE RESTRICT,
  clock_in_at TEXT NOT NULL
    CHECK (
      length(clock_in_at) = 24
      AND strftime('%Y-%m-%dT%H:%M:%fZ', clock_in_at) = clock_in_at
    ),
  attendance_date TEXT NOT NULL
    CHECK (
      length(attendance_date) = 10
      AND strftime('%Y-%m-%d', attendance_date) = attendance_date
    ),
  clock_out_at TEXT
    CHECK (
      clock_out_at IS NULL
      OR (
        length(clock_out_at) = 24
        AND strftime('%Y-%m-%dT%H:%M:%fZ', clock_out_at) = clock_out_at
      )
    ),
  state_version INTEGER NOT NULL DEFAULT 0
    CHECK (typeof(state_version) = 'integer' AND state_version >= 0),
  created_at TEXT NOT NULL
    CHECK (length(created_at) = 24 AND strftime('%Y-%m-%dT%H:%M:%fZ', created_at) = created_at),
  updated_at TEXT NOT NULL
    CHECK (length(updated_at) = 24 AND strftime('%Y-%m-%dT%H:%M:%fZ', updated_at) = updated_at),
  last_correction_id TEXT UNIQUE,
  last_correction_reason TEXT,
  last_corrected_by TEXT
    REFERENCES staff(id) ON DELETE RESTRICT,
  last_corrected_at TEXT
    CHECK (
      last_corrected_at IS NULL
      OR (
        length(last_corrected_at) = 24
        AND strftime('%Y-%m-%dT%H:%M:%fZ', last_corrected_at) = last_corrected_at
      )
    ),
  CHECK (clock_out_at IS NULL OR clock_out_at >= clock_in_at),
  CHECK (
    (last_correction_id IS NULL
      AND last_correction_reason IS NULL
      AND last_corrected_by IS NULL
      AND last_corrected_at IS NULL)
    OR
    (last_correction_id IS NOT NULL
      AND last_correction_reason IS NOT NULL
      AND length(trim(last_correction_reason)) BETWEEN 1 AND 500
      AND last_corrected_by IS NOT NULL
      AND last_corrected_at IS NOT NULL)
  )
);

CREATE TRIGGER staff_attendance_no_replace
BEFORE INSERT ON staff_attendance
WHEN EXISTS (SELECT 1 FROM staff_attendance WHERE id = NEW.id)
  OR (
    NEW.clock_out_at IS NULL
    AND EXISTS (
      SELECT 1 FROM staff_attendance
      WHERE staff_id = NEW.staff_id AND clock_out_at IS NULL
    )
  )
BEGIN
  SELECT RAISE(ABORT, 'attendance_record_conflict');
END;

CREATE TRIGGER staff_attendance_open_no_delete
BEFORE DELETE ON staff_attendance
WHEN OLD.clock_out_at IS NULL
BEGIN
  SELECT RAISE(ABORT, 'open_attendance_record_immutable');
END;

CREATE TRIGGER staff_attendance_state_version_guard
BEFORE UPDATE OF clock_in_at, attendance_date, clock_out_at ON staff_attendance
WHEN (
  NEW.clock_in_at IS NOT OLD.clock_in_at
  OR NEW.attendance_date IS NOT OLD.attendance_date
  OR NEW.clock_out_at IS NOT OLD.clock_out_at
)
AND NEW.state_version <> OLD.state_version + 1
BEGIN
  SELECT RAISE(ABORT, 'attendance_state_version_invalid');
END;

CREATE UNIQUE INDEX uq_staff_attendance_one_open
  ON staff_attendance(staff_id)
  WHERE clock_out_at IS NULL;

CREATE INDEX idx_staff_attendance_date_staff
  ON staff_attendance(attendance_date, staff_id, clock_in_at);

CREATE INDEX idx_staff_attendance_staff_date
  ON staff_attendance(staff_id, attendance_date, clock_in_at);

CREATE INDEX idx_staff_attendance_open_review
  ON staff_attendance(attendance_date, clock_in_at)
  WHERE clock_out_at IS NULL;

CREATE TABLE staff_attendance_corrections (
  id TEXT PRIMARY KEY,
  attendance_id TEXT NOT NULL
    REFERENCES staff_attendance(id) ON DELETE RESTRICT,
  staff_id TEXT NOT NULL
    REFERENCES staff(id) ON DELETE RESTRICT,
  original_clock_in_at TEXT NOT NULL
    CHECK (
      length(original_clock_in_at) = 24
      AND strftime('%Y-%m-%dT%H:%M:%fZ', original_clock_in_at) = original_clock_in_at
    ),
  original_attendance_date TEXT NOT NULL
    CHECK (
      length(original_attendance_date) = 10
      AND strftime('%Y-%m-%d', original_attendance_date) = original_attendance_date
    ),
  original_clock_out_at TEXT
    CHECK (
      original_clock_out_at IS NULL
      OR (
        length(original_clock_out_at) = 24
        AND strftime('%Y-%m-%dT%H:%M:%fZ', original_clock_out_at) = original_clock_out_at
      )
    ),
  corrected_clock_in_at TEXT NOT NULL
    CHECK (
      length(corrected_clock_in_at) = 24
      AND strftime('%Y-%m-%dT%H:%M:%fZ', corrected_clock_in_at) = corrected_clock_in_at
    ),
  corrected_attendance_date TEXT NOT NULL
    CHECK (
      length(corrected_attendance_date) = 10
      AND strftime('%Y-%m-%d', corrected_attendance_date) = corrected_attendance_date
    ),
  corrected_clock_out_at TEXT
    CHECK (
      corrected_clock_out_at IS NULL
      OR (
        length(corrected_clock_out_at) = 24
        AND strftime('%Y-%m-%dT%H:%M:%fZ', corrected_clock_out_at) = corrected_clock_out_at
      )
    ),
  reason TEXT NOT NULL
    CHECK (length(trim(reason)) BETWEEN 1 AND 500),
  corrected_by_staff_id TEXT NOT NULL
    REFERENCES staff(id) ON DELETE RESTRICT,
  corrected_at TEXT NOT NULL
    CHECK (length(corrected_at) = 24 AND strftime('%Y-%m-%dT%H:%M:%fZ', corrected_at) = corrected_at),
  CHECK (original_clock_out_at IS NULL OR original_clock_out_at >= original_clock_in_at),
  CHECK (corrected_clock_out_at IS NULL OR corrected_clock_out_at >= corrected_clock_in_at)
);

CREATE INDEX idx_staff_attendance_corrections_record_time
  ON staff_attendance_corrections(attendance_id, corrected_at DESC, id);

CREATE TABLE staff_attendance_weekly_schedule (
  weekday INTEGER PRIMARY KEY CHECK (weekday BETWEEN 1 AND 7),
  opens_at TEXT,
  closes_at TEXT,
  CHECK (
    (opens_at IS NULL AND closes_at IS NULL)
    OR
    (
      opens_at IS NOT NULL
      AND closes_at IS NOT NULL
      AND opens_at GLOB '[0-2][0-9]:[0-5][0-9]'
      AND closes_at GLOB '[0-2][0-9]:[0-5][0-9]'
      AND substr(opens_at, 1, 2) <= '23'
      AND substr(closes_at, 1, 2) <= '23'
      AND opens_at < closes_at
    )
  )
);

INSERT INTO staff_attendance_weekly_schedule (weekday, opens_at, closes_at)
VALUES
  (1, '08:00', '16:00'),
  (2, '08:00', '16:00'),
  (3, '08:00', '16:00'),
  (4, '08:00', '16:00'),
  (5, '08:00', '16:00'),
  (6, '09:00', '13:00'),
  (7, NULL, NULL);

CREATE TABLE staff_attendance_holiday_calendars (
  calendar_year INTEGER PRIMARY KEY CHECK (calendar_year BETWEEN 1000 AND 9999),
  source_note TEXT NOT NULL CHECK (length(trim(source_note)) > 0),
  approved_at TEXT NOT NULL
    CHECK (length(approved_at) = 24 AND strftime('%Y-%m-%dT%H:%M:%fZ', approved_at) = approved_at),
  loaded_at TEXT NOT NULL
    CHECK (length(loaded_at) = 24 AND strftime('%Y-%m-%dT%H:%M:%fZ', loaded_at) = loaded_at)
);

CREATE TABLE staff_attendance_holidays (
  holiday_date TEXT PRIMARY KEY,
  calendar_year INTEGER NOT NULL
    REFERENCES staff_attendance_holiday_calendars(calendar_year) ON DELETE RESTRICT,
  holiday_name TEXT NOT NULL CHECK (length(trim(holiday_name)) > 0),
  CHECK (
    length(holiday_date) = 10
    AND strftime('%Y-%m-%d', holiday_date) = holiday_date
    AND CAST(substr(holiday_date, 1, 4) AS INTEGER) = calendar_year
  )
);

CREATE TABLE staff_attendance_schedule_overrides (
  local_date TEXT PRIMARY KEY,
  override_type TEXT NOT NULL
    CHECK (override_type IN ('CLOSED', 'OPEN_HOURS')),
  opens_at TEXT,
  closes_at TEXT,
  reason TEXT NOT NULL CHECK (length(trim(reason)) BETWEEN 1 AND 500),
  created_at TEXT NOT NULL
    CHECK (length(created_at) = 24 AND strftime('%Y-%m-%dT%H:%M:%fZ', created_at) = created_at),
  updated_at TEXT NOT NULL
    CHECK (length(updated_at) = 24 AND strftime('%Y-%m-%dT%H:%M:%fZ', updated_at) = updated_at),
  CHECK (
    length(local_date) = 10
    AND strftime('%Y-%m-%d', local_date) = local_date
  ),
  CHECK (
    (override_type = 'CLOSED' AND opens_at IS NULL AND closes_at IS NULL)
    OR
    (override_type = 'OPEN_HOURS'
      AND opens_at IS NOT NULL
      AND closes_at IS NOT NULL
      AND opens_at GLOB '[0-2][0-9]:[0-5][0-9]'
      AND closes_at GLOB '[0-2][0-9]:[0-5][0-9]'
      AND substr(opens_at, 1, 2) <= '23'
      AND substr(closes_at, 1, 2) <= '23'
      AND opens_at < closes_at)
  )
);

CREATE TRIGGER staff_attendance_owner_immutable
BEFORE UPDATE OF staff_id ON staff_attendance
WHEN NEW.staff_id IS NOT OLD.staff_id
BEGIN
  SELECT RAISE(ABORT, 'attendance_owner_immutable');
END;

CREATE TRIGGER staff_attendance_correction_required
BEFORE UPDATE OF clock_in_at, attendance_date, clock_out_at ON staff_attendance
WHEN (
  NEW.clock_in_at IS NOT OLD.clock_in_at
  OR NEW.attendance_date IS NOT OLD.attendance_date
  OR (
    NEW.clock_out_at IS NOT OLD.clock_out_at
    AND NOT (OLD.clock_out_at IS NULL AND NEW.clock_out_at IS NOT NULL)
  )
)
AND NEW.last_correction_id IS OLD.last_correction_id
BEGIN
  SELECT RAISE(ABORT, 'attendance_correction_required');
END;

CREATE TRIGGER staff_attendance_correction_metadata_guard
BEFORE UPDATE OF
  last_correction_id,
  last_correction_reason,
  last_corrected_by,
  last_corrected_at
ON staff_attendance
WHEN (
  NEW.last_correction_id IS NOT OLD.last_correction_id
  OR NEW.last_correction_reason IS NOT OLD.last_correction_reason
  OR NEW.last_corrected_by IS NOT OLD.last_corrected_by
  OR NEW.last_corrected_at IS NOT OLD.last_corrected_at
)
AND (
  NEW.last_correction_id IS OLD.last_correction_id
  OR NEW.last_correction_id IS NULL
  OR NEW.last_correction_reason IS NULL
  OR length(trim(NEW.last_correction_reason)) NOT BETWEEN 1 AND 500
  OR NEW.last_corrected_by IS NULL
  OR NEW.last_corrected_at IS NULL
  OR NEW.state_version <> OLD.state_version + 1
  OR NEW.last_corrected_by = OLD.staff_id
  OR (
    NEW.clock_in_at IS OLD.clock_in_at
    AND NEW.attendance_date IS OLD.attendance_date
    AND NEW.clock_out_at IS OLD.clock_out_at
  )
  OR NOT EXISTS (
    SELECT 1
    FROM staff AS coordinator
    WHERE coordinator.id = NEW.last_corrected_by
      AND coordinator.role = 'COORDINATOR'
      AND coordinator.active = 1
  )
)
BEGIN
  SELECT RAISE(ABORT, 'attendance_correction_metadata_invalid');
END;

CREATE TRIGGER staff_attendance_record_correction
AFTER UPDATE OF last_correction_id ON staff_attendance
WHEN NEW.last_correction_id IS NOT OLD.last_correction_id
BEGIN
  INSERT INTO staff_attendance_corrections (
    id,
    attendance_id,
    staff_id,
    original_clock_in_at,
    original_attendance_date,
    original_clock_out_at,
    corrected_clock_in_at,
    corrected_attendance_date,
    corrected_clock_out_at,
    reason,
    corrected_by_staff_id,
    corrected_at
  ) VALUES (
    NEW.last_correction_id,
    OLD.id,
    OLD.staff_id,
    OLD.clock_in_at,
    OLD.attendance_date,
    OLD.clock_out_at,
    NEW.clock_in_at,
    NEW.attendance_date,
    NEW.clock_out_at,
    NEW.last_correction_reason,
    NEW.last_corrected_by,
    NEW.last_corrected_at
  );

  INSERT INTO audit_logs (
    id,
    actor_type,
    actor_id,
    action,
    entity_type,
    entity_id,
    reason,
    metadata,
    created_at
  ) VALUES (
    NEW.last_correction_id,
    'staff',
    NEW.last_corrected_by,
    'attendance.corrected',
    'staff_attendance',
    NEW.id,
    NEW.last_correction_reason,
    json_object(
      'correction_id', NEW.last_correction_id,
      'original', json_object(
        'clock_in_at', OLD.clock_in_at,
        'attendance_date', OLD.attendance_date,
        'clock_out_at', OLD.clock_out_at
      ),
      'corrected', json_object(
        'clock_in_at', NEW.clock_in_at,
        'attendance_date', NEW.attendance_date,
        'clock_out_at', NEW.clock_out_at
      )
    ),
    NEW.last_corrected_at
  );
END;

CREATE TRIGGER staff_attendance_corrections_no_update
BEFORE UPDATE ON staff_attendance_corrections
BEGIN
  SELECT RAISE(ABORT, 'attendance_correction_immutable');
END;

CREATE TRIGGER staff_attendance_corrections_no_delete
BEFORE DELETE ON staff_attendance_corrections
BEGIN
  SELECT RAISE(ABORT, 'attendance_correction_immutable');
END;

CREATE TRIGGER staff_attendance_corrections_no_replace
BEFORE INSERT ON staff_attendance_corrections
WHEN EXISTS (SELECT 1 FROM staff_attendance_corrections WHERE id = NEW.id)
BEGIN
  SELECT RAISE(ABORT, 'attendance_correction_immutable');
END;
