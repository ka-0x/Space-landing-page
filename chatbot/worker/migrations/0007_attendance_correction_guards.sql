CREATE TRIGGER staff_attendance_correction_metadata_insert_guard
BEFORE INSERT ON staff_attendance
WHEN NEW.last_correction_id IS NOT NULL
  OR NEW.last_correction_reason IS NOT NULL
  OR NEW.last_corrected_by IS NOT NULL
  OR NEW.last_corrected_at IS NOT NULL
BEGIN
  SELECT RAISE(ABORT, 'attendance_correction_metadata_insert_forbidden');
END;

CREATE TRIGGER staff_attendance_corrections_insert_guard
BEFORE INSERT ON staff_attendance_corrections
WHEN NOT EXISTS (
  SELECT 1
  FROM staff_attendance AS attendance
  WHERE attendance.id = NEW.attendance_id
    AND attendance.staff_id = NEW.staff_id
    AND attendance.last_correction_id IS NEW.id
    AND attendance.last_correction_reason IS NEW.reason
    AND attendance.last_corrected_by IS NEW.corrected_by_staff_id
    AND attendance.last_corrected_at IS NEW.corrected_at
    AND attendance.clock_in_at IS NEW.corrected_clock_in_at
    AND attendance.attendance_date IS NEW.corrected_attendance_date
    AND attendance.clock_out_at IS NEW.corrected_clock_out_at
)
BEGIN
  SELECT RAISE(ABORT, 'attendance_correction_insert_required');
END;
