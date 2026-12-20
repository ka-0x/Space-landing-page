-- Prevent duplicate unverified visitor phone numbers.
--
-- PRE-MIGRATION VALIDATION
-- Run this query before applying the migration:
--
--   SELECT phone, COUNT(*) AS visitor_count, GROUP_CONCAT(id) AS visitor_ids
--   FROM visitors
--   WHERE phone_verified_at IS NULL
--   GROUP BY phone
--   HAVING COUNT(*) > 1;
--
-- If it returns rows, duplicate unverified phone records exist.
-- Do not apply this migration until the duplicates are resolved.
-- Automatic remediation is intentionally not performed because merging
-- duplicate visitor records could reassign or lose historical visit data.
-- Resolve duplicates manually by reviewing each visitor and their visits,
-- preserving all visit records and visitor information.
--
-- Verified visitors are not affected by this index.

CREATE UNIQUE INDEX IF NOT EXISTS idx_visitors_unverified_phone
  ON visitors (phone)
  WHERE phone_verified_at IS NULL;

-- ROLLBACK
-- SQLite versions without DROP INDEX support require recreating the table.
-- To roll back, run:
--   DROP INDEX IF EXISTS idx_visitors_unverified_phone;
