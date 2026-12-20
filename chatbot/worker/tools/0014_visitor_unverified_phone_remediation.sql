-- Remediation helper for migration 0014_visitor_unverified_phone_unique.sql.
--
-- This file is NOT a migration and must not be applied automatically.
-- Run it manually before attempting migration 0014.
--
-- PURPOSE
-- Detect unverified visitor records that share a phone number and report
-- their relationships before the partial unique index is created.
--
-- SAFETY
-- This script performs no DELETE, UPDATE, or MERGE operations.
-- It only reports. All remediation decisions must be made by a human
-- after reviewing the affected records and their historical visits.
--
-- STEP 1: Detect duplicate unverified phone numbers.
SELECT phone,
       COUNT(*) AS unverified_visitor_count,
       GROUP_CONCAT(id) AS visitor_ids
FROM visitors
WHERE phone_verified_at IS NULL
GROUP BY phone
HAVING COUNT(*) > 1
ORDER BY unverified_visitor_count DESC, phone;

-- STEP 2: For each affected visitor, report visit counts and relationships.
SELECT v.id AS visitor_id,
       v.full_name,
       v.phone,
       v.created_at,
       COUNT(vis.id) AS visit_count,
       SUM(CASE WHEN vis.status='INSIDE' THEN 1 ELSE 0 END) AS active_visit_count
FROM visitors v
LEFT JOIN visits vis ON vis.visitor_id = v.id
WHERE v.phone_verified_at IS NULL
  AND v.phone IN (
    SELECT phone FROM visitors
    WHERE phone_verified_at IS NULL
    GROUP BY phone HAVING COUNT(*) > 1
  )
GROUP BY v.id
ORDER BY v.phone, v.created_at;

-- STEP 3: Report audit-log references for affected visitors (if any).
SELECT al.id AS audit_id,
       al.actor_type,
       al.actor_id,
       al.action,
       al.entity_type,
       al.entity_id,
       al.created_at
FROM audit_logs al
WHERE al.entity_type = 'visitor'
  AND al.entity_id IN (
    SELECT id FROM visitors
    WHERE phone_verified_at IS NULL
      AND phone IN (
        SELECT phone FROM visitors
        WHERE phone_verified_at IS NULL
        GROUP BY phone HAVING COUNT(*) > 1
      )
  )
ORDER BY al.created_at;

-- STEP 4: Manual remediation (human decision required).
-- Options (choose ONE per duplicate group, preserving all history):
--   a) Keep the oldest record as canonical; do NOT delete others.
--      Instead, mark non-canonical records as verified with a sentinel
--      value only if business rules permit (NOT recommended).
--   b) Leave duplicates in place and do not apply migration 0014 until
--      the business decides how to handle them.
--   c) Create a separate, explicitly reviewed remediation migration that
--      reassigns visits to a chosen canonical visitor ID inside a
--      transaction, then deletes the now-empty duplicate visitor rows,
--      with full audit logging. This must be reviewed before use.
--
-- DO NOT run DELETE or UPDATE statements from this file.
--
-- STEP 5: After manual remediation, verify no duplicates remain:
-- SELECT phone, COUNT(*) FROM visitors
-- WHERE phone_verified_at IS NULL
-- GROUP BY phone HAVING COUNT(*) > 1;
-- Expected: zero rows.
--
-- Then apply migration 0014 normally.
EOF
echo done