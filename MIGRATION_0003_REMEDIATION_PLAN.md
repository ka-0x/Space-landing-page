# Migration 0003 Remediation Plan

## Scope and evidence

This review covers the checked-in migrations `0001`–`0005`, the migration test helper, and migration `0003_kiosk_pairing_and_session_integrity.sql`. No migration was changed. The added tests use only disposable in-memory SQLite databases; no existing database, Cloudflare account, or remote service was accessed.

The checked-in chain is structurally compatible in the isolated SQLite run: migrations `0001` and `0002` establish the schema used by `0003`, and migration `0004` adds staff throttling. Migration `0005` adds passkey throttling and a challenge-expiry index. The test file's complete-sequence case currently covers `0001`–`0004`, not `0005`; that is not evidence of Cloudflare D1 compatibility.

## Verified failure conditions

### 1. Visits without a valid session

- Migration `0001` permits `visits.session_id` to be `NULL` and does not declare a session foreign key ([0001, lines 40–50](chatbot/worker/migrations/0001_visitor_management.sql#L40-L50)).
- Migration `0003` declares `visits_new.session_id TEXT NOT NULL` with a foreign key to `checkin_sessions` ([0003, lines 21–33](chatbot/worker/migrations/0003_kiosk_pairing_and_session_integrity.sql#L21-L33)).
- Its `INSERT ... SELECT` copies `session_id` without conversion or filtering ([0003, lines 35–39](chatbot/worker/migrations/0003_kiosk_pairing_and_session_integrity.sql#L35-L39)). With SQLite foreign-key enforcement enabled, a NULL or dangling session therefore makes the copy fail.
- The new table also adds a visitor foreign key at line 31. An old visit that refers to a nonexistent visitor fails the same copy. Normal writes under `0001` should have prevented this when foreign keys were enforced, but legacy imports, disabled enforcement, or schema drift can leave such rows behind.

**Handling:** Preflight all visits, not just currently active ones. Backfill a missing session or visitor association only when authoritative records establish the exact association (for example, an unambiguous original transaction or audit record). A timestamp coincidence, the visitor's most recent session, or the currently open session is not sufficient evidence. Keep an immutable copy of every original row and document any approved correction. For ambiguous or unresolvable rows, stop the migration until an approved design can preserve them without inventing relationships or discarding fields—for example, a separately retained legacy/archive representation or a target schema that explicitly models unresolved historical links.

### 2. Multiple OPEN sessions, including stale rows

- `0003` creates a unique partial index on `checkin_sessions(state)` for every row whose state is `OPEN` ([0003, lines 50–51](chatbot/worker/migrations/0003_kiosk_pairing_and_session_integrity.sql#L50-L51)). Two or more OPEN rows make index creation fail.
- The index predicate does not test `closed_at`. An OPEN row with a populated `closed_at` still conflicts.
- The new capacity trigger requires `state='OPEN' AND closed_at IS NULL` for new active visits ([0003, lines 53–63](chatbot/worker/migrations/0003_kiosk_pairing_and_session_integrity.sql#L53-L63)); that rule does not clean up or reinterpret existing sessions.

**Handling:** Preflight all sessions where `state='OPEN'`, and review `closed_at`, opening/closing audit events, timestamps, and operational records. Select the legitimate active session only when that evidence supports it. Correct stale session state only with documented evidence and preserve each session row and its history. Do not select the latest `opened_at` automatically or delete sessions to satisfy the index.

### 3. Duplicate rows that violate recreated visit indexes

`0001` creates a partial unique index for active visits per visitor and a unique index for non-NULL idempotency keys ([0001, lines 53–57](chatbot/worker/migrations/0001_visitor_management.sql#L53-L57)). `0003` recreates these indexes after the table swap ([0003, lines 44–48](chatbot/worker/migrations/0003_kiosk_pairing_and_session_integrity.sql#L44-L48)). If the legacy database has duplicate active visits for a visitor or duplicate non-NULL idempotency keys—for example, due to a dropped index, disabled constraints, or drift—the corresponding index creation fails.

**Handling:** Preflight both duplicate classes. Resolve only from reliable check-in/check-out or request records, keeping visit IDs and recorded fields intact. Do not delete duplicate visits. If a business correction requires changing a status or idempotency key, retain the original value and the reason in an approved audit/archive record. If the records cannot be reconciled without losing their meaning, revise the target schema or postpone migration.

## Other data-loss and failure risks

### Schema drift

The replacement table declares a fixed set of columns and copies only those nine named fields ([0003, lines 21–39](chatbot/worker/migrations/0003_kiosk_pairing_and_session_integrity.sql#L21-L39)). An extra visit column is not copied and is lost when the old table is dropped. Indexes and triggers attached to the old table are also not automatically preserved by the table replacement; only the named capacity trigger is explicitly recreated. A custom index, trigger, constraint, view, or other dependent object may be lost, fail to be recreated, or alter migration behavior. `0003` also unconditionally adds two kiosk columns and creates named objects without `IF NOT EXISTS` ([0003, lines 1–17](chatbot/worker/migrations/0003_kiosk_pairing_and_session_integrity.sql#L1-L17)); a database where these objects already exist can fail before the visit rebuild.

**Handling:** Compare the live schema to the expected schema before migration, including `table_info`, foreign keys, indexes, triggers, views, and dependent objects. The added test helper detects added/removed visit columns, indexes, and triggers; it is a useful narrow check, not a complete schema-drift scanner. Reconcile every difference explicitly and adapt the reviewed migration to preserve approved additions. Do not assume the checked-in chain is the complete schema history of an existing database.

### Failure position and rollback

The migration drops the visit-capacity trigger at line 19, creates and fills `visits_new` at lines 21–39, drops the original `visits` table and renames the replacement at lines 41–42, then creates indexes and the OPEN-session index at lines 44–51. Failures during the copy, index creation, or later statements can therefore occur after earlier DDL has run. The SQL file itself has no explicit `BEGIN`/`COMMIT`.

The isolated tests call `0003` inside an explicit SQLite transaction and roll back on error. They verify complete schema and table-row equality after failures, including a failure caused by the recreated unique indexes. That proves the tested SQLite wrapper's rollback behavior only. It does **not** establish whether Cloudflare D1 or the configured migration runner wraps an entire migration atomically, how a failed apply is recorded, or whether the exact sequence is recoverable without a restore.

**Recovery requirement:** Before any approved staging apply, take a consistent, restorable backup/export using the supported D1 procedure and test restoring it to a disposable environment. Preserve the pre-migration schema and all rows. If an apply fails, do not rerun blindly: inspect the migration ledger and actual schema/data first. If the database is partial or uncertain, restore the verified backup or use a reviewed repair procedure that has been tested on a copy. Do not manually drop/rename tables as an ad hoc recovery.

### Preservation scope

`0003` directly rebuilds only `visits` and adds an index to `checkin_sessions`. It does not issue writes or deletes against visitor or audit tables. On a successful SQLite test migration, visit IDs and all nine copied fields, session rows, visitor rows, and audit history were unchanged. This source-level and SQLite result is not proof of preservation under D1 or against uninspected schema drift. Audit rows do not have a declared foreign key in `0001` ([0001, lines 130–139](chatbot/worker/migrations/0001_visitor_management.sql#L130-L139)), so their linkage must be checked as data, not inferred from referential constraints.

## Required pre-migration checks

Run these checks against a consistent, authorized staging copy before designing the final migration. They are examples to adapt to the actual SQL client and schema; they were not run against any existing database here.

1. **Missing session association**

   ```sql
   SELECT v.id, v.session_id
   FROM visits AS v
   LEFT JOIN checkin_sessions AS s ON s.id = v.session_id
   WHERE v.session_id IS NULL OR s.id IS NULL;
   ```

2. **Missing visitor association**

   ```sql
   SELECT v.id, v.visitor_id
   FROM visits AS v
   LEFT JOIN visitors AS p ON p.id = v.visitor_id
   WHERE p.id IS NULL;
   ```

3. **All OPEN session rows, including rows with `closed_at`**

   ```sql
   SELECT id, state, opened_at, closed_at, opened_by
   FROM checkin_sessions
   WHERE state = 'OPEN'
   ORDER BY opened_at, id;
   ```

4. **Rows conflicting with the recreated unique indexes**

   ```sql
   SELECT visitor_id, COUNT(*) AS row_count
   FROM visits
   WHERE status = 'INSIDE'
   GROUP BY visitor_id
   HAVING COUNT(*) > 1;

   SELECT idempotency_key, COUNT(*) AS row_count
   FROM visits
   WHERE idempotency_key IS NOT NULL
   GROUP BY idempotency_key
   HAVING COUNT(*) > 1;
   ```

5. **Schema and integrity:** capture the full schema/object inventory; run foreign-key and uniqueness checks; compare object definitions with the intended schema; record row counts plus stable IDs/checksums for visits, visitors, sessions, and audit logs. Review any extra columns, indexes, triggers, constraints, or dependent objects before proceeding.

6. **Migration rehearsal:** apply the proposed migration chain to a schema-faithful, disposable copy containing representative valid and invalid edge cases. Verify preserved IDs, all original fields, row counts, foreign keys, uniqueness, indexes, triggers, and audit links. Include a forced late failure and verify the backup/restore procedure.

Do not treat an empty result from a query as sufficient approval: the data repair decisions, schema comparison, restore test, and migration-runner transaction semantics also need sign-off.

## Proposed remediation workflow

1. Freeze or otherwise control writes while capturing the approved backup, schema inventory, and preflight results.
2. Build an evidence-backed exception list for every invalid visit, conflicting active visit, duplicate idempotency key, and OPEN session. Preserve original values and IDs in the record of review.
3. Backfill only exact associations proven by authoritative source records. Do not infer missing visitor/session links from temporal proximity alone.
4. For ambiguous records, retain the original row and pause. Obtain an organisational decision on an explicit legacy/archive representation or a revised target constraint that preserves the record without a fabricated relationship.
5. Resolve session-state and uniqueness conflicts using auditable evidence; preserve all historical session and visit records.
6. Reconcile schema drift, then test the revised migration on a restorable copy with a failure injected after the visit-table replacement.
7. Confirm D1 transaction and migration-runner behavior from the approved environment/documentation and test it in an approved staging account before any production decision.

## Tests added and actual results

Updated `chatbot/worker/tests/migration_integrity_test.py` to add or strengthen:

- NULL session, dangling session, and nonexistent visitor failures.
- Multiple OPEN sessions, including an OPEN row with non-NULL `closed_at`.
- Duplicate active-visitor and idempotency-key cases that fail recreated indexes.
- Full schema/data rollback comparisons after migration errors.
- Successful rebuild preservation of every visit field, visitor/session rows, audit history, and existing kiosk fields.
- Test-side detection of extra visit columns, indexes, and triggers.

**Executed:** `python3 -B chatbot/worker/tests/migration_integrity_test.py` — **10 tests passed** using isolated in-memory SQLite. `git diff --check` — **passed**. These are SQLite tests, not D1 tests. They do not test physical Cloudflare D1 rollback, D1 migration-ledger behavior, concurrency, or production/staging data.

## Assumptions and unresolved decisions

- No existing database was inspected, so the presence or count of any orphan, duplicate, stale OPEN session, or schema-drift record is unknown.
- The tests model foreign-key enforcement with SQLite and deliberately disable it only to create a disposable orphan fixture.
- The exact Cloudflare D1 transaction semantics for a failed migration, migration-runner retry behavior, and recovery guarantees remain unverified.
- Organisation owners must decide how to retain genuinely ambiguous historical visits and who can approve any correction to visitor/session links, visit status, or idempotency keys.
- No migration rewrite or application to staging is authorized or included in this work.

## Change and access confirmation

- Changed: `chatbot/worker/tests/migration_integrity_test.py`; added this report.
- Migrations `0001`–`0005` were not modified.
- No existing database or Cloudflare resource was accessed; no migration was applied outside temporary in-memory SQLite tests.
- No deploy, commit, push, fetch, merge, rebase, or reset was performed.
