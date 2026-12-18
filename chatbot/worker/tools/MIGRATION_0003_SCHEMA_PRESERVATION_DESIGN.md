# Migration 0003 Schema-Preservation Design

## 1. Executive summary

Migration 0003 rebuilds `visits` by creating `visits_new`, copying a fixed list of nine columns, dropping `visits`, and renaming the replacement. It then recreates three known visit indexes and the capacity trigger. It does not introspect the source table or copy unlisted columns and objects.

The disposable rehearsal confirmed that visit rows represented by the nine selected columns survived, while an additional visit column, custom index, and custom trigger did not. The loss is deterministic for the extra column: it is not included in the `INSERT ... SELECT`, and the original table is dropped. An index and trigger attached to that original table are likewise removed with it; the migration only creates the explicitly named replacements.

**Recommendation:** make schema fingerprinting and fail-closed approval a mandatory gate before any migration apply. Compare the full live schema to a reviewed expected schema, including the complete SQL definitions of indexes, triggers, constraints, and views. Permit only known schema or explicit, individually reviewed additions. Unknown differences block the migration. Do not automatically replay arbitrary object SQL or infer historical relationships. If a valid, authorised custom object must survive, explicitly design and test its preservation; otherwise stop and require a separately approved schema decision.

This design document does not modify or replace a migration. No real database, Cloudflare resource, or D1 environment was accessed.

## 2. Findings from Migration 0003

### Objects and operations

Migration 0003 directly modifies `kiosk_devices`, creates `kiosk_pairing_codes`, removes/recreates a trigger, rebuilds `visits`, adds indexes, and creates a new visit trigger.

| Migration statements | Effect |
|---|---|
| Lines 1–2 | Add `paired_at` and `revoked_at` columns to `kiosk_devices`. These are unconditional `ALTER TABLE` statements. |
| Lines 4–17 | Create `kiosk_pairing_codes` and its `idx_kiosk_pairing_device` index. |
| Line 19 | Drop `trg_visits_capacity` if it exists. |
| Lines 21–33 | Create `visits_new`. It has the nine listed columns, primary key on `id`, status `CHECK`, `visitor_id` FK with `ON DELETE CASCADE`, and required `session_id` FK with `ON DELETE RESTRICT`. |
| Lines 35–39 | Copy the nine named values from `visits` to `visits_new`. No extra column is selected or mapped. |
| Lines 41–42 | Drop `visits` and rename `visits_new` to `visits`. |
| Lines 44–48 | Recreate `idx_visits_active_visitor`, `idx_visits_idempotency`, and `idx_visits_check_in`. |
| Lines 50–51 | Create a unique partial index allowing at most one row with `checkin_sessions.state='OPEN'`. |
| Lines 53–69 | Recreate the known capacity trigger, additionally requiring the referenced session to be OPEN and have `closed_at IS NULL`. |

### Preservation and integrity implications

- **Rebuilt table:** only `visits`.
- **Copied columns:** `id`, `visitor_id`, `check_in_at`, `check_out_at`, `status`, `source`, `session_id`, `idempotency_key`, `created_by`.
- **Visit objects recreated:** the three named indexes and `trg_visits_capacity`.
- **Objects not enumerated for preservation:** custom columns, indexes, triggers, table constraints beyond those declared in `visits_new`, dependent views, and any dependent objects not explicitly represented in the migration.
- **Views:** views are not listed or recreated. A view may remain registered in SQLite after a table rebuild, but can become invalid if it depended on a removed/renamed column or its assumptions changed. It must not be presumed preserved merely because the view object still exists.
- **Foreign keys:** the migration SQL does not issue `PRAGMA foreign_keys=ON/OFF`. Enforcement depends on the connection/runner configuration and the engine's behavior. In the isolated rehearsal, the connection enabled foreign keys. This result is not proof of the Cloudflare D1 migration runner's exact connection behavior.
- **Transaction boundaries:** this SQL file contains no explicit `BEGIN` or `COMMIT`. In the prior isolated test helper, the migration was wrapped in an explicit SQLite transaction. That establishes rollback behavior only for that wrapper and tested SQLite build; it does not prove D1 runner atomicity.
- **Potential failure points:** adding already-present kiosk columns, creating existing named objects without `IF NOT EXISTS`, copying NULL or dangling values into the stricter table, unique-index creation over duplicate data, and the OPEN-session unique index over multiple OPEN rows. Failure after earlier DDL is possible unless the execution mechanism wraps the migration atomically.

### Why the rehearsal objects disappeared

The test added `legacy_extra` to the original table and created `idx_visits_legacy_extra` and `trg_visits_legacy_extra`. Migration 0003 populated the replacement using only the nine explicitly named fields at lines 35–39. The replacement schema at lines 21–33 has no `legacy_extra` column. At line 41 the original table—and its attached index and trigger—was dropped. The only post-rebuild visit objects created are the fixed objects at lines 44–48 and the trigger at lines 53–69. As a result:

1. The visit row was copied successfully because its required nine target values were valid.
2. The additional column had no target column or copy expression and was lost when `visits` was dropped.
3. The custom index and trigger were associated with the old table, and no corresponding creation statements existed after the swap, so they were removed with the old table.

This is not evidence that every view or external dependency is deleted in the same way. Such objects can instead remain stale, fail validation/use, or change behavior. They must be inventoried and assessed explicitly.

## 3. Preservation strategy comparison

| Strategy | Data/schema risk | SQLite and D1 considerations | Rollback and complexity | Unknown objects |
|---|---|---|---|---|
| **A. Pre-migration schema fingerprint; fail closed** | Prevents an unreviewed schema from reaching the destructive rebuild. Does not itself preserve or repair anything. A weak fingerprint that compares names only can miss changed definitions. | Uses SQLite schema inspection and can run locally. Must account for the exact D1 SQLite version/features and capture normalized definitions reliably. | Low-to-medium implementation cost. The gate must be tied to the exact database state and run close to migration time; concurrent schema changes can invalidate it. It adds no rollback guarantee to the migration itself. | Safely handles unknowns by stopping. This is the required baseline. |
| **B. Preserve explicitly approved additions** | Can retain known extra columns and objects when their meaning, constraints, and copy behavior are understood. Incorrect mappings/defaults can still lose or alter data. | SQLite supports explicit table rebuilds and object creation. D1 supports SQLite-style schema operations, but the exact migration-runner behavior must be validated in D1. | Medium-to-high maintenance: migration source and expected schema manifest must evolve together; every supported addition needs test coverage. Transactional execution/restore still required. | Not safe for arbitrary unknown objects. Each object must be explicitly classified and approved. |
| **C. Rebuild and replay custom indexes/triggers/views** | Capturing `sqlite_schema.sql` and replaying it blindly can fail, change semantics, refer to old names/columns, cause side effects, or preserve an object that should not exist. Triggers may execute during copy or later writes; views can depend indirectly on renamed objects. | SQL accepted by one SQLite version may not be accepted by D1. Object SQL has dependencies and feature/version requirements. D1 validation is required. | High complexity: dependency ordering, quoting, generated/implicit indexes, expression/partial indexes, trigger side effects, view dependencies, and rollback all need explicit handling. | Cannot safely guarantee arbitrary preservation. Unknown SQL must require manual review, not automatic replay. |
| **D. Avoid table rebuild** | Could preserve existing table-level custom columns and objects, but may be unable to enforce all new requirements as native constraints. A parallel table or compatibility layer can shift rather than eliminate data-loss risk. | SQLite has limited `ALTER TABLE` support for adding/changing constraints on populated tables. Triggers and unique indexes may enforce some invariants, but are not necessarily equivalent to declared `NOT NULL` and foreign-key actions. D1 also relies on SQLite semantics. | Potentially less destructive at first, but adds long-term complexity and application/schema coupling. A staged replacement/archive approach has extra storage and operational responsibilities. | Existing objects remain, but the design still must inspect dependencies and validate semantics. It is not a universal solution. |

### Assessment

Approach A should be mandatory regardless of the eventual migration implementation. Approach B is appropriate only for a finite set of reviewed, named extensions. Approach C is not safe as a generic “copy every object” mechanism. Approach D deserves a separate feasibility review if native `NOT NULL`/foreign-key enforcement must be added without rebuilding; it must not be represented as equivalent until its semantics are proven.

## 4. Recommended remediation

Adopt **fail-closed schema fingerprinting plus an explicit preservation allowlist**:

1. **Start from the reviewed pre-0003 schema.** Generate its expected definition from migrations 0001 and 0002 in an isolated environment, but do not assume that this is the live database schema.
2. **Inspect the actual target before apply.** Record table and column definitions, defaults, primary/unique constraints, foreign keys, indexes including partial predicates and expressions, triggers, views, and relevant dependencies. Include SQL definitions where available, not only object names.
3. **Compare full structures.** Treat a changed definition, missing object, extra column, extra index, extra trigger, dependent view, unexpected table, or unknown migration state as a stop/review condition. Exclude only SQLite-generated internal objects through an explicit rule.
4. **Bind approval to the inspected database.** Record an opaque database identity/fingerprint, schema fingerprint, tool version, migration checksum, and inspection time. Revalidate immediately before apply. If the database changes, invalidate approval. A hash proves equality of bytes at a moment; it does not establish database ownership, data correctness, or operational intent.
5. **Classify differences explicitly.**
   - Exact expected objects: proceed to the next data-integrity gate.
   - A finite custom object with a documented owner and purpose: manual review, approved target definition, and migration-specific preservation test required.
   - Unknown or conflicting object: block. Do not silently drop, rename, or replay.
6. **Validate data separately.** Check NULL/empty session IDs, dangling visitor/session references, duplicate `INSIDE` visits, duplicate non-NULL idempotency keys, all OPEN sessions including rows with `closed_at`, and `PRAGMA foreign_key_check`. Resolve only with authoritative evidence. Never infer a historical relationship or delete/repair records automatically.
7. **Build a reviewed migration plan.** For every approved custom column, define how every original value is preserved (including NULL/default behavior). For every approved index/trigger/view, define whether it is retained, adapted, recreated, or intentionally retired, with owner approval. Do not execute captured arbitrary SQL.
8. **Make the rebuild atomic under the actual runner, or do not proceed.** Test an injected failure after the old-table drop/replacement and confirm complete rollback using the exact supported runner. If that cannot be established, require a tested D1 backup and restore plan and an explicit operational stop/go decision.
9. **Verify after migration.** Compare row counts and stable visit identifiers; compare all preserved values; run `foreign_key_check`; verify new constraints/indexes/triggers; validate dependent views; and compare the resulting schema to the approved post-0003 manifest.

### What may be preserved and what must block

- **Potentially safe to preserve:** a known custom nullable column with clear meaning and an explicitly tested one-to-one copy mapping; a reviewed index whose expression, predicate, collation, uniqueness, and purpose are understood; a reviewed trigger whose dependencies and side effects are understood. These are safe only after owner approval, explicit implementation, and test evidence.
- **Requires manual review:** any extra column, index, trigger, view, table constraint, or object referencing `visits`; objects with external dependencies; differing DDL from the expected definition; existing migration metadata not matching schema evidence.
- **Must block:** unknown or unreviewed schema objects; an object whose correct preservation/replacement behavior cannot be established; data rows that violate new constraints without an approved lossless resolution; uncertain transaction/restore behavior; any mismatch between approved and actual schema/data fingerprint.

## 5. Proposed implementation steps

1. Keep the current migration unchanged while designing. No replacement migration is authorized by this document.
2. Extend the preflight design into a **read-only, full-schema gate** that emits structured differences and exits nonzero for unknown differences. The current checker is helpful but does not constitute a complete proof of arbitrary schema equivalence or migration history.
3. Define a versioned expected pre-0003 schema manifest and a corresponding expected post-0003 manifest. Include complete definitions and migration checksums; review how SQLite normalizes SQL before comparing.
4. Define a reviewed extension mechanism only if the product owner decides supported customizations are required. The manifest must state exact source and target definitions and data-copy transformations. Unknown objects must never be auto-accepted.
5. Add an approval artifact outside the database containing schema/data preflight outcome, fingerprints, migration checksum, approver, and expiration/revalidation policy. Do not put visitor PII in this artifact.
6. Decide whether to retain a table rebuild or investigate a constraint-enforcement alternative. Any alternative must preserve the intended visitor/session referential actions and uniqueness semantics, not merely appear to work on an empty database.
7. After design approval, implement the migration change as a separately reviewed task. Test only with disposable synthetic fixtures until a separately approved staging environment exists.
8. Verify backup restoration and failure recovery before requesting approval to run a migration in staging.

## 6. Required synthetic test cases

All tests use fresh, disposable databases and fictional identifiers. No fixture should be “fixed” automatically by the migration or checker.

| Test | Expected result |
|---|---|
| Clean migration from 0001/0002 schema | 0003 succeeds; all expected visit fields and constraints/indexes/triggers exist. |
| Additional nullable visits column with populated values | Preflight reports difference. Migration must block unless an explicit approved copy mapping preserves every value. |
| Additional custom visits index | Preflight identifies the full index definition (including uniqueness and predicate); unknown index blocks. Approved index is recreated only by reviewed SQL and verified afterward. |
| Additional custom visits trigger | Preflight identifies trigger name and definition; unknown trigger blocks. Never replay it automatically. |
| Dependent view using visits | Dependency is detected/reviewed. Verify view validity and semantics after rebuild; an unreviewed dependency blocks. |
| Existing visits records | Compare all original IDs and each original field before/after; assert exact preservation for approved mappings. |
| NULL, empty, or dangling session reference | Preflight blocks; migration copy fails under required constraints; rollback leaves all original rows/schema intact. |
| Dangling visitor reference | Preflight blocks; migration copy fails under FK enforcement; rollback is verified. |
| Duplicate active visits | Preflight blocks; recreated partial unique index fails; rollback verified. |
| Duplicate non-NULL idempotency keys | Preflight blocks; recreated unique index fails; NULL keys remain allowed as defined. |
| Multiple OPEN sessions, including OPEN plus non-NULL `closed_at` | Preflight blocks; unique OPEN index fails; session history remains intact. |
| Schema fingerprint mismatch | Apply gate refuses to proceed; no migration SQL is executed. Change one column constraint, index predicate, trigger body, view, and migration checksum in separate tests. |
| Forced failure after visit-table swap | Under the exact intended transaction runner, assert all schema objects, rows, and migration metadata return to their exact pre-run state. If not atomic, classify design as not ready. |
| Foreign-key enforcement settings | Verify behavior with enforcement enabled and inspect existing violations with `foreign_key_check`; do not infer database integrity from the connection's enforcement setting. |
| Custom object SQL is syntactically incompatible or references old columns | Fail closed before migration or fail atomically in the rehearsal; do not silently omit the object. |
| Post-migration audit | Compare visitor, visit, session, and audit-log counts and stable IDs; verify FK and unique constraints and approved object manifest. |

## 7. Cloudflare D1 compatibility considerations

- The rehearsal cited here used SQLite, not Cloudflare D1. SQLite success is useful local evidence but not D1 certification.
- D1 uses SQLite-compatible SQL, but supported SQLite version/features, migration execution boundaries, runner bookkeeping, and failure/retry behavior must be verified for the deployed Wrangler/D1 versions.
- The migration file itself contains no explicit transaction boundaries. The previous isolated harness wrapped 0003 in a SQLite transaction. That harness does not establish what the Cloudflare D1 migration runner does with this exact file.
- Verify whether D1's migration runner executes the full migration atomically and how it records a failed migration. Do so using official documentation and an explicitly approved disposable D1 staging database in a separate task; no such access is authorized here.
- Confirm foreign-key enforcement and `PRAGMA foreign_key_check` behavior under the exact D1 migration connection. Do not assume the local Python connection's `PRAGMA foreign_keys=ON` behavior carries over.
- Validate D1 support for every construct in the eventual migration, particularly table rebuild operations, partial unique indexes, trigger bodies, and any view/index recreation.
- Plan a consistent backup/export and tested restore. Do not use a local file copy of an active WAL database as a substitute for a SQLite-safe backup.
- Do not approve production based only on local SQLite, mock, or static schema checks.

## 8. Risks and limitations

- A schema fingerprint can detect change only to the extent that the inventory is complete and definitions are compared correctly. It cannot prove the meaning of an object or whether a human-approved business decision is correct.
- SQLite schema text may vary in harmless formatting. A canonical comparison must not normalize away meaningful expressions, collations, predicates, CHECK conditions, or foreign-key actions.
- Enumerating direct references to `visits` does not necessarily reveal every indirect dependency or runtime consumer.
- An unknown trigger may have side effects beyond the database; its SQL must not be replayed automatically.
- Views may not have an explicit foreign-key-like dependency declaration; they need dependency and execution checks.
- Triggering copy inserts could invoke triggers if not deliberately controlled. Disabling triggers or constraints to make a copy pass is not an acceptable default; any copy strategy must explicitly account for trigger effects.
- D1 rollback and migration-history behavior remains unverified.
- No actual local VMS database was found. There is no evidence about the real schema or data.
- This document is a design, not an implemented guard, migration approval, or guarantee of zero data loss.

## 9. Conditions before migration approval

Migration 0003 must not be applied until all of the following are true:

1. An authorised, consistent target database has been identified; the complete schema and data preflight has been run against the intended database.
2. The schema matches the approved pre-0003 manifest, or every difference has explicit owner approval and a tested preservation plan. No unknown object may remain.
3. Every invalid visit/session/visitor association and uniqueness conflict is resolved only through evidence-backed, auditable decisions. No relationship is inferred and no record is silently discarded.
4. All OPEN session rows—including stale rows with non-NULL `closed_at`—have been reviewed and the one-session rule is supported by authorised operational evidence.
5. A consistent backup exists and restoration to a disposable environment has been tested successfully.
6. The final migration has been rehearsed with synthetic edge cases, injected failures, full pre/post object comparison, and record-level preservation checks.
7. The actual Cloudflare D1 migration runner's transaction, foreign-key, and migration-history behavior has been confirmed in an approved staging environment.
8. The post-migration schema and data verification procedure, stop/go owner, and recovery operator are documented.
9. There is explicit human approval for the specific target, migration checksum, and inspection results.

Even when these conditions are met, a preflight result is not a guarantee of success. Stop if the target changes after inspection or if any result becomes uncertain.

## Scope confirmation

This is a design-only deliverable. No migrations, application code, database files, Cloudflare resources, deployment targets, or Git history were changed. No real database was accessed.
