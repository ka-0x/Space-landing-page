# American Corner Mtaani - Repository Handover

Audit date: 2026-12-16

This document records the repository as inspected on 2026-12-16. It is a continuity document, not a claim that every test or live service has been verified.

## 1. Repository and Git state

- Repository: `ka-0x/Space-landing-page`
- Local root: `/home/frankie/Downloads/Space-landing-page-lydd`
- Remote: `https://github.com/ka-0x/Space-landing-page.git`
- Branch: `main`
- HEAD: `e59ad1d Add Canva and Scratch workshop events`
- Remote tracking: `origin/main`
- Tracking state: local `main` is behind `origin/main` by 2 locally known commits:
  - `9a9a40c Add Hackathon Pitch Deck link to README`
  - `9c1d895 Fix formatting in README links section`
- Remote branch inventory also contains `origin/merge-cordoe-main`, `origin/my-changes`, and `origin/sync-cordoe-to-working-fork`

No fetch, merge, rebase, reset, checkout, stage, commit, push, or deploy was performed during this handoff.

The working tree was dirty before this document was created. All existing tracked modifications, untracked files, directories, backups, local certificates, local staging output, and local runtime state must be preserved. This handoff documentation pass changed only `HANDOFF.md`; it did not normalize or remove anything else in the working tree.

### Tracked modifications

- `.gitignore`
- `README.md`
- `chatbot/config.js`
- `chatbot/worker/src/index.js`
- `chatbot/worker/wrangler.toml`
- `index.html`

### Untracked work present

Important untracked implementation and documentation includes:

- `PROJECT_HANDOFF_REPORT.md`
- `MIGRATION_0003_REMEDIATION_PLAN.md`
- `README.md.backup`
- `chatbot/config.staging.js`
- `chatbot/config.js.backup`
- `chatbot/chatbot.js.before-plain-sources`
- `chatbot/worker/migrations/`
- `chatbot/worker/package.json`
- `chatbot/worker/package-lock.json`
- `chatbot/worker/provision-staff.mjs`
- `chatbot/worker/src/vms.js`
- `chatbot/worker/src/index.js.before-*`
- `chatbot/worker/src/knowledge-curated.js.before-*`
- `chatbot/worker/staff-dashboard.js`
- `chatbot/worker/visitor.js`
- `chatbot/worker/visitor-messages.js`
- `chatbot/worker/tests/`
- `chatbot/worker/tools/`
- `chatbot/worker/demo/`
- `chatbot/worker/wrangler.staging.toml`
- `chatbot/worker/.wrangler/` local state and caches
- `scripts/`
- `staff/`
- `vms/`
- `visitor.html`
- `vms.css`
- `.local-certs/`
- `.staging-site/`

Existing modifications and untracked files must be treated as intentional work until a future maintainer explicitly decides otherwise. Do not assume that a file is disposable merely because it is untracked.

## 2. Project purpose and environment

### Evidence status

Unless a section explicitly says otherwise:

- **Source-inspected behavior** is behavior found in checked-out source code but not independently exercised during this handoff.
- **User-verified behavior** is behavior the previous user or another project participant manually tested, but not re-tested during this handoff.
- **Previously reported test results** are results recorded in project reports or handover text, but not re-run during this handoff.
- **Unverified behavior** remains to be tested in the browser, in an approved staging database/Worker, or against live services.

This distinction is important: source presence, past tests, and live behavior are not interchangeable.

American Corner Mtaani is a static website hosted as a GitHub Pages project. It includes a separate Cloudflare Worker for AI chat and for the Visitor Management System (VMS).

There are three distinct environments:

1. **Local investor demo** - a private loopback-only Node/SQLite demonstration using synthetic visitors and staff.
2. **Staging** - a planned HTTPS frontend and Cloudflare Worker/D1 deployment that is not yet configured or approved for use; its database ID and endpoints are placeholders.
3. **Production** - the public website and a Worker binding with a placeholder D1 database ID.

The project is not approved for real visitor data or production use.

## 3. Architecture

### Static frontend

- `index.html`, `styles.css`, `main.js` - public website
- `visitor.html`, `vms.css`, `chatbot/worker/visitor.js` - visitor registration, PIN/passkey, check-in, check-out, and status
- `staff/dashboard.html`, `staff/dashboard.css`, `chatbot/worker/staff-dashboard.js` - staff dashboard
- `chatbot/chatbot.js`, `chatbot/chatbot.css` - visitor AI chat

### Worker backend

- `chatbot/worker/src/index.js` - dispatches `/api/chat` and `/api/vms/*`
- `chatbot/worker/src/vms.js` - VMS handlers, staff authorization, visitor flows, sessions, kiosk handling, passkeys, and QR operations
- `chatbot/worker/src/knowledge-curated.js` and `chatbot/worker/src/knowledge-live.js` - chatbot knowledge

### Database binding

The Worker uses D1 through the `VMS_DB` binding. The schema is managed through the SQL migration files under `chatbot/worker/migrations/`.

The migrations are:

- `0001_visitor_management.sql` - visitors, PIN credentials, visits, premises sessions, staff, staff/visitor sessions, passkey challenges, audit logs, and settings
- `0002_security_remediation.sql` - staff and visitor session lockout/activity fields and kiosk tables
- `0003_kiosk_pairing_and_session_integrity.sql` - kiosk pairing, visit/session foreign keys, open-session uniqueness, and capacity trigger
- `0004_staff_ip_throttle.sql` - staff login IP throttles
- `0005_passkey_auth_throttles.sql` - passkey phone/IP throttle table and challenge-expiry index

No migration was executed during this handoff.

## 4. Completed functionality

### Public website and chatbot

- Existing responsive static website remains present.
- The Visit section now links to `visitor.html`.
- `/api/chat` dispatch remains in the Worker.
- The chatbot uses Workers AI and a curated/live knowledge snapshot according to source configuration.

### Visitor management

The source contains implementations for:

- First-time and returning visitor registration
- PBKDF2-SHA-256 visitor PIN credentials with salts and lockout fields
- Visitor session inactivity and absolute expiry
- Visit check-in and check-out
- Staff manual check-in and manual check-out
- 15-minute QR tokens and session-level QR rotation/revocation
- Capacity, open, paused, and closed premises-session rules
- Discoverable WebAuthn/passkey registration and authentication
- Challenge expiry and consumption
- Kiosk pairing codes and server-side kiosk sessions
- Kiosk HttpOnly/Secure/SameSite=Strict cookies

Source-level passkey safeguards include expected origin/RP ID validation and user verification. Legacy non-discoverable credentials are not given an explicit migration/compatibility implementation; the README describes PIN authentication plus re-enrolment as the fallback.

### Staff authentication

The source contains:

- Staff password authentication
- Staff role checks for `SECRETARY` and `COORDINATOR`
- 30-minute staff inactivity and 12-hour absolute session expiry
- Five failed attempts causing a 15-minute account lock
- IP throttling of 30 login requests per 15-minute window
- Staff logout/session revocation

### Staff Directory - Stage 1

The actual source implements a Coordinator-only directory at `GET /api/vms/staff/accounts`.

Source-inspected behavior includes:

- Safe account fields
- Paginated results
- Active/disabled status
- UI loading, empty, error, retry, and load-more behavior

Direct Secretary access is rejected with a 403 in the backend.

This backend authorization and UI behavior was historically manually verified according to the handover, but the verification was not repeated during this handoff.

### Staff Account Administration - Stage 2

The actual source implements:

- Coordinator-only Secretary creation
- Name, username, password, confirmation, and role validation
- Duplicate username handling
- Account enable/disable controls
- Self-disable prevention
- Protection for the final active Coordinator
- Session revocation for disabled accounts
- Fresh-session behavior after re-enabling
- Account lifecycle audit events

Relevant backend endpoints are:

- `GET /api/vms/staff/accounts`
- `GET /api/vms/staff/accounts/activity`
- `POST /api/vms/staff/accounts/create`
- `POST /api/vms/staff/accounts/set-active`

The handover reports that a manual end-to-end Stage 2 test passed, and source inspection confirms the corresponding UI and authorization handlers. That manual result is not re-executed here.

No attendance-specific table or endpoint was found.

## 5. Staff attendance determination

Current staff login sessions are authentication state. They are not evidence of a physical shift.

The database contains:

- `staff` account records
- `staff_sessions` login/session records
- `audit_logs` lifecycle and operational events

It does not contain an attendance table, shift table, staff clock-in/clock-out event table, or attendance-correction table.

The existing `staff_sessions.last_activity_at` and staff login activity must not be repurposed as attendance. A session can remain open while a person is away or after the physical shift ends, and it is separate from shift status.

## 6. Migration approval and schema-preservation subsystem

The migration approval subsystem exists for Migration 0003 and is located in `chatbot/worker/tools/migration_approval/`, `migration_0003_preflight.py`, and `migration_0003_schema_gate.py`.

### Purpose

Migration 0003 rebuilds `visits` and changes referential constraints. Because that rebuild can fail or lose extra schema objects, the subsystem is designed to require evidence-backed, human-approved migration execution.

### Approval record

`approval_record.py` defines a strict canonical record format, including:

- Record version and approval UUID
- Target environment, account, database, worker, and migration
- Config, database, schema, migration-state, and migration SHA-256 fingerprints
- Prerequisites and evidence report hashes
- Inspection, approval, and expiry timestamps
- Approver identity/role
- Exact target and migration scope
- Runner and Wrangler versions

`signing.py` defines a production signer/verifier protocol, but no production KMS implementation is included.

### Verification and ledger

`verifier.py` fail-closes on:

- Invalid signatures or record structure
- Target account/environment/database mismatch
- Migration or prerequisite checksum mismatch
- Missing or modified evidence reports/artifacts
- Old or expired approvals
- Ledger/replay conditions

The ledger is implemented by `ledger.py` as an append-only synthetic SQLite test ledger with:

- DRAFT, APPROVED, RESERVED, EXECUTING, SUCCEEDED, FAILED, REVOKED, EXPIRED, and UNKNOWN states
- Monotonic timestamps
- Valid transition triggers
- Reservation and execution capability binding
- Expiry checks using the ledger clock

The ledger is explicitly not a production trust boundary.

### Preflight

`migration_0003_preflight.py` opens an explicitly supplied SQLite database read-only with `PRAGMA query_only=ON`. It checks expected pre-0003 schema, data relationships, duplicate active visits and idempotency keys, OPEN sessions, integrity, and object drift.

The report can end as `BLOCKED`, `REVIEW REQUIRED`, or `READY FOR HUMAN APPROVAL`. The tool itself clearly warns that `READY` is not migration approval.

### Schema gate

`migration_0003_schema_gate.py` compares an authorized read-only database against a post-0001/post-0002/pre-0003 manifest. It verifies source migration checksums and reports matching or drifted tables, indexes, triggers, and views.

The gate and preflight are standalone tools. Their documentation explicitly notes that direct Wrangler/D1 commands can bypass them.

### Tests

The source contains approval tests, expiry regressions, preflight tests, schema-gate tests, and fixture support for synthetic approvals.

The approval tests cover canonical serialization, signatures, target mismatch, checksum changes, evidence safety, append-only ledger transitions, replay, and expiry at reservation/execution.

This handoff did not execute migration tools or approval operations.

## 7. Migration safety risks

Migration 0003 has known risks, as also documented in `MIGRATION_0003_REMEDIATION_PLAN.md`:

- Visits with NULL or dangling session IDs
- Visits with dangling visitor IDs
- Multiple OPEN sessions
- Duplicate active visits
- Duplicate idempotency keys
- Extra or changed visit columns
- Missing or unexpected indexes/triggers/views
- SQL with no explicit transaction at file level
- Unknown D1/D1 migration-ledger rollback behavior
- The possible loss of uninspected audit or dependent objects

The migration is forward-only/DDL-sensitive and must not be retried blindly after partial failure. An authorized backup and restore rehearsal are required before any approved migration.

Migration 0005 is not included in the migration-integrity test’s complete-sequence run as previously documented, and it was not applied or verified against D1.

## 8. Local investor demo

The local demo uses:

- Loopback-only API at `http://localhost:8787`
- Loopback-only static server at `http://localhost:8000`
- A dedicated SQLite database at `~/.local/share/ac-mtaani-vms-demo/vms.sqlite`
- Synthetic demo visitors and staff accounts
- Private credentials under `~/.config/ac-mtaani-vms-demo/credentials.json`
- Demo-only environment checks and route namespace

Demo control is implemented in `chatbot/worker/demo/` and includes initialization, bootstrap, seeding, credential rotation, reset, and synthetic Secretary recovery. The demo documentation warns that these commands modify the dedicated demo database and credentials and must not be used as staging/production provisioning.

No demo initialization, reset, seed, provisioning, credential rotation, or recovery command was run during this handoff.

## 9. Staging architecture

`chatbot/config.staging.js` disables both chat and VMS API URLs.

`chatbot/worker/wrangler.staging.toml` contains:

- Staging Worker name `american-spaces-chat-api-staging`
- Staging D1 binding `VMS_DB`
- Placeholder database UUID `REPLACE_WITH_STAGING_DATABASE_UUID`
- Local HTTPS origins `https://localhost:8443`

The production Wrangler file contains a placeholder D1 database ID and must not be deployed as-is for VMS.

Staging build behavior is implemented in `scripts/build-staging-site.mjs` and must copy a controlled allowlist into `.staging-site`, preserve generated bundle files, replace production config references with `chatbot/config.staging.js`, and recognize a generated marker. The HTTPS serving script in `scripts/serve-staging-site.mjs` restricts served paths and rejects traversal/symlinks.

No staging or production resource is operationally verified.

## 10. Staff provisioning

`chatbot/worker/provision-staff.mjs` generates SQL into a private temporary directory; it does not execute provisioning against Cloudflare or a database.

It requires exact staging configuration and database confirmations and refuses:

- Wrong Worker/database names
- A malformed or placeholder database ID
- Symlinks
- Unsafe output locations or permissions
- Unexpected files during cleanup

This tool must not be used for real staff provisioning and must remain separate from demo bootstrap commands.

## 11. Generated frontend bundles

Generated bundles present in the repository:

- `vms/visitor.bundle.js` - generated from `chatbot/worker/visitor.js`
- `staff/dashboard.bundle.js` - generated from `chatbot/worker/staff-dashboard.js`

The package scripts are:

- `npm run build:visitor`
- `npm run build:staff`
- `npm run build`

Both HTML entry points load the generated bundles:

- `visitor.html` loads `vms/visitor.bundle.js`
- `staff/dashboard.html` loads `dashboard.bundle.js`

The `.staging-site` copy uses both existing bundles. The actual source/bundle consistency was not rebuilt or rewritten during this handoff.

If Stage 3 adds staff-dashboard source behavior, the corresponding staff bundle must be regenerated and the staging copy must be rebuilt by the normal scripts before browser verification. A final implementation must include source and bundle review, but bundle files must not be changed without the approved build process.

## 12. Test and validation state

The following test suites and tools exist:

- `chatbot/worker/tests/*.test.mjs`
- `chatbot/worker/tests/migration_integrity_test.py`
- `chatbot/worker/tests/test_migration_approval.py`
- `chatbot/worker/tests/test_migration_approval_expiry_regression.py`
- `chatbot/worker/tests/test_migration_0003_preflight.py`
- `chatbot/worker/tests/test_migration_0003_schema_gate.py`
- `scripts/tests/staging-containment.test.mjs`

### Previously reported test results

Existing project reports record the following results:

- 45 or more Worker JavaScript tests passed
- 10 or more migration-integrity tests passed
- 10 staging-containment tests passed
- `git diff --check` passed

These are previously reported results, not newly executed verification. They were not re-run during this handoff. They are not evidence of live Cloudflare D1 behavior, real browser behavior, or real deployment state.

The only Git validation performed during this handoff was read-only status/diff/log inspection.

### User-verified behavior

The existing handover reports that the user manually verified the complete Stage 2 workflow. This handoff preserved that report but did not independently repeat the browser test.

### Source-inspected behavior

Route dispatch, role checks, account lifecycle safeguards, migration definitions, staging configuration, and generated bundle references were reviewed from source. Source inspection does not prove runtime behavior.

### Unverified behavior

Live chatbot responses, live Cloudflare/D1 operations, physical-browser WebAuthn, target-iPad kiosk cookies, migration execution and rollback, concurrent D1 behavior, and deployed staging/production behavior remain unverified.

## 13. Documentation reconciliation

`README.md`, `chatbot/README.md`, `chatbot/worker/demo/README.md`, `PROJECT_HANDOFF_REPORT.md`, and the migration documents generally agree with the source on environment separation and Stage 1/2 scope.

Known discrepancies or limitations:

- `PROJECT_HANDOFF_REPORT.md` records 45 Worker tests passing and `chatbot/worker/package.json` runs `node --test tests/*.test.mjs`; this handoff did not re-run them.
- The report predates or cannot prove later working-tree changes and live status; source and Git state take precedence.
- The handover and reports describe some manual browser verification that this inspection did not independently perform.
- The staff bundle is generated and is present at `staff/dashboard.bundle.js`; the historical handover incorrectly mentioned `chatbot/worker/dashboard.bundle.js` as the staff bundle location. The actual HTML and repository use `staff/dashboard.bundle.js`.
- The production D1 database ID is still a placeholder.
- Staging API URLs are disabled and staging D1 resources are placeholders.
- Migration 0005 is implemented but not approved/applied against any persistent environment.
- Legacy passkey compatibility is incomplete and is limited to a PIN/re-enrolment fallback.
- Live Safari/iPad kiosk cookie behavior, live D1 semantics, WebAuthn on physical devices, and concurrent D1 behavior remain unverified.

The reports are useful historical records but are not current runtime or database proof.

## 14. Outstanding issues

### Security and migration

- No real staging database is provisioned or approved.
- Production and staging D1 IDs are placeholders.
- Migration 0005 and `PASSKEY_AUTH_RATE_LIMIT_KEY` require explicit approval/configuration.
- The standalone migration tools warn that direct Wrangler/D1 operations can bypass them.
- Pre-0003 database contents and schema drift are unknown.
- D1 batch/rollback semantics are unverified.

### Authentication and kiosk

- Legacy non-discoverable passkeys have no full compatibility/migration flow.
- Real-browser WebAuthn behavior remains unverified.
- Safari/iPad same-origin status-cookie behavior remains unverified.
- Cross-origin workers.dev/GitHub Pages kiosk arrangements intentionally fail closed.
- PIN and passkey account enumeration should receive browser-level/HTTP-level review.

### Product and policy

- Phone ownership verification, PIN recovery, media release, visitor retention, minors, and visitor fields require organisational decisions.
- Staff roster and initial role assignments require organisational approval.
- Manual operational reconciliation procedures are not documented for every failure state.

## 15. Development roadmap

Before broader feature expansion:

1. Obtain explicit approval for an isolated staging D1 database and staging Worker.
2. Re-run local test suites after source inspection and record their current result.
3. Reconcile migration 0001-0005 against an authorized schema-faithful staging copy.
4. Configure and test Migration 0005 and passkey throttling in staging only.
5. Decide and implement an explicit legacy-passkey compatibility/re-enrolment process.
6. Browser-test kiosk pairing and reload behavior on the target iPad/browser set.
7. Exercise concurrent visitor workflows in staging.
8. Obtain visitor-data/privacy/retention policy decisions.
9. Approve Stage 3 attendance scope before adding any attendance implementation.

## 16. Stage 3 proposed scope - Daily Staff Attendance

Stage 3 is not approved and not implemented.

### Proposed data model

Create a separate attendance model rather than using staff login sessions. A likely schema is:

- `staff_attendance`:
  - unique attendance/shift ID
  - staff foreign key
  - UTC shift-start timestamp
  - UTC shift-end timestamp or NULL for an open shift
  - source/action type
  - created-by staff ID
  - correction reason and correction actor fields as required
- A unique partial index preventing more than one open shift per staff member
- Audit events for clock-in, clock-out, correction, and rejected/invalid transitions

The exact schema must be approved before migration work starts.

### Proposed workflow

- Staff signs into the dashboard through existing authentication.
- The workflow should distinguish self service from staff review and corrections.
- A Coordinator or Secretary clock-in/clock-out role policy is unresolved and requires approval.
- The daily-attendance review scope for each role is unresolved and requires approval.
- A shift check-out should require a current open shift and record a UTC timestamp.
- Duplicate clock-ins, clock-outs for closed shifts, and simultaneous open shifts must fail safely.
- No staff login event should silently create an attendance record.
- Correction authority and the required correction fields/reason policy are unresolved and require approval.
- The final approved design should record an explicit correcting actor, original values, and audit evidence.

### Proposed UI

Add a focused attendance section to the staff dashboard:

- My attendance status and today’s shift
- Clock in / clock out
- Daily attendance table, scope to be decided by role policy
- Date selection for historical review
- Correction controls restricted according to the approved policy
- Loading, empty, error, confirmation, and retry states

## 17. Stage 3 implementation plan for approval

The smallest safe implementation sequence is:

1. **Design approval**
   - Confirm timezone rules, local workday boundaries, roles, correction authority, and retention.
   - Confirm whether Secretary staff may view or correct any attendance records.
2. **Migration approval**
   - Define and review a dedicated migration.
   - Use the existing migration-safety process; do not create schema silently.
   - Apply only to an approved disposable/staging database first.
3. **Backend foundation**
   - Add a separate attendance table and constrained queries.
   - Add clock-in, clock-out, daily listing, and approved-correction handlers.
   - Reuse existing staff session authentication and role checks.
   - Add audit events and transaction-safe updates.
4. **Dashboard source**
   - Add the attendance controls and tables to `chatbot/worker/staff-dashboard.js`.
   - Add minimal markup/styles to `staff/dashboard.html` and `staff/dashboard.css`.
5. **Generated bundle**
   - Run the existing staff build script and verify the generated `staff/dashboard.bundle.js`.
   - Rebuild staging only with the approved staging script.
6. **Tests**
   - Add local demo tests for open/closed shifts, duplicate clock-in, checkout, role boundaries, daily boundaries, correction authorization, and audit records.
   - Add UI source-level tests if the project’s existing test style supports them.
7. **Local demo verification**
   - Use synthetic staff only.
   - Verify self check-in/check-out and Coordinator reporting.
   - Verify Secretary restrictions and correction paths.
8. **Handoff**
   - Report changed files, test results, migration status, bundle status, and manual browser steps.

Stage 3 must not be implemented until this scope is explicitly approved.

## Critical Architectural Safeguards and Do-Not-Change Decisions

### Migration approval and preservation

- Never bypass or weaken `migration_0003_preflight.py`, `migration_0003_schema_gate.py`, or the signed approval/ledger subsystem.
- Never treat a “READY” migration report as migration approval.
- Never apply migrations or retry partial migrations without an approved backup, restore test, evidence, and target verification.
- Never replace or discard existing migration SQL or historical migration documentation.

### Local demo isolation

- Keep the demo database private, loopback-only, marked, and separate from real/staging/production databases.
- Never use demo credentials or reset/seed controls against Cloudflare or an approved staging database.
- Never place real visitor or staff information in the demo environment.

### Authentication and authorization

- Keep staff session authentication distinct from attendance and from visitor check-in records.
- Preserve server-side role checks; UI hiding is not authorization.
- Preserve account lockout, IP throttling, session expiry, passkey challenge consumption, and staff account lifecycle safeguards.
- Never infer physical staff presence solely from staff login activity.

### WebAuthn and kiosk

- Preserve exact origin/RP ID validation for passkeys.
- Do not weaken challenge expiry or single-use consumption.
- Preserve kiosk exact-origin checks and HttpOnly/Secure/SameSite=Strict cookies.
- Do not put reusable kiosk secrets in frontend code or public configuration.

### Staff account lifecycle

- Preserve password validation and derived credential storage.
- Preserve Coordinator-only account creation and lifecycle control.
- Preserve self-disable prevention and last-active-Coordinator protection.
- Preserve session revocation and audit events for account changes.

### Database and credentials

- Never reset, seed, recover, rotate, or initialize databases or credentials without explicit authorization.
- Never commit API keys, passwords, credential files, or private certificates.
- Keep database placeholders distinct and never substitute or infer production IDs.

### Staging and production separation

- Never confuse local demo, staging, and production resources or commands.
- Keep staging API URLs disabled until separately approved and deployed.
- Do not run Wrangler or access remote Cloudflare/D1 services unless the user explicitly approves that operation.

### Generated bundles

- Treat `vms/visitor.bundle.js` and `staff/dashboard.bundle.js` as generated artifacts.
- Modify source and use the existing build scripts rather than hand-editing generated bundles.
- Verify bundle/source consistency and staging copies before browser use.

### Prohibited destructive and remote operations

- No reset, clean, hard reset, force restore, migration execution, provisioning, deployment, push, commit, staging, or remote access unless explicitly requested and authorized.
- No broad cleanup of existing backups, before-snapshot files, caches, credentials, or untracked work.
