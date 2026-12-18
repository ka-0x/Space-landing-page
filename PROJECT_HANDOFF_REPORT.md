# AMERICAN CORNER MTAANI - VERIFIED PROJECT HANDOVER REPORT

Audit date: 2026-12-15

## 1. Actual repository path

`/home/frankie/Downloads/Space-landing-page-lydd`

## 2. Current Git branch and commit

- Branch: `main`
- HEAD: `e59ad1d Add Canva and Scratch workshop events`
- Remote tracking: `origin/main`
- Tracking state: two commits behind `origin/main`
- Remote: `https://github.com/ka-0x/Space-landing-page.git`

The local implementation is not the remote source of truth. No commit or push was created during this audit.

## 3. Actual Git status

Tracked modifications:

- `.gitignore`
- `README.md`
- `chatbot/config.js`
- `chatbot/worker/src/index.js`
- `chatbot/worker/wrangler.toml`
- `index.html`

Untracked files and directories:

- `README.md.backup`
- `chatbot/chatbot.js.before-plain-sources`
- `chatbot/config.js.backup`
- `chatbot/config.staging.js`
- `chatbot/worker/migrations/`
- `chatbot/worker/package.json`
- `chatbot/worker/package-lock.json`
- `chatbot/worker/provision-staff.mjs`
- `chatbot/worker/src/vms.js`
- `chatbot/worker/src/index.js.before-plain-sources`
- `chatbot/worker/src/index.js.before-retrieval`
- `chatbot/worker/src/index.js.before-source-fix`
- `chatbot/worker/src/knowledge-curated.js.before-booking-fix`
- `chatbot/worker/src/knowledge-curated.js.before-sop`
- `chatbot/worker/src/knowledge-curated.js.before-visitor-fix`
- `chatbot/worker/staff-dashboard.js`
- `chatbot/worker/tests/`
- `chatbot/worker/visitor.js`
- `chatbot/worker/wrangler.staging.toml`
- `scripts/`
- `staff/`
- `visitor.html`
- `vms.css`
- `vms/`

Existing backups and before-snapshot files were preserved. No destructive Git or filesystem operation was used.

## 4. Architecture overview

The project remains a static HTML/CSS/vanilla-JavaScript website hosted by GitHub Pages. It uses a separate Cloudflare Worker for the existing chatbot and newly routed VMS endpoints.

Key dispatch:

- `/api/chat` remains in `chatbot/worker/src/index.js`.
- `/api/vms/*` routes to `handleVms` in `chatbot/worker/src/vms.js`.
- The frontend has visitor and staff entry points in `visitor.html` and `staff/dashboard.html`.
- Browser bundles exist in `vms/visitor.bundle.js` and `staff/dashboard.bundle.js`.
- VMS source is modular and uses Cloudflare D1 through the `VMS_DB` binding.

The Worker configuration contains a production-style D1 placeholder and must not be deployed with the placeholder database ID.

## 5. Existing website and chatbot status

Directly verified:

- The original website files are present.
- The tracked `index.html` change only adds a link to `visitor.html` in the existing Visit section.
- Existing chatbot configuration remains present.
- `/api/chat` dispatch still exists in the Worker source.
- The Visitor Management route dispatch is conditional and does not replace chat routing.
- Local staging build tests confirm the staging site excludes the production Worker URL and uses `chatbot/config.staging.js`.

Unverified:

- Live chatbot response behavior.
- Live deployed Worker availability.
- Live GitHub Pages behavior after the local modifications.

No live website, chatbot, or Cloudflare endpoint was contacted during this audit.

## 6. VMS implementation status

Implemented and present in source:

- First-time and returning visitor registration flows.
- PIN authentication with PBKDF2-SHA-256 and unique salts.
- Visitor and staff session expiry.
- Staff login lockout and IP throttling.
- Discoverable passkey registration and authentication options.
- Passkey challenge expiry and single-use consumption.
- Kiosk pairing and server-side kiosk sessions.
- QR token expiry and revocation.
- Open, paused, and closed premises-session behavior.
- Staff Secretary and Coordinator role checks.
- Staff manual check-in and manual check-out.
- Visitor self-checkout.
- Audit-log support.
- Staff account creation and activation controls.
- Staging frontend build and local HTTPS serving.

Partially implemented or dependent on external configuration:

- Passkey legacy-credential compatibility was not found. The current registration flow requests `residentKey: "required"`; earlier `residentKey: "preferred"` credentials are not explicitly migrated or supported by a compatibility flow.
- Passkey authentication throttling requires `PASSKEY_AUTH_RATE_LIMIT_KEY` and migration `0005_passkey_auth_throttles.sql`.
- Kiosk operation requires an exact approved same-origin deployment and supported browser cookie behavior.
- Real browser WebAuthn behavior remains unverified.
- Staff and D1 provisioning are intentionally disabled and require explicit approval.

## 7. Database and migration status

Migrations present:

- `0001_visitor_management.sql`
- `0002_security_remediation.sql`
- `0003_kiosk_pairing_and_session_integrity.sql`
- `0004_staff_ip_throttle.sql`
- `0005_passkey_auth_throttles.sql`

Directly verified:

- The 4 migration tests applied through migration 0004 in an isolated SQLite database.
- Foreign-key behavior, relationships, throttles, session constraints, and unique constraints passed local integrity tests.
- Migration 0005 defines passkey throttle limits and a 50,000-row trigger.
- Migration 0005 is forward-only and was not applied to a persistent database.

Not verified:

- Cloudflare D1 execution.
- Real D1 batch transaction behavior.
- Migration behavior against an existing non-empty production or staging database.
- Migration order and complete sequence when migration 0005 is included.

No migration was executed against Cloudflare or any persistent database.

## 8. Authentication and security status

Implemented and locally tested:

- Visitor PINs use derived hashes, salts, 120,000 iterations, failed-attempt tracking, and lockout.
- Staff passwords use derived credentials and a separate 200,000-iteration setting.
- Dummy timing records exist for some unknown-account authentication paths.
- Staff account lockouts and IP-window throttling are implemented.
- Visitor sessions have 15-minute inactivity and 12-hour absolute expiry.
- Staff sessions have 30-minute inactivity and 12-hour absolute expiry.
- WebAuthn challenges expire after five minutes and are consumed atomically.
- Passkey verification requires user verification and expected origin/RP ID validation.
- Manual checkout requires a trimmed, non-empty reason of at most 500 characters.
- Conditional visit updates and audit inserts are batched.

Outstanding:

- Legacy non-discoverable passkeys need a compatibility decision and possibly a re-enrolment or migration process.
- PASSKEY_AUTH_RATE_LIMIT_KEY is not configured in the local staging or production configuration and must be provisioned as a secret.
- PIN and passkey account-enumeration behavior is implementation-dependent and should receive browser-level and HTTP-level review.
- The code does not introduce PIN recovery, SMS, OTP, or document collection.

## 9. Kiosk and QR architecture status

Directly verified:

- Kiosk pairing codes are short-lived and single-use.
- Pairing codes are hashed and not written to the audit record.
- Kiosk sessions use HttpOnly, Secure, SameSite=Strict cookies.
- VMS routes require exact-origin conditions for kiosk operations.
- Missing or stale kiosk status identity fails closed and can clear the kiosk cookie.
- QR tokens have server-side expiry and revoke on rotation or premises-session closure.
- Repeatedly presenting a valid QR token does not itself checkout a visitor.

Unverified:

- Safari and iPad cookie behavior with same-origin GET requests.
- Real kiosk reload behavior.
- Multiple-visitor concurrent check-in in Cloudflare.
- QR scanning behavior on target network and device combinations.

## 10. Staging environment status

- `wrangler.staging.toml` points to a staging name and a placeholder staging database UUID.
- `ALLOWED_ORIGINS` and WebAuthn origins are local HTTPS only.
- `chatbot/config.staging.js` intentionally disables both API URLs.
- The staging build is manifest-controlled and refuses unsafe source or staging-directory symlinks.
- The local HTTPS server passed filesystem containment and traversal tests.
- The staging environment is not operational until a separately approved staging Worker and D1 database exist.

No staging or production deployment was attempted.

## 11. Tests actually executed

| Check | Result |
|---|---|
| `cd chatbot/worker && npm test` | 45 passed, 0 failed |
| `cd chatbot/worker && python3 tests/migration_integrity_test.py` | 4 passed |
| `node --test scripts/tests/staging-containment.test.mjs` | 10 passed, 0 failed |
| `git diff --check` | Passed |

The test suites are mock/SQLite/local-server tests unless noted otherwise.

## 12. Features verified by source inspection

- Existing `/api/chat` dispatch.
- `/api/vms/*` dispatch.
- PIN, passkey, staff, kiosk, QR, session, and RBAC route presence.
- Exact-origin kiosk checks.
- Derived PIN and password credentials.
- Challenge expiry and single-use checks.
- Manual checkout reason and audit behavior.
- D1 placeholder status in production and staging Worker configuration.

## 13. Features verified by tests

- Closed and paused premises-session failures.
- QR lifecycle source protections.
- Kiosk and staff inactivity constants.
- Staff role source checks.
- CORS and exact-origin preflight checks.
- WebAuthn origin validation.
- One-time kiosk pairing behavior.
- Concurrent pairing, check-in, check-out, PIN, and passkey-related scenarios using mocks or SQLite.
- Staging staging-file symlink and traversal protection.
- Staging build URL containment.
- Manual checkout reason validation and audit batching source behavior.

These results do not prove live Cloudflare D1 or physical browser behavior.

## 14. Outstanding defects and uncertainties

1. Legacy passkey credentials created with `residentKey: "preferred"` have no explicit compatibility or re-enrolment path.
2. Migration 0005 and `PASSKEY_AUTH_RATE_LIMIT_KEY` are not ready for activation until explicitly approved.
3. Production Wrangler D1 database ID is a placeholder.
4. Staging D1 database UUID is a placeholder and staging API URLs are disabled.
5. Real D1 batch semantics and migration sequences require an approved staging database.
6. Real browser WebAuthn compatibility is untested.
7. Real same-origin kiosk cookie behavior across Safari/iPad and target browsers is untested.
8. Live concurrent Cloudflare behavior is untested.
9. Visitor data collection, retention, privacy, minors, media release, ownership verification, and PIN recovery require organisational approval.
10. Staff roster, initial roles, and operational reconciliation procedures require organisational approval.

## 15. Recommended next steps in priority order

1. Establish an approved staging D1 database and staging Cloudflare Worker; do not alter production.
2. Apply migrations 0001-0005 in an approved staging environment and verify the full sequence against D1.
3. Configure a staging-only passkey throttle secret and test passkey registration and authentication.
4. Add and test an explicit legacy-passkey compatibility or re-enrolment procedure.
5. Exercise kiosk pairing and status behavior in target browsers, especially iPad Safari.
6. Perform browser-level concurrent check-in, duplicate active-visit, checkout, QR rotation, and manual checkout tests.
7. Obtain organisational approval for visitor fields, privacy and retention, media release, minors, and recovery policy.
8. Only after staging and policy approval, prepare an explicit production deployment and migration plan.

## Recommended smallest safe implementation task

Do not begin a broad rewrite or feature expansion. The smallest safe next implementation task is to establish a documented, approved staging configuration baseline:

- Keep the existing staging API URLs disabled.
- Replace only staging placeholders after explicit approval.
- Define a staging database and migrations workflow.
- Add no production credentials or visitor data.
- Run the existing local suite again after configuration changes.

This task affects staging configuration only and must not change production Worker configuration or execute Cloudflare operations without separate approval.

## Remote operations performed

- No Cloudflare deployment or database operation.
- No migration application.
- No staff provisioning.
- No live endpoint request.
- No commit or push.
