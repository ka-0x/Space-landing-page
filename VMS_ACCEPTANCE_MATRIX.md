# VMS Staging Acceptance Matrix

Scope: final investor-demo rehearsal against the staging Worker and staging
D1 only. Evidence is from the staging browser/API, the staging database, local
automated tests, and source tracing as identified below.

Statuses used: **READY**, **READY WITH LIMITATIONS**, **NOT READY**.

| Area | Status | Evidence and limitations |
|---|---|---|
| Overall investor demo | READY WITH LIMITATIONS | Visitor, staff request, programme, attendance, audit, and reporting paths were exercised in staging. Staff passkey revocation is disabled. Do not demonstrate passkey revocation on the currently deployed Worker: a local concurrency fix is tested but has not been deployed. Disclose the untested browser authenticator/iPad paths and missed capture of the Coordinator attendance-correction POST response. |
| Staging Worker and deployment | READY WITH LIMITATIONS | Staging Worker: `american-spaces-chat-api-staging`; D1: `ac-mtaani-vms-staging`; staging config only: `chatbot/worker/wrangler.staging.toml`. The latest deployed version remains `ad80d07a-e4ff-4195-b6d4-8ea7ffcdeec9`; it does not include the local concurrency fix. A staging-configured Wrangler dry-run confirmed the D1 binding and built successfully; no deployment was performed during this verification. |
| Staging health and migrations | READY | Post-deployment `/healthz` and `/api/vms/health` returned HTTP 200. Wrangler reported no migrations to apply; existing credential/session revocation columns required no schema change. |
| Automated tests and build | READY WITH LIMITATIONS | Final local verification: `npm test`: 154 passed, 0 failed; Python unittest suite: 91 passed; migration-integrity suite: 12 passed; visitor and staff esbuild bundles completed successfully. Targeted security tests cover kiosk revocation races, registration throttles and browser headers. The local code is not deployed to staging. |
| Visitor landing and presentation | READY | Visitor page loaded from the staging origin. Visible visitor text contained no debug messages, stack traces, or internal API details; no credentials or tokens were shown in the page. A closed-event RSVP returned HTTP 409 `event_registration_closed` and the UI showed a clear user-facing message. |
| Visitor loading, empty, and error states | READY | With the public events API safely intercepted (no D1 write), the loading indicator appeared, an empty response displayed “No programmes are currently published,” and a simulated HTTP 503 displayed a concise retry message without exposing API/stack details. The browser console's 503 entry was induced by this test. |
| Kiosk pairing and QR validation | READY | Paired staging kiosk was confirmed; QR rotation returned HTTP 200. The earlier staging QR validation check rejected a rotated QR with HTTP 403 `valid_qr_required`. QR/pairing values were not recorded. |
| First-time visitor registration and check-in | READY | A synthetic visitor registered using the current staging QR and paired kiosk; registration/check-in returned HTTP 201. Visitor status restored on reload. |
| Visitor checkout and returning PIN | READY | Synthetic visit checkout returned HTTP 200; **Finish** cleared the browser visitor session. The same synthetic visitor authenticated with the privately entered PIN (HTTP 200) and checked in again (HTTP 201). The final synthetic visit was checked out and the visitor session ended. |
| Visitor request submission | READY | Synthetic request submission returned HTTP 201. The visitor confirmation explicitly stated that no email was sent. The record was retained. |
| Secretary request processing and access control | READY | Secretary status update, staff-only note, and response each returned HTTP 200. Secretary assignment/escalation attempts returned HTTP 403; the API, not merely button visibility, denied them. No email or message was sent. |
| Coordinator request assignment and escalation | READY | Coordinator assignment and escalation of the same synthetic request each returned HTTP 200 and appeared in the audit activity. |
| Event creation, publication, and visitor listing | READY | Coordinator created and published `DEMO — Investor Rehearsal — 2026-12-18` (HTTP 201). Visitor events listing returned HTTP 200 and included the synthetic event. |
| RSVP and event attendance marking | READY WITH LIMITATIONS | Synthetic RSVP returned HTTP 201; a repeated RSVP was duplicate-safe in the prior staging check. Coordinator marked the synthetic RSVP attended (HTTP 200). The event was scheduled in the future, so this only validated the synthetic workflow; it is not evidence of real attendance. |
| Staff clock-in and clock-out | READY | Coordinator clock-in returned HTTP 201 and clock-out returned HTTP 200. The synthetic attendance row was closed through the normal UI workflow. |
| Secretary permitted attendance view | READY | Secretary attendance GET returned HTTP 200 with two permitted records. |
| Secretary denial of another employee's correction | READY | Direct correction API attempt for the designated synthetic employee returned HTTP 403 `forbidden`; the Secretary correction UI was not available. The denial did not alter the employee's record. |
| Coordinator correction persistence and audit | READY WITH LIMITATIONS | Coordinator corrected the same synthetic Secretary attendance record in the UI. D1 showed state version 2 and correction count 2 (one correction pre-existed). The new `attendance.corrected` audit entry identifies the Coordinator actor, affected synthetic employee, correction/action, reason, original and corrected timestamps, and audit time `2026-12-17T13:36:00.751Z`; corrected clock-in is `2026-12-17T08:25:00.000Z` (original `2026-12-17T08:26:31.306Z`). The UI-triggered POST response was not captured during that real correction, so the exact Coordinator response is not claimed. A later UI-only test intercepted the POST with HTTP 200, confirmed “Attendance correction saved and audited,” and made no D1 change. |
| Coordinator correction feedback and responsive layout | READY | After a no-cache reload of the deployed bundle, an intercepted correction response displayed the success status. Staff layout was checked at 360, 390, 430, 768, 1024, 1366, and 1920px with Coordinator request controls open; no horizontal overflow remained. |
| Visitor responsive layout | READY | Visitor layout was checked at 360, 390, 430, 768, 1024, 1366, and 1920px with no horizontal overflow. |
| Audit log and operational reports | READY | Coordinator audit/report views and reports API returned HTTP 200. The audit showed the synthetic request, RSVP attendance, clock, and correction activity. Report totals include retained test data and are not real operating metrics. |
| Passkey registration and ownership model | READY WITH LIMITATIONS | Local cryptographic tests pass. Registration requires a visitor session and a single-use challenge expiring in five minutes; final credential insertion rechecks that session. Credentials are associated with `visitor_id`; verification checks origin/RP and user verification. No authenticator-based browser journey was performed. The local changes are not deployed. |
| Visitor self-revocation and cross-visitor isolation | READY WITH LIMITATIONS | Local API tests verify Visitor A can revoke A's passkeys, cannot revoke Visitor B's credentials even when supplying B's `visitorId`, and cannot affect B's sessions. Unauthenticated requests are denied in tests and the unauthenticated staging endpoint returned HTTP 403. Secretary and Coordinator API requests are denied in the authenticated test harness; the deployed staff bundle contains no revoke control or endpoint. No live staging visitor credential was revoked. |
| Revocation session invalidation and audit | READY WITH LIMITATIONS | Local tests verify sequential revocation invalidates the affected visitor's sessions, preserves other visitors' sessions, and writes hashed credential-reference audits. New deterministic interleaving tests verify authentication cannot create a session after a credential is revoked, sessions created before revocation commits are invalidated, and revoke-all catches registrations that race with credential discovery. These tests use MockD1 plus a SQLite SQL smoke check; staging still runs the prior version, so the concurrency fix is not verified live. |
| Concurrent passkey registration/authentication and revocation | NOT READY | The local fix guards registration and authentication writes against revoked sessions/credentials and makes revoke-all sweep credentials in the same D1 batch as session invalidation. Local tests and a Wrangler dry-run pass, but the fix has not been deployed to staging; do not claim deployed concurrency protection. |
| Revocation rate limiting and repeated requests | READY WITH LIMITATIONS | No separate revocation rate limit was added: the operation requires an authenticated visitor session and successful revocation terminates that visitor's sessions; unknown, non-owned, and already-revoked credentials are idempotent no-ops without audit writes. Existing PIN and passkey-authentication throttles remain unchanged (passkey options: 5 per normalized phone and 30 per IP per 15-minute window). |
| Staff-assisted passkey revocation | READY | No staff role can revoke a visitor's passkeys. This is enforced by the API; the staff UI no longer exposes controls or credential identifiers. Any future staff-assisted workflow requires an explicit product authorization policy and server-side enforcement first. |
| Full passkey authentication with an authenticator | NOT READY | No real or virtual authenticator registration/sign-in was performed. Automated cryptographic and throttling tests do not substitute for a browser authenticator journey. |
| Physical iPad Safari and venue network | NOT READY | No physical iPad, Safari cookie persistence, venue Wi-Fi, or on-site kiosk-persistence test was available. Desktop viewport checks are not a substitute. |
| Notifications and external event synchronization | READY WITH LIMITATIONS | Request UI explicitly confirmed no email; request responses/reminders are not delivered by email, SMS, or messaging. VMS events are not synchronized with the website's static Events section or an external calendar. |
| Worker live-log inspection | NOT READY | Live Wrangler log tail remained unverified; the prior audit could not maintain the Cloudflare connection (`ETIMEDOUT`/`ENETUNREACH`). The deliberate browser 403/409 cases and test-induced 503 were not treated as application failures. |
| Production isolation and worktree preservation | READY | Only staging config/service was used. No production change, commit, push, reset, clean, or staging-record deletion occurred. Existing dirty worktree changes were preserved. The synthetic visitor was checked out and signed out through the UI. |

## Passkey revocation policy

Passkey revocation is visitor self-service only. The visitor ID is taken from
the authenticated server-side session; request-body visitor IDs are ignored.
Staff have no revocation endpoint access or UI controls. A successful
revocation invalidates all active sessions for the affected visitor, while
leaving other visitors' credentials and sessions untouched. Repeated or
non-owned credential requests return the same success-shaped response without
changing data or writing an audit row, avoiding credential-existence
disclosure.

No separate revocation rate limit was added. This authenticated, owner-scoped
action terminates the caller's active sessions and has idempotent no-op
behavior; existing authentication throttles remain. Any future staff-assisted
support action would require an explicit product decision and enforced
server-side scope, not a broad staff-wide capability.

## Remaining sign-off conditions

1. Capture the actual successful Coordinator attendance-correction API
   response on a future fresh synthetic attendance record; do not make
   another correction to the already-corrected record just to fill this
   evidence gap.
2. Perform an approved authenticator journey and physical iPad/Safari/network
   rehearsal, or keep those capabilities explicitly outside acceptance.
3. Retry live Worker log inspection when Cloudflare connectivity is available.

Synthetic visitor, request, RSVP, event, attendance, correction, and audit
records remain in staging. Do not reset or bulk-delete them; identify
synthetic activity in any presentation.
