# VMS Staging Acceptance Matrix

Scope: staging Worker and staging D1 only, verified on 2026-12-18. Evidence is
from the staging browser/API, the staging database, local automated tests, and
source tracing as identified below.

Statuses used: **READY**, **READY WITH LIMITATIONS**, **NOT READY**.

| Area | Status | Evidence and limitations |
|---|---|---|
| Overall investor demo | READY WITH LIMITATIONS | The new registration → pending approval → one-time PIN setup → PIN login → kiosk/QR check-in → check-out flow was exercised in staging with synthetic data. Staff request, programme RSVP, attendance correction, audit and reporting paths were also exercised. Passkey authenticator journeys and physical iPad/Safari remain unverified. |
| Staging Worker and deployment | READY | Staging Worker: `american-spaces-chat-api-staging`; D1: `ac-mtaani-vms-staging`; staging config only: `chatbot/worker/wrangler.staging.toml`. Dry run confirmed Worker, D1 and `../../.staging-site` assets. Deployed version `c5f44298-6b4a-4007-83c2-e10058c25b2d`; deployment created `2026-12-18T11:06:54.746Z` (version created `2026-12-18T11:06:53.525Z`). No production resource or config was used. |
| Staging health and migrations | READY | Post-deployment `/healthz` and `/api/vms/health` returned HTTP 200. Remote migration history contains `0001` through `0013`; Wrangler reported no migrations to apply. `PASSKEY_AUTH_RATE_LIMIT_KEY` exists as a Worker secret; its value was not read. |
| Automated tests and build | READY | `npm test`: 154 passed, 0 failed. Python unittest discovery: 91 passed. Migration-integrity suite: 12 passed. Staging-containment suite: 10 passed. `npm run build` completed and source bundles were unchanged. Staging build marker, staging config references, bundle hashes, allowlist and image copies were verified. |
| Visitor landing and presentation | READY WITH LIMITATIONS | Visitor page loaded from the staging origin in headless Chromium and showed the new registration, returning, PIN setup and programme paths. Responsive layout and visual presentation were not re-checked in this rehearsal. |
| Visitor registration and pending approval | READY | Synthetic first-time registration created a pending account. Pending PIN sign-in returned HTTP 401; pending status and check-in attempts returned HTTP 404. The visitor interface states that approval does not independently verify phone ownership and that sign-in/check-in are blocked until setup completes. |
| Staff registration approval | READY | Secretary approved the first synthetic visitor in person through the dashboard. Coordinator approved a second synthetic visitor through the dashboard. The approval dialog states that approval does not independently verify phone ownership. |
| One-time PIN setup | READY | Secretary issued a one-time setup code; issuing a new code invalidated the previous code (HTTP 401). The visitor completed PIN setup in the UI. Reusing the setup code returned HTTP 401. Stored setup tokens had an approximately 15-minute lifetime (899 seconds measured with SQLite date precision). |
| Visitor PIN authentication | READY | The synthetic visitor signed in with the new PIN through the Returning Visitor UI, and signed in again after check-out. |
| Kiosk pairing and QR validation | READY | Coordinator provisioned a one-time kiosk pairing code; the visitor browser paired with it. Coordinator created a current QR session; the visitor checked in using the paired kiosk and current QR. QR/pairing values were not recorded. |
| Visitor check-in, check-out and session termination | READY | Visitor check-in and check-out succeeded through the UI. **Finish** cleared the browser session; the old visitor token was rejected (HTTP 404) after termination. |
| Visitor request submission | READY | Synthetic request submission succeeded through the UI. The confirmation explicitly stated that no email was sent. |
| Secretary request processing and access control | READY | Secretary updated status, added a staff-only note, and recorded a response through the UI. Secretary UI hid Coordinator-only panels. Direct Secretary API calls to assignment, escalation, kiosk provisioning, staff accounts, event creation, attendance correction and reports returned HTTP 403. |
| Coordinator request assignment and escalation | READY | Coordinator assigned the synthetic request to the synthetic Secretary and escalated it through the UI. Audit actions `request.assigned` and `request.escalated` were present. |
| Programme event creation, publication and RSVP | READY WITH LIMITATIONS | Coordinator created and published a synthetic `DEMO —` event through the UI. Visitor listing showed the event and RSVP succeeded through the UI; a repeated RSVP was duplicate-safe (HTTP 200). Marking event participation attended was not re-run in this rehearsal. |
| Staff clock-in and clock-out | READY | Coordinator clock-in/out and Secretary clock-in/out were recorded through the dashboard. |
| Attendance correction and audit trail | READY | Coordinator corrected the synthetic Secretary's open attendance record through the UI with a reason. The UI reported “Attendance correction saved and audited.” Audit data contained `attendance.corrected`. |
| Operational reports and audit | READY | Coordinator reports panel loaded and reports API returned HTTP 200. Audit data contained correction, approval and request actions. Totals include retained synthetic and older staging activity and are not real operating metrics. |
| Registration rate limiting | READY | Registration succeeded with `PASSKEY_AUTH_RATE_LIMIT_KEY` configured; no missing-configuration HTTP 503 occurred. `visitor_registration_throttles` contained IP and phone scope rows after the rehearsal. |
| Unauthorized registration approval | READY | Unauthenticated approval request returned HTTP 403. A visitor session token attempting staff approval returned HTTP 403. |
| Passkey registration, authentication and revocation | NOT READY | Local cryptographic and concurrency tests pass and the deployed Worker includes the local fix, but no real or virtual authenticator browser journey was performed. Do not claim passkey authentication or revocation as browser-verified. |
| Physical iPad Safari and venue network | NOT READY | No physical iPad, Safari cookie persistence, venue Wi-Fi, or on-site kiosk-persistence test was available. Desktop/headless browser checks are not a substitute. |
| Notifications and external event synchronization | NOT READY | No email, SMS, or messaging notifications are sent. Visitor PIN recovery is not self-service. VMS events are not synchronized with the website's static Events section or an external calendar. |
| Phone ownership verification | NOT READY | There is no SMS/OTP or other independent phone-ownership verification. Staff approval is an in-person action only; the interface states this limitation. |
| Physical presence proof | NOT READY | QR/kiosk pairing does not provide cryptographic proof of physical presence. |
| Worker live-log inspection | NOT READY | Live Wrangler log tail was not performed in this rehearsal. |
| Production isolation and worktree preservation | READY | Only staging config/service was used. No production change, push, merge, rebase, reset, clean, or staging-record deletion occurred. The verified backup remained unchanged (SHA-256 `d03d799fb0b5c3859e42b8caaa91cba6ecc9f787c8c6800206df6a3eb8ab3508`). Release documentation is committed separately; Wrangler dependency changes remain uncommitted. |

## Rehearsal notes

- The 2026-12-18 rehearsal used headless Chromium with separate staff and
  visitor browser profiles and synthetic records only.
- Two temporary synthetic staff accounts were created through the staging
  bootstrap helper because existing staging passwords were not available
  locally. Existing staff accounts were not changed. The temporary accounts
  were disabled after the rehearsal, their active sessions were revoked, and
  their attendance history was preserved. Their account IDs and usernames are
  recorded only in the private release record, not in this public documentation.
  Their passwords were kept only in a temporary private file, which was deleted,
  and are not stored in the repository.
- Synthetic visitors, events, requests, RSVPs, attendance records and audit
  entries from the rehearsal remain in staging. Do not reset or bulk-delete
  them; identify synthetic activity in any presentation.
- The rehearsal created more than one synthetic event and kiosk across retries.
  They are clearly labelled `DEMO —` and are retained as staging test data.

## Remaining sign-off conditions

1. Perform an approved real authenticator passkey registration,
   authentication and revocation journey, or keep passkey capabilities
   explicitly outside acceptance.
2. Perform a physical iPad/Safari/venue-network rehearsal.
3. Retry live Worker log inspection when Cloudflare connectivity is available.
4. Optionally re-run event participation attendance marking and responsive
   layout checks before an investor session if those visuals are required.
