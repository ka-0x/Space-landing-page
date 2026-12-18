# American Corner Mtaani VMS — Investor Demo Runbook

This walkthrough is for the staging VMS and synthetic records only. Staging
data persists and contains older test activity; never present its totals as
real Corner operations.

## Before the demonstration

### Staging environment

- Visitor interface: <https://american-spaces-chat-api-staging.american-corner-mtaani.workers.dev/visitor.html>
- Staff dashboard: <https://american-spaces-chat-api-staging.american-corner-mtaani.workers.dev/staff/dashboard.html>
- Worker: `american-spaces-chat-api-staging`
- Database: `ac-mtaani-vms-staging`
- Staging Wrangler config: `chatbot/worker/wrangler.staging.toml`
- Latest verified deployment: `c5f44298-6b4a-4007-83c2-e10058c25b2d`, deployed `2026-12-18T11:06:54.746Z`
- Migration state: `0001` through `0013` applied; no migrations pending

Verify the staging origin in each browser tab. Never use the production Worker
or `chatbot/worker/wrangler.toml` for this rehearsal.

### Accounts and private authentication

| Account | Role | Purpose |
|---|---|---|
| `staging-test-coordinator` | Coordinator | Event publication, assignment/escalation, attendance, reports, audit |
| `staging-test-secretary-20261217` | Secretary | Permitted attendance view and request processing |
| `staging-test-employee-20261217` | Synthetic Secretary employee record | Attendance correction target; use only the designated synthetic record |

Obtain staff passwords from the staging owner through an approved private
channel and enter them directly in the staging sign-in form. Do not put
passwords, PINs, pairing codes, session cookies, QR URLs/tokens, or visitor
phone numbers in this runbook, chat, screenshots, slides, or recordings.
Create or retrieve the synthetic visitor phone and PIN privately; retain them
only in an approved private credential store for the rehearsal.

During the 2026-12-18 staging release rehearsal, two temporary synthetic staff
accounts were created through the staging bootstrap helper because the existing
staging passwords were not available locally. Existing staff accounts were not
changed. The temporary accounts were disabled after the rehearsal and can no
longer authenticate. Their account IDs and usernames are recorded only in the
private release record, not in this public documentation. Their passwords were
kept only in a temporary private file, which was deleted, and are not stored in
this repository.

### Browser and synthetic data preparation

- Use a dedicated demo browser profile, signed out before starting. Open only
  the two staging URLs above; keep the address bar on screen when useful to
  establish the staging environment.
- Use synthetic identities and clearly labelled `DEMO —` event/request data.
  Keep the browser at a presentation-friendly zoom and close unrelated tabs.
- Reuse existing synthetic records when possible. The current staging data
  includes published rehearsal events, synthetic visitors/requests/RSVPs,
  synthetic staff attendance corrections, and their audit entries. Identify
  them by their synthetic labels; do not create duplicates or delete records.
- A new visitor plus PIN may be prepared through the visitor UI if the
  existing PIN is not privately available. Use a unique synthetic phone and
  keep the PIN privately; visitor PIN recovery is not self-service.
- Confirm that a demo kiosk is paired and the visitor check-in session is
  open. Only pair a new kiosk if necessary, using a synthetic device label.
- No direct D1 edits are part of demo preparation. Do not change real or
  unrelated attendance.

## Demonstration sequence

For a repeated rehearsal, reuse the prepared synthetic event/request/RSVP and
attendance audit entry. Do not repeat a correction on the already-corrected
staff record; if a fresh correction is needed, first arrange a separate,
clearly synthetic attendance record through the normal workflow.

| # | Role and what to open/do | What to show | Audience takeaway |
|---|---|---|---|
| 1 | No sign-in. Open the visitor URL. | The landing page and the First-time Visitor, Returning Visitor, Finish Account Setup, and Upcoming Programmes paths. | Visitors have a dedicated, simple entry point. |
| 2 | Coordinator, **Programmes and events**. Reuse the published synthetic rehearsal event; create and publish a new `DEMO —` event only if one is unavailable. | The event’s synthetic label, schedule, publication state, and location. | Coordinators can create and publish programme information. |
| 3 | Coordinator, staff dashboard and visitor page. Confirm the paired demo kiosk. If pairing is needed, create a synthetic kiosk, enter its one-time code only on the staging visitor page, then rotate/open a current QR. | The kiosk is paired and the current QR is accepted. A stale/rotated QR is rejected; never display or copy its token. | Kiosk setup and QR validation are tied to the staging environment. |
| 4 | Visitor, visitor page. Choose **First-time Visitor** and enter synthetic details. | The visitor sees **PENDING STAFF APPROVAL**. The page states that approval does not independently verify phone ownership and that the visitor cannot sign in or check in until setup is complete. | Registration is a request for in-person staff approval, not automatic access. |
| 5 | Secretary or Coordinator, staff dashboard. Search the synthetic visitor and choose **Approve in person**. Confirm the dialog, then give the one-time setup code to the visitor privately. | The visitor becomes approved with PIN setup required. The setup code expires after 15 minutes and is single-use; issuing a new code invalidates the previous one. | Staff approve registrations in person; approval is not phone-ownership verification. |
| 6 | Visitor, visitor page. Choose **Finish Account Setup**, enter the one-time code and a private PIN, then confirm. | **ACCOUNT SETUP COMPLETE**. Reusing the setup code is rejected. | One-time setup codes are single-use and time-limited. |
| 7 | Visitor, visitor page. Choose **Returning Visitor**, enter the same synthetic phone/PIN privately, then check in using the current QR and paired kiosk. | PIN authentication succeeds; the visitor sees the checked-in state; reload once to demonstrate session restoration. | Returning visitors can authenticate without registering again. |
| 8 | Visitor, visitor page. Choose **Check Out**, confirm, then **Finish**. | The checked-out confirmation followed by the signed-out landing page. The old session is rejected. | Checkout closes the visit; Finish ends the browser session. |
| 9 | Returning Visitor, visitor page. Enter the same synthetic phone/PIN privately. | PIN authentication succeeds again after check-out. | Returning visitors can authenticate after a completed visit. |
| 10 | Visitor, **Upcoming Programmes**. | The published synthetic event in the visitor listing. | Published staff event information is visible to visitors. |
| 11 | Signed-in synthetic visitor. Register for that event. | RSVP confirmation and the registered participant state. A repeated submission is duplicate-safe. | Visitors can RSVP; duplicate submissions do not create duplicate records. |
| 12 | Signed-in synthetic visitor. Open **Submit a question or request** and submit a clearly synthetic request. | The confirmation/reference. The interface states that no email was sent. | Requests are captured for staff follow-up; they are not delivered externally. |
| 13 | Secretary, staff dashboard. Open that synthetic request; update its allowed status, add a staff-only note, and record a response. | The stored request status, note, and response. | Secretaries can process requests, but notes/responses are not sent to the visitor. |
| 14 | Sign out Secretary; sign in Coordinator. Open the same request and assign it to the synthetic Secretary, then escalate it. | Updated assignment/escalation state and the audit entries. | Coordinator-only workflow is enforced by the API, not merely hidden in the UI. |
| 15 | Coordinator, event participant list. Mark the synthetic RSVP attended. | The participant changes to attended and an audit entry is created. | Staff can record attendance. This rehearsal action is synthetic workflow validation, not evidence that a future event took place. |
| 16 | Coordinator, staff attendance panel. Clock in, then clock out through the UI. | The created and closed synthetic attendance record. | Staff attendance is recorded through the dashboard. |
| 17 | Secretary, own permitted attendance view. Attempting to correct another employee's record must be denied; the API check for this rehearsal returned HTTP 403. Sign out, then sign in as Coordinator and correct only the designated synthetic record if a fresh record is staged. | Show the Coordinator correction and its persisted history. Do not repeat the correction on the already-corrected rehearsal record. | Secretary attendance access does not confer correction authority; Coordinator corrections are audited. |
| 18 | Coordinator, audit log. | The `attendance.corrected` entry: actor, affected synthetic employee, action, original/corrected timestamps, and audit timestamp. | Privileged changes are attributable and reviewable. |
| 19 | Coordinator, operational reports. | Report panels and audit activity; label the totals as retained staging/synthetic data. | The dashboard provides operational views, but staging totals are not real service metrics. |

Sign out of staff accounts and use **Finish** to close the visitor session.
Do not delete staging data or leave a visitor checked in on a shared device.

## Recovery instructions

- **Expired session:** Sign out and authenticate again using the appropriate
  staging account. For visitors, use the known synthetic phone/PIN. Never
  bypass authentication or use another person's session.
- **Staging Worker unavailable:** Check
  `/healthz` and `/api/vms/health` on the staging origin. If they do not
  respond successfully, stop the demo and contact the staging owner. Do not
  switch to production, change bindings, or modify the database.
- **Unexpected empty list:** Confirm the staging origin, role, filters, event
  publication state, and date range; refresh once. Reuse an existing synthetic
  record or have the owner prepare one through the normal UI. Do not create
  duplicates or delete records to make a list look populated.
- **Failed visitor check-in:** Confirm the current QR is unexpired, the kiosk
  is paired, the visitor session is valid, the visitor is approved with PIN
  setup complete, and capacity is available. Refresh the staging page and
  retry once only after checking whether the visit was already created. Do not
  bypass kiosk/QR checks or edit D1.
- **Pending visitor cannot sign in:** This is expected until a Secretary or
  Coordinator approves the registration in person and the visitor completes
  one-time PIN setup. Ask staff for a new setup code if the 15-minute code
  expires.
- **Failed request or RSVP:** Confirm the visitor session and that the event is
  published/open, then check whether the request/RSVP already exists before
  retrying. Preserve any reference shown. Do not bypass authorization or
  create repeated records.
- **Unexpected error:** Show only the user-facing message. Stop and record the
  staging URL, time, role, and synthetic record label for follow-up; do not
  expose tokens, internal API details, or stack traces to the audience.

## Known limitations

- Registration approval is an in-person staff action. There is no SMS/OTP or
  other independent phone-ownership verification. The interface states this.
- Request responses, programme reminders, and other demonstrated workflows
  do not send email, SMS, or messaging notifications.
- Visitor PIN recovery is not self-service; reception assistance is required.
- VMS programme records are not synchronized with the website's static Events
  section or an external calendar.
- Full passkey registration/authentication and self-revocation were not tested
  with a real or virtual authenticator in the browser. Visitors can revoke
  only their own passkeys. A successful revocation signs out all active
  sessions for that visitor; the visitor must sign in again. It does not
  affect other visitors' sessions. Staff have no passkey-revocation access;
  the API denies both Secretary and Coordinator staff sessions.
- The deployed Worker includes the local passkey concurrency fix and
  regression tests, but no live authenticator journey or live passkey
  revocation was performed during the 2026-12-18 rehearsal. Do not present
  passkey authentication or revocation as browser-verified.
- No separate revocation rate limit is configured. A successful action
  invalidates the visitor's active sessions; repeated requests for an already
  revoked or non-owned credential are safe no-ops. Existing PIN and passkey
  authentication rate limits remain in place.
- Physical iPad Safari, venue Wi-Fi, and on-site kiosk persistence were not
  tested. Desktop browser checks do not substitute for a physical device
  rehearsal.
- QR/kiosk pairing does not prove physical presence. Reports include retained
  synthetic and older staging activity and must not be presented as real
  operational metrics. Visit dates are grouped in UTC; staff attendance uses
  Africa/Nairobi time.

## Local verification commands

Run isolated checks from `chatbot/worker`:

```bash
npm test
python3 -m unittest discover -s tests -p 'test_*.py'
python3 tests/migration_integrity_test.py
npm run build
```

Run the staging containment check from the repository root:

```bash
node --test scripts/tests/staging-containment.test.mjs
```

These checks use local, synthetic, or mocked data. They do not authorize a
remote migration or deployment. Any authorized staging deployment must use
`wrangler.staging.toml` after confirming its D1 binding; never deploy
production as part of this demo.
