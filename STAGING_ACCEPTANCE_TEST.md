# Staging Acceptance Test Checklist

Staging URL: https://american-spaces-chat-api-staging.american-corner-mtaani.workers.dev
Worker version: c829f560-b967-4b20-bc0b-ec9a24bd863c
Automated baseline: Worker 231 passed, Playwright 28 passed.

Status legend: PASS / FAIL / BLOCKED / NOT RUN.

## A. Coordinator

### A1 Coordinator authentication
- Preconditions: Coordinator account exists; staging URL reachable.
- Action: Sign in at staging URL with coordinator credentials.
- Expected: Authenticated session; dashboard loads with coordinator role.
- Actual: NOT RUN
- Status: BLOCKED (needs coordinator credentials)
- Evidence: 

### A2 Secretary account provisioning
- Preconditions: Coordinator signed in.
- Action: Create a staging secretary account from dashboard.
- Expected: Account created; temporary credentials delivered securely; role secretary.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### A3 Kiosk pairing
- Preconditions: Coordinator signed in; kiosk device available.
- Action: Pair a staging kiosk via dashboard flow.
- Expected: Kiosk paired; pairing token issued; status paired.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### A4 Kiosk activation
- Preconditions: Kiosk paired.
- Action: Activate kiosk and confirm online status.
- Expected: Kiosk active; session available.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### A5 Check-in session creation
- Preconditions: Kiosk active.
- Action: Start a check-in session from kiosk.
- Expected: Session created; QR scan available.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### A6 QR generation and validation
- Preconditions: Active check-in session.
- Action: Generate fresh QR token; verify status OPEN, not expired/revoked.
- Expected: Token OPEN and valid.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

## B. First-time visitor

### B1 QR scanning
- Preconditions: Valid OPEN QR token displayed.
- Action: Scan QR with visitor device.
- Expected: Registration form opens.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### B2 Self-service registration
- Preconditions: QR scanned.
- Action: Submit registration form.
- Expected: HTTP 201; visit created; checkoutAvailable true; HttpOnly checkout cookie set.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### B3 Check-in
- Preconditions: Registration submitted.
- Action: Confirm check-in completion.
- Expected: Visitor status INSIDE; audit entry created.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### B4 Checkout availability after refresh
- Preconditions: Registration completed.
- Action: Reload visitor page; call /api/vms/checkout-status.
- Expected: {"checkoutAvailable":true}; Cache-Control no-store.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### B5 Checkout in second browser tab
- Preconditions: Active checkout cookie.
- Action: Open second tab; verify availability; attempt checkout.
- Expected: Only one checkout succeeds; second returns 403 checkout_credential_used.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### B6 Successful checkout
- Preconditions: Active checkout token; CSRF cookie+header equal; allowed Origin.
- Action: POST /api/vms/check-out with confirmed true.
- Expected: HTTP 200; visit CHECKED_OUT; token consumed.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### B7 Duplicate checkout rejection
- Preconditions: Token already consumed.
- Action: Retry checkout with same cookie.
- Expected: HTTP 403 checkout_credential_used; no duplicate audit.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

## C. Returning visitor

### C1 Authentication
- Preconditions: Existing visitor with phone/PIN.
- Action: Authenticate via PIN.
- Expected: Session issued; no token leakage.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### C2 Check-in
- Preconditions: Authenticated returning visitor.
- Action: Check in via kiosk QR.
- Expected: New visit created.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### C3 Checkout
- Preconditions: Active visit.
- Action: Self-service checkout.
- Expected: HTTP 200; visit CHECKED_OUT.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### C4 Invalid credentials
- Preconditions: None.
- Action: Submit wrong PIN.
- Expected: HTTP 401/403; no session.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### C5 Expired credentials
- Preconditions: Expired token/session.
- Action: Attempt checkout.
- Expected: HTTP 403; credentials cleared.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

## D. Secretary and coordinator

### D1 Visitor search
- Preconditions: Secretary signed in.
- Action: Search visitors.
- Expected: Results scoped to role; no sensitive data leaked.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### D2 Active visit inspection
- Preconditions: Active visits exist.
- Action: Inspect active visit details.
- Expected: Details visible per role.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### D3 Staff-assisted checkout
- Preconditions: Secretary signed in; active visit.
- Action: Perform staff-assisted checkout.
- Expected: Visit CHECKED_OUT; audit entry with staff actor.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### D4 Checkout-token revocation
- Preconditions: Active visit with token.
- Action: Revoke token from dashboard.
- Expected: Token revoked_at set; subsequent checkout rejected.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### D5 Role restrictions
- Preconditions: Secretary and coordinator accounts.
- Action: Secretary attempts coordinator-only action.
- Expected: HTTP 403.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### D6 Audit-log verification
- Preconditions: Actions performed.
- Action: Review audit log.
- Expected: Entries consistent; no deletion.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

## E. Security and data integrity

### E1 Invalid QR rejection
- Preconditions: None.
- Action: Submit invalid QR token.
- Expected: HTTP 400/403; no visit created.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### E2 Expired QR rejection
- Preconditions: Expired QR token.
- Action: Register with expired token.
- Expected: Rejected; no visit.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### E3 Revoked QR rejection
- Preconditions: Revoked QR token.
- Action: Register with revoked token.
- Expected: Rejected; no visit.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### E4 Duplicate registration
- Preconditions: Visitor already checked in.
- Action: Re-register same phone.
- Expected: Handled per duplicate-phone policy; no duplicate active visit.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### E5 Concurrent check-in
- Preconditions: Same QR used twice rapidly.
- Action: Submit two registrations concurrently.
- Expected: One succeeds; other rejected or idempotent.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### E6 Concurrent checkout
- Preconditions: Same token used twice rapidly.
- Action: Submit two checkouts concurrently.
- Expected: One succeeds; other 403.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### E7 Capacity enforcement
- Preconditions: Capacity set low.
- Action: Register beyond capacity.
- Expected: Rejected when full.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

### E8 Audit integrity
- Preconditions: Prior audit entries exist.
- Action: Verify no deletion/modification after tests.
- Expected: Audit history intact.
- Actual: NOT RUN
- Status: BLOCKED
- Evidence: 

## Automated checks already passing
- Worker: 231 passed.
- Playwright: 28 passed.
- Syntax: src/vms.js, src/index.js ok.
- Staging assets: no production API references.
- CSP strict.