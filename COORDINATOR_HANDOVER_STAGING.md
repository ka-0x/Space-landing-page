# Coordinator Handover — Staging VMS

Staging URL: https://american-spaces-chat-api-staging.american-corner-mtaani.workers.dev
Worker version: c829f560-b967-4b20-bc0b-ec9a24bd863c
Branch: release/staging-vms (uncommitted working tree preserved)

## Coordinator steps
1. Open the staging application URL above.
2. Sign in with your existing authorized coordinator account. Never share the password in chat, logs, or Git.
3. If needed, provision a staging secretary account from the staff dashboard (coordinator role only).
4. Pair and activate a staging kiosk following the dashboard kiosk flow.
5. Generate a fresh staging QR token from the dashboard.
6. Confirm the QR token status is OPEN, valid, and not expired or revoked.
7. Notify the testing team that staging is ready for acceptance tests.

## Security rules
- Do not send passwords or QR tokens through public chat.
- Do not use production accounts or data for staging tests.
- No backdoor accounts; staff authorization is enforced server-side.

## What dev team can verify now (no coordinator needed)
- Visitor page, staff dashboard, health endpoint HTTP 200.
- Strict CSP active.
- Checkout-status endpoint: no cookie/invalid cookie returns {"checkoutAvailable":false}, Cache-Control: no-store.
- Legacy body.checkoutToken returns HTTP 400.
- CSRF/Origin validation on cookie-based checkout.
- Worker tests: 231 passed. Playwright: 28 passed (run locally).
- No raw token or hash in checkout-status responses.

## What requires coordinator participation
- Kiosk pairing and activation.
- Fresh QR token generation and validation.
- Secretary account provisioning.
- End-to-end visitor registration and self-service checkout with a live QR token.
- Staff-assisted checkout and audit verification.
EOF