# American Corner Mtaani

**Create. Connect. Collaborate.**

*A digital gateway to learning, innovation, creativity, and collaboration.*

**[Visit the Live Website](https://ka-0x.github.io/Space-landing-page/)** · **[View GitHub Repository](https://github.com/ka-0x/Space-landing-page)** · **[View Hackathon Pitch Deck](https://drive.google.com/drive/folders/1wopIMfjMsQ40po7bKKH5dxjavcT9sVxV?usp=drive_link)**

---

## About American Corner Mtaani

**American Corner Mtaani** is a vibrant hub for innovation and learning, powered by the **U.S. Embassy Nairobi** and hosted by the **Kenya National Library Service (KNLS)**.

The partnership connects the community with global opportunities, educational resources, technology, and local expertise.

The Corner is guided by three core pillars:

- **Create** — Encouraging creativity, innovation, and hands-on exploration.
- **Connect** — Bringing people together through communities, networks, and opportunities.
- **Collaborate** — Supporting shared learning, projects, and meaningful partnerships.

## About the Project

This repository contains the official website for American Corner Mtaani.

The website serves as a digital entry point for visitors to discover the Corner, explore its programmes, learn about upcoming events, find opportunities to participate, and access relevant contact information.

It is built as a responsive, single-page web experience using standard HTML, CSS, and JavaScript, with an integrated AI-assisted chatbot.

## Features

### Website Experience

- **Six navigable sections:** Home, About, Programs, Events, Visit, and Contact.
- **Interactive homepage:** Full-screen photo carousel with headline content.
- **Slide navigation:** Previous and next controls, clickable navigation indicators, and top navigation.
- **Keyboard navigation:** Arrow-key support for navigating between sections.
- **Touch navigation:** Swipe gestures for mobile visitors.
- **Automatic progression:** Timed slide transitions with an animated progress indicator.
- **Pause controls:** Automatic progression pauses on hover or focus, while the chatbot is open, or when manually paused.
- **Responsive design:** Layouts adapt to mobile, tablet, and desktop screens.
- **Accessibility considerations:** Includes reduced-motion support and accessible interaction labels.

### AI-Assisted Visitor Support

The website includes a floating chatbot interface connected to a separately deployed Cloudflare Worker.

The chatbot helps visitors:

- Discover information about American Corner Mtaani.
- Explore programmes, activities, and opportunities.
- Find answers to common visitor questions.
- Access relevant information through a conversational interface.

### Visitor Information

Dedicated website sections help visitors discover:

- The Corner's mission and offerings.
- Programmes and educational opportunities.
- Events and activities.
- Visiting information.
- Contact details and ways to get involved.

## Technology Stack

| Component                      | Technology         |
| ------------------------------ | ------------------ |
| Frontend structure             | HTML5              |
| Styling and responsive layouts | CSS3               |
| Browser-side interactions      | JavaScript         |
| Chatbot backend                | Cloudflare Workers |
| Version control                | Git                |
| Source repository              | GitHub             |
| Website hosting                | GitHub Pages       |

The frontend is intentionally lightweight and does not require a frontend build system or package installation for basic local development.

## Project Structure

```text
Space-landing-page/
│
├── index.html
│
├── styles.css
│
├── main.js
│
├── chatbot/
│   ├── chatbot.js
│   │
│   └── worker/
│       └── Cloudflare Worker backend
│
└── assets/
    └── Website images and supporting assets
```

The structure above highlights the primary project components. Additional supporting files may be present in the repository.

## Running Locally

The website is a static frontend and can be previewed locally without installing additional frontend dependencies.

### 1. Clone the repository

```bash
git clone https://github.com/ka-0x/Space-landing-page.git
```

### 2. Enter the project directory

```bash
cd Space-landing-page
```

### 3. Start a local development server

If Python 3 is installed:

```bash
python3 -m http.server 8000
```

### 4. Open the website

Visit:

```text
http://localhost:8000
```

**Note:** The chatbot connects to a separately deployed Cloudflare Worker. Running the frontend locally does not automatically start the chatbot backend.

## Deployment

### Frontend

The original website is hosted on GitHub Pages. This repository is a fork of the original project.

| Resource | Address |
|---|---|
| Live website (original) | https://cordoe.github.io/Space-landing-page/ |
| Original repository | https://github.com/Cordoe/Space-landing-page |
| My fork | https://github.com/ka-0x/Space-landing-page |
| Original deployment branch | `main` |

Changes pushed to the deployment branch are published through GitHub Pages. Deployment may take a few minutes.

### Chatbot Backend

The chatbot backend is deployed independently using **Cloudflare Workers**.

Frontend-only changes generally do not require a new Worker deployment. Changes to the Worker source code or configuration must be deployed separately.

### Visitor Management

The visitor check-in page is `visitor.html`; the staff dashboard is `staff/dashboard.html`. Use `chatbot/config.staging.js` and `chatbot/worker/wrangler.staging.toml` for explicitly authorized staging work. Keep production Worker configuration, databases, secrets, and deployments untouched. Local tests must not contact Cloudflare.

The staging Worker currently runs version `c5f44298-6b4a-4007-83c2-e10058c25b2d` (deployed `2026-12-18T11:06:54.746Z`). Staging migrations `0001` through `0013` are applied and no migrations are pending.

Run the isolated local checks from `chatbot/worker` with `npm test` and `python3 tests/migration_integrity_test.py`. Run `node --test scripts/tests/staging-containment.test.mjs` from the repository root for the staging containment check. These tests use fictional data and SQLite or mocked D1; they do not provision or connect to Cloudflare.

#### VMS feature completion matrix

| Area | Status | Evidence and limitations |
|---|---|---|
| Visitor registration, pending approval, one-time PIN setup, PIN sign-in, check-in/out, session handling | READY | D1-backed; protected by visitor sessions, paired kiosk and live QR rules. Staging browser rehearsal covers pending registration, Secretary and Coordinator approval, 15-minute single-use PIN setup code, PIN setup, returning PIN sign-in, check-in/out and session termination. Approval does not verify phone ownership. |
| Kiosk provisioning, pairing, revocation and QR rotation | READY WITH LIMITATIONS | Server-side sessions and short-lived single-use pairing. Verified on the staging Worker origin in the integrated browser; target iPad Safari behavior still needs on-device verification. Not proof of physical presence. |
| Visitor requests and staff follow-up | READY | Session-owned submissions; safe retry/idempotency; role-checked updates, history and audit. Responses are recorded only and are not emailed or messaged. |
| Staff accounts and role enforcement | READY | Coordinator account-management UI; Secretary and Coordinator boundaries enforced by API. Staging accounts are synthetic demo accounts. |
| Staff attendance | READY WITH LIMITATIONS | Staging browser acceptance covers clock-in/out, own records, Coordinator team review, and an audited correction to a second synthetic staff account. Schedule/holiday policy needs operational review; attendance records are not a payroll system. |
| Programme events and participation | READY WITH LIMITATIONS | Staging browser acceptance covers Coordinator event create/publish, visitor listing and RSVP, and duplicate-safe registration. Event attendance marking was verified in an earlier staging check but not re-run in the 2026-12-18 rehearsal. This is separate from the static website Events section; they are not synchronized. Synthetic test events are explicitly labelled. |
| Operational reports and audit review | READY WITH LIMITATIONS | Coordinator-only live D1 aggregates and recent audit events were verified in staging, including updates from event participation and attendance correction; Secretary access is denied. Dates are labelled UTC for visit counts and Africa/Nairobi for attendance; staging and synthetic activity must not be presented as real operational statistics. No export or historical trend dashboard is provided. |
| Notifications, email/SMS, phone-ownership verification and visitor self-service PIN recovery | NOT READY | Request responses do not send messages. There is no SMS/OTP phone-ownership verification; staff approval is in person only. PIN recovery is intentionally unavailable; visitors must ask reception for assistance. |
| Passkey authentication and revocation | NOT READY | Local cryptographic and concurrency tests pass and the deployed Worker includes the local fix, but no real authenticator browser journey was performed. Do not present passkey authentication or revocation as browser-verified. |

Visitors with an active session can submit a request from the visit-status page. Requests are stored in `visitor_requests`, with staff activity in `visitor_request_events`. Submissions include an idempotency key so safe retries return the original request rather than creating duplicate requests. Secretaries and Coordinators can review requests, change status, add internal notes, and record a response. Only Coordinators can assign work or escalate priority. History records the actor identity and role. Internal notes and recorded responses are staff-only; recording a response does not send an email or message. Migrations `0008_visitor_requests.sql`, `0009_visitor_request_history_actions.sql`, and `0010_request_idempotency_actor_roles.sql` provide the request and history schema.

Kiosk devices are provisioned by a Coordinator with a short-lived, single-use pairing code. Pairing creates a server-side session and an `HttpOnly`, `Secure`, `SameSite=Strict` cookie; no reusable kiosk secret belongs in frontend configuration. Kiosk pairing, status authentication, provisioning, and device revocation fail closed unless the page and API have the exact same origin. A missing `Origin` on the status GET is not treated as proof of kiosk identity: the page reports unpaired and clears the kiosk cookie. Cross-origin `workers.dev` and GitHub Pages arrangements fail closed because browsers may block third-party cookies. Staging pairing was browser-tested on the staging Worker origin; target iPad Safari must still be verified before an on-site presentation. The kiosk/QR workflow is not cryptographic proof of physical presence.

The staff bootstrap helper creates password-hash SQL in a restricted temporary directory outside the repository and does not execute it. Review its output and target before any use; after an approved use, remove it with `node chatbot/worker/provision-staff.mjs --cleanup <exact-output-path>`. Cleanup accepts only the recognized generated SQL path in its private temporary directory and refuses unexpected files. The helper validates configuration names and UUID format but cannot independently verify a database ID against Cloudflare. Use fictional `Staging Test` identities only.

Visitor kiosk sessions expire after 15 minutes of inactivity and 12 hours absolute lifetime. Staff sessions expire after 30 minutes of inactivity and 12 hours absolute lifetime. Staff authentication locks an account for 15 minutes after five failed attempts and locks an IP hash for 15 minutes after 30 login requests in a 15-minute window; stale IP hashes are cleaned up on a subsequent login attempt after 24 hours.

### Migration 0003 read-only preflight

An authorised local SQLite copy can be checked without applying migrations or modifying the copy:

```bash
python3 chatbot/worker/tools/migration_0003_preflight.py \
  --database /absolute/path/to/authorised-copy.sqlite \
  --output preflight-report
```

The checker opens the database with SQLite URI `mode=ro` and `PRAGMA query_only=ON`. It reports `BLOCKED` for confirmed migration constraints or integrity risks, `REVIEW REQUIRED` for schema drift or an unknown/partial migration state, and `READY FOR HUMAN APPROVAL` only when the implemented checks pass and the schema matches the expected pre-0003 state. It can generate unique report filenames but never repairs records or silently overwrites explicitly named reports.

`READY FOR HUMAN APPROVAL` is not migration approval. Do not interpret it as permission to apply Migration 0003. A verified backup, restore test, migration review, and explicit human approval are still required.

Exit codes are `0` only for `READY FOR HUMAN APPROVAL`, `1` for `BLOCKED` or `REVIEW REQUIRED`, and `2` when the database or reports cannot be accessed safely.

QR tokens are reusable by multiple visitors within their valid session and expire after 15 minutes by default. Rotating a token revokes the previous token; closing a session revokes its tokens. Staff approve visitor registrations in person; this does not independently verify phone ownership. Visitor registration is limited to 30 attempts per client IP and five attempts per normalized phone number per 15-minute window using `PASSKEY_AUTH_RATE_LIMIT_KEY`. PIN recovery, media-release policy, and visitor-data retention remain organisational approval decisions.

Passkey authentication options use discoverable credentials so the unauthenticated options response does not disclose registered credential identifiers. The Worker issues the same options shape for unknown, non-passkey, and passkey-enabled phone numbers; registration therefore requires discoverable credentials. Configure `PASSKEY_AUTH_RATE_LIMIT_KEY` as a Worker secret with at least 32 characters before enabling the passkey options endpoint. It is used to HMAC normalized phone numbers and client IPs for persistent throttling (five requests per phone and 30 per IP per 15-minute window); expired throttle records are pruned on requests and a database trigger caps this table at 50,000 rows. Migration `0005_passkey_auth_throttles.sql` is part of the staging migration history. Local tests never apply remote migrations or configure Worker secrets.

See [VMS_INVESTOR_DEMO.md](./VMS_INVESTOR_DEMO.md) for the staging walkthrough, demo usernames, safe synthetic-data preparation and limitations. See [VMS_ACCEPTANCE_MATRIX.md](./VMS_ACCEPTANCE_MATRIX.md) for the independent staging audit results and follow-up items.

Visitors whose older non-discoverable passkey cannot sign in can authenticate with their PIN and add a new discoverable passkey from their visit-status screen. Adding one does not remove existing passkeys; removal remains an explicit visitor action.

Staff manual check-out requires a trimmed, non-empty reason of at most 500 characters. The reason is written to the existing `audit_logs.reason` field alongside the staff actor and visit; the Worker batches the conditional visit update and audit insert. Real D1 transaction behavior still requires verification in an approved staging environment.

## Contributing

Contributions that improve accessibility, usability, responsiveness, reliability, and the overall visitor experience are welcome.

When contributing:

1. Keep changes focused and avoid unrelated modifications.
2. Preserve existing images, content, links, and working interactions unless changes are intentional.
3. Test layouts on both mobile and desktop screen sizes.
4. Verify navigation, buttons, contact actions, and chatbot interactions.
5. Review your Git diff before committing.
6. Never commit API keys, credentials, access tokens, or other sensitive information.

### Suggested Git Workflow

```bash
git checkout -b feature/your-change
git add <files-you-changed>
git commit -m "Describe your changes"
git push -u origin feature/your-change
```

## Project Purpose

The American Corner Mtaani website aims to make learning resources, programmes, events, and opportunities more accessible to the community.

It is more than an informational website: it is a digital connection between American Corner Mtaani and the people it serves.

---

---
**American Corner Mtaani**
*Create. Connect. Collaborate.*
