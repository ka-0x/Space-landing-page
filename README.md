# American Corner Mtaani

**Create. Connect. Collaborate.**

*A digital gateway to learning, innovation, creativity, and collaboration.*

**[Visit the Live Website](https://ka-0x.github.io/Space-landing-page/)** · **[View GitHub Repository](https://github.com/ka-0x/Space-landing-page)** · **[View Hackathon Pitch Deck](https://drive.google.com/drive/folders/1wopIMfjMsQ40po7bKKH5dxjavcT9sVxV?usp=drive_link)**

---

## Contents

- [A. Project overview](#a-project-overview)
- [B. Platform features](#b-platform-features)
- [C. Visitor Management System](#c-visitor-management-system)
- [D. Architecture and technology stack](#d-architecture-and-technology-stack)
- [E. Repository structure](#e-repository-structure)
- [F. Development and setup](#f-development-and-setup)
- [G. Deployment and environments](#g-deployment-and-environments)
- [H. Security and known limitations](#h-security-and-known-limitations)
- [I. Testing](#i-testing)
- [Contributing](#contributing)
- [Project purpose](#project-purpose)

---

## A. Project overview

### About American Corner Mtaani

**American Corner Mtaani** is a vibrant hub for innovation and learning, powered by the **U.S. Embassy Nairobi** and hosted by the **Kenya National Library Service (KNLS)**.

The partnership connects the community with global opportunities, educational resources, technology, and local expertise.

The Corner is guided by three core pillars:

- **Create** — Encouraging creativity, innovation, and hands-on exploration.
- **Connect** — Bringing people together through communities, networks, and opportunities.
- **Collaborate** — Supporting shared learning, projects, and meaningful partnerships.

### About this project

This repository contains the official website for American Corner Mtaani and the integrated **Visitor Management System (VMS)**.

The public website is a responsive, single-page experience built with standard HTML, CSS, and JavaScript. It includes an AI-assisted chatbot backed by a Cloudflare Worker. The VMS extends the same project with visitor registration, staff operations, kiosk-assisted check-in and check-out, events, and institutional reporting.

The VMS is not a separate product or repository. It is part of this project and shares the same repository, deployment workflow, and staging configuration.

## B. Platform features

### Public website

- **Six navigable sections:** Home, About, Programs, Events, Visit, and Contact.
- **Interactive homepage:** Full-screen photo carousel with headline content.
- **Slide navigation:** Previous and next controls, clickable navigation indicators, and top navigation.
- **Keyboard navigation:** Arrow-key support for navigating between sections.
- **Touch navigation:** Swipe gestures for mobile visitors.
- **Automatic progression:** Timed slide transitions with an animated progress indicator.
- **Pause controls:** Automatic progression pauses on hover or focus, while the chatbot is open, or when manually paused.
- **Responsive design:** Layouts adapt to mobile, tablet, and desktop screens.
- **Accessibility considerations:** Includes reduced-motion support and accessible interaction labels.

### AI-assisted visitor support

The website includes a floating chatbot interface connected to a separately deployed Cloudflare Worker.

The chatbot helps visitors:

- Discover information about American Corner Mtaani.
- Explore programmes, activities, and opportunities.
- Find answers to common visitor questions.
- Access relevant information through a conversational interface.

See [chatbot/README.md](./chatbot/README.md) for deployment and knowledge-source details.

### Visitor Management System (summary)

- Visitor registration, staff approval, and one-time PIN setup.
- Returning visitor authentication and session management.
- Kiosk-assisted check-in and check-out using QR codes.
- Staff attendance clock-in and clock-out with history and corrections.
- Visitor requests with staff responses, assignment, and escalation.
- Events and programmes with visitor RSVP and participation tracking.
- Operational reports and audit history.

Detailed behaviour is documented in [section C](#c-visitor-management-system).

## C. Visitor Management System

### Visitor registration and account management

- First-time visitors register with their details.
- Staff approve registrations in person.
- Approved visitors receive a one-time PIN setup code.
- Visitors set a PIN once, then authenticate with it on return visits.
- Visitor sessions are managed by the server and can be ended with logout or Finish.

### Kiosk-assisted visitor check-in and check-out

This feature lets a visitor check in or out at a paired kiosk using a QR code and an authenticated visitor session.

#### Kiosk provisioning and pairing

- A Coordinator provisions a kiosk.
- The kiosk pairs with the server using a short-lived, single-use pairing code.
- Paired kiosks can be revoked by a Coordinator.

#### Server-managed kiosk sessions

- The server tracks kiosk sessions.
- A kiosk must have a valid session to generate check-in QR codes.

#### QR code generation and rotation

- The kiosk generates a QR code for check-in.
- QR codes rotate over time.
- A Coordinator can rotate the QR code manually.

#### QR expiration and revocation

- QR codes expire after a short time.
- Used or expired QR codes are rejected.
- Revoking a kiosk invalidates its tokens.

#### Visitor authentication

- The visitor must be authenticated before check-in or check-out.
- Visitor identity is verified through the visitor session and PIN.

#### Check-in and check-out

- An authenticated visitor scans the kiosk QR code to check in.
- Check-out records the end of the visit.
- Staff can perform a manual check-out with a trimmed, non-empty reason of at most 500 characters.

#### Duplicate check-in prevention

- A visitor who is already checked in cannot check in again.
- Duplicate or stale requests are rejected.

#### Visit status tracking

- Each visit has a status such as active or completed.
- Visitors can view their visit status.

#### Dashboard occupancy updates

- The staff dashboard reflects current occupancy.
- Counts update as visitors check in and out.

#### Session persistence and logout/Finish behaviour

- Visitor sessions persist for the configured duration.
- Sessions end on logout or Finish.
- Expired sessions require re-authentication.

#### Security model

A QR code alone does not authorize check-in. The application also requires:

- An authenticated visitor session.
- A valid paired kiosk session.
- A current, unexpired QR code.

The QR code is a short-lived token for kiosk interaction. It is not cryptographic proof of physical presence.

### Staff operations

- Two roles are supported: Coordinator and Secretary.
- Role-based permissions are enforced by the API.
- Staff authenticate with username and password.
- Staff can clock in and clock out for attendance.
- Attendance history is available.
- Authorized corrections are recorded with audit details.
- Attendance records are immutable once recorded.

### Visitor requests

- Visitors with an active session can submit a request.
- Submissions use an idempotency key, so safe retries do not create duplicates.
- Secretaries and Coordinators can review requests, change status, add internal notes, and record a response.
- Only Coordinators can assign work or escalate priority.
- History records the actor identity and role.
- Internal notes and recorded responses are staff-only.
- Recording a response does not send an email or message.

### Events and programmes

- Coordinators can create and publish events.
- Published events are listed for visitors.
- Visitors can RSVP and track participation.
- Duplicate RSVPs are prevented.
- This VMS event system is separate from the static website Events section; the two are not synchronized.

### Reporting and accountability

- Coordinators can view operational reports.
- Reports include live aggregates from the database.
- Audit history records attributable staff actions.
- Secretary access to coordinator reports is denied.

## D. Architecture and technology stack

### Architecture

```mermaid
flowchart LR
  Browser["Browser (GitHub Pages frontend)"]
  Worker[Cloudflare Worker API]
  D1[(Cloudflare D1)]
  AI[Workers AI]
  Browser --> Worker
  Worker --> D1
  Worker --> AI
```

The public frontend and VMS pages run in the browser. The Cloudflare Worker provides the API, authentication, and business logic. Cloudflare D1 stores application data. Workers AI powers the chatbot.

### Technology stack

| Component | Technology |
|---|---|
| Frontend structure | HTML5 |
| Styling and responsive layouts | CSS3 |
| Browser-side interactions | JavaScript |
| Chatbot backend | Cloudflare Workers |
| AI model | Cloudflare Workers AI |
| VMS database | Cloudflare D1 (SQLite) |
| Version control | Git |
| Source repository | GitHub |
| Website hosting | GitHub Pages |

The frontend is intentionally lightweight and does not require a frontend build system for basic local development. Bundled VMS assets use esbuild.

## E. Repository structure

```text
Space-landing-page/
├── index.html
├── styles.css
├── main.js
├── visitor.html
├── vms.css
├── vms/
│   └── visitor.bundle.js
├── staff/
│   ├── dashboard.html
│   ├── dashboard.css
│   └── dashboard.bundle.js
├── chatbot/
│   ├── chatbot.js
│   ├── chatbot.css
│   ├── config.js
│   ├── config.staging.js
│   └── worker/
│       ├── src/
│       ├── migrations/
│       ├── tests/
│       ├── demo/
│       ├── tools/
│       ├── wrangler.toml
│       └── wrangler.staging.toml
├── scripts/
│   ├── build-staging-site.mjs
│   ├── serve-staging-site.mjs
│   ├── staging-filesystem.mjs
│   └── tests/
├── assets/
└── README.md
```

The structure highlights the primary components. Additional supporting files, backups, and generated artifacts may be present.

## F. Development and setup

### Prerequisites

- Git
- Python 3
- Node.js (20 or newer; Node.js 24 or newer for the local VMS demo)
- npm

### 1. Clone the repository

```bash
git clone https://github.com/ka-0x/Space-landing-page.git
```

### 2. Enter the project directory

```bash
cd Space-landing-page
```

### 3. Run the frontend locally

```bash
python3 -m http.server 8000
```

Open:

```text
http://localhost:8000
```

The chatbot connects to a separately deployed Cloudflare Worker. Running the frontend locally does not start the chatbot backend.

### 4. Install backend dependencies

```bash
cd chatbot/worker
npm ci
```

### 5. Run available tests

From `chatbot/worker`:

```bash
npm test
python3 tests/migration_integrity_test.py
```

From the repository root:

```bash
node --test scripts/tests/staging-containment.test.mjs
```

Tests use fictional data and local SQLite or mocked D1. They do not connect to Cloudflare.

### 6. Configure local development

- Public website API URL is set in `chatbot/config.js`.
- Staging frontend uses `chatbot/config.staging.js`.
- Worker configuration is in `chatbot/worker/wrangler.toml` and `chatbot/worker/wrangler.staging.toml`.
- Never commit secrets, tokens, or credentials.

For local Worker development, use Wrangler from `chatbot/worker` and point `chatbot/config.js` to the local endpoint. Workers AI has no local simulator; remote binding requests count toward account limits.

### 7. Local VMS demo (optional)

The repository includes a local-only VMS demo that runs against a private SQLite database. See [chatbot/worker/demo/README.md](./chatbot/worker/demo/README.md) for setup, bootstrap, seeding, and reset steps. The demo is loopback-only and uses synthetic data.

## G. Deployment and environments

### Environments

| Environment | Purpose |
|---|---|
| Local development | Static frontend and optional local Worker or demo |
| Staging | Authorized testing on the staging Worker and staging D1 |
| Production | Live public site and production Worker |

### Frontend

The public website is hosted on GitHub Pages.

| Resource | Address |
|---|---|
| Live website | https://ka-0x.github.io/Space-landing-page/ |
| Repository | https://github.com/ka-0x/Space-landing-page |

Changes pushed to the deployment branch are published through GitHub Pages. Deployment may take a few minutes.

### Chatbot backend

The chatbot backend is deployed independently using Cloudflare Workers. Frontend-only changes generally do not require a new Worker deployment. Changes to Worker source or configuration must be deployed separately with the appropriate configuration file.

### Staging configuration

- Staging Worker name: `american-spaces-chat-api-staging`
- Staging D1 database: `ac-mtaani-vms-staging`
- Staging D1 ID: `611ac97b-2ffb-4ce8-af7e-75e3b32ba3b2`
- Staging configuration file: `chatbot/worker/wrangler.staging.toml`
- Staging Worker origin: `https://american-spaces-chat-api-staging.american-corner-mtaani.workers.dev`

The staging Worker currently runs version `c5f44298-6b4a-4007-83c2-e10058c25b2d` (deployed `2026-12-18T11:06:54.746Z`). Staging migrations `0001` through `0013` are applied and no migrations are pending.

Use `chatbot/config.staging.js` and `chatbot/worker/wrangler.staging.toml` for explicitly authorized staging work.

### Safety

- Keep production Worker configuration, databases, secrets, and deployments untouched.
- Never target production accidentally.
- Local tests must not contact Cloudflare.
- Do not provide or run deployment commands that target production without authorization.

## H. Security and known limitations

Documented honestly:

- Visitor phone ownership is not independently verified by the in-person approval workflow.
- Email and SMS notifications are not implemented as live delivery services.
- Real passkey and physical iPad testing have not been completed.
- QR-based kiosk check-in is not cryptographic proof of physical presence.
- Staff attendance history has immutable audit-linked records.
- PIN recovery is intentionally unavailable; visitors must ask reception for assistance.
- Passkey authentication and revocation are not browser-verified.
- Event attendance marking was verified earlier but not re-run in the 2026-12-18 rehearsal.
- The VMS event system and the static website Events section are separate and not synchronized.
- Operational reports use staging and synthetic data in the current environment; they are not production statistics.
- No export or historical trend dashboard is provided.

## I. Testing

### Verified staging rehearsal

The staging rehearsal passed:

- Coordinator and Secretary authentication.
- Visitor registration, approval, and PIN setup.
- Correct and incorrect visitor PIN authentication.
- Kiosk pairing and QR generation.
- Check-in and check-out.
- Staff attendance.
- Visitor requests and staff responses.
- Coordinator assignment and escalation.
- Events and RSVP.
- Reports and audit history.
- Desktop and mobile browser checks.

These are staging verification results. They are not production certification or load-testing results.

### VMS feature completion matrix

| Area | Status | Evidence and limitations |
|---|---|---|
| Visitor registration, pending approval, one-time PIN setup, PIN sign-in, check-in/out, session handling | READY | D1-backed; protected by visitor sessions, paired kiosk, and live QR rules. Staging browser rehearsal covers pending registration, Secretary and Coordinator approval, 15-minute single-use PIN setup code, PIN setup, returning PIN sign-in, check-in/out, and session termination. Approval does not verify phone ownership. |
| Kiosk provisioning, pairing, revocation, and QR rotation | READY WITH LIMITATIONS | Server-side sessions and short-lived single-use pairing. Verified on the staging Worker origin in the integrated browser. Target iPad Safari behaviour still needs on-device verification. Not proof of physical presence. |
| Visitor requests and staff follow-up | READY | Session-owned submissions; safe retry and idempotency; role-checked updates, history, and audit. Responses are recorded only and are not emailed or messaged. |
| Staff accounts and role enforcement | READY | Coordinator account-management UI; Secretary and Coordinator boundaries enforced by API. Staging accounts are synthetic demo accounts. |
| Staff attendance | READY WITH LIMITATIONS | Staging browser acceptance covers clock-in/out, own records, Coordinator team review, and an audited correction to a second synthetic staff account. Schedule and holiday policy needs operational review. Attendance records are not a payroll system. |
| Programme events and participation | READY WITH LIMITATIONS | Staging browser acceptance covers Coordinator event create and publish, visitor listing and RSVP, and duplicate-safe registration. Event attendance marking was verified in an earlier staging check but not re-run in the 2026-12-18 rehearsal. Synthetic test events are explicitly labelled. |
| Operational reports and audit review | READY WITH LIMITATIONS | Coordinator-only live D1 aggregates and recent audit events were verified in staging, including updates from event participation and attendance correction. Secretary access is denied. Dates are labelled UTC for visit counts and Africa/Nairobi for attendance. Staging and synthetic activity must not be presented as real operational statistics. No export or historical trend dashboard is provided. |
| Notifications, email/SMS, phone-ownership verification, visitor self-service PIN recovery | NOT READY | Request responses do not send messages. There is no SMS or OTP phone-ownership verification; staff approval is in person only. PIN recovery is intentionally unavailable. |
| Passkey authentication and revocation | NOT READY | Local cryptographic and concurrency tests pass and the deployed Worker includes the local fix, but no real authenticator browser journey was performed. Do not present passkey authentication or revocation as browser-verified. |

### Test commands

- `npm test` from `chatbot/worker`
- `python3 tests/migration_integrity_test.py` from `chatbot/worker`
- `node --test scripts/tests/staging-containment.test.mjs` from the repository root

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

## Project purpose

The American Corner Mtaani website aims to make learning resources, programmes, events, and opportunities more accessible to the community.

It is more than an informational website: it is a digital connection between American Corner Mtaani and the people it serves.

---

---

**American Corner Mtaani**

*Create. Connect. Collaborate.*
