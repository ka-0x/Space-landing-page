# Local VMS Investor Demo

This demo runs the existing VMS Worker handlers against one private SQLite
database on the local machine. It does not connect to Cloudflare, D1, or any
remote service. The visitor records and credentials are synthetic and for
demonstration only.

## Requirements

- Node.js 24 or newer (`node:sqlite` is used by the local adapter).
- Python 3 for serving the existing static pages.
- The Worker dependencies installed with `npm ci` from `chatbot/worker`.

## Initialize the local demo database

From `chatbot/worker`, run:

```sh
node demo/demo-control.mjs init
```

This command creates `~/.local/share/ac-mtaani-vms-demo/vms.sqlite` and applies
the repository's schema migration SQL only to that dedicated local SQLite
file. It is not a Wrangler command and does not access or modify a remote
database. Initialization refuses an existing database unless it has the
expected demo application ID; it also requires the demo marker before the
server can open the database.

## Start the demo

In one terminal, from `chatbot/worker`:

```sh
node demo/local-server.mjs
```

This starts the API on `http://localhost:8787`. It requires the initialized, private
demo database and binds only to loopback.

In a second terminal, from the repository root:

```sh
python3 -m http.server 8000 --bind localhost
```

The static server is also loopback-only. Do not expose either server to a
network or use this setup for real visitor information.
Open the demo using the `localhost` hostname so the browser's WebAuthn RP ID
matches the local demo configuration.

## Prepare demo data and log in

With the API running, use another terminal from `chatbot/worker`:

```sh
node demo/demo-control.mjs bootstrap
node demo/demo-control.mjs seed
node demo/demo-control.mjs credentials
```

`bootstrap` creates the initial Coordinator using the existing staff password
hashing and login flow, and creates the initial OPEN session if the dedicated
database has no session. It refuses to overwrite an existing session. The
Coordinator password is randomly generated and stored in
`~/.config/ac-mtaani-vms-demo/credentials.json`, a user-owned file with
mode `0600` in a mode `0700` directory. Credentials are shown only when the
local `credentials` command is explicitly run; they are not returned by the
bootstrap API or written to application logs. A Secretary password created by
the command below is not printed by `credentials` or any other demo command.

`seed` adds four fixed fictional visitor profiles and four deterministic
visits, using generated PINs stored in that same private credentials file.
The sample data includes visitors currently inside, checked-out visits,
a returning visitor, and a visitor with no visit yet. Repeating `seed` does
not duplicate the records.

## Create a synthetic Secretary

With the local API running and the Coordinator bootstrapped, run this from
`chatbot/worker`:

```sh
node demo/demo-control.mjs create-secretary
```

The command authenticates with the stored Coordinator credentials, generates
a random password, and creates the synthetic `demo-secretary` account with the
`SECRETARY` role. It stores the password in the private credentials file and
never prints it. It refuses to create another Secretary if one already exists
or if this account is already recorded in the credentials file. If API
creation succeeds but the credentials file cannot be updated, the command
reports that partial failure without printing the password; reconcile the
account before retrying.

## Recover the synthetic Secretary password

If `demo-secretary` already exists but its password is missing from the private
credentials file, run this from `chatbot/worker` with the local API running:

```sh
node demo/demo-control.mjs recover-secretary
```

The command authenticates as the Coordinator and verifies that the exact
`demo-secretary` account is active and has the `SECRETARY` role. It generates
a 32-byte random password and first stores it as a pending credential in the
private credentials file. Only then does the local-demo-only API update that
existing account's password. The command never creates an account or prints
the password, and it does not change the Coordinator or visitor records.

If the API response or final credentials write fails, the pending password
remains in the private file so the same command can safely retry and finalize
the recovery. If the initial pending write fails, the API password reset is
not attempted. The account is left as it was before the command.

## Rotate demo credentials

With the loopback API running and the synthetic visitors seeded, run this from
`chatbot/worker`:

```sh
node demo/demo-control.mjs rotate-credentials
```

The CLI authenticates with the stored Coordinator credentials. The local demo
API also verifies the current Coordinator password and all four current
synthetic visitor PINs before updating their PBKDF2 hashes in one database
batch. It does not recreate the database, reset the premises session, or alter
visitor or visit records. New values are generated with the Node.js
cryptographic random generator and saved to the private credentials file; they
are not printed by the rotation command. Run
`node demo/demo-control.mjs credentials` explicitly to display them.

Because SQLite and the credentials file cannot share one transaction, rotation
writes a mode-`0600` recovery journal beside the credentials file before
updating either side. The CLI uses the journal to finish or roll back an
interrupted rotation before other credential-dependent commands proceed. If
the process or machine stops during rotation, rerun
`node demo/demo-control.mjs rotate-credentials` (or another demo-control
command) with the local API available; do not remove the pending journal
manually. A private lock file prevents simultaneous CLI rotations.

Open the staff dashboard and visitor page in a browser on the same machine:

- `http://localhost:8000/staff/dashboard.html?demo=1`
- `http://localhost:8000/visitor.html?demo=1`

Use the displayed demo Coordinator username and password to log in. The
dashboard and pages display a DEMO indicator. The Coordinator can rotate the
QR code; generated visitor links retain the local demo flag.

The local API is deliberately loopback-only, so a separate physical phone
cannot reach it by scanning the QR code. Demonstrate visitor flows in a
browser on the demo machine. Kiosk pairing and real-device networking are not
part of this local demo environment.

## Check status and reset

Check the current session and dashboard counts:

```sh
node demo/demo-control.mjs status
```

To erase and recreate the dedicated demo data, run this exact explicit
confirmation while the local API is running. The CLI logs in as the stored
Coordinator and sends its session token; the reset endpoint also verifies that
the supplied password matches that Coordinator:

```sh
node demo/demo-control.mjs reset --confirm RESET-ACM-DEMO
```

Reset removes application rows only from the marked local demo database,
recreates the Coordinator and one OPEN session, then restores the synthetic
visitor dataset. It preserves the schema and demo marker. Do not put unrelated
or real data in this dedicated database. If another local database file is
selected or the marker is missing, the server and reset API refuse to proceed.

Stop the API and static servers with Ctrl-C when finished.

## Validation

From `chatbot/worker`, run the local test suite:

```sh
npm test
```

The demo tests use in-memory SQLite databases. They do not run the local
initializer, apply migration files, or contact Cloudflare.
