import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { handleVms } from "../src/vms.js";
import { LocalDemoD1 } from "../demo/local-demo-runtime.mjs";
import {
  DEMO_COORDINATOR_ID,
  DEMO_DATABASE_NAME,
  DEMO_INSTANCE_ID,
  DEMO_MARKER,
  DEMO_RESET_CONFIRMATION,
  DEMO_SESSION_ID,
} from "../demo/constants.mjs";

const COORDINATOR_PASSWORD = "synthetic-coordinator-password-never-reuse";
const VISITOR_PINS = {
  "00000000-0000-4000-8000-000000000101": "123456",
  "00000000-0000-4000-8000-000000000102": "234567",
  "00000000-0000-4000-8000-000000000103": "345678",
  "00000000-0000-4000-8000-000000000104": "456789",
};

function createTestDatabase() {
  const database = new DatabaseSync(":memory:");
  database.exec(`
    PRAGMA foreign_keys=ON;
    CREATE TABLE system_settings (
      key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL
    );
    CREATE TABLE staff (
      id TEXT PRIMARY KEY, name TEXT NOT NULL, username TEXT NOT NULL UNIQUE,
      password_salt TEXT NOT NULL, password_hash TEXT NOT NULL,
      password_iterations INTEGER NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('SECRETARY','COORDINATOR')),
      active INTEGER NOT NULL DEFAULT 1, failed_attempts INTEGER NOT NULL DEFAULT 0,
      locked_until TEXT, last_activity_at TEXT,
      created_at TEXT NOT NULL, updated_at TEXT NOT NULL
    );
    CREATE TABLE staff_sessions (
      token_hash TEXT PRIMARY KEY, staff_id TEXT NOT NULL, expires_at TEXT NOT NULL,
      revoked_at TEXT, last_activity_at TEXT,
      FOREIGN KEY(staff_id) REFERENCES staff(id) ON DELETE CASCADE
    );
    CREATE TABLE staff_login_throttles (
      ip_hash TEXT PRIMARY KEY, attempts INTEGER NOT NULL,
      window_started_at TEXT NOT NULL, locked_until TEXT, updated_at TEXT NOT NULL
    );
    CREATE TABLE passkey_auth_throttles (
      scope TEXT NOT NULL, key_hash TEXT NOT NULL, attempts INTEGER NOT NULL,
      window_started_at TEXT NOT NULL, updated_at TEXT NOT NULL,
      PRIMARY KEY(scope,key_hash)
    );
    CREATE TABLE checkin_sessions (
      id TEXT PRIMARY KEY,
      state TEXT NOT NULL CHECK(state IN ('OPEN','PAUSED','CLOSED')),
      capacity INTEGER NOT NULL, full_message TEXT NOT NULL,
      paused_message TEXT NOT NULL, reopen_at TEXT, opened_at TEXT NOT NULL,
      closed_at TEXT, opened_by TEXT
    );
    CREATE UNIQUE INDEX idx_one_open_checkin_session
      ON checkin_sessions(state) WHERE state='OPEN';
    CREATE TABLE visitors (
      id TEXT PRIMARY KEY, full_name TEXT NOT NULL, phone TEXT NOT NULL,
      email TEXT, age_group TEXT, visit_purpose TEXT,
      media_release INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL, phone_verified_at TEXT, phone_verified_by TEXT,
      auth_setup_required INTEGER NOT NULL DEFAULT 1
    );
    CREATE UNIQUE INDEX idx_visitors_verified_phone
      ON visitors(phone) WHERE phone_verified_at IS NOT NULL;
    CREATE TABLE visitor_pins (
      visitor_id TEXT PRIMARY KEY, salt TEXT NOT NULL, pin_hash TEXT NOT NULL,
      iterations INTEGER NOT NULL, failed_attempts INTEGER NOT NULL DEFAULT 0,
      locked_until TEXT, updated_at TEXT NOT NULL,
      FOREIGN KEY(visitor_id) REFERENCES visitors(id) ON DELETE CASCADE
    );
    CREATE TABLE visitor_credentials (
      id TEXT PRIMARY KEY, visitor_id TEXT NOT NULL, public_key TEXT NOT NULL,
      counter INTEGER NOT NULL DEFAULT 0, transports TEXT, device_type TEXT,
      backed_up INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, revoked_at TEXT,
      FOREIGN KEY(visitor_id) REFERENCES visitors(id) ON DELETE CASCADE
    );
    CREATE TABLE visits (
      id TEXT PRIMARY KEY, visitor_id TEXT NOT NULL, check_in_at TEXT NOT NULL,
      check_out_at TEXT,
      status TEXT NOT NULL CHECK(status IN ('INSIDE','CHECKED_OUT')),
      source TEXT NOT NULL, session_id TEXT NOT NULL, idempotency_key TEXT,
      created_by TEXT,
      FOREIGN KEY(visitor_id) REFERENCES visitors(id) ON DELETE CASCADE,
      FOREIGN KEY(session_id) REFERENCES checkin_sessions(id) ON DELETE RESTRICT
    );
    CREATE UNIQUE INDEX idx_visits_active_visitor
      ON visits(visitor_id) WHERE status='INSIDE';
    CREATE UNIQUE INDEX idx_visits_idempotency
      ON visits(idempotency_key) WHERE idempotency_key IS NOT NULL;
    CREATE TABLE visitor_sessions (
      token_hash TEXT PRIMARY KEY, visitor_id TEXT NOT NULL,
      expires_at TEXT NOT NULL, revoked_at TEXT, last_activity_at TEXT,
      kiosk_id TEXT,
      FOREIGN KEY(visitor_id) REFERENCES visitors(id) ON DELETE CASCADE
    );
    CREATE TABLE visitor_pin_setup_tokens (
      token_hash TEXT PRIMARY KEY, visitor_id TEXT NOT NULL, created_by TEXT NOT NULL,
      created_at TEXT NOT NULL, expires_at TEXT NOT NULL, consumed_at TEXT,
      FOREIGN KEY(visitor_id) REFERENCES visitors(id) ON DELETE CASCADE,
      FOREIGN KEY(created_by) REFERENCES staff(id) ON DELETE RESTRICT
    );
    CREATE TABLE webauthn_challenges (
      id TEXT PRIMARY KEY, challenge TEXT NOT NULL, visitor_id TEXT,
      purpose TEXT NOT NULL, expires_at TEXT NOT NULL, consumed_at TEXT
    );
    CREATE TABLE audit_logs (
      id TEXT PRIMARY KEY, actor_type TEXT NOT NULL, actor_id TEXT,
      action TEXT NOT NULL, entity_type TEXT, entity_id TEXT, reason TEXT,
      metadata TEXT, created_at TEXT NOT NULL
    );
    CREATE TABLE kiosk_devices (
      id TEXT PRIMARY KEY, name TEXT NOT NULL, secret_hash TEXT NOT NULL,
      active INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL, created_by TEXT, paired_at TEXT, revoked_at TEXT
    );
    CREATE TABLE kiosk_sessions (
      token_hash TEXT PRIMARY KEY, kiosk_id TEXT NOT NULL, expires_at TEXT NOT NULL,
      last_activity_at TEXT NOT NULL, revoked_at TEXT,
      FOREIGN KEY(kiosk_id) REFERENCES kiosk_devices(id) ON DELETE CASCADE
    );
    CREATE TABLE kiosk_pairing_codes (
      code_hash TEXT PRIMARY KEY, kiosk_id TEXT NOT NULL, created_by TEXT NOT NULL,
      created_at TEXT NOT NULL, expires_at TEXT NOT NULL, consumed_at TEXT,
      revoked_at TEXT,
      FOREIGN KEY(kiosk_id) REFERENCES kiosk_devices(id) ON DELETE CASCADE,
      FOREIGN KEY(created_by) REFERENCES staff(id) ON DELETE RESTRICT
    );
    CREATE TABLE qr_tokens (
      token_hash TEXT PRIMARY KEY, session_id TEXT NOT NULL, expires_at TEXT NOT NULL,
      revoked_at TEXT,
      FOREIGN KEY(session_id) REFERENCES checkin_sessions(id) ON DELETE CASCADE
    );
  `);
  database.prepare(
    "INSERT INTO system_settings(key,value,updated_at) VALUES ('demo_environment',?,?)",
  ).run(DEMO_MARKER, new Date().toISOString());
  return { database, d1: new LocalDemoD1(database) };
}

function environment(d1) {
  return {
    VMS_DEMO_MODE: "true",
    VMS_DEMO_DATABASE_NAME: DEMO_DATABASE_NAME,
    VMS_DEMO_INSTANCE_ID: DEMO_INSTANCE_ID,
    VMS_DEMO_DB: d1,
    ALLOWED_ORIGINS: "http://localhost:8000",
  };
}

function makeRequest(
  route,
  { method = "GET", body, token, origin = null, urlOrigin = "http://localhost:8787" } = {},
) {
  const headers = new Headers();
  if (body !== undefined) headers.set("Content-Type", "application/json");
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (origin) headers.set("Origin", origin);
  if (method === "POST") headers.set("CF-Connecting-IP", "127.0.0.1");
  return new Request(`${urlOrigin}${route}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

async function post(env, route, body, token) {
  const response = await handleVms(
    makeRequest(route, { method: "POST", body, token, origin: "http://localhost:8000" }),
    env,
  );
  return { response, body: await response.json() };
}

async function bootstrap(env, password = COORDINATOR_PASSWORD) {
  return post(env, "/api/vms/demo/bootstrap", { password });
}

async function coordinatorLogin(env, password = COORDINATOR_PASSWORD) {
  const { response, body } = await post(env, "/api/vms/staff/login", {
    username: "demo-coordinator",
    password,
  });
  assert.equal(response.status, 200);
  return body.token;
}

async function seed(env, token) {
  return post(env, "/api/vms/demo/seed", { pins: VISITOR_PINS }, token);
}

test("demo mode is disabled by default", async () => {
  const { database, d1 } = createTestDatabase();
  const response = await handleVms(
    makeRequest("/api/vms/demo/bootstrap", {
      method: "POST",
      body: { password: COORDINATOR_PASSWORD },
    }),
    { VMS_DB: d1 },
  );
  assert.equal(response.status, 404);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM staff").get().count, 0);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM checkin_sessions").get().count, 0);
  database.close();
});

test("demo bootstrap and reset fail outside the permitted local demo environment", async () => {
  const { database, d1 } = createTestDatabase();
  const env = environment(d1);
  for (const [route, body] of [
    ["/api/vms/demo/bootstrap", { password: COORDINATOR_PASSWORD }],
    ["/api/vms/demo/reset", {
      confirmation: DEMO_RESET_CONFIRMATION,
      password: COORDINATOR_PASSWORD,
    }],
  ]) {
    const response = await handleVms(
      makeRequest(route, {
        method: "POST",
        body,
        urlOrigin: "https://production.example.test",
      }),
      env,
    );
    assert.equal(response.status, 503);
  }
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM staff").get().count, 0);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM checkin_sessions").get().count, 0);
  database.close();
});

test("Coordinator bootstrap is idempotent, creates an OPEN session, and uses normal staff login", async () => {
  const { database, d1 } = createTestDatabase();
  const env = environment(d1);
  const first = await bootstrap(env);
  assert.equal(first.response.status, 200);
  assert.equal(first.body.account.role, "COORDINATOR");
  assert.equal(first.body.session.state, "OPEN");
  const second = await bootstrap(env);
  assert.equal(second.response.status, 200);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM staff").get().count, 1);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM checkin_sessions").get().count, 1);
  const coordinator = database.prepare("SELECT * FROM staff WHERE id=?").get(DEMO_COORDINATOR_ID);
  assert.equal(coordinator.role, "COORDINATOR");
  assert.notEqual(coordinator.password_hash, COORDINATOR_PASSWORD);

  const token = await coordinatorLogin(env);
  const settings = await post(env, "/api/vms/staff/settings", {
    capacity: 18,
    fullMessage: "Demo full",
    pausedMessage: "Demo paused",
  }, token);
  assert.equal(settings.response.status, 200);
  assert.equal(
    database.prepare("SELECT capacity FROM checkin_sessions WHERE id=?").get(DEMO_SESSION_ID).capacity,
    18,
  );
  database.close();
});

test("bootstrap refuses to overwrite an existing non-demo session", async () => {
  const { database, d1 } = createTestDatabase();
  database.prepare(
    `INSERT INTO checkin_sessions
      (id,state,capacity,full_message,paused_message,opened_at,closed_at)
     VALUES ('local-user-session','CLOSED',5,'Full','Paused',?,?)`,
  ).run(new Date().toISOString(), new Date().toISOString());
  const result = await bootstrap(environment(d1));
  assert.equal(result.response.status, 409);
  assert.equal(result.body.error, "demo_session_not_empty");
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM checkin_sessions").get().count, 1);
  assert.equal(
    database.prepare("SELECT state FROM checkin_sessions WHERE id='local-user-session'").get().state,
    "CLOSED",
  );
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM staff").get().count, 0);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM audit_logs").get().count, 0);
  database.close();
});

test("synthetic visitors and visits seed idempotently and authenticate with their demo PINs", async () => {
  const { database, d1 } = createTestDatabase();
  const env = environment(d1);
  await bootstrap(env);
  const token = await coordinatorLogin(env);
  const first = await seed(env, token);
  const second = await seed(env, token);
  assert.equal(first.response.status, 200);
  assert.equal(second.response.status, 200);
  assert.deepEqual(
    { visitors: second.body.visitors, visits: second.body.visits, inside: second.body.inside },
    { visitors: 4, visits: 4, inside: 2 },
  );
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM visitors").get().count, 4);
  assert.equal(
    database.prepare(
      `SELECT COUNT(*) AS count FROM visitors
       WHERE phone_verified_at IS NOT NULL AND phone_verified_by=?
         AND auth_setup_required=0`,
    ).get(DEMO_COORDINATOR_ID).count,
    4,
  );
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM visits").get().count, 4);
  assert.equal(
    database.prepare("SELECT COUNT(*) AS count FROM visits WHERE status='INSIDE'").get().count,
    2,
  );
  assert.equal(
    database.prepare("SELECT COUNT(*) AS count FROM visits WHERE status='CHECKED_OUT'").get().count,
    2,
  );
  assert.equal(
    database.prepare(
      "SELECT COUNT(*) AS count FROM visits WHERE visitor_id=?",
    ).get("00000000-0000-4000-8000-000000000104").count,
    0,
  );

  const visitorLogin = await post(env, "/api/vms/auth/pin", {
    phone: "2025550101",
    pin: VISITOR_PINS["00000000-0000-4000-8000-000000000101"],
  });
  assert.equal(visitorLogin.response.status, 200);
  assert.equal(typeof visitorLogin.body.visitorToken, "string");
  assert.equal(JSON.stringify(first.body).includes(VISITOR_PINS["00000000-0000-4000-8000-000000000101"]), false);
  database.close();
});

test("reset requires explicit confirmation, restores one OPEN session, and is repeatable", async () => {
  const { database, d1 } = createTestDatabase();
  const env = environment(d1);
  await bootstrap(env);
  let token = await coordinatorLogin(env);
  await seed(env, token);

  const rejected = await post(env, "/api/vms/demo/reset", {
    confirmation: "reset",
    password: COORDINATOR_PASSWORD,
  }, token);
  assert.equal(rejected.response.status, 400);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM visitors").get().count, 4);

  const unauthenticated = await post(env, "/api/vms/demo/reset", {
    confirmation: DEMO_RESET_CONFIRMATION,
    password: COORDINATOR_PASSWORD,
  });
  assert.equal(unauthenticated.response.status, 403);
  const incorrectPassword = await post(env, "/api/vms/demo/reset", {
    confirmation: DEMO_RESET_CONFIRMATION,
    password: "incorrect-synthetic-coordinator-password",
  }, token);
  assert.equal(incorrectPassword.response.status, 403);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM visitors").get().count, 4);

  for (let iteration = 0; iteration < 2; iteration += 1) {
    const reset = await post(env, "/api/vms/demo/reset", {
      confirmation: DEMO_RESET_CONFIRMATION,
      password: COORDINATOR_PASSWORD,
    }, token);
    assert.equal(reset.response.status, 200);
    assert.equal(reset.body.session.state, "OPEN");
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM staff").get().count, 1);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM checkin_sessions").get().count, 1);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM visitors").get().count, 0);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM visits").get().count, 0);
    token = await coordinatorLogin(env);
    const seeded = await seed(env, token);
    assert.equal(seeded.response.status, 200);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM visitors").get().count, 4);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM visits").get().count, 4);
  }
  database.close();
});

test("demo Coordinator role is enforced and Secretary cannot open the session", async () => {
  const { database, d1 } = createTestDatabase();
  const env = environment(d1);
  await bootstrap(env);
  const coordinatorToken = await coordinatorLogin(env);
  const coordinatorAction = await post(env, "/api/vms/staff/session/open", {}, coordinatorToken);
  assert.equal(coordinatorAction.response.status, 200);

  const secretaryId = "00000000-0000-4000-8000-000000000099";
  const now = new Date().toISOString();
  database.prepare(
    `INSERT INTO staff
      (id,name,username,password_salt,password_hash,password_iterations,role,active,created_at,updated_at)
     VALUES (?,'Demo Secretary','demo-secretary','salt','hash',200000,'SECRETARY',1,?,?)`,
  ).run(secretaryId, now, now);
  const secretaryToken = "synthetic-secretary-session";
  const tokenHash = createHash("sha256").update(secretaryToken).digest("base64url");
  database.prepare(
    `INSERT INTO staff_sessions(token_hash,staff_id,expires_at,last_activity_at)
     VALUES (?,?,?,?)`,
  ).run(
    tokenHash,
    secretaryId,
    new Date(Date.now() + 60_000).toISOString(),
    now,
  );
  const secretaryAction = await post(
    env,
    "/api/vms/staff/session/open",
    {},
    secretaryToken,
  );
  assert.equal(secretaryAction.response.status, 403);
  const secretaryReset = await post(
    env,
    "/api/vms/demo/reset",
    {
      confirmation: DEMO_RESET_CONFIRMATION,
      password: COORDINATOR_PASSWORD,
    },
    secretaryToken,
  );
  assert.equal(secretaryReset.response.status, 403);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM staff").get().count, 2);
  database.close();
});
