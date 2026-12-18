import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { handleVms } from "../src/vms.js";
import {
  createSecretary,
  initializeDatabase,
  recoverSecretary,
  rotateCredentials,
} from "../demo/demo-control.mjs";
import { LocalDemoD1 } from "../demo/local-demo-runtime.mjs";
import {
  DEMO_COORDINATOR_ID,
  DEMO_DATABASE_APPLICATION_ID,
  DEMO_DATABASE_NAME,
  DEMO_INSTANCE_ID,
  DEMO_MARKER,
  DEMO_RESET_CONFIRMATION,
  DEMO_SESSION_CAPACITY,
  DEMO_SESSION_ID,
} from "../demo/constants.mjs";

const MIGRATIONS_DIRECTORY = new URL("../migrations/", import.meta.url);
const COORDINATOR_PASSWORD = "file-backed-synthetic-coordinator-password";
const SECRETARY_PASSWORD = "file-backed-synthetic-secretary-password";
const VISITOR_PINS = {
  "00000000-0000-4000-8000-000000000101": "123456",
  "00000000-0000-4000-8000-000000000102": "234567",
  "00000000-0000-4000-8000-000000000103": "345678",
  "00000000-0000-4000-8000-000000000104": "456789",
};

async function withTemporaryDirectory(callback) {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "acm-vms-demo-test-"));
  await fs.chmod(directory, 0o700);
  try {
    return await callback(directory);
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
}

function testEnvironment(database) {
  return {
    VMS_DEMO_MODE: "true",
    VMS_DEMO_DATABASE_NAME: DEMO_DATABASE_NAME,
    VMS_DEMO_INSTANCE_ID: DEMO_INSTANCE_ID,
    VMS_DEMO_DB: database,
    ALLOWED_ORIGINS: "http://localhost:8000",
  };
}

function makeRequest(route, { method = "GET", body, token } = {}) {
  const headers = new Headers({
    Origin: "http://localhost:8000",
    "CF-Connecting-IP": "127.0.0.1",
  });
  if (body !== undefined) headers.set("Content-Type", "application/json");
  if (token) headers.set("Authorization", `Bearer ${token}`);
  return new Request(`http://localhost:8787${route}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

async function post(env, route, body, token) {
  const response = await handleVms(
    makeRequest(route, { method: "POST", body, token }),
    env,
  );
  return { response, body: await response.json() };
}

async function get(env, route, token) {
  const response = await handleVms(makeRequest(route, { token }), env);
  return { response, body: await response.json() };
}

async function withInitializedDatabase(callback) {
  return withTemporaryDirectory(async (directory) => {
    const databasePath = path.join(directory, "demo.sqlite");
    await initializeDatabase(databasePath);
    const database = new DatabaseSync(databasePath);
    database.exec("PRAGMA foreign_keys=ON");
    const d1 = new LocalDemoD1(database);
    try {
      return await callback({
        database,
        d1,
        env: testEnvironment(d1),
        databasePath,
      });
    } finally {
      d1.close();
    }
  });
}

async function bootstrap(env, password = COORDINATOR_PASSWORD) {
  return post(env, "/api/vms/demo/bootstrap", { password });
}

async function login(env, username = "demo-coordinator", password = COORDINATOR_PASSWORD) {
  const result = await post(env, "/api/vms/staff/login", { username, password });
  assert.equal(result.response.status, 200);
  return result.body.token;
}

async function seed(env, token) {
  return post(env, "/api/vms/demo/seed", { pins: VISITOR_PINS }, token);
}

async function createExistingSecretary(env, password = SECRETARY_PASSWORD) {
  const coordinatorToken = await login(env);
  const result = await post(env, "/api/vms/staff/accounts/create", {
    name: "Synthetic Secretary",
    username: "demo-secretary",
    password,
    confirmPassword: password,
    role: "SECRETARY",
  }, coordinatorToken);
  assert.equal(result.response.status, 201);
  return result;
}

function insertStaffFixture(database, {
  id,
  name,
  username,
  role = "SECRETARY",
  active = 1,
  createdAt = "2026-01-01T00:00:00.000Z",
}) {
  database.prepare(
    `INSERT INTO staff
      (id,name,username,password_salt,password_hash,password_iterations,role,active,created_at,updated_at)
     VALUES (?,?,?,?,?,?,?,?,?,?)`,
  ).run(id, name, username, "synthetic-salt", "synthetic-hash", 200000, role, active, createdAt, createdAt);
}

function apiFor(env) {
  return async (route, body, token) => {
    let result;
    try {
      result = body === null
        ? await get(env, route, token)
        : await post(env, route, body, token);
    } catch (error) {
      error.status = 500;
      throw error;
    }
    if (!result.response.ok) {
      const error = new Error(result.body.error || "request_failed");
      error.status = result.response.status;
      error.apiCode = result.body.error;
      throw error;
    }
    return result.body;
  };
}

async function writeTestCredentials(directory, credentials) {
  const credentialPath = path.join(directory, "credentials.json");
  await fs.writeFile(credentialPath, `${JSON.stringify(credentials, null, 2)}\n`, {
    mode: 0o600,
  });
  return credentialPath;
}

async function withCredentialFixture(callback, credentials = initialCredentials()) {
  return withTemporaryDirectory(async (directory) => {
    const credentialDirectory = path.join(directory, "credentials");
    await fs.mkdir(credentialDirectory, { mode: 0o700 });
    await fs.chmod(credentialDirectory, 0o700);
    const credentialPath = await writeTestCredentials(credentialDirectory, credentials);
    return callback({ credentialDirectory, credentialPath });
  });
}

function initialCredentials() {
  return {
    version: 1,
    coordinator: {
      username: "demo-coordinator",
      password: COORDINATOR_PASSWORD,
    },
    visitorPins: { ...VISITOR_PINS },
  };
}

function credentialHashes(database) {
  return {
    coordinator: database.prepare(
      "SELECT password_salt,password_hash,password_iterations FROM staff WHERE id=?",
    ).get(DEMO_COORDINATOR_ID),
    pins: database.prepare(
      "SELECT visitor_id,salt,pin_hash,iterations FROM visitor_pins ORDER BY visitor_id",
    ).all(),
  };
}

function resettableState(database) {
  const tables = [
    "staff",
    "staff_login_throttles",
    "passkey_auth_throttles",
    "kiosk_pairing_codes",
    "kiosk_sessions",
    "kiosk_devices",
    "qr_tokens",
    "webauthn_challenges",
    "visitor_sessions",
    "visitor_credentials",
    "visitor_pins",
    "visits",
    "visitors",
    "checkin_sessions",
    "audit_logs",
  ];
  return Object.fromEntries(
    tables.map((table) => [
      table,
      database.prepare(`SELECT * FROM ${table} ORDER BY rowid`).all(),
    ]),
  );
}

async function createUnmarkedDatabase(databasePath, marker) {
  const database = new DatabaseSync(databasePath);
  database.exec(`PRAGMA application_id=${DEMO_DATABASE_APPLICATION_ID}`);
  database.exec(`
    CREATE TABLE system_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at TEXT NOT NULL
    )
  `);
  if (marker !== undefined) {
    database.prepare(
      "INSERT INTO system_settings(key,value,updated_at) VALUES ('demo_environment',?,?)",
    ).run(marker, new Date().toISOString());
  }
  database.close();
  await fs.chmod(databasePath, 0o600);
}

test("file-backed initialization applies the actual migration files to a new empty database", async () => {
  await withTemporaryDirectory(async (directory) => {
    const databasePath = path.join(directory, "new-demo.sqlite");
    await initializeDatabase(databasePath);
    const database = new DatabaseSync(databasePath);
    try {
      const migrations = (await fs.readdir(MIGRATIONS_DIRECTORY))
        .filter((name) => /^\d{4}_.+\.sql$/.test(name))
        .sort();
      assert.equal(Number(database.prepare("PRAGMA user_version").get().user_version), migrations.length);
      assert.equal(
        Number(database.prepare("PRAGMA application_id").get().application_id),
        DEMO_DATABASE_APPLICATION_ID,
      );
      assert.equal(
        database.prepare("SELECT value FROM system_settings WHERE key='demo_environment'").get().value,
        DEMO_MARKER,
      );
      for (const table of ["staff", "checkin_sessions", "visitors", "visitor_pins", "visits", "audit_logs"]) {
        assert.ok(
          database.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name=?").get(table),
          `expected migrated table ${table}`,
        );
      }
      assert.ok(
        database.prepare("SELECT name FROM sqlite_master WHERE type='index' AND name='idx_one_open_checkin_session'").get(),
      );
    } finally {
      database.close();
    }
  });
});

test("file-backed initialization removes its newly created file after migration failure", async () => {
  await withTemporaryDirectory(async (directory) => {
    const databasePath = path.join(directory, "failed-demo.sqlite");
    const migrationsDirectory = path.join(directory, "failing-migrations");
    await fs.mkdir(migrationsDirectory, { mode: 0o700 });
    await fs.writeFile(
      path.join(migrationsDirectory, "0001_failure.sql"),
      "CREATE TABLE partial_schema (id TEXT); SELECT * FROM missing_table;",
      { mode: 0o600 },
    );

    await assert.rejects(
      initializeDatabase(databasePath, migrationsDirectory),
      /Could not apply local demo schema/,
    );
    await assert.rejects(fs.access(databasePath), { code: "ENOENT" });
  });
});

test("file-backed initialization removes its newly created file after demo marker setup failure", async () => {
  await withTemporaryDirectory(async (directory) => {
    const databasePath = path.join(directory, "marker-failure.sqlite");
    const migrationsDirectory = path.join(directory, "marker-failure-migrations");
    await fs.mkdir(migrationsDirectory, { mode: 0o700 });
    await fs.writeFile(
      path.join(migrationsDirectory, "0001_missing-settings.sql"),
      "CREATE TABLE unrelated_schema (id TEXT);",
      { mode: 0o600 },
    );

    await assert.rejects(
      initializeDatabase(databasePath, migrationsDirectory),
      /system_settings/,
    );
    await assert.rejects(fs.access(databasePath), { code: "ENOENT" });
  });
});

for (const scenario of [
  { title: "missing marker", marker: undefined },
  { title: "incorrect marker", marker: "another-demo-instance" },
]) {
  test(`file-backed initialization rejects an existing database with a ${scenario.title} without changing it`, async () => {
    await withTemporaryDirectory(async (directory) => {
      const databasePath = path.join(directory, "unmarked.sqlite");
      await createUnmarkedDatabase(databasePath, scenario.marker);
      const before = await fs.readFile(databasePath);
      await assert.rejects(
        initializeDatabase(databasePath),
        /demo marker/i,
      );
      assert.deepEqual(await fs.readFile(databasePath), before);
    });
  });
}

test("file-backed bootstrap creates one Coordinator and an OPEN session", async () => {
  await withInitializedDatabase(async ({ database, env }) => {
    const result = await bootstrap(env);
    assert.equal(result.response.status, 200);
    assert.equal(result.body.account.role, "COORDINATOR");
    assert.equal(result.body.session.state, "OPEN");
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM staff").get().count, 1);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM checkin_sessions").get().count, 1);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM audit_logs").get().count, 1);
    const coordinator = database.prepare("SELECT * FROM staff WHERE id=?").get(DEMO_COORDINATOR_ID);
    assert.equal(coordinator.role, "COORDINATOR");
    assert.notEqual(coordinator.password_hash, COORDINATOR_PASSWORD);
    const token = await login(env);
    assert.equal(createHash("sha256").update(token).digest("base64url"), database.prepare(
      "SELECT token_hash FROM staff_sessions ORDER BY rowid DESC LIMIT 1",
    ).get()?.token_hash);
  });
});

test("file-backed failed bootstrap leaves no Coordinator or audit record", async () => {
  await withInitializedDatabase(async ({ database, env }) => {
    database.exec(`
      CREATE TRIGGER reject_demo_bootstrap_audit
      BEFORE INSERT ON audit_logs
      WHEN NEW.action='demo.coordinator_bootstrapped'
      BEGIN
        SELECT RAISE(ABORT, 'synthetic audit failure');
      END
    `);
    await assert.rejects(bootstrap(env), /synthetic audit failure/);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM staff").get().count, 0);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM checkin_sessions").get().count, 0);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM audit_logs").get().count, 0);
  });
});

test("file-backed bootstrap rejects a conflicting session before creating an account", async () => {
  await withInitializedDatabase(async ({ database, env }) => {
    const now = new Date().toISOString();
    database.prepare(
      `INSERT INTO checkin_sessions
        (id,state,capacity,full_message,paused_message,opened_at,closed_at)
       VALUES ('preexisting-session','CLOSED',5,'Full','Paused',?,?)`,
    ).run(now, now);
    const result = await bootstrap(env);
    assert.equal(result.response.status, 409);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM staff").get().count, 0);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM audit_logs").get().count, 0);
  });
});

test("file-backed synthetic visitor seeding is repeatable without duplicate records", async () => {
  await withInitializedDatabase(async ({ database, env }) => {
    assert.equal((await bootstrap(env)).response.status, 200);
    const token = await login(env);
    assert.equal((await seed(env, token)).response.status, 200);
    assert.equal((await seed(env, token)).response.status, 200);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM visitors").get().count, 4);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM visits").get().count, 4);
    assert.equal(
      database.prepare("SELECT COUNT(*) AS count FROM visits WHERE status='INSIDE'").get().count,
      2,
    );
    assert.equal(
      database.prepare("SELECT COUNT(*) AS count FROM visits WHERE status='CHECKED_OUT'").get().count,
      2,
    );
  });
});

test("file-backed reset succeeds only with Coordinator session and matching password", async () => {
  await withInitializedDatabase(async ({ database, env }) => {
    assert.equal((await bootstrap(env)).response.status, 200);
    let token = await login(env);
    assert.equal((await seed(env, token)).response.status, 200);

    const incorrectConfirmation = await post(env, "/api/vms/demo/reset", {
      confirmation: "not-the-reset-confirmation",
      password: COORDINATOR_PASSWORD,
    }, token);
    assert.equal(incorrectConfirmation.response.status, 400);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM visitors").get().count, 4);

    const unauthenticated = await post(env, "/api/vms/demo/reset", {
      confirmation: DEMO_RESET_CONFIRMATION,
      password: COORDINATOR_PASSWORD,
    });
    assert.equal(unauthenticated.response.status, 403);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM visitors").get().count, 4);

    const incorrectCredential = await post(env, "/api/vms/demo/reset", {
      confirmation: DEMO_RESET_CONFIRMATION,
      password: "incorrect-file-backed-coordinator-password",
    }, token);
    assert.equal(incorrectCredential.response.status, 403);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM visitors").get().count, 4);

    const reset = await post(env, "/api/vms/demo/reset", {
      confirmation: DEMO_RESET_CONFIRMATION,
      password: COORDINATOR_PASSWORD,
    }, token);
    assert.equal(reset.response.status, 200);
    assert.equal(reset.body.session.state, "OPEN");
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM staff").get().count, 1);
    assert.equal(
      database.prepare("SELECT id FROM staff WHERE role='COORDINATOR'").get().id,
      DEMO_COORDINATOR_ID,
    );
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM checkin_sessions").get().count, 1);
    assert.equal(
      database.prepare("SELECT COUNT(*) AS count FROM checkin_sessions WHERE state='OPEN'").get().count,
      1,
    );
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM visitors").get().count, 0);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM visits").get().count, 0);
    const resetSession = database.prepare(
      "SELECT id,state,capacity,opened_by FROM checkin_sessions WHERE id=?",
    ).get(DEMO_SESSION_ID);
    assert.equal(resetSession.id, DEMO_SESSION_ID);
    assert.equal(resetSession.state, "OPEN");
    assert.equal(resetSession.capacity, DEMO_SESSION_CAPACITY);
    assert.equal(resetSession.opened_by, DEMO_COORDINATOR_ID);
    assert.equal(
      database.prepare("SELECT COUNT(*) AS count FROM audit_logs WHERE action='demo.reset'").get().count,
      1,
    );
  });
});

test("file-backed reset failure rolls back deletions and preserves prior data", async () => {
  await withInitializedDatabase(async ({ database, env }) => {
    assert.equal((await bootstrap(env)).response.status, 200);
    const token = await login(env);
    assert.equal((await seed(env, token)).response.status, 200);
    const before = resettableState(database);
    const tokenHash = createHash("sha256").update(token).digest("base64url");
    const sessionBefore = database.prepare(
      "SELECT token_hash,staff_id,expires_at,revoked_at FROM staff_sessions WHERE token_hash=?",
    ).get(tokenHash);

    database.exec(`
      CREATE TRIGGER reject_demo_coordinator_replacement
      BEFORE INSERT ON staff
      WHEN NEW.id='${DEMO_COORDINATOR_ID}'
      BEGIN
        SELECT RAISE(ABORT, 'synthetic replacement failure');
      END
    `);

    await assert.rejects(
      post(env, "/api/vms/demo/reset", {
        confirmation: DEMO_RESET_CONFIRMATION,
        password: COORDINATOR_PASSWORD,
      }, token),
      /synthetic replacement failure/,
    );
    assert.deepEqual(resettableState(database), before);
    assert.deepEqual(
      database.prepare(
        "SELECT token_hash,staff_id,expires_at,revoked_at FROM staff_sessions WHERE token_hash=?",
      ).get(tokenHash),
      sessionBefore,
    );
  });
});

test("file-backed reset rejects a Secretary session", async () => {
  await withInitializedDatabase(async ({ database, env }) => {
    assert.equal((await bootstrap(env)).response.status, 200);
    const coordinatorToken = await login(env);
    assert.equal((await seed(env, coordinatorToken)).response.status, 200);
    const created = await post(env, "/api/vms/staff/accounts/create", {
      name: "Demo Secretary",
      username: "demo-secretary",
      password: SECRETARY_PASSWORD,
      confirmPassword: SECRETARY_PASSWORD,
      role: "SECRETARY",
    }, coordinatorToken);
    assert.equal(created.response.status, 201);
    const secretaryToken = await login(env, "demo-secretary", SECRETARY_PASSWORD);

    const result = await post(env, "/api/vms/demo/reset", {
      confirmation: DEMO_RESET_CONFIRMATION,
      password: COORDINATOR_PASSWORD,
    }, secretaryToken);
    assert.equal(result.response.status, 403);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM visitors").get().count, 4);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM staff").get().count, 2);
  });
});

test("Coordinator can read a safe staff directory with account status and timestamps", async () => {
  await withInitializedDatabase(async ({ database, env }) => {
    assert.equal((await bootstrap(env)).response.status, 200);
    const coordinatorToken = await login(env);
    await createExistingSecretary(env);
    database.prepare(
      "UPDATE staff SET active=0 WHERE username='demo-secretary'",
    ).run();

    const result = await get(env, "/api/vms/staff/accounts", coordinatorToken);
    assert.equal(result.response.status, 200);
    assert.equal(result.body.ok, true);
    assert.equal(result.body.accounts.length, 2);
    assert.deepEqual(result.body.pagination, {
      limit: 50,
      offset: 0,
      hasMore: false,
      nextOffset: null,
    });
    for (const account of result.body.accounts) {
      assert.deepEqual(Object.keys(account).sort(), [
        "active",
        "created_at",
        "id",
        "name",
        "role",
        "updated_at",
        "username",
      ]);
      assert.ok(account.created_at);
      assert.ok(account.updated_at);
    }
    const secretary = result.body.accounts.find((account) => account.username === "demo-secretary");
    assert.equal(secretary.role, "SECRETARY");
    assert.equal(secretary.active, false);
    assert.equal(typeof secretary.id, "string");
    const serialized = JSON.stringify(result.body).toLowerCase();
    for (const forbiddenField of [
      "password",
      "password_hash",
      "password_salt",
      "token",
      "session",
      "failed_attempts",
    ]) {
      assert.equal(serialized.includes(forbiddenField), false);
    }
  });
});

test("Secretary and unauthenticated callers cannot read the staff directory", async () => {
  await withInitializedDatabase(async ({ env }) => {
    assert.equal((await bootstrap(env)).response.status, 200);
    const coordinatorToken = await login(env);
    await createExistingSecretary(env);
    const secretaryToken = await login(env, "demo-secretary", SECRETARY_PASSWORD);

    const unauthenticated = await get(env, "/api/vms/staff/accounts");
    assert.equal(unauthenticated.response.status, 403);
    assert.deepEqual(unauthenticated.body, { error: "forbidden" });

    const secretary = await get(env, "/api/vms/staff/accounts", secretaryToken);
    assert.equal(secretary.response.status, 403);
    assert.deepEqual(secretary.body, { error: "forbidden" });

    assert.equal(
      (await get(env, "/api/vms/staff/accounts", coordinatorToken)).response.status,
      200,
    );
  });
});

test("staff directory returns an empty page and paginates within its bounded limit", async () => {
  await withInitializedDatabase(async ({ database, d1, env }) => {
    assert.equal((await bootstrap(env)).response.status, 200);
    const coordinatorToken = await login(env);

    const emptyD1 = {
      prepare(sql) {
        if (sql.includes("ORDER BY created_at DESC, id ASC")) {
          return {
            bind() { return this; },
            all() { return { results: [] }; },
          };
        }
        return d1.prepare(sql);
      },
      batch: (statements) => d1.batch(statements),
    };
    const empty = await get(
      { ...env, VMS_DEMO_DB: emptyD1 },
      "/api/vms/staff/accounts",
      coordinatorToken,
    );
    assert.equal(empty.response.status, 200);
    assert.deepEqual(empty.body.accounts, []);
    assert.equal(empty.body.pagination.hasMore, false);

    insertStaffFixture(database, {
      id: "staff-directory-a",
      name: "Synthetic Staff A",
      username: "staff-directory-a",
      createdAt: "2099-01-01T00:00:00.000Z",
    });
    insertStaffFixture(database, {
      id: "staff-directory-b",
      name: "Synthetic Staff B",
      username: "staff-directory-b",
      createdAt: "2099-01-01T00:00:00.000Z",
      active: 0,
    });
    const first = await get(
      env,
      "/api/vms/staff/accounts?limit=1&offset=0",
      coordinatorToken,
    );
    const second = await get(
      env,
      "/api/vms/staff/accounts?limit=1&offset=1",
      coordinatorToken,
    );
    const third = await get(
      env,
      "/api/vms/staff/accounts?limit=1&offset=2",
      coordinatorToken,
    );
    assert.equal(first.body.accounts.length, 1);
    assert.equal(first.body.pagination.hasMore, true);
    assert.equal(first.body.pagination.nextOffset, 1);
    assert.equal(second.body.accounts.length, 1);
    assert.equal(second.body.pagination.nextOffset, 2);
    assert.equal(third.body.accounts.length, 1);
    assert.equal(third.body.pagination.hasMore, false);
    assert.equal(third.body.pagination.nextOffset, null);
    assert.equal(new Set([
      first.body.accounts[0].id,
      second.body.accounts[0].id,
      third.body.accounts[0].id,
    ]).size, 3);

    const tooMany = await get(
      env,
      "/api/vms/staff/accounts?limit=101",
      coordinatorToken,
    );
    assert.equal(tooMany.response.status, 400);
    assert.deepEqual(tooMany.body, { error: "invalid_pagination" });
  });
});

test("staff directory reports unexpected database errors without exposing details", async () => {
  await withInitializedDatabase(async ({ d1, env }) => {
    assert.equal((await bootstrap(env)).response.status, 200);
    const coordinatorToken = await login(env);
    const brokenD1 = {
      prepare(sql) {
        if (sql.includes("ORDER BY created_at DESC, id ASC")) {
          throw new Error("sensitive sqlite diagnostic");
        }
        return d1.prepare(sql);
      },
      batch: (statements) => d1.batch(statements),
    };

    const result = await get(
      { ...env, VMS_DEMO_DB: brokenD1 },
      "/api/vms/staff/accounts",
      coordinatorToken,
    );
    assert.equal(result.response.status, 500);
    assert.deepEqual(result.body, { error: "staff_directory_unavailable" });
    assert.equal(JSON.stringify(result.body).includes("sensitive"), false);
  });
});

test("Coordinator creates only Secretary accounts and audits the created target without credentials", async () => {
  await withInitializedDatabase(async ({ database, env }) => {
    assert.equal((await bootstrap(env)).response.status, 200);
    const coordinatorToken = await login(env);
    const password = "stage-two-secretary-password";
    const result = await post(env, "/api/vms/staff/accounts/create", {
      name: "Synthetic Staff Member",
      username: "synthetic.staff",
      password,
      confirmPassword: password,
      role: "SECRETARY",
    }, coordinatorToken);

    assert.equal(result.response.status, 201);
    assert.equal(result.body.ok, true);
    assert.deepEqual(result.body.account, {
      id: result.body.account.id,
      name: "Synthetic Staff Member",
      username: "synthetic.staff",
      role: "SECRETARY",
      active: true,
      created_at: result.body.account.created_at,
    });
    assert.equal(typeof result.body.account.id, "string");
    assert.equal(typeof result.body.account.created_at, "string");
    assert.equal(JSON.stringify(result.body).includes(password), false);
    assert.equal(/password|salt|token|session/i.test(JSON.stringify(result.body)), false);

    const stored = database.prepare(
      "SELECT id,role,active,password_salt,password_hash FROM staff WHERE username=?",
    ).get("synthetic.staff");
    assert.equal(stored.id, result.body.account.id);
    assert.equal(stored.role, "SECRETARY");
    assert.equal(stored.active, 1);
    assert.notEqual(stored.password_hash, password);
    assert.notEqual(stored.password_salt, password);

    const event = database.prepare(
      `SELECT actor_type,actor_id,action,entity_type,entity_id,created_at
       FROM audit_logs WHERE action='staff.created'`,
    ).get();
    assert.deepEqual({ ...event }, {
      actor_type: "staff",
      actor_id: DEMO_COORDINATOR_ID,
      action: "staff.created",
      entity_type: "staff",
      entity_id: stored.id,
      created_at: event.created_at,
    });
    assert.ok(event.created_at);
    assert.equal(JSON.stringify(event).includes(password), false);
  });
});

test("staff account creation rejects duplicate usernames, invalid fields, and Coordinator roles", async () => {
  await withInitializedDatabase(async ({ database, env }) => {
    assert.equal((await bootstrap(env)).response.status, 200);
    const coordinatorToken = await login(env);
    const password = "stage-two-secretary-password";
    const validBody = {
      name: "Synthetic Secretary",
      username: "synthetic-secretary",
      password,
      confirmPassword: password,
      role: "SECRETARY",
    };
    assert.equal(
      (await post(env, "/api/vms/staff/accounts/create", validBody, coordinatorToken)).response.status,
      201,
    );
    const duplicate = await post(env, "/api/vms/staff/accounts/create", validBody, coordinatorToken);
    assert.equal(duplicate.response.status, 409);
    assert.deepEqual(duplicate.body, { error: "username_exists" });

    const invalidBodies = [
      { ...validBody, name: " " },
      { ...validBody, username: "not a username" },
      { ...validBody, password: "short", confirmPassword: "short" },
      { ...validBody, password: `${password} `, confirmPassword: `${password} ` },
      { ...validBody, password: "x".repeat(201), confirmPassword: "x".repeat(201) },
      { ...validBody, confirmPassword: "different-password" },
      { ...validBody, role: "COORDINATOR" },
    ];
    for (const body of invalidBodies) {
      const result = await post(env, "/api/vms/staff/accounts/create", body, coordinatorToken);
      assert.equal(result.response.status, 400);
      assert.equal(JSON.stringify(result.body).includes(body.password), false);
    }
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM staff").get().count, 2);
  });
});

test("only Coordinators may create staff accounts or change account status", async () => {
  await withInitializedDatabase(async ({ env }) => {
    assert.equal((await bootstrap(env)).response.status, 200);
    const coordinatorToken = await login(env);
    await createExistingSecretary(env);
    const secretaryToken = await login(env, "demo-secretary", SECRETARY_PASSWORD);
    const directory = await get(env, "/api/vms/staff/accounts", coordinatorToken);
    const targetId = directory.body.accounts.find(
      (account) => account.username === "demo-secretary",
    ).id;
    const createBody = {
      name: "Another Secretary",
      username: "another-secretary",
      password: "stage-two-secretary-password",
      confirmPassword: "stage-two-secretary-password",
      role: "SECRETARY",
    };

    const unauthenticatedCreate = await post(
      env,
      "/api/vms/staff/accounts/create",
      createBody,
    );
    assert.equal(unauthenticatedCreate.response.status, 403);
    const secretaryCreate = await post(
      env,
      "/api/vms/staff/accounts/create",
      createBody,
      secretaryToken,
    );
    assert.equal(secretaryCreate.response.status, 403);
    const secretaryStatus = await post(
      env,
      "/api/vms/staff/accounts/set-active",
      { staffId: "demo-secretary", active: false },
      secretaryToken,
    );
    assert.equal(secretaryStatus.response.status, 403);
    const unauthenticatedStatus = await post(
      env,
      "/api/vms/staff/accounts/set-active",
      { staffId: "demo-secretary", active: false },
    );
    assert.equal(unauthenticatedStatus.response.status, 403);
    const unauthenticatedActivity = await get(
      env,
      `/api/vms/staff/accounts/activity?staffId=${targetId}`,
    );
    assert.equal(unauthenticatedActivity.response.status, 403);
    const secretaryActivity = await get(
      env,
      `/api/vms/staff/accounts/activity?staffId=${targetId}`,
      secretaryToken,
    );
    assert.equal(secretaryActivity.response.status, 403);

    const coordinatorRole = await post(
      env,
      "/api/vms/staff/accounts/create",
      { ...createBody, role: "COORDINATOR" },
      coordinatorToken,
    );
    assert.equal(coordinatorRole.response.status, 400);
  });
});

test("Coordinator can disable and re-enable a Secretary without restoring revoked sessions", async () => {
  await withInitializedDatabase(async ({ database, env }) => {
    assert.equal((await bootstrap(env)).response.status, 200);
    const coordinatorToken = await login(env);
    await createExistingSecretary(env);
    const secretaryToken = await login(env, "demo-secretary", SECRETARY_PASSWORD);
    const tokenHash = createHash("sha256").update(secretaryToken).digest("base64url");
    const sessionBefore = database.prepare(
      "SELECT token_hash,staff_id,revoked_at FROM staff_sessions WHERE token_hash=?",
    ).get(tokenHash);
    assert.equal(sessionBefore.revoked_at, null);
    const target = database.prepare("SELECT id FROM staff WHERE username=?").get("demo-secretary");

    const disabled = await post(env, "/api/vms/staff/accounts/set-active", {
      staffId: target.id,
      active: false,
    }, coordinatorToken);
    assert.equal(disabled.response.status, 200);
    assert.deepEqual(disabled.body, { ok: true, active: false });
    assert.equal(database.prepare("SELECT active FROM staff WHERE id=?").get(target.id).active, 0);
    const revokedSession = database.prepare(
      "SELECT revoked_at FROM staff_sessions WHERE token_hash=?",
    ).get(tokenHash);
    assert.ok(revokedSession.revoked_at);
    const staleSessionResponse = await get(env, "/api/vms/staff/dashboard", secretaryToken);
    assert.equal(staleSessionResponse.response.status, 403);

    const enabled = await post(env, "/api/vms/staff/accounts/set-active", {
      staffId: target.id,
      active: true,
    }, coordinatorToken);
    assert.equal(enabled.response.status, 200);
    assert.deepEqual(enabled.body, { ok: true, active: true });
    assert.equal(database.prepare("SELECT active FROM staff WHERE id=?").get(target.id).active, 1);
    assert.equal(
      database.prepare("SELECT revoked_at FROM staff_sessions WHERE token_hash=?").get(tokenHash).revoked_at,
      revokedSession.revoked_at,
    );
    assert.equal((await get(env, "/api/vms/staff/dashboard", secretaryToken)).response.status, 403);

    const events = database.prepare(
      `SELECT actor_type,actor_id,action,entity_type,entity_id,created_at
       FROM audit_logs WHERE action IN ('staff.created','staff.disabled','staff.enabled')
       ORDER BY rowid`,
    ).all();
    assert.deepEqual(events.map((event) => event.action), [
      "staff.created",
      "staff.disabled",
      "staff.enabled",
    ]);
    for (const event of events) {
      assert.equal(event.actor_type, "staff");
      assert.equal(event.actor_id, DEMO_COORDINATOR_ID);
      assert.equal(event.entity_type, "staff");
      assert.equal(event.entity_id, target.id);
      assert.ok(event.created_at);
      assert.equal(JSON.stringify(event).includes(SECRETARY_PASSWORD), false);
      assert.equal(JSON.stringify(event).includes(secretaryToken), false);
    }

    const activityFirstPage = await get(
      env,
      `/api/vms/staff/accounts/activity?staffId=${target.id}&limit=1&offset=0`,
      coordinatorToken,
    );
    assert.equal(activityFirstPage.response.status, 200);
    assert.equal(activityFirstPage.body.events.length, 1);
    assert.equal(activityFirstPage.body.pagination.hasMore, true);
    assert.equal(activityFirstPage.body.pagination.nextOffset, 1);
    const activityPages = [activityFirstPage.body.events[0]];
    for (const offset of [1, 2]) {
      const page = await get(
        env,
        `/api/vms/staff/accounts/activity?staffId=${target.id}&limit=1&offset=${offset}`,
        coordinatorToken,
      );
      assert.equal(page.response.status, 200);
      activityPages.push(...page.body.events);
    }
    assert.deepEqual(new Set(activityPages.map((event) => event.action)), new Set([
      "staff.created",
      "staff.disabled",
      "staff.enabled",
    ]));
    for (const event of activityPages) {
      assert.deepEqual(Object.keys(event).sort(), ["action", "actor", "created_at"]);
      assert.equal(event.actor.id, DEMO_COORDINATOR_ID);
      assert.equal(event.actor.username, "demo-coordinator");
      assert.ok(event.created_at);
      assert.equal(JSON.stringify(event).includes(SECRETARY_PASSWORD), false);
      assert.equal(JSON.stringify(event).includes(secretaryToken), false);
    }
  });
});

test("status changes reject self-disable, malformed requests, and nonexistent accounts", async () => {
  await withInitializedDatabase(async ({ env }) => {
    assert.equal((await bootstrap(env)).response.status, 200);
    const coordinatorToken = await login(env);

    const selfDisable = await post(env, "/api/vms/staff/accounts/set-active", {
      staffId: DEMO_COORDINATOR_ID,
      active: false,
    }, coordinatorToken);
    assert.equal(selfDisable.response.status, 409);
    assert.deepEqual(selfDisable.body, { error: "cannot_disable_self" });
    const blankId = await post(env, "/api/vms/staff/accounts/set-active", {
      staffId: "",
      active: false,
    }, coordinatorToken);
    assert.equal(blankId.response.status, 400);
    const malformedState = await post(env, "/api/vms/staff/accounts/set-active", {
      staffId: DEMO_COORDINATOR_ID,
      active: "false",
    }, coordinatorToken);
    assert.equal(malformedState.response.status, 400);
    const nonexistent = await post(env, "/api/vms/staff/accounts/set-active", {
      staffId: "00000000-0000-4000-8000-000000000099",
      active: false,
    }, coordinatorToken);
    assert.equal(nonexistent.response.status, 404);
    assert.deepEqual(nonexistent.body, { error: "staff_account_not_found" });
    const nonexistentActivity = await get(
      env,
      "/api/vms/staff/accounts/activity?staffId=00000000-0000-4000-8000-000000000099",
      coordinatorToken,
    );
    assert.equal(nonexistentActivity.response.status, 404);
  });
});

test("concurrent Coordinator deactivation cannot remove the last active Coordinator", async () => {
  await withInitializedDatabase(async ({ database, env }) => {
    assert.equal((await bootstrap(env)).response.status, 200);
    const firstToken = await login(env);
    insertStaffFixture(database, {
      id: "00000000-0000-4000-8000-000000000202",
      name: "Synthetic Coordinator Two",
      username: "synthetic-coordinator-two",
      role: "COORDINATOR",
    });
    database.prepare(
      `UPDATE staff
       SET password_salt=(SELECT password_salt FROM staff WHERE id=?),
           password_hash=(SELECT password_hash FROM staff WHERE id=?),
           password_iterations=(SELECT password_iterations FROM staff WHERE id=?)
       WHERE id=?`,
    ).run(
      DEMO_COORDINATOR_ID,
      DEMO_COORDINATOR_ID,
      DEMO_COORDINATOR_ID,
      "00000000-0000-4000-8000-000000000202",
    );
    const secondToken = await login(
      env,
      "synthetic-coordinator-two",
      COORDINATOR_PASSWORD,
    );

    const [first, second] = await Promise.all([
      post(env, "/api/vms/staff/accounts/set-active", {
        staffId: "00000000-0000-4000-8000-000000000202",
        active: false,
      }, firstToken),
      post(env, "/api/vms/staff/accounts/set-active", {
        staffId: DEMO_COORDINATOR_ID,
        active: false,
      }, secondToken),
    ]);
    assert.equal([first.response.status, second.response.status].filter((status) => status === 200).length, 1);
    assert.ok([403, 409].includes(
      [first.response.status, second.response.status].find((status) => status !== 200),
    ));
    assert.equal(
      database.prepare("SELECT COUNT(*) AS count FROM staff WHERE role='COORDINATOR' AND active=1").get().count,
      1,
    );
  });
});

test("failed account audit writes roll back creation, status changes, and session revocation", async () => {
  await withInitializedDatabase(async ({ database, env }) => {
    assert.equal((await bootstrap(env)).response.status, 200);
    const coordinatorToken = await login(env);
    const password = "stage-two-secretary-password";
    database.exec(`
      CREATE TRIGGER reject_staff_created_audit
      BEFORE INSERT ON audit_logs
      WHEN NEW.action='staff.created'
      BEGIN
        SELECT RAISE(ABORT, 'synthetic account audit failure');
      END
    `);
    const failedCreate = await post(env, "/api/vms/staff/accounts/create", {
      name: "Synthetic Secretary",
      username: "audit-failure-secretary",
      password,
      confirmPassword: password,
      role: "SECRETARY",
    }, coordinatorToken);
    assert.equal(failedCreate.response.status, 500);
    assert.deepEqual(failedCreate.body, { error: "staff_account_unavailable" });
    assert.equal(
      database.prepare("SELECT COUNT(*) AS count FROM staff WHERE username='audit-failure-secretary'").get().count,
      0,
    );
    database.exec("DROP TRIGGER reject_staff_created_audit");

    await createExistingSecretary(env);
    const secretaryToken = await login(env, "demo-secretary", SECRETARY_PASSWORD);
    const tokenHash = createHash("sha256").update(secretaryToken).digest("base64url");
    database.exec(`
      CREATE TRIGGER reject_staff_disabled_audit
      BEFORE INSERT ON audit_logs
      WHEN NEW.action='staff.disabled'
      BEGIN
        SELECT RAISE(ABORT, 'synthetic status audit failure');
      END
    `);
    const target = database.prepare("SELECT id FROM staff WHERE username='demo-secretary'").get();
    const failedDisable = await post(env, "/api/vms/staff/accounts/set-active", {
      staffId: target.id,
      active: false,
    }, coordinatorToken);
    assert.equal(failedDisable.response.status, 500);
    assert.equal(database.prepare("SELECT active FROM staff WHERE id=?").get(target.id).active, 1);
    assert.equal(
      database.prepare("SELECT revoked_at FROM staff_sessions WHERE token_hash=?").get(tokenHash).revoked_at,
      null,
    );
  });
});

test("Secretary creation stores a confirmed synthetic account without printing its password", async () => {
  await withCredentialFixture(async ({ credentialDirectory, credentialPath }) => {
    await withInitializedDatabase(async ({ database, env }) => {
      assert.equal((await bootstrap(env)).response.status, 200);
      const coordinatorToken = await login(env);
      assert.equal((await seed(env, coordinatorToken)).response.status, 200);
      const visitorsBefore = database.prepare("SELECT * FROM visitors ORDER BY id").all();
      const visitsBefore = database.prepare("SELECT * FROM visits ORDER BY id").all();
      const coordinatorBefore = credentialHashes(database).coordinator;
      const localApi = apiFor(env);
      let generatedPassword;
      let accountResponse;
      const api = async (route, body, token) => {
        const result = await localApi(route, body, token);
        if (route === "/api/vms/staff/accounts/create") {
          generatedPassword = body.password;
          accountResponse = result;
        }
        return result;
      };
      const output = [];
      const originalLog = console.log;
      console.log = (...values) => output.push(values.join(" "));
      try {
        await createSecretary({ credentialDirectory, credentialPath, api });
      } finally {
        console.log = originalLog;
      }

      const credentials = JSON.parse(await fs.readFile(credentialPath, "utf8"));
      assert.equal(credentials.secretary.username, "demo-secretary");
      assert.ok(credentials.secretary.password.length >= 12);
      assert.equal(generatedPassword, credentials.secretary.password);
      assert.equal(accountResponse.ok, true);
      assert.equal(accountResponse.account.username, "demo-secretary");
      assert.equal(accountResponse.account.role, "SECRETARY");
      assert.ok(!output.join("\n").includes(generatedPassword));
      assert.equal((await fs.stat(credentialPath)).mode & 0o777, 0o600);
      assert.equal((await fs.stat(credentialDirectory)).mode & 0o777, 0o700);
      assert.equal(
        database.prepare("SELECT COUNT(*) AS count FROM staff WHERE role='SECRETARY'").get().count,
        1,
      );
      assert.deepEqual(
        database.prepare("SELECT * FROM visitors ORDER BY id").all(),
        visitorsBefore,
      );
      assert.deepEqual(
        database.prepare("SELECT * FROM visits ORDER BY id").all(),
        visitsBefore,
      );
      assert.deepEqual(credentialHashes(database).coordinator, coordinatorBefore);
      assert.equal(
        typeof await login(env, "demo-secretary", generatedPassword),
        "string",
      );
    });
  });
});

test("Secretary creation refuses an account already in credentials or the local demo database", async () => {
  const credentialsWithSecretary = {
    ...initialCredentials(),
    secretary: { username: "demo-secretary", password: SECRETARY_PASSWORD },
  };
  await withCredentialFixture(async ({ credentialDirectory, credentialPath }) => {
    await withInitializedDatabase(async ({ database, env }) => {
      assert.equal((await bootstrap(env)).response.status, 200);
      let apiCalls = 0;
      await assert.rejects(
        createSecretary({
          credentialDirectory,
          credentialPath,
          api: async () => {
            apiCalls += 1;
            throw new Error("The API must not be called for a recorded account.");
          },
        }),
        /already recorded/,
      );
      assert.equal(apiCalls, 0);
      assert.equal(database.prepare("SELECT COUNT(*) AS count FROM staff").get().count, 1);
    });
  }, credentialsWithSecretary);

  await withCredentialFixture(async ({ credentialDirectory, credentialPath }) => {
    await withInitializedDatabase(async ({ database, env }) => {
      assert.equal((await bootstrap(env)).response.status, 200);
      const coordinatorToken = await login(env);
      const existingSecretary = await post(env, "/api/vms/staff/accounts/create", {
        name: "Existing synthetic Secretary",
        username: "another-secretary",
        password: SECRETARY_PASSWORD,
        confirmPassword: SECRETARY_PASSWORD,
        role: "SECRETARY",
      }, coordinatorToken);
      assert.equal(existingSecretary.response.status, 201);

      await assert.rejects(
        createSecretary({ credentialDirectory, credentialPath, api: apiFor(env) }),
        /Secretary account already exists/,
      );
      assert.equal(
        database.prepare("SELECT COUNT(*) AS count FROM staff WHERE role='SECRETARY'").get().count,
        1,
      );
      assert.equal(
        JSON.parse(await fs.readFile(credentialPath, "utf8")).secretary,
        undefined,
      );
    });
  });
});

test("Secretary creation reports API failures without exposing the generated password", async () => {
  await withCredentialFixture(async ({ credentialDirectory, credentialPath }) => {
    await withInitializedDatabase(async ({ database, env }) => {
      assert.equal((await bootstrap(env)).response.status, 200);
      const localApi = apiFor(env);
      let generatedPassword;
      const api = async (route, body, token) => {
        if (route === "/api/vms/staff/accounts/create") {
          generatedPassword = body.password;
          const error = new Error(`synthetic API failure ${body.password}`);
          error.status = 503;
          throw error;
        }
        return localApi(route, body, token);
      };

      await assert.rejects(
        createSecretary({ credentialDirectory, credentialPath, api }),
        (error) => {
          assert.match(error.message, /could not create the synthetic Secretary account/);
          assert.ok(!error.message.includes(generatedPassword));
          return true;
        },
      );
      assert.equal(database.prepare("SELECT COUNT(*) AS count FROM staff").get().count, 1);
      assert.equal(
        JSON.parse(await fs.readFile(credentialPath, "utf8")).secretary,
        undefined,
      );
    });
  });
});

test("Secretary creation reports credential persistence failure after API creation without exposing the password", async () => {
  await withCredentialFixture(async ({ credentialDirectory, credentialPath }) => {
    await withInitializedDatabase(async ({ database, env }) => {
      assert.equal((await bootstrap(env)).response.status, 200);
      const localApi = apiFor(env);
      let generatedPassword;
      const api = async (route, body, token) => {
        if (route === "/api/vms/staff/accounts/create") {
          generatedPassword = body.password;
        }
        return localApi(route, body, token);
      };
      const write = async () => {
        throw new Error(generatedPassword);
      };

      await assert.rejects(
        createSecretary({ credentialDirectory, credentialPath, api, write }),
        (error) => {
          assert.match(error.message, /account was created, but saving its credentials failed/);
          assert.ok(!error.message.includes(generatedPassword));
          return true;
        },
      );
      assert.equal(
        database.prepare("SELECT COUNT(*) AS count FROM staff WHERE role='SECRETARY'").get().count,
        1,
      );
      assert.equal(
        JSON.parse(await fs.readFile(credentialPath, "utf8")).secretary,
        undefined,
      );
    });
  });
});

test("Secretary recovery resets only the active synthetic account and preserves other demo state", async () => {
  await withCredentialFixture(async ({ credentialDirectory, credentialPath }) => {
    await withInitializedDatabase(async ({ database, env }) => {
      assert.equal((await bootstrap(env)).response.status, 200);
      const coordinatorToken = await login(env);
      assert.equal((await seed(env, coordinatorToken)).response.status, 200);
      await createExistingSecretary(env);

      const visitorsBefore = database.prepare("SELECT * FROM visitors ORDER BY id").all();
      const visitsBefore = database.prepare("SELECT * FROM visits ORDER BY id").all();
      const coordinatorBefore = credentialHashes(database).coordinator;
      const unauthenticated = await post(
        env,
        "/api/vms/demo/secretary/recovery/check",
        {},
      );
      assert.equal(unauthenticated.response.status, 403);
      const unauthenticatedReset = await post(
        env,
        "/api/vms/demo/secretary/recovery/reset",
        { password: "synthetic-test-password-at-least-32-chars" },
      );
      assert.equal(unauthenticatedReset.response.status, 403);
      const nonDemoRequest = await handleVms(
        makeRequest("/api/vms/demo/secretary/recovery/check", {
          method: "POST",
          body: {},
        }),
        {},
      );
      assert.equal(nonDemoRequest.status, 404);

      const output = [];
      const originalLog = console.log;
      console.log = (...values) => output.push(values.join(" "));
      try {
        await recoverSecretary({
          credentialDirectory,
          credentialPath,
          api: apiFor(env),
        });
      } finally {
        console.log = originalLog;
      }

      const credentials = JSON.parse(await fs.readFile(credentialPath, "utf8"));
      const secretaryPassword = credentials.secretary.password;
      assert.equal(credentials.secretary.username, "demo-secretary");
      assert.equal(credentials.secretary.pending, undefined);
      assert.equal(Buffer.from(secretaryPassword, "base64url").length, 32);
      assert.ok(!output.join("\n").includes(secretaryPassword));
      assert.equal((await fs.stat(credentialPath)).mode & 0o777, 0o600);
      assert.equal((await fs.stat(credentialDirectory)).mode & 0o777, 0o700);
      assert.equal(
        database.prepare("SELECT COUNT(*) AS count FROM staff").get().count,
        2,
      );
      assert.equal(
        database.prepare(
          "SELECT active FROM staff WHERE username='demo-secretary' AND role='SECRETARY'",
        ).get().active,
        1,
      );
      assert.deepEqual(
        database.prepare("SELECT * FROM visitors ORDER BY id").all(),
        visitorsBefore,
      );
      assert.deepEqual(
        database.prepare("SELECT * FROM visits ORDER BY id").all(),
        visitsBefore,
      );
      assert.deepEqual(credentialHashes(database).coordinator, coordinatorBefore);
      assert.equal(
        database.prepare(
          "SELECT COUNT(*) AS count FROM audit_logs WHERE action='staff.password_recovered'",
        ).get().count,
        1,
      );
      const loginResult = await post(env, "/api/vms/staff/login", {
        username: "demo-secretary",
        password: secretaryPassword,
      });
      assert.equal(loginResult.response.status, 200);
    });
  });
});

test("Secretary recovery refuses a missing account without changing credentials", async () => {
  await withCredentialFixture(async ({ credentialDirectory, credentialPath }) => {
    await withInitializedDatabase(async ({ database, env }) => {
      assert.equal((await bootstrap(env)).response.status, 200);
      const before = await fs.readFile(credentialPath, "utf8");
      await assert.rejects(
        recoverSecretary({ credentialDirectory, credentialPath, api: apiFor(env) }),
        /No demo-secretary account exists/,
      );
      assert.equal(await fs.readFile(credentialPath, "utf8"), before);
      assert.equal(
        database.prepare("SELECT COUNT(*) AS count FROM staff WHERE role='SECRETARY'").get().count,
        0,
      );
    });
  });
});

test("Secretary recovery refuses an account with the wrong role", async () => {
  await withCredentialFixture(async ({ credentialDirectory, credentialPath }) => {
    await withInitializedDatabase(async ({ database, env }) => {
      assert.equal((await bootstrap(env)).response.status, 200);
      await createExistingSecretary(env);
      database.prepare(
        "UPDATE staff SET role='COORDINATOR' WHERE username='demo-secretary'",
      ).run();
      const before = await fs.readFile(credentialPath, "utf8");
      const passwordHashBefore = database.prepare(
        "SELECT password_hash FROM staff WHERE username='demo-secretary'",
      ).get().password_hash;

      await assert.rejects(
        recoverSecretary({ credentialDirectory, credentialPath, api: apiFor(env) }),
        /not a Secretary/,
      );
      assert.equal(await fs.readFile(credentialPath, "utf8"), before);
      assert.equal(
        database.prepare(
          "SELECT password_hash FROM staff WHERE username='demo-secretary'",
        ).get().password_hash === passwordHashBefore,
        true,
      );
    });
  });
});

test("Secretary recovery refuses an inactive account without changing credentials", async () => {
  await withCredentialFixture(async ({ credentialDirectory, credentialPath }) => {
    await withInitializedDatabase(async ({ database, env }) => {
      assert.equal((await bootstrap(env)).response.status, 200);
      await createExistingSecretary(env);
      database.prepare(
        "UPDATE staff SET active=0 WHERE username='demo-secretary'",
      ).run();
      const before = await fs.readFile(credentialPath, "utf8");
      const passwordHashBefore = database.prepare(
        "SELECT password_hash FROM staff WHERE username='demo-secretary'",
      ).get().password_hash;

      await assert.rejects(
        recoverSecretary({ credentialDirectory, credentialPath, api: apiFor(env) }),
        /account is inactive/,
      );
      assert.equal(await fs.readFile(credentialPath, "utf8"), before);
      assert.equal(
        database.prepare(
          "SELECT password_hash FROM staff WHERE username='demo-secretary'",
        ).get().password_hash === passwordHashBefore,
        true,
      );
    });
  });
});

test("Secretary recovery keeps a private pending password when the reset API fails", async () => {
  await withCredentialFixture(async ({ credentialDirectory, credentialPath }) => {
    await withInitializedDatabase(async ({ database, env }) => {
      assert.equal((await bootstrap(env)).response.status, 200);
      await createExistingSecretary(env);
      const passwordHashBefore = database.prepare(
        "SELECT password_hash FROM staff WHERE username='demo-secretary'",
      ).get().password_hash;
      const localApi = apiFor(env);
      let generatedPassword;
      const api = async (route, body, token) => {
        if (route === "/api/vms/demo/secretary/recovery/reset") {
          generatedPassword = body.password;
          const error = new Error(`synthetic API failure ${body.password}`);
          error.status = 503;
          throw error;
        }
        return localApi(route, body, token);
      };

      await assert.rejects(
        recoverSecretary({ credentialDirectory, credentialPath, api }),
        (error) => {
          assert.match(error.message, /pending credential is stored privately/);
          assert.ok(!error.message.includes(generatedPassword));
          return true;
        },
      );
      const credentials = JSON.parse(await fs.readFile(credentialPath, "utf8"));
      assert.equal(credentials.secretary.pending, true);
      assert.equal(credentials.secretary.password, generatedPassword);
      assert.equal(
        database.prepare(
          "SELECT password_hash FROM staff WHERE username='demo-secretary'",
        ).get().password_hash === passwordHashBefore,
        true,
      );
      assert.equal(
        database.prepare(
          "SELECT active FROM staff WHERE username='demo-secretary'",
        ).get().active,
        1,
      );
    });
  });
});

test("Secretary recovery handles credential persistence failures without losing the pending password", async () => {
  await withCredentialFixture(async ({ credentialDirectory, credentialPath }) => {
    await withInitializedDatabase(async ({ database, env }) => {
      assert.equal((await bootstrap(env)).response.status, 200);
      await createExistingSecretary(env);
      const originalPasswordHash = database.prepare(
        "SELECT password_hash FROM staff WHERE username='demo-secretary'",
      ).get().password_hash;
      let resetCalls = 0;
      let generatedPassword;
      const api = async (route, body, token) => {
        if (route === "/api/vms/demo/secretary/recovery/reset") {
          resetCalls += 1;
          generatedPassword = body.password;
        }
        return apiFor(env)(route, body, token);
      };
      const failingWrite = async (credentials) => {
        generatedPassword = credentials.secretary.password;
        throw new Error(generatedPassword);
      };

      await assert.rejects(
        recoverSecretary({
          credentialDirectory,
          credentialPath,
          api,
          write: failingWrite,
        }),
        (error) => {
          assert.match(error.message, /password was not changed/);
          assert.ok(!error.message.includes(generatedPassword));
          return true;
        },
      );
      assert.equal(resetCalls, 0);
      assert.equal(
        database.prepare(
          "SELECT password_hash FROM staff WHERE username='demo-secretary'",
        ).get().password_hash === originalPasswordHash,
        true,
      );
      assert.equal(
        JSON.parse(await fs.readFile(credentialPath, "utf8")).secretary,
        undefined,
      );
    });
  });

  await withCredentialFixture(async ({ credentialDirectory, credentialPath }) => {
    await withInitializedDatabase(async ({ database, env }) => {
      assert.equal((await bootstrap(env)).response.status, 200);
      await createExistingSecretary(env);
      const localApi = apiFor(env);
      let generatedPassword;
      let writeCount = 0;
      const api = async (route, body, token) => {
        if (route === "/api/vms/demo/secretary/recovery/reset") {
          generatedPassword = body.password;
        }
        return localApi(route, body, token);
      };
      const failFinalWrite = async (credentials, createOnly, directory) => {
        writeCount += 1;
        if (writeCount === 1) {
          return writeTestCredentials(directory, credentials);
        }
        throw new Error(generatedPassword);
      };

      await assert.rejects(
        recoverSecretary({
          credentialDirectory,
          credentialPath,
          api,
          write: failFinalWrite,
        }),
        (error) => {
          assert.match(error.message, /pending password remains in the private file/);
          assert.ok(!error.message.includes(generatedPassword));
          return true;
        },
      );
      const credentials = JSON.parse(await fs.readFile(credentialPath, "utf8"));
      assert.equal(credentials.secretary.pending, true);
      assert.equal(credentials.secretary.password, generatedPassword);
      const loginResult = await post(env, "/api/vms/staff/login", {
        username: "demo-secretary",
        password: generatedPassword,
      });
      assert.equal(loginResult.response.status, 200);
      assert.equal(
        database.prepare(
          "SELECT active FROM staff WHERE username='demo-secretary'",
        ).get().active,
        1,
      );
    });
  });
});

test("credential rotation replaces Coordinator password and all four PINs without changing visits", async () => {
  await withTemporaryDirectory(async (directory) => {
    const credentialDirectory = path.join(directory, "credentials");
    await fs.mkdir(credentialDirectory, { mode: 0o700 });
    await fs.chmod(credentialDirectory, 0o700);
    await withInitializedDatabase(async ({ database, env }) => {
      assert.equal((await bootstrap(env)).response.status, 200);
      const token = await login(env);
      assert.equal((await seed(env, token)).response.status, 200);
      const credentialPath = await writeTestCredentials(
        credentialDirectory,
        initialCredentials(),
      );
      const oldHashes = credentialHashes(database);
      const oldVisits = database.prepare(
        "SELECT id,visitor_id,status,session_id FROM visits ORDER BY id",
      ).all();

      await rotateCredentials({
        credentialDirectory,
        credentialPath,
        api: apiFor(env),
      });

      const next = JSON.parse(await fs.readFile(credentialPath, "utf8"));
      assert.equal(next.version, 1);
      assert.equal(next.coordinator.username, "demo-coordinator");
      assert.notEqual(next.coordinator.password, COORDINATOR_PASSWORD);
      assert.ok(next.coordinator.password.length >= 32);
      assert.deepEqual(Object.keys(next.visitorPins).sort(), Object.keys(VISITOR_PINS).sort());
      for (const [visitorId, pin] of Object.entries(next.visitorPins)) {
        assert.match(pin, /^\d{6}$/);
        assert.notEqual(pin, VISITOR_PINS[visitorId]);
      }

      const newHashes = credentialHashes(database);
      assert.notEqual(newHashes.coordinator.password_hash, oldHashes.coordinator.password_hash);
      assert.equal(newHashes.coordinator.password_iterations, 200000);
      assert.equal(newHashes.pins.length, 4);
      for (const pin of newHashes.pins) {
        assert.equal(pin.iterations, 100000);
        assert.notEqual(
          pin.pin_hash,
          oldHashes.pins.find((oldPin) => oldPin.visitor_id === pin.visitor_id).pin_hash,
        );
      }
      assert.deepEqual(
        database.prepare("SELECT id,visitor_id,status,session_id FROM visits ORDER BY id").all(),
        oldVisits,
      );
      assert.equal(database.prepare("SELECT COUNT(*) AS count FROM visitors").get().count, 4);
      assert.equal(
        database.prepare(
          "SELECT COUNT(*) AS count FROM audit_logs WHERE action='demo.credentials_rotated'",
        ).get().count,
        1,
      );
      await assert.rejects(login(env, "demo-coordinator", COORDINATOR_PASSWORD));
      const newToken = await login(env, "demo-coordinator", next.coordinator.password);
      for (const visitor of [
        ["2025550101", "00000000-0000-4000-8000-000000000101"],
        ["2025550102", "00000000-0000-4000-8000-000000000102"],
        ["2025550103", "00000000-0000-4000-8000-000000000103"],
        ["2025550104", "00000000-0000-4000-8000-000000000104"],
      ]) {
        const result = await post(env, "/api/vms/auth/pin", {
          phone: visitor[0],
          pin: next.visitorPins[visitor[1]],
        });
        assert.equal(result.response.status, 200);
      }
      assert.equal(typeof newToken, "string");
      await assert.rejects(fs.access(`${credentialPath}.rotation-pending.json`), { code: "ENOENT" });
    });
  });
});

test("credential rotation recovers a pending database commit before starting another rotation", async () => {
  await withTemporaryDirectory(async (directory) => {
    const credentialDirectory = path.join(directory, "credentials");
    await fs.mkdir(credentialDirectory, { mode: 0o700 });
    await fs.chmod(credentialDirectory, 0o700);
    await withInitializedDatabase(async ({ database, env }) => {
      assert.equal((await bootstrap(env)).response.status, 200);
      const currentToken = await login(env);
      assert.equal((await seed(env, currentToken)).response.status, 200);
      const previous = initialCredentials();
      const recovered = {
        version: 1,
        coordinator: {
          username: "demo-coordinator",
          password: "recovered-synthetic-coordinator-password",
        },
        visitorPins: {
          "00000000-0000-4000-8000-000000000101": "810001",
          "00000000-0000-4000-8000-000000000102": "810002",
          "00000000-0000-4000-8000-000000000103": "810003",
          "00000000-0000-4000-8000-000000000104": "810004",
        },
      };
      const api = apiFor(env);
      const coordinator = await api("/api/vms/staff/login", previous.coordinator);
      await api(
        "/api/vms/demo/rotate-credentials",
        {
          currentPassword: previous.coordinator.password,
          currentPins: previous.visitorPins,
          newPassword: recovered.coordinator.password,
          newPins: recovered.visitorPins,
        },
        coordinator.token,
      );
      await api("/api/vms/staff/logout", {}, coordinator.token);

      const credentialPath = await writeTestCredentials(credentialDirectory, previous);
      await fs.writeFile(
        `${credentialPath}.rotation-pending.json`,
        `${JSON.stringify({
          version: 1,
          phase: "commit",
          previous,
          next: recovered,
        }, null, 2)}\n`,
        { mode: 0o600 },
      );
      let loginCalls = 0;
      const failAfterRecovery = async (route, body, token) => {
        if (route === "/api/vms/staff/login") {
          loginCalls += 1;
          if (loginCalls === 3) {
            const error = new Error("synthetic stop after pending recovery");
            error.status = 503;
            throw error;
          }
        }
        return api(route, body, token);
      };

      await assert.rejects(
        rotateCredentials({
          credentialDirectory,
          credentialPath,
          api: failAfterRecovery,
        }),
        /synthetic stop after pending recovery/,
      );
      assert.deepEqual(JSON.parse(await fs.readFile(credentialPath, "utf8")), recovered);
      await assert.rejects(fs.access(`${credentialPath}.rotation-pending.json`), { code: "ENOENT" });
      assert.equal(typeof await login(env, "demo-coordinator", recovered.coordinator.password), "string");
      assert.equal(database.prepare("SELECT COUNT(*) AS count FROM visitors").get().count, 4);
      assert.equal(database.prepare("SELECT COUNT(*) AS count FROM visits").get().count, 4);
    });
  });
});

test("credential rotation reports success when the database commits but the API response is lost", async () => {
  await withTemporaryDirectory(async (directory) => {
    const credentialDirectory = path.join(directory, "credentials");
    await fs.mkdir(credentialDirectory, { mode: 0o700 });
    await fs.chmod(credentialDirectory, 0o700);
    await withInitializedDatabase(async ({ database, env }) => {
      assert.equal((await bootstrap(env)).response.status, 200);
      const token = await login(env);
      assert.equal((await seed(env, token)).response.status, 200);
      const previous = initialCredentials();
      const credentialPath = await writeTestCredentials(credentialDirectory, previous);
      const api = apiFor(env);
      let loseResponse = true;
      const loseCommittedResponse = async (route, body, sessionToken) => {
        const result = await api(route, body, sessionToken);
        if (route === "/api/vms/demo/rotate-credentials" && loseResponse) {
          loseResponse = false;
          const error = new Error("synthetic lost rotation response");
          error.status = 500;
          throw error;
        }
        return result;
      };

      await rotateCredentials({
        credentialDirectory,
        credentialPath,
        api: loseCommittedResponse,
      });

      const next = JSON.parse(await fs.readFile(credentialPath, "utf8"));
      assert.notEqual(next.coordinator.password, previous.coordinator.password);
      assert.equal(typeof await login(env, "demo-coordinator", next.coordinator.password), "string");
      for (const [phone, visitorId] of [
        ["2025550101", "00000000-0000-4000-8000-000000000101"],
        ["2025550102", "00000000-0000-4000-8000-000000000102"],
        ["2025550103", "00000000-0000-4000-8000-000000000103"],
        ["2025550104", "00000000-0000-4000-8000-000000000104"],
      ]) {
        assert.equal((await post(env, "/api/vms/auth/pin", {
          phone,
          pin: next.visitorPins[visitorId],
        })).response.status, 200);
      }
      assert.equal(
        database.prepare(
          "SELECT COUNT(*) AS count FROM audit_logs WHERE action='demo.credentials_rotated'",
        ).get().count,
        1,
      );
      await assert.rejects(fs.access(`${credentialPath}.rotation-pending.json`), { code: "ENOENT" });
    });
  });
});

test("credential rotation rejects invalid authorization without changing credentials or hashes", async () => {
  await withTemporaryDirectory(async (directory) => {
    const credentialDirectory = path.join(directory, "credentials");
    await fs.mkdir(credentialDirectory, { mode: 0o700 });
    await fs.chmod(credentialDirectory, 0o700);
    await withInitializedDatabase(async ({ database, env }) => {
      assert.equal((await bootstrap(env)).response.status, 200);
      const coordinatorToken = await login(env);
      assert.equal((await seed(env, coordinatorToken)).response.status, 200);
      const created = await post(env, "/api/vms/staff/accounts/create", {
        name: "Demo Secretary",
        username: "demo-secretary",
        password: SECRETARY_PASSWORD,
        confirmPassword: SECRETARY_PASSWORD,
        role: "SECRETARY",
      }, coordinatorToken);
      assert.equal(created.response.status, 201);
      const secretaryToken = await login(env, "demo-secretary", SECRETARY_PASSWORD);
      const before = credentialHashes(database);
      const body = {
        currentPassword: COORDINATOR_PASSWORD,
        currentPins: VISITOR_PINS,
        newPassword: "synthetic-new-coordinator-password-never-reuse",
        newPins: Object.fromEntries(
          Object.keys(VISITOR_PINS).map((id, index) => [id, String(700001 + index)]),
        ),
      };
      for (const token of [null, secretaryToken]) {
        const response = await post(
          env,
          "/api/vms/demo/rotate-credentials",
          body,
          token,
        );
        assert.equal(response.response.status, 403);
      }
      const incorrectPassword = await post(
        env,
        "/api/vms/demo/rotate-credentials",
        { ...body, currentPassword: "incorrect-synthetic-coordinator-password" },
        coordinatorToken,
      );
      assert.equal(incorrectPassword.response.status, 403);
      const incorrectPin = await post(
        env,
        "/api/vms/demo/rotate-credentials",
        {
          ...body,
          currentPins: {
            ...VISITOR_PINS,
            "00000000-0000-4000-8000-000000000101": "999999",
          },
        },
        coordinatorToken,
      );
      assert.equal(incorrectPin.response.status, 403);
      assert.deepEqual(credentialHashes(database), before);
      assert.equal(
        database.prepare(
          "SELECT COUNT(*) AS count FROM audit_logs WHERE action='demo.credentials_rotated'",
        ).get().count,
        0,
      );
    });
  });
});

test("credential rotation database failure leaves previous hashes and credentials intact", async () => {
  await withTemporaryDirectory(async (directory) => {
    const credentialDirectory = path.join(directory, "credentials");
    await fs.mkdir(credentialDirectory, { mode: 0o700 });
    await fs.chmod(credentialDirectory, 0o700);
    await withInitializedDatabase(async ({ database, env }) => {
      assert.equal((await bootstrap(env)).response.status, 200);
      const token = await login(env);
      assert.equal((await seed(env, token)).response.status, 200);
      const previous = initialCredentials();
      const credentialPath = await writeTestCredentials(credentialDirectory, previous);
      const before = credentialHashes(database);
      database.exec(`
        CREATE TRIGGER reject_demo_credential_rotation
        BEFORE UPDATE ON visitor_pins
        BEGIN
          SELECT RAISE(ABORT, 'synthetic rotation database failure');
        END
      `);

      await assert.rejects(
        rotateCredentials({
          credentialDirectory,
          credentialPath,
          api: apiFor(env),
        }),
        /synthetic rotation database failure/,
      );
      assert.deepEqual(credentialHashes(database), before);
      assert.deepEqual(JSON.parse(await fs.readFile(credentialPath, "utf8")), previous);
      await assert.rejects(fs.access(`${credentialPath}.rotation-pending.json`), { code: "ENOENT" });
      assert.equal(
        database.prepare(
          "SELECT COUNT(*) AS count FROM audit_logs WHERE action='demo.credentials_rotated'",
        ).get().count,
        0,
      );
    });
  });
});

test("credential file write failure rolls database rotation back to the previous credentials", async () => {
  await withTemporaryDirectory(async (directory) => {
    const credentialDirectory = path.join(directory, "credentials");
    await fs.mkdir(credentialDirectory, { mode: 0o700 });
    await fs.chmod(credentialDirectory, 0o700);
    await withInitializedDatabase(async ({ database, env }) => {
      assert.equal((await bootstrap(env)).response.status, 200);
      const token = await login(env);
      assert.equal((await seed(env, token)).response.status, 200);
      const previous = initialCredentials();
      const credentialPath = await writeTestCredentials(credentialDirectory, previous);
      let failedNewWrite = false;
      let attemptedCredentials;
      const write = async (credentials, createOnly, targetDirectory, targetPath) => {
        if (credentials.coordinator.password !== previous.coordinator.password && !failedNewWrite) {
          failedNewWrite = true;
          attemptedCredentials = credentials;
          throw new Error("synthetic credentials-file write failure");
        }
        return fs.writeFile(
          targetPath,
          `${JSON.stringify(credentials, null, 2)}\n`,
          { mode: 0o600 },
        );
      };

      await assert.rejects(
        rotateCredentials({
          credentialDirectory,
          credentialPath,
          api: apiFor(env),
          write,
        }),
        /synthetic credentials-file write failure/,
      );
      assert.equal(failedNewWrite, true);
      assert.deepEqual(JSON.parse(await fs.readFile(credentialPath, "utf8")), previous);
      await assert.rejects(fs.access(`${credentialPath}.rotation-pending.json`), { code: "ENOENT" });
      const oldToken = await login(env);
      assert.equal(typeof oldToken, "string");
      for (const [phone, visitorId] of [
        ["2025550101", "00000000-0000-4000-8000-000000000101"],
        ["2025550102", "00000000-0000-4000-8000-000000000102"],
        ["2025550103", "00000000-0000-4000-8000-000000000103"],
        ["2025550104", "00000000-0000-4000-8000-000000000104"],
      ]) {
        assert.equal((await post(env, "/api/vms/auth/pin", {
          phone,
          pin: previous.visitorPins[visitorId],
        })).response.status, 200);
        assert.equal((await post(env, "/api/vms/auth/pin", {
          phone,
          pin: attemptedCredentials.visitorPins[visitorId],
        })).response.status, 401);
      }
      assert.equal(
        database.prepare(
          "SELECT COUNT(*) AS count FROM audit_logs WHERE action='demo.credentials_rotated'",
        ).get().count,
        2,
      );
    });
  });
});
