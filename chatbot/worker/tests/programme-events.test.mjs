import test from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { handleVms } from "../src/vms.js";
import { initializeDatabase } from "../demo/demo-control.mjs";
import { LocalDemoD1 } from "../demo/local-demo-runtime.mjs";
import {
  DEMO_DATABASE_NAME,
  DEMO_INSTANCE_ID,
} from "../demo/constants.mjs";

async function withTemporaryDatabase(callback) {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "acm-events-test-"));
  await fs.chmod(directory, 0o700);
  let d1 = null;
  try {
    const databasePath = path.join(directory, "events.sqlite");
    await initializeDatabase(databasePath);
    const database = new DatabaseSync(databasePath);
    database.exec("PRAGMA foreign_keys=ON");
    d1 = new LocalDemoD1(database);
    const env = {
      VMS_DEMO_MODE: "true",
      VMS_DEMO_DATABASE_NAME: DEMO_DATABASE_NAME,
      VMS_DEMO_INSTANCE_ID: DEMO_INSTANCE_ID,
      VMS_DEMO_DB: d1,
      ALLOWED_ORIGINS: "http://localhost:8000",
    };
    return await callback({ database, env });
  } finally {
    d1?.close();
    await fs.rm(directory, { recursive: true, force: true });
  }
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

async function request(env, route, { method = "GET", body, token } = {}) {
  const response = await handleVms(makeRequest(route, { method, body, token }), env);
  return { response, body: await response.json() };
}

async function post(env, route, body, token) {
  return request(env, route, { method: "POST", body, token });
}

async function bootstrapCoordinator(env) {
  const password = randomBytes(32).toString("base64url");
  await post(env, "/api/vms/demo/bootstrap", { password });
  const login = await post(env, "/api/vms/staff/login", {
    username: "demo-coordinator",
    password,
  });
  assert.equal(login.response.status, 200);
  return login.body.token;
}

async function createVisitor(database, token) {
  const id = randomUUID();
  const now = new Date().toISOString();
  database.prepare(
    `INSERT INTO visitors
      (id, full_name, phone, created_at, updated_at, phone_verified_at, phone_verified_by,
       auth_setup_required)
     VALUES (?, ?, ?, ?, ?, ?, ?, 0)`,
  ).run(id, "Synthetic Programme Visitor", `synthetic-${id}`, now, now, now, "synthetic-test");
  database.prepare(
    `INSERT INTO visitor_sessions
      (token_hash, visitor_id, expires_at, last_activity_at, kiosk_id)
     VALUES (?, ?, ?, ?, NULL)`,
  ).run(
    createHash("sha256").update(token).digest("base64url"),
    id,
    new Date(Date.now() + 60 * 60 * 1000).toISOString(),
    now,
  );
  return id;
}

test("programme events support Coordinator publishing and visitor participation with role checks", async () => {
  await withTemporaryDatabase(async ({ database, env }) => {
    const coordinatorToken = await bootstrapCoordinator(env);
    const visitorToken = randomBytes(32).toString("base64url");
    const visitorId = await createVisitor(database, visitorToken);
    const startsAt = new Date(Date.now() + 60 * 60 * 1000).toISOString();
    const endsAt = new Date(Date.now() + 2 * 60 * 60 * 1000).toISOString();
    const eventInput = {
      title: "DEMO — Investor Presentation: Digital Skills",
      description: "Synthetic demonstration programme; not a scheduled real-world event.",
      startsAt,
      endsAt,
      location: "DEMO room",
      status: "DRAFT",
      isSynthetic: true,
    };

    const unauthorizedCreate = await post(env, "/api/vms/staff/events", eventInput, visitorToken);
    assert.equal(unauthorizedCreate.response.status, 403);
    const invalidSynthetic = await post(env, "/api/vms/staff/events", {
      ...eventInput,
      title: "Digital Skills",
    }, coordinatorToken);
    assert.equal(invalidSynthetic.response.status, 400);

    const created = await post(env, "/api/vms/staff/events", eventInput, coordinatorToken);
    assert.equal(created.response.status, 201);
    const eventId = created.body.eventId;
    const hiddenDraft = await request(env, "/api/vms/events");
    assert.equal(hiddenDraft.body.events.length, 0);

    const published = await post(env, `/api/vms/staff/events/${eventId}`, {
      ...eventInput,
      status: "PUBLISHED",
    }, coordinatorToken);
    assert.equal(published.response.status, 200);
    const publicEvents = await request(env, "/api/vms/events");
    assert.equal(publicEvents.response.status, 200);
    assert.equal(publicEvents.body.events.length, 1);
    assert.equal(publicEvents.body.events[0].is_synthetic, 1);

    const anonymousParticipation = await post(
      env,
      `/api/vms/events/${eventId}/participation`,
      {},
    );
    assert.equal(anonymousParticipation.response.status, 403);
    const registered = await post(
      env,
      `/api/vms/events/${eventId}/participation`,
      {},
      visitorToken,
    );
    assert.equal(registered.response.status, 201);
    const duplicate = await post(
      env,
      `/api/vms/events/${eventId}/participation`,
      {},
      visitorToken,
    );
    assert.equal(duplicate.response.status, 200);
    assert.equal(duplicate.body.duplicate, true);

    const participantList = await request(
      env,
      `/api/vms/staff/events/${eventId}`,
      { token: coordinatorToken },
    );
    assert.equal(participantList.body.participants.length, 1);
    assert.equal(participantList.body.participants[0].visitor_id, visitorId);
    const markedAttended = await post(
      env,
      `/api/vms/staff/events/${eventId}/participants/${participantList.body.participants[0].id}/attendance`,
      {},
      coordinatorToken,
    );
    assert.equal(markedAttended.response.status, 200);
    assert.equal(
      database.prepare(
        "SELECT status FROM programme_participation WHERE event_id=? AND visitor_id=?",
      ).get(eventId, visitorId).status,
      "ATTENDED",
    );

    const reports = await request(env, "/api/vms/staff/reports", { token: coordinatorToken });
    assert.equal(reports.response.status, 200);
    assert.equal(reports.body.totals.totalEvents, 1);
    assert.equal(reports.body.totals.participantsAttended, 1);
    assert.ok(reports.body.recentAudit.some((event) => event.action === "programme.created"));
    assert.ok(reports.body.recentAudit.some((event) => event.action === "programme.participant_attended"));
    assert.deepEqual(database.prepare("PRAGMA foreign_key_check").all(), []);
  });
});
