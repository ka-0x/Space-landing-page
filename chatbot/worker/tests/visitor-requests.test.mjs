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
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "acm-request-test-"));
  await fs.chmod(directory, 0o700);
  let d1 = null;
  try {
    const databasePath = path.join(directory, "requests.sqlite");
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

async function bootstrapAndLogin(env, password) {
  await post(env, "/api/vms/demo/bootstrap", { password });
  const login = await post(env, "/api/vms/staff/login", {
    username: "demo-coordinator",
    password,
  });
  assert.equal(login.response.status, 200);
  return login.body.token;
}

async function createSecretary(env, coordinatorToken, password) {
  const created = await post(env, "/api/vms/staff/accounts/create", {
    name: "Request Test Secretary",
    username: "request-test-secretary",
    password,
    confirmPassword: password,
    role: "SECRETARY",
  }, coordinatorToken);
  assert.equal(created.response.status, 201);
  const login = await post(env, "/api/vms/staff/login", {
    username: "request-test-secretary",
    password,
  });
  assert.equal(login.response.status, 200);
  return { id: created.body.account.id, token: login.body.token };
}

function createVisitorSession(database, visitorToken) {
  const id = randomUUID();
  const now = new Date().toISOString();
  database.prepare(
    `INSERT INTO visitors
      (id, full_name, phone, created_at, updated_at, phone_verified_at, phone_verified_by,
       auth_setup_required)
     VALUES (?, ?, ?, ?, ?, ?, ?, 0)`,
  ).run(id, "Synthetic Request Visitor", `synthetic-${randomUUID()}`, now, now, now, "synthetic-test");
  database.prepare(
    `INSERT INTO visitor_sessions
      (token_hash, visitor_id, expires_at, last_activity_at, kiosk_id)
     VALUES (?, ?, ?, ?, NULL)`,
  ).run(
    createHash("sha256").update(visitorToken).digest("base64url"),
    id,
    new Date(Date.now() + 60 * 60 * 1000).toISOString(),
    now,
  );
  return id;
}

test("concurrent visitor request retries create one request, history event, and audit event", async () => {
  await withTemporaryDatabase(async ({ database, env }) => {
    const visitorToken = randomBytes(32).toString("base64url");
    createVisitorSession(database, visitorToken);
    const body = {
      requestType: "GENERAL",
      subject: "Concurrent retry",
      details: "This submission may be retried while the original is processing.",
      idempotencyKey: "concurrent-request-submission",
    };

    const results = await Promise.all([
      post(env, "/api/vms/visitor/requests", body, visitorToken),
      post(env, "/api/vms/visitor/requests", body, visitorToken),
    ]);
    assert.deepEqual(
      results.map((result) => result.response.status).sort(),
      [200, 201],
    );
    assert.equal(results[0].body.request.id, results[1].body.request.id);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM visitor_requests").get().count, 1);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM visitor_request_events").get().count, 1);
    assert.equal(
      database.prepare("SELECT COUNT(*) AS count FROM audit_logs WHERE action='request.submitted'").get().count,
      1,
    );
  });
});

test("visitor requests support authenticated submission and role-protected staff follow-up", async () => {
  await withTemporaryDatabase(async ({ database, env }) => {
    const coordinatorPassword = randomBytes(32).toString("base64url");
    const secretaryPassword = randomBytes(32).toString("base64url");
    const visitorToken = randomBytes(32).toString("base64url");
    const coordinatorToken = await bootstrapAndLogin(env, coordinatorPassword);
    const secretary = await createSecretary(env, coordinatorToken, secretaryPassword);
    const visitorId = createVisitorSession(database, visitorToken);

    const anonymous = await post(env, "/api/vms/visitor/requests", {
      requestType: "GENERAL",
      subject: "Question",
      details: "Please help.",
    });
    assert.equal(anonymous.response.status, 403);

    const invalid = await post(env, "/api/vms/visitor/requests", {
      requestType: "GENERAL",
      subject: "  ",
      details: "Please help.",
    }, visitorToken);
    assert.equal(invalid.response.status, 400);

    const submitted = await post(env, "/api/vms/visitor/requests", {
      visitorId: "untrusted-client-visitor",
      requestType: "GENERAL",
      subject: "Help with a programme",
      details: "I would like information about upcoming activities.",
      idempotencyKey: "request-test-submission",
    }, visitorToken);
    assert.equal(submitted.response.status, 201);
    const requestId = submitted.body.request.id;
    assert.equal(submitted.body.request.status, "OPEN");
    assert.equal(
      database.prepare("SELECT visitor_id FROM visitor_requests WHERE id=?").get(requestId).visitor_id,
      visitorId,
    );
    const duplicate = await post(env, "/api/vms/visitor/requests", {
      requestType: "GENERAL",
      subject: "Help with a programme",
      details: "I would like information about upcoming activities.",
      idempotencyKey: "request-test-submission",
    }, visitorToken);
    assert.equal(duplicate.response.status, 200);
    assert.equal(duplicate.body.duplicate, true);
    assert.equal(duplicate.body.request.id, requestId);
    assert.equal(
      database.prepare("SELECT COUNT(*) AS count FROM visitor_requests").get().count,
      1,
    );
    assert.equal(
      database.prepare("SELECT COUNT(*) AS count FROM visitor_request_events").get().count,
      1,
    );
    const conflictingDuplicate = await post(env, "/api/vms/visitor/requests", {
      requestType: "GENERAL",
      subject: "Help with a programme",
      details: "A different request using the same key.",
      idempotencyKey: "request-test-submission",
    }, visitorToken);
    assert.equal(conflictingDuplicate.response.status, 409);

    const missingIdempotencyKey = await post(env, "/api/vms/visitor/requests", {
      requestType: "GENERAL",
      subject: "Question",
      details: "Please help.",
    }, visitorToken);
    assert.equal(missingIdempotencyKey.response.status, 400);

    const secretaryList = await request(env, "/api/vms/staff/requests", {
      token: secretary.token,
    });
    assert.equal(secretaryList.response.status, 200);
    assert.equal(secretaryList.body.requests.length, 1);
    assert.equal(secretaryList.body.requests[0].subject, "Help with a programme");
    assert.equal(secretaryList.body.summary.open, 1);

    const secretaryDetails = await request(
      env,
      `/api/vms/staff/requests/${requestId}`,
      { token: secretary.token },
    );
    assert.equal(secretaryDetails.response.status, 200);
    assert.equal(secretaryDetails.body.request.visitor_id, visitorId);
    assert.deepEqual(
      secretaryDetails.body.events.map((event) => event.action),
      ["submitted"],
    );
    assert.equal(secretaryDetails.body.events[0].actor_name, "Synthetic Request Visitor");
    assert.equal(secretaryDetails.body.events[0].actor_role, "VISITOR");

    const assignmentForbidden = await post(
      env,
      `/api/vms/staff/requests/${requestId}/assignment`,
      { assignedTo: secretary.id },
      secretary.token,
    );
    assert.equal(assignmentForbidden.response.status, 403);
    const escalationForbidden = await post(
      env,
      `/api/vms/staff/requests/${requestId}/escalate`,
      {},
      secretary.token,
    );
    assert.equal(escalationForbidden.response.status, 403);

    const assigned = await post(
      env,
      `/api/vms/staff/requests/${requestId}/assignment`,
      { assignedTo: secretary.id },
      coordinatorToken,
    );
    assert.equal(assigned.response.status, 200);
    assert.equal(
      database.prepare("SELECT assigned_to FROM visitor_requests WHERE id=?").get(requestId).assigned_to,
      secretary.id,
    );

    const escalated = await post(
      env,
      `/api/vms/staff/requests/${requestId}/escalate`,
      {},
      coordinatorToken,
    );
    assert.equal(escalated.response.status, 200);
    assert.equal(
      database.prepare("SELECT priority FROM visitor_requests WHERE id=?").get(requestId).priority,
      "HIGH",
    );

    const status = await post(
      env,
      `/api/vms/staff/requests/${requestId}/status`,
      { status: "IN_PROGRESS" },
      secretary.token,
    );
    assert.equal(status.response.status, 200);
    const invalidStatus = await post(
      env,
      `/api/vms/staff/requests/${requestId}/status`,
      { status: "SECRET" },
      secretary.token,
    );
    assert.equal(invalidStatus.response.status, 400);

    const internalNote = await post(
      env,
      `/api/vms/staff/requests/${requestId}/notes`,
      { note: "Coordinate with the programme lead." },
      secretary.token,
    );
    assert.equal(internalNote.response.status, 200);
    const responseRecorded = await post(
      env,
      `/api/vms/staff/requests/${requestId}/responses`,
      { response: "Your question has been recorded for staff follow-up." },
      secretary.token,
    );
    assert.equal(responseRecorded.response.status, 200);

    const visitorCannotReadStaffDetails = await request(
      env,
      `/api/vms/staff/requests/${requestId}`,
      { token: visitorToken },
    );
    assert.equal(visitorCannotReadStaffDetails.response.status, 403);

    const finalDetails = await request(
      env,
      `/api/vms/staff/requests/${requestId}`,
      { token: coordinatorToken },
    );
    assert.equal(finalDetails.response.status, 200);
    assert.ok(finalDetails.body.events.some((event) =>
      event.action === "note_added" && event.note === "Coordinate with the programme lead."));
    assert.ok(finalDetails.body.events.some((event) =>
      event.action === "response_recorded" &&
      event.note === "Your question has been recorded for staff follow-up."));
    assert.ok(finalDetails.body.events.some((event) => event.action === "escalated"));
    assert.ok(finalDetails.body.events.some((event) =>
      event.actor_id === secretary.id && event.actor_role === "SECRETARY"));
    assert.ok(finalDetails.body.events.some((event) =>
      event.actor_type === "staff" && event.actor_role === "COORDINATOR"));
    assert.equal(database.prepare(
      "SELECT COUNT(*) AS count FROM audit_logs WHERE entity_type='visitor_request' AND entity_id=?",
    ).get(requestId).count, 6);
  });
});
