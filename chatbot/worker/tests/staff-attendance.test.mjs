import test from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { handleVms, attendanceDateFromTimestamp, attendanceEventFlags, openAttendanceStatus } from "../src/vms.js";
import { initializeDatabase } from "../demo/demo-control.mjs";
import { LocalDemoD1 } from "../demo/local-demo-runtime.mjs";
import {
  DEMO_COORDINATOR_ID,
  DEMO_DATABASE_NAME,
  DEMO_INSTANCE_ID,
} from "../demo/constants.mjs";

const COORDINATOR_PASSWORD = "attendance-test-coordinator-password";
const SECRETARY_PASSWORD = "attendance-test-secretary-password";

class InterleavingLocalDemoD1 extends LocalDemoD1 {
  constructor(database, sqlPredicate, beforeExecute) {
    super(database);
    this.sqlPredicate = sqlPredicate;
    this.beforeExecute = beforeExecute;
    this.executed = false;
  }

  prepare(sql) {
    const statement = super.prepare(sql);
    if (this.executed || !this.sqlPredicate(sql)) return statement;
    const first = statement.first.bind(statement);
    statement.first = () => {
      if (!this.executed) {
        this.executed = true;
        this.beforeExecute();
      }
      return first();
    };
    return statement;
  }
}

async function withTemporaryDatabase(callback) {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "acm-attendance-test-"));
  await fs.chmod(directory, 0o700);
  let d1 = null;
  try {
    const databasePath = path.join(directory, "attendance.sqlite");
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
    return await callback({ database, d1, env });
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
  const response = await handleVms(
    makeRequest(route, { method, body, token }),
    env,
  );
  return { response, body: await response.json() };
}

async function post(env, route, body, token) {
  return request(env, route, { method: "POST", body, token });
}

async function get(env, route, token) {
  return request(env, route, { token });
}

async function withoutExpectedErrorLogs(callback) {
  const originalError = console.error;
  console.error = () => {};
  try {
    return await callback();
  } finally {
    console.error = originalError;
  }
}

async function bootstrapAndLogin(env) {
  const bootstrapped = await post(env, "/api/vms/demo/bootstrap", {
    password: COORDINATOR_PASSWORD,
  });
  assert.equal(bootstrapped.response.status, 200);
  const result = await post(env, "/api/vms/staff/login", {
    username: "demo-coordinator",
    password: COORDINATOR_PASSWORD,
  });
  assert.equal(result.response.status, 200);
  return result.body.token;
}

async function createSecretary(env, username = "attendance-secretary") {
  const coordinatorToken = await post(env, "/api/vms/staff/login", {
    username: "demo-coordinator",
    password: COORDINATOR_PASSWORD,
  });
  assert.equal(coordinatorToken.response.status, 200);
  const created = await post(env, "/api/vms/staff/accounts/create", {
    name: "Attendance Test Secretary",
    username,
    password: SECRETARY_PASSWORD,
    confirmPassword: SECRETARY_PASSWORD,
    role: "SECRETARY",
  }, coordinatorToken.body.token);
  assert.equal(created.response.status, 201);
  const login = await post(env, "/api/vms/staff/login", {
    username,
    password: SECRETARY_PASSWORD,
  });
  assert.equal(login.response.status, 200);
  return { id: created.body.account.id, token: login.body.token };
}

function correctionRequest(attendance, overrides = {}) {
  return {
    id: attendance.id,
    expected: {
      staff_id: attendance.staff_id,
      clock_in_at: attendance.clock_in_at,
      attendance_date: attendance.attendance_date,
      clock_out_at: attendance.clock_out_at,
      state_version: attendance.state_version,
    },
    clock_in_at: "2026-03-02T05:00:00Z",
    clock_out_at: "2026-03-03T02:00:00Z",
    reason: "  Corrected from the signed register  ",
    ...overrides,
  };
}

async function createOpenAttendance(env, token) {
  const result = await post(env, "/api/vms/staff/attendance/clock-in", {
    staff_id: "untrusted-client-owner",
  }, token);
  assert.equal(result.response.status, 201);
  return result.body.attendance;
}

test("attendance migration creates constrained schema and the approved weekly schedule", async () => {
  await withTemporaryDatabase(async ({ database, env }) => {
    const coordinatorToken = await bootstrapAndLogin(env);
    const secretary = await createSecretary(env);
    const schedule = database.prepare(
      "SELECT weekday, opens_at, closes_at FROM staff_attendance_weekly_schedule ORDER BY weekday",
    ).all();
    assert.deepEqual(schedule.map((row) => ({ ...row })), [
      { weekday: 1, opens_at: "08:00", closes_at: "16:00" },
      { weekday: 2, opens_at: "08:00", closes_at: "16:00" },
      { weekday: 3, opens_at: "08:00", closes_at: "16:00" },
      { weekday: 4, opens_at: "08:00", closes_at: "16:00" },
      { weekday: 5, opens_at: "08:00", closes_at: "16:00" },
      { weekday: 6, opens_at: "09:00", closes_at: "13:00" },
      { weekday: 7, opens_at: null, closes_at: null },
    ]);
    assert.deepEqual(database.prepare("PRAGMA foreign_key_check").all(), []);
    assert.equal(
      database.prepare(
        "SELECT count(*) AS count FROM staff_attendance_holiday_calendars",
      ).get().count,
      0,
    );

    const timestamp = "2026-03-02T05:00:00.000Z";
    const metadataInsert = database.prepare(
      `INSERT INTO staff_attendance
       (id, staff_id, clock_in_at, attendance_date, state_version, created_at, updated_at,
        last_correction_id, last_correction_reason, last_corrected_by, last_corrected_at)
       VALUES (?, ?, ?, '2026-03-02', 0, ?, ?, ?, ?, ?, ?)`,
    );
    assert.throws(() => metadataInsert.run(
      randomUUID(),
      secretary.id,
      timestamp,
      timestamp,
      timestamp,
      null,
      "fabricated partial metadata",
      null,
      null,
    ), /attendance_correction_metadata_insert_forbidden/);
    assert.throws(() => metadataInsert.run(
      randomUUID(),
      secretary.id,
      timestamp,
      timestamp,
      timestamp,
      randomUUID(),
      "fabricated complete metadata",
      DEMO_COORDINATOR_ID,
      timestamp,
    ), /attendance_correction_metadata_insert_forbidden/);
    assert.equal(database.prepare("SELECT count(*) AS count FROM staff_attendance").get().count, 0);
    assert.equal(database.prepare("SELECT count(*) AS count FROM staff_attendance_corrections").get().count, 0);
    assert.equal(database.prepare("SELECT count(*) AS count FROM audit_logs WHERE action='attendance.corrected'").get().count, 0);

    const id = randomUUID();
    database.prepare(
      `INSERT INTO staff_attendance
       (id, staff_id, clock_in_at, attendance_date, state_version, created_at, updated_at)
       VALUES (?, ?, ?, '2026-03-02', 0, ?, ?)`,
    ).run(id, secretary.id, timestamp, timestamp, timestamp);
    const inserted = database.prepare(
      `SELECT last_correction_id, last_correction_reason, last_corrected_by, last_corrected_at
       FROM staff_attendance WHERE id = ?`,
    ).get(id);
    assert.deepEqual({ ...inserted }, {
      last_correction_id: null,
      last_correction_reason: null,
      last_corrected_by: null,
      last_corrected_at: null,
    });
    const oneOpenIndex = database.prepare(
      "PRAGMA index_list('staff_attendance')",
    ).all().find((index) => index.name === "uq_staff_attendance_one_open");
    assert.equal(oneOpenIndex?.partial, 1);
    assert.throws(() => database.prepare(
      `INSERT INTO staff_attendance
       (id, staff_id, clock_in_at, attendance_date, state_version, created_at, updated_at)
       VALUES (?, ?, ?, '2026-03-02', 0, ?, ?)`,
    ).run(randomUUID(), secretary.id, timestamp, timestamp, timestamp), /attendance_record_conflict/);
    assert.throws(() => database.prepare(
      "DELETE FROM staff_attendance WHERE id = ?",
    ).run(id), /open_attendance_record_immutable/);
    assert.throws(() => database.prepare(
      `INSERT OR REPLACE INTO staff_attendance
       (id, staff_id, clock_in_at, attendance_date, state_version, created_at, updated_at)
       VALUES (?, ?, ?, '2026-03-02', 0, ?, ?)`,
    ).run(randomUUID(), secretary.id, timestamp, timestamp, timestamp), /attendance_record_conflict/);
    const noReplaceTrigger = database.prepare(
      "SELECT sql FROM sqlite_master WHERE type='trigger' AND name='staff_attendance_no_replace'",
    ).get().sql;
    database.exec("DROP TRIGGER staff_attendance_no_replace");
    assert.throws(() => database.prepare(
      `INSERT INTO staff_attendance
       (id, staff_id, clock_in_at, attendance_date, state_version, created_at, updated_at)
       VALUES (?, ?, ?, '2026-03-02', 0, ?, ?)`,
    ).run(randomUUID(), secretary.id, timestamp, timestamp, timestamp), /UNIQUE constraint failed/);
    database.exec(noReplaceTrigger);
    assert.throws(() => database.prepare(
      `INSERT INTO staff_attendance
       (id, staff_id, clock_in_at, attendance_date, state_version, created_at, updated_at)
       VALUES (?, 'missing-staff', ?, '2026-03-02', 0, ?, ?)`,
    ).run(randomUUID(), timestamp, timestamp, timestamp), /FOREIGN KEY constraint failed/);
    assert.throws(() => database.prepare(
      "UPDATE staff_attendance SET staff_id = ? WHERE id = ?",
    ).run(DEMO_COORDINATOR_ID, id), /attendance_owner_immutable/);
    assert.throws(() => database.prepare(
      "UPDATE staff_attendance SET clock_in_at = ? WHERE id = ?",
    ).run("2026-03-02T05:01:00.000Z", id), /attendance_correction_required/);
    assert.throws(() => database.prepare(
      "UPDATE staff_attendance SET clock_out_at = ? WHERE id = ?",
    ).run("9999-12-31T23:59:59.999Z", id), /attendance_state_version_invalid/);
    assert.throws(() => database.prepare(
      "UPDATE staff_attendance SET last_correction_reason = 'not a correction' WHERE id = ?",
    ).run(id), /attendance_correction_metadata_invalid/);
    assert.throws(() => database.prepare(
      "INSERT OR REPLACE INTO staff_attendance SELECT * FROM staff_attendance WHERE id = ?",
    ).run(id), /attendance_record_conflict/);
    const team = await get(env, "/api/vms/staff/attendance/team?date=2026-03-02", coordinatorToken);
    assert.equal(team.response.status, 200);
  });
});

test("attendance APIs enforce role and account access and preserve clock event state", async () => {
  await withTemporaryDatabase(async ({ database, env }) => {
    const coordinatorToken = await bootstrapAndLogin(env);
    const secretary = await createSecretary(env);

    const noOpenRecord = await post(
      env,
      "/api/vms/staff/attendance/clock-out",
      {},
      secretary.token,
    );
    assert.equal(noOpenRecord.response.status, 409);
    assert.equal(noOpenRecord.body.error, "attendance_not_open");

    const clockInAttempts = await Promise.all([
      post(env, "/api/vms/staff/attendance/clock-in", {}, secretary.token),
      post(env, "/api/vms/staff/attendance/clock-in", {}, secretary.token),
    ]);
    assert.equal(clockInAttempts.filter((result) => result.response.status === 201).length, 1);
    assert.equal(clockInAttempts.filter((result) => result.response.status === 409).length, 1);
    const clockIn = clockInAttempts.find((result) => result.response.status === 201).body.attendance;
    assert.equal(clockIn.staff_id, secretary.id);
    assert.equal(clockIn.state_version, 0);
    assert.equal(clockIn.attendance_date, attendanceDateFromTimestamp(clockIn.clock_in_at));
    const openReview = await get(env, "/api/vms/staff/attendance/open", coordinatorToken);
    assert.equal(openReview.response.status, 200);
    assert.equal(openReview.body.attendance.length, 1);
    assert.equal(openReview.body.attendance[0].id, clockIn.id);
    assert.ok(openReview.body.attendance[0].status);
    assert.ok(Array.isArray(openReview.body.attendance[0].clock_in.flags));

    const duplicate = await post(
      env,
      "/api/vms/staff/attendance/clock-in",
      {},
      secretary.token,
    );
    assert.equal(duplicate.response.status, 409);
    assert.equal(duplicate.body.error, "attendance_already_open");

    const own = await get(env, "/api/vms/staff/attendance", secretary.token);
    assert.equal(own.response.status, 200);
    assert.equal(own.body.attendance.length, 1);
    assert.equal(own.body.attendance[0].clock_in.holiday_status, "UNKNOWN");
    const forbiddenTeam = await get(
      env,
      "/api/vms/staff/attendance/team?date=2026-03-02",
      secretary.token,
    );
    assert.equal(forbiddenTeam.response.status, 403);

    const clockOutAttempts = await Promise.all([
      post(env, "/api/vms/staff/attendance/clock-out", {}, secretary.token),
      post(env, "/api/vms/staff/attendance/clock-out", {}, secretary.token),
    ]);
    assert.equal(clockOutAttempts.filter((result) => result.response.status === 200).length, 1);
    assert.equal(clockOutAttempts.filter((result) => result.response.status === 409).length, 1);
    const clockOut = clockOutAttempts.find((result) => result.response.status === 200);
    assert.equal(clockOut.response.status, 200);
    assert.equal(clockOut.body.attendance.state_version, 1);
    const stored = database.prepare(
      "SELECT * FROM staff_attendance WHERE id = ?",
    ).get(clockIn.id);
    assert.ok(stored.clock_out_at);
    assert.equal(stored.last_correction_id, null);
    assert.equal(stored.last_correction_reason, null);
    assert.equal(stored.last_corrected_by, null);
    assert.equal(stored.last_corrected_at, null);

    const holidayDate = stored.attendance_date;
    const calendarTimestamp = new Date().toISOString();
    database.prepare(
      `INSERT INTO staff_attendance_holiday_calendars
       (calendar_year, source_note, approved_at, loaded_at)
       VALUES (?, 'Synthetic local test data', ?, ?)`,
    ).run(Number(holidayDate.slice(0, 4)), calendarTimestamp, calendarTimestamp);
    database.prepare(
      `INSERT INTO staff_attendance_holidays (holiday_date, calendar_year, holiday_name)
       VALUES (?, ?, 'Synthetic configured holiday')`,
    ).run(holidayDate, Number(holidayDate.slice(0, 4)));
    const configuredHoliday = await get(
      env,
      `/api/vms/staff/attendance/team?date=${holidayDate}`,
      coordinatorToken,
    );
    assert.equal(configuredHoliday.response.status, 200);
    assert.equal(configuredHoliday.body.attendance[0].clock_in.holiday_status, "HOLIDAY");
    assert.deepEqual(configuredHoliday.body.attendance[0].clock_in.flags, ["CLOSED_DAY"]);

    database.prepare("UPDATE staff SET active = 0 WHERE id = ?").run(secretary.id);
    const disabledRequest = await post(
      env,
      "/api/vms/staff/attendance/clock-in",
      {},
      secretary.token,
    );
    assert.equal(disabledRequest.response.status, 401);
    const team = await get(
      env,
      `/api/vms/staff/attendance/team?date=${clockIn.attendance_date}`,
      coordinatorToken,
    );
    assert.equal(team.response.status, 200);
    assert.equal(team.body.attendance.length, 1);
    assert.equal(team.body.attendance[0].staff_id, secretary.id);
  });
});

test("account deactivation before each attendance write prevents the write", async () => {
  await withTemporaryDatabase(async ({ database, env }) => {
    const coordinatorToken = await bootstrapAndLogin(env);
    const secretary = await createSecretary(env);
    const baseD1 = env.VMS_DEMO_DB;

    env.VMS_DEMO_DB = new InterleavingLocalDemoD1(
      database,
      (sql) => sql.includes("INSERT INTO staff_attendance"),
      () => database.prepare("UPDATE staff SET active = 0 WHERE id = ?").run(secretary.id),
    );
    const deniedClockIn = await post(
      env,
      "/api/vms/staff/attendance/clock-in",
      {},
      secretary.token,
    );
    env.VMS_DEMO_DB = baseD1;
    assert.equal(deniedClockIn.response.status, 403);
    assert.equal(database.prepare("SELECT count(*) AS count FROM staff_attendance").get().count, 0);
    database.prepare("UPDATE staff SET active = 1 WHERE id = ?").run(secretary.id);

    const original = await createOpenAttendance(env, secretary.token);
    env.VMS_DEMO_DB = new InterleavingLocalDemoD1(
      database,
      (sql) => sql.includes("SET clock_out_at ="),
      () => database.prepare("UPDATE staff SET active = 0 WHERE id = ?").run(secretary.id),
    );
    const deniedClockOut = await post(
      env,
      "/api/vms/staff/attendance/clock-out",
      {},
      secretary.token,
    );
    env.VMS_DEMO_DB = baseD1;
    assert.equal(deniedClockOut.response.status, 403);
    assert.equal(database.prepare("SELECT clock_out_at FROM staff_attendance WHERE id = ?").get(original.id).clock_out_at, null);
    database.prepare("UPDATE staff SET active = 1 WHERE id = ?").run(secretary.id);

    env.VMS_DEMO_DB = new InterleavingLocalDemoD1(
      database,
      (sql) => sql.includes("last_correction_id = ?"),
      () => database.prepare("UPDATE staff SET active = 0 WHERE id = ?").run(DEMO_COORDINATOR_ID),
    );
    const deniedCorrection = await post(
      env,
      "/api/vms/staff/attendance/correct",
      correctionRequest(original),
      coordinatorToken,
    );
    env.VMS_DEMO_DB = baseD1;
    assert.equal(deniedCorrection.response.status, 403);
    assert.equal(database.prepare("SELECT count(*) AS count FROM staff_attendance_corrections").get().count, 0);
    assert.equal(database.prepare("SELECT count(*) AS count FROM audit_logs WHERE action='attendance.corrected'").get().count, 0);
    database.prepare("UPDATE staff SET active = 1 WHERE id = ?").run(DEMO_COORDINATOR_ID);

    const finalClockOut = await post(
      env,
      "/api/vms/staff/attendance/clock-out",
      {},
      secretary.token,
    );
    assert.equal(finalClockOut.response.status, 200);
  });
});

test("attendance writes reject future timestamps and accept server-timed clock events", async () => {
  await withTemporaryDatabase(async ({ database, env }) => {
    const coordinatorToken = await bootstrapAndLogin(env);
    const secretary = await createSecretary(env);
    const futureTimestamp = new Date(Date.now() + 60_000).toISOString();

    const futureClockIn = await post(
      env,
      "/api/vms/staff/attendance/clock-in",
      { clock_in_at: futureTimestamp },
      secretary.token,
    );
    assert.equal(futureClockIn.response.status, 400);
    assert.equal(futureClockIn.body.error, "future_attendance_timestamp");
    assert.equal(database.prepare("SELECT count(*) AS count FROM staff_attendance").get().count, 0);

    const clockIn = await post(
      env,
      "/api/vms/staff/attendance/clock-in",
      {},
      secretary.token,
    );
    assert.equal(clockIn.response.status, 201);
    assert.equal(
      new Date(clockIn.body.attendance.clock_in_at).toISOString(),
      clockIn.body.attendance.clock_in_at,
    );
    assert.ok(Date.parse(clockIn.body.attendance.clock_in_at) <= Date.now());

    const futureClockOut = await post(
      env,
      "/api/vms/staff/attendance/clock-out",
      { clock_out_at: futureTimestamp },
      secretary.token,
    );
    assert.equal(futureClockOut.response.status, 400);
    assert.equal(futureClockOut.body.error, "future_attendance_timestamp");
    assert.equal(
      database.prepare("SELECT clock_out_at FROM staff_attendance WHERE id = ?")
        .get(clockIn.body.attendance.id).clock_out_at,
      null,
    );

    const clockOut = await post(
      env,
      "/api/vms/staff/attendance/clock-out",
      {},
      secretary.token,
    );
    assert.equal(clockOut.response.status, 200);
    assert.ok(Date.parse(clockOut.body.attendance.clock_out_at) <= Date.now());

    const open = await createOpenAttendance(env, secretary.token);
    for (const overrides of [
      { clock_in_at: futureTimestamp },
      { clock_out_at: futureTimestamp },
    ]) {
      const futureCorrection = await post(
        env,
        "/api/vms/staff/attendance/correct",
        correctionRequest(open, overrides),
        coordinatorToken,
      );
      assert.equal(futureCorrection.response.status, 400);
      assert.equal(futureCorrection.body.error, "future_attendance_timestamp");
    }
    assert.equal(database.prepare("SELECT count(*) AS count FROM staff_attendance_corrections").get().count, 0);
    assert.equal(database.prepare("SELECT count(*) AS count FROM audit_logs WHERE action='attendance.corrected'").get().count, 0);

    const closeOpen = await post(
      env,
      "/api/vms/staff/attendance/clock-out",
      {},
      secretary.token,
    );
    assert.equal(closeOpen.response.status, 200);

    const futureOpenClockIn = new Date(Date.now() + 60_000).toISOString();
    const createdAt = new Date().toISOString();
    const futureOpenId = randomUUID();
    database.prepare(
      `INSERT INTO staff_attendance
       (id, staff_id, clock_in_at, attendance_date, state_version, created_at, updated_at)
       VALUES (?, ?, ?, ?, 0, ?, ?)`,
    ).run(
      futureOpenId,
      secretary.id,
      futureOpenClockIn,
      attendanceDateFromTimestamp(futureOpenClockIn),
      createdAt,
      createdAt,
    );
    const clockOutFutureRecord = await post(
      env,
      "/api/vms/staff/attendance/clock-out",
      {},
      secretary.token,
    );
    assert.equal(clockOutFutureRecord.response.status, 400);
    assert.equal(clockOutFutureRecord.body.error, "future_attendance_timestamp");
    assert.equal(
      database.prepare("SELECT clock_out_at FROM staff_attendance WHERE id = ?").get(futureOpenId).clock_out_at,
      null,
    );
  });
});

test("correction recalculates Nairobi date and atomically writes complete history and audit", async () => {
  await withTemporaryDatabase(async ({ database, env }) => {
    const coordinatorToken = await bootstrapAndLogin(env);
    const secretary = await createSecretary(env);
    const originalOpen = await createOpenAttendance(env, secretary.token);
    const originalClockOut = await post(
      env,
      "/api/vms/staff/attendance/clock-out",
      {},
      secretary.token,
    );
    assert.equal(originalClockOut.response.status, 200);
    const original = {
      ...originalOpen,
      clock_out_at: originalClockOut.body.attendance.clock_out_at,
      state_version: originalClockOut.body.attendance.state_version,
    };
    assert.throws(() => database.prepare(
      `INSERT INTO staff_attendance_corrections (
        id, attendance_id, staff_id, original_clock_in_at, original_attendance_date,
        original_clock_out_at, corrected_clock_in_at, corrected_attendance_date,
        corrected_clock_out_at, reason, corrected_by_staff_id, corrected_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      randomUUID(),
      original.id,
      secretary.id,
      original.clock_in_at,
      original.attendance_date,
      original.clock_out_at,
      original.clock_in_at,
      original.attendance_date,
      original.clock_out_at,
      "fabricated direct history insert",
      DEMO_COORDINATOR_ID,
      new Date().toISOString(),
    ), /attendance_correction_insert_required/);
    assert.equal(database.prepare("SELECT count(*) AS count FROM staff_attendance_corrections").get().count, 0);
    assert.equal(database.prepare("SELECT count(*) AS count FROM audit_logs WHERE action='attendance.corrected'").get().count, 0);

    const submittedReason = `  ${"r".repeat(500)}  `;

    const corrected = await post(
      env,
      "/api/vms/staff/attendance/correct",
      correctionRequest(original, {
        clock_in_at: "2026-03-01T21:30:00Z",
        reason: submittedReason,
      }),
      coordinatorToken,
    );
    assert.equal(corrected.response.status, 200);
    assert.equal(corrected.body.attendance.staff_id, secretary.id);
    assert.equal(corrected.body.attendance.attendance_date, "2026-03-02");
    assert.equal(corrected.body.attendance.state_version, 2);
    assert.equal(corrected.body.attendance.correction_count, 1);
    assert.equal(corrected.body.attendance.corrected, true);
    assert.equal(corrected.body.attendance.clock_in.local_date, "2026-03-02");
    assert.equal(corrected.body.attendance.clock_out.local_date, "2026-03-03");
    assert.deepEqual(corrected.body.attendance.clock_out.flags, ["BEFORE_OPENING"]);

    const history = database.prepare(
      "SELECT * FROM staff_attendance_corrections WHERE attendance_id = ?",
    ).get(original.id);
    assert.equal(database.prepare(
      "SELECT count(*) AS count FROM staff_attendance_corrections WHERE attendance_id = ?",
    ).get(original.id).count, 1);
    assert.equal(database.prepare(
      "SELECT count(*) AS count FROM audit_logs WHERE action = 'attendance.corrected' AND entity_id = ?",
    ).get(original.id).count, 1);
    assert.equal(history.id, corrected.body.correction_id);
    assert.equal(history.staff_id, secretary.id);
    assert.equal(history.original_clock_in_at, original.clock_in_at);
    assert.equal(history.original_attendance_date, original.attendance_date);
    assert.equal(history.original_clock_out_at, original.clock_out_at);
    assert.equal(history.corrected_clock_in_at, "2026-03-01T21:30:00.000Z");
    assert.equal(history.corrected_attendance_date, "2026-03-02");
    assert.equal(history.corrected_clock_out_at, "2026-03-03T02:00:00.000Z");
    assert.equal(history.reason, "r".repeat(500));
    assert.equal(history.corrected_by_staff_id, DEMO_COORDINATOR_ID);
    assert.match(history.corrected_at, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/);

    const audit = database.prepare(
      "SELECT * FROM audit_logs WHERE id = ?",
    ).get(corrected.body.correction_id);
    assert.equal(audit.actor_type, "staff");
    assert.equal(audit.actor_id, DEMO_COORDINATOR_ID);
    assert.equal(audit.action, "attendance.corrected");
    assert.equal(audit.entity_type, "staff_attendance");
    assert.equal(audit.entity_id, original.id);
    assert.equal(audit.reason, history.reason);
    assert.deepEqual(JSON.parse(audit.metadata).original, {
      clock_in_at: original.clock_in_at,
      attendance_date: original.attendance_date,
      clock_out_at: original.clock_out_at,
    });

    assert.throws(() => database.prepare(
      "UPDATE staff_attendance_corrections SET reason = 'changed' WHERE id = ?",
    ).run(history.id), /attendance_correction_immutable/);
    assert.throws(() => database.prepare(
      "DELETE FROM staff_attendance_corrections WHERE id = ?",
    ).run(history.id), /attendance_correction_immutable/);
    assert.throws(() => database.prepare(
      "INSERT OR REPLACE INTO staff_attendance_corrections SELECT * FROM staff_attendance_corrections WHERE id = ?",
    ).run(history.id), /attendance_correction_immutable/);
  });
});

test("correction validates reasons, rejects every stale snapshot field, and serializes competing corrections", async () => {
  await withTemporaryDatabase(async ({ database, env }) => {
    const coordinatorToken = await bootstrapAndLogin(env);
    const secretary = await createSecretary(env);
    const original = await createOpenAttendance(env, secretary.token);

    for (const reason of ["", " \t ", "r".repeat(501)]) {
      const invalid = await post(
        env,
        "/api/vms/staff/attendance/correct",
        correctionRequest(original, { reason }),
        coordinatorToken,
      );
      assert.equal(invalid.response.status, 400);
      assert.equal(invalid.body.error, "invalid_correction_reason");
    }

    const staleCases = [
      {
        update: "UPDATE staff_attendance SET clock_in_at = ? WHERE id = ?",
        values: ["2026-04-04T00:00:00.000Z"],
        restore: "UPDATE staff_attendance SET clock_in_at = ? WHERE id = ?",
        restoreValues: [original.clock_in_at],
      },
      {
        update: "UPDATE staff_attendance SET attendance_date = ? WHERE id = ?",
        values: ["2026-04-04"],
        restore: "UPDATE staff_attendance SET attendance_date = ? WHERE id = ?",
        restoreValues: [original.attendance_date],
      },
      {
        update: "UPDATE staff_attendance SET clock_out_at = ? WHERE id = ?",
        values: ["9999-12-31T23:59:59.999Z"],
        restore: "UPDATE staff_attendance SET clock_out_at = NULL WHERE id = ?",
        restoreValues: [],
      },
      {
        update: "UPDATE staff_attendance SET state_version = state_version + 1 WHERE id = ?",
        values: [],
        restore: "UPDATE staff_attendance SET state_version = ? WHERE id = ?",
        restoreValues: [original.state_version],
      },
    ];
    const stateGuards = database.prepare(
      `SELECT name, sql FROM sqlite_master
       WHERE type='trigger'
         AND name IN ('staff_attendance_state_version_guard', 'staff_attendance_correction_required')
       ORDER BY name`,
    ).all();
    assert.equal(stateGuards.length, 2);
    for (const guard of stateGuards) database.exec(`DROP TRIGGER ${guard.name}`);
    try {
      for (const staleCase of staleCases) {
        staleCase.update.includes("= ? WHERE")
          ? database.prepare(staleCase.update).run(...staleCase.values, original.id)
          : database.prepare(staleCase.update).run(original.id);
        const stale = await post(
          env,
          "/api/vms/staff/attendance/correct",
          correctionRequest(original),
          coordinatorToken,
        );
        assert.equal(stale.response.status, 409);
        assert.equal(stale.body.error, "attendance_state_changed");
        if (staleCase.restore.includes("= ? WHERE")) {
          database.prepare(staleCase.restore).run(...staleCase.restoreValues, original.id);
        } else {
          database.prepare(staleCase.restore).run(original.id);
        }
      }
    } finally {
      for (const guard of stateGuards) database.exec(guard.sql);
    }

    const ownerMismatch = await post(
      env,
      "/api/vms/staff/attendance/correct",
      correctionRequest(original, {
        expected: { ...correctionRequest(original).expected, staff_id: DEMO_COORDINATOR_ID },
      }),
      coordinatorToken,
    );
    assert.equal(ownerMismatch.response.status, 409);
    assert.equal(ownerMismatch.body.error, "attendance_state_changed");
    assert.equal(
      database.prepare("SELECT count(*) AS count FROM staff_attendance_corrections").get().count,
      0,
    );
    assert.equal(
      database.prepare("SELECT count(*) AS count FROM audit_logs WHERE action='attendance.corrected'").get().count,
      0,
    );

    const concurrent = await Promise.all([
      post(env, "/api/vms/staff/attendance/correct", correctionRequest(original), coordinatorToken),
      post(env, "/api/vms/staff/attendance/correct", correctionRequest(original), coordinatorToken),
    ]);
    assert.equal(concurrent.filter((result) => result.response.status === 200).length, 1);
    assert.equal(concurrent.filter((result) => result.response.status === 409).length, 1);
    assert.equal(
      database.prepare("SELECT count(*) AS count FROM staff_attendance_corrections WHERE attendance_id = ?").get(original.id).count,
      1,
    );
    assert.equal(
      database.prepare("SELECT count(*) AS count FROM audit_logs WHERE action='attendance.corrected'").get().count,
      1,
    );
  });
});

test("correction-history and audit failures and reopen conflicts roll back the attendance update", async () => {
  await withTemporaryDatabase(async ({ database, env }) => {
    const coordinatorToken = await bootstrapAndLogin(env);
    const secretary = await createSecretary(env);
    const original = await createOpenAttendance(env, secretary.token);
    const requestBody = correctionRequest(original);
    const originalState = {
      ...database.prepare("SELECT * FROM staff_attendance WHERE id = ?").get(original.id),
    };

    database.exec(`
      CREATE TRIGGER reject_attendance_history
      BEFORE INSERT ON staff_attendance_corrections
      BEGIN SELECT RAISE(ABORT, 'synthetic history failure'); END
    `);
    const failedHistory = await withoutExpectedErrorLogs(() => post(
      env,
      "/api/vms/staff/attendance/correct",
      requestBody,
      coordinatorToken,
    ));
    assert.equal(failedHistory.response.status, 500);
    assert.deepEqual(
      { ...database.prepare("SELECT * FROM staff_attendance WHERE id = ?").get(original.id) },
      originalState,
    );
    assert.equal(database.prepare("SELECT count(*) AS count FROM staff_attendance_corrections").get().count, 0);
    assert.equal(database.prepare("SELECT count(*) AS count FROM audit_logs WHERE action='attendance.corrected'").get().count, 0);
    database.exec("DROP TRIGGER reject_attendance_history");

    database.exec(`
      CREATE TRIGGER reject_attendance_audit
      BEFORE INSERT ON audit_logs
      WHEN NEW.action = 'attendance.corrected'
      BEGIN SELECT RAISE(ABORT, 'synthetic audit failure'); END
    `);
    const failedAudit = await withoutExpectedErrorLogs(() => post(
      env,
      "/api/vms/staff/attendance/correct",
      requestBody,
      coordinatorToken,
    ));
    assert.equal(failedAudit.response.status, 500);
    assert.deepEqual(
      { ...database.prepare("SELECT * FROM staff_attendance WHERE id = ?").get(original.id) },
      originalState,
    );
    assert.equal(database.prepare("SELECT count(*) AS count FROM staff_attendance_corrections").get().count, 0);
    assert.equal(database.prepare("SELECT count(*) AS count FROM audit_logs WHERE action='attendance.corrected'").get().count, 0);
    database.exec("DROP TRIGGER reject_attendance_audit");

    const closed = await post(
      env,
      "/api/vms/staff/attendance/clock-out",
      {},
      secretary.token,
    );
    assert.equal(closed.response.status, 200);
    const reopenedOpen = await createOpenAttendance(env, secretary.token);
    const reopenRequest = correctionRequest({
      ...original,
      clock_out_at: closed.body.attendance.clock_out_at,
      state_version: closed.body.attendance.state_version,
    }, {
      clock_in_at: "2026-03-02T05:00:00Z",
      clock_out_at: null,
      reason: "Reopen with conflict",
    });
    const conflict = await withoutExpectedErrorLogs(() => post(
      env,
      "/api/vms/staff/attendance/correct",
      reopenRequest,
      coordinatorToken,
    ));
    assert.equal(conflict.response.status, 409);
    assert.equal(conflict.body.error, "attendance_open_record_conflict");
    assert.equal(
      database.prepare("SELECT clock_out_at FROM staff_attendance WHERE id = ?").get(original.id).clock_out_at,
      closed.body.attendance.clock_out_at,
    );
    assert.equal(
      database.prepare("SELECT count(*) AS count FROM staff_attendance_corrections").get().count,
      0,
    );
    assert.equal(
      database.prepare("SELECT count(*) AS count FROM audit_logs WHERE action='attendance.corrected'").get().count,
      0,
    );
    assert.ok(reopenedOpen.id);
  });
});

test("Coordinator self-correction is rejected and clock-out preserves correction metadata", async () => {
  await withTemporaryDatabase(async ({ database, env }) => {
    const coordinatorToken = await bootstrapAndLogin(env);
    const selfRecord = await createOpenAttendance(env, coordinatorToken);
    const selfCorrection = await post(
      env,
      "/api/vms/staff/attendance/correct",
      correctionRequest(selfRecord),
      coordinatorToken,
    );
    assert.equal(selfCorrection.response.status, 403);
    assert.equal(selfCorrection.body.error, "self_correction_not_allowed");
    assert.equal(database.prepare("SELECT count(*) AS count FROM staff_attendance_corrections").get().count, 0);

    const secretary = await createSecretary(env);
    const original = await createOpenAttendance(env, secretary.token);
    const corrected = await post(
      env,
      "/api/vms/staff/attendance/correct",
      correctionRequest(original, {
        clock_in_at: "2026-03-02T05:00:00Z",
        clock_out_at: null,
      }),
      coordinatorToken,
    );
    assert.equal(corrected.response.status, 200);
    const beforeClockOut = database.prepare(
      `SELECT last_correction_id, last_correction_reason, last_corrected_by, last_corrected_at
       FROM staff_attendance WHERE id = ?`,
    ).get(original.id);
    const clockOut = await post(
      env,
      "/api/vms/staff/attendance/clock-out",
      {},
      secretary.token,
    );
    assert.equal(clockOut.response.status, 200);
    const afterClockOut = database.prepare(
      `SELECT last_correction_id, last_correction_reason, last_corrected_by, last_corrected_at
       FROM staff_attendance WHERE id = ?`,
    ).get(original.id);
    assert.deepEqual({ ...afterClockOut }, { ...beforeClockOut });
  });
});

test("Nairobi schedule flags and all open-record statuses use explicit timezone rules", () => {
  assert.equal(attendanceDateFromTimestamp("2026-03-01T21:30:00.000Z"), "2026-03-02");
  const calendar = {
    weekly: new Map([
      [1, { weekday: 1, opens_at: "08:00", closes_at: "16:00" }],
      [2, { weekday: 2, opens_at: "08:00", closes_at: "16:00" }],
      [3, { weekday: 3, opens_at: "08:00", closes_at: "16:00" }],
      [4, { weekday: 4, opens_at: "08:00", closes_at: "16:00" }],
      [5, { weekday: 5, opens_at: "08:00", closes_at: "16:00" }],
      [6, { weekday: 6, opens_at: "09:00", closes_at: "13:00" }],
      [7, { weekday: 7, opens_at: null, closes_at: null }],
    ]),
    holidays: new Map(),
    coveredYears: new Set(),
    overrides: new Map(),
  };
  assert.deepEqual(
    attendanceEventFlags("2026-03-02T04:59:59.999Z", "2026-03-02", calendar),
    {
      local_date: "2026-03-02",
      local_time: "07:59:59.999",
      flags: ["BEFORE_OPENING"],
      holiday_status: "UNKNOWN",
      holiday_name: null,
    },
  );
  assert.deepEqual(
    attendanceEventFlags("2026-03-02T13:00:00.001Z", "2026-03-02", calendar).flags,
    ["AFTER_CLOSING"],
  );
  assert.deepEqual(
    attendanceEventFlags("2026-03-07T04:30:00.000Z", "2026-03-07", calendar).flags,
    ["BEFORE_OPENING"],
  );
  const sunday = attendanceEventFlags("2026-03-08T10:00:00.000Z", "2026-03-08", calendar);
  assert.deepEqual(sunday.flags, ["CLOSED_DAY"]);
  assert.equal(sunday.holiday_status, "UNKNOWN");

  const mondayDuring = openAttendanceStatus(
    { attendance_date: "2026-03-02" },
    "2026-03-02T09:00:00.000Z",
    calendar,
  );
  const mondayAfter = openAttendanceStatus(
    { attendance_date: "2026-03-02" },
    "2026-03-02T14:00:00.000Z",
    calendar,
  );
  const sundayOpen = openAttendanceStatus(
    { attendance_date: "2026-03-08" },
    "2026-03-08T09:00:00.000Z",
    calendar,
  );
  const unresolved = openAttendanceStatus(
    { attendance_date: "2026-03-01" },
    "2026-03-02T09:00:00.000Z",
    calendar,
  );
  assert.equal(mondayDuring, "OPEN_DURING_OPERATING_DAY");
  assert.equal(mondayAfter, "OPEN_AFTER_CLOSING");
  assert.equal(sundayOpen, "OPEN_DURING_OPERATING_DAY");
  assert.equal(unresolved, "UNRESOLVED_AFTER_ATTENDANCE_DATE");

  calendar.coveredYears.add(2026);
  calendar.holidays.set("2026-03-02", { holiday_date: "2026-03-02", holiday_name: "Configured holiday" });
  const configuredHoliday = attendanceEventFlags(
    "2026-03-02T09:00:00.000Z",
    "2026-03-02",
    calendar,
  );
  assert.deepEqual(configuredHoliday.flags, ["CLOSED_DAY"]);
  assert.equal(configuredHoliday.holiday_status, "HOLIDAY");
  assert.deepEqual(
    attendanceEventFlags("2026-03-03T09:00:00.000Z", "2026-03-03", calendar).holiday_status,
    "NOT_HOLIDAY",
  );
});
