import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from "@simplewebauthn/server";
import { pbkdf2Async } from "@noble/hashes/pbkdf2.js";
import { sha256 as nobleSha256 } from "@noble/hashes/sha2.js";
import {
  DEMO_COORDINATOR_ID,
  DEMO_DATABASE_NAME,
  DEMO_INSTANCE_ID,
  DEMO_MARKER,
  DEMO_RESET_CONFIRMATION,
  DEMO_SESSION_CAPACITY,
  DEMO_SESSION_ID,
} from "../demo/constants.mjs";

const textEncoder = new TextEncoder();
const PIN_ITERATIONS = 100_000;
const MAX_VISITOR_PIN_ITERATIONS = 100_000;
const STAFF_ITERATIONS = 200_000;
const SESSION_MS = 12 * 60 * 60 * 1000;
const CHALLENGE_MS = 5 * 60 * 1000;
const PIN_SETUP_TOKEN_MS = 15 * 60 * 1000;
const VISITOR_IDLE_MS = 15 * 60 * 1000;
const STAFF_IDLE_MS = 30 * 60 * 1000;
const STAFF_LOCKOUT_MS = 15 * 60 * 1000;
const STAFF_IP_WINDOW_MS = 15 * 60 * 1000;
const STAFF_IP_ATTEMPT_LIMIT = 30;
const STAFF_IP_RETENTION_MS = 24 * 60 * 60 * 1000;
const CHECKOUT_TOKEN_MS = 12 * 60 * 60 * 1000;
const CHECKOUT_COOKIE_NAME = "acmtaani-checkout";
const CSRF_COOKIE_NAME = "acmtaani-csrf";
const PASSKEY_AUTH_WINDOW_MS = 15 * 60 * 1000;
const PASSKEY_AUTH_IP_LIMIT = 30;
const PASSKEY_AUTH_PHONE_LIMIT = 5;
const PASSKEY_AUTH_RETENTION_MS = 24 * 60 * 60 * 1000;
const VISITOR_REGISTRATION_WINDOW_MS = 15 * 60 * 1000;
const VISITOR_REGISTRATION_IP_LIMIT = 30;
const VISITOR_REGISTRATION_PHONE_LIMIT = 5;
const VISITOR_REGISTRATION_RETENTION_MS = 24 * 60 * 60 * 1000;
const STAFF_CHECKOUT_REASON_MAX_LENGTH = 500;
const KIOSK_PAIRING_MS = 10 * 60 * 1000;
const KIOSK_COOKIE_NAME = "__Host-acmtaani-kiosk";
const CORS_ALLOWED_HEADERS = "Content-Type, Authorization, X-CSRF-Token";
const DEMO_SECRETARY_USERNAME = "demo-secretary";
const DEMO_VISITORS = [
  {
    id: "00000000-0000-4000-8000-000000000101",
    fullName: "Demo Visitor One",
    phone: "2025550101",
    email: "visitor.one@example.invalid",
    ageGroup: "18-24",
    purpose: "General use of the Space",
    visits: ["returning-previous", "returning-current"],
  },
  {
    id: "00000000-0000-4000-8000-000000000102",
    fullName: "Demo Visitor Two",
    phone: "2025550102",
    email: "visitor.two@example.invalid",
    ageGroup: "25-34",
    purpose: "Structured program or event",
    visits: ["inside"],
  },
  {
    id: "00000000-0000-4000-8000-000000000103",
    fullName: "Demo Visitor Three",
    phone: "2025550103",
    email: "visitor.three@example.invalid",
    ageGroup: "35-44",
    purpose: "Educational advising",
    visits: ["checked-out"],
  },
  {
    id: "00000000-0000-4000-8000-000000000104",
    fullName: "Demo Visitor Four",
    phone: "2025550104",
    email: "visitor.four@example.invalid",
    ageGroup: "Prefer not to say",
    purpose: "Technology or maker resources",
    visits: [],
  },
];
const DUMMY_AUTH_RECORD = {
  salt: "AAAAAAAAAAAAAAAAAAAAAA",
  hash: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  iterations: STAFF_ITERATIONS,
};
const DUMMY_PIN_RECORD = { ...DUMMY_AUTH_RECORD, iterations: PIN_ITERATIONS };

export function validateCheckInSession(session, kioskId, qr, requireKiosk = true) {
  if (!session || session.closed_at || session.state === "CLOSED") return { ok: false, error: "checkin_unavailable" };
  if (session.state === "PAUSED") return { ok: false, error: "checkin_paused" };
  if (session.state !== "OPEN") return { ok: false, error: "checkin_unavailable" };
  if (requireKiosk && !kioskId) return { ok: false, error: "valid_qr_required" };
  if (!qr) return { ok: false, error: "valid_qr_required" };
  return { ok: true };
}

export function isValidWebAuthnOrigin(origin, rpId, allowLoopbackHttp = false) {
  if (typeof origin !== "string" || typeof rpId !== "string" || !rpId) return false;
  const normalizedRpId = rpId.toLowerCase();
  if (
    normalizedRpId !== rpId ||
    normalizedRpId.endsWith(".") ||
    normalizedRpId.includes("/") ||
    normalizedRpId.includes(":") ||
    normalizedRpId === "github.io"
  ) return false;

  let parsed;
  try {
    parsed = new URL(origin);
  } catch {
    return false;
  }
  const hostname = parsed.hostname.toLowerCase();
  if (
    parsed.origin !== origin ||
    parsed.username ||
    parsed.password
  ) return false;
  if (parsed.protocol === "http:") {
    return allowLoopbackHttp &&
      hostname === "localhost" &&
      normalizedRpId === hostname;
  }
  if (parsed.protocol !== "https:") return false;
  if (normalizedRpId === "localhost") return hostname === "localhost";
  if (hostname === "localhost" || hostname.includes(":")) return false;
  return hostname === normalizedRpId || hostname.endsWith(`.${normalizedRpId}`);
}

function webAuthnContext(env, requestOrigin) {
  const rpID = text(env.WEBAUTHN_RP_ID, 253);
  const allowLoopbackHttp =
    env.VMS_DEMO_MODE === "true" &&
    env.VMS_DEMO_DATABASE_NAME === DEMO_DATABASE_NAME &&
    env.VMS_DEMO_INSTANCE_ID === DEMO_INSTANCE_ID &&
    Boolean(env.VMS_DEMO_DB);
  const configuredOrigins = (env.WEBAUTHN_ORIGINS || env.ALLOWED_ORIGINS || "")
    .split(",")
    .map((value) => value.trim())
    .filter((value) => isValidWebAuthnOrigin(value, rpID, allowLoopbackHttp));
  const expectedOrigins = [...new Set(configuredOrigins)];
  if (!rpID || !requestOrigin || !expectedOrigins.includes(requestOrigin)) return null;
  return { rpID, expectedOrigins };
}

export function nextFailedAttemptCount(current) {
  const count = Number.isInteger(current) ? current : 0;
  return count >= 5 ? 5 : count + 1;
}

function json(body, status = 200, origin = null, extraHeaders = {}) {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Vary": "Origin",
  });
  if (origin) {
    headers.set("Access-Control-Allow-Origin", origin);
    headers.set("Access-Control-Allow-Credentials", "true");
    headers.set("Access-Control-Allow-Headers", CORS_ALLOWED_HEADERS);
    headers.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  }
  for (const [name, value] of Object.entries(extraHeaders)) {
    if (Array.isArray(value)) {
      for (const v of value) headers.append(name, v);
    } else {
      headers.set(name, value);
    }
  }
  return new Response(JSON.stringify(body), { status, headers });
}

function allowedOrigin(request, env) {
  const origin = request.headers.get("Origin");
  if (!origin) return null;
  const allowed = (env.ALLOWED_ORIGINS || "").split(",").map((v) => v.trim()).filter(Boolean);
  return allowed.includes(origin) ? origin : null;
}

function sameOriginRequest(request, origin, allowMissingOrigin = false) {
  if (origin) return origin === new URL(request.url).origin;
  return allowMissingOrigin && request.method === "GET";
}

function nowIso() {
  return new Date().toISOString();
}

function addMinutes(minutes) {
  return new Date(Date.now() + minutes * 60_000).toISOString();
}

function randomBytes(length = 32) {
  return crypto.getRandomValues(new Uint8Array(length));
}

function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(base64 + "=".repeat((4 - base64.length % 4) % 4));
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

async function sha256(value) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", textEncoder.encode(value)));
}

async function hmacSha256(secret, value) {
  const key = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, textEncoder.encode(value)));
}

async function pbkdf2(secret, salt, iterations) {
  return pbkdf2Async(nobleSha256, secret, salt, {
    c: iterations,
    dkLen: 32,
    asyncTick: 100,
  });
}

async function pbkdf2WebCrypto(secret, salt, iterations) {
  const key = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(secret),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    key,
    256,
  );
  return new Uint8Array(bits);
}

function isSupportedVisitorPinIterationCount(iterations) {
  return Number.isInteger(iterations) &&
    iterations >= 1 &&
    iterations <= MAX_VISITOR_PIN_ITERATIONS;
}

async function verifyVisitorPinSecret(secret, record) {
  if (!record || !isSupportedVisitorPinIterationCount(record.iterations)) return false;
  if (typeof record.salt !== "string" || typeof record.hash !== "string") return false;
  try {
    const hash = await pbkdf2WebCrypto(secret, fromBase64url(record.salt), record.iterations);
    return constantEqual(hash, fromBase64url(record.hash));
  } catch {
    return false;
  }
}

async function hashVisitorPinSecret(secret) {
  const salt = randomBytes(16);
  const hash = await pbkdf2WebCrypto(secret, salt, PIN_ITERATIONS);
  return { salt: base64url(salt), hash: base64url(hash), iterations: PIN_ITERATIONS };
}

function constantEqual(a, b) {
  if (a.length !== b.length) return false;
  let result = 0;
  for (let index = 0; index < a.length; index += 1) result |= a[index] ^ b[index];
  return result === 0;
}

async function hashSecret(secret, iterations) {
  const salt = randomBytes(16);
  const hash = await pbkdf2(secret, salt, iterations);
  return { salt: base64url(salt), hash: base64url(hash), iterations };
}

async function verifySecret(secret, record) {
  const hash = await pbkdf2(secret, fromBase64url(record.salt), record.iterations);
  return constantEqual(hash, fromBase64url(record.hash));
}

function normalizePhone(value) {
  return String(value || "").replace(/\D/g, "").slice(-12);
}

async function readJson(request) {
  if (!request.headers.get("Content-Type")?.includes("application/json")) return null;
  try {
    return await request.json();
  } catch {
    return null;
  }
}

function text(value, maximum = 200) {
  return typeof value === "string" ? value.trim().slice(0, maximum) : "";
}

function auditStatement(env, actorType, actorId, action, entityType = null, entityId = null, reason = null, metadata = null) {
  return env.VMS_DB.prepare(
    `INSERT INTO audit_logs
      (id, actor_type, actor_id, action, entity_type, entity_id, reason, metadata, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).bind(
    crypto.randomUUID(),
    actorType,
    actorId,
    action,
    entityType,
    entityId,
    reason,
    metadata ? JSON.stringify(metadata) : null,
    nowIso(),
  );
}

function auditAfterChangeStatement(env, actorType, actorId, action, entityType, entityId, createdAt) {
  return env.VMS_DB.prepare(
    `INSERT INTO audit_logs
      (id, actor_type, actor_id, action, entity_type, entity_id, created_at)
     SELECT ?, ?, ?, ?, ?, ?, ?
     WHERE changes() = 1`,
  ).bind(
    crypto.randomUUID(),
    actorType,
    actorId,
    action,
    entityType,
    entityId,
    createdAt,
  );
}

async function audit(env, actorType, actorId, action, entityType = null, entityId = null, reason = null, metadata = null) {
  if (!env.VMS_DB) return;
  await auditStatement(env, actorType, actorId, action, entityType, entityId, reason, metadata).run();
}

async function createVisitorSession(env, request, visitorId, kioskId = null) {
  const token = base64url(randomBytes(32));
  const now = nowIso();
  const kioskToken = kioskId ? readCookie(request, KIOSK_COOKIE_NAME) : "";
  const kioskTokenHash = kioskToken ? base64url(await sha256(kioskToken)) : "";
  const kioskIdleCutoff = new Date(Date.now() - VISITOR_IDLE_MS).toISOString();
  const created = await env.VMS_DB.prepare(
    `INSERT INTO visitor_sessions
      (token_hash, visitor_id, expires_at, last_activity_at, kiosk_id)
     SELECT ?, ?, ?, ?, ?
     WHERE (? IS NULL OR EXISTS (
       SELECT 1 FROM kiosk_sessions ks
       JOIN kiosk_devices kd ON kd.id=ks.kiosk_id
       WHERE ks.token_hash=? AND ks.kiosk_id=? AND ks.revoked_at IS NULL
         AND ks.expires_at>? AND ks.last_activity_at>?
         AND kd.active=1 AND kd.revoked_at IS NULL
     ))`,
  ).bind(
    base64url(await sha256(token)),
    visitorId,
    new Date(Date.now() + SESSION_MS).toISOString(),
    now,
    kioskId,
    kioskId,
    kioskTokenHash,
    kioskId,
    now,
    kioskIdleCutoff,
  ).run();
  return created.meta?.changes === 1 ? token : null;
}

async function getVisitorBySession(env, request) {
  const authorization = request.headers.get("Authorization") || "";
  if (!authorization.startsWith("Bearer ")) return null;
  const token = authorization.slice(7);
  const kioskToken = readCookie(request, KIOSK_COOKIE_NAME);
  const kioskTokenHash = kioskToken ? base64url(await sha256(kioskToken)) : "";
  const kioskIdleCutoff = new Date(Date.now() - VISITOR_IDLE_MS).toISOString();
  const session = await env.VMS_DB.prepare(
    "SELECT * FROM visitor_sessions WHERE token_hash=?",
  ).bind(base64url(await sha256(token))).first();
  if (!session) return null;
  if (session.revoked_at || session.expires_at <= nowIso()) return null;
  if (session.kiosk_id) {
    const idleCutoff = new Date(Date.now() - VISITOR_IDLE_MS).toISOString();
    if (!session.last_activity_at || session.last_activity_at <= idleCutoff) {
      await env.VMS_DB.prepare(
        "UPDATE visitor_sessions SET revoked_at=? WHERE token_hash=?",
      ).bind(nowIso(), session.token_hash).run();
      return null;
    }
  }
  const activityUpdated = await env.VMS_DB.prepare(
    `UPDATE visitor_sessions SET last_activity_at=?
     WHERE token_hash=? AND revoked_at IS NULL
       AND EXISTS (
         SELECT 1 FROM visitors
         WHERE visitors.id=visitor_sessions.visitor_id
           AND visitors.phone_verified_at IS NOT NULL
           AND visitors.auth_setup_required=0
       )
       AND (kiosk_id IS NULL OR EXISTS (
         SELECT 1 FROM kiosk_sessions ks
         JOIN kiosk_devices kd ON kd.id=ks.kiosk_id
         WHERE ks.token_hash=? AND ks.kiosk_id=visitor_sessions.kiosk_id
           AND ks.revoked_at IS NULL AND ks.expires_at>? AND ks.last_activity_at>?
           AND kd.active=1 AND kd.revoked_at IS NULL
       ))`,
  ).bind(nowIso(), session.token_hash, kioskTokenHash, nowIso(), kioskIdleCutoff).run();
  if (activityUpdated.meta?.changes !== 1) return null;
  const result = await env.VMS_DB.prepare(
    `SELECT v.* FROM visitor_sessions s
     JOIN visitors v ON v.id=s.visitor_id
     WHERE s.token_hash=? AND s.revoked_at IS NULL AND s.expires_at>?
       AND v.phone_verified_at IS NOT NULL
       AND v.auth_setup_required=0
       AND (s.kiosk_id IS NULL OR EXISTS (
         SELECT 1 FROM kiosk_sessions ks
         JOIN kiosk_devices kd ON kd.id=ks.kiosk_id
         WHERE ks.token_hash=? AND ks.kiosk_id=s.kiosk_id
           AND ks.revoked_at IS NULL AND ks.expires_at>? AND ks.last_activity_at>?
           AND kd.active=1 AND kd.revoked_at IS NULL
       ))`,
  ).bind(session.token_hash, nowIso(), kioskTokenHash, nowIso(), kioskIdleCutoff).first();
  return result || null;
}

async function getStaff(env, request) {
  const authorization = request.headers.get("Authorization") || "";
  if (!authorization.startsWith("Bearer ")) return null;
  const token = authorization.slice(7);
  const session = await env.VMS_DB.prepare(
    "SELECT * FROM staff_sessions WHERE token_hash=?",
  ).bind(base64url(await sha256(token))).first();
  if (!session) return null;
  if (session.revoked_at || session.expires_at <= nowIso()) return null;
  if (!session.last_activity_at || session.last_activity_at <= new Date(Date.now() - STAFF_IDLE_MS).toISOString()) {
    await env.VMS_DB.prepare(
      "UPDATE staff_sessions SET revoked_at=? WHERE token_hash=?",
    ).bind(nowIso(), session.token_hash).run();
    return null;
  }
  await env.VMS_DB.prepare(
    "UPDATE staff_sessions SET last_activity_at=? WHERE token_hash=?",
  ).bind(nowIso(), session.token_hash).run();
  return env.VMS_DB.prepare(
    `SELECT s.id, s.name, s.username, s.role
     FROM staff_sessions x
     JOIN staff s ON s.id=x.staff_id
     WHERE x.token_hash=? AND x.revoked_at IS NULL
       AND x.expires_at>? AND s.active=1`,
  ).bind(base64url(await sha256(token)), nowIso()).first();
}

function requireRole(staff, roles) {
  return Boolean(staff && roles.includes(staff.role));
}

const ATTENDANCE_TIME_ZONE = "Africa/Nairobi";
const ATTENDANCE_ROLES = ["SECRETARY", "COORDINATOR"];
const ATTENDANCE_REASON_LIMIT = 500;
const ATTENDANCE_PAGE_LIMIT = 100;
const WEEKDAY_NUMBERS = { Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6, Sun: 7 };

function normalizeUtcTimestamp(value) {
  if (typeof value !== "string") return null;
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?Z$/.exec(value);
  if (!match) return null;
  const [, yearText, monthText, dayText, hourText, minuteText, secondText, fraction = ""] = match;
  const year = Number(yearText);
  const month = Number(monthText);
  const day = Number(dayText);
  const hour = Number(hourText);
  const minute = Number(minuteText);
  const second = Number(secondText);
  const millisecond = Number(fraction.padEnd(3, "0"));
  if (year < 1000 || month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59) return null;
  const epoch = Date.UTC(year, month - 1, day, hour, minute, second, millisecond);
  const date = new Date(epoch);
  if (
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() !== month - 1 ||
    date.getUTCDate() !== day
  ) return null;
  return date.toISOString();
}

function isFutureUtcTimestamp(timestamp, referenceTimestamp) {
  return Date.parse(timestamp) > Date.parse(referenceTimestamp);
}

function isAttendanceDate(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const [year, month, day] = value.split("-").map(Number);
  if (year < 1000 || month < 1 || month > 12) return false;
  const date = new Date(Date.UTC(year, month - 1, day));
  return date.getUTCFullYear() === year &&
    date.getUTCMonth() === month - 1 &&
    date.getUTCDate() === day;
}

function nairobiParts(timestamp) {
  const date = new Date(timestamp);
  const values = Object.fromEntries(
    new Intl.DateTimeFormat("en-US", {
      timeZone: ATTENDANCE_TIME_ZONE,
      calendar: "iso8601",
      numberingSystem: "latn",
      weekday: "short",
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      fractionalSecondDigits: 3,
      hourCycle: "h23",
    }).formatToParts(date)
      .filter((part) => part.type !== "literal")
      .map((part) => [part.type, part.value]),
  );
  const localDate = `${values.year}-${values.month}-${values.day}`;
  const hour = Number(values.hour);
  const minute = Number(values.minute);
  const second = Number(values.second);
  const millisecond = Number(values.fractionalSecond);
  return {
    date: localDate,
    weekday: WEEKDAY_NUMBERS[values.weekday],
    time: `${values.hour}:${values.minute}:${values.second}.${values.fractionalSecond}`,
    millisecondsOfDay:
      hour * 3_600_000 + minute * 60_000 + second * 1_000 + millisecond,
  };
}

export function attendanceDateFromTimestamp(timestamp) {
  return nairobiParts(timestamp).date;
}

function attendancePagination(url) {
  const rawLimit = url.searchParams.get("limit");
  const rawOffset = url.searchParams.get("offset");
  const limit = rawLimit === null ? 50 : Number(rawLimit);
  const offset = rawOffset === null ? 0 : Number(rawOffset);
  if (
    !Number.isInteger(limit) ||
    limit < 1 ||
    limit > ATTENDANCE_PAGE_LIMIT ||
    !Number.isSafeInteger(offset) ||
    offset < 0
  ) return null;
  return { limit, offset };
}

async function loadAttendanceCalendar(env, dates) {
  const uniqueDates = [...new Set(dates)];
  const scheduleResult = await env.VMS_DB.prepare(
    "SELECT weekday, opens_at, closes_at FROM staff_attendance_weekly_schedule",
  ).all();
  const weekly = new Map(
    scheduleResult.results.map((row) => [Number(row.weekday), row]),
  );
  if (weekly.size !== 7) throw new Error("Attendance weekly schedule is incomplete.");

  const calendar = {
    weekly,
    holidays: new Map(),
    coveredYears: new Set(),
    overrides: new Map(),
  };
  if (!uniqueDates.length) return calendar;

  for (let offset = 0; offset < uniqueDates.length; offset += 400) {
    const dateChunk = uniqueDates.slice(offset, offset + 400);
    const years = [...new Set(dateChunk.map((date) => Number(date.slice(0, 4))))];
    const yearPlaceholders = years.map(() => "?").join(", ");
    const datePlaceholders = dateChunk.map(() => "?").join(", ");
    const [coverageResult, holidayResult, overrideResult] = await Promise.all([
      env.VMS_DB.prepare(
        `SELECT calendar_year FROM staff_attendance_holiday_calendars
         WHERE calendar_year IN (${yearPlaceholders})`,
      ).bind(...years).all(),
      env.VMS_DB.prepare(
        `SELECT holiday_date, holiday_name FROM staff_attendance_holidays
         WHERE holiday_date IN (${datePlaceholders})`,
      ).bind(...dateChunk).all(),
      env.VMS_DB.prepare(
        `SELECT local_date, override_type, opens_at, closes_at
         FROM staff_attendance_schedule_overrides
         WHERE local_date IN (${datePlaceholders})`,
      ).bind(...dateChunk).all(),
    ]);
    for (const row of coverageResult.results) calendar.coveredYears.add(Number(row.calendar_year));
    for (const row of holidayResult.results) calendar.holidays.set(row.holiday_date, row);
    for (const row of overrideResult.results) calendar.overrides.set(row.local_date, row);
  }
  return calendar;
}

function attendanceDaySchedule(date, calendar) {
  const parts = nairobiParts(`${date}T12:00:00.000Z`);
  const override = calendar.overrides.get(date);
  const holiday = calendar.holidays.get(date);
  const covered = calendar.coveredYears.has(Number(date.slice(0, 4)));
  const holidayStatus = !covered ? "UNKNOWN" : holiday ? "HOLIDAY" : "NOT_HOLIDAY";
  if (override?.override_type === "CLOSED") {
    return { opensAt: null, closesAt: null, holidayStatus, holidayName: holiday?.holiday_name || null };
  }
  if (override?.override_type === "OPEN_HOURS") {
    return {
      opensAt: override.opens_at,
      closesAt: override.closes_at,
      holidayStatus,
      holidayName: holiday?.holiday_name || null,
    };
  }
  if (holiday) {
    return { opensAt: null, closesAt: null, holidayStatus, holidayName: holiday.holiday_name };
  }
  const schedule = calendar.weekly.get(parts.weekday);
  if (!schedule) throw new Error(`Attendance schedule missing for weekday ${parts.weekday}.`);
  return {
    opensAt: schedule.opens_at,
    closesAt: schedule.closes_at,
    holidayStatus,
    holidayName: null,
  };
}

export function attendanceEventFlags(timestamp, date, calendar) {
  const event = nairobiParts(timestamp);
  const schedule = attendanceDaySchedule(date, calendar);
  const flags = [];
  if (schedule.opensAt === null) {
    flags.push("CLOSED_DAY");
  } else {
    const [openHour, openMinute] = schedule.opensAt.split(":").map(Number);
    const [closeHour, closeMinute] = schedule.closesAt.split(":").map(Number);
    const opening = openHour * 3_600_000 + openMinute * 60_000;
    const closing = closeHour * 3_600_000 + closeMinute * 60_000;
    if (event.millisecondsOfDay < opening) flags.push("BEFORE_OPENING");
    if (event.millisecondsOfDay > closing) flags.push("AFTER_CLOSING");
  }
  return {
    local_date: event.date,
    local_time: event.time,
    flags,
    holiday_status: schedule.holidayStatus,
    holiday_name: schedule.holidayName,
  };
}

export function openAttendanceStatus(row, now, calendar) {
  const current = nairobiParts(now);
  if (row.attendance_date < current.date) return "UNRESOLVED_AFTER_ATTENDANCE_DATE";
  if (row.attendance_date > current.date) return "OPEN_DURING_OPERATING_DAY";
  const schedule = attendanceDaySchedule(row.attendance_date, calendar);
  if (schedule.opensAt === null) return "OPEN_DURING_OPERATING_DAY";
  const [closeHour, closeMinute] = schedule.closesAt.split(":").map(Number);
  const closing = closeHour * 3_600_000 + closeMinute * 60_000;
  return current.millisecondsOfDay > closing
    ? "OPEN_AFTER_CLOSING"
    : "OPEN_DURING_OPERATING_DAY";
}

function attendanceRecordPayload(row, calendar, includeOpenStatus = false, now = nowIso()) {
  const clockIn = attendanceEventFlags(row.clock_in_at, attendanceDateFromTimestamp(row.clock_in_at), calendar);
  const clockOut = row.clock_out_at
    ? attendanceEventFlags(row.clock_out_at, attendanceDateFromTimestamp(row.clock_out_at), calendar)
    : null;
  const correctionCount = Number(row.correction_count || 0);
  const record = {
    id: row.id,
    staff_id: row.staff_id,
    staff_name: row.staff_name ?? null,
    staff_role: row.staff_role ?? null,
    clock_in_at: row.clock_in_at,
    attendance_date: row.attendance_date,
    clock_out_at: row.clock_out_at,
    state_version: Number(row.state_version),
    clock_in: clockIn,
    clock_out: clockOut,
    correction_count: correctionCount,
    corrected: correctionCount > 0,
  };
  if (includeOpenStatus && !row.clock_out_at) {
    record.status = openAttendanceStatus(row, now, calendar);
    record.open_duration_seconds = Math.max(
      0,
      Math.floor((Date.parse(now) - Date.parse(row.clock_in_at)) / 1000),
    );
  }
  return record;
}

function attendanceRowsQuery(env, sql, values) {
  return env.VMS_DB.prepare(sql).bind(...values).all();
}

function isAttendanceBody(body) {
  return Boolean(body && typeof body === "object" && !Array.isArray(body));
}

function attendanceWriteTimestampError(body, field, now) {
  if (!isAttendanceBody(body) || !Object.prototype.hasOwnProperty.call(body, field)) {
    return null;
  }
  const timestamp = normalizeUtcTimestamp(body[field]);
  if (!timestamp) return "invalid_attendance_state";
  if (isFutureUtcTimestamp(timestamp, now)) return "future_attendance_timestamp";
  return "attendance_timestamp_server_managed";
}

async function attendanceActor(env, request, origin, roles = ATTENDANCE_ROLES) {
  const staff = await getStaff(env, request);
  if (!staff) return { response: json({ error: "unauthorized" }, 401, origin) };
  if (!requireRole(staff, roles)) return { response: json({ error: "forbidden" }, 403, origin) };
  return { staff };
}

async function attendanceClockIn(env, request, origin) {
  const auth = await attendanceActor(env, request, origin);
  if (auth.response) return auth.response;
  const staff = auth.staff;
  const timestamp = nowIso();
  const timestampError = attendanceWriteTimestampError(
    await readJson(request),
    "clock_in_at",
    timestamp,
  );
  if (timestampError) return json({ error: timestampError }, 400, origin);
  const attendanceDate = attendanceDateFromTimestamp(timestamp);
  try {
    const calendar = await loadAttendanceCalendar(env, [attendanceDate]);
    const id = crypto.randomUUID();
    const inserted = await env.VMS_DB.prepare(
      `INSERT INTO staff_attendance
        (id, staff_id, clock_in_at, attendance_date, clock_out_at,
         state_version, created_at, updated_at)
       SELECT ?, ?, ?, ?, NULL, 0, ?, ?
       WHERE EXISTS (
         SELECT 1 FROM staff
         WHERE id = ? AND active = 1 AND role IN ('SECRETARY', 'COORDINATOR')
       )
         AND NOT EXISTS (
           SELECT 1 FROM staff_attendance
           WHERE staff_id = ? AND clock_out_at IS NULL
         )
       ON CONFLICT(staff_id) WHERE clock_out_at IS NULL DO NOTHING
       RETURNING id, staff_id, clock_in_at, attendance_date, clock_out_at, state_version`,
    ).bind(id, staff.id, timestamp, attendanceDate, timestamp, timestamp, staff.id, staff.id).first();
    if (!inserted) {
      const active = await env.VMS_DB.prepare(
        `SELECT 1 FROM staff
         WHERE id = ? AND active = 1 AND role IN ('SECRETARY', 'COORDINATOR')`,
      ).bind(staff.id).first();
      if (!active) return json({ error: "forbidden" }, 403, origin);
      return json({ error: "attendance_already_open" }, 409, origin);
    }
    return json({
      ok: true,
      attendance: attendanceRecordPayload({ ...inserted, correction_count: 0 }, calendar),
    }, 201, origin);
  } catch (error) {
    console.error("Staff attendance clock-in failed", error);
    return json({ error: "attendance_unavailable" }, 500, origin);
  }
}

async function attendanceClockOut(env, request, origin) {
  const auth = await attendanceActor(env, request, origin);
  if (auth.response) return auth.response;
  const staff = auth.staff;
  const timestamp = nowIso();
  const timestampError = attendanceWriteTimestampError(
    await readJson(request),
    "clock_out_at",
    timestamp,
  );
  if (timestampError) return json({ error: timestampError }, 400, origin);
  const clockOutDate = attendanceDateFromTimestamp(timestamp);
  try {
    const open = await env.VMS_DB.prepare(
      `SELECT id, staff_id, clock_in_at, attendance_date, clock_out_at, state_version
       FROM staff_attendance
       WHERE staff_id = ? AND clock_out_at IS NULL
       ORDER BY clock_in_at DESC LIMIT 1`,
    ).bind(staff.id).first();
    if (!open) return json({ error: "attendance_not_open" }, 409, origin);
    if (isFutureUtcTimestamp(open.clock_in_at, timestamp)) {
      return json({ error: "future_attendance_timestamp" }, 400, origin);
    }
    const calendar = await loadAttendanceCalendar(env, [
      attendanceDateFromTimestamp(open.clock_in_at),
      clockOutDate,
    ]);
    const updated = await env.VMS_DB.prepare(
      `UPDATE staff_attendance
       SET clock_out_at = ?, updated_at = ?, state_version = state_version + 1
       WHERE id = ?
         AND staff_id = ?
         AND clock_in_at = ?
         AND attendance_date = ?
         AND clock_out_at IS NULL
         AND state_version = ?
         AND EXISTS (
           SELECT 1 FROM staff
           WHERE id = ? AND active = 1 AND role IN ('SECRETARY', 'COORDINATOR')
         )
       RETURNING id, staff_id, clock_in_at, attendance_date, clock_out_at, state_version`,
    ).bind(
      timestamp,
      timestamp,
      open.id,
      staff.id,
      open.clock_in_at,
      open.attendance_date,
      open.state_version,
      staff.id,
    ).first();
    if (!updated) {
      const active = await env.VMS_DB.prepare(
        `SELECT 1 FROM staff
         WHERE id = ? AND active = 1 AND role IN ('SECRETARY', 'COORDINATOR')`,
      ).bind(staff.id).first();
      if (!active) return json({ error: "forbidden" }, 403, origin);
      return json({ error: "attendance_state_changed" }, 409, origin);
    }
    return json({
      ok: true,
      attendance: attendanceRecordPayload({ ...updated, correction_count: 0 }, calendar),
    }, 200, origin);
  } catch (error) {
    console.error("Staff attendance clock-out failed", error);
    return json({ error: "attendance_unavailable" }, 500, origin);
  }
}

async function attendanceOwnRecords(env, request, origin) {
  const auth = await attendanceActor(env, request, origin);
  if (auth.response) return auth.response;
  const url = new URL(request.url);
  const pagination = attendancePagination(url);
  const from = url.searchParams.get("from");
  const to = url.searchParams.get("to");
  if (!pagination || (from && !isAttendanceDate(from)) || (to && !isAttendanceDate(to)) || (from && to && from > to)) {
    return json({ error: "invalid_attendance_query" }, 400, origin);
  }
  const conditions = ["a.staff_id = ?"];
  const values = [auth.staff.id];
  if (from) {
    conditions.push("a.attendance_date >= ?");
    values.push(from);
  }
  if (to) {
    conditions.push("a.attendance_date <= ?");
    values.push(to);
  }
  values.push(pagination.limit, pagination.offset);
  try {
    const result = await attendanceRowsQuery(
      env,
      `SELECT a.*,
         (SELECT count(*) FROM staff_attendance_corrections c WHERE c.attendance_id = a.id) AS correction_count
       FROM staff_attendance a
       WHERE ${conditions.join(" AND ")}
       ORDER BY a.clock_in_at DESC, a.id
       LIMIT ? OFFSET ?`,
      values,
    );
    const dates = result.results.flatMap((row) => [
      attendanceDateFromTimestamp(row.clock_in_at),
      ...(row.clock_out_at ? [attendanceDateFromTimestamp(row.clock_out_at)] : []),
    ]);
    const calendar = await loadAttendanceCalendar(env, dates);
    return json({
      ok: true,
      attendance: result.results.map((row) => attendanceRecordPayload(row, calendar)),
      pagination,
    }, 200, origin);
  } catch (error) {
    console.error("Staff own attendance query failed", error);
    return json({ error: "attendance_unavailable" }, 500, origin);
  }
}

async function attendanceTeamRecords(env, request, origin) {
  const auth = await attendanceActor(env, request, origin, ["COORDINATOR"]);
  if (auth.response) return auth.response;
  const url = new URL(request.url);
  const date = url.searchParams.get("date");
  const pagination = attendancePagination(url);
  if (!isAttendanceDate(date) || !pagination) {
    return json({ error: "invalid_attendance_query" }, 400, origin);
  }
  try {
    const result = await attendanceRowsQuery(
      env,
      `SELECT a.*, s.name AS staff_name, s.role AS staff_role,
         (SELECT count(*) FROM staff_attendance_corrections c WHERE c.attendance_id = a.id) AS correction_count
       FROM staff_attendance a
       JOIN staff s ON s.id = a.staff_id
       WHERE a.attendance_date = ?
       ORDER BY a.clock_in_at, a.id
       LIMIT ? OFFSET ?`,
      [date, pagination.limit, pagination.offset],
    );
    const dates = result.results.flatMap((row) => [
      attendanceDateFromTimestamp(row.clock_in_at),
      ...(row.clock_out_at ? [attendanceDateFromTimestamp(row.clock_out_at)] : []),
    ]);
    const calendar = await loadAttendanceCalendar(env, dates);
    return json({
      ok: true,
      attendance: result.results.map((row) => attendanceRecordPayload(row, calendar)),
      pagination,
    }, 200, origin);
  } catch (error) {
    console.error("Staff team attendance query failed", error);
    return json({ error: "attendance_unavailable" }, 500, origin);
  }
}

async function attendanceOpenRecords(env, request, origin) {
  const auth = await attendanceActor(env, request, origin, ["COORDINATOR"]);
  if (auth.response) return auth.response;
  try {
    const result = await env.VMS_DB.prepare(
      `SELECT a.*, s.name AS staff_name, s.role AS staff_role,
         (SELECT count(*) FROM staff_attendance_corrections c WHERE c.attendance_id = a.id) AS correction_count
       FROM staff_attendance a
       JOIN staff s ON s.id = a.staff_id
       WHERE a.clock_out_at IS NULL
       ORDER BY a.attendance_date, a.clock_in_at, a.id`,
    ).all();
    const currentTime = nowIso();
    const currentDate = nairobiParts(currentTime).date;
    const calendar = await loadAttendanceCalendar(
      env,
      result.results.map((row) => row.attendance_date).concat(currentDate),
    );
    return json({
      ok: true,
      attendance: result.results.map((row) => attendanceRecordPayload(row, calendar, true, currentTime)),
    }, 200, origin);
  } catch (error) {
    console.error("Staff open attendance query failed", error);
    return json({ error: "attendance_unavailable" }, 500, origin);
  }
}

async function attendanceCorrection(env, request, origin, body) {
  const auth = await attendanceActor(env, request, origin, ["COORDINATOR"]);
  if (auth.response) return auth.response;
  const actor = auth.staff;
  if (!isAttendanceBody(body)) return json({ error: "invalid_request" }, 400, origin);

  const id = typeof body.id === "string" ? body.id.trim() : "";
  const expected = body.expected;
  const expectedClockIn = normalizeUtcTimestamp(expected?.clock_in_at);
  const expectedClockOut = expected?.clock_out_at === null
    ? null
    : normalizeUtcTimestamp(expected?.clock_out_at);
  const expectedDate = expected?.attendance_date;
  const expectedVersion = expected?.state_version;
  const correctedClockIn = normalizeUtcTimestamp(body.clock_in_at);
  const correctedClockOut = body.clock_out_at === null
    ? null
    : normalizeUtcTimestamp(body.clock_out_at);
  const reason = typeof body.reason === "string" ? body.reason.trim() : "";
  if (
    !id ||
    !isAttendanceBody(expected) ||
    typeof expected.staff_id !== "string" ||
    !expectedClockIn ||
    (expected.clock_out_at !== null && !expectedClockOut) ||
    !isAttendanceDate(expectedDate) ||
    !Number.isSafeInteger(expectedVersion) ||
    expectedVersion < 0 ||
    !correctedClockIn ||
    (body.clock_out_at !== null && !correctedClockOut)
  ) return json({ error: "invalid_attendance_state" }, 400, origin);
  if (!reason || [...reason].length > ATTENDANCE_REASON_LIMIT) {
    return json({ error: "invalid_correction_reason" }, 400, origin);
  }

  const correctedAt = nowIso();
  if (
    isFutureUtcTimestamp(correctedClockIn, correctedAt) ||
    (correctedClockOut && isFutureUtcTimestamp(correctedClockOut, correctedAt))
  ) return json({ error: "future_attendance_timestamp" }, 400, origin);

  const correctedAttendanceDate = attendanceDateFromTimestamp(correctedClockIn);
  if (
    correctedClockIn === expectedClockIn &&
    correctedAttendanceDate === expectedDate &&
    correctedClockOut === expectedClockOut
  ) return json({ error: "correction_has_no_changes" }, 400, origin);
  if (correctedClockOut && correctedClockOut < correctedClockIn) {
    return json({ error: "invalid_attendance_state" }, 400, origin);
  }

  try {
    const current = await env.VMS_DB.prepare(
      `SELECT a.staff_id, a.last_correction_id,
         (SELECT count(*) FROM staff_attendance_corrections c WHERE c.attendance_id = a.id) AS correction_count
       FROM staff_attendance a
       WHERE a.id = ?`,
    ).bind(id).first();
    if (!current) return json({ error: "attendance_not_found" }, 404, origin);
    if (current.staff_id === actor.id) return json({ error: "self_correction_not_allowed" }, 403, origin);
    if (current.staff_id !== expected.staff_id) {
      return json({ error: "attendance_state_changed" }, 409, origin);
    }

    const correctionId = crypto.randomUUID();
    const calendar = await loadAttendanceCalendar(env, [
      expectedDate,
      correctedAttendanceDate,
      ...(correctedClockOut ? [attendanceDateFromTimestamp(correctedClockOut)] : []),
    ]);
    const updated = await env.VMS_DB.prepare(
      `UPDATE staff_attendance
       SET clock_in_at = ?,
           attendance_date = ?,
           clock_out_at = ?,
           state_version = state_version + 1,
           updated_at = ?,
           last_correction_id = ?,
           last_correction_reason = ?,
           last_corrected_by = ?,
           last_corrected_at = ?
       WHERE id = ?
         AND staff_id = ?
         AND clock_in_at = ?
         AND attendance_date = ?
         AND clock_out_at IS ?
         AND state_version = ?
         AND last_correction_id IS ?
         AND EXISTS (
           SELECT 1 FROM staff
           WHERE id = ? AND role = 'COORDINATOR' AND active = 1
         )
       RETURNING id, staff_id, clock_in_at, attendance_date, clock_out_at, state_version,
         last_correction_id, last_correction_reason, last_corrected_by, last_corrected_at`,
    ).bind(
      correctedClockIn,
      correctedAttendanceDate,
      correctedClockOut,
      correctedAt,
      correctionId,
      reason,
      actor.id,
      correctedAt,
      id,
      expected.staff_id,
      expectedClockIn,
      expectedDate,
      expectedClockOut,
      expectedVersion,
      current.last_correction_id,
      actor.id,
    ).first();
    if (!updated) {
      const stillActive = await env.VMS_DB.prepare(
        "SELECT 1 FROM staff WHERE id = ? AND role = 'COORDINATOR' AND active = 1",
      ).bind(actor.id).first();
      if (!stillActive) return json({ error: "forbidden" }, 403, origin);
      return json({ error: "attendance_state_changed" }, 409, origin);
    }
    return json({
      ok: true,
      attendance: attendanceRecordPayload(
        { ...updated, correction_count: Number(current.correction_count) + 1 },
        calendar,
      ),
      correction_id: correctionId,
    }, 200, origin);
  } catch (error) {
    console.error("Staff attendance correction failed", error);
    if (String(error?.message || error).includes("staff_attendance.staff_id")) {
      return json({ error: "attendance_open_record_conflict" }, 409, origin);
    }
    return json({ error: "attendance_correction_failed" }, 500, origin);
  }
}

async function getCurrentSession(env) {
  const session = await env.VMS_DB.prepare(
    "SELECT * FROM checkin_sessions ORDER BY opened_at DESC LIMIT 1",
  ).first();
  if (!session) return null;
  if (session.reopen_at && session.state === "PAUSED" && session.reopen_at <= nowIso()) {
    await env.VMS_DB.prepare(
      "UPDATE checkin_sessions SET state='OPEN', reopen_at=NULL WHERE id=?",
    ).bind(session.id).run();
    session.state = "OPEN";
  }
  return session;
}

async function activeVisit(env, visitorId) {
  return env.VMS_DB.prepare(
    "SELECT * FROM visits WHERE visitor_id=? AND status='INSIDE' LIMIT 1",
  ).bind(visitorId).first();
}

async function occupancy(env) {
  const result = await env.VMS_DB.prepare(
    "SELECT COUNT(*) AS count FROM visits WHERE status='INSIDE'",
  ).first();
  return Number(result?.count || 0);
}

// NOTE: QR validation alone does not prove physical presence. A live QR can be
// relayed (e.g. via messaging apps). Additional venue-presence controls
// (kiosk pairing, venue Wi-Fi, geofencing) are recommended separately.
async function validateQr(env, token) {
  if (!token) return null;
  const hash = base64url(await sha256(token));
  const result = await env.VMS_DB.prepare(
    `SELECT q.*, q.token_kind, s.state, s.capacity, s.full_message, s.paused_message, s.reopen_at
     FROM qr_tokens q JOIN checkin_sessions s ON s.id=q.session_id
     WHERE q.token_hash=? AND q.revoked_at IS NULL
       AND q.expires_at>? AND s.closed_at IS NULL
       AND s.state='OPEN'`,
  ).bind(hash, nowIso()).first();
  return result || null;
}

function readCookie(request, name) {
  const cookieHeader = request.headers.get("Cookie") || "";
  for (const part of cookieHeader.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0) continue;
    if (part.slice(0, separator).trim() === name) {
      return part.slice(separator + 1).trim();
    }
  }
  return "";
}

function kioskSessionCookie(token) {
  const maxAge = Math.floor(SESSION_MS / 1000);
  return `${KIOSK_COOKIE_NAME}=${token}; Path=/; Max-Age=${maxAge}; Secure; HttpOnly; SameSite=Strict`;
}

function clearKioskSessionCookie() {
  return `${KIOSK_COOKIE_NAME}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict`;
}

function checkoutCookie(token) {
  const maxAge = Math.floor(CHECKOUT_TOKEN_MS / 1000);
  return `${CHECKOUT_COOKIE_NAME}=${token}; Path=/api/vms/check-out; Max-Age=${maxAge}; Secure; HttpOnly; SameSite=Strict`;
}

function clearCheckoutCookie() {
  return `${CHECKOUT_COOKIE_NAME}=; Path=/api/vms/check-out; Max-Age=0; Secure; HttpOnly; SameSite=Strict`;
}

function csrfCookie(token) {
  const maxAge = Math.floor(CHECKOUT_TOKEN_MS / 1000);
  return `${CSRF_COOKIE_NAME}=${token}; Path=/; Max-Age=${maxAge}; Secure; SameSite=Strict`;
}

function clearCsrfCookie() {
  return `${CSRF_COOKIE_NAME}=; Path=/; Max-Age=0; Secure; SameSite=Strict`;
}

async function validateKioskSession(env, request) {
  const token = readCookie(request, KIOSK_COOKIE_NAME);
  if (!token) return null;
  const session = await env.VMS_DB.prepare(
    `SELECT k.*, k.revoked_at AS device_revoked_at, x.token_hash, x.expires_at,
            x.last_activity_at, x.revoked_at AS session_revoked_at,
            x.kiosk_id AS session_kiosk_id
     FROM kiosk_sessions x
     JOIN kiosk_devices k ON k.id=x.kiosk_id
     WHERE x.token_hash=?`,
  ).bind(base64url(await sha256(token))).first();
  if (!session) return null;
  if (
    session.session_revoked_at ||
    session.expires_at <= nowIso() ||
    session.active !== 1 ||
    session.device_revoked_at ||
    !session.paired_at
  ) {
    if (!session.session_revoked_at) {
      await env.VMS_DB.prepare(
        "UPDATE kiosk_sessions SET revoked_at=? WHERE token_hash=? AND revoked_at IS NULL",
      ).bind(nowIso(), session.token_hash).run();
    }
    return null;
  }
  if (!session.last_activity_at || session.last_activity_at <= new Date(Date.now() - VISITOR_IDLE_MS).toISOString()) {
    await env.VMS_DB.prepare(
      "UPDATE kiosk_sessions SET revoked_at=? WHERE token_hash=?",
    ).bind(nowIso(), session.token_hash).run();
    return null;
  }
  await env.VMS_DB.prepare(
    "UPDATE kiosk_sessions SET last_activity_at=? WHERE token_hash=?",
  ).bind(nowIso(), session.token_hash).run();
  return session.session_kiosk_id;
}

async function applyVisitorRegistrationRateLimits(env, request, phone, secret) {
  const now = nowIso();
  const cutoff = new Date(Date.now() - VISITOR_REGISTRATION_WINDOW_MS).toISOString();
  const retentionCutoff = new Date(Date.now() - VISITOR_REGISTRATION_RETENTION_MS).toISOString();
  const clientIp = text(request.headers.get("CF-Connecting-IP"), 64) || "unknown";
  const [ipHash, phoneHash] = await Promise.all([
    hmacSha256(secret, `registration-ip:${clientIp}`),
    hmacSha256(secret, `registration-phone:${phone}`),
  ]);
  const upsert = `INSERT INTO visitor_registration_throttles
      (scope, key_hash, attempts, window_started_at, updated_at)
    VALUES (?, ?, 1, ?, ?)
    ON CONFLICT(scope, key_hash) DO UPDATE SET
      attempts=CASE
        WHEN visitor_registration_throttles.window_started_at<=? THEN 1
        WHEN visitor_registration_throttles.attempts>=? THEN ?
        ELSE visitor_registration_throttles.attempts+1
      END,
      window_started_at=CASE
        WHEN visitor_registration_throttles.window_started_at<=? THEN excluded.window_started_at
        ELSE visitor_registration_throttles.window_started_at
      END,
      updated_at=excluded.updated_at`;
  const bindUpsert = (scope, keyHash, limit) => env.VMS_DB.prepare(upsert).bind(
    scope,
    base64url(keyHash),
    now,
    now,
    cutoff,
    limit,
    limit + 1,
    cutoff,
  );

  await env.VMS_DB.prepare(
    "DELETE FROM visitor_registration_throttles WHERE updated_at<=?",
  ).bind(retentionCutoff).run();
  try {
    await env.VMS_DB.batch([
      bindUpsert("ip", ipHash, VISITOR_REGISTRATION_IP_LIMIT),
      bindUpsert("phone", phoneHash, VISITOR_REGISTRATION_PHONE_LIMIT),
    ]);
  } catch (error) {
    if (String(error).includes("visitor_registration_throttles_capacity")) return false;
    throw error;
  }
  const [ipThrottle, phoneThrottle] = await Promise.all([
    env.VMS_DB.prepare(
      "SELECT attempts FROM visitor_registration_throttles WHERE scope=? AND key_hash=?",
    ).bind("ip", base64url(ipHash)).first(),
    env.VMS_DB.prepare(
      "SELECT attempts FROM visitor_registration_throttles WHERE scope=? AND key_hash=?",
    ).bind("phone", base64url(phoneHash)).first(),
  ]);
  return Boolean(ipThrottle && phoneThrottle &&
    ipThrottle.attempts <= VISITOR_REGISTRATION_IP_LIMIT &&
    phoneThrottle.attempts <= VISITOR_REGISTRATION_PHONE_LIMIT);
}

async function registerVisitor(env, request, body, origin, options = {}) {
  const mode = options.mode === "staff_assisted_checkin"
    ? "staff_assisted_checkin"
    : "visitor_self_checkin";
  const staff = options.staff || null;
  if (mode === "staff_assisted_checkin") {
    if (
      !staff ||
      typeof staff.id !== "string" ||
      !requireRole(staff, ["SECRETARY", "COORDINATOR"])
    ) {
      return json({ error: "forbidden" }, 403, origin);
    }
  }
  const fullName = text(body.fullName, 120);
  const phone = normalizePhone(body.phone);
  const email = text(body.email, 160).toLowerCase();
  const ageGroup = text(body.ageGroup, 40);
  const purpose = text(body.visitPurpose, 120);
  const mediaRelease = body.mediaRelease === true;

  if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return json({ error: "registration_unavailable" }, 400, origin);
  }

  if (fullName.length < 2 || phone.length < 8) {
    return json({ error: "registration_unavailable" }, 400, origin);
  }
  if (!ageGroup || !purpose) {
    return json({ error: "registration_unavailable" }, 400, origin);
  }

  const session = mode === "visitor_self_checkin" ? await getCurrentSession(env) : null;
  let qr = null;
  if (mode === "visitor_self_checkin") {
    qr = await validateQr(env, text(body.qrToken, 200));
    if (!session || session.closed_at || session.state === "CLOSED") {
      return json({ error: "checkin_unavailable" }, 409, origin);
    }
    if (session.state === "PAUSED") {
      return json({ error: "checkin_paused", message: session.paused_message }, 409, origin);
    }
    if (session.state !== "OPEN") {
      return json({ error: "checkin_unavailable" }, 409, origin);
    }
    if (!qr || qr.session_id !== session.id) {
      return json({ error: "valid_qr_required" }, 403, origin);
    }
  }
  const rateLimitSecret = env.PASSKEY_AUTH_RATE_LIMIT_KEY;
  if (typeof rateLimitSecret !== "string" || textEncoder.encode(rateLimitSecret).length < 32) {
    return json({ error: "registration_unavailable" }, 503, origin);
  }
  if (!await applyVisitorRegistrationRateLimits(env, request, phone, rateLimitSecret)) {
    return json({ error: "try_again_later" }, 429, origin);
  }

  // Verified duplicate check (authoritative).
  const verifiedExisting = await env.VMS_DB.prepare(
    "SELECT id FROM visitors WHERE phone=? AND phone_verified_at IS NOT NULL",
  ).bind(phone).first();
  if (verifiedExisting) {
    if (mode === "staff_assisted_checkin") {
      await audit(env, "staff", staff.id, "visitor.duplicate_verified_registration_rejected", "visitor", verifiedExisting.id, null, {
        mode: "staff_assisted_checkin",
        staffId: staff.id,
        staffName: staff.name,
      });
    } else {
      await audit(env, "visitor", verifiedExisting.id, "visitor.duplicate_verified_registration_rejected", "visitor", verifiedExisting.id, null, {
        mode: "visitor_self_checkin",
      });
    }
    return json({ error: "visitor_already_registered" }, 409, origin);
  }

  // Reuse an existing unverified visitor if present; never overwrite stored details.
  let unverifiedExisting = await env.VMS_DB.prepare(
    "SELECT id, full_name, email, age_group, visit_purpose FROM visitors WHERE phone=? AND phone_verified_at IS NULL",
  ).bind(phone).first();

  // Staff-verification race: recheck verification status before reuse.
  if (unverifiedExisting) {
    const recheck = await env.VMS_DB.prepare(
      "SELECT phone_verified_at FROM visitors WHERE id=?",
    ).bind(unverifiedExisting.id).first();
    if (recheck?.phone_verified_at) {
      if (mode === "staff_assisted_checkin") {
        await audit(env, "staff", staff.id, "visitor.duplicate_verified_registration_rejected", "visitor", unverifiedExisting.id, null, {
          mode: "staff_assisted_checkin",
          staffId: staff.id,
          staffName: staff.name,
        });
      } else {
        await audit(env, "visitor", unverifiedExisting.id, "visitor.duplicate_verified_registration_rejected", "visitor", unverifiedExisting.id, null, {
          mode: "visitor_self_checkin",
        });
      }
      return json({ error: "visitor_already_registered" }, 409, origin);
    }
  }

  let visitorId = unverifiedExisting ? unverifiedExisting.id : crypto.randomUUID();
  let isNewVisitor = !unverifiedExisting;
  const now = nowIso();

  // Stored details used for responses (reused visitors return DB values).
  let storedFullName = unverifiedExisting ? unverifiedExisting.full_name : fullName;
  let storedEmail = unverifiedExisting ? unverifiedExisting.email : (email || null);
  let storedAgeGroup = unverifiedExisting ? unverifiedExisting.age_group : ageGroup;
  let storedPurpose = unverifiedExisting ? unverifiedExisting.visit_purpose : purpose;

  let reusedAudited = false;

  if (isNewVisitor) {
    const qrToken = mode === "visitor_self_checkin" ? text(body.qrToken, 200) : "";
    const qrTokenHash = qrToken ? base64url(await sha256(qrToken)) : "";
    const qrSessionId = mode === "visitor_self_checkin" ? (qr?.session_id || session.id) : null;
    const modeFlag = mode === "staff_assisted_checkin" ? "staff" : "visitor";
    try {
      const inserted = await env.VMS_DB.prepare(
        `INSERT INTO visitors
          (id, full_name, phone, email, age_group, visit_purpose, media_release, created_at, updated_at)
         SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?
         WHERE (? = 'staff' OR EXISTS (
             SELECT 1 FROM qr_tokens q
             JOIN checkin_sessions s ON s.id=q.session_id
             WHERE q.token_hash=? AND q.session_id=? AND q.revoked_at IS NULL
               AND q.expires_at>? AND s.state='OPEN' AND s.closed_at IS NULL
           ))`,
      ).bind(
        visitorId,
        fullName,
        phone,
        email || null,
        ageGroup,
        purpose,
        mediaRelease ? 1 : 0,
        now,
        now,
        modeFlag,
        qrTokenHash,
        qrSessionId,
        now,
      ).run();
      if (inserted.meta?.changes !== 1) {
        // May be a concurrency conflict: re-query and reuse if a record now exists.
        const concurrent = await env.VMS_DB.prepare(
          "SELECT id, full_name, email, age_group, visit_purpose FROM visitors WHERE phone=? AND phone_verified_at IS NULL",
        ).bind(phone).first();
        if (concurrent) {
          const recheck = await env.VMS_DB.prepare(
            "SELECT phone_verified_at FROM visitors WHERE id=?",
          ).bind(concurrent.id).first();
          if (recheck?.phone_verified_at) {
            if (mode === "staff_assisted_checkin") {
              await audit(env, "staff", staff.id, "visitor.duplicate_verified_registration_rejected", "visitor", concurrent.id, null, {
                mode: "staff_assisted_checkin",
                staffId: staff.id,
                staffName: staff.name,
              });
            } else {
              await audit(env, "visitor", concurrent.id, "visitor.duplicate_verified_registration_rejected", "visitor", concurrent.id, null, {
                mode: "visitor_self_checkin",
              });
            }
            return json({ error: "visitor_already_registered" }, 409, origin);
          }
          unverifiedExisting = concurrent;
          visitorId = concurrent.id;
          isNewVisitor = false;
          storedFullName = concurrent.full_name;
          storedEmail = concurrent.email;
          storedAgeGroup = concurrent.age_group;
          storedPurpose = concurrent.visit_purpose;
          await audit(env, "visitor", visitorId, "visitor.duplicate_unverified_registration", "visitor", visitorId, null, {
            mode: mode === "staff_assisted_checkin" ? "staff_assisted_checkin" : "visitor_self_checkin",
          });
          reusedAudited = true;
        } else {
          return json({ error: "checkin_unavailable" }, 409, origin);
        }
      }
    } catch (error) {
      if (String(error).includes("UNIQUE")) {
        // Concurrent request created the record first: re-query and reuse.
        const concurrent = await env.VMS_DB.prepare(
          "SELECT id, full_name, email, age_group, visit_purpose FROM visitors WHERE phone=? AND phone_verified_at IS NULL",
        ).bind(phone).first();
        if (concurrent) {
          const recheck = await env.VMS_DB.prepare(
            "SELECT phone_verified_at FROM visitors WHERE id=?",
          ).bind(concurrent.id).first();
          if (recheck?.phone_verified_at) {
            if (mode === "staff_assisted_checkin") {
              await audit(env, "staff", staff.id, "visitor.duplicate_verified_registration_rejected", "visitor", concurrent.id, null, {
                mode: "staff_assisted_checkin",
                staffId: staff.id,
                staffName: staff.name,
              });
            } else {
              await audit(env, "visitor", concurrent.id, "visitor.duplicate_verified_registration_rejected", "visitor", concurrent.id, null, {
                mode: "visitor_self_checkin",
              });
            }
            return json({ error: "visitor_already_registered" }, 409, origin);
          }
          unverifiedExisting = concurrent;
          visitorId = concurrent.id;
          isNewVisitor = false;
          storedFullName = concurrent.full_name;
          storedEmail = concurrent.email;
          storedAgeGroup = concurrent.age_group;
          storedPurpose = concurrent.visit_purpose;
          await audit(env, "visitor", visitorId, "visitor.duplicate_unverified_registration", "visitor", visitorId, null, {
            mode: mode === "staff_assisted_checkin" ? "staff_assisted_checkin" : "visitor_self_checkin",
          });
          reusedAudited = true;
        } else {
          return json({ error: "registration_unavailable" }, 400, origin);
        }
      } else {
        throw error;
      }
    }
  }

  // Audit semantics.
  if (isNewVisitor) {
    if (mode === "staff_assisted_checkin") {
      await audit(env, "staff", staff.id, "visitor.registered", "visitor", visitorId, null, {
        mode: "staff_assisted_checkin",
        staffId: staff.id,
        staffName: staff.name,
      });
    } else {
      await audit(env, "visitor", visitorId, "visitor.registered", "visitor", visitorId, null, {
        mode: "visitor_self_checkin",
      });
    }
  } else if (!reusedAudited) {
    await audit(env, "visitor", visitorId, "visitor.duplicate_unverified_registration", "visitor", visitorId, null, {
      mode: mode === "staff_assisted_checkin" ? "staff_assisted_checkin" : "visitor_self_checkin",
    });
  }

  const visitorResponse = {
    id: visitorId,
    fullName: storedFullName,
    phone,
    email: storedEmail,
    ageGroup: storedAgeGroup,
    purpose: storedPurpose,
  };

  if (mode === "staff_assisted_checkin") {
    return json({
      ok: true,
      approvalRequired: true,
      reused: !isNewVisitor,
      visitor: visitorResponse,
    }, 201, origin);
  }

  // Self-service check-in.
  const active = await activeVisit(env, visitorId);
  if (active) {
    return json({
      ok: true,
      reused: !isNewVisitor,
      visitor: visitorResponse,
      checkedIn: { id: active.id, checkInAt: active.check_in_at, status: active.status },
      alreadyInside: true,
    }, 201, origin);
  }

  if (await occupancy(env) >= session.capacity) {
    return json({
      ok: true,
      reused: !isNewVisitor,
      visitor: visitorResponse,
      checkedIn: null,
      capacityMessage: session.full_message,
    }, 201, origin);
  }

  const visitId = crypto.randomUUID();
  const visitNow = nowIso();
  const qrToken = text(body.qrToken, 200);
  const qrTokenHash = qrToken ? base64url(await sha256(qrToken)) : "";
  const qrSessionId = qr?.session_id || session.id;
  try {
    const inserted = await env.VMS_DB.prepare(
      `INSERT INTO visits
        (id, visitor_id, check_in_at, status, source, session_id, idempotency_key, created_by)
       SELECT ?, ?, ?, 'INSIDE', ?, ?, NULL, NULL
       WHERE EXISTS (
         SELECT 1 FROM qr_tokens q
         JOIN checkin_sessions s ON s.id=q.session_id
         WHERE q.token_hash=? AND q.session_id=? AND q.revoked_at IS NULL
           AND q.expires_at>? AND s.state='OPEN' AND s.closed_at IS NULL
       )`,
    ).bind(
      visitId,
      visitorId,
      visitNow,
      qr?.token_kind === "onsite" ? "ONSITE_DEVICE" : "QR_SELF_SERVICE",
      session.id,
      qrTokenHash,
      qrSessionId,
      visitNow,
    ).run();
    if (inserted.meta?.changes !== 1) {
      const duplicate = await activeVisit(env, visitorId);
      if (duplicate) {
        return json({
          ok: true,
          reused: !isNewVisitor,
          visitor: visitorResponse,
          checkedIn: { id: duplicate.id, checkInAt: duplicate.check_in_at, status: duplicate.status },
          alreadyInside: true,
        }, 201, origin);
      }
      return json({ error: "checkin_unavailable" }, 409, origin);
    }
  } catch (error) {
    if (String(error).includes("UNIQUE")) {
      const duplicate = await activeVisit(env, visitorId);
      if (duplicate) {
        return json({
          ok: true,
          reused: !isNewVisitor,
          visitor: visitorResponse,
          checkedIn: { id: duplicate.id, checkInAt: duplicate.check_in_at, status: duplicate.status },
          alreadyInside: true,
        }, 201, origin);
      }
      if (String(error).includes("capacity")) {
        return json({
          ok: true,
          reused: !isNewVisitor,
          visitor: visitorResponse,
          checkedIn: null,
          capacityMessage: session.full_message,
        }, 201, origin);
      }
      return json({ error: "idempotency_key_conflict" }, 409, origin);
    }
    if (String(error).includes("capacity")) {
      return json({
        ok: true,
        reused: !isNewVisitor,
        visitor: visitorResponse,
        checkedIn: null,
        capacityMessage: session.full_message,
      }, 201, origin);
    }
    throw error;
  }

  await audit(env, "visitor", visitorId, "visit.checked_in", "visit", visitId);

  // Issue a short-lived, single-use checkout credential for this visit.
  const checkoutToken = base64url(randomBytes(32));
  const checkoutTokenHash = base64url(await sha256(checkoutToken));
  const checkoutExpiresAt = new Date(Date.now() + CHECKOUT_TOKEN_MS).toISOString();
  const stored = await env.VMS_DB.prepare(
    "UPDATE visits SET checkout_token_hash=?, checkout_token_expires_at=? WHERE id=? AND checkout_token_hash IS NULL",
  ).bind(checkoutTokenHash, checkoutExpiresAt, visitId).run();
  const tokenStored = stored?.meta?.changes === 1;

  const extraHeaders = {};
  if (tokenStored) {
    extraHeaders["Set-Cookie"] = checkoutCookie(checkoutToken);
  }
  // CSRF double-submit token (readable by JS) for checkout.
  const csrfToken = tokenStored ? base64url(randomBytes(16)) : "";
  if (csrfToken) {
    extraHeaders["Set-Cookie"] = Array.isArray(extraHeaders["Set-Cookie"])
      ? [...extraHeaders["Set-Cookie"], csrfCookie(csrfToken)]
      : [extraHeaders["Set-Cookie"], csrfCookie(csrfToken)].filter(Boolean);
  }

  return json({
    ok: true,
    reused: !isNewVisitor,
    visitor: visitorResponse,
    checkedIn: { id: visitId, checkInAt: visitNow, status: "INSIDE" },
    checkoutAvailable: tokenStored,
    checkoutTokenExpiresAt: tokenStored ? checkoutExpiresAt : null,
    csrfToken: csrfToken || null,
  }, 201, origin, extraHeaders);
}

async function authenticatePin(env, request, body, origin, kioskId = null) {
  const phone = normalizePhone(body.phone);
  const pin = text(body.pin, 128);
  if (phone.length < 8 || !/^\d{6,12}$/.test(pin)) {
    return json({ error: "invalid_credentials" }, 401, origin);
  }

  const visitor = await env.VMS_DB.prepare(
    `SELECT * FROM visitors
     WHERE phone=? AND phone_verified_at IS NOT NULL AND auth_setup_required=0`,
  ).bind(phone).first();
  const pinRecord = visitor ? await env.VMS_DB.prepare(
    "SELECT * FROM visitor_pins WHERE visitor_id=?",
  ).bind(visitor.id).first() : null;
  const pinMatches = await verifyVisitorPinSecret(
    pin,
    pinRecord
      ? { salt: pinRecord.salt, hash: pinRecord.pin_hash, iterations: pinRecord.iterations }
      : DUMMY_PIN_RECORD,
  );
  const now = nowIso();
  const locked = Boolean(pinRecord?.locked_until && pinRecord.locked_until > now);
  if (!visitor || !pinRecord || !pinMatches || locked) {
    if (visitor && pinRecord && !locked) {
      await env.VMS_DB.prepare(
        `UPDATE visitor_pins
         SET failed_attempts=CASE
               WHEN locked_until IS NOT NULL AND locked_until<=? THEN 1
               WHEN failed_attempts>=4 THEN 5
               ELSE failed_attempts+1
             END,
             locked_until=CASE
               WHEN locked_until IS NOT NULL AND locked_until<=? THEN NULL
               WHEN failed_attempts+1>=5 THEN ?
               ELSE locked_until
             END,
             updated_at=?
         WHERE visitor_id=? AND (locked_until IS NULL OR locked_until<=?)`,
      ).bind(now, now, addMinutes(STAFF_LOCKOUT_MS / 60_000), now, visitor.id, now).run();
    }
    if (visitor) await audit(env, "visitor", visitor.id, "visitor.pin_failed", "visitor", visitor.id);
    return json({ error: "invalid_credentials" }, 401, origin);
  }

  const reset = await env.VMS_DB.prepare(
    `UPDATE visitor_pins SET failed_attempts=0, locked_until=NULL, updated_at=?
     WHERE visitor_id=? AND (locked_until IS NULL OR locked_until<=?)`,
  ).bind(now, visitor.id, now).run();
  if (reset.meta?.changes !== 1) return json({ error: "invalid_credentials" }, 401, origin);
  const token = await createVisitorSession(env, request, visitor.id, kioskId);
  if (!token) return json({ error: "kiosk_unavailable" }, 409, origin);
  await audit(env, "visitor", visitor.id, "visitor.pin_authenticated", "visitor", visitor.id);
  return json({
    ok: true,
    visitor: { id: visitor.id, fullName: visitor.full_name },
    visitorToken: token,
  }, 200, origin);
}

async function checkVisit(env, request, body, origin, manual = false) {
  if (manual) {
    const staff = await getStaff(env, request);
    if (!requireRole(staff, ["SECRETARY", "COORDINATOR"])) {
      return json({ error: "forbidden" }, 403, origin);
    }
  }
  const visitor = manual
    ? await env.VMS_DB.prepare(
      "SELECT * FROM visitors WHERE id=? AND phone_verified_at IS NOT NULL",
    ).bind(text(body.visitorId)).first()
    : await getVisitorBySession(env, request);
  if (!visitor) return json({ error: "visitor_not_found" }, 404, origin);

  const existing = await activeVisit(env, visitor.id);
  return json({
    ok: true,
    visitor: { id: visitor.id, fullName: visitor.full_name },
    existingVisit: existing ? {
      id: existing.id,
      checkInAt: existing.check_in_at,
      status: existing.status,
    } : null,
  }, 200, origin);
}

async function performCheckIn(env, request, body, origin, manual = false, kioskId = null) {
  let visitor;
  let staff = null;
  if (manual) {
    staff = await getStaff(env, request);
    if (!requireRole(staff, ["SECRETARY", "COORDINATOR"])) return json({ error: "forbidden" }, 403, origin);
    visitor = await env.VMS_DB.prepare(
      "SELECT * FROM visitors WHERE id=? AND phone_verified_at IS NOT NULL",
    ).bind(text(body.visitorId)).first();
  } else {
    visitor = await getVisitorBySession(env, request);
  }
  if (!visitor) return json({ error: "visitor_not_found" }, 404, origin);

  const idempotencyKey = text(body.idempotencyKey, 100);
  if (idempotencyKey) {
    const previous = await env.VMS_DB.prepare(
      "SELECT * FROM visits WHERE idempotency_key=? AND visitor_id=?",
    ).bind(idempotencyKey, visitor.id).first();
    if (previous) {
      return json({ ok: true, visit: previous, replayed: true }, 200, origin);
    }
    const conflictingKey = await env.VMS_DB.prepare(
      "SELECT id FROM visits WHERE idempotency_key=?",
    ).bind(idempotencyKey).first();
    if (conflictingKey) return json({ error: "idempotency_key_conflict" }, 409, origin);
  }

  const existing = await activeVisit(env, visitor.id);
  if (existing) return json({ ok: true, visit: existing, alreadyInside: true }, 200, origin);

  const session = await getCurrentSession(env);
  let qr = null;
  let qrToken = "";
  if (!manual) {
    qrToken = text(body.qrToken, 200);
    qr = qrToken ? await validateQr(env, qrToken) : null;
    const access = validateCheckInSession(session, kioskId, qr?.session_id === session?.id, false);
    if (!access.ok) {
      return json(
        {
          error: access.error,
          ...(access.error === "checkin_paused" ? { message: session?.paused_message } : {}),
        },
        access.error === "valid_qr_required" ? 403 : 409,
        origin,
      );
    }
  } else if (!session) {
    return json({ error: "checkin_unavailable" }, 409, origin);
  }

  if (await occupancy(env) >= session.capacity) {
    return json({ error: "capacity_full", message: session.full_message }, 409, origin);
  }

  const visitId = crypto.randomUUID();
  const now = nowIso();
  try {
    const visitorToken = (request.headers.get("Authorization") || "").replace(/^Bearer /, "");
    const visitorTokenHash = visitorToken
      ? base64url(await sha256(visitorToken))
      : "";
    const kioskToken = readCookie(request, KIOSK_COOKIE_NAME);
    const kioskTokenHash = kioskToken
      ? base64url(await sha256(kioskToken))
      : "";
    const insert = manual
      ? env.VMS_DB.prepare(
        `INSERT INTO visits
          (id, visitor_id, check_in_at, status, source, session_id, idempotency_key, created_by)
         VALUES (?, ?, ?, 'INSIDE', ?, ?, ?, ?)`,
      ).bind(
        visitId,
        visitor.id,
        now,
        "STAFF_ASSISTED",
        session.id,
        idempotencyKey || null,
        staff?.id || null,
      )
      : env.VMS_DB.prepare(
        `INSERT INTO visits
          (id, visitor_id, check_in_at, status, source, session_id, idempotency_key, created_by)
         SELECT ?, ?, ?, 'INSIDE', 'VISITOR', ?, ?, NULL
         WHERE EXISTS (
           SELECT 1 FROM visitor_sessions vs
           JOIN visitors v ON v.id=vs.visitor_id
           WHERE vs.token_hash=? AND vs.visitor_id=? AND vs.revoked_at IS NULL
             AND vs.expires_at>? AND v.phone_verified_at IS NOT NULL
             AND v.auth_setup_required=0
             AND (vs.kiosk_id IS NULL OR vs.kiosk_id=?)
         )
           AND (? IS NULL OR EXISTS (
             SELECT 1 FROM kiosk_sessions ks
             JOIN kiosk_devices kd ON kd.id=ks.kiosk_id
             WHERE ks.token_hash=? AND ks.kiosk_id=? AND ks.revoked_at IS NULL
               AND ks.expires_at>? AND ks.last_activity_at>?
               AND kd.active=1 AND kd.revoked_at IS NULL
           ))
           AND EXISTS (
             SELECT 1 FROM qr_tokens q
             JOIN checkin_sessions s ON s.id=q.session_id
             WHERE q.token_hash=? AND q.session_id=? AND q.revoked_at IS NULL
               AND q.expires_at>? AND s.state='OPEN' AND s.closed_at IS NULL
           )`,
      ).bind(
        visitId,
        visitor.id,
        now,
        session.id,
        idempotencyKey || null,
        visitorTokenHash,
        visitor.id,
        now,
        kioskId,
        kioskId,
        kioskTokenHash,
        kioskId,
        now,
        new Date(Date.now() - VISITOR_IDLE_MS).toISOString(),
        base64url(await sha256(qrToken)),
        qr.session_id,
        now,
      );
    const inserted = await insert.run();
    if (inserted.meta?.changes !== 1) {
      return json({ error: "checkin_unavailable" }, 409, origin);
    }
  } catch (error) {
    if (String(error).includes("UNIQUE")) {
      const duplicate = await activeVisit(env, visitor.id);
      if (duplicate) return json({ ok: true, visit: duplicate, alreadyInside: true }, 200, origin);
      return json({ error: "idempotency_key_conflict" }, 409, origin);
    }
    if (String(error).includes("capacity_full")) {
      return json({ error: "capacity_full", message: session.full_message }, 409, origin);
    }
    if (String(error).includes("checkin_unavailable")) {
      return json({ error: "checkin_unavailable" }, 409, origin);
    }
    throw error;
  }
  await audit(
    env,
    manual ? "staff" : "visitor",
    manual ? staff?.id : visitor.id,
    manual ? "visit.manual_checkin" : "visit.checked_in",
    "visit",
    visitId,
  );
  return json({
    ok: true,
    visit: { id: visitId, visitorId: visitor.id, checkInAt: now, status: "INSIDE" },
  }, 201, origin);
}

async function getCheckoutAvailability(env, request, origin) {
  // Non-sensitive availability check for the HttpOnly checkout cookie.
  // Never returns the token or its hash; only a minimal boolean status.
  const cookieToken = readCookie(request, CHECKOUT_COOKIE_NAME);
  const rawToken = text(cookieToken, 200);
  if (!rawToken) return json({ checkoutAvailable: false }, 200, origin);
  const tokenHash = base64url(await sha256(rawToken));
  let visit = null;
  try {
    visit = await env.VMS_DB.prepare(
      "SELECT status, checkout_token_expires_at, checkout_token_revoked_at, checkout_token_consumed_at FROM visits WHERE checkout_token_hash=?",
    ).bind(tokenHash).first();
  } catch {
    return json({ checkoutAvailable: false }, 200, origin);
  }
  const now = nowIso();
  const available = Boolean(
    visit &&
    visit.status === "INSIDE" &&
    visit.checkout_token_expires_at &&
    visit.checkout_token_expires_at > now &&
    !visit.checkout_token_revoked_at &&
    !visit.checkout_token_consumed_at,
  );
  return json({ checkoutAvailable: available }, 200, origin);
}

async function performVisitorCheckoutByToken(env, request, body, origin) {
  // Cloudflare Workers Rate Limiting (binding CHECKOUT_RATE_LIMITER) when configured.
  // Falls back to no limiting if the binding is absent (document required wrangler config).
  if (env?.CHECKOUT_RATE_LIMITER && typeof env.CHECKOUT_RATE_LIMITER.limit === "function") {
    const clientIp = text(request.headers.get("CF-Connecting-IP"), 64) || "unknown";
    try {
      const { success } = await env.CHECKOUT_RATE_LIMITER.limit({ key: `checkout:${clientIp}` });
      if (!success) return json({ error: "too_many_requests" }, 429, origin);
    } catch (error) {
      // Rate-limiter failure must not block legitimate checkout; log and continue.
      console.error("Checkout rate limiter failed", error);
    }
  }
  if (body.confirmed !== true) return json({ error: "confirmation_required" }, 400, origin);
  // CSRF: validate Origin and double-submit token. Both the cookie and the
  // matching header must be present and equal; missing either is rejected.
  const originHeader = request.headers.get("Origin");
  if (!origin || !originHeader) {
    return json({ error: "origin_not_allowed" }, 403, origin, { "Set-Cookie": [clearCheckoutCookie(), clearCsrfCookie()] });
  }
  const csrfCookieVal = readCookie(request, CSRF_COOKIE_NAME);
  const csrfHeader = text(request.headers.get("X-CSRF-Token"), 200);
  if (!csrfCookieVal || !csrfHeader || csrfCookieVal !== csrfHeader) {
    return json({ error: "csrf_validation_failed" }, 403, origin, { "Set-Cookie": [clearCheckoutCookie(), clearCsrfCookie()] });
  }
  // Checkout authentication requires the HttpOnly cookie; legacy body token is rejected.
  const cookieToken = readCookie(request, CHECKOUT_COOKIE_NAME);
  const rawToken = text(cookieToken, 200);
  if (!rawToken)     return json({ error: "invalid_checkout_credential" }, 400, origin, { "Set-Cookie": [clearCheckoutCookie(), clearCsrfCookie()] });
  const tokenHash = base64url(await sha256(rawToken));
  const visit = await env.VMS_DB.prepare(
    "SELECT * FROM visits WHERE checkout_token_hash=?",
  ).bind(tokenHash).first();
  if (!visit) {
    try {
      await audit(env, "visitor", null, "visit.checkout_failed", "visit", null, null, {
        reason: "invalid_token",
      });
    } catch (error) {}
    return json({ error: "invalid_checkout_credential" }, 404, origin, { "Set-Cookie": [clearCheckoutCookie(), clearCsrfCookie()] });
  }
  if (visit.checkout_token_revoked_at) {
    try {
      await audit(env, "visitor", visit.visitor_id, "visit.checkout_failed", "visit", visit.id, null, {
        reason: "revoked_token",
      });
    } catch (error) {}
    return json({ error: "checkout_credential_revoked" }, 403, origin, { "Set-Cookie": [clearCheckoutCookie(), clearCsrfCookie()] });
  }
  if (visit.checkout_token_consumed_at) {
    try {
      await audit(env, "visitor", visit.visitor_id, "visit.checkout_failed", "visit", visit.id, null, {
        reason: "consumed_token",
      });
    } catch (error) {}
    return json({ error: "checkout_credential_used" }, 403, origin, { "Set-Cookie": [clearCheckoutCookie(), clearCsrfCookie()] });
  }
  const now = nowIso();
  if (!visit.checkout_token_expires_at || visit.checkout_token_expires_at <= now) {
    try {
      await audit(env, "visitor", visit.visitor_id, "visit.checkout_failed", "visit", visit.id, null, {
        reason: "expired_token",
      });
    } catch (error) {}
    return json({ error: "checkout_credential_expired" }, 403, origin, { "Set-Cookie": [clearCheckoutCookie(), clearCsrfCookie()] });
  }
  if (visit.status !== "INSIDE") {
    return json({ ok: true, alreadyCheckedOut: true }, 200, origin, { "Set-Cookie": [clearCheckoutCookie(), clearCsrfCookie()] });
  }

  const updated = await env.VMS_DB.prepare(
    `UPDATE visits SET status='CHECKED_OUT', check_out_at=?, checkout_token_consumed_at=?
     WHERE id=? AND status='INSIDE' AND checkout_token_hash=? AND checkout_token_consumed_at IS NULL
       AND checkout_token_revoked_at IS NULL AND checkout_token_expires_at>?`,
  ).bind(now, now, visit.id, tokenHash, now).run();
  if (updated.meta?.changes !== 1) {
    const fresh = await env.VMS_DB.prepare(
      "SELECT status, check_out_at FROM visits WHERE id=?",
    ).bind(visit.id).first();
    if (fresh?.status === "CHECKED_OUT") {
      return json({ ok: true, alreadyCheckedOut: true }, 200, origin, { "Set-Cookie": [clearCheckoutCookie(), clearCsrfCookie()] });
    }
    try {
      await audit(env, "visitor", visit.visitor_id, "visit.checkout_failed", "visit", visit.id, null, {
        reason: "concurrent_conflict",
      });
    } catch (error) {}
    return json({ error: "checkout_failed" }, 409, origin, { "Set-Cookie": [clearCheckoutCookie(), clearCsrfCookie()] });
  }
  try {
    await audit(env, "visitor", visit.visitor_id, "visit.checked_out", "visit", visit.id);
  } catch (error) {}
  return json({
    ok: true,
    visit: { id: visit.id, visitorId: visit.visitor_id, checkOutAt: now, status: "CHECKED_OUT" },
  }, 200, origin, { "Set-Cookie": [clearCheckoutCookie(), clearCsrfCookie()] });
}

async function revokeVisitorCheckoutToken(env, request, visitId, origin) {
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["SECRETARY", "COORDINATOR"])) {
    return json({ error: "forbidden" }, 403, origin);
  }
  const id = text(visitId, 100);
  if (!id) return json({ error: "invalid_visit" }, 400, origin);

  const visit = await env.VMS_DB.prepare(
    "SELECT id, visitor_id, checkout_token_hash, checkout_token_revoked_at, checkout_token_consumed_at, checkout_token_expires_at FROM visits WHERE id=?",
  ).bind(id).first();
  if (!visit) return json({ error: "visit_not_found" }, 404, origin);
  if (!visit.checkout_token_hash) {
    return json({ error: "checkout_token_not_found" }, 404, origin);
  }

  const now = nowIso();
  let revokedNow = false;
  if (!visit.checkout_token_revoked_at) {
    const updated = await env.VMS_DB.prepare(
      "UPDATE visits SET checkout_token_revoked_at=? WHERE id=? AND checkout_token_hash IS NOT NULL AND checkout_token_revoked_at IS NULL",
    ).bind(now, id).run();
    revokedNow = updated?.meta?.changes === 1;
  }

  if (revokedNow) {
    try {
      await audit(env, "staff", staff.id, "visit.checkout_token_revoked", "visit", visit.id, null, {
        staffId: staff.id,
        staffName: staff.name,
        visitorId: visit.visitor_id,
      });
    } catch (error) {
      // Audit failure must not restore or expose the token.
    }
  }

  return json({
    ok: true,
    visitId: visit.id,
    revoked: true,
    alreadyRevoked: !revokedNow,
  }, 200, origin);
}

async function performCheckOut(env, request, body, origin, manual = false) {
  if (!manual && typeof body.checkoutToken === "string" && body.checkoutToken.trim()) {
    // Legacy request-body checkout tokens are no longer accepted.
    return json({ error: "invalid_checkout_credential" }, 400, origin, { "Set-Cookie": [clearCheckoutCookie(), clearCsrfCookie()] });
  }
  if (!manual && readCookie(request, CHECKOUT_COOKIE_NAME)) {
    return performVisitorCheckoutByToken(env, request, body, origin);
  }
  if (body.confirmed !== true) return json({ error: "confirmation_required" }, 400, origin);
  let visitor;
  let staff = null;
  let reason = null;
  if (manual) {
    staff = await getStaff(env, request);
    if (!requireRole(staff, ["SECRETARY", "COORDINATOR"])) return json({ error: "forbidden" }, 403, origin);
    if (typeof body.reason !== "string") return json({ error: "invalid_reason" }, 400, origin);
    reason = body.reason.trim();
    if (!reason) return json({ error: "reason_required" }, 400, origin);
    if (reason.length > STAFF_CHECKOUT_REASON_MAX_LENGTH) {
      return json({ error: "reason_too_long" }, 400, origin);
    }
    visitor = await env.VMS_DB.prepare("SELECT * FROM visitors WHERE id=?").bind(text(body.visitorId)).first();
  } else {
    visitor = await getVisitorBySession(env, request);
  }
  if (!visitor) return json({ error: "visitor_not_found" }, 404, origin);
  const existing = await activeVisit(env, visitor.id);
  if (!existing) return json({ ok: true, alreadyCheckedOut: true }, 200, origin);

  const now = nowIso();
  const update = env.VMS_DB.prepare(
    "UPDATE visits SET status='CHECKED_OUT', check_out_at=? WHERE id=? AND status='INSIDE'",
  ).bind(now, existing.id);
  const updated = manual
    ? (await env.VMS_DB.batch([
      update,
      env.VMS_DB.prepare(
        `INSERT INTO audit_logs
           (id, actor_type, actor_id, action, entity_type, entity_id, reason, metadata, created_at)
         SELECT ?, 'staff', ?, 'visit.manual_checkout', 'visit', ?, ?, ?, ?
         WHERE changes() = 1`,
      ).bind(
        crypto.randomUUID(),
        staff.id,
        existing.id,
        reason,
        JSON.stringify({ visitorId: visitor.id }),
        now,
      ),
    ]))[0]
    : await update.run();
  if (updated.meta?.changes !== 1) {
    return json({ ok: true, alreadyCheckedOut: true }, 200, origin);
  }
  if (!manual) await audit(env, "visitor", visitor.id, "visit.checked_out", "visit", existing.id);
  return json({
    ok: true,
    visit: { ...existing, status: "CHECKED_OUT", check_out_at: now },
  }, 200, origin);
}

async function staffLoginImpl(env, request, body, origin) {
  const username = text(body.username, 100).toLowerCase();
  const password = text(body.password, 200);
  const clientIp = text(request.headers.get("CF-Connecting-IP"), 64);
  if (!clientIp) return json({ error: "invalid_credentials" }, 401, origin);
  const ipHash = base64url(await sha256(clientIp));
  const now = nowIso();
  await env.VMS_DB.prepare(
    "DELETE FROM staff_login_throttles WHERE updated_at<=?",
  ).bind(new Date(Date.now() - STAFF_IP_RETENTION_MS).toISOString()).run();
  const throttle = await env.VMS_DB.prepare(
    `INSERT INTO staff_login_throttles
       (ip_hash, attempts, window_started_at, locked_until, updated_at)
     VALUES (?, 1, ?, NULL, ?)
     ON CONFLICT(ip_hash) DO UPDATE SET
       attempts=CASE
         WHEN staff_login_throttles.locked_until>? THEN staff_login_throttles.attempts
         WHEN staff_login_throttles.window_started_at<=? THEN 1
         WHEN staff_login_throttles.attempts>=? THEN ?
         ELSE staff_login_throttles.attempts+1
       END,
       window_started_at=CASE
         WHEN staff_login_throttles.locked_until>? THEN staff_login_throttles.window_started_at
         WHEN staff_login_throttles.window_started_at<=? THEN excluded.window_started_at
         ELSE staff_login_throttles.window_started_at
       END,
       locked_until=CASE
         WHEN staff_login_throttles.locked_until>? THEN staff_login_throttles.locked_until
         WHEN staff_login_throttles.window_started_at<=? THEN NULL
         WHEN staff_login_throttles.attempts+1>=? THEN ?
         ELSE NULL
       END,
       updated_at=excluded.updated_at
     RETURNING locked_until`,
  ).bind(
    ipHash,
    now,
    now,
    now,
    new Date(Date.now() - STAFF_IP_WINDOW_MS).toISOString(),
    STAFF_IP_ATTEMPT_LIMIT,
    STAFF_IP_ATTEMPT_LIMIT,
    now,
    new Date(Date.now() - STAFF_IP_WINDOW_MS).toISOString(),
    now,
    new Date(Date.now() - STAFF_IP_WINDOW_MS).toISOString(),
    STAFF_IP_ATTEMPT_LIMIT,
    addMinutes(STAFF_LOCKOUT_MS / 60_000),
  ).first();
  if (throttle?.locked_until && throttle.locked_until > nowIso()) {
    return json({ error: "invalid_credentials" }, 401, origin);
  }
  if (!username || !password) return json({ error: "invalid_credentials" }, 401, origin);

  const staff = await env.VMS_DB.prepare("SELECT * FROM staff WHERE username=? AND active=1").bind(username).first();
  const passwordMatches = await verifySecret(password, staff ? {
    salt: staff.password_salt,
    hash: staff.password_hash,
    iterations: staff.password_iterations,
  } : DUMMY_AUTH_RECORD);
  const accountLocked = Boolean(staff?.locked_until && staff.locked_until > nowIso());
  if (!staff || !passwordMatches || accountLocked) {
    if (staff && !accountLocked) {
      await env.VMS_DB.prepare(
        `UPDATE staff
         SET failed_attempts=CASE
               WHEN locked_until IS NOT NULL AND locked_until<=? THEN 1
               WHEN failed_attempts>=4 THEN 5
               ELSE failed_attempts+1
             END,
             locked_until=CASE
               WHEN locked_until IS NOT NULL AND locked_until<=? THEN NULL
               WHEN failed_attempts+1>=5 THEN ?
               ELSE locked_until
             END,
             updated_at=?
         WHERE id=? AND active=1 AND (locked_until IS NULL OR locked_until<=?)`,
      ).bind(
        nowIso(),
        nowIso(),
        addMinutes(STAFF_LOCKOUT_MS / 60_000),
        nowIso(),
        staff.id,
        nowIso(),
      ).run();
      await audit(env, "staff", staff.id, "staff.login_failed");
    } else if (!staff) {
      await audit(env, "anonymous", null, "staff.login_failed");
    }
    return json({ error: "invalid_credentials" }, 401, origin);
  }

  const reset = await env.VMS_DB.prepare(
    `UPDATE staff SET failed_attempts=0, locked_until=NULL, updated_at=?
     WHERE id=? AND active=1 AND (locked_until IS NULL OR locked_until<=?)`,
  ).bind(nowIso(), staff.id, nowIso()).run();
  if (reset.meta?.changes !== 1) return json({ error: "invalid_credentials" }, 401, origin);
  const token = base64url(randomBytes(32));
  await env.VMS_DB.prepare(
    `INSERT INTO staff_sessions
      (token_hash, staff_id, expires_at, last_activity_at)
     VALUES (?, ?, ?, ?)`,
  ).bind(
    base64url(await sha256(token)),
    staff.id,
    new Date(Date.now() + SESSION_MS).toISOString(),
    nowIso(),
  ).run();
  await audit(env, "staff", staff.id, "staff.login_succeeded");
  return json({
    ok: true,
    token,
    staff: { id: staff.id, name: staff.name, username: staff.username, role: staff.role },
  }, 200, origin);
}

async function staffLogin(env, request, body, origin) {
  try {
    return await staffLoginImpl(env, request, body, origin);
  } catch (error) {
    console.error("Staff login failed", error);
    return json({ error: "authentication_unavailable" }, 500, origin);
  }
}

async function staffLogout(env, request, origin) {
  const authorization = request.headers.get("Authorization") || "";
  if (authorization.startsWith("Bearer ")) {
    const token = authorization.slice(7);
    const revokedAt = nowIso();
    const session = await env.VMS_DB.prepare(
      `UPDATE staff_sessions SET revoked_at=?
       WHERE token_hash=? AND revoked_at IS NULL
       RETURNING staff_id`,
    ).bind(revokedAt, base64url(await sha256(token))).first();
    if (session) await audit(env, "staff", session.staff_id, "staff.logout");
  }
  return json({ ok: true }, 200, origin);
}

async function staffDashboard(env, request, origin) {
  const staff = await getStaff(env, request);
  if (!staff) return json({ error: "forbidden" }, 403, origin);
  const session = await getCurrentSession(env);
  const occupied = await occupancy(env);
  const today = nowIso().slice(0, 10);
  const [
    todayVisits,
    firstToday,
    recentIn,
    recentOut,
    active,
  ] = await Promise.all([
    env.VMS_DB.prepare(
      "SELECT COUNT(*) AS count FROM visits WHERE substr(check_in_at, 1, 10)=?",
    ).bind(today).first(),
    env.VMS_DB.prepare(
      "SELECT COUNT(*) AS count FROM visitors WHERE substr(created_at, 1, 10)=?",
    ).bind(today).first(),
    env.VMS_DB.prepare(
      `SELECT v.id, v.full_name, v.phone, x.check_in_at, x.check_out_at, x.status
       FROM visits x JOIN visitors v ON v.id=x.visitor_id
       ORDER BY x.check_in_at DESC LIMIT 12`,
    ).all(),
    env.VMS_DB.prepare(
      `SELECT v.id, v.full_name, v.phone, x.check_in_at, x.check_out_at, x.status
       FROM visits x JOIN visitors v ON v.id=x.visitor_id
       WHERE x.check_out_at IS NOT NULL
       ORDER BY x.check_out_at DESC LIMIT 12`,
    ).all(),
    env.VMS_DB.prepare(
      `SELECT v.id, v.full_name, v.phone, x.id AS visit_id, x.check_in_at
       FROM visits x JOIN visitors v ON v.id=x.visitor_id
       WHERE x.status='INSIDE' ORDER BY x.check_in_at DESC`,
    ).all(),
  ]);
  return json({
    ok: true,
    occupancy: occupied,
    capacity: session?.capacity || 100,
    available: session ? Math.max(0, session.capacity - occupied) : 0,
    totalVisitorsToday: Number(todayVisits?.count || 0),
    firstTimeVisitorsToday: Number(firstToday?.count || 0),
    recentCheckIns: recentIn.results,
    recentCheckOuts: recentOut.results,
    activeVisitors: active.results,
    session: session ? {
      id: session.id,
      state: session.state,
      reopenAt: session.reopen_at,
      fullMessage: session.full_message,
      pausedMessage: session.paused_message,
    } : {
      id: null,
      state: "CLOSED",
      reopenAt: null,
      fullMessage: "American Corner Mtaani is currently full.",
      pausedMessage: "Check-in is temporarily paused.",
    },
  }, 200, origin);
}

async function staffReports(env, request, origin) {
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["COORDINATOR"])) return json({ error: "forbidden" }, 403, origin);
  const utcDate = nowIso().slice(0, 10);
  const nairobiDate = nairobiParts(nowIso()).date;
  const [
    totals,
    dailyVisits,
    requestStatuses,
    attendanceToday,
    programmeTotals,
    recentAudit,
  ] = await Promise.all([
    env.VMS_DB.prepare(
      `SELECT
         (SELECT COUNT(*) FROM visitors) AS registered_visitors,
         (SELECT COUNT(*) FROM visits WHERE status='INSIDE') AS currently_inside,
         (SELECT COUNT(*) FROM visits WHERE substr(check_in_at, 1, 10)=?) AS visits_today`,
    ).bind(utcDate).first(),
    env.VMS_DB.prepare(
      `SELECT substr(check_in_at, 1, 10) AS date, COUNT(*) AS visits
       FROM visits
       WHERE julianday(check_in_at) >= julianday('now', '-6 days')
       GROUP BY substr(check_in_at, 1, 10)
       ORDER BY date`,
    ).all(),
    env.VMS_DB.prepare(
      `SELECT status, COUNT(*) AS count
       FROM visitor_requests GROUP BY status ORDER BY status`,
    ).all(),
    env.VMS_DB.prepare(
      `SELECT COUNT(DISTINCT staff_id) AS staff_clocked_in
       FROM staff_attendance
       WHERE attendance_date=? AND clock_out_at IS NULL`,
    ).bind(nairobiDate).first(),
    env.VMS_DB.prepare(
      `SELECT
         (SELECT COUNT(*) FROM programme_events) AS total_events,
         (SELECT COUNT(*) FROM programme_events WHERE status='PUBLISHED') AS published_events,
         (SELECT COUNT(*) FROM programme_participation
          WHERE status IN ('REGISTERED','ATTENDED')) AS participants_registered,
         (SELECT COUNT(*) FROM programme_participation
          WHERE status='ATTENDED') AS participants_attended`,
    ).first(),
    env.VMS_DB.prepare(
      `SELECT a.id, a.actor_type, a.action, a.entity_type, a.entity_id, a.created_at,
              s.name AS staff_name
       FROM audit_logs a
       LEFT JOIN staff s ON a.actor_type='staff' AND s.id=a.actor_id
       ORDER BY a.created_at DESC, a.rowid DESC
       LIMIT 20`,
    ).all(),
  ]);
  return json({
    ok: true,
    generatedAt: nowIso(),
    dateBasis: { visitCounts: "UTC", staffAttendance: "Africa/Nairobi" },
    totals: {
      registeredVisitors: Number(totals?.registered_visitors || 0),
      currentlyInside: Number(totals?.currently_inside || 0),
      visitsToday: Number(totals?.visits_today || 0),
      staffClockedIn: Number(attendanceToday?.staff_clocked_in || 0),
      totalEvents: Number(programmeTotals?.total_events || 0),
      publishedEvents: Number(programmeTotals?.published_events || 0),
      participantsRegistered: Number(programmeTotals?.participants_registered || 0),
      participantsAttended: Number(programmeTotals?.participants_attended || 0),
    },
    dailyVisits: dailyVisits.results,
    requestStatuses: requestStatuses.results,
    recentAudit: recentAudit.results,
  }, 200, origin);
}

async function staffVisitors(env, request, origin) {
  const staff = await getStaff(env, request);
  if (!staff) return json({ error: "forbidden" }, 403, origin);
  const url = new URL(request.url);
  const search = text(url.searchParams.get("q"), 120);
  let statement;
  if (search) {
    statement = env.VMS_DB.prepare(
      `SELECT v.id, v.full_name, v.phone, v.email, v.age_group, v.visit_purpose,
              v.created_at, v.phone_verified_at AS registration_approved_at,
              v.phone_verified_by AS registration_approved_by,
              v.auth_setup_required,
              (SELECT x.check_in_at FROM visits x WHERE x.visitor_id=v.id AND x.status='INSIDE' LIMIT 1) AS check_in_at,
              (SELECT x.id FROM visits x WHERE x.visitor_id=v.id AND x.status='INSIDE' LIMIT 1) AS active_visit_id,
              (SELECT CASE WHEN x.checkout_token_hash IS NOT NULL THEN 1 ELSE 0 END FROM visits x WHERE x.visitor_id=v.id AND x.status='INSIDE' LIMIT 1) AS has_checkout_token,
              (SELECT x.checkout_token_revoked_at FROM visits x WHERE x.visitor_id=v.id AND x.status='INSIDE' LIMIT 1) AS checkout_token_revoked_at,
              (SELECT x.checkout_token_consumed_at FROM visits x WHERE x.visitor_id=v.id AND x.status='INSIDE' LIMIT 1) AS checkout_token_consumed_at,
              (SELECT x.checkout_token_expires_at FROM visits x WHERE x.visitor_id=v.id AND x.status='INSIDE' LIMIT 1) AS checkout_token_expires_at
       FROM visitors v
       WHERE v.full_name LIKE ? OR v.phone LIKE ?
       ORDER BY v.full_name LIMIT 100`,
    ).bind(`%${search}%`, `%${search}%`);
  } else {
    statement = env.VMS_DB.prepare(
      `SELECT v.id, v.full_name, v.phone, v.email, v.age_group, v.visit_purpose,
              v.created_at, v.phone_verified_at AS registration_approved_at,
              v.phone_verified_by AS registration_approved_by,
              v.auth_setup_required,
              (SELECT x.check_in_at FROM visits x WHERE x.visitor_id=v.id AND x.status='INSIDE' LIMIT 1) AS check_in_at,
              (SELECT x.id FROM visits x WHERE x.visitor_id=v.id AND x.status='INSIDE' LIMIT 1) AS active_visit_id,
              (SELECT CASE WHEN x.checkout_token_hash IS NOT NULL THEN 1 ELSE 0 END FROM visits x WHERE x.visitor_id=v.id AND x.status='INSIDE' LIMIT 1) AS has_checkout_token,
              (SELECT x.checkout_token_revoked_at FROM visits x WHERE x.visitor_id=v.id AND x.status='INSIDE' LIMIT 1) AS checkout_token_revoked_at,
              (SELECT x.checkout_token_consumed_at FROM visits x WHERE x.visitor_id=v.id AND x.status='INSIDE' LIMIT 1) AS checkout_token_consumed_at,
              (SELECT x.checkout_token_expires_at FROM visits x WHERE x.visitor_id=v.id AND x.status='INSIDE' LIMIT 1) AS checkout_token_expires_at
       FROM visitors v ORDER BY v.created_at DESC LIMIT 100`,
    );
  }
  const result = await statement.all();
  return json({ ok: true, visitors: result.results }, 200, origin);
}

function pinSetupTokenStatements(env, visitorId, staffId, tokenHash, issuedAt, expiresAt, {
  verifiedAt = null,
  auditAction = "visitor.pin_setup_token_issued",
} = {}) {
  const visitorGuard = verifiedAt
    ? "id=? AND phone_verified_at=? AND phone_verified_by=? AND auth_setup_required=1"
    : "id=? AND phone_verified_at IS NOT NULL AND auth_setup_required=1";
  const visitorGuardValues = verifiedAt
    ? [visitorId, verifiedAt, staffId]
    : [visitorId];
  const audit = verifiedAt
    ? env.VMS_DB.prepare(
      `INSERT INTO audit_logs
         (id,actor_type,actor_id,action,entity_type,entity_id,reason,metadata,created_at)
       SELECT ?,'staff',?,'visitor.registration_approved','visitor',?,NULL,?,?
       WHERE changes()=1`,
    ).bind(
      crypto.randomUUID(),
      staffId,
      visitorId,
      JSON.stringify({ outcome: "approved" }),
      issuedAt,
    )
    : auditAfterChangeStatement(
      env,
      "staff",
      staffId,
      auditAction,
      "visitor",
      visitorId,
      issuedAt,
    );
  return [
    env.VMS_DB.prepare(
      `UPDATE visitor_pin_setup_tokens SET consumed_at=?
       WHERE visitor_id=? AND consumed_at IS NULL
         AND EXISTS (SELECT 1 FROM visitors WHERE ${visitorGuard})`,
    ).bind(issuedAt, visitorId, ...visitorGuardValues),
    env.VMS_DB.prepare(
      `INSERT INTO visitor_pin_setup_tokens
         (token_hash,visitor_id,created_by,created_at,expires_at)
       SELECT ?,?,?,?,?
       WHERE EXISTS (SELECT 1 FROM visitors WHERE ${visitorGuard})`,
    ).bind(tokenHash, visitorId, staffId, issuedAt, expiresAt, ...visitorGuardValues),
    audit,
  ];
}

async function approveVisitorRegistration(env, request, visitorId, body, origin) {
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["SECRETARY", "COORDINATOR"])) {
    return json({ error: "forbidden" }, 403, origin);
  }
  if (body.outcome !== "approved") return json({ error: "invalid_outcome" }, 400, origin);

  const visitor = await env.VMS_DB.prepare(
    "SELECT id,phone,phone_verified_at FROM visitors WHERE id=?",
  ).bind(visitorId).first();
  if (!visitor) return json({ error: "visitor_not_found" }, 404, origin);
  if (visitor.phone_verified_at) return json({ error: "registration_already_approved" }, 409, origin);

  const verifiedAt = nowIso();
  const setupToken = base64url(randomBytes(32));
  const tokenHash = base64url(await sha256(setupToken));
  const expiresAt = new Date(Date.now() + PIN_SETUP_TOKEN_MS).toISOString();
  try {
    const [updated, , , , , tokenIssued] = await env.VMS_DB.batch([
      env.VMS_DB.prepare(
        `UPDATE visitors
         SET phone_verified_at=?, phone_verified_by=?, updated_at=?, auth_setup_required=1
         WHERE id=? AND phone_verified_at IS NULL
           AND NOT EXISTS (
             SELECT 1 FROM visitors verified
             WHERE verified.phone=? AND verified.phone_verified_at IS NOT NULL
               AND verified.id<>?
           )`,
      ).bind(verifiedAt, staff.id, verifiedAt, visitorId, visitor.phone, visitorId),
      env.VMS_DB.prepare(
        `UPDATE visitor_sessions SET revoked_at=?
         WHERE visitor_id=? AND revoked_at IS NULL
           AND EXISTS (
             SELECT 1 FROM visitors
             WHERE id=? AND phone_verified_at=? AND phone_verified_by=?
               AND auth_setup_required=1
           )`,
      ).bind(verifiedAt, visitorId, visitorId, verifiedAt, staff.id),
      env.VMS_DB.prepare(
        `UPDATE visitor_credentials SET revoked_at=?
         WHERE visitor_id=? AND revoked_at IS NULL
           AND EXISTS (
             SELECT 1 FROM visitors
             WHERE id=? AND phone_verified_at=? AND phone_verified_by=?
               AND auth_setup_required=1
           )`,
      ).bind(verifiedAt, visitorId, visitorId, verifiedAt, staff.id),
      auditAfterChangeStatement(
        env,
        "staff",
        staff.id,
        "visitor.passkeys_invalidated",
        "visitor",
        visitorId,
        verifiedAt,
      ),
      ...pinSetupTokenStatements(
        env,
        visitorId,
        staff.id,
        tokenHash,
        verifiedAt,
        expiresAt,
        { verifiedAt, auditAction: "visitor.registration_approved" },
      ),
    ]);
    if (updated.meta?.changes !== 1 || tokenIssued.meta?.changes !== 1) {
      await audit(
        env,
        "staff",
        staff.id,
        "visitor.registration_approved",
        "visitor",
        visitorId,
        null,
        { outcome: "rejected", reason: "registration_already_approved" },
      );
      return json({ error: "registration_approval_conflict" }, 409, origin);
    }
  } catch (error) {
    if (!String(error).toUpperCase().includes("UNIQUE")) throw error;
    await audit(
      env,
      "staff",
      staff.id,
      "visitor.registration_approved",
      "visitor",
      visitorId,
      null,
      { outcome: "rejected", reason: "registration_already_approved" },
    );
    return json({ error: "registration_already_approved" }, 409, origin);
  }

  return json({
    ok: true,
    registrationApprovedAt: verifiedAt,
    pinSetupToken: setupToken,
    pinSetupExpiresAt: expiresAt,
  }, 200, origin);
}

async function issueVisitorPinSetupToken(env, request, visitorId, origin) {
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["SECRETARY", "COORDINATOR"])) {
    return json({ error: "forbidden" }, 403, origin);
  }
  const visitor = await env.VMS_DB.prepare(
    "SELECT id,phone_verified_at,auth_setup_required FROM visitors WHERE id=?",
  ).bind(visitorId).first();
  if (!visitor) return json({ error: "visitor_not_found" }, 404, origin);
  if (!visitor.phone_verified_at) return json({ error: "registration_not_approved" }, 409, origin);
  if (!visitor.auth_setup_required) return json({ error: "visitor_setup_complete" }, 409, origin);

  const setupToken = base64url(randomBytes(32));
  const issuedAt = nowIso();
  const expiresAt = new Date(Date.now() + PIN_SETUP_TOKEN_MS).toISOString();
  const tokenHash = base64url(await sha256(setupToken));
  const [, tokenIssued] = await env.VMS_DB.batch(pinSetupTokenStatements(
    env,
    visitorId,
    staff.id,
    tokenHash,
    issuedAt,
    expiresAt,
  ));
  if (tokenIssued.meta?.changes !== 1) {
    return json({ error: "pin_setup_unavailable" }, 409, origin);
  }
  return json({
    ok: true,
    pinSetupToken: setupToken,
    pinSetupExpiresAt: expiresAt,
  }, 200, origin);
}

async function completeVisitorPinSetup(env, body, origin) {
  const setupToken = text(body.setupToken, 100);
  const pin = text(body.pin, 128);
  if (!/^[A-Za-z0-9_-]{40,60}$/.test(setupToken) || !/^\d{6,12}$/.test(pin)) {
    return json({ error: "invalid_pin_setup" }, 400, origin);
  }
  const tokenHash = base64url(await sha256(setupToken));
  const token = await env.VMS_DB.prepare(
    `SELECT t.visitor_id FROM visitor_pin_setup_tokens t
     JOIN visitors v ON v.id=t.visitor_id
     WHERE t.token_hash=? AND t.consumed_at IS NULL AND t.expires_at>?
       AND v.phone_verified_at IS NOT NULL AND v.auth_setup_required=1`,
  ).bind(tokenHash, nowIso()).first();
  if (!token) return json({ error: "invalid_pin_setup" }, 401, origin);

  const visitorId = token.visitor_id;
  const now = nowIso();
  const pinRecord = await hashVisitorPinSecret(pin);
  const sessionToken = base64url(randomBytes(32));
  const sessionTokenHash = base64url(await sha256(sessionToken));
  const expiresAt = new Date(Date.now() + SESSION_MS).toISOString();
  const [consumed, pinSaved, sessionCreated, setupCompleted] = await env.VMS_DB.batch([
    env.VMS_DB.prepare(
      `UPDATE visitor_pin_setup_tokens SET consumed_at=?
       WHERE token_hash=? AND consumed_at IS NULL AND expires_at>?
         AND EXISTS (
           SELECT 1 FROM visitors
           WHERE id=? AND phone_verified_at IS NOT NULL AND auth_setup_required=1
         )`,
    ).bind(now, tokenHash, now, visitorId),
    env.VMS_DB.prepare(
      `INSERT INTO visitor_pins
         (visitor_id,salt,pin_hash,iterations,failed_attempts,updated_at)
       SELECT ?,?,?,?,0,?
       WHERE changes()=1 AND EXISTS (
         SELECT 1 FROM visitors
         WHERE id=? AND phone_verified_at IS NOT NULL AND auth_setup_required=1
       )
       ON CONFLICT(visitor_id) DO UPDATE SET
         salt=excluded.salt,pin_hash=excluded.pin_hash,iterations=excluded.iterations,
         failed_attempts=0,locked_until=NULL,updated_at=excluded.updated_at`,
    ).bind(
      visitorId,
      pinRecord.salt,
      pinRecord.hash,
      pinRecord.iterations,
      now,
      visitorId,
    ),
    env.VMS_DB.prepare(
      `INSERT INTO visitor_sessions
         (token_hash,visitor_id,expires_at,last_activity_at,kiosk_id)
       SELECT ?,?,?,?,NULL
       WHERE changes()=1 AND EXISTS (
         SELECT 1 FROM visitors
         WHERE id=? AND phone_verified_at IS NOT NULL AND auth_setup_required=1
       )`,
    ).bind(sessionTokenHash, visitorId, expiresAt, now, visitorId),
    env.VMS_DB.prepare(
      `UPDATE visitors SET auth_setup_required=0,updated_at=?
       WHERE id=? AND phone_verified_at IS NOT NULL AND auth_setup_required=1
         AND EXISTS (
           SELECT 1 FROM visitor_pins
           WHERE visitor_id=? AND salt=? AND pin_hash=?
         )
         AND EXISTS (
           SELECT 1 FROM visitor_sessions
           WHERE token_hash=? AND visitor_id=? AND revoked_at IS NULL
         )`,
    ).bind(
      now,
      visitorId,
      visitorId,
      pinRecord.salt,
      pinRecord.hash,
      sessionTokenHash,
      visitorId,
    ),
    auditAfterChangeStatement(
      env,
      "visitor",
      visitorId,
      "visitor.pin_setup_completed",
      "visitor",
      visitorId,
      now,
    ),
  ]);
  if (
    consumed.meta?.changes !== 1 ||
    pinSaved.meta?.changes !== 1 ||
    sessionCreated.meta?.changes !== 1 ||
    setupCompleted.meta?.changes !== 1
  ) {
    return json({ error: "invalid_pin_setup" }, 401, origin);
  }
  return json({ ok: true, visitorToken: sessionToken }, 200, origin);
}

const VISITOR_REQUEST_TYPES = new Set(["GENERAL", "PROGRAM", "ACCESS", "ACCOUNT", "OTHER"]);
const VISITOR_REQUEST_STATUSES = new Set(["OPEN", "ASSIGNED", "IN_PROGRESS", "RESOLVED", "CLOSED"]);

function requestField(value, maximum) {
  if (typeof value !== "string") return "";
  const normalized = value.trim();
  if (
    !normalized ||
    normalized.length > maximum ||
    /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(normalized)
  ) return "";
  return normalized;
}

const PROGRAMME_EVENT_STATUSES = new Set(["DRAFT", "PUBLISHED", "CANCELLED"]);

function programmeTimestamp(value) {
  if (
    typeof value !== "string" ||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)
  ) return "";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) || parsed.toISOString() !== value ? "" : value;
}

function programmeEventInput(body) {
  const title = requestField(body.title, 120);
  const description = requestField(body.description, 1000);
  const location = requestField(body.location, 160);
  const startsAt = programmeTimestamp(body.startsAt);
  const endsAt = programmeTimestamp(body.endsAt);
  const status = typeof body.status === "string" ? body.status : "";
  const synthetic = body.isSynthetic === true;
  if (
    !title ||
    !description ||
    !location ||
    !startsAt ||
    !endsAt ||
    startsAt >= endsAt ||
    !PROGRAMME_EVENT_STATUSES.has(status) ||
    (synthetic && !title.startsWith("DEMO —"))
  ) return null;
  return { title, description, location, startsAt, endsAt, status, synthetic };
}

async function publicProgrammeEvents(env, origin) {
  const events = await env.VMS_DB.prepare(
    `SELECT e.id, e.title, e.description, e.starts_at, e.ends_at, e.location,
            e.is_synthetic,
            (SELECT COUNT(*) FROM programme_participation p
             WHERE p.event_id=e.id AND p.status IN ('REGISTERED','ATTENDED')) AS participant_count
     FROM programme_events e
     WHERE e.status='PUBLISHED'
     ORDER BY e.starts_at, e.id
     LIMIT 100`,
  ).all();
  return json({ ok: true, events: events.results }, 200, origin);
}

async function staffProgrammeEvents(env, request, origin) {
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["COORDINATOR"])) return json({ error: "forbidden" }, 403, origin);
  const events = await env.VMS_DB.prepare(
    `SELECT e.*,
            (SELECT COUNT(*) FROM programme_participation p
             WHERE p.event_id=e.id AND p.status IN ('REGISTERED','ATTENDED')) AS participant_count
     FROM programme_events e
     ORDER BY e.starts_at DESC, e.id
     LIMIT 100`,
  ).all();
  return json({ ok: true, events: events.results }, 200, origin);
}

async function saveProgrammeEvent(env, request, eventId, body, origin) {
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["COORDINATOR"])) return json({ error: "forbidden" }, 403, origin);
  const input = programmeEventInput(body);
  if (!input) return json({ error: "invalid_event" }, 400, origin);
  const now = nowIso();
  if (eventId) {
    const updated = await env.VMS_DB.batch([
      env.VMS_DB.prepare(
      `UPDATE programme_events
       SET title=?, description=?, starts_at=?, ends_at=?, location=?, status=?,
           is_synthetic=?, updated_by=?, updated_at=?
       WHERE id=?`,
      ).bind(
        input.title,
        input.description,
        input.startsAt,
        input.endsAt,
        input.location,
        input.status,
        input.synthetic ? 1 : 0,
        staff.id,
        now,
        eventId,
      ),
      auditAfterChangeStatement(
        env,
        "staff",
        staff.id,
        "programme.updated",
        "programme_event",
        eventId,
        now,
      ),
    ]);
    if (updated[0]?.meta?.changes !== 1) return json({ error: "event_not_found" }, 404, origin);
    return json({ ok: true, eventId }, 200, origin);
  }
  const id = crypto.randomUUID();
  await env.VMS_DB.batch([
    env.VMS_DB.prepare(
      `INSERT INTO programme_events
        (id, title, description, starts_at, ends_at, location, status, is_synthetic,
         created_by, updated_by, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).bind(
      id,
      input.title,
      input.description,
      input.startsAt,
      input.endsAt,
      input.location,
      input.status,
      input.synthetic ? 1 : 0,
      staff.id,
      staff.id,
      now,
      now,
    ),
    auditStatement(env, "staff", staff.id, "programme.created", "programme_event", id),
  ]);
  return json({ ok: true, eventId: id }, 201, origin);
}

async function registerProgrammeParticipation(env, request, eventId, origin) {
  const visitor = await getVisitorBySession(env, request);
  if (!visitor) return json({ error: "forbidden" }, 403, origin);
  const event = await env.VMS_DB.prepare(
    "SELECT id, starts_at, status FROM programme_events WHERE id=?",
  ).bind(eventId).first();
  if (!event) return json({ error: "event_not_found" }, 404, origin);
  if (event.status !== "PUBLISHED" || event.starts_at <= nowIso()) {
    return json({ error: "event_registration_closed" }, 409, origin);
  }
  const id = crypto.randomUUID();
  const now = nowIso();
  const results = await env.VMS_DB.batch([
    env.VMS_DB.prepare(
      `INSERT INTO programme_participation (id, event_id, visitor_id, status, created_at, updated_at)
       SELECT ?, ?, ?, 'REGISTERED', ?, ?
       WHERE EXISTS (
         SELECT 1 FROM programme_events
         WHERE id=? AND status='PUBLISHED' AND starts_at>?
       )
       ON CONFLICT(event_id, visitor_id) DO NOTHING`,
    ).bind(id, eventId, visitor.id, now, now, eventId, now),
    env.VMS_DB.prepare(
      `INSERT INTO audit_logs (id, actor_type, actor_id, action, entity_type, entity_id, created_at)
       SELECT ?, 'visitor', ?, 'programme.registered', 'programme_event', ?, ?
       WHERE changes()=1`,
    ).bind(crypto.randomUUID(), visitor.id, eventId, now),
  ]);
  if (results[0]?.meta?.changes === 1) {
    return json({ ok: true, participation: "REGISTERED" }, 201, origin);
  }
  const existing = await env.VMS_DB.prepare(
    "SELECT status FROM programme_participation WHERE event_id=? AND visitor_id=?",
  ).bind(eventId, visitor.id).first();
  if (existing && existing.status !== "CANCELLED") {
    return json({ ok: true, duplicate: true, participation: existing.status }, 200, origin);
  }
  return json({ error: "event_registration_closed" }, 409, origin);
}

async function programmeParticipants(env, request, eventId, origin) {
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["COORDINATOR"])) return json({ error: "forbidden" }, 403, origin);
  const event = await env.VMS_DB.prepare(
    "SELECT id, title, starts_at, ends_at, status FROM programme_events WHERE id=?",
  ).bind(eventId).first();
  if (!event) return json({ error: "event_not_found" }, 404, origin);
  const participants = await env.VMS_DB.prepare(
    `SELECT p.id, p.visitor_id, p.status, p.created_at, p.updated_at, v.full_name
     FROM programme_participation p
     JOIN visitors v ON v.id=p.visitor_id
     WHERE p.event_id=?
     ORDER BY p.created_at, p.id
     LIMIT 500`,
  ).bind(eventId).all();
  return json({ ok: true, event, participants: participants.results }, 200, origin);
}

async function markProgrammeAttendance(env, request, eventId, participationId, origin) {
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["COORDINATOR"])) return json({ error: "forbidden" }, 403, origin);
  const updatedAt = nowIso();
  const result = await env.VMS_DB.batch([
    env.VMS_DB.prepare(
    `UPDATE programme_participation
     SET status='ATTENDED', updated_at=?
     WHERE id=? AND event_id=? AND status='REGISTERED'`,
    ).bind(updatedAt, participationId, eventId),
    auditAfterChangeStatement(
      env,
      "staff",
      staff.id,
      "programme.participant_attended",
      "programme_participation",
      participationId,
      updatedAt,
    ),
  ]);
  if (result[0]?.meta?.changes !== 1) {
    const existing = await env.VMS_DB.prepare(
      "SELECT status FROM programme_participation WHERE id=? AND event_id=?",
    ).bind(participationId, eventId).first();
    if (!existing) return json({ error: "participation_not_found" }, 404, origin);
    if (existing.status === "ATTENDED") return json({ ok: true, duplicate: true }, 200, origin);
    return json({ error: "participation_not_registered" }, 409, origin);
  }
  return json({ ok: true }, 200, origin);
}

async function submitVisitorRequest(env, request, body, origin) {
  const visitor = await getVisitorBySession(env, request);
  if (!visitor) return json({ error: "forbidden" }, 403, origin);

  const requestType = typeof body.requestType === "string" ? body.requestType : "";
  const subject = requestField(body.subject, 120);
  const details = requestField(body.details, 1000);
  const idempotencyKey = requestField(body.idempotencyKey, 100);
  if (
    !VISITOR_REQUEST_TYPES.has(requestType) ||
    !subject ||
    !details ||
    !/^[A-Za-z0-9._:-]{1,100}$/.test(idempotencyKey)
  ) {
    return json({ error: "invalid_request" }, 400, origin);
  }

  const findByIdempotencyKey = () => env.VMS_DB.prepare(
    `SELECT id, request_type, subject, details, status, created_at
     FROM visitor_requests
     WHERE visitor_id=? AND idempotency_key=?`,
  ).bind(visitor.id, idempotencyKey).first();
  const duplicateResponse = (existing) => {
    if (
      existing.request_type !== requestType ||
      existing.subject !== subject ||
      existing.details !== details
    ) {
      return json({ error: "idempotency_key_conflict" }, 409, origin);
    }
    return json({
      ok: true,
      duplicate: true,
      request: {
        id: existing.id,
        status: existing.status,
        createdAt: existing.created_at,
      },
    }, 200, origin);
  };
  const existing = await findByIdempotencyKey();
  if (existing) return duplicateResponse(existing);

  const id = crypto.randomUUID();
  const createdAt = nowIso();
  const eventId = crypto.randomUUID();
  const results = await env.VMS_DB.batch([
    env.VMS_DB.prepare(
      `INSERT INTO visitor_requests
        (id, visitor_id, request_type, subject, details, status, priority,
         created_at, updated_at, idempotency_key)
       VALUES (?, ?, ?, ?, ?, 'OPEN', 'NORMAL', ?, ?, ?)
       ON CONFLICT(visitor_id, idempotency_key) DO NOTHING`,
    ).bind(
      id,
      visitor.id,
      requestType,
      subject,
      details,
      createdAt,
      createdAt,
      idempotencyKey,
    ),
    env.VMS_DB.prepare(
      `INSERT INTO visitor_request_events
        (id, request_id, actor_type, actor_id, actor_role, action, created_at)
       SELECT ?, ?, 'visitor', ?, 'VISITOR', 'submitted', ?
       WHERE changes()=1`,
    ).bind(eventId, id, visitor.id, createdAt),
    auditAfterChangeStatement(
      env,
      "visitor",
      visitor.id,
      "request.submitted",
      "visitor_request",
      id,
      createdAt,
    ),
  ]);
  if (results[0]?.meta?.changes !== 1) {
    const concurrentDuplicate = await findByIdempotencyKey();
    if (!concurrentDuplicate) throw new Error("Request idempotency record was not found after conflict.");
    return duplicateResponse(concurrentDuplicate);
  }
  return json({ ok: true, request: { id, status: "OPEN", createdAt } }, 201, origin);
}

async function staffRequestList(env, request, origin) {
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["SECRETARY", "COORDINATOR"])) {
    return json({ error: "forbidden" }, 403, origin);
  }
  const url = new URL(request.url);
  const rawLimit = url.searchParams.get("limit");
  const rawOffset = url.searchParams.get("offset");
  const limit = rawLimit === null ? 50 : Number(rawLimit);
  const offset = rawOffset === null ? 0 : Number(rawOffset);
  const status = url.searchParams.get("status") || "";
  const search = text(url.searchParams.get("q"), 100);
  if (
    !Number.isSafeInteger(limit) ||
    limit < 1 ||
    limit > 100 ||
    !Number.isSafeInteger(offset) ||
    offset < 0 ||
    offset > 10_000 ||
    (status && !VISITOR_REQUEST_STATUSES.has(status))
  ) {
    return json({ error: "invalid_request" }, 400, origin);
  }

  const conditions = [];
  const values = [];
  if (status) {
    conditions.push("r.status=?");
    values.push(status);
  }
  if (search) {
    conditions.push("(r.subject LIKE ? OR v.full_name LIKE ?)");
    values.push(`%${search}%`, `%${search}%`);
  }
  const where = conditions.length ? `WHERE ${conditions.join(" AND ")}` : "";
  const count = await env.VMS_DB.prepare(
    `SELECT COUNT(*) AS count
     FROM visitor_requests r
     JOIN visitors v ON v.id=r.visitor_id
     ${where}`,
  ).bind(...values).first();
  const summary = await env.VMS_DB.prepare(
    `SELECT
       SUM(CASE WHEN status='OPEN' THEN 1 ELSE 0 END) AS open,
       SUM(CASE WHEN status IN ('OPEN','ASSIGNED','IN_PROGRESS') THEN 1 ELSE 0 END) AS follow_up,
       SUM(CASE WHEN priority='HIGH' AND status NOT IN ('RESOLVED','CLOSED') THEN 1 ELSE 0 END) AS high_priority
     FROM visitor_requests`,
  ).first();
  const result = await env.VMS_DB.prepare(
    `SELECT r.id, r.request_type, r.subject, r.status, r.priority, r.assigned_to,
            r.created_at, r.updated_at, v.full_name AS visitor_name,
            s.name AS assigned_to_name
     FROM visitor_requests r
     JOIN visitors v ON v.id=r.visitor_id
     LEFT JOIN staff s ON s.id=r.assigned_to
     ${where}
     ORDER BY CASE r.priority WHEN 'HIGH' THEN 0 ELSE 1 END,
              r.updated_at DESC, r.id
     LIMIT ? OFFSET ?`,
  ).bind(...values, limit, offset).all();
  const total = Number(count?.count || 0);
  const nextOffset = offset + result.results.length;
  return json({
    ok: true,
    requests: result.results,
    pagination: { limit, offset, total, hasMore: nextOffset < total, nextOffset },
    summary: {
      open: Number(summary?.open || 0),
      followUp: Number(summary?.follow_up || 0),
      highPriority: Number(summary?.high_priority || 0),
    },
  }, 200, origin);
}

async function staffRequestDetails(env, request, requestId, origin) {
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["SECRETARY", "COORDINATOR"])) {
    return json({ error: "forbidden" }, 403, origin);
  }
  const record = await env.VMS_DB.prepare(
    `SELECT r.id, r.visitor_id, r.request_type, r.subject, r.details, r.status,
            r.priority, r.assigned_to, r.created_at, r.updated_at, r.resolved_at,
            v.full_name AS visitor_name, v.phone AS visitor_phone,
            s.name AS assigned_to_name, s.username AS assigned_to_username
     FROM visitor_requests r
     JOIN visitors v ON v.id=r.visitor_id
     LEFT JOIN staff s ON s.id=r.assigned_to
     WHERE r.id=?`,
  ).bind(requestId).first();
  if (!record) return json({ error: "request_not_found" }, 404, origin);
  const events = await env.VMS_DB.prepare(
    `SELECT e.id, e.actor_type, e.actor_id, e.action, e.note, e.created_at,
            e.actor_role, COALESCE(s.name, v.full_name) AS actor_name,
            s.username AS actor_username
     FROM visitor_request_events e
     LEFT JOIN staff s ON e.actor_type='staff' AND s.id=e.actor_id
     LEFT JOIN visitors v ON e.actor_type='visitor' AND v.id=e.actor_id
     WHERE e.request_id=?
     ORDER BY e.created_at, e.rowid`,
  ).bind(requestId).all();
  return json({ ok: true, request: record, events: events.results }, 200, origin);
}

function requestMutationAudit(env, staff, action, requestId, createdAt, eventId, reason = null) {
  return env.VMS_DB.prepare(
    `INSERT INTO audit_logs
      (id, actor_type, actor_id, action, entity_type, entity_id, reason, created_at)
     SELECT ?, 'staff', ?, ?, 'visitor_request', ?, ?, ?
     WHERE EXISTS (SELECT 1 FROM visitor_request_events WHERE id=?)`,
  ).bind(crypto.randomUUID(), staff.id, action, requestId, reason, createdAt, eventId);
}

async function applyStaffRequestMutation(
  env,
  staff,
  requestId,
  action,
  eventAction,
  note,
  updateStatement,
  origin,
) {
  const existing = await env.VMS_DB.prepare(
    "SELECT id FROM visitor_requests WHERE id=?",
  ).bind(requestId).first();
  if (!existing) return json({ error: "request_not_found" }, 404, origin);

  const createdAt = nowIso();
  const eventId = crypto.randomUUID();
  const results = await env.VMS_DB.batch([
    updateStatement(createdAt),
    env.VMS_DB.prepare(
      `INSERT INTO visitor_request_events
        (id, request_id, actor_type, actor_id, actor_role, action, note, created_at)
       SELECT ?, ?, 'staff', ?, ?, ?, ?, ?
       WHERE changes()=1`,
    ).bind(eventId, requestId, staff.id, staff.role, eventAction, note, createdAt),
    requestMutationAudit(env, staff, action, requestId, createdAt, eventId, note),
  ]);
  if (results[0]?.meta?.changes !== 1) {
    return json({ error: "request_update_conflict" }, 409, origin);
  }
  return json({ ok: true, updatedAt: createdAt }, 200, origin);
}

async function updateStaffRequestStatus(env, request, requestId, body, origin) {
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["SECRETARY", "COORDINATOR"])) {
    return json({ error: "forbidden" }, 403, origin);
  }
  const status = typeof body.status === "string" ? body.status : "";
  if (!VISITOR_REQUEST_STATUSES.has(status)) {
    return json({ error: "invalid_request" }, 400, origin);
  }
  return applyStaffRequestMutation(
    env,
    staff,
    requestId,
    "request.status_changed",
    "status_changed",
    `Status changed to ${status}.`,
    (createdAt) => env.VMS_DB.prepare(
      `UPDATE visitor_requests
       SET status=?, updated_at=?,
           resolved_at=CASE WHEN ? IN ('RESOLVED','CLOSED') THEN ? ELSE NULL END
       WHERE id=? AND status<>?`,
    ).bind(status, createdAt, status, createdAt, requestId, status),
    origin,
  );
}

async function assignStaffRequest(env, request, requestId, body, origin) {
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["COORDINATOR"])) {
    return json({ error: "forbidden" }, 403, origin);
  }
  const assignedTo = body.assignedTo === null ? null : requestField(body.assignedTo, 80);
  if (body.assignedTo !== null && !assignedTo) {
    return json({ error: "invalid_request" }, 400, origin);
  }
  let assignee = null;
  if (assignedTo) {
    assignee = await env.VMS_DB.prepare(
      "SELECT id, name, username FROM staff WHERE id=? AND active=1",
    ).bind(assignedTo).first();
    if (!assignee) return json({ error: "staff_account_not_found" }, 404, origin);
  }
  const note = assignee
    ? `Assigned to ${assignee.name} (${assignee.username}).`
    : "Request unassigned.";
  return applyStaffRequestMutation(
    env,
    staff,
    requestId,
    "request.assigned",
    "assigned",
    note,
    (createdAt) => env.VMS_DB.prepare(
      `UPDATE visitor_requests
       SET assigned_to=?, updated_at=?
       WHERE id=? AND assigned_to IS NOT ?`,
    ).bind(assignedTo, createdAt, requestId, assignedTo),
    origin,
  );
}

async function addStaffRequestNote(env, request, requestId, body, origin, isResponse = false) {
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["SECRETARY", "COORDINATOR"])) {
    return json({ error: "forbidden" }, 403, origin);
  }
  const note = requestField(isResponse ? body.response : body.note, isResponse ? 2000 : 1000);
  if (!note) return json({ error: "invalid_request" }, 400, origin);
  return applyStaffRequestMutation(
    env,
    staff,
    requestId,
    isResponse ? "request.response_recorded" : "request.note_added",
    isResponse ? "response_recorded" : "note_added",
    note,
    (createdAt) => env.VMS_DB.prepare(
      "UPDATE visitor_requests SET updated_at=? WHERE id=?",
    ).bind(createdAt, requestId),
    origin,
  );
}

async function escalateStaffRequest(env, request, requestId, origin) {
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["COORDINATOR"])) {
    return json({ error: "forbidden" }, 403, origin);
  }
  return applyStaffRequestMutation(
    env,
    staff,
    requestId,
    "request.escalated",
    "escalated",
    "Request escalated to high priority.",
    (createdAt) => env.VMS_DB.prepare(
      `UPDATE visitor_requests SET priority='HIGH', updated_at=?
       WHERE id=? AND priority<>'HIGH'`,
    ).bind(createdAt, requestId),
    origin,
  );
}

async function staffAccounts(env, request, origin) {
  let staff;
  try {
    staff = await getStaff(env, request);
  } catch {
    return json({ error: "staff_directory_unavailable" }, 500, origin);
  }
  if (!requireRole(staff, ["COORDINATOR"])) return json({ error: "forbidden" }, 403, origin);

  const url = new URL(request.url);
  const rawLimit = url.searchParams.get("limit");
  const rawOffset = url.searchParams.get("offset");
  const limit = rawLimit === null ? 50 : Number(rawLimit);
  const offset = rawOffset === null ? 0 : Number(rawOffset);
  if (
    !Number.isSafeInteger(limit) ||
    limit < 1 ||
    limit > 100 ||
    !Number.isSafeInteger(offset) ||
    offset < 0 ||
    offset > 10_000
  ) {
    return json({ error: "invalid_pagination" }, 400, origin);
  }

  try {
    const result = await env.VMS_DB.prepare(
      `SELECT id,name,username,role,active,created_at,updated_at
       FROM staff
       ORDER BY created_at DESC, id ASC
       LIMIT ? OFFSET ?`,
    ).bind(limit + 1, offset).all();
    const hasMore = result.results.length > limit;
    const accounts = result.results.slice(0, limit).map((account) => ({
      id: account.id,
      name: account.name,
      username: account.username,
      role: account.role,
      active: Boolean(account.active),
      created_at: account.created_at,
      updated_at: account.updated_at,
    }));
    return json({
      ok: true,
      accounts,
      pagination: {
        limit,
        offset,
        hasMore,
        nextOffset: hasMore ? offset + accounts.length : null,
      },
    }, 200, origin);
  } catch {
    return json({ error: "staff_directory_unavailable" }, 500, origin);
  }
}

async function staffAccountActivity(env, request, origin) {
  let staff;
  try {
    staff = await getStaff(env, request);
  } catch {
    return json({ error: "staff_activity_unavailable" }, 500, origin);
  }
  if (!requireRole(staff, ["COORDINATOR"])) return json({ error: "forbidden" }, 403, origin);

  const url = new URL(request.url);
  const staffId = text(url.searchParams.get("staffId"), 100);
  const rawLimit = url.searchParams.get("limit");
  const rawOffset = url.searchParams.get("offset");
  const limit = rawLimit === null ? 20 : Number(rawLimit);
  const offset = rawOffset === null ? 0 : Number(rawOffset);
  if (
    !staffId ||
    !Number.isSafeInteger(limit) ||
    limit < 1 ||
    limit > 50 ||
    !Number.isSafeInteger(offset) ||
    offset < 0 ||
    offset > 10_000
  ) {
    return json({ error: "invalid_request" }, 400, origin);
  }

  try {
    const target = await env.VMS_DB.prepare("SELECT id FROM staff WHERE id=?")
      .bind(staffId).first();
    if (!target) return json({ error: "staff_account_not_found" }, 404, origin);
    const result = await env.VMS_DB.prepare(
      `SELECT a.action,a.created_at,
              s.id AS actor_id,s.name AS actor_name,s.username AS actor_username
       FROM audit_logs a
       LEFT JOIN staff s ON s.id=a.actor_id
       WHERE a.entity_type='staff' AND a.entity_id=?
         AND a.action IN ('staff.created','staff.enabled','staff.disabled')
       ORDER BY a.created_at DESC,a.id DESC
       LIMIT ? OFFSET ?`,
    ).bind(staffId, limit + 1, offset).all();
    const hasMore = result.results.length > limit;
    const events = result.results.slice(0, limit).map((event) => ({
      action: event.action,
      created_at: event.created_at,
      actor: event.actor_id
        ? {
          id: event.actor_id,
          name: event.actor_name,
          username: event.actor_username,
        }
        : null,
    }));
    return json({
      ok: true,
      events,
      pagination: {
        limit,
        offset,
        hasMore,
        nextOffset: hasMore ? offset + events.length : null,
      },
    }, 200, origin);
  } catch {
    return json({ error: "staff_activity_unavailable" }, 500, origin);
  }
}

async function staffSessionAction(env, request, body, action, origin) {
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["SECRETARY", "COORDINATOR"])) return json({ error: "forbidden" }, 403, origin);
  let session = await getCurrentSession(env);
  if (action === "open") {
    if (!requireRole(staff, ["COORDINATOR"])) return json({ error: "forbidden" }, 403, origin);
    if (!session || session.closed_at) {
      const id = crypto.randomUUID();
      await env.VMS_DB.prepare(
        `INSERT INTO checkin_sessions
          (id,state,capacity,full_message,paused_message,opened_at,opened_by)
         VALUES (?, 'OPEN', 100,
          'American Corner Mtaani is currently full.',
          'Check-in is temporarily paused.', ?, ?)`,
      ).bind(id, nowIso(), staff.id).run();
      session = await env.VMS_DB.prepare("SELECT * FROM checkin_sessions WHERE id=?").bind(id).first();
    } else {
      await env.VMS_DB.prepare(
        "UPDATE checkin_sessions SET state='OPEN', reopen_at=NULL, closed_at=NULL WHERE id=?",
      ).bind(session.id).run();
      session.state = "OPEN";
    }
  } else if (action === "pause") {
    if (!session) return json({ error: "session_not_open" }, 409, origin);
    const reopenAt = text(body.reopenAt, 40);
    await env.VMS_DB.prepare(
      "UPDATE checkin_sessions SET state='PAUSED', reopen_at=? WHERE id=?",
    ).bind(reopenAt || null, session.id).run();
  } else if (action === "close") {
    if (!session) return json({ error: "session_not_open" }, 409, origin);
    await env.VMS_DB.prepare(
      "UPDATE checkin_sessions SET state='CLOSED', closed_at=? WHERE id=?",
    ).bind(nowIso(), session.id).run();
    await env.VMS_DB.prepare(
      "UPDATE qr_tokens SET revoked_at=? WHERE session_id=? AND revoked_at IS NULL",
    ).bind(nowIso(), session.id).run();
  }
  await audit(env, "staff", staff.id, `session.${action}`, "checkin_session", session.id, text(body.reason, 300));
  return json({ ok: true }, 200, origin);
}

async function rotateQr(env, request, origin) {
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["SECRETARY", "COORDINATOR"])) return json({ error: "forbidden" }, 403, origin);
  const body = await readJson(request) || {};
  const session = await getCurrentSession(env);
  if (!session || session.state !== "OPEN" || session.closed_at) return json({ error: "session_not_open" }, 409, origin);
  const lifetimeMinutes = Math.min(60, Math.max(5, Number(body.minutes || 15)));
  const token = base64url(randomBytes(32));
  await env.VMS_DB.batch([
    env.VMS_DB.prepare(
      "UPDATE qr_tokens SET revoked_at=? WHERE session_id=? AND revoked_at IS NULL",
    ).bind(nowIso(), session.id),
    env.VMS_DB.prepare(
      "INSERT INTO qr_tokens (token_hash, session_id, expires_at, token_kind) VALUES (?, ?, ?, 'qr')",
    ).bind(base64url(await sha256(token)), session.id, addMinutes(lifetimeMinutes)),
  ]);
  await audit(env, "staff", staff.id, "qr.generated", "checkin_session", session.id);
  return json({ ok: true, token, expiresAt: addMinutes(lifetimeMinutes) }, 200, origin);
}

async function staffCheckinLink(env, request, body, origin) {
  const staff = await getStaff(env, request);
  if (!staff) return json({ error: "unauthorized" }, 401, origin);
  if (!requireRole(staff, ["SECRETARY", "COORDINATOR"])) {
    return json({ error: "forbidden" }, 403, origin);
  }
  const session = await getCurrentSession(env);
  if (!session || session.closed_at || session.state !== "OPEN") {
    return json({ error: "session_not_open" }, 409, origin);
  }
  if (!env.CHECKOUT_RATE_LIMITER || typeof env.CHECKOUT_RATE_LIMITER.limit !== "function") {
    return json({ error: "rate_limiter_unavailable" }, 503, origin);
  }
  try {
    const result = await env.CHECKOUT_RATE_LIMITER.limit({ key: `checkin-link:${staff.id}` });
    if (!result || result.success === false) {
      return json({ error: "try_again_later" }, 429, origin);
    }
  } catch {
    return json({ error: "rate_limiter_unavailable" }, 503, origin);
  }
  const now = nowIso();
  const lifetimeMinutes = Math.min(720, Math.max(5, Number(body.minutes || 60)));
  const replaceRequested = !!(body && (body.replace === true || (body.revoke === true && body.minutes != null)));

  // Explicit, deliberate revocation requested by staff without replacement.
  if (body && body.revoke === true && !replaceRequested) {
    try {
      await env.VMS_DB.prepare(
        "UPDATE qr_tokens SET revoked_at=? WHERE session_id=? AND token_kind='onsite' AND revoked_at IS NULL",
      ).bind(now, session.id).run();
    } catch {
      return json({ error: "checkin_link_failed" }, 500, origin);
    }
    await audit(env, "staff", staff.id, "checkin_link.revoked", "checkin_session", session.id);
    return json({ ok: true, revoked: true }, 200, origin);
  }

  // Revoke expired on-site tokens first. Expired tokens are never returned, and
  // removing them cannot invalidate a usable link.
  await env.VMS_DB.prepare(
    "UPDATE qr_tokens SET revoked_at=? WHERE session_id=? AND token_kind='onsite' AND revoked_at IS NULL AND expires_at<=?",
  ).bind(now, session.id, now).run().catch(() => {});

  // Atomic replacement: revoke the previous active on-site token only inside the
  // same transaction as the new insert. If generation fails, the previous token
  // remains usable instead of leaving reception without a link.
  // Concurrency safety: the revoke targets the EXACT active link version that
  // this request intends to replace (by token hash). A stale request whose
  // version was already revoked by another request revokes zero rows and
  // receives a conflict instead of silently invalidating the newer link.
  if (replaceRequested) {
    const expectedVersion =
      body && typeof body.version === "string" && body.version.trim()
        ? body.version.trim()
        : null;

    // A replacement must target an explicit, valid active link version.
    // Without one we cannot safely revoke anything.
    if (!expectedVersion) {
      const winner = await env.VMS_DB.prepare(
        "SELECT expires_at, token_hash FROM qr_tokens WHERE session_id=? AND token_kind='onsite' AND revoked_at IS NULL AND expires_at>? LIMIT 1",
      )
        .bind(session.id, now)
        .first()
        .catch(() => null);
      return json(
        {
          error: "checkin_link_conflict",
          expiresAt: winner ? winner.expires_at : null,
          version: winner ? winner.token_hash : null,
        },
        409,
        origin,
      );
    }

    const token = base64url(randomBytes(32));
    const tokenHash = base64url(await sha256(token));
    const expiresAt = addMinutes(lifetimeMinutes);

    try {
      const results = await env.VMS_DB.batch([
        env.VMS_DB.prepare(
          "UPDATE qr_tokens SET revoked_at=? WHERE session_id=? AND token_kind='onsite' AND token_hash=? AND revoked_at IS NULL",
        ).bind(now, session.id, expectedVersion),
        env.VMS_DB.prepare(
          "INSERT INTO qr_tokens (token_hash, session_id, expires_at, token_kind) " +
            "SELECT ?, ?, ?, 'onsite' WHERE changes() = 1 " +
            "UNION ALL " +
            "SELECT NULL, ?, ?, 'onsite' WHERE changes() = 0",
        ).bind(tokenHash, session.id, expiresAt, session.id, expiresAt),
      ]);
      const revokedCount = Number(results?.[0]?.meta?.changes || 0);
      const insertedCount = Number(results?.[1]?.meta?.changes || 0);
      if (revokedCount !== 1 || insertedCount !== 1) {
        const winner = await env.VMS_DB.prepare(
          "SELECT expires_at, token_hash FROM qr_tokens WHERE session_id=? AND token_kind='onsite' AND revoked_at IS NULL AND expires_at>? LIMIT 1",
        )
          .bind(session.id, now)
          .first()
          .catch(() => null);
        return json(
          {
            error: "checkin_link_conflict",
            expiresAt: winner ? winner.expires_at : null,
            version: winner ? winner.token_hash : null,
          },
          409,
          origin,
        );
      }
    } catch (error) {
      const message = String(error || "");
      if (/UNIQUE|constraint/i.test(message)) {
        const winner = await env.VMS_DB.prepare(
          "SELECT expires_at, token_hash FROM qr_tokens WHERE session_id=? AND token_kind='onsite' AND revoked_at IS NULL AND expires_at>? LIMIT 1",
        )
          .bind(session.id, now)
          .first()
          .catch(() => null);
        return json(
          {
            error: "checkin_link_conflict",
            expiresAt: winner ? winner.expires_at : null,
            version: winner ? winner.token_hash : null,
          },
          409,
          origin,
        );
      }
      return json({ error: "checkin_link_failed" }, 500, origin);
    }
    await audit(env, "staff", staff.id, "checkin_link.replaced", "checkin_session", session.id);
    const url = new URL("/visitor.html", request.url);
    url.searchParams.set("checkin", token);
    return json({ ok: true, generated: true, url: url.href, expiresAt, version: tokenHash }, 200, origin);
  }

  // If an active, unexpired, non-revoked on-site token already exists, do not
  // revoke it and do not issue a duplicate. The server cannot reconstruct the
  // original raw token, so only metadata is returned.
  const existing = await env.VMS_DB.prepare(
    "SELECT expires_at, token_hash FROM qr_tokens WHERE session_id=? AND token_kind='onsite' AND revoked_at IS NULL AND expires_at>? LIMIT 1",
  ).bind(session.id, now).first().catch(() => null);
  if (existing) {
    return json(
      { ok: true, existing: true, expiresAt: existing.expires_at, version: existing.token_hash },
      200,
      origin,
    );
  }

  // Generate a new token and attempt to insert it. The partial unique index
  // guards against a concurrent insert. On conflict, do NOT revoke the winning
  // token; report a safe conflict instead.
  const token = base64url(randomBytes(32));
  const tokenHash = base64url(await sha256(token));
  const expiresAt = addMinutes(lifetimeMinutes);
  try {
    await env.VMS_DB.prepare(
      "INSERT INTO qr_tokens (token_hash, session_id, expires_at, token_kind) VALUES (?, ?, ?, 'onsite')",
    ).bind(tokenHash, session.id, expiresAt).run();
  } catch (error) {
    const message = String(error || "");
    if (!/UNIQUE|constraint/i.test(message)) {
      return json({ error: "checkin_link_failed" }, 500, origin);
    }
    // Losing race: re-query the winning active token without revoking it.
    const winner = await env.VMS_DB.prepare(
      "SELECT expires_at FROM qr_tokens WHERE session_id=? AND token_kind='onsite' AND revoked_at IS NULL AND expires_at>? LIMIT 1",
    ).bind(session.id, now).first().catch(() => null);
    return json(
      { error: "checkin_link_conflict", expiresAt: winner ? winner.expires_at : null },
      409,
      origin,
    );
  }
  await audit(env, "staff", staff.id, "checkin_link.generated", "checkin_session", session.id);
  const url = new URL("/visitor.html", request.url);
  url.searchParams.set("checkin", token);
  return json({ ok: true, generated: true, url: url.href, expiresAt, version: tokenHash }, 200, origin);
}

async function updateSettings(env, request, body, origin) {
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["COORDINATOR"])) return json({ error: "forbidden" }, 403, origin);
  const capacity = Number(body.capacity);
  const fullMessage = text(body.fullMessage, 300);
  const pausedMessage = text(body.pausedMessage, 300);
  if (!Number.isInteger(capacity) || capacity < 1 || capacity > 10000) {
    return json({ error: "invalid_capacity" }, 400, origin);
  }
  const session = await getCurrentSession(env);
  if (!session) return json({ error: "session_not_open" }, 409, origin);
  await env.VMS_DB.prepare(
    "UPDATE checkin_sessions SET capacity=?, full_message=?, paused_message=? WHERE id=?",
  ).bind(capacity, fullMessage || session.full_message, pausedMessage || session.paused_message, session.id).run();
  await audit(env, "staff", staff.id, "settings.updated", "checkin_session", session.id);
  return json({ ok: true }, 200, origin);
}

async function pinRecoveryUnavailable(env, request, origin) {
  const staff = await getStaff(env, request);
  if (!staff) return json({ error: "forbidden" }, 403, origin);
  await audit(env, "staff", staff.id, "pin_recovery.requested_unavailable");
  return json({
    error: "pin_recovery_unavailable",
    message: "PIN recovery is awaiting management approval. Assist the visitor at reception; do not reset or bypass authentication.",
  }, 503, origin);
}

function isLoopbackHost(hostname) {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";
}

async function ensureDemoSession(env, coordinatorId) {
  const sessions = await env.VMS_DB.prepare(
    "SELECT id,state,closed_at FROM checkin_sessions",
  ).all();
  if (
    sessions.results.length === 1 &&
    sessions.results[0].id === DEMO_SESSION_ID &&
    sessions.results[0].state === "OPEN" &&
    !sessions.results[0].closed_at
  ) {
    return sessions.results[0];
  }
  if (sessions.results.length > 0) return null;

  await env.VMS_DB.prepare(
    `INSERT INTO checkin_sessions
      (id,state,capacity,full_message,paused_message,reopen_at,opened_at,closed_at,opened_by)
     VALUES (?, 'OPEN', ?, 'Demo space is at capacity.',
       'Demo check-in is temporarily paused.', NULL, ?, NULL, ?)`,
  ).bind(
    DEMO_SESSION_ID,
    DEMO_SESSION_CAPACITY,
    nowIso(),
    coordinatorId,
  ).run();
  return {
    id: DEMO_SESSION_ID,
    state: "OPEN",
    closed_at: null,
  };
}

async function bootstrapDemo(env, body, origin) {
  const password = text(body.password, 200);
  if (password.length < 32) {
    return json({ error: "invalid_demo_credentials" }, 400, origin);
  }

  const sessions = await env.VMS_DB.prepare(
    "SELECT id,state,closed_at FROM checkin_sessions",
  ).all();
  const existingSession =
    sessions.results.length === 1 &&
    sessions.results[0].id === DEMO_SESSION_ID &&
    sessions.results[0].state === "OPEN" &&
    !sessions.results[0].closed_at
      ? sessions.results[0]
      : null;
  if (sessions.results.length > 0 && !existingSession) {
    return json({ error: "demo_session_not_empty" }, 409, origin);
  }

  const existing = await env.VMS_DB.prepare(
    "SELECT * FROM staff WHERE username=?",
  ).bind("demo-coordinator").first();
  const validCoordinator = async (account) => Boolean(
    account &&
    account.id === DEMO_COORDINATOR_ID &&
    account.name === "DEMO COORDINATOR" &&
    account.role === "COORDINATOR" &&
    account.active === 1 &&
    await verifySecret(password, {
      salt: account.password_salt,
      hash: account.password_hash,
      iterations: account.password_iterations,
    })
  );
  if (existing && !await validCoordinator(existing)) {
    return json({ error: "demo_coordinator_conflict" }, 409, origin);
  }
  if (existing && existingSession) {
    return json({
      ok: true,
      account: { username: "demo-coordinator", role: "COORDINATOR" },
      session: { id: existingSession.id, state: existingSession.state },
    }, 200, origin);
  }

  const statements = [];
  if (!existing) {
    const record = await hashSecret(password, STAFF_ITERATIONS);
    statements.push(env.VMS_DB.prepare(
      `INSERT INTO staff
        (id,name,username,password_salt,password_hash,password_iterations,role,active,created_at,updated_at)
       VALUES (?, 'DEMO COORDINATOR', 'demo-coordinator', ?, ?, ?, 'COORDINATOR', 1, ?, ?)`,
    ).bind(
      DEMO_COORDINATOR_ID,
      record.salt,
      record.hash,
      record.iterations,
      nowIso(),
      nowIso(),
    ));
    statements.push(auditStatement(
      env,
      "demo",
      null,
      "demo.coordinator_bootstrapped",
      "staff",
      DEMO_COORDINATOR_ID,
    ));
  }
  if (!existingSession) {
    statements.push(env.VMS_DB.prepare(
      `INSERT INTO checkin_sessions
        (id,state,capacity,full_message,paused_message,reopen_at,opened_at,closed_at,opened_by)
       VALUES (?, 'OPEN', ?, 'Demo space is at capacity.',
         'Demo check-in is temporarily paused.', NULL, ?, NULL, ?)`,
    ).bind(
      DEMO_SESSION_ID,
      DEMO_SESSION_CAPACITY,
      nowIso(),
      DEMO_COORDINATOR_ID,
    ));
  }

  try {
    await env.VMS_DB.batch(statements);
  } catch (error) {
    if (!String(error).toUpperCase().includes("UNIQUE")) throw error;
    const [currentAccount, currentSessions] = await Promise.all([
      env.VMS_DB.prepare(
        "SELECT * FROM staff WHERE username=?",
      ).bind("demo-coordinator").first(),
      env.VMS_DB.prepare(
        "SELECT id,state,closed_at FROM checkin_sessions",
      ).all(),
    ]);
    const currentSession = currentSessions.results.length === 1
      ? currentSessions.results[0]
      : null;
    if (
      await validCoordinator(currentAccount) &&
      currentSession?.id === DEMO_SESSION_ID &&
      currentSession.state === "OPEN" &&
      !currentSession.closed_at
    ) {
      return json({
        ok: true,
        account: { username: "demo-coordinator", role: "COORDINATOR" },
        session: { id: currentSession.id, state: currentSession.state },
      }, 200, origin);
    }
    return json({ error: "demo_setup_conflict" }, 409, origin);
  }

  return json({
    ok: true,
    account: { username: "demo-coordinator", role: "COORDINATOR" },
    session: { id: DEMO_SESSION_ID, state: "OPEN" },
  }, 200, origin);
}

async function requireDemoCoordinator(env, request, origin) {
  const staff = await getStaff(env, request);
  if (
    !requireRole(staff, ["COORDINATOR"]) ||
    staff.id !== DEMO_COORDINATOR_ID
  ) {
    return {
      response: json({ error: "forbidden" }, 403, origin),
      staff: null,
    };
  }
  return { response: null, staff };
}

function demoVisitRows(now) {
  const timestamp = (offsetMinutes) =>
    new Date(now.getTime() + offsetMinutes * 60_000).toISOString();
  const visitorIds = Object.fromEntries(
    DEMO_VISITORS.map((visitor) => [visitor.id, visitor.id]),
  );
  return [
    {
      id: "00000000-0000-4000-8000-000000000201",
      visitorId: visitorIds["00000000-0000-4000-8000-000000000101"],
      checkInAt: timestamp(-180),
      checkOutAt: timestamp(-150),
      status: "CHECKED_OUT",
    },
    {
      id: "00000000-0000-4000-8000-000000000202",
      visitorId: visitorIds["00000000-0000-4000-8000-000000000101"],
      checkInAt: timestamp(-60),
      checkOutAt: null,
      status: "INSIDE",
    },
    {
      id: "00000000-0000-4000-8000-000000000203",
      visitorId: visitorIds["00000000-0000-4000-8000-000000000102"],
      checkInAt: timestamp(-20),
      checkOutAt: null,
      status: "INSIDE",
    },
    {
      id: "00000000-0000-4000-8000-000000000204",
      visitorId: visitorIds["00000000-0000-4000-8000-000000000103"],
      checkInAt: timestamp(-120),
      checkOutAt: timestamp(-90),
      status: "CHECKED_OUT",
    },
  ];
}

async function seedDemoVisitors(env, request, body, origin) {
  const authorization = await requireDemoCoordinator(env, request, origin);
  if (authorization.response) return authorization.response;
  const pins = body.pins;
  if (
    !pins ||
    typeof pins !== "object" ||
    Array.isArray(pins) ||
    Object.keys(pins).length !== DEMO_VISITORS.length ||
    DEMO_VISITORS.some((visitor) => !/^\d{6,12}$/.test(pins[visitor.id] || ""))
  ) {
    return json({ error: "invalid_demo_pins" }, 400, origin);
  }

  const session = await env.VMS_DB.prepare(
    "SELECT id,state,closed_at FROM checkin_sessions WHERE id=?",
  ).bind(DEMO_SESSION_ID).first();
  if (!session || session.state !== "OPEN" || session.closed_at) {
    return json({ error: "demo_session_not_open" }, 409, origin);
  }

  const insertions = [];
  for (const visitor of DEMO_VISITORS) {
    const existing = await env.VMS_DB.prepare(
      "SELECT * FROM visitors WHERE id=?",
    ).bind(visitor.id).first();
    const phoneOwner = await env.VMS_DB.prepare(
      "SELECT id FROM visitors WHERE phone=?",
    ).bind(visitor.phone).first();
    if (
      (phoneOwner && phoneOwner.id !== visitor.id) ||
      (existing && (
        existing.full_name !== visitor.fullName ||
        existing.phone !== visitor.phone ||
        existing.email !== visitor.email ||
        existing.age_group !== visitor.ageGroup ||
        existing.visit_purpose !== visitor.purpose
      ))
    ) {
      return json({ error: "demo_visitor_conflict" }, 409, origin);
    }

    const existingPin = await env.VMS_DB.prepare(
      "SELECT * FROM visitor_pins WHERE visitor_id=?",
    ).bind(visitor.id).first();
    if (
      existingPin &&
      !await verifyVisitorPinSecret(pins[visitor.id], {
        salt: existingPin.salt,
        hash: existingPin.pin_hash,
        iterations: existingPin.iterations,
      })
    ) {
      return json({ error: "demo_pin_conflict" }, 409, origin);
    }
    if (!existing) {
      const now = nowIso();
      insertions.push(env.VMS_DB.prepare(
        `INSERT INTO visitors
          (id,full_name,phone,email,age_group,visit_purpose,media_release,
           phone_verified_at,phone_verified_by,auth_setup_required,created_at,updated_at)
         VALUES (?,?,?,?,?,?,0,?,?,0,?,?)`,
      ).bind(
        visitor.id,
        visitor.fullName,
        visitor.phone,
        visitor.email,
        visitor.ageGroup,
        visitor.purpose,
        now,
        DEMO_COORDINATOR_ID,
        now,
        now,
      ));
    } else if (!existing.phone_verified_at || existing.auth_setup_required) {
      insertions.push(env.VMS_DB.prepare(
        `UPDATE visitors
         SET phone_verified_at=COALESCE(phone_verified_at,?),
             phone_verified_by=COALESCE(phone_verified_by,?),
             auth_setup_required=0,updated_at=?
         WHERE id=? AND (phone_verified_at IS NULL OR auth_setup_required=1)`,
      ).bind(nowIso(), DEMO_COORDINATOR_ID, nowIso(), visitor.id));
    }
    if (!existingPin) {
      const record = await hashVisitorPinSecret(pins[visitor.id]);
      insertions.push(env.VMS_DB.prepare(
        `INSERT INTO visitor_pins
          (visitor_id,salt,pin_hash,iterations,failed_attempts,updated_at)
         VALUES (?,?,?, ?,0,?)`,
      ).bind(
        visitor.id,
        record.salt,
        record.hash,
        record.iterations,
        nowIso(),
      ));
    }
  }

  const visits = demoVisitRows(new Date());
  for (const visit of visits) {
    const existing = await env.VMS_DB.prepare(
      "SELECT * FROM visits WHERE id=?",
    ).bind(visit.id).first();
    if (existing && (
      existing.visitor_id !== visit.visitorId ||
      existing.status !== visit.status ||
      existing.session_id !== DEMO_SESSION_ID
    )) {
      return json({ error: "demo_visit_conflict" }, 409, origin);
    }
    if (!existing) {
      insertions.push(env.VMS_DB.prepare(
        `INSERT INTO visits
          (id,visitor_id,check_in_at,check_out_at,status,source,session_id,idempotency_key,created_by)
         VALUES (?,?,?,?,?,'VISITOR',?,NULL,NULL)`,
      ).bind(
        visit.id,
        visit.visitorId,
        visit.checkInAt,
        visit.checkOutAt,
        visit.status,
        DEMO_SESSION_ID,
      ));
    }
  }

  if (insertions.length) await env.VMS_DB.batch(insertions);
  await audit(
    env,
    "demo",
    authorization.staff.id,
    "demo.visitors_seeded",
    "checkin_session",
    DEMO_SESSION_ID,
  );
  return json({
    ok: true,
    visitors: DEMO_VISITORS.length,
    visits: visits.length,
    inside: visits.filter((visit) => visit.status === "INSIDE").length,
  }, 200, origin);
}

async function resetDemo(env, request, body, origin) {
  const authorization = await requireDemoCoordinator(env, request, origin);
  if (authorization.response) return authorization.response;
  if (body.confirmation !== DEMO_RESET_CONFIRMATION) {
    return json({ error: "confirmation_required" }, 400, origin);
  }
  const password = text(body.password, 200);
  const credential = await env.VMS_DB.prepare(
    "SELECT password_salt,password_hash,password_iterations FROM staff WHERE id=? AND active=1",
  ).bind(authorization.staff.id).first();
  if (
    password.length < 32 ||
    !credential ||
    !await verifySecret(password, {
      salt: credential.password_salt,
      hash: credential.password_hash,
      iterations: credential.password_iterations,
    })
  ) {
    return json({ error: "forbidden" }, 403, origin);
  }

  const record = await hashSecret(password, STAFF_ITERATIONS);
  const now = nowIso();
  await env.VMS_DB.batch([
    env.VMS_DB.prepare("DELETE FROM staff_sessions"),
    env.VMS_DB.prepare("DELETE FROM staff_login_throttles"),
    env.VMS_DB.prepare("DELETE FROM passkey_auth_throttles"),
    env.VMS_DB.prepare("DELETE FROM kiosk_pairing_codes"),
    env.VMS_DB.prepare("DELETE FROM kiosk_sessions"),
    env.VMS_DB.prepare("DELETE FROM kiosk_devices"),
    env.VMS_DB.prepare("DELETE FROM qr_tokens"),
    env.VMS_DB.prepare("DELETE FROM webauthn_challenges"),
    env.VMS_DB.prepare("DELETE FROM visitor_sessions"),
    env.VMS_DB.prepare("DELETE FROM visitor_credentials"),
    env.VMS_DB.prepare("DELETE FROM visitor_pins"),
    env.VMS_DB.prepare("DELETE FROM visits"),
    env.VMS_DB.prepare("DELETE FROM visitors"),
    env.VMS_DB.prepare("DELETE FROM checkin_sessions"),
    env.VMS_DB.prepare("DELETE FROM staff"),
    env.VMS_DB.prepare("DELETE FROM audit_logs"),
    env.VMS_DB.prepare(
      `INSERT INTO staff
        (id,name,username,password_salt,password_hash,password_iterations,role,active,created_at,updated_at)
       VALUES (?, 'DEMO COORDINATOR', 'demo-coordinator', ?, ?, ?, 'COORDINATOR', 1, ?, ?)`,
    ).bind(
      DEMO_COORDINATOR_ID,
      record.salt,
      record.hash,
      record.iterations,
      now,
      now,
    ),
    env.VMS_DB.prepare(
      `INSERT INTO checkin_sessions
        (id,state,capacity,full_message,paused_message,reopen_at,opened_at,closed_at,opened_by)
       VALUES (?, 'OPEN', ?, 'Demo space is at capacity.',
         'Demo check-in is temporarily paused.', NULL, ?, NULL, ?)`,
    ).bind(
      DEMO_SESSION_ID,
      DEMO_SESSION_CAPACITY,
      now,
      DEMO_COORDINATOR_ID,
    ),
    auditStatement(
      env,
      "demo",
      null,
      "demo.reset",
      "checkin_session",
      DEMO_SESSION_ID,
    ),
  ]);
  return json({
    ok: true,
    account: { username: "demo-coordinator", role: "COORDINATOR" },
    session: { id: DEMO_SESSION_ID, state: "OPEN" },
  }, 200, origin);
}

async function rotateDemoCredentials(env, request, body, origin) {
  const authorization = await requireDemoCoordinator(env, request, origin);
  if (authorization.response) return authorization.response;

  const currentPassword = text(body.currentPassword, 200);
  const newPassword = text(body.newPassword, 200);
  const currentPins = body.currentPins;
  const newPins = body.newPins;
  const validPins = (pins) =>
    pins &&
    typeof pins === "object" &&
    !Array.isArray(pins) &&
    Object.keys(pins).length === DEMO_VISITORS.length &&
    DEMO_VISITORS.every((visitor) => /^\d{6}$/.test(pins[visitor.id] || ""));
  if (
    currentPassword.length < 32 ||
    newPassword.length < 32 ||
    currentPassword === newPassword ||
    !validPins(currentPins) ||
    !validPins(newPins)
  ) {
    return json({ error: "invalid_credentials" }, 400, origin);
  }

  const coordinator = await env.VMS_DB.prepare(
    `SELECT password_salt,password_hash,password_iterations
     FROM staff WHERE id=? AND role='COORDINATOR' AND active=1`,
  ).bind(authorization.staff.id).first();
  if (
    !coordinator ||
    !await verifySecret(currentPassword, {
      salt: coordinator.password_salt,
      hash: coordinator.password_hash,
      iterations: coordinator.password_iterations,
    })
  ) {
    return json({ error: "forbidden" }, 403, origin);
  }

  const pinRecords = [];
  for (const visitor of DEMO_VISITORS) {
    const record = await env.VMS_DB.prepare(
      `SELECT p.salt,p.pin_hash,p.iterations
       FROM visitor_pins p JOIN visitors v ON v.id=p.visitor_id
       WHERE p.visitor_id=?`,
    ).bind(visitor.id).first();
    if (
      !record ||
      !await verifyVisitorPinSecret(currentPins[visitor.id], {
        salt: record.salt,
        hash: record.pin_hash,
        iterations: record.iterations,
      })
    ) {
      return json({ error: "forbidden" }, 403, origin);
    }
    pinRecords.push({ visitorId: visitor.id, ...record });
  }

  const passwordRecord = await hashSecret(newPassword, STAFF_ITERATIONS);
  const pinHashRecords = await Promise.all(DEMO_VISITORS.map(async (visitor) => ({
    visitorId: visitor.id,
    ...await hashVisitorPinSecret(newPins[visitor.id]),
  })));
  const now = nowIso();
  const successfulUpdates = [
    "EXISTS (SELECT 1 FROM staff WHERE id=? AND password_salt=? AND password_hash=?)",
    ...pinHashRecords.map(() =>
      "EXISTS (SELECT 1 FROM visitor_pins WHERE visitor_id=? AND salt=? AND pin_hash=?)"
    ),
  ].join(" AND ");
  const updateGuardValues = [
    authorization.staff.id,
    passwordRecord.salt,
    passwordRecord.hash,
    ...pinHashRecords.flatMap((record) => [
      record.visitorId,
      record.salt,
      record.hash,
    ]),
  ];

  const statements = [
    env.VMS_DB.prepare(
      `UPDATE staff
       SET password_salt=?,password_hash=?,password_iterations=?,
           failed_attempts=0,locked_until=NULL,updated_at=?
       WHERE id=? AND role='COORDINATOR' AND active=1
         AND password_salt=? AND password_hash=?`,
    ).bind(
      passwordRecord.salt,
      passwordRecord.hash,
      passwordRecord.iterations,
      now,
      authorization.staff.id,
      coordinator.password_salt,
      coordinator.password_hash,
    ),
    ...pinRecords.map((record, index) => {
      const next = pinHashRecords[index];
      return env.VMS_DB.prepare(
        `UPDATE visitor_pins
         SET salt=?,pin_hash=?,iterations=?,failed_attempts=0,locked_until=NULL,updated_at=?
         WHERE visitor_id=? AND salt=? AND pin_hash=?`,
      ).bind(
        next.salt,
        next.hash,
        next.iterations,
        now,
        record.visitorId,
        record.salt,
        record.pin_hash,
      );
    }),
    env.VMS_DB.prepare(
      `INSERT INTO audit_logs
        (id,actor_type,actor_id,action,entity_type,entity_id,created_at)
       SELECT ?,'demo',?,'demo.credentials_rotated','staff',?,?
       WHERE ${successfulUpdates}`,
    ).bind(
      crypto.randomUUID(),
      authorization.staff.id,
      authorization.staff.id,
      now,
      ...updateGuardValues,
    ),
    env.VMS_DB.prepare(
      `INSERT INTO audit_logs(id,actor_type,action,created_at)
       SELECT NULL,NULL,NULL,NULL WHERE NOT (${successfulUpdates})`,
    ).bind(...updateGuardValues),
  ];
  await env.VMS_DB.batch(statements);
  return json({ ok: true }, 200, origin);
}

async function webauthnRegisterOptions(env, request, origin) {
  const visitor = await getVisitorBySession(env, request);
  if (!visitor) return json({ error: "visitor_not_found" }, 404, origin);
  const context = webAuthnContext(env, origin);
  if (!context) return json({ error: "webauthn_unavailable" }, 503, origin);
  const rpName = text(env.WEBAUTHN_RP_NAME, 100) || "American Corner Mtaani";
  const options = await generateRegistrationOptions({
    rpName,
    rpID: context.rpID,
    userName: visitor.phone,
    userDisplayName: visitor.full_name,
    userID: textEncoder.encode(visitor.id),
    attestationType: "none",
    authenticatorSelection: {
      residentKey: "required",
      userVerification: "preferred",
    },
  });
  const challengeId = crypto.randomUUID();
  await env.VMS_DB.prepare(
    "INSERT INTO webauthn_challenges (id, challenge, visitor_id, purpose, expires_at) VALUES (?, ?, ?, 'registration', ?)",
  ).bind(challengeId, options.challenge, visitor.id, addMinutes(5)).run();
  return json({ ok: true, options, challengeId }, 200, origin);
}

async function webauthnRegisterVerify(env, request, origin, kioskId = null) {
  const visitor = await getVisitorBySession(env, request);
  if (!visitor) return json({ error: "visitor_not_found" }, 404, origin);
  const token = request.headers.get("Authorization").slice("Bearer ".length);
  const tokenHash = base64url(await sha256(token));
  const context = webAuthnContext(env, origin);
  if (!context) return json({ error: "webauthn_unavailable" }, 503, origin);
  const body = await readJson(request);
  if (!body?.challengeId || !body?.response) return json({ error: "invalid_request" }, 400, origin);
  const challenge = await env.VMS_DB.prepare(
    `SELECT * FROM webauthn_challenges
     WHERE id=? AND visitor_id=? AND purpose='registration'
       AND consumed_at IS NULL AND expires_at>?`,
  ).bind(text(body.challengeId), visitor.id, nowIso()).first();
  if (!challenge) return json({ error: "challenge_expired" }, 400, origin);
  const consumed = await env.VMS_DB.prepare(
    "UPDATE webauthn_challenges SET consumed_at=? WHERE id=? AND consumed_at IS NULL",
  ).bind(nowIso(), challenge.id).run();
  if (!consumed.meta?.changes) return json({ error: "challenge_expired" }, 400, origin);

  let verification;
  try {
    verification = await verifyRegistrationResponse({
      response: body.response,
      expectedChallenge: challenge.challenge,
      expectedOrigin: context.expectedOrigins,
      expectedRPID: context.rpID,
      requireUserVerification: true,
    });
  } catch {
    return json({ error: "webauthn_verification_failed" }, 400, origin);
  }
  if (!verification.verified) return json({ error: "webauthn_verification_failed" }, 400, origin);

  const credential = verification.registrationInfo.credential;
  const credentialId = credential.id;
  const publicKey = base64url(credential.publicKey);
  const legacyCredentialId = base64url(textEncoder.encode(credentialId));
  const kioskToken = kioskId ? readCookie(request, KIOSK_COOKIE_NAME) : "";
  const kioskTokenHash = kioskToken ? base64url(await sha256(kioskToken)) : "";
  const kioskIdleCutoff = new Date(Date.now() - VISITOR_IDLE_MS).toISOString();
  const now = nowIso();
  const [inserted] = await env.VMS_DB.batch([
    env.VMS_DB.prepare(
      `INSERT INTO visitor_credentials
        (id, visitor_id, public_key, counter, transports, device_type, backed_up, created_at)
       SELECT ?, ?, ?, ?, ?, 'passkey', ?, ?
       WHERE EXISTS (
         SELECT 1 FROM visitor_sessions vs
         WHERE vs.token_hash=? AND vs.visitor_id=? AND vs.revoked_at IS NULL AND vs.expires_at>?
           AND (vs.kiosk_id IS NULL OR EXISTS (
             SELECT 1 FROM kiosk_sessions ks
             JOIN kiosk_devices kd ON kd.id=ks.kiosk_id
             WHERE ks.token_hash=? AND ks.kiosk_id=vs.kiosk_id
               AND ks.revoked_at IS NULL AND ks.expires_at>? AND ks.last_activity_at>?
               AND kd.active=1 AND kd.revoked_at IS NULL
           ))
       ) AND NOT EXISTS (
         SELECT 1 FROM visitor_credentials WHERE id IN (?, ?)
       )
       ON CONFLICT(id) DO NOTHING`,
    ).bind(
      credentialId,
      visitor.id,
      publicKey,
      credential.counter || 0,
      JSON.stringify(credential.transports || []),
      verification.registrationInfo.credentialBackedUp ? 1 : 0,
      now,
      tokenHash,
      visitor.id,
      now,
      kioskTokenHash,
      now,
      kioskIdleCutoff,
      credentialId,
      legacyCredentialId,
    ),
    env.VMS_DB.prepare(
      `INSERT INTO audit_logs
        (id, actor_type, actor_id, action, entity_type, entity_id, reason, metadata, created_at)
       SELECT ?, 'visitor', ?, 'passkey.registered', 'visitor', ?, NULL, NULL, ?
       WHERE changes() = 1`,
    ).bind(crypto.randomUUID(), visitor.id, visitor.id, nowIso()),
  ]);
  if (inserted.meta?.changes !== 1) {
    const activeSession = await env.VMS_DB.prepare(
      `SELECT 1 AS active FROM visitor_sessions
       WHERE token_hash=? AND visitor_id=? AND revoked_at IS NULL AND expires_at>?`,
    ).bind(tokenHash, visitor.id, nowIso()).first();
    if (!activeSession) return json({ error: "visitor_not_found" }, 404, origin);
    return json({ error: "credential_already_registered" }, 409, origin);
  }
  return json({ ok: true }, 200, origin);
}

async function applyPasskeyAuthRateLimits(env, request, phone, secret) {
  const now = nowIso();
  const cutoff = new Date(Date.now() - PASSKEY_AUTH_WINDOW_MS).toISOString();
  const retentionCutoff = new Date(Date.now() - PASSKEY_AUTH_RETENTION_MS).toISOString();
  const clientIp = text(request.headers.get("CF-Connecting-IP"), 64) || "unknown";
  const [ipHash, phoneHash] = await Promise.all([
    hmacSha256(secret, `ip:${clientIp}`),
    hmacSha256(secret, `phone:${phone}`),
  ]);
  const upsert = `INSERT INTO passkey_auth_throttles
      (scope, key_hash, attempts, window_started_at, updated_at)
    VALUES (?, ?, 1, ?, ?)
    ON CONFLICT(scope, key_hash) DO UPDATE SET
      attempts=CASE
        WHEN passkey_auth_throttles.window_started_at<=? THEN 1
        WHEN passkey_auth_throttles.attempts>=? THEN ?
        ELSE passkey_auth_throttles.attempts+1
      END,
      window_started_at=CASE
        WHEN passkey_auth_throttles.window_started_at<=? THEN excluded.window_started_at
        ELSE passkey_auth_throttles.window_started_at
      END,
      updated_at=excluded.updated_at`;
  const bindUpsert = (scope, keyHash, limit) => env.VMS_DB.prepare(upsert).bind(
    scope,
    base64url(keyHash),
    now,
    now,
    cutoff,
    limit,
    limit + 1,
    cutoff,
  );
  await env.VMS_DB.prepare(
    "DELETE FROM passkey_auth_throttles WHERE updated_at<=?",
  ).bind(retentionCutoff).run();
  try {
    await env.VMS_DB.batch([
      bindUpsert("ip", ipHash, PASSKEY_AUTH_IP_LIMIT),
      bindUpsert("phone", phoneHash, PASSKEY_AUTH_PHONE_LIMIT),
    ]);
  } catch (error) {
    if (String(error).includes("passkey_auth_throttles_capacity")) return false;
    throw error;
  }
  const [ipThrottle, phoneThrottle] = await Promise.all([
    env.VMS_DB.prepare(
      "SELECT attempts FROM passkey_auth_throttles WHERE scope=? AND key_hash=?",
    ).bind("ip", base64url(ipHash)).first(),
    env.VMS_DB.prepare(
      "SELECT attempts FROM passkey_auth_throttles WHERE scope=? AND key_hash=?",
    ).bind("phone", base64url(phoneHash)).first(),
  ]);
  return ipThrottle.attempts <= PASSKEY_AUTH_IP_LIMIT &&
    phoneThrottle.attempts <= PASSKEY_AUTH_PHONE_LIMIT;
}

async function webauthnAuthOptions(env, request, body, origin) {
  const context = webAuthnContext(env, origin);
  if (!context) return json({ error: "webauthn_unavailable" }, 503, origin);
  const rateLimitSecret = env.PASSKEY_AUTH_RATE_LIMIT_KEY;
  if (typeof rateLimitSecret !== "string" || textEncoder.encode(rateLimitSecret).length < 32) {
    return json({ error: "webauthn_unavailable" }, 503, origin);
  }
  const phone = normalizePhone(body.phone);
  if (!await applyPasskeyAuthRateLimits(env, request, phone, rateLimitSecret)) {
    return json({ error: "try_again_later" }, 429, origin);
  }
  const visitor = await env.VMS_DB.prepare(
    `SELECT * FROM visitors
     WHERE phone=? AND phone_verified_at IS NOT NULL AND auth_setup_required=0`,
  ).bind(phone).first();
  const options = await generateAuthenticationOptions({
    rpID: context.rpID,
    userVerification: "preferred",
  });
  const challengeId = crypto.randomUUID();
  await env.VMS_DB.prepare(
    "DELETE FROM webauthn_challenges WHERE purpose='authentication' AND expires_at<=?",
  ).bind(nowIso()).run();
  await env.VMS_DB.prepare(
    "INSERT INTO webauthn_challenges (id, challenge, visitor_id, purpose, expires_at) VALUES (?, ?, ?, 'authentication', ?)",
  ).bind(challengeId, options.challenge, visitor?.id ?? null, addMinutes(5)).run();
  return json({ ok: true, options, challengeId }, 200, origin);
}

async function webauthnAuthVerify(env, request, origin, kioskId = null) {
  const context = webAuthnContext(env, origin);
  if (!context) return json({ error: "webauthn_unavailable" }, 503, origin);
  const body = await readJson(request);
  if (!body?.challengeId || !body?.response) return json({ error: "invalid_request" }, 400, origin);
  const challenge = await env.VMS_DB.prepare(
    `SELECT * FROM webauthn_challenges
     WHERE id=? AND purpose='authentication'
       AND consumed_at IS NULL AND expires_at>?`,
  ).bind(text(body.challengeId), nowIso()).first();
  if (!challenge) return json({ error: "challenge_expired" }, 400, origin);
  const consumed = await env.VMS_DB.prepare(
    "UPDATE webauthn_challenges SET consumed_at=? WHERE id=? AND consumed_at IS NULL",
  ).bind(nowIso(), challenge.id).run();
  if (!consumed.meta?.changes) return json({ error: "challenge_expired" }, 400, origin);
  const credentialId = text(body.response.id, 500);
  let credential = await env.VMS_DB.prepare(
    "SELECT * FROM visitor_credentials WHERE id=? AND visitor_id=? AND revoked_at IS NULL",
  ).bind(credentialId, challenge.visitor_id).first();
  if (!credential) {
    const legacyCredentialId = base64url(textEncoder.encode(credentialId));
    if (legacyCredentialId !== credentialId) {
      credential = await env.VMS_DB.prepare(
        "SELECT * FROM visitor_credentials WHERE id=? AND visitor_id=? AND revoked_at IS NULL",
      ).bind(legacyCredentialId, challenge.visitor_id).first();
    }
  }
  if (!credential) return json({ error: "invalid_credentials" }, 401, origin);

  let verification;
  try {
    verification = await verifyAuthenticationResponse({
      response: body.response,
      expectedChallenge: challenge.challenge,
      expectedOrigin: context.expectedOrigins,
      expectedRPID: context.rpID,
      credential: {
        id: credentialId,
        publicKey: fromBase64url(credential.public_key),
        counter: credential.counter,
        transports: JSON.parse(credential.transports || "[]"),
      },
      requireUserVerification: true,
    });
  } catch {
    return json({ error: "invalid_credentials" }, 401, origin);
  }
  if (!verification.verified) return json({ error: "invalid_credentials" }, 401, origin);

  const token = base64url(randomBytes(32));
  const tokenHash = base64url(await sha256(token));
  const now = nowIso();
  const kioskToken = kioskId ? readCookie(request, KIOSK_COOKIE_NAME) : "";
  const kioskTokenHash = kioskToken
    ? base64url(await sha256(kioskToken))
    : "";
  const kioskIdleCutoff = new Date(Date.now() - VISITOR_IDLE_MS).toISOString();
  const [credentialUpdated, sessionCreated] = await env.VMS_DB.batch([
    env.VMS_DB.prepare(
      `UPDATE visitor_credentials SET counter=?
       WHERE id=? AND visitor_id=? AND revoked_at IS NULL
         AND (counter<? OR (counter=0 AND ?=0))
         AND EXISTS (
           SELECT 1 FROM visitors
           WHERE visitors.id=visitor_credentials.visitor_id
             AND visitors.phone_verified_at IS NOT NULL
             AND visitors.auth_setup_required=0
         )
         AND (? IS NULL OR EXISTS (
           SELECT 1 FROM kiosk_sessions ks
           JOIN kiosk_devices kd ON kd.id=ks.kiosk_id
           WHERE ks.token_hash=? AND ks.kiosk_id=? AND ks.revoked_at IS NULL
             AND ks.expires_at>? AND ks.last_activity_at>?
             AND kd.active=1 AND kd.revoked_at IS NULL
         ))`,
    ).bind(
      verification.authenticationInfo.newCounter,
      credential.id,
      challenge.visitor_id,
      verification.authenticationInfo.newCounter,
      verification.authenticationInfo.newCounter,
      kioskId,
      kioskTokenHash,
      kioskId,
      now,
      kioskIdleCutoff,
    ),
    env.VMS_DB.prepare(
      `INSERT INTO visitor_sessions
        (token_hash, visitor_id, expires_at, last_activity_at, kiosk_id)
       SELECT ?, ?, ?, ?, ?
       WHERE changes()=1 AND EXISTS (
         SELECT 1 FROM visitor_credentials
         WHERE id=? AND visitor_id=? AND revoked_at IS NULL
           AND EXISTS (
             SELECT 1 FROM visitors
             WHERE visitors.id=visitor_credentials.visitor_id
               AND visitors.phone_verified_at IS NOT NULL
               AND visitors.auth_setup_required=0
           )
       )
         AND (? IS NULL OR EXISTS (
           SELECT 1 FROM kiosk_sessions ks
           JOIN kiosk_devices kd ON kd.id=ks.kiosk_id
           WHERE ks.token_hash=? AND ks.kiosk_id=? AND ks.revoked_at IS NULL
             AND ks.expires_at>? AND ks.last_activity_at>?
             AND kd.active=1 AND kd.revoked_at IS NULL
         ))`,
    ).bind(
      tokenHash,
      challenge.visitor_id,
      new Date(Date.now() + SESSION_MS).toISOString(),
      now,
      kioskId,
      credential.id,
      challenge.visitor_id,
      kioskId,
      kioskTokenHash,
      kioskId,
      now,
      kioskIdleCutoff,
    ),
    auditAfterChangeStatement(
      env,
      "visitor",
      challenge.visitor_id,
      "visitor.passkey_authenticated",
      "visitor",
      challenge.visitor_id,
      now,
    ),
  ]);
  if (credentialUpdated.meta?.changes !== 1 || sessionCreated.meta?.changes !== 1) {
    return json({ error: "invalid_credentials" }, 401, origin);
  }
  const visitor = await env.VMS_DB.prepare("SELECT * FROM visitors WHERE id=?").bind(challenge.visitor_id).first();
  return json({
    ok: true,
    visitor: { id: visitor.id, fullName: visitor.full_name },
    visitorToken: token,
  }, 200, origin);
}

async function createStaffAccount(env, request, body, origin) {
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["COORDINATOR"])) return json({ error: "forbidden" }, 403, origin);
  const rawName = typeof body.name === "string" ? body.name : "";
  const rawUsername = typeof body.username === "string" ? body.username : "";
  const password = typeof body.password === "string" ? body.password : "";
  const confirmPassword = typeof body.confirmPassword === "string" ? body.confirmPassword : "";
  const name = rawName.trim();
  const username = rawUsername.toLowerCase();
  const role = typeof body.role === "string" ? body.role.trim().toUpperCase() : "";
  if (
    !name ||
    rawName.length > 120 ||
    name.length > 120 ||
    /[\u0000-\u001f\u007f]/.test(name) ||
    rawUsername !== rawUsername.trim() ||
    !/^[a-z0-9][a-z0-9._-]{2,99}$/.test(username) ||
    password.length < 12 ||
    password.length > 200 ||
    password !== password.trim() ||
    /[\u0000-\u001f\u007f]/.test(password) ||
    role !== "SECRETARY"
  ) {
    return json({ error: "invalid_staff_account" }, 400, origin);
  }
  if (confirmPassword !== password) {
    return json({ error: "password_confirmation_mismatch" }, 400, origin);
  }
  const record = await hashSecret(password, STAFF_ITERATIONS);
  const id = crypto.randomUUID();
  const createdAt = nowIso();
  try {
    const results = await env.VMS_DB.batch([
      env.VMS_DB.prepare(
        `INSERT INTO staff
          (id, name, username, password_salt, password_hash, password_iterations, role, active, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, 'SECRETARY', 1, ?, ?)`,
      ).bind(
        id,
        name,
        username,
        record.salt,
        record.hash,
        record.iterations,
        createdAt,
        createdAt,
      ),
      auditStatement(env, "staff", staff.id, "staff.created", "staff", id),
    ]);
    if (results[0]?.meta?.changes !== 1) {
      return json({ error: "staff_account_unavailable" }, 500, origin);
    }
  } catch (error) {
    if (String(error).includes("UNIQUE")) return json({ error: "username_exists" }, 409, origin);
    return json({ error: "staff_account_unavailable" }, 500, origin);
  }
  return json({
    ok: true,
    account: {
      id,
      name,
      username,
      role: "SECRETARY",
      active: true,
      created_at: createdAt,
    },
  }, 201, origin);
}

async function secretaryRecoveryAccount(env, origin) {
  const account = await env.VMS_DB.prepare(
    "SELECT id,username,role,active FROM staff WHERE username=?",
  ).bind(DEMO_SECRETARY_USERNAME).first();
  if (!account) return { response: json({ error: "secretary_not_found" }, 404, origin) };
  if (account.role !== "SECRETARY") {
    return { response: json({ error: "secretary_wrong_role" }, 409, origin) };
  }
  if (Number(account.active) !== 1) {
    return { response: json({ error: "secretary_inactive" }, 409, origin) };
  }
  return { account };
}

async function checkSecretaryRecovery(env, request, origin) {
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["COORDINATOR"])) return json({ error: "forbidden" }, 403, origin);
  const { account, response } = await secretaryRecoveryAccount(env, origin);
  if (response) return response;
  return json({
    ok: true,
    account: {
      username: account.username,
      role: account.role,
      active: true,
    },
  }, 200, origin);
}

async function recoverSecretaryPassword(env, request, body, origin) {
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["COORDINATOR"])) return json({ error: "forbidden" }, 403, origin);
  const password = text(body.password, 200);
  if (password.length < 32) return json({ error: "invalid_recovery_password" }, 400, origin);

  const { account, response } = await secretaryRecoveryAccount(env, origin);
  if (response) return response;
  const record = await hashSecret(password, STAFF_ITERATIONS);
  const updated = await env.VMS_DB.prepare(
    `UPDATE staff
       SET password_salt=?,password_hash=?,password_iterations=?,updated_at=?
     WHERE id=? AND username=? AND role='SECRETARY' AND active=1`,
  ).bind(
    record.salt,
    record.hash,
    record.iterations,
    nowIso(),
    account.id,
    DEMO_SECRETARY_USERNAME,
  ).run();
  if (updated.meta?.changes !== 1) {
    return json({ error: "secretary_state_changed" }, 409, origin);
  }
  await audit(env, "staff", staff.id, "staff.password_recovered", "staff", account.id);
  return json({
    ok: true,
    account: {
      username: DEMO_SECRETARY_USERNAME,
      role: "SECRETARY",
      active: true,
    },
  }, 200, origin);
}

async function setStaffActive(env, request, body, origin) {
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["COORDINATOR"])) return json({ error: "forbidden" }, 403, origin);
  const staffId = text(body.staffId, 100);
  if (!staffId || typeof body.active !== "boolean") {
    return json({ error: "invalid_request" }, 400, origin);
  }
  const active = body.active ? 1 : 0;
  if (!active && staffId === staff.id) {
    return json({ error: "cannot_disable_self" }, 409, origin);
  }
  const changedAt = nowIso();
  const update = active
    ? env.VMS_DB.prepare(
      "UPDATE staff SET active=1,updated_at=? WHERE id=? AND active=0",
    ).bind(changedAt, staffId)
    : env.VMS_DB.prepare(
      `UPDATE staff
       SET active=0,updated_at=?
       WHERE id=? AND active=1 AND id<>?
         AND (
           role<>'COORDINATOR' OR
           (SELECT COUNT(*) FROM staff WHERE role='COORDINATOR' AND active=1)>1
         )`,
    ).bind(changedAt, staffId, staff.id);
  const action = active ? "staff.enabled" : "staff.disabled";
  const statements = [
    update,
    auditAfterChangeStatement(env, "staff", staff.id, action, "staff", staffId, changedAt),
  ];
  if (!active) {
    statements.push(env.VMS_DB.prepare(
      `UPDATE staff_sessions
       SET revoked_at=?
       WHERE staff_id=? AND revoked_at IS NULL AND changes()=1`,
    ).bind(changedAt, staffId));
  }

  let results;
  try {
    results = await env.VMS_DB.batch(statements);
  } catch {
    return json({ error: "staff_account_unavailable" }, 500, origin);
  }
  if (results[0]?.meta?.changes === 1) {
    return json({ ok: true, active: Boolean(active) }, 200, origin);
  }

  try {
    const target = await env.VMS_DB.prepare(
      "SELECT id,role,active FROM staff WHERE id=?",
    ).bind(staffId).first();
    if (!target) return json({ error: "staff_account_not_found" }, 404, origin);
    if (!active && target.id === staff.id) {
      return json({ error: "cannot_disable_self" }, 409, origin);
    }
    if (Boolean(target.active) === Boolean(active)) {
      return json({ error: "staff_account_state_unchanged" }, 409, origin);
    }
    if (!active && target.role === "COORDINATOR") {
      const count = await env.VMS_DB.prepare(
        "SELECT COUNT(*) AS count FROM staff WHERE role='COORDINATOR' AND active=1",
      ).first();
      if (Number(count?.count || 0) <= 1) {
        return json({ error: "last_active_coordinator" }, 409, origin);
      }
    }
    return json({ error: "staff_account_state_changed" }, 409, origin);
  } catch {
    return json({ error: "staff_account_unavailable" }, 500, origin);
  }
}

async function emergencyOverride(env, request, body, origin) {
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["COORDINATOR"])) return json({ error: "forbidden" }, 403, origin);
  const reason = text(body.reason, 500);
  if (reason.length < 10) return json({ error: "reason_required" }, 400, origin);
  const session = await getCurrentSession(env);
  if (!session || session.closed_at) return json({ error: "session_closed" }, 409, origin);
  await env.VMS_DB.prepare(
    "UPDATE checkin_sessions SET state='OPEN', reopen_at=NULL WHERE id=?",
  ).bind(session.id).run();
  await audit(env, "staff", staff.id, "capacity.emergency_override", "checkin_session", session.id, reason);
  return json({ ok: true }, 200, origin);
}

async function provisionKiosk(env, request, body, origin) {
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["COORDINATOR"])) return json({ error: "forbidden" }, 403, origin);
  if (!sameOriginRequest(request, origin)) {
    return json({ error: "kiosk_same_origin_required" }, 409, origin);
  }
  const name = text(body.name, 120);
  if (!name) return json({ error: "invalid_request" }, 400, origin);
  const kioskId = crypto.randomUUID();
  const pairingCode = base64url(randomBytes(32));
  const pairingCodeHash = base64url(await sha256(pairingCode));
  const now = nowIso();
  const expiresAt = new Date(Date.now() + KIOSK_PAIRING_MS).toISOString();
  await env.VMS_DB.batch([
    env.VMS_DB.prepare(
      `INSERT INTO kiosk_devices
        (id,name,secret_hash,active,created_at,updated_at,created_by,paired_at,revoked_at)
       VALUES (?, ?, '', 0, ?, ?, ?, NULL, NULL)`,
    ).bind(kioskId, name, now, now, staff.id),
    env.VMS_DB.prepare(
      `INSERT INTO kiosk_pairing_codes
        (code_hash,kiosk_id,created_by,created_at,expires_at)
       VALUES (?, ?, ?, ?, ?)`,
    ).bind(pairingCodeHash, kioskId, staff.id, now, expiresAt),
  ]);
  await audit(env, "staff", staff.id, "kiosk.pairing_created", "kiosk", kioskId);
  return json({ ok: true, kioskId, pairingCode, expiresAt }, 201, origin);
}

async function pairKiosk(env, request, body, origin) {
  const pairingCode = text(body.pairingCode, 100);
  if (
    new URL(request.url).protocol !== "https:" ||
    !sameOriginRequest(request, origin) ||
    !pairingCode
  ) {
    await audit(env, "anonymous", null, "kiosk.pairing_failed", "kiosk_pairing", null, null, {
      reason: "invalid_or_expired",
    });
    return json({ error: "pairing_code_invalid" }, 401, origin);
  }
  const now = nowIso();
  const pairing = await env.VMS_DB.prepare(
    `UPDATE kiosk_pairing_codes
     SET consumed_at=?
     WHERE code_hash=? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>?
       AND EXISTS (
         SELECT 1 FROM kiosk_devices d
         WHERE d.id=kiosk_pairing_codes.kiosk_id
           AND d.active=0 AND d.revoked_at IS NULL
       )
     RETURNING kiosk_id`,
  ).bind(now, base64url(await sha256(pairingCode)), now).first();
  if (!pairing) {
    await audit(env, "anonymous", null, "kiosk.pairing_failed", "kiosk_pairing", null, null, {
      reason: "invalid_or_expired",
    });
    return json({ error: "pairing_code_invalid" }, 401, origin);
  }

  const token = base64url(randomBytes(32));
  const tokenHash = base64url(await sha256(token));
  const pairedAt = nowIso();
  const expiresAt = new Date(Date.now() + SESSION_MS).toISOString();
  const results = await env.VMS_DB.batch([
    env.VMS_DB.prepare(
      `UPDATE kiosk_devices
       SET active=1, paired_at=?, updated_at=?
       WHERE id=? AND active=0 AND revoked_at IS NULL`,
    ).bind(pairedAt, pairedAt, pairing.kiosk_id),
    env.VMS_DB.prepare(
      `INSERT INTO kiosk_sessions
        (token_hash,kiosk_id,expires_at,last_activity_at)
       SELECT ?, id, ?, ? FROM kiosk_devices
       WHERE id=? AND active=1 AND revoked_at IS NULL AND paired_at=?`,
    ).bind(tokenHash, expiresAt, pairedAt, pairing.kiosk_id, pairedAt),
  ]);
  if (results[0]?.meta?.changes !== 1 || results[1]?.meta?.changes !== 1) {
    await audit(env, "anonymous", null, "kiosk.pairing_failed", "kiosk_pairing", null, null, {
      reason: "device_unavailable",
    });
    return json({ error: "pairing_code_invalid" }, 401, origin);
  }
  await audit(env, "kiosk", pairing.kiosk_id, "kiosk.paired", "kiosk", pairing.kiosk_id);
  return json(
    { ok: true },
    200,
    origin,
    { "Set-Cookie": kioskSessionCookie(token) },
  );
}

async function staffKiosks(env, request, origin) {
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["COORDINATOR"])) return json({ error: "forbidden" }, 403, origin);
  const result = await env.VMS_DB.prepare(
    `SELECT id,name,active,paired_at,revoked_at,created_at
     FROM kiosk_devices ORDER BY created_at DESC`,
  ).all();
  return json({ ok: true, kiosks: result.results }, 200, origin);
}

async function revokeKiosk(env, request, body, origin) {
  if (!sameOriginRequest(request, origin)) {
    return json({ error: "kiosk_same_origin_required" }, 409, origin);
  }
  const staff = await getStaff(env, request);
  if (!requireRole(staff, ["COORDINATOR"])) return json({ error: "forbidden" }, 403, origin);
  const kioskId = text(body.kioskId, 100);
  if (!kioskId) return json({ error: "invalid_request" }, 400, origin);
  const device = await env.VMS_DB.prepare(
    "SELECT id FROM kiosk_devices WHERE id=?",
  ).bind(kioskId).first();
  if (!device) return json({ error: "kiosk_not_found" }, 404, origin);
  const revokedAt = nowIso();
  await env.VMS_DB.batch([
    env.VMS_DB.prepare(
      "UPDATE kiosk_devices SET active=0,revoked_at=?,updated_at=? WHERE id=? AND revoked_at IS NULL",
    ).bind(revokedAt, revokedAt, kioskId),
    env.VMS_DB.prepare(
      "UPDATE kiosk_sessions SET revoked_at=? WHERE kiosk_id=? AND revoked_at IS NULL",
    ).bind(revokedAt, kioskId),
    env.VMS_DB.prepare(
      "UPDATE visitor_sessions SET revoked_at=? WHERE kiosk_id=? AND revoked_at IS NULL",
    ).bind(revokedAt, kioskId),
    env.VMS_DB.prepare(
      "UPDATE kiosk_pairing_codes SET revoked_at=? WHERE kiosk_id=? AND consumed_at IS NULL AND revoked_at IS NULL",
    ).bind(revokedAt, kioskId),
  ]);
  await audit(env, "staff", staff.id, "kiosk.revoked", "kiosk", kioskId);
  return json({ ok: true }, 200, origin, { "Set-Cookie": clearKioskSessionCookie() });
}

async function revokePasskey(env, request, body, origin) {
  const visitor = await getVisitorBySession(env, request);
  if (!visitor) return json({ error: "forbidden" }, 403, origin);

  const hasCredentialId = Object.prototype.hasOwnProperty.call(body, "credentialId");
  const rawCredentialId = body.credentialId;
  if (
    hasCredentialId &&
    (typeof rawCredentialId !== "string" || !rawCredentialId.trim() || rawCredentialId.length > 500)
  ) return json({ error: "invalid_request" }, 400, origin);
  const credentialId = hasCredentialId ? rawCredentialId.trim() : "";
  const credentialQuery = hasCredentialId
    ? env.VMS_DB.prepare(
      "SELECT id FROM visitor_credentials WHERE visitor_id=? AND id=? AND revoked_at IS NULL",
    ).bind(visitor.id, credentialId)
    : env.VMS_DB.prepare(
      "SELECT id FROM visitor_credentials WHERE visitor_id=? AND revoked_at IS NULL",
    ).bind(visitor.id);
  const credentials = (await credentialQuery.all()).results;
  if (hasCredentialId && !credentials.length) return json({ ok: true }, 200, origin);

  const revokedAt = nowIso();
  const statements = [];
  for (const credential of credentials) {
    const credentialReference = `sha256:${base64url(await sha256(credential.id))}`;
    statements.push(
      env.VMS_DB.prepare(
        "UPDATE visitor_credentials SET revoked_at=? WHERE id=? AND visitor_id=? AND revoked_at IS NULL",
      ).bind(revokedAt, credential.id, visitor.id),
      env.VMS_DB.prepare(
        `INSERT INTO audit_logs
          (id, actor_type, actor_id, action, entity_type, entity_id, reason, metadata, created_at)
         SELECT ?, 'visitor', ?, 'passkey.revoked', 'credential', ?, NULL, ?, ?
         WHERE changes() = 1`,
      ).bind(
        crypto.randomUUID(),
        visitor.id,
        credentialReference,
        JSON.stringify({ affectedVisitorId: visitor.id, outcome: "revoked" }),
        revokedAt,
      ),
    );
  }
  if (hasCredentialId) {
    statements.push(
      env.VMS_DB.prepare(
        `UPDATE visitor_sessions SET revoked_at=?
         WHERE visitor_id=? AND revoked_at IS NULL
           AND EXISTS (
             SELECT 1 FROM visitor_credentials
             WHERE visitor_id=? AND revoked_at=?
           )`,
      ).bind(revokedAt, visitor.id, visitor.id, revokedAt),
    );
  } else {
    statements.push(
      env.VMS_DB.prepare(
        "UPDATE visitor_credentials SET revoked_at=? WHERE visitor_id=? AND revoked_at IS NULL",
      ).bind(revokedAt, visitor.id),
      env.VMS_DB.prepare(
        `INSERT INTO audit_logs
          (id, actor_type, actor_id, action, entity_type, entity_id, reason, metadata, created_at)
         SELECT ?, 'visitor', ?, 'passkey.revoked', 'visitor', ?, NULL,
           json_object('affectedVisitorId', ?, 'outcome', 'revoked', 'affectedCredentialCount', changes()), ?
         WHERE changes()>0`,
      ).bind(crypto.randomUUID(), visitor.id, visitor.id, visitor.id, revokedAt),
      env.VMS_DB.prepare(
        "UPDATE visitor_sessions SET revoked_at=? WHERE visitor_id=? AND revoked_at IS NULL",
      ).bind(revokedAt, visitor.id),
    );
  }
  await env.VMS_DB.batch(statements);
  return json({ ok: true }, 200, origin);
}

async function finishVisitorSession(env, request, origin) {
  const authorization = request.headers.get("Authorization") || "";
  if (!authorization.startsWith("Bearer ")) return json({ ok: true }, 200, origin);
  const token = authorization.slice(7);
  await env.VMS_DB.prepare(
    "UPDATE visitor_sessions SET revoked_at=? WHERE token_hash=?",
  ).bind(nowIso(), base64url(await sha256(token))).run();
  return json({ ok: true }, 200, origin);
}

export async function handleVms(request, env) {
  const url = new URL(request.url);
  const demoRoute = url.pathname.startsWith("/api/vms/demo/");
  let demoMode = false;
  if (env.VMS_DEMO_MODE === "true") {
    if (
      url.protocol !== "http:" ||
      !isLoopbackHost(url.hostname) ||
      env.VMS_DEMO_DATABASE_NAME !== DEMO_DATABASE_NAME ||
      env.VMS_DEMO_INSTANCE_ID !== DEMO_INSTANCE_ID ||
      !env.VMS_DEMO_DB
    ) {
      return json({ error: "demo_environment_unavailable" }, 503, null);
    }
    const marker = await env.VMS_DEMO_DB.prepare(
      "SELECT value FROM system_settings WHERE key='demo_environment'",
    ).first();
    if (marker?.value !== DEMO_MARKER) {
      return json({ error: "demo_environment_unavailable" }, 503, null);
    }
    env = { ...env, VMS_DB: env.VMS_DEMO_DB };
    demoMode = true;
  } else if (demoRoute) {
    return json({ error: "not_found" }, 404, null);
  }
  if (!env.VMS_DB) return json({ error: "service_unavailable" }, 503, null);
  const origin = allowedOrigin(request, env);
  if (request.method === "OPTIONS") {
    if (!origin) return new Response(null, { status: 403, headers: { Vary: "Origin" } });
    const requestedHeaders = (request.headers.get("Access-Control-Request-Headers") || "")
      .split(",")
      .map((value) => value.trim().toLowerCase())
      .filter(Boolean);
    const allowedHeaders = new Set(CORS_ALLOWED_HEADERS.toLowerCase().split(",").map((value) => value.trim()));
    if (requestedHeaders.some((header) => !allowedHeaders.has(header))) {
      return new Response(null, { status: 403, headers: { Vary: "Origin" } });
    }
    return new Response(null, {
      status: 204,
      headers: {
        "Access-Control-Allow-Origin": origin,
        "Access-Control-Allow-Credentials": "true",
        "Access-Control-Allow-Headers": CORS_ALLOWED_HEADERS,
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Max-Age": "86400",
        "Vary": "Origin",
      },
    });
  }
  if (!origin && request.headers.has("Origin")) {
    return json({ error: "origin_not_allowed" }, 403, null);
  }
  const kioskId = sameOriginRequest(request, origin, request.method === "GET")
    ? await validateKioskSession(env, request)
    : null;

  if (request.method === "GET" && url.pathname === "/api/vms/health") {
    return json({ ok: true }, 200, origin);
  }
  if (demoMode && request.method === "POST" && url.pathname === "/api/vms/demo/bootstrap") {
    return bootstrapDemo(env, await readJson(request) || {}, origin);
  }
  if (demoMode && request.method === "POST" && url.pathname === "/api/vms/demo/seed") {
    return seedDemoVisitors(env, request, await readJson(request) || {}, origin);
  }
  if (demoMode && request.method === "POST" && url.pathname === "/api/vms/demo/reset") {
    return resetDemo(env, request, await readJson(request) || {}, origin);
  }
  if (demoMode && request.method === "POST" && url.pathname === "/api/vms/demo/rotate-credentials") {
    return rotateDemoCredentials(env, request, await readJson(request) || {}, origin);
  }
  if (request.method === "GET" && url.pathname === "/api/vms/kiosk/status") {
    const staleCookie = Boolean(readCookie(request, KIOSK_COOKIE_NAME) && !kioskId);
    return json(
      { ok: true, paired: Boolean(kioskId) },
      200,
      origin,
      staleCookie ? { "Set-Cookie": clearKioskSessionCookie() } : {},
    );
  }
  if (request.method === "POST" && url.pathname === "/api/vms/register") {
    return registerVisitor(env, request, await readJson(request) || {}, origin, {
      mode: "visitor_self_checkin",
    });
  }
  if (request.method === "POST" && url.pathname === "/api/vms/staff/register") {
    const staff = await getStaff(env, request);
    if (!requireRole(staff, ["SECRETARY", "COORDINATOR"])) {
      return json({ error: "forbidden" }, 403, origin);
    }
    return registerVisitor(env, request, await readJson(request) || {}, origin, {
      mode: "staff_assisted_checkin",
      staff,
    });
  }
  if (request.method === "POST" && url.pathname === "/api/vms/auth/pin") {
    return authenticatePin(env, request, await readJson(request) || {}, origin, kioskId);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/auth/pin/setup") {
    return completeVisitorPinSetup(env, await readJson(request) || {}, origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/status") {
    return checkVisit(env, request, await readJson(request) || {}, origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/visitor/requests") {
    return submitVisitorRequest(env, request, await readJson(request) || {}, origin);
  }
  if (request.method === "GET" && url.pathname === "/api/vms/events") {
    return publicProgrammeEvents(env, origin);
  }
  const visitorProgrammeRoute = url.pathname.match(
    /^\/api\/vms\/events\/([0-9a-f-]{36})\/participation$/i,
  );
  if (request.method === "POST" && visitorProgrammeRoute) {
    return registerProgrammeParticipation(env, request, visitorProgrammeRoute[1], origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/check-in") {
    return performCheckIn(env, request, await readJson(request) || {}, origin, false, kioskId);
  }
  if (request.method === "GET" && url.pathname === "/api/vms/checkout-status") {
    return getCheckoutAvailability(env, request, origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/check-out") {
    return performCheckOut(env, request, await readJson(request) || {}, origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/webauthn/register/options") {
    return webauthnRegisterOptions(env, request, origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/webauthn/register/verify") {
    return webauthnRegisterVerify(env, request, origin, kioskId);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/webauthn/auth/options") {
    return webauthnAuthOptions(env, request, await readJson(request) || {}, origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/webauthn/auth/verify") {
    return webauthnAuthVerify(env, request, origin, kioskId);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/webauthn/revoke") {
    return revokePasskey(env, request, await readJson(request) || {}, origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/staff/login") {
    return staffLogin(env, request, await readJson(request) || {}, origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/staff/logout") {
    return staffLogout(env, request, origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/visitor/logout") {
    return finishVisitorSession(env, request, origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/kiosk/pair") {
    return pairKiosk(env, request, await readJson(request) || {}, origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/staff/kiosk/provision") {
    return provisionKiosk(env, request, await readJson(request) || {}, origin);
  }
  if (request.method === "GET" && url.pathname === "/api/vms/staff/kiosks") {
    return staffKiosks(env, request, origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/staff/kiosk/revoke") {
    return revokeKiosk(env, request, await readJson(request) || {}, origin);
  }
  if (request.method === "GET" && url.pathname === "/api/vms/staff/dashboard") {
    return staffDashboard(env, request, origin);
  }
  if (request.method === "GET" && url.pathname === "/api/vms/staff/reports") {
    return staffReports(env, request, origin);
  }
  if (request.method === "GET" && url.pathname === "/api/vms/staff/events") {
    return staffProgrammeEvents(env, request, origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/staff/events") {
    return saveProgrammeEvent(env, request, "", await readJson(request) || {}, origin);
  }
  const staffProgrammeRoute = url.pathname.match(
    /^\/api\/vms\/staff\/events\/([0-9a-f-]{36})(?:\/participants\/([0-9a-f-]{36})\/attendance)?$/i,
  );
  if (staffProgrammeRoute) {
    const eventId = staffProgrammeRoute[1];
    const participationId = staffProgrammeRoute[2];
    if (request.method === "GET" && !participationId) {
      return programmeParticipants(env, request, eventId, origin);
    }
    if (request.method === "POST" && participationId) {
      return markProgrammeAttendance(env, request, eventId, participationId, origin);
    }
    if (request.method === "POST" && !participationId) {
      return saveProgrammeEvent(env, request, eventId, await readJson(request) || {}, origin);
    }
  }
  if (request.method === "GET" && url.pathname === "/api/vms/staff/visitors") {
    return staffVisitors(env, request, origin);
  }
  const staffVisitorApprovalRoute = url.pathname.match(
    /^\/api\/vms\/staff\/visitors\/([A-Za-z0-9-]{1,100})\/registration-approval$/,
  );
  if (request.method === "POST" && staffVisitorApprovalRoute) {
    return approveVisitorRegistration(
      env,
      request,
      staffVisitorApprovalRoute[1],
      await readJson(request) || {},
      origin,
    );
  }
  const staffVisitorPinSetupRoute = url.pathname.match(
    /^\/api\/vms\/staff\/visitors\/([A-Za-z0-9-]{1,100})\/pin-setup$/,
  );
  if (request.method === "POST" && staffVisitorPinSetupRoute) {
    return issueVisitorPinSetupToken(
      env,
      request,
      staffVisitorPinSetupRoute[1],
      origin,
    );
  }
  if (request.method === "GET" && url.pathname === "/api/vms/staff/requests") {
    return staffRequestList(env, request, origin);
  }
  const staffRequestRoute = url.pathname.match(
    /^\/api\/vms\/staff\/requests\/([0-9a-f-]{36})(?:\/(status|assignment|notes|responses|escalate))?$/i,
  );
  if (staffRequestRoute) {
    const requestId = staffRequestRoute[1];
    const action = staffRequestRoute[2] || "";
    if (request.method === "GET" && !action) {
      return staffRequestDetails(env, request, requestId, origin);
    }
    if (request.method === "POST" && action === "status") {
      return updateStaffRequestStatus(env, request, requestId, await readJson(request) || {}, origin);
    }
    if (request.method === "POST" && action === "assignment") {
      return assignStaffRequest(env, request, requestId, await readJson(request) || {}, origin);
    }
    if (request.method === "POST" && action === "notes") {
      return addStaffRequestNote(env, request, requestId, await readJson(request) || {}, origin);
    }
    if (request.method === "POST" && action === "responses") {
      return addStaffRequestNote(env, request, requestId, await readJson(request) || {}, origin, true);
    }
    if (request.method === "POST" && action === "escalate") {
      return escalateStaffRequest(env, request, requestId, origin);
    }
  }
  if (request.method === "GET" && url.pathname === "/api/vms/staff/accounts") {
    return staffAccounts(env, request, origin);
  }
  if (request.method === "GET" && url.pathname === "/api/vms/staff/accounts/activity") {
    return staffAccountActivity(env, request, origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/staff/attendance/clock-in") {
    return attendanceClockIn(env, request, origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/staff/attendance/clock-out") {
    return attendanceClockOut(env, request, origin);
  }
  if (request.method === "GET" && url.pathname === "/api/vms/staff/attendance") {
    return attendanceOwnRecords(env, request, origin);
  }
  if (request.method === "GET" && url.pathname === "/api/vms/staff/attendance/team") {
    return attendanceTeamRecords(env, request, origin);
  }
  if (request.method === "GET" && url.pathname === "/api/vms/staff/attendance/open") {
    return attendanceOpenRecords(env, request, origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/staff/attendance/correct") {
    return attendanceCorrection(env, request, origin, await readJson(request));
  }
  if (request.method === "POST" && url.pathname === "/api/vms/staff/manual-check-in") {
    return performCheckIn(env, request, await readJson(request) || {}, origin, true);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/staff/manual-check-out") {
    return performCheckOut(env, request, await readJson(request) || {}, origin, true);
  }
  const revokeCheckoutTokenRoute = url.pathname.match(
    /^\/api\/vms\/staff\/visits\/([A-Za-z0-9-]{1,100})\/revoke-checkout-token$/,
  );
  if (request.method === "POST" && revokeCheckoutTokenRoute) {
    return revokeVisitorCheckoutToken(env, request, revokeCheckoutTokenRoute[1], origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/staff/pin-recovery") {
    return pinRecoveryUnavailable(env, request, origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/staff/qr/rotate") {
    return rotateQr(env, request, origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/staff/checkin-link") {
    return staffCheckinLink(env, request, await readJson(request) || {}, origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/staff/session/open") {
    return staffSessionAction(env, request, await readJson(request) || {}, "open", origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/staff/session/pause") {
    return staffSessionAction(env, request, await readJson(request) || {}, "pause", origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/staff/session/close") {
    return staffSessionAction(env, request, await readJson(request) || {}, "close", origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/staff/settings") {
    return updateSettings(env, request, await readJson(request) || {}, origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/staff/override") {
    return emergencyOverride(env, request, await readJson(request) || {}, origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/staff/accounts/create") {
    return createStaffAccount(env, request, await readJson(request) || {}, origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/demo/secretary/recovery/check") {
    return checkSecretaryRecovery(env, request, origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/demo/secretary/recovery/reset") {
    return recoverSecretaryPassword(env, request, await readJson(request) || {}, origin);
  }
  if (request.method === "POST" && url.pathname === "/api/vms/staff/accounts/set-active") {
    return setStaffActive(env, request, await readJson(request) || {}, origin);
  }
  return json({ error: "not_found" }, 404, origin);
}
