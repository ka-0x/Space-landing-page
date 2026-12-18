import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { validateCheckInSession, nextFailedAttemptCount } from "../src/vms.js";
import worker from "../src/index.js";

test("closed sessions cannot reopen or accept check-in", () => {
  const result = validateCheckInSession({ state: "CLOSED", closed_at: "2026-12-15T12:00:00Z" }, null, "qr");
  assert.equal(result.ok, false);
  assert.equal(result.error, "checkin_unavailable");
});

test("paused sessions reject new check-ins", () => {
  const result = validateCheckInSession({ state: "PAUSED", closed_at: null }, null, "qr");
  assert.equal(result.ok, false);
  assert.equal(result.error, "checkin_paused");
});

test("personal-phone check-ins require a paired kiosk and QR token", () => {
  const result = validateCheckInSession({ state: "OPEN", closed_at: null }, null, null);
  assert.equal(result.ok, false);
  assert.equal(result.error, "valid_qr_required");
});

test("authorised kiosk check-ins require a QR token", () => {
  const missingQr = validateCheckInSession({ state: "OPEN", closed_at: null }, "kiosk-id", null);
  assert.equal(missingQr.ok, false);
  assert.equal(missingQr.error, "valid_qr_required");

  const result = validateCheckInSession({ state: "OPEN", closed_at: null }, "kiosk-id", "qr");
  assert.equal(result.ok, true);
});

test("Worker serves static assets through the staging assets binding", async () => {
  const response = await worker.fetch(
    new Request("https://american-spaces-chat-api-staging.american-corner-mtaani.workers.dev/visitor.html"),
    {
      ASSETS: {
        fetch: async () => new Response("visitor asset", { status: 200 }),
      },
    },
  );
  assert.equal(response.status, 200);
  assert.equal(await response.text(), "visitor asset");
  assert.equal(response.headers.get("X-Content-Type-Options"), "nosniff");
  assert.equal(response.headers.get("X-Frame-Options"), "DENY");
  assert.equal(response.headers.get("Referrer-Policy"), "strict-origin-when-cross-origin");
  assert.match(response.headers.get("Content-Security-Policy"), /frame-ancestors 'none'/);

  const apiResponse = await worker.fetch(
    new Request("https://american-spaces-chat-api-staging.american-corner-mtaani.workers.dev/api/vms/health"),
    { ALLOWED_ORIGINS: "https://american-spaces-chat-api-staging.american-corner-mtaani.workers.dev" },
  );
  assert.equal(apiResponse.status, 503);
  assert.equal(apiResponse.headers.get("X-Content-Type-Options"), "nosniff");
  assert.equal(apiResponse.headers.get("X-Frame-Options"), "DENY");
});

test("browser security headers include a compatible CSP and permissions policy", async () => {
  const response = await worker.fetch(
    new Request("https://american-spaces-chat-api-staging.american-corner-mtaani.workers.dev/staff/dashboard.html"),
    {
      ASSETS: {
        fetch: async () => new Response("<!doctype html>", { status: 200 }),
      },
    },
  );
  const csp = response.headers.get("Content-Security-Policy");
  assert.match(csp, /default-src 'self'/);
  assert.match(csp, /script-src 'self' 'unsafe-inline'/);
  assert.match(csp, /style-src 'self' 'unsafe-inline'/);
  assert.match(csp, /frame-src https:\/\/www\.google\.com/);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.equal(response.headers.get("Permissions-Policy"), "camera=(), microphone=(), geolocation=(), payment=(), usb=(), magnetometer=(), gyroscope=()");
  assert.equal(response.headers.get("X-Content-Type-Options"), "nosniff");
  assert.equal(response.headers.get("Referrer-Policy"), "strict-origin-when-cross-origin");
});

test("kiosk-bound PIN and passkey writes are guarded by live kiosk sessions", () => {
  const vms = fs.readFileSync(new URL("../src/vms.js", import.meta.url), "utf8");
  assert.match(vms, /async function createVisitorSession\(env, request, visitorId, kioskId/);
  assert.match(vms, /ks\.kiosk_id=visitor_sessions\.kiosk_id/);
  assert.match(vms, /INSERT INTO visitor_credentials[\s\S]*kiosk_sessions ks/);
  assert.match(vms, /SELECT 1 FROM kiosk_sessions ks[\s\S]*ks\.kiosk_id=vs\.kiosk_id/);
});

test("staff UI uses staff-verification terminology and does not claim phone ownership", () => {
  const dashboard = fs.readFileSync(new URL("../../../staff/dashboard.bundle.js", import.meta.url), "utf8");
  const source = fs.readFileSync(new URL("../staff-dashboard.js", import.meta.url), "utf8");
  assert.doesNotMatch(source, /phone[- ]verified|phone verified|Phone Verified/i);
  assert.doesNotMatch(dashboard, /phone[- ]verified|phone verified|Phone Verified/i);
  assert.match(source, /Pending staff approval/);
  assert.match(source, /approved by staff|Approved \u00b7 PIN setup required|Approved/i);
  assert.match(source, /does not independently verify phone ownership/);
});

test("failed attempt counts saturate safely at lockout threshold", () => {
  assert.equal(nextFailedAttemptCount(0), 1);
  assert.equal(nextFailedAttemptCount(4), 5);
  assert.equal(nextFailedAttemptCount(5), 5);
  assert.equal(nextFailedAttemptCount(100), 5);
});

test("worker source preserves the chatbot route", () => {
  const worker = fs.readFileSync(new URL("../src/index.js", import.meta.url), "utf8");
  assert.match(worker, /url\.pathname !== "\/api\/chat"/);
  assert.match(worker, /handleVms/);
});

test("migration includes session, kiosk, and audit structures", () => {
  const migration = fs.readFileSync(new URL("../migrations/0002_security_remediation.sql", import.meta.url), "utf8");
  assert.match(migration, /kiosk_devices/);
  assert.match(migration, /kiosk_sessions/);
  assert.match(migration, /failed_attempts/);
  assert.match(migration, /last_activity_at/);
});

test("closed-session and QR lifecycle source protections exist", () => {
  const vms = fs.readFileSync(new URL("../src/vms.js", import.meta.url), "utf8");
  assert.match(vms, /SELECT \* FROM checkin_sessions ORDER BY opened_at DESC LIMIT 1/);
  assert.doesNotMatch(vms, /ensureSession/);
  assert.match(vms, /UPDATE qr_tokens SET revoked_at=\?/);
  assert.match(vms, /valid_qr_required/);
});

test("kiosk and staff inactivity protections exist", () => {
  const vms = fs.readFileSync(new URL("../src/vms.js", import.meta.url), "utf8");
  assert.match(vms, /VISITOR_IDLE_MS/);
  assert.match(vms, /STAFF_IDLE_MS/);
  assert.match(vms, /revoked_at=\?/);
});

test("passkey verification and challenge consumption protections exist", () => {
  const vms = fs.readFileSync(new URL("../src/vms.js", import.meta.url), "utf8");
  assert.match(vms, /requireUserVerification:\s*true/);
  assert.match(vms, /UPDATE webauthn_challenges SET consumed_at=\?/);
  assert.match(vms, /visitor_credentials SET revoked_at=\?/);
});

test("secretary cannot use Coordinator-only operations", () => {
  const vms = fs.readFileSync(new URL("../src/vms.js", import.meta.url), "utf8");
  assert.match(vms, /if \(!requireRole\(staff, \["COORDINATOR"\]\)\) return json\(\{ error: "forbidden" \}/);
  assert.match(vms, /accounts\/create/);
});

test("staff directory is hidden by default and loaded only for Coordinators", () => {
  const dashboard = fs.readFileSync(
    new URL("../../../staff/dashboard.html", import.meta.url),
    "utf8",
  );
  const script = fs.readFileSync(new URL("../staff-dashboard.js", import.meta.url), "utf8");
  assert.match(dashboard, /id="staff-management" hidden/);
  assert.match(dashboard, /id="create-staff-form"[^>]*hidden/);
  assert.match(dashboard, /name="confirmPassword"/);
  assert.match(dashboard, /id="staff-account-activity"[^>]*hidden/);
  assert.match(script, /const canManageStaff = result\.staff\.role === "COORDINATOR"/);
  assert.match(script, /getElementById\("staff-management"\)\.hidden = !canManageStaff/);
  assert.match(script, /if \(canManageStaff\) await loadStaffDirectory\(\)/);
  assert.match(script, /"\/api\/vms\/staff\/accounts\/create"/);
  assert.match(script, /"\/api\/vms\/staff\/accounts\/set-active"/);
  assert.match(script, /\/api\/vms\/staff\/accounts\/activity/);
  assert.match(script, /window\.confirm\(confirmation\)/);
});
