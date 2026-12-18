import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import {
  checkInErrorMessage,
  passkeyRegistrationErrorMessage,
  registrationStatusMessage,
} from "../visitor-messages.js";

test("registration without check-in clearly confirms the profile was saved", () => {
  const message = registrationStatusMessage({
    checkedIn: null,
    capacityMessage: "The premises has reached its visitor capacity.",
  });

  assert.match(message, /registration was successful/i);
  assert.match(message, /have not been checked in/i);
  assert.match(message, /The premises has reached its visitor capacity/);
  assert.match(message, /wait until space becomes available/i);
});

test("registration without a backend capacity message uses a clear fallback", () => {
  const message = registrationStatusMessage({ checkedIn: null });
  assert.match(message, /registration was successful/i);
  assert.match(message, /visitor capacity/i);
  assert.match(message, /wait until space becomes available/i);
});

test("registration that also checks in confirms the visitor is checked in", () => {
  assert.equal(
    registrationStatusMessage({ checkedIn: { id: "synthetic-visit" } }),
    "Registration successful. You are checked in.",
  );
});

test("capacity error code is read from error.error and includes the backend message", () => {
  const error = Object.assign(
    new Error("The premises has reached its visitor capacity."),
    { error: "capacity_full" },
  );
  const message = checkInErrorMessage(error);

  assert.match(message, /^Welcome back\./);
  assert.match(message, /The premises has reached its visitor capacity/);
  assert.match(message, /wait until space becomes available/i);
});

test("capacity errors without a backend message use a clear fallback", () => {
  assert.match(
    checkInErrorMessage(Object.assign(new Error("capacity_full"), { error: "capacity_full" })),
    /visitor capacity/i,
  );
});

test("paused-session errors use a safe backend message or visitor-friendly fallback", () => {
  assert.equal(
    checkInErrorMessage(Object.assign(new Error("Check-in resumes shortly."), {
      error: "checkin_paused",
    })),
    "Check-in resumes shortly.",
  );
  assert.match(
    checkInErrorMessage(Object.assign(new Error("checkin_paused"), {
      error: "checkin_paused",
    })),
    /temporarily paused/i,
  );
});

test("unavailable and expired or revoked QR errors receive understandable messages", () => {
  assert.match(
    checkInErrorMessage(Object.assign(new Error("checkin_unavailable"), {
      error: "checkin_unavailable",
    })),
    /not currently available/i,
  );
  assert.match(
    checkInErrorMessage(Object.assign(new Error("valid_qr_required"), {
      error: "valid_qr_required",
    })),
    /current check-in QR code and paired kiosk/i,
  );
});

test("local-demo passkey errors map browser exception names to useful messages", () => {
  assert.match(
    passkeyRegistrationErrorMessage({ name: "ConstraintError" }, true),
    /discoverable passkey/i,
  );
  assert.match(
    passkeyRegistrationErrorMessage({ name: "SecurityError" }, true),
    /origin or RP ID/i,
  );
  assert.match(
    passkeyRegistrationErrorMessage({ name: "NotAllowedError" }, true),
    /cancelled or timed out/i,
  );
});

test("passkey error details remain generic outside demo mode and preserve API errors", () => {
  assert.equal(
    passkeyRegistrationErrorMessage({ name: "ConstraintError" }),
    "Passkey registration could not be confirmed. Check your connection, then try again or continue with your PIN.",
  );
  assert.equal(
    passkeyRegistrationErrorMessage({ name: "NotAllowedError" }),
    "Passkey setup was cancelled. No new passkey was added.",
  );
  assert.equal(
    passkeyRegistrationErrorMessage({ error: "visitor_not_found" }, true),
    "Your sign-in expired. Sign in again before adding a passkey.",
  );
});

test("passkey diagnostics are local-demo gated and log no credential payloads", async () => {
  const source = await fs.readFile(new URL("../visitor.js", import.meta.url), "utf8");
  const diagnostics = source.slice(
    source.indexOf("function passkeyRegistrationDiagnostic"),
    source.indexOf("function show"),
  );
  const registrationHandler = source.slice(
    source.indexOf('document.getElementById("passkey-register").addEventListener'),
    source.indexOf('document.getElementById("checkin-action").addEventListener'),
  );

  assert.match(diagnostics, /if \(!localDemoMode\) return;/);
  assert.match(diagnostics, /name: typeof error\?\.name/);
  assert.match(diagnostics, /message: typeof error\?\.message/);
  assert.match(diagnostics, /code: typeof error\?\.code/);
  assert.match(diagnostics, /stack: typeof error\?\.stack/);
  assert.match(registrationHandler, /options-request-started/);
  assert.match(registrationHandler, /startRegistration-started/);
  assert.match(registrationHandler, /credential-response-converted/);
  assert.match(registrationHandler, /verification-request-started/);
  assert.match(registrationHandler, /verification-succeeded/);
  assert.doesNotMatch(diagnostics, /visitorToken|challengeId|optionsResponse|registrationResponse|publicKey|pin/i);
});

test("successful check-in refresh and checkout confirmation paths remain in the visitor client", async () => {
  const source = await fs.readFile(new URL("../visitor.js", import.meta.url), "utf8");
  const checkInStart = source.indexOf(
    'document.getElementById("checkin-action").addEventListener',
  );
  const checkoutStart = source.indexOf(
    'document.getElementById("checkout-action").addEventListener',
    checkInStart,
  );
  const finishStart = source.indexOf(
    'document.getElementById("finish-action").addEventListener',
    checkoutStart,
  );
  const checkInHandler = source.slice(checkInStart, checkoutStart);
  const checkoutHandler = source.slice(checkoutStart, finishStart);

  assert.match(checkInHandler, /await api\("\/api\/vms\/check-in"/);
  assert.match(checkInHandler, /await refreshStatus\(\)/);
  assert.match(checkoutHandler, /await api\("\/api\/vms\/check-out"/);
  assert.match(checkoutHandler, /YOU ARE CHECKED OUT/);
});

test("visitor session persistence restores and clears tab-scoped credentials", async () => {
  const source = await fs.readFile(new URL("../visitor.js", import.meta.url), "utf8");
  assert.match(source, /const VISITOR_SESSION_STORAGE_KEY = "acmtaani\.visitor-session"/);
  assert.match(source, /sessionStorage\.setItem\(VISITOR_SESSION_STORAGE_KEY/);
  assert.match(source, /sessionStorage\.removeItem\(VISITOR_SESSION_STORAGE_KEY/);
  assert.match(source, /void restoreVisitorSession\(\)/);
  assert.match(source, /clearVisitorState\(\)/);
});

test("visitor registration and returning authentication validate required fields", async () => {
  const source = await fs.readFile(new URL("../visitor.js", import.meta.url), "utf8");
  const page = await fs.readFile(new URL("../../../visitor.html", import.meta.url), "utf8");
  assert.match(source, /form\.reportValidity\(\)/);
  assert.match(source, /Please complete all required fields/);
  assert.match(source, /Enter your phone number and Visitor PIN/);
  assert.match(source, /Enter your phone number to use a passkey/);
  assert.match(source, /visitor_already_registered/);
  assert.match(source, /api\("\/api\/vms\/auth\/pin\/setup"/);
  assert.doesNotMatch(source, /pin: data\.pin,\s*qrToken/);
  assert.match(page, /id="pin-setup-form"/);
  assert.match(page, /name="setupToken"/);
});

test("pending registration explains staff approval and its phone ownership limitation", () => {
  assert.match(
    registrationStatusMessage({ approvalRequired: true }),
    /approve your registration in person.*one-time code.*does not independently verify phone ownership/i,
  );
});

test("the generated visitor bundle contains the updated registration and check-in messages", async () => {
  const bundle = await fs.readFile(
    new URL("../../../vms/visitor.bundle.js", import.meta.url),
    "utf8",
  );

  assert.ok(bundle.includes("Your registration was successful, but you have not been checked in."));
  assert.ok(bundle.includes("Welcome back."));
  assert.ok(bundle.includes("A current check-in QR code and paired kiosk are required."));
  assert.ok(bundle.includes("options-request-started"));
  assert.ok(bundle.includes("credential-response-converted"));
  assert.ok(bundle.includes("No available authenticator supports the required discoverable passkey."));
});
