import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";

test("visitor self-registration route exists", async () => {
  const source = await fs.readFile(new URL("../src/vms.js", import.meta.url), "utf8");
  assert.match(source, /url\.pathname === "\/api\/vms\/register"/);
  assert.match(source, /mode: "visitor_self_checkin"/);
});

test("staff-assisted registration route requires staff auth", async () => {
  const source = await fs.readFile(new URL("../src/vms.js", import.meta.url), "utf8");
  assert.match(source, /url\.pathname === "\/api\/vms\/staff\/register"/);
  assert.match(source, /getStaff\(env, request\)/);
  assert.match(source, /requireRole\(staff, \["SECRETARY", "COORDINATOR"\]\)/);
  assert.match(source, /mode: "staff_assisted_checkin"/);
});

test("registerVisitor supports both modes", async () => {
  const source = await fs.readFile(new URL("../src/vms.js", import.meta.url), "utf8");
  assert.match(source, /options\.mode === "staff_assisted_checkin"/);
  assert.match(source, /visitor_self_checkin/);
  assert.match(source, /staff_assisted_checkin/);
});

test("visitor self-registration requires a valid QR token", async () => {
  const source = await fs.readFile(new URL("../src/vms.js", import.meta.url), "utf8");
  const fn = source.slice(source.indexOf("async function registerVisitor"), source.indexOf("async function authenticatePin"));
  assert.match(fn, /validateQr\(env, text\(body\.qrToken, 200\)\)/);
  assert.match(fn, /valid_qr_required/);
});

test("staff-assisted path does not require a QR token", async () => {
  const source = await fs.readFile(new URL("../src/vms.js", import.meta.url), "utf8");
  const fn = source.slice(source.indexOf("async function registerVisitor"), source.indexOf("async function authenticatePin"));
  assert.match(fn, /mode === "visitor_self_checkin" \? text\(body\.qrToken, 200\) : ""/);
});

test("staff identity is recorded in audit for staff-assisted registration", async () => {
  const source = await fs.readFile(new URL("../src/vms.js", import.meta.url), "utf8");
  const fn = source.slice(source.indexOf("async function registerVisitor"), source.indexOf("async function authenticatePin"));
  assert.match(fn, /audit\(env, "staff", staff\.id, "visitor\.registered"/);
  assert.match(fn, /staff_assisted_checkin/);
});

test("check-in no longer requires a paired kiosk when QR is valid", async () => {
  const source = await fs.readFile(new URL("../src/vms.js", import.meta.url), "utf8");
  const fn = source.slice(source.indexOf("async function performCheckIn"), source.indexOf("async function performCheckOut"));
  assert.match(fn, /validateCheckInSession\(session, kioskId, qr\?\.session_id === session\?\.id, false\)/);
});
