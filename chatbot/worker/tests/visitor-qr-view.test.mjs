import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";

test("QR instruction screen is present in visitor.html", async () => {
  const page = await fs.readFile(new URL("../../../visitor.html", import.meta.url), "utf8");
  assert.match(page, /id="qr-guide"/);
  assert.match(page, /Welcome to American Corner Mtaani!/);
  assert.match(page, /scan the current Visitor Check-In QR code/);
  assert.match(page, /id="qr-how-to"/);
  assert.match(page, /id="qr-how-to-details"/);
});

test("visitor.js shows the QR instruction screen only without a QR token", async () => {
  const source = await fs.readFile(new URL("../visitor.js", import.meta.url), "utf8");
  assert.match(source, /function hasQrToken\(\)/);
  assert.match(source, /return Boolean\(qrToken\)/);
  assert.match(source, /if \(!hasQrToken\(\)\) show\("qr-guide"\)/);
});

test("empty QR parameter is treated as missing", async () => {
  const source = await fs.readFile(new URL("../visitor.js", import.meta.url), "utf8");
  assert.match(source, /const qrToken = new URLSearchParams\(location\.search\)\.get\("qr"\) \|\| new URLSearchParams\(location\.search\)\.get\("checkin"\) \|\| ""/);
  assert.match(source, /return Boolean\(qrToken\)/);
});

test("QR token remains available to existing registration logic", async () => {
  const source = await fs.readFile(new URL("../visitor.js", import.meta.url), "utf8");
  assert.match(source, /qrToken,/);
  assert.match(source, /api\("\/api\/vms\/register"/);
});

test("QR instruction toggle opens and closes the details", async () => {
  const source = await fs.readFile(new URL("../visitor.js", import.meta.url), "utf8");
  assert.match(source, /document\.getElementById\("qr-how-to"\)\?\.addEventListener/);
  assert.match(source, /details\.hidden = !details\.hidden/);
});

test("existing visitor views remain declared after QR entry", async () => {
  const source = await fs.readFile(new URL("../visitor.js", import.meta.url), "utf8");
  for (const view of ["welcome", "register", "pin-setup", "returning", "status", "request", "events"]) {
    assert.match(source, new RegExp(`"${view}"`));
  }
});

test("generated bundle contains the QR instruction behaviour", async () => {
  const bundle = await fs.readFile(
    new URL("../../../vms/visitor.bundle.js", import.meta.url),
    "utf8",
  );
  assert.ok(bundle.includes("qr-guide"));
  assert.ok(bundle.includes("qr-how-to"));
});
