import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";

test("staff registration form is hidden by default in dashboard.html", async () => {
  const page = await fs.readFile(new URL("../../../staff/dashboard.html", import.meta.url), "utf8");
  assert.match(page, /id="staff-registration" hidden/);
});

test("staff registration form is revealed only for SECRETARY or COORDINATOR", async () => {
  const source = await fs.readFile(new URL("../staff-dashboard.js", import.meta.url), "utf8");
  assert.match(source, /const canRegisterVisitors = staff\.role === "SECRETARY" \|\| staff\.role === "COORDINATOR"/);
  assert.match(source, /document\.getElementById\("staff-registration"\)\.hidden = !canRegisterVisitors/);
});

test("staff registration form is hidden on logout", async () => {
  const source = await fs.readFile(new URL("../staff-dashboard.js", import.meta.url), "utf8");
  assert.match(source, /document\.getElementById\("staff-registration"\)\.hidden = true/);
});

test("Coordinator-only permissions are preserved", async () => {
  const source = await fs.readFile(new URL("../staff-dashboard.js", import.meta.url), "utf8");
  assert.match(source, /const canManageKiosks = staff\.role === "COORDINATOR"/);
  assert.match(source, /const canManageStaff = staff\.role === "COORDINATOR"/);
});

test("backend staff registration endpoint rejects unauthorized roles", async () => {
  const source = await fs.readFile(new URL("../src/vms.js", import.meta.url), "utf8");
  assert.match(source, /requireRole\(staff, \["SECRETARY", "COORDINATOR"\]\)/);
});

test("generated staff bundle contains the registration gate", async () => {
  const bundle = await fs.readFile(
    new URL("../../../staff/dashboard.bundle.js", import.meta.url),
    "utf8",
  );
  assert.ok(bundle.includes("staff-registration"));
  assert.ok(bundle.includes("SECRETARY"));
});
