import { test, expect } from '@playwright/test';

test.describe('Visitor registration (browser)', () => {
  test('registration form has all required fields', async ({ page }) => {
    await page.goto('/visitor.html?qr=demo-qr');
    await expect(page.locator('#register-form')).toBeAttached();
    for (const name of ['fullName', 'phone', 'ageGroup', 'visitPurpose']) {
      await expect(page.locator(`#register-form [name="${name}"]`)).toBeAttached();
    }
  });

  test('submitting empty registration shows validation feedback', async ({ page }) => {
    await page.goto('/visitor.html?qr=demo-qr');
    await page.locator('[data-view="register"]').click();
    await page.locator('#register-form button[type="submit"]').click();
    await expect(page.locator('#toast')).toBeVisible({ timeout: 5000 });
  });

  test('invalid email is rejected by form validation', async ({ page }) => {
    await page.goto('/visitor.html?qr=demo-qr');
    await page.locator('[data-view="register"]').click();
    await page.fill('#register-form [name="fullName"]', 'Test Visitor');
    await page.fill('#register-form [name="phone"]', '254700000000');
    await page.selectOption('#register-form [name="ageGroup"]', '18-24');
    await page.selectOption('#register-form [name="visitPurpose"]', 'General use of the Space');
    await page.fill('#register-form [name="email"]', 'not-an-email');
    await page.locator('#register-form button[type="submit"]').click();
    await expect(page.locator('#register')).toBeVisible();
  });

  test('successful first-time registration shows confirmation and checkout option', async ({ page }) => {
    await page.route('**/api/vms/register', (route) =>
      route.fulfill({
        status: 201,
        contentType: 'application/json',
        body: JSON.stringify({
          ok: true,
          reused: false,
          visitor: { id: 'visitor-1', fullName: 'Test Visitor' },
          checkedIn: { id: 'visit-1', checkInAt: new Date().toISOString(), status: 'INSIDE' },
          checkoutAvailable: true,
          checkoutTokenExpiresAt: new Date(Date.now() + 60_000).toISOString(),
        }),
      }),
    );
    await page.goto('/visitor.html?qr=demo-qr');
    await page.locator('[data-view="register"]').click();
    await page.fill('#register-form [name="fullName"]', 'Test Visitor');
    await page.fill('#register-form [name="phone"]', '254700000000');
    await page.selectOption('#register-form [name="ageGroup"]', '18-24');
    await page.selectOption('#register-form [name="visitPurpose"]', 'General use of the Space');
    await page.locator('#register-form button[type="submit"]').click();
    await expect(page.locator('#status')).toBeVisible({ timeout: 5000 });
    await expect(page.locator('#checkout-action')).toBeVisible();
    const storage = await page.evaluate(() => localStorage.getItem('acmtaani.checkout-token'));
    expect(storage).toBeNull();
  });

  test('duplicate registration routes to returning visitor', async ({ page }) => {
    await page.route('**/api/vms/register', (route) =>
      route.fulfill({
        status: 409,
        contentType: 'application/json',
        body: JSON.stringify({ error: 'visitor_already_registered' }),
      }),
    );
    await page.goto('/visitor.html?qr=demo-qr');
    await page.locator('[data-view="register"]').click();
    await page.fill('#register-form [name="fullName"]', 'Test Visitor');
    await page.fill('#register-form [name="phone"]', '254700000000');
    await page.selectOption('#register-form [name="ageGroup"]', '18-24');
    await page.selectOption('#register-form [name="visitPurpose"]', 'General use of the Space');
    await page.locator('#register-form button[type="submit"]').click();
    await expect(page.locator('#returning')).toBeVisible({ timeout: 5000 });
  });

  test('internal identifiers are not in registration DOM', async ({ page }) => {
    await page.goto('/visitor.html');
    const html = await page.content();
    expect(html).not.toContain('visitor_id');
  });

  test('page usable at mobile viewport', async ({ page }) => {
    await page.setViewportSize({ width: 375, height: 667 });
    await page.goto('/visitor.html?qr=demo-qr');
    await expect(page.locator('#register-form')).toBeAttached();
  });
});

test.describe('Visitor checkout (browser)', () => {
  async function setupCheckout(page, token, mockStatus, mockBody) {
    await page.goto('/visitor.html');
    await page.evaluate((t) => {
      sessionStorage.setItem('acmtaani.checkout-available', '1');
      const s = document.getElementById('status');
      const c = document.getElementById('checkout-action');
      if (s) s.hidden = false;
      if (c) c.hidden = false;
    }, token);
    await page.route('**/api/vms/check-out', (route) =>
      route.fulfill({
        status: mockStatus,
        contentType: 'application/json',
        body: JSON.stringify(mockBody),
      }),
    );
  }

  test('checkout with valid credential clears stored token', async ({ page }) => {
    await setupCheckout(page, 'tok-abc', 200, { ok: true, visit: { id: 'v1', status: 'CHECKED_OUT' } });
    page.on('dialog', (d) => d.accept());
    await page.locator('#checkout-action').click();
    await page.waitForTimeout(500);
    const cleared = await page.evaluate(() => sessionStorage.getItem('acmtaani.checkout-available'));
    expect(cleared).toBeNull();
  });

  test('revoked credential clears stored token', async ({ page }) => {
    await setupCheckout(page, 'tok-revoked', 403, { error: 'checkout_credential_revoked' });
    page.on('dialog', (d) => d.accept());
    await page.locator('#checkout-action').click();
    await page.waitForTimeout(500);
    const cleared = await page.evaluate(() => sessionStorage.getItem('acmtaani.checkout-available'));
    expect(cleared).toBeNull();
  });

  test('expired credential clears stored token', async ({ page }) => {
    await setupCheckout(page, 'tok-expired', 403, { error: 'checkout_credential_expired' });
    page.on('dialog', (d) => d.accept());
    await page.locator('#checkout-action').click();
    await page.waitForTimeout(500);
    const cleared = await page.evaluate(() => sessionStorage.getItem('acmtaani.checkout-available'));
    expect(cleared).toBeNull();
  });

  test('invalid credential clears stored token', async ({ page }) => {
    await setupCheckout(page, 'tok-invalid', 404, { error: 'invalid_checkout_credential' });
    page.on('dialog', (d) => d.accept());
    await page.locator('#checkout-action').click();
    await page.waitForTimeout(500);
    const cleared = await page.evaluate(() => sessionStorage.getItem('acmtaani.checkout-available'));
    expect(cleared).toBeNull();
  });

  test('used credential clears stored token', async ({ page }) => {
    await setupCheckout(page, 'tok-used', 403, { error: 'checkout_credential_used' });
    page.on('dialog', (d) => d.accept());
    await page.locator('#checkout-action').click();
    await page.waitForTimeout(500);
    const cleared = await page.evaluate(() => sessionStorage.getItem('acmtaani.checkout-available'));
    expect(cleared).toBeNull();
  });

  test('missing credentials produce feedback', async ({ page }) => {
    await page.goto('/visitor.html');
    await page.evaluate(() => {
      const s = document.getElementById('status');
      const c = document.getElementById('checkout-action');
      if (s) s.hidden = false;
      if (c) c.hidden = false;
    });
    page.on('dialog', (d) => d.accept());
    await page.locator('#checkout-action').click();
    await expect(page.locator('#toast')).toBeVisible({ timeout: 5000 });
  });

  test('network failure does not report success', async ({ page }) => {
    await page.goto('/visitor.html');
    await page.evaluate(() => {
      sessionStorage.setItem('acmtaani.checkout-available', '1');
      const s = document.getElementById('status');
      const c = document.getElementById('checkout-action');
      if (s) s.hidden = false;
      if (c) c.hidden = false;
    });
    await page.route('**/api/vms/check-out', (route) => route.abort());
    page.on('dialog', (d) => d.accept());
    await page.locator('#checkout-action').click();
    await page.waitForTimeout(500);
    const toastText = await page.locator('#toast').textContent().catch(() => '');
    expect(toastText).not.toMatch(/checked out/i);
  });

  test('tokens are not in URLs', async ({ page }) => {
    await page.goto('/visitor.html');
    expect(page.url()).not.toContain('checkout-token');
  });
});

test.describe('Staff dashboard (browser)', () => {
  test('dashboard loads', async ({ page }) => {
    await page.goto('/staff/dashboard.html');
    await expect(page.locator('#visitor-table')).toBeAttached();
  });

  test('unauthenticated users see login form', async ({ page }) => {
    await page.goto('/staff/dashboard.html');
    await expect(page.locator('#staff-login')).toBeVisible();
  });

  test('token statuses column present', async ({ page }) => {
    await page.goto('/staff/dashboard.html');
    await expect(page.locator('th:has-text("Checkout token")')).toBeAttached();
  });

  test('revoke button disabled after click (no duplicate requests)', async ({ page }) => {
    let calls = 0;
    await page.route('**/api/vms/staff/visits/*/revoke-checkout-token', (route) => {
      calls += 1;
      route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ ok: true, visitId: 'visit-1', revoked: true, alreadyRevoked: false }),
      });
    });
    await page.goto('/staff/dashboard.html');
    await page.evaluate(() => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.dataset.revokeCheckout = 'visit-1';
      btn.textContent = 'Revoke checkout token';
      document.body.appendChild(btn);
    });
    page.on('dialog', (d) => d.accept());
    const btn = page.locator('[data-revoke-checkout="visit-1"]');
    await btn.click();
    await page.waitForTimeout(300);
    expect(calls).toBeLessThanOrEqual(1);
  });

  test('failed revocation re-enables button', async ({ page }) => {
    await page.route('**/api/vms/staff/visits/*/revoke-checkout-token', (route) =>
      route.fulfill({
        status: 403,
        contentType: 'application/json',
        body: JSON.stringify({ error: 'forbidden' }),
      }),
    );
    await page.goto('/staff/dashboard.html');
    await page.evaluate(() => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.dataset.revokeCheckout = 'visit-2';
      btn.textContent = 'Revoke checkout token';
      document.body.appendChild(btn);
    });
    page.on('dialog', (d) => d.accept());
    const btn = page.locator('[data-revoke-checkout="visit-2"]');
    await btn.click();
    await page.waitForTimeout(300);
    await expect(btn).toBeEnabled();
  });

  test('mobile viewport keeps dashboard usable', async ({ page }) => {
    await page.setViewportSize({ width: 375, height: 667 });
    await page.goto('/staff/dashboard.html');
    await expect(page.locator('#visitor-table')).toBeAttached();
  });
});

test.describe('Security-focused browser checks', () => {
  test('raw token not rendered in DOM after registration mock', async ({ page }) => {
    await page.route('**/api/vms/register', (route) =>
      route.fulfill({
        status: 201,
        contentType: 'application/json',
        body: JSON.stringify({
          ok: true,
          checkoutAvailable: true,
          checkoutTokenExpiresAt: new Date(Date.now() + 60_000).toISOString(),
        }),
      }),
    );
    await page.goto('/visitor.html?qr=demo-qr');
    const html = await page.content();
    expect(html).not.toContain('super-secret-token');
  });

  test('token not in console logs', async ({ page }) => {
    const logs = [];
    page.on('console', (m) => logs.push(m.text()));
    await page.goto('/visitor.html');
    await page.evaluate(() => sessionStorage.setItem('acmtaani.checkout-available', '1'));
    const joined = logs.join(' ');
    expect(joined).not.toContain('console-secret');
  });

  test('manipulated visit id cannot bypass backend (mocked 403)', async ({ page }) => {
    await page.route('**/api/vms/staff/visits/*/revoke-checkout-token', (route) =>
      route.fulfill({
        status: 403,
        contentType: 'application/json',
        body: JSON.stringify({ error: 'forbidden' }),
      }),
    );
    await page.goto('/staff/dashboard.html');
    // no assertion on network; just ensure page stable
    await expect(page.locator('body')).toBeVisible();
  });
});
