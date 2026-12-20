import { test, expect } from '@playwright/test';

test('visitor page loads and registration form is visible', async ({ page }) => {
  await page.goto('/visitor.html');
  await expect(page.locator('#register-form')).toBeAttached();
});

test('visitor checkout token is not stored in localStorage', async ({ page }) => {
  await page.goto('/visitor.html');
  const token = await page.evaluate(() => localStorage.getItem('acmtaani.checkout-token'));
  expect(token).toBeNull();
});

test('staff dashboard page loads', async ({ page }) => {
  await page.goto('/staff/dashboard.html');
  await expect(page.locator('#visitor-table')).toBeAttached();
});

test('raw checkout token is not rendered in visitor DOM', async ({ page }) => {
  await page.goto('/visitor.html');
  const html = await page.content();
  expect(html).not.toContain('test-checkout-token-123');
});
