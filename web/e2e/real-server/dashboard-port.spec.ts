import { test, expect } from './fixtures';

/**
 * Dashboard cases from the mocked dashboard.spec.ts that the harness's
 * real-server dashboard.spec.ts (#2034) neither ports nor lists under
 * "Not ported" (#2035), and its Member Access cases on a real tenant
 * member (memberPage, ruling 1849). The data is the server's; no route is
 * mocked.
 */

test.describe('Dashboard, extra cases', () => {
  test('shows the dashboard sections once the server has answered', async ({ adminPage }) => {
    await adminPage.goto('/dashboard');
    await expect(adminPage.getByRole('heading', { name: 'Tenant Information', exact: true })).toBeVisible();
    await expect(adminPage.getByText('Quick Actions')).toBeVisible();
    await expect(adminPage.getByText('System Health')).toBeVisible();
  });

  test('the Certificates card opens the certificates page', async ({ adminPage }) => {
    await adminPage.goto('/dashboard');
    const card = adminPage
      .locator('a')
      .filter({ has: adminPage.locator('text="Certificates"') })
      .filter({ hasText: /\d+/ })
      .first();
    await expect(card).toBeVisible();
    await expect(card).toHaveAttribute('href', /\/ca\/certificates/);
    await card.click();
    await expect(adminPage).toHaveURL(/\/ca\/certificates/);
  });
});

test.describe('Member Access', () => {
  // The member is invited by the tenant owner: invitation.create checks ownership.
  test.use({ freshOwner: true });

  // memberPage is a real tenant member, registered through the owner's
  // invitation (ruling 1849); its session is the one the server issued.
  test('should load dashboard for tenant members', async ({ memberPage }) => {
    await memberPage.goto('/dashboard');
    await expect(memberPage).toHaveURL(/\/dashboard/);
    await expect(memberPage.getByRole('heading', { name: /dashboard/i })).toBeVisible();
    await expect(memberPage.getByText(/welcome back/i)).toBeVisible();
  });

  test('should display navigation for members', async ({ memberPage }) => {
    // A desktop viewport keeps the sidebar open.
    await memberPage.setViewportSize({ width: 1280, height: 720 });
    await memberPage.goto('/dashboard');
    await expect(memberPage.getByRole('link', { name: 'Dashboard' })).toBeVisible();
    await expect(memberPage.getByRole('button', { name: /devices/i }).first()).toBeVisible();
    await expect(memberPage.getByRole('button', { name: /security/i }).first()).toBeVisible();
    // The member's own Devices group opens to the device list.
    await memberPage.getByRole('button', { name: /devices/i }).first().click();
    await memberPage.getByRole('link', { name: 'All Devices' }).click();
    await expect(memberPage).toHaveURL(/\/devices/);
  });
});
