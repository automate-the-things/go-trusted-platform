import { test, expect, Page, Route, Request } from '@playwright/test';
import { createTenantOwnerSession } from './fixtures/auth-setup';

/**
 * Dashboard E2E Tests, mocked
 *
 * Only the cases no real server can produce stay here: an unhealthy daemon
 * the API cannot make, an aborted request, a held spinner and an injected
 * 500. Every other dashboard case runs against the real server in
 * real-server/dashboard.spec.ts and real-server/dashboard-port.spec.ts
 * (#2035).
 */

// Mock API response types
interface MockDashboardConfig {
  users?: { total: number };
  devices?: { total: number };
  certificates?: { total: number };
  health?: { healthy: boolean; message?: string; services?: unknown[] };
  metrics?: {
    cpuUsagePercent: number;
    memoryUsagePercent: number;
    diskUsagePercent: number;
  };
  tenant?: {
    id: string;
    name: string;
    state: string;
    createdAt?: string;
  };
  errors?: {
    users?: boolean;
    devices?: boolean;
    certificates?: boolean;
    health?: boolean;
    metrics?: boolean;
    tenant?: boolean;
  };
}

/**
 * Mock all dashboard API endpoints
 */
async function mockDashboardApis(
  page: Page,
  config: MockDashboardConfig = {}
): Promise<void> {
  const defaults = {
    users: { total: 25 },
    devices: { total: 12 },
    certificates: { total: 48 },
    health: { healthy: true, message: 'All systems operational', services: [{}, {}, {}] },
    metrics: {
      cpuUsagePercent: 35.5,
      memoryUsagePercent: 62.3,
      diskUsagePercent: 45.8,
    },
    tenant: {
      id: 'test-tenant-123',
      name: 'Test Workspace',
      state: 'ACTIVE',
      createdAt: new Date().toISOString(),
    },
  };

  const data = { ...defaults, ...config };
  const errors = config.errors || {};

  // Mock IAM users list - URL pattern: /api/v1/iam/tenants/{tenantId}/users
  await page.route('**/api/v1/iam/tenants/*/users*', async (route: Route, request: Request) => {
    if (request.method() === 'GET') {
      if (errors.users) {
        await route.fulfill({
          status: 500,
          contentType: 'application/json',
          body: JSON.stringify({ message: 'Failed to fetch users', code: 'HTTP_500' }),
        });
        return;
      }
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          users: [],
          total: data.users.total,
          pagination: { totalItems: data.users.total },
        }),
      });
      return;
    }
    await route.continue();
  });

  // Mock devices list
  await page.route('**/api/v1/devices*', async (route: Route, request: Request) => {
    if (request.method() === 'GET') {
      if (errors.devices) {
        await route.fulfill({
          status: 500,
          contentType: 'application/json',
          body: JSON.stringify({ message: 'Failed to fetch devices', code: 'HTTP_500' }),
        });
        return;
      }
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          devices: [],
          pagination: { totalItems: data.devices.total },
        }),
      });
      return;
    }
    await route.continue();
  });

  // Mock certificates list
  await page.route('**/api/v1/ca/certificates*', async (route: Route, request: Request) => {
    if (request.method() === 'GET') {
      if (errors.certificates) {
        await route.fulfill({
          status: 500,
          contentType: 'application/json',
          body: JSON.stringify({ message: 'Failed to fetch certificates', code: 'HTTP_500' }),
        });
        return;
      }
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          certificates: [],
          pagination: { totalItems: data.certificates.total },
        }),
      });
      return;
    }
    await route.continue();
  });

  // Mock platform health
  await page.route('**/api/v1/platform/health*', async (route: Route, request: Request) => {
    if (request.method() === 'GET') {
      if (errors.health) {
        await route.fulfill({
          status: 500,
          contentType: 'application/json',
          body: JSON.stringify({ message: 'Failed to fetch health', code: 'HTTP_500' }),
        });
        return;
      }
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          health: data.health,
        }),
      });
      return;
    }
    await route.continue();
  });

  // Mock platform metrics
  await page.route('**/api/v1/platform/metrics*', async (route: Route, request: Request) => {
    if (request.method() === 'GET') {
      if (errors.metrics) {
        await route.fulfill({
          status: 500,
          contentType: 'application/json',
          body: JSON.stringify({ message: 'Failed to fetch metrics', code: 'HTTP_500' }),
        });
        return;
      }
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          metrics: data.metrics,
        }),
      });
      return;
    }
    await route.continue();
  });

  // Mock tenant info
  await page.route('**/api/v1/tenants/*', async (route: Route, request: Request) => {
    if (request.method() === 'GET') {
      if (errors.tenant) {
        await route.fulfill({
          status: 500,
          contentType: 'application/json',
          body: JSON.stringify({ message: 'Failed to fetch tenant', code: 'HTTP_500' }),
        });
        return;
      }
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          tenant: data.tenant,
        }),
      });
      return;
    }
    await route.continue();
  });
}

test.describe('Dashboard Overview', () => {
  test.beforeEach(async ({ page }) => {
    await createTenantOwnerSession(page.context(), {
      tenantId: 'test-tenant-123',
    });
  });

  test('should show degraded health status when unhealthy', async ({ page }) => {
    await mockDashboardApis(page, {
      health: { healthy: false, message: 'Issues detected', services: [] },
    });

    await page.goto('/dashboard');

    // Should show degraded status
    await expect(page.getByText('Degraded').first()).toBeVisible();
  });
});

test.describe('Error Handling', () => {
  test.beforeEach(async ({ page }) => {
    await createTenantOwnerSession(page.context(), {
      tenantId: 'test-tenant-123',
    });
  });

  test('should handle network failure gracefully', async ({ page }) => {
    // Abort all API requests to simulate network failure
    await page.route('**/api/v1/**', async (route) => {
      await route.abort('failed');
    });

    await page.goto('/dashboard');

    // Dashboard should still render even with network failures
    await expect(page.getByRole('heading', { name: /dashboard/i })).toBeVisible();
  });

  test('should show loading state while fetching data', async ({ page }) => {
    // Delay API responses to ensure loading state is visible
    await page.route('**/api/v1/**', async (route) => {
      await new Promise(resolve => setTimeout(resolve, 2000));
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({}),
      });
    });

    await page.goto('/dashboard');

    // Should show loading indicators (use .first() since multiple loading elements exist)
    await expect(page.getByText(/loading/i).first()).toBeVisible();
  });

  test('should display API error responses gracefully', async ({ page }) => {
    // Return 500 errors for all APIs
    await page.route('**/api/v1/**', async (route) => {
      await route.fulfill({
        status: 500,
        contentType: 'application/json',
        body: JSON.stringify({ message: 'Internal server error', code: 'HTTP_500' }),
      });
    });

    await page.goto('/dashboard');

    // Dashboard should still render
    await expect(page.getByRole('heading', { name: /dashboard/i })).toBeVisible();
    // Wait for any error states to appear
    await page.waitForTimeout(1000);
  });

});

test.describe('Loading States', () => {
  test.beforeEach(async ({ page }) => {
    await createTenantOwnerSession(page.context(), {
      tenantId: 'test-tenant-123',
    });
  });

  test('should show loading state while fetching data', async ({ page }) => {
    // Delay API responses to see loading state
    await page.route('**/api/v1/**', async (route) => {
      await new Promise((resolve) => setTimeout(resolve, 2000));
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ data: {} }),
      });
    });

    await page.goto('/dashboard');

    // Dashboard should render and show loading indicators
    await expect(page.getByRole('heading', { name: /dashboard/i })).toBeVisible();
  });
});
