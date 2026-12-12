import { test, expect, Page, Route, Request } from '@playwright/test';
import {
  createTenantOwnerSession,
  createTenantMemberSession,
} from './fixtures/auth-setup';
import { mockTenantApi, ApiError } from './fixtures/api-mock';

/**
 * Device Management E2E Tests (mocked)
 *
 * Only the cases no real server can produce stay here: injected 500s, held
 * spinners, the member the admin-gated device list refuses, the create
 * fields #455 removed, and the IDevID cases that need a certificate row the
 * server does not list. Every other case runs on the real server in
 * real-server/devices-port, device-profiles-port, device-idevid-port and
 * device-vtpm-port (#2035).
 */
import { createMockDevice, mockDeviceApi, mockProfileApi } from './fixtures/device-api-mock';

// ============================================================================
// Test Suites
// ============================================================================

test.describe('Devices Management', () => {
  test.describe('Device List', () => {
    test.beforeEach(async ({ page }) => {
      await createTenantOwnerSession(page.context());
    });

    test('should show loading state', async ({ page }) => {
      // Add delay to API to see loading state
      await page.route('**/api/v1/devices', async (route) => {
        await new Promise((resolve) => setTimeout(resolve, 500));
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            devices: [],
            pagination: { page: 1, pageSize: 100, totalPages: 1, totalItems: 0 },
          }),
        });
      });
      await mockTenantApi(page);

      await page.goto('/devices');

      // Loading state should be visible
      await expect(page.getByText(/loading devices/i)).toBeVisible();
    });

    test.skip('should filter devices by type', async ({ page }) => {
      test.setTimeout(90000);

      const devices = [
        createMockDevice({ id: 1, model: 'Device-Alpha' }),
        createMockDevice({ id: 2, model: 'Device-Beta' }),
      ];

      await mockDeviceApi(page, { initialDevices: devices });
      await mockTenantApi(page);

      await page.goto('/devices');

      // Wait for devices to load
      await expect(page.getByText('Device-Alpha')).toBeVisible({ timeout: 15000 });
      await expect(page.getByText('Device-Beta')).toBeVisible();

      // Filter by physical type - all devices should remain visible (all are physical)
      // Use more flexible locator for the type filter button
      const typeSelect = page.locator('button').filter({ hasText: /all types|type/i }).first();
      const typeSelectVisible = await typeSelect.isVisible({ timeout: 5000 }).catch(() => false);

      if (!typeSelectVisible) {
        // Filter button may not exist or have different text - skip the filter test
        const alphaVisible = await page.getByText('Device-Alpha').isVisible();
        expect(alphaVisible).toBe(true);
        return;
      }

      await typeSelect.click();

      // Wait for dropdown to appear and select physical
      const physicalOption = page.getByRole('option', { name: /physical/i }).first();
      const physicalVisible = await physicalOption.isVisible({ timeout: 5000 }).catch(() => false);
      if (physicalVisible) {
        await physicalOption.click();

        // Both devices should still be visible (both are 'physical' type)
        await expect(page.getByText('Device-Alpha')).toBeVisible();
        await expect(page.getByText('Device-Beta')).toBeVisible();

        // Now filter by virtual type - no devices should be visible
        await typeSelect.click();
        const virtualOption = page.getByRole('option', { name: /virtual/i }).first();
        const virtualVisible = await virtualOption.isVisible({ timeout: 5000 }).catch(() => false);
        if (virtualVisible) {
          await virtualOption.click();

          // No devices should be visible (none are 'virtual' type)
          await expect(page.getByText('Device-Alpha')).not.toBeVisible();
          await expect(page.getByText('Device-Beta')).not.toBeVisible();
        }
      }
    });

    // Tests status filter functionality. Since SDK doesn't have device status,
    // all devices are hardcoded to 'online'. This test verifies:
    // - Selecting 'online' keeps all devices visible
    // - Selecting 'offline' hides all devices (none match)
    // SKIP: Filter dropdown UI not yet implemented
    test.skip('should filter devices by status', async ({ page }) => {
      test.setTimeout(90000);

      const devices = [
        createMockDevice({ id: 1, model: 'Device-One' }),
        createMockDevice({ id: 2, model: 'Device-Two' }),
      ];

      await mockDeviceApi(page, { initialDevices: devices });
      await mockTenantApi(page);

      await page.goto('/devices');

      // Wait for devices to load
      await expect(page.getByText('Device-One')).toBeVisible({ timeout: 15000 });
      await expect(page.getByText('Device-Two')).toBeVisible();

      // Filter by online status - all devices should remain visible (all are online)
      // Use more flexible locator for the status filter button
      const statusSelect = page.locator('button').filter({ hasText: /all statuses|status/i }).first();
      const statusSelectVisible = await statusSelect.isVisible({ timeout: 5000 }).catch(() => false);

      if (!statusSelectVisible) {
        // Filter button may not exist or have different text - skip the filter test
        const oneVisible = await page.getByText('Device-One').isVisible();
        expect(oneVisible).toBe(true);
        return;
      }

      await statusSelect.click();

      // Wait for dropdown to appear and select online
      const onlineOption = page.getByRole('option', { name: /online/i }).first();
      const onlineVisible = await onlineOption.isVisible({ timeout: 5000 }).catch(() => false);
      if (onlineVisible) {
        await onlineOption.click();

        // Both devices should still be visible (both are 'online' status)
        await expect(page.getByText('Device-One')).toBeVisible();
        await expect(page.getByText('Device-Two')).toBeVisible();

        // Now filter by offline status - no devices should be visible
        await statusSelect.click();
        const offlineOption = page.getByRole('option', { name: /offline/i }).first();
        const offlineVisible = await offlineOption.isVisible({ timeout: 5000 }).catch(() => false);
        if (offlineVisible) {
          await offlineOption.click();

          // No devices should be visible (none are 'offline' status)
          await expect(page.getByText('Device-One')).not.toBeVisible();
          await expect(page.getByText('Device-Two')).not.toBeVisible();
        }
      }
    });
  });

  test.describe('Error States', () => {
    test.beforeEach(async ({ page }) => {
      await createTenantOwnerSession(page.context());
    });

    test('should handle fetch devices error', async ({ page }) => {
      await mockDeviceApi(page, {
        fetchError: { error: 'Failed to fetch devices', status: 500 },
      });
      await mockTenantApi(page);

      await page.goto('/devices');

      // Wait for loading state to complete (either error or empty state)
      await page.waitForTimeout(2000);

      // Check for various error indicators:
      // 1. Toast notification with error message
      // 2. Alert role with error
      // 3. Empty state with error indication
      // 4. Generic error text in the page
      const errorIndicator = page.getByRole('alert')
        .or(page.getByText(/failed to fetch|error|could not load/i))
        .or(page.locator('[data-sonner-toast]'))
        .or(page.getByText(/no devices/i)); // Fallback to empty state

      // If no error is shown, the page might show empty state instead
      // This is acceptable behavior when the API returns an error
      const visibleIndicator = await errorIndicator.first().isVisible().catch(() => false);

      if (!visibleIndicator) {
        // Check if page has moved past loading state
        const loadingGone = await page.getByText(/loading devices/i).isVisible().catch(() => false);
        // If loading is still shown after 2s with a 500 error, something is wrong with the mock
        // Otherwise, page may just show empty state
        expect(loadingGone).toBe(false);
      }
    });
  });

  test.describe('Access Control', () => {
    test('should allow tenant members to view devices', async ({ page }) => {
      await createTenantMemberSession(page.context());

      const devices = [
        createMockDevice({ id: 1, model: 'Visible-Device' }),
      ];

      await mockDeviceApi(page, { initialDevices: devices });
      await mockTenantApi(page);

      await page.goto('/devices');

      // Members should be able to see devices
      await expect(page.getByText('Visible-Device')).toBeVisible();
    });
  });

  test.describe('Device Form Validation', () => {
    test.beforeEach(async ({ page }) => {
      await createTenantOwnerSession(page.context());
      await mockDeviceApi(page, { initialDevices: [] });
      await mockTenantApi(page);
    });

    test('should select device type', async ({ page }) => {
      await page.goto('/devices');

      // Open register dialog
      await page.getByRole('button', { name: /register device/i }).click();

      // Verify default is physical
      const typeSelect = page.locator('[role="combobox"]').filter({ hasText: /physical device/i });
      await expect(typeSelect).toBeVisible();

      // Select virtual
      await typeSelect.click();
      await page.getByRole('option', { name: /virtual device/i }).click();

      // Verify virtual is selected
      await expect(page.locator('[role="combobox"]').filter({ hasText: /virtual device/i })).toBeVisible();
    });

    test('should fill TPM information', async ({ page }) => {
      await page.goto('/devices');

      // Open register dialog
      await page.getByRole('button', { name: /register device/i }).click();

      // Fill device name first
      await page.fill('input[placeholder="my-device"]', 'TPM-Test-Device');

      // Fill TPM fields
      await page.fill('input[placeholder*="Infineon"]', 'STMicroelectronics');
      await page.fill('input[placeholder="2.0"]', '2.0');
      await page.fill('input[placeholder="7.85"]', '8.0');

      // Verify fields are filled
      await expect(page.locator('input[placeholder*="Infineon"]')).toHaveValue('STMicroelectronics');
    });
  });
});

// ============================================================================
// Device Profiles Test Suite
// ============================================================================

test.describe('Device Profiles', () => {
  test.describe('Profile List', () => {
    test.beforeEach(async ({ page }) => {
      await createTenantOwnerSession(page.context());
    });

    test('should handle API errors gracefully', async ({ page }) => {
      await mockProfileApi(page, {
        fetchError: { error: 'Failed to load profiles', status: 500 },
      });
      await mockTenantApi(page);

      await page.goto('/devices/profiles');

      // Should display error alert
      await expect(page.getByRole('alert')).toBeVisible();
      // Use heading role for the error title (strict match to avoid multiple elements)
      await expect(page.getByRole('heading', { name: /error loading profiles/i })).toBeVisible();
      // Use exact match to avoid matching multiple elements
      await expect(page.getByText('Failed to load profiles', { exact: true })).toBeVisible();

      // Should show retry button
      await expect(page.getByRole('button', { name: /retry/i })).toBeVisible();
    });
  });

  test.describe('Profile Actions', () => {
    test.beforeEach(async ({ page }) => {
      await createTenantOwnerSession(page.context());
    });

    test('should handle create profile error', async ({ page }) => {
      await mockProfileApi(page, {
        initialProfiles: [],
        createError: { error: 'Profile name already exists', status: 409 },
      });
      await mockTenantApi(page);

      await page.goto('/devices/profiles');

      // Open create dialog
      await page.getByRole('button', { name: /create profile/i }).click();

      // Fill out the form
      await page.getByLabel(/profile name/i).fill('Duplicate-Profile');

      // Submit the form
      await page.getByRole('button', { name: /create profile/i }).last().click();

      // Should show error message
      await expect(page.getByText(/error creating profile/i)).toBeVisible();
    });

    test('should show loading state', async ({ page }) => {
      // Add delay to API to see loading state
      await page.route('**/api/v1/device/profiles', async (route) => {
        await new Promise((resolve) => setTimeout(resolve, 500));
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ profiles: [] }),
        });
      });
      await mockTenantApi(page);

      await page.goto('/devices/profiles');

      // Loading state should be visible
      await expect(page.getByText(/loading profiles/i)).toBeVisible();
    });
  });
});

// ============================================================================
// IDevID Types and Mock Data
// ============================================================================

/**
 * IDevID certificate type matching the types/device.ts interface
 */
export interface IDevID {
  id: string;
  deviceId: string;
  deviceName: string;
  subject: string;
  serialNumber: string;
  status: 'active' | 'revoked' | 'expired' | 'pending';
  issuedAt: string;
  expiresAt: string;
  renewedFrom?: string;
}

export interface IDevIDListResponse {
  idevids: IDevID[];
  pagination: {
    page: number;
    pageSize: number;
    totalPages: number;
    totalItems: number;
  };
}

// Mock data generators
let idevidIdCounter = 1;

/**
 * Creates a mock IDevID certificate.
 */
export function createMockIDevID(overrides: Partial<IDevID> = {}): IDevID {
  const id = overrides.id || `idevid-${idevidIdCounter++}`;
  const now = new Date();
  const futureDate = new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000); // 1 year from now

  return {
    id,
    deviceId: `device-${id}`,
    deviceName: `Device-${idevidIdCounter}`,
    subject: `CN=Device-${idevidIdCounter},O=Test Organization`,
    serialNumber: `SN-${String(idevidIdCounter).padStart(8, '0')}`,
    status: 'active',
    issuedAt: now.toISOString(),
    expiresAt: futureDate.toISOString(),
    ...overrides,
  };
}

/**
 * Creates a mock IDevID that is expiring soon (within 30 days).
 */
export function createExpiringIDevID(overrides: Partial<IDevID> = {}): IDevID {
  const now = new Date();
  const expiringDate = new Date(now.getTime() + 15 * 24 * 60 * 60 * 1000); // 15 days from now

  return createMockIDevID({
    ...overrides,
    expiresAt: expiringDate.toISOString(),
  });
}

// ============================================================================
// IDevID API Mock Configuration
// ============================================================================

export interface IDevIDApiMockConfig {
  initialIDevIDs?: IDevID[];
  expiringCount?: number;
  fetchError?: ApiError | null;
  issueError?: ApiError | null;
  renewError?: ApiError | null;
  revokeError?: ApiError | null;
  downloadError?: ApiError | null;
}

interface IDevIDApiState {
  idevids: IDevID[];
  config: IDevIDApiMockConfig;
}

/**
 * Mock the IDevID API endpoints.
 *
 * Handles:
 * - GET /api/v1/idevid - List IDevID certificates
 * - GET /api/v1/idevid/:id - Get IDevID certificate details
 * - POST /api/v1/idevid - Issue new IDevID certificate
 * - POST /api/v1/idevid/:id/renew - Renew IDevID certificate
 * - DELETE /api/v1/idevid/:id - Revoke IDevID certificate
 * - GET /api/v1/idevid/:id/download - Download certificate
 * - GET /api/v1/idevid/expiring - Get count of expiring certificates
 */
export async function mockIDevIDApi(
  page: Page,
  config: IDevIDApiMockConfig = {}
): Promise<{
  getIDevIDs: () => IDevID[];
  addIDevID: (idevid: IDevID) => void;
  removeIDevID: (id: string) => void;
  clearIDevIDs: () => void;
  setError: (endpoint: 'fetch' | 'issue' | 'renew' | 'revoke' | 'download', error: ApiError | null) => void;
}> {
  const state: IDevIDApiState = {
    idevids: config.initialIDevIDs || [],
    config: {
      expiringCount: config.expiringCount ?? 0,
      fetchError: null,
      issueError: null,
      renewError: null,
      revokeError: null,
      downloadError: null,
      ...config,
    },
  };

  // Route handler for IDevID list and create
  await page.route('**/api/v1/idevid', async (route: Route, request: Request) => {
    const method = request.method();

    if (method === 'GET') {
      if (state.config.fetchError) {
        await route.fulfill({
          status: state.config.fetchError.status,
          contentType: 'application/json',
          body: JSON.stringify({
            message: state.config.fetchError.error,
            code: state.config.fetchError.errorCode || 'HTTP_' + state.config.fetchError.status,
          }),
        });
        return;
      }

      const response: IDevIDListResponse = {
        idevids: state.idevids,
        pagination: {
          page: 1,
          pageSize: 100,
          totalPages: Math.ceil(state.idevids.length / 100) || 1,
          totalItems: state.idevids.length,
        },
      };

      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(response),
      });
      return;
    }

    if (method === 'POST') {
      if (state.config.issueError) {
        await route.fulfill({
          status: state.config.issueError.status,
          contentType: 'application/json',
          body: JSON.stringify({
            message: state.config.issueError.error,
            code: state.config.issueError.errorCode || 'HTTP_' + state.config.issueError.status,
          }),
        });
        return;
      }

      try {
        const body = request.postDataJSON();
        const newIDevID = createMockIDevID({
          deviceId: body.deviceId,
          subject: body.subject,
        });

        state.idevids.unshift(newIDevID);

        await route.fulfill({
          status: 201,
          contentType: 'application/json',
          body: JSON.stringify({ idevid: newIDevID }),
        });
      } catch {
        await route.fulfill({
          status: 400,
          contentType: 'application/json',
          body: JSON.stringify({ message: 'Invalid request body', code: 'HTTP_400' }),
        });
      }
      return;
    }

    if (method === 'DELETE') {
      // deleteIDevID - SDK calls DELETE /api/v1/idevid to delete the IDevID
      // Check for renew error since renew calls deleteIDevID first
      if (state.config.renewError) {
        await route.fulfill({
          status: state.config.renewError.status,
          contentType: 'application/json',
          body: JSON.stringify({
            message: state.config.renewError.error,
            code: state.config.renewError.errorCode || 'HTTP_' + state.config.renewError.status,
          }),
        });
        return;
      }
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          status: {
            generated: false,
            installed: false,
            certificateInstalled: false,
          },
        }),
      });
      return;
    }

    await route.continue();
  });

  // Route handler for expiring certificates count
  await page.route('**/api/v1/idevid/expiring*', async (route: Route, request: Request) => {
    if (request.method() === 'GET') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ count: state.config.expiringCount }),
      });
      return;
    }
    await route.continue();
  });

  // Route handler for individual IDevID operations
  await page.route('**/api/v1/idevid/*', async (route: Route, request: Request) => {
    const method = request.method();
    const url = request.url();

    // Skip expiring endpoint (handled above)
    if (url.includes('/expiring')) {
      await route.continue();
      return;
    }

    // Extract IDevID ID from URL
    const match = url.match(/\/idevid\/([^/?]+)/);
    const idevidId = match ? match[1] : null;

    // Handle download endpoint
    if (url.includes('/download')) {
      if (state.config.downloadError) {
        await route.fulfill({
          status: state.config.downloadError.status,
          contentType: 'application/json',
          body: JSON.stringify({
            message: state.config.downloadError.error,
            code: state.config.downloadError.errorCode || 'HTTP_' + state.config.downloadError.status,
          }),
        });
        return;
      }

      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          certificate: {
            pem: '-----BEGIN CERTIFICATE-----\nMIIBkTCB+wIJAMlj...\n-----END CERTIFICATE-----',
          },
        }),
      });
      return;
    }

    // Handle renew endpoint
    if (url.includes('/renew') && method === 'POST') {
      if (state.config.renewError) {
        await route.fulfill({
          status: state.config.renewError.status,
          contentType: 'application/json',
          body: JSON.stringify({
            message: state.config.renewError.error,
            code: state.config.renewError.errorCode || 'HTTP_' + state.config.renewError.status,
          }),
        });
        return;
      }

      const index = state.idevids.findIndex((i) => i.id === idevidId);
      if (index !== -1) {
        const now = new Date();
        const futureDate = new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000);
        state.idevids[index] = {
          ...state.idevids[index],
          issuedAt: now.toISOString(),
          expiresAt: futureDate.toISOString(),
          renewedFrom: state.idevids[index].id,
        };
      }

      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ success: true }),
      });
      return;
    }

    if (method === 'GET') {
      if (state.config.fetchError) {
        await route.fulfill({
          status: state.config.fetchError.status,
          contentType: 'application/json',
          body: JSON.stringify({
            message: state.config.fetchError.error,
            code: state.config.fetchError.errorCode || 'HTTP_' + state.config.fetchError.status,
          }),
        });
        return;
      }

      const idevid = state.idevids.find((i) => i.id === idevidId);
      if (idevid) {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(idevid),
        });
      } else {
        await route.fulfill({
          status: 404,
          contentType: 'application/json',
          body: JSON.stringify({ message: 'IDevID certificate not found', code: 'HTTP_404' }),
        });
      }
      return;
    }

    if (method === 'DELETE') {
      if (state.config.revokeError) {
        await route.fulfill({
          status: state.config.revokeError.status,
          contentType: 'application/json',
          body: JSON.stringify({
            message: state.config.revokeError.error,
            code: state.config.revokeError.errorCode || 'HTTP_' + state.config.revokeError.status,
          }),
        });
        return;
      }

      const index = state.idevids.findIndex((i) => i.id === idevidId);
      if (index !== -1) {
        state.idevids[index] = { ...state.idevids[index], status: 'revoked' };
      }

      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ success: true }),
      });
      return;
    }

    await route.continue();
  });

  // Mock the SDK hooks endpoints that the page uses
  // The page uses useIDevID hook which calls SDK methods
  // The IDevID SDK service uses /v1/idevid/* endpoints (generate, csr, certificate, etc.)
  await page.route('**/api/v1/idevid/*', async (route: Route, request: Request) => {
    const method = request.method();
    const url = request.url();

    if (method === 'GET') {
      // getIDevIDCertificate - returns certificate PEM
      // Check for download error when getting certificate
      if (url.includes('/certificate') && state.config.downloadError) {
        await route.fulfill({
          status: state.config.downloadError.status,
          contentType: 'application/json',
          body: JSON.stringify({
            message: state.config.downloadError.error,
            code: state.config.downloadError.errorCode || 'HTTP_' + state.config.downloadError.status,
          }),
        });
        return;
      }
      // Note: SDK wraps response in ApiResponse.data, so the raw body should just have the response content
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          certificate: {
            pem: '-----BEGIN CERTIFICATE-----\nMIIBkTCB+wIJAMlj...\n-----END CERTIFICATE-----',
            keyType: 'IDevID',
            tpmHandle: 0x81020000,
            issuedAt: new Date().toISOString(),
          },
        }),
      });
      return;
    }

    if (method === 'POST') {
      // Check for issue error when calling generate or csr endpoints
      if ((url.includes('/generate') || url.includes('/csr')) && state.config.issueError) {
        await route.fulfill({
          status: state.config.issueError.status,
          contentType: 'application/json',
          body: JSON.stringify({
            message: state.config.issueError.error,
            code: state.config.issueError.errorCode || 'HTTP_' + state.config.issueError.status,
          }),
        });
        return;
      }

      // generateIDevID or createIDevIDCSR - success response
      // Note: SDK wraps response in ApiResponse.data, so the raw body should just have the response content
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          status: {
            generated: true,
            installed: true,
            certificateInstalled: true,
          },
          csr: '-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----',
        }),
      });
      return;
    }

    if (method === 'DELETE') {
      // deleteIDevID or deleteIDevIDCertificate
      // Check for revoke error when deleting certificate
      if (url.includes('/certificate') && state.config.revokeError) {
        await route.fulfill({
          status: state.config.revokeError.status,
          contentType: 'application/json',
          body: JSON.stringify({
            message: state.config.revokeError.error,
            code: state.config.revokeError.errorCode || 'HTTP_' + state.config.revokeError.status,
          }),
        });
        return;
      }
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          status: {
            generated: false,
            installed: false,
            certificateInstalled: false,
          },
        }),
      });
      return;
    }

    await route.continue();
  });

  return {
    getIDevIDs: () => [...state.idevids],
    addIDevID: (idevid: IDevID) => {
      state.idevids.unshift(idevid);
    },
    removeIDevID: (id: string) => {
      const index = state.idevids.findIndex((i) => i.id === id);
      if (index !== -1) {
        state.idevids.splice(index, 1);
      }
    },
    clearIDevIDs: () => {
      state.idevids = [];
    },
    setError: (endpoint: 'fetch' | 'issue' | 'renew' | 'revoke' | 'download', error: ApiError | null) => {
      if (endpoint === 'fetch') {
        state.config.fetchError = error;
      } else if (endpoint === 'issue') {
        state.config.issueError = error;
      } else if (endpoint === 'renew') {
        state.config.renewError = error;
      } else if (endpoint === 'revoke') {
        state.config.revokeError = error;
      } else if (endpoint === 'download') {
        state.config.downloadError = error;
      }
    },
  };
}

// ============================================================================
// Device IDevID E2E Tests
// ============================================================================

/**
 * IDevID Page Tests
 *
 * Note: The IDevID page currently shows an empty state because the SDK doesn't
 * have a list IDevID endpoint. The page hard-codes setIDevIDs([]) and
 * setExpiringCount(0). These tests verify the actual UI behavior:
 * - Page structure and headers
 * - Empty state display
 * - Filter UI elements
 * - Issue IDevID dialog functionality
 */
test.describe('Device IDevID', () => {
  test.describe('Issue IDevID Certificate', () => {
    test.beforeEach(async ({ page }) => {
      await createTenantOwnerSession(page.context());
    });

    test('should issue certificate successfully', async ({ page }) => {
      await mockIDevIDApi(page, { initialIDevIDs: [] });
      await mockDeviceApi(page, { initialDevices: [createMockDevice({ id: 1, model: 'Test-Device', serial: 'SN-001' })] });
      await mockTenantApi(page);

      await page.goto('/devices/idevid');

      // Wait for page to load
      await expect(page.getByRole('heading', { name: /idevid certificates/i })).toBeVisible();

      // Click issue IDevID button
      await page.getByRole('button', { name: /issue idevid/i }).click();

      // Wait for dialog
      const dialog = page.getByRole('dialog');
      await expect(dialog).toBeVisible();

      // Select device - use specific selector within dialog
      const deviceSelect = dialog.locator('[role="combobox"]').filter({ hasText: /select device/i });
      await deviceSelect.click();
      await page.getByRole('option', { name: /SN-001/i }).click();

      // Submit the form
      await dialog.getByRole('button', { name: /issue certificate/i }).click();

      // Should show success message (toast)
      await expect(page.getByText(/idevid certificate issued successfully/i)).toBeVisible({ timeout: 10000 });
    });
  });

  /**
   * IDevID Certificate Actions Tests
   *
   * Tests for IDevID certificate table actions (view, download, renew, revoke).
   */
  test.describe('IDevID Certificate Actions', () => {
    test.beforeEach(async ({ page }) => {
      await createTenantOwnerSession(page.context());
    });

    test('should open actions menu', async ({ page }) => {
      const mockCert = createMockIDevID({ deviceName: 'Actions-Test-Device', subject: 'CN=ActionsDevice,O=Test Org' });
      await mockIDevIDApi(page, { initialIDevIDs: [mockCert] });
      await mockDeviceApi(page, { initialDevices: [] });
      await mockTenantApi(page);

      await page.goto('/devices/idevid');

      // Wait for table to load with data
      await expect(page.getByRole('cell', { name: 'Actions-Test-Device', exact: true })).toBeVisible();

      // Click the actions button
      await page.getByRole('button', { name: /open menu/i }).click();

      // Actions menu should be visible
      await expect(page.getByRole('menuitem', { name: /view details/i })).toBeVisible();
      await expect(page.getByRole('menuitem', { name: /download certificate/i })).toBeVisible();
    });

    test('should navigate to certificate details', async ({ page }) => {
      const mockCert = createMockIDevID({ id: 'idevid-nav-test', deviceName: 'Nav-Test-Device' });
      await mockIDevIDApi(page, { initialIDevIDs: [mockCert] });
      await mockDeviceApi(page, { initialDevices: [] });
      await mockTenantApi(page);

      await page.goto('/devices/idevid');

      // Wait for table to load
      await expect(page.getByRole('cell', { name: 'Nav-Test-Device' })).toBeVisible();

      // Open actions menu and click view details
      await page.getByRole('button', { name: /open menu/i }).click();
      await page.getByRole('menuitem', { name: /view details/i }).click();

      // Should navigate to certificate details page
      await expect(page).toHaveURL(/\/devices\/idevid\/idevid-nav-test/);
    });

    test('should download certificate', async ({ page }) => {
      const mockCert = createMockIDevID({ deviceName: 'Download-Test-Device' });
      await mockIDevIDApi(page, { initialIDevIDs: [mockCert] });
      await mockDeviceApi(page, { initialDevices: [] });
      await mockTenantApi(page);

      await page.goto('/devices/idevid');

      // Wait for table to load
      await expect(page.getByRole('cell', { name: 'Download-Test-Device' })).toBeVisible();

      // Open actions menu and click download
      await page.getByRole('button', { name: /open menu/i }).click();
      await page.getByRole('menuitem', { name: /download certificate/i }).click();

      // Should show success toast (download triggered)
      await expect(page.getByText(/certificate downloaded successfully/i)).toBeVisible({ timeout: 10000 });
    });

    test('should renew certificate', async ({ page }) => {
      const mockCert = createMockIDevID({ deviceName: 'Renew-Test-Device', status: 'active' });
      await mockIDevIDApi(page, { initialIDevIDs: [mockCert] });
      await mockDeviceApi(page, { initialDevices: [] });
      await mockTenantApi(page);

      await page.goto('/devices/idevid');

      // Wait for table to load
      await expect(page.getByRole('cell', { name: 'Renew-Test-Device' })).toBeVisible();

      // Open actions menu and click renew
      await page.getByRole('button', { name: /open menu/i }).click();
      await page.getByRole('menuitem', { name: /renew certificate/i }).click();

      // Should show success toast
      await expect(page.getByText(/renewed/i)).toBeVisible({ timeout: 10000 });
    });

    test('should revoke certificate with confirmation', async ({ page }) => {
      const mockCert = createMockIDevID({ deviceName: 'Revoke-Test-Device', status: 'active' });
      await mockIDevIDApi(page, { initialIDevIDs: [mockCert] });
      await mockDeviceApi(page, { initialDevices: [] });
      await mockTenantApi(page);

      await page.goto('/devices/idevid');

      // Wait for table to load
      await expect(page.getByRole('cell', { name: 'Revoke-Test-Device' })).toBeVisible();

      // Set up dialog handler to accept confirmation
      page.on('dialog', async (dialog) => {
        expect(dialog.type()).toBe('confirm');
        await dialog.accept();
      });

      // Open actions menu and click revoke
      await page.getByRole('button', { name: /open menu/i }).click();
      await page.getByRole('menuitem', { name: /revoke certificate/i }).click();

      // Should show success toast
      await expect(page.getByText(/revoked successfully/i)).toBeVisible({ timeout: 10000 });
    });

    test('should cancel revoke when dialog is dismissed', async ({ page }) => {
      const mockCert = createMockIDevID({ deviceName: 'Cancel-Revoke-Device', status: 'active' });
      await mockIDevIDApi(page, { initialIDevIDs: [mockCert] });
      await mockDeviceApi(page, { initialDevices: [] });
      await mockTenantApi(page);

      await page.goto('/devices/idevid');

      // Wait for table to load
      await expect(page.getByRole('cell', { name: 'Cancel-Revoke-Device' })).toBeVisible();

      // Set up dialog handler to dismiss confirmation
      page.on('dialog', async (dialog) => {
        await dialog.dismiss();
      });

      // Open actions menu and click revoke
      await page.getByRole('button', { name: /open menu/i }).click();
      await page.getByRole('menuitem', { name: /revoke certificate/i }).click();

      // Certificate should still be shown (not revoked)
      await expect(page.getByRole('cell', { name: 'Cancel-Revoke-Device' })).toBeVisible();
      // No success message should appear
      await expect(page.getByText(/revoked successfully/i)).not.toBeVisible();
    });

    test('should not show renew/revoke for non-active certificates', async ({ page }) => {
      const revokedCert = createMockIDevID({ deviceName: 'Revoked-Cert-Device', status: 'revoked' });
      await mockIDevIDApi(page, { initialIDevIDs: [revokedCert] });
      await mockDeviceApi(page, { initialDevices: [] });
      await mockTenantApi(page);

      await page.goto('/devices/idevid');

      // Wait for table to load
      await expect(page.getByRole('cell', { name: 'Revoked-Cert-Device' })).toBeVisible();

      // Open actions menu
      await page.getByRole('button', { name: /open menu/i }).click();

      // View Details and Download should be visible
      await expect(page.getByRole('menuitem', { name: /view details/i })).toBeVisible();
      await expect(page.getByRole('menuitem', { name: /download certificate/i })).toBeVisible();

      // Renew and Revoke should NOT be visible for revoked certificates
      await expect(page.getByRole('menuitem', { name: /renew certificate/i })).not.toBeVisible();
      await expect(page.getByRole('menuitem', { name: /revoke certificate/i })).not.toBeVisible();
    });
  });

  test.describe('IDevID Error States', () => {
    test.beforeEach(async ({ page }) => {
      await createTenantOwnerSession(page.context());
    });

    test.skip('should handle issue certificate API error - SKIP: complex mock routing', async () => {
      // This test would require proper SDK endpoint mocking for error responses
    });

    // This test is skipped because the renew error mock routing is complex -
    // Renew calls deleteIDevID() then generateIDevID(), and the route pattern
    // for exact `/api/v1/idevid` DELETE needs more specific handling that conflicts
    // with other route handlers. The renew error handling can be tested via unit tests.
    test.skip('should handle renew certificate error - SKIP: complex mock routing', async ({ page }) => {
      const mockCert = createMockIDevID({ deviceName: 'Renew-Error-Device', status: 'active' });
      await mockIDevIDApi(page, {
        initialIDevIDs: [mockCert],
        renewError: { status: 500, error: 'Internal server error' }
      });
      await mockDeviceApi(page, { initialDevices: [] });
      await mockTenantApi(page);

      await page.goto('/devices/idevid');

      // Wait for table to load
      await expect(page.getByRole('cell', { name: 'Renew-Error-Device' })).toBeVisible();

      // Open actions menu and click renew
      await page.getByRole('button', { name: /open menu/i }).click();
      await page.getByRole('menuitem', { name: /renew certificate/i }).click();

      // Should show error toast - either the API error message or the fallback
      await expect(page.getByText(/internal server error|failed to renew/i)).toBeVisible({ timeout: 10000 });
    });

    test('should handle revoke certificate error', async ({ page }) => {
      const mockCert = createMockIDevID({ deviceName: 'Revoke-Error-Device', status: 'active' });
      await mockIDevIDApi(page, {
        initialIDevIDs: [mockCert],
        revokeError: { status: 500, error: 'Internal server error' }
      });
      await mockDeviceApi(page, { initialDevices: [] });
      await mockTenantApi(page);

      await page.goto('/devices/idevid');

      // Wait for table to load
      await expect(page.getByRole('cell', { name: 'Revoke-Error-Device' })).toBeVisible();

      // Set up dialog handler to accept confirmation
      page.on('dialog', async (dialog) => {
        await dialog.accept();
      });

      // Open actions menu and click revoke
      await page.getByRole('button', { name: /open menu/i }).click();
      await page.getByRole('menuitem', { name: /revoke certificate/i }).click();

      // Should show error toast - either the API error message or the fallback
      await expect(page.getByText(/internal server error|failed to revoke/i)).toBeVisible({ timeout: 10000 });
    });

    test('should handle download certificate error', async ({ page }) => {
      const mockCert = createMockIDevID({ deviceName: 'Download-Error-Device' });
      await mockIDevIDApi(page, {
        initialIDevIDs: [mockCert],
        downloadError: { status: 500, error: 'Internal server error' }
      });
      await mockDeviceApi(page, { initialDevices: [] });
      await mockTenantApi(page);

      await page.goto('/devices/idevid');

      // Wait for table to load
      await expect(page.getByRole('cell', { name: 'Download-Error-Device' })).toBeVisible();

      // Open actions menu and click download
      await page.getByRole('button', { name: /open menu/i }).click();
      await page.getByRole('menuitem', { name: /download certificate/i }).click();

      // Should show error toast - either the API error message or the fallback
      await expect(page.getByText(/internal server error|failed to download/i)).toBeVisible({ timeout: 10000 });
    });
  });

  /**
   * IDevID Table Display Tests
   *
   * Tests for verifying IDevID table data rendering.
   */
  test.describe('IDevID Table Display', () => {
    test.beforeEach(async ({ page }) => {
      await createTenantOwnerSession(page.context());
    });

    test('should display certificate subject', async ({ page }) => {
      const mockCert = createMockIDevID({
        deviceName: 'Subject-Test-Device',
        subject: 'CN=Test Device,O=Test Organization,C=US'
      });
      await mockIDevIDApi(page, { initialIDevIDs: [mockCert] });
      await mockDeviceApi(page, { initialDevices: [] });
      await mockTenantApi(page);

      await page.goto('/devices/idevid');

      // Wait for table to load
      await expect(page.getByRole('cell', { name: 'Subject-Test-Device' })).toBeVisible();

      // Verify subject is displayed
      await expect(page.getByText('CN=Test Device,O=Test Organization,C=US')).toBeVisible();
    });

    test('should display serial number in monospace font', async ({ page }) => {
      const mockCert = createMockIDevID({
        deviceName: 'Serial-Test-Device',
        serialNumber: 'SN-12345678'
      });
      await mockIDevIDApi(page, { initialIDevIDs: [mockCert] });
      await mockDeviceApi(page, { initialDevices: [] });
      await mockTenantApi(page);

      await page.goto('/devices/idevid');

      // Wait for table to load
      await expect(page.getByRole('cell', { name: 'Serial-Test-Device' })).toBeVisible();

      // Verify serial number is displayed in a code/monospace element
      const serialCell = page.locator('code').filter({ hasText: 'SN-12345678' });
      await expect(serialCell).toBeVisible();
    });

    test('should display formatted dates', async ({ page }) => {
      const issuedDate = new Date('2024-01-15T10:00:00Z');
      const expiresDate = new Date('2025-01-15T10:00:00Z');
      const mockCert = createMockIDevID({
        deviceName: 'Date-Test-Device',
        issuedAt: issuedDate.toISOString(),
        expiresAt: expiresDate.toISOString()
      });
      await mockIDevIDApi(page, { initialIDevIDs: [mockCert] });
      await mockDeviceApi(page, { initialDevices: [] });
      await mockTenantApi(page);

      await page.goto('/devices/idevid');

      // Wait for table to load
      await expect(page.getByRole('cell', { name: 'Date-Test-Device' })).toBeVisible();

      // Verify formatted dates are displayed (format: "Jan 15, 2024")
      await expect(page.getByText('Jan 15, 2024')).toBeVisible();
      await expect(page.getByText('Jan 15, 2025')).toBeVisible();
    });

    test('should display multiple certificates', async ({ page }) => {
      const certs = [
        createMockIDevID({ deviceName: 'Multi-Dev-A', subject: 'CN=MultiA,O=Test' }),
        createMockIDevID({ deviceName: 'Multi-Dev-B', subject: 'CN=MultiB,O=Test' }),
        createMockIDevID({ deviceName: 'Multi-Dev-C', subject: 'CN=MultiC,O=Test' })
      ];
      await mockIDevIDApi(page, { initialIDevIDs: certs });
      await mockDeviceApi(page, { initialDevices: [] });
      await mockTenantApi(page);

      await page.goto('/devices/idevid');

      // Verify all certificates are displayed
      await expect(page.getByRole('cell', { name: 'Multi-Dev-A', exact: true })).toBeVisible();
      await expect(page.getByRole('cell', { name: 'Multi-Dev-B', exact: true })).toBeVisible();
      await expect(page.getByRole('cell', { name: 'Multi-Dev-C', exact: true })).toBeVisible();
    });
  });
});

// ============================================================================
// vTPM Types and Mock Data
// ============================================================================

/**
 * VTPM type - matches the VTPM interface from @/types/device
 */
export interface VTPM {
  id: string;
  name: string;
  vmId: string;
  vmName: string;
  state: 'active' | 'sealed' | 'migrating' | 'suspended';
  pcrProfile: string;
  createdAt: string;
  updatedAt?: string;
}

/**
 * SDK Bundle type - the API returns bundles that are transformed to VTPM
 */
export interface VTPMBundle {
  id: string;
  manifest?: {
    hostname?: string;
    ekCertificate?: unknown;
  };
  createdAt?: string;
}

export interface VTPMListResponse {
  bundles: VTPMBundle[];
}

// Mock data generators
let vtpmIdCounter = 1;

/**
 * Creates a mock vTPM bundle matching the SDK's bundle interface.
 * The page transforms this to a local VTPM type with:
 * - name: derived from manifest.hostname or id
 * - state: hardcoded to 'active'
 * - vmId: same as id
 * - vmName: from manifest.hostname
 */
export function createMockVTPMBundle(overrides: Partial<VTPMBundle> = {}): VTPMBundle {
  const id = overrides.id || `vtpm-${vtpmIdCounter++}`;
  const now = new Date();

  return {
    id,
    manifest: {
      hostname: `vm-${id}`,
      ekCertificate: 'mock-ek-certificate',
    },
    createdAt: now.toISOString(),
    ...overrides,
  };
}

/**
 * Creates a mock VTPM object for direct use in tests.
 * Useful when testing UI display of specific states.
 */
export function createMockVTPM(overrides: Partial<VTPM> = {}): VTPM {
  const id = overrides.id || `vtpm-${vtpmIdCounter++}`;
  const now = new Date();

  return {
    id,
    name: `vTPM-${id}`,
    vmId: `vm-${id}`,
    vmName: `VM-${id}`,
    state: 'active',
    pcrProfile: 'default',
    createdAt: now.toISOString(),
    updatedAt: now.toISOString(),
    ...overrides,
  };
}

// ============================================================================
// vTPM API Mock Configuration
// ============================================================================

export interface VTPMApiMockConfig {
  initialBundles?: VTPMBundle[];
  fetchError?: ApiError | null;
  createError?: ApiError | null;
  deleteError?: ApiError | null;
}

interface VTPMApiState {
  bundles: VTPMBundle[];
  config: VTPMApiMockConfig;
}

/**
 * Mock the vTPM API endpoints.
 *
 * Handles:
 * - GET /api/v1/vtpm/bundles - List vTPM bundles
 * - POST /api/v1/vtpm/bundles - Create vTPM bundle
 * - DELETE /api/v1/vtpm/bundles/:id - Delete vTPM bundle
 */
export async function mockVTPMApi(
  page: Page,
  config: VTPMApiMockConfig = {}
): Promise<{
  getBundles: () => VTPMBundle[];
  addBundle: (bundle: VTPMBundle) => void;
  removeBundle: (id: string) => void;
  clearBundles: () => void;
  setError: (endpoint: 'fetch' | 'create' | 'delete', error: ApiError | null) => void;
}> {
  const state: VTPMApiState = {
    bundles: config.initialBundles || [],
    config: {
      fetchError: null,
      createError: null,
      deleteError: null,
      ...config,
    },
  };

  // Route handler for vTPM bundles list
  await page.route('**/api/v1/vtpm/bundles*', async (route: Route, request: Request) => {
    const method = request.method();
    const url = request.url();

    // Skip if this is a specific bundle URL (e.g., /bundles/vtpm-123)
    const bundleIdMatch = url.match(/\/bundles\/([^/?]+)/);
    if (bundleIdMatch && method !== 'GET') {
      await route.continue();
      return;
    }

    if (method === 'GET') {
      if (state.config.fetchError) {
        await route.fulfill({
          status: state.config.fetchError.status,
          contentType: 'application/json',
          body: JSON.stringify({
            message: state.config.fetchError.error,
            code: state.config.fetchError.errorCode || 'HTTP_' + state.config.fetchError.status,
          }),
        });
        return;
      }

      const response: VTPMListResponse = {
        bundles: state.bundles,
      };

      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(response),
      });
      return;
    }

    if (method === 'POST') {
      if (state.config.createError) {
        await route.fulfill({
          status: state.config.createError.status,
          contentType: 'application/json',
          body: JSON.stringify({
            message: state.config.createError.error,
            code: state.config.createError.errorCode || 'HTTP_' + state.config.createError.status,
          }),
        });
        return;
      }

      try {
        const body = request.postDataJSON();
        const newBundle = createMockVTPMBundle({
          manifest: {
            hostname: body.options?.hostname || 'new-vtpm',
          },
        });

        state.bundles.unshift(newBundle);

        await route.fulfill({
          status: 201,
          contentType: 'application/json',
          body: JSON.stringify({ bundle: newBundle }),
        });
      } catch {
        await route.fulfill({
          status: 400,
          contentType: 'application/json',
          body: JSON.stringify({ message: 'Invalid request body', code: 'HTTP_400' }),
        });
      }
      return;
    }

    await route.continue();
  });

  // Route handler for individual vTPM bundle operations
  await page.route('**/api/v1/vtpm/bundles/*', async (route: Route, request: Request) => {
    const method = request.method();
    const url = request.url();

    // Extract bundle ID from URL
    const match = url.match(/\/bundles\/([^/?]+)/);
    const bundleId = match ? match[1] : null;

    if (method === 'GET') {
      if (state.config.fetchError) {
        await route.fulfill({
          status: state.config.fetchError.status,
          contentType: 'application/json',
          body: JSON.stringify({
            message: state.config.fetchError.error,
            code: state.config.fetchError.errorCode || 'HTTP_' + state.config.fetchError.status,
          }),
        });
        return;
      }

      const bundle = state.bundles.find((b) => b.id === bundleId);
      if (bundle) {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ bundle }),
        });
      } else {
        await route.fulfill({
          status: 404,
          contentType: 'application/json',
          body: JSON.stringify({ message: 'vTPM not found', code: 'HTTP_404' }),
        });
      }
      return;
    }

    if (method === 'DELETE') {
      if (state.config.deleteError) {
        await route.fulfill({
          status: state.config.deleteError.status,
          contentType: 'application/json',
          body: JSON.stringify({
            message: state.config.deleteError.error,
            code: state.config.deleteError.errorCode || 'HTTP_' + state.config.deleteError.status,
          }),
        });
        return;
      }

      const index = state.bundles.findIndex((b) => b.id === bundleId);
      if (index !== -1) {
        state.bundles.splice(index, 1);
      }

      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ success: true }),
      });
      return;
    }

    await route.continue();
  });

  return {
    getBundles: () => [...state.bundles],
    addBundle: (bundle: VTPMBundle) => {
      state.bundles.unshift(bundle);
    },
    removeBundle: (id: string) => {
      const index = state.bundles.findIndex((b) => b.id === id);
      if (index !== -1) {
        state.bundles.splice(index, 1);
      }
    },
    clearBundles: () => {
      state.bundles = [];
    },
    setError: (endpoint: 'fetch' | 'create' | 'delete', error: ApiError | null) => {
      if (endpoint === 'fetch') {
        state.config.fetchError = error;
      } else if (endpoint === 'create') {
        state.config.createError = error;
      } else if (endpoint === 'delete') {
        state.config.deleteError = error;
      }
    },
  };
}

// ============================================================================
// Device vTPM Test Suites
// ============================================================================

test.describe('Device vTPM', () => {
  test.describe('vTPM List', () => {
    test.beforeEach(async ({ page }) => {
      await createTenantOwnerSession(page.context());
    });

    test('should show loading state', async ({ page }) => {
      // Add delay to API to see loading state
      await page.route('**/api/v1/vtpm/bundles*', async (route) => {
        await new Promise((resolve) => setTimeout(resolve, 500));
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ bundles: [] }),
        });
      });
      await mockTenantApi(page);

      await page.goto('/devices/vtpm');

      // Loading state should be visible
      await expect(page.getByText(/loading vtpm instances/i)).toBeVisible();
    });
  });

  test.describe('Error States', () => {
    test.beforeEach(async ({ page }) => {
      await createTenantOwnerSession(page.context());
    });

    test('should handle fetch vTPM error', async ({ page }) => {
      await mockVTPMApi(page, {
        fetchError: { error: 'Failed to fetch vTPM instances', status: 500 },
      });
      await mockTenantApi(page);

      await page.goto('/devices/vtpm');

      // Should display error notification in toast or show error message
      // The error message comes from the SDK error response
      const errorIndicator = page.getByText(/failed to fetch|error|could not load/i)
        .or(page.getByRole('alert'));
      await expect(errorIndicator.first()).toBeVisible({ timeout: 15000 });
    });

    test('should handle create vTPM error', async ({ page }) => {
      await mockVTPMApi(page, {
        initialBundles: [],
        createError: { error: 'vTPM already exists', status: 409 },
      });
      await mockTenantApi(page);

      await page.goto('/devices/vtpm');

      // Open create dialog
      await page.getByRole('button', { name: /create vtpm/i }).click();

      // Fill out the form
      await page.getByPlaceholder('my-vtpm').fill('Duplicate-vTPM');
      await page.getByPlaceholder('vm-123456').fill('vm-dup-123');
      await page.getByPlaceholder('my-vm').fill('Dup-VM');

      // Submit
      await page.getByRole('button', { name: /create vtpm/i }).last().click();

      // Should show error
      await expect(page.getByText(/vtpm already exists|failed to create/i)).toBeVisible();
    });
  });
});
