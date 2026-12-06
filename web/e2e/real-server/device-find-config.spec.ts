import type { Page, Response } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';

/**
 * The find-config card of /devices/lookup against the real platformd (#2049,
 * DeviceService slice 4, UI epic #1665): FindConfigForDevice, GET
 * /api/v1/device/profiles/find-config?ek_serial=...&mac=...
 *
 * No page.route mocks: the seed assigns a profile to an EK serial through
 * sdk.device.assignProfileToDevice, and the page must show what the server
 * answered its own request. Every op the test drives must be enabled in the
 * server's own capabilities listing.
 */

const OP_FIND_CONFIG = 'GET /api/v1/device/profiles/find-config';
const OP_CREATE_PROFILE = 'POST /api/v1/device/profiles';
const OP_ASSIGN_PROFILE = 'POST /api/v1/device/profiles/{id:[0-9]+}/assign';

const FIND_CONFIG_PATH = /^\/api\/v1\/device\/profiles\/find-config$/;
const MISS_TEXT = 'No profile is configured for this device';

/** Asserts the server lists every op enabled. */
async function requireEnabled(sdk: PlatformClient, ...ops: string[]): Promise<void> {
  const listing = await sdk.capabilities.list();
  expect(listing.success, `capabilities listing failed: ${JSON.stringify(listing.error)}`).toBeTruthy();
  for (const op of ops) {
    const cap = listing.data?.capabilities.find((c) => c.op === op);
    expect(cap?.enabled, `${op} is enabled`).toBe(true);
  }
}

/** Waits for the page's own find-config request. */
function findConfigResponse(page: Page): Promise<Response> {
  return page.waitForResponse(
    (r) => r.request().method() === 'GET' && FIND_CONFIG_PATH.test(new URL(r.url()).pathname)
  );
}

/** A value unique per run, so a leftover from an earlier run never answers. */
function unique(what: string): string {
  return `e2e-2049-${what}-${Date.now().toString(36)}`;
}

/** The created profile's id: the handler returns it as the payload, the SDK type wraps it. */
function createdId(data: unknown): string {
  const body = (data ?? {}) as Record<string, unknown>;
  const inner = (typeof body.profile === 'object' && body.profile !== null ? body.profile : body) as { id?: unknown };
  expect(inner.id, 'created profile carries an id').toBeTruthy();
  return String(inner.id);
}

test.describe('Device config lookup (real server)', () => {
  test('the profile assigned to an EK serial is found from the lookup page', async ({ adminPage, sdk }) => {
    await requireEnabled(sdk, OP_CREATE_PROFILE, OP_ASSIGN_PROFILE, OP_FIND_CONFIG);
    const profileName = unique('config');
    const ekSerial = unique('ek').toUpperCase();

    const created = await sdk.device.createProfile({ profile: { name: profileName } });
    expect(created.success, `createProfile failed: ${JSON.stringify(created.error)}`).toBeTruthy();
    const profileId = createdId(created.data);
    try {
      const assigned = await sdk.device.assignProfileToDevice({ profileId, ekSerial });
      expect(assigned.success, `assignProfileToDevice failed: ${JSON.stringify(assigned.error)}`).toBeTruthy();

      await adminPage.goto('/devices/lookup');
      await adminPage.getByLabel('EK serial', { exact: true }).fill(ekSerial);
      const answered = findConfigResponse(adminPage);
      await adminPage.getByRole('button', { name: 'Find config', exact: true }).click();
      const resp = await answered;
      expect(resp.status()).toBe(200);
      expect(new URL(resp.url()).searchParams.get('ek_serial')).toBe(ekSerial);

      await expect(adminPage.getByTestId('config-profile-name')).toHaveText(profileName);
      await expect(adminPage.getByTestId('config-lookup-result')).toContainText(`#${profileId}`);
    } finally {
      const deleted = await sdk.device.deleteProfile(profileId);
      expect(deleted.success, `deleteProfile failed: ${JSON.stringify(deleted.error)}`).toBeTruthy();
    }
  });

  test('an unknown EK serial shows the miss text', async ({ adminPage, sdk }) => {
    await requireEnabled(sdk, OP_FIND_CONFIG);
    const ekSerial = unique('ek-none').toUpperCase();

    await adminPage.goto('/devices/lookup');
    await adminPage.getByLabel('EK serial', { exact: true }).fill(ekSerial);
    const answered = findConfigResponse(adminPage);
    await adminPage.getByRole('button', { name: 'Find config', exact: true }).click();
    const resp = await answered;
    // A miss is a null profile or a 404, never a failure.
    expect([200, 404]).toContain(resp.status());

    await expect(adminPage.getByTestId('config-lookup-result')).toHaveText(MISS_TEXT);
    await expect(adminPage.getByTestId('config-profile-name')).toHaveCount(0);
  });
});
