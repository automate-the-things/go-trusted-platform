import type { Locator, Page, Response } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';

/**
 * Assign and unassign on /devices/profiles against the real platformd (#2049,
 * DeviceService slice 5, UI epic #1665): AssignProfileToDevice, POST
 * /api/v1/device/profiles/{id}/assign, and UnassignProfileFromDevice, POST
 * /api/v1/device/profiles/{id}/unassign.
 *
 * No page.route mocks: the seed creates a profile through the SDK, the page
 * drives the server, and the outcome is read back through
 * sdk.device.findConfigForDevice. Every op the test drives must be enabled in
 * the server's own capabilities listing.
 */

const OP_CREATE_PROFILE = 'POST /api/v1/device/profiles';
const OP_ASSIGN_PROFILE = 'POST /api/v1/device/profiles/{id:[0-9]+}/assign';
const OP_UNASSIGN_PROFILE = 'POST /api/v1/device/profiles/{id:[0-9]+}/unassign';
const OP_FIND_CONFIG = 'GET /api/v1/device/profiles/find-config';

/** Asserts the server lists every op enabled. */
async function requireEnabled(sdk: PlatformClient, ...ops: string[]): Promise<void> {
  const listing = await sdk.capabilities.list();
  expect(listing.success, `capabilities listing failed: ${JSON.stringify(listing.error)}`).toBeTruthy();
  for (const op of ops) {
    const cap = listing.data?.capabilities.find((c) => c.op === op);
    expect(cap?.enabled, `${op} is enabled`).toBe(true);
  }
}

/** Waits for the page's own POST to the profile's assign or unassign path. */
function profilePost(page: Page, profileId: string, action: 'assign' | 'unassign'): Promise<Response> {
  const path = `/api/v1/device/profiles/${profileId}/${action}`;
  return page.waitForResponse((r) => r.request().method() === 'POST' && new URL(r.url()).pathname === path);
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

/** Opens the row menu of the named profile. */
async function openRowMenu(page: Page, profileName: string): Promise<Locator> {
  await page.getByPlaceholder('Search profiles...').fill(profileName);
  const row = page.getByRole('row').filter({ hasText: profileName });
  await expect(row).toHaveCount(1);
  await row.getByRole('button', { name: 'Open menu' }).click();
  return page.getByRole('menu');
}

/** The id of the profile the server resolves for an EK serial, or '' on a miss. */
async function resolvedFor(sdk: PlatformClient, ekSerial: string): Promise<string> {
  const found = await sdk.device.findConfigForDevice({ ekSerial });
  if (!found.success) {
    expect(found.error?.status, `findConfigForDevice failed: ${JSON.stringify(found.error)}`).toBe(404);
    return '';
  }
  const data = (found.data ?? {}) as Record<string, unknown>;
  const profile = (typeof data.profile === 'object' && data.profile !== null ? data.profile : data) as { id?: unknown };
  return profile.id === undefined || profile.id === null ? '' : String(profile.id);
}

test.describe('Device profile assignment (real server)', () => {
  test('a seeded profile is assigned to an EK serial from the profiles page', async ({ adminPage, sdk }) => {
    await requireEnabled(sdk, OP_CREATE_PROFILE, OP_ASSIGN_PROFILE, OP_FIND_CONFIG);
    const profileName = unique('assign');
    const ekSerial = unique('ek').toUpperCase();

    const created = await sdk.device.createProfile({ profile: { name: profileName } });
    expect(created.success, `createProfile failed: ${JSON.stringify(created.error)}`).toBeTruthy();
    const profileId = createdId(created.data);
    try {
      await adminPage.goto('/devices/profiles');
      const menu = await openRowMenu(adminPage, profileName);
      await menu.getByRole('menuitem', { name: 'Assign to device' }).click();

      const dialog = adminPage.getByRole('dialog');
      await dialog.getByLabel('EK serial', { exact: true }).fill(ekSerial);
      const answered = profilePost(adminPage, profileId, 'assign');
      await dialog.getByRole('button', { name: 'Assign', exact: true }).click();
      const resp = await answered;
      expect(resp.status()).toBe(200);
      expect(resp.request().postDataJSON()).toEqual({ ek_serial: ekSerial });

      await expect(dialog).toHaveCount(0);
      expect(await resolvedFor(sdk, ekSerial)).toBe(profileId);
    } finally {
      const deleted = await sdk.device.deleteProfile(profileId);
      expect(deleted.success, `deleteProfile failed: ${JSON.stringify(deleted.error)}`).toBeTruthy();
    }
  });

  test('an assigned profile is unassigned from the profiles page', async ({ adminPage, sdk }) => {
    await requireEnabled(sdk, OP_CREATE_PROFILE, OP_ASSIGN_PROFILE, OP_UNASSIGN_PROFILE, OP_FIND_CONFIG);
    const profileName = unique('unassign');
    const ekSerial = unique('ek-un').toUpperCase();

    const created = await sdk.device.createProfile({ profile: { name: profileName } });
    expect(created.success, `createProfile failed: ${JSON.stringify(created.error)}`).toBeTruthy();
    const profileId = createdId(created.data);
    try {
      const assigned = await sdk.device.assignProfileToDevice({ profileId, ekSerial });
      expect(assigned.success, `assignProfileToDevice failed: ${JSON.stringify(assigned.error)}`).toBeTruthy();
      expect(await resolvedFor(sdk, ekSerial)).toBe(profileId);

      await adminPage.goto('/devices/profiles');
      adminPage.once('dialog', (d) => void d.accept());
      const menu = await openRowMenu(adminPage, profileName);
      const answered = profilePost(adminPage, profileId, 'unassign');
      await menu.getByRole('menuitem', { name: 'Unassign from device' }).click();
      const resp = await answered;
      expect(resp.status()).toBe(200);

      expect(await resolvedFor(sdk, ekSerial)).toBe('');
    } finally {
      const deleted = await sdk.device.deleteProfile(profileId);
      expect(deleted.success, `deleteProfile failed: ${JSON.stringify(deleted.error)}`).toBeTruthy();
    }
  });
});
