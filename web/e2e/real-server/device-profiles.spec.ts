import type { Locator, Page, Response } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/**
 * Device profiles against the real platformd (#2048, epic #1665).
 *
 * No route mock. Each assertion compares the page with what the server
 * answered. The one write is the profile save, made only to a profile the
 * test seeded itself and deleted afterwards.
 *
 * Covered: the profile count, the gating of the find-by-MAC, find-by-serial
 * and match lookups, the Edit Profile dialog with its gated Save (opened and
 * cancelled) and the profile save through that dialog (UpdateProfile) on
 * /devices/profiles.
 */

const PROFILE_COUNT_OP = 'GET /api/v1/device/profiles/count';
const PROFILE_FIND_BY_MAC_OP = 'GET /api/v1/device/profiles/mac/{mac}';
const PROFILE_FIND_BY_SERIAL_OP = 'GET /api/v1/device/profiles/serial/{serial}';
const PROFILE_MATCH_OP = 'POST /api/v1/device/profiles/match';
const PROFILE_UPDATE_OP = 'PUT /api/v1/device/profiles/{id:[0-9]+}';

/** Waits for the page's own GET whose path matches. */
function apiResponse(page: Page, path: RegExp): Promise<Response> {
  return page.waitForResponse(
    (r) => r.request().method() === 'GET' && path.test(new URL(r.url()).pathname),
  );
}

async function json<T>(r: Response): Promise<T> {
  expect(r.ok(), `${r.url()} answered ${r.status()}`).toBeTruthy();
  return unwrapPayload<T>(await r.json());
}

type Sdk = PlatformClient;

interface Capability {
  op: string;
  enabled: boolean;
  reason?: string;
}

/** The server's capability list, by op. */
async function capabilities(sdk: Sdk): Promise<Map<string, Capability>> {
  const res = await sdk.capabilities.list();
  expect(res.success, JSON.stringify(res.error)).toBeTruthy();
  const body = res.data as unknown as { capabilities?: Capability[] };
  return new Map((body.capabilities ?? []).map((c) => [c.op, c]));
}

/** The control carries the Gated attributes for op; a disabled op is disabled with its reason. */
async function expectGated(control: Locator, op: string, caps: Map<string, Capability>): Promise<void> {
  await expect(control).toHaveAttribute('data-capability-op', op);
  const cap = caps.get(op);
  if (cap && !cap.enabled) {
    await expect(control).toHaveAttribute('data-capability-enabled', 'false');
    await expect(control).toBeDisabled();
    await expect(control).toHaveAttribute('title', cap.reason ?? '');
  }
}

function profileCount(body: unknown): number {
  if (Array.isArray(body)) return body.length;
  const b = body as { profiles?: unknown[]; items?: unknown[] } | null;
  return (b?.profiles ?? b?.items ?? []).length;
}

interface SeededProfile {
  id: string;
  name: string;
  model: string;
  serialPrefix: string;
  macPrefix: string;
}

interface StoredProfile {
  id?: unknown;
  name?: string;
  model?: string;
  match_rules?: { serial_prefix?: string; mac_prefix?: string };
}

/** Seeds one profile unique to this run, so the save touches no other spec's profile. */
async function seedProfile(sdk: Sdk): Promise<SeededProfile> {
  const now = Date.now();
  const tag = now.toString(36);
  const octet = (shift: number) => ((now >>> shift) & 0xff).toString(16).padStart(2, '0');
  const seed = {
    name: `e2e-2048-${tag}`,
    model: `e2e-2048-model-${tag}`,
    serialPrefix: `E2E2048${tag.toUpperCase()}`,
    // A locally administered prefix, never a vendor's.
    macPrefix: `06:${octet(16)}:${octet(8)}:${octet(0)}`,
  };
  const res = await sdk.device.createProfile({
    profile: {
      name: seed.name,
      model: seed.model,
      match_rules: { serial_prefix: seed.serialPrefix, mac_prefix: seed.macPrefix },
    },
  });
  expect(res.success, `createProfile failed: ${JSON.stringify(res.error)}`).toBeTruthy();
  const body = (res.data ?? {}) as unknown as Record<string, unknown>;
  const inner = (typeof body.profile === 'object' && body.profile !== null ? body.profile : body) as { id?: unknown };
  expect(inner.id, 'created profile carries an id').toBeTruthy();
  return { id: String(inner.id), ...seed };
}

/** The stored profile with id, read through the admin list (GetProfile is the device's mTLS route). */
async function readProfile(sdk: Sdk, id: string): Promise<StoredProfile | undefined> {
  const res = await sdk.device.listProfiles({ pageSize: 1000 });
  expect(res.success, JSON.stringify(res.error)).toBeTruthy();
  const body = res.data as unknown;
  const list = (
    Array.isArray(body) ? body : ((body as { profiles?: unknown[] } | null)?.profiles ?? [])
  ) as StoredProfile[];
  return list.find((p) => String(p.id) === id);
}

test.describe('Device profiles against the real server', () => {
  test('the profiles page shows the count the server returns', async ({ adminPage, sdk }) => {
    const caps = await capabilities(sdk);
    const countCap = caps.get(PROFILE_COUNT_OP);
    const listRes = apiResponse(adminPage, /\/api\/v1\/device\/profiles$/);
    if (countCap && !countCap.enabled) {
      await adminPage.goto('/devices/profiles');
      await json<unknown>(await listRes);
      await expect(adminPage.getByTestId('device-profile-lookup')).toBeVisible();
      await expect(adminPage.getByTestId('device-profile-count')).toHaveCount(0);
      return;
    }
    const countRes = apiResponse(adminPage, /\/api\/v1\/device\/profiles\/count$/);
    await adminPage.goto('/devices/profiles');
    await json<unknown>(await listRes);
    const { count } = await json<{ count: number }>(await countRes);
    await expect(adminPage.getByTestId('device-profile-count')).toContainText(String(count));
  });

  test('the MAC, serial and match lookups are gated on their ops', async ({ adminPage, sdk }) => {
    const caps = await capabilities(sdk);
    await adminPage.goto('/devices/profiles');
    const lookup = adminPage.getByTestId('device-profile-lookup');
    await expect(lookup).toBeVisible();
    await expectGated(lookup.locator(`[data-capability-op="${PROFILE_FIND_BY_MAC_OP}"]`), PROFILE_FIND_BY_MAC_OP, caps);
    await expectGated(
      lookup.locator(`[data-capability-op="${PROFILE_FIND_BY_SERIAL_OP}"]`),
      PROFILE_FIND_BY_SERIAL_OP,
      caps,
    );
    await expectGated(lookup.locator(`[data-capability-op="${PROFILE_MATCH_OP}"]`), PROFILE_MATCH_OP, caps);
    await expect(lookup.getByLabel('Profile MAC address')).toBeVisible();
    await expect(lookup.getByLabel('Profile serial')).toBeVisible();
    await expect(lookup.getByLabel('Profile model')).toBeVisible();
  });

  test('Edit Profile opens a dialog whose Save is gated, and Cancel closes it', async ({ adminPage, sdk }) => {
    const caps = await capabilities(sdk);
    const listRes = apiResponse(adminPage, /\/api\/v1\/device\/profiles$/);
    await adminPage.goto('/devices/profiles');
    const total = profileCount(await json<unknown>(await listRes));
    if (total === 0) {
      await expect(adminPage.getByText('No device profiles found')).toBeVisible();
      return;
    }
    await adminPage.getByRole('button', { name: 'Open menu' }).first().click();
    await adminPage.getByRole('menuitem', { name: 'Edit Profile' }).click();
    const dialog = adminPage.getByRole('dialog');
    await expect(dialog.getByRole('heading', { name: 'Edit Profile' })).toBeVisible();
    await expect(dialog.getByLabel('Profile name')).toHaveValue(/.+/);
    await expectGated(dialog.getByRole('button', { name: 'Save' }), PROFILE_UPDATE_OP, caps);
    await dialog.getByRole('button', { name: 'Cancel' }).click();
    await expect(dialog).toBeHidden();
  });

  test('the profile edit is saved and re-read', async ({ adminPage, sdk }) => {
    const seeded = await seedProfile(sdk);
    try {
      // A disabled op fails here: the save must reach the server to count.
      const caps = await capabilities(sdk);
      expect(caps.get(PROFILE_UPDATE_OP)?.enabled, `${PROFILE_UPDATE_OP} is enabled`).toBe(true);

      const listRes = apiResponse(adminPage, /\/api\/v1\/device\/profiles$/);
      await adminPage.goto('/devices/profiles');
      await json<unknown>(await listRes);

      const row = adminPage.getByRole('row').filter({ hasText: seeded.name });
      await expect(row).toHaveCount(1);
      await row.getByRole('button', { name: 'Open menu' }).click();
      await adminPage.getByRole('menuitem', { name: 'Edit Profile' }).click();
      const dialog = adminPage.getByRole('dialog');
      await expect(dialog.getByLabel('Profile name')).toHaveValue(seeded.name);

      const newModel = `${seeded.model}-edited`;
      await dialog.getByLabel('Profile model').fill(newModel);
      const putRes = adminPage.waitForResponse(
        (r) =>
          r.request().method() === 'PUT' &&
          new URL(r.url()).pathname === `/api/v1/device/profiles/${seeded.id}`,
      );
      await dialog.getByRole('button', { name: 'Save' }).click();
      const put = await putRes;
      expect(put.ok(), `PUT ${put.url()} answered ${put.status()}`).toBeTruthy();
      await expect(adminPage.getByText('Profile updated').first()).toBeVisible();
      await expect(dialog).toBeHidden();

      await expect.poll(async () => (await readProfile(sdk, seeded.id))?.model).toBe(newModel);
      const stored = await readProfile(sdk, seeded.id);
      expect(stored?.name).toBe(seeded.name);
      expect(stored?.match_rules?.serial_prefix).toBe(seeded.serialPrefix);
      expect(stored?.match_rules?.mac_prefix).toBe(seeded.macPrefix);
    } finally {
      const deleted = await sdk.device.deleteProfile(seeded.id);
      expect(deleted.success, `deleteProfile failed: ${JSON.stringify(deleted.error)}`).toBeTruthy();
    }
  });
});
