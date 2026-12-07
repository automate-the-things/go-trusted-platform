import type { Locator, Page } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';

/**
 * IPAM pools against the real platformd (#2051): the page's create, edit
 * (which reads the pool back with getIPAMPool) and delete go through the
 * SDK to the web service's IPAMRouter. No route is mocked: every gate and
 * every answer is the server's.
 */

const OP_LIST_POOLS = 'GET /api/v1/sdn/gateway/ipam/pools';
const OP_CREATE_POOL = 'POST /api/v1/sdn/gateway/ipam/pools';
const OP_GET_POOL = 'GET /api/v1/sdn/gateway/ipam/pools/{id}';
const OP_UPDATE_POOL = 'PUT /api/v1/sdn/gateway/ipam/pools/{id}';
const OP_DELETE_POOL = 'DELETE /api/v1/sdn/gateway/ipam/pools/{id}';
const POOLS_PATH = '/api/v1/sdn/gateway/ipam/pools';

interface ServerCapability {
  op: string;
  enabled: boolean;
  reason?: string;
}

interface PoolRecord {
  id?: string;
  name?: string;
  cidr?: string;
  description?: string;
}

async function serverCapability(sdk: PlatformClient, op: string): Promise<ServerCapability | undefined> {
  const listing = await sdk.capabilities.list();
  expect(listing.success, `capabilities listing failed: ${JSON.stringify(listing.error)}`).toBeTruthy();
  return listing.data?.capabilities.find((c) => c.op === op);
}

// A <Gated> control carries the server's answer in data-capability-enabled,
// and a withheld one is disabled with the reason as its title.
async function assertGate(sdk: PlatformClient, control: Locator, op: string): Promise<void> {
  const cap = await serverCapability(sdk, op);
  const enabled = cap?.enabled === true;
  await expect(control).toHaveAttribute('data-capability-enabled', enabled ? 'true' : 'false');
  if (!enabled) {
    await expect(control).toBeDisabled();
    await expect(control).toHaveAttribute('title', cap?.reason ? cap.reason : /.+/);
  }
}

// A row action is a menu item disabled (with the reason as its title) when
// the server withholds its op.
async function assertMenuGate(sdk: PlatformClient, item: Locator, op: string): Promise<void> {
  const cap = await serverCapability(sdk, op);
  if (cap?.enabled === true) {
    await expect(item).not.toHaveAttribute('data-disabled');
    return;
  }
  await expect(item).toHaveAttribute('data-disabled');
  await expect(item).toHaveAttribute('title', cap?.reason ? cap.reason : /.+/);
}

function unwrap<T>(body: unknown): T {
  const b = body as { payload?: T } | null;
  return (b && b.payload !== undefined ? b.payload : body) as T;
}

async function openIPAM(page: Page): Promise<void> {
  await page.goto('/networking/ipam');
  await expect(page.getByRole('heading', { name: 'IPAM Pools' })).toBeVisible();
}

// The pool's row, found through the table search so paging cannot hide it.
async function poolRow(page: Page, name: string): Promise<Locator> {
  await page.getByPlaceholder('Search pools...').fill(name);
  return page.getByRole('row').filter({ hasText: name });
}

async function openRowMenu(page: Page, row: Locator): Promise<void> {
  await row.getByRole('button', { name: 'Open menu' }).click();
  await expect(page.getByRole('menu')).toBeVisible();
}

test.describe('IPAM pools (real server)', () => {
  test('redirects to login when not authenticated', async ({ page }) => {
    await page.goto('/networking/ipam');
    await expect(page).toHaveURL(/\/auth\/webauthn/);
  });

  test('Create, Edit and Delete carry the server gate', async ({ adminPage, sdk }) => {
    await openIPAM(adminPage);
    await assertGate(sdk, adminPage.getByRole('button', { name: 'Create Pool' }), OP_CREATE_POOL);

    const list = await serverCapability(sdk, OP_LIST_POOLS);
    if (list?.enabled !== true) {
      // The list is withheld: the page says so with the server's reason and
      // shows no table to act on.
      await expect(adminPage.getByTestId('ipam-not-enabled')).toBeVisible();
      if (list?.reason) await expect(adminPage.getByTestId('ipam-not-enabled')).toContainText(list.reason);
      return;
    }
    const firstRow = adminPage.getByRole('row').filter({ has: adminPage.getByRole('button', { name: 'Open menu' }) });
    if ((await firstRow.count()) === 0) return;
    await openRowMenu(adminPage, firstRow.first());
    await assertMenuGate(sdk, adminPage.getByRole('menuitem', { name: 'Edit' }), OP_UPDATE_POOL);
    await assertMenuGate(sdk, adminPage.getByRole('menuitem', { name: 'Delete' }), OP_DELETE_POOL);
    await adminPage.keyboard.press('Escape');
  });

  test('a pool is created, read back, edited and deleted', async ({ adminPage, sdk }) => {
    for (const op of [OP_LIST_POOLS, OP_CREATE_POOL, OP_GET_POOL, OP_UPDATE_POOL, OP_DELETE_POOL]) {
      const cap = await serverCapability(sdk, op);
      test.skip(cap?.enabled !== true, `${op} not offered: ${cap?.reason ?? 'not listed'}`);
    }

    // Its own pool: a unique name and a /28 inside the documentation range
    // 203.0.113.0/24 (gateway.spec.ts seeds in 198.51.100.0/24).
    const suffix = `${Date.now().toString(36)}${Math.floor(Math.random() * 1e6).toString(36)}`;
    const name = `e2e-ipam-${suffix}`;
    const cidr = `203.0.113.${16 * Math.floor(Math.random() * 16)}/28`;
    let poolId = '';
    let deleted = false;

    await openIPAM(adminPage);
    try {
      // Create through the dialog.
      await adminPage.getByRole('button', { name: 'Create Pool' }).click();
      const dialog = adminPage.getByRole('dialog');
      await dialog.locator('#pool-name').fill(name);
      await dialog.locator('#pool-cidr').fill(cidr);
      await dialog.locator('#pool-description').fill('ipam real-server e2e (#2051)');
      const [created] = await Promise.all([
        adminPage.waitForResponse((r) => r.request().method() === 'POST' && r.url().endsWith(POOLS_PATH)),
        dialog.getByRole('button', { name: 'Create Pool' }).click(),
      ]);
      expect(created.ok(), `create failed: HTTP ${created.status()} ${await created.text()}`).toBeTruthy();
      poolId = unwrap<PoolRecord>(await created.json()).id ?? '';
      expect(poolId, 'the create answer names the pool id').not.toBe('');
      await expect(dialog).toHaveCount(0);

      // Read back through the SDK: the server holds what the dialog sent.
      const read = await sdk.gateway.getIPAMPool(poolId);
      expect(read.success, `pool read failed: ${JSON.stringify(read.error)}`).toBeTruthy();
      expect(read.data?.name).toBe(name);
      expect(read.data?.cidr).toBe(cidr);

      const row = await poolRow(adminPage, name);
      await expect(row).toHaveCount(1);
      await expect(row).toContainText(cidr);

      // Edit: the dialog shows the server's copy (getIPAMPool), CIDR locked.
      await openRowMenu(adminPage, row);
      const [got] = await Promise.all([
        adminPage.waitForResponse(
          (r) => r.request().method() === 'GET' && r.url().includes(`${POOLS_PATH}/${encodeURIComponent(poolId)}`),
        ),
        adminPage.getByRole('menuitem', { name: 'Edit' }).click(),
      ]);
      expect(got.ok(), `edit read failed: HTTP ${got.status()}`).toBeTruthy();
      await expect(dialog.locator('#pool-name')).toHaveValue(name);
      await expect(dialog.locator('#pool-cidr')).toHaveValue(cidr);
      await expect(dialog.locator('#pool-cidr')).toBeDisabled();
      const edited = `edited ${suffix}`;
      await dialog.locator('#pool-description').fill(edited);
      const [updated] = await Promise.all([
        adminPage.waitForResponse((r) => r.request().method() === 'PUT' && r.url().includes(POOLS_PATH)),
        dialog.getByRole('button', { name: 'Save Changes' }).click(),
      ]);
      expect(updated.ok(), `update failed: HTTP ${updated.status()} ${await updated.text()}`).toBeTruthy();
      await expect(dialog).toHaveCount(0);
      await expect(row).toContainText(edited);
      const reread = await sdk.gateway.getIPAMPool(poolId);
      expect(reread.success, `pool reread failed: ${JSON.stringify(reread.error)}`).toBeTruthy();
      expect(reread.data?.description).toBe(edited);
      expect(reread.data?.cidr).toBe(cidr);

      // Delete: Cancel sends nothing, Delete removes the pool.
      await openRowMenu(adminPage, row);
      await adminPage.getByRole('menuitem', { name: 'Delete' }).click();
      await expect(dialog).toContainText(`Delete Pool: ${name}`);
      await dialog.getByRole('button', { name: 'Cancel' }).click();
      await expect(dialog).toHaveCount(0);
      const kept = await sdk.gateway.getIPAMPool(poolId);
      expect(kept.success, 'Cancel left the pool in place').toBeTruthy();

      await openRowMenu(adminPage, row);
      await adminPage.getByRole('menuitem', { name: 'Delete' }).click();
      const [removed] = await Promise.all([
        adminPage.waitForResponse((r) => r.request().method() === 'DELETE' && r.url().includes(POOLS_PATH)),
        dialog.getByRole('button', { name: 'Delete', exact: true }).click(),
      ]);
      expect(removed.ok(), `delete failed: HTTP ${removed.status()} ${await removed.text()}`).toBeTruthy();
      deleted = true;
      await expect(dialog).toHaveCount(0);
      await expect(row).toHaveCount(0);
      const gone = await sdk.gateway.getIPAMPool(poolId);
      expect(gone.success, 'the deleted pool no longer reads').toBeFalsy();
    } finally {
      if (poolId !== '' && !deleted) {
        await sdk.gateway.deleteIPAMPool(poolId).catch(() => undefined);
      }
    }
  });
});
