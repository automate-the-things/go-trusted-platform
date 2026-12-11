import type { Page } from '@playwright/test';
import { expect, test } from './fixtures';
import { enabledOpsFrom } from './fixtures/vtpm-wire';

/**
 * vTPM bundle import against the real server (row #2071).
 *
 * 1. An exported bundle archive, imported through the bundles page after its
 *    original is deleted, comes back under the same ID: the table lists it and
 *    sdk.vtpm.getBundle reads it.
 * 2. The same archive imported while its bundle still exists is refused: the
 *    dialog shows the server's message and the list still holds the ID once.
 *    No status code is asserted; the server's refusal text is what the user
 *    sees.
 *
 * The archive is fetched with adminPage.request as a fixture: export is not
 * what this spec covers.
 */

const IMPORT_OP = 'POST /api/v1/vtpm/bundles/import';

async function enabledOps(page: Page): Promise<Set<string>> {
  const res = await page.request.get('/api/v1/capabilities');
  expect(res.ok(), `GET /api/v1/capabilities: ${res.status()}`).toBe(true);
  return enabledOpsFrom(await res.json());
}

async function exportArchive(page: Page, bundleId: string): Promise<Buffer> {
  const res = await page.request.get(`/api/v1/vtpm/bundles/${encodeURIComponent(bundleId)}/export`);
  expect(res.ok(), `GET /api/v1/vtpm/bundles/${bundleId}/export: ${res.status()}`).toBe(true);
  return res.body();
}

async function importThroughPage(page: Page, archive: Buffer, bundleId: string): Promise<void> {
  await page.goto('/devices/vtpm');
  const trigger = page.getByTestId('vtpm-import-trigger');
  await expect(trigger).toHaveAttribute('data-capability-op', IMPORT_OP);
  await trigger.click();
  await page.getByTestId('vtpm-import-file').setInputFiles({
    name: `${bundleId}.tar.gz`,
    mimeType: 'application/gzip',
    buffer: archive,
  });
  await page.getByTestId('vtpm-import-submit').click();
}

test.describe('vTPM bundle import (real server)', () => {
  test('imports an exported bundle through the bundles page', async ({ adminPage, sdk }) => {
    const enabled = await enabledOps(adminPage);
    expect(enabled.has(IMPORT_OP), `${IMPORT_OP} is enabled`).toBe(true);

    const created = await sdk.vtpm.createBundle({ options: { hostname: `e2e-vtpm-import-${Date.now()}` } });
    if (!created.success || !created.data) throw new Error(`createBundle refused: ${created.error?.message}`);
    const bundleId = created.data.id;

    try {
      const archive = await exportArchive(adminPage, bundleId);
      const deleted = await sdk.vtpm.deleteBundle(bundleId);
      if (!deleted.success) throw new Error(`deleteBundle refused: ${deleted.error?.message}`);

      await importThroughPage(adminPage, archive, bundleId);
      // The row shows the ID in its name cell (the list carries no manifest,
      // so the name falls back to the ID) and again under the VM column: match
      // the row, not the text, or the locator is ambiguous.
      const row = adminPage.getByRole('table').getByRole('row').filter({ hasText: bundleId });
      await expect(row).toHaveCount(1);
      await expect(row).toBeVisible();

      const got = await sdk.vtpm.getBundle(bundleId);
      if (!got.success || !got.data) throw new Error(`getBundle refused: ${got.error?.message}`);
      // The REST payload is the flat BundleResponse, not the SDK's declared
      // {bundle} (#445): read the ID from the payload itself.
      expect((got.data as unknown as { id: string }).id).toBe(bundleId);
    } finally {
      await sdk.vtpm.deleteBundle(bundleId).catch(() => undefined);
    }
  });

  test("shows the server's refusal for an archive whose bundle already exists", async ({ adminPage, sdk }) => {
    const created = await sdk.vtpm.createBundle({ options: { hostname: `e2e-vtpm-import-dup-${Date.now()}` } });
    if (!created.success || !created.data) throw new Error(`createBundle refused: ${created.error?.message}`);
    const bundleId = created.data.id;

    try {
      const archive = await exportArchive(adminPage, bundleId);

      await importThroughPage(adminPage, archive, bundleId);
      const error = adminPage.getByTestId('vtpm-import-error');
      await expect(error).toBeVisible();
      await expect(error).not.toBeEmpty();

      const listed = await sdk.vtpm.listBundles();
      if (!listed.success || !listed.data) throw new Error(`listBundles refused: ${listed.error?.message}`);
      expect(listed.data.bundles.filter((b) => b.id === bundleId)).toHaveLength(1);
    } finally {
      await sdk.vtpm.deleteBundle(bundleId).catch(() => undefined);
    }
  });
});
