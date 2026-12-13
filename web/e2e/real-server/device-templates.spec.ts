import type { Page, Response } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/**
 * The device template pages against the real platformd (#2049, DeviceService
 * slice 3, UI epic #1665): CreateTemplate, GetTemplate, UpdateTemplate,
 * CreateProfileFromTemplate and DeleteTemplate.
 *
 * No page.route mocks: every assertion compares the page with what the
 * server answered the page itself, and every op the test drives must be
 * enabled in the server's own capabilities listing.
 */

const OP_CREATE_TEMPLATE = 'POST /api/v1/device/templates';
const OP_GET_TEMPLATE = 'GET /api/v1/device/templates/{id:[0-9]+}';
const OP_UPDATE_TEMPLATE = 'PUT /api/v1/device/templates/{id:[0-9]+}';
const OP_CREATE_PROFILE_FROM_TEMPLATE = 'POST /api/v1/device/templates/{id:[0-9]+}/create-profile';
const OP_DELETE_TEMPLATE = 'DELETE /api/v1/device/templates/{id:[0-9]+}';

const TEMPLATE_PATH = /^\/api\/v1\/device\/templates\/[0-9]+$/;

/** Asserts the server lists every op enabled. */
async function requireEnabled(sdk: PlatformClient, ...ops: string[]): Promise<void> {
  const listing = await sdk.capabilities.list();
  expect(listing.success, `capabilities listing failed: ${JSON.stringify(listing.error)}`).toBeTruthy();
  for (const op of ops) {
    const cap = listing.data?.capabilities.find((c) => c.op === op);
    expect(cap?.enabled, `${op} is enabled`).toBe(true);
  }
}

/** Waits for the page's own request of method to a path matching path. */
function apiResponse(page: Page, method: string, path: RegExp): Promise<Response> {
  return page.waitForResponse((r) => r.request().method() === method && path.test(new URL(r.url()).pathname));
}

/** A name unique per run, so a leftover from an earlier run never answers. */
function uniqueName(what: string): string {
  return `e2e-2049-${what}-${Date.now().toString(36)}`;
}

/** The created entity's id: the handlers return it as the payload, the SDK types wrap it. */
function createdId(data: unknown, key: 'template' | 'profile'): string {
  const body = (data ?? {}) as Record<string, unknown>;
  const inner = (typeof body[key] === 'object' && body[key] !== null ? body[key] : body) as { id?: unknown };
  expect(inner.id, `created ${key} carries an id`).toBeTruthy();
  return String(inner.id);
}

const MATCH_RULES = { serial_prefix: 'E2E2049TPL', custom_attributes: { site: 'e2e-2049' } };
// TemplateRequest.Config is []byte, so the wire form is a base64 string of
// the config bytes, sent and read back unchanged.
const CONFIG = Buffer.from(JSON.stringify({ e2e: { row: 2049 } })).toString('base64');

/** Seeds a template through the SDK and returns its id. */
async function seedTemplate(sdk: PlatformClient, name: string): Promise<string> {
  const resp = await sdk.device.createTemplate({
    name,
    description: 'seeded by device-templates.spec.ts',
    role: 'server',
    config: CONFIG,
    match_rules: MATCH_RULES,
  });
  expect(resp.success, `createTemplate failed: ${JSON.stringify(resp.error)}`).toBeTruthy();
  return createdId(resp.data, 'template');
}

/** Deletes a seeded template; one already deleted by the page is not an error. */
async function dropTemplate(sdk: PlatformClient, id: string): Promise<void> {
  await sdk.device.deleteTemplate(id);
}

test.describe('Device templates (real server)', () => {
  test('a template is created from the templates page', async ({ adminPage, sdk }) => {
    await requireEnabled(sdk, OP_CREATE_TEMPLATE);
    const name = uniqueName('create');

    await adminPage.goto('/devices/templates');
    await adminPage.getByRole('button', { name: 'Create Template', exact: true }).click();
    const dialog = adminPage.getByRole('dialog');
    await dialog.getByLabel('Template Name', { exact: true }).fill(name);
    await dialog.getByLabel('Description', { exact: true }).fill('created by device-templates.spec.ts');

    const answered = apiResponse(adminPage, 'POST', /^\/api\/v1\/device\/templates$/);
    await dialog.getByRole('button', { name: 'Create Template', exact: true }).click();
    const resp = await answered;
    expect(resp.status(), `${OP_CREATE_TEMPLATE} answers 200 or 201`).toBeLessThan(300);
    const id = createdId(unwrapPayload(await resp.json()), 'template');
    try {
      expect(resp.request().postDataJSON()).toMatchObject({ name });
      await expect(adminPage.getByRole('cell', { name, exact: true })).toBeVisible();
    } finally {
      await dropTemplate(sdk, id);
    }
  });

  test('a seeded template opens on its detail page', async ({ adminPage, sdk }) => {
    await requireEnabled(sdk, OP_CREATE_TEMPLATE, OP_GET_TEMPLATE);
    const name = uniqueName('get');
    const id = await seedTemplate(sdk, name);
    try {
      const answered = apiResponse(adminPage, 'GET', TEMPLATE_PATH);
      await adminPage.goto(`/devices/templates/${id}`);
      expect((await answered).status()).toBe(200);
      await expect(adminPage.getByRole('heading', { level: 1, name, exact: true })).toBeVisible();
    } finally {
      await dropTemplate(sdk, id);
    }
  });

  test('an edited template keeps its match rules', async ({ adminPage, sdk }) => {
    await requireEnabled(sdk, OP_CREATE_TEMPLATE, OP_GET_TEMPLATE, OP_UPDATE_TEMPLATE);
    const id = await seedTemplate(sdk, uniqueName('edit'));
    const edited = uniqueName('edited');
    try {
      await adminPage.goto(`/devices/templates/${id}/edit`);
      await expect(adminPage.getByRole('heading', { level: 1, name: 'Edit Template' })).toBeVisible();
      await adminPage.getByLabel('Template Name', { exact: true }).fill(edited);

      const answered = apiResponse(adminPage, 'PUT', TEMPLATE_PATH);
      await adminPage.getByRole('button', { name: 'Save', exact: true }).click();
      expect((await answered).status()).toBe(200);
      await expect(adminPage).toHaveURL(new RegExp(`/devices/templates/${id}/?$`));

      const fetched = await sdk.device.getTemplate(id);
      expect(fetched.success, `getTemplate failed: ${JSON.stringify(fetched.error)}`).toBeTruthy();
      expect(fetched.data?.name).toBe(edited);
      expect(fetched.data?.match_rules).toMatchObject(MATCH_RULES);
      expect(fetched.data?.config).toBe(CONFIG);
    } finally {
      await dropTemplate(sdk, id);
    }
  });

  test('a profile is created from a seeded template', async ({ adminPage, sdk }) => {
    await requireEnabled(sdk, OP_CREATE_TEMPLATE, OP_GET_TEMPLATE, OP_CREATE_PROFILE_FROM_TEMPLATE);
    const id = await seedTemplate(sdk, uniqueName('profile'));
    let profileId: string | undefined;
    try {
      await adminPage.goto(`/devices/templates/${id}`);
      await adminPage.getByRole('button', { name: 'Create Profile from Template', exact: true }).click();
      await expect(adminPage.getByRole('heading', { level: 1, name: 'Create Profile from Template' })).toBeVisible();

      const answered = apiResponse(adminPage, 'POST', /^\/api\/v1\/device\/templates\/[0-9]+\/create-profile$/);
      await adminPage.getByRole('button', { name: 'Create Profile', exact: true }).click();
      const resp = await answered;
      expect(resp.status(), `${OP_CREATE_PROFILE_FROM_TEMPLATE} answers 200 or 201`).toBeLessThan(300);
      profileId = createdId(unwrapPayload(await resp.json()), 'profile');
      await expect(adminPage.getByRole('heading', { name: 'Profile Created' })).toBeVisible();
    } finally {
      if (profileId) {
        const deleted = await sdk.device.deleteProfile(profileId);
        expect(deleted.success, `deleteProfile failed: ${JSON.stringify(deleted.error)}`).toBeTruthy();
      }
      await dropTemplate(sdk, id);
    }
  });

  test('a seeded template is deleted from its detail page', async ({ adminPage, sdk }) => {
    await requireEnabled(sdk, OP_CREATE_TEMPLATE, OP_GET_TEMPLATE, OP_DELETE_TEMPLATE);
    const name = uniqueName('delete');
    const id = await seedTemplate(sdk, name);
    try {
      await adminPage.goto(`/devices/templates/${id}`);
      await expect(adminPage.getByRole('heading', { level: 1, name, exact: true })).toBeVisible();
      await adminPage.getByRole('button', { name: 'Delete template', exact: true }).click();

      const answered = apiResponse(adminPage, 'DELETE', TEMPLATE_PATH);
      await adminPage.getByRole('dialog').getByRole('button', { name: 'Delete Template', exact: true }).click();
      expect((await answered).status()).toBeLessThan(300);
      await expect(adminPage).toHaveURL(/\/devices\/templates\/?$/);

      const fetched = await sdk.device.getTemplate(id);
      expect(fetched.success, 'the deleted template is gone').toBeFalsy();
    } finally {
      await dropTemplate(sdk, id);
    }
  });
});
