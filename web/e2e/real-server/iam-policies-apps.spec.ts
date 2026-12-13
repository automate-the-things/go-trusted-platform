import type { Locator } from '@playwright/test';

import type { Capability, PlatformClient } from 'trusted-platform-sdk';

import { expect, test } from './fixtures';

/**
 * Real-server spec for the IAM policy and app pages (row #2054, epic #1665).
 *
 * Creates a policy through the console's new-policy form, then drives
 * GetPolicy, ValidatePolicy, UpdatePolicy (description only: the server
 * refuses a spec on update), GetApp and UpdateApp through the console against
 * the real server: no page.route, every answer comes from the API. Each gated
 * control is checked against the operation's entry in sdk.capabilities.list():
 * an operation the server enables must leave its control enabled, send the
 * request and answer 200 with the expected result; an operation it does not
 * enable must leave its control disabled with the entry's reason, and the
 * resource must stay unchanged.
 *
 * The pinned server's GetPolicy may return no spec; the validate card then
 * takes a pasted spec, so an enabled Validate sends a real POST that must
 * answer 200 with a valid result. An enabled policy edit or app rename must
 * answer 200 and persist (page text and SDK read).
 */

function unique(prefix: string): string {
  return `${prefix}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`;
}

/** The REST wire carries the resource either bare or under a key. */
function unwrap(data: unknown, key: string): Record<string, unknown> {
  const raw = (data ?? {}) as Record<string, unknown>;
  return ((raw[key] as Record<string, unknown> | undefined) ?? raw) as Record<string, unknown>;
}

const VALIDATE_POLICY_OP = 'POST /api/v1/iam/tenants/{tenant}/policies/validate';
const TEST_POLICY_OP = 'POST /api/v1/iam/tenants/{tenant}/policies/test';
const UPDATE_POLICY_OP = 'PUT /api/v1/iam/tenants/{tenant}/policies/{id}';
const UPDATE_APP_OP = 'PUT /api/v1/iam/tenants/{tenant}/apps/{id}';

/** The server's own capability entry for `op`, read through the SDK. */
async function capability(sdk: PlatformClient, op: string): Promise<Capability> {
  const res = await sdk.capabilities.list();
  expect(res.success, `capabilities.list: ${JSON.stringify(res.error)}`).toBe(true);
  const found = (res.data?.capabilities ?? []).find((c) => c.op === op);
  expect(found, `the capabilities list has no entry for ${op}`).toBeDefined();
  return found!;
}

/**
 * Asserts the gated control follows the server's entry for its op: it names
 * the op, is enabled when the entry is, and otherwise is disabled with the
 * entry's reason as its title. Returns whether the server enables the op.
 */
async function expectGatedBy(control: Locator, cap: Capability): Promise<boolean> {
  await expect(control).toHaveAttribute('data-capability-op', cap.op);
  await expect(control).toHaveAttribute('data-capability-enabled', cap.enabled ? 'true' : 'false', {
    timeout: 15_000,
  });
  if (cap.enabled) {
    await expect(control).toBeEnabled();
  } else {
    await expect(control).toBeDisabled();
    await expect(control).toHaveAttribute('title', cap.reason ?? '');
  }
  return cap.enabled;
}

test.describe('IAM policies and apps (real server)', () => {
  // Each test registers the removal of what it created as soon as the
  // server holds it; afterEach runs them on success, failure and early
  // return, newest first, so no policy or app outlives its test. Every
  // removal runs even when an earlier one fails; an SDK refusal or a throw
  // counts as a failure, and the resources left behind are reported by name.
  type Cleanup = { what: string; undo: () => Promise<{ success: boolean; error?: unknown }> };
  let cleanups: Cleanup[] = [];
  test.afterEach(async () => {
    const pending = cleanups.reverse();
    cleanups = [];
    const left: string[] = [];
    for (const { what, undo } of pending) {
      try {
        const res = await undo();
        if (!res.success) left.push(`${what}: ${JSON.stringify(res.error)}`);
      } catch (err) {
        left.push(`${what}: ${String(err)}`);
      }
    }
    expect(left, 'real-server cleanup left resources behind').toEqual([]);
  });

  test('creates a policy through the form, views, validates and edits it', async ({ adminPage, sdk, tenant }) => {
    const name = unique('e2e-policy');
    const description = 'created by the real-server spec';

    // CreatePolicy through the console's form: the POST the page sends must
    // answer 2xx and the policy must then read back through the SDK.
    await adminPage.goto('/iam/policies/new');
    await adminPage.getByLabel('Name *', { exact: true }).fill(name);
    await adminPage.getByLabel('Description', { exact: true }).fill(description);
    await adminPage.getByLabel('Actions (comma-separated)', { exact: true }).fill('read');
    await adminPage.getByLabel('Resources (comma-separated)', { exact: true }).fill('kv://e2e/*');
    const create = adminPage.getByRole('button', { name: 'Create Policy', exact: true });
    await expect(create).toHaveAttribute('data-capability-enabled', 'true');
    const posted = adminPage.waitForResponse(
      (r) =>
        r.request().method() === 'POST' &&
        new URL(r.url()).pathname === `/api/v1/iam/tenants/${tenant.id}/policies`,
      { timeout: 15_000 },
    );
    await create.click();
    const createResponse = await posted;
    // Registered before the status is checked: a refused answer may still
    // have left the policy behind.
    cleanups.push({ what: `policy ${name}`, undo: () => sdk.iam.deletePolicy(tenant.id, name) });
    expect(createResponse.ok(), await createResponse.text()).toBe(true);
    const created = await sdk.iam.getPolicy(tenant.id, name);
    expect(created.success, JSON.stringify(created.error)).toBe(true);

    // GetPolicy
    await adminPage.goto(`/iam/policies/${encodeURIComponent(name)}`);
    await expect(adminPage.getByText(name, { exact: true }).first()).toBeVisible({ timeout: 15_000 });
    await expect(adminPage.getByText(description, { exact: true })).toBeVisible();

    // ValidatePolicy: the card validates the YAML in its field. The pinned
    // server's GetPolicy may return no spec, so the spec pastes a valid one
    // whenever the field is empty; either way a real POST must answer 200.
    const yamlField = adminPage.getByLabel('Policy YAML to validate', { exact: true });
    if ((await yamlField.inputValue()).trim() === '') {
      await yamlField.fill(
        [
          'apiVersion: v1',
          'kind: Policy',
          'metadata:',
          `  name: "${name}"`,
          `  tenant: "${tenant.id}"`,
          `  description: "${description}"`,
          'spec:',
          '  rules:',
          '    - name: rule-1',
          '      effect: allow',
          '      actions: ["read"]',
          '      resources: ["kv://e2e/*"]',
        ].join('\n'),
      );
    }
    const validate = adminPage.getByRole('button', { name: 'Validate', exact: true });
    if (await expectGatedBy(validate, await capability(sdk, VALIDATE_POLICY_OP))) {
      const validated = adminPage.waitForResponse(
        (r) =>
          r.request().method() === 'POST' &&
          new URL(r.url()).pathname === `/api/v1/iam/tenants/${tenant.id}/policies/validate`,
        { timeout: 15_000 },
      );
      await validate.click();
      const validation = await validated;
      expect(validation.status(), await validation.text()).toBe(200);
      await expect(adminPage.getByText('Policy is valid', { exact: true })).toBeVisible({ timeout: 15_000 });
    }

    // TestPolicy: the card submits one case against the stored policy. When
    // the server enables TestPolicy the POST must answer 200 with the
    // decision; otherwise Run test is disabled with the entry's reason.
    await adminPage.getByLabel('Subject', { exact: true }).fill('user:e2e');
    await adminPage.getByLabel('Action', { exact: true }).fill('read');
    await adminPage.getByLabel('Resource', { exact: true }).fill('kv://e2e/item');
    const runTest = adminPage.getByRole('button', { name: 'Run test', exact: true });
    if (await expectGatedBy(runTest, await capability(sdk, TEST_POLICY_OP))) {
      const tested = adminPage.waitForResponse(
        (r) =>
          r.request().method() === 'POST' &&
          new URL(r.url()).pathname === `/api/v1/iam/tenants/${tenant.id}/policies/test`,
        { timeout: 15_000 },
      );
      await runTest.click();
      const testResponse = await tested;
      expect(testResponse.status(), await testResponse.text()).toBe(200);
      // The policy allows read on kv://e2e/*: the decision must say so.
      await expect(adminPage.getByRole('status').filter({ hasText: /^Allowed$/ })).toBeVisible({
        timeout: 15_000,
      });

      // An action the policy does not grant must come back denied.
      await adminPage.getByLabel('Action', { exact: true }).fill('delete');
      const deniedCall = adminPage.waitForResponse(
        (r) =>
          r.request().method() === 'POST' &&
          new URL(r.url()).pathname === `/api/v1/iam/tenants/${tenant.id}/policies/test`,
        { timeout: 15_000 },
      );
      await runTest.click();
      const deniedResponse = await deniedCall;
      expect(deniedResponse.status(), await deniedResponse.text()).toBe(200);
      await expect(adminPage.getByRole('status').filter({ hasText: /^Denied$/ })).toBeVisible({
        timeout: 15_000,
      });
    }

    // UpdatePolicy: Edit follows the server's PUT entry. Disabled, it carries
    // the entry's reason before any edit mode and the policy keeps its
    // description; enabled, the edit must answer 200 and persist (page text
    // and SDK read).
    const updateCap = await capability(sdk, UPDATE_POLICY_OP);
    const edit = adminPage.getByRole('button', { name: 'Edit', exact: true });
    if (!(await expectGatedBy(edit, updateCap))) {
      await expect(adminPage.getByLabel('Description', { exact: true })).toHaveCount(0);
      const kept = await sdk.iam.getPolicy(tenant.id, name);
      expect(kept.success).toBe(true);
      expect(unwrap(kept.data, 'policy').description).toBe(description);
      return;
    }
    await edit.click();
    await adminPage.getByLabel('Description', { exact: true }).fill('edited by the real-server spec');
    const save = adminPage.getByRole('button', { name: 'Save', exact: true });
    expect(await expectGatedBy(save, updateCap)).toBe(true);
    const put = adminPage.waitForResponse(
      (r) =>
        r.request().method() === 'PUT' &&
        new URL(r.url()).pathname ===
          `/api/v1/iam/tenants/${tenant.id}/policies/${encodeURIComponent(name)}`,
      { timeout: 15_000 },
    );
    await save.click();
    const response = await put;
    expect(response.status(), await response.text()).toBe(200);
    await expect(adminPage.getByText('edited by the real-server spec', { exact: true })).toBeVisible({
      timeout: 15_000,
    });
    const got = await sdk.iam.getPolicy(tenant.id, name);
    expect(got.success).toBe(true);
    expect(unwrap(got.data, 'policy').description).toBe('edited by the real-server spec');
  });

  test('opens an app and renames it', async ({ adminPage, sdk, tenant }) => {
    const name = unique('e2e-app');
    const registered = await sdk.iam.registerApp({
      tenantId: tenant.id,
      name,
      redirectUris: ['https://example.com/callback'],
      grantTypes: ['client_credentials'],
    } as Parameters<typeof sdk.iam.registerApp>[0]);
    expect(registered.success).toBe(true);
    const app = unwrap(registered.data, 'app');
    const clientId = String(app.client_id ?? app.clientId ?? '');
    expect(clientId).not.toBe('');
    cleanups.push({ what: `app ${clientId}`, undo: () => sdk.iam.deleteApp(tenant.id, clientId) });

    // GetApp
    await adminPage.goto(`/iam/apps/${encodeURIComponent(clientId)}`);
    await expect(adminPage.getByText(name, { exact: true }).first()).toBeVisible({ timeout: 15_000 });

    // UpdateApp
    const renamed = `${name}-renamed`;
    await adminPage.getByLabel('Application name').fill(renamed);
    const save = adminPage.getByRole('button', { name: 'Save', exact: true });
    // When the server enables UpdateApp the rename must answer 200 and
    // persist; otherwise Save is disabled with the entry's reason and the
    // name stays.
    if (!(await expectGatedBy(save, await capability(sdk, UPDATE_APP_OP)))) {
      const kept = await sdk.iam.getApp(tenant.id, clientId);
      expect(kept.success).toBe(true);
      expect(unwrap(kept.data, 'app').name).toBe(name);
      return;
    }
    const put = adminPage.waitForResponse(
      (r) =>
        r.request().method() === 'PUT' &&
        r.url().includes('/iam/tenants/') &&
        r.url().includes(`/apps/${encodeURIComponent(clientId)}`),
      { timeout: 15_000 },
    );
    await save.click();
    const response = await put;
    expect(response.status(), await response.text()).toBe(200);
    await expect(adminPage.getByText(renamed, { exact: true }).first()).toBeVisible({ timeout: 15_000 });
    const got = await sdk.iam.getApp(tenant.id, clientId);
    expect(got.success).toBe(true);
    expect(unwrap(got.data, 'app').name).toBe(renamed);
  });
});
