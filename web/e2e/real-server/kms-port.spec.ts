import type { Page, Response } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { test, expect } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/**
 * KMS pages (key list and key details) against the real-server harness
 * (#2035, port of the mocked kms.spec.ts).
 *
 * Each case seeds its keys through the SDK, reads the answer the page itself
 * got, and asserts the page shows that answer. When the server lists the key
 * list off, the page shows its "not enabled" card and sends no GET; a seed the
 * server refuses is off only when the service registry answers
 * SERVICE_NOT_CONFIGURED or the capability list shows the create op off, and
 * fails the case on any other refusal. The held spinner, the injected
 * failures and the skipped encryption placeholders stay in the mocked
 * kms.spec.ts: no real server answers them on demand.
 */

const LIST = '/api/v1/kms/keys';

interface Answer {
  status: number;
  body: Record<string, unknown>;
  /** True when the server lists the key list off and the page sent no GET. */
  off?: boolean;
}

interface KeyRow {
  keyId?: string;
  key_id?: string;
  name?: string;
  algorithm?: string;
  status?: string;
}

const idOf = (k: KeyRow): string => k.keyId ?? k.key_id ?? '';
/** The name the page shows for a key: its name, else its id (page.tsx). */
const shownName = (k: KeyRow): string => k.name || idOf(k);

/** The display form of an algorithm the key table shows (page.tsx mapAlgorithm). */
const ALGORITHM: Record<string, string> = {
  AES_256: 'AES-256',
  RSA_2048: 'RSA-2048',
  RSA_4096: 'RSA-4096',
  ECDSA_P256: 'ECDSA-P256',
  ECDSA_P384: 'ECDSA-P384',
};

/** The status badge the key table shows: active for an enabled key, else disabled (page.tsx). */
const statusBadge = (k: KeyRow): string => ((k.status ?? '').toLowerCase() === 'enabled' ? 'active' : 'disabled');

const isPath = (path: string) => (r: Response) => new URL(r.url()).pathname === path;

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

async function answerOf(res: Response): Promise<Answer> {
  let body: Record<string, unknown> = {};
  try {
    body = (await res.json()) as Record<string, unknown>;
  } catch {
    // no JSON body
  }
  const payload = body.payload;
  if (res.ok() && body.success === true && typeof payload === 'object' && payload !== null && !Array.isArray(payload)) {
    body = unwrapPayload<Record<string, unknown>>(body);
  }
  return { status: res.status(), body };
}

const rows = (a: Answer): KeyRow[] => (Array.isArray(a.body.keys) ? (a.body.keys as KeyRow[]) : []);

/** Whether the server lists op as on. */
async function offered(sdk: PlatformClient, op: string): Promise<boolean> {
  const res = await sdk.capabilities.list();
  expect(res.success, JSON.stringify(res.error)).toBeTruthy();
  const cap = (res.data?.capabilities ?? []).find((c) => c.op === op);
  return !!cap && cap.enabled;
}

/**
 * Opens /kms and returns the server's answer to the page's key list GET.
 * When the server lists that GET off, the page shows its not-enabled card
 * and sends no GET.
 */
async function openList(page: Page, sdk: PlatformClient): Promise<Answer> {
  if (!(await offered(sdk, `GET ${LIST}`))) {
    let sent = 0;
    page.on('request', (r) => {
      if (r.method() === 'GET' && new URL(r.url()).pathname === LIST) sent += 1;
    });
    await page.goto('/kms');
    await expect(page.getByTestId('kms-keys-not-enabled')).toBeVisible();
    expect(sent, `the page withholds GET ${LIST}`).toBe(0);
    return { status: 503, body: { reason: 'SERVICE_NOT_CONFIGURED' }, off: true };
  }
  const res = page.waitForResponse((r) => r.request().method() === 'GET' && isPath(LIST)(r));
  await page.goto('/kms');
  return answerOf(await res);
}

/** Asserts the key list shows the answer: not enabled, the error, or the first rows. */
async function expectListShows(page: Page, a: Answer) {
  if (a.off) {
    await expect(page.getByTestId('kms-keys-not-enabled')).toBeVisible();
    return;
  }
  if (a.status >= 400) {
    await expect(page.getByText(/error loading keys|^error$/i).first()).toBeVisible();
    return;
  }
  for (const k of rows(a).slice(0, 5)) {
    await expect(page.getByText(shownName(k), { exact: true }).first()).toBeVisible();
  }
}

/** A seeded key: its id and name, or off when the server verifiably offers no KMS. */
type Seeded = { id: string; name: string } | { off: true };

const unique = (prefix: string) => `${prefix}-${Date.now().toString(36)}${Math.floor(Math.random() * 1e4).toString(36)}`;

/**
 * Generates a key through the SDK. A refusal is off only for the service
 * registry's SERVICE_NOT_CONFIGURED or a create op the capability list shows
 * off; any other refusal fails the case with the status and body.
 */
async function seedKey(sdk: PlatformClient, name: string, algorithm: 'AES_256' | 'RSA_2048' | 'ECDSA_P256' = 'AES_256'): Promise<Seeded> {
  const usage = algorithm === 'AES_256' ? ['ENCRYPT', 'DECRYPT'] : ['SIGN', 'VERIFY'];
  const res = await sdk.kms.generateKey({
    name,
    keySpec: { algorithm, usage } as Parameters<PlatformClient['kms']['generateKey']>[0]['keySpec'],
  });
  if (!res.success) {
    const err = res.error as { status?: number; details?: { reason?: string } } | undefined;
    if (err?.status === 503 && err.details?.reason === 'SERVICE_NOT_CONFIGURED') return { off: true };
    if (!(await offered(sdk, `POST ${LIST}`))) return { off: true };
    throw new Error(`POST ${LIST} refused: ${JSON.stringify(res.error ?? null)}`);
  }
  // The created key's id: from the answer when it carries one, else from the
  // server's list, matched by name.
  const data = (res.data ?? {}) as { key?: KeyRow } & KeyRow;
  let id = idOf(data.key ?? {}) || idOf(data);
  if (!id) {
    const list = await sdk.kms.listKeys();
    const keys = ((list.data as { keys?: KeyRow[] } | undefined)?.keys ?? []) as KeyRow[];
    id = idOf(keys.find((k) => k.name === name) ?? {});
  }
  return { id: id || name, name };
}

async function drop(sdk: PlatformClient, s: Seeded) {
  if ('id' in s) await sdk.kms.deleteKey({ keyId: s.id, force: true }).catch(() => null);
}

/** The table row of a key, by the name the page shows. */
const rowOf = (page: Page, name: string) => page.getByRole('row', { name: new RegExp(escape(name), 'i') });

/** Opens a row's action menu and returns the menu item. */
async function rowMenuItem(page: Page, name: string, item: RegExp) {
  const row = rowOf(page, name);
  await expect(row).toBeVisible({ timeout: 10_000 });
  await row.getByRole('button').last().click({ timeout: 10_000 });
  return page.getByRole('menuitem', { name: item });
}

/** Opens a key's details page and returns the server's answer to its GET. */
async function openDetails(page: Page, id: string): Promise<Answer> {
  const path = `${LIST}/${encodeURIComponent(id)}`;
  const res = page.waitForResponse((r) => r.request().method() === 'GET' && isPath(path)(r));
  await page.goto(`/kms/${encodeURIComponent(id)}`);
  return answerOf(await res);
}

/** The key record of a details answer: the record itself, or its `key` field. */
const detailKey = (a: Answer): KeyRow => (a.body.key as KeyRow | undefined) ?? (a.body as KeyRow);

// The details page (key-detail-client.tsx) reads key.status, then metadata.status, upper-cases it and
// shows 'disabled' only for DISABLED; any other status is 'active' and offers Rotate and Disable.
const detailBadge = (a: Answer): string => {
  const k = detailKey(a);
  const status = k.status ?? (a.body.metadata as KeyRow | undefined)?.status ?? '';
  return String(status).toUpperCase() === 'DISABLED' ? 'disabled' : 'active';
};

test.describe('KMS, real server', () => {
  test.describe('Key list', () => {
    test('shows the key table, or the state of the list answer', async ({ adminPage, sdk }) => {
      const seed = await seedKey(sdk, unique('e2e-list-key'));
      try {
        const a = await openList(adminPage, sdk);
        await expect(adminPage.getByRole('heading', { name: /cryptographic keys/i })).toBeVisible();
        if (!a.off && a.status < 400 && rows(a).length > 0) {
          for (const col of [/name/i, /algorithm/i, /type/i, /status/i]) {
            await expect(adminPage.getByRole('columnheader', { name: col }).first()).toBeVisible();
          }
        }
        await expectListShows(adminPage, a);
        if ('id' in seed && !a.off && a.status < 400) {
          expect(rows(a).some((k) => shownName(k) === seed.name || idOf(k) === seed.id)).toBe(true);
        }
      } finally {
        await drop(sdk, seed);
      }
    });

    test('shows each key status as an active or disabled badge', async ({ adminPage, sdk }) => {
      const seed = await seedKey(sdk, unique('e2e-status-key'));
      try {
        const a = await openList(adminPage, sdk);
        await expectListShows(adminPage, a);
        for (const k of rows(a).slice(0, 5)) {
          await expect(rowOf(adminPage, shownName(k)).first()).toContainText(statusBadge(k));
        }
      } finally {
        await drop(sdk, seed);
      }
    });

    test('shows each key algorithm as its display badge', async ({ adminPage, sdk }) => {
      const seeds = [
        await seedKey(sdk, unique('e2e-aes-key'), 'AES_256'),
        await seedKey(sdk, unique('e2e-ec-key'), 'ECDSA_P256'),
      ];
      try {
        const a = await openList(adminPage, sdk);
        await expectListShows(adminPage, a);
        for (const k of rows(a).slice(0, 5)) {
          const shown = ALGORITHM[k.algorithm ?? ''] ?? 'AES-256';
          await expect(rowOf(adminPage, shownName(k)).first()).toContainText(shown);
        }
      } finally {
        for (const s of seeds) await drop(sdk, s);
      }
    });

    test('filters keys by the search box', async ({ adminPage, sdk }) => {
      const kept = await seedKey(sdk, unique('e2e-find-key'));
      const other = await seedKey(sdk, unique('e2e-skip-key'));
      try {
        const a = await openList(adminPage, sdk);
        if (!('id' in kept) || !('id' in other) || a.off || a.status >= 400) {
          await expectListShows(adminPage, a);
          return;
        }
        const keptName = shownName(rows(a).find((k) => k.name === kept.name || idOf(k) === kept.id) ?? { name: kept.name });
        const otherName = shownName(rows(a).find((k) => k.name === other.name || idOf(k) === other.id) ?? { name: other.name });
        // The table pages 10 keys at a time: the seeded key shows once the search narrows it.
        await adminPage.getByPlaceholder('Search keys by name...').fill(keptName);
        await expect(adminPage.getByText(keptName, { exact: true })).toBeVisible();
        await expect(adminPage.getByText(otherName, { exact: true })).toHaveCount(0);
      } finally {
        await drop(sdk, kept);
        await drop(sdk, other);
      }
    });
  });

  test.describe('Key details', () => {
    test('opens the key details from its row', async ({ adminPage, sdk }) => {
      const seed = await seedKey(sdk, unique('e2e-view-key'));
      try {
        const a = await openList(adminPage, sdk);
        test.skip(!('id' in seed) || !!a.off, 'KMS is not configured on this server (verified by the seed and capabilities)');
        const { id, name } = seed as { id: string; name: string };
        await (await rowMenuItem(adminPage, name, /view details/i)).click();
        await expect(adminPage).toHaveURL(new RegExp(`/kms/${escape(encodeURIComponent(id))}`));
      } finally {
        await drop(sdk, seed);
      }
    });

    test('shows the key record the server answers', async ({ adminPage, sdk }) => {
      const seed = await seedKey(sdk, unique('e2e-detail-key'));
      try {
        test.skip(!('id' in seed), 'KMS is not configured on this server (verified by the seed)');
        const { id } = seed as { id: string; name: string };
        const a = await openDetails(adminPage, id);
        if (a.status >= 400) {
          await expect(adminPage.getByText(/error loading key/i)).toBeVisible();
          return;
        }
        const k = detailKey(a);
        await expect(adminPage.getByRole('heading', { name: new RegExp(escape(shownName(k) || id), 'i') })).toBeVisible();
        if (k.algorithm) await expect(adminPage.getByText(k.algorithm, { exact: true }).first()).toBeVisible();
      } finally {
        await drop(sdk, seed);
      }
    });

    test('shows the server refusing an unknown key, with a way back', async ({ adminPage }) => {
      const a = await openDetails(adminPage, unique('e2e-no-such-key'));
      expect(a.status, 'the server refuses a key that does not exist').toBeGreaterThanOrEqual(400);
      await expect(adminPage.getByText(/key not found|error loading key/i).first()).toBeVisible();
      await expect(adminPage.getByRole('button', { name: /back to keys/i })).toBeVisible();
    });

    test('navigates back to the key list', async ({ adminPage, sdk }) => {
      const seed = await seedKey(sdk, unique('e2e-back-key'));
      try {
        test.skip(!('id' in seed), 'KMS is not configured on this server (verified by the seed)');
        const { id } = seed as { id: string; name: string };
        const a = await openDetails(adminPage, id);
        if (a.status >= 400) {
          await adminPage.getByRole('button', { name: /back to keys/i }).click();
        } else {
          const heading = adminPage.getByRole('heading', { name: new RegExp(escape(shownName(detailKey(a)) || id), 'i') });
          await expect(heading).toBeVisible();
          // The ghost ArrowLeft button beside the heading.
          await heading.locator('..').locator('..').locator('button').first().click();
        }
        await expect(adminPage).toHaveURL(/\/kms\/?$/, { timeout: 10_000 });
      } finally {
        await drop(sdk, seed);
      }
    });
  });

  test.describe('Key operations', () => {
    test('opens the generate key dialog', async ({ adminPage, sdk }) => {
      const a = await openList(adminPage, sdk);
      test.skip(!!a.off || !(await offered(sdk, `POST ${LIST}`)), 'the server lists key generation off');
      await adminPage.getByRole('button', { name: /generate key/i }).click();
      await expect(adminPage.getByRole('dialog')).toBeVisible();
      await expect(adminPage.getByRole('dialog').getByText(/generate new key/i).first()).toBeVisible();
    });

    test('generates a key, or shows the server refusing it', async ({ adminPage, sdk }) => {
      const a = await openList(adminPage, sdk);
      test.skip(!!a.off || !(await offered(sdk, `POST ${LIST}`)), 'the server lists key generation off');
      const name = unique('e2e-new-key');
      await adminPage.getByRole('button', { name: /generate key/i }).click();
      await adminPage.locator('input#name').fill(name);
      const res = adminPage.waitForResponse((r) => r.request().method() === 'POST' && isPath(LIST)(r));
      await adminPage.getByRole('button', { name: /generate/i }).last().click();
      const created = await answerOf(await res);
      let id = '';
      try {
        if (created.status < 400) {
          await expect(adminPage.getByText(/key generated successfully/i).first()).toBeVisible();
          const list = await sdk.kms.listKeys();
          const keys = ((list.data as { keys?: KeyRow[] } | undefined)?.keys ?? []) as KeyRow[];
          const k = keys.find((x) => x.name === name || idOf(x) === name);
          expect(k, `the server lists ${name}`).toBeDefined();
          id = idOf(k ?? {}) || name;
        } else {
          await expect(adminPage.getByText(/error generating key/i).first()).toBeVisible();
          await expect(adminPage.getByText(/key generated successfully/i)).toHaveCount(0);
        }
      } finally {
        if (id) await sdk.kms.deleteKey({ keyId: id, force: true }).catch(() => null);
      }
    });

    for (const op of [
      { item: /rotate/i, method: 'POST', cap: `POST ${LIST}/{name}/rotate`, ok: /key rotated successfully/i, bad: /error rotating key/i, label: 'rotates a key' },
      { item: /delete/i, method: 'DELETE', cap: `DELETE ${LIST}/{name}`, ok: /key deleted successfully/i, bad: /error deleting key/i, label: 'deletes a key after confirmation' },
    ]) {
      test(`${op.label}, or shows the server's refusal`, async ({ adminPage, sdk }) => {
        const seed = await seedKey(sdk, unique('e2e-op-key'));
        try {
          const a = await openList(adminPage, sdk);
          test.skip(!('id' in seed) || !!a.off, 'KMS is not configured on this server (verified by the seed and capabilities)');
          test.skip(!(await offered(sdk, op.cap)), `the server lists ${op.cap} off`);
          const { id, name } = seed as { id: string; name: string };
          // The table pages 10 keys at a time: narrow it to the seeded key.
          await adminPage.getByPlaceholder('Search keys by name...').fill(name, { timeout: 10_000 });
          const row = rowOf(adminPage, name);
          await expect(row).toBeVisible({ timeout: 10_000 });
          if (op.method === 'POST') {
            // The table offers Rotate Key only for a row whose status badge is active.
            const active = await row.getByText(/^active$/i).count();
            test.skip(active === 0, 'the seeded key row is not active: the table offers no Rotate Key');
          }
          adminPage.on('dialog', (d) => d.accept());
          const res = adminPage.waitForResponse(
            (r) =>
              r.request().method() === op.method &&
              (r.url().includes(encodeURIComponent(id)) || r.url().includes(encodeURIComponent(name))),
            { timeout: 10_000 },
          );
          await (await rowMenuItem(adminPage, name, op.item)).click({ timeout: 10_000 });
          const answer = await answerOf(await res);
          if (answer.status < 400) {
            await expect(adminPage.getByText(op.ok).first()).toBeVisible({ timeout: 10_000 });
            if (op.method === 'DELETE') {
              // Deleted, or scheduled for deletion: never an enabled key again.
              const got = await sdk.kms.getKey(id);
              const k = (got.data ?? {}) as { key?: KeyRow } & KeyRow;
              if (got.success) expect(String((k.key ?? k).status ?? '').toUpperCase()).not.toBe('ENABLED');
            }
          } else {
            await expect(adminPage.getByText(op.bad).first()).toBeVisible({ timeout: 10_000 });
            await expect(adminPage.getByText(op.ok)).toHaveCount(0);
          }
        } finally {
          await drop(sdk, seed);
        }
      });
    }

    test('keeps the key when the delete confirmation is dismissed', async ({ adminPage, sdk }) => {
      const seed = await seedKey(sdk, unique('e2e-keep-key'));
      try {
        const a = await openList(adminPage, sdk);
        test.skip(!('id' in seed) || !!a.off, 'KMS is not configured on this server (verified by the seed and capabilities)');
        test.skip(!(await offered(sdk, `DELETE ${LIST}/{name}`)), 'the server lists key deletion off');
        const { id, name } = seed as { id: string; name: string };
        let sent = 0;
        adminPage.on('request', (r) => {
          if (r.method() === 'DELETE' && r.url().includes(encodeURIComponent(id))) sent += 1;
        });
        adminPage.on('dialog', (d) => d.dismiss());
        await (await rowMenuItem(adminPage, name, /delete/i)).click();
        await expect(rowOf(adminPage, name)).toBeVisible();
        expect(sent, 'a dismissed confirmation sends no DELETE').toBe(0);
        const got = await sdk.kms.getKey(id);
        expect(got.success, JSON.stringify(got.error)).toBeTruthy();
      } finally {
        await drop(sdk, seed);
      }
    });

    test('answers Rotate on the details page with its not-supported notice', async ({ adminPage, sdk }) => {
      const seed = await seedKey(sdk, unique('e2e-drot-key'));
      try {
        test.skip(!('id' in seed), 'KMS is not configured on this server (verified by the seed)');
        const { id } = seed as { id: string; name: string };
        const a = await openDetails(adminPage, id);
        expect(a.status, JSON.stringify(a.body)).toBeLessThan(400);
        adminPage.on('dialog', (d) => d.accept());
        const rotate = adminPage.getByRole('button', { name: /^rotate$/i });
        if (detailBadge(a) !== 'active') {
          // The page offers Rotate and Disable only for an enabled key.
          await expect(rotate).toHaveCount(0);
          return;
        }
        if (!(await offered(sdk, `POST ${LIST}/{name}/rotate`))) {
          // Gated: the server lists rotate off, so the page disables the button.
          await expect(rotate).toBeDisabled();
          return;
        }
        await rotate.click();
        await expect(adminPage.getByText(/rotation is not currently supported/i).first()).toBeVisible();
      } finally {
        await drop(sdk, seed);
      }
    });

    test('disables a key with Delete on its details page, or shows the server refusing it', async ({ adminPage, sdk }) => {
      const seed = await seedKey(sdk, unique('e2e-dis-key'));
      try {
        test.skip(!('id' in seed), 'KMS is not configured on this server (verified by the seed)');
        const { id } = seed as { id: string; name: string };
        const a = await openDetails(adminPage, id);
        expect(a.status, JSON.stringify(a.body)).toBeLessThan(400);
        // The details page offers Rotate and Delete only for an active key; Delete is its only
        // destructive button, and its success toast reads 'Key disabled successfully'.
        test.skip(detailBadge(a) !== 'active', 'the seeded key is not enabled: the page offers no Delete');
        test.skip(!(await offered(sdk, `DELETE ${LIST}/{name}`)), `the server lists DELETE ${LIST}/{name} off`);
        adminPage.on('dialog', (d) => d.accept());
        const res = adminPage.waitForResponse(
          (r) => r.request().method() === 'DELETE' && r.url().includes(encodeURIComponent(id)),
          { timeout: 10_000 },
        );
        await adminPage.getByRole('button', { name: /^delete$/i }).click({ timeout: 10_000 });
        const answer = await answerOf(await res);
        if (answer.status < 400) {
          await expect(adminPage.getByText(/key disabled successfully/i).first()).toBeVisible({ timeout: 10_000 });
        } else {
          await expect(adminPage.getByText(/^error$/i).first()).toBeVisible({ timeout: 10_000 });
          await expect(adminPage.getByText(/key disabled successfully/i)).toHaveCount(0);
        }
      } finally {
        await drop(sdk, seed);
      }
    });

    test('shows the details page of a key that can be deleted', async ({ adminPage, sdk }) => {
      const seed = await seedKey(sdk, unique('e2e-ddel-key'));
      try {
        test.skip(!('id' in seed), 'KMS is not configured on this server (verified by the seed)');
        const { id } = seed as { id: string; name: string };
        const a = await openDetails(adminPage, id);
        expect(a.status, JSON.stringify(a.body)).toBeLessThan(400);
        await expect(adminPage.getByRole('heading', { name: new RegExp(escape(shownName(detailKey(a)) || id), 'i') })).toBeVisible();
      } finally {
        await drop(sdk, seed);
      }
    });
  });

  test.describe('Access control', () => {
    test('lets the signed-in tenant admin view the keys page', async ({ adminPage, sdk }) => {
      await openList(adminPage, sdk);
      await expect(adminPage).toHaveURL(/\/kms/);
      await expect(adminPage.getByRole('heading', { name: /cryptographic keys/i })).toBeVisible();
    });

    test('redirects a signed-out visitor to login', async ({ page }) => {
      await page.goto('/kms');
      await expect(page).toHaveURL(/\/auth\/webauthn/);
    });

    // A tenant member (memberPage: invited, registered through the link, not
    // owner) stays on the page and sees what the server answers its own
    // session: the keys, the not-enabled card, or the server's refusal, never
    // a login redirect.
    test('lets a tenant member view the keys the server answers', async ({ memberPage, sdk }) => {
      const a = await openList(memberPage, sdk);
      await expect(memberPage).not.toHaveURL(/\/auth\/webauthn/);
      await expect(memberPage.getByRole('heading', { name: /cryptographic keys/i })).toBeVisible();
      await expectListShows(memberPage, a);
    });
  });
});
