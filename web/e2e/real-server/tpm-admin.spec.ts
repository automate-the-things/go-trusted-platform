import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { Locator, Page, Response } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';
import { unwrapPayload } from './fixtures/wire';

/**
 * The TPM admin page against the real platformd on the TPM simulator (#2068,
 * epic #1665): GetCapabilities, GetPlatformAttributes, Provision, Clear,
 * CreateAK, DeleteAK, CreateEK, DeleteEK, ImportEKCertificate, CreateSRK and
 * DeleteSRK. The EK and SRK writes are checked gated with their confirm
 * dismissed, and then run for real with the confirm accepted in a serial
 * block that puts the EK, its certificate and the SRK back.
 *
 * No page.route mocks: each control first asserts its capability gate
 * against the server's own GET /api/v1/capabilities listing; a control the
 * server does not offer must be disabled with the reason, and a click on it
 * must send nothing.
 *
 * The spec never provisions, clears, or creates the platform AK: Provision
 * and Create AK are checked visible and gated only, and Clear (with its own
 * Lockout password field) has its window.confirm dismissed, so no POST
 * /api/v1/tpm/clear leaves the page. The page offers no Delete AK: the AK is
 * the TPM-resident IAK, and the spec checks through the SDK that the server
 * refuses DeleteAK and the AK stays.
 */

const CAPS_OP = 'GET /api/v1/tpm/capabilities';
const PLATFORM_OP = 'GET /api/v1/tpm/platform';
const PROVISION_OP = 'POST /api/v1/tpm/provision';
const CLEAR_OP = 'POST /api/v1/tpm/clear';
const CREATE_AK_OP = 'POST /api/v1/tpm/ak';
const DELETE_AK_OP = 'DELETE /api/v1/tpm/ak';
const CREATE_EK_OP = 'POST /api/v1/tpm/ek';
const DELETE_EK_OP = 'DELETE /api/v1/tpm/ek';
const CREATE_SRK_OP = 'POST /api/v1/tpm/srk';
const DELETE_SRK_OP = 'DELETE /api/v1/tpm/srk';
const IMPORT_EK_CERT_OP = 'POST /api/v1/tpm/ek/certificate';

interface ServerCapability {
  enabled: boolean;
  reason?: string;
}

/** The server's own answer for op, or undefined when it does not list it. */
async function serverCapability(sdk: PlatformClient, op: string): Promise<ServerCapability | undefined> {
  const listing = await sdk.capabilities.list();
  expect(listing.success, `capabilities listing failed: ${JSON.stringify(listing.error)}`).toBeTruthy();
  return listing.data?.capabilities.find((c) => c.op === op);
}

/**
 * Asserts the gate of control against the server's listing and returns
 * whether the control is offered. An op the server does not list, or lists
 * disabled, must leave the control disabled with a reason.
 */
async function assertGate(sdk: PlatformClient, control: Locator, op: string): Promise<boolean> {
  const cap = await serverCapability(sdk, op);
  const enabled = cap?.enabled === true;
  await expect(control).toBeVisible();
  await expect(control).toHaveAttribute('data-capability-enabled', enabled ? 'true' : 'false');
  if (!enabled) {
    await expect(control).toBeDisabled();
    if (cap?.reason) {
      await expect(control).toHaveAttribute('title', cap.reason);
    } else {
      await expect(control).toHaveAttribute('title', /.+/);
    }
  }
  return enabled;
}

/** Records every request the page sends under /api/v1/tpm/. */
function tpmRequests(page: Page): string[] {
  const sent: string[] = [];
  page.on('request', (r) => {
    const path = new URL(r.url()).pathname;
    if (path.startsWith('/api/v1/tpm/')) sent.push(`${r.method()} ${path}`);
  });
  return sent;
}

/** Waits for the page's own request of method to a path matching path. */
function apiResponse(page: Page, method: string, path: RegExp): Promise<Response> {
  return page.waitForResponse((r) => r.request().method() === method && path.test(new URL(r.url()).pathname));
}

/** A clicked control the server does not offer sends no request. */
async function assertWithheld(page: Page, control: Locator, sent: string[], route: string): Promise<void> {
  await control.click({ force: true });
  await page.waitForLoadState('networkidle');
  expect(sent).not.toContain(route);
}

function button(page: Page, name: string): Locator {
  return page.getByRole('button', { name, exact: true });
}

test.describe('TPM admin access', () => {
  test('redirects the admin page to login when not authenticated', async ({ page }) => {
    await page.goto('/tpm/admin');
    await expect(page).toHaveURL(/\/auth\/webauthn/);
  });
});

test.describe('TPM admin reads', () => {
  test("Refresh shows what the server's GET /tpm/capabilities answered", async ({ adminPage, sdk }) => {
    const sent = tpmRequests(adminPage);
    await adminPage.goto('/tpm/admin');
    await expect(adminPage.getByRole('heading', { name: 'TPM Admin' })).toBeVisible();

    const refresh = button(adminPage, 'Refresh');
    if (!(await assertGate(sdk, refresh, CAPS_OP))) {
      await assertWithheld(adminPage, refresh, sent, CAPS_OP);
      return;
    }

    const answered = apiResponse(adminPage, 'GET', /^\/api\/v1\/tpm\/capabilities$/);
    await refresh.click();
    const resp = await answered;
    if (resp.ok()) {
      const caps = unwrapPayload<{ algorithms?: string[] }>(await resp.json());
      await expect(adminPage.getByText('Algorithms', { exact: true })).toBeVisible();
      const first = caps.algorithms?.[0];
      if (first) await expect(adminPage.getByText(first, { exact: true }).first()).toBeVisible();
    } else {
      await expect(adminPage.getByTestId('capabilities-error')).toBeVisible();
    }
  });

  test("shows what the server's GET /tpm/platform answered", async ({ adminPage, sdk }) => {
    const cap = await serverCapability(sdk, PLATFORM_OP);
    if (cap?.enabled !== true) {
      const sent = tpmRequests(adminPage);
      await adminPage.goto('/tpm/admin');
      await adminPage.waitForLoadState('networkidle');
      expect(sent).not.toContain(PLATFORM_OP);
      return;
    }

    const answered = apiResponse(adminPage, 'GET', /^\/api\/v1\/tpm\/platform$/);
    await adminPage.goto('/tpm/admin');
    const resp = await answered;
    if (resp.ok()) {
      const platform = unwrapPayload<{ isFips?: boolean }>(await resp.json());
      const fips = platform.isFips === undefined ? '-' : platform.isFips ? 'yes' : 'no';
      await expect(adminPage.getByTestId('platform-fips')).toHaveText(fips);
    } else {
      await expect(adminPage.getByTestId('platform-error')).toBeVisible();
    }
  });
});

test.describe('TPM admin writes', () => {
  test('Provision is shown and gated, and never sent', async ({ adminPage, sdk }) => {
    const sent = tpmRequests(adminPage);
    await adminPage.goto('/tpm/admin');

    const provision = button(adminPage, 'Provision');
    if (!(await assertGate(sdk, provision, PROVISION_OP))) {
      await assertWithheld(adminPage, provision, sent, PROVISION_OP);
      return;
    }
    // Provision sends on one click (no confirm), so the spec does not click it.
    await expect(provision).toBeEnabled();
    expect(sent).not.toContain(PROVISION_OP);
  });

  test('Clear asks first, and a dismissed confirm sends nothing', async ({ adminPage, sdk }) => {
    const sent = tpmRequests(adminPage);
    await adminPage.goto('/tpm/admin');

    const clear = button(adminPage, 'Clear');
    if (!(await assertGate(sdk, clear, CLEAR_OP))) {
      await assertWithheld(adminPage, clear, sent, CLEAR_OP);
      return;
    }

    await expect(adminPage.getByLabel('Lockout password')).toBeVisible();
    let asked = '';
    adminPage.once('dialog', (d) => {
      asked = d.message();
      void d.dismiss();
    });
    await clear.click();
    await adminPage.waitForLoadState('networkidle');
    expect(asked).toContain('Clear the TPM?');
    expect(sent).not.toContain(CLEAR_OP);
  });

  test('Create AK is shown and gated, and never sent', async ({ adminPage, sdk }) => {
    const sent = tpmRequests(adminPage);
    await adminPage.goto('/tpm/admin');

    const create = button(adminPage, 'Create AK');
    if (!(await assertGate(sdk, create, CREATE_AK_OP))) {
      await assertWithheld(adminPage, create, sent, CREATE_AK_OP);
      return;
    }
    // A new AK would replace the platform AK the other TPM specs read: not clicked.
    await expect(create).toBeEnabled();
    expect(sent).not.toContain(CREATE_AK_OP);
  });

  test('Create EK asks first, and a dismissed confirm sends nothing', async ({ adminPage, sdk }) => {
    const sent = tpmRequests(adminPage);
    await adminPage.goto('/tpm/admin');

    const create = button(adminPage, 'Create EK');
    if (!(await assertGate(sdk, create, CREATE_EK_OP))) {
      await assertWithheld(adminPage, create, sent, CREATE_EK_OP);
      return;
    }
    // A new EK would replace the platform EK the other TPM specs read: the
    // spec dismisses the confirm and checks nothing was sent.
    let asked = '';
    adminPage.once('dialog', (d) => {
      asked = d.message();
      void d.dismiss();
    });
    await create.click();
    await adminPage.waitForLoadState('networkidle');
    expect(asked).toContain('Create the EK?');
    expect(sent).not.toContain(CREATE_EK_OP);
  });

  test('Delete EK asks first, and a dismissed confirm sends nothing', async ({ adminPage, sdk }) => {
    const sent = tpmRequests(adminPage);
    await adminPage.goto('/tpm/admin');

    const del = button(adminPage, 'Delete EK');
    if (!(await assertGate(sdk, del, DELETE_EK_OP))) {
      await assertWithheld(adminPage, del, sent, DELETE_EK_OP);
      return;
    }
    // Delete EK names the platform's EK handle: with no EK reported it stays
    // disabled. The other TPM specs read the EK, so the confirm is dismissed.
    const platform = await sdk.tpm.getPlatformAttributes();
    if (platform.data?.ek?.handle === undefined) {
      await expect(del).toBeDisabled();
      return;
    }
    await expect(del).toBeEnabled();
    let asked = '';
    adminPage.once('dialog', (d) => {
      asked = d.message();
      void d.dismiss();
    });
    await del.click();
    await adminPage.waitForLoadState('networkidle');
    expect(asked).toContain('Delete the EK at');
    expect(sent).not.toContain(DELETE_EK_OP);
  });

  test('Import EK certificate needs a certificate, asks first, and a dismissed confirm sends nothing', async ({ adminPage, sdk }) => {
    const sent = tpmRequests(adminPage);
    await adminPage.goto('/tpm/admin');

    const importCert = button(adminPage, 'Import EK certificate');
    if (!(await assertGate(sdk, importCert, IMPORT_EK_CERT_OP))) {
      await assertWithheld(adminPage, importCert, sent, IMPORT_EK_CERT_OP);
      return;
    }
    // Empty, there is nothing to import; with text the confirm is dismissed,
    // because an import would replace the certificate the other specs read.
    await expect(importCert).toBeDisabled();
    await adminPage.getByLabel('EK certificate').fill('AQID');
    await expect(importCert).toBeEnabled();
    let asked = '';
    adminPage.once('dialog', (d) => {
      asked = d.message();
      void d.dismiss();
    });
    await importCert.click();
    await adminPage.waitForLoadState('networkidle');
    expect(asked).toContain('Import this EK certificate?');
    expect(sent).not.toContain(IMPORT_EK_CERT_OP);
  });

  test('Create SRK asks first, and a dismissed confirm sends nothing', async ({ adminPage, sdk }) => {
    const sent = tpmRequests(adminPage);
    await adminPage.goto('/tpm/admin');

    const create = button(adminPage, 'Create SRK');
    if (!(await assertGate(sdk, create, CREATE_SRK_OP))) {
      await assertWithheld(adminPage, create, sent, CREATE_SRK_OP);
      return;
    }
    // A new SRK would replace the parent of the keys the other TPM specs
    // seal under: the spec dismisses the confirm and checks nothing was sent.
    let asked = '';
    adminPage.once('dialog', (d) => {
      asked = d.message();
      void d.dismiss();
    });
    await create.click();
    await adminPage.waitForLoadState('networkidle');
    expect(asked).toContain('Create the SRK?');
    expect(sent).not.toContain(CREATE_SRK_OP);
  });

  test('Delete SRK asks first, and a dismissed confirm sends nothing', async ({ adminPage, sdk }) => {
    const sent = tpmRequests(adminPage);
    await adminPage.goto('/tpm/admin');

    const del = button(adminPage, 'Delete SRK');
    if (!(await assertGate(sdk, del, DELETE_SRK_OP))) {
      await assertWithheld(adminPage, del, sent, DELETE_SRK_OP);
      return;
    }
    // Delete SRK names the platform's SRK handle: with no SRK reported it
    // stays disabled. The other TPM specs seal under the SRK, so the confirm
    // is dismissed.
    const platform = await sdk.tpm.getPlatformAttributes();
    if (platform.data?.srk?.handle === undefined) {
      await expect(del).toBeDisabled();
      return;
    }
    await expect(del).toBeEnabled();
    let asked = '';
    adminPage.once('dialog', (d) => {
      asked = d.message();
      void d.dismiss();
    });
    await del.click();
    await adminPage.waitForLoadState('networkidle');
    expect(asked).toContain('Delete the SRK at');
    expect(sent).not.toContain(DELETE_SRK_OP);
  });

  test('offers no Delete AK, and the server refuses DeleteAK', async ({ adminPage, sdk }) => {
    await adminPage.goto('/tpm/admin');
    await expect(adminPage.getByRole('heading', { name: 'TPM Admin' })).toBeVisible();
    await expect(button(adminPage, 'Delete AK')).toHaveCount(0);

    const cap = await serverCapability(sdk, DELETE_AK_OP);
    if (cap?.enabled !== true) return;

    // The AK is the device IAK: DeleteAK refuses it and evicts nothing.
    const before = await sdk.tpm.getAK();
    expect(before.success, `GetAK failed: ${JSON.stringify(before.error)}`).toBeTruthy();
    const handle = before.data?.handle;
    expect(handle).toBeDefined();
    const res = await sdk.tpm.deleteAK({ handle: handle as number });
    expect(res.success).toBe(false);
    expect(res.error?.message).toContain('not evicted');
    const after = await sdk.tpm.getAK();
    expect(after.success, `GetAK failed: ${JSON.stringify(after.error)}`).toBeTruthy();
    expect(after.data?.handle).toBe(handle);
  });
});

/**
 * A self-signed DER certificate, base64, for a platform that holds no EK
 * certificate to put back: openssl writes it into a throwaway directory.
 */
function testEKCertificate(): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'tpm-admin-ekcert-'));
  try {
    execFileSync(
      'openssl',
      [
        'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes',
        '-keyout', 'key.pem', '-subj', '/CN=e2e-tpm-admin-ek', '-days', '1',
        '-outform', 'DER', '-out', 'cert.der',
      ],
      { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] },
    );
    return readFileSync(path.join(dir, 'cert.der')).toString('base64');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Accepts the next confirm on page and returns the message it asked. */
function acceptConfirm(page: Page): () => string {
  let asked = '';
  page.once('dialog', (d) => {
    asked = d.message();
    void d.accept();
  });
  return () => asked;
}

/**
 * The EK and SRK writes, run for real on the simulator: each confirm is
 * accepted and each effect is read back through the SDK. The other TPM specs
 * read the EK and seal under the SRK, so the block puts them back: Create EK
 * re-derives the same EK (a primary key from the same template and seed),
 * the certificate read first is imported again, and Create SRK re-derives the
 * SRK. The afterAll repeats that restore when a test failed half way. The
 * real-server config runs one worker with fullyParallel off, so no other spec
 * reaches the server while these run.
 */
test.describe('TPM admin EK and SRK writes on the simulator', () => {
  test.describe.configure({ mode: 'serial' });

  // What the platform held before the block, read in the first test.
  let ekBefore: { handle: number; publicKey: string } | undefined;
  let srkBefore: { handle: number; publicKey: string } | undefined;
  let ekCertificate = '';

  test.afterAll(async ({ sdk }) => {
    const platform = await sdk.tpm.getPlatformAttributes();
    if (ekBefore && platform.data?.ek?.handle === undefined) {
      const res = await sdk.tpm.createEK({});
      expect(res.success, `restore CreateEK: ${JSON.stringify(res.error)}`).toBeTruthy();
    }
    if (ekCertificate !== '') {
      const cert = await sdk.tpm.getEKCertificate();
      if (cert.data?.certificate !== ekCertificate) {
        const res = await sdk.tpm.importEKCertificate({ certificate: ekCertificate, format: 'DER' });
        expect(res.success, `restore ImportEKCertificate: ${JSON.stringify(res.error)}`).toBeTruthy();
      }
    }
    if (srkBefore && platform.data?.srk?.handle === undefined) {
      const res = await sdk.tpm.createSRK({});
      expect(res.success, `restore CreateSRK: ${JSON.stringify(res.error)}`).toBeTruthy();
    }
  });

  test('Delete EK with the confirm accepted evicts the EK', async ({ adminPage, sdk }) => {
    const ek = await sdk.tpm.getEK();
    expect(ek.success, `GetEK failed: ${JSON.stringify(ek.error)}`).toBeTruthy();
    ekBefore = { handle: ek.data?.handle as number, publicKey: ek.data?.publicKey as string };
    const srk = await sdk.tpm.getSRK();
    expect(srk.success, `GetSRK failed: ${JSON.stringify(srk.error)}`).toBeTruthy();
    srkBefore = { handle: srk.data?.handle as number, publicKey: srk.data?.publicKey as string };
    const cert = await sdk.tpm.getEKCertificate();
    ekCertificate = cert.success && cert.data?.certificate ? cert.data.certificate : testEKCertificate();

    const sent = tpmRequests(adminPage);
    await adminPage.goto('/tpm/admin');
    const del = button(adminPage, 'Delete EK');
    expect(await assertGate(sdk, del, DELETE_EK_OP), `${DELETE_EK_OP} is not offered`).toBe(true);
    await expect(adminPage.getByTestId('platform-ek-handle')).not.toHaveText('-');
    await expect(del).toBeEnabled();

    const asked = acceptConfirm(adminPage);
    const answered = apiResponse(adminPage, 'DELETE', /^\/api\/v1\/tpm\/ek$/);
    await del.click();
    const resp = await answered;
    expect(resp.ok(), `DELETE /api/v1/tpm/ek answered ${resp.status()}`).toBe(true);
    expect(asked()).toContain('Delete the EK at');
    expect(sent).toContain(DELETE_EK_OP);
    await expect(adminPage.getByText('EK deleted', { exact: true }).first()).toBeVisible();

    const after = await sdk.tpm.getEK();
    expect(after.success).toBe(false);
    expect(after.error?.message ?? '').toMatch(/not found/i);
    const platform = await sdk.tpm.getPlatformAttributes();
    expect(platform.data?.ek?.handle).toBeUndefined();
  });

  test('Create EK with the confirm accepted persists the same EK again', async ({ adminPage, sdk }) => {
    const sent = tpmRequests(adminPage);
    await adminPage.goto('/tpm/admin');
    const create = button(adminPage, 'Create EK');
    expect(await assertGate(sdk, create, CREATE_EK_OP), `${CREATE_EK_OP} is not offered`).toBe(true);

    const asked = acceptConfirm(adminPage);
    const answered = apiResponse(adminPage, 'POST', /^\/api\/v1\/tpm\/ek$/);
    await create.click();
    const resp = await answered;
    expect(resp.ok(), `POST /api/v1/tpm/ek answered ${resp.status()}`).toBe(true);
    expect(asked()).toContain('Create the EK?');
    expect(sent).toContain(CREATE_EK_OP);
    await expect(adminPage.getByText('EK created', { exact: true }).first()).toBeVisible();

    const ek = await sdk.tpm.getEK();
    expect(ek.success, `GetEK failed: ${JSON.stringify(ek.error)}`).toBeTruthy();
    expect(ek.data?.handle).toBe(ekBefore?.handle);
    expect(ek.data?.publicKey).toBe(ekBefore?.publicKey);
  });

  test('Import EK certificate with the confirm accepted stores that certificate', async ({ adminPage, sdk }) => {
    const sent = tpmRequests(adminPage);
    await adminPage.goto('/tpm/admin');
    const importCert = button(adminPage, 'Import EK certificate');
    expect(await assertGate(sdk, importCert, IMPORT_EK_CERT_OP), `${IMPORT_EK_CERT_OP} is not offered`).toBe(true);
    await adminPage.getByLabel('EK certificate').fill(ekCertificate);
    await expect(importCert).toBeEnabled();

    const asked = acceptConfirm(adminPage);
    const answered = apiResponse(adminPage, 'POST', /^\/api\/v1\/tpm\/ek\/certificate$/);
    await importCert.click();
    const resp = await answered;
    expect(resp.ok(), `POST /api/v1/tpm/ek/certificate answered ${resp.status()}`).toBe(true);
    expect(asked()).toContain('Import this EK certificate?');
    expect(sent).toContain(IMPORT_EK_CERT_OP);
    await expect(adminPage.getByText('EK certificate imported', { exact: true }).first()).toBeVisible();

    const cert = await sdk.tpm.getEKCertificate();
    expect(cert.success, `GetEKCertificate failed: ${JSON.stringify(cert.error)}`).toBeTruthy();
    expect(cert.data?.certificate).toBe(ekCertificate);
  });

  test('Delete SRK with the confirm accepted evicts the SRK', async ({ adminPage, sdk }) => {
    const sent = tpmRequests(adminPage);
    await adminPage.goto('/tpm/admin');
    const del = button(adminPage, 'Delete SRK');
    expect(await assertGate(sdk, del, DELETE_SRK_OP), `${DELETE_SRK_OP} is not offered`).toBe(true);
    await expect(adminPage.getByTestId('platform-srk-handle')).not.toHaveText('-');
    await expect(del).toBeEnabled();

    const asked = acceptConfirm(adminPage);
    const answered = apiResponse(adminPage, 'DELETE', /^\/api\/v1\/tpm\/srk$/);
    await del.click();
    const resp = await answered;
    expect(resp.ok(), `DELETE /api/v1/tpm/srk answered ${resp.status()}`).toBe(true);
    expect(asked()).toContain('Delete the SRK at');
    expect(sent).toContain(DELETE_SRK_OP);
    await expect(adminPage.getByText('SRK deleted', { exact: true }).first()).toBeVisible();

    const platform = await sdk.tpm.getPlatformAttributes();
    expect(platform.success, `GetPlatformAttributes failed: ${JSON.stringify(platform.error)}`).toBeTruthy();
    expect(platform.data?.srk?.handle).toBeUndefined();
  });

  test('Create SRK with the confirm accepted persists the same SRK again', async ({ adminPage, sdk }) => {
    const sent = tpmRequests(adminPage);
    await adminPage.goto('/tpm/admin');
    const create = button(adminPage, 'Create SRK');
    expect(await assertGate(sdk, create, CREATE_SRK_OP), `${CREATE_SRK_OP} is not offered`).toBe(true);

    const asked = acceptConfirm(adminPage);
    const answered = apiResponse(adminPage, 'POST', /^\/api\/v1\/tpm\/srk$/);
    await create.click();
    const resp = await answered;
    expect(resp.ok(), `POST /api/v1/tpm/srk answered ${resp.status()}`).toBe(true);
    expect(asked()).toContain('Create the SRK?');
    expect(sent).toContain(CREATE_SRK_OP);
    await expect(adminPage.getByText('SRK created', { exact: true }).first()).toBeVisible();

    const srk = await sdk.tpm.getSRK();
    expect(srk.success, `GetSRK failed: ${JSON.stringify(srk.error)}`).toBeTruthy();
    expect(srk.data?.handle).toBe(srkBefore?.handle);
    expect(srk.data?.publicKey).toBe(srkBefore?.publicKey);
  });
});
