import type { Locator, Page, Response } from '@playwright/test';
import type { PlatformClient } from 'trusted-platform-sdk';
import { expect, test } from './fixtures';
import { pemFromWire, unwrapPayload } from './fixtures/wire';

/**
 * The IAK lifecycle page at /devices/idevid/iak against the real platformd
 * (#2055, epic #1665): HasIAK, GetIAKInfo, GenerateIAK, DeleteIAK,
 * CreateIAKCSR, InstallIAKCertificate and DeleteIAKCertificate.
 *
 * No page.route mocks: every assertion compares the page with what the
 * server answered the page itself, or with the server's capabilities
 * listing read through the SDK. "IAK writes" performs the writes on the
 * test daemon's TPM simulator (Tenant ruling 16:35Z on #2055) as the admin:
 * Generate IAK (refused with 409 AlreadyExists: the daemon holds the IAK it
 * set up at start), Delete certificate (accepted when the SDK read a
 * certificate before it, refused when there was none), Install certificate
 * (a text with no PEM certificate refused; the certificate read before the
 * delete accepted and read back) and Delete IAK (always refused, the IAK
 * stays). Each step asserts that one outcome, never "success or refusal".
 *
 * The SDK client retries 5xx answers, so a refusal is asserted on what the
 * page shows after its last answer, not on the first 5xx.
 */

const PAGE = '/devices/idevid/iak';

const OPS = [
  'GET /api/v1/idevid/iak/exists',
  'GET /api/v1/idevid/iak',
  'POST /api/v1/idevid/iak/generate',
  'DELETE /api/v1/idevid/iak',
  'POST /api/v1/idevid/iak/csr',
  'POST /api/v1/idevid/iak/certificate',
  'DELETE /api/v1/idevid/iak/certificate',
] as const;

/** The buttons the page gates, each with the op its Gated wrapper names. */
const CONTROLS: ReadonlyArray<{ name: string; op: (typeof OPS)[number] }> = [
  { name: 'Refresh', op: 'GET /api/v1/idevid/iak/exists' },
  { name: 'Generate IAK', op: 'POST /api/v1/idevid/iak/generate' },
  { name: 'Delete IAK', op: 'DELETE /api/v1/idevid/iak' },
  { name: 'Create CSR', op: 'POST /api/v1/idevid/iak/csr' },
  { name: 'Install certificate', op: 'POST /api/v1/idevid/iak/certificate' },
  { name: 'Delete certificate', op: 'DELETE /api/v1/idevid/iak/certificate' },
];

interface ServerCapability {
  op: string;
  enabled: boolean;
  reason?: string;
}

/** The server's own capabilities listing, read through the SDK. */
async function serverCapabilities(sdk: PlatformClient): Promise<ServerCapability[]> {
  const listing = await sdk.capabilities.list();
  expect(listing.success, `capabilities listing failed: ${JSON.stringify(listing.error)}`).toBeTruthy();
  return listing.data?.capabilities ?? [];
}

/**
 * Asserts the gate of control against the server's answer for its op and
 * returns whether the control is offered. An op the server lists disabled
 * must leave the control disabled with a reason.
 */
async function assertGate(control: Locator, cap: ServerCapability | undefined): Promise<boolean> {
  const enabled = cap?.enabled === true;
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

/** Records every request the page sends under /api/v1/idevid/iak. */
function iakRequests(page: Page): string[] {
  const sent: string[] = [];
  page.on('request', (r) => {
    const path = new URL(r.url()).pathname;
    if (path.startsWith('/api/v1/idevid/iak')) sent.push(`${r.method()} ${path}`);
  });
  return sent;
}

/** Records every answer to the page's own method request on a path matching path. */
function iakAnswers(page: Page, method: string, path: RegExp): Response[] {
  const answers: Response[] = [];
  page.on('response', (r) => {
    if (r.request().method() === method && path.test(new URL(r.url()).pathname)) answers.push(r);
  });
  return answers;
}

/** A clicked control the server does not offer sends no request. */
async function assertWithheld(page: Page, control: Locator, sent: string[], route: string): Promise<void> {
  await control.click({ force: true });
  await page.waitForLoadState('networkidle');
  expect(sent).not.toContain(route);
}

test.describe('IAK page access', () => {
  test('redirects the IAK page to login when not authenticated', async ({ page }) => {
    await page.goto(PAGE);
    await expect(page).toHaveURL(/\/auth\/webauthn/);
  });
});

test.describe('IAK page capability gates', () => {
  test('every op the page gates is in the server listing, and each control follows it', async ({
    adminPage,
    sdk,
  }) => {
    const caps = await serverCapabilities(sdk);
    for (const op of OPS) {
      expect(
        caps.find((c) => c.op === op),
        `${op} is in GET /api/v1/capabilities`,
      ).toBeDefined();
    }

    await adminPage.goto(PAGE);
    for (const { name, op } of CONTROLS) {
      const control = adminPage.getByRole('button', { name, exact: true });
      await expect(control, `${name} names ${op}`).toHaveAttribute('data-capability-op', op);
      await assertGate(
        control,
        caps.find((c) => c.op === op),
      );
    }
  });
});

test.describe('IAK presence', () => {
  test('shows what GET /idevid/iak/exists answered, or its refusal', async ({ adminPage, sdk }) => {
    const caps = await serverCapabilities(sdk);
    const sent = iakRequests(adminPage);
    const answers = iakAnswers(adminPage, 'GET', /^\/api\/v1\/idevid\/iak\/exists$/);
    await adminPage.goto(PAGE);

    const refresh = adminPage.getByRole('button', { name: 'Refresh', exact: true });
    if (!(await assertGate(refresh, caps.find((c) => c.op === 'GET /api/v1/idevid/iak/exists')))) {
      await assertWithheld(adminPage, refresh, sent, 'GET /api/v1/idevid/iak/exists');
      return;
    }

    const status = adminPage.getByTestId('iak-status');
    const refusal = adminPage.getByTestId('iak-error');
    await expect(status.or(refusal).first()).toBeVisible({ timeout: 60_000 });
    await adminPage.waitForLoadState('networkidle');

    const last = answers.at(-1);
    expect(last, 'the page asked GET /idevid/iak/exists').toBeDefined();
    if (last?.ok()) {
      const answer = unwrapPayload<{ exists?: boolean }>(await last.json());
      await expect(status).toHaveText(answer.exists === true ? 'IAK present' : 'No IAK');
    } else {
      await expect(refusal).toContainText('HasIAK failed');
    }
  });
});

test.describe('IAK CSR', () => {
  test('Create CSR shows the TCG CSR as base64 or the server refusal', async ({ adminPage, sdk }) => {
    const caps = await serverCapabilities(sdk);
    const sent = iakRequests(adminPage);
    const answers = iakAnswers(adminPage, 'POST', /^\/api\/v1\/idevid\/iak\/csr$/);
    await adminPage.goto(PAGE);

    const create = adminPage.getByRole('button', { name: 'Create CSR', exact: true });
    if (!(await assertGate(create, caps.find((c) => c.op === 'POST /api/v1/idevid/iak/csr')))) {
      await assertWithheld(adminPage, create, sent, 'POST /api/v1/idevid/iak/csr');
      return;
    }

    await create.click();
    const pem = adminPage.getByLabel('IAK CSR (TCG-CSR-IDEVID, base64)');
    const refusal = adminPage.getByTestId('iak-action-error');
    await expect(pem.or(refusal).first()).toBeVisible({ timeout: 60_000 });
    await adminPage.waitForLoadState('networkidle');

    const last = answers.at(-1);
    expect(last, 'the page sent POST /idevid/iak/csr').toBeDefined();
    if (last?.ok()) {
      // csr_pem is protobuf bytes holding a binary TCG-CSR-IDEVID: the wire
      // and the page carry it as base64, never as a PKCS#10 PEM.
      const answer = unwrapPayload<{ csrPem?: string }>(await last.json());
      const csr = answer.csrPem ?? '';
      expect(csr).toMatch(/^[A-Za-z0-9+/]+=*$/);
      await expect(pem).toHaveValue(csr);
      expect(await pem.inputValue()).not.toContain('BEGIN CERTIFICATE REQUEST');
    } else {
      await expect(refusal).toHaveText(/.+/);
    }
  });
});

// clickWrite clicks a write control, waits until the page settles and returns
// the server's last answer to it (the SDK retries 5xx answers).
async function clickWrite(page: Page, control: Locator, answers: Response[], what: string): Promise<Response> {
  const before = answers.length;
  await control.click();
  await expect.poll(() => answers.length, { message: `the page sent ${what}`, timeout: 60_000 }).toBeGreaterThan(before);
  await page.waitForLoadState('networkidle');
  const last = answers.at(-1);
  if (!last) throw new Error(`no answer to ${what}`);
  return last;
}

// expectAccepted asserts the server accepted the write (a 2xx) and the page
// shows no action error.
async function expectAccepted(page: Page, answer: Response, title: string): Promise<void> {
  expect(answer.ok(), `${title} is accepted (HTTP ${answer.status()})`).toBe(true);
  await expect(page.getByTestId('iak-action-error')).toHaveCount(0);
}

// expectRefused asserts the server refused the write and the page shows the
// operation's own "<title> failed" line.
async function expectRefused(page: Page, answer: Response, title: string): Promise<void> {
  expect(answer.ok(), `${title} is refused (HTTP ${answer.status()})`).toBe(false);
  await expect(page.getByTestId('iak-action-error')).toContainText(`${title} failed`);
}

// expectOffered asserts the test daemon offers a write to the admin: its
// TPM simulator backs every IDevIDService route (platformd.test.yaml).
async function expectOffered(control: Locator, cap: ServerCapability | undefined, op: string): Promise<void> {
  expect(await assertGate(control, cap), `${op} is enabled on the test daemon`).toBe(true);
}

test.describe('IAK writes', () => {
  // The caller is the admin, whom every IDevIDService route admits; each
  // step asserts the one outcome the daemon's handler gives that caller in
  // the state read through the SDK before the step (never the page's answer).
  test('Generate IAK, Delete certificate, Install certificate and Delete IAK give the admin their one outcome', async ({
    adminPage,
    sdk,
  }) => {
    test.setTimeout(240_000);
    const caps = await serverCapabilities(sdk);
    const cap = (op: string) => caps.find((c) => c.op === op);
    adminPage.on('dialog', (d) => void d.accept());
    await adminPage.goto(PAGE);

    // The IAK the daemon holds before the writes; the refused writes below
    // leave it as it is.
    const before = await sdk.idevid.hasIAK();
    expect(before.success, 'HasIAK answers before the writes').toBe(true);
    const iakHeld = before.data?.exists === true;

    // Generate IAK: the daemon refuses it with 409 (AlreadyExists). The
    // daemon holds the IAK it set up at start from platformd.test.yaml's
    // tpm.iak block, and GenerateIAK refuses a held IAK before it asks the
    // TPM for another (gRPC, REST and QUIC alike). The page reports the
    // failure and the IAK status stays what HasIAK said.
    const generate = adminPage.getByRole('button', { name: 'Generate IAK', exact: true });
    await expectOffered(generate, cap('POST /api/v1/idevid/iak/generate'), 'POST /api/v1/idevid/iak/generate');
    const generated = await clickWrite(
      adminPage,
      generate,
      iakAnswers(adminPage, 'POST', /^\/api\/v1\/idevid\/iak\/generate$/),
      'POST /idevid/iak/generate',
    );
    await expectRefused(adminPage, generated, 'GenerateIAK');
    expect(generated.status(), 'GenerateIAK answers 409 (AlreadyExists): the daemon holds an IAK from start-up').toBe(409);
    await expect(adminPage.getByTestId('iak-status')).toHaveText(iakHeld ? 'IAK present' : 'No IAK');

    // The certificate the daemon holds now, installed back below. Its `pem`
    // is a proto bytes field, base64 on the wire: decoded, it is the PEM text
    // the install form takes.
    const held = await sdk.idevid.getIAKCertificate();
    const heldPem = held.success ? pemFromWire(held.data?.certificate?.pem) : '';

    // Delete certificate: with a certificate held the admin's delete is
    // accepted and the certificate no longer reads back; with none held there
    // is nothing to delete and the TPM refuses it.
    const removeCert = adminPage.getByRole('button', { name: 'Delete certificate', exact: true });
    await expectOffered(removeCert, cap('DELETE /api/v1/idevid/iak/certificate'), 'DELETE /api/v1/idevid/iak/certificate');
    const removed = await clickWrite(
      adminPage,
      removeCert,
      iakAnswers(adminPage, 'DELETE', /^\/api\/v1\/idevid\/iak\/certificate$/),
      'DELETE /idevid/iak/certificate',
    );
    if (heldPem) {
      await expectAccepted(adminPage, removed, 'DeleteIAKCertificate');
      const gone = await sdk.idevid.getIAKCertificate();
      expect(gone.success, 'the deleted IAK certificate no longer reads back').toBe(false);
    } else {
      await expectRefused(adminPage, removed, 'DeleteIAKCertificate');
    }

    // Install certificate, a text with no PEM certificate: InstallIAKCertificate
    // refuses it (InvalidArgument) whatever the TPM holds.
    const install = adminPage.getByRole('button', { name: 'Install certificate', exact: true });
    const installAnswers = iakAnswers(adminPage, 'POST', /^\/api\/v1\/idevid\/iak\/certificate$/);
    await adminPage.getByLabel('IAK certificate (PEM)').fill('not a PEM certificate');
    await expectOffered(install, cap('POST /api/v1/idevid/iak/certificate'), 'POST /api/v1/idevid/iak/certificate');
    const garbage = await clickWrite(adminPage, install, installAnswers, 'POST /idevid/iak/certificate');
    await expectRefused(adminPage, garbage, 'InstallIAKCertificate');

    // Install certificate, the held certificate: accepted (201) and it reads
    // back identical. With none held, the daemon had none to put back.
    if (heldPem) {
      await adminPage.getByLabel('IAK certificate (PEM)').fill(heldPem);
      const restored = await clickWrite(adminPage, install, installAnswers, 'POST /idevid/iak/certificate');
      await expectAccepted(adminPage, restored, 'InstallIAKCertificate');
      const back = await sdk.idevid.getIAKCertificate();
      expect(back.success, 'the installed IAK certificate reads back').toBe(true);
      expect(pemFromWire(back.data?.certificate?.pem)).toBe(heldPem);
    }

    // Delete IAK: the daemon never evicts the persistent IAK and refuses
    // DeleteIAK (FailedPrecondition) for every caller; the IAK stays.
    const remove = adminPage.getByRole('button', { name: 'Delete IAK', exact: true });
    await expectOffered(remove, cap('DELETE /api/v1/idevid/iak'), 'DELETE /api/v1/idevid/iak');
    const refused = await clickWrite(
      adminPage,
      remove,
      iakAnswers(adminPage, 'DELETE', /^\/api\/v1\/idevid\/iak$/),
      'DELETE /idevid/iak',
    );
    await expectRefused(adminPage, refused, 'DeleteIAK');
    const has = await sdk.idevid.hasIAK();
    expect(has.success, 'HasIAK answers after the refused delete').toBe(true);
    expect(has.data?.exists === true, 'the refused delete leaves the IAK as it was').toBe(iakHeld);
    await expect(adminPage.getByTestId('iak-status')).toHaveText(iakHeld ? 'IAK present' : 'No IAK');
  });
});